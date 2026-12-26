-- SPDX-License-Identifier: GPL-3.0-or-later
local cjson = require("cjson.safe")
local config_mod = require("nolsc.config")
local str = require("nolsc.util.str")
local key_mod = require("nolsc.core.key")
local ncl_loader = require("nolsc.ncl.loader")
local ncl_headers = require("nolsc.ncl.headers")
local purger = require("nolsc.core.purger")
local metrics = require("nolsc.observability.metrics")
local crawler = require("nolsc.crawler.worker")

local M = {}

local function send_json(status, payload)
    ngx.status = status
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.header["Cache-Control"] = "no-store"
    ngx.say(cjson.encode(payload))
end

-- Effective client IP behind a reverse proxy (same trust rules as the
-- engine: trusted_proxies list when set, else trust_forwarded_headers).
local function effective_client_ip(cfg)
    local peer = ngx.var.remote_addr
    local cache_cfg = cfg.cache or {}
    local trusted_proxies = cache_cfg.trusted_proxies
    local has_trusted_list = trusted_proxies and #trusted_proxies > 0
    local function is_trusted(ip)
        if has_trusted_list then
            return str.ip_in_list(ip, trusted_proxies)
        end
        return cache_cfg.trust_forwarded_headers ~= false
    end
    if not is_trusted(peer) then return peer end
    return str.detect_client_ip({
        ["x-real-ip"] = ngx.var.http_x_real_ip,
        ["x-forwarded-for"] = ngx.var.http_x_forwarded_for,
    }, peer, is_trusted)
end

local function read_body_json()
    ngx.req.read_body()
    local raw = ngx.req.get_body_data()
    if not raw or raw == "" then
        local file = ngx.req.get_body_file()
        if file then
            local f = io.open(file, "rb")
            if f then
                raw = f:read("*a")
                f:close()
            end
        end
    end
    if not raw or raw == "" then
        return {}, ""
    end
    return cjson.decode(raw) or {}, raw
end

local function authenticate(cfg, raw_body)
    if not str.ip_in_list(effective_client_ip(cfg), cfg.admin_allow_ips) then
        return false, "ip not allowed"
    end
    local auth = ngx.var.http_authorization
    local tok = ngx.var.http_x_nolsc_admin_token
    local sig = ngx.var.http_x_nolsc_signature

    if auth and auth:sub(1, 7) == "Bearer " then
        if str.const_time_eq(str.trim(auth:sub(8)), cfg.admin_token) then
            return true
        end
    end
    if tok and str.const_time_eq(tok, cfg.admin_token) then
        return true
    end
    if sig and sig ~= "" then
        local expected = str.hmac_sha256_hex(cfg.hmac_secret, raw_body or "")
        if str.const_time_eq(sig, expected) then
            return true
        end
    end
    return false, "unauthorized"
end

function M.handle_metrics(ctx)
    local st = ctx.storage and ctx.storage:stats() or nil
    ngx.status = 200
    ngx.header["Content-Type"] = "text/plain; version=0.0.4; charset=utf-8"
    ngx.print(metrics.render_prometheus(st))
end

function M.handle(ctx)
    local cfg = config_mod.get()
    local uri = ngx.var.uri or "/"
    local method = ngx.req.get_method()

    -- Health check is unauthenticated for container probes
    if uri == "/_nolsc/api/v1/health" and method == "GET" then
        local ok, herr = false, "storage not initialized"
        if ctx.storage then
            ok, herr = ctx.storage:health()
        end
        return send_json(ok and 200 or 503, {
            ok = ok == true,
            worker_id = ngx.worker.id(),
            storage_driver = cfg.storage.driver,
            error = ok and nil or herr,
        })
    end

    local body_tbl, raw_body = {}, ""
    if method == "POST" or method == "PUT" or method == "DELETE" then
        body_tbl, raw_body = read_body_json()
    end

    local authed, auth_err = authenticate(cfg, raw_body)
    if not authed then
        return send_json(401, { ok = false, error = auth_err or "unauthorized" })
    end

    if uri == "/_nolsc/api/v1/stats" and method == "GET" then
        local st = ctx.storage and ctx.storage:stats() or {}
        return send_json(200, {
            ok = true,
            metrics = metrics.snapshot(),
            storage = st,
            crawler = crawler.status(),
        })
    elseif uri == "/_nolsc/api/v1/purge" and method == "POST" then
        if not ctx.storage then
            return send_json(503, { ok = false, error = "storage unavailable" })
        end
        local vhost = str.lower(body_tbl.vhost or "localhost")
        local scope = body_tbl.scope or "public"
        if scope == "private" and body_tbl.session_id then
            scope = "private:" .. body_tbl.session_id
        end
        local mode = body_tbl.mode or "hard"
        local cmds = {}
        if body_tbl.all then
            cmds[#cmds + 1] = { scope = scope, mode = mode, kind = "all", target = "" }
        end
        for _, t in ipairs(body_tbl.tags or {}) do
            cmds[#cmds + 1] = { scope = scope, mode = mode, kind = "tag", target = tostring(t) }
        end
        for _, p in ipairs(body_tbl.prefixes or {}) do
            cmds[#cmds + 1] = { scope = scope, mode = mode, kind = "prefix", target = tostring(p) }
        end
        for _, u in ipairs(body_tbl.urls or {}) do
            cmds[#cmds + 1] = { scope = scope, mode = mode, kind = "url", target = tostring(u) }
        end
        if #cmds == 0 then
            return send_json(400, { ok = false, error = "no purge target specified" })
        end
        local count = purger.execute_commands(ctx.storage, vhost, cmds, scope, ngx.time())
        return send_json(200, { ok = true, purged_commands = count, vhost = vhost, mode = mode })
    elseif uri == "/_nolsc/api/v1/inspect" and method == "GET" then
        if not ctx.storage then
            return send_json(503, { ok = false, error = "storage unavailable" })
        end
        local args = ngx.req.get_uri_args()
        local raw_url = args.url or "/"
        local scheme = "http"
        local host = str.lower(args.vhost or "localhost")
        local path = "/"
        local q = ""
        if raw_url:match("^https?://") then
            local s, h, p = raw_url:match("^(https?)://([^/]+)(/.*)$")
            if s then
                scheme = s
                host = str.lower(args.vhost or h:gsub(":%d+$", ""))
                path, q = p:match("^([^%?]+)%?(.*)$")
                if not path then path = p; q = "" end
            end
        else
            path, q = raw_url:match("^([^%?]+)%?(.*)$")
            if not path then path = raw_url; q = "" end
        end

        local vcfg = config_mod.for_vhost(host)
        local fake_req = {
            method = "GET",
            scheme = scheme,
            host = host,
            uri = path,
            args = q,
            headers = {
                ["accept-encoding"] = "zstd, br, gzip",
                ["user-agent"] = args.ua or "Mozilla/5.0",
                ["accept"] = args.accept or "text/html",
            },
        }
        local base_parts = key_mod.build_request_parts(fake_req, vcfg)
        local hash_parts = {}
        local custom_hash_key = nil
        local inspect_ctx = {
            cfg = vcfg,
            req = {
                method = fake_req.method,
                host = fake_req.host,
                scheme = fake_req.scheme,
                uri = fake_req.uri,
                args = fake_req.args,
                url_key = base_parts.url_key,
                cookies = {},
                http = ncl_headers.new(fake_req.headers),
            },
            nolsc = {
                hash_data = function(val)
                    if val ~= nil and tostring(val) ~= "" then
                        hash_parts[#hash_parts + 1] = tostring(val)
                    end
                end,
                set_hash_key = function(val)
                    if val ~= nil and tostring(val) ~= "" then
                        custom_hash_key = tostring(val)
                    end
                end,
            },
        }
        ncl_loader.run_hook("ncl_hash", vcfg, inspect_ctx)
        local base_vary = ctx.storage:get_vary(base_parts.base_key)
        local parts
        if base_vary and base_vary.no_vary then
            parts = base_parts
        else
            parts = key_mod.build_request_parts(fake_req, vcfg, hash_parts, custom_hash_key)
        end
        local vary_spec = ctx.storage:get_vary(parts.base_key)
        local vtuple = key_mod.compute_vary_tuple(fake_req, {}, vary_spec, vcfg)
        local ckey = key_mod.build_cache_key(parts.base_key, "public", vtuple)
        local entry = ctx.storage:get(ckey, ngx.time())
        local validity = "miss"
        local meta = nil
        if entry then
            validity = ctx.storage:check_validity(entry.meta, ngx.time())
            meta = entry.meta
        end
        return send_json(200, {
            ok = true,
            vhost = host,
            url_key = parts.url_key,
            base_key = parts.base_key,
            cache_key = ckey,
            vary_spec = vary_spec,
            validity = validity,
            meta = meta,
        })
    elseif uri == "/_nolsc/api/v1/ncl/reload" and method == "POST" then
        local gen = ncl_loader.trigger_reload()
        return send_json(200, { ok = true, generation = gen })
    elseif uri == "/_nolsc/api/v1/crawler/start" and method == "POST" then
        local st, cerr = crawler.start(body_tbl, cfg)
        if not st then
            return send_json(409, { ok = false, error = cerr })
        end
        return send_json(202, { ok = true, crawler = st })
    elseif uri == "/_nolsc/api/v1/crawler/stop" and method == "POST" then
        return send_json(200, { ok = true, crawler = crawler.stop() })
    elseif uri == "/_nolsc/api/v1/crawler/status" and method == "GET" then
        return send_json(200, { ok = true, crawler = crawler.status() })
    end

    return send_json(404, { ok = false, error = "not found" })
end

return M
