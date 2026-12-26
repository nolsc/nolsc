-- SPDX-License-Identifier: GPL-3.0-or-later
-- Core Varnish-VCL-style caching state machine.
-- Protocol-specific semantics live in NCL programs (see cache.ncl_program).
local resty_lock = require("resty.lock")
local cjson = require("cjson.safe")
local config_mod = require("nolsc.config")
local str = require("nolsc.util.str")
local http_client = require("nolsc.util.http_client")
local http_proto = require("nolsc.protocol.http")
local status_hdr = require("nolsc.protocol.status")
local ncl_loader = require("nolsc.ncl.loader")
local ncl_headers = require("nolsc.ncl.headers")
local key_mod = require("nolsc.core.key")
local policy = require("nolsc.core.policy")
local compression = require("nolsc.core.compression")
local purger = require("nolsc.core.purger")
local esi_proc = require("nolsc.esi.processor")
local metrics = require("nolsc.observability.metrics")

local M = {}

local function dbg(cfg, ...)
    if cfg and cfg.cache and cfg.cache.debug_logs then
        ngx.log(ngx.INFO, "nolsc [cache] ", ...)
    end
end

local function req_uri(req)
    return (req.uri or "-") .. ((req.args and req.args ~= "") and ("?" .. req.args) or "")
end

local function stream_emit(chunk)
    ngx.print(chunk)
    ngx.flush(true)
end

local STRIP_HOP_BY_HOP = {
    ["connection"] = true,
    ["keep-alive"] = true,
    ["proxy-authenticate"] = true,
    ["proxy-authorization"] = true,
    ["te"] = true,
    ["trailers"] = true,
    ["transfer-encoding"] = true,
    ["upgrade"] = true,
    ["content-length"] = true,
    ["content-encoding"] = true,
}

local function is_authorized_purge(req, cfg)
    local auth = req.headers["authorization"]
    local tok = req.headers["x-nolsc-admin-token"]
    if auth and auth:sub(1, 7) == "Bearer " then
        if str.const_time_eq(str.trim(auth:sub(8)), cfg.admin_token) then
            return true
        end
    end
    if tok and str.const_time_eq(tok, cfg.admin_token) then
        return true
    end
    return str.ip_in_list(req.remote_addr, cfg.purge_allow_ips)
end

local function build_req_context(is_esi)
    local raw_headers = ngx.req.get_headers()
    local headers = str.normalize_headers_map(raw_headers)
    local host = ngx.var.host or headers["host"] or "localhost"
    local uri = ngx.var.uri or "/"
    local args = ngx.var.args or ""
    local esi_depth = 0

    local peer_addr = ngx.var.remote_addr
    local global_cache = (config_mod.get() or {}).cache or {}
    local trusted_proxies = global_cache.trusted_proxies
    local has_trusted_list = trusted_proxies and #trusted_proxies > 0
    local function is_trusted_ip(ip)
        if has_trusted_list then
            return str.ip_in_list(ip, trusted_proxies)
        end
        return global_cache.trust_forwarded_headers ~= false
    end
    local remote_addr = peer_addr
    if is_trusted_ip(peer_addr) then
        remote_addr = str.detect_client_ip(headers, peer_addr, is_trusted_ip)
        local fh = str.detect_forwarded_host(headers)
        if fh then host = fh end
    end

    local esi_cc, esi_tag, esi_ttl, esi_priv_cookie
    if is_esi then
        local t_uri = ngx.var.nolsc_esi_target_uri
        if t_uri and t_uri ~= "" then uri = t_uri end
        local t_args = ngx.var.nolsc_esi_target_args
        if t_args ~= nil then args = t_args end
        local h_override = ngx.var.nolsc_esi_host
        if h_override and h_override ~= "" then host = h_override end
        esi_depth = tonumber(ngx.var.nolsc_esi_depth) or 1
        local pv = ngx.var.nolsc_esi_priv
        if pv and pv ~= "" then esi_priv_cookie = pv end
        esi_cc = ngx.var.nolsc_esi_cc
        esi_tag = ngx.var.nolsc_esi_tag
        esi_ttl = tonumber(ngx.var.nolsc_esi_ttl)
    end

    host = str.lower(host)

    local scheme = ngx.var.scheme or "http"
    local vhost_cfg = config_mod.for_vhost(host)
    local scheme_trusted = not (vhost_cfg.cache and vhost_cfg.cache.trust_forwarded_headers == false)
        and (not has_trusted_list or str.ip_in_list(peer_addr, trusted_proxies))
    if scheme_trusted then
        scheme = str.detect_forwarded_scheme(headers) or scheme
    end

    return {
        method = ngx.req.get_method(),
        scheme = scheme,
        remote_addr = remote_addr,
        host = host,
        uri = uri,
        args = args,
        headers = headers,
        raw_headers = raw_headers,
        is_esi_subrequest = is_esi == true,
        esi_depth = esi_depth,
        esi_priv_cookie = esi_priv_cookie,
        esi_cc = esi_cc,
        esi_tag = esi_tag,
        esi_ttl = esi_ttl,
    }
end

local function priv_for_esi(req, cfg, cookies_map, priv_session)
    if priv_session then return priv_session end
    return key_mod.resolve_private_session(
        cookies_map or str.parse_cookies(req.headers["cookie"]), cfg, req.esi_priv_cookie)
end

local function priv_issue_cookie(req, cfg, priv_session)
    if priv_session and priv_session.issue_cookie_name and not req.is_esi_subrequest then
        return key_mod.format_priv_set_cookie(
            priv_session.issue_cookie_name, priv_session.issue_cookie_value, cfg, req.scheme == "https")
    end
    return nil
end

local function fcgi_var_name(param_key)
    local lk = str.lower(param_key)
    if lk:sub(1, 5) == "http_" then
        return "nolsc_fcgi_" .. lk:sub(6)
    end
    local suffix = lk:match("^[^_]+_(.+)$")
    return "nolsc_fcgi_" .. (suffix or lk)
end

local function apply_bereq_to_ngx(bereq, orig_keys)
    if not bereq then return end
    if bereq.http then
        if type(bereq.http.to_pairs) == "function" then
            local present = {}
            for _, pair in ipairs(bereq.http.to_pairs()) do
                local k, v = pair[1], pair[2]
                local lk = str.lower(k)
                if lk ~= "host" and lk ~= "content-length" then
                    present[lk] = true
                    ngx.req.set_header(k, v)
                end
            end
            if orig_keys then
                for _, ok in ipairs(orig_keys) do
                    local lok = str.lower(ok)
                    if lok ~= "host" and lok ~= "content-length" and not present[lok] then
                        ngx.req.clear_header(ok)
                    end
                end
            end
        else
            for k, v in pairs(bereq.http) do
                local lk = str.lower(k)
                if lk ~= "host" and lk ~= "content-length" then
                    ngx.req.set_header(k, v)
                end
            end
        end
    end
    local fp = bereq.fastcgi_params
    if type(fp) == "table" then
        for k, v in pairs(fp) do
            if type(k) == "string" then
                local vname = fcgi_var_name(k)
                pcall(function()
                    ngx.var[vname] = v ~= nil and tostring(v) or ""
                end)
            end
        end
    end
end

local function clear_fcgi_vars()
    pcall(function() ngx.var.nolsc_fcgi_adv_cache = "" end)
    pcall(function() ngx.var.nolsc_fcgi_x_lscache = "" end)
    pcall(function() ngx.var.nolsc_fcgi_vary_cookie = "" end)
end

local function add_set_cookie_to_headers(headers_obj, sc_val)
    if not sc_val then return end
    if type(headers_obj.add) == "function" then
        headers_obj.add("Set-Cookie", sc_val)
    end
end

local function build_resp_headers_from_pairs(pairs_list, cfg, extra_set_cookie)
    local h = ncl_headers.new()
    for _, pair in ipairs(pairs_list or {}) do
        local k, v = pair[1], pair[2]
        local lk = str.lower(k)
        if not STRIP_HOP_BY_HOP[lk] and not status_hdr.should_strip_header(lk, cfg) then
            if lk == "set-cookie" then
                h.add("Set-Cookie", v)
            else
                h[k] = v
            end
        end
    end
    add_set_cookie_to_headers(h, extra_set_cookie)
    return h
end

local function apply_resp_headers_to_ngx(resp_http, cfg)
    if not resp_http then return end
    if type(resp_http.keys) == "function" then
        for _, k in ipairs(resp_http.keys()) do
            local v = resp_http[k]
            local lk = str.lower(k)
            if (lk == "content-encoding" or not STRIP_HOP_BY_HOP[lk]) and not status_hdr.should_strip_header(lk, cfg) then
                ngx.header[k] = v
            end
        end
    else
        for k, v in pairs(resp_http) do
            local lk = str.lower(k)
            if (lk == "content-encoding" or not STRIP_HOP_BY_HOP[lk]) and not status_hdr.should_strip_header(lk, cfg) then
                ngx.header[k] = v
            end
        end
    end
end

local function apply_status_headers_to_resp(resp_http, status_code, _scope, _cfg, meta)
    resp_http["X-NoLSC-Cache"] = status_code
    local cs_parts = { "nolsc" }
    if status_code == "hit" or status_code == "hit_304" or status_code == "stale" then
        cs_parts[#cs_parts + 1] = "hit"
        if meta and meta.ttl and meta.created_at then
            local age = math.max(0, ngx.time() - meta.created_at)
            local rem = math.max(0, meta.ttl - age)
            cs_parts[#cs_parts + 1] = "ttl=" .. tostring(rem)
            resp_http["Age"] = tostring(age)
        end
        if status_code == "stale" then
            cs_parts[#cs_parts + 1] = 'detail="stale-while-revalidate"'
        end
    else
        cs_parts[#cs_parts + 1] = "fwd=uri-miss"
    end
    resp_http["Cache-Status"] = table.concat(cs_parts, "; ")
end

local function ensure_vary_accept_encoding(resp_http)
    local existing_vary = resp_http["Vary"]
    if not existing_vary then
        resp_http["Vary"] = "Accept-Encoding"
    elseif type(existing_vary) == "string" and not str.lower(existing_vary):find("accept-encoding", 1, true) then
        resp_http["Vary"] = existing_vary .. ", Accept-Encoding"
    end
end

local function lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now_ts)
    local vary_spec = storage:get_vary(parts.base_key)

    if priv_session then
        local vtuple = key_mod.compute_vary_tuple(req, cookies_map, vary_spec, cfg)
        local pkey = key_mod.build_cache_key(parts.base_key, priv_session.scope, vtuple)
        local entry = storage:get(pkey, now_ts)
        if entry then
            local state = storage:check_validity(entry.meta, now_ts)
            if state == "fresh" or state == "stale" then
                return pkey, entry, state, vary_spec
            end
            if entry.meta.sie and entry.meta.sie > 0 and now_ts <= entry.meta.created_at + entry.meta.ttl + entry.meta.sie then
                return pkey, entry, "sie_only", vary_spec
            end
        end
    end

    local vtuple = key_mod.compute_vary_tuple(req, cookies_map, vary_spec, cfg)
    local pub_key = key_mod.build_cache_key(parts.base_key, "public", vtuple)
    local entry = storage:get(pub_key, now_ts)
    if entry then
        local state = storage:check_validity(entry.meta, now_ts)
        if state == "fresh" or state == "stale" then
            return pub_key, entry, state, vary_spec
        end
        if entry.meta.sie and entry.meta.sie > 0 and now_ts <= entry.meta.created_at + entry.meta.ttl + entry.meta.sie then
            return pub_key, entry, "sie_only", vary_spec
        end
    end

    return pub_key, nil, "miss", vary_spec
end

local function matches_conditional_304(req, meta)
    local inm = req.headers["if-none-match"]
    if inm and meta.etag then
        local clean_inm = str.trim(inm):gsub("^W/", "")
        local clean_etag = str.trim(meta.etag):gsub("^W/", "")
        if clean_inm == "*" or clean_inm == clean_etag then
            return true
        end
    end
    local ims = req.headers["if-modified-since"]
    if ims and meta.last_modified and ngx.parse_http_time then
        local t_ims = ngx.parse_http_time(ims)
        local t_lm = ngx.parse_http_time(meta.last_modified)
        if t_ims and t_lm and t_lm <= t_ims then
            return true
        end
    end
    return false
end

local function effective_scheme(req)
    local s = req and req.scheme
    if s == "https" or s == "http" then return s end
    if ngx.var.scheme == "https" then return "https" end
    return "http"
end

local function apply_cap_scheme(req)
    local s = effective_scheme(req)
    ngx.var.nolsc_cap_scheme = s
    return s
end

local function capture_from_origin(req, cfg, bereq, cond_meta, orig_req_keys)
    clear_fcgi_vars()
    apply_bereq_to_ngx(bereq, orig_req_keys)

    if cond_meta then
        if cond_meta.etag then
            ngx.req.set_header("If-None-Match", cond_meta.etag)
        end
        if cond_meta.last_modified then
            ngx.req.set_header("If-Modified-Since", cond_meta.last_modified)
        end
    else
        ngx.req.clear_header("If-None-Match")
        ngx.req.clear_header("If-Modified-Since")
    end
    -- Force identity from origin AFTER applying bereq.http so canonical zstd/ESI always gets uncompressed bytes.
    ngx.req.set_header("Accept-Encoding", "identity")

    local cap_uri = (bereq and bereq.uri) or req.uri
    local cap_args = (bereq and bereq.args ~= nil) and bereq.args or (req.args or "")
    local cap_host = (bereq and bereq.host)
        or (bereq and bereq.http and bereq.http["Host"])
        or req.headers["host"]
        or req.host

    local cap_vars = {
        nolsc_cap_uri = cap_uri,
        nolsc_cap_args = cap_args,
        nolsc_cap_host = cap_host,
        nolsc_cap_scheme = apply_cap_scheme(req),
    }
    if bereq and type(bereq.fastcgi_params) == "table" then
        for k, v in pairs(bereq.fastcgi_params) do
            if type(k) == "string" and v ~= nil then
                cap_vars[fcgi_var_name(k)] = tostring(v)
            end
        end
    end

    dbg(cfg, "origin fetch uri=", cap_uri .. (cap_args ~= "" and ("?" .. cap_args) or ""),
        " host=", cap_host, " esi_sub=", tostring(req.is_esi_subrequest == true),
        " cond_etag=", cond_meta and cond_meta.etag or "-")
    local res = ngx.location.capture("/_nolsc_origin_capture", {
        method = ngx.HTTP_GET,
        args = cap_args ~= "" and cap_args or nil,
        vars = cap_vars,
        always_forward_body = false,
    })
    return res
end

local function spawn_swr_revalidation(cache_key, req, cfg, priv_session)
    local lock = resty_lock:new("nolsc_locks", { exptime = 30, timeout = 0 })
    if not lock then return end
    local elapsed = lock:lock("reval:" .. cache_key)
    if not elapsed then
        dbg(cfg, "swr revalidate skipped (already in flight) uri=", req_uri(req), " key=", cache_key)
        return
    end
    dbg(cfg, "swr revalidate scheduled uri=", req_uri(req), " key=", cache_key)

    local ok, err = ngx.timer.at(0, function(premature)
        if premature then
            dbg(cfg, "swr revalidate aborted (premature) uri=", req_uri(req), " key=", cache_key)
            lock:unlock()
            return
        end
        local reval_headers = {}
        for k, v in pairs(req.headers or {}) do
            local lk = str.lower(k)
            if lk ~= "host" and lk ~= "accept-encoding" and lk ~= "connection" and lk ~= "content-length" then
                reval_headers[k] = v
            end
        end
        reval_headers["Host"] = req.host
        reval_headers["X-NoLSC-Revalidate"] = cfg.internal_secret
        reval_headers["X-NoLSC-Orig-Scheme"] = req.scheme
        reval_headers["Accept-Encoding"] = "identity"
        if priv_session and priv_session.cookie_value then
            reval_headers["X-NoLSC-Priv"] = priv_session.cookie_value
        end

        local full_uri = req.uri .. (req.args ~= "" and ("?" .. req.args) or "")
        local url = "http://127.0.0.1:" .. tostring(cfg.loopback_port or 8080) .. full_uri
        local resp, rerr = http_client.request({
            url = url,
            method = "GET",
            headers = reval_headers,
            timeout_ms = 10000,
        })
        if not resp then
            ngx.log(ngx.WARN, "nolsc SWR background revalidate failed: ", tostring(rerr))
        else
            dbg(cfg, "swr revalidated uri=", req_uri(req), " key=", cache_key,
                " status=", resp.status, " bytes=", resp.body and #resp.body or 0)
        end
        lock:unlock()
    end)

    if not ok then
        ngx.log(ngx.ERR, "nolsc failed to schedule SWR timer: ", tostring(err))
        lock:unlock()
    end
end

local function make_lazy_resp(status_code, resp_http, cache_status, scope_label, body_loader)
    local body_loaded = false
    local body_mutated = false
    local body_val = nil
    local resp = setmetatable({
        status = status_code,
        http = resp_http,
        cache_status = cache_status,
        scope = scope_label,
    }, {
        __index = function(_, k)
            if k == "body" then
                if not body_loaded then
                    body_val = body_loader and body_loader() or ""
                    body_loaded = true
                end
                return body_val
            end
            return nil
        end,
        __newindex = function(t, k, v)
            if k == "body" then
                body_val = v
                body_loaded = true
                body_mutated = true
            else
                rawset(t, k, v)
            end
        end,
    })
    return resp, function()
        return body_mutated, body_val
    end
end

local function make_ncl_ctx(cfg, req, parts, cookies_map, storage, priv_session, hash_parts, custom_key_ref, purge_counter, synth_state)
    local base_url_key = parts and parts.url_key or req.uri
    local req_http = ncl_headers.new(req.raw_headers or req.headers)
    local ncl_req = {
        method = req.method,
        host = req.host,
        scheme = req.scheme,
        uri = req.uri,
        args = req.args,
        url_key = base_url_key,
        cookies = cookies_map,
        http = req_http,
        hard_bypass = false,
        is_websocket = false,
        is_sse = false,
        is_esi_subrequest = req.is_esi_subrequest == true,
        esi_cc = req.esi_cc,
        esi_tag = req.esi_tag,
        esi_ttl = req.esi_ttl,
        purge_authorized = is_authorized_purge(req, cfg),
    }

    local cache_cfg = cfg.cache or {}
    if not (cache_cfg.cacheable_methods and cache_cfg.cacheable_methods[string.upper(req.method or "GET")]) then
        if req.method ~= "PURGE" then
            ncl_req.hard_bypass = true
        end
    end
    local upg = req.headers["upgrade"]
    if upg and str.lower(upg) == "websocket" then
        ncl_req.is_websocket = true
        ncl_req.hard_bypass = true
    end
    local acc = req.headers["accept"]
    if acc and str.lower(acc):find("text/event-stream", 1, true) then
        ncl_req.is_sse = true
        ncl_req.hard_bypass = true
    end

    local bereq = {
        method = req.method,
        host = req.headers["host"] or req.host,
        uri = req.uri,
        args = req.args,
        http = ncl_headers.new(req.raw_headers or req.headers),
        fastcgi_params = {},
    }

    local ncl_nolsc = {
        hash_data = function(val)
            if val ~= nil and tostring(val) ~= "" then
                hash_parts[#hash_parts + 1] = tostring(val)
            end
        end,
        set_hash_key = function(val)
            if val ~= nil and tostring(val) ~= "" and custom_key_ref then
                custom_key_ref.value = tostring(val)
            end
        end,
        purge = function(cmd)
            if not cmd then return 0 end
            local pscope = (priv_session and priv_session.scope)
                or key_mod.resolve_private_session(cookies_map, cfg, req.esi_priv_cookie).scope
            local n = purger.execute_commands(storage, parts.vhost, { cmd }, pscope, ngx.time())
            purge_counter.count = purge_counter.count + n
            return n
        end,
        synth = function(st, reason, body)
            synth_state.status = st or 500
            synth_state.reason = reason
            synth_state.body = body
        end,
    }

    return {
        cfg = cfg,
        req = ncl_req,
        bereq = bereq,
        beresp = nil,
        resp = nil,
        nolsc = ncl_nolsc,
    }
end

local function build_beresp_from_origin(res, cfg, now_ts)
    local raw_hdrs = res.header or {}
    local parsed = http_proto.parse_response(raw_hdrs, now_ts)
    local cache_cfg = cfg.cache or {}

    local scope = parsed.scope
    local ttl = parsed.ttl
    local uncacheable = false

    local allowed_statuses = cache_cfg.cacheable_statuses or { [200] = true }
    if not allowed_statuses[res.status] then
        uncacheable = true
    end
    if parsed.headers["content-type"] and str.lower(parsed.headers["content-type"]):find("text/event-stream", 1, true) then
        uncacheable = true
    end

    if not scope then
        local dttl = cache_cfg.default_ttl or 0
        if dttl > 0 then
            scope = "public"
            ttl = dttl
        else
            uncacheable = true
        end
    elseif scope == "no-cache" then
        uncacheable = true
        ttl = 0
    elseif ttl == nil and (scope == "public" or scope == "private") then
        ttl = cache_cfg.default_public_ttl or 300
    end

    return {
        status = res.status,
        http = ncl_headers.new(raw_hdrs),
        scope = scope,
        ttl = ttl,
        swr = parsed.swr,
        sie = parsed.sie,
        esi = parsed.esi == true,
        no_vary = parsed.no_vary == true,
        shared = parsed.shared == true,
        allow_set_cookie = false,
        uncacheable = uncacheable,
        tags = parsed.tags or {},
        vary = parsed.vary or { headers = {}, cookies = {}, values = {}, no_vary = false },
        etag = parsed.etag,
        last_modified = parsed.last_modified,
        content_type = parsed.content_type,
        raw_content_encoding = parsed.headers["content-encoding"],
    }, parsed
end

local function store_beresp(storage, res, beresp, req, parts, cookies_map, priv_session, cfg, now_ts)
    local cache_cfg = cfg.cache or {}
    local eval = policy.evaluate_beresp(beresp, cfg)
    local esi_enabled = eval.esi
    local cacheable = eval.cacheable
    local reason = eval.reason
    local status_code = beresp.status or (res and res.status) or 200

    local plain_body = compression.decode_origin_body(res.body or "", beresp.raw_content_encoding, cfg)
    local swr = eval.swr
    local sie = eval.sie

    dbg(cfg, "origin response uri=", req_uri(req), " status=", status_code,
        " scope=", eval.scope or "-", " ttl=", eval.ttl or "-",
        " swr=", swr, " sie=", sie,
        " esi=", tostring(esi_enabled), " tags=", #(beresp.tags or {}),
        " cacheable=", tostring(cacheable), " reason=", reason or "-",
        " bytes=", #plain_body)

    local extra_set_cookie = nil
    local stored_key = nil
    local stored_entry = nil

    if cacheable then
        local scope_str = "public"
        if beresp.scope == "private" then
            if not priv_session then
                priv_session = key_mod.resolve_private_session(cookies_map, cfg, req.esi_priv_cookie)
            end
            scope_str = priv_session.scope
            if priv_session.issue_cookie_name and not req.is_esi_subrequest then
                extra_set_cookie = key_mod.format_priv_set_cookie(
                    priv_session.issue_cookie_name,
                    priv_session.issue_cookie_value,
                    cfg,
                    req.scheme == "https"
                )
            end
        end

        local vary_spec = beresp.vary or { headers = {}, cookies = {}, values = {} }
        local store_base_key = parts.base_key
        if beresp.no_vary then
            local base_parts = key_mod.build_request_parts(req, cfg)
            store_base_key = base_parts.base_key
            vary_spec.no_vary = true
            vary_spec.updated_at = now_ts
            storage:set_vary(store_base_key, vary_spec)
        elseif (#(vary_spec.headers or {}) > 0) or (#(vary_spec.cookies or {}) > 0) or (#(vary_spec.values or {}) > 0) then
            vary_spec.updated_at = now_ts
            storage:set_vary(store_base_key, vary_spec)
        else
            vary_spec = storage:get_vary(store_base_key)
        end

        local vtuple = key_mod.compute_vary_tuple(req, cookies_map, vary_spec, cfg)
        stored_key = key_mod.build_cache_key(store_base_key, scope_str, vtuple)

        local canonical_body, canonical_enc = compression.encode_canonical(plain_body, beresp.content_type, cfg)
        local seq = storage:next_seq() or 1
        local hdr_pairs = beresp.http and beresp.http.to_pairs({ skip_set_cookie = (scope_str == "public") }) or {}
        local meta = {
            status = status_code,
            headers = hdr_pairs,
            vhost = parts.vhost,
            scope = scope_str,
            url_key = parts.url_key,
            tags = eval.tags or {},
            created_at = now_ts,
            last_access = now_ts,
            seq = seq,
            ttl = eval.ttl,
            swr = swr,
            sie = sie,
            esi = esi_enabled,
            encoding = canonical_enc,
            etag = beresp.etag,
            last_modified = beresp.last_modified,
            content_type = beresp.content_type,
            body_location = "inline",
            body_size = #canonical_body,
            body_crc32 = 0,
            variants = {},
        }

        local ok, serr = storage:set(stored_key, meta, canonical_body)
        if not ok then
            ngx.log(ngx.ERR, "nolsc storage:set failed: ", tostring(serr))
        else
            dbg(cfg, "stored uri=", req_uri(req), " key=", stored_key,
                " scope=", (beresp.scope == "private") and "private" or "public",
                " ttl=", beresp.ttl, " swr=", swr, " sie=", sie,
                " esi=", tostring(esi_enabled), " enc=", canonical_enc,
                " bytes=", #canonical_body, " tags=", #(beresp.tags or {}))
        end
        stored_entry = { meta = meta, body = canonical_body }
    else
        dbg(cfg, "not stored uri=", req_uri(req), " reason=", reason or "-",
            " esi=", tostring(esi_enabled))
    end

    return {
        cacheable = cacheable,
        scope = beresp.scope,
        esi = esi_enabled,
        reason = reason,
    }, plain_body, stored_key, stored_entry, extra_set_cookie, priv_session
end

local function deliver_entry(storage, cache_key, entry, cache_status, req, cfg, ncl_ctx, extra_set_cookie, t_start, priv_session)
    local meta = entry.meta
    local scope_label = (meta.scope and meta.scope:sub(1, 8) == "private:") and "private" or "public"

    -- Edge 304 conditional hit (for non-ESI responses)
    if not meta.esi and not req.is_esi_subrequest and matches_conditional_304(req, meta) then
        dbg(cfg, "hit_304 uri=", req_uri(req), " key=", cache_key, " etag=", meta.etag or "-")
        local resp_http = build_resp_headers_from_pairs(meta.headers, cfg, extra_set_cookie)
        apply_status_headers_to_resp(resp_http, "hit_304", scope_label, cfg, meta)
        local resp = make_lazy_resp(304, resp_http, "hit_304", scope_label, function() return "" end)
        ncl_ctx.resp = resp
        local act = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
        if act == "restart" or act == "synth" then
            return act
        end
        ngx.status = resp.status or 304
        apply_resp_headers_to_ngx(resp.http, cfg)
        metrics.inc_request(meta.vhost, "hit_304", scope_label)
        metrics.observe_latency("edge", ngx.now() - t_start)
        ngx.eof()
        return "done"
    end

    local target_enc = "identity"
    if not req.is_esi_subrequest then
        target_enc = compression.client_target_encoding(req.headers["accept-encoding"], cfg)
    end

    if meta.esi and cfg.esi and cfg.esi.enabled ~= false then
        local plain = compression.decode_canonical(entry.body, meta.encoding, cfg)
        local eff_priv = priv_for_esi(req, cfg, nil, priv_session)
        local priv_val = eff_priv and eff_priv.cookie_value or nil
        if not req.is_esi_subrequest and req.method ~= "HEAD" then
            local resp_http = build_resp_headers_from_pairs(meta.headers, cfg, extra_set_cookie or priv_issue_cookie(req, cfg, eff_priv))
            resp_http["Content-Length"] = nil
            resp_http["Content-Encoding"] = nil
            apply_status_headers_to_resp(resp_http, cache_status, scope_label, cfg, meta)
            local resp = make_lazy_resp(meta.status or 200, resp_http, cache_status, scope_label, function() return "" end)
            ncl_ctx.resp = resp
            local act = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
            if act == "restart" or act == "synth" then
                return act
            end
            ngx.status = resp.status or (meta.status or 200)
            apply_resp_headers_to_ngx(resp.http, cfg)
            metrics.inc_request(meta.vhost, cache_status, scope_label)
            local n = esi_proc.process_stream(plain, req.esi_depth or 0, cfg, metrics, req.host, stream_emit, priv_val)
            dbg(cfg, "esi streamed (", cache_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                " in_bytes=", #plain, " out_bytes=", n, " enc=identity")
            metrics.observe_latency("edge", ngx.now() - t_start)
            ngx.eof()
            return "done"
        end
        if not extra_set_cookie then
            extra_set_cookie = priv_issue_cookie(req, cfg, eff_priv)
        end
        local assembled = esi_proc.process(plain, req.esi_depth or 0, cfg, metrics, req.host, priv_val)
        dbg(cfg, "esi assembled (", cache_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
            " in_bytes=", #plain, " out_bytes=", #assembled)
        local out_body, out_enc
        if req.method == "HEAD" then
            out_body, out_enc = "", "identity"
        elseif req.is_esi_subrequest then
            out_body, out_enc = assembled, "identity"
        else
            out_body, out_enc = compression.encode_for_client(assembled, target_enc, meta.content_type, cfg)
        end

        local resp_http = build_resp_headers_from_pairs(meta.headers, cfg, extra_set_cookie)
        if out_enc ~= "identity" then
            resp_http["Content-Encoding"] = out_enc
            ensure_vary_accept_encoding(resp_http)
        else
            resp_http["Content-Encoding"] = nil
        end
        apply_status_headers_to_resp(resp_http, cache_status, scope_label, cfg, meta)
        local resp, get_mut = make_lazy_resp(meta.status or 200, resp_http, cache_status, scope_label, function()
            return assembled
        end)
        ncl_ctx.resp = resp
        local act = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
        if act == "restart" or act == "synth" then
            return act
        end
        local mutated, mut_body = get_mut()
        if mutated then
            resp.http["Content-Encoding"] = nil
            out_body = mut_body
        end
        ngx.status = resp.status or (meta.status or 200)
        apply_resp_headers_to_ngx(resp.http, cfg)
        metrics.inc_request(meta.vhost, cache_status, scope_label)
        metrics.observe_latency("edge", ngx.now() - t_start)
        if req.method ~= "HEAD" then
            ngx.print(out_body)
        end
        ngx.eof()
        return "done"
    end

    -- Non-ESI: preserve zero-CPU pre-compressed edge variant fast path
    local out_body = nil
    local out_enc = "identity"
    if req.method == "HEAD" then
        out_body = ""
        out_enc = "identity"
    elseif target_enc == (meta.encoding or "identity") then
        out_body = entry.body
        out_enc = target_enc
    else
        local cached_var = (target_enc ~= "identity") and storage:get_variant(cache_key, target_enc) or nil
        if cached_var then
            out_body = cached_var
            out_enc = target_enc
        else
            local plain = compression.decode_canonical(entry.body, meta.encoding, cfg)
            if target_enc == "identity" then
                out_body = plain
                out_enc = "identity"
            else
                out_body, out_enc = compression.encode_for_client(plain, target_enc, meta.content_type, cfg)
                if out_enc == target_enc and cache_status == "hit" then
                    storage:set_variant(cache_key, target_enc, out_body)
                    dbg(cfg, "variant cached uri=", req_uri(req), " key=", cache_key, " enc=", target_enc, " bytes=", #out_body)
                end
            end
        end
    end

    local resp_http = build_resp_headers_from_pairs(meta.headers, cfg, extra_set_cookie)
    if out_enc ~= "identity" then
        resp_http["Content-Encoding"] = out_enc
        ensure_vary_accept_encoding(resp_http)
    else
        resp_http["Content-Encoding"] = nil
    end
    apply_status_headers_to_resp(resp_http, cache_status, scope_label, cfg, meta)

    -- Lazy body loader: NEVER decodes canonical/variant bytes unless ncl_deliver reads/mutates ctx.resp.body!
    local resp, get_mut = make_lazy_resp(meta.status or 200, resp_http, cache_status, scope_label, function()
        return compression.decode_canonical(entry.body, meta.encoding, cfg)
    end)
    ncl_ctx.resp = resp
    local act = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
    if act == "restart" or act == "synth" then
        return act
    end
    local mutated, mut_body = get_mut()
    if mutated then
        resp.http["Content-Encoding"] = nil
        out_body = mut_body
        out_enc = "identity"
    end

    ngx.status = resp.status or (meta.status or 200)
    apply_resp_headers_to_ngx(resp.http, cfg)
    metrics.inc_request(meta.vhost, cache_status, scope_label)
    metrics.observe_latency("edge", ngx.now() - t_start)
    dbg(cfg, "serve ", cache_status, " uri=", req_uri(req),
        " key=", cache_key, " scope=", scope_label, " esi=false",
        " enc=", out_enc, " bytes=", out_body and #out_body or 0)

    if req.method ~= "HEAD" then
        ngx.print(out_body)
    end
    ngx.eof()
    return "done"
end

function M.handle(ctx, is_esi_subrequest)
    local t_start = ngx.now()
    local req = build_req_context(is_esi_subrequest)
    local orig_req_keys = ncl_headers.new(req.raw_headers or req.headers).keys()
    local cfg = config_mod.for_vhost(req.host)
    local cache_cfg = cfg.cache or {}
    local storage = ctx.storage
    local cookies_map = str.parse_cookies(req.headers["cookie"])
    local parts = key_mod.build_request_parts(req, cfg)
    local max_restarts = cache_cfg.ncl_max_restarts or 4
    local max_retries = cache_cfg.ncl_max_retries or 2

    -- Internal SWR Background Revalidate (honor ncl_init_bereq, ncl_backend_fetch, ncl_backend_error, ncl_backend_response)
    local reval_tok = req.headers["x-nolsc-revalidate"]
    if reval_tok and str.const_time_eq(reval_tok, cfg.internal_secret) then
        local orig_scheme = req.headers["x-nolsc-orig-scheme"]
        if orig_scheme == "http" or orig_scheme == "https" then
            req.scheme = orig_scheme
        end
        local priv_session = nil
        local priv_override = req.headers["x-nolsc-priv"]
        if cookies_map[cache_cfg.private_session_cookie or "nolsc_priv"] or priv_override
            or #str.glob_match_cookie_keys(cookies_map, cache_cfg.cms_session_cookies or {}) > 0
        then
            priv_session = key_mod.resolve_private_session(cookies_map, cfg, priv_override)
        end
        local hash_parts = {}
        local custom_key_ref = { value = nil }
        local purge_counter = { count = 0 }
        local synth_state = {}
        local reval_ctx = make_ncl_ctx(cfg, req, parts, cookies_map, storage, priv_session, hash_parts, custom_key_ref, purge_counter, synth_state)
        ncl_loader.run_hook("ncl_hash", cfg, reval_ctx)
        parts = key_mod.build_request_parts(req, cfg, hash_parts, custom_key_ref.value)
        ncl_loader.run_init_bereq(cfg, reval_ctx)
        dbg(cfg, "background revalidate start uri=", req_uri(req))

        local retries = 0
        while retries <= max_retries do
            local bf_act = ncl_loader.run_hook("ncl_backend_fetch", cfg, reval_ctx) or "fetch"
            if bf_act == "abandon" then
                dbg(cfg, "background revalidate abandoned uri=", req_uri(req))
                ngx.status = 502
                return ngx.exit(502)
            end
            local res = capture_from_origin(req, cfg, reval_ctx.bereq, nil, orig_req_keys)
            if not res or res.status >= 500 then
                local err_status = res and res.status or 502
                reval_ctx.error_status = err_status
                reval_ctx.beresp = {
                    status = err_status,
                    http = ncl_headers.new(res and res.header or {}),
                    body = res and res.body or "Bad Gateway",
                    has_stale = false,
                    serve_stale = false,
                }
                local be_act = ncl_loader.run_hook("ncl_backend_error", cfg, reval_ctx) or "deliver"
                if be_act == "retry" and retries < max_retries then
                    retries = retries + 1
                else
                    dbg(cfg, "background revalidate FAILED uri=", req_uri(req), " status=", err_status, " act=", be_act)
                    ngx.status = err_status
                    return ngx.exit(err_status)
                end
            else
                local beresp = build_beresp_from_origin(res, cfg, ngx.time())
                reval_ctx.beresp = beresp
                local br_act = ncl_loader.run_hook("ncl_backend_response", cfg, reval_ctx) or "deliver"
                if br_act == "retry" and retries < max_retries then
                    retries = retries + 1
                elseif br_act == "abandon" then
                    dbg(cfg, "background revalidate abandoned after response uri=", req_uri(req))
                    ngx.status = 502
                    return ngx.exit(502)
                elseif br_act == "pass" then
                    dbg(cfg, "background revalidate pass (not stored) uri=", req_uri(req))
                    ngx.status = 204
                    return ngx.exit(204)
                else
                    store_beresp(storage, res, beresp, req, parts, cookies_map, priv_session, cfg, ngx.time())
                    dbg(cfg, "background revalidate done uri=", req_uri(req), " status=", beresp.status or res.status)
                    ngx.status = 204
                    return ngx.exit(204)
                end
            end
        end
        ngx.status = 502
        return ngx.exit(502)
    end

    local restarts = 0

    while restarts <= max_restarts do
        local hash_parts = {}
        local custom_key_ref = { value = nil }
        local purge_counter = { count = 0 }
        local synth_state = { status = 500, reason = "Internal Error", body = nil }
        local priv_session = nil
        local has_priv_cookie = cookies_map[cache_cfg.private_session_cookie or "nolsc_priv"] ~= nil
        local has_cms_cookie = #str.glob_match_cookie_keys(cookies_map, cache_cfg.cms_session_cookies or {}) > 0
        if has_priv_cookie or has_cms_cookie or req.esi_priv_cookie then
            priv_session = key_mod.resolve_private_session(cookies_map, cfg, req.esi_priv_cookie)
        end

        local ncl_ctx = make_ncl_ctx(cfg, req, parts, cookies_map, storage, priv_session, hash_parts, custom_key_ref, purge_counter, synth_state)
        local skip_lookup = false
        local no_store_pass = false
        local hit_vetoed = false
        local ckey, entry, state_val
        local vcl_state = "recv"
        local do_restart = false

        while vcl_state do
            if vcl_state == "recv" then
                local act = ncl_loader.run_hook("ncl_recv", cfg, ncl_ctx) or "hash"
                -- Propagate any req.{uri,args,host,http} mutations from ncl_recv
                req.uri = ncl_ctx.req.uri or req.uri
                req.args = ncl_ctx.req.args or ""
                if ncl_ctx.req.host and ncl_ctx.req.host ~= "" then
                    req.host = str.lower(ncl_ctx.req.host)
                end
                if ncl_ctx.req.http and type(ncl_ctx.req.http.to_map) == "function" then
                    req.headers = str.normalize_headers_map(ncl_ctx.req.http.to_map())
                    cookies_map = str.parse_cookies(req.headers["cookie"])
                    ncl_ctx.req.cookies = cookies_map
                end
                parts = key_mod.build_request_parts(req, cfg)
                ncl_ctx.req.url_key = parts.url_key
                ncl_ctx.bereq.method = req.method
                ncl_ctx.bereq.uri = req.uri
                ncl_ctx.bereq.args = req.args
                ncl_ctx.bereq.host = req.headers["host"] or req.host
                ncl_ctx.bereq.http = ncl_headers.new(ncl_ctx.req.http.to_map())
                -- Run parent-first pre-upstream defaults before downstream hooks
                ncl_loader.run_init_bereq(cfg, ncl_ctx)

                if act == "restart" then
                    do_restart = true
                    break
                elseif act == "pipe" then
                    vcl_state = "pipe"
                elseif act == "purge" then
                    vcl_state = "purge"
                elseif act == "pass" then
                    vcl_state = "pass"
                elseif act == "synth" then
                    vcl_state = "synth"
                else
                    vcl_state = "hash"
                end

            elseif vcl_state == "pipe" then
                local act = ncl_loader.run_hook("ncl_pipe", cfg, ncl_ctx) or "pipe"
                if act == "synth" then
                    vcl_state = "synth"
                else
                    dbg(cfg, "pipe method=", req.method, " uri=", req_uri(req),
                        " esi_sub=", tostring(is_esi_subrequest == true), " -> upstream_pass/raw capture")
                    status_hdr.apply("bypass", "public", cfg, nil)
                    metrics.inc_request(parts.vhost, "bypass", "public")
                    if is_esi_subrequest then
                        local res = capture_from_origin(req, cfg, ncl_ctx.bereq, nil, orig_req_keys)
                        ngx.status = res and res.status or 502
                        ngx.print(res and res.body or "")
                        return
                    end
                    clear_fcgi_vars()
                    apply_bereq_to_ngx(ncl_ctx.bereq, orig_req_keys)
                    apply_cap_scheme(req)
                    return ngx.exec("@nolsc_upstream_pass")
                end

            elseif vcl_state == "purge" then
                local act = ncl_loader.run_hook("ncl_purge", cfg, ncl_ctx) or "synth"
                if act == "restart" then
                    do_restart = true
                    break
                end
                if req.method == "PURGE" and not synth_state.body then
                    if synth_state.status == 403 then
                        synth_state.body = cjson.encode({ ok = false, error = "forbidden" }) .. "\n"
                        synth_state.content_type = "application/json"
                    elseif synth_state.status == 200 then
                        synth_state.body = cjson.encode({ ok = true, purged = purge_counter.count, url = parts.url_key }) .. "\n"
                        synth_state.content_type = "application/json"
                    end
                end
                dbg(cfg, "purge uri=", req_uri(req), " status=", synth_state.status, " purged=", purge_counter.count)
                vcl_state = "synth"

            elseif vcl_state == "pass" then
                skip_lookup = true
                local act = ncl_loader.run_hook("ncl_pass", cfg, ncl_ctx) or "fetch"
                if act == "restart" then
                    do_restart = true
                    break
                elseif act == "synth" then
                    vcl_state = "synth"
                else
                    vcl_state = "fetch"
                end

            elseif vcl_state == "hash" then
                hash_parts = {}
                custom_key_ref.value = nil
                ncl_ctx.nolsc.hash_data = function(val)
                    if val ~= nil and tostring(val) ~= "" then
                        hash_parts[#hash_parts + 1] = tostring(val)
                    end
                end
                ncl_ctx.nolsc.set_hash_key = function(val)
                    if val ~= nil and tostring(val) ~= "" then
                        custom_key_ref.value = tostring(val)
                    end
                end
                ncl_loader.run_hook("ncl_hash", cfg, ncl_ctx)
                local base_parts = key_mod.build_request_parts(req, cfg)
                local base_vary = storage:get_vary(base_parts.base_key)
                if base_vary and base_vary.no_vary then
                    parts = base_parts
                else
                    parts = key_mod.build_request_parts(req, cfg, hash_parts, custom_key_ref.value)
                end
                local now_ts = ngx.time()
                ckey, entry, state_val = lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now_ts)
                dbg(cfg, "lookup uri=", req_uri(req), " state=", state_val, " key=", ckey,
                    " client=", req.remote_addr or "-",
                    " private=", tostring(priv_session ~= nil), " esi_sub=", tostring(is_esi_subrequest == true))
                if entry and (state_val == "fresh" or state_val == "stale") then
                    vcl_state = "hit"
                else
                    vcl_state = "miss"
                end

            elseif vcl_state == "hit" then
                local act = ncl_loader.run_hook("ncl_hit", cfg, ncl_ctx) or "deliver"
                if act == "restart" then
                    do_restart = true
                    break
                elseif act == "synth" then
                    vcl_state = "synth"
                elseif act == "miss" then
                    hit_vetoed = true
                    vcl_state = "miss"
                elseif act == "pass" then
                    no_store_pass = true
                    vcl_state = "pass"
                else
                    local cstatus = state_val == "stale" and "stale" or "hit"
                    if state_val == "stale" then
                        dbg(cfg, "stale serve uri=", req_uri(req), " key=", ckey, " esi_sub=", tostring(is_esi_subrequest == true))
                        spawn_swr_revalidation(ckey, req, cfg, priv_session)
                    end
                    local dact = deliver_entry(storage, ckey, entry, cstatus, req, cfg, ncl_ctx, nil, t_start, priv_session)
                    if dact == "restart" then
                        do_restart = true
                        break
                    elseif dact == "synth" then
                        vcl_state = "synth"
                    else
                        return
                    end
                end

            elseif vcl_state == "miss" then
                local act = ncl_loader.run_hook("ncl_miss", cfg, ncl_ctx) or "fetch"
                if act == "restart" then
                    do_restart = true
                    break
                elseif act == "synth" then
                    vcl_state = "synth"
                elseif act == "pass" then
                    no_store_pass = true
                    vcl_state = "pass"
                else
                    vcl_state = "fetch"
                end

            elseif vcl_state == "fetch" then
                local lock = resty_lock:new("nolsc_locks", {
                    exptime = cache_cfg.lock_exptime or 30,
                    timeout = cache_cfg.lock_timeout or 10,
                })
                local locked = false
                if lock and not skip_lookup and ckey then
                    local elapsed, lerr = lock:lock("miss:" .. ckey)
                    if elapsed then
                        locked = true
                        dbg(cfg, "miss lock acquired uri=", req_uri(req), " key=", ckey)
                        local now2 = ngx.time()
                        local ckey2, entry2, state2 = lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now2)
                        if not hit_vetoed and entry2 and (state2 == "fresh" or state2 == "stale") then
                            dbg(cfg, "miss lock double-check hit uri=", req_uri(req), " state=", state2, " key=", ckey2)
                            lock:unlock()
                            locked = false
                            ckey, entry, state_val = ckey2, entry2, state2
                            vcl_state = "hit"
                        end
                    else
                        ngx.log(ngx.WARN, "nolsc miss lock timeout: ", tostring(lerr))
                    end
                end

                if vcl_state == "fetch" then
                    local retries = 0
                    local fetch_done = false
                    local next_state = nil

                    local ok_exec, exec_err = pcall(function()
                        while retries <= max_retries and not fetch_done do
                            local bf_act = ncl_loader.run_hook("ncl_backend_fetch", cfg, ncl_ctx) or "fetch"
                            if bf_act == "abandon" then
                                if locked and lock then lock:unlock(); locked = false end
                                synth_state.status = 503
                                synth_state.reason = "Backend fetch abandoned"
                                next_state = "synth"
                                fetch_done = true
                                break
                            end

                            local res = capture_from_origin(req, cfg, ncl_ctx.bereq, nil, orig_req_keys)
                            if not res or res.status >= 500 then
                                local err_status = res and res.status or 502
                                local has_stale = (entry ~= nil and (state_val == "sie_only" or state_val == "stale"))
                                dbg(cfg, "origin fetch failed uri=", req_uri(req), " status=", err_status,
                                    " sie_fallback=", tostring(has_stale))
                                ncl_ctx.error_status = err_status
                                ncl_ctx.beresp = {
                                    status = err_status,
                                    http = ncl_headers.new(res and res.header or {}),
                                    body = res and res.body or "Bad Gateway",
                                    has_stale = has_stale,
                                    serve_stale = has_stale,
                                }
                                local be_act = ncl_loader.run_hook("ncl_backend_error", cfg, ncl_ctx) or "deliver"
                                if be_act == "retry" and retries < max_retries then
                                    retries = retries + 1
                                elseif be_act == "abandon" then
                                    if locked and lock then lock:unlock(); locked = false end
                                    synth_state.status = 503
                                    synth_state.reason = "Backend fetch failed"
                                    next_state = "synth"
                                    fetch_done = true
                                elseif be_act == "synth" then
                                    if locked and lock then lock:unlock(); locked = false end
                                    next_state = "synth"
                                    fetch_done = true
                                else
                                    if locked and lock then lock:unlock(); locked = false end
                                    if ncl_ctx.beresp.serve_stale and has_stale then
                                        local dact = deliver_entry(storage, ckey, entry, "stale", req, cfg, ncl_ctx, nil, t_start, priv_session)
                                        if dact == "restart" then
                                            do_restart = true
                                        elseif dact == "synth" then
                                            next_state = "synth"
                                        end
                                        fetch_done = true
                                    else
                                        local fail_status = skip_lookup and "bypass" or "miss"
                                        local resp_http = ncl_ctx.beresp.http or ncl_headers.new()
                                        apply_status_headers_to_resp(resp_http, fail_status, "public", cfg, nil)
                                        local fail_body = ncl_ctx.beresp.body or "Bad Gateway"
                                        local final_err_status = ncl_ctx.beresp.status or err_status
                                        local resp, get_mut = make_lazy_resp(final_err_status, resp_http, fail_status, "public", function()
                                            return fail_body
                                        end)
                                        ncl_ctx.resp = resp
                                        local dact = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
                                        if dact == "restart" then
                                            do_restart = true
                                        elseif dact == "synth" then
                                            next_state = "synth"
                                        else
                                            local mutated, mut_body = get_mut()
                                            if mutated then fail_body = mut_body end
                                            ngx.status = resp.status or final_err_status
                                            apply_resp_headers_to_ngx(resp.http, cfg)
                                            metrics.inc_request(parts.vhost, fail_status, "public")
                                            ngx.print(fail_body)
                                        end
                                        fetch_done = true
                                    end
                                end
                            else
                                local beresp = build_beresp_from_origin(res, cfg, ngx.time())
                                ncl_ctx.beresp = beresp
                                local br_act = ncl_loader.run_hook("ncl_backend_response", cfg, ncl_ctx) or "deliver"
                                if br_act == "retry" and retries < max_retries then
                                    retries = retries + 1
                                elseif br_act == "abandon" then
                                    if locked and lock then lock:unlock(); locked = false end
                                    synth_state.status = 503
                                    synth_state.reason = "Backend response abandoned"
                                    next_state = "synth"
                                    fetch_done = true
                                else
                                    if br_act == "pass" or no_store_pass then
                                        beresp.uncacheable = true
                                    end
                                    priv_session = priv_for_esi(req, cfg, cookies_map, priv_session)
                                    local eval, plain_body, _skey, _sentry, extra_sc
                                    eval, plain_body, _skey, _sentry, extra_sc, priv_session =
                                        store_beresp(storage, res, beresp, req, parts, cookies_map, priv_session, cfg, ngx.time())

                                    if locked and lock then
                                        lock:unlock()
                                        locked = false
                                    end

                                    local scope_label = (eval.scope == "private") and "private" or "public"
                                    local out_status = eval.cacheable and "miss" or "bypass"

                                    -- Stream outermost ESI responses segment-by-segment (identity)
                                    if eval.esi and cfg.esi and cfg.esi.enabled ~= false
                                        and not req.is_esi_subrequest and req.method ~= "HEAD"
                                    then
                                        local hdr_pairs = beresp.http and beresp.http.to_pairs() or {}
                                        local resp_http = build_resp_headers_from_pairs(hdr_pairs, cfg,
                                            extra_sc or priv_issue_cookie(req, cfg, priv_session))
                                        resp_http["Content-Length"] = nil
                                        resp_http["Content-Encoding"] = nil
                                        apply_status_headers_to_resp(resp_http, out_status, scope_label, cfg, nil)
                                        local resp = make_lazy_resp(beresp.status or res.status, resp_http, out_status, scope_label, function() return "" end)
                                        ncl_ctx.resp = resp
                                        local dact = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
                                        if dact == "restart" then
                                            do_restart = true
                                        elseif dact == "synth" then
                                            next_state = "synth"
                                        else
                                            ngx.status = resp.status or beresp.status or res.status
                                            apply_resp_headers_to_ngx(resp.http, cfg)
                                            metrics.inc_request(parts.vhost, out_status, scope_label)
                                            local n = esi_proc.process_stream(plain_body, req.esi_depth or 0, cfg, metrics, req.host, stream_emit,
                                                priv_session and priv_session.cookie_value)
                                            dbg(cfg, "esi streamed (", out_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                                                " in_bytes=", #plain_body, " out_bytes=", n, " enc=identity",
                                                " soft_bypass=", tostring(skip_lookup == true))
                                            metrics.observe_latency("origin", ngx.now() - t_start)
                                        end
                                        fetch_done = true
                                    else
                                        local assembled_body = plain_body
                                        if eval.esi and cfg.esi and cfg.esi.enabled ~= false then
                                            assembled_body = esi_proc.process(plain_body, req.esi_depth or 0, cfg, metrics, req.host,
                                                priv_session and priv_session.cookie_value)
                                            if not extra_sc then
                                                extra_sc = priv_issue_cookie(req, cfg, priv_session)
                                            end
                                            dbg(cfg, "esi assembled (", out_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                                                " in_bytes=", #plain_body, " out_bytes=", #assembled_body)
                                        end

                                        local final_body = assembled_body
                                        local out_enc = "identity"
                                        if req.method == "HEAD" then
                                            final_body = ""
                                        elseif not req.is_esi_subrequest then
                                            local target_enc = compression.client_target_encoding(req.headers["accept-encoding"], cfg)
                                            final_body, out_enc = compression.encode_for_client(assembled_body, target_enc, beresp.content_type, cfg)
                                        end

                                        local hdr_pairs = beresp.http and beresp.http.to_pairs() or {}
                                        local resp_http = build_resp_headers_from_pairs(hdr_pairs, cfg, extra_sc)
                                        if out_enc ~= "identity" then
                                            resp_http["Content-Encoding"] = out_enc
                                            ensure_vary_accept_encoding(resp_http)
                                        else
                                            resp_http["Content-Encoding"] = nil
                                        end
                                        apply_status_headers_to_resp(resp_http, out_status, scope_label, cfg, nil)

                                        local resp, get_mut = make_lazy_resp(beresp.status or res.status, resp_http, out_status, scope_label, function()
                                            return assembled_body
                                        end)
                                        ncl_ctx.resp = resp
                                        local dact = ncl_loader.run_hook("ncl_deliver", cfg, ncl_ctx)
                                        if dact == "restart" then
                                            do_restart = true
                                        elseif dact == "synth" then
                                            next_state = "synth"
                                        else
                                            local mutated, mut_body = get_mut()
                                            if mutated then
                                                resp.http["Content-Encoding"] = nil
                                                final_body = mut_body
                                                out_enc = "identity"
                                            end
                                            ngx.status = resp.status or beresp.status or res.status
                                            apply_resp_headers_to_ngx(resp.http, cfg)
                                            metrics.inc_request(parts.vhost, out_status, scope_label)
                                            metrics.observe_latency("origin", ngx.now() - t_start)
                                            dbg(cfg, "serve-from-origin ", out_status, " uri=", req_uri(req),
                                                " scope=", scope_label, " cacheable=", tostring(eval.cacheable == true),
                                                " esi=", tostring(eval.esi == true), " enc=", out_enc,
                                                " bytes=", #final_body, " soft_bypass=", tostring(skip_lookup == true))
                                            if req.method ~= "HEAD" then
                                                ngx.print(final_body)
                                            end
                                        end
                                        fetch_done = true
                                    end
                                end
                            end
                        end
                    end)

                    if locked and lock then
                        lock:unlock()
                    end

                    if not ok_exec then
                        ngx.log(ngx.ERR, "nolsc engine error: ", tostring(exec_err))
                        return ngx.exit(500)
                    end

                    if do_restart then
                        break
                    elseif next_state then
                        vcl_state = next_state
                    else
                        return
                    end
                end

            elseif vcl_state == "synth" then
                local synth_http = ncl_headers.new({
                    ["Content-Type"] = synth_state.content_type or "text/plain",
                })
                apply_status_headers_to_resp(synth_http, "synth", "public", cfg, nil)
                local synth_body = synth_state.body or (synth_state.reason and (synth_state.reason .. "\n") or "")
                local resp, get_mut = make_lazy_resp(synth_state.status or 500, synth_http, "synth", "public", function()
                    return synth_body
                end)
                ncl_ctx.resp = resp
                local act = ncl_loader.run_hook("ncl_synth", cfg, ncl_ctx) or "deliver"
                if act == "restart" then
                    do_restart = true
                    break
                end
                local mutated, mut_body = get_mut()
                if mutated then synth_body = mut_body end
                ngx.status = resp.status or (synth_state.status or 500)
                apply_resp_headers_to_ngx(resp.http, cfg)
                metrics.inc_request(parts.vhost, "synth", "public")
                metrics.observe_latency("edge", ngx.now() - t_start)
                if req.method ~= "HEAD" then
                    ngx.print(synth_body)
                end
                return
            end
        end

        if do_restart then
            restarts = restarts + 1
            if restarts > max_restarts then
                ngx.log(ngx.WARN, "nolsc NCL max restarts exceeded (", max_restarts, ") uri=", req_uri(req))
                ngx.status = 503
                ngx.header["Content-Type"] = "text/plain"
                ngx.print("Too many restarts\n")
                return
            end
        else
            return
        end
    end
end

function M.handle_bypass_headers(ctx)
    local host = str.lower(ngx.var.host or ngx.var.http_host or "localhost")
    local uri = ngx.var.uri or "/"
    local args = ngx.var.args or ""
    local cfg = config_mod.for_vhost(host)
    local raw_resp = ngx.resp.get_headers()
    local resp_http = ncl_headers.new(raw_resp)
    apply_status_headers_to_resp(resp_http, "bypass", "public", cfg, nil)
    local before_keys = resp_http.keys()
    local raw_req = ngx.req.get_headers()
    local cookies_map = str.parse_cookies(ngx.var.http_cookie)
    local pscope = key_mod.resolve_private_session(cookies_map, cfg).scope

    local ncl_ctx = {
        cfg = cfg,
        req = {
            method = ngx.req.get_method(),
            host = host,
            scheme = ngx.var.scheme or "http",
            uri = uri,
            args = args,
            url_key = uri .. (args ~= "" and ("?" .. args) or ""),
            remote_addr = ngx.var.remote_addr,
            cookies = cookies_map,
            http = ncl_headers.new(raw_req),
        },
        resp = {
            http = resp_http,
            cache_status = "bypass",
            scope = "public",
        },
        nolsc = {
            purge = function(cmd)
                if not cmd or not ctx.storage then return 0 end
                local n = purger.execute_commands(ctx.storage, host, { cmd }, pscope, ngx.time())
                dbg(cfg, "purge executed (pipe response header) uri=",
                    uri .. (args ~= "" and ("?" .. args) or ""),
                    " purged=", tostring(n))
                return n
            end,
        },
    }

    ncl_loader.run_hook("ncl_pipe_response", cfg, ncl_ctx)

    -- Sync deleted headers back to ngx.header
    for _, k in ipairs(before_keys) do
        if resp_http[k] == nil then
            ngx.header[k] = nil
        end
    end
    -- Sync added/modified headers back to ngx.header
    for _, k in ipairs(resp_http.keys()) do
        local nv = resp_http[k]
        local ov = raw_resp[k] or raw_resp[string.lower(k)]
        if nv ~= ov then
            ngx.header[k] = nv
        end
    end
end

return M
