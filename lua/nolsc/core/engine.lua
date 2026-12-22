-- SPDX-License-Identifier: GPL-3.0-or-later
local resty_lock = require("resty.lock")
local cjson = require("cjson.safe")
local config_mod = require("nolsc.config")
local str = require("nolsc.util.str")
local http_client = require("nolsc.util.http_client")
local parser = require("nolsc.protocol.parser")
local status_hdr = require("nolsc.protocol.status")
local key_mod = require("nolsc.core.key")
local policy = require("nolsc.core.policy")
local compression = require("nolsc.core.compression")
local purger = require("nolsc.core.purger")
local esi_proc = require("nolsc.esi.processor")
local metrics = require("nolsc.observability.metrics")

local M = {}

-- Cache-action debug logging (cache.debug_logs): hit/miss/stale serving,
-- lookup outcomes, store decisions, purges, bypass decisions, stampede
-- lock, SWR scheduling + background revalidation, ESI assembly. INFO
-- level so it shows under the shipped `error_log ... info`; never log
-- header/cookie values or secrets here.
local function dbg(cfg, ...)
    if cfg and cfg.cache and cfg.cache.debug_logs then
        ngx.log(ngx.INFO, "nolsc [cache] ", ...)
    end
end

-- uri plus raw query args, for debug-log lines keyed by uri=
local function req_uri(req)
    return (req.uri or "-") .. ((req.args and req.args ~= "") and ("?" .. req.args) or "")
end

-- Emit one streamed ESI chunk to the client immediately (chunked).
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

    -- Effective client IP / forwarded host behind a reverse proxy.
    -- Forwarded data is trusted when the immediate peer is trusted:
    -- peer matches cache.trusted_proxies when that list is non-empty,
    -- otherwise cache.trust_forwarded_headers (default true) decides.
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

    if is_esi then
        local t_uri = ngx.var.nolsc_esi_target_uri
        if t_uri and t_uri ~= "" then
            uri = t_uri
        end
        local t_args = ngx.var.nolsc_esi_target_args
        if t_args ~= nil then
            args = t_args
        end
        local h_override = ngx.var.nolsc_esi_host
        if h_override and h_override ~= "" then
            host = h_override
        end
        esi_depth = tonumber(ngx.var.nolsc_esi_depth) or 1
    end
    local esi_priv_cookie = nil
    if is_esi then
        local pv = ngx.var.nolsc_esi_priv
        if pv and pv ~= "" then esi_priv_cookie = pv end
    end

    -- Strip port from host if needed or keep full host? Keep lowercase host without default port.
    host = str.lower(host)

    -- Effective scheme: behind a TLS-terminating proxy $scheme is the
    -- inner http hop; trust X-Forwarded-* (unless explicitly disabled
    -- via cache.trust_forwarded_headers=false for directly exposed vhosts,
    -- or a non-empty trusted_proxies list excludes the peer).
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
    }
end

-- Private session for an ESI assembly: reuse the handler's session when
-- present, else resolve from cookies + any parent-injected priv value
-- (cookie-less clients get the outer handler's injected session, so
-- fragments store/lookup under one stable scope).
local function priv_for_esi(req, cfg, cookies_map, priv_session)
    if priv_session then return priv_session end
    return key_mod.resolve_private_session(
        cookies_map or str.parse_cookies(req.headers["cookie"]), cfg, req.esi_priv_cookie)
end

-- Set-Cookie value issuing a freshly minted priv session on an outer
-- (non-subrequest) response, or nil when not applicable/already issued.
local function priv_issue_cookie(req, cfg, priv_session)
    if priv_session and priv_session.issue_cookie_name and not req.is_esi_subrequest then
        return key_mod.format_priv_set_cookie(
            priv_session.issue_cookie_name, priv_session.issue_cookie_value, cfg, req.scheme == "https")
    end
    return nil
end

local function get_storage(ctx)
    return ctx.storage
end

local function lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now_ts)
    local vary_spec = storage:get_vary(parts.base_key)

    -- 1) Check private cache if user has a private session or CMS session cookie
    if priv_session then
        local vtuple = key_mod.compute_vary_tuple(req, cookies_map, vary_spec, cfg)
        local pkey = key_mod.build_cache_key(parts.base_key, priv_session.scope, vtuple)
        local entry = storage:get(pkey, now_ts)
        if entry then
            local state = storage:check_validity(entry.meta, now_ts)
            if state == "fresh" or state == "stale" then
                return pkey, entry, state, vary_spec
            end
            -- Keep candidate for SIE fallback if within sie window
            if entry.meta.sie and entry.meta.sie > 0 and now_ts <= entry.meta.created_at + entry.meta.ttl + entry.meta.sie then
                return pkey, entry, "sie_only", vary_spec
            end
        end
    end

    -- 2) Check public cache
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

local function copy_response_headers(meta_headers, cfg, extra_set_cookie)
    for _, pair in ipairs(meta_headers or {}) do
        local k, v = pair[1], pair[2]
        local lk = str.lower(k)
        if not STRIP_HOP_BY_HOP[lk] and not status_hdr.should_strip_header(lk, cfg) then
            if lk == "set-cookie" then
                local existing = ngx.header["Set-Cookie"]
                if type(existing) == "table" then
                    existing[#existing + 1] = v
                    ngx.header["Set-Cookie"] = existing
                elseif existing then
                    ngx.header["Set-Cookie"] = { existing, v }
                else
                    ngx.header["Set-Cookie"] = v
                end
            else
                ngx.header[k] = v
            end
        end
    end
    if extra_set_cookie then
        local existing = ngx.header["Set-Cookie"]
        if type(existing) == "table" then
            existing[#existing + 1] = extra_set_cookie
            ngx.header["Set-Cookie"] = existing
        elseif existing then
            ngx.header["Set-Cookie"] = { existing, extra_set_cookie }
        else
            ngx.header["Set-Cookie"] = extra_set_cookie
        end
    end
end

local function render_and_send_entry(storage, cache_key, entry, cache_status, req, cfg, extra_set_cookie, t_start, priv_session)
    local meta = entry.meta
    local scope_label = (meta.scope and meta.scope:sub(1, 8) == "private:") and "private" or "public"

    -- Edge 304 conditional hit (for non-ESI responses)
    if not meta.esi and not req.is_esi_subrequest and matches_conditional_304(req, meta) then
        dbg(cfg, "hit_304 uri=", req_uri(req), " key=", cache_key, " etag=", meta.etag or "-")
        ngx.status = 304
        copy_response_headers(meta.headers, cfg, extra_set_cookie)
        status_hdr.apply("hit_304", scope_label, cfg, meta)
        metrics.inc_request(meta.vhost, "hit_304", scope_label)
        metrics.observe_latency("edge", ngx.now() - t_start)
        ngx.eof()
        return
    end

    local target_enc = "identity"
    if not req.is_esi_subrequest then
        target_enc = compression.client_target_encoding(req.headers["accept-encoding"], cfg)
    end

    local out_body = nil
    local out_enc = "identity"

    if meta.esi and cfg.esi and cfg.esi.enabled ~= false then
        -- Decode canonical zstd -> expand parallel ESI -> recompress for client
        local plain = compression.decode_canonical(entry.body, meta.encoding, cfg)
        local eff_priv = priv_for_esi(req, cfg, nil, priv_session)
        local priv_val = eff_priv and eff_priv.cookie_value or nil
        if not req.is_esi_subrequest and req.method ~= "HEAD" then
            -- Stream outermost ESI responses segment-by-segment (identity;
            -- the one-shot edge compressor cannot compress incrementally).
            -- Headers/status go first so fragments emit as they resolve.
            ngx.status = meta.status or 200
            copy_response_headers(meta.headers, cfg, extra_set_cookie or priv_issue_cookie(req, cfg, eff_priv))
            ngx.header["Content-Length"] = nil
            ngx.header["Content-Encoding"] = nil
            status_hdr.apply(cache_status, scope_label, cfg, meta)
            metrics.inc_request(meta.vhost, cache_status, scope_label)
            local n = esi_proc.process_stream(plain, req.esi_depth or 0, cfg, metrics, req.host, stream_emit, priv_val)
            dbg(cfg, "esi streamed (", cache_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                " in_bytes=", #plain, " out_bytes=", n, " enc=identity")
            metrics.observe_latency("edge", ngx.now() - t_start)
            ngx.eof()
            return
        end
        if not extra_set_cookie then
            extra_set_cookie = priv_issue_cookie(req, cfg, eff_priv)
        end
        local assembled = esi_proc.process(plain, req.esi_depth or 0, cfg, metrics, req.host, priv_val)
        dbg(cfg, "esi assembled (", cache_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
            " in_bytes=", #plain, " out_bytes=", #assembled)
        if req.method == "HEAD" then
            out_body = ""
            out_enc = "identity"
        elseif req.is_esi_subrequest then
            out_body = assembled
            out_enc = "identity"
        else
            out_body, out_enc = compression.encode_for_client(assembled, target_enc, meta.content_type, cfg)
        end
    else
        -- Non-ESI: try serving pre-compressed edge variant directly (zero CPU)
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
    end

    ngx.status = meta.status or 200
    copy_response_headers(meta.headers, cfg, extra_set_cookie)
    if out_enc ~= "identity" then
        ngx.header["Content-Encoding"] = out_enc
        -- Ensure Vary: Accept-Encoding is present for downstream caches/browsers
        local existing_vary = ngx.header["Vary"]
        if not existing_vary then
            ngx.header["Vary"] = "Accept-Encoding"
        elseif type(existing_vary) == "string" and not str.lower(existing_vary):find("accept-encoding", 1, true) then
            ngx.header["Vary"] = existing_vary .. ", Accept-Encoding"
        end
    else
        ngx.header["Content-Encoding"] = nil
    end

    status_hdr.apply(cache_status, scope_label, cfg, meta)
    metrics.inc_request(meta.vhost, cache_status, scope_label)
    metrics.observe_latency("edge", ngx.now() - t_start)
    dbg(cfg, "serve ", cache_status, " uri=", req_uri(req),
        " key=", cache_key, " scope=", scope_label, " esi=", tostring(meta.esi == true),
        " enc=", out_enc, " bytes=", out_body and #out_body or 0)

    if req.method ~= "HEAD" then
        ngx.print(out_body)
    end
    ngx.eof()
end

local function capture_from_origin(req, cfg, cond_meta)
    local cap_headers = {}
    -- Request uncompressed from origin so we do single-origin canonical zstd smoothly
    -- (and decode if upstream insists on gzip/br/zstd anyway).
    if cond_meta then
        if cond_meta.etag then
            ngx.req.set_header("If-None-Match", cond_meta.etag)
        end
        if cond_meta.last_modified then
            ngx.req.set_header("If-Modified-Since", cond_meta.last_modified)
        end
    end
    ngx.req.set_header("Accept-Encoding", "identity")
    ngx.req.set_header("X-LSCACHE", "on,crawler,esi")

    dbg(cfg, "origin fetch uri=", req_uri(req),
        " host=", req.host, " esi_sub=", tostring(req.is_esi_subrequest == true),
        " cond_etag=", cond_meta and cond_meta.etag or "-")
    local res = ngx.location.capture("/_nolsc_origin_capture", {
        method = ngx.HTTP_GET,
        args = req.args ~= "" and req.args or nil,
        vars = {
            nolsc_cap_uri = req.uri,
            nolsc_cap_args = req.args or "",
            -- Original Host header (with port) for the capture locations:
            -- the subrequest otherwise loses the port and origin apps such
            -- as WordPress canonical-redirect to WP_HOME (host:port) in a loop.
            nolsc_cap_host = req.headers["host"] or req.host,
        },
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
        return -- another timer already revalidating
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
        -- Preserve the private scope across the loopback hop (the
        -- revalidate handler resolves the session from this override).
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

local function process_origin_response(storage, res, req, parts, cookies_map, priv_session, cfg, now_ts)
    local raw_hdrs = res.header or {}
    local parsed = parser.parse_response(raw_hdrs, now_ts)

    -- Apply ESI fragment attribute overrides if inside an ESI subrequest
    if req.is_esi_subrequest then
        local esi_cc = ngx.var.nolsc_esi_cc
        local esi_tag = ngx.var.nolsc_esi_tag
        local esi_ttl = tonumber(ngx.var.nolsc_esi_ttl)
        if esi_cc and esi_cc ~= "" then
            local fake_hdrs = { ["x-litespeed-cache-control"] = esi_cc }
            local p2 = parser.parse_response(fake_hdrs, now_ts)
            if p2.scope then parsed.scope = p2.scope end
            if p2.ttl ~= nil then parsed.ttl = p2.ttl end
        end
        if esi_ttl then parsed.ttl = esi_ttl end
        if esi_tag and esi_tag ~= "" then
            for tok in esi_tag:gmatch("[^,%s]+") do
                parsed.tags[#parsed.tags + 1] = tok
            end
        end
    end

    -- Execute any X-LiteSpeed-Purge{,2} / X-NoLSC-Purge{,2} headers returned by origin immediately
    -- (stock LSCache plugins deliver purges, incl. Purge2 queues, as response headers)
    if parsed.purge_header or parsed.purge2_header then
        local pscope = priv_session and priv_session.scope or nil
        if parsed.purge_header then
            local n = purger.execute_header(storage, parts.vhost, parsed.purge_header, pscope, now_ts)
            dbg(cfg, "purge executed (origin header) uri=", req_uri(req), " purged=", tostring(n))
        end
        if parsed.purge2_header then
            local n2 = purger.execute_header(storage, parts.vhost, parsed.purge2_header, pscope, now_ts)
            dbg(cfg, "purge2 executed (origin header) uri=", req_uri(req), " purged=", tostring(n2))
        end
    end

    local plain_body = compression.decode_origin_body(res.body or "", parsed.headers["content-encoding"], cfg)
    local eval = policy.evaluate_response(res.status, parsed, cfg, req.is_esi_subrequest)
    dbg(cfg, "origin response uri=", req_uri(req), " status=", res.status,
        " scope=", parsed.scope or "-", " ttl=", parsed.ttl or "-",
        " swr=", parsed.swr or "-", " sie=", parsed.sie or "-",
        " esi=", tostring(parsed.esi == true), " tags=", #(parsed.tags or {}),
        " cacheable=", tostring(eval.cacheable == true), " reason=", eval.reason or "-",
        " bytes=", #plain_body)

    local extra_set_cookie = nil
    local stored_key = nil
    local stored_entry = nil

    if eval.cacheable then
        local scope_str = "public"
        if eval.scope == "private" then
            if not priv_session then
                priv_session = key_mod.resolve_private_session(cookies_map, cfg)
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

        -- Update dynamic vary map if origin declared Vary or X-LiteSpeed-Vary.
        -- no-vary must be persisted too (even with empty spec lists):
        -- the entry is stored under an empty vary tuple, and lookup can
        -- only reproduce that key if get_vary returns the no_vary flag.
        local vary_spec = eval.vary
        if eval.no_vary then
            vary_spec.no_vary = true
            vary_spec.updated_at = now_ts
            storage:set_vary(parts.base_key, vary_spec)
        elseif vary_spec and ((#vary_spec.headers > 0) or (#vary_spec.cookies > 0) or (#vary_spec.values > 0)) then
            vary_spec.updated_at = now_ts
            storage:set_vary(parts.base_key, vary_spec)
        else
            vary_spec = storage:get_vary(parts.base_key)
        end

        local vtuple = key_mod.compute_vary_tuple(req, cookies_map, vary_spec, cfg)
        stored_key = key_mod.build_cache_key(parts.base_key, scope_str, vtuple)

        local canonical_body, canonical_enc = compression.encode_canonical(plain_body, parsed.content_type, cfg)
        local seq = storage:next_seq() or 1
        local meta = {
            status = res.status,
            -- Public entries: never persist origin Set-Cookie (it would be
            -- replayed to every HIT client). The MISS response still forwards
            -- cookies to the originating client via the unfiltered pairs.
            headers = str.headers_to_pairs(raw_hdrs, { skip_set_cookie = (scope_str == "public") }),
            vhost = parts.vhost,
            scope = scope_str,
            url_key = parts.url_key,
            tags = eval.tags,
            created_at = now_ts,
            last_access = now_ts,
            seq = seq,
            ttl = eval.ttl,
            swr = eval.swr,
            sie = eval.sie,
            esi = eval.esi,
            encoding = canonical_enc,
            etag = parsed.etag,
            last_modified = parsed.last_modified,
            content_type = parsed.content_type,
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
                " scope=", (eval.scope == "private") and "private" or "public",
                " ttl=", eval.ttl, " swr=", eval.swr, " sie=", eval.sie,
                " esi=", tostring(eval.esi == true), " enc=", canonical_enc,
                " bytes=", #canonical_body, " tags=", #(eval.tags or {}))
        end
        stored_entry = { meta = meta, body = canonical_body }
    else
        dbg(cfg, "not stored uri=", req_uri(req), " reason=", eval.reason or "-",
            " esi=", tostring((parsed.esi or eval.esi) == true))
    end

    return eval, parsed, plain_body, stored_key, stored_entry, extra_set_cookie
end

local function handle_purge_http(storage, req, parts, cookies_map, cfg)
    if not is_authorized_purge(req, cfg) then
        dbg(cfg, "http purge FORBIDDEN uri=", req_uri(req))
        ngx.status = 403
        ngx.header["Content-Type"] = "application/json"
        ngx.say(cjson.encode({ ok = false, error = "forbidden" }))
        return
    end
    local purge_hdr = req.headers["x-nolsc-purge"] or req.headers["x-litespeed-purge"]
    local pscope = key_mod.resolve_private_session(cookies_map, cfg).scope
    local count
    if purge_hdr and purge_hdr ~= "" then
        count = purger.execute_header(storage, parts.vhost, purge_hdr, pscope, ngx.time())
    else
        count = purger.execute_commands(storage, parts.vhost, {
            { scope = "public", mode = "hard", kind = "url", target = parts.url_key },
        }, pscope, ngx.time())
    end
    dbg(cfg, "http purge uri=", req_uri(req), " purged=", tostring(count), " url_key=", parts.url_key)
    ngx.status = 200
    ngx.header["Content-Type"] = "application/json"
    ngx.say(cjson.encode({ ok = true, purged = count, url = parts.url_key }))
end

function M.handle(ctx, is_esi_subrequest)
    local t_start = ngx.now()
    local req = build_req_context(is_esi_subrequest)
    local cfg = config_mod.for_vhost(req.host)
    local storage = get_storage(ctx)
    local cookies_map = str.parse_cookies(req.headers["cookie"])
    local parts = key_mod.build_request_parts(req, cfg)

    -- 1) HTTP PURGE method
    if req.method == "PURGE" and not is_esi_subrequest then
        return handle_purge_http(storage, req, parts, cookies_map, cfg)
    end

    -- 2) Internal SWR Background Revalidate
    local reval_tok = req.headers["x-nolsc-revalidate"]
    if reval_tok and str.const_time_eq(reval_tok, cfg.internal_secret) then
        if req.headers["x-nolsc-orig-scheme"] then
            req.scheme = req.headers["x-nolsc-orig-scheme"]
            parts = key_mod.build_request_parts(req, cfg)
        end
        local priv_session = nil
        local cache_cfg = cfg.cache or {}
        local priv_override = req.headers["x-nolsc-priv"]
        if cookies_map[cache_cfg.private_session_cookie or "nolsc_priv"] or priv_override
            or #str.glob_match_cookie_keys(cookies_map, cache_cfg.cms_session_cookies or {}) > 0
        then
            priv_session = key_mod.resolve_private_session(cookies_map, cfg, priv_override)
        end
        dbg(cfg, "background revalidate start uri=", req_uri(req))
        local res = capture_from_origin(req, cfg, nil)
        if res and res.status < 500 then
            process_origin_response(storage, res, req, parts, cookies_map, priv_session, cfg, ngx.time())
            dbg(cfg, "background revalidate done uri=", req_uri(req), " status=", res.status)
            ngx.status = 204
            return ngx.exit(204)
        end
        dbg(cfg, "background revalidate FAILED uri=", req_uri(req), " status=", res and res.status or 502)
        ngx.status = res and res.status or 502
        return ngx.exit(ngx.status)
    end

    -- 3) Request Bypass Check
    -- Hard bypasses (non-GET/HEAD method, WebSocket, SSE) keep the
    -- zero-copy streaming upstream pass: the capture flow forces GET,
    -- drops request bodies, and buffering would break streaming.
    -- Soft bypasses (URI pattern, bypass cookie, Authorization) skip
    -- only the cache lookup below; the request then fetches, stores,
    -- and ESI-assembles exactly like a MISS (steps 4-7), so a response
    -- advertising `esi=on` is assembled even for bypassed requests.
    local bypass, bypass_reason = policy.should_bypass_request(req, cookies_map, cfg)
    local skip_lookup = false
    if bypass and policy.is_hard_bypass(bypass_reason) then
        dbg(cfg, "hard bypass reason=", bypass_reason, " method=", req.method, " uri=", req_uri(req),
            " esi_sub=", tostring(is_esi_subrequest == true), " -> upstream_pass/raw capture")
        status_hdr.apply("bypass", "public", cfg, nil)
        metrics.inc_request(parts.vhost, "bypass", "public")
        if is_esi_subrequest then
            local res = capture_from_origin(req, cfg, nil)
            ngx.status = res and res.status or 502
            ngx.print(res and res.body or "")
            return
        end
        return ngx.exec("@nolsc_upstream_pass")
    elseif bypass then
        skip_lookup = true
        dbg(cfg, "soft bypass reason=", bypass_reason, " method=", req.method, " uri=", req_uri(req),
            " esi_sub=", tostring(is_esi_subrequest == true), " -> skip lookup, fetch+store+esi like MISS")
    end

    -- 4) Private Session Check (only create/check if client has nolsc_priv
    -- or CMS session cookie, or a parent ESI handler injected a priv value)
    local cache_cfg = cfg.cache or {}
    local priv_session = nil
    local has_priv_cookie = cookies_map[cache_cfg.private_session_cookie or "nolsc_priv"] ~= nil
    local has_cms_cookie = #str.glob_match_cookie_keys(cookies_map, cache_cfg.cms_session_cookies or {}) > 0
    if has_priv_cookie or has_cms_cookie or req.esi_priv_cookie then
        priv_session = key_mod.resolve_private_session(cookies_map, cfg, req.esi_priv_cookie)
    end

    local now_ts = ngx.time()
    local ckey, entry, state, _vary
    if not skip_lookup then
        ckey, entry, state, _vary = lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now_ts)
        dbg(cfg, "lookup uri=", req_uri(req), " state=", state, " key=", ckey,
            " client=", req.remote_addr or "-",
            " private=", tostring(priv_session ~= nil), " esi_sub=", tostring(is_esi_subrequest == true))
    end

    -- 5) Fresh HIT
    if entry and state == "fresh" then
        return render_and_send_entry(storage, ckey, entry, "hit", req, cfg, nil, t_start, priv_session)
    end

    -- 6) Stale HIT (SWR window or stale-purged)
    if entry and state == "stale" then
        dbg(cfg, "stale serve uri=", req_uri(req), " key=", ckey, " esi_sub=", tostring(is_esi_subrequest == true))
        -- ESI fragments revalidate too: build_req_context already mapped
        -- uri/args/host to the fragment target, so the loopback SWR
        -- request refreshes the fragment entry in the background.
        spawn_swr_revalidation(ckey, req, cfg, priv_session)
        return render_and_send_entry(storage, ckey, entry, "stale", req, cfg, nil, t_start, priv_session)
    end

    -- 7) MISS -> Singleflight Stampede Lock
    local lock = resty_lock:new("nolsc_locks", {
        exptime = cache_cfg.lock_exptime or 30,
        timeout = cache_cfg.lock_timeout or 10,
    })
    local locked = false
    -- Soft-bypassed requests skip the stampede lock (and its double-check
    -- lookup) so distinct bypassed users are never coalesced onto one
    -- origin fetch; they still store per the response headers below.
    if lock and not skip_lookup then
        local elapsed, lerr = lock:lock("miss:" .. ckey)
        if elapsed then
            locked = true
            dbg(cfg, "miss lock acquired uri=", req_uri(req), " key=", ckey)
            -- Double-check storage in case another request just populated it
            local now2 = ngx.time()
            local ckey2, entry2, state2 = lookup_entry(storage, parts, req, cookies_map, priv_session, cfg, now2)
            if entry2 and (state2 == "fresh" or state2 == "stale") then
                dbg(cfg, "miss lock double-check hit uri=", req_uri(req), " state=", state2, " key=", ckey2)
                lock:unlock()
                if state2 == "stale" then
                    spawn_swr_revalidation(ckey2, req, cfg, priv_session)
                end
                return render_and_send_entry(storage, ckey2, entry2, state2 == "fresh" and "hit" or "stale", req, cfg, nil, t_start, priv_session)
            end
        else
            ngx.log(ngx.WARN, "nolsc miss lock timeout: ", tostring(lerr))
        end
    end

    local ok_exec, exec_err = pcall(function()
        local res = capture_from_origin(req, cfg, nil)
        if not res or res.status >= 500 then
            dbg(cfg, "origin fetch failed uri=", req_uri(req), " status=", res and res.status or 502,
                " sie_fallback=", tostring(entry ~= nil and (state == "sie_only" or state == "stale")))
            -- Stale-If-Error fallback
            if entry and (state == "sie_only" or state == "stale") then
                if locked and lock then lock:unlock(); locked = false end
                return render_and_send_entry(storage, ckey, entry, "stale", req, cfg, nil, t_start, priv_session)
            end
            if locked and lock then lock:unlock(); locked = false end
            ngx.status = res and res.status or 502
            local fail_status = skip_lookup and "bypass" or "miss"
            status_hdr.apply(fail_status, "public", cfg, nil)
            metrics.inc_request(parts.vhost, fail_status, "public")
            ngx.print(res and res.body or "Bad Gateway")
            return
        end

        -- Resolve once up-front so a private outer page and its ESI
        -- fragments share one scope (injected into subrequests below).
        priv_session = priv_for_esi(req, cfg, cookies_map, priv_session)
        local eval, parsed, plain_body, _skey, _sentry, extra_sc =
            process_origin_response(storage, res, req, parts, cookies_map, priv_session, cfg, ngx.time())

        if locked and lock then
            lock:unlock()
            locked = false
        end

        local scope_label = (eval.scope == "private") and "private" or "public"
        local out_status = eval.cacheable and "miss" or "bypass"

        -- Stream outermost ESI responses segment-by-segment (identity;
        -- see render_and_send_entry). Fragments/HEAD stay buffered.
        if (parsed.esi or eval.esi) and cfg.esi and cfg.esi.enabled ~= false
            and not req.is_esi_subrequest and req.method ~= "HEAD" then
            ngx.status = res.status
            copy_response_headers(str.headers_to_pairs(res.header or {}), cfg,
                extra_sc or priv_issue_cookie(req, cfg, priv_session))
            ngx.header["Content-Length"] = nil
            ngx.header["Content-Encoding"] = nil
            status_hdr.apply(out_status, scope_label, cfg, nil)
            metrics.inc_request(parts.vhost, out_status, scope_label)
            local n = esi_proc.process_stream(plain_body, req.esi_depth or 0, cfg, metrics, req.host, stream_emit,
                priv_session and priv_session.cookie_value)
            dbg(cfg, "esi streamed (", out_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                " in_bytes=", #plain_body, " out_bytes=", n, " enc=identity",
                " soft_bypass=", tostring(skip_lookup == true))
            metrics.observe_latency("origin", ngx.now() - t_start)
            return
        end

        local final_body = plain_body
        -- Assemble whenever the origin advertised ESI, even if the
        -- response is not cacheable (eval.esi is also propagated on
        -- non-cacheable returns; parsed.esi is the direct source).
        if (parsed.esi or eval.esi) and cfg.esi and cfg.esi.enabled ~= false then
            final_body = esi_proc.process(plain_body, req.esi_depth or 0, cfg, metrics, req.host,
                priv_session and priv_session.cookie_value)
            if not extra_sc then
                extra_sc = priv_issue_cookie(req, cfg, priv_session)
            end
            dbg(cfg, "esi assembled (", out_status, ") uri=", req_uri(req), " depth=", req.esi_depth or 0,
                " in_bytes=", #plain_body, " out_bytes=", #final_body)
        end

        local out_enc = "identity"
        if req.method == "HEAD" then
            final_body = ""
        elseif not req.is_esi_subrequest then
            local target_enc = compression.client_target_encoding(req.headers["accept-encoding"], cfg)
            final_body, out_enc = compression.encode_for_client(final_body, target_enc, parsed.content_type, cfg)
        end

        ngx.status = res.status
        copy_response_headers(str.headers_to_pairs(res.header or {}), cfg, extra_sc)
        if out_enc ~= "identity" then
            ngx.header["Content-Encoding"] = out_enc
            local existing_vary = ngx.header["Vary"]
            if not existing_vary then
                ngx.header["Vary"] = "Accept-Encoding"
            elseif type(existing_vary) == "string" and not str.lower(existing_vary):find("accept-encoding", 1, true) then
                ngx.header["Vary"] = existing_vary .. ", Accept-Encoding"
            end
        else
            ngx.header["Content-Encoding"] = nil
        end

        status_hdr.apply(out_status, scope_label, cfg, nil)
        metrics.inc_request(parts.vhost, out_status, scope_label)
        metrics.observe_latency("origin", ngx.now() - t_start)
        dbg(cfg, "serve-from-origin ", out_status, " uri=", req_uri(req),
            " scope=", scope_label, " cacheable=", tostring(eval.cacheable == true),
            " esi=", tostring((parsed.esi or eval.esi) == true), " enc=", out_enc,
            " bytes=", #final_body, " soft_bypass=", tostring(skip_lookup == true))

        if req.method ~= "HEAD" then
            ngx.print(final_body)
        end
    end)

    if locked and lock then
        lock:unlock()
    end

    if not ok_exec then
        ngx.log(ngx.ERR, "nolsc engine error: ", tostring(exec_err))
        return ngx.exit(500)
    end
end

function M.handle_bypass_headers(ctx)
    local host = str.lower(ngx.var.host or ngx.var.http_host or "localhost")
    local cfg = config_mod.for_vhost(host)
    local purge_hdr = ngx.header["X-NoLSC-Purge"] or ngx.header["X-LiteSpeed-Purge"]
    local purge2_hdr = ngx.header["X-NoLSC-Purge2"] or ngx.header["X-LiteSpeed-Purge2"]
    if (purge_hdr and purge_hdr ~= "") or (purge2_hdr and purge2_hdr ~= "") then
        local cookies_map = str.parse_cookies(ngx.var.http_cookie)
        local pscope = key_mod.resolve_private_session(cookies_map, cfg).scope
        if purge_hdr and purge_hdr ~= "" then
            local n = purger.execute_header(ctx.storage, host, purge_hdr, pscope, ngx.time())
            dbg(cfg, "purge executed (bypass response header) uri=", (ngx.var.uri or "-") .. (ngx.var.args and ngx.var.args ~= "" and ("?" .. ngx.var.args) or ""), " purged=", tostring(n))
        end
        if purge2_hdr and purge2_hdr ~= "" then
            local n2 = purger.execute_header(ctx.storage, host, purge2_hdr, pscope, ngx.time())
            dbg(cfg, "purge2 executed (bypass response header) uri=", (ngx.var.uri or "-") .. (ngx.var.args and ngx.var.args ~= "" and ("?" .. ngx.var.args) or ""), " purged=", tostring(n2))
        end
    end
    if not (cfg.cache and cfg.cache.debug_headers) then
        ngx.header["X-LiteSpeed-Purge"] = nil
        ngx.header["X-NoLSC-Purge"] = nil
        ngx.header["X-LiteSpeed-Purge2"] = nil
        ngx.header["X-NoLSC-Purge2"] = nil
        ngx.header["X-LiteSpeed-Tag"] = nil
        ngx.header["X-NoLSC-Tag"] = nil
        ngx.header["X-LiteSpeed-Vary"] = nil
        ngx.header["X-NoLSC-Vary"] = nil
        ngx.header["X-LiteSpeed-Cache-Control"] = nil
        ngx.header["X-NoLSC-Cache-Control"] = nil
    end
end

return M
