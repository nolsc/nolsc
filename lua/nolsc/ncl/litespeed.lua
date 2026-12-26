-- SPDX-License-Identifier: GPL-3.0-or-later
-- Default LiteSpeed / LSCache compatibility NCL program.
-- Extends Standard HTTP `builtin` defaults with X-LiteSpeed-* / X-NoLSC-* semantics.
local str = require("nolsc.util.str")
local ls_proto = require("nolsc.protocol.litespeed")
local http_proto = require("nolsc.protocol.http")

local M = {
    extends = "builtin",
}

local function set_upstream_params(ctx)
    if not ctx or not ctx.bereq then
        return
    end
    local cfg = ctx.cfg
    local vary_cookie = (cfg and cfg.cache and cfg.cache.vary_lscache_cookie) or "_lscache_vary"
    if ctx.bereq.http and ctx.bereq.http["X-LSCACHE"] == nil then
        ctx.bereq.http["X-LSCACHE"] = "on,crawler,esi"
    end
    ctx.bereq.fastcgi_params = ctx.bereq.fastcgi_params or {}
    local fp = ctx.bereq.fastcgi_params
    if fp.LSCACHE_ADV_CACHE == nil then fp.LSCACHE_ADV_CACHE = "1" end
    if fp.HTTP_X_LSCACHE == nil then fp.HTTP_X_LSCACHE = "on,crawler,esi" end
    if fp.LSCACHE_VARY_COOKIE == nil then fp.LSCACHE_VARY_COOKIE = vary_cookie end
end

local function merge_unique(target, items)
    if not items or #items == 0 then
        return target
    end
    target = target or {}
    local seen = {}
    for _, existing in ipairs(target) do
        seen[existing] = true
    end
    for _, item in ipairs(items) do
        if not seen[item] then
            seen[item] = true
            target[#target + 1] = item
        end
    end
    return target
end

local function merge_vary(target, extra)
    target = target or { headers = {}, cookies = {}, values = {} }
    if extra.headers and #extra.headers > 0 then
        target.headers = merge_unique(target.headers or {}, extra.headers)
        table.sort(target.headers)
    end
    if extra.cookies and #extra.cookies > 0 then
        target.cookies = merge_unique(target.cookies or {}, extra.cookies)
        table.sort(target.cookies)
    end
    if extra.values and #extra.values > 0 then
        target.values = merge_unique(target.values or {}, extra.values)
        table.sort(target.values)
    end
    return target
end

local function execute_purge_headers(ctx, http_map)
    if not ctx or not ctx.nolsc or not ctx.nolsc.purge or not http_map then
        return 0
    end
    local cmds = ls_proto.parse_purge_headers(http_map)
    for _, cmd in ipairs(cmds) do
        ctx.nolsc.purge(cmd)
    end
    return #cmds
end

function M.ncl_recv(ctx)
    local req = ctx and ctx.req
    if not req then
        return nil
    end

    -- Hard bypasses (non-cacheable methods, WebSocket, SSE, PURGE) belong to builtin.
    if req.hard_bypass or req.is_websocket or req.is_sse or req.method == "PURGE" then
        return nil
    end

    local cfg = ctx.cfg
    local cache_cfg = cfg and cfg.cache
    if not cache_cfg then
        return nil
    end

    local uri = req.uri or req.url_key or ""
    if cache_cfg.bypass_uri_patterns then
        for _, pat in ipairs(cache_cfg.bypass_uri_patterns) do
            if uri:find(pat) then
                return "pass"
            end
        end
    end

    if not req.is_esi_subrequest and cache_cfg.bypass_cookies then
        local cookies = req.cookies
        if not cookies and req.http and req.http["Cookie"] then
            cookies = str.parse_cookies(req.http["Cookie"])
        end
        if cookies then
            for ck in pairs(cookies) do
                for _, pat in ipairs(cache_cfg.bypass_cookies) do
                    if ck:find(pat) then
                        return "pass"
                    end
                end
            end
        end
    end

    return nil
end

function M.ncl_hash(ctx)
    if not ctx or not ctx.nolsc or not ctx.nolsc.hash_data or not ctx.req then
        return nil
    end
    local cfg = ctx.cfg
    local cache_cfg = (cfg and cfg.cache) or {}
    local req = ctx.req
    local req_http = req.http

    if cache_cfg.vary_webp and req_http then
        local fmt = str.detect_image_fmt(req_http["Accept"])
        if fmt and fmt ~= "std" then
            ctx.nolsc.hash_data("img=" .. fmt)
        end
    end

    if cache_cfg.vary_mobile and req_http then
        local mob = str.detect_mobile(req_http["User-Agent"])
        if mob == "mobile" then
            ctx.nolsc.hash_data("mobile=1")
        end
    end

    local lsc_cookie = cache_cfg.vary_lscache_cookie or "_lscache_vary"
    if lsc_cookie ~= "" then
        local cookies = req.cookies
        if not cookies and req_http and req_http["Cookie"] then
            cookies = str.parse_cookies(req_http["Cookie"])
        end
        local val = cookies and cookies[lsc_cookie]
        if val and val ~= "" then
            ctx.nolsc.hash_data("lscv=" .. val)
        end
    end

    return nil
end

function M.ncl_init_bereq(ctx)
    set_upstream_params(ctx)
end

function M.ncl_backend_response(ctx)
    local beresp = ctx and ctx.beresp
    if not beresp then
        return nil
    end
    local cfg = ctx.cfg
    local http_map = beresp.http

    if http_map then
        -- 1. X-LiteSpeed-Cache-Control / X-NoLSC-Cache-Control overrides Standard HTTP.
        local ls = ls_proto.parse_cache_control(http_map)
        if ls.present then
            if ls.scope then
                beresp.scope = ls.scope
            end
            if ls.ttl ~= nil then
                beresp.ttl = ls.ttl
            end
            if ls.scope == "no-cache" then
                beresp.uncacheable = true
                beresp.ttl = 0
            elseif ls.scope == "public" then
                -- Explicit LiteSpeed public overrides Standard HTTP Set-Cookie restriction.
                beresp.allow_set_cookie = true
                if ls.ttl == nil and (beresp.ttl == nil or beresp.ttl <= 0) then
                    beresp.ttl = (cfg and cfg.cache and cfg.cache.default_public_ttl) or 300
                end
                if (beresp.ttl or 0) > 0 then
                    beresp.uncacheable = false
                end
            elseif ls.scope == "private" then
                if ls.ttl == nil and (beresp.ttl == nil or beresp.ttl <= 0) then
                    beresp.ttl = (cfg and cfg.cache and cfg.cache.default_public_ttl) or 300
                end
                if (beresp.ttl or 0) > 0 then
                    beresp.uncacheable = false
                end
            end
            if ls.no_vary then
                beresp.no_vary = true
            end
            if ls.shared then
                beresp.shared = true
            end
            if ls.esi then
                beresp.esi = true
            end
            if ls.swr ~= nil then
                beresp.swr = ls.swr
            end
            if ls.sie ~= nil then
                beresp.sie = ls.sie
            end
        end

        -- 2. Merge LiteSpeed/NoLSC tags.
        local tags = ls_proto.parse_tags(http_map)
        if #tags > 0 then
            beresp.tags = merge_unique(beresp.tags, tags)
        end

        -- 3. Merge LiteSpeed/NoLSC vary directives.
        local ls_vary = ls_proto.parse_vary(http_map)
        beresp.vary = merge_vary(beresp.vary, ls_vary)
        if beresp.no_vary then
            beresp.vary.no_vary = true
        end

        -- 4. Execute X-LiteSpeed-Purge{,2} / X-NoLSC-Purge{,2} immediately.
        execute_purge_headers(ctx, http_map)
    end

    -- 5. ESI fragment attribute overrides (`cache-control`, `cache-tag`, `ttl`).
    local req = ctx.req
    if req and req.is_esi_subrequest then
        if req.esi_cc and req.esi_cc ~= "" then
            local d = http_proto.parse_kv_directives(req.esi_cc)
            if d.flags["no-cache"] or d.flags["no-store"] then
                beresp.scope = "no-cache"
                beresp.ttl = 0
                beresp.uncacheable = true
            elseif d.flags["private"] then
                beresp.scope = "private"
                beresp.uncacheable = false
            elseif d.flags["public"] then
                beresp.scope = "public"
                beresp.allow_set_cookie = true
                beresp.uncacheable = false
            end
            if d.kv["max-age"] then
                beresp.ttl = tonumber(d.kv["max-age"]) or 0
            elseif d.kv["s-maxage"] then
                beresp.ttl = tonumber(d.kv["s-maxage"]) or 0
            end
        end
        if req.esi_ttl ~= nil then
            local t = tonumber(req.esi_ttl)
            if t then
                beresp.ttl = t
                if t <= 0 then
                    beresp.uncacheable = true
                end
            end
        end
        if req.esi_tag and req.esi_tag ~= "" then
            local esi_tags = {}
            for tok in tostring(req.esi_tag):gmatch("[^,%s]+") do
                local t = str.trim(tok)
                if t ~= "" then
                    esi_tags[#esi_tags + 1] = t
                end
            end
            if #esi_tags > 0 then
                beresp.tags = merge_unique(beresp.tags, esi_tags)
            end
        end
    end

    -- 6. Strip internal LiteSpeed/NoLSC headers unless debug_headers is enabled.
    if http_map then
        ls_proto.strip_internal_headers(http_map, cfg)
    end

    return nil
end

function M.ncl_pipe_response(ctx)
    if not ctx or not ctx.resp or not ctx.resp.http then
        return nil
    end
    execute_purge_headers(ctx, ctx.resp.http)
    ls_proto.strip_internal_headers(ctx.resp.http, ctx.cfg)
    local cache_cfg = ctx.cfg and ctx.cfg.cache
    if not (cache_cfg and cache_cfg.litespeed_compat_headers == false) then
        ctx.resp.http["X-LiteSpeed-Cache"] = ls_proto.format_cache_status(ctx.resp.cache_status or "bypass", ctx.resp.scope or "public")
    end
    return nil
end

function M.ncl_synth(ctx)
    if not ctx or not ctx.resp or not ctx.resp.http then
        return nil
    end
    local cache_cfg = ctx.cfg and ctx.cfg.cache
    if cache_cfg and cache_cfg.litespeed_compat_headers == false then
        return nil
    end
    ctx.resp.http["X-LiteSpeed-Cache"] = ls_proto.format_cache_status(ctx.resp.cache_status or "synth", ctx.resp.scope or "public")
    return nil
end

function M.ncl_purge(ctx)
    if not ctx or not ctx.req then
        return nil
    end
    if ctx.req.purge_authorized == false then
        if ctx.nolsc and ctx.nolsc.synth then
            ctx.nolsc.synth(403, "Forbidden")
        end
        return "synth"
    end
    local count = execute_purge_headers(ctx, ctx.req.http)
    if count > 0 then
        if ctx.nolsc and ctx.nolsc.synth then
            ctx.nolsc.synth(200, "Purged")
        end
        return "synth"
    end
    return nil
end

function M.ncl_deliver(ctx)
    if not ctx or not ctx.resp or not ctx.resp.http then
        return nil
    end
    local cache_cfg = ctx.cfg and ctx.cfg.cache
    if cache_cfg and cache_cfg.litespeed_compat_headers == false then
        return nil
    end
    ctx.resp.http["X-LiteSpeed-Cache"] = ls_proto.format_cache_status(ctx.resp.cache_status, ctx.resp.scope)
    return nil
end

return M
