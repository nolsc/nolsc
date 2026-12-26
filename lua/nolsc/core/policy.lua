-- SPDX-License-Identifier: GPL-3.0-or-later
local str = require("nolsc.util.str")

local M = {}

function M.should_bypass_request(req, cookies_map, cfg)
    local cache_cfg = cfg.cache or {}
    local method = string.upper(req.method or "GET")
    if not (cache_cfg.cacheable_methods and cache_cfg.cacheable_methods[method]) then
        return true, "method"
    end

    local headers = req.headers or {}
    if headers["upgrade"] and str.lower(headers["upgrade"]) == "websocket" then
        return true, "websocket"
    end
    if headers["accept"] and str.lower(headers["accept"]):find("text/event-stream", 1, true) then
        return true, "sse"
    end
    if headers["authorization"] and headers["authorization"] ~= "" then
        return true, "authorization"
    end

    local uri = req.uri or "/"
    for _, pat in ipairs(cache_cfg.bypass_uri_patterns or {}) do
        if uri:match(pat) then
            return true, "uri_pattern"
        end
    end

    if not req.is_esi_subrequest then
        for _, bcookie in ipairs(cache_cfg.bypass_cookies or {}) do
            for cname in pairs(cookies_map or {}) do
                if cname:find(bcookie, 1, false) then
                    return true, "cookie:" .. cname
                end
            end
        end
    end

    return false, nil
end

local HARD_BYPASS_REASONS = { method = true, websocket = true, sse = true }

function M.is_hard_bypass(reason)
    return HARD_BYPASS_REASONS[reason] == true
end

-- Single source of truth for response cacheability evaluation, used by both
-- engine.lua:store_beresp and policy.evaluate_response.
function M.evaluate_beresp(beresp, cfg)
    local cache_cfg = (cfg and cfg.cache) or {}
    local esi_enabled = (cfg and cfg.esi and cfg.esi.enabled ~= false and beresp.esi == true) or false
    local allowed_statuses = cache_cfg.cacheable_statuses or { [200] = true }
    local status = beresp.status or 200

    local cacheable = not beresp.uncacheable
    local reason = nil
    local scope = beresp.scope
    local ttl = beresp.ttl

    if not allowed_statuses[status] then
        cacheable = false
        reason = "status:" .. tostring(status)
    elseif beresp.content_type and str.lower(beresp.content_type):find("text/event-stream", 1, true) then
        cacheable = false
        reason = "sse_response"
    elseif not scope then
        local dttl = cache_cfg.default_ttl or 0
        if dttl > 0 then
            scope = "public"
            ttl = ttl or dttl
        else
            cacheable = false
            reason = "no_cache_headers"
        end
    elseif scope == "no-cache" then
        cacheable = false
        reason = "explicit_no_cache"
    end

    if cacheable and ttl == nil then
        if scope == "public" or scope == "private" then
            ttl = cache_cfg.default_public_ttl or 300
        else
            ttl = 0
        end
    end

    if cacheable and (ttl or 0) <= 0 then
        cacheable = false
        reason = "zero_ttl"
    end

    if cacheable and scope == "public" and not beresp.allow_set_cookie then
        local has_sc = (beresp.set_cookie ~= nil)
            or (beresp.http and beresp.http["Set-Cookie"] ~= nil)
        if has_sc then
            cacheable = false
            reason = "set_cookie"
        end
    end

    local swr = beresp.swr
    if swr == nil then swr = cache_cfg.default_swr or 0 end
    local sie = beresp.sie
    if sie == nil then sie = cache_cfg.default_sie or 0 end

    if not cacheable then
        return {
            cacheable = false,
            scope = scope,
            ttl = ttl,
            swr = swr,
            sie = sie,
            esi = esi_enabled,
            reason = reason,
        }
    end

    return {
        cacheable = true,
        scope = scope,
        ttl = ttl,
        swr = swr,
        sie = sie,
        esi = esi_enabled,
        tags = beresp.tags or {},
        vary = beresp.vary,
        no_vary = beresp.no_vary,
    }
end

function M.evaluate_response(status, parsed, cfg, _is_esi_subrequest)
    return M.evaluate_beresp({
        status = status,
        scope = parsed.scope,
        ttl = parsed.ttl,
        swr = parsed.swr,
        sie = parsed.sie,
        esi = parsed.esi == true,
        tags = parsed.tags or {},
        vary = parsed.vary,
        no_vary = parsed.no_vary,
        allow_set_cookie = parsed.allow_set_cookie == true,
        set_cookie = parsed.set_cookie,
        content_type = parsed.headers and parsed.headers["content-type"] or parsed.content_type,
        uncacheable = false,
    }, cfg)
end

return M
