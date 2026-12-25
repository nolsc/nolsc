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

    -- Explicit cache bypass header from client/debug? No, only internal revalidate handled separately.
    local uri = req.uri or "/"
    for _, pat in ipairs(cache_cfg.bypass_uri_patterns or {}) do
        if uri:match(pat) then
            return true, "uri_pattern"
        end
    end

    -- If request is an ESI subrequest, allow bypass cookies to still evaluate inside ESI handler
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

-- Hard/streaming bypasses cannot go through the origin-capture flow
-- (capture forces GET and drops the request body, and assembly would
-- destroy streaming): non-cacheable methods, WebSocket upgrades, SSE.
-- All other bypass reasons (URI pattern, bypass cookie, Authorization)
-- are "soft": skip the cache lookup only, then fetch + process + store
-- exactly like a MISS so an `esi=on` response is still assembled.
local HARD_BYPASS_REASONS = { method = true, websocket = true, sse = true }

function M.is_hard_bypass(reason)
    return HARD_BYPASS_REASONS[reason] == true
end

function M.evaluate_response(status, parsed, cfg, is_esi_subrequest)
    local cache_cfg = cfg.cache or {}
    -- ESI is orthogonal to cacheability: propagate it on every return
    -- path (including non-cacheable ones) so the caller assembles any
    -- response whose headers advertise ESI, cacheable or not.
    local esi_enabled = (cfg.esi and cfg.esi.enabled ~= false and parsed.esi == true) or false
    local allowed_statuses = cache_cfg.cacheable_statuses or { [200] = true }
    if not allowed_statuses[status] then
        return { cacheable = false, reason = "status:" .. tostring(status), esi = esi_enabled }
    end

    if parsed.headers["content-type"] and str.lower(parsed.headers["content-type"]):find("text/event-stream", 1, true) then
        return { cacheable = false, reason = "sse_response", esi = esi_enabled }
    end

    local scope = parsed.scope
    local ttl = parsed.ttl

    -- If no explicit cache directive was given by origin, consult default_ttl
    if not scope then
        local dttl = cache_cfg.default_ttl or 0
        if dttl <= 0 then
            return { cacheable = false, reason = "no_cache_headers", esi = esi_enabled }
        end
        scope = "public"
        ttl = dttl
    end

    if scope == "no-cache" then
        return { cacheable = false, reason = "explicit_no_cache", esi = esi_enabled }
    end

    -- Set-Cookie handling: do not cache Set-Cookie responses publicly unless explicitly allowed (e.g. by NCL).
    if parsed.set_cookie and scope == "public" and not parsed.allow_set_cookie then
        return { cacheable = false, reason = "set_cookie", esi = esi_enabled }
    end

    if ttl == nil then
        if scope == "public" or scope == "private" then
            ttl = cache_cfg.default_public_ttl or 300
        else
            ttl = 0
        end
    end

    if ttl <= 0 then
        return { cacheable = false, reason = "zero_ttl", esi = esi_enabled }
    end

    local swr = parsed.swr
    if swr == nil then
        swr = cache_cfg.default_swr or 0
    end
    local sie = parsed.sie
    if sie == nil then
        sie = cache_cfg.default_sie or 0
    end

    return {
        cacheable = true,
        scope = scope,
        ttl = ttl,
        swr = swr,
        sie = sie,
        esi = esi_enabled,
        tags = parsed.tags or {},
        vary = parsed.vary,
        no_vary = parsed.no_vary,
    }
end

return M
