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

function M.evaluate_response(status, parsed, cfg, is_esi_subrequest)
    local cache_cfg = cfg.cache or {}
    local allowed_statuses = cache_cfg.cacheable_statuses or { [200] = true }
    if not allowed_statuses[status] then
        return { cacheable = false, reason = "status:" .. tostring(status) }
    end

    if parsed.headers["content-type"] and str.lower(parsed.headers["content-type"]):find("text/event-stream", 1, true) then
        return { cacheable = false, reason = "sse_response" }
    end

    local scope = parsed.scope
    local ttl = parsed.ttl

    -- If no explicit cache directive was given by origin, consult default_ttl
    if not scope then
        local dttl = cache_cfg.default_ttl or 0
        if dttl <= 0 then
            return { cacheable = false, reason = "no_cache_headers" }
        end
        scope = "public"
        ttl = dttl
    end

    if scope == "no-cache" then
        return { cacheable = false, reason = "explicit_no_cache" }
    end

    -- Set-Cookie handling: do not cache Set-Cookie responses publicly unless explicitly LiteSpeed public
    if parsed.set_cookie and scope == "public" and not parsed.has_litespeed then
        return { cacheable = false, reason = "set_cookie" }
    end

    if ttl == nil then
        if scope == "public" or scope == "private" then
            ttl = cache_cfg.default_public_ttl or 300
        else
            ttl = 0
        end
    end

    if ttl <= 0 then
        return { cacheable = false, reason = "zero_ttl" }
    end

    local swr = parsed.swr
    if swr == nil then
        swr = cache_cfg.default_swr or 0
    end
    local sie = parsed.sie
    if sie == nil then
        sie = cache_cfg.default_sie or 0
    end

    local esi_enabled = false
    if cfg.esi and cfg.esi.enabled ~= false and not is_esi_subrequest then
        esi_enabled = parsed.esi == true
    elseif cfg.esi and cfg.esi.enabled ~= false and is_esi_subrequest then
        -- Nested ESI allowed up to max_depth
        esi_enabled = parsed.esi == true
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
