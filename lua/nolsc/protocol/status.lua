-- SPDX-License-Identifier: GPL-3.0-or-later
-- Standard HTTP cache status headers (X-NoLSC-Cache, RFC 9211 Cache-Status, Age).
local M = {}

local STRIP_INTERNAL_HEADERS = {
    ["x-nolsc-esi-depth"] = true,
}

function M.apply(status_code, _scope, _cfg, meta)
    ngx.header["X-NoLSC-Cache"] = status_code

    -- RFC 9211 Cache-Status
    local cs_parts = { "nolsc" }
    if status_code == "hit" or status_code == "hit_304" or status_code == "stale" then
        cs_parts[#cs_parts + 1] = "hit"
        if meta and meta.ttl and meta.created_at then
            local age = math.max(0, ngx.time() - meta.created_at)
            local rem = math.max(0, meta.ttl - age)
            cs_parts[#cs_parts + 1] = "ttl=" .. tostring(rem)
            ngx.header["Age"] = tostring(age)
        end
        if status_code == "stale" then
            cs_parts[#cs_parts + 1] = 'detail="stale-while-revalidate"'
        end
    else
        cs_parts[#cs_parts + 1] = "fwd=uri-miss"
    end
    ngx.header["Cache-Status"] = table.concat(cs_parts, "; ")
end

function M.should_strip_header(name, cfg)
    if cfg and cfg.cache and cfg.cache.debug_headers then
        return false
    end
    return STRIP_INTERNAL_HEADERS[string.lower(name)] == true
end

return M
