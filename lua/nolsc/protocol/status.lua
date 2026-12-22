-- SPDX-License-Identifier: GPL-3.0-or-later
local M = {}

local STRIP_INTERNAL_HEADERS = {
    ["x-litespeed-purge"] = true,
    ["x-nolsc-purge"] = true,
    ["x-litespeed-purge2"] = true,
    ["x-nolsc-purge2"] = true,
    ["x-litespeed-tag"] = true,
    ["x-nolsc-tag"] = true,
    ["x-litespeed-vary"] = true,
    ["x-nolsc-vary"] = true,
    ["x-litespeed-cache-control"] = true,
    ["x-nolsc-cache-control"] = true,
    ["x-nolsc-esi-depth"] = true,
}

function M.apply(status_code, scope, cfg, meta)
    local cache_cfg = (cfg and cfg.cache) or {}
    ngx.header["X-NoLSC-Cache"] = status_code

    if cache_cfg.litespeed_compat_headers ~= false then
        -- LiteSpeed emits hit/miss/stale/bypass on X-LiteSpeed-Cache (plus private tag)
        local ls_val = status_code
        if status_code == "hit" and scope == "private" then
            ls_val = "hit,private"
        elseif status_code == "hit_304" then
            ls_val = "hit"
        elseif status_code == "bypass" then
            ls_val = "miss"
        end
        ngx.header["X-LiteSpeed-Cache"] = ls_val
    end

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
