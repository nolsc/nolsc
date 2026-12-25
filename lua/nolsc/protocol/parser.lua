-- SPDX-License-Identifier: GPL-3.0-or-later
-- Thin compatibility facade combining Standard HTTP (nolsc.protocol.http)
-- and LiteSpeed/NoLSC (nolsc.protocol.litespeed) parsers.
-- Retained for backwards compatibility with existing callers/unit tests.
local http_proto = require("nolsc.protocol.http")
local ls_proto = require("nolsc.protocol.litespeed")

local M = {}

local function merge_unique(a, b)
    local seen = {}
    local out = {}
    for _, list in ipairs({ a, b }) do
        if list then
            for _, item in ipairs(list) do
                if not seen[item] then
                    seen[item] = true
                    out[#out + 1] = item
                end
            end
        end
    end
    return out
end

function M.parse_tags(headers)
    return merge_unique(ls_proto.parse_tags(headers), http_proto.parse_tags(headers))
end

function M.parse_vary(headers)
    local ls_v = ls_proto.parse_vary(headers)
    local http_v = http_proto.parse_vary(headers)
    local spec = {
        headers = merge_unique(ls_v.headers, http_v.headers),
        cookies = ls_v.cookies,
        values = ls_v.values,
        uncacheable_vary_star = http_v.uncacheable_vary_star,
    }
    table.sort(spec.headers)
    table.sort(spec.cookies)
    table.sort(spec.values)
    return spec
end

function M.parse_response(raw_headers, now_ts)
    local parsed = http_proto.parse_response(raw_headers, now_ts)
    local h = parsed.headers
    local ls = ls_proto.parse_cache_control(h)

    parsed.has_litespeed = ls.present
    if ls.present then
        if ls.scope then
            parsed.scope = ls.scope
        end
        if ls.ttl ~= nil then
            parsed.ttl = ls.ttl
        end
        if ls.no_vary then
            parsed.no_vary = true
        end
        if ls.shared then
            parsed.shared = true
        end
        if ls.esi then
            parsed.esi = true
        end
        if ls.swr ~= nil then
            parsed.swr = ls.swr
        end
        if ls.sie ~= nil then
            parsed.sie = ls.sie
        end
    end

    parsed.tags = M.parse_tags(h)
    local vary = M.parse_vary(h)
    vary.no_vary = parsed.no_vary
    if vary.uncacheable_vary_star then
        parsed.scope = "no-cache"
        parsed.ttl = 0
    end
    parsed.vary = vary
    parsed.purge_header = h["x-nolsc-purge"] or h["x-litespeed-purge"]
    parsed.purge2_header = h["x-nolsc-purge2"] or h["x-litespeed-purge2"]

    return parsed
end

return M
