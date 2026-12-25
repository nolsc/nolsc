-- SPDX-License-Identifier: GPL-3.0-or-later
-- LiteSpeed / NoLSC protocol header parsing and compatibility helpers.
local str = require("nolsc.util.str")
local http_proto = require("nolsc.protocol.http")
local purge_parser = require("nolsc.protocol.purge_parser")

local M = {}

local INTERNAL_HEADERS = {
    ["x-litespeed-purge"] = true,
    ["x-litespeed-purge2"] = true,
    ["x-litespeed-tag"] = true,
    ["x-litespeed-vary"] = true,
    ["x-litespeed-cache-control"] = true,
    ["x-nolsc-purge"] = true,
    ["x-nolsc-purge2"] = true,
    ["x-nolsc-tag"] = true,
    ["x-nolsc-vary"] = true,
    ["x-nolsc-cache-control"] = true,
    ["x-nolsc-esi-depth"] = true,
}

function M.is_internal_header(name)
    if not name then return false end
    return INTERNAL_HEADERS[str.lower(tostring(name))] == true
end

function M.strip_internal_headers(http_map, cfg)
    if not http_map then return end
    if cfg and cfg.cache and cfg.cache.debug_headers then
        return
    end
    local to_remove = {}
    if type(http_map.keys) == "function" then
        for _, k in ipairs(http_map.keys()) do
            if M.is_internal_header(k) then
                to_remove[#to_remove + 1] = k
            end
        end
    else
        for k in pairs(http_map) do
            if M.is_internal_header(k) then
                to_remove[#to_remove + 1] = k
            end
        end
    end
    for _, k in ipairs(to_remove) do
        http_map[k] = nil
    end
end

function M.parse_cache_control(headers)
    if not headers then
        return { present = false }
    end
    local raw = headers["x-nolsc-cache-control"] or headers["x-litespeed-cache-control"]
    if not raw or raw == "" then
        return { present = false }
    end
    if type(raw) == "table" then
        raw = table.concat(raw, ", ")
    end

    local d = http_proto.parse_kv_directives(raw)
    local out = {
        present = true,
        scope = nil,
        ttl = nil,
        no_vary = d.flags["no-vary"] or false,
        shared = d.flags["shared"] or false,
        esi = (d.kv["esi"] == "on" or d.flags["esi=on"]) or false,
        swr = tonumber(d.kv["swr"]),
        sie = tonumber(d.kv["sie"]),
    }

    if d.flags["no-cache"] or d.flags["no-store"] then
        out.scope = "no-cache"
        out.ttl = 0
    elseif d.flags["private"] then
        out.scope = "private"
    elseif d.flags["public"] then
        out.scope = "public"
    end

    if d.kv["max-age"] then
        out.ttl = tonumber(d.kv["max-age"]) or 0
    elseif d.kv["s-maxage"] then
        out.ttl = tonumber(d.kv["s-maxage"]) or 0
    end

    return out
end

function M.parse_tags(headers)
    local seen = {}
    local tags = {}
    if not headers then return tags end
    local function add_list(val)
        if not val or val == "" then return end
        if type(val) == "table" then
            val = table.concat(val, ",")
        end
        for tok in tostring(val):gmatch("[^,%s]+") do
            local t = str.trim(tok)
            if t ~= "" and not seen[t] then
                seen[t] = true
                tags[#tags + 1] = t
            end
        end
    end
    add_list(headers["x-litespeed-tag"])
    add_list(headers["x-nolsc-tag"])
    return tags
end

function M.parse_vary(headers)
    local spec = {
        headers = {},
        cookies = {},
        values = {},
    }
    if not headers then return spec end
    local seen_h, seen_c, seen_v = {}, {}, {}

    local ls_vary = headers["x-litespeed-vary"] or headers["x-nolsc-vary"]
    if type(ls_vary) == "table" then
        ls_vary = table.concat(ls_vary, ", ")
    end
    if ls_vary and ls_vary ~= "" then
        for _, part in ipairs(http_proto.split_csv(tostring(ls_vary))) do
            local k, v = part:match("^([^=]+)=(.+)$")
            if k then
                k = str.lower(str.trim(k))
                v = str.trim(v)
                if k == "cookie" and v ~= "" and not seen_c[v] then
                    seen_c[v] = true
                    spec.cookies[#spec.cookies + 1] = v
                elseif k == "value" and v ~= "" and not seen_v[v] then
                    seen_v[v] = true
                    spec.values[#spec.values + 1] = v
                elseif k == "env" and v ~= "" then
                    local lh = str.lower(v)
                    if not seen_h[lh] then
                        seen_h[lh] = true
                        spec.headers[#spec.headers + 1] = lh
                    end
                end
            end
        end
    end

    table.sort(spec.headers)
    table.sort(spec.cookies)
    table.sort(spec.values)
    return spec
end

function M.parse_purge_headers(headers)
    local cmds = {}
    if not headers then return cmds end
    local function append_from(val)
        if not val or val == "" then return end
        if type(val) == "table" then
            for _, item in ipairs(val) do
                for _, cmd in ipairs(purge_parser.parse(tostring(item))) do
                    cmds[#cmds + 1] = cmd
                end
            end
        else
            for _, cmd in ipairs(purge_parser.parse(tostring(val))) do
                cmds[#cmds + 1] = cmd
            end
        end
    end
    append_from(headers["x-nolsc-purge"])
    append_from(headers["x-litespeed-purge"])
    append_from(headers["x-nolsc-purge2"])
    append_from(headers["x-litespeed-purge2"])
    return cmds
end

function M.format_cache_status(status_code, scope)
    if status_code == "hit" and scope == "private" then
        return "hit,private"
    elseif status_code == "hit" or status_code == "hit_304" then
        return "hit"
    elseif status_code == "stale" then
        return "stale"
    end
    return "miss"
end

return M
