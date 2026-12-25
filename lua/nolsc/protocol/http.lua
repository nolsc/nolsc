-- SPDX-License-Identifier: GPL-3.0-or-later
-- Pure Standard HTTP cache header parser (RFC 9111 + Surrogate-Control/Key + Cache-Tag).
local str = require("nolsc.util.str")

local M = {}

function M.split_csv(val)
    local out = {}
    if not val or val == "" then return out end
    for token in val:gmatch("[^,]+") do
        local t = str.trim(token)
        if t ~= "" then
            out[#out + 1] = t
        end
    end
    return out
end

function M.parse_kv_directives(header_val)
    local res = {
        flags = {},
        kv = {},
    }
    if not header_val or header_val == "" then
        return res
    end
    for _, part in ipairs(M.split_csv(header_val)) do
        local k, v = part:match("^([^=]+)=(.+)$")
        if k then
            k = str.lower(str.trim(k))
            v = str.trim(v):gsub('^"(.-)"$', "%1")
            res.kv[k] = v
        else
            res.flags[str.lower(part)] = true
        end
    end
    return res
end

function M.parse_tags(headers)
    local seen = {}
    local tags = {}
    local function add_list(val)
        if not val or val == "" then return end
        -- Supports space-separated (Surrogate-Key) and comma-separated (Cache-Tag)
        for tok in val:gmatch("[^,%s]+") do
            local t = str.trim(tok)
            if t ~= "" and not seen[t] then
                seen[t] = true
                tags[#tags + 1] = t
            end
        end
    end
    add_list(headers["surrogate-key"])
    add_list(headers["cache-tag"])
    return tags
end

function M.parse_vary(headers)
    local spec = {
        headers = {},
        cookies = {},
        values = {},
    }
    local seen_h = {}

    local std_vary = headers["vary"]
    if std_vary and std_vary ~= "" then
        for _, h in ipairs(M.split_csv(std_vary)) do
            local lh = str.lower(h)
            if lh ~= "accept-encoding" and lh ~= "*" and not seen_h[lh] then
                seen_h[lh] = true
                spec.headers[#spec.headers + 1] = lh
            elseif lh == "*" then
                spec.uncacheable_vary_star = true
            end
        end
    end

    table.sort(spec.headers)
    return spec
end

function M.parse_response(raw_headers, now_ts)
    local h = str.normalize_headers_map(raw_headers)
    local std_cc_raw = h["cache-control"]
    local surr_cc_raw = h["surrogate-control"]

    local std = M.parse_kv_directives(std_cc_raw)
    local surr = M.parse_kv_directives(surr_cc_raw)

    local has_std = (std_cc_raw ~= nil and std_cc_raw ~= "")
    local has_surr = (surr_cc_raw ~= nil and surr_cc_raw ~= "")

    local scope = nil -- "public" | "private" | "no-cache"
    local ttl = nil
    local esi = false
    local swr = tonumber(std.kv["stale-while-revalidate"])
    local sie = tonumber(std.kv["stale-if-error"])

    if surr.kv["content"] and str.lower(surr.kv["content"]):find("esi/1.0", 1, true) then
        esi = true
    end

    if has_surr then
        if surr.flags["no-store"] then
            scope = "no-cache"
            ttl = 0
        elseif surr.kv["max-age"] then
            scope = "public"
            ttl = tonumber(surr.kv["max-age"]) or 0
        end
    end

    if not scope and has_std then
        if std.flags["no-store"] or std.flags["no-cache"] then
            scope = "no-cache"
            ttl = 0
        elseif std.flags["private"] then
            scope = "private"
        elseif std.flags["public"] or std.kv["s-maxage"] or std.kv["max-age"] then
            scope = "public"
        end
    end

    if ttl == nil and has_std then
        if std.kv["s-maxage"] then
            ttl = tonumber(std.kv["s-maxage"]) or 0
        elseif std.kv["max-age"] then
            ttl = tonumber(std.kv["max-age"]) or 0
        end
    end

    -- Expires fallback
    if ttl == nil and h["expires"] and ngx and ngx.parse_http_time then
        local exp_ts = ngx.parse_http_time(h["expires"])
        if exp_ts then
            local diff = exp_ts - (now_ts or ngx.time())
            ttl = diff > 0 and diff or 0
            if not scope then
                scope = ttl > 0 and "public" or "no-cache"
            end
        elseif h["expires"] == "0" or h["expires"] == "-1" then
            scope = "no-cache"
            ttl = 0
        end
    end

    local vary = M.parse_vary(h)
    vary.no_vary = false
    if vary.uncacheable_vary_star then
        scope = "no-cache"
        ttl = 0
    end

    return {
        headers = h,
        scope = scope,
        ttl = ttl,
        swr = swr,
        sie = sie,
        esi = esi,
        no_vary = false,
        shared = false,
        tags = M.parse_tags(h),
        vary = vary,
        etag = h["etag"],
        last_modified = h["last-modified"],
        content_type = h["content-type"],
        set_cookie = raw_headers and (raw_headers["Set-Cookie"] or raw_headers["set-cookie"]) or nil,
    }
end

return M
