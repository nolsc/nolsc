-- SPDX-License-Identifier: GPL-3.0-or-later
local bit = require("bit")
local resty_sha256 = require("resty.sha256")
local resty_str = require("resty.string")

local M = {}

function M.trim(s)
    if not s then return "" end
    return (s:gsub("^%s*(.-)%s*$", "%1"))
end

function M.lower(s)
    if not s then return "" end
    return string.lower(s)
end

local function valid_ip(s)
    if not s or s == "" then return nil end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a then
        if tonumber(a) > 255 or tonumber(b) > 255 or tonumber(c) > 255 or tonumber(d) > 255 then
            return nil
        end
        return s
    end
    if s:find(":", 1, true) and s:match("^[0-9a-fA-F:%.]+$") then
        return s -- loose IPv6 acceptance (exact-match allowlists only)
    end
    return nil
end

local function ipv4_to_int(s)
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

-- IP allowlist match: exact entries, "*" (all), and IPv4 CIDR entries
-- of any prefix length (e.g. "10.0.0.0/8", "172.16.0.0/12").
function M.ip_in_list(ip, list)
    if not ip or not list then return false end
    for _, entry in ipairs(list) do
        if entry == "*" or entry == ip then return true end
        local net, bits = tostring(entry):match("^([^/]+)/(%d+)$")
        if net then
            local lip, lnet = ipv4_to_int(ip), ipv4_to_int(net)
            local n = tonumber(bits)
            if lip and lnet and n >= 0 and n <= 32 then
                local divisor = 2 ^ (32 - n)
                if math.floor(lip / divisor) == math.floor(lnet / divisor) then
                    return true
                end
            end
        end
    end
    return false
end

-- Effective client IP from forwarding headers of a normalized header
-- map, given the actual peer address and an is_trusted(ip) predicate
-- for proxy hops. X-Real-IP (set by the immediate trusted proxy) wins;
-- otherwise walk X-Forwarded-For right-to-left past trusted hops and
-- return the first untrusted address (entries left of it may be spoofed).
function M.detect_client_ip(headers, remote_addr, is_trusted)
    if not headers then return remote_addr end
    is_trusted = is_trusted or function() return true end
    local xri = valid_ip(M.trim(headers["x-real-ip"] or ""))
    if xri and is_trusted(remote_addr) then
        return xri
    end
    local xff = headers["x-forwarded-for"]
    if not xff or xff == "" then return remote_addr end
    local chain = {}
    for part in tostring(xff):gmatch("[^,]+") do
        local ip = valid_ip(M.trim(part))
        if ip then chain[#chain + 1] = ip end
    end
    if remote_addr then chain[#chain + 1] = remote_addr end
    if #chain == 0 then return remote_addr end
    for i = #chain, 1, -1 do
        if not is_trusted(chain[i]) then
            return chain[i]
        end
    end
    return chain[1]
end

-- First X-Forwarded-Host entry, port/brackets stripped, or nil.
function M.detect_forwarded_host(headers)
    if not headers then return nil end
    local v = headers["x-forwarded-host"]
    if not v or v == "" then return nil end
    local first = M.trim(tostring(v):match("^[^,]+") or "")
    if first:sub(1, 1) == "[" then
        local inside = first:match("^%[(.-)%]")
        if inside and inside ~= "" then return inside end
        return nil
    end
    local host = first:match("^([^:/]+)")
    if not host or host == "" or not host:match("^[%w%.%-]+$") then
        return nil
    end
    return host
end

-- Effective scheme from forwarding headers of a normalized (lowercase
-- key) header map: X-Forwarded-Proto, then X-Forwarded-Scheme, then
-- RFC 7239 Forwarded proto=. Returns "http"/"https" (first entry when
-- list-valued) or nil when absent/unrecognized.
function M.detect_forwarded_scheme(headers)
    if not headers then return nil end
    local function clean(v)
        if not v or v == "" then return nil end
        local first = M.trim(tostring(v):match("^[^,]+") or "")
        local lv = M.lower(first)
        if lv == "http" or lv == "https" then return lv end
        return nil
    end
    local fp = clean(headers["x-forwarded-proto"])
    if fp then return fp end
    local fs = clean(headers["x-forwarded-scheme"])
    if fs then return fs end
    local fwd = headers["forwarded"]
    if fwd then
        local p = tostring(fwd):lower():match("proto=(%w+)")
        if p == "http" or p == "https" then return p end
    end
    return nil
end

function M.split(s, sep, plain)
    local out = {}
    if not s or s == "" then return out end
    local start = 1
    while true do
        local i, j = s:find(sep, start, plain ~= false)
        if not i then
            out[#out + 1] = s:sub(start)
            break
        end
        out[#out + 1] = s:sub(start, i - 1)
        start = j + 1
    end
    return out
end

function M.sha256_hex(data)
    local h = resty_sha256:new()
    h:update(data or "")
    return resty_str.to_hex(h:final())
end

function M.sha256_raw(data)
    local h = resty_sha256:new()
    h:update(data or "")
    return h:final()
end

-- Pure LuaJIT RFC 2104 HMAC-SHA256
function M.hmac_sha256_hex(key, msg)
    local block_size = 64
    if #key > block_size then
        key = M.sha256_raw(key)
    end
    if #key < block_size then
        key = key .. string.rep("\0", block_size - #key)
    end
    local o_pad = {}
    local i_pad = {}
    for idx = 1, block_size do
        local b = string.byte(key, idx)
        o_pad[idx] = string.char(bit.bxor(b, 0x5c))
        i_pad[idx] = string.char(bit.bxor(b, 0x36))
    end
    local inner = M.sha256_raw(table.concat(i_pad) .. (msg or ""))
    return M.sha256_hex(table.concat(o_pad) .. inner)
end

function M.const_time_eq(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then
        return false
    end
    if #a ~= #b then
        return false
    end
    local diff = 0
    for i = 1, #a do
        diff = bit.bor(diff, bit.bxor(string.byte(a, i), string.byte(b, i)))
    end
    return diff == 0
end

function M.parse_cookies(cookie_hdr)
    local map = {}
    if not cookie_hdr or cookie_hdr == "" then
        return map
    end
    if type(cookie_hdr) == "table" then
        cookie_hdr = table.concat(cookie_hdr, "; ")
    end
    for part in cookie_hdr:gmatch("[^;]+") do
        local k, v = part:match("^%s*([^=%s]+)%s*=%s*(.-)%s*$")
        if k and k ~= "" then
            map[k] = v
        end
    end
    return map
end

function M.normalize_headers_map(raw_headers)
    local map = {}
    if not raw_headers then return map end
    for k, v in pairs(raw_headers) do
        local lk = string.lower(tostring(k))
        if type(v) == "table" then
            map[lk] = table.concat(v, ", ")
        else
            map[lk] = tostring(v)
        end
    end
    return map
end

function M.headers_to_pairs(raw_headers, opts)
    local list = {}
    if not raw_headers then return list end
    local skip_set_cookie = opts and opts.skip_set_cookie or false
    for k, v in pairs(raw_headers) do
        -- skip_set_cookie: public cache entries must not store/replay origin
        -- Set-Cookie to other clients; only used when persisting public entries.
        if not (skip_set_cookie and string.lower(tostring(k)) == "set-cookie") then
            if type(v) == "table" then
                for _, item in ipairs(v) do
                    list[#list + 1] = { tostring(k), tostring(item) }
                end
            else
                list[#list + 1] = { tostring(k), tostring(v) }
            end
        end
    end
    table.sort(list, function(a, b)
        if a[1] == b[1] then return a[2] < b[2] end
        return a[1] < b[1]
    end)
    return list
end

function M.canonical_query(args_str, strip_prefixes, strip_exact)
    if not args_str or args_str == "" then
        return ""
    end
    local kept = {}
    for pair in args_str:gmatch("[^&]+") do
        local k, v = pair:match("^([^=]+)=?(.*)$")
        if k and k ~= "" then
            local lk = string.lower(k)
            local skip = strip_exact and strip_exact[lk] or false
            if not skip and strip_prefixes then
                for _, pref in ipairs(strip_prefixes) do
                    if lk:sub(1, #pref) == pref then
                        skip = true
                        break
                    end
                end
            end
            if not skip then
                kept[#kept + 1] = { k, v or "" }
            end
        end
    end
    table.sort(kept, function(a, b)
        if a[1] == b[1] then return a[2] < b[2] end
        return a[1] < b[1]
    end)
    local out = {}
    for i, kv in ipairs(kept) do
        if kv[2] ~= "" then
            out[i] = kv[1] .. "=" .. kv[2]
        else
            out[i] = kv[1]
        end
    end
    return table.concat(out, "&")
end

function M.negotiate_encoding(accept_enc, supported)
    if not accept_enc or accept_enc == "" then
        return "identity"
    end
    local ae = string.lower(accept_enc)
    local order = supported or { "zstd", "br", "gzip" }
    for _, enc in ipairs(order) do
        -- Check token presence without q=0 rejection
        local pattern = "%f[%a]" .. enc .. "%f[%A]"
        if ae:find(pattern) then
            local q0 = ae:find(enc .. "%s*;%s*q%s*=%s*0%f[^%d%.]")
            if not q0 then
                return enc
            end
        end
    end
    return "identity"
end

function M.detect_image_fmt(accept_hdr)
    if not accept_hdr or accept_hdr == "" then
        return "std"
    end
    local a = string.lower(accept_hdr)
    if a:find("image/avif", 1, true) then
        return "avif"
    elseif a:find("image/webp", 1, true) then
        return "webp"
    end
    return "std"
end

function M.detect_mobile(ua)
    if not ua or ua == "" then
        return "desktop"
    end
    local u = string.lower(ua)
    if u:find("mobile", 1, true)
        or u:find("android", 1, true)
        or u:find("iphone", 1, true)
        or u:find("ipod", 1, true)
        or u:find("blackberry", 1, true)
        or u:find("opera mini", 1, true)
    then
        return "mobile"
    end
    return "desktop"
end

function M.glob_match_cookie_keys(cookies_map, patterns)
    local matched = {}
    if not cookies_map or not patterns then
        return matched
    end
    local keys = {}
    for k in pairs(cookies_map) do
        keys[#keys + 1] = k
    end
    table.sort(keys)
    for _, k in ipairs(keys) do
        for _, pat in ipairs(patterns) do
            local is_match = false
            if pat:sub(-1) == "*" then
                local pref = pat:sub(1, -2)
                is_match = (k:sub(1, #pref) == pref)
            else
                is_match = (k == pat)
            end
            if is_match then
                matched[#matched + 1] = k .. "=" .. tostring(cookies_map[k])
                break
            end
        end
    end
    return matched
end

return M
