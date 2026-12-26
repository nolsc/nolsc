-- SPDX-License-Identifier: GPL-3.0-or-later
-- Case-insensitive HTTP header map metatable for NCL `ctx.{req,bereq,beresp,resp}.http`.
local M = {}

local function copy_value(v)
    if type(v) == "table" then
        local out = {}
        for i = 1, #v do
            out[i] = tostring(v[i])
        end
        return out
    end
    return tostring(v)
end

function M.new(raw_headers)
    local data = {}   -- lowercase key -> string | string[]
    local names = {}  -- lowercase key -> canonical key casing

    local function set_entry(k, v)
        if k == nil then return end
        local ks = tostring(k)
        local lk = string.lower(ks)
        if v == nil then
            data[lk] = nil
            names[lk] = nil
        else
            if names[lk] == nil then
                names[lk] = ks
            end
            data[lk] = copy_value(v)
        end
    end

    if type(raw_headers) == "table" then
        for k, v in pairs(raw_headers) do
            set_entry(k, v)
        end
    end

    local proxy = {}

    local function add_fn(a, b, c)
        local k, v
        if a == proxy then
            k, v = b, c
        else
            k, v = a, b
        end
        if k == nil or v == nil then return end
        local ks = tostring(k)
        local lk = string.lower(ks)
        local vs = tostring(v)
        if data[lk] == nil then
            names[lk] = ks
            data[lk] = vs
        elseif type(data[lk]) == "table" then
            data[lk][#data[lk] + 1] = vs
        else
            data[lk] = { data[lk], vs }
        end
    end

    local function keys_fn()
        local out = {}
        for lk in pairs(data) do
            out[#out + 1] = names[lk] or lk
        end
        table.sort(out, function(a, b)
            return string.lower(a) < string.lower(b)
        end)
        return out
    end

    local function to_pairs_fn(opts)
        local list = {}
        local skip_set_cookie = opts and opts.skip_set_cookie or false
        for lk, v in pairs(data) do
            if not (skip_set_cookie and lk == "set-cookie") then
                local cname = names[lk] or lk
                if type(v) == "table" then
                    for _, item in ipairs(v) do
                        list[#list + 1] = { cname, tostring(item) }
                    end
                else
                    list[#list + 1] = { cname, tostring(v) }
                end
            end
        end
        table.sort(list, function(a, b)
            if a[1] == b[1] then return a[2] < b[2] end
            return a[1] < b[1]
        end)
        return list
    end

    local function to_map_fn()
        local out = {}
        for lk, v in pairs(data) do
            local cname = names[lk] or lk
            out[cname] = copy_value(v)
        end
        return out
    end

    local methods = {
        add = add_fn,
        keys = keys_fn,
        to_pairs = to_pairs_fn,
        to_map = to_map_fn,
    }

    local mt = {
        __index = function(_, k)
            local m = methods[k]
            if m then return m end
            if k == nil then return nil end
            return data[string.lower(tostring(k))]
        end,
        __newindex = function(_, k, v)
            set_entry(k, v)
        end,
        __pairs = function()
            return pairs(to_map_fn())
        end,
    }

    return setmetatable(proxy, mt)
end

return M
