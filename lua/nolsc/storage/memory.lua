-- SPDX-License-Identifier: GPL-3.0-or-later
local cjson = require("cjson.safe")

local Adapter = {}
Adapter.__index = Adapter

-- Pure Lua/lua_shared_dict StorageAdapter for lightweight RAM-only setups or isolated unit testing.
function Adapter.new(opts)
    return setmetatable({
        opts = opts or {},
        dict_name = (opts and opts.dict_name) or "nolsc_l1",
        dict = nil,
        local_store = {},
        local_variants = {},
        local_vary = {},
        local_epochs = { tag = {}, prefix = {}, url = {}, global = {} },
        local_seq = 1,
    }, Adapter)
end

function Adapter:init(opts)
    local name = (opts and opts.dict_name) or self.dict_name
    self.dict = ngx and ngx.shared and ngx.shared[name] or nil
    return true
end

function Adapter:get(key, now_ts)
    local raw
    if self.dict then
        raw = self.dict:get("e:" .. key)
    else
        raw = self.local_store[key]
    end
    if not raw then return nil end
    local obj = cjson.decode(raw)
    if not obj then return nil end
    return obj
end

function Adapter:set(key, meta, body)
    local m = {}
    for k, v in pairs(meta) do m[k] = v end
    m.body_size = #(body or "")
    local payload = cjson.encode({ meta = m, body = body or "" })
    if self.dict then
        local ttl = (m.ttl or 0) + math.max(m.swr or 0, m.sie or 0)
        local ok, err = self.dict:set("e:" .. key, payload, ttl > 0 and ttl or 0)
        return ok == true, err
    else
        self.local_store[key] = payload
        return true
    end
end

function Adapter:get_variant(key, enc)
    local k = "v:" .. key .. ":" .. enc
    if self.dict then
        return self.dict:get(k)
    end
    return self.local_variants[k]
end

function Adapter:set_variant(key, enc, body)
    local k = "v:" .. key .. ":" .. enc
    if self.dict then
        local ok, err = self.dict:set(k, body or "")
        return ok == true, err
    end
    self.local_variants[k] = body or ""
    return true
end

function Adapter:delete(key)
    if self.dict then
        self.dict:delete("e:" .. key)
    else
        self.local_store[key] = nil
    end
    return true
end

function Adapter:touch(key, patch)
    local entry = self:get(key)
    if not entry then return false end
    for k, v in pairs(patch) do
        if v ~= nil then
            entry.meta[k] = v
        end
    end
    return self:set(key, entry.meta, entry.body)
end

function Adapter:get_vary(base_key)
    local raw = self.dict and self.dict:get("vary:" .. base_key) or self.local_vary[base_key]
    if not raw then return nil end
    return cjson.decode(raw)
end

function Adapter:set_vary(base_key, spec)
    local raw = cjson.encode(spec)
    if self.dict then
        self.dict:set("vary:" .. base_key, raw)
    else
        self.local_vary[base_key] = raw
    end
    return true
end

function Adapter:next_seq()
    if self.dict then
        return self.dict:incr("seq", 1, 1)
    end
    self.local_seq = self.local_seq + 1
    return self.local_seq
end

local function update_epoch(self, kind, k, mode, now_ts)
    local seq = self:next_seq()
    local cur = nil
    if self.dict then
        local raw = self.dict:get("ep:" .. kind .. ":" .. k)
        if raw then cur = cjson.decode(raw) end
    else
        cur = self.local_epochs[kind][k]
    end
    cur = cur or { hard_seq = 0, stale_seq = 0, updated_at = 0 }
    if mode == "stale" then
        cur.stale_seq = seq
    else
        cur.hard_seq = seq
    end
    cur.updated_at = now_ts or 0
    if self.dict then
        self.dict:set("ep:" .. kind .. ":" .. k, cjson.encode(cur))
        if kind == "prefix" then
            local plist_raw = self.dict:get("ep_prefixes")
            local plist = plist_raw and cjson.decode(plist_raw) or {}
            plist[k] = true
            self.dict:set("ep_prefixes", cjson.encode(plist))
        end
    else
        self.local_epochs[kind][k] = cur
    end
    return seq
end

function Adapter:purge_tag(vhost, scope, tag, mode, now_ts)
    return update_epoch(self, "tag", vhost .. "\0" .. scope .. "\0" .. tag, mode, now_ts)
end

function Adapter:purge_prefix(vhost, scope, prefix, mode, now_ts)
    return update_epoch(self, "prefix", vhost .. "\0" .. scope .. "\0" .. prefix, mode, now_ts)
end

function Adapter:purge_url(vhost, scope, url_key, mode, now_ts)
    return update_epoch(self, "url", vhost .. "\0" .. scope .. "\0" .. url_key, mode, now_ts)
end

function Adapter:purge_all(vhost, scope, mode, now_ts)
    return update_epoch(self, "global", vhost .. "\0" .. scope, mode, now_ts)
end

local function get_ep(self, kind, k)
    if self.dict then
        local raw = self.dict:get("ep:" .. kind .. ":" .. k)
        return raw and cjson.decode(raw) or nil
    end
    return self.local_epochs[kind][k]
end

function Adapter:check_validity(meta, now_ts)
    local state = "fresh"
    local function eval(ep)
        if not ep then return end
        if ep.hard_seq >= meta.seq then
            state = "invalid"
        elseif ep.stale_seq >= meta.seq and state == "fresh" then
            state = "stale"
        end
    end
    eval(get_ep(self, "global", meta.vhost .. "\0" .. meta.scope))
    if state == "invalid" then return "invalid" end
    eval(get_ep(self, "url", meta.vhost .. "\0" .. meta.scope .. "\0" .. meta.url_key))
    if state == "invalid" then return "invalid" end
    for _, tag in ipairs(meta.tags or {}) do
        eval(get_ep(self, "tag", meta.vhost .. "\0" .. meta.scope .. "\0" .. tag))
        if state == "invalid" then return "invalid" end
    end
    local pref_base = meta.vhost .. "\0" .. meta.scope .. "\0"
    local plist = {}
    if self.dict then
        local raw = self.dict:get("ep_prefixes")
        plist = raw and cjson.decode(raw) or {}
    else
        for k in pairs(self.local_epochs.prefix) do plist[k] = true end
    end
    for k in pairs(plist) do
        if k:sub(1, #pref_base) == pref_base then
            local p = k:sub(#pref_base + 1)
            for _, tag in ipairs(meta.tags or {}) do
                if tag:sub(1, #p) == p then
                    eval(get_ep(self, "prefix", k))
                    if state == "invalid" then return "invalid" end
                end
            end
        end
    end

    if (now_ts or 0) > 0 then
        local fresh_until = (meta.created_at or 0) + (meta.ttl or 0)
        if now_ts > fresh_until then
            if (meta.swr or 0) > 0 and now_ts <= fresh_until + meta.swr then
                return "stale"
            end
            return "invalid"
        end
    end
    return state
end

function Adapter:sweep()
    return { scanned = 0, removed_invalid = 0, removed_lru = 0, remaining_entries = 0, remaining_bytes = 0 }
end

function Adapter:stats()
    return { entries = 0, inline_bytes = 0, blob_bytes = 0, total_bytes = 0, variant_count = 0 }
end

function Adapter:health()
    return true
end

return Adapter
