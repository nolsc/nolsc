-- SPDX-License-Identifier: GPL-3.0-or-later
local storage_ffi = require("nolsc.ffi.storage_ffi")

local Adapter = {}
Adapter.__index = Adapter

function Adapter.new(opts)
    local self = setmetatable({
        opts = opts or {},
        conn = nil,
    }, Adapter)
    return self
end

function Adapter:init(opts)
    local cfg = opts or self.opts or {}
    local conn, err = storage_ffi.open({
        cache_dir = cfg.cache_dir or "/var/cache/nolsc",
        map_size_bytes = cfg.map_size_bytes or (512 * 1024 * 1024),
        inline_threshold_bytes = cfg.inline_threshold_bytes or 65536,
        max_disk_bytes = cfg.max_disk_bytes or (2 * 1024 * 1024 * 1024),
        max_readers = cfg.max_readers or 256,
    }, cfg.lib_dir)
    if not conn then
        return false, err
    end
    self.conn = conn
    return true
end

function Adapter:close()
    if self.conn then
        storage_ffi.close(self.conn)
        self.conn = nil
    end
end

function Adapter:get(key, now_ts)
    return storage_ffi.get(self.conn, key, now_ts or ngx.time())
end

function Adapter:set(key, meta, body)
    return storage_ffi.set(self.conn, key, meta, body)
end

function Adapter:get_variant(key, enc)
    return storage_ffi.get_variant(self.conn, key, enc)
end

function Adapter:set_variant(key, enc, body)
    return storage_ffi.set_variant(self.conn, key, enc, body)
end

function Adapter:delete(key)
    return storage_ffi.delete(self.conn, key)
end

function Adapter:touch(key, patch)
    return storage_ffi.touch(self.conn, key, patch)
end

function Adapter:get_vary(base_key)
    return storage_ffi.get_vary(self.conn, base_key)
end

function Adapter:set_vary(base_key, spec)
    return storage_ffi.set_vary(self.conn, base_key, spec)
end

function Adapter:next_seq()
    return storage_ffi.next_seq(self.conn)
end

function Adapter:purge_tag(vhost, scope, tag, mode, now_ts)
    return storage_ffi.purge(self.conn, {
        vhost = vhost,
        scope = scope or "public",
        kind = "tag",
        target = tag,
        mode = mode or "hard",
        now_ts = now_ts or ngx.time(),
    })
end

function Adapter:purge_prefix(vhost, scope, prefix, mode, now_ts)
    return storage_ffi.purge(self.conn, {
        vhost = vhost,
        scope = scope or "public",
        kind = "prefix",
        target = prefix,
        mode = mode or "hard",
        now_ts = now_ts or ngx.time(),
    })
end

function Adapter:purge_url(vhost, scope, url_key, mode, now_ts)
    return storage_ffi.purge(self.conn, {
        vhost = vhost,
        scope = scope or "public",
        kind = "url",
        target = url_key,
        mode = mode or "hard",
        now_ts = now_ts or ngx.time(),
    })
end

function Adapter:purge_all(vhost, scope, mode, now_ts)
    return storage_ffi.purge(self.conn, {
        vhost = vhost,
        scope = scope or "public",
        kind = "all",
        target = "",
        mode = mode or "hard",
        now_ts = now_ts or ngx.time(),
    })
end

function Adapter:check_validity(meta, now_ts)
    return storage_ffi.check_validity(self.conn, meta, now_ts or ngx.time())
end

function Adapter:sweep(max_batch, now_ts)
    return storage_ffi.sweep(self.conn, max_batch or 500, now_ts or ngx.time())
end

function Adapter:stats()
    return storage_ffi.stats(self.conn)
end

function Adapter:health()
    return storage_ffi.health(self.conn)
end

return Adapter
