# Pluggable Storage Architecture (`nolsc`)

`nolsc` uses a **dual-layer storage abstraction** so backends can be implemented either in **non-blocking Lua (OpenResty cosockets)** or in **native Rust (`StorageBackend` trait)**:

1. **High-Level Lua `StorageAdapter` (`lua/nolsc/storage/interface.lua`)**
   - Ideal for network/distributed stores (`redis`, `valkey`, `memcached`, `s3`, `http`) using `resty.redis` or cosockets without blocking Nginx worker threads.
   - Register your driver via `require("nolsc.storage.interface").register("redis", require("nolsc.storage.redis").new)` and set `storage.driver = "redis"` in `conf/nolsc.config.lua`.

2. **Native Rust `StorageBackend` Trait (`rust/crates/nolsc-storage/src/backend.rs`)**
   - Ideal for zero-copy mmap, local disk, LMDB, RocksDB, or io_uring engines exposed through `libnolsc_storage.so`.

## Skeleton for a Custom Lua Cosocket `StorageAdapter` (e.g., Redis / Valkey)

```lua
local Adapter = {}
Adapter.__index = Adapter

function Adapter.new(opts) return setmetatable({ opts = opts }, Adapter) end
function Adapter:init(opts) return true end
function Adapter:get(key, now_ts) --[[ red:get("e:" .. key) ]] end
function Adapter:set(key, meta, body) --[[ red:setex(...) ]] end
function Adapter:get_variant(key, enc) end
function Adapter:set_variant(key, enc, body) end
function Adapter:delete(key) end
function Adapter:touch(key, patch) end
function Adapter:get_vary(base_key) end
function Adapter:set_vary(base_key, spec) end
function Adapter:next_seq() --[[ red:incr("nolsc:seq") ]] end
function Adapter:purge_tag(vhost, scope, tag, mode, now_ts) end
function Adapter:purge_prefix(vhost, scope, prefix, mode, now_ts) end
function Adapter:purge_url(vhost, scope, url_key, mode, now_ts) end
function Adapter:purge_all(vhost, scope, mode, now_ts) end
function Adapter:check_validity(meta, now_ts) --[[ return "fresh" | "stale" | "invalid" ]] end
function Adapter:sweep(max_batch, now_ts) return {} end
function Adapter:stats() return {} end
function Adapter:health() return true end

return Adapter
```
