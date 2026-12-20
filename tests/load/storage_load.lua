-- SPDX-License-Identifier: GPL-3.0-or-later
-- Storage backend load test (single resty worker, sequential mixed ops).
--
-- Usage (inside the nolsc image / compose stack):
--   resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/load/storage_load.lua
--   LOAD_BACKEND=memory resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/load/storage_load.lua
--   make load-storage            (compose, lmdb_disk)
--   LOAD_BACKEND=memory make load-storage
--
-- Env knobs:
--   LOAD_BACKEND   lmdb_disk (default) | memory
--   LOAD_OPS       total operations        (default 20000)
--   LOAD_KEYSPACE  distinct keys           (default 1000)
--   LOAD_BODY_BYTES body size per set      (default 4096; >65536 exercises disk blobs on lmdb_disk)
--
-- Workload per 100 ops (deterministic): 30 set, 60 get, 5 purge_tag, 5 variant.
-- Prints per-op-type latency/throughput plus a final RESULT_JSON= line.

local storage_if = require("nolsc.storage.interface")

local backend = os.getenv("LOAD_BACKEND") or "lmdb_disk"
local ops = tonumber(os.getenv("LOAD_OPS") or "20000")
local keyspace = tonumber(os.getenv("LOAD_KEYSPACE") or "1000")
local body_bytes = tonumber(os.getenv("LOAD_BODY_BYTES") or "4096")

local lib_dir = os.getenv("NOLSC_LIB_DIR") or "/usr/local/nolsc/lib"
local tmp_dir = "/tmp/nolsc_load_" .. tostring(ngx.worker.pid()) .. "_" .. tostring(os.time())
local adapter, err

if backend == "lmdb_disk" then
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)
    adapter, err = storage_if.create("lmdb_disk", {
        cache_dir = tmp_dir,
        map_size_bytes = 512 * 1024 * 1024,
        inline_threshold_bytes = 65536,
        max_disk_bytes = 2 * 1024 * 1024 * 1024,
        max_readers = 256,
        lib_dir = lib_dir,
    })
elseif backend == "memory" then
    adapter, err = storage_if.create("memory", {})
else
    error("unknown LOAD_BACKEND: " .. backend)
end
assert(adapter ~= nil, "adapter create failed: " .. tostring(err))

local body = string.rep("x", body_bytes)
local now = os.time()
local stats = {}
local function rec(op, dt)
    local s = stats[op]
    if not s then s = { count = 0, time = 0.0, errors = 0 } stats[op] = s end
    s.count = s.count + 1
    s.time = s.time + dt
end
local function rec_err(op, dt)
    local s = stats[op]
    if not s then s = { count = 0, time = 0.0, errors = 0 } stats[op] = s end
    s.count = s.count + 1
    s.errors = s.errors + 1
    s.time = s.time + dt
end

local hits, misses = 0, 0
-- os.clock (CPU time): ngx.now() is frozen at 0 under standalone resty.
local function now_s() return os.clock() end
local lcg = 12345
local function next_key()
    lcg = (lcg * 1103515245 + 12345) % 2147483648
    return "loadk" .. tostring(lcg % keyspace)
end

local t_start = now_s()
for i = 1, ops do
    local phase = i % 100
    local key = next_key()
    local t0 = now_s()
    local ok, r1 = pcall(function()
        if phase < 30 then
            local seq = adapter:next_seq()
            local meta = {
                status = 200,
                headers = { { "content-type", "text/html" } },
                vhost = "example.com",
                scope = "public",
                url_key = "/" .. key,
                tags = { "loadtag" .. tostring(i % 10) },
                created_at = now,
                last_access = now,
                seq = seq,
                ttl = 3600,
                swr = 60,
                sie = 300,
                esi = false,
                encoding = "identity",
                body_location = "inline",
                body_size = body_bytes,
                body_crc32 = 0,
                variants = {},
            }
            return adapter:set(key, meta, body)
        elseif phase < 90 then
            local got = adapter:get(key, now)
            if got then hits = hits + 1 else misses = misses + 1 end
            return true
        elseif phase < 95 then
            return adapter:purge_tag("example.com", "public", "loadtag" .. tostring(i % 10), "hard", now)
        else
            if i % 2 == 0 then
                return adapter:set_variant(key, "gzip", body)
            end
            return adapter:get_variant(key, "gzip")
        end
    end)
    local dt = now_s() - t0
    local opname = phase < 30 and "set" or (phase < 90 and "get" or (phase < 95 and "purge_tag" or "variant"))
    if not ok or r1 == false then
        rec_err(opname, dt)
    else
        rec(opname, dt)
    end
end
local elapsed = now_s() - t_start

local total_errors = 0
for _, s in pairs(stats) do total_errors = total_errors + s.errors end

print(string.format("[load] backend=%s ops=%d keyspace=%d body_bytes=%d elapsed=%.3fs ops/sec=%.0f get_hits=%d get_misses=%d errors=%d",
    backend, ops, keyspace, body_bytes, elapsed, ops / elapsed, hits, misses, total_errors))
for _, opname in ipairs({ "set", "get", "purge_tag", "variant" }) do
    local s = stats[opname]
    if s and s.count > 0 then
        print(string.format("[load]   %-9s count=%-7d errors=%d avg_latency_us=%.1f ops/sec=%.0f",
            opname, s.count, s.errors, (s.time / s.count) * 1e6,
            s.count > 0 and (s.count / math.max(s.time, 1e-9)) or 0))
    end
end

local parts = {}
for _, opname in ipairs({ "set", "get", "purge_tag", "variant" }) do
    local s = stats[opname]
    if s then
        parts[#parts + 1] = string.format('"%s":{"count":%d,"errors":%d,"ops_per_sec":%.1f}',
            opname, s.count, s.errors, s.count / math.max(s.time, 1e-9))
    end
end
print("RESULT_JSON=" .. string.format(
    '{"backend":"%s","ops":%d,"keyspace":%d,"body_bytes":%d,"elapsed_sec":%.3f,"ops_per_sec":%.1f,"get_hits":%d,"get_misses":%d,"errors":%d,"by_op":{%s}}',
    backend, ops, keyspace, body_bytes, elapsed, ops / elapsed, hits, misses, total_errors,
    table.concat(parts, ",")))

if adapter.close then adapter:close() end
if backend == "lmdb_disk" then os.execute("rm -rf " .. tmp_dir) end
