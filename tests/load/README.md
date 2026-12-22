# Storage backend load test

`storage_load.lua` drives a `StorageAdapter` directly (no HTTP) with a
deterministic mixed workload per 100 ops: **30 set, 60 get, 5 purge_tag,
5 variant** (keys from an LCG stream over the keyspace). Single resty
worker, sequential — measures backend action latency/throughput, not
HTTP cache throughput (use wrk against a running stack for that).

## Run

```bash
make up
make load-storage                                    # lmdb_disk, 20k ops, 1k keys, 4 KiB bodies
LOAD_BACKEND=memory LOAD_OPS=50000 make load-storage # RAM backend
LOAD_BODY_BYTES=204800 make load-storage             # >64 KiB: exercises lmdb disk-blob path
```

Env knobs: `LOAD_BACKEND` (`lmdb_disk`|`memory`), `LOAD_OPS`,
`LOAD_KEYSPACE`, `LOAD_BODY_BYTES`. Output ends with a `RESULT_JSON=` line.

Standalone (no compose stack):
```bash
docker run --rm -v $PWD/lua:/usr/local/nolsc/lua:ro -v $PWD/tests:/usr/local/nolsc/tests:ro \
  nolsc:latest resty -I /usr/local/nolsc/lua /usr/local/nolsc/tests/load/storage_load.lua
```

## Sample results (local dev machine, containerized, 2026-12-14)

| backend | ops | elapsed | mixed ops/s | set avg | get avg | purge_tag avg | errors |
|---|---|---|---|---|---|---|---|
| lmdb_disk (4 KiB) | 20,000 | 2.25 s | 8,894 | 302 µs | 15 µs | 141 µs | 0 |
| memory (local fallback) | 20,000 | 0.27 s | 73,785 | 16 µs | 13 µs | 2 µs | 0 |
| lmdb_disk (200 KiB blobs) | 3,000 | 0.58 s | 5,152 | 474 µs | 60 µs | 133 µs | 0 |

Caveats: `memory` under standalone resty uses the in-process local table
fallback (in nginx it uses `lua_shared_dict nolsc_l1`); timings are
single-worker CPU-time (`os.clock()`), so they exclude concurrency effects.
The set path dominates lmdb_disk cost (JSON encode + write txn per set).

Unit coverage for backend *actions* (set/get/overwrite, TTL/SWR windows,
tag/prefix/URL/global purges, variants, vary, touch, delete, sweep,
blob spill, reopen persistence) lives in suite 8 of
`tests/unit/run_all.lua` (`make test-lua`).
