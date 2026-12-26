# `AGENTS.md` — Architecture & Engineering Guide for `NoLSC`

This file documents the approved architecture, design decisions, invariants, repository layout, and build/test workflows for **`NoLSC`**.

---

## 1. Project Overview

**`NoLSC`** (Not only LiteSpeed Cache) is a server-side page caching system built on **OpenResty (Nginx + LuaJIT)** with performance-critical data-plane components written in **Rust** and exposed to Lua via **LuaJIT FFI** (`cdylib` shared libraries). It serves as a complete drop-in alternative to **LiteSpeed Cache (LSCache)** while also supporting standard HTTP caching semantics.

---

## 2. Core Architectural Decisions

### 2.1 Dual Protocol Support & VCL-Faithful NCL Architecture
- **Pure Standard HTTP Core (`builtin`)**: `lua/nolsc/protocol/http.lua`, `lua/nolsc/protocol/status.lua`, `lua/nolsc/ncl/builtin.lua`, and `lua/nolsc/core/{engine,key,policy,purger}.lua` contain **zero LiteSpeed-specific logic**. Standard HTTP semantics cover RFC 9111 (`Cache-Control` including `s-maxage`, `max-age`, `public`, `private`, `no-cache`, `no-store`, `stale-while-revalidate`, `stale-if-error`), `Expires`, `ETag`/`If-None-Match` (`304 Not Modified`), `Last-Modified`/`If-Modified-Since`, `Vary`, `Surrogate-Control` (`ESI/1.0`, `max-age`, `no-store`), `Surrogate-Key`/`Cache-Tag`, and RFC 9211 `Cache-Status` + `Age` + `X-NoLSC-Cache`.
- **LiteSpeed Drop-In NCL Program (`litespeed`, default)**: `lua/nolsc/ncl/litespeed.lua` (`extends = "builtin"`) paired with `lua/nolsc/protocol/litespeed.lua` implements `X-LiteSpeed-Cache-Control`, `X-LiteSpeed-Tag`, `X-LiteSpeed-Purge` / `X-LiteSpeed-Purge2` (hard/stale, tag, bare tags, prefix `tag=cat_*`, URL, `*`/`all`, `private,*`, semicolon-chained multi-commands), `X-LiteSpeed-Vary`, dynamic upstream capability advertisement (`ctx.bereq.http["X-LSCACHE"]` on `proxy_pass` and `ctx.bereq.fastcgi_params` `LSCACHE_ADV_CACHE`/`HTTP_X_LSCACHE`/`LSCACHE_VARY_COOKIE` mapped to `$nolsc_fcgi_*` with `if_not_empty` on `fastcgi_pass`), and toggleable `X-LiteSpeed-Cache`.
- **VCL-Style Lifecycle & Safe Sandbox**: `engine.lua` drives all 13 Varnish-VCL-style hooks (`ncl_recv`, `ncl_pipe`, `ncl_pipe_response`, `ncl_pass`, `ncl_hash`, `ncl_purge`, `ncl_hit`, `ncl_miss`, `ncl_backend_fetch`, `ncl_backend_response`, `ncl_backend_error`, `ncl_deliver`, `ncl_synth`) plus parent-first `ncl_init_bereq` defaults, bounded `restart` (`cache.ncl_max_restarts`) and `retry` (`cache.ncl_max_retries`), hit-veto loop guard (`hit_vetoed`), additive `ctx.nolsc.hash_data` (with explicit vhost-isolated `set_hash_key`), `req`/`bereq` URI/args/host/header rewrites, `beresp.status` mutability, `ncl_backend_error` (`ctx.error_status`, `ctx.beresp.{status,http,body,has_stale,serve_stale}`, `"synth"`), case-insensitive `.http` metatables (`lua/nolsc/ncl/headers.lua`; always iterate via `.keys()`/`.to_pairs()` rather than `__pairs` in LuaJIT), and lazy `ctx.resp.body` mutation so header-only `ncl_deliver` preserves zero-CPU pre-compressed edge variants. Custom NCL programs (`cache.ncl_program` / `NOLSC_NCL_PROGRAM`) run inside an allowlist sandbox blocking `os`, `io`, `ffi`, `loadfile`, raw `_G`, and non-`nolsc.*` `require()` unless `cache.ncl_unsafe_env = true`, and hot-reload via `cache.ncl_reload_check_sec` file `mtime` checks or `POST /_nolsc/api/v1/ncl/reload`. Note: `ncl_recv` `"pass"` is a soft bypass (skips lookup/lock, still assembles ESI and allows storing per policy); `ncl_hit`/`ncl_miss`/`ncl_backend_response` `"pass"` skips storing; `"pipe"` streams zero-copy through `@nolsc_upstream_pass`.
- **Precedence**: In the default `litespeed` NCL program, `X-LiteSpeed-*` / `X-NoLSC-*` directives override standard `Cache-Control` when present. Internal origin headers (`X-LiteSpeed-Purge*`, `X-LiteSpeed-Tag`, `X-LiteSpeed-Vary`, `X-LiteSpeed-Cache-Control`) are stripped from client responses unless `cache.debug_headers = true`.

### 2.2 Modular Rust ↔ LuaJIT FFI Boundary
- **Integration Mechanism**: LuaJIT FFI calling C-ABI `cdylib` `.so` libraries (`ffi.load`) for nanosecond call overhead without Lua C-API stack marshalling.
- **Modular Cargo Workspace (`rust/crates/`)**:
  - `nolsc-ffi-common`: Shared `#[repr(C)] NolscBuf`, error status codes, and `ffi_guard()` (`std::panic::catch_unwind`) panic boundary.
  - `nolsc-storage` → `libnolsc_storage.so`: Rust `StorageBackend` trait + default `LmdbDiskBackend` (embedded LMDB via `heed` + sharded atomic disk blobs > 64 KB with CRC32 + O(1) generational tag/prefix/URL/global purge epochs + Vary maps + cooperative LRU/expiry janitor).
  - `nolsc-esi` → `libnolsc_esi.so`: Single-pass O(N) linear ESI scanner (`<esi:include>`, `<esi:inline>`, `<esi:remove>`, `<esi:comment>`, `<!--esi ... -->`).
  - `nolsc-compress` → `libnolsc_compress.so`: Native `zstd`, `brotli`, and `flate2` (gzip) codec with decompression-bomb size limits.
- **Future Rust Migration Path**: High-level Lua facades (`lua/nolsc/protocol/*`, `lua/nolsc/core/key.lua`) are cleanly isolated behind module boundaries so any future profiled Lua bottleneck (e.g., header parsing or Vary key hashing) can be moved into an additional Rust `.so` without altering `engine.lua` or user config.

### 2.3 Dual-Layer Pluggable Storage Abstraction
1. **High-Level Lua `StorageAdapter` (`lua/nolsc/storage/interface.lua`)**: Formal contract and driver registry enabling future **non-blocking OpenResty cosocket backends** (e.g., Redis/Valkey/S3) to run natively on Nginx's event loop. Ships with `lmdb_disk` (default, FFI-backed) and `memory` (`lua_shared_dict`-backed).
2. **Native Rust `StorageBackend` Trait (`rust/crates/nolsc-storage/src/backend.rs`)**: Enables swapping native embedded/mmap/disk engines inside `libnolsc_storage.so` without changing FFI callers.

### 2.4 Compression Strategy
- **Single-Origin Fetch + Hybrid Canonical Zstd / Lazy Edge Variants**:
  - Cache MISS fetches once from origin (requesting `identity` or decoding origin `gzip`/`br`/`zstd`), stores one canonical `zstd`-compressed copy in storage, and expands ESI at ~1.5 GB/s decode speed when `esi=on`.
  - Non-ESI HITs negotiate client `Accept-Encoding` (`zstd > br > gzip > identity`), lazily transcode & cache pre-compressed edge variants via `set_variant`, and serve subsequent hits with zero compression CPU.

### 2.5 Request Lifecycle, Parallel ESI & Bypass
- **`content_by_lua` Controller + `/_nolsc_origin_capture`**: Cacheable `GET`/`HEAD` requests execute in `content_by_lua` so both `ngx.location.capture_multi` (parallel ESI) and cosocket storage drivers are fully supported.
- **Zero-Copy Streaming Bypass**: Non-cacheable requests (`POST`/`PUT`/`DELETE`, WebSockets, SSE, bypass URIs/cookies) hand off via `ngx.exec("@nolsc_upstream_pass")`. `@nolsc_upstream_pass` attaches `header_filter_by_lua` (`handle_bypass_headers()`) so `X-LiteSpeed-Purge` headers returned on `POST` actions execute O(1) purges immediately.
- **Parallel ESI**: `esi/processor.lua` parses HTML via `libnolsc_esi.so`, enforces `max_depth = 3` (`X-NoLSC-ESI-Depth`) and SSRF allowlists (relative paths `/...` by default), and dispatches `<esi:include>` subrequests to `/_nolsc_esi_subrequest`: exactly one include via single `ngx.location.capture`, many concurrently via `capture_multi` (buffered/fragment contexts), and outermost client responses via threaded single captures streamed segment-by-segment (`process_stream`, identity-encoded, headers first). Stale fragments background-revalidate (SWR) like main responses.

### 2.6 Private Cache Session Keying & Control-Plane Security
- **Private Cache**: Uses an HMAC-SHA256 signed `nolsc_priv` cookie (`HttpOnly; SameSite=Lax`) folded with SHA-256 of configured CMS auth/session cookies (`PHPSESSID`, `wordpress_logged_in_*`, `woocommerce_cart_hash`, `wp_woocommerce_session_*`) so login/logout/cart changes immediately rotate the private namespace without storing raw session tokens.
- **Control Plane (`:9080`)**: Admin REST API (`/_nolsc/api/v1/*`), single-page Dashboard (`/`), and Prometheus `/metrics` are isolated on port `9080`, guarded by Bearer token / HMAC-SHA256 signature (`X-NoLSC-Signature`) + IP allowlist (except unauthenticated `/_nolsc/api/v1/health`).

### 2.7 Dual Upstream & Dual Container Targets
- **Upstreams**: Both HTTP Reverse Proxy (`proxy_pass` on `:8080`) and PHP-FPM FastCGI (`fastcgi_pass` on `:8081`).
- **Dockerfiles**:
  - `docker/openresty/Dockerfile.bookworm` (default glibc build: `rust:1.100-bookworm` → `openresty/openresty:1.31-bookworm-fat` (minor-version tags, no patch pins; no trixie-fat OpenResty tag exists so Bookworm stays)).
  - `docker/openresty/Dockerfile.alpine` (optional musl build using `RUSTFLAGS="-C target-feature=-crt-static"` so LuaJIT `ffi.load` works cleanly).

---

## 3. Critical Invariants & Engineering Gotchas

1. **LMDB Fork Safety**: **NEVER** open `libnolsc_storage.so` inside `init_by_lua`. Always open LMDB inside `init_worker_by_lua` (post-fork) so each Nginx worker process holds its own independent reader slot in `lock.mdb`.
2. **FFI Panic & Memory Safety**: Every `extern "C"` Rust function must execute inside `ffi_guard` (`catch_unwind`). Every returned `NolscBuf` and `StorageHandle` must be freed via `*_free_buf` / `nolsc_storage_close` with `ffi.gc()` cleanup in LuaJIT.
3. **Lua `cjson` Empty Arrays**: Lua `{}` encodes as JSON `{}` (object) rather than `[]` (array). Always wrap potentially empty array fields (`headers`, `tags`, `variants`, `cookies`, `values`) with `cjson.empty_array` before sending JSON to Rust `serde_json`.
4. **SWR Background Revalidation in Timers**: `ngx.location.capture` is forbidden inside `ngx.timer.at`. Background SWR revalidation uses `nolsc.util.http_client` against `127.0.0.1:<loopback_port>` with `X-NoLSC-Revalidate: <internal_secret>`. Never forward a duplicate lowercase `host` header alongside `Host`. Origin capture/bypass must forward `$nolsc_cap_scheme` (effective scheme, restored from `X-NoLSC-Orig-Scheme` on loopback), never nginx `$scheme`.
5. **ESI Subrequests Stay Uncompressed**: Internal ESI subrequests (`is_esi_subrequest == true`) must always return uncompressed bytes (`identity`); only the outermost client response is compressed.
6. **Nginx Include Paths & `$is_args`**: Custom `conf/nginx.conf` outside OpenResty's default prefix must include `/usr/local/openresty/nginx/conf/mime.types` and `/usr/local/openresty/nginx/conf/fastcgi_params` via absolute paths. Pass query strings into `/_nolsc_origin_capture` via `ngx.location.capture(..., { args = req.args })` so `$is_args$args` evaluates cleanly.
7. **Matching glibc / Rust Version**: `jobserver@0.1.35` (via `cc`/`lmdb-master-sys`) requires `rustc >= 1.85`; use `rust:1.100-bookworm` (minor pin, latest patch of that minor) matching Debian Bookworm OpenResty runtime — do not pin patch versions unless a bug requires it.
8. **Stock LSCache Plugin Compatibility (drop-in, no companion plugin)**: NoLSC must satisfy CMS LiteSpeed modules unmodified (verified against LSCache WP plugin 7.9.5): FastCGI `HTTP_X_LSCACHE=on,crawler,esi` + `LSCACHE_ADV_CACHE=1` + `LSCACHE_VARY_COOKIE=_lscache_vary` (proxy capture must also send `X-LSCACHE` or the plugin detects `NONE` and disables caching); `SCRIPT_NAME=/index.php` for non-`.php` URIs and original `Host` (with port) forwarded via `nolsc_cap_host` capture var, otherwise WordPress canonical-redirects `/`→`/`; purges arrive as response headers incl. `X-LiteSpeed-Purge2` with **bare tags** (`public,fc6_F,…`, trailing `*` = prefix) — parser must handle both files' execution + stripping.

---

## 4. Repository Map

| Path | Purpose |
| :--- | :--- |
| `rust/crates/nolsc-ffi-common/` | Shared C-ABI `NolscBuf`, status codes, `catch_unwind` guard |
| `rust/crates/nolsc-compress/` | `zstd` / `brotli` / `gzip` compression & bounded decompression |
| `rust/crates/nolsc-esi/` | Linear zero-backtracking ESI scanner returning JSON segment plans |
| `rust/crates/nolsc-storage/` | `StorageBackend` trait + `LmdbDiskBackend` (LMDB + sharded blobs + O(1) epochs + janitor) |
| `lua/nolsc/ffi/` | LuaJIT `ffi.cdef` + `ffi.load` + `ffi.gc` bindings for all 3 `.so` libraries |
| `lua/nolsc/storage/` | Lua `StorageAdapter` interface (`interface.lua`), `lmdb_disk.lua`, `memory.lua`, adapter guide |
| `lua/nolsc/protocol/` | Split Standard HTTP parser (`http.lua`), LiteSpeed protocol helpers (`litespeed.lua`), `status.lua`, `purge_parser.lua`, compatibility facade (`parser.lua`) |
| `lua/nolsc/ncl/` | VCL-faithful NCL runtime: case-insensitive `.http` metatable (`headers.lua`), sandboxed loader/chain runner (`loader.lua`), pure Standard HTTP (`builtin.lua`), default LiteSpeed layer (`litespeed.lua`) |
| `lua/nolsc/core/` | Protocol-agnostic Varnish-VCL state machine (`engine.lua`), dynamic key builder (`key.lua`), policy, compression orchestrator, purger |
| `lua/nolsc/esi/` | Parallel `ngx.location.capture_multi` ESI assembler (`processor.lua`) |
| `lua/nolsc/crawler/` | XML sitemap/index parser (`sitemap.lua`) + load-throttled cosocket warmer (`worker.lua`) |
| `lua/nolsc/observability/` | Prometheus `/metrics` (`metrics.lua`) + authenticated REST API (`admin_api.lua`) |
| `lua/nolsc/util/` | String/HMAC/negotiation helpers (`str.lua`) + cosocket HTTP/1.1 client (`http_client.lua`) |
| `conf/` | `nginx.conf`, `nolsc.config.lua`, `nolsc.ncl.example.lua`, `vhosts/{proxy,fastcgi,admin}.conf`, reusable `nolsc/*.conf` snippets (`nolsc-vars.conf`, capture/upstream body fragments per upstream type with dynamic `$nolsc_fcgi_*` `if_not_empty`, full `nolsc-locations-{proxy,fastcgi}.conf` sets to include in any server block via relative `include nolsc/...`) |
| `admin-ui/index.html` | Zero-build single-page Admin Dashboard |
| `bin/nolsc-cli` | Portable Bash + `curl` CLI for health, stats, purge, inspect, and crawler |
| `docker/` | `Dockerfile.bookworm`, `Dockerfile.alpine`, `docker-compose.yml`, `mock-origin/`, `php-app/` |
| `tests/` | Rust unit tests (`cargo test`), 14-suite LuaJIT unit tests (`tests/unit/run_all.lua`, incl. [8/14] storage-backend actions and [10-14/14] NCL VCL/sandbox/isolation tests), 12-suite Python E2E (`tests/integration/test_e2e.py`) + NCL VCL compose overrides (`tests/integration/ncl_vcl/`), storage load test (`tests/load/storage_load.lua`, `make load-storage`) |

---

## 5. Build & Verification Workflows

```bash
# 1. Rust workspace unit tests (4 crates)
make test-rust

# 2. Build & start Bookworm Docker Compose stack (:8080 Proxy, :8081 FastCGI, :9080 Admin)
make up

# 3. LuaJIT FFI, protocol & NCL unit tests (14 suites)
make test-lua

# 4. 12-suite E2E integration tests (proxy, FastCGI, ESI, compression, SWR, stampede, crawler, restart persistence)
make test-e2e
# Optional NCL VCL isolation & custom lifecycle modes:
docker compose -f docker/docker-compose.yml -f tests/integration/ncl_vcl/compose.builtin.yml up -d nolsc && NOLSC_E2E_MODE=builtin python3 tests/integration/test_e2e.py
docker compose -f docker/docker-compose.yml -f tests/integration/ncl_vcl/compose.custom.yml up -d nolsc && NOLSC_E2E_MODE=custom python3 tests/integration/test_e2e.py

# 5. Optional Alpine musl image build & LuaJIT FFI smoke test
make test-alpine
```
