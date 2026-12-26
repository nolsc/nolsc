# `NoLSC` — OpenResty + Rust Server-Side Page Cache

**`NoLSC`** (Not only LiteSpeed Cache) is a high-performance, server-side page caching engine built on **OpenResty (Nginx + LuaJIT)** and a modular **Rust FFI** core. It is a complete drop-in alternative to **LiteSpeed Cache (LSCache)** for stock CMS plugins/modules — no NoLSC-specific plugin required — while also speaking standard HTTP caching semantics (RFC 9111 / RFC 9211).

![License: GPLv3+](https://img.shields.io/badge/License-GPLv3%2B-blue) | **Stack:** OpenResty 1.31 · Rust 1.100 · LMDB

## Contents

- [Requirements](#requirements)
- [Quick Start (Docker Compose)](#quick-start-docker-compose)
- [Endpoints](#endpoints)
- [Architecture Highlights](#architecture-highlights)
- [Reusing in Your Own Nginx Config](#reusing-in-your-own-nginx-config)
- [Configuration](#configuration)
- [Purging](#purging)
- [CLI Usage](#cli-usage)
- [HTTPS & Forwarded Headers](#https--forwarded-headers)
- [Running Tests](#running-tests)
- [License](#license)

## Requirements

- **Docker Engine + Docker Compose v2** (for the bundled stack), or
- **OpenResty 1.31** with LuaJIT + the prebuilt `libnolsc_*.so` libraries (bookworm glibc or alpine musl images are provided), and
- an **HTTP reverse-proxy upstream** (`proxy_pass`) **or** **PHP-FPM** (`fastcgi_pass`) origin.

No Rust toolchain is needed to *run* the prebuilt images; Rust 1.100 is only required to rebuild the FFI libraries from source.

## Quick Start (Docker Compose)

```bash
make up            # docker compose -f docker/docker-compose.yml up -d --build
# or directly:
docker compose -f docker/docker-compose.yml up -d --build
```

This builds the Bookworm image (`docker/openresty/Dockerfile.bookworm`: `rust:1.100-bookworm` → `openresty/openresty:1.31-bookworm-fat`) and starts the cache plus two demo origins: a Python mock origin (`upstream-http`) and a PHP-FPM app (`php-fpm`).

```bash
curl -i http://localhost:8080/public     # first request: X-NoLSC-Cache: miss
curl -i http://localhost:8080/public     # second request: X-NoLSC-Cache: hit
curl -i http://localhost:8081/           # same, via FastCGI/PHP-FPM
```

Shut down with `make down` (removes the cache volume) or `docker compose -f docker/docker-compose.yml down`.

### Endpoints

| Purpose | URL |
|---|---|
| HTTP Reverse Proxy (`proxy_pass`) | `http://localhost:8080/` |
| PHP-FPM FastCGI (`fastcgi_pass`) | `http://localhost:8081/` |
| Admin Dashboard | `http://localhost:9080/` |
| Prometheus Metrics | `http://localhost:9080/metrics` |
| Admin REST API | `http://localhost:9080/_nolsc/api/v1/{health,stats,purge,inspect,crawler/*}` |

The control plane on `:9080` is isolated from the data plane and guarded by a Bearer token (`NOLSC_ADMIN_TOKEN`) or HMAC-SHA256 signature (`X-NoLSC-Signature`), plus an optional IP allowlist. `/_nolsc/api/v1/health` is unauthenticated.

## Architecture Highlights

- **VCL-Faithful Programmable NCL Layer**: `engine.lua` runs a pure **Varnish-VCL-style state machine** (`ncl_recv`, `ncl_hash`, `ncl_hit`, `ncl_miss`, `ncl_pass`, `ncl_pipe`, `ncl_pipe_response`, `ncl_purge`, `ncl_backend_fetch`, `ncl_backend_response`, `ncl_backend_error`, `ncl_deliver`, `ncl_synth`) with bounded `restart`/`retry`, case-insensitive `.http` metatables, and a lazy `ctx.resp.body` getter that preserves zero-CPU pre-compressed edge variants for header-only `ncl_deliver` hooks. LiteSpeed compatibility (`X-LiteSpeed-*`, `X-LiteSpeed-Purge2`, `X-LSCACHE`, `LSCACHE_*` FastCGI params, `X-LiteSpeed-Cache`) lives in the default **`litespeed` NCL program** (`lua/nolsc/ncl/litespeed.lua`), cleanly separated from the zero-LiteSpeed Standard HTTP **`builtin` program** (`lua/nolsc/ncl/builtin.lua`). Custom user NCL files (see `conf/nolsc.ncl.example.lua`) run in a safe allowlist sandbox by default (opt-in `cache.ncl_unsafe_env = true`) and can inherit from `builtin` or set `M.extends = "litespeed"`.
- **Dual Protocol Parity**: Supports `X-LiteSpeed-Cache-Control`, `X-LiteSpeed-Tag`, `X-LiteSpeed-Purge`, `X-LiteSpeed-Vary`, `X-LSCACHE` (`LSCACHE_ADV_CACHE=1` on FastCGI) via the default `litespeed` NCL program, **plus** Standard HTTP (RFC 9111 `Cache-Control`, `s-maxage`, `stale-while-revalidate`, `stale-if-error`, `Vary`, `ETag`/`304`, `Last-Modified`, `Surrogate-Key`, `Cache-Tag`, RFC 9211 `Cache-Status`) in `builtin`. `X-LiteSpeed-*` / `X-NoLSC-*` directives override standard headers when present; internal origin headers are stripped from client responses unless `cache.debug_headers = true`.
- **Modular Rust FFI Core (`rust/crates/`)**, called from LuaJIT via FFI with a `catch_unwind` panic boundary:
  - `libnolsc_storage.so`: Rust `StorageBackend` trait + embedded **LMDB (`heed`)** + sharded atomic disk blobs (`> 64 KB`) with CRC32, O(1) generational tag/prefix/URL/global purge epochs, and a cooperative janitor (rotating expiry sweep + LRU eviction).
  - `libnolsc_esi.so`: Linear zero-backtracking O(N) ESI parser (`<esi:include>`, `<esi:inline>`, `<esi:remove>`, `<esi:comment>`, `<!--esi ... -->`).
  - `libnolsc_compress.so`: Native `zstd`, `brotli`, and `gzip` (`flate2`) powering **Single-Origin Fetch + Canonical Zstd / Lazy Edge Variant Caching**.
- **Pluggable Storage Abstraction**: High-level Lua `StorageAdapter` interface (`lua/nolsc/storage/interface.lua`) for non-blocking cosocket drivers (Redis/Valkey) + Rust `StorageBackend` trait for native embedded engines. Shipped drivers: `lmdb_disk` (default) and `memory` (`lua_shared_dict`-backed).
- **Parallel & Streamed ESI**: Outermost responses are assembled segment-by-segment (headers first, identity-encoded); a single `<esi:include>` uses one `ngx.location.capture`, many includes use `capture_multi` concurrently, duplicate includes are coalesced into one fetch, and stale fragments background-revalidate (SWR) like main responses. Publicly cached pages can embed private per-user and `no-cache` blocks.
- **Private Cache**: Per-session namespaces keyed by an HMAC-SHA256 signed `nolsc_priv` cookie folded with a hash of the configured CMS auth/session cookies (`PHPSESSID`, `wordpress_logged_in_*`, `woocommerce_cart_hash`, `wp_woocommerce_session_*`), so login/logout/cart changes rotate the namespace without storing raw session tokens. Public entries never store origin `Set-Cookie` headers.
- **Background Crawler, Control Plane & Stock-Plugin Compatible**: Load-throttled sitemap/vary warmer, authenticated Admin REST API + Dashboard + Prometheus `/metrics`, `bin/nolsc-cli`. Drop-in compatible with stock LiteSpeed Cache CMS plugins/modules (verified against LSCache WP 7.9.5) — including `X-LiteSpeed-Purge2`, bare-tag purges, and FastCGI capability advertisement (`HTTP_X_LSCACHE=on,crawler,esi`).

## Reusing in Your Own Nginx Config

`conf/nolsc/` contains drop-in pieces for existing OpenResty servers. The fastest path is including a full location set inside your own `server` block (requires the http-context prerequisites from `conf/nginx.conf`: `lua_package_path`, shared dicts, `init_by_lua`/`init_worker_by_lua`, and your own `proxy_pass`/`fastcgi_pass` upstream):

```nginx
server {
    listen 8080;
    server_name example.com;
    include nolsc/nolsc-locations-proxy.conf;    # or -fastcgi variant
}
```

For piecemeal composition, include the body fragments inside your own locations instead: `nolsc-vars.conf` (capture/ESI variables for `location /`), `nolsc-capture-{proxy,fastcgi}.conf` (`/_nolsc_origin_capture` body), and `nolsc-upstream-{proxy,fastcgi}.conf` (`@nolsc_upstream_pass` body). The Docker images install these snippets under the nginx prefix `conf/nolsc/` so relative includes resolve there too.

### Alpine (musl) image

```bash
docker build -f docker/openresty/Dockerfile.alpine -t nolsc:alpine .
# rust:1.100-alpine -> openresty/openresty:1.31-alpine-fat, built with
# RUSTFLAGS="-C target-feature=-crt-static" so LuaJIT ffi.load works on musl
```

## Configuration

Central config: `conf/nolsc.config.lua` (per-vhost overrides under `vhosts`). Runtime environment variables (also declared via `env` in `conf/nginx.conf`):

| Variable | Default (compose) | Purpose |
|---|---|---|
| `NOLSC_LIB_DIR` | `/usr/local/nolsc/lib` | Directory of `libnolsc_*.so` |
| `NOLSC_ADMIN_TOKEN` | `nolsc-dev-admin-token` | Control-plane Bearer token — **change in production** |
| `NOLSC_HMAC_SECRET` | `nolsc-dev-hmac-secret-change-me` | Private-cookie / signature HMAC — **change in production** |
| `NOLSC_INTERNAL_SECRET` | `nolsc-dev-internal-secret` | SWR background-revalidation secret — **change in production** |
| `NOLSC_CACHE_DIR` | `/var/cache/nolsc` | LMDB + blob storage directory |
| `NOLSC_PROXY_PORT` | `8080` | Loopback port for background revalidation |
| `NOLSC_NCL_PROGRAM` | `litespeed` | NCL program: `litespeed` (default), `builtin` (pure Standard HTTP), or path to a custom `.lua` file |

Key `storage`/`cache` settings: `storage.driver` (`lmdb_disk`|`memory`), `storage.cache_dir`, `storage.map_size_bytes`, `storage.max_disk_bytes`, `storage.janitor_interval_sec`/`janitor_batch_size`, `cache.default_public_ttl`, `cache.default_swr`/`default_sie`, `cache.ncl_program`, `cache.ncl_unsafe_env` (`false`), `cache.ncl_reload_check_sec` (`2`, automatic file `mtime` hot-reload; or `POST /_nolsc/api/v1/ncl/reload`), `cache.ncl_max_restarts` (`4`), `cache.ncl_max_retries` (`2`), `cache.trust_forwarded_headers`, `cache.trusted_proxies`, `cache.debug_headers`/`debug_logs`.

See [`conf/nolsc.ncl.example.lua`](conf/nolsc.ncl.example.lua) for a full VCL-style NCL template with sandbox and `M.extends` documentation.

## Purging

```bash
# Admin API (Bearer token required)
curl -X POST -H "Authorization: Bearer $NOLSC_ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"vhost":"example.com","tag":"post-1"}' \
  http://localhost:9080/_nolsc/api/v1/purge

# PURGE method on the data plane (token or allowlisted IP)
curl -X PURGE -H "Authorization: Bearer $NOLSC_ADMIN_TOKEN" http://localhost:8080/some-page
```

Purges are O(1) generational epochs (hard or stale) — they invalidate by sequence number rather than deleting keys, so they never block request workers. `vhost` accepts `host` or `host:port` (port is normalized away). Origin-driven purges via `X-LiteSpeed-Purge` / `X-LiteSpeed-Purge2` response headers (including on bypassed `POST` responses) execute immediately and are stripped from the client response.

## CLI Usage

```bash
./bin/nolsc-cli health
./bin/nolsc-cli stats
./bin/nolsc-cli purge --tag post-1
./bin/nolsc-cli purge --prefix cat_ --stale
./bin/nolsc-cli inspect http://localhost:8080/
./bin/nolsc-cli crawler start http://127.0.0.1:8080/sitemap.xml
```

## HTTPS & Forwarded Headers

NoLSC ships **no TLS listeners** — terminate TLS in NoLSC with your own `ssl` server block (including `nolsc-locations-*.conf`), or in front of it with a load balancer/reverse proxy.

- **Cache keys include the scheme**: http and https variants of a URL are separate entries; purge epochs are scheme-agnostic, so one purge invalidates both.
- **Forwarded headers**: when `cache.trust_forwarded_headers` is true (default), the effective scheme (`X-Forwarded-Proto`/`X-Forwarded-Scheme`/`Forwarded`), client IP (`X-Real-IP`/`X-Forwarded-For`, walked right-to-left past trusted hops) and host (`X-Forwarded-Host`) are honored; set `cache.trust_forwarded_headers = false` for directly exposed vhosts, or pin `cache.trusted_proxies` (IPs/CIDRs) to restrict trust to specific peers. The `Secure` flag on the `nolsc_priv` cookie follows the effective scheme.
- SWR background revalidation always fetches over loopback HTTP and restores the original scheme for cache keys and origin `X-Forwarded-Proto` / FastCGI `REQUEST_SCHEME`.

## Running Tests

```bash
make test-rust      # cargo test --workspace (in the rust:1.100-bookworm builder image)
make test-lua       # 14 LuaJIT FFI, protocol & NCL unit suites inside the running stack (requires `make up`)
make test-e2e       # 12-suite Python E2E: proxy, FastCGI, ESI, compression, SWR, stampede, crawler, restart persistence
# Optional NCL VCL lifecycle & builtin isolation E2E modes:
docker compose -f docker/docker-compose.yml -f tests/integration/ncl_vcl/compose.builtin.yml up -d nolsc && NOLSC_E2E_MODE=builtin python3 tests/integration/test_e2e.py
docker compose -f docker/docker-compose.yml -f tests/integration/ncl_vcl/compose.custom.yml up -d nolsc && NOLSC_E2E_MODE=custom python3 tests/integration/test_e2e.py
make test-alpine    # Alpine musl image build + LuaJIT smoke test
make test-all       # all of the above
make load-storage   # storage-backend load test (requires `make up`; LOAD_BACKEND=memory to benchmark the RAM driver)
make licenses       # regenerate THIRD_PARTY_LICENSES.md after Rust dependency updates
```

See [`tests/load/README.md`](tests/load/README.md) for load-test details and sample results, and [`AGENTS.md`](AGENTS.md) for the full architecture/engineering guide.

## License

NoLSC is free software distributed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [`LICENSE`](LICENSE) for the full license text.

When distributing binaries or container images, include the complete corresponding source, build files (`Dockerfile.*`, `Makefile`, `Cargo.lock`), and third-party notices. The Docker runtime images include `THIRD_PARTY_LICENSES.md` and `LICENSE` at `/usr/local/nolsc/`. After updating Rust dependencies, run `make licenses` to regenerate `THIRD_PARTY_LICENSES.md` and commit the result.
