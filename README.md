# `NoLSC` — OpenResty + Rust Server-Side Page Cache

**`NoLSC`** (Not only LiteSpeed Cache) is a high-performance, server-side page caching engine built on **OpenResty (Nginx + LuaJIT)** and a modular **Rust FFI** core, designed as a complete drop-in alternative to **LiteSpeed Cache (LSCache)**.

## Architecture Highlights

- **Dual Protocol Parity**: Supports `X-LiteSpeed-Cache-Control`, `X-LiteSpeed-Tag`, `X-LiteSpeed-Purge`, `X-LiteSpeed-Vary`, `X-LSCACHE` (`LSCACHE_ADV_CACHE=1` on FastCGI) **plus** Standard HTTP (RFC 9111 `Cache-Control`, `s-maxage`, `stale-while-revalidate`, `stale-if-error`, `Vary`, `ETag`/`304`, `Surrogate-Key`, `Cache-Tag`, RFC 9211 `Cache-Status`).
- **Modular Rust FFI Core (`rust/crates/`)**:
  - `libnolsc_storage.so`: Rust `StorageBackend` trait + embedded **LMDB (`heed`)** + sharded atomic disk blobs (`> 64 KB`) with CRC32, O(1) generational tag/prefix/URL/global purge epochs, and cooperative LRU/expiry janitor.
  - `libnolsc_esi.so`: Linear zero-backtracking O(N) ESI parser (`<esi:include>`, `<esi:inline>`, `<esi:remove>`, `<esi:comment>`, `<!--esi ... -->`).
  - `libnolsc_compress.so`: Native `zstd`, `brotli`, and `gzip` (`flate2`) powering **Single-Origin Fetch + Canonical Zstd / Lazy Edge Variant Caching**.
- **Pluggable Storage Abstraction**: High-level Lua `StorageAdapter` interface (`lua/nolsc/storage/interface.lua`) for non-blocking cosocket drivers (Redis/Valkey) + Rust `StorageBackend` trait for native embedded engines.
- **Parallel ESI**: Concurrent subrequest resolution (single capture for one include, `capture_multi` for many; outermost responses streamed segment-by-segment), allowing publicly cached pages to embed private per-user and `no-cache` blocks.
- **Background Crawler, Control Plane & Stock-Plugin Compatible**: Load-throttled sitemap/vary warmer, authenticated Admin REST API + Dashboard + Prometheus `/metrics`, `bin/nolsc-cli`. Drop-in compatible with stock LiteSpeed Cache CMS plugins/modules (verified against LSCache WP 7.9.5) — no NoLSC-specific plugin required.

## Quick Start (Docker Compose)

```bash
docker compose -f docker/docker-compose.yml up -d --build
```

Endpoints:
- **HTTP Reverse Proxy (`proxy_pass`)**: `http://localhost:8080/`
- **PHP-FPM FastCGI (`fastcgi_pass`)**: `http://localhost:8081/`
- **Admin Dashboard**: `http://localhost:9080/`
- **Prometheus Metrics**: `http://localhost:9080/metrics`
- **Admin REST API**: `http://localhost:9080/_nolsc/api/v1/{health,stats,purge,inspect,crawler/*}`

## Reusing in Your Own Nginx Config

`conf/nolsc/` contains drop-in pieces for existing OpenResty servers. The fastest path is including a full location set inside your own `server` block (requires the http-context prerequisites from `conf/nginx.conf`: `lua_package_path`, shared dicts, `init_by_lua`/`init_worker_by_lua`, and the `nolsc_http_upstream`/`nolsc_php_upstream` upstreams):

```nginx
server {
    listen 8080;
    server_name example.com;
    include nolsc/nolsc-locations-proxy.conf;    # or -fastcgi variant
}
```

For piecemeal composition, include the body fragments inside your own locations instead: `nolsc-vars.conf` (capture/ESI variables for `location /`), `nolsc-capture-{proxy,fastcgi}.conf` (`/_nolsc_origin_capture` body), and `nolsc-upstream-{proxy,fastcgi}.conf` (`@nolsc_upstream_pass` body).

## CLI Usage

```bash
./bin/nolsc-cli health
./bin/nolsc-cli stats
./bin/nolsc-cli purge --tag post-1
./bin/nolsc-cli purge --prefix cat_ --stale
./bin/nolsc-cli inspect http://localhost:8080/
./bin/nolsc-cli crawler start http://127.0.0.1:8080/sitemap.xml
```

## License

NoLSC is free software distributed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [`LICENSE`](LICENSE) for the full license text.

When distributing binaries or container images, include the complete corresponding source, build files (`Dockerfile.*`, `Makefile`, `Cargo.lock`), and third-party notices. The Docker runtime images include `THIRD_PARTY_LICENSES.md` and `LICENSE` at `/usr/local/nolsc/`. After updating Rust dependencies, run `make licenses` to regenerate `THIRD_PARTY_LICENSES.md` and commit the result.

## Running Tests

```bash
make test-rust
make test-lua
make test-e2e
make test-alpine
```
