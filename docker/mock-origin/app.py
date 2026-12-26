#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministic mock origin server for NoLSC E2E integration testing."""
import gzip
import hashlib
import json
import threading
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOCK = threading.Lock()
COUNTERS = {}


def inc(key):
    with LOCK:
        COUNTERS[key] = COUNTERS.get(key, 0) + 1
        return COUNTERS[key]


def get_count(key):
    with LOCK:
        return COUNTERS.get(key, 0)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        hdrs = headers or {}
        if "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "text/html; charset=utf-8"
        hdrs["Content-Length"] = str(len(body))
        for k, v in hdrs.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _cookies(self):
        c = SimpleCookie()
        raw = self.headers.get("Cookie", "")
        if raw:
            c.load(raw)
        return {k: v.value for k, v in c.items()}

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        cookies = self._cookies()

        if path == "/_stats":
            with LOCK:
                snap = dict(COUNTERS)
            self._send(200, json.dumps(snap), {"Content-Type": "application/json", "Cache-Control": "no-store"})
            return

        if path == "/_reset":
            with LOCK:
                COUNTERS.clear()
            self._send(200, '{"ok":true}', {"Content-Type": "application/json", "Cache-Control": "no-store"})
            return

        # 1) Standard LiteSpeed Public Cache + Tags + ETag
        if path == "/" or path == "/public":
            n = inc("public")
            body = f"<html><body><h1>Public Page #{n}</h1><p>Pad: {'A' * 400}</p></body></html>"
            etag = f'"pub-{n}"'
            self._send(200, body, {
                "X-LiteSpeed-Cache-Control": "public,max-age=60",
                "X-LiteSpeed-Tag": "home,post-1,cat_news",
                "ETag": etag,
                "Last-Modified": "Wed, 01 Jan 2025 00:00:00 GMT",
            })
            return

        # 2) Pure Standard HTTP (no LiteSpeed headers)
        if path == "/std-http":
            n = inc("std-http")
            lang = self.headers.get("Accept-Language", "en")
            body = f"StdHTTP #{n} lang={lang} " + ("B" * 400)
            self._send(200, body, {
                "Cache-Control": "public, s-maxage=45, max-age=10, stale-while-revalidate=30",
                "Vary": "Accept-Language",
                "Surrogate-Key": "std-all std-item-9",
                "ETag": f'"std-{n}"',
            })
            return

        # 3) LiteSpeed overrides Standard Cache-Control
        if path == "/override":
            n = inc("override")
            self._send(200, f"Override #{n} " + ("C" * 350), {
                "Cache-Control": "no-store, no-cache, max-age=0",
                "X-LiteSpeed-Cache-Control": "public,max-age=120",
                "X-LiteSpeed-Tag": "override-1",
            })
            return

        # 4) Private Cache (per-user isolation)
        if path == "/private":
            n = inc("private")
            user = self.headers.get("X-Test-User") or cookies.get("PHPSESSID") or "anon"
            self._send(200, f"Private user={user} render=#{n} " + ("P" * 300), {
                "X-LiteSpeed-Cache-Control": "private,max-age=60",
                "X-LiteSpeed-Tag": "priv-box",
            })
            return

        if path == "/echo-ip":
            self._send(200, json.dumps({
                "x_real_ip": self.headers.get("X-Real-IP"),
                "x_forwarded_for": self.headers.get("X-Forwarded-For"),
                "x_forwarded_proto": self.headers.get("X-Forwarded-Proto"),
                "host": self.headers.get("Host"),
            }), {"Content-Type": "application/json", "Cache-Control": "no-store"})
            return

        if path == "/echo-proto":
            n = inc("echo-proto")
            self._send(200, json.dumps({
                "n": n,
                "x_forwarded_proto": self.headers.get("X-Forwarded-Proto"),
            }), {
                "Content-Type": "application/json",
                "X-LiteSpeed-Cache-Control": "public,max-age=60",
                "X-LiteSpeed-Tag": "echo-proto",
            })
            return

        # 4b) Private no-vary (stored under empty vary tuple; must HIT)
        if path == "/novary-private":
            n = inc("novary-private")
            user = cookies.get("PHPSESSID") or "anon"
            self._send(200, f"NoVaryPrivate user={user} render=#{n} " + ("N" * 300), {
                "X-LiteSpeed-Cache-Control": "private,no-vary,max-age=120",
                "X-LiteSpeed-Tag": "novary-priv",
            })
            return

        # 5) Dynamic Vary (X-LiteSpeed-Vary: cookie=currency + Mobile + WebP)
        if path == "/vary":
            n = inc("vary")
            cur = cookies.get("currency", "USD")
            ua = self.headers.get("User-Agent", "")
            acc = self.headers.get("Accept", "")
            self._send(200, f"Vary #{n} cur={cur} ua={ua} acc={acc} " + ("V" * 300), {
                "X-LiteSpeed-Cache-Control": "public,max-age=60",
                "X-LiteSpeed-Vary": "cookie=currency",
                "X-LiteSpeed-Tag": "cat_shop",
            })
            return

        # 6) Large payload (>100KB) for external disk blob + CRC32 test
        if path == "/large":
            n = inc("large")
            payload = (f"LARGE-{n}-" + ("X" * 1024)) * 120
            self._send(200, payload, {
                "X-LiteSpeed-Cache-Control": "public,max-age=60",
                "X-LiteSpeed-Tag": "large-blob",
            })
            return

        # 7) Slow route for stampede & SWR test
        if path == "/slow":
            n = inc("slow")
            ttl = qs.get("ttl", ["60"])[0]
            swr = qs.get("swr", ["60"])[0]
            time.sleep(0.35)
            self._send(200, f"Slow render #{n} ts={time.time():.3f} " + ("S" * 300), {
                "X-LiteSpeed-Cache-Control": f"public,max-age={ttl}",
                "Cache-Control": f"public,max-age={ttl},stale-while-revalidate={swr}",
                "X-LiteSpeed-Tag": "slow-tag",
            })
            return

        # 8) Parallel ESI outer page + fragments
        if path == "/esi-page":
            n = inc("esi-outer")
            html = (
                f"<html><body>"
                f"<div id='outer'>Outer #{n}</div>"
                f"<esi:remove><div id='removed'>SECRET_FALLBACK</div></esi:remove>"
                f"<esi:comment text='ignored comment' />"
                f"<esi:inline name='inline-badge' fetchable='yes'>[INLINE_OK]</esi:inline>"
                f"<!--esi <div id='pub1'><esi:include src='/esi-frag-pub?id=1' /></div> -->"
                f"<div id='pub2'><esi:include src='/esi-frag-pub?id=2' /></div>"
                f"<div id='priv'><esi:include src='/esi-frag-priv' /></div>"
                f"<div id='nocache'><esi:include src='/esi-frag-nocache' /></div>"
                f"<div id='fail'><esi:include src='/esi-frag-fail' onerror='continue' /></div>"
                f"<p>{'E' * 300}</p></body></html>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-outer",
            })
            return

        if path == "/esi-frag-pub":
            fid = qs.get("id", ["0"])[0]
            n = inc(f"esi-pub-{fid}")
            time.sleep(0.15)
            self._send(200, f"PUB_FRAG_{fid}#{n}", {
                "X-LiteSpeed-Cache-Control": "public,max-age=300",
                "X-LiteSpeed-Tag": f"frag-{fid}",
            })
            return

        if path == "/esi-frag-priv":
            n = inc("esi-priv")
            user = cookies.get("PHPSESSID", "guest")
            self._send(200, f"PRIV_FRAG_user={user}#{n}", {
                "X-LiteSpeed-Cache-Control": "private,max-age=120",
                "X-LiteSpeed-Tag": "priv-frag",
            })
            return

        if path == "/esi-frag-nocache":
            n = inc("esi-nocache")
            self._send(200, f"NOCACHE_FRAG#{n}", {
                "X-LiteSpeed-Cache-Control": "no-cache",
            })
            return

        if path == "/esi-frag-fail":
            self._send(500, "internal error", {"Cache-Control": "no-store"})
            return

        if path == "/esi-frag-short":
            n = inc("esi-frag-short")
            self._send(200, f"SHORT_FRAG#{n}", {
                "X-LiteSpeed-Cache-Control": "public,max-age=1",
                "X-LiteSpeed-Tag": "frag-short",
            })
            return

        if path == "/esi-frag-dup":
            n = inc("esi-frag-dup")
            self._send(200, f"DUP_FRAG#{n}", {
                "X-LiteSpeed-Cache-Control": "no-cache",
            })
            return

        if path == "/esi-page-dup":
            n = inc("esi-dup-outer")
            html = (
                f"<div>DupOuter #{n}</div>"
                f"<div><esi:include src='/esi-frag-dup' /></div>"
                f"<div><esi:include src='/esi-frag-dup' /></div>"
                f"<div><esi:include src='/esi-frag-dup' /></div>"
                f"<p>{'D' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-dup-outer",
            })
            return

        if path == "/esi-page-dupouter":
            n = inc("esi-dupouter")
            html = (
                f"<div>DupOuterOuter #{n}</div>"
                f"<div><esi:include src='/esi-page-dup' /></div>"
                f"<p>{'O' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-dupouter",
            })
            return

        if path == "/esi-frag-slow":
            n = inc("esi-frag-slow")
            time.sleep(0.6)
            self._send(200, f"SLOW_FRAG#{n}", {
                "X-LiteSpeed-Cache-Control": "public,max-age=300",
                "X-LiteSpeed-Tag": "frag-slow",
            })
            return

        if path == "/esi-page-slowfrag":
            n = inc("esi-slowfrag-outer")
            html = (
                f"<div>SlowOuter #{n} PREFIX</div>"
                f"<div><esi:include src='/esi-frag-slow' /></div>"
                f"<div>SUFFIX</div><p>{'S' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-slowfrag-outer",
            })
            return

        if path == "/esi-page-shortfrag":
            n = inc("esi-shortfrag-outer")
            html = (
                f"<div>OuterSF #{n}</div>"
                f"<div><esi:include src='/esi-frag-short' /></div>"
                f"<p>{'S' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-shortfrag-outer",
            })
            return

        # 8b) ESI on non-cacheable / bypassed responses: assembly must
        # happen regardless of cacheability or request-bypass reasons.
        if path == "/esi-page-nocache":
            n = inc("esi-nocache-outer")
            html = (
                f"<div>OuterNC #{n}</div>"
                f"<div><esi:include src='/esi-frag-nocache' /></div>"
                f"<p>{'N' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "no-cache,esi=on",
                "X-LiteSpeed-Tag": "esi-nocache-outer",
            })
            return

        if path == "/esi-page-bare":
            n = inc("esi-bare-outer")
            html = (
                f"<div>OuterBare #{n}</div>"
                f"<div><esi:include src='/esi-frag-pub?id=9' /></div>"
                f"<p>{'B' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "esi=on",
            })
            return

        if path == "/esi-page-private":
            n = inc("esi-private-outer")
            html = (
                f"<div>OuterPriv #{n}</div>"
                f"<div><esi:include src='/esi-frag-priv' /></div>"
                f"<p>{'P' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "private,max-age=120,esi=on",
                "X-LiteSpeed-Tag": "esi-private-outer",
            })
            return

        if path == "/wp-admin/esi-page":
            n = inc("esi-wpadmin-outer")
            html = (
                f"<div>OuterAdmin #{n}</div>"
                f"<div><esi:include src='/esi-frag-pub?id=3' /></div>"
                f"<p>{'A' * 300}</p>"
            )
            self._send(200, html, {
                "X-LiteSpeed-Cache-Control": "public,max-age=3600,esi=on",
                "X-LiteSpeed-Tag": "esi-wpadmin-outer",
            })
            return

        # 9) Sitemap & crawlable pages
        if path == "/sitemap.xml":
            host = self.headers.get("Host", "localhost:8080")
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                f'  <url><loc>http://{host}/crawl-1</loc></url>\n'
                f'  <url><loc>http://{host}/crawl-2</loc></url>\n'
                "</urlset>\n"
            )
            self._send(200, xml, {"Content-Type": "application/xml", "Cache-Control": "no-store"})
            return

        if path in ("/crawl-1", "/crawl-2"):
            n = inc(f"crawl:{path}")
            self._send(200, f"Crawled {path} #{n} " + ("W" * 300), {
                "X-LiteSpeed-Cache-Control": "public,max-age=120",
                "X-LiteSpeed-Tag": f"crawl,{path.strip('/')}",
            })
            return

        # 10) Origin sending gzip directly (tests decode_origin_body -> canonical zstd)
        if path == "/origin-gzip":
            n = inc("origin-gzip")
            raw = (f"OriginGzip #{n} " + ("G" * 500)).encode("utf-8")
            gz = gzip.compress(raw)
            self._send(200, gz, {
                "Content-Encoding": "gzip",
                "X-LiteSpeed-Cache-Control": "public,max-age=60",
                "X-LiteSpeed-Tag": "gz-test",
            })
            return

        self._send(404, "not found", {"Cache-Control": "no-store"})

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        if parsed.path == "/wp-save":
            qs = parse_qs(parsed.query)
            purge_expr = qs.get("purge", ["public,tag=post-1"])[0]
            hdrs = {
                "Content-Type": "application/json",
                "X-LiteSpeed-Purge": purge_expr,
            }
            if "purge2" in qs:
                hdrs["X-LiteSpeed-Purge2"] = qs["purge2"][0]
            self._send(200, '{"saved":true}', hdrs)
            return
        self._send(200, '{"ok":true}', {"Content-Type": "application/json"})


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    print("Mock origin listening on :8000", flush=True)
    srv.serve_forever()
