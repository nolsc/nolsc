#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end integration test suite for NoLSC (HTTP Proxy :8080, FastCGI :8081, Admin :9080)."""
import concurrent.futures
import gzip
import http.client
import json
import os
import socket
import subprocess
import sys
import time
import zlib

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8080
FCGI_PORT = 8081
ADMIN_PORT = 9080
ADMIN_TOKEN = os.environ.get("NOLSC_ADMIN_TOKEN", "nolsc-dev-admin-token")


def req(port, path, method="GET", headers=None, body=None):
    conn = http.client.HTTPConnection(PROXY_HOST, port, timeout=15)
    hdrs = dict(headers or {})
    if "Host" not in hdrs:
        hdrs["Host"] = "localhost"
    if "Accept-Encoding" not in hdrs:
        hdrs["Accept-Encoding"] = "identity"
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_headers = {k.lower(): v for k, v in resp.getheaders()}
    set_cookies = resp.headers.get_all("Set-Cookie") or []
    conn.close()
    return resp.status, r_headers, set_cookies, raw


def _decode_chunked(data):
    out = b""
    while True:
        nl = data.find(b"\r\n")
        if nl < 0:
            break
        size = int(data[:nl].split(b";")[0] or b"0", 16)
        if size == 0:
            break
        out += data[nl + 2:nl + 2 + size]
        data = data[nl + 2 + size + 2:]
    return out


def raw_req(port, path, headers=None):
    """Raw-socket GET timing first-byte arrival; returns (ttfb, headers, body)."""
    sock = socket.create_connection((PROXY_HOST, port), timeout=10)
    t0 = time.time()
    hdrs = {"Host": "localhost", "Accept-Encoding": "gzip", "Connection": "close"}
    hdrs.update(headers or {})
    lines = [f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()] + ["", ""]
    sock.sendall("\r\n".join(lines).encode())
    first = None
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        if first is None:
            first = time.time() - t0
        data += chunk
    sock.close()
    head, _, body = data.partition(b"\r\n\r\n")
    resp_headers = {}
    for line in head.decode("iso-8859-1").split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    if resp_headers.get("transfer-encoding") == "chunked":
        body = _decode_chunked(body)
    return first, resp_headers, body


def admin_req(path, method="GET", payload=None, token=ADMIN_TOKEN):
    hdrs = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    st, rh, _sc, raw = req(ADMIN_PORT, path, method=method, headers=hdrs, body=body)
    return st, rh, json.loads(raw.decode("utf-8")) if raw else {}


def origin_stats():
    conn = http.client.HTTPConnection(PROXY_HOST, PROXY_PORT, timeout=5)
    # Query direct origin via docker exec or bypass? Wait: mock-origin isn't mapped to host;
    # let's fetch via admin or add an uncached bypass header? Wait: /_stats has Cache-Control: no-store!
    # So requesting /_stats via :8080 bypasses cache and reads live origin stats!
    st, _h, _sc, raw = req(PROXY_PORT, "/_stats")
    assert st == 200
    return json.loads(raw.decode("utf-8"))


def reset_all():
    req(PROXY_PORT, "/_reset")
    req(FCGI_PORT, "/_reset")
    admin_req("/_nolsc/api/v1/purge", "POST", {"vhost": "localhost", "all": True})


def wait_ready():
    for _ in range(40):
        try:
            st, _h, _sc, raw = req(ADMIN_PORT, "/_nolsc/api/v1/health")
            if st == 200 and json.loads(raw.decode()).get("ok"):
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("NoLSC did not become healthy in time")


def test_01_public_cache_and_304():
    print("-> [1/12] Public cache HIT/MISS, Age, RFC 9211 Cache-Status, 304 Not Modified...")
    reset_all()
    st, h1, _sc, b1 = req(PROXY_PORT, "/public")
    assert st == 200
    assert h1["x-nolsc-cache"] == "miss"
    assert h1["x-litespeed-cache"] == "miss"
    assert "x-litespeed-tag" not in h1  # stripped by default
    assert "Public Page #1" in b1.decode()

    time.sleep(1.1)
    st, h2, _sc, b2 = req(PROXY_PORT, "/public")
    assert st == 200
    assert h2["x-nolsc-cache"] == "hit"
    assert h2["x-litespeed-cache"] == "hit"
    assert "nolsc; hit" in h2.get("cache-status", "")
    assert int(h2.get("age", "0")) >= 1
    assert b2 == b1

    # Conditional 304
    etag = h2.get("etag")
    assert etag
    st, h3, _sc, b3 = req(PROXY_PORT, "/public", headers={"If-None-Match": etag})
    assert st == 304
    assert h3["x-nolsc-cache"] == "hit_304"
    assert b3 == b""


def test_02_single_origin_compression_and_variants():
    print("-> [2/12] Single-origin fetch + zstd/br/gzip/identity edge compression...")
    reset_all()
    # Fetch once with gzip
    st, h1, _sc, raw_gz = req(PROXY_PORT, "/public", headers={"Accept-Encoding": "gzip"})
    assert st == 200
    assert h1["x-nolsc-cache"] == "miss"
    assert h1.get("content-encoding") == "gzip"
    assert "Public Page #1" in gzip.decompress(raw_gz).decode()

    # Now request br, zstd, and identity: ALL must be cache HITs with 1 total origin fetch!
    st, h_br, _sc, raw_br = req(PROXY_PORT, "/public", headers={"Accept-Encoding": "br"})
    assert st == 200 and h_br["x-nolsc-cache"] == "hit" and h_br.get("content-encoding") == "br"
    assert len(raw_br) > 0

    st, h_zs, _sc, raw_zs = req(PROXY_PORT, "/public", headers={"Accept-Encoding": "zstd"})
    assert st == 200 and h_zs["x-nolsc-cache"] == "hit" and h_zs.get("content-encoding") == "zstd"
    assert len(raw_zs) > 0

    st, h_id, _sc, raw_id = req(PROXY_PORT, "/public", headers={"Accept-Encoding": "identity"})
    assert st == 200 and h_id["x-nolsc-cache"] == "hit" and "content-encoding" not in h_id
    assert "Public Page #1" in raw_id.decode()

    # Origin gzipped response is decoded & stored canonically
    st, hg1, _sc, raw_ogz = req(PROXY_PORT, "/origin-gzip", headers={"Accept-Encoding": "identity"})
    assert st == 200 and hg1["x-nolsc-cache"] == "miss"
    assert "OriginGzip #1" in raw_ogz.decode()
    st, hg2, _sc, raw_ogz2 = req(PROXY_PORT, "/origin-gzip", headers={"Accept-Encoding": "gzip"})
    assert st == 200 and hg2["x-nolsc-cache"] == "hit" and hg2.get("content-encoding") == "gzip"
    assert "OriginGzip #1" in gzip.decompress(raw_ogz2).decode()

    assert origin_stats().get("public") == 1


def test_03_private_cache_isolation():
    print("-> [3/12] Private cache HMAC nolsc_priv + CMS session isolation...")
    reset_all()
    # Unique per-run session ids: private scopes are deterministic now,
    # and reset_all's purge-all only invalidates the public scope, so
    # leftovers from a previous run within TTL would otherwise HIT.
    uniq = str(int(time.time() * 1000))[-8:]
    alice, bob, charlie = f"alice{uniq}", f"bob{uniq}", f"charlie{uniq}"
    st, h1, sc1, b1 = req(PROXY_PORT, "/private", headers={"Cookie": f"PHPSESSID={alice}", "X-Test-User": "alice"})
    assert st == 200 and h1["x-nolsc-cache"] == "miss"
    assert any("nolsc_priv=" in c for c in sc1)
    priv_cookie_a = next(c.split(";", 1)[0] for c in sc1 if c.startswith("nolsc_priv="))

    st, h2, _sc, b2 = req(PROXY_PORT, "/private", headers={"Cookie": f"PHPSESSID={alice}; {priv_cookie_a}"})
    assert st == 200 and h2["x-nolsc-cache"] == "hit"
    assert h2["x-litespeed-cache"] == "hit,private"
    assert b2 == b1

    # Different user (Bob) must miss and get Bob's private copy
    st, h3, sc3, b3 = req(PROXY_PORT, "/private", headers={"Cookie": f"PHPSESSID={bob}", "X-Test-User": "bob"})
    assert st == 200 and h3["x-nolsc-cache"] == "miss"
    assert "user=bob" in b3.decode()
    assert "user=alice" in b2.decode()

    # Even with same nolsc_priv cookie, changing PHPSESSID rotates private namespace!
    st, h4, _sc, b4 = req(PROXY_PORT, "/private", headers={"Cookie": f"PHPSESSID={charlie}; {priv_cookie_a}", "X-Test-User": "charlie"})
    assert st == 200 and h4["x-nolsc-cache"] == "miss"
    assert "user=charlie" in b4.decode()

    # no-vary private must HIT on repeat (stored under the empty vary
    # tuple), even when UA/Accept change between requests.
    nv_user = f"nv{uniq}"
    st, hn1, _sc, bn1 = req(PROXY_PORT, "/novary-private",
                            headers={"Cookie": f"PHPSESSID={nv_user}", "User-Agent": "DesktopBrowser",
                                     "Accept": "text/html"})
    assert st == 200 and hn1["x-nolsc-cache"] == "miss" and "render=#1" in bn1.decode()
    st, hn2, _sc, bn2 = req(PROXY_PORT, "/novary-private",
                            headers={"Cookie": f"PHPSESSID={nv_user}", "User-Agent": "MobileBrowser",
                                     "Accept": "image/webp"})
    assert st == 200 and hn2["x-nolsc-cache"] == "hit" and bn2 == bn1


def test_04_protocol_precedence_and_std_http():
    print("-> [4/12] LiteSpeed override precedence & pure Standard HTTP...")
    reset_all()
    st, h1, _sc, b1 = req(PROXY_PORT, "/override")
    assert st == 200 and h1["x-nolsc-cache"] == "miss"
    st, h2, _sc, b2 = req(PROXY_PORT, "/override")
    assert st == 200 and h2["x-nolsc-cache"] == "hit" and b2 == b1

    # Standard HTTP (s-maxage, Vary: Accept-Language, Surrogate-Key)
    st, hs1, _sc, bs1 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert st == 200 and hs1["x-nolsc-cache"] == "miss" and "lang=en-US" in bs1.decode()
    st, hs2, _sc, bs2 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert st == 200 and hs2["x-nolsc-cache"] == "hit" and bs2 == bs1
    st, hs3, _sc, bs3 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "fr-FR"})
    assert st == 200 and hs3["x-nolsc-cache"] == "miss" and "lang=fr-FR" in bs3.decode()

    # Purge via Surrogate-Key tag
    st, _rh, res = admin_req("/_nolsc/api/v1/purge", "POST", {"vhost": "localhost", "tags": ["std-item-9"]})
    assert st == 200 and res["ok"]
    st, hs4, _sc, _bs4 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert hs4["x-nolsc-cache"] == "miss"

    # Effective scheme from X-Forwarded-Proto (TLS terminator in front):
    # https-forwarded requests key separately from plain http ones.
    fp = {"X-Forwarded-Proto": "https"}
    st, hf1, _sc, bf1 = req(PROXY_PORT, "/public", headers=fp)
    assert st == 200 and hf1["x-nolsc-cache"] == "miss" and "Public Page #1" in bf1.decode()
    st, hf2, _sc, bf2 = req(PROXY_PORT, "/public", headers=fp)
    assert hf2["x-nolsc-cache"] == "hit" and bf2 == bf1
    st, hf3, _sc, bf3 = req(PROXY_PORT, "/public")
    assert hf3["x-nolsc-cache"] == "miss" and "Public Page #2" in bf3.decode()

    # Forwarded client-IP headers reach the origin (effective X-Real-IP
    # via map) and drive IP allowlists (admin gate sees XFF client).
    st, _he, _sc, be = req(PROXY_PORT, "/echo-ip", headers={
        "X-Real-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.7",
        "X-Forwarded-Proto": "https"})
    de = json.loads(be.decode())
    assert de["x_real_ip"] == "203.0.113.7", de
    assert de["x_forwarded_for"] and de["x_forwarded_for"].startswith("203.0.113.7"), de
    assert de["x_forwarded_proto"] == "https", de
    st, _ha, _sc, ba = req(ADMIN_PORT, "/_nolsc/api/v1/stats", headers={
        "Authorization": f"Bearer {ADMIN_TOKEN}", "X-Forwarded-For": "203.0.113.9"})
    assert st == 401 and b"ip not allowed" in ba, \
        f"admin gate must evaluate effective (forwarded) client IP, got {st} {ba[:80]}"


def test_05_dynamic_vary():
    print("-> [5/12] Dynamic Vary (X-LiteSpeed-Vary: cookie=currency, Mobile UA, WebP)...")
    reset_all()
    st, h1, _sc, b1 = req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD", "User-Agent": "DesktopBrowser"})
    assert st == 200 and h1["x-nolsc-cache"] == "miss" and "cur=USD" in b1.decode()
    st, h2, _sc, _ = req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD", "User-Agent": "DesktopBrowser"})
    assert h2["x-nolsc-cache"] == "hit"

    st, h3, _sc, b3 = req(PROXY_PORT, "/vary", headers={"Cookie": "currency=EUR", "User-Agent": "DesktopBrowser"})
    assert h3["x-nolsc-cache"] == "miss" and "cur=EUR" in b3.decode()

    st, h4, _sc, _ = req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD", "User-Agent": "Mozilla/5.0 (iPhone; Mobile)"})
    assert h4["x-nolsc-cache"] == "miss"

    st, h5, _sc, _ = req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD", "User-Agent": "DesktopBrowser", "Accept": "image/webp"})
    assert h5["x-nolsc-cache"] == "miss"


def test_06_large_blob_disk_storage():
    print("-> [6/12] Large (>100KB) external disk blob storage & integrity...")
    reset_all()
    st, h1, _sc, b1 = req(PROXY_PORT, "/large")
    assert st == 200 and h1["x-nolsc-cache"] == "miss" and len(b1) > 100_000
    st, h2, _sc, b2 = req(PROXY_PORT, "/large")
    assert st == 200 and h2["x-nolsc-cache"] == "hit" and b2 == b1


def test_07_smart_purges_and_auth():
    print("-> [7/12] Tag, prefix, URL, POST-header purges & Admin API auth...")
    reset_all()
    req(PROXY_PORT, "/public")
    req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD"})

    # Reject unauthenticated Admin API call
    st_unauth, _h, _res = admin_req("/_nolsc/api/v1/purge", "POST", {"all": True}, token="wrong-token")
    assert st_unauth == 401

    # Prefix purge: cat_* invalidates both cat_news (/public) and cat_shop (/vary)
    st, _h, res = admin_req("/_nolsc/api/v1/purge", "POST", {"vhost": "localhost", "prefixes": ["cat_"]})
    assert st == 200 and res["ok"]
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "miss"
    assert req(PROXY_PORT, "/vary", headers={"Cookie": "currency=USD"})[1]["x-nolsc-cache"] == "miss"

    # Re-warm and verify POST response X-LiteSpeed-Purge auto-executes
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "hit"
    st_p, hp, _sc, _bp = req(PROXY_PORT, "/wp-save?purge=public,tag=post-1", method="POST", body=b"x=1")
    assert st_p == 200
    assert "x-litespeed-purge" not in hp
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "miss"

    # Stock LSCache plugins (7.x) also deliver purges via X-LiteSpeed-Purge2:
    # must execute like Purge and be stripped from the client response.
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "hit"
    st_p, hp, _sc, _bp = req(PROXY_PORT, "/wp-save?purge2=public,tag=post-1", method="POST", body=b"x=1")
    assert st_p == 200
    assert "x-litespeed-purge2" not in hp
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "miss"


def test_08_stampede_and_swr():
    print("-> [8/12] Cache stampede lock (20 concurrent misses -> 1 origin hit) & SWR...")
    reset_all()

    def fetch_slow(_i):
        return req(PROXY_PORT, "/slow")

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(fetch_slow, range(20)))

    assert all(r[0] == 200 for r in results)
    assert origin_stats().get("slow") == 1, f"expected 1 origin hit, got {origin_stats()}"

    # Stale purge -> immediate stale response + background async revalidate
    st, _h, _res = admin_req("/_nolsc/api/v1/purge", "POST", {
        "vhost": "localhost", "tags": ["slow-tag"], "mode": "stale"
    })
    assert st == 200
    st, hs, _sc, bs = req(PROXY_PORT, "/slow")
    assert st == 200 and hs["x-nolsc-cache"] == "stale"
    assert "Slow render #1" in bs.decode()

    # Wait briefly for background SWR timer to finish origin slow call (0.35s)
    time.sleep(0.8)
    st, hf, _sc, bf = req(PROXY_PORT, "/slow")
    assert st == 200 and hf["x-nolsc-cache"] == "hit"
    assert "Slow render #2" in bf.decode()

    # SWR loopback is HTTP; origin must still see the original https scheme.
    fp = {"X-Forwarded-Proto": "https"}
    st, hp1, _sc, bp1 = req(PROXY_PORT, "/echo-proto", headers=fp)
    dp1 = json.loads(bp1.decode())
    assert st == 200 and hp1["x-nolsc-cache"] == "miss" and dp1["x_forwarded_proto"] == "https", dp1
    st, _rh, res = admin_req("/_nolsc/api/v1/purge", "POST", {
        "vhost": "localhost", "tags": ["echo-proto"], "mode": "stale"
    })
    assert st == 200 and res["ok"]
    st, hps, _sc, bps = req(PROXY_PORT, "/echo-proto", headers=fp)
    assert st == 200 and hps["x-nolsc-cache"] == "stale"
    dp_hit = None
    for _ in range(30):
        time.sleep(0.2)
        st, hph, _sc, bph = req(PROXY_PORT, "/echo-proto", headers=fp)
        dp_hit = json.loads(bph.decode())
        if hph["x-nolsc-cache"] == "hit" and dp_hit.get("n", 0) > dp1["n"]:
            break
    assert dp_hit and dp_hit["x_forwarded_proto"] == "https", dp_hit
    assert dp_hit["n"] > dp1["n"], dp_hit


def test_09_parallel_esi():
    print("-> [9/12] Parallel ESI (public outer + public/private/nocache/remove/onerror)...")
    reset_all()
    t0 = time.time()
    st, h1, _sc, b1 = req(PROXY_PORT, "/esi-page", headers={"Cookie": "PHPSESSID=userA"})
    elapsed = time.time() - t0
    txt1 = b1.decode()
    assert st == 200 and h1["x-nolsc-cache"] == "miss"
    assert "Outer #1" in txt1
    assert "SECRET_FALLBACK" not in txt1
    assert "ignored comment" not in txt1
    assert "PUB_FRAG_1#1" in txt1
    assert "PUB_FRAG_2#1" in txt1
    assert "PRIV_FRAG_user=userA#1" in txt1
    assert "NOCACHE_FRAG#1" in txt1
    # Parallel fragments slept 150ms each, should complete well under 0.35s combined
    assert elapsed < 0.35, f"ESI fragments did not run in parallel ({elapsed:.3f}s)"

    # User B hits outer public cache ("Outer #1") AND public fragments ("#1"),
    # gets User B's private fragment AND fresh nocache fragment ("#2")!
    st, h2, _sc, b2 = req(PROXY_PORT, "/esi-page", headers={"Cookie": "PHPSESSID=userB"})
    txt2 = b2.decode()
    assert st == 200 and h2["x-nolsc-cache"] == "hit"
    assert "Outer #1" in txt2
    assert "PUB_FRAG_1#1" in txt2
    assert "PUB_FRAG_2#1" in txt2
    assert "PRIV_FRAG_user=userB#2" in txt2
    assert "NOCACHE_FRAG#2" in txt2

    # ESI must also assemble on bypassed + non-cacheable responses:
    # assembly follows the origin ESI headers, storage follows the
    # normal cache directives, independent of request-bypass reasons.
    print("   -> ESI on bypass-cookie, bypass-URI, no-cache, bare esi=on, private...")
    reset_all()

    # (a) Bypass cookie (wordpress_logged_in_*): lookup skipped (fresh
    # outer every time) but assembled + stored per public headers.
    wp_cookie = {"Cookie": "wordpress_logged_in_abc=1"}
    st, hb1, _sc, bb1 = req(PROXY_PORT, "/esi-page", headers=wp_cookie)
    txtb1 = bb1.decode()
    assert st == 200 and "Outer #1" in txtb1 and "PUB_FRAG_1#1" in txtb1
    assert "NOCACHE_FRAG#1" in txtb1 and "SECRET_FALLBACK" not in txtb1
    assert "<esi:" not in txtb1 and "<!--esi" not in txtb1
    st, hb2, _sc, bb2 = req(PROXY_PORT, "/esi-page", headers=wp_cookie)
    assert "Outer #2" in bb2.decode() and "<esi:" not in bb2.decode()
    # Non-bypass client now HITs the outer stored by the bypassed fetch,
    # with fragments still assembled fresh (nocache hole increments).
    st, hb3, _sc, bb3 = req(PROXY_PORT, "/esi-page")
    txtb3 = bb3.decode()
    assert hb3["x-nolsc-cache"] == "hit" and "Outer #2" in txtb3
    assert "PUB_FRAG_1#1" in txtb3 and "<esi:" not in txtb3

    # (b) Bypass URI pattern (^/wp-admin): assembled, lookup skipped.
    st, hw1, _sc, bw1 = req(PROXY_PORT, "/wp-admin/esi-page")
    assert st == 200 and "OuterAdmin #1" in bw1.decode() and "PUB_FRAG_3#1" in bw1.decode()
    assert "<esi:" not in bw1.decode()
    st, hw2, _sc, bw2 = req(PROXY_PORT, "/wp-admin/esi-page")
    assert "OuterAdmin #2" in bw2.decode() and "<esi:" not in bw2.decode()

    # (c) no-cache,esi=on outer: assembled every time, never stored.
    # (Fragment counter is shared with /esi-page above, so compare
    # relative increments instead of absolute numbers.)
    st, hn1, _sc, bn1 = req(PROXY_PORT, "/esi-page-nocache")
    txtn1 = bn1.decode()
    assert "OuterNC #1" in txtn1 and "NOCACHE_FRAG#" in txtn1 and "<esi:" not in txtn1
    assert hn1["x-nolsc-cache"] == "bypass"
    fragn1 = txtn1.split("NOCACHE_FRAG#")[1].split("<")[0]
    st, hn2, _sc, bn2 = req(PROXY_PORT, "/esi-page-nocache")
    txtn2 = bn2.decode()
    assert "OuterNC #2" in txtn2 and "<esi:" not in txtn2
    assert txtn2.split("NOCACHE_FRAG#")[1].split("<")[0] == str(int(fragn1) + 1)
    assert hn2["x-nolsc-cache"] == "bypass"

    # (d) Bare esi=on (no scope/TTL, default_ttl=0): assembled, not stored;
    # the cacheable fragment is still cached (#1 on both requests).
    st, hba1, _sc, bba1 = req(PROXY_PORT, "/esi-page-bare")
    assert "OuterBare #1" in bba1.decode() and "PUB_FRAG_9#1" in bba1.decode()
    assert "<esi:" not in bba1.decode()
    st, hba2, _sc, bba2 = req(PROXY_PORT, "/esi-page-bare")
    assert "OuterBare #2" in bba2.decode() and "PUB_FRAG_9#1" in bba2.decode()
    assert hba2["x-nolsc-cache"] == "bypass"

    # (e) private,esi=on outer under a bypass cookie: per-user private
    # storage + assembly, then a private HIT for the same user.
    # (Unique per-run users: deterministic private scopes survive
    # reset_all's public-only purge across runs within TTL.)
    uniq_e = str(int(time.time() * 1000))[-8:]
    ua_e, ub_e = f"userA{uniq_e}", f"userB{uniq_e}"
    st, hp1, _sc, bp1 = req(PROXY_PORT, "/esi-page-private",
                            headers={"Cookie": f"PHPSESSID={ua_e}; wordpress_logged_in_x=1"})
    txtp1 = bp1.decode()
    assert "OuterPriv #1" in txtp1 and f"PRIV_FRAG_user={ua_e}#" in txtp1 and "<esi:" not in txtp1
    fragpa = txtp1.split(f"PRIV_FRAG_user={ua_e}#")[1].split("<")[0]
    st, hp2, _sc, bp2 = req(PROXY_PORT, "/esi-page-private",
                            headers={"Cookie": f"PHPSESSID={ub_e}; wordpress_logged_in_x=1"})
    txtp2 = bp2.decode()
    assert "OuterPriv #2" in txtp2 and "<esi:" not in txtp2
    assert txtp2.split(f"PRIV_FRAG_user={ub_e}#")[1].split("<")[0] == str(int(fragpa) + 1)
    # Private scope folds every CMS cookie present (key.lua), so the
    # wp-cookie scope differs from the PHPSESSID-only scope: first
    # PHPSESSID-only fetch misses (#3), the repeat with the identical
    # cookie set HITs the private outer + fragment.
    st, hp3, scp3, bp3 = req(PROXY_PORT, "/esi-page-private",
                             headers={"Cookie": f"PHPSESSID={ua_e}"})
    txtp3 = bp3.decode()
    assert "OuterPriv #3" in txtp3 and f"PRIV_FRAG_user={ua_e}#" in txtp3 and "<esi:" not in txtp3
    fragpa2 = txtp3.split(f"PRIV_FRAG_user={ua_e}#")[1].split("<")[0]
    # Round-trip the issued nolsc_priv cookie (as in test_03): it signs
    # the same deterministic id, so the scope (and fragment entry) is
    # identical with or without the cookie -- fragment HITs as-is.
    priv_cookie_p = next((c.split(";", 1)[0] for c in scp3 if c.startswith("nolsc_priv=")), None)
    assert priv_cookie_p, "private esi=on response must issue nolsc_priv cookie"
    st, hp4, _sc, bp4 = req(PROXY_PORT, "/esi-page-private",
                            headers={"Cookie": f"PHPSESSID={ua_e}; {priv_cookie_p}"})
    txtp4 = bp4.decode()
    assert hp4["x-nolsc-cache"] == "hit" and "OuterPriv #3" in txtp4
    assert txtp4.split(f"PRIV_FRAG_user={ua_e}#")[1].split("<")[0] == fragpa2
    assert "<esi:" not in txtp4

    # (f) Stale ESI fragment must background-revalidate (SWR from inside
    # the subrequest), exactly like a stale main response: outer stays
    # HIT while the short-TTL fragment refreshes behind the scenes.
    st, hsf1, _sc, bsf1 = req(PROXY_PORT, "/esi-page-shortfrag")
    assert "OuterSF #1" in bsf1.decode() and "SHORT_FRAG#1" in bsf1.decode()
    time.sleep(1.3)  # fragment ttl=1 expires; default SWR window applies
    st, hsf2, _sc, bsf2 = req(PROXY_PORT, "/esi-page-shortfrag")
    txtsf2 = bsf2.decode()
    assert hsf2["x-nolsc-cache"] == "hit" and "OuterSF #1" in txtsf2
    assert "SHORT_FRAG#1" in txtsf2  # stale fragment served immediately
    # Poll briefly: the background revalidate timer must refresh the
    # fragment without waiting for SWR expiry (fixed sleeps are flaky
    # under load; absence of revalidation times out and fails).
    txtsf3 = ""
    for _ in range(30):
        time.sleep(0.2)
        st, hsf3, _sc, bsf3 = req(PROXY_PORT, "/esi-page-shortfrag")
        txtsf3 = bsf3.decode()
        assert hsf3["x-nolsc-cache"] == "hit" and "OuterSF #1" in txtsf3
        if "SHORT_FRAG#2" in txtsf3:
            break
    assert "SHORT_FRAG#2" in txtsf3, f"stale fragment was not revalidated: {txtsf3[:120]}"

    # (g) Outermost ESI responses stream: headers + literal prefix arrive
    # long before the 600ms fragment resolves, identity-encoded despite
    # the gzip offer, with the fully assembled body in the end. Second
    # request exercises the streamed HIT path.
    reset_all()
    ttfb, hstream, bstream = raw_req(PROXY_PORT, "/esi-page-slowfrag")
    txtstream = bstream.decode()
    assert ttfb is not None and ttfb < 0.3, f"ESI response not streamed (ttfb={ttfb})"
    assert "content-encoding" not in hstream, "streamed ESI must be identity"
    assert "SlowOuter #1 PREFIX" in txtstream and "SLOW_FRAG#1" in txtstream
    assert "SUFFIX" in txtstream and "<esi:" not in txtstream
    ttfb2, hstream2, bstream2 = raw_req(PROXY_PORT, "/esi-page-slowfrag")
    txtstream2 = bstream2.decode()
    assert hstream2.get("x-nolsc-cache") == "hit" and ttfb2 < 0.3
    assert "SlowOuter #1 PREFIX" in txtstream2 and "SLOW_FRAG#1" in txtstream2
    assert "content-encoding" not in hstream2

    # (h) Request coalescing: identical <esi:include>s in one page must
    # fetch exactly once (here: no-cache fragment, so origin counter is
    # ground truth), in both streamed (outermost) and buffered (nested
    # fragment) assembly contexts.
    reset_all()
    st, hd1, _sc, bd1 = req(PROXY_PORT, "/esi-page-dup")
    txtd1 = bd1.decode()
    assert st == 200 and "DupOuter #1" in txtd1 and "<esi:" not in txtd1
    assert txtd1.count("DUP_FRAG#1") == 3, txtd1[:200]
    assert origin_stats().get("esi-frag-dup") == 1, origin_stats()
    # Outer HIT: assembly re-runs, coalescing still fetches the no-cache
    # fragment exactly once per assembly (#2, three occurrences).
    st, hd2, _sc, bd2 = req(PROXY_PORT, "/esi-page-dup")
    txtd2 = bd2.decode()
    assert txtd2.count("DUP_FRAG#2") == 3 and origin_stats().get("esi-frag-dup") == 2
    # Nested: /esi-page-dup assembled inside a fragment (buffered path).
    st, hd3, _sc, bd3 = req(PROXY_PORT, "/esi-page-dupouter")
    txtd3 = bd3.decode()
    assert "DupOuterOuter #1" in txtd3 and "<esi:" not in txtd3
    assert txtd3.count("DUP_FRAG#3") == 3, txtd3[:200]
    assert origin_stats().get("esi-frag-dup") == 3

    # (i) Private ESI fragments must HIT on re-assembly even when the
    # client never sends/round-trips nolsc_priv (fragments are
    # subrequests; no cookie is ever issued for them). The private
    # scope must be a deterministic function of the CMS cookies.
    reset_all()
    uniq = str(int(time.time() * 1000))[-8:]
    ua, ub = f"userA{uniq}", f"userB{uniq}"
    st, hq1, _sc, bq1 = req(PROXY_PORT, "/esi-page", headers={"Cookie": f"PHPSESSID={ua}"})
    txtq1 = bq1.decode()
    assert f"PRIV_FRAG_user={ua}#1" in txtq1 and "<esi:" not in txtq1
    st, hq2, _sc, bq2 = req(PROXY_PORT, "/esi-page", headers={"Cookie": f"PHPSESSID={ua}"})
    txtq2 = bq2.decode()
    assert hq2["x-nolsc-cache"] == "hit" and f"PRIV_FRAG_user={ua}#1" in txtq2, txtq2[:200]
    assert origin_stats().get("esi-priv") == 1, origin_stats()
    # Different user still misses and gets their own private fragment.
    st, hq3, _sc, bq3 = req(PROXY_PORT, "/esi-page", headers={"Cookie": f"PHPSESSID={ub}"})
    assert f"PRIV_FRAG_user={ub}#2" in bq3.decode()

    # (j) Cookie-less (guest) private fragments: the outer handler
    # resolves a priv session, injects it into fragment subrequests,
    # and issues nolsc_priv on the outer response; presenting that
    # cookie on the next assembly HITs the private fragment.
    reset_all()
    st, hj1, scj1, bj1 = req(PROXY_PORT, "/esi-page")
    txtj1 = bj1.decode()
    assert "PRIV_FRAG_user=guest#1" in txtj1 and "<esi:" not in txtj1
    priv_j = next((c.split(";", 1)[0] for c in scj1 if c.startswith("nolsc_priv=")), None)
    assert priv_j, "guest ESI assembly must issue nolsc_priv on outer response"
    st, hj2, _sc, bj2 = req(PROXY_PORT, "/esi-page", headers={"Cookie": priv_j})
    txtj2 = bj2.decode()
    assert hj2["x-nolsc-cache"] == "hit" and "PRIV_FRAG_user=guest#1" in txtj2, txtj2[:200]
    assert origin_stats().get("esi-priv") == 1, origin_stats()


def test_10_php_fastcgi():
    print("-> [10/12] Direct PHP-FPM FastCGI caching, LSCACHE_ADV_CACHE, ESI & Purge...")
    reset_all()
    st, h1, _sc, b1 = req(FCGI_PORT, "/hello-php")
    assert st == 200 and h1["x-nolsc-cache"] == "miss"
    d1 = json.loads(b1.decode())
    assert d1["lscache_adv_cache"] == "1"
    assert d1["http_x_lscache"] == "on,crawler,esi"
    assert d1["render_count"] == 1

    st, h2, _sc, b2 = req(FCGI_PORT, "/hello-php")
    assert st == 200 and h2["x-nolsc-cache"] == "hit"
    d2 = json.loads(b2.decode())
    assert d2["render_count"] == 1  # PHP-FPM was bypassed!

    # PHP POST purge trigger
    st_p, _hp, _sc, _bp = req(FCGI_PORT, "/purge?tag=php-home", method="POST", body=b"{}")
    assert st_p == 200
    st, h3, _sc, b3 = req(FCGI_PORT, "/hello-php")
    assert h3["x-nolsc-cache"] == "miss"
    assert json.loads(b3.decode())["render_count"] == 2

    # PHP FastCGI + ESI
    st, he1, _sc, be1 = req(FCGI_PORT, "/esi-page")
    assert st == 200 and "PHP Outer #" in be1.decode() and "PHP_DYNAMIC_HOLE#" in be1.decode()
    st, he2, _sc, be2 = req(FCGI_PORT, "/esi-page")
    assert st == 200 and he2["x-nolsc-cache"] == "hit"
    assert be1.decode().split("PHP_DYNAMIC_HOLE#")[0] == be2.decode().split("PHP_DYNAMIC_HOLE#")[0]
    assert be1.decode().split("PHP_DYNAMIC_HOLE#")[1] != be2.decode().split("PHP_DYNAMIC_HOLE#")[1]

    # FastCGI: ESI assembly on bypassed (logged-in cookie) and
    # non-cacheable (no-cache,esi=on) responses.
    st, hbp, _sc, bbp = req(FCGI_PORT, "/esi-page", headers={"Cookie": "wordpress_logged_in_x=1"})
    assert st == 200 and "PHP Outer #" in bbp.decode() and "PHP_DYNAMIC_HOLE#" in bbp.decode()
    assert "<esi:" not in bbp.decode()
    st, hnc1, _sc, bnc1 = req(FCGI_PORT, "/esi-page-nocache")
    assert st == 200 and "PHP OuterNC #" in bnc1.decode() and "PHP_DYNAMIC_HOLE#" in bnc1.decode()
    assert "<esi:" not in bnc1.decode() and hnc1["x-nolsc-cache"] == "bypass"
    st, hnc2, _sc, bnc2 = req(FCGI_PORT, "/esi-page-nocache")
    assert "PHP OuterNC #" in bnc2.decode() and "<esi:" not in bnc2.decode()
    assert bnc1.decode().split("PHP OuterNC #")[1] != bnc2.decode().split("PHP OuterNC #")[1]

    # FastCGI echo: effective forwarded IP/proto params reach PHP.
    st, _hep, _sc, bep = req(FCGI_PORT, "/echo-ip", headers={
        "X-Real-IP": "203.0.113.7", "X-Forwarded-For": "203.0.113.7",
        "X-Forwarded-Proto": "https"})
    dep = json.loads(bep.decode())
    assert dep["x_real_ip"] == "203.0.113.7", dep
    assert dep["x_forwarded_for"] == "203.0.113.7", dep
    assert dep["x_forwarded_proto"] == "https", dep
    assert dep["request_scheme"] == "https", dep
    assert dep["https"] == "on", dep


def test_11_crawler_metrics_and_cli():
    print("-> [11/12] Sitemap Crawler, Prometheus /metrics, Inspector & nolsc-cli...")
    reset_all()
    st, _h, res = admin_req("/_nolsc/api/v1/crawler/start", "POST", {
        "sitemap_url": "http://127.0.0.1:8080/sitemap.xml",
        "vhost": "localhost",
    })
    assert st == 202 and res["ok"]

    for _ in range(30):
        st, _h, cst = admin_req("/_nolsc/api/v1/crawler/status")
        if cst["crawler"]["status"] == "completed":
            break
        time.sleep(0.2)
    assert cst["crawler"]["status"] == "completed"
    assert cst["crawler"]["warmed"] >= 2

    assert req(PROXY_PORT, "/crawl-1")[1]["x-nolsc-cache"] == "hit"
    assert req(PROXY_PORT, "/crawl-2")[1]["x-nolsc-cache"] == "hit"

    # Prometheus /metrics
    st, _h, _sc, raw_m = req(ADMIN_PORT, "/metrics")
    mtxt = raw_m.decode()
    assert st == 200
    assert "nolsc_requests_total{" in mtxt
    assert "nolsc_storage_bytes{" in mtxt
    assert "nolsc_purges_total{" in mtxt

    # CLI check
    cli = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../bin/nolsc-cli"))
    out = subprocess.check_output([cli, "stats"], text=True)
    assert '"ok":true' in out
    insp = subprocess.check_output([cli, "inspect", "http://localhost:8080/crawl-1"], text=True)
    assert '"validity":"fresh"' in insp


def test_12_restart_persistence():
    print("-> [12/12] LMDB + Disk persistence & purge epoch survival across container restart...")
    reset_all()
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "miss"
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "hit"
    assert req(PROXY_PORT, "/override")[1]["x-nolsc-cache"] == "miss"

    # Purge /override before restart
    admin_req("/_nolsc/api/v1/purge", "POST", {"vhost": "localhost", "tags": ["override-1"]})

    compose_file = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../docker/docker-compose.yml"))
    subprocess.check_call(["docker", "compose", "-f", compose_file, "restart", "nolsc"])
    wait_ready()

    # /public must STILL be a HIT from LMDB/disk, and /override must STILL be purged (MISS)!
    assert req(PROXY_PORT, "/public")[1]["x-nolsc-cache"] == "hit"
    assert req(PROXY_PORT, "/override")[1]["x-nolsc-cache"] == "miss"


def test_ncl_builtin_isolation():
    print("-> [NCL:builtin] Pure Standard HTTP isolation (zero LiteSpeed behavior)...")
    reset_all()
    # /public only sets X-LiteSpeed-Cache-Control: public,max-age=60 -> must NOT cache in builtin
    st, h1, _sc, _b1 = req(PROXY_PORT, "/public")
    assert st == 200
    assert "x-litespeed-cache" not in h1, f"builtin must not emit X-LiteSpeed-Cache: {h1}"
    assert h1.get("x-nolsc-cache") == "bypass", f"builtin must ignore X-LiteSpeed-Cache-Control: {h1}"
    st, h2, _sc, _b2 = req(PROXY_PORT, "/public")
    assert st == 200 and h2.get("x-nolsc-cache") == "bypass"

    # Standard HTTP (/std-http: Cache-Control s-maxage, Surrogate-Key, Vary) MUST still work
    st, hs1, _sc, bs1 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert st == 200 and hs1["x-nolsc-cache"] == "miss" and "lang=en-US" in bs1.decode()
    assert "x-litespeed-cache" not in hs1
    st, hs2, _sc, bs2 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert st == 200 and hs2["x-nolsc-cache"] == "hit" and bs2 == bs1
    st, hs3, _sc, _bs3 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "fr-FR"})
    assert st == 200 and hs3["x-nolsc-cache"] == "miss"

    # Purge via Surrogate-Key tag still works in builtin
    st, _rh, res = admin_req("/_nolsc/api/v1/purge", "POST", {"vhost": "localhost", "tags": ["std-item-9"]})
    assert st == 200 and res["ok"]
    st, hs4, _sc, _bs4 = req(PROXY_PORT, "/std-http", headers={"Accept-Language": "en-US"})
    assert hs4["x-nolsc-cache"] == "miss"

    # FastCGI: LSCACHE_ADV_CACHE and HTTP_X_LSCACHE must NOT be sent upstream in builtin mode
    st, hf, _sc, bf = req(FCGI_PORT, "/hello-php")
    assert st == 200
    df = json.loads(bf.decode())
    assert not df.get("lscache_adv_cache"), f"builtin must not send LSCACHE_ADV_CACHE: {df}"
    assert not df.get("http_x_lscache"), f"builtin must not send HTTP_X_LSCACHE: {df}"
    print("NCL BUILTIN ISOLATION SUITE PASSED!")


def test_ncl_custom_vcl_lifecycle():
    print("-> [NCL:custom] Full VCL lifecycle, extends='litespeed', restart/retry & body mutation...")
    reset_all()
    # ncl_recv -> synth + ncl_synth header
    st, hs, _sc, bs = req(PROXY_PORT, "/vcl-synth")
    assert st == 418 and hs.get("x-ncl-synth") == "1", f"expected 418 synth: {st} {hs}"
    assert "Teapot" in bs.decode()

    # ncl_recv -> restart (bounded by ncl_max_restarts -> 503)
    st, _hr, _sc, br = req(PROXY_PORT, "/vcl-restart")
    assert st == 503 and "Too many restarts" in br.decode(), f"expected 503 restart bound: {st} {br}"

    # ncl_recv -> pipe + ncl_pipe_response
    st, hp, _sc, _bp = req(PROXY_PORT, "/vcl-pipe")
    assert st == 404 or st == 200
    assert hp.get("x-ncl-pipe-response") == "1", f"expected X-NCL-Pipe-Response: {hp}"

    # ncl_recv -> purge -> ncl_purge -> ncl_synth (engine emits JSON purge body when synth_state.body is nil)
    st, hpg, _sc, bpg = req(PROXY_PORT, "/vcl-purge", method="PURGE")
    assert st == 200 and hpg.get("x-ncl-synth") == "1"
    purge_data = json.loads(bpg.decode())
    assert purge_data.get("ok") is True and purge_data.get("url") == "/vcl-purge", f"unexpected purge body: {purge_data}"

    # ncl_hash (X-Tier splits cache key) + ncl_backend_response + ncl_deliver + extends=litespeed
    st, h1, _sc, b1 = req(PROXY_PORT, "/public", headers={"X-Tier": "free"})
    assert st == 200 and h1["x-nolsc-cache"] == "miss"
    assert h1.get("x-ncl-custom") == "ok"
    assert h1.get("x-ncl-backend-response") == "1"
    assert h1.get("x-litespeed-cache") == "miss"  # extends="litespeed"

    st, h2, _sc, b2 = req(PROXY_PORT, "/public", headers={"X-Tier": "free"})
    assert st == 200 and h2["x-nolsc-cache"] == "hit" and b2 == b1
    assert h2.get("x-litespeed-cache") == "hit"

    # Different X-Tier -> separate cache entry (MISS)
    st, h3, _sc, _b3 = req(PROXY_PORT, "/public", headers={"X-Tier": "pro"})
    assert st == 200 and h3["x-nolsc-cache"] == "miss"

    # ncl_hit -> pass override via X-Force-Pass
    st, hfp, _sc, _bfp = req(PROXY_PORT, "/public", headers={"X-Tier": "free", "X-Force-Pass": "1"})
    assert st == 200 and hfp.get("x-ncl-custom") == "ok"

    # ncl_deliver header-only preserves gzip edge variant
    st, hgz, _sc, raw_gz = req(PROXY_PORT, "/public", headers={"X-Tier": "free", "Accept-Encoding": "gzip"})
    assert st == 200 and hgz["x-nolsc-cache"] == "hit" and hgz.get("content-encoding") == "gzip"
    assert "Public Page #1" in gzip.decompress(raw_gz).decode()

    # ncl_deliver body mutation appends marker and serves identity
    st, hmut, _sc, bmut = req(PROXY_PORT, "/public", headers={"X-Tier": "free", "X-Mutate-Body": "1", "Accept-Encoding": "gzip"})
    assert st == 200 and "<!--NCL-->" in bmut.decode() and "content-encoding" not in hmut

    # ncl_backend_response retry
    st, hrt, _sc, _brt = req(PROXY_PORT, "/vcl-retry", headers={"X-Retry-Key": "e2e-1"})
    assert hrt.get("x-ncl-retried") == "2", f"expected retry count 2: {hrt}"

    # Audit regression 1: ncl_hit returning "miss" must NOT infinite-loop
    st, h_hm, _sc, b_hm = req(PROXY_PORT, "/public", headers={"X-Tier": "free", "X-Force-Miss": "1"})
    assert st == 200 and h_hm["x-nolsc-cache"] == "miss", f"expected ncl_hit->miss refresh: {st} {h_hm}"
    assert "Public Page #" in b_hm.decode()

    # Audit regression 2: hash_data is additive (/override with same X-Tier must NOT collide with /public)
    st, h_ov, _sc, b_ov = req(PROXY_PORT, "/override", headers={"X-Tier": "free"})
    assert st == 200 and h_ov["x-nolsc-cache"] == "miss" and "Override #" in b_ov.decode()

    # Audit regression 3: ncl_backend_fetch returning "fetch" early still sends LiteSpeed FastCGI params
    st, h_php, _sc, b_php = req(FCGI_PORT, "/hello-php")
    assert st == 200
    d_php = json.loads(b_php.decode())
    assert d_php.get("lscache_adv_cache") == "1" and d_php.get("http_x_lscache") == "on,crawler,esi", d_php

    # Audit regression 4: req.uri rewrite in ncl_recv and bereq.uri rewrite in ncl_backend_fetch
    st, _hrr, _sc, b_rr = req(PROXY_PORT, "/vcl-rewrite-recv")
    assert st == 200 and "Public Page #" in b_rr.decode()
    st, _hrb, _sc, b_rb = req(PROXY_PORT, "/vcl-rewrite-bereq")
    assert st == 200 and "Public Page #" in b_rb.decode()

    # Audit regression 5: beresp.status override + ncl_backend_error synth
    st, _hos, _sc, _bos = req(PROXY_PORT, "/public", headers={"X-Tier": "status-test", "X-Override-Status": "1"})
    assert st == 201, f"expected overridden beresp.status=201, got {st}"
    st, h_be, _sc, b_be = req(PROXY_PORT, "/esi-frag-fail")
    assert st == 503 and "CUSTOM_ERR_500" in b_be.decode(), f"expected ncl_backend_error synth: {st} {b_be}"
    assert h_be.get("x-nolsc-cache") == "synth" and h_be.get("x-litespeed-cache") == "miss"

    # Audit regression 6: synth & pipe carry status headers + X-LiteSpeed-Cache
    assert hs.get("x-nolsc-cache") == "synth" and hs.get("x-litespeed-cache") == "miss"
    assert hp.get("x-nolsc-cache") == "bypass" and hp.get("x-litespeed-cache") == "miss"

    # Audit regression 7: Admin NCL hot-reload endpoint
    st_rl, _hrl, res_rl = admin_req("/_nolsc/api/v1/ncl/reload", "POST", {})
    assert st_rl == 200 and res_rl.get("ok") is True and res_rl.get("generation", 0) >= 1

    print("NCL CUSTOM VCL LIFECYCLE SUITE PASSED!")


def main():
    wait_ready()
    mode = os.environ.get("NOLSC_E2E_MODE", "default")
    if "--builtin" in sys.argv:
        mode = "builtin"
    elif "--custom" in sys.argv:
        mode = "custom"

    if mode == "builtin":
        test_ncl_builtin_isolation()
        return
    if mode == "custom":
        test_ncl_custom_vcl_lifecycle()
        return

    tests = [
        test_01_public_cache_and_304,
        test_02_single_origin_compression_and_variants,
        test_03_private_cache_isolation,
        test_04_protocol_precedence_and_std_http,
        test_05_dynamic_vary,
        test_06_large_blob_disk_storage,
        test_07_smart_purges_and_auth,
        test_08_stampede_and_swr,
        test_09_parallel_esi,
        test_10_php_fastcgi,
        test_11_crawler_metrics_and_cli,
        test_12_restart_persistence,
    ]
    for fn in tests:
        fn()
    print("\nALL 12 END-TO-END INTEGRATION SUITES PASSED!")


if __name__ == "__main__":
    main()
