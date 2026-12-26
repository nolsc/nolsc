-- SPDX-License-Identifier: GPL-3.0-or-later
local compress_ffi = require("nolsc.ffi.compress_ffi")
local esi_ffi = require("nolsc.ffi.esi_ffi")
local storage_if = require("nolsc.storage.interface")
local parser = require("nolsc.protocol.parser")
local purge_parser = require("nolsc.protocol.purge_parser")
local key_mod = require("nolsc.core.key")
local sitemap = require("nolsc.crawler.sitemap")
local str = require("nolsc.util.str")

local lib_dir = os.getenv("NOLSC_LIB_DIR") or "/usr/local/nolsc/lib"

local function assert_eq(a, b, msg)
    if a ~= b then
        error((msg or "assert_eq failed") .. ": got=" .. tostring(a) .. " expected=" .. tostring(b))
    end
end

local function assert_true(v, msg)
    if not v then
        error(msg or "assert_true failed")
    end
end

-- Progress reporting: call progress(label) at the start of each suite; the
-- previous suite's completion (with elapsed time) is reported on the next
-- call, and progress_done() flushes the last suite + total.
local SUITE_TOTAL = 14
local suite_no = 0
local suite_label = nil
local suite_started = os.clock()
local run_started = suite_started

local function progress(label)
    if suite_label then
        print(string.format("[%d/%d] %s ... ok (%.3fs)", suite_no, SUITE_TOTAL, suite_label, os.clock() - suite_started))
    end
    suite_no = suite_no + 1
    suite_label = label
    suite_started = os.clock()
    print(string.format("[%d/%d] %s...", suite_no, SUITE_TOTAL, label))
end

local function progress_done()
    if suite_label then
        print(string.format("[%d/%d] %s ... ok (%.3fs)", suite_no, SUITE_TOTAL, suite_label, os.clock() - suite_started))
        suite_label = nil
    end
    print(string.format("ALL %d LUAJIT FFI & UNIT TESTS PASSED! (total %.3fs)", suite_no, os.clock() - run_started))
end

progress("Testing Rust libnolsc_compress.so via LuaJIT FFI")
do
    local payload = string.rep("Hello NoLSC compression FFI! ", 40)
    for _, algo in ipairs({ "identity", "gzip", "br", "zstd" }) do
        local c, cerr = compress_ffi.compress(algo, payload, 4, lib_dir)
        assert_true(c ~= nil, "compress failed for " .. algo .. ": " .. tostring(cerr))
        local d, derr = compress_ffi.decompress(algo, c, 1024 * 1024, lib_dir)
        assert_true(d ~= nil, "decompress failed for " .. algo .. ": " .. tostring(derr))
        assert_eq(d, payload, "roundtrip mismatch for " .. algo)
    end
end

progress("Testing Rust libnolsc_esi.so via LuaJIT FFI")
do
    local html = 'A<!--esi <esi:include src="/frag?x=1" cache-control="private,max-age=30" ttl="30" onerror="continue" /> --><esi:remove>DROP</esi:remove>B'
    local plan, err = esi_ffi.parse(html, lib_dir)
    assert_true(plan ~= nil, "esi parse failed: " .. tostring(err))
    assert_true(plan.has_esi == true, "expected has_esi=true")
    local found_include = false
    for _, seg in ipairs(plan.segments) do
        if seg.kind == "include" then
            found_include = true
            assert_eq(seg.src, "/frag?x=1")
            assert_eq(seg.ttl, 30)
            assert_eq(seg.onerror, "continue")
        end
    end
    assert_true(found_include, "expected include segment")
end

progress("Testing Rust libnolsc_storage.so via StorageAdapter interface")
do
    local tmp_dir = "/tmp/nolsc_lua_unit_" .. tostring(ngx.worker.pid()) .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)
    local adapter, err = storage_if.create("lmdb_disk", {
        cache_dir = tmp_dir,
        map_size_bytes = 16 * 1024 * 1024,
        inline_threshold_bytes = 64,
        max_disk_bytes = 1024 * 1024,
        lib_dir = lib_dir,
    })
    assert_true(adapter ~= nil, "storage_if.create failed: " .. tostring(err))
    assert_true(adapter:health(), "storage health failed")

    local seq = adapter:next_seq()
    local meta = {
        status = 200,
        headers = { { "content-type", "text/html" } },
        vhost = "example.com",
        scope = "public",
        url_key = "/unit",
        tags = { "post-10", "cat_tech" },
        created_at = 1000,
        last_access = 1000,
        seq = seq,
        ttl = 60,
        swr = 30,
        sie = 120,
        esi = false,
        encoding = "zstd",
        body_location = "inline",
        body_size = 0,
        body_crc32 = 0,
        variants = {},
    }
    assert_true(adapter:set("k1", meta, "small"))
    local got = adapter:get("k1", 1005)
    assert_true(got ~= nil and got.body == "small", "inline get failed")
    assert_eq(adapter:check_validity(got.meta, 1005), "fresh")

    adapter:purge_prefix("example.com", "public", "cat_", "stale", 1010)
    assert_eq(adapter:check_validity(got.meta, 1010), "stale")

    adapter:purge_tag("example.com", "public", "post-10", "hard", 1011)
    assert_eq(adapter:check_validity(got.meta, 1011), "invalid")

    adapter:close()
    os.execute("rm -rf " .. tmp_dir)
end

progress("Testing protocol split (http.lua, litespeed.lua, status.lua & parser facade)")
do
    local http_proto = require("nolsc.protocol.http")
    local ls_proto = require("nolsc.protocol.litespeed")
    local status_mod = require("nolsc.protocol.status")

    -- http.lua: pure Standard HTTP (ignores X-LiteSpeed-* headers)
    local h1 = http_proto.parse_response({
        ["Cache-Control"] = "public, s-maxage=90, max-age=15, stale-while-revalidate=45, stale-if-error=60",
        ["Surrogate-Key"] = "key1 key2",
        ["Cache-Tag"] = "tagA,tagB",
        ["Vary"] = "Accept-Language, Accept-Encoding",
        ["X-LiteSpeed-Cache-Control"] = "no-cache",
        ["X-LiteSpeed-Tag"] = "ls-ignored",
    }, 1000)
    assert_eq(h1.scope, "public")
    assert_eq(h1.ttl, 90)
    assert_eq(h1.swr, 45)
    assert_eq(h1.sie, 60)
    assert_eq(#h1.tags, 4)
    assert_eq(h1.vary.headers[1], "accept-language")
    for _, t in ipairs(h1.tags) do
        assert_true(t ~= "ls-ignored", "http.lua must ignore X-LiteSpeed-Tag")
    end

    -- litespeed.lua: parses X-LiteSpeed-* & X-NoLSC-* headers
    local ls_cc = ls_proto.parse_cache_control({
        ["x-litespeed-cache-control"] = "public,max-age=120,esi=on,no-vary,shared,swr=30,sie=90",
    })
    assert_true(ls_cc.present == true)
    assert_eq(ls_cc.scope, "public")
    assert_eq(ls_cc.ttl, 120)
    assert_true(ls_cc.esi == true)
    assert_true(ls_cc.no_vary == true)
    assert_true(ls_cc.shared == true)
    assert_eq(ls_cc.swr, 30)
    assert_eq(ls_cc.sie, 90)

    local ls_tags = ls_proto.parse_tags({ ["x-litespeed-tag"] = "home,post-5" })
    assert_eq(#ls_tags, 2)
    assert_eq(ls_tags[1], "home")
    assert_eq(ls_tags[2], "post-5")

    local ls_vary = ls_proto.parse_vary({ ["x-litespeed-vary"] = "cookie=currency,value=usd,env=HTTP_HOST" })
    assert_eq(ls_vary.cookies[1], "currency")
    assert_eq(ls_vary.values[1], "usd")
    assert_eq(ls_vary.headers[1], "http_host")

    local ls_purges = ls_proto.parse_purge_headers({
        ["x-litespeed-purge"] = "public,tag=post-1",
        ["x-litespeed-purge2"] = "public,fc6_F,cat_*",
    })
    assert_eq(#ls_purges, 3)
    assert_eq(ls_proto.format_cache_status("hit", "public"), "hit")
    assert_eq(ls_proto.format_cache_status("hit", "private"), "hit,private")
    assert_eq(ls_proto.format_cache_status("stale", "public"), "stale")
    assert_eq(ls_proto.format_cache_status("miss", "public"), "miss")
    assert_true(ls_proto.is_internal_header("X-LiteSpeed-Tag"))
    assert_true(ls_proto.is_internal_header("X-LiteSpeed-Purge2"))
    assert_true(not ls_proto.is_internal_header("Cache-Control"))

    -- status.lua: strips only x-nolsc-esi-depth (no LiteSpeed headers)
    assert_true(status_mod.should_strip_header("X-NoLSC-ESI-Depth", {}))
    assert_true(not status_mod.should_strip_header("X-LiteSpeed-Tag", {}))
    assert_true(not status_mod.should_strip_header("X-NoLSC-ESI-Depth", { cache = { debug_headers = true } }))

    -- Compatibility facade parser.lua still merges LiteSpeed + Standard HTTP
    local p1 = parser.parse_response({
        ["Cache-Control"] = "no-store, max-age=0",
        ["X-LiteSpeed-Cache-Control"] = "public,max-age=120,esi=on",
        ["X-LiteSpeed-Tag"] = "home,post-5",
        ["X-LiteSpeed-Vary"] = "cookie=currency,value=usd",
    }, 1000)
    assert_eq(p1.scope, "public")
    assert_eq(p1.ttl, 120)
    assert_true(p1.esi == true)
    assert_eq(#p1.tags, 2)
    assert_eq(p1.vary.cookies[1], "currency")

    local p2 = parser.parse_response({
        ["Cache-Control"] = "public, s-maxage=90, max-age=15, stale-while-revalidate=45",
        ["Surrogate-Key"] = "key1 key2",
        ["Vary"] = "Accept-Language, Accept-Encoding",
    }, 1000)
    assert_eq(p2.scope, "public")
    assert_eq(p2.ttl, 90)
    assert_eq(p2.swr, 45)
    assert_eq(#p2.tags, 2)
    assert_eq(p2.vary.headers[1], "accept-language")

    -- Stock LSCache plugins also deliver purges via X-LiteSpeed-Purge2
    local p3 = parser.parse_response({
        ["X-LiteSpeed-Purge2"] = "public,tag=post-1",
    }, 1000)
    assert_eq(p3.purge2_header, "public,tag=post-1")
    assert_eq(p3.purge_header, nil)

    -- no-vary is carried on the vary spec itself so it can persist
    local p4 = parser.parse_response({
        ["X-LiteSpeed-Cache-Control"] = "private,no-vary,max-age=1800",
    }, 1000)
    assert_true(p4.no_vary == true)
    assert_true(p4.vary.no_vary == true)
end

progress("Testing X-LiteSpeed-Purge multi-command parser")
do
    local cmds = purge_parser.parse("public,stale,tag=post-1,tag=cat_*; private,*; /about")
    assert_eq(#cmds, 4)
    assert_eq(cmds[1].scope, "public")
    assert_eq(cmds[1].mode, "stale")
    assert_eq(cmds[1].kind, "tag")
    assert_eq(cmds[2].kind, "prefix")
    assert_eq(cmds[2].target, "cat_")
    assert_eq(cmds[3].scope, "private")
    assert_eq(cmds[3].kind, "all")
    assert_eq(cmds[4].kind, "url")
    assert_eq(cmds[4].target, "/about")

    -- Stock LSCache plugin format: bare tags, no tag= prefix
    local pcmds = purge_parser.parse("public,fc6_F,fc6_H,cat_*")
    assert_eq(#pcmds, 3)
    assert_eq(pcmds[1].kind, "tag")
    assert_eq(pcmds[1].target, "fc6_F")
    assert_eq(pcmds[2].target, "fc6_H")
    assert_eq(pcmds[3].kind, "prefix")
    assert_eq(pcmds[3].target, "cat_")

    -- Purger vhost normalization: "host:port" must match meta.vhost ($host,
    -- port stripped) or the epoch purge silently no-ops.
    local purger = require("nolsc.core.purger")
    local seen = {}
    local fake = {}
    for _, m in ipairs({ "purge_all", "purge_tag", "purge_prefix", "purge_url" }) do
        fake[m] = function(_, vhost, _scope, _target, _mode, _now)
            seen.vhost = vhost
            return 1
        end
    end
    -- purge_all signature is (vhost, scope, mode, now): capture 2nd arg too
    fake.purge_all = function(_, vhost) seen.vhost = vhost return 1 end
    purger.execute_commands(fake, "example.com:8080", { { kind = "all", target = "" } }, nil, 1000)
    assert_eq(seen.vhost, "example.com")
    purger.execute_commands(fake, "example.com", { { kind = "all", target = "" } }, nil, 1000)
    assert_eq(seen.vhost, "example.com")
    purger.execute_commands(fake, "[2001:db8::1]:8443", { { kind = "all", target = "" } }, nil, 1000)
    assert_eq(seen.vhost, "[2001:db8::1]")
    purger.execute_commands(fake, "localhost", { { kind = "all", target = "" } }, nil, 1000)
    assert_eq(seen.vhost, "localhost")
end

progress("Testing key canonicalization, Vary & HMAC private session")
do
    local cfg = require("nolsc.config").defaults()
    local q = str.canonical_query("z=2&utm_source=x&fbclid=9&a=1", cfg.cache.strip_query_prefixes)
    assert_eq(q, "a=1&z=2")

    -- Forwarded scheme detection (effective scheme behind terminators)
    assert_eq(str.detect_forwarded_scheme({ ["x-forwarded-proto"] = "https" }), "https")
    assert_eq(str.detect_forwarded_scheme({ ["x-forwarded-proto"] = "HTTPS, http" }), "https")
    assert_eq(str.detect_forwarded_scheme({ ["x-forwarded-proto"] = " http " }), "http")
    assert_eq(str.detect_forwarded_scheme({ ["x-forwarded-scheme"] = "https" }), "https")
    assert_eq(str.detect_forwarded_scheme({ forwarded = "for=1.2.3.4;proto=https;host=x" }), "https")
    assert_eq(str.detect_forwarded_scheme({ ["x-forwarded-proto"] = "gopher" }), nil)
    assert_eq(str.detect_forwarded_scheme({}), nil)
    assert_eq(str.detect_forwarded_scheme(nil), nil)
    -- X-Forwarded-Proto takes precedence over the other spellings.
    assert_eq(str.detect_forwarded_scheme({
        ["x-forwarded-proto"] = "http", ["x-forwarded-scheme"] = "https" }), "http")

    -- CIDR allowlist matching (exact, *, /8, /12 boundaries, /32)
    assert_true(str.ip_in_list("203.0.113.9", { "*" }))
    assert_true(str.ip_in_list("10.1.2.3", { "10.0.0.0/8" }))
    assert_true(not str.ip_in_list("11.1.2.3", { "10.0.0.0/8" }))
    assert_true(str.ip_in_list("172.31.255.1", { "172.16.0.0/12" }))
    assert_true(not str.ip_in_list("172.32.0.1", { "172.16.0.0/12" }))
    assert_true(str.ip_in_list("192.168.1.5", { "192.168.1.5/32" }))
    assert_true(not str.ip_in_list("192.168.1.6", { "192.168.1.5/32" }))
    assert_true(str.ip_in_list("203.0.113.9", { "203.0.113.9" }))
    assert_true(not str.ip_in_list("203.0.113.9", { "203.0.113.10" }))
    assert_true(not str.ip_in_list(nil, { "*" }))

    -- Effective client IP: trust-all walks to the first XFF entry;
    -- with a trusted-proxy list walks right-to-left past trusted hops
    -- (spoofed entries left of the first untrusted hop are ignored).
    local trust_all = function() return true end
    local trust_none = function() return false end
    assert_eq(str.detect_client_ip({}, "198.51.100.7", trust_all), "198.51.100.7")
    assert_eq(str.detect_client_ip({ ["x-real-ip"] = "203.0.113.7" }, "10.0.0.2", trust_all), "203.0.113.7")
    assert_eq(str.detect_client_ip({ ["x-forwarded-for"] = "203.0.113.7, 10.0.0.1" }, "10.0.0.2", trust_all), "203.0.113.7")
    assert_eq(str.detect_client_ip({ ["x-forwarded-for"] = "203.0.113.7" }, "10.0.0.2", trust_none), "10.0.0.2")
    local proxies = { "10.0.0.0/8" }
    local is_proxy = function(ip) return str.ip_in_list(ip, proxies) end
    assert_eq(str.detect_client_ip(
        { ["x-forwarded-for"] = "1.2.3.4, 203.0.113.7, 10.0.0.1" }, "10.0.0.2", is_proxy), "203.0.113.7")
    assert_eq(str.detect_client_ip(
        { ["x-forwarded-for"] = "garbage, 203.0.113.7" }, "10.0.0.2", is_proxy), "203.0.113.7")
    assert_eq(str.detect_client_ip(
        { ["x-real-ip"] = "203.0.113.7" }, "198.51.100.9", is_proxy), "198.51.100.9")

    -- Forwarded host: first entry, port/brackets stripped, validated.
    assert_eq(str.detect_forwarded_host({ ["x-forwarded-host"] = "Example.COM:8443, other" }), "Example.COM")
    assert_eq(str.detect_forwarded_host({ ["x-forwarded-host"] = "[2001:db8::1]:8443" }), "2001:db8::1")
    assert_eq(str.detect_forwarded_host({ ["x-forwarded-host"] = "bad host!" }), nil)
    assert_eq(str.detect_forwarded_host({}), nil)

    local signed = key_mod.sign_priv_id("abcd1234", cfg.hmac_secret)
    assert_eq(key_mod.verify_priv_cookie(signed, cfg.hmac_secret), "abcd1234")
    assert_eq(key_mod.verify_priv_cookie("abcd1234.deadbeef", cfg.hmac_secret), nil)

    -- Private scope stability: with CMS session cookies but no
    -- nolsc_priv (the ESI-fragment situation), the scope must be a
    -- deterministic function of the cookies, or stored private
    -- fragments could never be looked up again. No session material
    -- at all keeps random ids (cookie issuance flow).
    local s_alice1 = key_mod.resolve_private_session({ PHPSESSID = "alice" }, cfg)
    local s_alice2 = key_mod.resolve_private_session({ PHPSESSID = "alice" }, cfg)
    assert_eq(s_alice1.scope, s_alice2.scope)
    assert_true(s_alice1.issue_cookie_name ~= nil, "deterministic scope still issues cookie")
    local s_bob = key_mod.resolve_private_session({ PHPSESSID = "bob" }, cfg)
    assert_true(s_bob.scope ~= s_alice1.scope, "different CMS session -> different scope")
    -- Round-tripped cookie value must reproduce the same scope.
    local s_alice_cookie = key_mod.resolve_private_session(
        { PHPSESSID = "alice", nolsc_priv = s_alice1.issue_cookie_value }, cfg)
    assert_eq(s_alice_cookie.scope, s_alice1.scope)
    assert_true(s_alice_cookie.issue_cookie_name == nil, "valid cookie -> not re-issued")
    -- Changing the CMS session rotates even with a valid cookie.
    local s_charlie = key_mod.resolve_private_session(
        { PHPSESSID = "charlie", nolsc_priv = s_alice1.issue_cookie_value }, cfg)
    assert_true(s_charlie.scope ~= s_alice1.scope, "CMS change rotates scope")
    -- Injected override (parent ESI handler -> fragment): a verified
    -- signed value pins the same priv_id with no cookies at all.
    local s_ov1 = key_mod.resolve_private_session({}, cfg, s_alice1.cookie_value)
    local s_ov2 = key_mod.resolve_private_session({}, cfg, s_alice1.cookie_value)
    assert_eq(s_ov1.scope, s_ov2.scope)
    assert_eq(s_ov1.priv_id, s_alice1.priv_id)
    assert_true(s_ov1.issue_cookie_name == nil, "override -> not re-issued")
    -- Shared guest scope (anon_private_shared): cookie-less resolutions
    -- are stable and issue nothing; CMS cookies still take precedence.
    local cfg_shared = require("nolsc.config").defaults()
    cfg_shared.cache.anon_private_shared = true
    local sh1 = key_mod.resolve_private_session({}, cfg_shared)
    local sh2 = key_mod.resolve_private_session({}, cfg_shared)
    assert_eq(sh1.scope, sh2.scope)
    assert_true(sh1.issue_cookie_name == nil, "shared guest -> no cookie issued")
    assert_eq(key_mod.verify_priv_cookie(sh1.cookie_value, cfg_shared.hmac_secret), sh1.priv_id)
    local sh_cms = key_mod.resolve_private_session({ PHPSESSID = "alice" }, cfg_shared)
    assert_true(sh_cms.scope ~= sh1.scope, "CMS session takes precedence over shared guest")
    -- (No-session-material random generation is not unit-tested here:
    -- it reads ngx.var, unavailable in the standalone resty context.)

    -- no-vary spec: tuple is empty even when explicit vary headers/cookies
    -- are configured. LiteSpeed-specific _lscache_vary/mobile/webp vary now
    -- lives in litespeed.lua ncl_hash (tested in suite [14/14]), not key.lua.
    local fake_req = {
        headers = { ["user-agent"] = "Mozilla Mobile", accept = "image/webp" },
        uri = "/", args = "",
    }
    local fake_cookies = { _lscache_vary = "abc123", currency = "EUR" }
    local empty_spec = { headers = { "accept" }, cookies = { "currency" }, values = {}, no_vary = true }
    assert_eq(key_mod.compute_vary_tuple(fake_req, fake_cookies, empty_spec, cfg), "")
    local bare_spec = { headers = {}, cookies = {}, values = {}, no_vary = false }
    assert_eq(key_mod.compute_vary_tuple(fake_req, fake_cookies, bare_spec, cfg), "")
    local normal_spec = { headers = { "accept" }, cookies = { "currency" }, values = {}, no_vary = false }
    assert_true(key_mod.compute_vary_tuple(fake_req, fake_cookies, normal_spec, cfg) ~= "")

    -- headers_to_pairs skip_set_cookie: public storage must drop Set-Cookie
    -- (any casing, single or array values); default keeps everything.
    local hdrs = {
        ["Content-Type"] = "text/html",
        ["Set-Cookie"] = { "a=1; Path=/", "b=2; Path=/" },
        ["set-cookie"] = "c=3; Path=/",
    }
    assert_eq(#str.headers_to_pairs(hdrs), 4)
    local filtered = str.headers_to_pairs(hdrs, { skip_set_cookie = true })
    assert_eq(#filtered, 1)
    assert_eq(filtered[1][1], "Content-Type")
end

progress("Testing XML sitemap & sitemapindex parser")
do
    local sm = sitemap.parse([[<urlset><url><loc>http://localhost:8080/a&amp;b=1</loc></url></urlset>]])
    assert_eq(sm.urls[1], "http://localhost:8080/a&b=1")
    local idx = sitemap.parse([[<sitemapindex><sitemap><loc>http://localhost:8080/s1.xml</loc></sitemap></sitemapindex>]])
    assert_eq(idx.sitemaps[1], "http://localhost:8080/s1.xml")
end

progress("Testing storage backend actions (lmdb_disk + memory)")
do
    local cjson = require("cjson")
    local function cjson_empty_array()
        return cjson.empty_array
    end

    local function mkmeta(seq, url_key, tags, created_at, ttl, swr, sie)
        return {
            status = 200,
            headers = { { "content-type", "text/html" } },
            vhost = "example.com",
            scope = "public",
            url_key = url_key,
            tags = tags,
            created_at = created_at,
            last_access = created_at,
            seq = seq,
            ttl = ttl,
            swr = swr or 0,
            sie = sie or 0,
            esi = false,
            encoding = "identity",
            body_location = "inline",
            body_size = 0,
            body_crc32 = 0,
            variants = {},
        }
    end

    local function exercise(adapter, label, is_lmdb)
        local function chk(cond, msg)
            assert_true(cond, label .. ": " .. msg)
        end

        chk(adapter:health(), "health")

        -- set/get roundtrip + overwrite + missing key
        local seq1 = adapter:next_seq()
        chk(adapter:set("k1", mkmeta(seq1, "/a", { "t1", "cat_x" }, 1000, 3600), "hello"), "set k1")
        local got = adapter:get("k1", 1005)
        chk(got ~= nil and got.body == "hello", "get k1")
        chk(got.meta.tags and got.meta.tags[1] == "t1", "meta tags roundtrip")
        chk(adapter:get("nope", 1005) == nil, "get missing is nil")
        local seq2 = adapter:next_seq()
        chk(seq2 > seq1, "next_seq monotonic")
        chk(adapter:set("k1", mkmeta(seq2, "/a", { "t1", "cat_x" }, 1000, 3600), "world"), "overwrite k1")
        chk(adapter:get("k1", 1005).body == "world", "get overwritten k1")

        -- variants
        chk(adapter:set_variant("k1", "gzip", "gzipped"), "set_variant")
        chk(adapter:get_variant("k1", "gzip") == "gzipped", "get_variant")
        chk(adapter:get_variant("k1", "br") == nil, "get_variant missing is nil")

        -- vary spec
        chk(adapter:set_vary("bk1", {
            headers = { "accept-language" }, cookies = { "currency" },
            values = cjson_empty_array(), updated_at = 1000,
        }), "set_vary")
        local vary = adapter:get_vary("bk1")
        chk(vary ~= nil and vary.headers[1] == "accept-language" and vary.cookies[1] == "currency", "get_vary roundtrip")
        chk(vary.no_vary ~= true, "get_vary no_vary defaults false")
        -- no_vary flag must survive persistence (both adapters, Rust serde).
        chk(adapter:set_vary("bk-novary", {
            headers = cjson_empty_array(), cookies = cjson_empty_array(),
            values = cjson_empty_array(), no_vary = true, updated_at = 1000,
        }), "set_vary no_vary")
        local vary_nv = adapter:get_vary("bk-novary")
        chk(vary_nv ~= nil and vary_nv.no_vary == true, "get_vary no_vary roundtrip")
        chk(adapter:get_vary("bk-missing") == nil, "get_vary missing is nil")

        -- TTL/SWR validity windows (created 1000, ttl 10, swr 5)
        local exp_meta = mkmeta(seq2, "/a", { "t1" }, 1000, 10, 5, 0)
        chk(adapter:check_validity(exp_meta, 1005) == "fresh", "validity fresh")
        chk(adapter:check_validity(exp_meta, 1012) == "stale", "validity stale in SWR window")
        chk(adapter:check_validity(exp_meta, 1016) == "invalid", "validity invalid after SWR")

        -- purge_tag: stale then hard
        local live = mkmeta(adapter:next_seq(), "/b", { "t1" }, 1000, 3600)
        adapter:purge_tag("example.com", "public", "t1", "stale", 2000)
        chk(adapter:check_validity(live, 1005) == "stale", "purge_tag stale")
        adapter:purge_tag("example.com", "public", "t1", "hard", 2001)
        chk(adapter:check_validity(live, 1005) == "invalid", "purge_tag hard")

        -- purge_prefix hard
        local pref = mkmeta(adapter:next_seq(), "/c", { "cat_y" }, 1000, 3600)
        adapter:purge_prefix("example.com", "public", "cat_", "hard", 2002)
        chk(adapter:check_validity(pref, 1005) == "invalid", "purge_prefix hard")

        -- purge_url hard
        local urlm = mkmeta(adapter:next_seq(), "/target", { "other" }, 1000, 3600)
        adapter:purge_url("example.com", "public", "/target", "hard", 2003)
        chk(adapter:check_validity(urlm, 1005) == "invalid", "purge_url hard")

        -- purge_all hard
        local allm = mkmeta(adapter:next_seq(), "/d", { "zzz" }, 1000, 3600)
        adapter:purge_all("example.com", "public", "hard", 2004)
        chk(adapter:check_validity(allm, 1005) == "invalid", "purge_all hard")

        -- touch last_access + delete
        local tm = mkmeta(adapter:next_seq(), "/e", { "t9" }, 1000, 3600)
        adapter:set("k5", tm, "touchme")
        chk(adapter:touch("k5", { last_access = 9999 }), "touch")
        local touched = adapter:get("k5", 1005)
        chk(touched ~= nil and touched.meta.last_access == 9999, "touch applied")
        chk(adapter:delete("k5"), "delete")
        chk(adapter:get("k5", 1005) == nil, "get deleted is nil")

        if is_lmdb then
            -- stats counts live entries only; the fixed-timestamp entries above
            -- are expired at wall-clock now, so add a fresh one first.
            adapter:set("kfresh", mkmeta(adapter:next_seq(), "/fresh", { "tfresh" }, os.time(), 3600), "fresh")
            local st = adapter:stats()
            chk(type(st.entries) == "number" and st.entries >= 1, "stats entries live (got " .. tostring(st.entries) .. ")")

            -- expired entry is removed by sweep
            adapter:set("kexp", mkmeta(adapter:next_seq(), "/exp", { "tx" }, 1000, 1, 0, 0), "old")
            local report = adapter:sweep(500, 5000)
            chk(type(report.removed_invalid) == "number" and report.removed_invalid >= 1, "sweep removes invalid")
            chk(adapter:get("kexp", 5000) == nil, "swept entry gone")

            -- large body spills to disk blob (> inline threshold 1024 here)
            local big = string.rep("x", 100 * 1024)
            chk(adapter:set("kbig", mkmeta(adapter:next_seq(), "/big", { "tbig" }, 1000, 3600), big), "set large")
            local gotbig = adapter:get("kbig", 1005)
            chk(gotbig ~= nil and gotbig.body == big, "large blob roundtrip")
            chk(adapter:stats().blob_bytes > 0, "blob_bytes accounted")
        else
            -- memory adapter: sweep/stats are documented no-op stubs
            local report = adapter:sweep()
            chk(type(report.scanned) == "number", "memory sweep report shape")
            chk(type(adapter:stats().entries) == "number", "memory stats report shape")
        end
    end

    -- lmdb_disk backend (real FFI, temp dir)
    local tmp_dir = "/tmp/nolsc_lua_unit_actions_" .. tostring(ngx.worker.pid()) .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)
    local lmdb_opts = {
        cache_dir = tmp_dir, map_size_bytes = 16 * 1024 * 1024,
        inline_threshold_bytes = 1024, max_disk_bytes = 64 * 1024 * 1024,
        max_readers = 64, lib_dir = lib_dir,
    }
    local lmdb, lerr = storage_if.create("lmdb_disk", lmdb_opts)
    assert_true(lmdb ~= nil, "lmdb_disk create failed: " .. tostring(lerr))
    exercise(lmdb, "lmdb_disk", true)
    lmdb:close()

    -- persistence: reopen same dir, previously stored entries survive
    local lmdb2, lerr2 = storage_if.create("lmdb_disk", lmdb_opts)
    assert_true(lmdb2 ~= nil, "lmdb_disk reopen failed: " .. tostring(lerr2))
    assert_true(lmdb2:stats().entries >= 1, "lmdb_disk entries survive reopen")
    lmdb2:close()
    os.execute("rm -rf " .. tmp_dir)

    -- memory backend (lua_shared_dict or local fallback, whichever resty provides)
    local mem, merr = storage_if.create("memory", {})
    assert_true(mem ~= nil, "memory create failed: " .. tostring(merr))
    exercise(mem, "memory", false)
end

progress("Policy: ESI flag propagates on non-cacheable returns; hard vs soft bypass")
do
    local policy = require("nolsc.core.policy")
    local config_mod = require("nolsc.config")

    -- Hard bypasses keep the streaming upstream pass; everything else is
    -- soft (skip lookup only, still fetch/process/store like a MISS).
    assert_true(policy.is_hard_bypass("method"))
    assert_true(policy.is_hard_bypass("websocket"))
    assert_true(policy.is_hard_bypass("sse"))
    assert_true(not policy.is_hard_bypass("uri_pattern"))
    assert_true(not policy.is_hard_bypass("cookie:wordpress_logged_in_x"))
    assert_true(not policy.is_hard_bypass("authorization"))
    assert_true(not policy.is_hard_bypass(nil))

    local function ev(status, hdrs, cfg)
        local parsed = parser.parse_response(hdrs, 1000)
        return policy.evaluate_response(status, parsed, cfg or config_mod.defaults(), false)
    end

    -- Cacheable public esi=on: esi propagated (regression)
    local e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "public,max-age=120,esi=on" })
    assert_true(e.cacheable and e.esi == true, "cacheable esi=on")

    -- explicit no-cache + esi=on: not cacheable, still ESI
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "no-cache,esi=on" })
    assert_true(not e.cacheable and e.esi == true, "no-cache esi=on")
    assert_eq(e.reason, "explicit_no_cache")

    -- bare esi=on with default_ttl=0: no cache headers, still ESI
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "esi=on" })
    assert_true(not e.cacheable and e.esi == true, "bare esi=on")
    assert_eq(e.reason, "no_cache_headers")

    -- zero TTL + esi=on
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "public,max-age=0,esi=on" })
    assert_true(not e.cacheable and e.esi == true, "zero_ttl esi=on")
    assert_eq(e.reason, "zero_ttl")

    -- non-cacheable status + esi=on
    e = ev(500, { ["X-LiteSpeed-Cache-Control"] = "public,max-age=120,esi=on" })
    assert_true(not e.cacheable and e.esi == true, "bad status esi=on")

    -- SSE response + esi=on
    e = ev(200, {
        ["X-LiteSpeed-Cache-Control"] = "public,max-age=120,esi=on",
        ["Content-Type"] = "text/event-stream",
    })
    assert_true(not e.cacheable and e.esi == true, "sse_response esi=on")

    -- public Set-Cookie without LiteSpeed headers, ESI via Surrogate-Control
    e = ev(200, {
        ["Cache-Control"] = "public,max-age=120",
        ["Surrogate-Control"] = "content=\"ESI/1.0\"",
        ["Set-Cookie"] = "s=1; Path=/",
    })
    assert_true(not e.cacheable and e.esi == true, "set_cookie esi=on")
    assert_eq(e.reason, "set_cookie")

    -- ESI disabled in config: never propagated
    local cfg_off = config_mod.defaults()
    cfg_off.esi.enabled = false
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "public,max-age=120,esi=on" }, cfg_off)
    assert_true(e.cacheable and e.esi == false, "esi disabled")
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "no-cache,esi=on" }, cfg_off)
    assert_true(not e.cacheable and e.esi == false, "esi disabled non-cacheable")

    -- No ESI directive at all: esi stays false on both paths
    e = ev(200, { ["X-LiteSpeed-Cache-Control"] = "no-cache" })
    assert_true(not e.cacheable and e.esi == false, "no esi directive")
end

progress("Testing NCL headers.lua case-insensitive metatable")
do
    local ncl_headers = require("nolsc.ncl.headers")
    local h = ncl_headers.new({ ["Content-Type"] = "text/html", ["X-Custom"] = "v1" })
    assert_eq(h["content-type"], "text/html")
    assert_eq(h["CONTENT-TYPE"], "text/html")
    assert_eq(h["x-custom"], "v1")

    -- Set with different casing replaces value
    h["x-custom"] = "v2"
    assert_eq(h["X-Custom"], "v2")
    assert_eq(h["x-custom"], "v2")

    -- Delete via nil
    h["X-CUSTOM"] = nil
    assert_eq(h["X-Custom"], nil)
    assert_eq(h["x-custom"], nil)

    -- Multi-value Set-Cookie via add (dot and colon style)
    h.add("Set-Cookie", "a=1; Path=/")
    h:add("set-cookie", "b=2; Path=/")
    assert_eq(type(h["Set-Cookie"]), "table")
    assert_eq(#h["Set-Cookie"], 2)
    assert_eq(h["set-cookie"][1], "a=1; Path=/")
    assert_eq(h["SET-COOKIE"][2], "b=2; Path=/")

    -- keys(), to_pairs(), skip_set_cookie, to_map()
    local ks = h.keys()
    assert_eq(#ks, 2)
    local all_pairs = h.to_pairs()
    assert_eq(#all_pairs, 3)
    local no_sc = h.to_pairs({ skip_set_cookie = true })
    assert_eq(#no_sc, 1)
    assert_eq(no_sc[1][1], "Content-Type")
    local mp = h.to_map()
    assert_eq(mp["Content-Type"], "text/html")
    assert_eq(type(mp["Set-Cookie"]), "table")
    assert_eq(#mp["Set-Cookie"], 2)
end

progress("Testing NCL loader sandbox & ncl_unsafe_env escape hatch")
do
    local ncl_loader = require("nolsc.ncl.loader")
    local tmp_dir = "/tmp/nolsc_ncl_unit_" .. tostring(ngx and ngx.worker and ngx.worker.pid() or "1") .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)

    local function write_file(path, content)
        local f = assert(io.open(path, "w"))
        f:write(content)
        f:close()
    end

    local safe_prog = tmp_dir .. "/safe.lua"
    write_file(safe_prog, [[
        local str_util = require("nolsc.util.str")
        local M = {}
        function M.ncl_recv(ctx)
            ctx.sandbox_report = {
                os_type = type(os),
                io_type = type(io),
                ffi_type = type(ffi),
                loadfile_type = type(loadfile),
                g_type = type(_G),
                string_type = type(string),
                table_type = type(table),
                math_type = type(math),
                bit_type = type(bit),
                ngx_re_type = type(ngx and ngx.re),
                nolsc_req_ok = type(str_util.trim) == "function",
            }
            local ok_bad_req = pcall(require, "os")
            ctx.sandbox_report.bad_req_ok = ok_bad_req
            return "hash"
        end
        return M
    ]])

    ncl_loader.reset_cache()
    local ctx = { cfg = { cache = { ncl_program = safe_prog } }, req = { method = "GET" } }
    assert_eq(ncl_loader.run_hook("ncl_recv", ctx.cfg, ctx), "hash")
    local r = ctx.sandbox_report
    assert_eq(r.os_type, "nil", "sandbox must block os")
    assert_eq(r.io_type, "nil", "sandbox must block io")
    assert_eq(r.ffi_type, "nil", "sandbox must block ffi")
    assert_eq(r.loadfile_type, "nil", "sandbox must block loadfile")
    assert_eq(r.g_type, "nil", "sandbox must block raw _G")
    assert_eq(r.bad_req_ok, false, "sandbox must block require('os')")
    assert_eq(r.string_type, "table", "sandbox must allow string")
    assert_eq(r.table_type, "table", "sandbox must allow table")
    assert_eq(r.math_type, "table", "sandbox must allow math")
    assert_true(r.nolsc_req_ok, "sandbox must allow require('nolsc.*')")
    assert_eq(r.ngx_re_type, "table", "sandbox must allow ngx.re")

    -- ncl_unsafe_env = true restores full Lua environment
    local unsafe_prog = tmp_dir .. "/unsafe.lua"
    write_file(unsafe_prog, [[
        local M = {}
        function M.ncl_recv(ctx)
            ctx.unsafe_report = {
                os_type = type(os),
                io_type = type(io),
                g_type = type(_G),
            }
            return "hash"
        end
        return M
    ]])
    ncl_loader.reset_cache()
    local uctx = { cfg = { cache = { ncl_program = unsafe_prog, ncl_unsafe_env = true } }, req = { method = "GET" } }
    assert_eq(ncl_loader.run_hook("ncl_recv", uctx.cfg, uctx), "hash")
    assert_eq(uctx.unsafe_report.os_type, "table", "unsafe env allows os")
    assert_eq(uctx.unsafe_report.io_type, "table", "unsafe env allows io")
    assert_eq(uctx.unsafe_report.g_type, "table", "unsafe env allows _G")

    os.execute("rm -rf " .. tmp_dir)
end

progress("Testing NCL chain resolution & extends fallthrough")
do
    local ncl_loader = require("nolsc.ncl.loader")
    local builtin = require("nolsc.ncl.builtin")
    local litespeed = require("nolsc.ncl.litespeed")
    local tmp_dir = "/tmp/nolsc_ncl_chain_" .. tostring(ngx and ngx.worker and ngx.worker.pid() or "1") .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)

    local function write_file(path, content)
        local f = assert(io.open(path, "w"))
        f:write(content)
        f:close()
    end

    -- Default / empty / "litespeed" -> [litespeed, builtin]
    local c_empty = ncl_loader.resolve_chain({ cache = { ncl_program = "" } })
    assert_eq(#c_empty, 2)
    assert_true(c_empty[1] == litespeed and c_empty[2] == builtin, "empty -> [litespeed, builtin]")

    local c_ls = ncl_loader.resolve_chain({ cache = { ncl_program = "litespeed" } })
    assert_eq(#c_ls, 2)
    assert_true(c_ls[1] == litespeed and c_ls[2] == builtin, "litespeed -> [litespeed, builtin]")

    -- "builtin" -> [builtin]
    local c_bi = ncl_loader.resolve_chain({ cache = { ncl_program = "builtin" } })
    assert_eq(#c_bi, 1)
    assert_true(c_bi[1] == builtin, "builtin -> [builtin]")

    -- User program without extends -> [user, builtin]
    local user_plain = tmp_dir .. "/user_plain.lua"
    write_file(user_plain, "return { ncl_recv = function() return nil end }\n")
    ncl_loader.reset_cache()
    local c_up = ncl_loader.resolve_chain({ cache = { ncl_program = user_plain } })
    assert_eq(#c_up, 2)
    assert_true(c_up[2] == builtin, "user plain -> [user, builtin]")

    -- User program with extends = "litespeed" -> [user, litespeed, builtin]
    local user_ext = tmp_dir .. "/user_ext.lua"
    write_file(user_ext, [[
        local M = { extends = "litespeed" }
        function M.ncl_recv(ctx)
            ctx.hit_user = true
            return nil
        end
        return M
    ]])
    ncl_loader.reset_cache()
    local c_ue = ncl_loader.resolve_chain({ cache = { ncl_program = user_ext } })
    assert_eq(#c_ue, 3)
    assert_true(c_ue[2] == litespeed and c_ue[3] == builtin, "user extends litespeed -> [user, litespeed, builtin]")

    -- Fallthrough: user returns nil -> litespeed returns nil -> builtin returns "hash"
    local fctx = { cfg = { cache = { ncl_program = user_ext } }, req = { method = "GET" } }
    assert_eq(ncl_loader.run_hook("ncl_recv", fctx.cfg, fctx), "hash")
    assert_true(fctx.hit_user == true, "user hook ran before fallthrough")

    os.execute("rm -rf " .. tmp_dir)
end

progress("Testing NCL all 13 VCL subroutine return validations & error fallback")
do
    local ncl_loader = require("nolsc.ncl.loader")
    local tmp_dir = "/tmp/nolsc_ncl_val_" .. tostring(ngx and ngx.worker and ngx.worker.pid() or "1") .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)

    local all_hooks = {
        "ncl_recv", "ncl_pipe", "ncl_pipe_response", "ncl_pass", "ncl_hash",
        "ncl_purge", "ncl_hit", "ncl_miss", "ncl_backend_fetch",
        "ncl_backend_response", "ncl_backend_error", "ncl_deliver", "ncl_synth",
    }
    assert_eq(#all_hooks, 13)
    for _, h in ipairs(all_hooks) do
        assert_true(ncl_loader.VALID_RETURNS[h] ~= nil, "missing VALID_RETURNS entry for " .. h)
    end

    local bad_prog = tmp_dir .. "/bad_returns.lua"
    local f = assert(io.open(bad_prog, "w"))
    f:write([[
        local M = {}
        function M.ncl_recv(_ctx) return "bogus_action" end
        function M.ncl_hash(_ctx) error("boom inside ncl_hash") end
        function M.ncl_pipe_response(_ctx) return "synth" end
        function M.ncl_deliver(_ctx) return "invalid_deliver_ret" end
        return M
    ]])
    f:close()

    ncl_loader.reset_cache()
    local cfg = { cache = { ncl_program = bad_prog } }
    -- Invalid return falls through to builtin ("hash" for ncl_recv, "deliver" for ncl_deliver)
    assert_eq(ncl_loader.run_hook("ncl_recv", cfg, { cfg = cfg, req = { method = "GET" } }), "hash")
    assert_eq(ncl_loader.run_hook("ncl_deliver", cfg, { cfg = cfg }), "deliver")
    -- Error in user hook is caught and falls through to builtin ("lookup" for ncl_hash)
    assert_eq(ncl_loader.run_hook("ncl_hash", cfg, { cfg = cfg, req = {} }), "lookup")
    -- ncl_pipe_response allows only nil return
    assert_eq(ncl_loader.run_hook("ncl_pipe_response", cfg, { cfg = cfg }), nil)

    os.execute("rm -rf " .. tmp_dir)
end

progress("Testing NCL builtin isolation vs litespeed parity")
do
    local ncl_headers = require("nolsc.ncl.headers")
    local builtin = require("nolsc.ncl.builtin")
    local litespeed = require("nolsc.ncl.litespeed")
    local cfg_mod = require("nolsc.config")

    -- 1. Pure builtin: zero LiteSpeed behavior
    local bi_cfg = cfg_mod.defaults()
    bi_cfg.cache.ncl_program = "builtin"
    local bi_purges = {}
    local bi_bereq_http = ncl_headers.new()
    local bi_beresp_http = ncl_headers.new({
        ["Cache-Control"] = "no-store",
        ["X-LiteSpeed-Cache-Control"] = "public,max-age=600,esi=on",
        ["X-LiteSpeed-Tag"] = "ls-tag-1",
        ["X-LiteSpeed-Vary"] = "cookie=currency",
        ["X-LiteSpeed-Purge"] = "public,tag=ls-tag-1",
    })
    local bi_ctx = {
        cfg = bi_cfg,
        req = { method = "GET", host = "localhost", scheme = "http", uri = "/", url_key = "/", http = ncl_headers.new() },
        bereq = { http = bi_bereq_http, fastcgi_params = {} },
        beresp = { http = bi_beresp_http, scope = "no-cache", ttl = 0, uncacheable = true, tags = {}, vary = { headers = {}, cookies = {}, values = {} } },
        resp = { http = ncl_headers.new(), cache_status = "hit", scope = "public" },
        nolsc = {
            hash_data = function() end,
            purge = function(cmd) bi_purges[#bi_purges + 1] = cmd end,
        },
    }
    builtin.ncl_backend_fetch(bi_ctx)
    assert_eq(bi_bereq_http["X-LSCACHE"], nil, "builtin must not set X-LSCACHE")
    assert_eq(bi_ctx.bereq.fastcgi_params.LSCACHE_ADV_CACHE, nil, "builtin must not set LSCACHE_ADV_CACHE")
    builtin.ncl_backend_response(bi_ctx)
    assert_eq(bi_ctx.beresp.scope, "no-cache", "builtin must ignore X-LiteSpeed-Cache-Control")
    assert_eq(bi_ctx.beresp.ttl, 0, "builtin must ignore X-LiteSpeed-Cache-Control TTL")
    assert_eq(#bi_ctx.beresp.tags, 0, "builtin must ignore X-LiteSpeed-Tag")
    assert_eq(#bi_purges, 0, "builtin must ignore X-LiteSpeed-Purge")
    builtin.ncl_deliver(bi_ctx)
    assert_eq(bi_ctx.resp.http["X-LiteSpeed-Cache"], nil, "builtin must not emit X-LiteSpeed-Cache")

    -- 2. Default litespeed: full LiteSpeed compatibility
    local ls_cfg = cfg_mod.defaults()
    ls_cfg.cache.ncl_program = "litespeed"
    local ls_purges = {}
    local ls_hashes = {}
    local ls_bereq_http = ncl_headers.new()
    local ls_beresp_http = ncl_headers.new({
        ["Cache-Control"] = "no-store",
        ["X-LiteSpeed-Cache-Control"] = "public,max-age=600,esi=on",
        ["X-LiteSpeed-Tag"] = "ls-tag-1,ls-tag-2",
        ["X-LiteSpeed-Vary"] = "cookie=currency",
        ["X-LiteSpeed-Purge"] = "public,tag=old-tag",
        ["X-LiteSpeed-Purge2"] = "public,fc6_F,cat_*",
    })
    local ls_ctx = {
        cfg = ls_cfg,
        req = {
            method = "GET", host = "localhost", scheme = "http", uri = "/", url_key = "/",
            cookies = { _lscache_vary = "abc" },
            http = ncl_headers.new({ ["User-Agent"] = "Mozilla Mobile", ["Accept"] = "image/webp" }),
        },
        bereq = { http = ls_bereq_http, fastcgi_params = {} },
        beresp = { http = ls_beresp_http, scope = "no-cache", ttl = 0, uncacheable = true, tags = {}, vary = { headers = {}, cookies = {}, values = {} } },
        resp = { http = ncl_headers.new(), cache_status = "hit", scope = "private" },
        nolsc = {
            hash_data = function(v) ls_hashes[#ls_hashes + 1] = v end,
            purge = function(cmd) ls_purges[#ls_purges + 1] = cmd end,
        },
    }
    litespeed.ncl_hash(ls_ctx)
    local hash_joined = table.concat(ls_hashes, "|")
    assert_true(hash_joined:find("img=webp", 1, true) ~= nil, "litespeed ncl_hash emits img=webp: " .. hash_joined)
    assert_true(hash_joined:find("mobile=1", 1, true) ~= nil, "litespeed ncl_hash emits mobile=1: " .. hash_joined)
    assert_true(hash_joined:find("lscv=abc", 1, true) ~= nil, "litespeed ncl_hash emits lscv=abc: " .. hash_joined)
    litespeed.ncl_init_bereq(ls_ctx)
    assert_eq(ls_bereq_http["X-LSCACHE"], "on,crawler,esi", "litespeed sets X-LSCACHE")
    assert_eq(ls_ctx.bereq.fastcgi_params.LSCACHE_ADV_CACHE, "1", "litespeed sets LSCACHE_ADV_CACHE")
    assert_eq(ls_ctx.bereq.fastcgi_params.HTTP_X_LSCACHE, "on,crawler,esi", "litespeed sets HTTP_X_LSCACHE")
    assert_eq(ls_ctx.bereq.fastcgi_params.LSCACHE_VARY_COOKIE, "_lscache_vary", "litespeed sets LSCACHE_VARY_COOKIE")
    litespeed.ncl_backend_response(ls_ctx)
    assert_eq(ls_ctx.beresp.scope, "public", "litespeed applies X-LiteSpeed-Cache-Control scope")
    assert_eq(ls_ctx.beresp.ttl, 600, "litespeed applies X-LiteSpeed-Cache-Control ttl")
    assert_true(ls_ctx.beresp.esi == true, "litespeed applies esi=on")
    assert_eq(#ls_ctx.beresp.tags, 2, "litespeed merges tags")
    assert_eq(ls_ctx.beresp.vary.cookies[1], "currency", "litespeed merges vary")
    assert_eq(#ls_purges, 3, "litespeed executes Purge and Purge2")
    assert_eq(ls_beresp_http["X-LiteSpeed-Tag"], nil, "litespeed strips internal headers")
    assert_eq(ls_beresp_http["X-LiteSpeed-Purge"], nil, "litespeed strips purge header")
    litespeed.ncl_deliver(ls_ctx)
    assert_eq(ls_ctx.resp.http["X-LiteSpeed-Cache"], "hit,private", "litespeed sets X-LiteSpeed-Cache")
    local synth_ctx = { cfg = ls_cfg, resp = { http = ncl_headers.new(), cache_status = "synth", scope = "public" } }
    litespeed.ncl_synth(synth_ctx)
    assert_eq(synth_ctx.resp.http["X-LiteSpeed-Cache"], "miss", "litespeed ncl_synth sets X-LiteSpeed-Cache")
    local pipe_ctx = { cfg = ls_cfg, resp = { http = ncl_headers.new(), cache_status = "bypass", scope = "public" }, nolsc = { purge = function() return 0 end } }
    litespeed.ncl_pipe_response(pipe_ctx)
    assert_eq(pipe_ctx.resp.http["X-LiteSpeed-Cache"], "miss", "litespeed ncl_pipe_response sets X-LiteSpeed-Cache")
end

progress("Testing audit regressions: additive hash, chain cache, init_bereq merge, backend_error synth")
do
    local key_mod = require("nolsc.core.key")
    local ncl_loader = require("nolsc.ncl.loader")
    local ncl_headers = require("nolsc.ncl.headers")
    local cfg_mod = require("nolsc.config")
    local cfg = cfg_mod.defaults()

    -- Additive hash_data keeps distinct URLs separate
    local r1 = { method = "GET", scheme = "http", host = "example.com", uri = "/a", args = "", headers = {} }
    local r2 = { method = "GET", scheme = "http", host = "example.com", uri = "/b", args = "", headers = {} }
    local p1 = key_mod.build_request_parts(r1, cfg, { "tier=free" })
    local p2 = key_mod.build_request_parts(r2, cfg, { "tier=free" })
    assert_true(p1.base_key ~= p2.base_key, "additive hash_data must include request identity")

    -- Explicit custom_key isolates by vhost
    local r3 = { method = "GET", scheme = "http", host = "other.com", uri = "/a", args = "", headers = {} }
    local c1 = key_mod.build_request_parts(r1, cfg, {}, "shared-key")
    local c2 = key_mod.build_request_parts(r2, cfg, {}, "shared-key")
    local c3 = key_mod.build_request_parts(r3, cfg, {}, "shared-key")
    assert_eq(c1.base_key, c2.base_key, "custom_key shares within same vhost")
    assert_true(c1.base_key ~= c3.base_key, "custom_key isolates across vhosts")

    -- resolve_chain returns cached table until reset_cache / trigger_reload
    ncl_loader.reset_cache()
    local ch1 = ncl_loader.resolve_chain({ cache = { ncl_program = "litespeed" } })
    local ch2 = ncl_loader.resolve_chain({ cache = { ncl_program = "litespeed" } })
    assert_true(ch1 == ch2, "resolve_chain should be cached")
    ncl_loader.trigger_reload()
    local ch3 = ncl_loader.resolve_chain({ cache = { ncl_program = "litespeed" } })
    assert_true(ch1 ~= ch3, "trigger_reload should invalidate chain cache")

    -- ncl_backend_error accepts "synth"
    assert_true(ncl_loader.VALID_RETURNS.ncl_backend_error.synth == true, "ncl_backend_error must allow synth")

    -- run_init_bereq runs parent-first and merges fastcgi_params
    local tmp_dir = "/tmp/nolsc_ncl_init_" .. tostring(ngx and ngx.worker and ngx.worker.pid() or "1") .. "_" .. tostring(os.time())
    os.execute("rm -rf " .. tmp_dir .. " && mkdir -p " .. tmp_dir)
    local pfile = tmp_dir .. "/init_child.lua"
    local f = assert(io.open(pfile, "w"))
    f:write([[
        local M = { extends = "litespeed" }
        function M.ncl_init_bereq(ctx)
            ctx.bereq.fastcgi_params.CUSTOM_PARAM = "yes"
        end
        function M.ncl_backend_fetch(_ctx)
            return "fetch"
        end
        return M
    ]])
    f:close()
    ncl_loader.reset_cache()
    local icfg = cfg_mod.defaults()
    icfg.cache.ncl_program = pfile
    local ictx = {
        cfg = icfg,
        bereq = { http = ncl_headers.new(), fastcgi_params = {} },
    }
    ncl_loader.run_init_bereq(icfg, ictx)
    assert_eq(ictx.bereq.http["X-LSCACHE"], "on,crawler,esi", "parent init_bereq must run even with child terminal return")
    assert_eq(ictx.bereq.fastcgi_params.LSCACHE_ADV_CACHE, "1", "parent fastcgi_params preserved")
    assert_eq(ictx.bereq.fastcgi_params.CUSTOM_PARAM, "yes", "child fastcgi_params merged")
    os.execute("rm -rf " .. tmp_dir)
end

progress_done()
