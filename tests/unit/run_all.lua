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

print("[1/7] Testing Rust libnolsc_compress.so via LuaJIT FFI...")
do
    local payload = string.rep("Hello nolsc compression FFI! ", 40)
    for _, algo in ipairs({ "identity", "gzip", "br", "zstd" }) do
        local c, cerr = compress_ffi.compress(algo, payload, 4, lib_dir)
        assert_true(c ~= nil, "compress failed for " .. algo .. ": " .. tostring(cerr))
        local d, derr = compress_ffi.decompress(algo, c, 1024 * 1024, lib_dir)
        assert_true(d ~= nil, "decompress failed for " .. algo .. ": " .. tostring(derr))
        assert_eq(d, payload, "roundtrip mismatch for " .. algo)
    end
end

print("[2/7] Testing Rust libnolsc_esi.so via LuaJIT FFI...")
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

print("[3/7] Testing Rust libnolsc_storage.so via StorageAdapter interface...")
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

print("[4/7] Testing LiteSpeed + RFC 9111 protocol parser & precedence...")
do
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
end

print("[5/7] Testing X-LiteSpeed-Purge multi-command parser...")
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
end

print("[6/7] Testing key canonicalization, Vary & HMAC private session...")
do
    local cfg = require("nolsc.config").defaults()
    local q = str.canonical_query("z=2&utm_source=x&fbclid=9&a=1", cfg.cache.strip_query_prefixes)
    assert_eq(q, "a=1&z=2")

    local signed = key_mod.sign_priv_id("abcd1234", cfg.hmac_secret)
    assert_eq(key_mod.verify_priv_cookie(signed, cfg.hmac_secret), "abcd1234")
    assert_eq(key_mod.verify_priv_cookie("abcd1234.deadbeef", cfg.hmac_secret), nil)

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

print("[7/7] Testing XML sitemap & sitemapindex parser...")
do
    local sm = sitemap.parse([[<urlset><url><loc>http://localhost:8080/a&amp;b=1</loc></url></urlset>]])
    assert_eq(sm.urls[1], "http://localhost:8080/a&b=1")
    local idx = sitemap.parse([[<sitemapindex><sitemap><loc>http://localhost:8080/s1.xml</loc></sitemap></sitemapindex>]])
    assert_eq(idx.sitemaps[1], "http://localhost:8080/s1.xml")
end

print("ALL LUAJIT FFI & UNIT TESTS PASSED!")
