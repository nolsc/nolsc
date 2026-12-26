-- SPDX-License-Identifier: GPL-3.0-or-later
local M = {}

local function env_or(name, fallback)
    local v = os.getenv(name)
    if v and v ~= "" then return v end
    return fallback
end

function M.defaults()
    return {
        lib_dir = env_or("NOLSC_LIB_DIR", "/usr/local/nolsc/lib"),
        admin_token = env_or("NOLSC_ADMIN_TOKEN", "nolsc-dev-admin-token"),
        hmac_secret = env_or("NOLSC_HMAC_SECRET", "nolsc-dev-hmac-secret-change-me"),
        internal_secret = env_or("NOLSC_INTERNAL_SECRET", "nolsc-dev-internal-secret"),
        admin_allow_ips = { "127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" },
        purge_allow_ips = { "127.0.0.1", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16" },
        storage = {
            driver = "lmdb_disk",
            cache_dir = env_or("NOLSC_CACHE_DIR", "/var/cache/nolsc"),
            map_size_bytes = 512 * 1024 * 1024,
            inline_threshold_bytes = 65536,
            max_disk_bytes = 2 * 1024 * 1024 * 1024,
            max_readers = 256,
            janitor_interval_sec = 30,
            janitor_batch_size = 500,
        },
        cache = {
            default_ttl = 0,          -- 0 means only cache when origin emits cache headers
            default_public_ttl = 300, -- fallback when `public` has no max-age
            default_swr = 60,
            default_sie = 300,
            max_body_bytes = 32 * 1024 * 1024,
            lock_timeout = 10,
            lock_exptime = 30,
            litespeed_compat_headers = true,
            debug_headers = false,
            debug_logs = false, -- emit [cache] action logs (hit/miss/store/bypass/revalidate/ESI) at INFO
            ncl_program = env_or("NOLSC_NCL_PROGRAM", ""),
            ncl_unsafe_env = false,
            ncl_reload_check_sec = 2,
            ncl_max_restarts = 4,
            ncl_max_retries = 2,
            anon_private_shared = false, -- true: cookie-less clients share one private scope (guest); false: per-client nolsc_priv injected through ESI
            trust_forwarded_headers = true, -- trust X-Forwarded-* / X-Real-IP / Forwarded (scheme, client IP, host) behind a TLS-terminating proxy; set false if directly exposed
            trusted_proxies = {}, -- when non-empty, forwarded headers are only trusted from these peer IPs/CIDRs
            cacheable_methods = { GET = true, HEAD = true },
            cacheable_statuses = { [200] = true, [203] = true, [206] = true, [300] = true, [301] = true, [404] = true, [410] = true },
            bypass_uri_patterns = {
                "^/wp%-admin",
                "^/wp%-login%.php",
                "^/xmlrpc%.php",
                "^/_nolsc",
            },
            bypass_cookies = {
                "wordpress_logged_in_",
                "wp%-postpass_",
                "comment_author_",
                "woocommerce_items_in_cart",
            },
            private_session_cookie = "nolsc_priv",
            private_session_ttl = 86400 * 7,
            cms_session_cookies = {
                "PHPSESSID",
                "wordpress_logged_in_*",
                "woocommerce_cart_hash",
                "wp_woocommerce_session_*",
            },
            strip_query_prefixes = { "utm_", "fbclid", "gclid", "mc_", "_ga" },
            strip_query_exact = {},
            vary_webp = true,
            vary_mobile = true,
            vary_lscache_cookie = "_lscache_vary",
        },
        compression = {
            enabled = true,
            supported = { "zstd", "br", "gzip" },
            min_bytes = 256,
            zstd_level = 3,
            br_level = 4,
            gzip_level = 6,
            max_decompress_bytes = 64 * 1024 * 1024,
            compressible_types = {
                "text/",
                "application/javascript",
                "application/x-javascript",
                "application/json",
                "application/xml",
                "application/xhtml+xml",
                "application/rss+xml",
                "image/svg+xml",
            },
        },
        esi = {
            enabled = true,
            max_depth = 3,
            allow_external_hosts = {},
            fragment_timeout_ms = 5000,
        },
        crawler = {
            concurrency = 4,
            delay_ms = 50,
            max_load = 4.0,
            max_urls = 5000,
            timeout_ms = 8000,
            vary_profiles = {
                { name = "desktop", headers = { ["User-Agent"] = "nolsc-crawler/1.0" } },
                { name = "mobile", headers = { ["User-Agent"] = "Mozilla/5.0 (iPhone; Mobile) nolsc-crawler/1.0" } },
            },
        },
        loopback_port = tonumber(env_or("NOLSC_PROXY_PORT", "8080")),
        vhosts = {},
    }
end

local function deep_merge(base, over)
    if type(over) ~= "table" then return base end
    local out = {}
    for k, v in pairs(base) do
        if type(v) == "table" and type(over[k]) == "table" then
            -- preserve array-like tables if overridden
            if #v > 0 or #over[k] > 0 then
                out[k] = over[k]
            else
                out[k] = deep_merge(v, over[k])
            end
        elseif over[k] ~= nil then
            out[k] = over[k]
        else
            out[k] = v
        end
    end
    for k, v in pairs(over) do
        if out[k] == nil then
            out[k] = v
        end
    end
    return out
end

local active_config = M.defaults()

function M.load(user_cfg)
    if type(user_cfg) == "string" then
        local chunk, err = loadfile(user_cfg)
        if not chunk then
            return nil, "failed to load config file: " .. tostring(err)
        end
        user_cfg = chunk()
    end
    if type(user_cfg) == "table" then
        active_config = deep_merge(M.defaults(), user_cfg)
    else
        active_config = M.defaults()
    end
    return active_config
end

function M.get()
    return active_config
end

function M.for_vhost(vhost)
    local cfg = active_config
    if vhost and cfg.vhosts and cfg.vhosts[vhost] then
        return deep_merge(cfg, cfg.vhosts[vhost])
    end
    return cfg
end

return M
