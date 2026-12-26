-- SPDX-License-Identifier: GPL-3.0-or-later
-- Central configuration for NoLSC OpenResty + Rust page cache
local function env_or(name, fallback)
    local v = os.getenv(name)
    if v and v ~= "" then return v end
    return fallback
end

return {
    lib_dir = env_or("NOLSC_LIB_DIR", "/usr/local/nolsc/lib"),
    admin_token = env_or("NOLSC_ADMIN_TOKEN", "nolsc-dev-admin-token"),
    hmac_secret = env_or("NOLSC_HMAC_SECRET", "nolsc-dev-hmac-secret-change-me"),
    internal_secret = env_or("NOLSC_INTERNAL_SECRET", "nolsc-dev-internal-secret"),
    loopback_port = tonumber(env_or("NOLSC_PROXY_PORT", "8080")),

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
        default_ttl = 0,
        default_public_ttl = 300,
        default_swr = 60,
        default_sie = 300,
        litespeed_compat_headers = true,
        debug_headers = false,
        debug_logs = false,
        ncl_program = env_or("NOLSC_NCL_PROGRAM", ""),
        ncl_unsafe_env = false,
        ncl_reload_check_sec = 2,
        ncl_max_restarts = 4,
        ncl_max_retries = 2,
        anon_private_shared = false,
        trust_forwarded_headers = true,
        trusted_proxies = {},
        vary_webp = true,
        vary_mobile = true,
        vary_lscache_cookie = "_lscache_vary",
        private_session_cookie = "nolsc_priv",
        cms_session_cookies = {
            "PHPSESSID",
            "wordpress_logged_in_*",
            "woocommerce_cart_hash",
            "wp_woocommerce_session_*",
        },
    },

    compression = {
        enabled = true,
        supported = { "zstd", "br", "gzip" },
        min_bytes = 256,
        zstd_level = 3,
        br_level = 4,
        gzip_level = 6,
    },

    esi = {
        enabled = true,
        max_depth = 3,
        allow_external_hosts = {},
    },

    crawler = {
        concurrency = 4,
        delay_ms = 20,
        max_load = 8.0,
        max_urls = 5000,
        timeout_ms = 8000,
        vary_profiles = {
            { name = "desktop", headers = { ["User-Agent"] = "nolsc-crawler/1.0" } },
        },
    },

    -- Example per-vhost override
    vhosts = {
        ["php.localhost"] = {
            loopback_port = 8081,
        },
    },
}
