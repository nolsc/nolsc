-- SPDX-License-Identifier: GPL-3.0-or-later
local str = require("nolsc.util.str")

local M = {}

local function generate_random_hex(bytes)
    local out = {}
    -- Combine ngx.worker.pid, ngx.now, math.random and sha256 for unguessable session id
    local seed_str = tostring(ngx.now()) .. ":" .. tostring(ngx.worker.pid()) .. ":" .. tostring(math.random(1, 2147483647)) .. ":" .. tostring(ngx.var.connection or "")
    local h = str.sha256_hex(seed_str)
    return h:sub(1, (bytes or 16) * 2)
end

function M.sign_priv_id(priv_id, hmac_secret)
    local sig = str.hmac_sha256_hex(hmac_secret, priv_id):sub(1, 32)
    return priv_id .. "." .. sig
end

function M.verify_priv_cookie(cookie_val, hmac_secret)
    if not cookie_val or cookie_val == "" then
        return nil
    end
    local id, sig = cookie_val:match("^([0-9a-fA-F]+)%.([0-9a-fA-F]+)$")
    if not id or not sig then
        return nil
    end
    local expected = str.hmac_sha256_hex(hmac_secret, id):sub(1, 32)
    if str.const_time_eq(sig, expected) then
        return id
    end
    return nil
end

-- priv_override: signed nolsc_priv value injected by the parent ESI
-- handler (or SWR revalidation) so fragments share the outer session.
-- cookie_value in the result is always the signed priv_id (for such
-- injection); issue_cookie_* are only set when this resolution minted
-- the id and it should be Set-Cookied to the client.
function M.resolve_private_session(cookies_map, cfg, priv_override)
    local cache_cfg = cfg.cache or {}
    local cookie_name = cache_cfg.private_session_cookie or "nolsc_priv"
    local raw_priv = cookies_map[cookie_name]
    local priv_id = M.verify_priv_cookie(raw_priv, cfg.hmac_secret)
        or M.verify_priv_cookie(priv_override, cfg.hmac_secret)
    local newly_issued = nil

    local cms_parts = str.glob_match_cookie_keys(cookies_map, cache_cfg.cms_session_cookies or {})

    if not priv_id then
        -- No nolsc_priv cookie: derive the id deterministically from the
        -- CMS session cookies when present. Private ESI fragments are
        -- subrequests and never get a nolsc_priv issued to the client,
        -- so a random id here would re-scope every assembly and stored
        -- private fragments could never be looked up again.
        if #cms_parts > 0 then
            priv_id = str.sha256_hex("nolsc-cms:" .. table.concat(cms_parts, ";")):sub(1, 32)
            newly_issued = M.sign_priv_id(priv_id, cfg.hmac_secret)
        elseif cache_cfg.anon_private_shared then
            -- Opt-in: all cookie-less clients share one guest scope.
            priv_id = str.sha256_hex("nolsc-anon-shared"):sub(1, 32)
        else
            priv_id = generate_random_hex(16)
            newly_issued = M.sign_priv_id(priv_id, cfg.hmac_secret)
        end
    end

    local combined = priv_id .. "|" .. table.concat(cms_parts, ";")
    local effective_sid = str.sha256_hex(combined):sub(1, 32)

    return {
        priv_id = priv_id,
        effective_sid = effective_sid,
        scope = "private:" .. effective_sid,
        cookie_value = M.sign_priv_id(priv_id, cfg.hmac_secret),
        issue_cookie_name = newly_issued and cookie_name or nil,
        issue_cookie_value = newly_issued,
    }
end

function M.format_priv_set_cookie(name, val, cfg, is_https)
    local ttl = (cfg.cache and cfg.cache.private_session_ttl) or (86400 * 7)
    local sc = name .. "=" .. val .. "; Path=/; Max-Age=" .. tostring(ttl) .. "; HttpOnly; SameSite=Lax"
    if is_https then
        sc = sc .. "; Secure"
    end
    return sc
end

function M.build_request_parts(req, cfg, extra_hash_parts, custom_key)
    local cache_cfg = cfg.cache or {}
    local vhost = str.lower(req.host or "default")
    local scheme = str.lower(req.scheme or "http")
    local method = string.upper(req.method or "GET")
    local path = req.uri or "/"
    local cquery = str.canonical_query(req.args or "", cache_cfg.strip_query_prefixes, cache_cfg.strip_query_exact)
    local url_key = path .. (cquery ~= "" and ("?" .. cquery) or "")
    local identity = vhost .. "|" .. scheme .. "|" .. method .. "|" .. url_key
    local base_raw
    if custom_key and custom_key ~= "" then
        -- Explicit full-key replacement stays isolated per vhost (scope/vary still applied in build_cache_key).
        base_raw = vhost .. "|custom|" .. tostring(custom_key)
    elseif extra_hash_parts and #extra_hash_parts > 0 then
        -- hash_data is strictly additive to request identity.
        base_raw = identity .. "|" .. table.concat(extra_hash_parts, "|")
    else
        base_raw = identity
    end
    local base_key = str.sha256_hex(base_raw)

    return {
        vhost = vhost,
        scheme = scheme,
        method = method,
        path = path,
        cquery = cquery,
        url_key = url_key,
        base_raw = base_raw,
        base_key = base_key,
    }
end

function M.compute_vary_tuple(req, cookies_map, vary_spec, _cfg)
    -- Origin-declared no-vary (persisted in the vary spec): the entry is
    -- keyed with an empty tuple at store time, so lookup must match.
    if vary_spec and vary_spec.no_vary then
        return ""
    end
    local headers = req.headers or {}
    local parts = {}

    if vary_spec then
        for _, hname in ipairs(vary_spec.headers or {}) do
            local lh = str.lower(hname)
            if lh ~= "accept-encoding" then
                parts[#parts + 1] = "h:" .. lh .. "=" .. tostring(headers[lh] or "")
            end
        end
        for _, cname in ipairs(vary_spec.cookies or {}) do
            parts[#parts + 1] = "c:" .. cname .. "=" .. tostring(cookies_map[cname] or "")
        end
        for _, vval in ipairs(vary_spec.values or {}) do
            parts[#parts + 1] = "v:" .. tostring(vval)
        end
    end

    return table.concat(parts, "|")
end

function M.build_cache_key(base_key, scope, vary_tuple)
    return str.sha256_hex(base_key .. "|" .. (scope or "public") .. "|" .. (vary_tuple or ""))
end

return M
