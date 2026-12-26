-- SPDX-License-Identifier: GPL-3.0-or-later
-- Example VCL-style NCL (NoLSC Configuration Language) program.
-- Enable via `cache.ncl_program = "/path/to/your.ncl.lua"` in `conf/nolsc.config.lua`
-- or the `NOLSC_NCL_PROGRAM` environment variable.
--
-- Sandbox note:
--   By default, user NCL files execute in a restricted allowlist sandbox:
--     Allowed: pairs, ipairs, next, tostring, tonumber, type, pcall, xpcall,
--              select, unpack, error, assert, string, table, math, bit,
--              safe ngx.* (re, time, now, escape_uri, unescape_uri, log),
--              and require("nolsc.*").
--     Blocked: os, io, ffi, loadfile, raw _G, and non-nolsc require().
--   Set `cache.ncl_unsafe_env = true` only if you explicitly trust your NCL file
--   and need unrestricted LuaJIT globals.
--
-- Inheritance (`M.extends`):
--   - Omit `M.extends` to extend pure Standard HTTP `builtin` defaults.
--   - Set `M.extends = "litespeed"` to inherit LiteSpeed/LSCache compatibility
--     (`X-LiteSpeed-*`, purges, vary, `X-LSCACHE`, `LSCACHE_*` FastCGI params)
--     before falling through to `builtin`.
--   - Return `nil` from any hook to fall through to the next program in the chain.

local M = {
    extends = "litespeed",
}

-- Request routing: return "hash" | "pass" | "pipe" | "purge" | "synth" | "restart"
-- Note on pass vs pipe:
--   - "pass" from ncl_recv is a soft bypass: skips cache lookup & stampede lock,
--     still assembles ESI and allows storing per response headers (e.g. private).
--   - "pass" from ncl_hit, ncl_miss, or ncl_backend_response is a no-store pass.
--   - "pipe" is a zero-copy streaming bypass (@nolsc_upstream_pass; no ESI/store).
-- Mutations to ctx.req.{uri,args,host,http} in ncl_recv are propagated.
function M.ncl_recv(ctx)
    local req = ctx.req
    if req.uri == "/healthz" then
        ctx.nolsc.synth(200, "ok")
        return "synth"
    end
    if req.http["X-Bypass-Cache"] == "1" then
        return "pass"
    end
    return nil
end

-- Cache key contributions:
--   - ctx.nolsc.hash_data(val) is strictly additive to host|scheme|method|url_key.
--   - ctx.nolsc.set_hash_key(key) replaces the base key (still vhost/scope/vary isolated).
-- Return "lookup" (or nil to fall through).
function M.ncl_hash(ctx)
    local currency = ctx.req.cookies and ctx.req.cookies["currency"]
    if currency and currency ~= "" then
        ctx.nolsc.hash_data("currency=" .. currency)
    end
    return nil
end

-- Cache hit decision: return "deliver" | "pass" | "miss" | "restart" | "synth"
function M.ncl_hit(_ctx)
    return nil
end

-- Cache miss decision: return "fetch" | "pass" | "restart" | "synth"
function M.ncl_miss(_ctx)
    return nil
end

-- Pass decision: return "fetch" | "synth" | "restart"
function M.ncl_pass(_ctx)
    return nil
end

-- Pipe decision: mutate ctx.bereq.http / ctx.bereq.fastcgi_params; return "pipe" | "synth"
function M.ncl_pipe(_ctx)
    return nil
end

-- Pipe response headers (e.g., bypassed POST): mutate ctx.resp.http or call ctx.nolsc.purge(cmd)
function M.ncl_pipe_response(_ctx)
    return nil
end

-- PURGE method handler: call ctx.nolsc.purge(cmd) / ctx.nolsc.synth(status, reason)
function M.ncl_purge(_ctx)
    return nil
end

-- Parent-first pre-upstream defaults (runs bottom-up: builtin -> litespeed -> user)
-- Always runs before ncl_pipe / ncl_backend_fetch even if child hooks return early.
function M.ncl_init_bereq(ctx)
    ctx.bereq.fastcgi_params.MY_CUSTOM_FLAG = "1"
end

-- Before upstream fetch: mutate ctx.bereq.{uri,args,host,http,fastcgi_params}; return "fetch" | "abandon"
function M.ncl_backend_fetch(ctx)
    ctx.bereq.http["X-Edge"] = "nolsc"
    return nil
end

-- After upstream response (status < 500): tune ctx.beresp.{status,scope,ttl,swr,sie,esi,tags,vary,uncacheable}
-- Return "deliver" | "retry" | "abandon" | "pass"
function M.ncl_backend_response(ctx)
    if ctx.beresp.http["X-Force-Short-TTL"] == "1" then
        ctx.beresp.ttl = 10
    end
    return nil
end

-- After upstream error (status >= 500 or connection failure):
-- Inspect ctx.error_status and ctx.beresp.{status,http,body,has_stale,serve_stale}.
-- Return "deliver" | "retry" | "abandon" | "synth"
function M.ncl_backend_error(_ctx)
    return nil
end

-- Before client delivery: mutate ctx.resp.http (header-only keeps pre-compressed edge variants!)
-- Reading/assigning ctx.resp.body triggers lazy decompression and serves identity.
-- Return "deliver" | "restart" | "synth"
function M.ncl_deliver(ctx)
    ctx.resp.http["X-Served-By"] = "nolsc-custom"
    return nil
end

-- Synthetic response customization: return "deliver" | "restart"
function M.ncl_synth(ctx)
    ctx.resp.http["X-NoLSC-Synth"] = "1"
    return nil
end

return M
