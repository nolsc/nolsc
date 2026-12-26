-- SPDX-License-Identifier: GPL-3.0-or-later
-- Custom VCL-style NCL test program exercising all 13 lifecycle hooks,
-- bounded restart/retry, header & body mutation, and `extends = "litespeed"`.
local M = {
    extends = "litespeed",
}

local retry_attempts = {}

function M.ncl_recv(ctx)
    local req = ctx.req
    if not req then return nil end

    if req.uri == "/vcl-synth" then
        ctx.nolsc.synth(418, "Teapot from ncl_recv")
        return "synth"
    end

    if req.uri == "/vcl-restart" then
        return "restart"
    end

    if req.uri == "/vcl-pass" then
        return "pass"
    end

    if req.uri == "/vcl-pipe" then
        return "pipe"
    end

    if req.method == "PURGE" and req.uri == "/vcl-purge" then
        return "purge"
    end

    if req.uri == "/vcl-rewrite-recv" then
        req.uri = "/public"
        return "hash"
    end

    -- Fall through to litespeed -> builtin
    return nil
end

function M.ncl_hash(ctx)
    local tier = ctx.req and ctx.req.http and ctx.req.http["X-Tier"]
    if tier and ctx.nolsc and ctx.nolsc.hash_data then
        ctx.nolsc.hash_data("tier=" .. tier)
    end
    return nil
end

function M.ncl_hit(ctx)
    if ctx.req and ctx.req.http and ctx.req.http["X-Force-Pass"] == "1" then
        return "pass"
    end
    if ctx.req and ctx.req.http and ctx.req.http["X-Force-Miss"] == "1" then
        return "miss"
    end
    return "deliver"
end

function M.ncl_miss(_ctx)
    return "fetch"
end

function M.ncl_pass(ctx)
    if ctx.bereq and ctx.bereq.http then
        ctx.bereq.http["X-NCL-Pass"] = "1"
    end
    return "fetch"
end

function M.ncl_pipe(ctx)
    if ctx.bereq and ctx.bereq.http then
        ctx.bereq.http["X-NCL-Pipe"] = "1"
    end
    return nil
end

function M.ncl_pipe_response(ctx)
    if ctx.resp and ctx.resp.http then
        ctx.resp.http["X-NCL-Pipe-Response"] = "1"
    end
    return nil
end

function M.ncl_purge(ctx)
    if ctx.req and ctx.req.uri == "/vcl-purge" then
        if ctx.nolsc and ctx.nolsc.synth then
            ctx.nolsc.synth(200, "Custom VCL Purged")
        end
        return "synth"
    end
    return nil
end

function M.ncl_backend_fetch(ctx)
    if ctx.bereq and ctx.bereq.http then
        ctx.bereq.http["X-NCL-Backend-Fetch"] = "1"
    end
    if ctx.req and ctx.req.uri == "/vcl-rewrite-bereq" and ctx.bereq then
        ctx.bereq.uri = "/public"
    end
    -- Returning "fetch" early must still preserve litespeed's ncl_init_bereq defaults
    return "fetch"
end

function M.ncl_backend_response(ctx)
    local beresp = ctx.beresp
    if not beresp then return nil end

    if ctx.req and ctx.req.http and ctx.req.http["X-Override-Status"] == "1" then
        beresp.status = 201
    end

    if ctx.req and ctx.req.uri == "/vcl-retry" then
        local key = ctx.req.http and ctx.req.http["X-Retry-Key"] or "default"
        local n = (retry_attempts[key] or 0) + 1
        retry_attempts[key] = n
        if n < 2 then
            return "retry"
        end
        retry_attempts[key] = nil
        if beresp.http then
            beresp.http["X-NCL-Retried"] = tostring(n)
        end
    end

    if beresp.http then
        beresp.http["X-NCL-Backend-Response"] = "1"
    end
    -- Fall through to litespeed -> builtin so X-LiteSpeed-* still works
    return nil
end

function M.ncl_backend_error(ctx)
    if ctx.req and ctx.req.uri == "/vcl-backend-error" then
        return "abandon"
    end
    if ctx.req and ctx.req.uri == "/esi-frag-fail" and ctx.error_status and ctx.error_status >= 500 then
        if ctx.nolsc and ctx.nolsc.synth then
            ctx.nolsc.synth(503, "Custom backend error", "CUSTOM_ERR_" .. tostring(ctx.error_status))
        end
        return "synth"
    end
    return "deliver"
end

function M.ncl_deliver(ctx)
    local resp = ctx.resp
    if not resp or not resp.http then return nil end

    resp.http["X-NCL-Custom"] = "ok"

    -- Mutate body only when explicitly requested (header-only preserves variants)
    if ctx.req and ctx.req.http and ctx.req.http["X-Mutate-Body"] == "1" then
        resp.body = tostring(resp.body or "") .. "<!--NCL-->"
    end

    -- Fall through to litespeed so X-LiteSpeed-Cache is also emitted
    return nil
end

function M.ncl_synth(ctx)
    if ctx.resp and ctx.resp.http then
        ctx.resp.http["X-NCL-Synth"] = "1"
    end
    return "deliver"
end

return M
