-- SPDX-License-Identifier: GPL-3.0-or-later
-- Default Standard HTTP NCL program (analogous to Varnish builtin.vcl).
-- Contains zero LiteSpeed-specific logic or headers.
local status = require("nolsc.protocol.status")

local M = {}

function M.ncl_recv(ctx)
    local req = ctx.req
    if not req then
        return "pipe"
    end

    if req.hard_bypass or req.is_websocket or req.is_sse then
        return "pipe"
    end

    local cfg = ctx.cfg
    local methods = cfg and cfg.cache and cfg.cache.cacheable_methods
    if req.method == "PURGE" then
        return "purge"
    end
    if methods and not methods[req.method] then
        return "pipe"
    end

    if req.http and req.http["Authorization"] then
        return "pass"
    end

    return "hash"
end

function M.ncl_pipe(_ctx)
    return "pipe"
end

function M.ncl_pipe_response(ctx)
    if not ctx or not ctx.resp or not ctx.resp.http then
        return nil
    end
    local cfg = ctx.cfg
    if cfg and cfg.cache and cfg.cache.debug_headers then
        return nil
    end
    local to_remove = {}
    if type(ctx.resp.http.keys) == "function" then
        for _, k in ipairs(ctx.resp.http.keys()) do
            if status.should_strip_header(k, cfg) then
                to_remove[#to_remove + 1] = k
            end
        end
    else
        for k in pairs(ctx.resp.http) do
            if status.should_strip_header(k, cfg) then
                to_remove[#to_remove + 1] = k
            end
        end
    end
    for _, k in ipairs(to_remove) do
        ctx.resp.http[k] = nil
    end
    return nil
end

function M.ncl_pass(_ctx)
    return "fetch"
end

function M.ncl_hash(ctx)
    local req = ctx.req
    if ctx.nolsc and ctx.nolsc.hash_data and req then
        if req.host then ctx.nolsc.hash_data(req.host) end
        if req.scheme then ctx.nolsc.hash_data(req.scheme) end
        if req.method then ctx.nolsc.hash_data(req.method) end
        if req.url_key then ctx.nolsc.hash_data(req.url_key) end
    end
    return "lookup"
end

function M.ncl_purge(ctx)
    if ctx.req and ctx.req.purge_authorized == false then
        if ctx.nolsc and ctx.nolsc.synth then
            ctx.nolsc.synth(403, "Forbidden")
        end
        return "synth"
    end

    if ctx.nolsc and ctx.nolsc.purge and ctx.req and ctx.req.url_key then
        ctx.nolsc.purge({
            scope = "public",
            mode = "hard",
            kind = "url",
            target = ctx.req.url_key,
        })
    end
    if ctx.nolsc and ctx.nolsc.synth then
        ctx.nolsc.synth(200, "Purged")
    end
    return "synth"
end

function M.ncl_hit(_ctx)
    return "deliver"
end

function M.ncl_miss(_ctx)
    return "fetch"
end

function M.ncl_backend_fetch(_ctx)
    return "fetch"
end

function M.ncl_backend_response(ctx)
    local beresp = ctx.beresp
    if not beresp then
        return "deliver"
    end

    if beresp.uncacheable or (beresp.ttl or 0) <= 0 then
        beresp.uncacheable = true
        return "deliver"
    end

    -- Standard HTTP: do not publicly cache responses carrying Set-Cookie
    -- unless an extending program (e.g., LiteSpeed) explicitly allowed it.
    if beresp.scope == "public" and not beresp.allow_set_cookie then
        local sc = beresp.http and beresp.http["Set-Cookie"]
        if sc ~= nil then
            beresp.uncacheable = true
        end
    end

    return "deliver"
end

function M.ncl_backend_error(_ctx)
    return "deliver"
end

function M.ncl_deliver(_ctx)
    return "deliver"
end

function M.ncl_synth(_ctx)
    return "deliver"
end

return M
