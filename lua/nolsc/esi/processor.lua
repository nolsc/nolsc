-- SPDX-License-Identifier: GPL-3.0-or-later
local esi_ffi = require("nolsc.ffi.esi_ffi")
local str = require("nolsc.util.str")

local M = {}

local function is_allowed_src(src, cfg)
    if not src or src == "" then
        return false, "empty src"
    end
    -- Strip whitespace
    src = str.trim(src)
    if src:sub(1, 1) == "/" and src:sub(1, 2) ~= "//" then
        return true, src
    end
    local scheme, host = src:match("^(https?)://([^/]+)")
    if scheme and host then
        local allow = (cfg.esi and cfg.esi.allow_external_hosts) or {}
        local lhost = str.lower(host)
        for _, h in ipairs(allow) do
            if str.lower(h) == lhost then
                -- Extract path+query for local subrequest if same host, or block external unless explicitly mapped
                local path = src:match("^https?://[^/]+(/.*)$") or "/"
                return true, path
            end
        end
    end
    return false, "disallowed esi src (SSRF guard): " .. src
end

local function split_path_args(src)
    local path, args = src:match("^([^%?]+)%?(.*)$")
    if not path then
        return src, nil
    end
    return path, args
end

local function dbg(cfg, ...)
    if cfg and cfg.cache and cfg.cache.debug_logs then
        ngx.log(ngx.INFO, "nolsc [cache] ", ...)
    end
end

-- Build ngx.location.capture options for one ESI subrequest. The target
-- URI/args/host and per-fragment cache overrides travel as vars (the
-- capture options' `vars`), which the subrequest location reads via
-- $nolsc_esi_*; capture_multi/capture both clone parent headers.
local function build_subrequest_opts(path, args, sub_headers, host_hdr, depth, priv_cookie_value)
    return {
        method = ngx.HTTP_GET,
        args = args,
        always_forward_body = false,
        copy_all_vars = false,
        vars = {
            nolsc_esi_target_uri = path,
            nolsc_esi_target_args = args or "",
            nolsc_esi_depth = tostring(depth + 1),
            nolsc_esi_host = host_hdr or "",
            nolsc_esi_cc = sub_headers["X-NoLSC-ESI-Cache-Control"] or "",
            nolsc_esi_tag = sub_headers["X-NoLSC-ESI-Cache-Tag"] or "",
            nolsc_esi_ttl = sub_headers["X-NoLSC-ESI-TTL"] or "",
            -- Parent private session, so cookie-less clients' fragments
            -- store/lookup under one stable scope across assemblies.
            nolsc_esi_priv = priv_cookie_value or "",
        },
    }
end

-- Walk the plan once, classifying each include as inline-satisfied,
-- blocked (SSRF guard), or fetchable. Fetchable includes become
-- include_reqs entries ({opts, src}) indexed via include_meta[idx].req_idx.
-- Request coalescing: identical includes (same cleaned src and same
-- cache-control/tag/ttl overrides) share a single req_idx/fetch; every
-- occurrence still renders the reused body (onerror stays per-occurrence).
-- Returns (include_reqs, include_meta, coalesced_count).
local function collect_includes(html, plan, cfg, host_hdr, depth, priv_cookie_value)
    local inline_blocks = {}
    local include_reqs = {}
    local include_meta = {}
    local seen = {}
    local coalesced = 0

    for idx, seg in ipairs(plan.segments or {}) do
        if seg.kind == "inline" and seg.name ~= "" then
            inline_blocks[seg.name] = html:sub(seg.start + 1, seg["end"])
        elseif seg.kind == "include" then
            local ok_src, clean_src_or_err = is_allowed_src(seg.src, cfg)
            if ok_src then
                local path, args = split_path_args(clean_src_or_err)
                local dkey = clean_src_or_err .. "\31" .. (seg.cache_control or "")
                    .. "\31" .. (seg.cache_tag or "") .. "\31" .. tostring(seg.ttl or "")
                -- Check if inline block already satisfies this include
                if inline_blocks[seg.src] or inline_blocks[path] then
                    include_meta[idx] = {
                        inline_body = inline_blocks[seg.src] or inline_blocks[path],
                    }
                elseif seen[dkey] then
                    -- Duplicate include: reuse the single fetch for this src.
                    include_meta[idx] = {
                        req_idx = seen[dkey],
                        onerror = seg.onerror,
                        src = clean_src_or_err,
                        coalesced = true,
                    }
                    coalesced = coalesced + 1
                else
                    local sub_headers = {
                        ["X-NoLSC-ESI-Depth"] = tostring(depth + 1),
                        ["X-NoLSC-ESI-Original-URI"] = clean_src_or_err,
                        ["Accept-Encoding"] = "identity",
                    }
                    if host_hdr and host_hdr ~= "" then
                        sub_headers["X-NoLSC-ESI-Host"] = host_hdr
                    end
                    if seg.cache_control and seg.cache_control ~= "" then
                        sub_headers["X-NoLSC-ESI-Cache-Control"] = seg.cache_control
                    end
                    if seg.cache_tag and seg.cache_tag ~= "" then
                        sub_headers["X-NoLSC-ESI-Cache-Tag"] = seg.cache_tag
                    end
                    if seg.ttl then
                        sub_headers["X-NoLSC-ESI-TTL"] = tostring(seg.ttl)
                    end
                    local req_idx = #include_reqs + 1
                    seen[dkey] = req_idx
                    include_reqs[req_idx] = {
                        opts = build_subrequest_opts(path, args, sub_headers, host_hdr, depth, priv_cookie_value),
                        src = clean_src_or_err,
                    }
                    include_meta[idx] = {
                        req_idx = req_idx,
                        onerror = seg.onerror,
                        src = clean_src_or_err,
                    }
                end
            else
                ngx.log(ngx.WARN, "nolsc esi blocked: ", clean_src_or_err)
                include_meta[idx] = {
                    blocked = true,
                    onerror = seg.onerror,
                }
            end
        end
    end

    return include_reqs, include_meta, coalesced
end

function M.process(html, depth, cfg, metrics, host_hdr, priv_cookie_value)
    if not html or html == "" then
        return ""
    end
    local max_depth = (cfg.esi and cfg.esi.max_depth) or 3
    if depth >= max_depth then
        return html
    end

    local plan, err = esi_ffi.parse(html, cfg.lib_dir)
    if not plan then
        ngx.log(ngx.ERR, "nolsc esi parse failed: ", tostring(err))
        return html
    end

    if not plan.has_esi then
        return html
    end

    local include_reqs, include_meta, coalesced = collect_includes(html, plan, cfg, host_hdr, depth, priv_cookie_value)

    -- Dispatch: exactly one unique fetch uses a single capture;
    -- multiple unique includes run concurrently via capture_multi.
    -- (Duplicate includes were coalesced in collect_includes.)
    local resps = {}
    if #include_reqs == 1 then
        dbg(cfg, "esi dispatch mode=single count=1 coalesced=", coalesced, " depth=", depth, " src=", include_reqs[1].src)
        resps = { ngx.location.capture("/_nolsc_esi_subrequest", include_reqs[1].opts) }
    elseif #include_reqs > 1 then
        dbg(cfg, "esi dispatch mode=multi count=", #include_reqs, " coalesced=", coalesced, " depth=", depth)
        local patched = {}
        for i, item in ipairs(include_reqs) do
            patched[i] = { "/_nolsc_esi_subrequest", item.opts }
        end
        resps = { ngx.location.capture_multi(patched) }
    end

    local vhost = host_hdr or "default"
    local out = {}
    for idx, seg in ipairs(plan.segments or {}) do
        if seg.kind == "literal" then
            out[#out + 1] = html:sub(seg.start + 1, seg["end"])
        elseif seg.kind == "inline" then
            if seg.fetchable then
                out[#out + 1] = html:sub(seg.start + 1, seg["end"])
            end
        elseif seg.kind == "include" then
            local meta = include_meta[idx]
            if meta and meta.inline_body then
                out[#out + 1] = meta.inline_body
                if metrics then metrics.inc_esi(vhost, "inline") end
            elseif meta and meta.blocked then
                if metrics then metrics.inc_esi(vhost, "error") end
            elseif meta and meta.req_idx then
                local r = resps[meta.req_idx]
                if r and r.status >= 200 and r.status < 400 then
                    out[#out + 1] = r.body or ""
                    local frag_status = (r.header and (r.header["X-NoLSC-Cache"] or r.header["x-nolsc-cache"])) or "miss"
                    if metrics then metrics.inc_esi(vhost, frag_status == "hit" and "hit" or "miss") end
                else
                    if metrics then metrics.inc_esi(vhost, "error") end
                    if meta.onerror == "continue" then
                        -- graceful omission
                        out[#out + 1] = ""
                    else
                        ngx.log(ngx.WARN, "nolsc esi fragment failed: ", tostring(meta.src), " status=", tostring(r and r.status))
                        out[#out + 1] = ""
                    end
                end
            end
        end
    end

    return table.concat(out)
end

-- Streaming variant for outermost client responses: every include is
-- dispatched up-front as a single capture in its own light thread
-- (parallel fetch), then segments are emitted in document order --
-- literals immediately, each fragment as soon as its thread finishes
-- (later fragments keep running meanwhile). Returns total bytes emitted.
-- Falls back to sequential single captures if thread spawn is unavailable.
function M.process_stream(html, depth, cfg, metrics, host_hdr, emit, priv_cookie_value)
    if not html or html == "" then
        return 0
    end
    local max_depth = (cfg.esi and cfg.esi.max_depth) or 3
    if depth >= max_depth then
        emit(html)
        return #html
    end

    local plan, err = esi_ffi.parse(html, cfg.lib_dir)
    if not plan then
        ngx.log(ngx.ERR, "nolsc esi parse failed: ", tostring(err))
        emit(html)
        return #html
    end
    if not plan.has_esi then
        emit(html)
        return #html
    end

    local include_reqs, include_meta, coalesced = collect_includes(html, plan, cfg, host_hdr, depth, priv_cookie_value)
    local vhost = host_hdr or "default"

    local threads = {}
    local results = {}
    local done = {}
    local threaded = 0
    if ngx.thread and ngx.thread.spawn then
        for i, item in ipairs(include_reqs) do
            local it = item
            local th = ngx.thread.spawn(function()
                return ngx.location.capture("/_nolsc_esi_subrequest", it.opts)
            end)
            threads[i] = th
            if th then threaded = threaded + 1 end
        end
    end
    dbg(cfg, "esi stream start depth=", depth, " includes=", #include_reqs, " coalesced=", coalesced, " threaded=", threaded)

    local bytes = 0
    local function out(s)
        if s and s ~= "" then
            emit(s)
            bytes = bytes + #s
        end
    end

    for idx, seg in ipairs(plan.segments or {}) do
        if seg.kind == "literal" then
            out(html:sub(seg.start + 1, seg["end"]))
        elseif seg.kind == "inline" then
            if seg.fetchable then
                out(html:sub(seg.start + 1, seg["end"]))
            end
        elseif seg.kind == "include" then
            local meta = include_meta[idx]
            if meta and meta.inline_body then
                out(meta.inline_body)
                if metrics then metrics.inc_esi(vhost, "inline") end
            elseif meta and meta.blocked then
                if metrics then metrics.inc_esi(vhost, "error") end
            elseif meta and meta.req_idx then
                -- Coalesced duplicates share one fetch: wait/capture once,
                -- then reuse the memoized response for every occurrence.
                local r = results[meta.req_idx]
                if not done[meta.req_idx] then
                    local th = threads[meta.req_idx]
                    if th then
                        local ok, res = ngx.thread.wait(th)
                        if ok then r = res end
                    else
                        r = ngx.location.capture("/_nolsc_esi_subrequest", include_reqs[meta.req_idx].opts)
                    end
                    results[meta.req_idx] = r
                    done[meta.req_idx] = true
                end
                if r and r.status >= 200 and r.status < 400 then
                    out(r.body or "")
                    local frag_status = (r.header and (r.header["X-NoLSC-Cache"] or r.header["x-nolsc-cache"])) or "miss"
                    if metrics then metrics.inc_esi(vhost, frag_status == "hit" and "hit" or "miss") end
                else
                    if metrics then metrics.inc_esi(vhost, "error") end
                    if meta.onerror ~= "continue" then
                        ngx.log(ngx.WARN, "nolsc esi fragment failed: ", tostring(meta.src), " status=", tostring(r and r.status))
                    end
                end
            end
        end
    end

    return bytes
end

return M
