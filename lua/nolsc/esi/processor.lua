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

function M.process(html, depth, cfg, metrics, host_hdr)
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

    local inline_blocks = {}
    local include_reqs = {}
    local include_meta = {}

    for idx, seg in ipairs(plan.segments or {}) do
        if seg.kind == "inline" and seg.name ~= "" then
            inline_blocks[seg.name] = html:sub(seg.start + 1, seg["end"])
        elseif seg.kind == "include" then
            local ok_src, clean_src_or_err = is_allowed_src(seg.src, cfg)
            if ok_src then
                local path, args = split_path_args(clean_src_or_err)
                -- Check if inline block already satisfies this include
                if inline_blocks[seg.src] or inline_blocks[path] then
                    include_meta[idx] = {
                        inline_body = inline_blocks[seg.src] or inline_blocks[path],
                    }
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
                    include_reqs[req_idx] = {
                        "/_nolsc_esi_subrequest",
                        {
                            method = ngx.HTTP_GET,
                            args = args,
                            always_forward_body = false,
                            copy_all_vars = false,
                            ctx = {
                                nolsc_esi_uri = path,
                                nolsc_esi_args = args,
                                nolsc_esi_headers = sub_headers,
                                nolsc_esi_host = host_hdr,
                            },
                        },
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

    local resps = {}
    if #include_reqs > 0 then
        -- Pass URI via internal header/var since capture_multi forwards request headers
        local patched = {}
        for i, item in ipairs(include_reqs) do
            local opts = item[2]
            local h = opts.ctx.nolsc_esi_headers
            local uri_full = opts.ctx.nolsc_esi_uri .. (opts.ctx.nolsc_esi_args and ("?" .. opts.ctx.nolsc_esi_args) or "")
            -- Encode target URI cleanly in query arg `_nolsc_sub_uri`? Better: use `uri` directly on `/_nolsc_esi_subrequest`
            -- Wait: internal location `/_nolsc_esi_subrequest` reads `ngx.var.http_x_nolsc_esi_uri` or request arg!
            -- Since ngx.location.capture_multi clones parent request headers unless overridden, we use ngx.req.set_header or args!
            -- Actually ngx.location.capture_multi supports `args = ...`! Passing `_nolsc_target`? Even cleaner:
            -- Nginx variables or args on `/_nolsc_esi_subrequest`! Let's pass `ctx` + `vars`! OpenResty supports `vars` in capture options!
            patched[i] = {
                "/_nolsc_esi_subrequest",
                {
                    method = ngx.HTTP_GET,
                    args = opts.args,
                    vars = {
                        nolsc_esi_target_uri = opts.ctx.nolsc_esi_uri,
                        nolsc_esi_target_args = opts.ctx.nolsc_esi_args or "",
                        nolsc_esi_depth = tostring(depth + 1),
                        nolsc_esi_host = opts.ctx.nolsc_esi_host or "",
                        nolsc_esi_cc = h["X-NoLSC-ESI-Cache-Control"] or "",
                        nolsc_esi_tag = h["X-NoLSC-ESI-Cache-Tag"] or "",
                        nolsc_esi_ttl = h["X-NoLSC-ESI-TTL"] or "",
                    },
                },
            }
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

return M
