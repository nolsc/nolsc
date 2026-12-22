-- SPDX-License-Identifier: GPL-3.0-or-later
local M = {}

local LATENCY_BUCKETS = { 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0 }

local function dict()
    return ngx and ngx.shared and ngx.shared.nolsc_metrics or nil
end

local function incr(key, delta)
    local d = dict()
    if not d then return end
    d:incr(key, delta or 1, 0)
end

function M.inc_request(vhost, status, scope)
    incr("req|" .. (vhost or "default") .. "|" .. (status or "unknown") .. "|" .. (scope or "public"), 1)
end

function M.inc_esi(vhost, status)
    incr("esi|" .. (vhost or "default") .. "|" .. (status or "miss"), 1)
end

function M.inc_purge(vhost, ptype, mode)
    incr("purge|" .. (vhost or "default") .. "|" .. (ptype or "tag") .. "|" .. (mode or "hard"), 1)
end

function M.inc_crawler(result)
    incr("crawl|" .. (result or "warmed"), 1)
end

function M.observe_latency(phase, seconds)
    local d = dict()
    if not d or not seconds then return end
    d:incr("lat_sum|" .. phase, seconds, 0)
    d:incr("lat_cnt|" .. phase, 1, 0)
    for _, b in ipairs(LATENCY_BUCKETS) do
        if seconds <= b then
            d:incr("lat_b|" .. phase .. "|" .. tostring(b), 1, 0)
        end
    end
    d:incr("lat_b|" .. phase .. "|+Inf", 1, 0)
end

function M.snapshot()
    local d = dict()
    local out = {
        requests = { hit = 0, miss = 0, stale = 0, bypass = 0, hit_304 = 0, total = 0 },
        esi = { hit = 0, miss = 0, error = 0, inline = 0 },
        purges = 0,
        crawler = { warmed = 0, already_hit = 0, error = 0 },
    }
    if not d then return out end
    for _, k in ipairs(d:get_keys(0)) do
        local v = tonumber(d:get(k)) or 0
        local kind, a, b = k:match("^([^|]+)|([^|]+)|([^|]+)")
        if kind == "req" then
            out.requests[b] = (out.requests[b] or 0) + v
            out.requests.total = out.requests.total + v
        elseif kind == "esi" then
            out.esi[b] = (out.esi[b] or 0) + v
        elseif kind == "purge" then
            out.purges = out.purges + v
        elseif kind == "crawl" then
            out.crawler[a] = (out.crawler[a] or 0) + v
        end
    end
    local hits = (out.requests.hit or 0) + (out.requests.hit_304 or 0) + (out.requests.stale or 0)
    local cache_lookups = hits + (out.requests.miss or 0)
    out.hit_ratio = cache_lookups > 0 and (hits / cache_lookups) or 0
    return out
end

function M.render_prometheus(storage_stats)
    local lines = {}
    local d = dict()

    lines[#lines + 1] = "# HELP nolsc_requests_total Total HTTP requests handled by nolsc."
    lines[#lines + 1] = "# TYPE nolsc_requests_total counter"

    local esi_lines = {
        "# HELP nolsc_esi_fragments_total Total ESI fragments processed.",
        "# TYPE nolsc_esi_fragments_total counter",
    }
    local purge_lines = {
        "# HELP nolsc_purges_total Total purge operations executed.",
        "# TYPE nolsc_purges_total counter",
    }
    local crawl_lines = {
        "# HELP nolsc_crawler_urls_total Total URLs processed by crawler.",
        "# TYPE nolsc_crawler_urls_total counter",
    }
    local lat_lines = {
        "# HELP nolsc_request_duration_seconds Request handling latency.",
        "# TYPE nolsc_request_duration_seconds histogram",
    }

    if d then
        local keys = d:get_keys(0)
        table.sort(keys)
        for _, k in ipairs(keys) do
            local val = tonumber(d:get(k)) or 0
            if k:sub(1, 4) == "req|" then
                local vhost, st, scope = k:match("^req|([^|]+)|([^|]+)|([^|]+)$")
                if vhost then
                    lines[#lines + 1] = string.format(
                        'nolsc_requests_total{vhost="%s",status="%s",scope="%s"} %d',
                        vhost, st, scope, val
                    )
                end
            elseif k:sub(1, 4) == "esi|" then
                local vhost, st = k:match("^esi|([^|]+)|([^|]+)$")
                if vhost then
                    esi_lines[#esi_lines + 1] = string.format(
                        'nolsc_esi_fragments_total{vhost="%s",status="%s"} %d',
                        vhost, st, val
                    )
                end
            elseif k:sub(1, 6) == "purge|" then
                local vhost, ptype, mode = k:match("^purge|([^|]+)|([^|]+)|([^|]+)$")
                if vhost then
                    purge_lines[#purge_lines + 1] = string.format(
                        'nolsc_purges_total{vhost="%s",type="%s",mode="%s"} %d',
                        vhost, ptype, mode, val
                    )
                end
            elseif k:sub(1, 6) == "crawl|" then
                local res = k:match("^crawl|([^|]+)$")
                if res then
                    crawl_lines[#crawl_lines + 1] = string.format(
                        'nolsc_crawler_urls_total{result="%s"} %d',
                        res, val
                    )
                end
            elseif k:sub(1, 6) == "lat_b|" then
                local phase, le = k:match("^lat_b|([^|]+)|([^|]+)$")
                if phase then
                    lat_lines[#lat_lines + 1] = string.format(
                        'nolsc_request_duration_seconds_bucket{phase="%s",le="%s"} %d',
                        phase, le, val
                    )
                end
            elseif k:sub(1, 8) == "lat_sum|" then
                local phase = k:match("^lat_sum|([^|]+)$")
                if phase then
                    lat_lines[#lat_lines + 1] = string.format(
                        'nolsc_request_duration_seconds_sum{phase="%s"} %.6f',
                        phase, val
                    )
                end
            elseif k:sub(1, 8) == "lat_cnt|" then
                local phase = k:match("^lat_cnt|([^|]+)$")
                if phase then
                    lat_lines[#lat_lines + 1] = string.format(
                        'nolsc_request_duration_seconds_count{phase="%s"} %d',
                        phase, val
                    )
                end
            end
        end
    end

    local out = {}
    for _, l in ipairs(lines) do out[#out + 1] = l end
    for _, l in ipairs(esi_lines) do out[#out + 1] = l end
    for _, l in ipairs(purge_lines) do out[#out + 1] = l end
    for _, l in ipairs(crawl_lines) do out[#out + 1] = l end
    for _, l in ipairs(lat_lines) do out[#out + 1] = l end

    if storage_stats then
        out[#out + 1] = "# HELP nolsc_storage_bytes Bytes stored per tier."
        out[#out + 1] = "# TYPE nolsc_storage_bytes gauge"
        out[#out + 1] = string.format('nolsc_storage_bytes{tier="inline"} %d', storage_stats.inline_bytes or 0)
        out[#out + 1] = string.format('nolsc_storage_bytes{tier="blob"} %d', storage_stats.blob_bytes or 0)
        out[#out + 1] = "# HELP nolsc_storage_objects Objects stored in cache."
        out[#out + 1] = "# TYPE nolsc_storage_objects gauge"
        out[#out + 1] = string.format('nolsc_storage_objects{tier="total"} %d', storage_stats.entries or 0)
        out[#out + 1] = string.format('nolsc_storage_objects{tier="variants"} %d', storage_stats.variant_count or 0)
    end

    return table.concat(out, "\n") .. "\n"
end

return M
