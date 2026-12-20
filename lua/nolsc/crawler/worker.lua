-- SPDX-License-Identifier: GPL-3.0-or-later
local cjson = require("cjson.safe")
local resty_lock = require("resty.lock")
local http_client = require("nolsc.util.http_client")
local sitemap = require("nolsc.crawler.sitemap")
local metrics = require("nolsc.observability.metrics")

local M = {}

local STATE_KEY = "crawler_state"

local function dict()
    return ngx and ngx.shared and ngx.shared.nolsc_crawler or nil
end

local function read_state()
    local d = dict()
    if not d then
        return { status = "idle", total = 0, processed = 0, warmed = 0, already_hit = 0, errors = 0 }
    end
    local raw = d:get(STATE_KEY)
    if not raw then
        return { status = "idle", total = 0, processed = 0, warmed = 0, already_hit = 0, errors = 0 }
    end
    return cjson.decode(raw) or { status = "idle" }
end

local function write_state(st)
    local d = dict()
    if not d then return end
    d:set(STATE_KEY, cjson.encode(st))
end

local function is_stop_requested()
    local d = dict()
    return d and d:get("stop_requested") == true
end

local function read_loadavg_1m()
    local f = io.open("/proc/loadavg", "r")
    if not f then return 0 end
    local line = f:read("*l")
    f:close()
    if not line then return 0 end
    return tonumber(line:match("^([%d%.]+)")) or 0
end

local function collect_urls(seed_url, max_urls, timeout_ms, connect_host, connect_port, host_hdr)
    local seen_sitemaps = {}
    local seen_urls = {}
    local urls = {}
    local queue = { seed_url }

    while #queue > 0 and #urls < max_urls do
        local sm_url = table.remove(queue, 1)
        if not seen_sitemaps[sm_url] then
            seen_sitemaps[sm_url] = true
            local headers = { ["User-Agent"] = "nolsc-crawler/1.0" }
            if host_hdr and host_hdr ~= "" then
                headers["Host"] = host_hdr
            end
            local res, err = http_client.request({
                url = sm_url,
                method = "GET",
                headers = headers,
                connect_host = connect_host,
                connect_port = connect_port,
                timeout_ms = timeout_ms,
            })
            if res and res.status == 200 and res.body then
                local parsed = sitemap.parse(res.body)
                for _, child_sm in ipairs(parsed.sitemaps) do
                    if not seen_sitemaps[child_sm] then
                        queue[#queue + 1] = child_sm
                    end
                end
                for _, u in ipairs(parsed.urls) do
                    if not seen_urls[u] then
                        seen_urls[u] = true
                        urls[#urls + 1] = u
                        if #urls >= max_urls then
                            break
                        end
                    end
                end
            else
                ngx.log(ngx.WARN, "nolsc crawler sitemap fetch failed (", sm_url, "): ", tostring(err or (res and res.status)))
            end
        end
    end

    return urls
end

function M.status()
    return read_state()
end

function M.stop()
    local d = dict()
    if d then
        d:set("stop_requested", true)
    end
    local st = read_state()
    if st.status == "running" then
        st.status = "stopping"
        write_state(st)
    end
    return st
end

function M.start(opts, cfg)
    local d = dict()
    if not d then
        return nil, "nolsc_crawler shared dict missing"
    end

    local cur = read_state()
    if cur.status == "running" then
        return nil, "crawler already running"
    end

    local crawler_cfg = cfg.crawler or {}
    local sitemap_url = opts.sitemap_url
    local seed_urls = opts.urls
    if (not sitemap_url or sitemap_url == "") and (not seed_urls or #seed_urls == 0) then
        return nil, "sitemap_url or urls required"
    end

    d:delete("stop_requested")
    local init_state = {
        status = "running",
        started_at = ngx.time(),
        finished_at = nil,
        sitemap_url = sitemap_url,
        total = 0,
        processed = 0,
        warmed = 0,
        already_hit = 0,
        errors = 0,
        current_url = nil,
        last_error = nil,
    }
    write_state(init_state)

    local ok, err = ngx.timer.at(0, function(premature)
        if premature then return end
        local lock = resty_lock:new("nolsc_locks", { exptime = 3600, timeout = 1 })
        if not lock then return end
        local elapsed = lock:lock("crawler_job")
        if not elapsed then return end

        local max_urls = opts.max_urls or crawler_cfg.max_urls or 5000
        local timeout_ms = opts.timeout_ms or crawler_cfg.timeout_ms or 8000
        local delay_ms = opts.delay_ms or crawler_cfg.delay_ms or 50
        local max_load = opts.max_load or crawler_cfg.max_load or 4.0
        local profiles = opts.vary_profiles or crawler_cfg.vary_profiles or {
            { name = "desktop", headers = { ["User-Agent"] = "nolsc-crawler/1.0" } },
        }
        local connect_host = opts.connect_host or "127.0.0.1"
        local connect_port = opts.connect_port or cfg.loopback_port or 8080
        local host_hdr = opts.vhost

        local urls = {}
        if seed_urls and #seed_urls > 0 then
            for _, u in ipairs(seed_urls) do
                urls[#urls + 1] = u
            end
        end
        if sitemap_url and sitemap_url ~= "" then
            local fetched = collect_urls(sitemap_url, max_urls, timeout_ms, connect_host, connect_port, host_hdr)
            for _, u in ipairs(fetched) do
                urls[#urls + 1] = u
            end
        end

        local st = read_state()
        st.total = #urls * #profiles
        write_state(st)

        for _, url in ipairs(urls) do
            if is_stop_requested() then
                break
            end

            -- Load throttling
            local load_tries = 0
            while max_load > 0 and read_loadavg_1m() > max_load and load_tries < 5 do
                ngx.sleep(0.5)
                load_tries = load_tries + 1
            end

            for _, prof in ipairs(profiles) do
                if is_stop_requested() then
                    break
                end

                local req_headers = {}
                if prof.headers then
                    for hk, hv in pairs(prof.headers) do
                        req_headers[hk] = hv
                    end
                end
                if host_hdr and host_hdr ~= "" and not req_headers["Host"] then
                    req_headers["Host"] = host_hdr
                end

                st.current_url = url
                local res, rerr = http_client.request({
                    url = url,
                    method = "GET",
                    headers = req_headers,
                    connect_host = connect_host,
                    connect_port = connect_port,
                    timeout_ms = timeout_ms,
                })

                st.processed = st.processed + 1
                if res and res.status >= 200 and res.status < 400 then
                    local cs = res.headers["x-nolsc-cache"] or "miss"
                    if cs == "hit" or cs == "hit_304" then
                        st.already_hit = st.already_hit + 1
                        metrics.inc_crawler("already_hit")
                    else
                        st.warmed = st.warmed + 1
                        metrics.inc_crawler("warmed")
                    end
                else
                    st.errors = st.errors + 1
                    st.last_error = tostring(rerr or (res and ("HTTP " .. tostring(res.status))))
                    metrics.inc_crawler("error")
                end
                write_state(st)

                if delay_ms > 0 then
                    ngx.sleep(delay_ms / 1000)
                end
            end
        end

        st = read_state()
        st.status = is_stop_requested() and "stopped" or "completed"
        st.finished_at = ngx.time()
        st.current_url = nil
        write_state(st)
        d:delete("stop_requested")
        lock:unlock()
    end)

    if not ok then
        init_state.status = "error"
        init_state.last_error = tostring(err)
        write_state(init_state)
        return nil, err
    end

    return init_state
end

return M
