-- SPDX-License-Identifier: GPL-3.0-or-later
local config_mod = require("nolsc.config")
local storage_if = require("nolsc.storage.interface")
local compress_ffi = require("nolsc.ffi.compress_ffi")
local esi_ffi = require("nolsc.ffi.esi_ffi")

local M = {}

local worker_ctx = {
    storage = nil,
    cfg = nil,
}

function M.init(config_path)
    local cfg, err = config_mod.load(config_path)
    if not cfg then
        error("nolsc config load failed: " .. tostring(err))
    end
    worker_ctx.cfg = cfg
end

function M.init_worker()
    local cfg = config_mod.get()
    worker_ctx.cfg = cfg

    -- Warm FFI libraries in worker
    compress_ffi.init(cfg.lib_dir)
    esi_ffi.init(cfg.lib_dir)

    -- Open storage driver strictly post-fork so each worker gets its own LMDB reader slot!
    local st_cfg = {}
    for k, v in pairs(cfg.storage or {}) do
        st_cfg[k] = v
    end
    st_cfg.lib_dir = cfg.lib_dir

    local adapter, err = storage_if.create(st_cfg.driver or "lmdb_disk", st_cfg)
    if not adapter then
        ngx.log(ngx.ERR, "nolsc storage init_worker failed: ", tostring(err))
        return
    end
    worker_ctx.storage = adapter

    -- Worker-0 background janitor timer for expired/epoch-invalidated sweep + LRU eviction
    if ngx.worker.id() == 0 then
        local interval = st_cfg.janitor_interval_sec or 30
        local batch = st_cfg.janitor_batch_size or 500
        ngx.timer.every(interval, function(premature)
            if premature or not worker_ctx.storage then return end
            local rep, serr = worker_ctx.storage:sweep(batch, ngx.time())
            if not rep then
                ngx.log(ngx.WARN, "nolsc janitor sweep error: ", tostring(serr))
            elseif (rep.removed_invalid or 0) > 0 or (rep.removed_lru or 0) > 0 then
                ngx.log(ngx.WARN, "nolsc janitor sweep: scanned=", tostring(rep.scanned),
                    " removed_invalid=", tostring(rep.removed_invalid),
                    " removed_lru=", tostring(rep.removed_lru),
                    " remaining=", tostring(rep.remaining_entries))
            end
        end)
    end
end

function M.get_ctx()
    return worker_ctx
end

function M.handle()
    local engine = require("nolsc.core.engine")
    return engine.handle(worker_ctx, false)
end

function M.handle_esi_subrequest()
    local engine = require("nolsc.core.engine")
    return engine.handle(worker_ctx, true)
end

function M.handle_bypass_headers()
    local engine = require("nolsc.core.engine")
    return engine.handle_bypass_headers(worker_ctx)
end

function M.handle_admin()
    local admin_api = require("nolsc.observability.admin_api")
    return admin_api.handle(worker_ctx)
end

function M.handle_metrics()
    local admin_api = require("nolsc.observability.admin_api")
    return admin_api.handle_metrics(worker_ctx)
end

return M
