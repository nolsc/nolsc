-- SPDX-License-Identifier: GPL-3.0-or-later
-- NCL (NoLSC Configuration Language) sandboxed loader and VCL-faithful hook runner.
local M = {}

local VALID_RETURNS = {
    ncl_recv = {
        hash = true,
        pass = true,
        pipe = true,
        purge = true,
        synth = true,
        restart = true,
    },
    ncl_pipe = {
        pipe = true,
        synth = true,
    },
    ncl_pipe_response = {},
    ncl_pass = {
        fetch = true,
        synth = true,
        restart = true,
    },
    ncl_hash = {
        lookup = true,
    },
    ncl_purge = {
        synth = true,
        restart = true,
    },
    ncl_hit = {
        deliver = true,
        pass = true,
        miss = true,
        restart = true,
        synth = true,
    },
    ncl_miss = {
        fetch = true,
        pass = true,
        restart = true,
        synth = true,
    },
    ncl_backend_fetch = {
        fetch = true,
        abandon = true,
    },
    ncl_backend_response = {
        deliver = true,
        retry = true,
        abandon = true,
        pass = true,
    },
    ncl_backend_error = {
        deliver = true,
        retry = true,
        abandon = true,
        synth = true,
    },
    ncl_deliver = {
        deliver = true,
        restart = true,
        synth = true,
    },
    ncl_synth = {
        deliver = true,
        restart = true,
    },
}

local RELOAD_GEN_KEY = "ncl:reload_gen"

local function warn_log(...)
    if ngx and ngx.log then
        ngx.log(ngx.WARN, "nolsc ncl: ", ...)
    end
end

local function make_safe_ngx()
    if not ngx then
        return {}
    end
    return {
        re = ngx.re,
        time = ngx.time,
        now = ngx.now,
        escape_uri = ngx.escape_uri,
        unescape_uri = ngx.unescape_uri,
        log = ngx.log,
        DEBUG = ngx.DEBUG,
        INFO = ngx.INFO,
        WARN = ngx.WARN,
        ERR = ngx.ERR,
    }
end

local function make_safe_env()
    local bit_mod = _G.bit
    if not bit_mod then
        local ok, loaded = pcall(require, "bit")
        if ok then bit_mod = loaded end
    end

    local function restricted_require(modname)
        if type(modname) ~= "string" or not modname:match("^nolsc%.") then
            error("NCL sandbox: require() is restricted to nolsc.* modules, got: " .. tostring(modname), 2)
        end
        return require(modname)
    end

    return {
        pairs = pairs,
        ipairs = ipairs,
        next = next,
        tostring = tostring,
        tonumber = tonumber,
        type = type,
        pcall = pcall,
        xpcall = xpcall,
        select = select,
        unpack = _G.unpack or table.unpack,
        error = error,
        assert = assert,
        string = string,
        table = table,
        math = math,
        bit = bit_mod,
        ngx = make_safe_ngx(),
        require = restricted_require,
    }
end

local function load_chunk_with_env(path, env)
    local chunk, err
    if setfenv then
        chunk, err = loadfile(path)
        if not chunk then
            return nil, err
        end
        setfenv(chunk, env)
    else
        chunk, err = loadfile(path, "t", env)
        if not chunk then
            return nil, err
        end
    end
    return chunk
end

-- Lightweight file mtime reader via LuaJIT FFI POSIX stat (graceful nil if unavailable).
local function make_stat_mtime_fn()
    local ok, ffi = pcall(require, "ffi")
    if not ok then
        return function() return nil end
    end
    -- struct stat layout varies by arch; only read mtime when on Linux x86_64/aarch64
    local arch = ffi.arch
    local os_name = ffi.os
    if os_name ~= "Linux" or (arch ~= "x64" and arch ~= "arm64") then
        return function() return nil end
    end
    local cdef_ok = pcall(ffi.cdef, [[
        int stat(const char *pathname, void *statbuf);
        int __xstat(int ver, const char *pathname, void *statbuf);
    ]])
    if not cdef_ok then
        -- Already declared; continue
    end
    local stat_buf = ffi.new("uint8_t[256]")
    local mtime_offset = (arch == "x64") and 88 or 88 -- st_mtim.tv_sec offset on Linux x86_64 & aarch64
    local use_xstat = pcall(function() return ffi.C.__xstat end)
    local use_stat = pcall(function() return ffi.C.stat end)
    return function(path)
        if type(path) ~= "string" or path == "" then return nil end
        local rc = -1
        if use_stat then
            local call_ok, r = pcall(function() return ffi.C.stat(path, stat_buf) end)
            if call_ok then rc = r end
        end
        if rc ~= 0 and use_xstat then
            local call_ok, r = pcall(function() return ffi.C.__xstat(1, path, stat_buf) end)
            if call_ok then rc = r end
        end
        if rc ~= 0 then return nil end
        local p = ffi.cast("const int64_t*", stat_buf + mtime_offset)
        return tonumber(p[0])
    end
end

local get_file_mtime = make_stat_mtime_fn()

local file_cache = {}       -- [cache_key] = { prog = table|false, mtime = number|nil, checked_at = number }
local chain_cache = {}      -- [cache_key] = { chain = table, gen = number }
local local_reload_gen = 0

local function shared_reload_gen()
    if ngx and ngx.shared and ngx.shared.nolsc_l1 then
        local g = ngx.shared.nolsc_l1:get(RELOAD_GEN_KEY)
        if type(g) == "number" then
            return g
        end
    end
    return local_reload_gen
end

local function clear_local_caches()
    file_cache = {}
    chain_cache = {}
end

function M.reset_cache()
    clear_local_caches()
end

function M.trigger_reload()
    clear_local_caches()
    if ngx and ngx.shared and ngx.shared.nolsc_l1 then
        local new_gen, err = ngx.shared.nolsc_l1:incr(RELOAD_GEN_KEY, 1, 0)
        if new_gen then
            local_reload_gen = new_gen
            return new_gen
        end
        warn_log("failed to increment reload_gen: ", tostring(err))
    end
    local_reload_gen = local_reload_gen + 1
    return local_reload_gen
end

local function now_sec()
    if ngx and ngx.time then
        return ngx.time()
    end
    return os.time()
end

local function sync_reload_gen()
    local gen = shared_reload_gen()
    if gen ~= local_reload_gen then
        clear_local_caches()
        local_reload_gen = gen
    end
    return gen
end

local function load_program_file(path, unsafe_env, reload_check_sec)
    sync_reload_gen()
    local cache_key = path .. "::" .. (unsafe_env and "unsafe" or "safe")
    local cached = file_cache[cache_key]
    local t = now_sec()
    local interval = reload_check_sec
    if interval == nil then interval = 2 end

    if cached ~= nil then
        local should_stat = (interval >= 0) and ((t - (cached.checked_at or 0)) >= interval)
        if not should_stat then
            return cached.prog or nil, false
        end
        cached.checked_at = t
        local cur_mtime = get_file_mtime(path)
        if cur_mtime == nil or cur_mtime == cached.mtime then
            return cached.prog or nil, false
        end
        -- File mtime changed: invalidate chain_cache and reload below
        chain_cache = {}
    end

    local env = unsafe_env and _G or make_safe_env()
    local mtime = get_file_mtime(path)
    local chunk, err = load_chunk_with_env(path, env)
    if not chunk then
        warn_log("failed to load NCL program ", path, ": ", tostring(err))
        file_cache[cache_key] = { prog = false, mtime = mtime, checked_at = t }
        return nil, true
    end

    local ok, prog = pcall(chunk)
    if not ok then
        warn_log("error executing NCL program ", path, ": ", tostring(prog))
        file_cache[cache_key] = { prog = false, mtime = mtime, checked_at = t }
        return nil, true
    end
    if type(prog) ~= "table" then
        warn_log("NCL program ", path, " must return a table, got ", type(prog))
        file_cache[cache_key] = { prog = false, mtime = mtime, checked_at = t }
        return nil, true
    end

    file_cache[cache_key] = { prog = prog, mtime = mtime, checked_at = t }
    return prog, true
end

function M.resolve_program_name(cfg)
    local p = cfg and cfg.cache and cfg.cache.ncl_program or ""
    if p == "" then
        return "litespeed"
    end
    return p
end

function M.resolve_chain(cfg)
    local gen = sync_reload_gen()
    local name = M.resolve_program_name(cfg)
    local unsafe = cfg and cfg.cache and cfg.cache.ncl_unsafe_env == true
    local reload_check_sec = cfg and cfg.cache and cfg.cache.ncl_reload_check_sec
    local chain_key = name .. "::" .. (unsafe and "unsafe" or "safe")

    if name == "builtin" or name == "http" then
        local entry = chain_cache[chain_key]
        if entry and entry.gen == gen then
            return entry.chain
        end
        local chain = { require("nolsc.ncl.builtin") }
        chain_cache[chain_key] = { chain = chain, gen = gen }
        return chain
    end

    if name == "litespeed" then
        local entry = chain_cache[chain_key]
        if entry and entry.gen == gen then
            return entry.chain
        end
        local chain = { require("nolsc.ncl.litespeed"), require("nolsc.ncl.builtin") }
        chain_cache[chain_key] = { chain = chain, gen = gen }
        return chain
    end

    local prog, reloaded = load_program_file(name, unsafe, reload_check_sec)
    local entry = chain_cache[chain_key]
    if not reloaded and entry and entry.gen == gen then
        return entry.chain
    end

    local builtin = require("nolsc.ncl.builtin")
    local chain
    if not prog then
        chain = { require("nolsc.ncl.litespeed"), builtin }
    elseif prog.extends == "litespeed" then
        chain = { prog, require("nolsc.ncl.litespeed"), builtin }
    else
        chain = { prog, builtin }
    end
    chain_cache[chain_key] = { chain = chain, gen = gen }
    return chain
end

function M.has_hook(cfg, hook_name)
    local chain = M.resolve_chain(cfg)
    for _, prog in ipairs(chain) do
        if type(prog[hook_name]) == "function" then
            return true
        end
    end
    return false
end

-- Run `ncl_init_bereq` in bottom-up (parent-first) order so inherited layers
-- (e.g., LiteSpeed X-LSCACHE / FastCGI params) always populate defaults even if
-- a child program's ncl_backend_fetch or ncl_pipe returns an action early.
function M.run_init_bereq(cfg, ctx)
    local chain = M.resolve_chain(cfg)
    for i = #chain, 1, -1 do
        local fn = chain[i].ncl_init_bereq
        if type(fn) == "function" then
            local ok, err = pcall(fn, ctx)
            if not ok then
                warn_log("error in ncl_init_bereq: ", tostring(err))
            end
        end
    end
end

local function is_valid_return(hook_name, ret)
    local allowed = VALID_RETURNS[hook_name]
    if not allowed then
        return false
    end
    if ret == nil then
        return true
    end
    return type(ret) == "string" and allowed[ret] == true
end

function M.run_hook(hook_name, cfg, ctx)
    if not VALID_RETURNS[hook_name] then
        warn_log("unknown NCL hook: ", tostring(hook_name))
        return nil
    end

    local chain = M.resolve_chain(cfg)
    for _, prog in ipairs(chain) do
        local fn = prog[hook_name]
        if type(fn) == "function" then
            local ok, ret = pcall(fn, ctx)
            if not ok then
                warn_log("error in ", hook_name, ": ", tostring(ret))
            elseif ret ~= nil then
                if is_valid_return(hook_name, ret) then
                    return ret
                end
                warn_log("invalid return value from ", hook_name, ": ", tostring(ret))
            end
        end
    end

    return nil
end

M.VALID_RETURNS = VALID_RETURNS

return M
