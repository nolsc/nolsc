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

M.VALID_RETURNS = VALID_RETURNS

local function warn_log(...)
    if ngx and ngx.log and ngx.WARN then
        ngx.log(ngx.WARN, "[nolsc.ncl] ", ...)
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

local file_cache = {}

function M.reset_cache()
    file_cache = {}
end

local function load_program_file(path, unsafe_env)
    local cache_key = path .. "::" .. (unsafe_env and "unsafe" or "safe")
    local cached = file_cache[cache_key]
    if cached ~= nil then
        if cached == false then
            return nil
        end
        return cached
    end

    local env = unsafe_env and _G or make_safe_env()
    local chunk, err = load_chunk_with_env(path, env)
    if not chunk then
        warn_log("failed to load NCL program ", path, ": ", tostring(err))
        file_cache[cache_key] = false
        return nil
    end

    local ok, prog = pcall(chunk)
    if not ok then
        warn_log("error executing NCL program ", path, ": ", tostring(prog))
        file_cache[cache_key] = false
        return nil
    end
    if type(prog) ~= "table" then
        warn_log("NCL program ", path, " must return a table, got ", type(prog))
        file_cache[cache_key] = false
        return nil
    end

    file_cache[cache_key] = prog
    return prog
end

function M.resolve_program_name(cfg)
    local p = cfg and cfg.cache and cfg.cache.ncl_program or ""
    if p == "" then
        return "litespeed"
    end
    return p
end

function M.resolve_chain(cfg)
    local name = M.resolve_program_name(cfg)
    local builtin = require("nolsc.ncl.builtin")

    if name == "builtin" or name == "http" then
        return { builtin }
    end

    if name == "litespeed" then
        local ls = require("nolsc.ncl.litespeed")
        return { ls, builtin }
    end

    local unsafe = cfg and cfg.cache and cfg.cache.ncl_unsafe_env == true
    local prog = load_program_file(name, unsafe)
    if not prog then
        local ls = require("nolsc.ncl.litespeed")
        return { ls, builtin }
    end

    if prog.extends == "litespeed" then
        local ls = require("nolsc.ncl.litespeed")
        return { prog, ls, builtin }
    end

    return { prog, builtin }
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

return M
