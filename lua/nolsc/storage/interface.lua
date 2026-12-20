-- SPDX-License-Identifier: GPL-3.0-or-later
local M = {}

local REQUIRED_METHODS = {
    "init",
    "get",
    "set",
    "get_variant",
    "set_variant",
    "delete",
    "touch",
    "get_vary",
    "set_vary",
    "next_seq",
    "purge_tag",
    "purge_prefix",
    "purge_url",
    "purge_all",
    "check_validity",
    "sweep",
    "stats",
    "health",
}

local registry = {}

function M.register(name, constructor)
    assert(type(name) == "string" and name ~= "", "driver name required")
    assert(type(constructor) == "function", "driver constructor must be a function")
    registry[name] = constructor
end

function M.validate(adapter)
    if type(adapter) ~= "table" then
        return false, "adapter must be a table"
    end
    for _, method in ipairs(REQUIRED_METHODS) do
        if type(adapter[method]) ~= "function" then
            return false, "StorageAdapter missing required method: " .. method
        end
    end
    return true
end

function M.create(driver_name, opts)
    local ctor = registry[driver_name]
    if not ctor then
        -- Try lazy requiring builtin driver
        local ok, mod = pcall(require, "nolsc.storage." .. tostring(driver_name))
        if ok and type(mod) == "table" and type(mod.new) == "function" then
            ctor = mod.new
            registry[driver_name] = ctor
        end
    end
    if not ctor then
        return nil, "unknown storage driver: " .. tostring(driver_name)
    end
    local adapter, err = ctor(opts)
    if not adapter then
        return nil, err
    end
    local valid, verr = M.validate(adapter)
    if not valid then
        return nil, verr
    end
    local init_ok, init_err = adapter:init(opts)
    if not init_ok then
        return nil, init_err
    end
    return adapter
end

return M
