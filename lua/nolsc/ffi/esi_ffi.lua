-- SPDX-License-Identifier: GPL-3.0-or-later
local ffi = require("ffi")
local cjson = require("cjson.safe")

pcall(ffi.cdef, [[
typedef struct {
    uint8_t* ptr;
    size_t   len;
    size_t   cap;
} nolsc_buf_t;
]])

ffi.cdef[[
int32_t nolsc_esi_parse(const uint8_t* html_ptr, size_t html_len, nolsc_buf_t* out_json_buf, nolsc_buf_t* err_buf);
void    nolsc_esi_free_buf(nolsc_buf_t buf);
]]

local M = {}
local lib

local function get_lib(lib_dir)
    if lib then return lib end
    local path = (lib_dir or os.getenv("NOLSC_LIB_DIR") or "/usr/local/nolsc/lib") .. "/libnolsc_esi.so"
    lib = ffi.load(path)
    return lib
end

local function take_buf(l, buf)
    if buf.ptr == nil then return "" end
    local gc_buf = ffi.gc(buf, function(b) l.nolsc_esi_free_buf(b) end)
    local s = ffi.string(gc_buf.ptr, gc_buf.len)
    ffi.gc(gc_buf, nil)
    l.nolsc_esi_free_buf(buf)
    return s
end

function M.init(lib_dir)
    get_lib(lib_dir)
end

function M.parse(html, lib_dir)
    local l = get_lib(lib_dir)
    local src = html or ""
    local out = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_esi_parse(src, #src, out, err)
    if rc ~= 0 then
        local msg = take_buf(l, err[0])
        take_buf(l, out[0])
        return nil, msg ~= "" and msg or ("esi parse error " .. tostring(rc))
    end
    take_buf(l, err[0])
    local json_str = take_buf(l, out[0])
    local plan, jerr = cjson.decode(json_str)
    if not plan then
        return nil, "esi json decode failed: " .. tostring(jerr)
    end
    return plan
end

return M
