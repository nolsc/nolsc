-- SPDX-License-Identifier: GPL-3.0-or-later
local ffi = require("ffi")

ffi.cdef[[
typedef struct {
    uint8_t* ptr;
    size_t   len;
    size_t   cap;
} nolsc_buf_t;

int32_t nolsc_compress(int32_t algo, int32_t level, const uint8_t* src_ptr, size_t src_len, nolsc_buf_t* out_buf, nolsc_buf_t* err_buf);
int32_t nolsc_decompress(int32_t algo, size_t max_out_len, const uint8_t* src_ptr, size_t src_len, nolsc_buf_t* out_buf, nolsc_buf_t* err_buf);
void    nolsc_compress_free_buf(nolsc_buf_t buf);
]]

local M = {
    ALGO_IDENTITY = 0,
    ALGO_GZIP     = 1,
    ALGO_BR       = 2,
    ALGO_ZSTD     = 3,
}

local ALGO_MAP = {
    identity = 0,
    gzip     = 1,
    br       = 2,
    zstd     = 3,
}

local lib

local function get_lib(lib_dir)
    if lib then return lib end
    local path = (lib_dir or os.getenv("NOLSC_LIB_DIR") or "/usr/local/nolsc/lib") .. "/libnolsc_compress.so"
    lib = ffi.load(path)
    return lib
end

local function buf_to_string_and_free(l, buf)
    if buf.ptr == nil then
        return ""
    end
    local gc_buf = ffi.gc(buf, function(b) l.nolsc_compress_free_buf(b) end)
    local s = ffi.string(gc_buf.ptr, gc_buf.len)
    ffi.gc(gc_buf, nil)
    l.nolsc_compress_free_buf(buf)
    return s
end

function M.init(lib_dir)
    get_lib(lib_dir)
end

function M.algo_code(name)
    if not name then return M.ALGO_IDENTITY end
    return ALGO_MAP[string.lower(name)]
end

function M.compress(algo_name, data, level, lib_dir)
    local algo = type(algo_name) == "number" and algo_name or ALGO_MAP[string.lower(algo_name or "identity")]
    if not algo then
        return nil, "unsupported compression algo: " .. tostring(algo_name)
    end
    if algo == 0 then
        return data or ""
    end
    local l = get_lib(lib_dir)
    local src = data or ""
    local out = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_compress(algo, level or 0, src, #src, out, err)
    if rc ~= 0 then
        local msg = buf_to_string_and_free(l, err[0])
        buf_to_string_and_free(l, out[0])
        return nil, msg ~= "" and msg or ("compress error " .. tostring(rc))
    end
    buf_to_string_and_free(l, err[0])
    return buf_to_string_and_free(l, out[0])
end

function M.decompress(algo_name, data, max_out_len, lib_dir)
    local algo = type(algo_name) == "number" and algo_name or ALGO_MAP[string.lower(algo_name or "identity")]
    if not algo then
        return nil, "unsupported decompression algo: " .. tostring(algo_name)
    end
    if algo == 0 then
        return data or ""
    end
    local l = get_lib(lib_dir)
    local src = data or ""
    local out = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_decompress(algo, max_out_len or (64 * 1024 * 1024), src, #src, out, err)
    if rc ~= 0 then
        local msg = buf_to_string_and_free(l, err[0])
        buf_to_string_and_free(l, out[0])
        return nil, msg ~= "" and msg or ("decompress error " .. tostring(rc))
    end
    buf_to_string_and_free(l, err[0])
    return buf_to_string_and_free(l, out[0])
end

return M
