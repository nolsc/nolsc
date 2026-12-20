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
int32_t nolsc_storage_open(const uint8_t* cfg_json_ptr, size_t cfg_json_len, void** out_handle, nolsc_buf_t* err_buf);
void    nolsc_storage_close(void* handle);
int32_t nolsc_storage_get(void* handle, const uint8_t* key_ptr, size_t key_len, uint64_t now_ts, nolsc_buf_t* out_meta_json, nolsc_buf_t* out_body, nolsc_buf_t* err_buf);
int32_t nolsc_storage_set(void* handle, const uint8_t* key_ptr, size_t key_len, const uint8_t* meta_json_ptr, size_t meta_json_len, const uint8_t* body_ptr, size_t body_len, nolsc_buf_t* err_buf);
int32_t nolsc_storage_get_variant(void* handle, const uint8_t* key_ptr, size_t key_len, const uint8_t* enc_ptr, size_t enc_len, nolsc_buf_t* out_body, nolsc_buf_t* err_buf);
int32_t nolsc_storage_set_variant(void* handle, const uint8_t* key_ptr, size_t key_len, const uint8_t* enc_ptr, size_t enc_len, const uint8_t* body_ptr, size_t body_len, nolsc_buf_t* err_buf);
int32_t nolsc_storage_delete(void* handle, const uint8_t* key_ptr, size_t key_len, int32_t* out_deleted, nolsc_buf_t* err_buf);
int32_t nolsc_storage_touch(void* handle, const uint8_t* key_ptr, size_t key_len, const uint8_t* patch_json_ptr, size_t patch_json_len, int32_t* out_updated, nolsc_buf_t* err_buf);
int32_t nolsc_storage_get_vary(void* handle, const uint8_t* base_key_ptr, size_t base_key_len, nolsc_buf_t* out_vary_json, nolsc_buf_t* err_buf);
int32_t nolsc_storage_set_vary(void* handle, const uint8_t* base_key_ptr, size_t base_key_len, const uint8_t* spec_json_ptr, size_t spec_json_len, nolsc_buf_t* err_buf);
int32_t nolsc_storage_next_seq(void* handle, uint64_t* out_seq, nolsc_buf_t* err_buf);
int32_t nolsc_storage_purge(void* handle, const uint8_t* cmd_json_ptr, size_t cmd_json_len, uint64_t* out_seq, nolsc_buf_t* err_buf);
int32_t nolsc_storage_check_validity(void* handle, const uint8_t* meta_json_ptr, size_t meta_json_len, uint64_t now_ts, int32_t* out_state, nolsc_buf_t* err_buf);
int32_t nolsc_storage_sweep(void* handle, size_t max_batch, uint64_t now_ts, nolsc_buf_t* out_report_json, nolsc_buf_t* err_buf);
int32_t nolsc_storage_stats(void* handle, nolsc_buf_t* out_stats_json, nolsc_buf_t* err_buf);
int32_t nolsc_storage_health(void* handle, int32_t* out_ok, nolsc_buf_t* err_buf);
void    nolsc_storage_free_buf(nolsc_buf_t buf);
]]

local NOT_FOUND = -2
local M = {}
local lib

local function get_lib(lib_dir)
    if lib then return lib end
    local path = (lib_dir or os.getenv("NOLSC_LIB_DIR") or "/usr/local/nolsc/lib") .. "/libnolsc_storage.so"
    lib = ffi.load(path)
    return lib
end

local function take_buf(l, buf)
    if buf.ptr == nil then return nil end
    local gc_buf = ffi.gc(buf, function(b) l.nolsc_storage_free_buf(b) end)
    local s = ffi.string(gc_buf.ptr, gc_buf.len)
    ffi.gc(gc_buf, nil)
    l.nolsc_storage_free_buf(buf)
    return s
end

local function err_msg(l, err_arr, rc)
    local m = take_buf(l, err_arr[0])
    return (m and m ~= "") and m or ("storage ffi error " .. tostring(rc))
end

function M.open(cfg, lib_dir)
    local l = get_lib(lib_dir)
    local cfg_json = cjson.encode(cfg or {})
    local out_h = ffi.new("void*[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_open(cfg_json, #cfg_json, out_h, err)
    if rc ~= 0 then
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    local handle = ffi.gc(out_h[0], function(h)
        if h ~= nil then l.nolsc_storage_close(h) end
    end)
    return { lib = l, handle = handle }
end

function M.close(conn)
    if conn and conn.handle ~= nil then
        ffi.gc(conn.handle, nil)
        conn.lib.nolsc_storage_close(conn.handle)
        conn.handle = nil
    end
end

function M.get(conn, key, now_ts)
    local l = conn.lib
    local out_meta = ffi.new("nolsc_buf_t[1]")
    local out_body = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_get(conn.handle, key, #key, now_ts or 0, out_meta, out_body, err)
    if rc == NOT_FOUND then
        take_buf(l, err[0])
        take_buf(l, out_meta[0])
        take_buf(l, out_body[0])
        return nil
    elseif rc ~= 0 then
        take_buf(l, out_meta[0])
        take_buf(l, out_body[0])
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    local meta_str = take_buf(l, out_meta[0])
    local body = take_buf(l, out_body[0]) or ""
    local meta = cjson.decode(meta_str)
    return { meta = meta, body = body }
end

local function ensure_array(t)
    if type(t) == "table" and #t == 0 then
        return cjson.empty_array
    end
    return t
end

local function sanitize_meta_for_json(meta)
    local m = {}
    for k, v in pairs(meta) do
        m[k] = v
    end
    m.headers = ensure_array(m.headers or {})
    m.tags = ensure_array(m.tags or {})
    m.variants = ensure_array(m.variants or {})
    return m
end

function M.set(conn, key, meta, body)
    local l = conn.lib
    local meta_json = cjson.encode(sanitize_meta_for_json(meta))
    local b = body or ""
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_set(conn.handle, key, #key, meta_json, #meta_json, b, #b, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return true
end

function M.get_variant(conn, key, enc)
    local l = conn.lib
    local out_body = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_get_variant(conn.handle, key, #key, enc, #enc, out_body, err)
    if rc == NOT_FOUND then
        take_buf(l, err[0])
        take_buf(l, out_body[0])
        return nil
    elseif rc ~= 0 then
        take_buf(l, out_body[0])
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return take_buf(l, out_body[0]) or ""
end

function M.set_variant(conn, key, enc, body)
    local l = conn.lib
    local b = body or ""
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_set_variant(conn.handle, key, #key, enc, #enc, b, #b, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return true
end

function M.delete(conn, key)
    local l = conn.lib
    local out_del = ffi.new("int32_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_delete(conn.handle, key, #key, out_del, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return out_del[0] == 1
end

function M.touch(conn, key, patch)
    local l = conn.lib
    local patch_json = cjson.encode(patch)
    local out_upd = ffi.new("int32_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_touch(conn.handle, key, #key, patch_json, #patch_json, out_upd, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return out_upd[0] == 1
end

function M.get_vary(conn, base_key)
    local l = conn.lib
    local out_vary = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_get_vary(conn.handle, base_key, #base_key, out_vary, err)
    if rc == NOT_FOUND then
        take_buf(l, err[0])
        take_buf(l, out_vary[0])
        return nil
    elseif rc ~= 0 then
        take_buf(l, out_vary[0])
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    local json = take_buf(l, out_vary[0])
    return cjson.decode(json)
end

function M.set_vary(conn, base_key, spec)
    local l = conn.lib
    local s = {
        headers = ensure_array(spec.headers or {}),
        cookies = ensure_array(spec.cookies or {}),
        values = ensure_array(spec.values or {}),
        no_vary = spec.no_vary == true,
        updated_at = spec.updated_at or 0,
    }
    local spec_json = cjson.encode(s)
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_set_vary(conn.handle, base_key, #base_key, spec_json, #spec_json, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return true
end

function M.next_seq(conn)
    local l = conn.lib
    local out_seq = ffi.new("uint64_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_next_seq(conn.handle, out_seq, err)
    if rc ~= 0 then
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return tonumber(out_seq[0])
end

function M.purge(conn, cmd)
    local l = conn.lib
    local cmd_json = cjson.encode(cmd)
    local out_seq = ffi.new("uint64_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_purge(conn.handle, cmd_json, #cmd_json, out_seq, err)
    if rc ~= 0 then
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return tonumber(out_seq[0])
end

function M.check_validity(conn, meta, now_ts)
    local l = conn.lib
    local meta_json = cjson.encode(sanitize_meta_for_json(meta))
    local out_state = ffi.new("int32_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_check_validity(conn.handle, meta_json, #meta_json, now_ts or 0, out_state, err)
    if rc ~= 0 then
        return "invalid", err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    local s = out_state[0]
    if s == 1 then return "fresh"
    elseif s == 2 then return "stale"
    else return "invalid" end
end

function M.sweep(conn, max_batch, now_ts)
    local l = conn.lib
    local out_rep = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_sweep(conn.handle, max_batch or 500, now_ts or ngx.time(), out_rep, err)
    if rc ~= 0 then
        take_buf(l, out_rep[0])
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return cjson.decode(take_buf(l, out_rep[0]))
end

function M.stats(conn)
    local l = conn.lib
    local out_st = ffi.new("nolsc_buf_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_stats(conn.handle, out_st, err)
    if rc ~= 0 then
        take_buf(l, out_st[0])
        return nil, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return cjson.decode(take_buf(l, out_st[0]))
end

function M.health(conn)
    local l = conn.lib
    local out_ok = ffi.new("int32_t[1]")
    local err = ffi.new("nolsc_buf_t[1]")
    local rc = l.nolsc_storage_health(conn.handle, out_ok, err)
    if rc ~= 0 then
        return false, err_msg(l, err, rc)
    end
    take_buf(l, err[0])
    return out_ok[0] == 1
end

return M
