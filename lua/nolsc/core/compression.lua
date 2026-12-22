-- SPDX-License-Identifier: GPL-3.0-or-later
local compress_ffi = require("nolsc.ffi.compress_ffi")
local str = require("nolsc.util.str")

local M = {}

function M.is_compressible(content_type, body_len, cfg)
    local comp_cfg = cfg.compression or {}
    if comp_cfg.enabled == false then
        return false
    end
    if body_len < (comp_cfg.min_bytes or 256) then
        return false
    end
    if not content_type or content_type == "" then
        return true
    end
    local ct = str.lower(content_type)
    for _, prefix in ipairs(comp_cfg.compressible_types or {}) do
        if ct:find(prefix, 1, true) then
            return true
        end
    end
    return false
end

function M.decode_origin_body(raw_body, content_encoding, cfg)
    if not raw_body or raw_body == "" then
        return ""
    end
    local enc = str.lower(str.trim(content_encoding or "identity"))
    if enc == "" or enc == "identity" then
        return raw_body
    end
    if enc == "gzip" or enc == "x-gzip" then
        return compress_ffi.decompress("gzip", raw_body, cfg.compression.max_decompress_bytes, cfg.lib_dir)
    elseif enc == "br" then
        return compress_ffi.decompress("br", raw_body, cfg.compression.max_decompress_bytes, cfg.lib_dir)
    elseif enc == "zstd" then
        return compress_ffi.decompress("zstd", raw_body, cfg.compression.max_decompress_bytes, cfg.lib_dir)
    end
    -- Unknown encoding: return as-is
    return raw_body
end

function M.encode_canonical(plain_body, content_type, cfg)
    if not M.is_compressible(content_type, #(plain_body or ""), cfg) then
        return plain_body or "", "identity"
    end
    local level = (cfg.compression and cfg.compression.zstd_level) or 3
    local compressed, err = compress_ffi.compress("zstd", plain_body, level, cfg.lib_dir)
    if not compressed then
        ngx.log(ngx.WARN, "nolsc canonical zstd compress failed: ", err)
        return plain_body or "", "identity"
    end
    return compressed, "zstd"
end

function M.decode_canonical(stored_body, stored_encoding, cfg)
    if not stored_body or stored_body == "" or stored_encoding == "identity" or not stored_encoding then
        return stored_body or ""
    end
    return compress_ffi.decompress(stored_encoding, stored_body, cfg.compression.max_decompress_bytes, cfg.lib_dir)
end

function M.encode_for_client(plain_body, target_enc, content_type, cfg)
    if target_enc == "identity" or not M.is_compressible(content_type, #(plain_body or ""), cfg) then
        return plain_body or "", "identity"
    end
    local comp_cfg = cfg.compression or {}
    local level = 3
    if target_enc == "zstd" then level = comp_cfg.zstd_level or 3
    elseif target_enc == "br" then level = comp_cfg.br_level or 4
    elseif target_enc == "gzip" then level = comp_cfg.gzip_level or 6
    end
    local out, err = compress_ffi.compress(target_enc, plain_body, level, cfg.lib_dir)
    if not out then
        ngx.log(ngx.WARN, "nolsc encode_for_client failed (", target_enc, "): ", err)
        return plain_body or "", "identity"
    end
    return out, target_enc
end

function M.client_target_encoding(accept_encoding, cfg)
    local comp_cfg = cfg.compression or {}
    if comp_cfg.enabled == false then
        return "identity"
    end
    return str.negotiate_encoding(accept_encoding, comp_cfg.supported or { "zstd", "br", "gzip" })
end

return M
