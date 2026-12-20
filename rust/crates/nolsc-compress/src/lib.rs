// SPDX-License-Identifier: GPL-3.0-or-later
use std::io::{Read, Write};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use nolsc_ffi_common::{
    ffi_guard, free_buf, slice_from_raw, write_out_vec, NolscBuf, NOLSC_ERR_INVALID_ARG,
    NOLSC_ERR_IO, NOLSC_ERR_TOO_LARGE, NOLSC_OK,
};

pub const ALGO_IDENTITY: i32 = 0;
pub const ALGO_GZIP: i32 = 1;
pub const ALGO_BR: i32 = 2;
pub const ALGO_ZSTD: i32 = 3;

pub fn compress_bytes(algo: i32, level: i32, input: &[u8]) -> Result<Vec<u8>, (i32, String)> {
    match algo {
        ALGO_IDENTITY => Ok(input.to_vec()),
        ALGO_GZIP => {
            let lvl = if level <= 0 { 6 } else { level.min(9) as u32 };
            let mut enc = GzEncoder::new(Vec::with_capacity(input.len() / 2 + 32), Compression::new(lvl));
            enc.write_all(input).map_err(|e| (NOLSC_ERR_IO, e.to_string()))?;
            enc.finish().map_err(|e| (NOLSC_ERR_IO, e.to_string()))
        }
        ALGO_BR => {
            let q = if level <= 0 { 4 } else { level.min(11) as u32 };
            let mut out = Vec::with_capacity(input.len() / 2 + 32);
            {
                let mut writer = brotli::CompressorWriter::new(&mut out, 4096, q, 22);
                writer.write_all(input).map_err(|e| (NOLSC_ERR_IO, e.to_string()))?;
                writer.flush().map_err(|e| (NOLSC_ERR_IO, e.to_string()))?;
            }
            Ok(out)
        }
        ALGO_ZSTD => {
            let lvl = if level == 0 { 3 } else { level.clamp(1, 19) };
            zstd::bulk::compress(input, lvl).map_err(|e| (NOLSC_ERR_IO, e.to_string()))
        }
        _ => Err((NOLSC_ERR_INVALID_ARG, format!("unknown compression algo: {algo}"))),
    }
}

fn read_bounded<R: Read>(mut reader: R, max_out_len: usize) -> Result<Vec<u8>, (i32, String)> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).map_err(|e| (NOLSC_ERR_IO, e.to_string()))?;
        if n == 0 {
            break;
        }
        if max_out_len > 0 && out.len() + n > max_out_len {
            return Err((
                NOLSC_ERR_TOO_LARGE,
                format!("decompressed output exceeds limit of {max_out_len} bytes"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub fn decompress_bytes(algo: i32, max_out_len: usize, input: &[u8]) -> Result<Vec<u8>, (i32, String)> {
    if max_out_len > 0 && algo == ALGO_IDENTITY && input.len() > max_out_len {
        return Err((
            NOLSC_ERR_TOO_LARGE,
            format!("identity payload exceeds limit of {max_out_len} bytes"),
        ));
    }
    match algo {
        ALGO_IDENTITY => Ok(input.to_vec()),
        ALGO_GZIP => {
            let dec = GzDecoder::new(input);
            read_bounded(dec, max_out_len)
        }
        ALGO_BR => {
            let dec = brotli::Decompressor::new(input, 4096);
            read_bounded(dec, max_out_len)
        }
        ALGO_ZSTD => {
            let dec = zstd::stream::read::Decoder::new(input)
                .map_err(|e| (NOLSC_ERR_IO, e.to_string()))?;
            read_bounded(dec, max_out_len)
        }
        _ => Err((NOLSC_ERR_INVALID_ARG, format!("unknown decompression algo: {algo}"))),
    }
}

/// Compress `src_ptr[0..src_len]` using `algo` (`1=gzip, 2=br, 3=zstd`).
#[no_mangle]
pub unsafe extern "C" fn nolsc_compress(
    algo: i32,
    level: i32,
    src_ptr: *const u8,
    src_len: usize,
    out_buf: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        if out_buf.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_buf is null".to_string()));
        }
        let input = slice_from_raw(src_ptr, src_len)
            .map_err(|c| (c, "invalid src_ptr".to_string()))?;
        let compressed = compress_bytes(algo, level, input)?;
        write_out_vec(out_buf, compressed);
        Ok(NOLSC_OK)
    })
}

/// Decompress `src_ptr[0..src_len]` using `algo`, capped at `max_out_len` (0 = unlimited).
#[no_mangle]
pub unsafe extern "C" fn nolsc_decompress(
    algo: i32,
    max_out_len: usize,
    src_ptr: *const u8,
    src_len: usize,
    out_buf: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        if out_buf.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_buf is null".to_string()));
        }
        let input = slice_from_raw(src_ptr, src_len)
            .map_err(|c| (c, "invalid src_ptr".to_string()))?;
        let decompressed = decompress_bytes(algo, max_out_len, input)?;
        write_out_vec(out_buf, decompressed);
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_compress_free_buf(buf: NolscBuf) {
    free_buf(buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_all_algos() {
        let payload = b"<html><body>Hello NoLSC! Repeated text for compression ratio. ".repeat(32);
        for algo in [ALGO_IDENTITY, ALGO_GZIP, ALGO_BR, ALGO_ZSTD] {
            let compressed = compress_bytes(algo, 4, &payload).expect("compress");
            if algo != ALGO_IDENTITY {
                assert!(compressed.len() < payload.len());
            }
            let restored = decompress_bytes(algo, 1024 * 1024, &compressed).expect("decompress");
            assert_eq!(restored, payload);
        }
    }

    #[test]
    fn test_decompression_bomb_limit() {
        let payload = vec![b'A'; 64 * 1024];
        for algo in [ALGO_GZIP, ALGO_BR, ALGO_ZSTD] {
            let compressed = compress_bytes(algo, 4, &payload).unwrap();
            let err = decompress_bytes(algo, 1024, &compressed).unwrap_err();
            assert_eq!(err.0, NOLSC_ERR_TOO_LARGE);
        }
    }

    #[test]
    fn test_empty_input() {
        for algo in [ALGO_IDENTITY, ALGO_GZIP, ALGO_BR, ALGO_ZSTD] {
            let compressed = compress_bytes(algo, 3, b"").unwrap();
            let restored = decompress_bytes(algo, 1024, &compressed).unwrap();
            assert!(restored.is_empty());
        }
    }

    #[test]
    fn test_ffi_roundtrip() {
        let payload = b"FFI compression check!".repeat(10);
        let mut comp = NolscBuf::default();
        let mut decomp = NolscBuf::default();
        let mut err = NolscBuf::default();
        unsafe {
            assert_eq!(
                nolsc_compress(ALGO_ZSTD, 3, payload.as_ptr(), payload.len(), &mut comp, &mut err),
                NOLSC_OK
            );
            assert_eq!(
                nolsc_decompress(ALGO_ZSTD, 65536, comp.ptr, comp.len, &mut decomp, &mut err),
                NOLSC_OK
            );
            let slice = std::slice::from_raw_parts(decomp.ptr, decomp.len);
            assert_eq!(slice, payload.as_slice());
            nolsc_compress_free_buf(comp);
            nolsc_compress_free_buf(decomp);
            nolsc_compress_free_buf(err);
        }
    }
}
