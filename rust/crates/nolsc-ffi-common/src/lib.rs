// SPDX-License-Identifier: GPL-3.0-or-later
use std::mem::ManuallyDrop;
use std::panic::{self, AssertUnwindSafe};

pub const NOLSC_OK: i32 = 0;
pub const NOLSC_ERR_INVALID_ARG: i32 = -1;
pub const NOLSC_ERR_NOT_FOUND: i32 = -2;
pub const NOLSC_ERR_IO: i32 = -3;
pub const NOLSC_ERR_CORRUPT: i32 = -4;
pub const NOLSC_ERR_TOO_LARGE: i32 = -5;
pub const NOLSC_ERR_PANIC: i32 = -99;
pub const NOLSC_ERR_INTERNAL: i32 = -100;

/// C-ABI owned byte buffer returned from Rust to LuaJIT FFI.
/// Caller must free via the matching crate's `*_free_buf` function.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NolscBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl Default for NolscBuf {
    fn default() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }
}

/// Convert a Rust `Vec<u8>` into a `NolscBuf` without running its destructor.
pub fn buf_from_vec(v: Vec<u8>) -> NolscBuf {
    if v.capacity() == 0 {
        return NolscBuf::default();
    }
    let mut v = ManuallyDrop::new(v);
    NolscBuf {
        ptr: v.as_mut_ptr(),
        len: v.len(),
        cap: v.capacity(),
    }
}

/// Convenience helper to write a UTF-8 error or JSON string into an out buffer.
///
/// # Safety
/// `out` may be null (in which case nothing is written).
pub unsafe fn write_out_vec(out: *mut NolscBuf, v: Vec<u8>) {
    if !out.is_null() {
        *out = buf_from_vec(v);
    }
}

/// Reclaim a `NolscBuf` allocated by Rust.
///
/// # Safety
/// `buf` must have been produced by `buf_from_vec` in the same allocator and not already freed.
pub unsafe fn free_buf(buf: NolscBuf) {
    if !buf.ptr.is_null() && buf.cap > 0 {
        drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
    }
}

/// Helper to construct a byte slice from raw FFI pointer/length safely.
///
/// # Safety
/// If `len > 0`, `ptr` must be valid for reads of `len` bytes.
pub unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(NOLSC_ERR_INVALID_ARG);
    }
    Ok(std::slice::from_raw_parts(ptr, len))
}

/// Execute a closure inside `catch_unwind` so Rust panics never unwind across the C ABI.
pub fn ffi_guard<F>(err_out: *mut NolscBuf, f: F) -> i32
where
    F: FnOnce() -> Result<i32, (i32, String)>,
{
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(code)) => code,
        Ok(Err((code, msg))) => {
            unsafe { write_out_vec(err_out, msg.into_bytes()) };
            code
        }
        Err(payload) => {
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                format!("rust panic: {s}")
            } else if let Some(s) = payload.downcast_ref::<String>() {
                format!("rust panic: {s}")
            } else {
                "rust panic: unknown payload".to_string()
            };
            unsafe { write_out_vec(err_out, msg.into_bytes()) };
            NOLSC_ERR_PANIC
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_buf_roundtrip_and_free() {
        let data = b"hello NoLSC".to_vec();
        let buf = buf_from_vec(data);
        assert_eq!(buf.len, 11);
        assert!(!buf.ptr.is_null());
        unsafe {
            let s = std::slice::from_raw_parts(buf.ptr, buf.len);
            assert_eq!(s, b"hello NoLSC");
            free_buf(buf);
        }
    }

    #[test]
    fn test_ffi_guard_catches_panic() {
        let mut err = NolscBuf::default();
        let code = ffi_guard(&mut err, || -> Result<i32, (i32, String)> {
            panic!("boom");
        });
        assert_eq!(code, NOLSC_ERR_PANIC);
        unsafe {
            let s = std::str::from_utf8(std::slice::from_raw_parts(err.ptr, err.len)).unwrap();
            assert!(s.contains("boom"));
            free_buf(err);
        }
    }
}
