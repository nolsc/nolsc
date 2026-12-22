// SPDX-License-Identifier: GPL-3.0-or-later
pub mod backend;
pub mod lmdb_disk;
pub mod types;

use std::ffi::c_void;

use backend::StorageBackend;
use lmdb_disk::LmdbDiskBackend;
use nolsc_ffi_common::{
    ffi_guard, free_buf, slice_from_raw, write_out_vec, NolscBuf, NOLSC_ERR_CORRUPT,
    NOLSC_ERR_INVALID_ARG, NOLSC_ERR_NOT_FOUND, NOLSC_OK,
};
use types::{EntryMeta, PurgeCommand, StorageConfig, TouchPatch, VarySpec};

pub struct StorageHandle {
    backend: Box<dyn StorageBackend>,
}

unsafe fn str_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a str, (i32, String)> {
    let bytes = slice_from_raw(ptr, len).map_err(|c| (c, "invalid string ptr".to_string()))?;
    std::str::from_utf8(bytes).map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("utf8 error: {e}")))
}

unsafe fn handle_ref<'a>(handle: *mut c_void) -> Result<&'a StorageHandle, (i32, String)> {
    if handle.is_null() {
        return Err((NOLSC_ERR_INVALID_ARG, "storage handle is null".to_string()));
    }
    Ok(&*(handle as *const StorageHandle))
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_open(
    cfg_json_ptr: *const u8,
    cfg_json_len: usize,
    out_handle: *mut *mut c_void,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        if out_handle.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_handle is null".to_string()));
        }
        let cfg_str = str_from_raw(cfg_json_ptr, cfg_json_len)?;
        let cfg: StorageConfig = if cfg_str.trim().is_empty() {
            StorageConfig::default()
        } else {
            serde_json::from_str(cfg_str)
                .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid storage config: {e}")))?
        };
        let backend = LmdbDiskBackend::open(cfg)?;
        let boxed = Box::new(StorageHandle {
            backend: Box::new(backend),
        });
        *out_handle = Box::into_raw(boxed) as *mut c_void;
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_close(handle: *mut c_void) {
    if !handle.is_null() {
        drop(Box::from_raw(handle as *mut StorageHandle));
    }
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_get(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    now_ts: u64,
    out_meta_json: *mut NolscBuf,
    out_body: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        match h.backend.get(key, now_ts)? {
            Some((meta, body)) => {
                let meta_json = serde_json::to_vec(&meta)
                    .map_err(|e| (NOLSC_ERR_CORRUPT, format!("meta json error: {e}")))?;
                write_out_vec(out_meta_json, meta_json);
                write_out_vec(out_body, body);
                Ok(NOLSC_OK)
            }
            None => Ok(NOLSC_ERR_NOT_FOUND),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_set(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        let meta_str = str_from_raw(meta_json_ptr, meta_json_len)?;
        let meta: EntryMeta = serde_json::from_str(meta_str)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid meta json: {e}")))?;
        let body = slice_from_raw(body_ptr, body_len)
            .map_err(|c| (c, "invalid body ptr".to_string()))?;
        h.backend.set(key, &meta, body)?;
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_get_variant(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    enc_ptr: *const u8,
    enc_len: usize,
    out_body: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        let enc = str_from_raw(enc_ptr, enc_len)?;
        match h.backend.get_variant(key, enc)? {
            Some(body) => {
                write_out_vec(out_body, body);
                Ok(NOLSC_OK)
            }
            None => Ok(NOLSC_ERR_NOT_FOUND),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_set_variant(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    enc_ptr: *const u8,
    enc_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        let enc = str_from_raw(enc_ptr, enc_len)?;
        let body = slice_from_raw(body_ptr, body_len)
            .map_err(|c| (c, "invalid body ptr".to_string()))?;
        h.backend.set_variant(key, enc, body)?;
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_delete(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    out_deleted: *mut i32,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        let deleted = h.backend.delete(key)?;
        if !out_deleted.is_null() {
            *out_deleted = if deleted { 1 } else { 0 };
        }
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_touch(
    handle: *mut c_void,
    key_ptr: *const u8,
    key_len: usize,
    patch_json_ptr: *const u8,
    patch_json_len: usize,
    out_updated: *mut i32,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let key = str_from_raw(key_ptr, key_len)?;
        let patch_str = str_from_raw(patch_json_ptr, patch_json_len)?;
        let patch: TouchPatch = serde_json::from_str(patch_str)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid patch json: {e}")))?;
        let updated = h.backend.touch(key, &patch)?;
        if !out_updated.is_null() {
            *out_updated = if updated { 1 } else { 0 };
        }
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_get_vary(
    handle: *mut c_void,
    base_key_ptr: *const u8,
    base_key_len: usize,
    out_vary_json: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let base_key = str_from_raw(base_key_ptr, base_key_len)?;
        match h.backend.get_vary(base_key)? {
            Some(spec) => {
                let json = serde_json::to_vec(&spec)
                    .map_err(|e| (NOLSC_ERR_CORRUPT, format!("vary json error: {e}")))?;
                write_out_vec(out_vary_json, json);
                Ok(NOLSC_OK)
            }
            None => Ok(NOLSC_ERR_NOT_FOUND),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_set_vary(
    handle: *mut c_void,
    base_key_ptr: *const u8,
    base_key_len: usize,
    spec_json_ptr: *const u8,
    spec_json_len: usize,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let base_key = str_from_raw(base_key_ptr, base_key_len)?;
        let spec_str = str_from_raw(spec_json_ptr, spec_json_len)?;
        let spec: VarySpec = serde_json::from_str(spec_str)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid vary json: {e}")))?;
        h.backend.set_vary(base_key, &spec)?;
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_next_seq(
    handle: *mut c_void,
    out_seq: *mut u64,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        if out_seq.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_seq is null".to_string()));
        }
        *out_seq = h.backend.next_seq()?;
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_purge(
    handle: *mut c_void,
    cmd_json_ptr: *const u8,
    cmd_json_len: usize,
    out_seq: *mut u64,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let cmd_str = str_from_raw(cmd_json_ptr, cmd_json_len)?;
        let cmd: PurgeCommand = serde_json::from_str(cmd_str)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid purge json: {e}")))?;
        let seq = h.backend.purge(&cmd)?;
        if !out_seq.is_null() {
            *out_seq = seq;
        }
        Ok(NOLSC_OK)
    })
}

/// Returns validity code in `out_state`: 0 = invalid, 1 = fresh, 2 = stale.
#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_check_validity(
    handle: *mut c_void,
    meta_json_ptr: *const u8,
    meta_json_len: usize,
    now_ts: u64,
    out_state: *mut i32,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        if out_state.is_null() {
            return Err((NOLSC_ERR_INVALID_ARG, "out_state is null".to_string()));
        }
        let meta_str = str_from_raw(meta_json_ptr, meta_json_len)?;
        let meta: EntryMeta = serde_json::from_str(meta_str)
            .map_err(|e| (NOLSC_ERR_INVALID_ARG, format!("invalid meta json: {e}")))?;
        let state = h.backend.check_validity(&meta, now_ts)?;
        *out_state = match state {
            "fresh" => 1,
            "stale" => 2,
            _ => 0,
        };
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_sweep(
    handle: *mut c_void,
    max_batch: usize,
    now_ts: u64,
    out_report_json: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let report = h.backend.sweep(max_batch, now_ts)?;
        let json = serde_json::to_vec(&report)
            .map_err(|e| (NOLSC_ERR_CORRUPT, format!("report json error: {e}")))?;
        write_out_vec(out_report_json, json);
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_stats(
    handle: *mut c_void,
    out_stats_json: *mut NolscBuf,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let st = h.backend.stats()?;
        let json = serde_json::to_vec(&st)
            .map_err(|e| (NOLSC_ERR_CORRUPT, format!("stats json error: {e}")))?;
        write_out_vec(out_stats_json, json);
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_health(
    handle: *mut c_void,
    out_ok: *mut i32,
    err_buf: *mut NolscBuf,
) -> i32 {
    ffi_guard(err_buf, || {
        let h = handle_ref(handle)?;
        let ok = h.backend.health()?;
        if !out_ok.is_null() {
            *out_ok = if ok { 1 } else { 0 };
        }
        Ok(NOLSC_OK)
    })
}

#[no_mangle]
pub unsafe extern "C" fn nolsc_storage_free_buf(buf: NolscBuf) {
    free_buf(buf);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use types::BodyLocation;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(name: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("nolsc_test_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_meta(seq: u64, created_at: u64, ttl: u64, tags: Vec<&str>) -> EntryMeta {
        EntryMeta {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            vhost: "example.com".into(),
            scope: "public".into(),
            url_key: "/blog/hello".into(),
            tags: tags.into_iter().map(String::from).collect(),
            created_at,
            last_access: created_at,
            seq,
            ttl,
            swr: 60,
            sie: 300,
            esi: false,
            encoding: "zstd".into(),
            etag: Some("\"v1\"".into()),
            last_modified: None,
            content_type: Some("text/html".into()),
            body_location: BodyLocation::Inline,
            body_size: 0,
            body_crc32: 0,
            variants: vec![],
        }
    }

    #[test]
    fn test_inline_and_blob_and_variants_and_persistence() {
        let dir = temp_dir("persist");
        let cfg = StorageConfig {
            cache_dir: dir.to_string_lossy().into_owned(),
            map_size_bytes: 32 * 1024 * 1024,
            inline_threshold_bytes: 128,
            max_disk_bytes: 1024 * 1024,
            max_readers: 64,
        };

        {
            let db = LmdbDiskBackend::open(cfg.clone()).unwrap();
            let seq = db.next_seq().unwrap();
            let small_meta = make_meta(seq, 1000, 60, vec!["post-1", "cat_news"]);
            db.set("k_small", &small_meta, b"hello inline").unwrap();
            db.set_variant("k_small", "gzip", b"gzbytes").unwrap();

            let big_body = vec![b'X'; 512];
            let seq2 = db.next_seq().unwrap();
            let big_meta = make_meta(seq2, 1000, 60, vec!["post-2"]);
            db.set("k_big", &big_meta, &big_body).unwrap();
            db.set_variant("k_big", "br", &[b'B'; 256]).unwrap();

            let (m1, b1) = db.get("k_small", 1005).unwrap().unwrap();
            assert_eq!(m1.body_location, BodyLocation::Inline);
            assert_eq!(b1, b"hello inline");
            assert_eq!(db.get_variant("k_small", "gzip").unwrap().unwrap(), b"gzbytes");

            let (m2, b2) = db.get("k_big", 1005).unwrap().unwrap();
            assert_eq!(m2.body_location, BodyLocation::Blob);
            assert_eq!(b2, big_body);
            assert_eq!(db.get_variant("k_big", "br").unwrap().unwrap(), vec![b'B'; 256]);
        }

        // Reopen and verify persistence
        let db2 = LmdbDiskBackend::open(cfg).unwrap();
        let (_m1, b1) = db2.get("k_small", 1010).unwrap().unwrap();
        assert_eq!(b1, b"hello inline");
        let (_m2, b2) = db2.get("k_big", 1010).unwrap().unwrap();
        assert_eq!(b2.len(), 512);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_o1_tag_prefix_url_global_purges() {
        let dir = temp_dir("epochs");
        let cfg = StorageConfig {
            cache_dir: dir.to_string_lossy().into_owned(),
            map_size_bytes: 32 * 1024 * 1024,
            inline_threshold_bytes: 1024,
            max_disk_bytes: 1024 * 1024,
            max_readers: 64,
        };
        let db = LmdbDiskBackend::open(cfg.clone()).unwrap();
        let seq = db.next_seq().unwrap();
        let meta = make_meta(seq, 1000, 60, vec!["post-42", "cat_sports"]);
        db.set("k1", &meta, b"body").unwrap();

        assert_eq!(db.check_validity(&meta, 1010).unwrap(), "fresh");
        // TTL=60, SWR=60 -> at 1070 should be stale
        assert_eq!(db.check_validity(&meta, 1070).unwrap(), "stale");
        // At 1200 -> invalid
        assert_eq!(db.check_validity(&meta, 1200).unwrap(), "invalid");

        // Stale prefix purge
        db.purge(&PurgeCommand {
            vhost: "example.com".into(),
            scope: "public".into(),
            kind: "prefix".into(),
            target: "cat_".into(),
            mode: "stale".into(),
            now_ts: 1010,
        })
        .unwrap();
        assert_eq!(db.check_validity(&meta, 1010).unwrap(), "stale");

        // Hard tag purge
        db.purge(&PurgeCommand {
            vhost: "example.com".into(),
            scope: "public".into(),
            kind: "tag".into(),
            target: "post-42".into(),
            mode: "hard".into(),
            now_ts: 1011,
        })
        .unwrap();
        assert_eq!(db.check_validity(&meta, 1011).unwrap(), "invalid");

        // Reopen and ensure purge survives restart
        drop(db);
        let db2 = LmdbDiskBackend::open(cfg).unwrap();
        assert_eq!(db2.check_validity(&meta, 1011).unwrap(), "invalid");

        // New entry after purge is fresh
        let seq_new = db2.next_seq().unwrap();
        let meta_new = make_meta(seq_new, 1012, 60, vec!["post-42", "cat_sports"]);
        assert_eq!(db2.check_validity(&meta_new, 1015).unwrap(), "fresh");

        // Global purge invalidates it
        db2.purge(&PurgeCommand {
            vhost: "example.com".into(),
            scope: "public".into(),
            kind: "all".into(),
            target: "".into(),
            mode: "hard".into(),
            now_ts: 1016,
        })
        .unwrap();
        assert_eq!(db2.check_validity(&meta_new, 1016).unwrap(), "invalid");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sweep_rotates_batches() {
        // Regression: sweep used to scan only the first max_batch keys on
        // every run, so expired entries past the window were never removed.
        let dir = temp_dir("sweep_rotate");
        let cfg = StorageConfig {
            cache_dir: dir.to_string_lossy().into_owned(),
            map_size_bytes: 32 * 1024 * 1024,
            inline_threshold_bytes: 16,
            max_disk_bytes: 0,
            max_readers: 64,
        };
        let db = LmdbDiskBackend::open(cfg).unwrap();
        for i in 0..600u64 {
            let seq = db.next_seq().unwrap();
            let m = make_meta(seq, 5000, 3600, vec![]);
            db.set(&format!("afresh_{i}"), &m, b"body").unwrap();
        }
        for i in 0..100u64 {
            let seq = db.next_seq().unwrap();
            let mut m = make_meta(seq, 1000, 1, vec![]);
            m.swr = 0;
            m.sie = 0;
            db.set(&format!("zexp_{i}"), &m, b"body").unwrap();
        }
        let mut removed = 0u64;
        for _ in 0..3 {
            removed += db.sweep(500, 5000).unwrap().removed_invalid;
        }
        assert_eq!(removed, 100);
        assert_eq!(db.stats().unwrap().entries, 600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sweep_expired_and_lru() {
        let dir = temp_dir("sweep");
        let cfg = StorageConfig {
            cache_dir: dir.to_string_lossy().into_owned(),
            map_size_bytes: 32 * 1024 * 1024,
            inline_threshold_bytes: 16,
            max_disk_bytes: 150,
            max_readers: 64,
        };
        let db = LmdbDiskBackend::open(cfg).unwrap();
        for i in 0..4u64 {
            let seq = db.next_seq().unwrap();
            let mut m = make_meta(seq, 1000, 300, vec![]);
            m.sie = 0;
            m.last_access = 1000 + i;
            db.set(&format!("k_{i}"), &m, &[b'Z'; 100]).unwrap();
        }
        let report = db.sweep(100, 1010).unwrap();
        assert_eq!(report.removed_lru, 3);
        assert_eq!(report.remaining_entries, 1);
        assert!(db.get("k_3", 1010).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
