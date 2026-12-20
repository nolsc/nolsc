// SPDX-License-Identifier: GPL-3.0-or-later
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crc32fast::Hasher as Crc32;
use heed::types::Bytes;
use heed::{Database, Env, EnvOpenOptions, RoTxn, RwTxn};
use nolsc_ffi_common::{NOLSC_ERR_CORRUPT, NOLSC_ERR_INVALID_ARG, NOLSC_ERR_IO};

use crate::backend::StorageBackend;
use crate::types::{
    BodyLocation, EntryMeta, EpochRecord, PurgeCommand, StorageConfig, StorageStats, SweepReport,
    TouchPatch, VarySpec,
};

type ByteDb = Database<Bytes, Bytes>;

const SEQ_KEY: &[u8] = b"global_seq";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct VariantMeta {
    location: BodyLocation,
    crc32: u32,
    size: u64,
}

pub struct LmdbDiskBackend {
    cfg: StorageConfig,
    blobs_dir: PathBuf,
    env: Env,
    db_meta: ByteDb,
    db_inline: ByteDb,
    db_variants: ByteDb,
    db_vary: ByteDb,
    db_tag_epochs: ByteDb,
    db_prefix_epochs: ByteDb,
    db_url_epochs: ByteDb,
    db_global_epochs: ByteDb,
    db_seq: ByteDb,
    tmp_counter: AtomicU64,
    // Last meta key examined by sweep(); rotations start strictly after it.
    sweep_cursor: Mutex<Vec<u8>>,
}

fn map_heed(e: heed::Error) -> (i32, String) {
    (NOLSC_ERR_IO, format!("lmdb error: {e}"))
}

fn map_io(e: std::io::Error) -> (i32, String) {
    (NOLSC_ERR_IO, format!("io error: {e}"))
}

fn map_json(e: serde_json::Error) -> (i32, String) {
    (NOLSC_ERR_CORRUPT, format!("json error: {e}"))
}

fn crc32(data: &[u8]) -> u32 {
    let mut h = Crc32::new();
    h.update(data);
    h.finalize()
}

fn sanitize_key_component(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect()
}

fn epoch_key(vhost: &str, scope: &str, target: &str) -> Vec<u8> {
    format!("{vhost}\x00{scope}\x00{target}").into_bytes()
}

fn epoch_prefix(vhost: &str, scope: &str) -> Vec<u8> {
    format!("{vhost}\x00{scope}\x00").into_bytes()
}

fn global_epoch_key(vhost: &str, scope: &str) -> Vec<u8> {
    format!("{vhost}\x00{scope}").into_bytes()
}

fn variant_db_key(key: &str, enc: &str) -> Vec<u8> {
    format!("{key}\x00{enc}").into_bytes()
}

fn read_u64_be(bytes: &[u8]) -> u64 {
    if bytes.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        u64::from_be_bytes(arr)
    } else {
        0
    }
}

impl LmdbDiskBackend {
    pub fn open(cfg: StorageConfig) -> Result<Self, (i32, String)> {
        let root = PathBuf::from(&cfg.cache_dir);
        let lmdb_dir = root.join("lmdb");
        let blobs_dir = root.join("blobs");
        fs::create_dir_all(&lmdb_dir).map_err(map_io)?;
        fs::create_dir_all(&blobs_dir).map_err(map_io)?;

        let env = unsafe {
            EnvOpenOptions::new()
                .max_dbs(16)
                .map_size(cfg.map_size_bytes)
                .max_readers(cfg.max_readers)
                .open(&lmdb_dir)
                .map_err(map_heed)?
        };

        let mut wtxn = env.write_txn().map_err(map_heed)?;
        let db_meta = env.create_database(&mut wtxn, Some("meta")).map_err(map_heed)?;
        let db_inline = env.create_database(&mut wtxn, Some("inline_bodies")).map_err(map_heed)?;
        let db_variants = env.create_database(&mut wtxn, Some("variants")).map_err(map_heed)?;
        let db_vary = env.create_database(&mut wtxn, Some("vary_maps")).map_err(map_heed)?;
        let db_tag_epochs = env.create_database(&mut wtxn, Some("tag_epochs")).map_err(map_heed)?;
        let db_prefix_epochs = env.create_database(&mut wtxn, Some("prefix_epochs")).map_err(map_heed)?;
        let db_url_epochs = env.create_database(&mut wtxn, Some("url_epochs")).map_err(map_heed)?;
        let db_global_epochs = env.create_database(&mut wtxn, Some("global_epochs")).map_err(map_heed)?;
        let db_seq = env.create_database(&mut wtxn, Some("sequences")).map_err(map_heed)?;

        if db_seq.get(&wtxn, SEQ_KEY).map_err(map_heed)?.is_none() {
            db_seq.put(&mut wtxn, SEQ_KEY, &1u64.to_be_bytes()[..]).map_err(map_heed)?;
        }
        wtxn.commit().map_err(map_heed)?;

        Ok(Self {
            cfg,
            blobs_dir,
            env,
            db_meta,
            db_inline,
            db_variants,
            db_vary,
            db_tag_epochs,
            db_prefix_epochs,
            db_url_epochs,
            db_global_epochs,
            db_seq,
            tmp_counter: AtomicU64::new(1),
            sweep_cursor: Mutex::new(Vec::new()),
        })
    }

    fn blob_path(&self, key: &str, suffix: Option<&str>) -> PathBuf {
        let safe = sanitize_key_component(key);
        let s1 = safe.get(0..2).unwrap_or("00");
        let s2 = safe.get(2..4).unwrap_or("00");
        let name = match suffix {
            Some(enc) => format!("{safe}.{}.blob", sanitize_key_component(enc)),
            None => format!("{safe}.blob"),
        };
        self.blobs_dir.join(s1).join(s2).join(name)
    }

    fn write_blob_atomic(&self, path: &Path, data: &[u8]) -> Result<(), (i32, String)> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(map_io)?;
        }
        let seq = self.tmp_counter.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        {
            let mut f = File::create(&tmp).map_err(map_io)?;
            f.write_all(data).map_err(map_io)?;
            f.flush().map_err(map_io)?;
        }
        fs::rename(&tmp, path).map_err(map_io)?;
        Ok(())
    }

    fn read_blob_checked(&self, path: &Path, expected_crc: u32) -> Result<Option<Vec<u8>>, (i32, String)> {
        let mut f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(map_io(e)),
        };
        let mut data = Vec::new();
        f.read_to_end(&mut data).map_err(map_io)?;
        if crc32(&data) != expected_crc {
            let _ = fs::remove_file(path);
            return Ok(None);
        }
        Ok(Some(data))
    }

    fn remove_blob_best_effort(&self, key: &str, suffix: Option<&str>) {
        let path = self.blob_path(key, suffix);
        let _ = fs::remove_file(path);
    }

    fn alloc_seq_in_txn(&self, wtxn: &mut RwTxn) -> Result<u64, (i32, String)> {
        let cur = self
            .db_seq
            .get(wtxn, SEQ_KEY)
            .map_err(map_heed)?
            .map(read_u64_be)
            .unwrap_or(1);
        let next = cur.saturating_add(1);
        self.db_seq
            .put(wtxn, SEQ_KEY, &next.to_be_bytes()[..])
            .map_err(map_heed)?;
        Ok(next)
    }

    fn remove_entry_internal(&self, wtxn: &mut RwTxn, key: &str) -> Result<bool, (i32, String)> {
        let Some(meta_bytes) = self.db_meta.get(wtxn, key.as_bytes()).map_err(map_heed)? else {
            return Ok(false);
        };
        let meta: EntryMeta = serde_json::from_slice(meta_bytes).map_err(map_json)?;
        self.db_meta.delete(wtxn, key.as_bytes()).map_err(map_heed)?;
        self.db_inline.delete(wtxn, key.as_bytes()).map_err(map_heed)?;
        self.db_vary.delete(wtxn, key.as_bytes()).map_err(map_heed)?;

        if meta.body_location == BodyLocation::Blob {
            self.remove_blob_best_effort(key, None);
        }
        for enc in &meta.variants {
            let vkey = variant_db_key(key, enc);
            self.db_variants.delete(wtxn, &vkey).map_err(map_heed)?;
            self.remove_blob_best_effort(key, Some(enc));
        }
        Ok(true)
    }

    fn eval_epoch(rec_bytes: Option<&[u8]>, entry_seq: u64, state: &mut &'static str) {
        if let Some(raw) = rec_bytes {
            if let Ok(rec) = serde_json::from_slice::<EpochRecord>(raw) {
                if rec.hard_seq >= entry_seq {
                    *state = "invalid";
                } else if rec.stale_seq >= entry_seq && *state == "fresh" {
                    *state = "stale";
                }
            }
        }
    }

    fn check_validity_with_txn(
        &self,
        rtxn: &RoTxn,
        meta: &EntryMeta,
        now_ts: u64,
    ) -> Result<&'static str, (i32, String)> {
        let mut state: &'static str = "fresh";

        // 1) Epoch checks (global, url, tags, active prefixes)
        let g_key = global_epoch_key(&meta.vhost, &meta.scope);
        Self::eval_epoch(
            self.db_global_epochs.get(rtxn, &g_key).map_err(map_heed)?,
            meta.seq,
            &mut state,
        );
        if state == "invalid" {
            return Ok("invalid");
        }

        let u_key = epoch_key(&meta.vhost, &meta.scope, &meta.url_key);
        Self::eval_epoch(
            self.db_url_epochs.get(rtxn, &u_key).map_err(map_heed)?,
            meta.seq,
            &mut state,
        );
        if state == "invalid" {
            return Ok("invalid");
        }

        for tag in &meta.tags {
            let t_key = epoch_key(&meta.vhost, &meta.scope, tag);
            Self::eval_epoch(
                self.db_tag_epochs.get(rtxn, &t_key).map_err(map_heed)?,
                meta.seq,
                &mut state,
            );
            if state == "invalid" {
                return Ok("invalid");
            }
        }

        let p_prefix = epoch_prefix(&meta.vhost, &meta.scope);
        let iter = self.db_prefix_epochs.prefix_iter(rtxn, &p_prefix).map_err(map_heed)?;
        for item in iter {
            let (k, v) = item.map_err(map_heed)?;
            if let Some(prefix_bytes) = k.strip_prefix(p_prefix.as_slice()) {
                if let Ok(prefix_str) = std::str::from_utf8(prefix_bytes) {
                    if meta.tags.iter().any(|t| t.starts_with(prefix_str)) {
                        Self::eval_epoch(Some(v), meta.seq, &mut state);
                        if state == "invalid" {
                            return Ok("invalid");
                        }
                    }
                }
            }
        }

        // 2) TTL / SWR wall-clock check
        if now_ts > 0 {
            let fresh_until = meta.created_at.saturating_add(meta.ttl);
            if now_ts > fresh_until {
                let stale_until = fresh_until.saturating_add(meta.swr);
                if meta.swr > 0 && now_ts <= stale_until {
                    state = "stale";
                } else if meta.sie > 0 && now_ts <= fresh_until.saturating_add(meta.sie) {
                    // Beyond SWR but still eligible for Stale-If-Error fallback; caller inspects timestamps,
                    // while normal validity reports "invalid" unless explicitly requested.
                    return Ok("invalid");
                } else {
                    return Ok("invalid");
                }
            }
        }

        Ok(state)
    }
}

impl StorageBackend for LmdbDiskBackend {
    fn get(&self, key: &str, now_ts: u64) -> Result<Option<(EntryMeta, Vec<u8>)>, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let Some(meta_bytes) = self.db_meta.get(&rtxn, key.as_bytes()).map_err(map_heed)? else {
            return Ok(None);
        };
        let mut meta: EntryMeta = serde_json::from_slice(meta_bytes).map_err(map_json)?;
        let body = match meta.body_location {
            BodyLocation::Inline => {
                let Some(b) = self.db_inline.get(&rtxn, key.as_bytes()).map_err(map_heed)? else {
                    return Ok(None);
                };
                if crc32(b) != meta.body_crc32 {
                    return Ok(None);
                }
                b.to_vec()
            }
            BodyLocation::Blob => {
                let path = self.blob_path(key, None);
                match self.read_blob_checked(&path, meta.body_crc32)? {
                    Some(b) => b,
                    None => return Ok(None),
                }
            }
        };
        drop(rtxn);

        if now_ts > 0 && now_ts.saturating_sub(meta.last_access) >= 10 {
            meta.last_access = now_ts;
            let _ = self.touch(
                key,
                &TouchPatch {
                    created_at: None,
                    ttl: None,
                    swr: None,
                    sie: None,
                    seq: None,
                    etag: None,
                    last_modified: None,
                    headers: None,
                    last_access: Some(now_ts),
                },
            );
        }

        Ok(Some((meta, body)))
    }

    fn set(&self, key: &str, meta: &EntryMeta, body: &[u8]) -> Result<(), (i32, String)> {
        let mut stored_meta = meta.clone();
        stored_meta.body_size = body.len() as u64;
        stored_meta.body_crc32 = crc32(body);

        let is_inline = body.len() <= self.cfg.inline_threshold_bytes;
        stored_meta.body_location = if is_inline {
            BodyLocation::Inline
        } else {
            BodyLocation::Blob
        };

        // Write external blob before committing LMDB metadata so readers never observe dangling meta.
        if !is_inline {
            let path = self.blob_path(key, None);
            self.write_blob_atomic(&path, body)?;
        }

        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        // Clean up previous variants if entry already existed
        if let Some(old_raw) = self.db_meta.get(&wtxn, key.as_bytes()).map_err(map_heed)? {
            if let Ok(old_meta) = serde_json::from_slice::<EntryMeta>(old_raw) {
                for enc in &old_meta.variants {
                    self.db_variants
                        .delete(&mut wtxn, &variant_db_key(key, enc))
                        .map_err(map_heed)?;
                    self.remove_blob_best_effort(key, Some(enc));
                }
                if old_meta.body_location == BodyLocation::Blob && is_inline {
                    self.remove_blob_best_effort(key, None);
                }
            }
        }

        if is_inline {
            self.db_inline
                .put(&mut wtxn, key.as_bytes(), body)
                .map_err(map_heed)?;
        } else {
            self.db_inline.delete(&mut wtxn, key.as_bytes()).map_err(map_heed)?;
        }

        let meta_json = serde_json::to_vec(&stored_meta).map_err(map_json)?;
        self.db_meta
            .put(&mut wtxn, key.as_bytes(), &meta_json)
            .map_err(map_heed)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(())
    }

    fn get_variant(&self, key: &str, enc: &str) -> Result<Option<Vec<u8>>, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let vkey = variant_db_key(key, enc);
        let Some(raw) = self.db_variants.get(&rtxn, &vkey).map_err(map_heed)? else {
            return Ok(None);
        };
        // Variant value format: [1B kind (0=inline, 1=blob)][4B crc32][payload if inline]
        if raw.len() < 5 {
            return Ok(None);
        }
        let kind = raw[0];
        let expected_crc = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
        if kind == 0 {
            let payload = &raw[5..];
            if crc32(payload) != expected_crc {
                return Ok(None);
            }
            Ok(Some(payload.to_vec()))
        } else {
            let path = self.blob_path(key, Some(enc));
            self.read_blob_checked(&path, expected_crc)
        }
    }

    fn set_variant(&self, key: &str, enc: &str, body: &[u8]) -> Result<(), (i32, String)> {
        let checksum = crc32(body);
        let is_inline = body.len() <= self.cfg.inline_threshold_bytes;
        if !is_inline {
            let path = self.blob_path(key, Some(enc));
            self.write_blob_atomic(&path, body)?;
        }

        let mut val = Vec::with_capacity(if is_inline { 5 + body.len() } else { 5 });
        val.push(if is_inline { 0 } else { 1 });
        val.extend_from_slice(&checksum.to_be_bytes());
        if is_inline {
            val.extend_from_slice(body);
        }

        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        let Some(meta_bytes) = self.db_meta.get(&wtxn, key.as_bytes()).map_err(map_heed)? else {
            return Ok(());
        };
        let mut meta: EntryMeta = serde_json::from_slice(meta_bytes).map_err(map_json)?;
        if !meta.variants.iter().any(|v| v == enc) {
            meta.variants.push(enc.to_string());
            let meta_json = serde_json::to_vec(&meta).map_err(map_json)?;
            self.db_meta
                .put(&mut wtxn, key.as_bytes(), &meta_json)
                .map_err(map_heed)?;
        }
        self.db_variants
            .put(&mut wtxn, &variant_db_key(key, enc), &val)
            .map_err(map_heed)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<bool, (i32, String)> {
        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        let removed = self.remove_entry_internal(&mut wtxn, key)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(removed)
    }

    fn touch(&self, key: &str, patch: &TouchPatch) -> Result<bool, (i32, String)> {
        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        let Some(meta_bytes) = self.db_meta.get(&wtxn, key.as_bytes()).map_err(map_heed)? else {
            return Ok(false);
        };
        let mut meta: EntryMeta = serde_json::from_slice(meta_bytes).map_err(map_json)?;
        if let Some(v) = patch.created_at {
            meta.created_at = v;
        }
        if let Some(v) = patch.ttl {
            meta.ttl = v;
        }
        if let Some(v) = patch.swr {
            meta.swr = v;
        }
        if let Some(v) = patch.sie {
            meta.sie = v;
        }
        if let Some(v) = patch.seq {
            meta.seq = v;
        }
        if let Some(ref v) = patch.etag {
            meta.etag = Some(v.clone());
        }
        if let Some(ref v) = patch.last_modified {
            meta.last_modified = Some(v.clone());
        }
        if let Some(ref v) = patch.headers {
            meta.headers = v.clone();
        }
        if let Some(v) = patch.last_access {
            meta.last_access = v;
        }
        let meta_json = serde_json::to_vec(&meta).map_err(map_json)?;
        self.db_meta
            .put(&mut wtxn, key.as_bytes(), &meta_json)
            .map_err(map_heed)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(true)
    }

    fn get_vary(&self, base_key: &str) -> Result<Option<VarySpec>, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let Some(raw) = self.db_vary.get(&rtxn, base_key.as_bytes()).map_err(map_heed)? else {
            return Ok(None);
        };
        let spec: VarySpec = serde_json::from_slice(raw).map_err(map_json)?;
        Ok(Some(spec))
    }

    fn set_vary(&self, base_key: &str, spec: &VarySpec) -> Result<(), (i32, String)> {
        let raw = serde_json::to_vec(spec).map_err(map_json)?;
        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        self.db_vary
            .put(&mut wtxn, base_key.as_bytes(), &raw)
            .map_err(map_heed)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(())
    }

    fn next_seq(&self) -> Result<u64, (i32, String)> {
        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        let seq = self.alloc_seq_in_txn(&mut wtxn)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(seq)
    }

    fn purge(&self, cmd: &PurgeCommand) -> Result<u64, (i32, String)> {
        let mut wtxn = self.env.write_txn().map_err(map_heed)?;
        let seq = self.alloc_seq_in_txn(&mut wtxn)?;

        let (db, k) = match cmd.kind.as_str() {
            "tag" => (self.db_tag_epochs, epoch_key(&cmd.vhost, &cmd.scope, &cmd.target)),
            "prefix" => (self.db_prefix_epochs, epoch_key(&cmd.vhost, &cmd.scope, &cmd.target)),
            "url" => (self.db_url_epochs, epoch_key(&cmd.vhost, &cmd.scope, &cmd.target)),
            "all" => (self.db_global_epochs, global_epoch_key(&cmd.vhost, &cmd.scope)),
            other => {
                return Err((NOLSC_ERR_INVALID_ARG, format!("unknown purge kind: {other}")));
            }
        };

        let mut rec = match db.get(&wtxn, &k).map_err(map_heed)? {
            Some(raw) => serde_json::from_slice::<EpochRecord>(raw).unwrap_or_default(),
            None => EpochRecord::default(),
        };

        if cmd.mode == "stale" {
            rec.stale_seq = seq;
        } else {
            rec.hard_seq = seq;
        }
        rec.updated_at = cmd.now_ts;

        let encoded = serde_json::to_vec(&rec).map_err(map_json)?;
        db.put(&mut wtxn, &k, &encoded).map_err(map_heed)?;
        wtxn.commit().map_err(map_heed)?;
        Ok(seq)
    }

    fn check_validity(&self, meta: &EntryMeta, now_ts: u64) -> Result<&'static str, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        self.check_validity_with_txn(&rtxn, meta, now_ts)
    }

    fn sweep(&self, max_batch: usize, now_ts: u64) -> Result<SweepReport, (i32, String)> {
        // Rotating window: each run examines the next max_batch meta keys
        // after a persistent cursor (wrapping at the end), so every entry is
        // visited within ceil(N/max_batch) runs. Always scanning the first
        // max_batch keys starved all later keys forever once N > max_batch.
        let mut invalid_keys = Vec::new();
        let mut live_entries: Vec<(String, u64, u64)> = Vec::new(); // (key, last_access, bytes)
        let mut window_bytes: u64 = 0;
        let mut scanned: u64 = 0;
        let mut total_entries: u64 = 0;

        {
            let rtxn = self.env.read_txn().map_err(map_heed)?;
            total_entries = self.db_meta.len(&rtxn).map_err(map_heed)?;
            let target = if max_batch == 0 {
                total_entries as usize
            } else {
                (max_batch as u64).min(total_entries) as usize
            };
            let cursor = self
                .sweep_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();

            // Collect the window's keys (key-only pass; skipped keys are not
            // JSON-parsed or validity-checked).
            let mut window_keys: Vec<Vec<u8>> = Vec::with_capacity(target);
            if target > 0 {
                for item in self.db_meta.iter(&rtxn).map_err(map_heed)? {
                    let (k, _v) = item.map_err(map_heed)?;
                    if cursor.is_empty() || k.as_ref() > cursor.as_slice() {
                        window_keys.push(k.to_vec());
                        if window_keys.len() >= target {
                            break;
                        }
                    }
                }
                if window_keys.len() < target {
                    for item in self.db_meta.iter(&rtxn).map_err(map_heed)? {
                        let (k, _v) = item.map_err(map_heed)?;
                        if k.as_ref() <= cursor.as_slice() {
                            window_keys.push(k.to_vec());
                            if window_keys.len() >= target {
                                break;
                            }
                        }
                    }
                }
            }
            {
                let mut cur = self.sweep_cursor.lock().unwrap_or_else(|e| e.into_inner());
                match window_keys.last() {
                    Some(last) => *cur = last.clone(),
                    None => cur.clear(),
                }
            }

            for k in &window_keys {
                scanned += 1;
                let key_str = String::from_utf8_lossy(k).into_owned();
                let Some(v) = self.db_meta.get(&rtxn, k).map_err(map_heed)? else {
                    continue;
                };
                let Ok(meta) = serde_json::from_slice::<EntryMeta>(v) else {
                    invalid_keys.push(key_str);
                    continue;
                };
                // Keep entry while still inside SIE window so error fallbacks can still serve it
                let effective_ttl_end = meta.created_at.saturating_add(meta.ttl).saturating_add(meta.swr.max(meta.sie));
                let state = self.check_validity_with_txn(&rtxn, &meta, now_ts)?;
                if state == "invalid" && (meta.sie == 0 || now_ts > effective_ttl_end) {
                    invalid_keys.push(key_str);
                } else {
                    window_bytes = window_bytes.saturating_add(meta.body_size);
                    live_entries.push((key_str, meta.last_access, meta.body_size));
                }
            }
        }

        let mut removed_invalid: u64 = 0;
        let mut removed_lru: u64 = 0;

        // LRU within this window against its proportional share of the disk
        // budget (exact budget on a full scan). Rotations converge globally.
        let mut total_bytes = window_bytes;
        if self.cfg.max_disk_bytes > 0 && total_entries > 0 && scanned > 0 {
            let share = ((self.cfg.max_disk_bytes as u128 * scanned as u128) / total_entries as u128) as u64;
            if total_bytes > share {
                live_entries.sort_by_key(|e| e.1);
                let mut lru_keys = Vec::new();
                for (k, _la, sz) in live_entries.iter() {
                    if total_bytes <= share {
                        break;
                    }
                    lru_keys.push(k.clone());
                    total_bytes = total_bytes.saturating_sub(*sz);
                }
                let mut wtxn = self.env.write_txn().map_err(map_heed)?;
                for kk in lru_keys {
                    if self.remove_entry_internal(&mut wtxn, &kk)? {
                        removed_lru += 1;
                    }
                }
                wtxn.commit().map_err(map_heed)?;
            }
        }

        if !invalid_keys.is_empty() {
            let mut wtxn = self.env.write_txn().map_err(map_heed)?;
            for k in invalid_keys {
                if self.remove_entry_internal(&mut wtxn, &k)? {
                    removed_invalid += 1;
                }
            }
            wtxn.commit().map_err(map_heed)?;
        }

        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let remaining_entries = self.db_meta.len(&rtxn).map_err(map_heed)?;

        Ok(SweepReport {
            scanned,
            removed_invalid,
            removed_lru,
            remaining_entries,
            remaining_bytes: total_bytes,
        })
    }

    fn stats(&self) -> Result<StorageStats, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let entries = self.db_meta.len(&rtxn).map_err(map_heed)?;
        let variant_count = self.db_variants.len(&rtxn).map_err(map_heed)?;
        let tag_epochs = self.db_tag_epochs.len(&rtxn).map_err(map_heed)?;
        let prefix_epochs = self.db_prefix_epochs.len(&rtxn).map_err(map_heed)?;
        let url_epochs = self.db_url_epochs.len(&rtxn).map_err(map_heed)?;
        let global_epochs = self.db_global_epochs.len(&rtxn).map_err(map_heed)?;
        let current_seq = self
            .db_seq
            .get(&rtxn, SEQ_KEY)
            .map_err(map_heed)?
            .map(read_u64_be)
            .unwrap_or(0);

        let mut inline_bytes = 0u64;
        let mut blob_bytes = 0u64;
        for item in self.db_meta.iter(&rtxn).map_err(map_heed)? {
            let (_k, v) = item.map_err(map_heed)?;
            if let Ok(meta) = serde_json::from_slice::<EntryMeta>(v) {
                match meta.body_location {
                    BodyLocation::Inline => inline_bytes += meta.body_size,
                    BodyLocation::Blob => blob_bytes += meta.body_size,
                }
            }
        }

        Ok(StorageStats {
            entries,
            inline_bytes,
            blob_bytes,
            total_bytes: inline_bytes + blob_bytes,
            variant_count,
            tag_epochs,
            prefix_epochs,
            url_epochs,
            global_epochs,
            current_seq,
            map_size_bytes: self.cfg.map_size_bytes,
            max_disk_bytes: self.cfg.max_disk_bytes,
            extra: Default::default(),
        })
    }

    fn health(&self) -> Result<bool, (i32, String)> {
        let rtxn = self.env.read_txn().map_err(map_heed)?;
        let _ = self.db_seq.get(&rtxn, SEQ_KEY).map_err(map_heed)?;
        Ok(true)
    }
}
