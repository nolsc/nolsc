// SPDX-License-Identifier: GPL-3.0-or-later
use crate::types::{
    EntryMeta, PurgeCommand, StorageStats, SweepReport, TouchPatch, VarySpec,
};

/// Abstract storage backend trait for native/embedded drivers inside `nolsc-storage`.
pub trait StorageBackend: Send + Sync {
    fn get(&self, key: &str, now_ts: u64) -> Result<Option<(EntryMeta, Vec<u8>)>, (i32, String)>;

    fn set(&self, key: &str, meta: &EntryMeta, body: &[u8]) -> Result<(), (i32, String)>;

    fn get_variant(&self, key: &str, enc: &str) -> Result<Option<Vec<u8>>, (i32, String)>;

    fn set_variant(&self, key: &str, enc: &str, body: &[u8]) -> Result<(), (i32, String)>;

    fn delete(&self, key: &str) -> Result<bool, (i32, String)>;

    fn touch(&self, key: &str, patch: &TouchPatch) -> Result<bool, (i32, String)>;

    fn get_vary(&self, base_key: &str) -> Result<Option<VarySpec>, (i32, String)>;

    fn set_vary(&self, base_key: &str, spec: &VarySpec) -> Result<(), (i32, String)>;

    fn next_seq(&self) -> Result<u64, (i32, String)>;

    fn purge(&self, cmd: &PurgeCommand) -> Result<u64, (i32, String)>;

    /// Returns "fresh", "stale", or "invalid".
    fn check_validity(&self, meta: &EntryMeta, now_ts: u64) -> Result<&'static str, (i32, String)>;

    fn sweep(&self, max_batch: usize, now_ts: u64) -> Result<SweepReport, (i32, String)>;

    fn stats(&self) -> Result<StorageStats, (i32, String)>;

    fn health(&self) -> Result<bool, (i32, String)>;
}
