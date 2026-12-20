// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub cache_dir: String,
    pub map_size_bytes: usize,
    pub inline_threshold_bytes: usize,
    pub max_disk_bytes: u64,
    pub max_readers: u32,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            cache_dir: "/var/cache/nolsc".to_string(),
            map_size_bytes: 512 * 1024 * 1024, // 512 MiB
            inline_threshold_bytes: 65536,     // 64 KiB
            max_disk_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_readers: 256,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BodyLocation {
    Inline,
    Blob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryMeta {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    pub vhost: String,
    pub scope: String, // "public" or "private:<sid>"
    pub url_key: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub created_at: u64,
    pub last_access: u64,
    pub seq: u64,
    pub ttl: u64,
    #[serde(default)]
    pub swr: u64,
    #[serde(default)]
    pub sie: u64,
    #[serde(default)]
    pub esi: bool,
    #[serde(default = "default_encoding")]
    pub encoding: String, // canonical body encoding stored ("zstd" or "identity")
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    pub body_location: BodyLocation,
    pub body_size: u64,
    pub body_crc32: u32,
    #[serde(default)]
    pub variants: Vec<String>,
}

fn default_encoding() -> String {
    "zstd".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EpochRecord {
    pub hard_seq: u64,
    pub stale_seq: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VarySpec {
    #[serde(default)]
    pub headers: Vec<String>,
    #[serde(default)]
    pub cookies: Vec<String>,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default)]
    pub no_vary: bool,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PurgeCommand {
    pub vhost: String,
    pub scope: String, // "public" or "private:<sid>"
    pub kind: String,  // "tag" | "prefix" | "url" | "all"
    #[serde(default)]
    pub target: String,
    #[serde(default = "default_purge_mode")]
    pub mode: String, // "hard" | "stale"
    #[serde(default)]
    pub now_ts: u64,
}

fn default_purge_mode() -> String {
    "hard".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TouchPatch {
    pub created_at: Option<u64>,
    pub ttl: Option<u64>,
    pub swr: Option<u64>,
    pub sie: Option<u64>,
    pub seq: Option<u64>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub headers: Option<Vec<(String, String)>>,
    pub last_access: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SweepReport {
    pub scanned: u64,
    pub removed_invalid: u64,
    pub removed_lru: u64,
    pub remaining_entries: u64,
    pub remaining_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorageStats {
    pub entries: u64,
    pub inline_bytes: u64,
    pub blob_bytes: u64,
    pub total_bytes: u64,
    pub variant_count: u64,
    pub tag_epochs: u64,
    pub prefix_epochs: u64,
    pub url_epochs: u64,
    pub global_epochs: u64,
    pub current_seq: u64,
    pub map_size_bytes: usize,
    pub max_disk_bytes: u64,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, u64>,
}
