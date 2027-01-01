//! Persistent local rule-set disk cache, validator, and periodic remote refresher.
//!
//! Stores verified rule-set payloads atomically under `<state_dir>/rulesets/` as
//! `<tag>.blob` + `<tag>.meta.json` and keeps an in-memory compiled `Arc<CompiledRuleSet>` cache
//! keyed by `(tag, sha256, format)` so hot policy reloads avoid redundant disk I/O or parsing.
//! Remote refreshes enforce streaming size limits, optional SHA-256 verification, and full parse
//! validation BEFORE atomically replacing disk cache entries, preserving stale cache on errors.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;
use uuid::Uuid;
use vela_proto::api::manage::RuleSetBlobRef;
use vela_routing::{
    CompiledRuleSet, DEFAULT_MAX_RULESET_BYTES, ProxyPolicyBundle, RuleCondition, RuleMatch,
    RuleSetData, RuleSetFormat, RuleSetSpec, hex_encode, verify_sha256,
};

#[cfg(feature = "dns-tls")]
use once_cell::sync::Lazy;
#[cfg(feature = "dns-tls")]
use rustls::pki_types::ServerName;
#[cfg(feature = "dns-tls")]
use tokio_rustls::TlsConnector;

const RULESET_FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_HTTP_REDIRECTS: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CachedRuleSetMeta {
    pub tag: String,
    #[serde(default)]
    pub url: String,
    pub format: String,
    pub sha256: String,
    pub updated_unix_ms: u64,
    pub byte_len: u64,
    #[serde(default)]
    pub domain_count: usize,
    #[serde(default)]
    pub ip_cidr_count: usize,
    #[serde(default)]
    pub other_rule_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalRuleSetCacheStatus {
    pub tag: String,
    pub url: String,
    pub format: RuleSetFormat,
    pub sha256: String,
    pub byte_len: u64,
    pub domain_count: usize,
    pub ip_cidr_count: usize,
    pub other_rule_count: usize,
    pub updated_unix_ms: u64,
}

pub(crate) fn count_ruleset_entries(data: &RuleSetData) -> (usize, usize, usize) {
    let domain_count = data.domains.len()
        + data.domain_suffixes.len()
        + data.domain_keywords.len()
        + data.domain_regexes.len();
    let ip_cidr_count = data.ip_cidrs.len() + data.src_ip_cidrs.len();
    let other_rule_count = data.ports.len()
        + data.port_ranges.len()
        + data.src_ports.len()
        + data.src_port_ranges.len()
        + data.process_names.len()
        + data.process_paths.len()
        + data.networks.len();
    (domain_count, ip_cidr_count, other_rule_count)
}

struct MemoryCachedRuleSet {
    url: String,
    sha256: String,
    format: RuleSetFormat,
    byte_len: u64,
    domain_count: usize,
    ip_cidr_count: usize,
    other_rule_count: usize,
    updated_unix_ms: u64,
    compiled: Arc<CompiledRuleSet>,
}

pub(crate) struct RuleSetStore {
    cache_dir: PathBuf,
    memory_cache: Mutex<HashMap<String, MemoryCachedRuleSet>>,
    allow_loopback_for_test: std::sync::atomic::AtomicBool,
}

impl RuleSetStore {
    pub(crate) fn new(state_dir: PathBuf) -> Self {
        Self {
            cache_dir: state_dir.join("rulesets"),
            memory_cache: Mutex::new(HashMap::new()),
            allow_loopback_for_test: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_allow_loopback_for_test(&self, allow: bool) {
        self.allow_loopback_for_test
            .store(allow, std::sync::atomic::Ordering::Release);
    }

    pub(crate) async fn fetch_bytes_limited(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let allow_loopback = self
            .allow_loopback_for_test
            .load(std::sync::atomic::Ordering::Acquire);
        fetch_http_bytes_limited_with_proxy_inner(url, max_bytes, timeout, None, allow_loopback)
            .await
    }

    #[cfg(test)]
    fn new_allowing_loopback_for_test(state_dir: PathBuf) -> Self {
        let store = Self::new(state_dir);
        store.set_allow_loopback_for_test(true);
        store
    }

    #[allow(dead_code)]
    pub(crate) fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    fn legacy_blob_path(&self, tag: &str) -> PathBuf {
        self.cache_dir
            .join(format!("{}.blob", sanitize_tag_stem(tag)))
    }

    fn content_blob_path(&self, tag: &str, sha256: &str) -> PathBuf {
        let prefix: String = sha256
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(16)
            .collect();
        if prefix.is_empty() {
            return self.legacy_blob_path(tag);
        }
        self.cache_dir
            .join(format!("{}-{}.blob", sanitize_tag_stem(tag), prefix))
    }

    fn resolve_blob_path(&self, tag: &str, meta: &CachedRuleSetMeta) -> PathBuf {
        let content_path = self.content_blob_path(tag, &meta.sha256);
        if content_path.is_file() {
            return content_path;
        }
        self.legacy_blob_path(tag)
    }

    fn read_blob_for_meta(&self, tag: &str, meta: &CachedRuleSetMeta) -> std::io::Result<Vec<u8>> {
        let content_path = self.content_blob_path(tag, &meta.sha256);
        if let Ok(bytes) = std::fs::read(&content_path) {
            return Ok(bytes);
        }
        std::fs::read(self.legacy_blob_path(tag))
    }

    fn meta_path(&self, tag: &str) -> PathBuf {
        self.cache_dir
            .join(format!("{}.meta.json", sanitize_tag_stem(tag)))
    }

    fn read_meta(&self, tag: &str) -> Option<CachedRuleSetMeta> {
        let raw = std::fs::read(self.meta_path(tag)).ok()?;
        let meta: CachedRuleSetMeta = serde_json::from_slice(&raw).ok()?;
        if meta.tag != tag {
            return None;
        }
        Some(meta)
    }

    /// Validate, atomically persist to disk, and compile incoming controller-pushed rule-set blobs.
    /// Blobs with empty `payload` are skipped. Returns any per-blob validation/IO error messages.
    pub(crate) fn ingest_blobs(&self, blobs: &[RuleSetBlobRef]) -> Vec<String> {
        let mut errors = Vec::new();
        for blob in blobs {
            let tag = blob.tag.trim();
            if tag.is_empty() || blob.payload.is_empty() {
                continue;
            }
            if blob.payload.len() > DEFAULT_MAX_RULESET_BYTES {
                errors.push(format!(
                    "ruleset '{tag}' payload size {} exceeds limit {}",
                    blob.payload.len(),
                    DEFAULT_MAX_RULESET_BYTES
                ));
                continue;
            }
            if !blob.sha256.trim().is_empty() && !verify_sha256(&blob.payload, &blob.sha256) {
                errors.push(format!("ruleset '{tag}' sha256 mismatch"));
                continue;
            }
            let fmt = RuleSetFormat::parse(&blob.format);
            let parsed = match RuleSetData::parse_by_format_limited(
                fmt,
                &blob.payload,
                DEFAULT_MAX_RULESET_BYTES,
            ) {
                Ok(data) => data,
                Err(err) => {
                    errors.push(format!("ruleset '{tag}' parse failed: {err:#}"));
                    continue;
                }
            };
            let sha256 = hex_encode(&Sha256::digest(&blob.payload));
            let (domain_count, ip_cidr_count, other_rule_count) = count_ruleset_entries(&parsed);
            let updated_unix_ms = unix_now_ms();
            let byte_len = blob.payload.len() as u64;
            let meta = CachedRuleSetMeta {
                tag: tag.to_owned(),
                url: String::new(),
                format: fmt.as_str().to_owned(),
                sha256: sha256.clone(),
                updated_unix_ms,
                byte_len,
                domain_count,
                ip_cidr_count,
                other_rule_count,
            };
            if let Err(err) = self.persist_blob_and_meta(tag, &blob.payload, &meta) {
                errors.push(format!("ruleset '{tag}' disk cache write failed: {err:#}"));
                continue;
            }
            let compiled = Arc::new(CompiledRuleSet::from_data(&parsed));
            self.memory_cache.lock().insert(
                tag.to_owned(),
                MemoryCachedRuleSet {
                    url: String::new(),
                    sha256,
                    format: fmt,
                    byte_len,
                    domain_count,
                    ip_cidr_count,
                    other_rule_count,
                    updated_unix_ms,
                    compiled,
                },
            );
        }
        errors
    }

    /// Resolve all enabled `RuleSetSpec` entries from the local memory/disk cache.
    /// Returns `(compiled_map, missing_tags)` where `missing_tags` lists tags absent, corrupt,
    /// oversized, or mismatched against `spec.sha256`.
    pub(crate) fn resolve_for_specs(
        &self,
        specs: &[RuleSetSpec],
    ) -> (HashMap<String, Arc<CompiledRuleSet>>, Vec<String>) {
        let mut compiled_map: HashMap<String, Arc<CompiledRuleSet>> = HashMap::new();
        let mut missing_tags: Vec<String> = Vec::new();
        let mut missing_seen: HashSet<String> = HashSet::new();

        let mut mark_missing = |tag: &str| {
            if missing_seen.insert(tag.to_owned()) {
                missing_tags.push(tag.to_owned());
            }
        };

        for spec in specs {
            if !spec.enabled {
                continue;
            }
            let tag = spec.tag.trim();
            if tag.is_empty() {
                continue;
            }
            let max_bytes = effective_max_bytes(spec);
            let Some(meta) = self.read_meta(tag) else {
                mark_missing(tag);
                continue;
            };
            if let Some(expected) = spec
                .sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !meta.sha256.eq_ignore_ascii_case(expected) {
                    mark_missing(tag);
                    continue;
                }
            }
            if meta.byte_len as usize > max_bytes {
                mark_missing(tag);
                continue;
            }

            let meta_fmt = RuleSetFormat::parse(&meta.format);
            let has_remote_url = spec.url.as_deref().is_some_and(|u| !u.trim().is_empty());
            if has_remote_url && meta_fmt != spec.format {
                mark_missing(tag);
                continue;
            }
            let preferred_fmt = if has_remote_url {
                spec.format
            } else {
                meta_fmt
            };

            if let Some(cached) = self.memory_cache.lock().get(tag) {
                if cached.sha256.eq_ignore_ascii_case(&meta.sha256)
                    && cached.format == preferred_fmt
                {
                    compiled_map.insert(tag.to_owned(), Arc::clone(&cached.compiled));
                    continue;
                }
            }

            let Ok(raw) = self.read_blob_for_meta(tag, &meta) else {
                mark_missing(tag);
                continue;
            };
            if raw.len() > max_bytes || !verify_sha256(&raw, &meta.sha256) {
                mark_missing(tag);
                continue;
            }

            match RuleSetData::parse_by_format_limited(preferred_fmt, &raw, max_bytes) {
                Ok(parsed) => {
                    let (mut domain_count, mut ip_cidr_count, mut other_rule_count) =
                        (meta.domain_count, meta.ip_cidr_count, meta.other_rule_count);
                    if domain_count == 0 && ip_cidr_count == 0 && other_rule_count == 0 {
                        let counts = count_ruleset_entries(&parsed);
                        domain_count = counts.0;
                        ip_cidr_count = counts.1;
                        other_rule_count = counts.2;
                    }
                    let compiled = Arc::new(CompiledRuleSet::from_data(&parsed));
                    self.memory_cache.lock().insert(
                        tag.to_owned(),
                        MemoryCachedRuleSet {
                            url: meta.url.clone(),
                            sha256: meta.sha256.clone(),
                            format: preferred_fmt,
                            byte_len: meta.byte_len,
                            domain_count,
                            ip_cidr_count,
                            other_rule_count,
                            updated_unix_ms: meta.updated_unix_ms,
                            compiled: Arc::clone(&compiled),
                        },
                    );
                    compiled_map.insert(tag.to_owned(), compiled);
                }
                Err(_) => {
                    mark_missing(tag);
                }
            }
        }

        (compiled_map, missing_tags)
    }

    /// List status telemetry for all locally cached rule-sets (merging disk and memory caches).
    #[allow(dead_code)]
    pub(crate) fn list_status(&self) -> Vec<LocalRuleSetCacheStatus> {
        let mut by_tag: HashMap<String, LocalRuleSetCacheStatus> = HashMap::new();

        if let Ok(entries) = std::fs::read_dir(&self.cache_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_meta = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".meta.json") && !n.starts_with('.'));
                if !is_meta {
                    continue;
                }
                let Ok(raw) = std::fs::read(&path) else {
                    continue;
                };
                let Ok(mut meta) = serde_json::from_slice::<CachedRuleSetMeta>(&raw) else {
                    continue;
                };
                let tag = meta.tag.trim().to_owned();
                if tag.is_empty() || !self.resolve_blob_path(&tag, &meta).is_file() {
                    continue;
                }
                let fmt = RuleSetFormat::parse(&meta.format);
                if meta.domain_count == 0
                    && meta.ip_cidr_count == 0
                    && meta.other_rule_count == 0
                    && meta.byte_len > 0
                {
                    if let Ok(blob) = self.read_blob_for_meta(&tag, &meta) {
                        if let Ok(parsed) = RuleSetData::parse_by_format_limited(
                            fmt,
                            &blob,
                            DEFAULT_MAX_RULESET_BYTES,
                        ) {
                            let (d, i, o) = count_ruleset_entries(&parsed);
                            meta.domain_count = d;
                            meta.ip_cidr_count = i;
                            meta.other_rule_count = o;
                        }
                    }
                }
                by_tag.insert(
                    tag.clone(),
                    LocalRuleSetCacheStatus {
                        tag,
                        url: meta.url,
                        format: fmt,
                        sha256: meta.sha256,
                        byte_len: meta.byte_len,
                        domain_count: meta.domain_count,
                        ip_cidr_count: meta.ip_cidr_count,
                        other_rule_count: meta.other_rule_count,
                        updated_unix_ms: meta.updated_unix_ms,
                    },
                );
            }
        }

        for (tag, mem) in self.memory_cache.lock().iter() {
            let replace = match by_tag.get(tag) {
                None => true,
                Some(disk) => {
                    mem.updated_unix_ms >= disk.updated_unix_ms
                        || (disk.domain_count == 0
                            && disk.ip_cidr_count == 0
                            && disk.other_rule_count == 0)
                }
            };
            if replace {
                by_tag.insert(
                    tag.clone(),
                    LocalRuleSetCacheStatus {
                        tag: tag.clone(),
                        url: mem.url.clone(),
                        format: mem.format,
                        sha256: mem.sha256.clone(),
                        byte_len: mem.byte_len,
                        domain_count: mem.domain_count,
                        ip_cidr_count: mem.ip_cidr_count,
                        other_rule_count: mem.other_rule_count,
                        updated_unix_ms: mem.updated_unix_ms,
                    },
                );
            }
        }

        let mut items: Vec<LocalRuleSetCacheStatus> = by_tag.into_values().collect();
        items.sort_by(|a, b| a.tag.cmp(&b.tag).then_with(|| a.url.cmp(&b.url)));
        items
    }

    /// Load and parse raw `RuleSetData` for dry-run rule simulation, returning
    /// `(loaded_ruleset_data_by_tag, used_cached_tags, missing_tags)`.
    #[allow(dead_code)]
    pub(crate) fn load_ruleset_data_for_policy(
        &self,
        specs: &[RuleSetSpec],
    ) -> (HashMap<String, RuleSetData>, Vec<String>, Vec<String>) {
        let mut loaded: HashMap<String, RuleSetData> = HashMap::new();
        let mut used_tags: Vec<String> = Vec::new();
        let mut missing_tags: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();

        for spec in specs {
            if !spec.enabled {
                continue;
            }
            let tag = spec.tag.trim();
            if tag.is_empty() || !seen.insert(tag.to_owned()) {
                continue;
            }
            let max_bytes = effective_max_bytes(spec);
            let Some(meta) = self.read_meta(tag) else {
                missing_tags.push(tag.to_owned());
                continue;
            };
            if let Some(expected) = spec
                .sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !meta.sha256.eq_ignore_ascii_case(expected) {
                    missing_tags.push(tag.to_owned());
                    continue;
                }
            }
            if meta.byte_len as usize > max_bytes {
                missing_tags.push(tag.to_owned());
                continue;
            }
            let meta_fmt = RuleSetFormat::parse(&meta.format);
            let has_remote_url = spec.url.as_deref().is_some_and(|u| !u.trim().is_empty());
            if has_remote_url && meta_fmt != spec.format {
                missing_tags.push(tag.to_owned());
                continue;
            }
            let preferred_fmt = if has_remote_url {
                spec.format
            } else {
                meta_fmt
            };
            let Ok(raw) = self.read_blob_for_meta(tag, &meta) else {
                missing_tags.push(tag.to_owned());
                continue;
            };
            if raw.len() > max_bytes || !verify_sha256(&raw, &meta.sha256) {
                missing_tags.push(tag.to_owned());
                continue;
            }
            match RuleSetData::parse_by_format_limited(preferred_fmt, &raw, max_bytes) {
                Ok(parsed) => {
                    loaded.insert(tag.to_owned(), parsed);
                    used_tags.push(tag.to_owned());
                }
                Err(_) => {
                    missing_tags.push(tag.to_owned());
                }
            }
        }

        (loaded, used_tags, missing_tags)
    }

    /// Download, validate, persist, and compile a single remote `RuleSetSpec`.
    /// Preserves any existing stale cache entry on network, hash, size, or parse error.
    #[allow(dead_code)]
    pub(crate) async fn refresh_single_spec(
        &self,
        spec: &RuleSetSpec,
    ) -> std::result::Result<LocalRuleSetCacheStatus, String> {
        let (status, _changed) = self.refresh_single_spec_inner(spec, None).await?;
        Ok(status)
    }

    async fn refresh_single_spec_inner(
        &self,
        spec: &RuleSetSpec,
        http_proxy: Option<std::net::SocketAddr>,
    ) -> std::result::Result<(LocalRuleSetCacheStatus, bool), String> {
        let tag = spec.tag.trim();
        if tag.is_empty() {
            return Err("rule-set tag must not be empty".to_owned());
        }
        let Some(url) = spec.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) else {
            return Err(format!("ruleset '{tag}' has no remote url"));
        };

        let existing_meta = self.read_meta(tag);
        let blob_exists = existing_meta
            .as_ref()
            .is_some_and(|m| self.resolve_blob_path(tag, m).is_file());
        let max_bytes = effective_max_bytes(spec);

        let payload = fetch_http_bytes_limited_with_proxy_inner(
            url,
            max_bytes,
            RULESET_FETCH_TIMEOUT,
            http_proxy,
            self.allow_loopback_for_test
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .await
        .map_err(|err| format!("ruleset '{tag}' fetch failed: {err:#}"))?;

        if let Some(expected) = spec
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !verify_sha256(&payload, expected) {
                return Err(format!("ruleset '{tag}' sha256 mismatch after download"));
            }
        }

        let parsed = RuleSetData::parse_by_format_limited(spec.format, &payload, max_bytes)
            .map_err(|err| format!("ruleset '{tag}' parse failed: {err:#}"))?;
        let (domain_count, ip_cidr_count, other_rule_count) = count_ruleset_entries(&parsed);

        let sha256 = hex_encode(&Sha256::digest(&payload));
        let changed = existing_meta.as_ref().is_none_or(|m| {
            !blob_exists
                || !m.sha256.eq_ignore_ascii_case(&sha256)
                || RuleSetFormat::parse(&m.format) != spec.format
        });
        let updated_unix_ms = unix_now_ms();
        let byte_len = payload.len() as u64;

        let meta = CachedRuleSetMeta {
            tag: tag.to_owned(),
            url: url.to_owned(),
            format: spec.format.as_str().to_owned(),
            sha256: sha256.clone(),
            updated_unix_ms,
            byte_len,
            domain_count,
            ip_cidr_count,
            other_rule_count,
        };

        let persist_res = if changed {
            self.persist_blob_and_meta(tag, &payload, &meta)
        } else {
            self.persist_meta_only(tag, &meta)
        };
        if let Err(err) = persist_res {
            return Err(format!("ruleset '{tag}' cache persist failed: {err:#}"));
        }

        let compiled = Arc::new(CompiledRuleSet::from_data(&parsed));
        self.memory_cache.lock().insert(
            tag.to_owned(),
            MemoryCachedRuleSet {
                url: url.to_owned(),
                sha256: sha256.clone(),
                format: spec.format,
                byte_len,
                domain_count,
                ip_cidr_count,
                other_rule_count,
                updated_unix_ms,
                compiled,
            },
        );

        Ok((
            LocalRuleSetCacheStatus {
                tag: tag.to_owned(),
                url: url.to_owned(),
                format: spec.format,
                sha256,
                byte_len,
                domain_count,
                ip_cidr_count,
                other_rule_count,
                updated_unix_ms,
            },
            changed,
        ))
    }

    /// Download due remote rule-sets (`spec.url.is_some()`), validating size cap, optional SHA-256,
    /// and parser integrity BEFORE atomically replacing disk cache entries.
    /// Returns `(updated_count, errors)`. Existing stale cache is preserved on any error.
    #[allow(dead_code)]
    pub(crate) async fn refresh_due_rulesets(
        &self,
        specs: &[RuleSetSpec],
        force: bool,
    ) -> (usize, Vec<String>) {
        self.refresh_due_rulesets_with_proxy(specs, force, None)
            .await
    }

    pub(crate) async fn refresh_due_rulesets_with_proxy(
        &self,
        specs: &[RuleSetSpec],
        force: bool,
        http_proxy: Option<std::net::SocketAddr>,
    ) -> (usize, Vec<String>) {
        let mut updated = 0usize;
        let mut errors = Vec::new();
        let now_ms = unix_now_ms();

        for spec in specs {
            if !spec.enabled {
                continue;
            }
            let tag = spec.tag.trim();
            if tag.is_empty() {
                continue;
            }
            let Some(_url) = spec.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) else {
                continue;
            };

            let existing_meta = self.read_meta(tag);
            let blob_exists = existing_meta
                .as_ref()
                .is_some_and(|m| self.resolve_blob_path(tag, m).is_file());
            let is_due = if force {
                true
            } else {
                match &existing_meta {
                    Some(meta) if blob_exists => {
                        let sha_mismatch = spec
                            .sha256
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_some_and(|exp| !meta.sha256.eq_ignore_ascii_case(exp));
                        let format_mismatch = RuleSetFormat::parse(&meta.format) != spec.format;
                        let interval_ms = spec.update_interval_secs.saturating_mul(1000);
                        let expired = now_ms.saturating_sub(meta.updated_unix_ms) >= interval_ms;
                        sha_mismatch || format_mismatch || expired
                    }
                    _ => true,
                }
            };
            if !is_due {
                continue;
            }

            match self.refresh_single_spec_inner(spec, http_proxy).await {
                Ok((_, changed)) => {
                    if changed {
                        updated += 1;
                    }
                }
                Err(err) => {
                    errors.push(err);
                }
            }
        }

        (updated, errors)
    }

    fn persist_blob_and_meta(
        &self,
        tag: &str,
        payload: &[u8],
        meta: &CachedRuleSetMeta,
    ) -> Result<()> {
        let prev_blob = self
            .read_meta(tag)
            .map(|old| self.content_blob_path(tag, &old.sha256));
        let new_blob = self.content_blob_path(tag, &meta.sha256);
        write_bytes_atomically(&new_blob, payload)?;
        self.persist_meta_only(tag, meta)?;
        if let Some(old_path) = prev_blob
            && old_path != new_blob
        {
            let _ = std::fs::remove_file(old_path);
        }
        let legacy = self.legacy_blob_path(tag);
        if legacy != new_blob {
            let _ = std::fs::remove_file(legacy);
        }
        Ok(())
    }

    fn persist_meta_only(&self, tag: &str, meta: &CachedRuleSetMeta) -> Result<()> {
        let meta_bytes = serde_json::to_vec_pretty(meta)?;
        write_bytes_atomically(&self.meta_path(tag), &meta_bytes)
    }
}

/// Collect all effective enabled `RuleSetSpec` entries needed by a `ProxyPolicyBundle`, including
/// both declared `bundle.rule_sets` and any additional rule-set tags referenced by rules/DNS rules.
pub(crate) fn effective_ruleset_specs(bundle: &ProxyPolicyBundle) -> Vec<RuleSetSpec> {
    collect_effective_ruleset_specs(bundle, true)
}

/// Collect effective enabled `RuleSetSpec` entries referenced by routing rules (excluding DNS-only
/// rule-set tags), matching `PolicyRouter` dry-run evaluation in `test_local_rule`.
#[allow(dead_code)]
pub(crate) fn effective_routing_ruleset_specs(bundle: &ProxyPolicyBundle) -> Vec<RuleSetSpec> {
    collect_effective_ruleset_specs(bundle, false)
}

fn collect_effective_ruleset_specs(
    bundle: &ProxyPolicyBundle,
    include_dns_rules: bool,
) -> Vec<RuleSetSpec> {
    let mut specs = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut disabled: HashSet<String> = HashSet::new();

    for rs in &bundle.rule_sets {
        let tag = rs.tag.trim();
        if tag.is_empty() {
            continue;
        }
        if !rs.enabled {
            disabled.insert(tag.to_owned());
            continue;
        }
        if seen.insert(tag.to_owned()) {
            specs.push(rs.clone());
        }
    }

    let mut referenced_tags: Vec<String> = Vec::new();
    for rule in bundle
        .override_rules
        .iter()
        .chain(bundle.rules.iter())
        .chain(bundle.sub_rules.values().flat_map(|v| v.iter()))
    {
        if !rule.enabled {
            continue;
        }
        if let Some(RuleCondition::RuleSet { tags }) = &rule.condition {
            referenced_tags.extend(tags.iter().cloned());
        }
        collect_match_ruleset_tags(&rule.matcher, &mut referenced_tags);
    }
    if include_dns_rules {
        for dns_rule in &bundle.dns.rules {
            referenced_tags.extend(dns_rule.rule_sets.iter().cloned());
            referenced_tags.extend(dns_rule.expect_response_rule_sets.iter().cloned());
        }
    }

    for raw_tag in referenced_tags {
        let tag = raw_tag.trim();
        if tag.is_empty() || disabled.contains(tag) || !seen.insert(tag.to_owned()) {
            continue;
        }
        specs.push(RuleSetSpec {
            tag: tag.to_owned(),
            format: RuleSetFormat::SrsBinary,
            enabled: true,
            ..Default::default()
        });
    }

    specs
}

fn collect_match_ruleset_tags(m: &RuleMatch, out: &mut Vec<String>) {
    out.extend(m.rule_set.iter().cloned());
    for sub in &m.any {
        collect_match_ruleset_tags(sub, out);
    }
    for sub in &m.all {
        collect_match_ruleset_tags(sub, out);
    }
}

fn effective_max_bytes(spec: &RuleSetSpec) -> usize {
    spec.max_bytes
        .and_then(|v| usize::try_from(v).ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(DEFAULT_MAX_RULESET_BYTES))
        .unwrap_or(DEFAULT_MAX_RULESET_BYTES)
}

fn sanitize_tag_stem(tag: &str) -> String {
    let trimmed = tag.trim();
    let is_clean = !trimmed.is_empty()
        && trimmed.len() <= 96
        && trimmed != "."
        && trimmed != ".."
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if is_clean {
        return trimmed.to_owned();
    }
    let mut safe: String = trimmed
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        safe.push_str("ruleset");
    }
    let digest = Sha256::digest(trimmed.as_bytes());
    let suffix = hex_encode(&digest[..4]);
    format!("{safe}-{suffix}")
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn write_bytes_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cache path {} has no parent directory", path.display()))?;
    std::fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ruleset");
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    let res = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

// ============================================================================
// Zero-Extra-Dependency Dual-Stack Streaming HTTP/HTTPS Fetcher
// ============================================================================

trait AsyncHttpStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncHttpStream for T {}
type BoxedHttpStream = Box<dyn AsyncHttpStream>;

#[cfg(feature = "dns-tls")]
static HTTP_TLS_CONNECTOR: Lazy<Result<Arc<TlsConnector>, String>> = Lazy::new(|| {
    let root_store = Arc::new(rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config build failed: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(TlsConnector::from(Arc::new(cfg))))
});

pub(crate) async fn fetch_http_bytes_limited(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    fetch_http_bytes_limited_with_proxy(initial_url, max_bytes, timeout, None).await
}

pub(crate) async fn fetch_http_bytes_limited_with_proxy(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    http_proxy: Option<std::net::SocketAddr>,
) -> Result<Vec<u8>> {
    fetch_http_bytes_limited_with_proxy_inner(initial_url, max_bytes, timeout, http_proxy, false)
        .await
}

async fn fetch_http_bytes_limited_with_proxy_inner(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    http_proxy: Option<std::net::SocketAddr>,
    allow_loopback: bool,
) -> Result<Vec<u8>> {
    let max_bytes = max_bytes.min(DEFAULT_MAX_RULESET_BYTES);
    if let Some(proxy_addr) = http_proxy {
        // Try direct first with a shorter timeout so unblocked URLs stay fast, then fall back
        // through the local HTTP CONNECT proxy (essential on Android/CN for GitHub rule-sets).
        let direct_timeout = timeout.min(Duration::from_secs(8));
        match fetch_http_bytes_limited_once(
            initial_url,
            max_bytes,
            direct_timeout,
            None,
            allow_loopback,
        )
        .await
        {
            Ok(bytes) => return Ok(bytes),
            Err(direct_err) => {
                return fetch_http_bytes_limited_once(
                    initial_url,
                    max_bytes,
                    timeout,
                    Some(proxy_addr),
                    allow_loopback,
                )
                .await
                .with_context(|| {
                    format!("both direct ({direct_err:#}) and proxy ({proxy_addr}) fetch failed")
                });
            }
        }
    }
    fetch_http_bytes_limited_once(initial_url, max_bytes, timeout, None, allow_loopback).await
}

fn validate_remote_fetch_ip(ip: std::net::IpAddr, allow_loopback: bool) -> Result<()> {
    let canonical = ip.to_canonical();
    let blocked = match canonical {
        std::net::IpAddr::V4(v4) => {
            (v4.is_loopback() && !allow_loopback)
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            (v6.is_loopback() && !allow_loopback)
                || is_link_local
                || v6.is_unspecified()
                || v6.is_multicast()
        }
    };
    if blocked {
        bail!("remote fetch target IP '{ip}' is blocked by SSRF guard");
    }
    Ok(())
}

fn validate_remote_fetch_host(host: &str, allow_loopback: bool) -> Result<()> {
    let lower = host.to_ascii_lowercase();
    if !allow_loopback
        && (lower == "localhost"
            || lower.ends_with(".localhost")
            || lower == "metadata.google.internal")
    {
        bail!("remote fetch target host '{host}' is blocked by SSRF guard");
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        validate_remote_fetch_ip(ip, allow_loopback)?;
    }
    Ok(())
}

async fn connect_via_http_connect_proxy(
    proxy_addr: std::net::SocketAddr,
    target_host: &str,
    target_port: u16,
) -> Result<tokio::net::TcpStream> {
    let mut tcp = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .with_context(|| format!("connect to local HTTP proxy {proxy_addr} failed"))?;
    let _ = tcp.set_nodelay(true);
    let authority = if target_host.contains(':') && !target_host.starts_with('[') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await?;
    tcp.flush().await?;
    let mut resp = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    let hdr_end = loop {
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if resp.len() > 8192 {
            bail!("local proxy CONNECT response too large");
        }
        let n = tcp.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF awaiting local proxy CONNECT response");
        }
        resp.extend_from_slice(&tmp[..n]);
    };
    let status_line = std::str::from_utf8(&resp[..hdr_end])
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&code) {
        bail!("local proxy CONNECT returned '{status_line}'");
    }
    Ok(tcp)
}

async fn fetch_http_bytes_limited_once(
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    http_proxy: Option<std::net::SocketAddr>,
    allow_loopback: bool,
) -> Result<Vec<u8>> {
    let max_bytes = max_bytes.min(DEFAULT_MAX_RULESET_BYTES);
    let mut current_url = initial_url.to_owned();
    for _ in 0..=MAX_HTTP_REDIRECTS {
        let parsed = Url::parse(&current_url)
            .with_context(|| format!("invalid ruleset URL '{current_url}'"))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            bail!("unsupported ruleset URL scheme '{scheme}'");
        }
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .context("ruleset URL missing host")?;
        let default_port = if scheme == "https" { 443u16 } else { 80u16 };
        let port = parsed.port().unwrap_or(default_port);

        let unbracketed_host = host.trim_start_matches('[').trim_end_matches(']');
        validate_remote_fetch_host(unbracketed_host, allow_loopback)?;
        let host_hdr = if port == default_port {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let mut req_target = if parsed.path().is_empty() {
            "/".to_owned()
        } else {
            parsed.path().to_owned()
        };
        if let Some(q) = parsed.query() {
            req_target.push('?');
            req_target.push_str(q);
        }

        let outcome = tokio::time::timeout(timeout, async {
            let tcp = if let Some(proxy_addr) = http_proxy {
                connect_via_http_connect_proxy(proxy_addr, unbracketed_host, port).await?
            } else {
                let addrs: Vec<std::net::SocketAddr> =
                    tokio::net::lookup_host((unbracketed_host, port))
                        .await
                        .with_context(|| {
                            format!("DNS lookup failed for {unbracketed_host}:{port}")
                        })?
                        .collect();
                let mut valid_addrs = Vec::with_capacity(addrs.len());
                for addr in addrs {
                    validate_remote_fetch_ip(addr.ip(), allow_loopback)?;
                    valid_addrs.push(addr);
                }
                let mut connected = None;
                let mut last_err = None;
                for addr in valid_addrs {
                    match super::tc_nat::connect_tcp_with_linux_bypass(addr).await {
                        Ok(stream) => {
                            connected = Some(stream);
                            break;
                        }
                        Err(err) => last_err = Some(err),
                    }
                }
                connected
                    .ok_or_else(|| {
                        last_err.map(anyhow::Error::from).unwrap_or_else(|| {
                            anyhow::anyhow!("no resolved address for {unbracketed_host}:{port}")
                        })
                    })
                    .with_context(|| format!("TCP connect failed for {unbracketed_host}:{port}"))?
            };
            let _ = tcp.set_nodelay(true);
            let mut stream: BoxedHttpStream = if scheme == "https" {
                #[cfg(feature = "dns-tls")]
                {
                    let connector = HTTP_TLS_CONNECTOR
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                        .clone();
                    let sni = ServerName::try_from(unbracketed_host.to_owned()).map_err(|_| {
                        anyhow::anyhow!("invalid TLS SNI / IP host '{unbracketed_host}'")
                    })?;
                    let tls = connector
                        .connect(sni, tcp)
                        .await
                        .context("HTTPS TLS handshake failed")?;
                    Box::new(tls)
                }
                #[cfg(not(feature = "dns-tls"))]
                {
                    bail!("HTTPS ruleset download requires building vela with `dns-tls` feature");
                }
            } else {
                Box::new(tcp)
            };

            let req = format!(
                "GET {req_target} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 User-Agent: Vela/3.0\r\n\
                 Accept: */*\r\n\
                 Accept-Encoding: identity\r\n\
                 Connection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            // Read HTTP headers up to `\r\n\r\n`.
            let mut raw = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let hdr_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if raw.len() > MAX_HTTP_HEADER_BYTES {
                    bail!("HTTP response headers exceed {MAX_HTTP_HEADER_BYTES} bytes");
                }
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("EOF while reading HTTP response headers");
                }
                raw.extend_from_slice(&tmp[..n]);
            };

            let hdr_text = std::str::from_utf8(&raw[..hdr_end])
                .context("HTTP response headers are not valid UTF-8")?;
            let mut lines = hdr_text.split("\r\n");
            let status_line = lines.next().context("missing HTTP status line")?;
            let status_code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .context("invalid HTTP status code")?;

            let mut location: Option<String> = None;
            let mut content_length: Option<usize> = None;
            let mut is_chunked = false;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if key == "location" {
                        location = Some(val.to_owned());
                    } else if key == "content-length" {
                        content_length = val.parse::<usize>().ok();
                    } else if key == "transfer-encoding"
                        && val.to_ascii_lowercase().contains("chunked")
                    {
                        is_chunked = true;
                    }
                }
            }

            if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                let loc = location.context("HTTP redirect missing Location header")?;
                return Ok::<FetchStep, anyhow::Error>(FetchStep::Redirect(loc));
            }
            if status_code != 200 {
                bail!("unexpected HTTP status {status_code}");
            }

            let initial_body = raw.split_off(hdr_end + 4);
            let body = if is_chunked {
                read_http_chunked_body_limited(&mut stream, initial_body, max_bytes).await?
            } else if let Some(cl) = content_length {
                if cl > max_bytes {
                    bail!("HTTP Content-Length {cl} exceeds safety limit {max_bytes} bytes");
                }
                let mut body = initial_body;
                if body.len() > cl {
                    body.truncate(cl);
                } else {
                    while body.len() < cl {
                        let remain = cl - body.len();
                        let to_read = remain.min(tmp.len());
                        let n = stream.read(&mut tmp[..to_read]).await?;
                        if n == 0 {
                            bail!(
                                "unexpected EOF reading HTTP body ({} of {} bytes)",
                                body.len(),
                                cl
                            );
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                }
                body
            } else {
                let mut body = initial_body;
                if body.len() > max_bytes {
                    bail!("HTTP response exceeds safety limit {max_bytes} bytes");
                }
                loop {
                    let n = stream.read(&mut tmp).await?;
                    if n == 0 {
                        break;
                    }
                    if body.len().saturating_add(n) > max_bytes {
                        bail!("HTTP response exceeds safety limit {max_bytes} bytes");
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body
            };
            Ok(FetchStep::Body(body))
        })
        .await
        .context("ruleset HTTP fetch timed out")??;

        match outcome {
            FetchStep::Body(bytes) => return Ok(bytes),
            FetchStep::Redirect(loc) => {
                let next = parsed
                    .join(&loc)
                    .with_context(|| format!("invalid redirect Location '{loc}'"))?;
                current_url = next.to_string();
            }
        }
    }
    bail!("too many HTTP redirects (>{MAX_HTTP_REDIRECTS})")
}

enum FetchStep {
    Redirect(String),
    Body(Vec<u8>),
}

async fn read_http_chunked_body_limited<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut buf = initial;
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        // Locate CRLF ending chunk-size line.
        let line_rel_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break rel;
            }
            if buf.len() - pos > 4096 {
                bail!("HTTP chunk size line too long");
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP chunk size");
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[pos..pos + line_rel_end])
            .context("invalid UTF-8 in HTTP chunk size")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size =
            usize::from_str_radix(size_hex, 16).context("invalid hex HTTP chunk size")?;
        pos += line_rel_end + 2;

        if chunk_size == 0 {
            return Ok(out);
        }
        if out
            .len()
            .checked_add(chunk_size)
            .is_none_or(|n| n > max_bytes)
        {
            bail!("HTTP chunked body exceeds safety limit {max_bytes} bytes");
        }

        // Read `chunk_size` payload bytes + trailing `\r\n`.
        let mut remaining = chunk_size;
        while remaining > 0 {
            let avail = buf.len() - pos;
            if avail > 0 {
                let take = avail.min(remaining);
                out.extend_from_slice(&buf[pos..pos + take]);
                pos += take;
                remaining -= take;
            } else {
                buf.clear();
                pos = 0;
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunk payload");
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        while buf.len() - pos < 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP chunk trailing CRLF");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[pos..pos + 2] != b"\r\n" {
            bail!("malformed HTTP chunk delimiter");
        }
        pos += 2;

        if pos >= 65_536 {
            buf.drain(..pos);
            pos = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn ingest_blobs_validates_sha256_persists_atomically_and_resolves_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuleSetStore::new(dir.path().to_path_buf());

        let payload = b"full:example.com\n+.google.com\n".to_vec();
        let good_sha = hex_encode(&Sha256::digest(&payload));

        // 1. Mismatched SHA-256 is rejected without caching.
        let bad_errs = store.ingest_blobs(&[RuleSetBlobRef {
            tag: "bad-set".to_owned(),
            sha256: "00000000".to_owned(),
            payload: payload.clone(),
            format: "plain_domain".to_owned(),
        }]);
        assert_eq!(bad_errs.len(), 1);

        // 2. Valid blob (including special char `!` in tag) is ingested & persisted.
        let errs = store.ingest_blobs(&[RuleSetBlobRef {
            tag: "geosite-geolocation-!cn".to_owned(),
            sha256: good_sha.clone(),
            payload,
            format: "plain_domain".to_owned(),
        }]);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // 3. A brand-new RuleSetStore (simulating process restart) resolves from disk cache.
        let store2 = RuleSetStore::new(dir.path().to_path_buf());
        let specs = vec![
            RuleSetSpec {
                tag: "geosite-geolocation-!cn".to_owned(),
                format: RuleSetFormat::PlainDomain,
                sha256: Some(good_sha.clone()),
                enabled: true,
                ..Default::default()
            },
            RuleSetSpec {
                tag: "missing-tag".to_owned(),
                format: RuleSetFormat::PlainIpCidr,
                enabled: true,
                ..Default::default()
            },
            RuleSetSpec {
                tag: "disabled-tag".to_owned(),
                format: RuleSetFormat::PlainDomain,
                enabled: false,
                ..Default::default()
            },
        ];
        let (compiled, missing) = store2.resolve_for_specs(&specs);
        assert_eq!(missing, vec!["missing-tag".to_owned()]);
        let rs = compiled.get("geosite-geolocation-!cn").unwrap();
        assert!(rs.matches_domain("example.com"));
        assert!(rs.matches_domain("maps.google.com"));
        assert!(!rs.matches_domain("baidu.com"));

        // 4. Changing expected sha256 flags the tag as missing.
        let mut wrong_sha_spec = specs[0].clone();
        wrong_sha_spec.sha256 = Some("deadbeef".to_owned());
        let (compiled_mismatch, missing_mismatch) = store2.resolve_for_specs(&[wrong_sha_spec]);
        assert!(compiled_mismatch.is_empty());
        assert_eq!(missing_mismatch, vec!["geosite-geolocation-!cn".to_owned()]);
    }

    #[tokio::test]
    async fn refresh_due_rulesets_handles_redirect_chunked_and_preserves_stale_cache_on_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = RuleSetStore::new_allowing_loopback_for_test(dir.path().to_path_buf());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 2048];
                    let Ok(n) = sock.read(&mut req_buf).await else {
                        return;
                    };
                    let req_txt = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req_txt
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    match path {
                        "/redirect" => {
                            let resp = "HTTP/1.1 302 Found\r\nLocation: /chunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                        "/chunked" => {
                            let body = b"1.1.1.0/24\n8.8.8.0/24\n";
                            let header = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                            let chunk = format!(
                                "{:x}\r\n{}\r\n0\r\n\r\n",
                                body.len(),
                                std::str::from_utf8(body).unwrap()
                            );
                            let _ = sock.write_all(header.as_bytes()).await;
                            let _ = sock.write_all(chunk.as_bytes()).await;
                        }
                        "/corrupt-srs" => {
                            let body = b"NOT_AN_SRS_FILE";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(body).await;
                        }
                        "/oversized" => {
                            let body = vec![b'a'; 2048];
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&body).await;
                        }
                        _ => {
                            let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        }
                    }
                });
            }
        });

        // 1. Fresh download via 302 redirect + chunked transfer-encoding succeeds.
        let spec_ok = RuleSetSpec {
            tag: "test-cidr".to_owned(),
            format: RuleSetFormat::PlainIpCidr,
            url: Some(format!("http://{addr}/redirect")),
            update_interval_secs: 3600,
            enabled: true,
            ..Default::default()
        };
        let (updated, errs) = store.refresh_due_rulesets(&[spec_ok.clone()], false).await;
        assert_eq!(updated, 1);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // 2. Not due yet -> skipped without network hit.
        let (updated2, errs2) = store.refresh_due_rulesets(&[spec_ok.clone()], false).await;
        assert_eq!(updated2, 0);
        assert!(errs2.is_empty());

        // 3. Force refresh against HTTP 500 error preserves existing valid disk cache!
        let mut spec_500 = spec_ok.clone();
        spec_500.url = Some(format!("http://{addr}/error"));
        let (updated3, errs3) = store.refresh_due_rulesets(&[spec_500], true).await;
        assert_eq!(updated3, 0);
        assert_eq!(errs3.len(), 1);
        let (resolved, missing) = store.resolve_for_specs(&[spec_ok.clone()]);
        assert!(missing.is_empty());
        assert!(
            resolved["test-cidr"].matches_ip("1.1.1.1".parse().unwrap()),
            "stale valid cache must be preserved after HTTP 500"
        );

        // 4. Parse error (corrupt .srs) and max_bytes cap reject before overwriting disk cache!
        let spec_corrupt = RuleSetSpec {
            tag: "test-corrupt".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(format!("http://{addr}/corrupt-srs")),
            enabled: true,
            ..Default::default()
        };
        let spec_huge = RuleSetSpec {
            tag: "test-huge".to_owned(),
            format: RuleSetFormat::PlainDomain,
            url: Some(format!("http://{addr}/oversized")),
            max_bytes: Some(512),
            enabled: true,
            ..Default::default()
        };
        let (u4, e4) = store
            .refresh_due_rulesets(&[spec_corrupt, spec_huge], true)
            .await;
        assert_eq!(u4, 0);
        assert_eq!(e4.len(), 2);

        // 5. list_status, refresh_single_spec, and load_ruleset_data_for_policy telemetry checks.
        let single_status = store.refresh_single_spec(&spec_ok).await.unwrap();
        assert_eq!(single_status.tag, "test-cidr");
        assert_eq!(single_status.format, RuleSetFormat::PlainIpCidr);
        assert_eq!(single_status.domain_count, 0);
        assert_eq!(single_status.ip_cidr_count, 2);
        assert_eq!(single_status.other_rule_count, 0);
        assert_eq!(single_status.url, spec_ok.url.clone().unwrap());

        // Restarted store still surfaces persisted counts via list_status & loads raw RuleSetData.
        let store_restarted = RuleSetStore::new(dir.path().to_path_buf());
        let listed = store_restarted.list_status();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tag, "test-cidr");
        assert_eq!(listed[0].ip_cidr_count, 2);

        let missing_spec = RuleSetSpec {
            tag: "absent-set".to_owned(),
            format: RuleSetFormat::PlainDomain,
            enabled: true,
            ..Default::default()
        };
        let (loaded, used, missing_list) =
            store_restarted.load_ruleset_data_for_policy(&[spec_ok, missing_spec]);
        assert_eq!(used, vec!["test-cidr".to_owned()]);
        assert_eq!(missing_list, vec!["absent-set".to_owned()]);
        assert_eq!(loaded["test-cidr"].ip_cidrs.len(), 2);

        server_task.abort();
    }

    #[tokio::test]
    async fn ruleset_fetch_blocks_ssrf_and_clamps_max_bytes() {
        let mut spec = RuleSetSpec {
            tag: "huge-cap".to_owned(),
            max_bytes: Some(u64::MAX),
            ..Default::default()
        };
        assert_eq!(effective_max_bytes(&spec), DEFAULT_MAX_RULESET_BYTES);
        spec.max_bytes = Some(1024);
        assert_eq!(effective_max_bytes(&spec), 1024);

        assert!(
            fetch_http_bytes_limited("http://127.0.0.1:1/x", 1024, Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            fetch_http_bytes_limited("http://[::1]:1/x", 1024, Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            fetch_http_bytes_limited(
                "http://169.254.169.254/latest/meta-data/",
                1024,
                Duration::from_secs(1)
            )
            .await
            .is_err()
        );
        assert!(
            fetch_http_bytes_limited("http://localhost:9090/", 1024, Duration::from_secs(1))
                .await
                .is_err()
        );
    }
}
