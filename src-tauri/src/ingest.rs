use crate::classifier::{classify_user_agent, detect_security_threat};
use crate::db::{
    CubeBatchRow, Database, EntityBatchRow, IngestCommitPayload, IpBatchRow, MinuteBatchRow,
    SecurityEventBatchRow,
};
use crate::geoip::{lookup_with_readers, GeoIpManager, GeoLookupResult};
use crate::hll::HyperLogLog;
use crate::parser::{classify_content_type, extract_referer_domain, parse_apache_line};
use anyhow::{anyhow, Result};
use flate2::read::MultiGzDecoder;
use maxminddb::Reader;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use serde::Serialize;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tar::Archive;
use tauri::{AppHandle, Emitter};
use walkdir::WalkDir;
use zip::ZipArchive;

const CHUNK_LINES: usize = 8192;
const MAX_ENTITY_CARDINALITY: usize = 60_000;
const MAX_IP_CARDINALITY: usize = 120_000;
const KEEP_TOP_PATHS: usize = 8_000;
const KEEP_TOP_IPS: usize = 15_000;

/// Safety limits for massive / untrusted inputs.
pub const MAX_LINE_BYTES: usize = 256 * 1024; // 256 KB per line
pub const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024; // 32 MB per parallel batch
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 20 * 1024 * 1024 * 1024; // 20 GB uncompressed per archive
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000; // 10,000 entries per archive

const ARCHIVE_LIMIT_ERR_PREFIX: &str = "ARCHIVE_LIMIT_EXCEEDED:";

#[derive(Debug, Clone, Serialize)]
pub struct IngestProgressEvent {
    pub project_id: i64,
    pub stage: String, // "scanning" | "parsing" | "saving" | "done" | "cancelled" | "error"
    pub current_file: String,
    pub file_index: usize,
    pub total_files: usize,
    pub bytes_read: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub parsed_lines: u64,
    pub skipped_lines: u64,
    pub lines_per_sec: f64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IngestSummary {
    pub project_id: i64,
    pub files_processed: usize,
    pub parsed_lines: u64,
    pub skipped_lines: u64,
    pub total_bytes_served: u64,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub warnings: Vec<String>,
}

/// Counting wrapper over `Read` to report accurate compressed/raw byte progress on multi-GB streams.
struct CountingReader<R: Read> {
    inner: R,
    counter: Arc<AtomicU64>,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.counter.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Guards decompressed archive streams against zip/gzip bombs by enforcing a shared uncompressed byte budget.
struct ArchiveLimitReader<R: Read> {
    inner: R,
    consumed: Arc<AtomicU64>,
    limit: u64,
}

impl<R: Read> Read for ArchiveLimitReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let total = self.consumed.fetch_add(n as u64, Ordering::Relaxed) + n as u64;
            if total > self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{}展開後サイズが上限 ({} GB) を超えたためこのファイルの取り込みを中断しました",
                        ARCHIVE_LIMIT_ERR_PREFIX,
                        (self.limit / (1024 * 1024 * 1024)).max(1)
                    ),
                ));
            }
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, Copy)]
struct IngestLimits {
    max_line_bytes: usize,
    max_batch_bytes: usize,
    max_archive_uncompressed_bytes: u64,
    max_archive_entries: usize,
}

impl Default for IngestLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: MAX_LINE_BYTES,
            max_batch_bytes: MAX_BATCH_BYTES,
            max_archive_uncompressed_bytes: MAX_ARCHIVE_UNCOMPRESSED_BYTES,
            max_archive_entries: MAX_ARCHIVE_ENTRIES,
        }
    }
}

// ---------- Aggregation structures (thread-local and global) ----------

#[derive(Hash, Eq, PartialEq, Clone)]
struct CubeKey {
    bucket_ts: i64,
    country_code: String,
    status_class: &'static str,
    is_bot: i32,
    method: String,
}

struct CubeVal {
    requests: i64,
    bytes: i64,
    cache_hits: i64,
    err_4xx: i64,
    err_5xx: i64,
    security_hits: i64,
    hll: HyperLogLog,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct EntityKey {
    day_ts: i64,
    is_bot: i32,
    kind: &'static str,
    key: String,
}

struct EntityVal {
    label: String,
    extra: String,
    requests: i64,
    bytes: i64,
    err_4xx: i64,
    err_5xx: i64,
    cache_hits: i64,
}

struct IpAgg {
    requests: i64,
    bytes: i64,
    last_minute: i64,
    cur_min_reqs: i64,
    peak_rpm: i64,
    err_4xx: i64,
    err_5xx: i64,
    security_hits: i64,
    is_bot: i32,
    bot_name: String,
    country_code: String,
    country_name: String,
    city_name: String,
    asn: i64,
    as_org: String,
    top_ua: String,
    first_seen: i64,
    last_seen: i64,
}

struct SecVal {
    requests: i64,
    sample_ip: String,
    sample_path: String,
    sample_status: i64,
    sample_ua: String,
    country_code: String,
}

#[derive(Default)]
struct Aggregator {
    parsed_lines: u64,
    skipped_lines: u64,
    total_bytes_served: u64,
    min_ts: i64,
    max_ts: i64,
    cubes: FxHashMap<CubeKey, CubeVal>,
    // (requests, bytes, s3xx, err_4xx, err_5xx, security_hits)
    minutes: FxHashMap<(i64, i32), (i64, i64, i64, i64, i64, i64)>,
    entities: FxHashMap<EntityKey, EntityVal>,
    ips: FxHashMap<String, IpAgg>,
    security: FxHashMap<(i64, &'static str), SecVal>,
}

impl Aggregator {
    fn new() -> Self {
        Self {
            min_ts: i64::MAX,
            ..Default::default()
        }
    }

    fn merge_from(&mut self, other: Aggregator) {
        self.parsed_lines += other.parsed_lines;
        self.skipped_lines += other.skipped_lines;
        self.total_bytes_served += other.total_bytes_served;
        if other.min_ts < self.min_ts {
            self.min_ts = other.min_ts;
        }
        if other.max_ts > self.max_ts {
            self.max_ts = other.max_ts;
        }

        for (k, v) in other.cubes {
            self.cubes
                .entry(k)
                .and_modify(|e| {
                    e.requests += v.requests;
                    e.bytes += v.bytes;
                    e.cache_hits += v.cache_hits;
                    e.err_4xx += v.err_4xx;
                    e.err_5xx += v.err_5xx;
                    e.security_hits += v.security_hits;
                    e.hll.merge(&v.hll);
                })
                .or_insert(v);
        }

        for (k, v) in other.minutes {
            self.minutes
                .entry(k)
                .and_modify(|e| {
                    e.0 += v.0;
                    e.1 += v.1;
                    e.2 += v.2;
                    e.3 += v.3;
                    e.4 += v.4;
                    e.5 += v.5;
                })
                .or_insert(v);
        }

        for (k, v) in other.entities {
            self.entities
                .entry(k)
                .and_modify(|e| {
                    e.requests += v.requests;
                    e.bytes += v.bytes;
                    e.err_4xx += v.err_4xx;
                    e.err_5xx += v.err_5xx;
                    e.cache_hits += v.cache_hits;
                })
                .or_insert(v);
        }

        for (ip, v) in other.ips {
            self.ips
                .entry(ip)
                .and_modify(|e| {
                    e.requests += v.requests;
                    e.bytes += v.bytes;
                    if v.peak_rpm > e.peak_rpm {
                        e.peak_rpm = v.peak_rpm;
                    }
                    e.err_4xx += v.err_4xx;
                    e.err_5xx += v.err_5xx;
                    e.security_hits += v.security_hits;
                    if v.first_seen < e.first_seen {
                        e.first_seen = v.first_seen;
                    }
                    if v.last_seen > e.last_seen {
                        e.last_seen = v.last_seen;
                    }
                })
                .or_insert(v);
        }

        for (k, v) in other.security {
            self.security
                .entry(k)
                .and_modify(|e| {
                    e.requests += v.requests;
                })
                .or_insert(v);
        }

        // Prevent OOM on extreme high-cardinality multi-GB logs
        if self.entities.len() > MAX_ENTITY_CARDINALITY {
            self.prune_entities();
        }
        if self.ips.len() > MAX_IP_CARDINALITY {
            self.prune_ips();
        }
    }

    fn prune_entities(&mut self) {
        // Prune all potentially high-cardinality / log-derived kinds, keeping highest-frequency rows.
        for target_kind in [
            "path",
            "referer_url",
            "ua",
            "referer_domain",
            "vhost",
            "protocol",
        ] {
            let mut entries: Vec<(EntityKey, i64)> = self
                .entities
                .iter()
                .filter(|(k, _)| k.kind == target_kind)
                .map(|(k, v)| (k.clone(), v.requests))
                .collect();
            if entries.len() > KEEP_TOP_PATHS {
                entries.sort_unstable_by(|a, b| b.1.cmp(&a.1));
                for (k, _) in entries.into_iter().skip(KEEP_TOP_PATHS / 2) {
                    self.entities.remove(&k);
                }
            }
        }
    }

    fn prune_ips(&mut self) {
        if self.ips.len() <= KEEP_TOP_IPS {
            return;
        }
        let mut scores: Vec<(String, i64)> = self
            .ips
            .iter()
            .map(|(k, v)| {
                let score = v.requests + v.security_hits * 500 + v.peak_rpm * 20;
                (k.clone(), score)
            })
            .collect();
        scores.sort_unstable_by(|a, b| b.1.cmp(&a.1));
        for (ip, _) in scores.into_iter().skip(KEEP_TOP_IPS) {
            self.ips.remove(&ip);
        }
    }
}

fn process_chunk(
    lines: &[String],
    city_reader: Option<&Reader<Vec<u8>>>,
    asn_reader: Option<&Reader<Vec<u8>>>,
) -> Aggregator {
    let mut agg = Aggregator::new();
    let mut ip_geo_cache: FxHashMap<&str, GeoLookupResult> = FxHashMap::default();

    for line in lines {
        let parsed = match parse_apache_line(line) {
            Some(p) => p,
            None => {
                if !line.trim().is_empty() {
                    agg.skipped_lines += 1;
                }
                continue;
            }
        };

        agg.parsed_lines += 1;
        agg.total_bytes_served += parsed.bytes;
        if parsed.timestamp < agg.min_ts {
            agg.min_ts = parsed.timestamp;
        }
        if parsed.timestamp > agg.max_ts {
            agg.max_ts = parsed.timestamp;
        }

        let geo = ip_geo_cache.entry(parsed.ip).or_insert_with(|| {
            match parsed.ip.parse::<IpAddr>() {
                Ok(addr) => lookup_with_readers(addr, city_reader, asn_reader),
                Err(_) => GeoLookupResult::unknown(),
            }
        });

        let client = classify_user_agent(parsed.user_agent);
        let threat = detect_security_threat(parsed.raw_path, &client);

        let is_bot_i = if client.is_bot { 1 } else { 0 };
        let status_class: &'static str = match parsed.status {
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            500..=599 => "5xx",
            _ => "other",
        };
        let is_cache = if parsed.status == 304 { 1i64 } else { 0i64 };
        let is_3xx = if (300..400).contains(&parsed.status) { 1i64 } else { 0i64 };
        let is_4xx = if (400..500).contains(&parsed.status) { 1i64 } else { 0i64 };
        let is_5xx = if (500..600).contains(&parsed.status) { 1i64 } else { 0i64 };
        let is_sec = if threat.is_some() { 1i64 } else { 0i64 };
        let bytes_i = parsed.bytes as i64;

        let hour_ts = parsed.timestamp - parsed.timestamp.rem_euclid(3600);
        let min_ts = parsed.timestamp - parsed.timestamp.rem_euclid(60);
        let day_ts = parsed.timestamp - parsed.timestamp.rem_euclid(86400);

        // 1. Hourly Cube
        let ckey = CubeKey {
            bucket_ts: hour_ts,
            country_code: geo.country_code.clone(),
            status_class,
            is_bot: is_bot_i,
            method: parsed.method.to_string(),
        };
        let cval = agg.cubes.entry(ckey).or_insert_with(|| CubeVal {
            requests: 0,
            bytes: 0,
            cache_hits: 0,
            err_4xx: 0,
            err_5xx: 0,
            security_hits: 0,
            hll: HyperLogLog::new(),
        });
        cval.requests += 1;
        cval.bytes += bytes_i;
        cval.cache_hits += is_cache;
        cval.err_4xx += is_4xx;
        cval.err_5xx += is_5xx;
        cval.security_hits += is_sec;
        cval.hll.add_str(parsed.ip);

        // 2. Minute series (including s3xx so 2xx and 3xx are cleanly separated)
        let m_ent = agg
            .minutes
            .entry((min_ts, is_bot_i))
            .or_insert((0, 0, 0, 0, 0, 0));
        m_ent.0 += 1;
        m_ent.1 += bytes_i;
        m_ent.2 += is_3xx;
        m_ent.3 += is_4xx;
        m_ent.4 += is_5xx;
        m_ent.5 += is_sec;

        // 3. Entity dimensions helper
        let mut bump = |kind: &'static str, key: &str, label: &str, extra: &str| {
            let ek = EntityKey {
                day_ts,
                is_bot: is_bot_i,
                kind,
                key: truncate_str(key, 240),
            };
            let ev = agg.entities.entry(ek).or_insert_with(|| EntityVal {
                label: truncate_str(label, 240),
                extra: truncate_str(extra, 120),
                requests: 0,
                bytes: 0,
                err_4xx: 0,
                err_5xx: 0,
                cache_hits: 0,
            });
            ev.requests += 1;
            ev.bytes += bytes_i;
            ev.err_4xx += is_4xx;
            ev.err_5xx += is_5xx;
            ev.cache_hits += is_cache;
        };

        let content_type = classify_content_type(parsed.clean_path);
        bump("path", parsed.clean_path, parsed.clean_path, content_type);
        bump("ext", content_type, content_type, "");
        bump(
            "status",
            &parsed.status.to_string(),
            &status_label(parsed.status),
            status_class,
        );
        bump("protocol", parsed.protocol, parsed.protocol, "");
        if let Some(vh) = parsed.vhost {
            bump("vhost", vh, vh, "");
        }

        let ref_domain = extract_referer_domain(parsed.referer);
        bump("referer_domain", ref_domain, ref_domain, "");
        if parsed.referer != "-" && !parsed.referer.is_empty() {
            bump("referer_url", parsed.referer, parsed.referer, ref_domain);
        }

        bump("country", &geo.country_code, &geo.country_name, "");
        let city_key = if geo.city_name != "Unknown" {
            format!("{}, {}", geo.city_name, geo.country_code)
        } else {
            format!("Unknown, {}", geo.country_code)
        };
        bump("city", &city_key, &geo.city_name, &geo.country_code);
        let asn_key = if geo.asn > 0 {
            format!("AS{}", geo.asn)
        } else {
            "AS0".to_string()
        };
        bump("asn", &asn_key, &geo.as_org, &geo.country_code);

        bump("browser", client.browser, client.browser, "");
        bump("os", client.os, client.os, "");
        bump("device", client.device, client.device, "");
        bump(
            "ua",
            parsed.user_agent,
            parsed.user_agent,
            if client.is_bot {
                client.bot_category
            } else {
                client.browser
            },
        );
        if client.is_bot {
            bump("bot", client.bot_name, client.bot_name, client.bot_category);
            bump("bot_cat", client.bot_category, client.bot_category, "");
        }

        // 4. IP stats
        let ip_ent = agg.ips.entry(parsed.ip.to_string()).or_insert_with(|| IpAgg {
            requests: 0,
            bytes: 0,
            last_minute: min_ts,
            cur_min_reqs: 0,
            peak_rpm: 1,
            err_4xx: 0,
            err_5xx: 0,
            security_hits: 0,
            is_bot: is_bot_i,
            bot_name: client.bot_name.to_string(),
            country_code: geo.country_code.clone(),
            country_name: geo.country_name.clone(),
            city_name: geo.city_name.clone(),
            asn: geo.asn as i64,
            as_org: geo.as_org.clone(),
            top_ua: truncate_str(parsed.user_agent, 180),
            first_seen: parsed.timestamp,
            last_seen: parsed.timestamp,
        });
        ip_ent.requests += 1;
        ip_ent.bytes += bytes_i;
        if min_ts == ip_ent.last_minute {
            ip_ent.cur_min_reqs += 1;
            if ip_ent.cur_min_reqs > ip_ent.peak_rpm {
                ip_ent.peak_rpm = ip_ent.cur_min_reqs;
            }
        } else {
            ip_ent.last_minute = min_ts;
            ip_ent.cur_min_reqs = 1;
        }
        ip_ent.err_4xx += is_4xx;
        ip_ent.err_5xx += is_5xx;
        ip_ent.security_hits += is_sec;
        if parsed.timestamp < ip_ent.first_seen {
            ip_ent.first_seen = parsed.timestamp;
        }
        if parsed.timestamp > ip_ent.last_seen {
            ip_ent.last_seen = parsed.timestamp;
        }

        // 5. Security events
        if let Some(cat) = threat {
            agg.security
                .entry((hour_ts, cat))
                .and_modify(|e| e.requests += 1)
                .or_insert_with(|| SecVal {
                    requests: 1,
                    sample_ip: parsed.ip.to_string(),
                    sample_path: truncate_str(parsed.raw_path, 240),
                    sample_status: parsed.status as i64,
                    sample_ua: truncate_str(parsed.user_agent, 180),
                    country_code: geo.country_code.clone(),
                });
        }
    }

    agg
}

/// Expands dropped paths (including directories) into concrete input files.
/// Symlinks are NOT followed (`follow_links(false)`) to prevent unexpected traversal.
pub fn expand_input_paths(inputs: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for raw in inputs {
        let p = PathBuf::from(raw);
        if p.is_file() {
            files.push(p);
        } else if p.is_dir() {
            for entry in WalkDir::new(&p).follow_links(false).into_iter().flatten() {
                if entry.file_type().is_file() {
                    let ep = entry.path();
                    if is_supported_log_or_archive(ep) {
                        files.push(ep.to_path_buf());
                    }
                }
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

fn is_supported_log_or_archive(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.starts_with('.') || name.ends_with(".mmdb") || name.ends_with(".db") {
        return false;
    }
    name.ends_with(".log")
        || name.ends_with(".txt")
        || name.ends_with(".gz")
        || name.ends_with(".tgz")
        || name.ends_with(".zip")
        || name.contains("access")
        || name.contains("log")
}

/// Main streaming + parallel ingestion entry point supporting raw logs, `.gz`, `.zip`, `.tar.gz`, `.tgz`.
pub fn ingest_files(
    app: &AppHandle,
    db: &Database,
    geoip: &GeoIpManager,
    project_id: i64,
    input_paths: Vec<String>,
    cancel_flag: Arc<AtomicBool>,
) -> Result<IngestSummary> {
    ingest_files_with_callback(db, geoip, project_id, input_paths, cancel_flag, |ev| {
        let _ = app.emit("ingest-progress", ev);
    })
}

pub fn ingest_files_with_callback<F>(
    db: &Database,
    geoip: &GeoIpManager,
    project_id: i64,
    input_paths: Vec<String>,
    cancel_flag: Arc<AtomicBool>,
    emit_progress: F,
) -> Result<IngestSummary>
where
    F: FnMut(IngestProgressEvent),
{
    ingest_files_with_limits(
        db,
        geoip,
        project_id,
        input_paths,
        cancel_flag,
        IngestLimits::default(),
        emit_progress,
    )
}

fn ingest_files_with_limits<F>(
    db: &Database,
    geoip: &GeoIpManager,
    project_id: i64,
    input_paths: Vec<String>,
    cancel_flag: Arc<AtomicBool>,
    limits: IngestLimits,
    mut emit_progress: F,
) -> Result<IngestSummary>
where
    F: FnMut(IngestProgressEvent),
{
    let started = Instant::now();
    let files = expand_input_paths(&input_paths);
    if files.is_empty() {
        return Err(anyhow!("解析可能なログファイルが見つかりませんでした"));
    }

    let total_input_bytes: u64 = files
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
        .sum::<u64>()
        .max(1);

    let bytes_counter = Arc::new(AtomicU64::new(0));
    let mut master_agg = Aggregator::new();
    let mut file_records: Vec<(String, i64, i64, i64, i64, i64, i64)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut last_emit = Instant::now();

    let total_files = files.len();

    for (idx, file_path) in files.iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }
        let file_started = Instant::now();
        let file_size = std::fs::metadata(file_path).map(|m| m.len()).unwrap_or(0);
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        emit_progress(IngestProgressEvent {
            project_id,
            stage: "parsing".to_string(),
            current_file: file_name.clone(),
            file_index: idx + 1,
            total_files,
            bytes_read: bytes_counter.load(Ordering::Relaxed),
            total_bytes: total_input_bytes,
            percent: (bytes_counter.load(Ordering::Relaxed) as f64 / total_input_bytes as f64
                * 92.0)
                .min(92.0),
            parsed_lines: master_agg.parsed_lines,
            skipped_lines: master_agg.skipped_lines,
            lines_per_sec: calc_lps(master_agg.parsed_lines, started),
            elapsed_ms: started.elapsed().as_millis() as u64,
        });

        let before_parsed = master_agg.parsed_lines;
        let before_skipped = master_agg.skipped_lines;
        let mut file_min_ts = i64::MAX;
        let mut file_max_ts = 0i64;

        let mut on_stream = |reader: &mut dyn Read, display_name: &str| -> Result<()> {
            stream_and_parse(
                reader,
                geoip,
                &mut master_agg,
                &mut file_min_ts,
                &mut file_max_ts,
                &cancel_flag,
                limits,
                &mut |parsed_now, skipped_now| {
                    if last_emit.elapsed().as_millis() >= 120 {
                        let br = bytes_counter.load(Ordering::Relaxed);
                        let pct = (br as f64 / total_input_bytes as f64 * 92.0).min(92.0);
                        emit_progress(IngestProgressEvent {
                            project_id,
                            stage: "parsing".to_string(),
                            current_file: display_name.to_string(),
                            file_index: idx + 1,
                            total_files,
                            bytes_read: br,
                            total_bytes: total_input_bytes,
                            percent: pct,
                            parsed_lines: parsed_now,
                            skipped_lines: skipped_now,
                            lines_per_sec: calc_lps(parsed_now, started),
                            elapsed_ms: started.elapsed().as_millis() as u64,
                        });
                        last_emit = Instant::now();
                    }
                },
            )
        };

        let lower_name = file_name.to_ascii_lowercase();
        let before_bytes = bytes_counter.load(Ordering::Relaxed);
        let archive_uncompressed = Arc::new(AtomicU64::new(0));

        let file_result: Result<()> = (|| {
            if lower_name.ends_with(".tar.gz") || lower_name.ends_with(".tgz") {
                let f = File::open(file_path)?;
                let counting = CountingReader {
                    inner: BufReader::with_capacity(256 * 1024, f),
                    counter: bytes_counter.clone(),
                };
                let gz = MultiGzDecoder::new(counting);
                let limited_tar = ArchiveLimitReader {
                    inner: gz,
                    consumed: archive_uncompressed.clone(),
                    limit: limits.max_archive_uncompressed_bytes,
                };
                let mut archive = Archive::new(limited_tar);
                let mut entry_count: usize = 0;

                for entry in archive.entries()? {
                    if cancel_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    entry_count += 1;
                    if entry_count > limits.max_archive_entries {
                        return Err(anyhow!(
                            "{}アーカイブ内エントリ数が上限 ({} 件) を超えたためこのファイルの取り込みを中断しました",
                            ARCHIVE_LIMIT_ERR_PREFIX,
                            limits.max_archive_entries
                        ));
                    }
                    let mut entry = entry?;
                    if !entry.header().entry_type().is_file() {
                        continue;
                    }
                    let inner_name = entry
                        .path()
                        .map(|p| p.to_string_lossy().to_string())
                        .unwrap_or_else(|_| file_name.clone());
                    let label = format!("{} :: {}", file_name, inner_name);
                    if inner_name.to_ascii_lowercase().ends_with(".gz") {
                        let nested = MultiGzDecoder::new(entry);
                        let mut limited_nested = ArchiveLimitReader {
                            inner: nested,
                            consumed: archive_uncompressed.clone(),
                            limit: limits.max_archive_uncompressed_bytes,
                        };
                        on_stream(&mut limited_nested, &label)?;
                    } else {
                        on_stream(&mut entry, &label)?;
                    }
                }
            } else if lower_name.ends_with(".zip") {
                let f = File::open(file_path)?;
                let mut zip = ZipArchive::new(BufReader::with_capacity(256 * 1024, f))?;
                let zip_len = zip.len();
                if zip_len > limits.max_archive_entries {
                    return Err(anyhow!(
                        "{}ZIP内エントリ数 ({} 件) が上限 ({} 件) を超えたためこのファイルの取り込みを中断しました",
                        ARCHIVE_LIMIT_ERR_PREFIX,
                        zip_len,
                        limits.max_archive_entries
                    ));
                }
                for zi in 0..zip_len {
                    if cancel_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let zf = zip.by_index(zi)?;
                    if zf.is_dir() {
                        continue;
                    }
                    let inner_name = zf.name().to_string();
                    let comp_size = zf.compressed_size();
                    let label = format!("{} :: {}", file_name, inner_name);
                    if inner_name.to_ascii_lowercase().ends_with(".gz") {
                        let limited_outer = ArchiveLimitReader {
                            inner: zf,
                            consumed: archive_uncompressed.clone(),
                            limit: limits.max_archive_uncompressed_bytes,
                        };
                        let nested = MultiGzDecoder::new(limited_outer);
                        let mut limited_nested = ArchiveLimitReader {
                            inner: nested,
                            consumed: archive_uncompressed.clone(),
                            limit: limits.max_archive_uncompressed_bytes,
                        };
                        on_stream(&mut limited_nested, &label)?;
                    } else {
                        let mut limited = ArchiveLimitReader {
                            inner: zf,
                            consumed: archive_uncompressed.clone(),
                            limit: limits.max_archive_uncompressed_bytes,
                        };
                        on_stream(&mut limited, &label)?;
                    }
                    bytes_counter.fetch_add(comp_size, Ordering::Relaxed);
                }
            } else if lower_name.ends_with(".gz") {
                let f = File::open(file_path)?;
                let counting = CountingReader {
                    inner: BufReader::with_capacity(256 * 1024, f),
                    counter: bytes_counter.clone(),
                };
                let gz = MultiGzDecoder::new(counting);
                let mut limited = ArchiveLimitReader {
                    inner: gz,
                    consumed: archive_uncompressed.clone(),
                    limit: limits.max_archive_uncompressed_bytes,
                };
                on_stream(&mut limited, &file_name)?;
            } else {
                let f = File::open(file_path)?;
                let mut counting = CountingReader {
                    inner: BufReader::with_capacity(256 * 1024, f),
                    counter: bytes_counter.clone(),
                };
                on_stream(&mut counting, &file_name)?;
            }
            Ok(())
        })();

        // Ensure progress counter advances at least to this file's size
        let target_bytes = before_bytes + file_size;
        let current_bytes = bytes_counter.load(Ordering::Relaxed);
        if current_bytes < target_bytes {
            bytes_counter.store(target_bytes, Ordering::Relaxed);
        }

        if let Err(err) = file_result {
            let msg = err.to_string();
            if let Some(reason) = msg.strip_prefix(ARCHIVE_LIMIT_ERR_PREFIX) {
                warnings.push(format!("{}: {}", file_name, reason));
                // Record partial file progress as interrupted and continue to any remaining files
                let file_parsed = master_agg.parsed_lines - before_parsed;
                let file_skipped = master_agg.skipped_lines - before_skipped;
                if file_parsed > 0 {
                    file_records.push((
                        format!("{} (上限により中断)", file_name),
                        file_size as i64,
                        file_parsed as i64,
                        file_skipped as i64,
                        if file_min_ts == i64::MAX { 0 } else { file_min_ts },
                        file_max_ts,
                        file_started.elapsed().as_millis() as i64,
                    ));
                }
                continue;
            }
            return Err(err);
        }

        let file_parsed = master_agg.parsed_lines - before_parsed;
        let file_skipped = master_agg.skipped_lines - before_skipped;
        file_records.push((
            file_name,
            file_size as i64,
            file_parsed as i64,
            file_skipped as i64,
            if file_min_ts == i64::MAX { 0 } else { file_min_ts },
            file_max_ts,
            file_started.elapsed().as_millis() as i64,
        ));
    }

    let cancelled = cancel_flag.load(Ordering::Relaxed);
    if cancelled {
        emit_progress(IngestProgressEvent {
            project_id,
            stage: "cancelled".to_string(),
            current_file: String::new(),
            file_index: total_files,
            total_files,
            bytes_read: bytes_counter.load(Ordering::Relaxed),
            total_bytes: total_input_bytes,
            percent: 0.0,
            parsed_lines: master_agg.parsed_lines,
            skipped_lines: master_agg.skipped_lines,
            lines_per_sec: calc_lps(master_agg.parsed_lines, started),
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
        return Ok(IngestSummary {
            project_id,
            files_processed: file_records.len(),
            parsed_lines: master_agg.parsed_lines,
            skipped_lines: master_agg.skipped_lines,
            total_bytes_served: master_agg.total_bytes_served,
            duration_ms: started.elapsed().as_millis() as u64,
            cancelled: true,
            warnings,
        });
    }

    emit_progress(IngestProgressEvent {
        project_id,
        stage: "saving".to_string(),
        current_file: "SQLiteデータベースへ保存中...".to_string(),
        file_index: total_files,
        total_files,
        bytes_read: total_input_bytes,
        total_bytes: total_input_bytes,
        percent: 95.0,
        parsed_lines: master_agg.parsed_lines,
        skipped_lines: master_agg.skipped_lines,
        lines_per_sec: calc_lps(master_agg.parsed_lines, started),
        elapsed_ms: started.elapsed().as_millis() as u64,
    });

    // Final pruning before persisting
    master_agg.prune_entities();
    master_agg.prune_ips();

    let payload = IngestCommitPayload {
        project_id,
        file_records,
        total_requests: master_agg.parsed_lines as i64,
        total_bytes: master_agg.total_bytes_served as i64,
        min_ts: if master_agg.min_ts == i64::MAX {
            0
        } else {
            master_agg.min_ts
        },
        max_ts: master_agg.max_ts,
        cubes: master_agg
            .cubes
            .into_iter()
            .map(|(k, v)| CubeBatchRow {
                bucket_ts: k.bucket_ts,
                country_code: k.country_code,
                status_class: k.status_class.to_string(),
                is_bot: k.is_bot,
                method: k.method,
                requests: v.requests,
                bytes: v.bytes,
                cache_hits: v.cache_hits,
                err_4xx: v.err_4xx,
                err_5xx: v.err_5xx,
                security_hits: v.security_hits,
                hll: v.hll,
            })
            .collect(),
        minutes: master_agg
            .minutes
            .into_iter()
            .map(|((ts, is_bot), v)| MinuteBatchRow {
                bucket_ts: ts,
                is_bot,
                requests: v.0,
                bytes: v.1,
                s3xx: v.2,
                err_4xx: v.3,
                err_5xx: v.4,
                security_hits: v.5,
            })
            .collect(),
        entities: master_agg
            .entities
            .into_iter()
            .map(|(k, v)| EntityBatchRow {
                day_ts: k.day_ts,
                is_bot: k.is_bot,
                kind: k.kind,
                key: k.key,
                label: v.label,
                extra: v.extra,
                requests: v.requests,
                bytes: v.bytes,
                err_4xx: v.err_4xx,
                err_5xx: v.err_5xx,
                cache_hits: v.cache_hits,
            })
            .collect(),
        ips: master_agg
            .ips
            .into_iter()
            .map(|(ip, v)| IpBatchRow {
                ip,
                requests: v.requests,
                bytes: v.bytes,
                peak_rpm: v.peak_rpm,
                err_4xx: v.err_4xx,
                err_5xx: v.err_5xx,
                security_hits: v.security_hits,
                is_bot: v.is_bot,
                bot_name: v.bot_name,
                country_code: v.country_code,
                country_name: v.country_name,
                city_name: v.city_name,
                asn: v.asn,
                as_org: v.as_org,
                top_ua: v.top_ua,
                first_seen: v.first_seen,
                last_seen: v.last_seen,
            })
            .collect(),
        security_events: master_agg
            .security
            .into_iter()
            .map(|((ts, cat), v)| SecurityEventBatchRow {
                bucket_ts: ts,
                category: cat.to_string(),
                requests: v.requests,
                sample_ip: v.sample_ip,
                sample_path: v.sample_path,
                sample_status: v.sample_status,
                sample_ua: v.sample_ua,
                country_code: v.country_code,
            })
            .collect(),
    };

    let files_processed = payload.file_records.len();
    let parsed_lines = master_agg.parsed_lines;
    let skipped_lines = master_agg.skipped_lines;
    let total_bytes_served = master_agg.total_bytes_served;

    if parsed_lines > 0 || !payload.file_records.is_empty() {
        db.commit_ingest(payload)?;
    }

    let dur = started.elapsed().as_millis() as u64;
    emit_progress(IngestProgressEvent {
        project_id,
        stage: "done".to_string(),
        current_file: "完了".to_string(),
        file_index: total_files,
        total_files,
        bytes_read: total_input_bytes,
        total_bytes: total_input_bytes,
        percent: 100.0,
        parsed_lines,
        skipped_lines,
        lines_per_sec: calc_lps(parsed_lines, started),
        elapsed_ms: dur,
    });

    Ok(IngestSummary {
        project_id,
        files_processed,
        parsed_lines,
        skipped_lines,
        total_bytes_served,
        duration_ms: dur,
        cancelled: false,
        warnings,
    })
}

enum BoundedLineResult {
    Eof,
    Line,
    SkippedTooLong,
}

/// Reads up to `max_bytes` until `\n`. If a line exceeds `max_bytes`, discards the remainder
/// until the next `\n` (or EOF) without allocating, preventing OOM on huge single-line inputs.
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineResult> {
    out.clear();
    let mut overflowing = false;
    let mut saw_any = false;

    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(if !saw_any {
                BoundedLineResult::Eof
            } else if overflowing {
                BoundedLineResult::SkippedTooLong
            } else {
                BoundedLineResult::Line
            });
        }
        saw_any = true;

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if !overflowing {
                if out.len() + take <= max_bytes {
                    out.extend_from_slice(&available[..take]);
                } else {
                    overflowing = true;
                    out.clear();
                }
            }
            reader.consume(take);
            return Ok(if overflowing {
                BoundedLineResult::SkippedTooLong
            } else {
                BoundedLineResult::Line
            });
        }

        let len = available.len();
        if !overflowing {
            if out.len() + len <= max_bytes {
                out.extend_from_slice(available);
            } else {
                overflowing = true;
                out.clear();
            }
        }
        reader.consume(len);
    }
}

/// Reads lines in bounded super-batches (capped by both line count and total byte size),
/// parses them in parallel across all CPU cores with Rayon, and merges into `master_agg`.
fn stream_and_parse<F>(
    reader: &mut dyn Read,
    geoip: &GeoIpManager,
    master_agg: &mut Aggregator,
    file_min_ts: &mut i64,
    file_max_ts: &mut i64,
    cancel_flag: &AtomicBool,
    limits: IngestLimits,
    on_progress: &mut F,
) -> Result<()>
where
    F: FnMut(u64, u64),
{
    let mut buf_reader = BufReader::with_capacity(256 * 1024, reader);
    let num_threads = rayon::current_num_threads().max(2);
    let batch_target = CHUNK_LINES * num_threads;

    let mut raw_buf = Vec::with_capacity(512);
    let mut lines: Vec<String> = Vec::with_capacity(batch_target.min(65536));
    let mut batch_bytes: usize = 0;

    loop {
        if cancel_flag.load(Ordering::Relaxed) {
            break;
        }

        let line_res = read_line_bounded(&mut buf_reader, &mut raw_buf, limits.max_line_bytes)?;
        let reached_eof = match line_res {
            BoundedLineResult::Eof => true,
            BoundedLineResult::SkippedTooLong => {
                master_agg.skipped_lines += 1;
                false
            }
            BoundedLineResult::Line => {
                let line = String::from_utf8_lossy(&raw_buf).into_owned();
                batch_bytes += line.len();
                lines.push(line);
                false
            }
        };

        if lines.len() >= batch_target
            || batch_bytes >= limits.max_batch_bytes
            || (reached_eof && !lines.is_empty())
        {
            let partials: Vec<Aggregator> = geoip.with_readers(|city_r, asn_r| {
                lines
                    .par_chunks(CHUNK_LINES)
                    .map(|chunk| process_chunk(chunk, city_r, asn_r))
                    .collect()
            });

            for p in partials {
                if p.min_ts < *file_min_ts {
                    *file_min_ts = p.min_ts;
                }
                if p.max_ts > *file_max_ts {
                    *file_max_ts = p.max_ts;
                }
                master_agg.merge_from(p);
            }
            lines.clear();
            batch_bytes = 0;
            on_progress(master_agg.parsed_lines, master_agg.skipped_lines);
        }

        if reached_eof {
            break;
        }
    }

    Ok(())
}

#[inline]
fn calc_lps(lines: u64, started: Instant) -> f64 {
    let secs = started.elapsed().as_secs_f64();
    if secs > 0.001 {
        lines as f64 / secs
    } else {
        0.0
    }
}

#[inline]
fn truncate_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    s[..idx].to_string()
}

fn status_label(code: u16) -> String {
    let text = match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    };
    if text.is_empty() {
        code.to_string()
    } else {
        format!("{} {}", code, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::AnalyticsFilter;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn test_e2e_archives_geoip_security_and_minute_series_fix() {
        let tmp_dir = std::env::temp_dir().join("hla_e2e_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let sample_lines = [
            // Japan human visitor (200)
            r#"133.242.0.10 - - [26/Nov/2026:09:10:01 +0900] "GET /index.html HTTP/2.0" 200 12450 "https://www.google.co.jp/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36""#,
            // US Cloudflare / human with 304 cache hit + vhost prefix + extra trailing fields (3xx!)
            r#"www.example.com:443 1.1.1.1 - - [26/Nov/2026:09:11:15 +0900] "GET /assets/app.js HTTP/2.0" 304 0 "https://www.example.com/" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15" 0.012 HIT"#,
            // Googlebot (200)
            r#"66.249.66.1 - - [26/Nov/2026:09:12:00 +0900] "GET /products/item-1?ref=top HTTP/1.1" 200 8420 "-" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)""#,
            // AI Crawler (GPTBot, 200)
            r#"52.230.152.10 - - [26/Nov/2026:09:13:00 +0900] "GET /blog/article-1 HTTP/1.1" 200 15200 "-" "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2""#,
            // Security Threat: Sensitive File Probe (.env, 404)
            r#"8.8.8.8 - - [26/Nov/2026:09:14:00 +0900] "GET /.env HTTP/1.1" 404 512 "-" "curl/8.4.0""#,
            // Security Threat: SQL Injection + 500 error
            r#"185.220.101.5 - - [26/Nov/2026:09:15:00 +0900] "GET /search?q=1%27%20or%20%271%27%3d%271 HTTP/1.1" 500 1024 "-" "sqlmap/1.8""#,
        ];

        // 1. Raw .log file (10,000 lines)
        let log_path = tmp_dir.join("access.log");
        {
            let mut f = File::create(&log_path).unwrap();
            for i in 0..10_000 {
                writeln!(f, "{}", sample_lines[i % sample_lines.len()]).unwrap();
            }
        }

        // 2. .gz file (600 lines)
        let gz_path = tmp_dir.join("access_old.log.gz");
        {
            let f = File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::fast());
            for i in 0..600 {
                writeln!(enc, "{}", sample_lines[i % sample_lines.len()]).unwrap();
            }
            enc.finish().unwrap();
        }

        // 3. .zip file (600 lines)
        let zip_path = tmp_dir.join("archive.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("nested/access_zip.log", SimpleFileOptions::default())
                .unwrap();
            for i in 0..600 {
                writeln!(zw, "{}", sample_lines[i % sample_lines.len()]).unwrap();
            }
            zw.finish().unwrap();
        }

        // 4. .tar.gz file (600 lines)
        let targz_path = tmp_dir.join("bundle.tar.gz");
        {
            let f = File::create(&targz_path).unwrap();
            let enc = GzEncoder::new(f, Compression::fast());
            let mut tb = tar::Builder::new(enc);
            let mut content = Vec::new();
            for i in 0..600 {
                writeln!(content, "{}", sample_lines[i % sample_lines.len()]).unwrap();
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tb.append_data(&mut header, "logs/access_tar.log", &content[..])
                .unwrap();
            tb.finish().unwrap();
        }

        let workspace_geoip = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("geoip");
        let geoip = GeoIpManager::new(workspace_geoip, None);
        let geo_st = geoip.status();
        assert!(geo_st.city.loaded, "DB-IP City Lite should be loaded");
        assert!(geo_st.asn.loaded, "DB-IP ASN Lite should be loaded");

        let db = Database::open(&tmp_dir.join("test.db")).unwrap();
        let proj = db.create_project("E2E Test").unwrap();

        let inputs = vec![
            log_path.to_string_lossy().to_string(),
            gz_path.to_string_lossy().to_string(),
            zip_path.to_string_lossy().to_string(),
            targz_path.to_string_lossy().to_string(),
        ];

        let summary = ingest_files_with_callback(
            &db,
            &geoip,
            proj.id,
            inputs,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .unwrap();

        assert_eq!(summary.parsed_lines, 11_800);
        assert_eq!(summary.skipped_lines, 0);
        assert!(summary.warnings.is_empty());

        // Span is 5 minutes (< 6h) -> triggers minute_series!
        let dash = db
            .query_dashboard(&AnalyticsFilter {
                project_id: proj.id,
                start_ts: None,
                end_ts: None,
                bot_mode: Some("all".to_string()),
                country: None,
                status_class: None,
                method: None,
                search: None,
            })
            .unwrap();

        assert_eq!(dash.granularity, "minute");
        assert_eq!(dash.overview.total_requests, 11_800);
        // Verify 3xx is separated from 2xx in minute_series!
        let total_minute_s3xx: i64 = dash.timeseries.iter().map(|p| p.s3xx).sum();
        assert!(total_minute_s3xx > 1900, "minute s3xx should be > 1900, got {}", total_minute_s3xx);
        // Verify visitor_timeseries is populated accurately even when main granularity is minute!
        assert!(!dash.visitor_timeseries.is_empty());
        assert!(dash.visitor_timeseries[0].unique_visitors >= 5);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_bounded_line_length_and_archive_limits() {
        let tmp_dir = std::env::temp_dir().join("hla_limits_test");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 1. Test 256KB+ line gets skipped without OOM, while surrounding valid lines parse cleanly
        let valid_line = r#"1.1.1.1 - - [26/Nov/2026:09:10:01 +0900] "GET /ok HTTP/1.1" 200 100 "-" "Mozilla/5.0""#;
        let log_path = tmp_dir.join("long_line.log");
        {
            let mut f = File::create(&log_path).unwrap();
            writeln!(f, "{}", valid_line).unwrap();
            // Write a 300 KB single line (> 256 KB)
            let giant = vec![b'X'; 300 * 1024];
            f.write_all(&giant).unwrap();
            f.write_all(b"\n").unwrap();
            writeln!(f, "{}", valid_line).unwrap();
        }

        // 2. Test archive uncompressed size limit triggers warning & interrupts file
        let bomb_gz = tmp_dir.join("oversized.log.gz");
        {
            let f = File::create(&bomb_gz).unwrap();
            let mut enc = GzEncoder::new(f, Compression::fast());
            for _ in 0..2000 {
                writeln!(enc, "{}", valid_line).unwrap();
            }
            enc.finish().unwrap();
        }

        // 3. Test zip entry count limit triggers warning & interrupts file
        let many_zip = tmp_dir.join("many_entries.zip");
        {
            let f = File::create(&many_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            for i in 0..10 {
                zw.start_file(format!("f{}.log", i), SimpleFileOptions::default())
                    .unwrap();
                writeln!(zw, "{}", valid_line).unwrap();
            }
            zw.finish().unwrap();
        }

        let geoip = GeoIpManager::new(tmp_dir.join("empty_geoip"), None);
        let db = Database::open(&tmp_dir.join("limits.db")).unwrap();
        let proj = db.create_project("Limits Test").unwrap();

        let test_limits = IngestLimits {
            max_line_bytes: MAX_LINE_BYTES,
            max_batch_bytes: MAX_BATCH_BYTES,
            max_archive_uncompressed_bytes: 32 * 1024, // small limit for fast unit test
            max_archive_entries: 5,
        };

        let summary = ingest_files_with_limits(
            &db,
            &geoip,
            proj.id,
            vec![
                log_path.to_string_lossy().to_string(),
                bomb_gz.to_string_lossy().to_string(),
                many_zip.to_string_lossy().to_string(),
            ],
            Arc::new(AtomicBool::new(false)),
            test_limits,
            |_| {},
        )
        .unwrap();

        // 2 valid lines from long_line.log + 1 skipped giant line
        assert!(summary.parsed_lines >= 2);
        assert!(summary.skipped_lines >= 1);
        // Both bomb_gz (size limit) and many_zip (entry count limit) should emit warnings
        assert_eq!(summary.warnings.len(), 2, "warnings={:?}", summary.warnings);
        assert!(summary.warnings.iter().any(|w| w.contains("oversized.log.gz")));
        assert!(summary.warnings.iter().any(|w| w.contains("many_entries.zip")));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_prune_entities_includes_referer_domain_vhost_protocol() {
        let mut agg = Aggregator::new();
        for kind in ["referer_domain", "vhost", "protocol"] {
            for i in 0..(KEEP_TOP_PATHS + 500) {
                agg.entities.insert(
                    EntityKey {
                        day_ts: 0,
                        is_bot: 0,
                        kind,
                        key: format!("{}-{}", kind, i),
                    },
                    EntityVal {
                        label: String::new(),
                        extra: String::new(),
                        requests: (i % 10 + 1) as i64,
                        bytes: 0,
                        err_4xx: 0,
                        err_5xx: 0,
                        cache_hits: 0,
                    },
                );
            }
        }
        agg.prune_entities();
        for kind in ["referer_domain", "vhost", "protocol"] {
            let count = agg.entities.keys().filter(|k| k.kind == kind).count();
            assert!(
                count <= KEEP_TOP_PATHS / 2,
                "kind={} was not pruned: count={}",
                kind,
                count
            );
        }
    }
}
