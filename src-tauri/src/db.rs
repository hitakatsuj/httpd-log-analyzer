use crate::geoip::GeoIpManager;
use crate::hll::HyperLogLog;
use anyhow::Result;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct Database {
    path: PathBuf,
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub total_requests: i64,
    pub total_bytes: i64,
    pub min_ts: i64,
    pub max_ts: i64,
    pub file_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportHistoryRow {
    pub id: i64,
    pub project_id: i64,
    pub file_name: String,
    pub file_size: i64,
    pub parsed_lines: i64,
    pub skipped_lines: i64,
    pub min_ts: i64,
    pub max_ts: i64,
    pub imported_at: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AnalyticsFilter {
    pub project_id: i64,
    pub start_ts: Option<i64>,
    pub end_ts: Option<i64>,
    pub bot_mode: Option<String>, // "all" | "human" | "bot"
    pub country: Option<String>,
    pub status_class: Option<String>, // "2xx" | "3xx" | "4xx" | "5xx"
    pub method: Option<String>,
    pub search: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverviewMetrics {
    pub total_requests: i64,
    pub unique_visitors: u64,
    pub total_bytes: i64,
    pub cache_hits: i64,
    pub cache_rate: f64,
    pub error_4xx: i64,
    pub error_5xx: i64,
    pub error_rate: f64,
    pub bot_requests: i64,
    pub bot_share: f64,
    pub security_hits: i64,
    pub min_ts: i64,
    pub max_ts: i64,
    pub avg_rps: f64,
    pub peak_rpm: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimePoint {
    pub ts: i64,
    pub requests: i64,
    pub unique_visitors: u64,
    pub bytes: i64,
    pub s2xx: i64,
    pub s3xx: i64,
    pub s4xx: i64,
    pub s5xx: i64,
    pub bot_requests: i64,
    pub security_hits: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyCount {
    pub key: String,
    pub requests: i64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntityRow {
    pub key: String,
    pub label: String,
    pub extra: String,
    pub requests: i64,
    pub bytes: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub cache_hits: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpStatRow {
    pub ip: String,
    pub requests: i64,
    pub bytes: i64,
    pub peak_rpm: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub security_hits: i64,
    pub is_bot: bool,
    pub bot_name: String,
    pub country_code: String,
    pub country_name: String,
    pub city_name: String,
    pub asn: i64,
    pub as_org: String,
    pub top_ua: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityCategoryRow {
    pub category: String,
    pub requests: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityTimePoint {
    pub ts: i64,
    pub requests: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecuritySampleRow {
    pub bucket_ts: i64,
    pub category: String,
    pub requests: i64,
    pub sample_ip: String,
    pub sample_path: String,
    pub sample_status: i64,
    pub sample_ua: String,
    pub country_code: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryOption {
    pub code: String,
    pub name: String,
    pub requests: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VisitorTimePoint {
    pub ts: i64,
    pub unique_visitors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardResponse {
    pub overview: OverviewMetrics,
    pub granularity: String, // "minute" | "hour" | "day"
    pub timeseries: Vec<TimePoint>,
    pub visitor_granularity: String, // "hour" | "day"
    pub visitor_timeseries: Vec<VisitorTimePoint>,
    pub status_classes: Vec<KeyCount>,
    pub status_codes: Vec<EntityRow>,
    pub methods: Vec<KeyCount>,
    pub protocols: Vec<EntityRow>,
    pub vhosts: Vec<EntityRow>,
    pub countries: Vec<EntityRow>,
    pub cities: Vec<EntityRow>,
    pub asns: Vec<EntityRow>,
    pub paths: Vec<EntityRow>,
    pub error_paths: Vec<EntityRow>,
    pub content_types: Vec<EntityRow>,
    pub referers: Vec<EntityRow>,
    pub referer_urls: Vec<EntityRow>,
    pub browsers: Vec<EntityRow>,
    pub oses: Vec<EntityRow>,
    pub devices: Vec<EntityRow>,
    pub user_agents: Vec<EntityRow>,
    pub bots: Vec<EntityRow>,
    pub bot_categories: Vec<EntityRow>,
    pub security_categories: Vec<SecurityCategoryRow>,
    pub security_timeseries: Vec<SecurityTimePoint>,
    pub security_samples: Vec<SecuritySampleRow>,
    pub top_ips: Vec<IpStatRow>,
    pub suspicious_ips: Vec<IpStatRow>,
    pub available_countries: Vec<CountryOption>,
    pub available_methods: Vec<String>,
}

// Structures passed from ingest engine into DB commit
pub struct CubeBatchRow {
    pub bucket_ts: i64,
    pub country_code: String,
    pub status_class: String,
    pub is_bot: i32,
    pub method: String,
    pub requests: i64,
    pub bytes: i64,
    pub cache_hits: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub security_hits: i64,
    pub hll: HyperLogLog,
}

pub struct MinuteBatchRow {
    pub bucket_ts: i64,
    pub is_bot: i32,
    pub requests: i64,
    pub bytes: i64,
    pub s3xx: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub security_hits: i64,
}

pub struct EntityBatchRow {
    pub day_ts: i64,
    pub is_bot: i32,
    pub kind: &'static str,
    pub key: String,
    pub label: String,
    pub extra: String,
    pub requests: i64,
    pub bytes: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub cache_hits: i64,
}

pub struct IpBatchRow {
    pub ip: String,
    pub requests: i64,
    pub bytes: i64,
    pub peak_rpm: i64,
    pub err_4xx: i64,
    pub err_5xx: i64,
    pub security_hits: i64,
    pub is_bot: i32,
    pub bot_name: String,
    pub country_code: String,
    pub country_name: String,
    pub city_name: String,
    pub asn: i64,
    pub as_org: String,
    pub top_ua: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

pub struct SecurityEventBatchRow {
    pub bucket_ts: i64,
    pub category: String,
    pub requests: i64,
    pub sample_ip: String,
    pub sample_path: String,
    pub sample_status: i64,
    pub sample_ua: String,
    pub country_code: String,
}

pub struct IngestCommitPayload {
    pub project_id: i64,
    pub file_records: Vec<(String, i64, i64, i64, i64, i64, i64)>, // name, size, parsed, skipped, min_ts, max_ts, dur_ms
    pub total_requests: i64,
    pub total_bytes: i64,
    pub min_ts: i64,
    pub max_ts: i64,
    pub cubes: Vec<CubeBatchRow>,
    pub minutes: Vec<MinuteBatchRow>,
    pub entities: Vec<EntityBatchRow>,
    pub ips: Vec<IpBatchRow>,
    pub security_events: Vec<SecurityEventBatchRow>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -64000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                total_requests INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                min_ts INTEGER NOT NULL DEFAULT 0,
                max_ts INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS import_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                file_name TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                parsed_lines INTEGER NOT NULL,
                skipped_lines INTEGER NOT NULL,
                min_ts INTEGER NOT NULL,
                max_ts INTEGER NOT NULL,
                imported_at INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hourly_cube (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                bucket_ts INTEGER NOT NULL,
                country_code TEXT NOT NULL,
                status_class TEXT NOT NULL,
                is_bot INTEGER NOT NULL,
                method TEXT NOT NULL,
                requests INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                cache_hits INTEGER NOT NULL,
                err_4xx INTEGER NOT NULL,
                err_5xx INTEGER NOT NULL,
                security_hits INTEGER NOT NULL,
                hll_ips BLOB NOT NULL,
                PRIMARY KEY (project_id, bucket_ts, country_code, status_class, is_bot, method)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS minute_series (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                bucket_ts INTEGER NOT NULL,
                is_bot INTEGER NOT NULL,
                requests INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                s3xx INTEGER NOT NULL DEFAULT 0,
                err_4xx INTEGER NOT NULL,
                err_5xx INTEGER NOT NULL,
                security_hits INTEGER NOT NULL,
                PRIMARY KEY (project_id, bucket_ts, is_bot)
            ) WITHOUT ROWID;

            CREATE TABLE IF NOT EXISTS entity_stats (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                day_ts INTEGER NOT NULL,
                is_bot INTEGER NOT NULL,
                kind TEXT NOT NULL,
                key TEXT NOT NULL,
                label TEXT NOT NULL,
                extra TEXT NOT NULL,
                requests INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                err_4xx INTEGER NOT NULL,
                err_5xx INTEGER NOT NULL,
                cache_hits INTEGER NOT NULL,
                PRIMARY KEY (project_id, day_ts, is_bot, kind, key)
            ) WITHOUT ROWID;

            CREATE INDEX IF NOT EXISTS idx_entity_lookup
                ON entity_stats(project_id, kind, day_ts, is_bot);

            CREATE TABLE IF NOT EXISTS ip_stats (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                ip TEXT NOT NULL,
                requests INTEGER NOT NULL,
                bytes INTEGER NOT NULL,
                peak_rpm INTEGER NOT NULL,
                err_4xx INTEGER NOT NULL,
                err_5xx INTEGER NOT NULL,
                security_hits INTEGER NOT NULL,
                is_bot INTEGER NOT NULL,
                bot_name TEXT NOT NULL,
                country_code TEXT NOT NULL,
                country_name TEXT NOT NULL,
                city_name TEXT NOT NULL,
                asn INTEGER NOT NULL,
                as_org TEXT NOT NULL,
                top_ua TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                PRIMARY KEY (project_id, ip)
            ) WITHOUT ROWID;

            CREATE INDEX IF NOT EXISTS idx_ip_requests
                ON ip_stats(project_id, requests DESC);

            CREATE TABLE IF NOT EXISTS security_events (
                project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                bucket_ts INTEGER NOT NULL,
                category TEXT NOT NULL,
                requests INTEGER NOT NULL,
                sample_ip TEXT NOT NULL,
                sample_path TEXT NOT NULL,
                sample_status INTEGER NOT NULL,
                sample_ua TEXT NOT NULL,
                country_code TEXT NOT NULL,
                PRIMARY KEY (project_id, bucket_ts, category)
            ) WITHOUT ROWID;
            ",
        )?;

        // Backwards-compatible migration for existing databases missing `minute_series.s3xx`
        let has_s3xx: bool = {
            let mut stmt = conn.prepare("PRAGMA table_info(minute_series)")?;
            let cols: Vec<String> = stmt
                .query_map([], |r| r.get::<_, String>(1))?
                .filter_map(|r| r.ok())
                .collect();
            cols.iter().any(|c| c == "s3xx")
        };
        if !has_s3xx {
            conn.execute(
                "ALTER TABLE minute_series ADD COLUMN s3xx INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }

        Ok(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.path
    }

    pub fn list_projects(&self) -> Result<Vec<ProjectInfo>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT p.id, p.name, p.created_at, p.updated_at, p.total_requests, p.total_bytes, p.min_ts, p.max_ts,
                    (SELECT COUNT(*) FROM import_history h WHERE h.project_id = p.id) AS file_count
             FROM projects p
             ORDER BY p.updated_at DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ProjectInfo {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    created_at: r.get(2)?,
                    updated_at: r.get(3)?,
                    total_requests: r.get(4)?,
                    total_bytes: r.get(5)?,
                    min_ts: r.get(6)?,
                    max_ts: r.get(7)?,
                    file_count: r.get(8)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn create_project(&self, name: &str) -> Result<ProjectInfo> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO projects (name, created_at, updated_at) VALUES (?1, ?2, ?2)",
            params![name.trim(), now],
        )?;
        let id = conn.last_insert_rowid();
        Ok(ProjectInfo {
            id,
            name: name.trim().to_string(),
            created_at: now,
            updated_at: now,
            total_requests: 0,
            total_bytes: 0,
            min_ts: 0,
            max_ts: 0,
            file_count: 0,
        })
    }

    pub fn rename_project(&self, project_id: i64, name: &str) -> Result<()> {
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE projects SET name = ?1, updated_at = ?2 WHERE id = ?3",
            params![name.trim(), now, project_id],
        )?;
        Ok(())
    }

    pub fn delete_project(&self, project_id: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM projects WHERE id = ?1", params![project_id])?;
        Ok(())
    }

    pub fn get_import_history(&self, project_id: i64) -> Result<Vec<ImportHistoryRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, project_id, file_name, file_size, parsed_lines, skipped_lines, min_ts, max_ts, imported_at, duration_ms
             FROM import_history WHERE project_id = ?1 ORDER BY imported_at DESC",
        )?;
        let rows = stmt
            .query_map(params![project_id], |r| {
                Ok(ImportHistoryRow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    file_name: r.get(2)?,
                    file_size: r.get(3)?,
                    parsed_lines: r.get(4)?,
                    skipped_lines: r.get(5)?,
                    min_ts: r.get(6)?,
                    max_ts: r.get(7)?,
                    imported_at: r.get(8)?,
                    duration_ms: r.get(9)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Commits a full ingested batch atomically, merging into any existing project data (including HLL registers).
    pub fn commit_ingest(&self, payload: IngestCommitPayload) -> Result<()> {
        let now = Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;

        // 1. Update project summary
        tx.execute(
            "UPDATE projects
             SET total_requests = total_requests + ?1,
                 total_bytes = total_bytes + ?2,
                 min_ts = CASE WHEN min_ts = 0 OR (?3 > 0 AND ?3 < min_ts) THEN ?3 ELSE min_ts END,
                 max_ts = CASE WHEN ?4 > max_ts THEN ?4 ELSE max_ts END,
                 updated_at = ?5
             WHERE id = ?6",
            params![
                payload.total_requests,
                payload.total_bytes,
                payload.min_ts,
                payload.max_ts,
                now,
                payload.project_id
            ],
        )?;

        // 2. Import history
        {
            let mut stmt = tx.prepare(
                "INSERT INTO import_history
                 (project_id, file_name, file_size, parsed_lines, skipped_lines, min_ts, max_ts, imported_at, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            for (fname, fsize, parsed, skipped, min_t, max_t, dur) in &payload.file_records {
                stmt.execute(params![
                    payload.project_id,
                    fname,
                    fsize,
                    parsed,
                    skipped,
                    min_t,
                    max_t,
                    now,
                    dur
                ])?;
            }
        }

        // 3. Hourly cube (merge HLL if bucket already exists)
        {
            let mut sel = tx.prepare(
                "SELECT hll_ips FROM hourly_cube
                 WHERE project_id = ?1 AND bucket_ts = ?2 AND country_code = ?3
                   AND status_class = ?4 AND is_bot = ?5 AND method = ?6",
            )?;
            let mut ins = tx.prepare(
                "INSERT INTO hourly_cube
                 (project_id, bucket_ts, country_code, status_class, is_bot, method,
                  requests, bytes, cache_hits, err_4xx, err_5xx, security_hits, hll_ips)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(project_id, bucket_ts, country_code, status_class, is_bot, method)
                 DO UPDATE SET
                   requests = requests + excluded.requests,
                   bytes = bytes + excluded.bytes,
                   cache_hits = cache_hits + excluded.cache_hits,
                   err_4xx = err_4xx + excluded.err_4xx,
                   err_5xx = err_5xx + excluded.err_5xx,
                   security_hits = security_hits + excluded.security_hits,
                   hll_ips = excluded.hll_ips",
            )?;

            for row in payload.cubes {
                let mut merged_hll = row.hll;
                let existing: Option<Vec<u8>> = sel
                    .query_row(
                        params![
                            payload.project_id,
                            row.bucket_ts,
                            row.country_code,
                            row.status_class,
                            row.is_bot,
                            row.method
                        ],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(prev) = existing {
                    merged_hll.merge_bytes(&prev);
                }
                ins.execute(params![
                    payload.project_id,
                    row.bucket_ts,
                    row.country_code,
                    row.status_class,
                    row.is_bot,
                    row.method,
                    row.requests,
                    row.bytes,
                    row.cache_hits,
                    row.err_4xx,
                    row.err_5xx,
                    row.security_hits,
                    merged_hll.as_bytes()
                ])?;
            }
        }

        // 4. Minute series
        {
            let mut stmt = tx.prepare(
                "INSERT INTO minute_series
                 (project_id, bucket_ts, is_bot, requests, bytes, s3xx, err_4xx, err_5xx, security_hits)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(project_id, bucket_ts, is_bot)
                 DO UPDATE SET
                   requests = requests + excluded.requests,
                   bytes = bytes + excluded.bytes,
                   s3xx = s3xx + excluded.s3xx,
                   err_4xx = err_4xx + excluded.err_4xx,
                   err_5xx = err_5xx + excluded.err_5xx,
                   security_hits = security_hits + excluded.security_hits",
            )?;
            for m in payload.minutes {
                stmt.execute(params![
                    payload.project_id,
                    m.bucket_ts,
                    m.is_bot,
                    m.requests,
                    m.bytes,
                    m.s3xx,
                    m.err_4xx,
                    m.err_5xx,
                    m.security_hits
                ])?;
            }
        }

        // 5. Entity stats
        {
            let mut stmt = tx.prepare(
                "INSERT INTO entity_stats
                 (project_id, day_ts, is_bot, kind, key, label, extra, requests, bytes, err_4xx, err_5xx, cache_hits)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(project_id, day_ts, is_bot, kind, key)
                 DO UPDATE SET
                   label = CASE WHEN excluded.label != '' THEN excluded.label ELSE entity_stats.label END,
                   extra = CASE WHEN excluded.extra != '' THEN excluded.extra ELSE entity_stats.extra END,
                   requests = requests + excluded.requests,
                   bytes = bytes + excluded.bytes,
                   err_4xx = err_4xx + excluded.err_4xx,
                   err_5xx = err_5xx + excluded.err_5xx,
                   cache_hits = cache_hits + excluded.cache_hits",
            )?;
            for e in payload.entities {
                stmt.execute(params![
                    payload.project_id,
                    e.day_ts,
                    e.is_bot,
                    e.kind,
                    e.key,
                    e.label,
                    e.extra,
                    e.requests,
                    e.bytes,
                    e.err_4xx,
                    e.err_5xx,
                    e.cache_hits
                ])?;
            }
        }

        // 6. IP stats
        {
            let mut stmt = tx.prepare(
                "INSERT INTO ip_stats
                 (project_id, ip, requests, bytes, peak_rpm, err_4xx, err_5xx, security_hits,
                  is_bot, bot_name, country_code, country_name, city_name, asn, as_org, top_ua, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
                 ON CONFLICT(project_id, ip)
                 DO UPDATE SET
                   requests = requests + excluded.requests,
                   bytes = bytes + excluded.bytes,
                   peak_rpm = MAX(peak_rpm, excluded.peak_rpm),
                   err_4xx = err_4xx + excluded.err_4xx,
                   err_5xx = err_5xx + excluded.err_5xx,
                   security_hits = security_hits + excluded.security_hits,
                   first_seen = MIN(first_seen, excluded.first_seen),
                   last_seen = MAX(last_seen, excluded.last_seen)",
            )?;
            for ip in payload.ips {
                stmt.execute(params![
                    payload.project_id,
                    ip.ip,
                    ip.requests,
                    ip.bytes,
                    ip.peak_rpm,
                    ip.err_4xx,
                    ip.err_5xx,
                    ip.security_hits,
                    ip.is_bot,
                    ip.bot_name,
                    ip.country_code,
                    ip.country_name,
                    ip.city_name,
                    ip.asn,
                    ip.as_org,
                    ip.top_ua,
                    ip.first_seen,
                    ip.last_seen
                ])?;
            }
        }

        // 7. Security events
        {
            let mut stmt = tx.prepare(
                "INSERT INTO security_events
                 (project_id, bucket_ts, category, requests, sample_ip, sample_path, sample_status, sample_ua, country_code)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(project_id, bucket_ts, category)
                 DO UPDATE SET
                   requests = requests + excluded.requests",
            )?;
            for ev in payload.security_events {
                stmt.execute(params![
                    payload.project_id,
                    ev.bucket_ts,
                    ev.category,
                    ev.requests,
                    ev.sample_ip,
                    ev.sample_path,
                    ev.sample_status,
                    ev.sample_ua,
                    ev.country_code
                ])?;
            }
        }

        tx.commit()?;
        Ok(())
    }

    /// Re-maps GeoIP info (Country, City, ASN) on stored IP statistics using the latest GeoIP database.
    pub fn remap_project_geoip(&self, project_id: i64, geoip: &GeoIpManager) -> Result<usize> {
        let mut conn = self.conn.lock().unwrap();
        let ips: Vec<String> = {
            let mut stmt = conn.prepare("SELECT ip FROM ip_stats WHERE project_id = ?1")?;
            let rows = stmt
                .query_map(params![project_id], |r| r.get(0))?
                .collect::<std::result::Result<Vec<String>, _>>()?;
            rows
        };

        let mut updated = 0usize;
        let tx = conn.transaction()?;
        {
            let mut upd = tx.prepare(
                "UPDATE ip_stats
                 SET country_code = ?1, country_name = ?2, city_name = ?3, asn = ?4, as_org = ?5
                 WHERE project_id = ?6 AND ip = ?7",
            )?;
            geoip.with_readers(|city_r, asn_r| -> Result<()> {
                for ip_str in &ips {
                    let info = if let Ok(addr) = ip_str.parse() {
                        crate::geoip::lookup_with_readers(addr, city_r, asn_r)
                    } else {
                        crate::geoip::GeoLookupResult::unknown()
                    };
                    upd.execute(params![
                        info.country_code,
                        info.country_name,
                        info.city_name,
                        info.asn as i64,
                        info.as_org,
                        project_id,
                        ip_str
                    ])?;
                    updated += 1;
                }
                Ok(())
            })?;
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Executes comprehensive Cloudflare-grade analytics query across all dimensions with full filter support.
    pub fn query_dashboard(&self, filter: &AnalyticsFilter) -> Result<DashboardResponse> {
        let conn = self.conn.lock().unwrap();

        let bot_filter: Option<i32> = match filter.bot_mode.as_deref() {
            Some("human") => Some(0),
            Some("bot") => Some(1),
            _ => None,
        };
        let country_filter = filter
            .country
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "ALL");
        let status_filter = filter
            .status_class
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "ALL");
        let method_filter = filter
            .method
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "ALL");
        let search_filter = filter.search.as_deref().filter(|s| !s.trim().is_empty());

        // Project bounds
        let (proj_min_ts, proj_max_ts): (i64, i64) = conn
            .query_row(
                "SELECT min_ts, max_ts FROM projects WHERE id = ?1",
                params![filter.project_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));

        let start_ts = filter.start_ts.unwrap_or(0);
        let end_ts = filter.end_ts.unwrap_or(i64::MAX);

        // Build country name lookup map from entity_stats
        let mut country_names: FxHashMap<String, String> = FxHashMap::default();
        {
            let mut stmt = conn.prepare(
                "SELECT key, MAX(label) FROM entity_stats WHERE project_id = ?1 AND kind = 'country' GROUP BY key",
            )?;
            let rows = stmt.query_map(params![filter.project_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for r in rows.flatten() {
                country_names.insert(r.0, r.1);
            }
        }

        // Available filter options (unfiltered by country/method so user can switch freely)
        let mut available_countries: Vec<CountryOption> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT country_code, SUM(requests) AS reqs
                 FROM hourly_cube
                 WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                 GROUP BY country_code ORDER BY reqs DESC LIMIT 120",
            )?;
            let rows = stmt.query_map(params![filter.project_id, start_ts, end_ts], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for r in rows.flatten() {
                let name = country_names
                    .get(&r.0)
                    .cloned()
                    .unwrap_or_else(|| r.0.clone());
                available_countries.push(CountryOption {
                    code: r.0,
                    name,
                    requests: r.1,
                });
            }
        }

        let mut available_methods: Vec<String> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT method, SUM(requests) AS reqs
                 FROM hourly_cube WHERE project_id = ?1
                 GROUP BY method ORDER BY reqs DESC LIMIT 20",
            )?;
            let rows = stmt.query_map(params![filter.project_id], |r| r.get::<_, String>(0))?;
            for r in rows.flatten() {
                available_methods.push(r);
            }
        }

        // Scan hourly_cube with active filters -> compute Overview, Timeseries, Status Classes, Methods, Countries
        let mut total_requests = 0i64;
        let mut total_bytes = 0i64;
        let mut cache_hits = 0i64;
        let mut error_4xx = 0i64;
        let mut error_5xx = 0i64;
        let mut bot_requests = 0i64;
        let mut security_hits = 0i64;
        let mut min_seen = i64::MAX;
        let mut max_seen = 0i64;
        let mut global_hll = HyperLogLog::new();

        // Accumulators
        struct BucketAcc {
            requests: i64,
            bytes: i64,
            s2xx: i64,
            s3xx: i64,
            s4xx: i64,
            s5xx: i64,
            bot_requests: i64,
            security_hits: i64,
            hll: HyperLogLog,
        }

        let mut hourly_map: FxHashMap<i64, BucketAcc> = FxHashMap::default();
        let mut status_class_map: FxHashMap<String, (i64, i64)> = FxHashMap::default();
        let mut method_map: FxHashMap<String, (i64, i64)> = FxHashMap::default();
        let mut country_map: FxHashMap<String, (i64, i64, i64, i64, i64)> = FxHashMap::default();

        {
            let mut stmt = conn.prepare(
                "SELECT bucket_ts, country_code, status_class, is_bot, method,
                        requests, bytes, cache_hits, err_4xx, err_5xx, security_hits, hll_ips
                 FROM hourly_cube
                 WHERE project_id = ?1
                   AND bucket_ts >= ?2 AND bucket_ts <= ?3
                   AND (?4 IS NULL OR is_bot = ?4)
                   AND (?5 IS NULL OR country_code = ?5)
                   AND (?6 IS NULL OR status_class = ?6)
                   AND (?7 IS NULL OR method = ?7)",
            )?;

            let mut rows = stmt.query(params![
                filter.project_id,
                start_ts,
                end_ts,
                bot_filter,
                country_filter,
                status_filter,
                method_filter
            ])?;

            while let Some(r) = rows.next()? {
                let bucket_ts: i64 = r.get(0)?;
                let cc: String = r.get(1)?;
                let sc: String = r.get(2)?;
                let is_bot: i32 = r.get(3)?;
                let method: String = r.get(4)?;
                let reqs: i64 = r.get(5)?;
                let bytes: i64 = r.get(6)?;
                let chits: i64 = r.get(7)?;
                let e4: i64 = r.get(8)?;
                let e5: i64 = r.get(9)?;
                let sec: i64 = r.get(10)?;
                let hll_blob: Vec<u8> = r.get(11)?;

                total_requests += reqs;
                total_bytes += bytes;
                cache_hits += chits;
                error_4xx += e4;
                error_5xx += e5;
                if is_bot != 0 {
                    bot_requests += reqs;
                }
                security_hits += sec;
                if bucket_ts < min_seen {
                    min_seen = bucket_ts;
                }
                if bucket_ts > max_seen {
                    max_seen = bucket_ts;
                }
                global_hll.merge_bytes(&hll_blob);

                let b = hourly_map.entry(bucket_ts).or_insert_with(|| BucketAcc {
                    requests: 0,
                    bytes: 0,
                    s2xx: 0,
                    s3xx: 0,
                    s4xx: 0,
                    s5xx: 0,
                    bot_requests: 0,
                    security_hits: 0,
                    hll: HyperLogLog::new(),
                });
                b.requests += reqs;
                b.bytes += bytes;
                match sc.as_str() {
                    "2xx" => b.s2xx += reqs,
                    "3xx" => b.s3xx += reqs,
                    "4xx" => b.s4xx += reqs,
                    "5xx" => b.s5xx += reqs,
                    _ => {}
                }
                if is_bot != 0 {
                    b.bot_requests += reqs;
                }
                b.security_hits += sec;
                b.hll.merge_bytes(&hll_blob);

                let sc_ent = status_class_map.entry(sc).or_insert((0, 0));
                sc_ent.0 += reqs;
                sc_ent.1 += bytes;

                let m_ent = method_map.entry(method).or_insert((0, 0));
                m_ent.0 += reqs;
                m_ent.1 += bytes;

                let c_ent = country_map.entry(cc).or_insert((0, 0, 0, 0, 0));
                c_ent.0 += reqs;
                c_ent.1 += bytes;
                c_ent.2 += e4;
                c_ent.3 += e5;
                c_ent.4 += chits;
            }
        }

        let effective_min = if min_seen == i64::MAX {
            proj_min_ts
        } else {
            min_seen.max(proj_min_ts)
        };
        let effective_max = if max_seen == 0 {
            proj_max_ts
        } else {
            max_seen.min(proj_max_ts.max(max_seen))
        };
        let span_secs = (effective_max - effective_min).max(1) as f64;

        // Determine peak RPM from minute_series
        let peak_rpm: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(m_reqs), 0) FROM (
                    SELECT SUM(requests) AS m_reqs FROM minute_series
                    WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                      AND (?4 IS NULL OR is_bot = ?4)
                    GROUP BY bucket_ts
                 )",
                params![filter.project_id, start_ts, end_ts, bot_filter],
                |r| r.get(0),
            )
            .unwrap_or(0);

        // Always compute accurate HLL-based visitor timeseries (hourly, or daily when span > 45 days)
        // so that Unique Visitors never collapses to 0 even when main timeseries uses 1-minute resolution.
        let (visitor_granularity, visitor_timeseries) = if span_secs > 45.0 * 86400.0 {
            let mut daily_hll: FxHashMap<i64, HyperLogLog> = FxHashMap::default();
            for (&ts, b) in &hourly_map {
                let day_ts = ts - ts.rem_euclid(86400);
                daily_hll
                    .entry(day_ts)
                    .or_insert_with(HyperLogLog::new)
                    .merge(&b.hll);
            }
            let mut keys: Vec<i64> = daily_hll.keys().copied().collect();
            keys.sort_unstable();
            let pts = keys
                .into_iter()
                .map(|ts| VisitorTimePoint {
                    ts,
                    unique_visitors: daily_hll[&ts].count(),
                })
                .collect();
            ("day".to_string(), pts)
        } else {
            let mut keys: Vec<i64> = hourly_map.keys().copied().collect();
            keys.sort_unstable();
            let pts = keys
                .into_iter()
                .map(|ts| VisitorTimePoint {
                    ts,
                    unique_visitors: hourly_map[&ts].hll.count(),
                })
                .collect();
            ("hour".to_string(), pts)
        };

        // Decide timeseries granularity:
        // If span <= 6 hours and no country/status/method cube filter -> use 1-minute resolution!
        // If span > 45 days -> roll up hourly into daily buckets!
        let has_cube_dim_filter =
            country_filter.is_some() || status_filter.is_some() || method_filter.is_some();

        let (granularity, timeseries) = if !has_cube_dim_filter && span_secs <= 6.0 * 3600.0 && total_requests > 0 {
            let mut stmt = conn.prepare(
                "SELECT bucket_ts, SUM(requests), SUM(bytes), SUM(s3xx), SUM(err_4xx), SUM(err_5xx),
                        SUM(CASE WHEN is_bot != 0 THEN requests ELSE 0 END), SUM(security_hits)
                 FROM minute_series
                 WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                   AND (?4 IS NULL OR is_bot = ?4)
                 GROUP BY bucket_ts ORDER BY bucket_ts ASC",
            )?;
            let mut pts = Vec::new();
            let mut rows = stmt.query(params![filter.project_id, start_ts, end_ts, bot_filter])?;
            while let Some(r) = rows.next()? {
                let reqs: i64 = r.get(1)?;
                let s3: i64 = r.get(3)?;
                let e4: i64 = r.get(4)?;
                let e5: i64 = r.get(5)?;
                let ok = (reqs - s3 - e4 - e5).max(0);
                pts.push(TimePoint {
                    ts: r.get(0)?,
                    requests: reqs,
                    unique_visitors: 0,
                    bytes: r.get(2)?,
                    s2xx: ok,
                    s3xx: s3,
                    s4xx: e4,
                    s5xx: e5,
                    bot_requests: r.get(6)?,
                    security_hits: r.get(7)?,
                });
            }
            ("minute".to_string(), pts)
        } else if span_secs > 45.0 * 86400.0 {
            let mut daily_map: FxHashMap<i64, BucketAcc> = FxHashMap::default();
            for (ts, b) in hourly_map {
                let day_ts = ts - ts.rem_euclid(86400);
                let d = daily_map.entry(day_ts).or_insert_with(|| BucketAcc {
                    requests: 0,
                    bytes: 0,
                    s2xx: 0,
                    s3xx: 0,
                    s4xx: 0,
                    s5xx: 0,
                    bot_requests: 0,
                    security_hits: 0,
                    hll: HyperLogLog::new(),
                });
                d.requests += b.requests;
                d.bytes += b.bytes;
                d.s2xx += b.s2xx;
                d.s3xx += b.s3xx;
                d.s4xx += b.s4xx;
                d.s5xx += b.s5xx;
                d.bot_requests += b.bot_requests;
                d.security_hits += b.security_hits;
                d.hll.merge(&b.hll);
            }
            let mut keys: Vec<i64> = daily_map.keys().copied().collect();
            keys.sort_unstable();
            let pts = keys
                .into_iter()
                .map(|ts| {
                    let b = &daily_map[&ts];
                    TimePoint {
                        ts,
                        requests: b.requests,
                        unique_visitors: b.hll.count(),
                        bytes: b.bytes,
                        s2xx: b.s2xx,
                        s3xx: b.s3xx,
                        s4xx: b.s4xx,
                        s5xx: b.s5xx,
                        bot_requests: b.bot_requests,
                        security_hits: b.security_hits,
                    }
                })
                .collect();
            ("day".to_string(), pts)
        } else {
            let mut keys: Vec<i64> = hourly_map.keys().copied().collect();
            keys.sort_unstable();
            let pts = keys
                .into_iter()
                .map(|ts| {
                    let b = &hourly_map[&ts];
                    TimePoint {
                        ts,
                        requests: b.requests,
                        unique_visitors: b.hll.count(),
                        bytes: b.bytes,
                        s2xx: b.s2xx,
                        s3xx: b.s3xx,
                        s4xx: b.s4xx,
                        s5xx: b.s5xx,
                        bot_requests: b.bot_requests,
                        security_hits: b.security_hits,
                    }
                })
                .collect();
            ("hour".to_string(), pts)
        };

        let overview = OverviewMetrics {
            total_requests,
            unique_visitors: global_hll.count(),
            total_bytes,
            cache_hits,
            cache_rate: if total_requests > 0 {
                (cache_hits as f64 / total_requests as f64) * 100.0
            } else {
                0.0
            },
            error_4xx,
            error_5xx,
            error_rate: if total_requests > 0 {
                ((error_4xx + error_5xx) as f64 / total_requests as f64) * 100.0
            } else {
                0.0
            },
            bot_requests,
            bot_share: if total_requests > 0 {
                (bot_requests as f64 / total_requests as f64) * 100.0
            } else {
                0.0
            },
            security_hits,
            min_ts: effective_min,
            max_ts: effective_max,
            avg_rps: total_requests as f64 / span_secs,
            peak_rpm,
        };

        // Sorted breakdown vectors
        let mut status_classes: Vec<KeyCount> = status_class_map
            .into_iter()
            .map(|(key, (requests, bytes))| KeyCount {
                key,
                requests,
                bytes,
            })
            .collect();
        status_classes.sort_by(|a, b| a.key.cmp(&b.key));

        let mut methods: Vec<KeyCount> = method_map
            .into_iter()
            .map(|(key, (requests, bytes))| KeyCount {
                key,
                requests,
                bytes,
            })
            .collect();
        methods.sort_by(|a, b| b.requests.cmp(&a.requests));

        let mut countries: Vec<EntityRow> = country_map
            .into_iter()
            .map(|(code, (reqs, bytes, e4, e5, chits))| {
                let label = country_names
                    .get(&code)
                    .cloned()
                    .unwrap_or_else(|| code.clone());
                EntityRow {
                    key: code,
                    label,
                    extra: String::new(),
                    requests: reqs,
                    bytes,
                    err_4xx: e4,
                    err_5xx: e5,
                    cache_hits: chits,
                }
            })
            .collect();
        countries.sort_by(|a, b| b.requests.cmp(&a.requests));

        // Day bounds for entity_stats
        let day_start = if start_ts > 0 {
            start_ts - start_ts.rem_euclid(86400)
        } else {
            0
        };
        let day_end = if end_ts < i64::MAX {
            end_ts - end_ts.rem_euclid(86400) + 86400
        } else {
            i64::MAX
        };

        let search_like = search_filter.map(|s| format!("%{}%", s.trim().to_ascii_lowercase()));

        let query_entity = |kind: &str, limit: i64, apply_search: bool, order_errors: bool| -> Result<Vec<EntityRow>> {
            let order_clause = if order_errors {
                "(SUM(err_4xx) + SUM(err_5xx)) DESC, SUM(requests) DESC"
            } else {
                "SUM(requests) DESC"
            };
            let where_err = if order_errors {
                "HAVING (SUM(err_4xx) + SUM(err_5xx)) > 0"
            } else {
                ""
            };
            let sql = format!(
                "SELECT key, MAX(label), MAX(extra), SUM(requests), SUM(bytes), SUM(err_4xx), SUM(err_5xx), SUM(cache_hits)
                 FROM entity_stats
                 WHERE project_id = ?1 AND kind = ?2
                   AND day_ts >= ?3 AND day_ts <= ?4
                   AND (?5 IS NULL OR is_bot = ?5)
                   AND (?6 IS NULL OR LOWER(key) LIKE ?6 OR LOWER(label) LIKE ?6)
                 GROUP BY key
                 {}
                 ORDER BY {}
                 LIMIT ?7",
                where_err, order_clause
            );
            let mut stmt = conn.prepare(&sql)?;
            let s_param = if apply_search {
                search_like.as_deref()
            } else {
                None
            };
            let rows = stmt
                .query_map(
                    params![
                        filter.project_id,
                        kind,
                        day_start,
                        day_end,
                        bot_filter,
                        s_param,
                        limit
                    ],
                    |r| {
                        Ok(EntityRow {
                            key: r.get(0)?,
                            label: r.get(1)?,
                            extra: r.get(2)?,
                            requests: r.get(3)?,
                            bytes: r.get(4)?,
                            err_4xx: r.get(5)?,
                            err_5xx: r.get(6)?,
                            cache_hits: r.get(7)?,
                        })
                    },
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        };

        let status_codes = query_entity("status", 30, false, false)?;
        let protocols = query_entity("protocol", 15, false, false)?;
        let vhosts = query_entity("vhost", 30, false, false)?;
        let cities = query_entity("city", 50, true, false)?;
        let asns = query_entity("asn", 50, true, false)?;
        let paths = query_entity("path", 100, true, false)?;
        let error_paths = query_entity("path", 50, true, true)?;
        let content_types = query_entity("ext", 20, false, false)?;
        let referers = query_entity("referer_domain", 50, true, false)?;
        let referer_urls = query_entity("referer_url", 50, true, false)?;
        let browsers = query_entity("browser", 20, false, false)?;
        let oses = query_entity("os", 20, false, false)?;
        let devices = query_entity("device", 10, false, false)?;
        let user_agents = query_entity("ua", 50, true, false)?;
        let bots = query_entity("bot", 50, true, false)?;
        let bot_categories = query_entity("bot_cat", 20, false, false)?;

        // Security events
        let mut security_categories = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT category, SUM(requests) AS reqs
                 FROM security_events
                 WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                   AND (?4 IS NULL OR country_code = ?4)
                 GROUP BY category ORDER BY reqs DESC",
            )?;
            let rows = stmt.query_map(
                params![filter.project_id, start_ts, end_ts, country_filter],
                |r| {
                    Ok(SecurityCategoryRow {
                        category: r.get(0)?,
                        requests: r.get(1)?,
                    })
                },
            )?;
            for r in rows.flatten() {
                security_categories.push(r);
            }
        }

        let mut security_timeseries = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT bucket_ts, SUM(requests)
                 FROM security_events
                 WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                   AND (?4 IS NULL OR country_code = ?4)
                 GROUP BY bucket_ts ORDER BY bucket_ts ASC",
            )?;
            let rows = stmt.query_map(
                params![filter.project_id, start_ts, end_ts, country_filter],
                |r| {
                    Ok(SecurityTimePoint {
                        ts: r.get(0)?,
                        requests: r.get(1)?,
                    })
                },
            )?;
            for r in rows.flatten() {
                security_timeseries.push(r);
            }
        }

        let mut security_samples = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT bucket_ts, category, requests, sample_ip, sample_path, sample_status, sample_ua, country_code
                 FROM security_events
                 WHERE project_id = ?1 AND bucket_ts >= ?2 AND bucket_ts <= ?3
                   AND (?4 IS NULL OR country_code = ?4)
                   AND (?5 IS NULL OR LOWER(sample_path) LIKE ?5 OR LOWER(sample_ip) LIKE ?5 OR LOWER(category) LIKE ?5)
                 ORDER BY requests DESC, bucket_ts DESC
                 LIMIT 80",
            )?;
            let rows = stmt.query_map(
                params![
                    filter.project_id,
                    start_ts,
                    end_ts,
                    country_filter,
                    search_like.as_deref()
                ],
                |r| {
                    Ok(SecuritySampleRow {
                        bucket_ts: r.get(0)?,
                        category: r.get(1)?,
                        requests: r.get(2)?,
                        sample_ip: r.get(3)?,
                        sample_path: r.get(4)?,
                        sample_status: r.get(5)?,
                        sample_ua: r.get(6)?,
                        country_code: r.get(7)?,
                    })
                },
            )?;
            for r in rows.flatten() {
                security_samples.push(r);
            }
        }

        // Top IPs & Suspicious / High-Rate IPs
        let query_ips = |suspicious_only: bool, limit: i64| -> Result<Vec<IpStatRow>> {
            let extra_where = if suspicious_only {
                "AND (security_hits > 0 OR peak_rpm >= 60 OR (requests >= 20 AND (err_4xx + err_5xx) * 2 >= requests))"
            } else {
                ""
            };
            let order_by = if suspicious_only {
                "security_hits DESC, peak_rpm DESC, (err_4xx + err_5xx) DESC, requests DESC"
            } else {
                "requests DESC"
            };
            let sql = format!(
                "SELECT ip, requests, bytes, peak_rpm, err_4xx, err_5xx, security_hits,
                        is_bot, bot_name, country_code, country_name, city_name, asn, as_org, top_ua, first_seen, last_seen
                 FROM ip_stats
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR is_bot = ?2)
                   AND (?3 IS NULL OR country_code = ?3)
                   AND (?4 IS NULL OR LOWER(ip) LIKE ?4 OR LOWER(as_org) LIKE ?4 OR LOWER(city_name) LIKE ?4)
                   {}
                 ORDER BY {}
                 LIMIT ?5",
                extra_where, order_by
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(
                    params![
                        filter.project_id,
                        bot_filter,
                        country_filter,
                        search_like.as_deref(),
                        limit
                    ],
                    |r| {
                        Ok(IpStatRow {
                            ip: r.get(0)?,
                            requests: r.get(1)?,
                            bytes: r.get(2)?,
                            peak_rpm: r.get(3)?,
                            err_4xx: r.get(4)?,
                            err_5xx: r.get(5)?,
                            security_hits: r.get(6)?,
                            is_bot: r.get::<_, i32>(7)? != 0,
                            bot_name: r.get(8)?,
                            country_code: r.get(9)?,
                            country_name: r.get(10)?,
                            city_name: r.get(11)?,
                            asn: r.get(12)?,
                            as_org: r.get(13)?,
                            top_ua: r.get(14)?,
                            first_seen: r.get(15)?,
                            last_seen: r.get(16)?,
                        })
                    },
                )?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        };

        let top_ips = query_ips(false, 100)?;
        let suspicious_ips = query_ips(true, 100)?;

        Ok(DashboardResponse {
            overview,
            granularity,
            timeseries,
            visitor_granularity,
            visitor_timeseries,
            status_classes,
            status_codes,
            methods,
            protocols,
            vhosts,
            countries,
            cities,
            asns,
            paths,
            error_paths,
            content_types,
            referers,
            referer_urls,
            browsers,
            oses,
            devices,
            user_agents,
            bots,
            bot_categories,
            security_categories,
            security_timeseries,
            security_samples,
            top_ips,
            suspicious_ips,
            available_countries,
            available_methods,
        })
    }
}
