use anyhow::{anyhow, Context, Result};
use chrono::{Datelike, Utc};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use maxminddb::{geoip2, Reader};
use serde::Serialize;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tauri::{AppHandle, Emitter};

/// Safety limits for GeoIP downloads and manual imports.
pub const MAX_GEOIP_COMPRESSED_BYTES: u64 = 200 * 1024 * 1024; // 200 MB
pub const MAX_GEOIP_UNCOMPRESSED_BYTES: u64 = 500 * 1024 * 1024; // 500 MB
const CONNECT_TIMEOUT_SECS: u64 = 30;
const TOTAL_TIMEOUT_SECS: u64 = 600;
const ALLOWED_DBIP_HOST: &str = "download.db-ip.com";

#[derive(Debug, Clone)]
pub struct GeoLookupResult {
    pub country_code: String,
    pub country_name: String,
    pub city_name: String,
    pub lat: f64,
    pub lon: f64,
    pub asn: u32,
    pub as_org: String,
}

impl GeoLookupResult {
    pub fn unknown() -> Self {
        Self {
            country_code: "ZZ".to_string(),
            country_name: "Unknown".to_string(),
            city_name: "Unknown".to_string(),
            lat: 0.0,
            lon: 0.0,
            asn: 0,
            as_org: "Unknown".to_string(),
        }
    }

    pub fn private_net() -> Self {
        Self {
            country_code: "LOCAL".to_string(),
            country_name: "Private Network".to_string(),
            city_name: "Local / LAN".to_string(),
            lat: 0.0,
            lon: 0.0,
            asn: 0,
            as_org: "Private / Local Network".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoDbFileInfo {
    pub loaded: bool,
    pub file_path: String,
    pub file_size: u64,
    pub database_type: String,
    pub build_epoch: u64,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoIpStatus {
    pub geoip_dir: String,
    pub city: GeoDbFileInfo,
    pub asn: GeoDbFileInfo,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoUpdateProgress {
    pub stage: String,
    pub message: String,
    pub percent: f64,
}

struct LoadedDb {
    reader: Reader<Vec<u8>>,
    path: PathBuf,
    file_size: u64,
}

struct GeoIpInner {
    city: Option<LoadedDb>,
    asn: Option<LoadedDb>,
}

/// RAII guard to ensure exclusive execution of GeoIP update/import operations.
struct UpdateGuard {
    flag: Arc<AtomicBool>,
}

impl UpdateGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Result<Self> {
        if flag
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(anyhow!("GeoIPデータベースの更新または読み込みが既に実行中です"));
        }
        Ok(Self { flag: flag.clone() })
    }
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct GeoIpManager {
    geoip_dir: PathBuf,
    bundled_geoip_dir: Option<PathBuf>,
    inner: Arc<RwLock<GeoIpInner>>,
    updating: Arc<AtomicBool>,
}

impl GeoIpManager {
    pub fn new(geoip_dir: PathBuf, bundled_geoip_dir: Option<PathBuf>) -> Self {
        let mgr = Self {
            geoip_dir,
            bundled_geoip_dir,
            inner: Arc::new(RwLock::new(GeoIpInner {
                city: None,
                asn: None,
            })),
            updating: Arc::new(AtomicBool::new(false)),
        };
        mgr.reload();
        mgr
    }

    pub fn geoip_dir(&self) -> &Path {
        &self.geoip_dir
    }

    /// Scans GeoIP folder(s) and loads the best available City/Country and ASN `.mmdb` files.
    /// If a bundled read-only folder exists, it is scanned first so updated files in `geoip_dir` take precedence.
    pub fn reload(&self) {
        let mut city_db: Option<LoadedDb> = None;
        let mut asn_db: Option<LoadedDb> = None;

        let mut search_dirs = Vec::new();
        if let Some(bundled) = &self.bundled_geoip_dir {
            search_dirs.push(bundled.clone());
        }
        search_dirs.push(self.geoip_dir.clone());

        for dir in search_dirs {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                let mut mmdbs: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|x| x.path()))
                    .filter(|p| {
                        p.is_file()
                            && p.extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.eq_ignore_ascii_case("mmdb"))
                                .unwrap_or(false)
                    })
                    .collect();
                mmdbs.sort();

                for path in mmdbs {
                    if let Ok(loaded) = load_mmdb_file(&path) {
                        let db_type = loaded.reader.metadata.database_type.to_ascii_lowercase();
                        let fname = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_ascii_lowercase();

                        if db_type.contains("asn") || fname.contains("asn") {
                            asn_db = Some(loaded);
                        } else if db_type.contains("city") || fname.contains("city") {
                            city_db = Some(loaded);
                        } else if city_db.is_none()
                            && (db_type.contains("country") || fname.contains("country"))
                        {
                            city_db = Some(loaded);
                        }
                    }
                }
            }
        }

        if let Ok(mut guard) = self.inner.write() {
            guard.city = city_db;
            guard.asn = asn_db;
        }
    }

    pub fn status(&self) -> GeoIpStatus {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        GeoIpStatus {
            geoip_dir: self.geoip_dir.to_string_lossy().to_string(),
            city: db_info(&guard.city),
            asn: db_info(&guard.asn),
        }
    }

    /// Fast read-only snapshot lookup.
    pub fn lookup(&self, ip_str: &str) -> GeoLookupResult {
        let ip: IpAddr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => return GeoLookupResult::unknown(),
        };
        if is_private_ip(&ip) {
            return GeoLookupResult::private_net();
        }
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        lookup_with_readers(
            ip,
            guard.city.as_ref().map(|d| &d.reader),
            guard.asn.as_ref().map(|d| &d.reader),
        )
    }

    /// Runs a batch function holding a single shared read lock over the GeoIP readers (ideal for Rayon workers).
    pub fn with_readers<F, R>(&self, f: F) -> R
    where
        F: FnOnce(Option<&Reader<Vec<u8>>>, Option<&Reader<Vec<u8>>>) -> R,
    {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f(
            guard.city.as_ref().map(|d| &d.reader),
            guard.asn.as_ref().map(|d| &d.reader),
        )
    }

    /// Imports a user-provided `.mmdb` or `.mmdb.gz` file with size limits, streaming temp write,
    /// zero extra clone validation, auto-detection of City/Country vs ASN, and hot-reload.
    pub fn import_manual_file(&self, source_path: &Path) -> Result<(String, GeoIpStatus)> {
        let _guard = UpdateGuard::try_acquire(&self.updating)?;

        let file_name = source_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("custom.mmdb")
            .to_ascii_lowercase();

        let src_meta = std::fs::metadata(source_path).context("指定ファイルを開けませんでした")?;
        let tmp_path = self.geoip_dir.join(format!("import_{}.mmdb.tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp_path);

        let write_result = if file_name.ends_with(".gz") {
            if src_meta.len() > MAX_GEOIP_COMPRESSED_BYTES {
                return Err(anyhow!(
                    "圧縮ファイルサイズが上限 ({} MB) を超えています",
                    MAX_GEOIP_COMPRESSED_BYTES / (1024 * 1024)
                ));
            }
            decompress_gzip_bounded_to_file(source_path, &tmp_path, MAX_GEOIP_UNCOMPRESSED_BYTES)
        } else {
            if src_meta.len() > MAX_GEOIP_UNCOMPRESSED_BYTES {
                return Err(anyhow!(
                    "MMDBファイルサイズが上限 ({} MB) を超えています",
                    MAX_GEOIP_UNCOMPRESSED_BYTES / (1024 * 1024)
                ));
            }
            copy_bounded_to_file(source_path, &tmp_path, MAX_GEOIP_UNCOMPRESSED_BYTES)
        };

        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }

        // Validate without cloning the whole buffer
        let reader = match Reader::open_readfile(&tmp_path) {
            Ok(r) => r,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(anyhow!("有効なMMDBファイルではありません: {}", e));
            }
        };

        let db_type_raw = reader.metadata.database_type.clone();
        let db_type = db_type_raw.to_ascii_lowercase();
        let (target_name, kind_label) = if db_type.contains("asn") {
            ("dbip-asn-lite.mmdb", "ASNデータベース")
        } else if db_type.contains("city") {
            ("dbip-city-lite.mmdb", "Cityデータベース")
        } else if db_type.contains("country") {
            ("dbip-city-lite.mmdb", "Countryデータベース")
        } else {
            drop(reader);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(anyhow!("未対応のMMDB種別です: {}", db_type_raw));
        };
        drop(reader);

        let target_path = self.geoip_dir.join(target_name);
        if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(anyhow!("MMDBファイルの配置に失敗しました: {}", e));
        }

        self.reload();
        Ok((
            format!("{} ({}) を適用しました", kind_label, db_type_raw),
            self.status(),
        ))
    }

    /// Downloads the latest DB-IP Lite City + ASN databases (current month, falling back to previous month),
    /// streams to temporary files with strict host/TLS/size limits, validates database_type without cloning,
    /// replaces existing files atomically, and hot-reloads.
    pub async fn update_from_dbip(&self, app: &AppHandle) -> Result<GeoIpStatus> {
        let _guard = UpdateGuard::try_acquire(&self.updating)?;

        let now = Utc::now();
        let cur_ym = format!("{:04}-{:02}", now.year(), now.month());
        let prev_month = if now.month() == 1 {
            format!("{:04}-12", now.year() - 1)
        } else {
            format!("{:04}-{:02}", now.year(), now.month() - 1)
        };

        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("リダイレクト回数が上限を超えました");
            }
            let is_allowed = {
                let url = attempt.url();
                url.scheme() == "https" && url.host_str() == Some(ALLOWED_DBIP_HOST)
            };
            if !is_allowed {
                let bad_url = attempt.url().as_str().to_string();
                return attempt.error(format!("許可されていないリダイレクト先です: {}", bad_url));
            }
            attempt.follow()
        });

        let client = reqwest::Client::builder()
            .user_agent("httpd-log-analyzer/1.0")
            .https_only(true)
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(TOTAL_TIMEOUT_SECS))
            .redirect(redirect_policy)
            .build()?;

        let targets = [
            ("city", "dbip-city-lite.mmdb", "City Lite", 0.0, 75.0),
            ("asn", "dbip-asn-lite.mmdb", "ASN Lite", 75.0, 20.0),
        ];

        for (kind, dest_file, label, base_pct, weight_pct) in targets {
            let gz_part_path = self.geoip_dir.join(format!("{}.gz.part", dest_file));
            let tmp_mmdb_path = self.geoip_dir.join(format!("{}.tmp", dest_file));
            let _ = std::fs::remove_file(&gz_part_path);
            let _ = std::fs::remove_file(&tmp_mmdb_path);

            let mut used_ym: Option<String> = None;

            for ym in [&cur_ym, &prev_month] {
                let url = format!(
                    "https://{}/free/dbip-{}-lite-{}.mmdb.gz",
                    ALLOWED_DBIP_HOST, kind, ym
                );
                let _ = app.emit(
                    "geoip-update-progress",
                    GeoUpdateProgress {
                        stage: "downloading".to_string(),
                        message: format!("DB-IP {} ({}) をダウンロード中...", label, ym),
                        percent: base_pct,
                    },
                );

                let resp = client.get(&url).send().await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        if let Some(cl) = r.content_length() {
                            if cl > MAX_GEOIP_COMPRESSED_BYTES {
                                return Err(anyhow!(
                                    "DB-IP {} のダウンロードサイズが上限 ({} MB) を超えています",
                                    label,
                                    MAX_GEOIP_COMPRESSED_BYTES / (1024 * 1024)
                                ));
                            }
                        }
                        let total = r.content_length().unwrap_or(0);
                        let mut stream = r.bytes_stream();
                        let mut out_file = BufWriter::new(
                            File::create(&gz_part_path)
                                .context("一時ダウンロードファイルを作成できませんでした")?,
                        );
                        let mut written: u64 = 0;
                        let mut last_emit = std::time::Instant::now();

                        while let Some(chunk) = stream.next().await {
                            let c = match chunk {
                                Ok(bytes) => bytes,
                                Err(e) => {
                                    drop(out_file);
                                    let _ = std::fs::remove_file(&gz_part_path);
                                    return Err(anyhow!("ダウンロード中に通信エラーが発生しました: {}", e));
                                }
                            };
                            written = written.saturating_add(c.len() as u64);
                            if written > MAX_GEOIP_COMPRESSED_BYTES {
                                drop(out_file);
                                let _ = std::fs::remove_file(&gz_part_path);
                                return Err(anyhow!(
                                    "DB-IP {} のダウンロード量が上限 ({} MB) を超えたため中止しました（既存DBは維持されます）",
                                    label,
                                    MAX_GEOIP_COMPRESSED_BYTES / (1024 * 1024)
                                ));
                            }
                            if let Err(e) = out_file.write_all(&c) {
                                drop(out_file);
                                let _ = std::fs::remove_file(&gz_part_path);
                                return Err(e.into());
                            }
                            if total > 0 && last_emit.elapsed().as_millis() > 120 {
                                let ratio = (written as f64 / total as f64).min(1.0);
                                let _ = app.emit(
                                    "geoip-update-progress",
                                    GeoUpdateProgress {
                                        stage: "downloading".to_string(),
                                        message: format!(
                                            "DB-IP {} ({}) ダウンロード中 ({:.1} MB / {:.1} MB)",
                                            label,
                                            ym,
                                            written as f64 / 1_048_576.0,
                                            total as f64 / 1_048_576.0
                                        ),
                                        percent: base_pct + ratio * weight_pct * 0.85,
                                    },
                                );
                                last_emit = std::time::Instant::now();
                            }
                        }
                        out_file.flush()?;
                        drop(out_file);
                        used_ym = Some(ym.clone());
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => continue,
                }
            }

            let ym_ok = match used_ym {
                Some(y) => y,
                None => {
                    let _ = std::fs::remove_file(&gz_part_path);
                    return Err(anyhow!("DB-IP {} のダウンロードに失敗しました", label));
                }
            };

            let _ = app.emit(
                "geoip-update-progress",
                GeoUpdateProgress {
                    stage: "extracting".to_string(),
                    message: format!("DB-IP {} ({}) を展開・検証中...", label, ym_ok),
                    percent: base_pct + weight_pct * 0.9,
                },
            );

            // Stream decompress to temp file with size limit, validate database_type without cloning, then atomically replace.
            let dest_path = self.geoip_dir.join(dest_file);
            let expected_kind = kind.to_string();
            let gz_part_clone = gz_part_path.clone();
            let tmp_mmdb_clone = tmp_mmdb_path.clone();

            let res = tokio::task::spawn_blocking(move || -> Result<()> {
                let work = (|| -> Result<()> {
                    decompress_gzip_bounded_to_file(
                        &gz_part_clone,
                        &tmp_mmdb_clone,
                        MAX_GEOIP_UNCOMPRESSED_BYTES,
                    )?;

                    let reader = Reader::open_readfile(&tmp_mmdb_clone)
                        .map_err(|e| anyhow!("展開後のMMDB検証に失敗しました: {}", e))?;

                    validate_expected_mmdb_kind(&reader, &expected_kind)?;
                    drop(reader);

                    std::fs::rename(&tmp_mmdb_clone, &dest_path)
                        .context("更新済みMMDBファイルの配置に失敗しました")?;
                    Ok(())
                })();

                let _ = std::fs::remove_file(&gz_part_clone);
                if work.is_err() {
                    let _ = std::fs::remove_file(&tmp_mmdb_clone);
                }
                work
            })
            .await?;

            res?;
        }

        let _ = app.emit(
            "geoip-update-progress",
            GeoUpdateProgress {
                stage: "reloading".to_string(),
                message: "最新GeoIPデータベースを再読み込み中...".to_string(),
                percent: 98.0,
            },
        );

        self.reload();

        let _ = app.emit(
            "geoip-update-progress",
            GeoUpdateProgress {
                stage: "done".to_string(),
                message: "GeoIPデータベースの更新が完了しました".to_string(),
                percent: 100.0,
            },
        );

        Ok(self.status())
    }
}

fn validate_expected_mmdb_kind(reader: &Reader<Vec<u8>>, expected_kind: &str) -> Result<()> {
    let db_type = reader.metadata.database_type.to_ascii_lowercase();
    let ok = match expected_kind {
        "city" => db_type.contains("city") || db_type.contains("country"),
        "asn" => db_type.contains("asn"),
        _ => false,
    };
    if !ok {
        return Err(anyhow!(
            "期待したMMDB種別 ({}) と一致しません (取得: {})",
            expected_kind,
            reader.metadata.database_type
        ));
    }
    Ok(())
}

fn decompress_gzip_bounded_to_file(src: &Path, dst: &Path, max_bytes: u64) -> Result<()> {
    let in_file = File::open(src).context("圧縮ファイルを開けませんでした")?;
    let mut decoder = GzDecoder::new(BufReader::with_capacity(256 * 1024, in_file));
    stream_copy_bounded(&mut decoder, dst, max_bytes)
}

fn copy_bounded_to_file(src: &Path, dst: &Path, max_bytes: u64) -> Result<()> {
    let mut in_file = BufReader::with_capacity(256 * 1024, File::open(src)?);
    stream_copy_bounded(&mut in_file, dst, max_bytes)
}

fn stream_copy_bounded<R: Read>(reader: &mut R, dst: &Path, max_bytes: u64) -> Result<()> {
    let mut out_file = BufWriter::with_capacity(256 * 1024, File::create(dst)?);
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(anyhow!(
                "展開後のファイルサイズが上限 ({} MB) を超えたため中止しました（既存DBは維持されます）",
                max_bytes / (1024 * 1024)
            ));
        }
        out_file.write_all(&buf[..n])?;
    }
    out_file.flush()?;
    out_file.get_ref().sync_all()?;
    Ok(())
}

pub fn lookup_with_readers(
    ip: IpAddr,
    city_reader: Option<&Reader<Vec<u8>>>,
    asn_reader: Option<&Reader<Vec<u8>>>,
) -> GeoLookupResult {
    if is_private_ip(&ip) {
        return GeoLookupResult::private_net();
    }

    let mut res = GeoLookupResult::unknown();

    if let Some(reader) = city_reader {
        if let Ok(city) = reader.lookup::<geoip2::City>(ip) {
            if let Some(c) = city.country {
                if let Some(code) = c.iso_code {
                    res.country_code = code.to_string();
                }
                if let Some(names) = c.names {
                    if let Some(en) = names.get("en") {
                        res.country_name = (*en).to_string();
                    }
                }
            }
            if let Some(ci) = city.city {
                if let Some(names) = ci.names {
                    if let Some(en) = names.get("en") {
                        res.city_name = (*en).to_string();
                    }
                }
            }
            if let Some(loc) = city.location {
                res.lat = loc.latitude.unwrap_or(0.0);
                res.lon = loc.longitude.unwrap_or(0.0);
            }
        }
    }

    if let Some(reader) = asn_reader {
        if let Ok(asn) = reader.lookup::<geoip2::Asn>(ip) {
            if let Some(num) = asn.autonomous_system_number {
                res.asn = num;
            }
            if let Some(org) = asn.autonomous_system_organization {
                res.as_org = org.to_string();
            }
        }
    }

    res
}

fn load_mmdb_file(path: &Path) -> Result<LoadedDb> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_GEOIP_UNCOMPRESSED_BYTES {
        return Err(anyhow!("MMDB file exceeds safety size limit"));
    }
    let reader = Reader::open_readfile(path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(LoadedDb {
        reader,
        path: path.to_path_buf(),
        file_size: meta.len(),
    })
}

fn db_info(db: &Option<LoadedDb>) -> GeoDbFileInfo {
    match db {
        Some(d) => {
            let desc = d
                .reader
                .metadata
                .description
                .get("en")
                .cloned()
                .unwrap_or_default();
            GeoDbFileInfo {
                loaded: true,
                file_path: d.path.to_string_lossy().to_string(),
                file_size: d.file_size,
                database_type: d.reader.metadata.database_type.clone(),
                build_epoch: d.reader.metadata.build_epoch,
                description: desc,
            }
        }
        None => GeoDbFileInfo {
            loaded: false,
            file_path: String::new(),
            file_size: 0,
            database_type: "Not Loaded".to_string(),
            build_epoch: 0,
            description: String::new(),
        },
    }
}

#[inline]
pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn test_bounded_decompress_rejects_oversized() {
        let tmp = std::env::temp_dir().join("hla_geoip_bound_test");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let gz_path = tmp.join("big.gz");
        {
            let f = File::create(&gz_path).unwrap();
            let mut enc = GzEncoder::new(f, Compression::fast());
            let chunk = vec![b'A'; 64 * 1024];
            for _ in 0..20 {
                enc.write_all(&chunk).unwrap();
            }
            enc.finish().unwrap();
        }

        let out_path = tmp.join("out.bin");
        let err = decompress_gzip_bounded_to_file(&gz_path, &out_path, 512 * 1024).unwrap_err();
        assert!(err.to_string().contains("上限"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_update_guard_prevents_concurrent() {
        let flag = Arc::new(AtomicBool::new(false));
        let g1 = UpdateGuard::try_acquire(&flag).unwrap();
        assert!(UpdateGuard::try_acquire(&flag).is_err());
        drop(g1);
        assert!(UpdateGuard::try_acquire(&flag).is_ok());
    }
}
