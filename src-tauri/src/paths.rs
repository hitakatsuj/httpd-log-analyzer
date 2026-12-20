use std::path::{Path, PathBuf};

/// Resolves portable application directories relative to the executable.
/// In portable mode, `geoip/` and `data/` live right beside `httpd-log-analyzer.exe`.
/// If the executable directory is not writable (e.g., under `C:\Program Files`),
/// writable storage automatically falls back to `%LOCALAPPDATA%\httpd-log-analyzer`.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub base_dir: PathBuf,
    /// Writable GeoIP directory (used for saving online updates / manual imports).
    pub geoip_dir: PathBuf,
    /// Optional read-only bundled GeoIP directory beside the exe when `geoip_dir` falls back to AppData.
    pub bundled_geoip_dir: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub using_appdata_fallback: bool,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        // Parent directory traversal for `geoip/` is strictly limited to debug builds (`cargo run` / `tauri dev`).
        #[cfg(debug_assertions)]
        let base_dir = if exe_dir.join("geoip").exists() {
            exe_dir.clone()
        } else {
            let mut candidate = exe_dir.clone();
            let mut found = None;
            for _ in 0..4 {
                if candidate.join("geoip").exists() {
                    found = Some(candidate.clone());
                    break;
                }
                if !candidate.pop() {
                    break;
                }
            }
            found.unwrap_or_else(|| exe_dir.clone())
        };

        #[cfg(not(debug_assertions))]
        let base_dir = exe_dir.clone();

        let portable_geoip = base_dir.join("geoip");
        let portable_data = base_dir.join("data");

        // Test whether portable `data/` is writable; if not, fall back to %LOCALAPPDATA%\httpd-log-analyzer
        if ensure_writable_dir(&portable_data) {
            let _ = std::fs::create_dir_all(&portable_geoip);
            let geoip_writable = ensure_writable_dir(&portable_geoip);
            if geoip_writable {
                return Self {
                    db_path: portable_data.join("analytics.db"),
                    base_dir,
                    geoip_dir: portable_geoip,
                    bundled_geoip_dir: None,
                    data_dir: portable_data,
                    using_appdata_fallback: false,
                };
            }
            let appdata_geoip = local_appdata_root().join("geoip");
            let _ = std::fs::create_dir_all(&appdata_geoip);
            return Self {
                db_path: portable_data.join("analytics.db"),
                base_dir,
                geoip_dir: appdata_geoip,
                bundled_geoip_dir: Some(portable_geoip),
                data_dir: portable_data,
                using_appdata_fallback: true,
            };
        }

        let fallback_root = local_appdata_root();
        let fallback_data = fallback_root.join("data");
        let fallback_geoip = fallback_root.join("geoip");
        let _ = std::fs::create_dir_all(&fallback_data);
        let _ = std::fs::create_dir_all(&fallback_geoip);

        let bundled = if portable_geoip.exists() {
            Some(portable_geoip)
        } else {
            None
        };

        Self {
            base_dir: fallback_root,
            geoip_dir: fallback_geoip,
            bundled_geoip_dir: bundled,
            db_path: fallback_data.join("analytics.db"),
            data_dir: fallback_data,
            using_appdata_fallback: true,
        }
    }
}

fn local_appdata_root() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("httpd-log-analyzer");
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("httpd-log-analyzer");
        }
    }
    std::env::temp_dir().join("httpd-log-analyzer")
}

fn ensure_writable_dir(dir: &Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".write_test_{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}
