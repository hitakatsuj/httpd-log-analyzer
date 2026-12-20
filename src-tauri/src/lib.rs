mod classifier;
mod db;
mod geoip;
mod hll;
mod ingest;
mod parser;
mod paths;

use crate::db::{AnalyticsFilter, DashboardResponse, Database, ImportHistoryRow, ProjectInfo};
use crate::geoip::{GeoIpManager, GeoIpStatus};
use crate::ingest::IngestSummary;
use crate::paths::AppPaths;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};

pub struct AppState {
    pub paths: AppPaths,
    pub db: Arc<Database>,
    pub geoip: GeoIpManager,
    pub ingest_cancel: Mutex<Option<Arc<AtomicBool>>>,
}

#[derive(Serialize)]
pub struct AppInfo {
    pub version: String,
    pub base_dir: String,
    pub geoip_dir: String,
    pub db_path: String,
    pub cpu_threads: usize,
    pub using_appdata_fallback: bool,
}

#[tauri::command]
fn get_app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        base_dir: state.paths.base_dir.to_string_lossy().to_string(),
        geoip_dir: state.paths.geoip_dir.to_string_lossy().to_string(),
        db_path: state.db.db_path().to_string_lossy().to_string(),
        cpu_threads: rayon::current_num_threads(),
        using_appdata_fallback: state.paths.using_appdata_fallback,
    }
}

#[tauri::command]
fn list_projects(state: State<'_, AppState>) -> Result<Vec<ProjectInfo>, String> {
    state.db.list_projects().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_project(state: State<'_, AppState>, name: String) -> Result<ProjectInfo, String> {
    if name.trim().is_empty() {
        return Err("プロジェクト名を入力してください".to_string());
    }
    state.db.create_project(&name).map_err(|e| e.to_string())
}

#[tauri::command]
fn rename_project(state: State<'_, AppState>, project_id: i64, name: String) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("プロジェクト名を入力してください".to_string());
    }
    state
        .db
        .rename_project(project_id, &name)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_project(state: State<'_, AppState>, project_id: i64) -> Result<(), String> {
    state
        .db
        .delete_project(project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_import_history(
    state: State<'_, AppState>,
    project_id: i64,
) -> Result<Vec<ImportHistoryRow>, String> {
    state
        .db
        .get_import_history(project_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ingest_log_files(
    app: AppHandle,
    state: State<'_, AppState>,
    project_id: i64,
    paths: Vec<String>,
) -> Result<IngestSummary, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut guard = state.ingest_cancel.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Err("別のログ解析処理が実行中です".to_string());
        }
        *guard = Some(cancel.clone());
    }

    let db = state.db.clone();
    let geoip = state.geoip.clone();

    let res = tokio::task::spawn_blocking(move || {
        ingest::ingest_files(&app, &db, &geoip, project_id, paths, cancel)
    })
    .await
    .map_err(|e| format!("解析スレッドエラー: {}", e))?;

    {
        let mut guard = state.ingest_cancel.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    res.map_err(|e| e.to_string())
}

#[tauri::command]
fn cancel_ingest(state: State<'_, AppState>) -> bool {
    let guard = state.ingest_cancel.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(flag) = guard.as_ref() {
        flag.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

#[tauri::command]
async fn query_dashboard(
    state: State<'_, AppState>,
    filter: AnalyticsFilter,
) -> Result<DashboardResponse, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.query_dashboard(&filter))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_geoip_status(state: State<'_, AppState>) -> GeoIpStatus {
    state.geoip.status()
}

#[tauri::command]
async fn update_geoip_online(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GeoIpStatus, String> {
    state
        .geoip
        .update_from_dbip(&app)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn import_geoip_file(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<(String, GeoIpStatus), String> {
    let geoip = state.geoip.clone();
    tokio::task::spawn_blocking(move || geoip.import_manual_file(&PathBuf::from(file_path)))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn remap_project_geoip(
    state: State<'_, AppState>,
    project_id: i64,
) -> Result<usize, String> {
    let db = state.db.clone();
    let geoip = state.geoip.clone();
    tokio::task::spawn_blocking(move || db.remap_project_geoip(project_id, &geoip))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn test_geoip_lookup(state: State<'_, AppState>, ip: String) -> serde_json::Value {
    let res = state.geoip.lookup(&ip);
    serde_json::json!({
        "ip": ip,
        "country_code": res.country_code,
        "country_name": res.country_name,
        "city_name": res.city_name,
        "lat": res.lat,
        "lon": res.lon,
        "asn": res.asn,
        "as_org": res.as_org
    })
}

#[cfg(windows)]
fn show_fatal_error_dialog(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut std::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    let wide_title: Vec<u16> = OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let wide_msg: Vec<u16> = OsStr::new(message)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    const MB_ICONERROR: u32 = 0x0000_0010;
    const MB_OK: u32 = 0x0000_0000;
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide_msg.as_ptr(),
            wide_title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_fatal_error_dialog(title: &str, message: &str) {
    eprintln!("{}: {}", title, message);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let paths = AppPaths::resolve();
    let db = match Database::open(&paths.db_path) {
        Ok(db) => Arc::new(db),
        Err(e) => {
            show_fatal_error_dialog(
                "httpd Log Analyzer - 起動エラー",
                &format!(
                    "データベースを初期化できませんでした。\n\n保存先: {}\n詳細: {}\n\n書き込み権限のあるフォルダに配置して再度お試しください。",
                    paths.db_path.display(),
                    e
                ),
            );
            std::process::exit(1);
        }
    };
    let geoip = GeoIpManager::new(paths.geoip_dir.clone(), paths.bundled_geoip_dir.clone());

    let state = AppState {
        paths,
        db,
        geoip,
        ingest_cancel: Mutex::new(None),
    };

    if let Err(e) = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            list_projects,
            create_project,
            rename_project,
            delete_project,
            get_import_history,
            ingest_log_files,
            cancel_ingest,
            query_dashboard,
            get_geoip_status,
            update_geoip_online,
            import_geoip_file,
            remap_project_geoip,
            test_geoip_lookup,
        ])
        .run(tauri::generate_context!())
    {
        show_fatal_error_dialog(
            "httpd Log Analyzer - 起動エラー",
            &format!("アプリケーションの起動に失敗しました。\n\n詳細: {}", e),
        );
        std::process::exit(1);
    }
}
