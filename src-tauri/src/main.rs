#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    httpd_log_analyzer_lib::run();
}
