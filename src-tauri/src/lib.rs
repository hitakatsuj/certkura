//! CertKura バックエンドライブラリ。
//!
//! P0〜P2a 段階ではアプリ骨格・モジュール分割・TLS/X.509/チェーン検証・JSON 永続化基盤・
//! 資格情報ストア抽象化（Windows Credential Manager 移行）・保存系 Tauri コマンドを提供する。

pub mod chain_verify;
pub mod commands;
pub mod credentials;
pub mod csv_export;
pub mod ct;
pub mod runner;
pub mod store;
pub mod tls_fetch;
pub mod x509;

pub use commands::BootstrapInfo;

#[cfg(feature = "tauri-app")]
use commands::{
    ResultsLoadResponse, SaveSettingsRequest, SettingsLoadResponse, TargetsLoadResponse,
};
#[cfg(feature = "tauri-app")]
use credentials::default_credential_store;
#[cfg(feature = "tauri-app")]
use store::{AppStore, CheckResultsSnapshot, PublicAppSettings, SaveResultsRequest, TargetsStore};

/// 起動時の保存先パス解決・初期データ読み込み・平文プロキシPW移行を行うコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn get_bootstrap_info() -> Result<BootstrapInfo, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let creds = default_credential_store();
    commands::get_bootstrap_info_with(&app_store, creds.as_ref())
}

/// 対象一覧（`targets.json`）を読み込むコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn load_targets() -> Result<TargetsLoadResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::load_targets_with(&app_store)
}

/// 対象一覧（`targets.json`）を保存するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn save_targets(targets_store: TargetsStore) -> Result<(), String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::save_targets_with(&app_store, targets_store)
}

/// アプリ設定（`settings.json`、パスワード除外済み）を読み込むコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn load_settings() -> Result<SettingsLoadResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let creds = default_credential_store();
    commands::load_settings_with(&app_store, creds.as_ref())
}

/// アプリ設定とプロキシパスワード（Credential Manager）を保存するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn save_settings(request: SaveSettingsRequest) -> Result<PublicAppSettings, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let creds = default_credential_store();
    commands::save_settings_with(&app_store, creds.as_ref(), request)
}

/// 最終チェック結果を読み込むコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn load_results() -> Result<ResultsLoadResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::load_results_with(&app_store)
}

/// 最終チェック結果を保存するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn save_results(request: SaveResultsRequest) -> Result<CheckResultsSnapshot, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::save_results_with(&app_store, request)
}

#[cfg(feature = "tauri-app")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_info,
            load_targets,
            save_targets,
            load_settings,
            save_settings,
            load_results,
            save_results
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
