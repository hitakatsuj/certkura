//! CertKura バックエンドライブラリ。
//!
//! P0 段階ではアプリ骨格・モジュール分割・データモデル・JSON 永続化基盤を提供する。

pub mod chain_verify;
pub mod csv_export;
pub mod ct;
pub mod runner;
pub mod store;
pub mod tls_fetch;
pub mod x509;

use serde::Serialize;
#[cfg(feature = "tauri-app")]
use store::AppStore;
use store::{AppSettings, CorruptBackupInfo, TargetsStore};

/// フロントエンド起動時に返す初期状態情報。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapInfo {
    /// データ保存先ディレクトリ（Windows: `%LOCALAPPDATA%\CertKura`）。
    pub data_dir: String,
    /// 読み込み済み FQDN 一覧。
    pub targets_store: TargetsStore,
    /// 読み込み済みアプリ設定。
    pub settings: AppSettings,
    /// 起動時の破損ファイル退避通知一覧。
    pub recovery_notices: Vec<CorruptBackupInfo>,
}

/// 起動時の保存先パス解決・初期データ読み込み（破損時は自動退避リカバリ）を行うコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn get_bootstrap_info() -> Result<BootstrapInfo, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let targets_outcome = app_store.load_targets().map_err(|e| e.to_string())?;
    let settings_outcome = app_store.load_settings().map_err(|e| e.to_string())?;

    let mut recovery_notices = Vec::new();
    if let Some(info) = targets_outcome.recovered_from_corrupt {
        recovery_notices.push(info);
    }
    if let Some(info) = settings_outcome.recovered_from_corrupt {
        recovery_notices.push(info);
    }

    Ok(BootstrapInfo {
        data_dir: app_store.paths().base_dir().to_string_lossy().into_owned(),
        targets_store: targets_outcome.data,
        settings: settings_outcome.data,
        recovery_notices,
    })
}

#[cfg(feature = "tauri-app")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![get_bootstrap_info])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
