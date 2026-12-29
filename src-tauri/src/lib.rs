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
pub mod targets;
pub mod tls_fetch;
pub mod x509;

pub use commands::BootstrapInfo;

#[cfg(feature = "tauri-app")]
use commands::{
    BulkImportCommandResponse, BulkImportInput, CheckRunResult, ExportCsvRequest,
    ExportCsvResponse, RefreshTargetCtRequest, RefreshTargetCtResponse, ResultsLoadResponse,
    RunManager, SaveSettingsRequest, SettingsLoadResponse, StartCheckRunRequest,
    TargetsLoadResponse, ValidateTargetRequest, ValidateTargetResponse,
};
#[cfg(feature = "tauri-app")]
use credentials::default_credential_store;
#[cfg(feature = "tauri-app")]
use store::{
    AppStore, CheckResultsSnapshot, PublicAppSettings, SaveResultsRequest, TargetKind, TargetsStore,
};
#[cfg(feature = "tauri-app")]
use tauri::{Emitter as _, Manager as _};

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

/// 単一対象の FQDN・ポート入力を検証・正規化するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn validate_target_input(request: ValidateTargetRequest) -> Result<ValidateTargetResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::validate_target_input_with(&app_store, request)
}

/// テキスト／CSV（または生バイト列）から対象を一括取り込みして保存するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn bulk_import_targets(input: BulkImportInput) -> Result<BulkImportCommandResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::bulk_import_targets_with(&app_store, input)
}

/// 資格情報ストアからプロキシパスワードのみを削除するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn delete_proxy_password() -> Result<PublicAppSettings, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let creds = default_credential_store();
    commands::delete_proxy_password_with(&app_store, creds.as_ref())
}

/// 種別単位の CT 初回同意を設定へ保存するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn record_ct_consent(kind: TargetKind) -> Result<PublicAppSettings, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let creds = default_credential_store();
    commands::record_ct_consent_with(&app_store, creds.as_ref(), kind)
}

/// 一括チェックを実行し、1 件完了するごとに進捗イベント（`check:progress`）を送信するコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
async fn start_check_run(
    app: tauri::AppHandle,
    request: StartCheckRunRequest,
) -> Result<CheckRunResult, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    let run_manager = app.state::<RunManager>().inner().clone();
    let emit_app = app.clone();
    commands::execute_check_run_with(&app_store, &run_manager, request, move |payload| {
        let _ = emit_app.emit(commands::CHECK_PROGRESS_EVENT, &payload);
    })
    .await
}

/// 実行中の一括チェックをキャンセルするコマンド。
#[cfg(feature = "tauri-app")]
#[tauri::command]
fn cancel_check_run(run_manager: tauri::State<'_, RunManager>) -> Result<bool, String> {
    Ok(run_manager.inner().cancel_active().is_some())
}

/// 単一対象の CT 照合を強制再実行するコマンド（詳細ペイン「CTを再照合」ボタン用）。
#[cfg(feature = "tauri-app")]
#[tauri::command]
async fn refresh_target_ct(
    request: RefreshTargetCtRequest,
) -> Result<RefreshTargetCtResponse, String> {
    let app_store = AppStore::resolve().map_err(|e| e.to_string())?;
    commands::refresh_target_ct_with(&app_store, request).await
}

/// 現在の一覧表示を保存ダイアログ経由で BOM 付き UTF-8 CSV ファイルへ出力するコマンド。
///
/// フロントエンド側の capability を広げないため、`tauri-plugin-dialog` は Rust 側コマンド内からのみ呼び出す。
#[cfg(feature = "tauri-app")]
#[tauri::command]
async fn export_csv(
    app: tauri::AppHandle,
    request: ExportCsvRequest,
) -> Result<ExportCsvResponse, String> {
    use tauri_plugin_dialog::DialogExt as _;

    let default_name = csv_export::sanitize_export_filename(
        request.default_file_name.as_deref(),
        time::OffsetDateTime::now_utc(),
    );

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("CSVファイルの保存先を選択")
        .set_file_name(&default_name)
        .add_filter("CSV ファイル", &["csv"])
        .save_file(move |file_path| {
            let _ = tx.send(file_path);
        });

    let selected = rx.await.map_err(|_| {
        "保存ダイアログの結果を受け取れませんでした。もう一度お試しください。".to_string()
    })?;

    let Some(file_path) = selected else {
        return Ok(ExportCsvResponse::cancelled());
    };

    let path = file_path.into_path().map_err(|_| {
        "選択された保存先をローカルファイルパスとして処理できませんでした。ローカルフォルダを選択してください。"
            .to_string()
    })?;

    commands::export_csv_to_path_with(&path, &request.rows)
}

#[cfg(feature = "tauri-app")]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(RunManager::new())
        .invoke_handler(tauri::generate_handler![
            get_bootstrap_info,
            load_targets,
            save_targets,
            load_settings,
            save_settings,
            load_results,
            save_results,
            validate_target_input,
            bulk_import_targets,
            delete_proxy_password,
            record_ct_consent,
            start_check_run,
            cancel_check_run,
            refresh_target_ct,
            export_csv
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
