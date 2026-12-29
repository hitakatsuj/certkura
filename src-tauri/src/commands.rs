//! Tauri コマンド層（引数検証と `store` / `credentials` への委譲のみを担当）。
//!
//! `tauri-app` フィーチャ非有効時（Linux VM 上での `cargo test --lib --no-default-features`）でも
//! コマンド層の引数検証・委譲・平文除外・自動移行ロジックを単体テストできるよう、
//! 実処理を `*_with` 関数として分離している。

use crate::credentials::{
    migrate_legacy_proxy_password, ProxyCredentialStore, ProxyPasswordMigrationStatus,
};
use crate::runner::{CheckRunner, RunnerConfig};
use crate::store::models::{
    CURRENT_SCHEMA_VERSION, DEFAULT_CT_CACHE_RETENTION_DAYS, DEFAULT_TLS_PORT,
};
use crate::store::{
    AppSettings, AppStore, CertSnapshot, CheckResultsSnapshot, CorruptBackupInfo, CtConsentByKind,
    ManualProxySettings, PublicAppSettings, PublicManualProxySettings, SaveResultsRequest,
    TargetKind, TargetResultUpdate, TargetsStore,
};
use crate::targets::{
    normalize_target_input, normalize_target_key, parse_bulk_targets, parse_bulk_targets_bytes,
    BulkImportResult,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// CT キャッシュ保持日数の最大許容値。
const MAX_CT_CACHE_RETENTION_DAYS: u32 = 3650;
/// 全体タイムアウトの最大許容値（秒）。
const MAX_TIMEOUT_SECS: u64 = 300;
/// 同時実行並列数の最大許容値。
const MAX_CONCURRENCY: usize = 50;
/// 進捗通知に使用する Tauri イベント名。
pub const CHECK_PROGRESS_EVENT: &str = "check:progress";

/// フロントエンド起動時に返す初期状態情報（プロキシパスワードは完全に除外）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapInfo {
    /// データ保存先ディレクトリ（Windows: `%LOCALAPPDATA%\CertKura`）。
    pub data_dir: String,
    /// 読み込み済み FQDN 一覧。
    pub targets_store: TargetsStore,
    /// 読み込み済みアプリ設定（パスワード除外済み、`proxyPasswordConfigured` を含む）。
    pub settings: PublicAppSettings,
    /// 起動時の破損ファイル退避通知一覧。
    pub recovery_notices: Vec<CorruptBackupInfo>,
    /// 起動時の平文プロキシパスワード自動移行結果。
    pub proxy_password_migration: ProxyPasswordMigrationStatus,
}

/// FQDN 一覧読み込みコマンドの戻り値。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetsLoadResponse {
    /// 読み込み済み FQDN 一覧。
    pub targets_store: TargetsStore,
    /// 破損ファイルから退避リカバリした場合の情報。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_from_corrupt: Option<CorruptBackupInfo>,
}

/// 設定読み込みコマンドの戻り値（プロキシパスワードは完全に除外）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsLoadResponse {
    /// パスワード除外済みのアプリ設定。
    pub settings: PublicAppSettings,
    /// 破損ファイルから退避リカバリした場合の情報。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_from_corrupt: Option<CorruptBackupInfo>,
    /// 起動・読み込み時の平文パスワード自動移行状態。
    pub proxy_password_migration: ProxyPasswordMigrationStatus,
}

/// 最終チェック結果読み込みコマンドの戻り値。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResultsLoadResponse {
    /// 最終チェック結果一覧と最終実行日時。
    pub results: CheckResultsSnapshot,
    /// 破損ファイルから退避リカバリした場合の情報。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered_from_corrupt: Option<CorruptBackupInfo>,
}

/// プロキシパスワード更新操作の指定。
#[derive(Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProxyPasswordUpdate {
    /// 既存のパスワードをそのまま維持する。
    #[default]
    Keep,
    /// 新しいパスワードを資格情報ストアへ保存する。
    Set { password: String },
    /// 資格情報ストアからパスワードを削除する。
    Clear,
}

impl fmt::Debug for ProxyPasswordUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => f.write_str("ProxyPasswordUpdate::Keep"),
            Self::Set { .. } => f
                .debug_struct("ProxyPasswordUpdate::Set")
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Clear => f.write_str("ProxyPasswordUpdate::Clear"),
        }
    }
}

/// 設定保存コマンドのリクエスト。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsRequest {
    /// スキーマバージョン（省略時は現行バージョンを使用）。
    #[serde(default)]
    pub schema_version: Option<u32>,
    /// 手動プロキシ設定（パスワードは含まない）。
    #[serde(default)]
    pub manual_proxy: Option<PublicManualProxySettings>,
    /// CT キャッシュ保持日数（1〜3650 日）。
    pub ct_cache_retention_days: u32,
    /// プロキシ認証パスワードの更新指示（既定: 変更なし）。
    #[serde(default)]
    pub proxy_password: ProxyPasswordUpdate,
    /// 全体タイムアウト（秒、1〜300。省略時は既存設定を維持）。
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// 同時実行並列数（1〜50。省略時は既存設定を維持）。
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    /// CT マスタースイッチ（省略時は既存設定を維持）。
    #[serde(default)]
    pub ct_master_enabled: Option<bool>,
    /// 種別単位の CT 初回同意記録（省略時は既存設定を維持）。
    #[serde(default)]
    pub ct_consent_by_kind: Option<CtConsentByKind>,
}

impl Default for SaveSettingsRequest {
    fn default() -> Self {
        Self {
            schema_version: None,
            manual_proxy: None,
            ct_cache_retention_days: DEFAULT_CT_CACHE_RETENTION_DAYS,
            proxy_password: ProxyPasswordUpdate::Keep,
            timeout_secs: None,
            max_concurrency: None,
            ct_master_enabled: None,
            ct_consent_by_kind: None,
        }
    }
}

/// 対象入力の検証リクエスト（追加・編集モーダル用）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateTargetRequest {
    /// 入力された FQDN（または IP）。
    pub fqdn: String,
    /// 入力されたポート文字列（空の場合は 443）。
    pub port: String,
    /// 編集中の対象 ID（重複判定から自身を除外する）。
    #[serde(default)]
    pub editing_id: Option<String>,
}

/// 対象入力の検証レスポンス。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateTargetResponse {
    /// 入力が有効かどうか。
    pub ok: bool,
    /// 正規化済み FQDN（有効時）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_fqdn: Option<String>,
    /// 正規化済みポート番号（有効時）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_port: Option<u16>,
    /// FQDN 欄のエラー理由。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn_error: Option<String>,
    /// ポート欄のエラー理由。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_error: Option<String>,
}

/// 一括取り込みコマンドの入力種別（テキスト貼り付け / ファイル生バイト列）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum BulkImportInput {
    /// テキストエリアへの貼り付け文字列。
    Text { text: String },
    /// ファイル選択で読み込んだ生バイト列（非 UTF-8 検出用）。
    Bytes { bytes: Vec<u8> },
}

/// 一括取り込みコマンドの戻り値。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkImportCommandResponse {
    /// D2a パーサーの取り込み結果（件数・除去内訳・不正行理由）。
    pub result: BulkImportResult,
    /// 反映後の対象ストア一覧。
    pub targets_store: TargetsStore,
}

/// 一括チェック実行コマンドのリクエスト。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartCheckRunRequest {
    /// フロントエンドが発行する実行世代 ID（遅延イベント破棄用）。
    pub run_id: String,
    /// 対象を絞る場合のターゲット ID 一覧（未指定時は全対象）。
    #[serde(default)]
    pub target_ids: Option<Vec<String>>,
}

/// Tauri イベント（`check:progress`）でフロントエンドへ通知する 1 件分の進捗ペイロード。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckProgressEventPayload {
    /// 実行世代 ID。
    pub run_id: String,
    /// 完了済み件数。
    pub completed: usize,
    /// 実行対象全体の件数。
    pub total: usize,
    /// 完了した対象 ID。
    pub target_id: String,
    /// キャンセル中断されたか。
    pub cancelled: bool,
    /// 取得されたスナップショット。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<CertSnapshot>,
}

/// 一括チェック実行コマンドの完了結果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckRunResult {
    /// 実行世代 ID。
    pub run_id: String,
    /// キャンセルにより中断されたか。
    pub cancelled: bool,
    /// 実行開始日時（RFC 3339）。
    pub started_at: String,
    /// 実行終了日時（RFC 3339）。
    pub finished_at: String,
    /// 対象全件数。
    pub total: usize,
    /// 完了した（保存対象の）結果件数。
    pub completed_count: usize,
    /// `save_results` へそのまま渡せる完了済みスナップショット更新一覧。
    pub updates: Vec<TargetResultUpdate>,
}

#[derive(Debug)]
struct ActiveRun {
    run_id: String,
    cancel: CancellationToken,
}

/// 実行中のチェックジョブを管理し、二重実行防止とキャンセル伝播を担う。
#[derive(Debug, Default, Clone)]
pub struct RunManager {
    active: Arc<Mutex<Option<ActiveRun>>>,
}

impl RunManager {
    /// 新しい [`RunManager`] を作成する。
    pub fn new() -> Self {
        Self::default()
    }

    /// 新しい実行を登録し、キャンセルトークンを返す。既に実行中ならエラーを返す。
    pub fn start_run(&self, run_id: String) -> Result<CancellationToken, String> {
        let trimmed = run_id.trim();
        if trimmed.is_empty() {
            return Err("runId が空です".to_string());
        }
        let mut guard = self
            .active
            .lock()
            .map_err(|_| "実行状態ロックの取得に失敗しました".to_string())?;
        if guard.is_some() {
            return Err("すでに確認が実行中です".to_string());
        }
        let cancel = CancellationToken::new();
        *guard = Some(ActiveRun {
            run_id: trimmed.to_string(),
            cancel: cancel.clone(),
        });
        Ok(cancel)
    }

    /// 実行中のジョブがあればキャンセルを発火させ、その `run_id` を返す。
    pub fn cancel_active(&self) -> Option<String> {
        let guard = self.active.lock().ok()?;
        let active = guard.as_ref()?;
        active.cancel.cancel();
        Some(active.run_id.clone())
    }

    /// 指定 `run_id` の実行登録を解除する。
    pub fn finish_run(&self, run_id: &str) {
        if let Ok(mut guard) = self.active.lock()
            && guard.as_ref().is_some_and(|a| a.run_id == run_id)
        {
            *guard = None;
        }
    }

    /// 現在実行中かどうかを返す。
    pub fn is_running(&self) -> bool {
        self.active
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false)
    }
}

struct ActiveRunGuard<'a> {
    manager: &'a RunManager,
    run_id: String,
}

impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        self.manager.finish_run(&self.run_id);
    }
}

/// 起動時の初期データ読み込みおよび平文プロキシパスワード自動移行を実行する。
pub fn get_bootstrap_info_with(
    app_store: &AppStore,
    creds: &dyn ProxyCredentialStore,
) -> Result<BootstrapInfo, String> {
    let targets_outcome = app_store.load_targets().map_err(|e| e.to_string())?;
    let settings_outcome = app_store.load_settings().map_err(|e| e.to_string())?;

    let mut recovery_notices = Vec::new();
    if let Some(info) = targets_outcome.recovered_from_corrupt {
        recovery_notices.push(info);
    }
    if let Some(info) = settings_outcome.recovered_from_corrupt {
        recovery_notices.push(info);
    }

    let migration_outcome = migrate_legacy_proxy_password(app_store, settings_outcome.data, creds);
    let public_settings = PublicAppSettings::from_settings(
        &migration_outcome.settings,
        migration_outcome.proxy_password_configured,
    );

    Ok(BootstrapInfo {
        data_dir: app_store.paths().base_dir().to_string_lossy().into_owned(),
        targets_store: targets_outcome.data,
        settings: public_settings,
        recovery_notices,
        proxy_password_migration: migration_outcome.migration,
    })
}

/// 対象一覧（`targets.json`）を読み込む。
pub fn load_targets_with(app_store: &AppStore) -> Result<TargetsLoadResponse, String> {
    let outcome = app_store.load_targets().map_err(|e| e.to_string())?;
    Ok(TargetsLoadResponse {
        targets_store: outcome.data,
        recovered_from_corrupt: outcome.recovered_from_corrupt,
    })
}

/// 引数検証のうえ対象一覧（`targets.json`）を保存する。
pub fn save_targets_with(
    app_store: &AppStore,
    targets_store: TargetsStore,
) -> Result<(), String> {
    validate_targets_store(&targets_store)?;
    app_store
        .save_targets(&targets_store)
        .map_err(|e| e.to_string())
}

/// アプリ設定を読み込む（平文パスワードが残存していれば自動移行し、返却値からパスワードを除外）。
pub fn load_settings_with(
    app_store: &AppStore,
    creds: &dyn ProxyCredentialStore,
) -> Result<SettingsLoadResponse, String> {
    let outcome = app_store.load_settings().map_err(|e| e.to_string())?;
    let migration_outcome = migrate_legacy_proxy_password(app_store, outcome.data, creds);
    let public_settings = PublicAppSettings::from_settings(
        &migration_outcome.settings,
        migration_outcome.proxy_password_configured,
    );

    Ok(SettingsLoadResponse {
        settings: public_settings,
        recovered_from_corrupt: outcome.recovered_from_corrupt,
        proxy_password_migration: migration_outcome.migration,
    })
}

/// 引数検証のうえアプリ設定とプロキシパスワード（資格情報ストア）を保存する。
pub fn save_settings_with(
    app_store: &AppStore,
    creds: &dyn ProxyCredentialStore,
    request: SaveSettingsRequest,
) -> Result<PublicAppSettings, String> {
    validate_save_settings_request(&request)?;

    let existing = app_store.load_settings().map_err(|e| e.to_string())?;

    match &request.proxy_password {
        ProxyPasswordUpdate::Keep => {
            // 未移行の平文パスワードが settings.json に残っている場合、上書き保存で消失させないため
            // 先に資格情報ストアへの移行を試みる。移行できない場合は設定保存を中断する。
            if let Some(legacy_pw) = existing
                .data
                .manual_proxy
                .as_ref()
                .and_then(|p| p.password.as_deref())
                .filter(|pw| !pw.is_empty())
            {
                creds.set_proxy_password(legacy_pw).map_err(|e| {
                    format!(
                        "未移行のプロキシパスワードを資格情報ストアへ移行できないため設定を保存できません: {e}"
                    )
                })?;
            }
        }
        ProxyPasswordUpdate::Set { password } => {
            creds
                .set_proxy_password(password)
                .map_err(|e| e.to_string())?;
        }
        ProxyPasswordUpdate::Clear => {
            creds.delete_proxy_password().map_err(|e| e.to_string())?;
        }
    }

    let settings = AppSettings {
        schema_version: request.schema_version.unwrap_or(CURRENT_SCHEMA_VERSION),
        manual_proxy: request.manual_proxy.map(|mp| ManualProxySettings {
            host: mp.host.trim().to_string(),
            port: mp.port,
            username: mp.username.filter(|u| !u.is_empty()),
            password: None,
        }),
        ct_cache_retention_days: request.ct_cache_retention_days,
        timeout_secs: request.timeout_secs.unwrap_or(existing.data.timeout_secs),
        max_concurrency: request
            .max_concurrency
            .unwrap_or(existing.data.max_concurrency),
        ct_master_enabled: request
            .ct_master_enabled
            .unwrap_or(existing.data.ct_master_enabled),
        ct_consent_by_kind: request
            .ct_consent_by_kind
            .unwrap_or(existing.data.ct_consent_by_kind),
    };

    app_store
        .save_settings(&settings)
        .map_err(|e| e.to_string())?;

    let configured = match &request.proxy_password {
        ProxyPasswordUpdate::Set { .. } => true,
        ProxyPasswordUpdate::Clear => false,
        ProxyPasswordUpdate::Keep => creds.has_proxy_password().unwrap_or(false),
    };

    Ok(PublicAppSettings::from_settings(&settings, configured))
}

/// 資格情報ストア（および旧設定に残存する平文）からプロキシパスワードのみを削除する。
pub fn delete_proxy_password_with(
    app_store: &AppStore,
    creds: &dyn ProxyCredentialStore,
) -> Result<PublicAppSettings, String> {
    creds.delete_proxy_password().map_err(|e| e.to_string())?;

    let mut existing = app_store.load_settings().map_err(|e| e.to_string())?.data;
    let had_legacy = existing
        .manual_proxy
        .as_ref()
        .and_then(|p| p.password.as_ref())
        .is_some();
    if had_legacy {
        if let Some(proxy) = existing.manual_proxy.as_mut() {
            proxy.password = None;
        }
        app_store
            .save_settings(&existing)
            .map_err(|e| e.to_string())?;
    }

    Ok(PublicAppSettings::from_settings(&existing, false))
}

/// 種別単位の CT 初回同意を設定ファイルへ記録する。
pub fn record_ct_consent_with(
    app_store: &AppStore,
    creds: &dyn ProxyCredentialStore,
    kind: TargetKind,
) -> Result<PublicAppSettings, String> {
    if kind == TargetKind::Standard {
        return Err("通常種別では CT 照合は利用できません".to_string());
    }

    let mut existing = app_store.load_settings().map_err(|e| e.to_string())?.data;
    if let Some(legacy_pw) = existing
        .manual_proxy
        .as_ref()
        .and_then(|p| p.password.as_deref())
        .filter(|pw| !pw.is_empty())
    {
        creds.set_proxy_password(legacy_pw).map_err(|e| {
            format!(
                "未移行のプロキシパスワードを資格情報ストアへ移行できないため設定を保存できません: {e}"
            )
        })?;
        if let Some(proxy) = existing.manual_proxy.as_mut() {
            proxy.password = None;
        }
    }

    match kind {
        TargetKind::Internal => existing.ct_consent_by_kind.internal = true,
        TargetKind::Cloudflare => existing.ct_consent_by_kind.cloudflare = true,
        TargetKind::Standard => unreachable!(),
    }

    app_store
        .save_settings(&existing)
        .map_err(|e| e.to_string())?;

    let configured = creds.has_proxy_password().unwrap_or(false);
    Ok(PublicAppSettings::from_settings(&existing, configured))
}

/// 単一対象の FQDN・ポート入力を Rust 側（`targets` モジュール）の正規化・検証規則で検査する。
pub fn validate_target_input_with(
    app_store: &AppStore,
    request: ValidateTargetRequest,
) -> Result<ValidateTargetResponse, String> {
    let port_trimmed = request.port.trim();
    let parsed_port: Result<u16, String> = if port_trimmed.is_empty() {
        Ok(DEFAULT_TLS_PORT)
    } else {
        match port_trimmed.parse::<u16>() {
            Ok(p) if p > 0 => Ok(p),
            _ => Err("ポート番号は 1〜65535 の整数で指定してください".to_string()),
        }
    };

    let mut port_error = parsed_port.as_ref().err().cloned();
    let mut fqdn_error: Option<String> = None;
    let mut normalized_fqdn: Option<String> = None;
    let mut normalized_port: Option<u16> = None;

    let fqdn_trimmed = request.fqdn.trim();
    match normalize_target_input(fqdn_trimmed) {
        Err(err) => {
            fqdn_error = Some(err.to_string());
        }
        Ok(norm) => {
            let explicit_port_in_fqdn = has_explicit_port(fqdn_trimmed);
            if let Ok(port_field_val) = parsed_port {
                let final_port = if explicit_port_in_fqdn {
                    if port_trimmed.is_empty()
                        || port_field_val == DEFAULT_TLS_PORT
                        || port_field_val == norm.port
                    {
                        norm.port
                    } else {
                        fqdn_error = Some(
                            "FQDN 欄とポート欄に異なるポート番号が指定されています。ポート欄のみに入力してください"
                                .to_string(),
                        );
                        port_field_val
                    }
                } else {
                    port_field_val
                };

                if fqdn_error.is_none() && port_error.is_none() {
                    let store = app_store.load_targets().map_err(|e| e.to_string())?.data;
                    let editing_id = request.editing_id.as_deref();
                    let target_key = (norm.fqdn.clone(), final_port);
                    let duplicated = store.targets.iter().any(|entry| {
                        editing_id != Some(entry.id.as_str())
                            && normalize_target_key(&entry.fqdn, entry.port) == target_key
                    });
                    if duplicated {
                        fqdn_error = Some(format!(
                            "{}:{} はすでに登録されています",
                            norm.fqdn, final_port
                        ));
                    } else {
                        normalized_fqdn = Some(norm.fqdn);
                        normalized_port = Some(final_port);
                    }
                }
            }
        }
    }

    if fqdn_error.is_some() || port_error.is_some() {
        if port_error.is_none() && fqdn_error.is_some() {
            // ポート自体は問題なし
        }
        return Ok(ValidateTargetResponse {
            ok: false,
            normalized_fqdn: None,
            normalized_port: None,
            fqdn_error,
            port_error: port_error.take(),
        });
    }

    Ok(ValidateTargetResponse {
        ok: true,
        normalized_fqdn,
        normalized_port,
        fqdn_error: None,
        port_error: None,
    })
}

/// D2a の一括取り込みパーサーを実行し、有効な対象を `targets.json` へ追記保存する。
pub fn bulk_import_targets_with(
    app_store: &AppStore,
    input: BulkImportInput,
) -> Result<BulkImportCommandResponse, String> {
    let mut store = app_store.load_targets().map_err(|e| e.to_string())?.data;
    let result = match input {
        BulkImportInput::Text { text } => parse_bulk_targets(&text, &store.targets),
        BulkImportInput::Bytes { bytes } => {
            parse_bulk_targets_bytes(&bytes, &store.targets).map_err(|e| e.to_string())?
        }
    };

    if !result.imported.is_empty() {
        store.targets.extend(result.imported.iter().cloned());
        app_store.save_targets(&store).map_err(|e| e.to_string())?;
    }

    Ok(BulkImportCommandResponse {
        result,
        targets_store: store,
    })
}

/// 保存済み設定と対象一覧を使って一括チェックを実行し、進捗コールバックへ通知する。
pub async fn execute_check_run_with<F>(
    app_store: &AppStore,
    run_manager: &RunManager,
    request: StartCheckRunRequest,
    on_progress: F,
) -> Result<CheckRunResult, String>
where
    F: FnMut(CheckProgressEventPayload) + Send,
{
    let settings = app_store.load_settings().map_err(|e| e.to_string())?.data;
    let config = RunnerConfig {
        max_concurrency: settings.max_concurrency.clamp(1, MAX_CONCURRENCY),
        timeout: Duration::from_secs(settings.timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
        settings,
        ..RunnerConfig::default()
    };
    execute_check_run_with_config(app_store, run_manager, config, request, on_progress).await
}

/// ランナー設定を明示指定して一括チェックを実行する（テスト差し替え対応）。
pub async fn execute_check_run_with_config<F>(
    app_store: &AppStore,
    run_manager: &RunManager,
    config: RunnerConfig,
    request: StartCheckRunRequest,
    mut on_progress: F,
) -> Result<CheckRunResult, String>
where
    F: FnMut(CheckProgressEventPayload) + Send,
{
    let run_id = request.run_id.trim().to_string();
    let cancel = run_manager.start_run(run_id.clone())?;
    let _guard = ActiveRunGuard {
        manager: run_manager,
        run_id: run_id.clone(),
    };

    let targets_store = app_store.load_targets().map_err(|e| e.to_string())?.data;
    let selected_targets = match request.target_ids {
        Some(ids) if !ids.is_empty() => {
            let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
            targets_store
                .targets
                .into_iter()
                .filter(|t| id_set.contains(t.id.as_str()))
                .collect::<Vec<_>>()
        }
        _ => targets_store.targets,
    };

    if selected_targets.is_empty() {
        return Err("確認対象が登録されていません".to_string());
    }

    let total = selected_targets.len();
    let runner = CheckRunner::new(config);
    let progress_run_id = run_id.clone();
    let progress_cancel = cancel.clone();

    let report = runner
        .run_batch_with_progress(&selected_targets, cancel, |event| {
            // キャンセル発火後・キャンセル済みアイテムの遅延進捗通知は抑止する
            if progress_cancel.is_cancelled() || event.outcome.cancelled {
                return;
            }
            on_progress(CheckProgressEventPayload {
                run_id: progress_run_id.clone(),
                completed: event.completed,
                total: event.total,
                target_id: event.outcome.target_id,
                cancelled: event.outcome.cancelled,
                snapshot: event.outcome.snapshot,
            });
        })
        .await;

    let updates: Vec<TargetResultUpdate> = report
        .outcomes
        .into_iter()
        .filter_map(|outcome| {
            if outcome.cancelled {
                return None;
            }
            let snapshot: CertSnapshot = outcome.snapshot?;
            Some(TargetResultUpdate {
                target_id: outcome.target_id,
                snapshot,
            })
        })
        .collect();

    Ok(CheckRunResult {
        run_id,
        cancelled: report.cancelled,
        started_at: report.started_at,
        finished_at: report.finished_at,
        total,
        completed_count: updates.len(),
        updates,
    })
}

/// 最終チェック結果を読み込む。
pub fn load_results_with(app_store: &AppStore) -> Result<ResultsLoadResponse, String> {
    let outcome = app_store.load_results().map_err(|e| e.to_string())?;
    Ok(ResultsLoadResponse {
        results: outcome.data,
        recovered_from_corrupt: outcome.recovered_from_corrupt,
    })
}

/// 引数検証のうえ最終チェック結果を保存する。
pub fn save_results_with(
    app_store: &AppStore,
    request: SaveResultsRequest,
) -> Result<CheckResultsSnapshot, String> {
    validate_save_results_request(&request)?;
    app_store.save_results(&request).map_err(|e| e.to_string())
}

fn validate_targets_store(store: &TargetsStore) -> Result<(), String> {
    if store.schema_version == 0 {
        return Err("schemaVersion は 1 以上である必要があります".to_string());
    }
    if let Some(last_run) = &store.last_run_at
        && last_run.trim().is_empty()
    {
        return Err("lastRunAt が空文字列です".to_string());
    }

    let mut seen_ids = HashSet::with_capacity(store.targets.len());
    for (idx, entry) in store.targets.iter().enumerate() {
        let id = entry.id.trim();
        if id.is_empty() {
            return Err(format!("targets[{idx}].id が空です"));
        }
        if !seen_ids.insert(id) {
            return Err(format!("重複したターゲット ID が含まれています: {id}"));
        }
        let fqdn = entry.fqdn.trim();
        if fqdn.is_empty() {
            return Err(format!("targets[{idx}].fqdn が空です"));
        }
        if contains_crlf(fqdn) {
            return Err(format!(
                "targets[{idx}].fqdn に改行文字は含められません"
            ));
        }
        if entry.port == 0 {
            return Err(format!(
                "targets[{idx}].port は 1 以上である必要があります"
            ));
        }
    }
    Ok(())
}

fn validate_save_settings_request(req: &SaveSettingsRequest) -> Result<(), String> {
    if let Some(ver) = req.schema_version
        && ver == 0
    {
        return Err("schemaVersion は 1 以上である必要があります".to_string());
    }
    if req.ct_cache_retention_days == 0
        || req.ct_cache_retention_days > MAX_CT_CACHE_RETENTION_DAYS
    {
        return Err(format!(
            "ctCacheRetentionDays は 1〜{MAX_CT_CACHE_RETENTION_DAYS} の範囲で指定してください"
        ));
    }
    if let Some(timeout) = req.timeout_secs
        && (timeout == 0 || timeout > MAX_TIMEOUT_SECS)
    {
        return Err(format!(
            "全体タイムアウトは 1〜{MAX_TIMEOUT_SECS} 秒の範囲で指定してください"
        ));
    }
    if let Some(concurrency) = req.max_concurrency
        && (concurrency == 0 || concurrency > MAX_CONCURRENCY)
    {
        return Err(format!(
            "並列数は 1〜{MAX_CONCURRENCY} の範囲で指定してください"
        ));
    }
    if let Some(proxy) = &req.manual_proxy {
        let host = proxy.host.trim();
        if host.is_empty() {
            return Err("プロキシホスト名が空です".to_string());
        }
        if contains_crlf(host) {
            return Err("プロキシホスト名に改行文字は含められません".to_string());
        }
        if proxy.port == 0 {
            return Err("プロキシポート番号は 1 以上である必要があります".to_string());
        }
        if let Some(username) = &proxy.username
            && contains_crlf(username)
        {
            return Err("プロキシユーザー名に改行文字は含められません".to_string());
        }
    }
    if let ProxyPasswordUpdate::Set { password } = &req.proxy_password {
        if password.is_empty() {
            return Err(
                "プロキシパスワードが空です（削除する場合は clear を指定してください）"
                    .to_string(),
            );
        }
        if contains_crlf(password) {
            return Err("プロキシパスワードに改行文字は含められません".to_string());
        }
    }
    Ok(())
}

fn validate_save_results_request(req: &SaveResultsRequest) -> Result<(), String> {
    if let Some(last_run) = &req.last_run_at
        && last_run.trim().is_empty()
    {
        return Err("lastRunAt が空文字列です".to_string());
    }
    let mut seen = HashSet::with_capacity(req.updates.len());
    for (idx, update) in req.updates.iter().enumerate() {
        let id = update.target_id.trim();
        if id.is_empty() {
            return Err(format!("updates[{idx}].targetId が空です"));
        }
        if !seen.insert(id) {
            return Err(format!(
                "updates に重複した targetId が含まれています: {id}"
            ));
        }
        if update.snapshot.checked_at.trim().is_empty() {
            return Err(format!("updates[{idx}].snapshot.checkedAt が空です"));
        }
    }
    Ok(())
}

fn contains_crlf(s: &str) -> bool {
    s.contains('\r') || s.contains('\n')
}

fn has_explicit_port(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[end + 1..].starts_with(':');
        }
        return false;
    }
    if trimmed.matches(':').count() >= 2 {
        return false;
    }
    trimmed.contains(':')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{InMemoryCredentialStore, MigrationState};
    use crate::store::{
        AppPaths, CertSnapshot, CheckStatus, TargetEntry, TargetKind, TargetResultUpdate,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "certkura-cmd-test-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bootstrap_excludes_password_and_migrates_legacy_settings() {
        let dir = TempTestDir::new("bootstrap-migrate");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let cred_store = InMemoryCredentialStore::new();

        let legacy = r#"{
            "schemaVersion": 1,
            "manualProxy": {
                "host": "proxy.corp.local",
                "port": 8080,
                "username": "alice",
                "password": "very-secret-password"
            },
            "ctCacheRetentionDays": 10
        }"#;
        fs::write(app_store.paths().settings_file(), legacy).unwrap();

        let info = get_bootstrap_info_with(&app_store, &cred_store).expect("bootstrap");
        assert!(info.settings.proxy_password_configured);
        assert_eq!(info.proxy_password_migration.state, MigrationState::Migrated);
        assert_eq!(
            cred_store.get_proxy_password().unwrap().as_deref(),
            Some("very-secret-password")
        );

        // フロントエンドへ返す JSON にパスワード文字列も password キーも含まれないこと
        let payload_json = serde_json::to_string(&info).expect("serialize bootstrap");
        assert!(!payload_json.contains("very-secret-password"));
        assert!(!payload_json.contains("\"password\""));
        assert!(payload_json.contains("\"proxyPasswordConfigured\":true"));
    }

    #[test]
    fn bootstrap_excludes_password_even_when_migration_fails() {
        let dir = TempTestDir::new("bootstrap-migrate-fail");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let failing_creds = InMemoryCredentialStore::failing_writes("vault unavailable");

        let legacy = r#"{
            "schemaVersion": 1,
            "manualProxy": {
                "host": "proxy.corp.local",
                "port": 8080,
                "username": "alice",
                "password": "still-in-file-secret"
            },
            "ctCacheRetentionDays": 7
        }"#;
        fs::write(app_store.paths().settings_file(), legacy).unwrap();

        let info = get_bootstrap_info_with(&app_store, &failing_creds).expect("bootstrap");
        assert!(info.settings.proxy_password_configured);
        assert_eq!(info.proxy_password_migration.state, MigrationState::Pending);

        // 移行失敗時でもフロントへ返す JSON には平文パスワードを一切含めないこと
        let payload_json = serde_json::to_string(&info).expect("serialize bootstrap");
        assert!(!payload_json.contains("still-in-file-secret"));
        assert!(!payload_json.contains("\"password\""));

        // ディスク上の settings.json には再試行用の平文が残っていること
        let raw_file = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(raw_file.contains("still-in-file-secret"));
    }

    #[test]
    fn targets_commands_validate_and_delegate_to_store() {
        let dir = TempTestDir::new("targets-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        // バリデーションエラー検証（ポート 0 / 重複 ID / 空 FQDN）
        let mut bad_port = TargetsStore::default();
        let mut e = TargetEntry::new("t-1", "example.com");
        e.port = 0;
        bad_port.targets.push(e);
        assert!(save_targets_with(&app_store, bad_port).is_err());

        let mut dup_id = TargetsStore::default();
        dup_id.targets.push(TargetEntry::new("t-1", "a.example.com"));
        dup_id.targets.push(TargetEntry::new("t-1", "b.example.com"));
        assert!(save_targets_with(&app_store, dup_id).is_err());

        let mut empty_fqdn = TargetsStore::default();
        empty_fqdn.targets.push(TargetEntry::new("t-1", "   "));
        assert!(save_targets_with(&app_store, empty_fqdn).is_err());

        // 正常保存と読み込み委譲
        let mut valid = TargetsStore::default();
        valid.targets.push(TargetEntry::new("t-1", "api.example.com"));
        save_targets_with(&app_store, valid.clone()).expect("save valid targets");

        let loaded = load_targets_with(&app_store).expect("load targets");
        assert_eq!(loaded.targets_store, valid);
        assert!(loaded.recovered_from_corrupt.is_none());

        // 種別変更時の CT フラグ無効化（通常種別は保存時に OFF、通常以外は保持）
        let mut kind_change = TargetsStore::default();
        let mut to_standard = TargetEntry::new("t-std", "std.example.com");
        to_standard.kind = TargetKind::Standard;
        to_standard.ct_opt_in = true;
        kind_change.targets.push(to_standard);

        let mut keep_cf = TargetEntry::new("t-cf", "cf.example.com");
        keep_cf.kind = TargetKind::Cloudflare;
        keep_cf.ct_opt_in = true;
        kind_change.targets.push(keep_cf);

        let mut keep_int = TargetEntry::new("t-int", "int.corp.local");
        keep_int.kind = TargetKind::Internal;
        keep_int.ct_opt_in = true;
        kind_change.targets.push(keep_int);

        save_targets_with(&app_store, kind_change).expect("save targets with kind normalization");
        let reloaded = load_targets_with(&app_store).expect("reload normalized targets");
        assert!(!reloaded.targets_store.targets[0].ct_opt_in);
        assert!(reloaded.targets_store.targets[1].ct_opt_in);
        assert!(reloaded.targets_store.targets[2].ct_opt_in);
    }

    #[test]
    fn settings_commands_validate_delegate_and_manage_credentials() {
        let dir = TempTestDir::new("settings-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let cred_store = InMemoryCredentialStore::new();

        // バリデーションエラー検証（保持日数 0 / プロキシポート 0 / 空パスワードの Set）
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    ct_cache_retention_days: 0,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    manual_proxy: Some(PublicManualProxySettings {
                        host: "proxy.local".into(),
                        port: 0,
                        username: None,
                    }),
                    ct_cache_retention_days: 7,
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    ct_cache_retention_days: 7,
                    proxy_password: ProxyPasswordUpdate::Set {
                        password: String::new(),
                    },
                    ..Default::default()
                }
            )
            .is_err()
        );

        // Debug マスク確認
        let dbg = format!(
            "{:?}",
            ProxyPasswordUpdate::Set {
                password: "secret-abc".into()
            }
        );
        assert!(!dbg.contains("secret-abc"));
        assert!(dbg.contains("[REDACTED]"));

        // 1. パスワード設定付きで保存 -> Credential Store に入り、settings.json には書き出されない
        let saved = save_settings_with(
            &app_store,
            &cred_store,
            SaveSettingsRequest {
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Set {
                    password: "new-proxy-pw".into(),
                },
                ..Default::default()
            },
        )
        .expect("save settings with password");
        assert!(saved.proxy_password_configured);
        assert_eq!(saved.ct_cache_retention_days, 14);
        assert_eq!(
            cred_store.get_proxy_password().unwrap().as_deref(),
            Some("new-proxy-pw")
        );

        let raw = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(!raw.contains("new-proxy-pw"));
        assert!(!raw.contains("\"password\""));

        // 2. Keep で他項目のみ更新 -> パスワードが維持される
        let kept = save_settings_with(
            &app_store,
            &cred_store,
            SaveSettingsRequest {
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 30,
                proxy_password: ProxyPasswordUpdate::Keep,
                ..Default::default()
            },
        )
        .expect("save settings keeping password");
        assert!(kept.proxy_password_configured);
        assert_eq!(
            cred_store.get_proxy_password().unwrap().as_deref(),
            Some("new-proxy-pw")
        );

        // 3. Clear でパスワード削除
        let cleared = save_settings_with(
            &app_store,
            &cred_store,
            SaveSettingsRequest {
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 30,
                proxy_password: ProxyPasswordUpdate::Clear,
                ..Default::default()
            },
        )
        .expect("clear proxy password");
        assert!(!cleared.proxy_password_configured);
        assert_eq!(cred_store.get_proxy_password().unwrap(), None);

        let loaded = load_settings_with(&app_store, &cred_store).expect("load settings");
        assert_eq!(loaded.settings, cleared);
    }

    #[test]
    fn save_settings_with_keep_refuses_to_wipe_unmigrated_legacy_password_on_vault_error() {
        let dir = TempTestDir::new("settings-protect-legacy");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let failing_creds = InMemoryCredentialStore::failing_writes("locked");

        let legacy = r#"{
            "schemaVersion": 1,
            "manualProxy": {
                "host": "proxy.corp.local",
                "port": 8080,
                "username": "alice",
                "password": "unmigrated-secret"
            },
            "ctCacheRetentionDays": 7
        }"#;
        fs::write(app_store.paths().settings_file(), legacy).unwrap();

        let err = save_settings_with(
            &app_store,
            &failing_creds,
            SaveSettingsRequest {
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Keep,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("移行できない"));
        assert!(!err.contains("unmigrated-secret"));

        // 平文パスワードが消されずに残っていること
        let raw = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(raw.contains("unmigrated-secret"));
    }

    #[test]
    fn results_commands_validate_and_delegate_to_store() {
        let dir = TempTestDir::new("results-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let mut targets = TargetsStore::default();
        targets.targets.push(TargetEntry::new("t-1", "a.example.com"));
        save_targets_with(&app_store, targets).unwrap();

        // バリデーションエラー（空 targetId / 重複 targetId / 空 checkedAt）
        assert!(
            save_results_with(
                &app_store,
                SaveResultsRequest {
                    last_run_at: Some("2026-12-28T00:00:00Z".into()),
                    updates: vec![TargetResultUpdate {
                        target_id: "".into(),
                        snapshot: CertSnapshot {
                            checked_at: "2026-12-28T00:00:00Z".into(),
                            status: CheckStatus::Ok,
                            ..Default::default()
                        },
                    }],
                }
            )
            .is_err()
        );
        assert!(
            save_results_with(
                &app_store,
                SaveResultsRequest {
                    last_run_at: None,
                    updates: vec![
                        TargetResultUpdate {
                            target_id: "t-1".into(),
                            snapshot: CertSnapshot {
                                checked_at: "2026-12-28T00:00:00Z".into(),
                                status: CheckStatus::Ok,
                                ..Default::default()
                            },
                        },
                        TargetResultUpdate {
                            target_id: "t-1".into(),
                            snapshot: CertSnapshot {
                                checked_at: "2026-12-28T00:01:00Z".into(),
                                status: CheckStatus::Ok,
                                ..Default::default()
                            },
                        },
                    ],
                }
            )
            .is_err()
        );
        assert!(
            save_results_with(
                &app_store,
                SaveResultsRequest {
                    last_run_at: None,
                    updates: vec![TargetResultUpdate {
                        target_id: "t-1".into(),
                        snapshot: CertSnapshot {
                            checked_at: "   ".into(),
                            status: CheckStatus::Ok,
                            ..Default::default()
                        },
                    }],
                }
            )
            .is_err()
        );

        // 正常委譲
        let saved = save_results_with(
            &app_store,
            SaveResultsRequest {
                last_run_at: Some("2026-12-28T09:00:00Z".into()),
                updates: vec![TargetResultUpdate {
                    target_id: "t-1".into(),
                    snapshot: CertSnapshot {
                        checked_at: "2026-12-28T09:00:00Z".into(),
                        status: CheckStatus::Ok,
                        days_remaining: Some(45),
                        ..Default::default()
                    },
                }],
            },
        )
        .expect("save results");
        assert_eq!(saved.last_run_at.as_deref(), Some("2026-12-28T09:00:00Z"));
        assert_eq!(
            saved.results[0].latest_snapshot.as_ref().unwrap().days_remaining,
            Some(45)
        );

        let loaded = load_results_with(&app_store).expect("load results");
        assert_eq!(loaded.results, saved);
        assert!(loaded.recovered_from_corrupt.is_none());
    }

    #[test]
    fn validate_target_input_normalizes_and_detects_duplicates_and_errors() {
        let dir = TempTestDir::new("validate-target");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let mut existing = TargetsStore::default();
        existing
            .targets
            .push(TargetEntry::new("t-1", "existing.example.com"));
        save_targets_with(&app_store, existing).unwrap();

        // 正常正規化（大文字・末尾ドット・IDN）
        let ok = validate_target_input_with(
            &app_store,
            ValidateTargetRequest {
                fqdn: "  API.Example.COM.  ".into(),
                port: "8443".into(),
                editing_id: None,
            },
        )
        .unwrap();
        assert!(ok.ok);
        assert_eq!(ok.normalized_fqdn.as_deref(), Some("api.example.com"));
        assert_eq!(ok.normalized_port, Some(8443));

        // 既存との重複拒否（新規追加）
        let dup = validate_target_input_with(
            &app_store,
            ValidateTargetRequest {
                fqdn: "EXISTING.EXAMPLE.COM.".into(),
                port: "443".into(),
                editing_id: None,
            },
        )
        .unwrap();
        assert!(!dup.ok);
        assert!(dup.fqdn_error.as_deref().unwrap().contains("すでに登録"));

        // 編集時は自身の ID を重複とみなさない
        let self_edit = validate_target_input_with(
            &app_store,
            ValidateTargetRequest {
                fqdn: "existing.example.com".into(),
                port: "443".into(),
                editing_id: Some("t-1".into()),
            },
        )
        .unwrap();
        assert!(self_edit.ok);

        // URL 形式や不正ポートは項目別エラーになる
        let bad = validate_target_input_with(
            &app_store,
            ValidateTargetRequest {
                fqdn: "https://bad.example.com".into(),
                port: "0".into(),
                editing_id: None,
            },
        )
        .unwrap();
        assert!(!bad.ok);
        assert!(bad.fqdn_error.as_deref().unwrap().contains("URL 形式"));
        assert!(bad.port_error.as_deref().unwrap().contains("1〜65535"));
    }

    #[test]
    fn bulk_import_command_imports_text_and_rejects_invalid_utf8_bytes() {
        let dir = TempTestDir::new("bulk-import-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        // テキスト一括取り込み（種別=通常・CT=OFF で永続化される）
        let resp = bulk_import_targets_with(
            &app_store,
            BulkImportInput::Text {
                text: "# comment\nalpha.example.com\nhttps://bad.example.com\n".into(),
            },
        )
        .expect("bulk import text");
        assert_eq!(resp.result.imported.len(), 1);
        assert_eq!(resp.result.skipped_comment_lines, 1);
        assert_eq!(resp.result.invalid_lines.len(), 1);
        assert_eq!(resp.targets_store.targets.len(), 1);
        assert_eq!(resp.targets_store.targets[0].kind, TargetKind::Standard);
        assert!(!resp.targets_store.targets[0].ct_opt_in);

        // 非 UTF-8 バイト列はエラーで理由を返す
        let err = bulk_import_targets_with(
            &app_store,
            BulkImportInput::Bytes {
                bytes: vec![0x82, 0xA0, 0xFF, b'\n'],
            },
        )
        .unwrap_err();
        assert!(err.contains("UTF-8"));
    }

    #[test]
    fn settings_extended_fields_delete_password_and_ct_consent_work_independently() {
        let dir = TempTestDir::new("settings-ext-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let cred_store = InMemoryCredentialStore::new();

        // 全体タイムアウト・並列数・CT マスタースイッチ・プロキシパスワードを保存
        let saved = save_settings_with(
            &app_store,
            &cred_store,
            SaveSettingsRequest {
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Set {
                    password: "secret-pw".into(),
                },
                timeout_secs: Some(15),
                max_concurrency: Some(6),
                ct_master_enabled: Some(true),
                ..Default::default()
            },
        )
        .expect("save extended settings");
        assert_eq!(saved.timeout_secs, 15);
        assert_eq!(saved.max_concurrency, 6);
        assert!(saved.ct_master_enabled);
        assert!(!saved.ct_consent_by_kind.internal);
        assert!(saved.proxy_password_configured);

        // プロキシを「使わない」にして保存しても資格情報は自動削除されない
        let proxy_off = save_settings_with(
            &app_store,
            &cred_store,
            SaveSettingsRequest {
                manual_proxy: None,
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Keep,
                ..Default::default()
            },
        )
        .expect("disable proxy keeping credentials");
        assert!(proxy_off.manual_proxy.is_none());
        assert!(proxy_off.proxy_password_configured);
        assert_eq!(
            cred_store.get_proxy_password().unwrap().as_deref(),
            Some("secret-pw")
        );
        // 省略した拡張設定は維持されていること
        assert_eq!(proxy_off.timeout_secs, 15);
        assert_eq!(proxy_off.max_concurrency, 6);
        assert!(proxy_off.ct_master_enabled);

        // 専用コマンドでパスワードを削除
        let deleted =
            delete_proxy_password_with(&app_store, &cred_store).expect("delete proxy password");
        assert!(!deleted.proxy_password_configured);
        assert_eq!(cred_store.get_proxy_password().unwrap(), None);

        // 内部種別の CT 初回同意を記録
        let consented =
            record_ct_consent_with(&app_store, &cred_store, TargetKind::Internal)
                .expect("record internal ct consent");
        assert!(consented.ct_consent_by_kind.internal);
        assert!(!consented.ct_consent_by_kind.cloudflare);

        // 通常種別の同意はエラー
        assert!(record_ct_consent_with(&app_store, &cred_store, TargetKind::Standard).is_err());

        // 範囲外バリデーション
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    timeout_secs: Some(0),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    max_concurrency: Some(51),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn run_manager_prevents_double_run_and_execute_check_run_emits_progress_and_cancels() {
        let dir = TempTestDir::new("run-manager-cmd");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        // 二重実行ロック確認
        let manager = RunManager::new();
        let _token = manager.start_run("run-1".into()).expect("first run starts");
        assert!(manager.is_running());
        assert!(manager.start_run("run-2".into()).is_err());
        assert_eq!(manager.cancel_active().as_deref(), Some("run-1"));
        manager.finish_run("run-1");
        assert!(!manager.is_running());

        // 対象 0 件時はエラーを返しロックが解放される
        let empty_err = execute_check_run_with(
            &app_store,
            &manager,
            StartCheckRunRequest {
                run_id: "run-empty".into(),
                target_ids: None,
            },
            |_| {},
        )
        .await
        .unwrap_err();
        assert!(empty_err.contains("確認対象"));
        assert!(!manager.is_running());

        // 到達不可なローカルポートに対して 1 件実行し進捗イベントと結果が返ること
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-local", "127.0.0.1");
        entry.port = closed_port;
        entry.kind = TargetKind::Internal;
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        let mut progress_events = Vec::new();
        let result = execute_check_run_with_config(
            &app_store,
            &manager,
            RunnerConfig {
                timeout: Duration::from_millis(500),
                proxy_env: crate::tls_fetch::ProxyEnv::default(),
                ..Default::default()
            },
            StartCheckRunRequest {
                run_id: "run-3".into(),
                target_ids: None,
            },
            |ev| progress_events.push(ev),
        )
        .await
        .expect("check run completes");

        assert!(!manager.is_running());
        assert_eq!(result.run_id, "run-3");
        assert!(!result.cancelled);
        assert_eq!(result.total, 1);
        assert_eq!(result.completed_count, 1);
        assert_eq!(result.updates.len(), 1);
        assert_eq!(
            result.updates[0].snapshot.status,
            CheckStatus::DirectUnreachable
        );
        assert_eq!(progress_events.len(), 1);
        assert_eq!(progress_events[0].run_id, "run-3");
        assert_eq!(progress_events[0].completed, 1);
        assert_eq!(progress_events[0].total, 1);
    }
}
