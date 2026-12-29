//! Tauri コマンド層（引数検証と `store` / `credentials` への委譲のみを担当）。
//!
//! `tauri-app` フィーチャ非有効時（Linux VM 上での `cargo test --lib --no-default-features`）でも
//! コマンド層の引数検証・委譲・平文除外・自動移行ロジックを単体テストできるよう、
//! 実処理を `*_with` 関数として分離している。

use crate::credentials::{
    default_credential_store, migrate_legacy_proxy_password, ProxyCredentialStore,
    ProxyPasswordMigrationStatus,
};
use crate::csv_export::{write_csv_to_path, CsvExportRow};
use crate::ct::{
    check_ct_eligibility, extract_ct_result, is_ct_eligible, normalize_fqdn,
    parse_crt_sh_timestamp, CtCacheMetadata, CtCacheRepository, CtClient, CtDeniedReason,
    CtEligibility, CtLookupParams, CtLookupResult, CtStatus, DirectCertIdentity,
};
use crate::runner::{BatchProgressEvent, CheckRunner, RunnerConfig};
use crate::store::models::{
    CURRENT_SCHEMA_VERSION, DEFAULT_CT_CACHE_RETENTION_DAYS, DEFAULT_TLS_PORT,
};
use crate::store::{
    AppSettings, AppStore, CertSnapshot, CheckResultsSnapshot, CheckStatus, CorruptBackupInfo,
    CtConsentByKind, CtStaleCacheFallback, ListSortKey, ManualProxySettings, PublicAppSettings,
    PublicManualProxySettings, SaveResultsRequest, SortDirection, TargetEntry, TargetKind,
    TargetResultUpdate, TargetsStore,
};
use crate::targets::{
    normalize_target_input, normalize_target_key, parse_bulk_targets, parse_bulk_targets_bytes,
    BulkImportResult,
};
use crate::tls_fetch::ProxyEnv;
use crate::x509::format_rfc3339_utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::mpsc;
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
    /// 一覧のソート対象列（省略時は既存設定を維持）。
    #[serde(default)]
    pub list_sort_key: Option<ListSortKey>,
    /// 一覧のソート順（省略時は既存設定を維持）。
    #[serde(default)]
    pub list_sort_direction: Option<SortDirection>,
    /// 一覧の発行者グルーピング表示（省略時は既存設定を維持）。
    #[serde(default)]
    pub group_by_issuer: Option<bool>,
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
            list_sort_key: None,
            list_sort_direction: None,
            group_by_issuer: None,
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
    /// CT 照合の完了済み件数（バッチ内に CT 照合対象がある場合のみ設定）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_completed: Option<usize>,
    /// CT 照合の対象件数（バッチ内に CT 照合対象がある場合のみ設定）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_total: Option<usize>,
}

/// 単一対象の CT 強制再照合リクエスト（詳細ペイン「CTを再照合」ボタン用）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTargetCtRequest {
    /// 再照合する対象 ID（`TargetEntry.id`）。
    pub target_id: String,
}

/// CSV エクスポートコマンドのリクエスト。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportCsvRequest {
    /// 現在の一覧表示（フィルタ・ソート済み）の行一覧。
    pub rows: Vec<CsvExportRow>,
    /// 既定ファイル名（`certkura-YYYYMMDD.csv` 形式）。未指定時は Rust 側で補完する。
    #[serde(default)]
    pub default_file_name: Option<String>,
}

/// CSV エクスポートコマンドのレスポンス。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportCsvResponse {
    /// 保存ダイアログでキャンセルされた場合は `true`。
    pub cancelled: bool,
    /// 保存先ファイルパス（保存成功時のみ）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    /// 書き出したデータ行数（ヘッダ行を除く）。
    pub row_count: usize,
}

impl ExportCsvResponse {
    /// キャンセル応答を生成する。
    pub fn cancelled() -> Self {
        Self {
            cancelled: true,
            saved_path: None,
            row_count: 0,
        }
    }
}

/// 単体 CT 再照合が二重ガードにより拒否された理由（フロントエンド公開 DTO）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtRefreshDeniedReason {
    /// 対象種別が「通常」のため照合不可。
    StandardKindNotAllowed,
    /// 全体設定の CT マスタースイッチが OFF。
    MasterDisabled,
    /// 対象ごとの CT オプトインが OFF。
    TargetOptInDisabled,
    /// 内部種別の初回同意が未済。
    InternalConsentRequired,
}

impl From<CtDeniedReason> for CtRefreshDeniedReason {
    fn from(reason: CtDeniedReason) -> Self {
        match reason {
            CtDeniedReason::StandardKindNotAllowed => Self::StandardKindNotAllowed,
            CtDeniedReason::MasterDisabled => Self::MasterDisabled,
            CtDeniedReason::TargetOptInDisabled => Self::TargetOptInDisabled,
            CtDeniedReason::InternalConsentRequired => Self::InternalConsentRequired,
        }
    }
}

/// 単一対象の CT 強制再照合レスポンス。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshTargetCtResponse {
    /// 対象エントリ ID。
    pub target_id: String,
    /// 二重ガードを通過して照合対象になったか（`false` の場合は未照合で終了）。
    pub eligible: bool,
    /// 二重ガード不成立時の拒否理由コード。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_reason: Option<CtRefreshDeniedReason>,
    /// 二重ガード不成立時の説明メッセージ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_message: Option<String>,
    /// CT 照合の主結果（ガード不成立時は `not_checked`、再照合失敗時は `failed`）。
    pub ct_result: CtLookupResult,
    /// 既存キャッシュがある状態で再照合が失敗した場合の旧キャッシュ情報（有効・期限切れを問わない）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_cache_fallback: Option<CtStaleCacheFallback>,
    /// 永続化反映後の最新スナップショット（ガード不成立時は `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_snapshot: Option<CertSnapshot>,
}

/// チェック実行・単体再照合で使用する CT 実行依存（テスト差し替え対応）。
#[derive(Clone)]
pub struct CtExecutionContext {
    /// crt.sh クライアント（本番はグローバル 1 req / 1.5s レート制御付き `CtClient::new()`）。
    pub client: CtClient,
    /// プロキシ資格情報ストア。
    pub credentials: Arc<dyn ProxyCredentialStore>,
    /// プロキシ環境変数スナップショット。
    pub proxy_env: ProxyEnv,
    /// CT キャッシュリポジトリ（`ct-cache.json`）。
    pub cache: CtCacheRepository,
    /// テスト用の基準時刻上書き（`None` の場合は現在 UTC 時刻を使用）。
    pub now_override: Option<OffsetDateTime>,
}

impl CtExecutionContext {
    /// 本番既定の CT 実行依存（`CtClient::new()`・OS 資格情報ストア・システム環境変数・`ct-cache.json`）を構築する。
    pub fn from_app_store(app_store: &AppStore) -> Self {
        Self {
            client: CtClient::new(),
            credentials: Arc::from(default_credential_store()),
            proxy_env: ProxyEnv::from_system(),
            cache: CtCacheRepository::from_paths(app_store.paths()),
            now_override: None,
        }
    }
}

struct CtQueueItem {
    index: usize,
    target: TargetEntry,
    direct_cert: Option<DirectCertIdentity>,
}

struct CtQueueOutcome {
    index: usize,
    result: CtLookupResult,
    stale_cache_fallback: Option<CtStaleCacheFallback>,
}

fn ct_status_summary(status: CtStatus) -> &'static str {
    match status {
        CtStatus::NotChecked => "未照合",
        CtStatus::Ok => "照合済み",
        CtStatus::NoRecords => "記録なし",
        CtStatus::NoValidRecords => "有効な発行記録なし",
        CtStatus::Failed => "照合失敗",
    }
}

fn denied_reason_message(reason: CtDeniedReason) -> &'static str {
    match reason {
        CtDeniedReason::StandardKindNotAllowed => "通常種別の対象は CT 照合の対象外です",
        CtDeniedReason::MasterDisabled => "全体設定の CT 照合マスタースイッチが OFF です",
        CtDeniedReason::TargetOptInDisabled => "この対象の CT 照合オプトインが OFF です",
        CtDeniedReason::InternalConsentRequired => {
            "内部種別の CT 照合を行うには初回同意が必要です"
        }
    }
}

fn apply_ct_result_to_snapshot(
    snapshot: &mut CertSnapshot,
    result: CtLookupResult,
    stale_cache_fallback: Option<CtStaleCacheFallback>,
) {
    snapshot.ct_status = Some(ct_status_summary(result.status).to_string());
    snapshot.ct_result = Some(result);
    snapshot.ct_stale_cache_fallback = stale_cache_fallback;
}

/// 既存キャッシュが存在する場合（有効・期限切れを問わない）、現時点の条件で再抽出したフォールバック情報を組み立てる。
///
/// キャッシュが存在しない場合、または取得時刻が不正な場合は `None` を返す。
fn build_stale_cache_fallback(
    cache: &CtCacheRepository,
    target_fqdn: &str,
    direct_cert: Option<&DirectCertIdentity>,
    now: OffsetDateTime,
) -> Option<CtStaleCacheFallback> {
    let outcome = cache.load().ok()?;
    let key = normalize_fqdn(target_fqdn);
    let entry = outcome.data.entries.get(&key)?;
    parse_crt_sh_timestamp(&entry.fetched_at).ok()?;
    let cache_meta = CtCacheMetadata {
        fetched_at: entry.fetched_at.clone(),
        from_cache: true,
    };
    let extracted = extract_ct_result(
        &entry.candidates,
        target_fqdn,
        direct_cert,
        now,
        Some(cache_meta),
    );
    Some(CtStaleCacheFallback {
        fetched_at: entry.fetched_at.clone(),
        result: extracted,
    })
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
            return Err("確認実行の識別情報が不正です。もう一度お試しください。".to_string());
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
        list_sort_key: request.list_sort_key.unwrap_or(existing.data.list_sort_key),
        list_sort_direction: request
            .list_sort_direction
            .unwrap_or(existing.data.list_sort_direction),
        group_by_issuer: request
            .group_by_issuer
            .unwrap_or(existing.data.group_by_issuer),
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

/// 保存済み設定と対象一覧を使って一括チェック（TLS 取得＋別キュー CT 照合）を実行し、進捗コールバックへ通知する。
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
    let ct_ctx = CtExecutionContext::from_app_store(app_store);
    execute_check_run_with_ct(app_store, run_manager, config, ct_ctx, request, on_progress).await
}

/// ランナー設定を明示指定して一括チェックを実行する（既存テスト互換）。
pub async fn execute_check_run_with_config<F>(
    app_store: &AppStore,
    run_manager: &RunManager,
    config: RunnerConfig,
    request: StartCheckRunRequest,
    on_progress: F,
) -> Result<CheckRunResult, String>
where
    F: FnMut(CheckProgressEventPayload) + Send,
{
    let ct_ctx = CtExecutionContext::from_app_store(app_store);
    execute_check_run_with_ct(app_store, run_manager, config, ct_ctx, request, on_progress).await
}

/// ランナー設定と CT 実行依存を明示指定して一括チェックを実行する（TLS 並列取得と別キュー CT 照合を接続）。
///
/// - TLS 取得は [`CheckRunner`] の並列キューで実行する
/// - CT 照合は二重ガードを通過した対象だけを別キュー（`mpsc`）へ投入し、[`CtClient`] の直列レート制御で実行する
/// - CT 照合の失敗は `snapshot.ct_result` 内に分離し、TLS 取得本体のステータスや証明書情報を破壊しない
/// - 中止時は完了済み TLS 結果および完了済み CT 結果をそのまま返し、CT キューの未実行分は未照合（`NotChecked`）とする
pub async fn execute_check_run_with_ct<F>(
    app_store: &AppStore,
    run_manager: &RunManager,
    config: RunnerConfig,
    ct_ctx: CtExecutionContext,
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
    let eligibilities: Vec<bool> = selected_targets
        .iter()
        .map(|target| is_ct_eligible(target, &config.settings))
        .collect();
    let ct_total: usize = eligibilities.iter().filter(|&&e| e).count();

    let (tls_tx, mut tls_rx) = mpsc::unbounded_channel::<BatchProgressEvent>();
    let (ct_req_tx, mut ct_req_rx) = mpsc::unbounded_channel::<CtQueueItem>();
    let (ct_res_tx, mut ct_res_rx) = mpsc::unbounded_channel::<CtQueueOutcome>();

    // 1. TLS 並列取得タスク（既存の CheckRunner）
    let tls_runner = CheckRunner::new(config.clone());
    let tls_targets = selected_targets.clone();
    let tls_cancel = cancel.clone();
    let tls_handle = tokio::spawn(async move {
        tls_runner
            .run_batch_with_progress(&tls_targets, tls_cancel, move |event| {
                let _ = tls_tx.send(event);
            })
            .await
    });

    // 2. TLS とは別キューの CT 照合ワーカー（二重ガード通過対象のみ受け取り、CtClient の直列レート制御を使用）
    let ct_handle = if ct_total > 0 {
        let ct_client = ct_ctx.client.clone();
        let ct_settings = config.settings.clone();
        let ct_proxy_env = ct_ctx.proxy_env.clone();
        let ct_credentials = Arc::clone(&ct_ctx.credentials);
        let ct_cache = ct_ctx.cache.clone();
        let ct_now_override = ct_ctx.now_override;
        let ct_cancel = cancel.clone();
        Some(tokio::spawn(async move {
            while let Some(item) = tokio::select! {
                biased;
                () = ct_cancel.cancelled() => None,
                msg = ct_req_rx.recv() => msg,
            } {
                if ct_cancel.is_cancelled() {
                    break;
                }
                let now = ct_now_override.unwrap_or_else(OffsetDateTime::now_utc);
                let ct_result = tokio::select! {
                    biased;
                    () = ct_cancel.cancelled() => break,
                    res = ct_client.lookup_target(CtLookupParams {
                        target: &item.target,
                        settings: &ct_settings,
                        proxy_env: &ct_proxy_env,
                        credentials: ct_credentials.as_ref(),
                        cache: &ct_cache,
                        direct_cert: item.direct_cert.as_ref(),
                        force_refresh: false,
                        now,
                    }) => res,
                };
                let stale_cache_fallback = if ct_result.status == CtStatus::Failed {
                    build_stale_cache_fallback(
                        &ct_cache,
                        &item.target.fqdn,
                        item.direct_cert.as_ref(),
                        now,
                    )
                } else {
                    None
                };
                let _ = ct_res_tx.send(CtQueueOutcome {
                    index: item.index,
                    result: ct_result,
                    stale_cache_fallback,
                });
            }
        }))
    } else {
        drop(ct_res_tx);
        drop(ct_req_rx);
        None
    };

    // 3. コーディネータ: TLS 完了を順次 CT キューへ橋渡しし、両方の進捗・結果を集約する
    let mut snapshots: Vec<Option<CertSnapshot>> = vec![None; total];
    let mut ct_req_tx = if ct_total > 0 { Some(ct_req_tx) } else { None };
    let mut tls_done = false;
    let mut ct_done = ct_total == 0;
    let mut tls_completed = 0usize;
    let mut ct_completed = 0usize;

    while !tls_done || !ct_done {
        tokio::select! {
            tls_msg = tls_rx.recv(), if !tls_done => {
                match tls_msg {
                    Some(event) => {
                        tls_completed = event.completed;
                        if event.outcome.cancelled {
                            continue;
                        }
                        let Some(mut snap) = event.outcome.snapshot else {
                            continue;
                        };
                        // 既定で CT は未照合（ガード不成立または CT キュー未実行で中止された場合もこの値を維持）
                        apply_ct_result_to_snapshot(&mut snap, CtLookupResult::not_checked(), None);

                        let idx = event.index;
                        if idx < total {
                            snapshots[idx] = Some(snap.clone());
                            if eligibilities[idx]
                                && !cancel.is_cancelled()
                                && let Some(tx) = &ct_req_tx
                            {
                                let direct_cert = event
                                    .outcome
                                    .verification
                                    .as_ref()
                                    .and_then(|v| v.leaf.as_ref())
                                    .map(DirectCertIdentity::from_parsed_cert)
                                    .or_else(|| DirectCertIdentity::from_snapshot(&snap));
                                let _ = tx.send(CtQueueItem {
                                    index: idx,
                                    target: selected_targets[idx].clone(),
                                    direct_cert,
                                });
                            }
                        }

                        if !cancel.is_cancelled() {
                            on_progress(CheckProgressEventPayload {
                                run_id: run_id.clone(),
                                completed: tls_completed,
                                total,
                                target_id: event.outcome.target_id,
                                cancelled: false,
                                snapshot: Some(snap),
                                ct_completed: (ct_total > 0).then_some(ct_completed),
                                ct_total: (ct_total > 0).then_some(ct_total),
                            });
                        }
                    }
                    None => {
                        tls_done = true;
                        // 全 TLS が終了したので CT キューの送信端を閉じる
                        ct_req_tx = None;
                    }
                }
            }
            ct_msg = ct_res_rx.recv(), if !ct_done => {
                match ct_msg {
                    Some(ct_out) => {
                        ct_completed += 1;
                        if ct_out.index < total
                            && let Some(snap) = snapshots[ct_out.index].as_mut()
                        {
                            apply_ct_result_to_snapshot(
                                snap,
                                ct_out.result,
                                ct_out.stale_cache_fallback,
                            );
                            if !cancel.is_cancelled() {
                                on_progress(CheckProgressEventPayload {
                                    run_id: run_id.clone(),
                                    completed: tls_completed,
                                    total,
                                    target_id: selected_targets[ct_out.index].id.clone(),
                                    cancelled: false,
                                    snapshot: Some(snap.clone()),
                                    ct_completed: Some(ct_completed),
                                    ct_total: Some(ct_total),
                                });
                            }
                        }
                    }
                    None => {
                        ct_done = true;
                    }
                }
            }
        }
    }

    let report = tls_handle
        .await
        .map_err(|_| "TLS 確認処理が予期せず中断されました。もう一度お試しください。".to_string())?;
    if let Some(handle) = ct_handle {
        let _ = handle.await;
    }

    let finished_dt = OffsetDateTime::now_utc();
    let finished_at = format_rfc3339_utc(finished_dt).unwrap_or(report.finished_at);

    let updates: Vec<TargetResultUpdate> = snapshots
        .into_iter()
        .enumerate()
        .filter_map(|(idx, snap)| {
            let snapshot = snap?;
            Some(TargetResultUpdate {
                target_id: selected_targets[idx].id.clone(),
                snapshot,
            })
        })
        .collect();

    Ok(CheckRunResult {
        run_id,
        cancelled: report.cancelled || cancel.is_cancelled(),
        started_at: report.started_at,
        finished_at,
        total,
        completed_count: updates.len(),
        updates,
    })
}

/// 単一対象だけを強制的に CT 再照合する（本番既定の CT 実行依存を使用）。
pub async fn refresh_target_ct_with(
    app_store: &AppStore,
    request: RefreshTargetCtRequest,
) -> Result<RefreshTargetCtResponse, String> {
    let ct_ctx = CtExecutionContext::from_app_store(app_store);
    refresh_target_ct_with_ct(app_store, &ct_ctx, request).await
}

/// 単一対象だけを強制的に CT 再照合する（テスト差し替え対応）。
///
/// - 二重ガード不成立時は一切通信・キャッシュ操作せず `eligible: false` と理由を返す
/// - キャッシュ有効期間内でも `force_refresh: true` で再照会する（取得・パース成功時のみ上書き、失敗時は既存キャッシュを保持）
/// - 既存キャッシュがある状態（有効・期限切れを問わない）で再照合が失敗した場合、`ct_result.status == CtStatus::Failed` を主結果としつつ
///   `stale_cache_fallback` に旧キャッシュの取得時刻と再抽出候補を併せて返す
/// - 照合結果は対象エントリの `latest_snapshot` に反映して永続化する（TLS 結果や `previous_snapshot` は維持）
pub async fn refresh_target_ct_with_ct(
    app_store: &AppStore,
    ct_ctx: &CtExecutionContext,
    request: RefreshTargetCtRequest,
) -> Result<RefreshTargetCtResponse, String> {
    let target_id = request.target_id.trim();
    if target_id.is_empty() {
        return Err("対象が指定されていません。".to_string());
    }

    let targets_store = app_store.load_targets().map_err(|e| e.to_string())?.data;
    let settings = app_store.load_settings().map_err(|e| e.to_string())?.data;
    let Some(target) = targets_store
        .targets
        .into_iter()
        .find(|t| t.id == target_id)
    else {
        return Err(format!("指定された対象が見つかりません: {target_id}"));
    };

    if let CtEligibility::Denied(reason) = check_ct_eligibility(&target, &settings) {
        return Ok(RefreshTargetCtResponse {
            target_id: target.id,
            eligible: false,
            denied_reason: Some(CtRefreshDeniedReason::from(reason)),
            denied_message: Some(denied_reason_message(reason).to_string()),
            ct_result: CtLookupResult::not_checked(),
            stale_cache_fallback: None,
            updated_snapshot: None,
        });
    }

    let direct_cert = target
        .latest_snapshot
        .as_ref()
        .and_then(DirectCertIdentity::from_snapshot);
    let now = ct_ctx.now_override.unwrap_or_else(OffsetDateTime::now_utc);

    let ct_result = ct_ctx
        .client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &ct_ctx.proxy_env,
            credentials: ct_ctx.credentials.as_ref(),
            cache: &ct_ctx.cache,
            direct_cert: direct_cert.as_ref(),
            force_refresh: true,
            now,
        })
        .await;

    let stale_cache_fallback = if ct_result.status == CtStatus::Failed {
        build_stale_cache_fallback(
            &ct_ctx.cache,
            &target.fqdn,
            direct_cert.as_ref(),
            now,
        )
    } else {
        None
    };

    let mut latest_store = app_store.load_targets().map_err(|e| e.to_string())?.data;
    let updated_snapshot = if let Some(entry) = latest_store
        .targets
        .iter_mut()
        .find(|t| t.id == target.id)
    {
        let mut snap = entry.latest_snapshot.clone().unwrap_or_else(|| {
            let checked_at = format_rfc3339_utc(now)
                .unwrap_or_else(|_| now.unix_timestamp().to_string());
            CertSnapshot {
                checked_at,
                status: CheckStatus::Unchecked,
                ..Default::default()
            }
        });
        apply_ct_result_to_snapshot(&mut snap, ct_result.clone(), stale_cache_fallback.clone());
        entry.latest_snapshot = Some(snap.clone());
        app_store
            .save_targets(&latest_store)
            .map_err(|e| e.to_string())?;
        Some(snap)
    } else {
        None
    };

    Ok(RefreshTargetCtResponse {
        target_id: target.id,
        eligible: true,
        denied_reason: None,
        denied_message: None,
        ct_result,
        stale_cache_fallback,
        updated_snapshot,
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

/// 指定パスへ CSV ファイルを出力する（`export_csv` コマンドのテスト可能な本体）。
pub fn export_csv_to_path_with(
    path: &std::path::Path,
    rows: &[CsvExportRow],
) -> Result<ExportCsvResponse, String> {
    let row_count = write_csv_to_path(path, rows).map_err(|e| e.to_string())?;
    Ok(ExportCsvResponse {
        cancelled: false,
        saved_path: Some(path.to_string_lossy().into_owned()),
        row_count,
    })
}

fn validate_targets_store(store: &TargetsStore) -> Result<(), String> {
    if store.schema_version == 0 {
        return Err("データ形式バージョンが不正です。".to_string());
    }
    if let Some(last_run) = &store.last_run_at
        && last_run.trim().is_empty()
    {
        return Err("最終確認日時の形式が不正です。".to_string());
    }

    let mut seen_ids = HashSet::with_capacity(store.targets.len());
    for (idx, entry) in store.targets.iter().enumerate() {
        let id = entry.id.trim();
        if id.is_empty() {
            return Err(format!("{} 件目の監視対象に識別子がありません。", idx + 1));
        }
        if !seen_ids.insert(id) {
            return Err(format!("重複した監視対象 ID が含まれています: {id}"));
        }
        let fqdn = entry.fqdn.trim();
        if fqdn.is_empty() {
            return Err(format!("{} 件目の監視対象の FQDN が空です。", idx + 1));
        }
        if contains_crlf(fqdn) {
            return Err(format!(
                "{} 件目の監視対象の FQDN に改行文字は含められません。",
                idx + 1
            ));
        }
        if entry.port == 0 {
            return Err(format!(
                "{} 件目の監視対象のポート番号は 1 以上である必要があります。",
                idx + 1
            ));
        }
    }
    Ok(())
}

fn validate_save_settings_request(req: &SaveSettingsRequest) -> Result<(), String> {
    if let Some(ver) = req.schema_version
        && ver == 0
    {
        return Err("データ形式バージョンが不正です。".to_string());
    }
    if req.ct_cache_retention_days == 0
        || req.ct_cache_retention_days > MAX_CT_CACHE_RETENTION_DAYS
    {
        return Err(format!(
            "CT キャッシュ保持日数は 1〜{MAX_CT_CACHE_RETENTION_DAYS} 日の範囲で指定してください。"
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
                "プロキシパスワードが空です。削除する場合は「パスワードを削除」を使用してください。"
                    .to_string(),
            );
        }
        if contains_crlf(password) {
            return Err("プロキシパスワードに改行文字は含められません。".to_string());
        }
    }
    Ok(())
}

fn validate_save_results_request(req: &SaveResultsRequest) -> Result<(), String> {
    if let Some(last_run) = &req.last_run_at
        && last_run.trim().is_empty()
    {
        return Err("最終確認日時の形式が不正です。".to_string());
    }
    let mut seen = HashSet::with_capacity(req.updates.len());
    for (idx, update) in req.updates.iter().enumerate() {
        let id = update.target_id.trim();
        if id.is_empty() {
            return Err(format!("{} 件目の結果データに識別子がありません。", idx + 1));
        }
        if !seen.insert(id) {
            return Err(format!(
                "結果データに重複した対象 ID が含まれています: {id}"
            ));
        }
        if update.snapshot.checked_at.trim().is_empty() {
            return Err(format!("{} 件目の結果データに確認日時がありません。", idx + 1));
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
                list_sort_key: Some(ListSortKey::Fqdn),
                list_sort_direction: Some(SortDirection::Desc),
                group_by_issuer: Some(true),
                ..Default::default()
            },
        )
        .expect("save extended settings");
        assert_eq!(saved.timeout_secs, 15);
        assert_eq!(saved.max_concurrency, 6);
        assert!(saved.ct_master_enabled);
        assert!(!saved.ct_consent_by_kind.internal);
        assert!(saved.proxy_password_configured);
        assert_eq!(saved.list_sort_key, ListSortKey::Fqdn);
        assert_eq!(saved.list_sort_direction, SortDirection::Desc);
        assert!(saved.group_by_issuer);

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
        assert_eq!(proxy_off.list_sort_key, ListSortKey::Fqdn);
        assert_eq!(proxy_off.list_sort_direction, SortDirection::Desc);
        assert!(proxy_off.group_by_issuer);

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

    // =========================================================================
    // C2a: チェック実行への CT 照合接続・単体再照合コマンドテスト（モック完結）
    // =========================================================================

    use crate::ct::{
        CtFetchError, CtHttpRequest, CtHttpResponse, CtHttpTransport, CtRawCandidate,
        GlobalRateLimiter,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, TrustAnchor};
    use rustls::ServerConfig;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use time::Duration as TimeDuration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    enum MockStep {
        Immediate(Result<CtHttpResponse, CtFetchError>),
        Delayed {
            delay: Duration,
            response: Result<CtHttpResponse, CtFetchError>,
        },
    }

    struct MockCtTransport {
        steps: Mutex<VecDeque<MockStep>>,
        requested_fqdns: Mutex<Vec<String>>,
        call_count: AtomicUsize,
    }

    impl MockCtTransport {
        fn with_responses(responses: Vec<Result<CtHttpResponse, CtFetchError>>) -> Arc<Self> {
            Arc::new(Self {
                steps: Mutex::new(responses.into_iter().map(MockStep::Immediate).collect()),
                requested_fqdns: Mutex::new(Vec::new()),
                call_count: AtomicUsize::new(0),
            })
        }

        fn with_steps(steps: Vec<MockStep>) -> Arc<Self> {
            Arc::new(Self {
                steps: Mutex::new(steps.into()),
                requested_fqdns: Mutex::new(Vec::new()),
                call_count: AtomicUsize::new(0),
            })
        }

        fn ok_json(json: &str) -> Result<CtHttpResponse, CtFetchError> {
            Ok(CtHttpResponse {
                status_code: 200,
                content_type: Some("application/json".to_string()),
                body: json.as_bytes().to_vec(),
            })
        }

        fn http_error(code: u16) -> Result<CtHttpResponse, CtFetchError> {
            Ok(CtHttpResponse {
                status_code: code,
                content_type: Some("text/plain".to_string()),
                body: format!("error {code}").into_bytes(),
            })
        }

        fn calls(&self) -> usize {
            self.call_count.load(Ordering::SeqCst)
        }

        fn fqdns(&self) -> Vec<String> {
            self.requested_fqdns.lock().unwrap().clone()
        }
    }

    impl CtHttpTransport for MockCtTransport {
        fn fetch<'a>(
            &'a self,
            request: &'a CtHttpRequest,
        ) -> Pin<Box<dyn Future<Output = Result<CtHttpResponse, CtFetchError>> + Send + 'a>> {
            self.call_count.fetch_add(1, Ordering::SeqCst);
            self.requested_fqdns
                .lock()
                .unwrap()
                .push(request.fqdn.clone());
            let step = self.steps.lock().unwrap().pop_front().unwrap_or_else(|| {
                MockStep::Immediate(Err(CtFetchError::Network(
                    "mock queue exhausted (unexpected request)".to_string(),
                )))
            });
            Box::pin(async move {
                match step {
                    MockStep::Immediate(res) => res,
                    MockStep::Delayed { delay, response } => {
                        tokio::time::sleep(delay).await;
                        response
                    }
                }
            })
        }
    }

    fn make_mock_ct_context(
        app_store: &AppStore,
        transport: Arc<MockCtTransport>,
        now_override: Option<OffsetDateTime>,
    ) -> CtExecutionContext {
        let dyn_transport: Arc<dyn CtHttpTransport> = transport;
        CtExecutionContext {
            client: CtClient::with_transport_and_rate_limiter(
                dyn_transport,
                Arc::new(GlobalRateLimiter::new(Duration::ZERO)),
            ),
            credentials: Arc::new(InMemoryCredentialStore::new()),
            proxy_env: ProxyEnv::default(),
            cache: CtCacheRepository::from_paths(app_store.paths()),
            now_override,
        }
    }

    fn spawn_test_tls_server(
        fqdn: &str,
        ca_cn: &str,
        serial_bytes: Vec<u8>,
    ) -> (u16, TrustAnchor<'static>, String, tokio::task::JoinHandle<()>) {
        let now = OffsetDateTime::now_utc();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, ca_cn);
        ca_params
            .distinguished_name
            .push(DnType::OrganizationName, "Test CA Org");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca_params.not_before = now - TimeDuration::days(10);
        ca_params.not_after = now + TimeDuration::days(365);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let anchor =
            webpki::anchor_from_trusted_cert(&CertificateDer::from(ca_cert.der().to_vec()))
                .unwrap()
                .to_owned();

        let mut leaf_params = CertificateParams::new(vec![fqdn.to_string()]).unwrap();
        leaf_params.distinguished_name.push(DnType::CommonName, fqdn);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial_bytes));
        leaf_params.not_before = now - TimeDuration::days(1);
        leaf_params.not_after = now + TimeDuration::days(60);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let parsed = crate::x509::X509Parser::parse_der(leaf_cert.der()).unwrap();
        let normalized_serial = parsed.serial_number.clone();

        let provider = crate::tls_fetch::ring_crypto_provider();
        let certs = vec![CertificateDer::from(leaf_cert.der().to_vec())];
        let key = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let port = std_listener.local_addr().unwrap().port();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acc.accept(stream).await;
                });
            }
        });

        (port, anchor, normalized_serial, handle)
    }

    fn closed_local_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    fn ct_json_for_period(
        issuer_name: &str,
        serial: &str,
        san: &str,
        now: OffsetDateTime,
    ) -> String {
        let nb = format_rfc3339_utc(now - TimeDuration::days(5)).unwrap();
        let na = format_rfc3339_utc(now + TimeDuration::days(85)).unwrap();
        format!(
            r#"[{{"issuer_name":"{issuer_name}","serial_number":"{serial}","name_value":"{san}","not_before":"{nb}","not_after":"{na}"}}]"#
        )
    }

    #[tokio::test]
    async fn check_run_ct_only_queries_eligible_targets_passes_direct_cert_and_persists_results() {
        let dir = TempTestDir::new("ct-check-run-guard");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let manager = RunManager::new();

        let (tls_port, anchor, edge_serial, server_handle) =
            spawn_test_tls_server("cdn.example.com", "Edge Test CA", vec![0x01, 0x02, 0x03, 0x04]);
        let closed_port = closed_local_port();
        let now = OffsetDateTime::now_utc();

        // 4 対象: Standard / Cloudflare(opt-in OFF) / Cloudflare(opt-in ON) / Internal(opt-in ON)
        let mut store = TargetsStore::default();

        let mut t_std = TargetEntry::new("t-std", "std.example.com");
        t_std.port = closed_port;
        t_std.kind = TargetKind::Standard;
        t_std.ct_opt_in = false;
        store.targets.push(t_std);

        let mut t_cf_off = TargetEntry::new("t-cf-off", "cf-off.example.com");
        t_cf_off.port = closed_port;
        t_cf_off.kind = TargetKind::Cloudflare;
        t_cf_off.ct_opt_in = false;
        store.targets.push(t_cf_off);

        let mut t_cf_on = TargetEntry::new("t-cf-on", "cdn.example.com");
        t_cf_on.port = tls_port;
        t_cf_on.kind = TargetKind::Cloudflare;
        t_cf_on.ct_opt_in = true;
        store.targets.push(t_cf_on);

        let mut t_int_on = TargetEntry::new("t-int-on", "int.corp.local");
        t_int_on.port = closed_port;
        t_int_on.kind = TargetKind::Internal;
        t_int_on.ct_opt_in = true;
        store.targets.push(t_int_on);

        save_targets_with(&app_store, store).unwrap();

        let nb = format_rfc3339_utc(now - TimeDuration::days(10)).unwrap();
        let na = format_rfc3339_utc(now + TimeDuration::days(80)).unwrap();

        // cdn.example.com 用: 直接取得エッジ証明書とオリジン証明書候補の両方を返す
        let cf_ct_json = format!(
            r#"[
              {{"issuer_name":"O=Test CA Org, CN=Edge Test CA","serial_number":"{edge_serial}","name_value":"cdn.example.com","not_before":"{nb}","not_after":"{na}"}},
              {{"issuer_name":"C=US, O=Let's Encrypt, CN=R11","serial_number":"AA11BB22","name_value":"cdn.example.com","not_before":"{nb}","not_after":"{na}"}}
            ]"#
        );
        // int.corp.local 用
        let int_ct_json = ct_json_for_period(
            "C=US, O=Let's Encrypt, CN=R11",
            "CC33DD44",
            "int.corp.local",
            now,
        );

        let transport = MockCtTransport::with_responses(vec![
            MockCtTransport::ok_json(&cf_ct_json),
            MockCtTransport::ok_json(&int_ct_json),
        ]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let settings = AppSettings {
            ct_master_enabled: true,
            ct_consent_by_kind: CtConsentByKind {
                internal: true,
                cloudflare: false,
            },
            ct_cache_retention_days: 7,
            ..AppSettings::default()
        };

        let mut progress_events = Vec::new();
        let result = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                max_concurrency: 1, // 決定的な順序でモック応答を消費
                timeout: Duration::from_secs(5),
                settings: settings.clone(),
                proxy_env: ProxyEnv::default(),
                custom_trust_anchors: Some(Arc::new(vec![anchor.clone()])),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            ct_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-guard".into(),
                target_ids: None,
            },
            |ev| progress_events.push(ev),
        )
        .await
        .expect("check run with ct");

        // ガード通過の 2 件（cdn.example.com と int.corp.local）だけ通信が発生
        assert_eq!(transport.calls(), 2);
        let requested = transport.fqdns();
        assert_eq!(requested, vec!["cdn.example.com", "int.corp.local"]);
        assert!(!result.cancelled);
        assert_eq!(result.updates.len(), 4);

        // ガード不成立の 2 件は未照合
        let std_upd = result.updates.iter().find(|u| u.target_id == "t-std").unwrap();
        assert_eq!(
            std_upd.snapshot.ct_result.as_ref().unwrap().status,
            CtStatus::NotChecked
        );
        let cf_off_upd = result
            .updates
            .iter()
            .find(|u| u.target_id == "t-cf-off")
            .unwrap();
        assert_eq!(
            cf_off_upd.snapshot.ct_result.as_ref().unwrap().status,
            CtStatus::NotChecked
        );

        // Cloudflare(opt-in ON): 直接取得証明書と一致判定されエッジ除外されたうえでオリジン候補が残る
        let cf_on_upd = result
            .updates
            .iter()
            .find(|u| u.target_id == "t-cf-on")
            .unwrap();
        assert_eq!(cf_on_upd.snapshot.status, CheckStatus::Ok);
        let cf_ct = cf_on_upd.snapshot.ct_result.clone().unwrap();
        assert_eq!(cf_ct.status, CtStatus::Ok);
        assert_eq!(cf_ct.direct_cert_matched, Some(true));
        assert_eq!(cf_ct.excluded_direct_count, 1);
        assert_eq!(cf_ct.candidates.len(), 1);
        assert_eq!(cf_ct.candidates[0].serial_number, "AA11BB22");
        assert!(cf_ct.representative.is_some());
        assert_eq!(cf_ct.cache_meta.as_ref().unwrap().from_cache, false);

        // Internal(opt-in ON + 同意済): 直接取得不可でも CT 照合結果と代表値が入る
        let int_on_upd = result
            .updates
            .iter()
            .find(|u| u.target_id == "t-int-on")
            .unwrap();
        assert_eq!(int_on_upd.snapshot.status, CheckStatus::DirectUnreachable);
        let int_ct = int_on_upd.snapshot.ct_result.as_ref().unwrap();
        assert_eq!(int_ct.status, CtStatus::Ok);
        assert_eq!(int_ct.direct_cert_matched, None);
        assert_eq!(int_ct.candidates.len(), 1);
        assert_eq!(int_ct.candidates[0].serial_number, "CC33DD44");
        assert!(int_ct.representative.is_some());

        // 既存 save_results / load_results 経由で CT 結果がそのまま永続化・復元されること
        let persisted = save_results_with(
            &app_store,
            SaveResultsRequest {
                last_run_at: Some(result.finished_at.clone()),
                updates: result.updates,
            },
        )
        .expect("save results with ct");
        let reloaded = load_results_with(&app_store).expect("reload results with ct");
        assert_eq!(reloaded.results, persisted);
        let saved_cf = reloaded
            .results
            .results
            .iter()
            .find(|r| r.target_id == "t-cf-on")
            .unwrap();
        assert_eq!(
            saved_cf
                .latest_snapshot
                .as_ref()
                .unwrap()
                .ct_result
                .as_ref()
                .unwrap(),
            &cf_ct
        );

        // 内部同意 OFF かつマスター OFF の場合は一切通信が発生しないことも確認
        let zero_transport = MockCtTransport::with_responses(vec![]);
        let zero_ctx = make_mock_ct_context(&app_store, Arc::clone(&zero_transport), Some(now));
        let off_settings = AppSettings {
            ct_master_enabled: false,
            ct_consent_by_kind: CtConsentByKind {
                internal: true,
                cloudflare: true,
            },
            ..AppSettings::default()
        };
        let off_res = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                timeout: Duration::from_secs(5),
                settings: off_settings,
                proxy_env: ProxyEnv::default(),
                custom_trust_anchors: Some(Arc::new(vec![anchor])),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            zero_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-master-off".into(),
                target_ids: None,
            },
            |_| {},
        )
        .await
        .expect("master off check run");
        assert_eq!(zero_transport.calls(), 0);
        assert!(off_res.updates.iter().all(|u| {
            u.snapshot.ct_result.as_ref().unwrap().status == CtStatus::NotChecked
        }));

        server_handle.abort();
    }

    #[tokio::test]
    async fn check_run_ct_uses_valid_cache_without_network_call() {
        let dir = TempTestDir::new("ct-check-run-cache");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let manager = RunManager::new();

        let now = OffsetDateTime::now_utc();
        let fetched_at = now - TimeDuration::days(1);

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-cached", "cached.example.com");
        entry.port = closed_local_port();
        entry.kind = TargetKind::Cloudflare;
        entry.ct_opt_in = true;
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        // 有効期間内のキャッシュを事前投入
        let cache = CtCacheRepository::from_paths(app_store.paths());
        cache
            .upsert_and_save(
                "cached.example.com",
                &[CtRawCandidate {
                    issuer_name: "C=US, O=Let's Encrypt, CN=R11".into(),
                    serial_number: "99AABBCC".into(),
                    san: vec!["cached.example.com".into()],
                    not_before: format_rfc3339_utc(now - TimeDuration::days(10)).unwrap(),
                    not_after: format_rfc3339_utc(now + TimeDuration::days(80)).unwrap(),
                }],
                fetched_at,
                7,
            )
            .unwrap();

        let transport = MockCtTransport::with_responses(vec![]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let settings = AppSettings {
            ct_master_enabled: true,
            ct_cache_retention_days: 7,
            ..AppSettings::default()
        };

        let result = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                timeout: Duration::from_secs(2),
                settings,
                proxy_env: ProxyEnv::default(),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            ct_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-cache".into(),
                target_ids: None,
            },
            |_| {},
        )
        .await
        .expect("cached check run");

        // 有効キャッシュがあるため crt.sh への通信は一切発生しない
        assert_eq!(transport.calls(), 0);
        let ct = result.updates[0].snapshot.ct_result.as_ref().unwrap();
        assert_eq!(ct.status, CtStatus::Ok);
        assert_eq!(ct.candidates.len(), 1);
        assert_eq!(ct.candidates[0].serial_number, "99AABBCC");
        let meta = ct.cache_meta.as_ref().unwrap();
        assert!(meta.from_cache);
        assert_eq!(meta.fetched_at, format_rfc3339_utc(fetched_at).unwrap());
    }

    #[tokio::test]
    async fn check_run_ct_failure_is_isolated_from_tls_success() {
        let dir = TempTestDir::new("ct-failure-isolation");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let manager = RunManager::new();

        let (tls_port, anchor, _, server_handle) = spawn_test_tls_server(
            "tls-ok.example.com",
            "Trusted Local CA",
            vec![0x11, 0x22, 0x33],
        );

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-1", "tls-ok.example.com");
        entry.port = tls_port;
        entry.kind = TargetKind::Cloudflare;
        entry.ct_opt_in = true;
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        let transport = MockCtTransport::with_responses(vec![MockCtTransport::http_error(503)]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), None);

        let settings = AppSettings {
            ct_master_enabled: true,
            ..AppSettings::default()
        };

        let result = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                timeout: Duration::from_secs(5),
                settings,
                proxy_env: ProxyEnv::default(),
                custom_trust_anchors: Some(Arc::new(vec![anchor])),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            ct_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-fail-isolated".into(),
                target_ids: None,
            },
            |_| {},
        )
        .await
        .expect("check run succeeds despite ct failure");

        assert_eq!(transport.calls(), 1);
        assert_eq!(result.updates.len(), 1);

        let snap = &result.updates[0].snapshot;
        // TLS 本体の結果は正常のまま残る
        assert_eq!(snap.status, CheckStatus::Ok);
        assert_eq!(snap.chain_verified, Some(true));
        assert!(snap.error_message.is_none());
        assert!(snap.subject.is_some());
        assert!(snap.days_remaining.is_some());

        // CT 結果だけが照合失敗として分離保持される
        assert_eq!(snap.ct_status.as_deref(), Some("照合失敗"));
        let ct = snap.ct_result.as_ref().unwrap();
        assert_eq!(ct.status, CtStatus::Failed);
        assert!(ct.error_message.as_deref().unwrap().contains("503"));

        server_handle.abort();
    }

    #[tokio::test]
    async fn refresh_target_ct_respects_double_guard_without_network_calls() {
        let dir = TempTestDir::new("ct-refresh-guard");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let mut store = TargetsStore::default();
        store.targets.push(TargetEntry::new("t-std", "std.example.com"));

        let mut cf_off = TargetEntry::new("t-cf-off", "cf-off.example.com");
        cf_off.kind = TargetKind::Cloudflare;
        cf_off.ct_opt_in = false;
        store.targets.push(cf_off);

        let mut cf_on = TargetEntry::new("t-cf-on", "cf-on.example.com");
        cf_on.kind = TargetKind::Cloudflare;
        cf_on.ct_opt_in = true;
        store.targets.push(cf_on);

        let mut int_on = TargetEntry::new("t-int-on", "int.corp.local");
        int_on.kind = TargetKind::Internal;
        int_on.ct_opt_in = true;
        store.targets.push(int_on);

        save_targets_with(&app_store, store).unwrap();

        let transport = MockCtTransport::with_responses(vec![]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), None);

        // 1. マスタースイッチ OFF -> MasterDisabled
        app_store
            .save_settings(&AppSettings {
                ct_master_enabled: false,
                ..AppSettings::default()
            })
            .unwrap();
        let r_master = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-cf-on".into(),
            },
        )
        .await
        .unwrap();
        assert!(!r_master.eligible);
        assert_eq!(
            r_master.denied_reason,
            Some(CtRefreshDeniedReason::MasterDisabled)
        );
        assert!(r_master.denied_message.is_some());
        assert_eq!(r_master.ct_result.status, CtStatus::NotChecked);
        assert!(r_master.updated_snapshot.is_none());

        // 2. マスター ON・内部同意 OFF で残り 3 パターンを検証
        app_store
            .save_settings(&AppSettings {
                ct_master_enabled: true,
                ct_consent_by_kind: CtConsentByKind {
                    internal: false,
                    cloudflare: false,
                },
                ..AppSettings::default()
            })
            .unwrap();

        let r_std = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-std".into(),
            },
        )
        .await
        .unwrap();
        assert!(!r_std.eligible);
        assert_eq!(
            r_std.denied_reason,
            Some(CtRefreshDeniedReason::StandardKindNotAllowed)
        );

        let r_opt = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-cf-off".into(),
            },
        )
        .await
        .unwrap();
        assert!(!r_opt.eligible);
        assert_eq!(
            r_opt.denied_reason,
            Some(CtRefreshDeniedReason::TargetOptInDisabled)
        );

        let r_int = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-int-on".into(),
            },
        )
        .await
        .unwrap();
        assert!(!r_int.eligible);
        assert_eq!(
            r_int.denied_reason,
            Some(CtRefreshDeniedReason::InternalConsentRequired)
        );

        // 4 件とも一切通信していない
        assert_eq!(transport.calls(), 0);
    }

    #[tokio::test]
    async fn refresh_target_ct_overwrites_valid_cache_on_success_and_preserves_cache_on_failure() {
        let dir = TempTestDir::new("ct-refresh-cache-lifecycle");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let now = OffsetDateTime::now_utc();
        let initial_fetched = now - TimeDuration::days(1);
        let initial_fetched_str = format_rfc3339_utc(initial_fetched).unwrap();

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-cf", "refresh.example.com");
        entry.kind = TargetKind::Cloudflare;
        entry.ct_opt_in = true;
        entry.record_snapshot(CertSnapshot {
            checked_at: format_rfc3339_utc(now - TimeDuration::days(2)).unwrap(),
            status: CheckStatus::Ok,
            days_remaining: Some(80),
            ..Default::default()
        });
        entry.record_snapshot(CertSnapshot {
            checked_at: format_rfc3339_utc(now - TimeDuration::hours(1)).unwrap(),
            status: CheckStatus::Ok,
            subject: Some("CN=refresh.example.com".into()),
            issuer: Some("CN=Edge CA, O=Cloudflare".into()),
            serial_number: Some("EEEE01".into()),
            days_remaining: Some(50),
            chain_verified: Some(true),
            ..Default::default()
        });
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        app_store
            .save_settings(&AppSettings {
                ct_master_enabled: true,
                ct_cache_retention_days: 7,
                ..AppSettings::default()
            })
            .unwrap();

        // 有効期間内のキャッシュ（シリアル AA01）を事前投入
        let cache = CtCacheRepository::from_paths(app_store.paths());
        cache
            .upsert_and_save(
                "refresh.example.com",
                &[CtRawCandidate {
                    issuer_name: "C=US, O=Let's Encrypt, CN=R11".into(),
                    serial_number: "AA01".into(),
                    san: vec!["refresh.example.com".into()],
                    not_before: format_rfc3339_utc(now - TimeDuration::days(10)).unwrap(),
                    not_after: format_rfc3339_utc(now + TimeDuration::days(60)).unwrap(),
                }],
                initial_fetched,
                7,
            )
            .unwrap();

        let fresh_json = ct_json_for_period(
            "C=US, O=Let's Encrypt, CN=R11",
            "BB02",
            "refresh.example.com",
            now,
        );
        let transport = MockCtTransport::with_responses(vec![
            MockCtTransport::http_error(502),
            MockCtTransport::ok_json(&fresh_json),
        ]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        // 1. 有効キャッシュがある状態で強制再照合が失敗 -> 失敗を主結果としつつ旧キャッシュフォールバックを併記し、既存キャッシュファイルは無傷のまま保持される
        let fail_resp = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-cf".into(),
            },
        )
        .await
        .expect("failed refresh returns structured result");
        assert_eq!(transport.calls(), 1);
        assert!(fail_resp.eligible);
        assert_eq!(fail_resp.ct_result.status, CtStatus::Failed);
        let fallback = fail_resp
            .stale_cache_fallback
            .as_ref()
            .expect("valid existing cache must be returned as fallback on refresh failure");
        assert_eq!(fallback.fetched_at, initial_fetched_str);
        assert_eq!(fallback.result.status, CtStatus::Ok);
        assert_eq!(fallback.result.candidates.len(), 1);
        assert_eq!(fallback.result.candidates[0].serial_number, "AA01");
        assert_eq!(
            fallback.result.cache_meta.as_ref().unwrap(),
            &CtCacheMetadata {
                fetched_at: initial_fetched_str.clone(),
                from_cache: true,
            }
        );

        let preserved = cache
            .get_valid_entry("refresh.example.com", now, 7)
            .unwrap()
            .expect("existing valid cache must remain intact");
        assert_eq!(preserved.fetched_at, initial_fetched_str);
        assert_eq!(preserved.candidates.len(), 1);
        assert_eq!(preserved.candidates[0].serial_number, "AA01");

        // TLS スナップショット本体と previous_snapshot も壊れておらず、フォールバックも永続化されている
        let after_fail = app_store.load_targets().unwrap().data;
        let fail_snap = after_fail.targets[0].latest_snapshot.as_ref().unwrap();
        assert_eq!(fail_snap.status, CheckStatus::Ok);
        assert_eq!(fail_snap.days_remaining, Some(50));
        assert_eq!(fail_snap.ct_stale_cache_fallback.as_ref(), Some(fallback));
        assert_eq!(
            after_fail.targets[0]
                .previous_snapshot
                .as_ref()
                .unwrap()
                .days_remaining,
            Some(80)
        );

        // 2. 有効キャッシュ期間内でも再照合成功 -> 強制取得してキャッシュを上書き
        let ok_resp = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-cf".into(),
            },
        )
        .await
        .expect("successful refresh");
        assert_eq!(transport.calls(), 2);
        assert!(ok_resp.eligible);
        assert_eq!(ok_resp.ct_result.status, CtStatus::Ok);
        assert_eq!(ok_resp.ct_result.cache_meta.as_ref().unwrap().from_cache, false);
        assert_eq!(ok_resp.ct_result.candidates.len(), 1);
        assert_eq!(ok_resp.ct_result.candidates[0].serial_number, "BB02");
        assert!(ok_resp.stale_cache_fallback.is_none());

        let updated_cache = cache
            .get_valid_entry("refresh.example.com", now, 7)
            .unwrap()
            .expect("updated cache exists");
        assert_eq!(updated_cache.fetched_at, format_rfc3339_utc(now).unwrap());
        assert_eq!(updated_cache.candidates[0].serial_number, "BB02");

        // targets.json の latest_snapshot にも反映され、旧キャッシュフォールバックはクリアされている
        let after_ok = app_store.load_targets().unwrap().data;
        let ok_snap = after_ok.targets[0].latest_snapshot.as_ref().unwrap();
        assert_eq!(
            ok_snap
                .ct_result
                .as_ref()
                .unwrap()
                .candidates[0]
                .serial_number,
            "BB02"
        );
        assert!(ok_snap.ct_stale_cache_fallback.is_none());
    }

    #[tokio::test]
    async fn refresh_target_ct_returns_stale_cache_fallback_when_valid_cache_and_refresh_fails() {
        let dir = TempTestDir::new("ct-refresh-valid-fallback");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let now = OffsetDateTime::now_utc();
        let valid_fetched = now - TimeDuration::hours(2); // 保持期間 7 日以内の有効キャッシュ
        let valid_fetched_str = format_rfc3339_utc(valid_fetched).unwrap();

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-cf", "valid-cache.example.com");
        entry.kind = TargetKind::Cloudflare;
        entry.ct_opt_in = true;
        entry.record_snapshot(CertSnapshot {
            checked_at: format_rfc3339_utc(now - TimeDuration::hours(1)).unwrap(),
            status: CheckStatus::Ok,
            subject: Some("CN=valid-cache.example.com".into()),
            issuer: Some("CN=Edge CA, O=Cloudflare".into()),
            serial_number: Some("EEEE99".into()),
            days_remaining: Some(45),
            chain_verified: Some(true),
            ..Default::default()
        });
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        app_store
            .save_settings(&AppSettings {
                ct_master_enabled: true,
                ct_cache_retention_days: 7,
                ..AppSettings::default()
            })
            .unwrap();

        // 有効キャッシュ（エッジ証明書 EEEE99 とオリジン候補 DD04 を含む）を事前投入
        let cache = CtCacheRepository::from_paths(app_store.paths());
        cache
            .upsert_and_save(
                "valid-cache.example.com",
                &[
                    CtRawCandidate {
                        issuer_name: "CN=Edge CA, O=Cloudflare".into(),
                        serial_number: "EEEE99".into(),
                        san: vec!["valid-cache.example.com".into()],
                        not_before: format_rfc3339_utc(now - TimeDuration::days(5)).unwrap(),
                        not_after: format_rfc3339_utc(now + TimeDuration::days(45)).unwrap(),
                    },
                    CtRawCandidate {
                        issuer_name: "C=US, O=Let's Encrypt, CN=R11".into(),
                        serial_number: "DD04".into(),
                        san: vec!["valid-cache.example.com".into()],
                        not_before: format_rfc3339_utc(now - TimeDuration::days(10)).unwrap(),
                        not_after: format_rfc3339_utc(now + TimeDuration::days(80)).unwrap(),
                    },
                ],
                valid_fetched,
                7,
            )
            .unwrap();
        let cache_before = fs::read_to_string(cache.cache_file()).unwrap();

        let transport = MockCtTransport::with_responses(vec![Err(CtFetchError::Timeout(
            "operation timed out".into(),
        ))]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let resp = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-cf".into(),
            },
        )
        .await
        .expect("refresh with valid cache fallback");

        assert_eq!(transport.calls(), 1);
        assert!(resp.eligible);
        assert_eq!(resp.ct_result.status, CtStatus::Failed);
        assert!(resp
            .ct_result
            .error_message
            .as_deref()
            .unwrap()
            .contains("タイムアウト"));

        // 有効キャッシュであっても失敗時にフォールバック（取得時刻＋再抽出候補）が返る
        let fallback = resp
            .stale_cache_fallback
            .as_ref()
            .expect("valid cache fallback must be returned on refresh failure");
        assert_eq!(fallback.fetched_at, valid_fetched_str);
        assert_eq!(fallback.result.status, CtStatus::Ok);
        assert_eq!(fallback.result.direct_cert_matched, Some(true));
        assert_eq!(fallback.result.excluded_direct_count, 1);
        assert_eq!(fallback.result.candidates.len(), 1);
        assert_eq!(fallback.result.candidates[0].serial_number, "DD04");
        assert_eq!(
            fallback.result.cache_meta.as_ref().unwrap(),
            &CtCacheMetadata {
                fetched_at: valid_fetched_str.clone(),
                from_cache: true,
            }
        );

        // スナップショットへ永続化され、キャッシュファイル自体は上書きされず保全されている
        let saved_snap = resp.updated_snapshot.as_ref().unwrap();
        assert_eq!(saved_snap.ct_result.as_ref().unwrap().status, CtStatus::Failed);
        assert_eq!(saved_snap.ct_stale_cache_fallback.as_ref(), Some(fallback));
        assert_eq!(fs::read_to_string(cache.cache_file()).unwrap(), cache_before);
    }

    #[tokio::test]
    async fn check_run_ct_failure_returns_stale_cache_fallback_when_cache_exists() {
        let dir = TempTestDir::new("ct-check-run-stale-fallback");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let manager = RunManager::new();

        let now = OffsetDateTime::now_utc();
        let expired_fetched = now - TimeDuration::days(10);
        let expired_fetched_str = format_rfc3339_utc(expired_fetched).unwrap();

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-int", "check-fallback.corp.local");
        entry.port = closed_local_port();
        entry.kind = TargetKind::Internal;
        entry.ct_opt_in = true;
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        let cache = CtCacheRepository::from_paths(app_store.paths());
        cache
            .upsert_and_save(
                "check-fallback.corp.local",
                &[CtRawCandidate {
                    issuer_name: "C=US, O=Let's Encrypt, CN=R11".into(),
                    serial_number: "EE05".into(),
                    san: vec!["check-fallback.corp.local".into()],
                    not_before: format_rfc3339_utc(now - TimeDuration::days(15)).unwrap(),
                    not_after: format_rfc3339_utc(now + TimeDuration::days(75)).unwrap(),
                }],
                expired_fetched,
                7,
            )
            .unwrap();
        let cache_before = fs::read_to_string(cache.cache_file()).unwrap();

        let transport = MockCtTransport::with_responses(vec![Err(CtFetchError::Timeout(
            "operation timed out".into(),
        ))]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let settings = AppSettings {
            ct_master_enabled: true,
            ct_consent_by_kind: CtConsentByKind {
                internal: true,
                cloudflare: false,
            },
            ct_cache_retention_days: 7,
            ..AppSettings::default()
        };

        let result = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                timeout: Duration::from_secs(2),
                settings,
                proxy_env: ProxyEnv::default(),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            ct_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-fallback".into(),
                target_ids: None,
            },
            |_| {},
        )
        .await
        .expect("check run returns fallback on ct failure");

        assert_eq!(transport.calls(), 1);
        assert_eq!(result.updates.len(), 1);
        let snap = &result.updates[0].snapshot;
        assert_eq!(snap.ct_result.as_ref().unwrap().status, CtStatus::Failed);
        let fallback = snap
            .ct_stale_cache_fallback
            .as_ref()
            .expect("check run must attach stale cache fallback on CT failure");
        assert_eq!(fallback.fetched_at, expired_fetched_str);
        assert_eq!(fallback.result.status, CtStatus::Ok);
        assert_eq!(fallback.result.candidates.len(), 1);
        assert_eq!(fallback.result.candidates[0].serial_number, "EE05");
        assert_eq!(fs::read_to_string(cache.cache_file()).unwrap(), cache_before);
    }

    #[tokio::test]
    async fn refresh_target_ct_returns_stale_cache_fallback_when_expired_and_refresh_fails() {
        let dir = TempTestDir::new("ct-refresh-stale-fallback");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let now = OffsetDateTime::now_utc();
        let expired_fetched = now - TimeDuration::days(10); // 保持期間 7 日を超過
        let expired_fetched_str = format_rfc3339_utc(expired_fetched).unwrap();

        let mut store = TargetsStore::default();
        let mut entry = TargetEntry::new("t-int", "stale.corp.local");
        entry.kind = TargetKind::Internal;
        entry.ct_opt_in = true;
        store.targets.push(entry);
        save_targets_with(&app_store, store).unwrap();

        app_store
            .save_settings(&AppSettings {
                ct_master_enabled: true,
                ct_consent_by_kind: CtConsentByKind {
                    internal: true,
                    cloudflare: false,
                },
                ct_cache_retention_days: 7,
                ..AppSettings::default()
            })
            .unwrap();

        // 期限切れキャッシュ（10 日前取得、シリアル CC03）を投入
        let cache = CtCacheRepository::from_paths(app_store.paths());
        cache
            .upsert_and_save(
                "stale.corp.local",
                &[CtRawCandidate {
                    issuer_name: "C=US, O=Let's Encrypt, CN=R11".into(),
                    serial_number: "CC03".into(),
                    san: vec!["stale.corp.local".into()],
                    not_before: format_rfc3339_utc(now - TimeDuration::days(20)).unwrap(),
                    not_after: format_rfc3339_utc(now + TimeDuration::days(70)).unwrap(),
                }],
                expired_fetched,
                7,
            )
            .unwrap();

        let transport = MockCtTransport::with_responses(vec![Err(CtFetchError::Network(
            "crt.sh connection refused".into(),
        ))]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let resp = refresh_target_ct_with_ct(
            &app_store,
            &ct_ctx,
            RefreshTargetCtRequest {
                target_id: "t-int".into(),
            },
        )
        .await
        .expect("refresh with stale fallback");

        assert_eq!(transport.calls(), 1);
        assert!(resp.eligible);

        // 主結果は照合失敗
        assert_eq!(resp.ct_result.status, CtStatus::Failed);
        assert!(resp
            .ct_result
            .error_message
            .as_deref()
            .unwrap()
            .contains("connection refused"));

        // 古いキャッシュの取得時刻と再抽出候補が併せて返る
        let fallback = resp
            .stale_cache_fallback
            .as_ref()
            .expect("stale cache fallback must be returned");
        assert_eq!(fallback.fetched_at, expired_fetched_str);
        assert_eq!(fallback.result.status, CtStatus::Ok);
        assert_eq!(fallback.result.candidates.len(), 1);
        assert_eq!(fallback.result.candidates[0].serial_number, "CC03");
        assert!(fallback.result.representative.is_some());
        assert_eq!(
            fallback.result.cache_meta.as_ref().unwrap(),
            &CtCacheMetadata {
                fetched_at: expired_fetched_str.clone(),
                from_cache: true,
            }
        );

        // スナップショットにも併せて永続化され、ct-cache.json の旧キャッシュも壊れていない
        let saved_snap = resp.updated_snapshot.as_ref().unwrap();
        assert_eq!(saved_snap.ct_result.as_ref().unwrap().status, CtStatus::Failed);
        assert_eq!(saved_snap.ct_stale_cache_fallback.as_ref(), Some(fallback));
        let raw_cache = cache.load().unwrap().data;
        assert!(raw_cache.entries.contains_key("stale.corp.local"));
    }

    #[tokio::test]
    async fn check_run_cancel_preserves_completed_ct_and_marks_unexecuted_ct_as_not_checked() {
        let dir = TempTestDir::new("ct-check-run-cancel");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let manager = RunManager::new();

        let now = OffsetDateTime::now_utc();
        let closed_port = closed_local_port();

        // 3 件目用に接続だけ受けて応答しないスタールサーバーを用意
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stall_listener.accept().await {
                held.push(stream);
            }
        });

        let mut store = TargetsStore::default();

        let mut t1 = TargetEntry::new("t-ct-1", "first.corp.local");
        t1.port = closed_port;
        t1.kind = TargetKind::Internal;
        t1.ct_opt_in = true;
        store.targets.push(t1);

        let mut t2 = TargetEntry::new("t-ct-2", "second.corp.local");
        t2.port = closed_port;
        t2.kind = TargetKind::Internal;
        t2.ct_opt_in = true;
        store.targets.push(t2);

        let mut t3 = TargetEntry::new("t-tls-stall", "stall.example.com");
        t3.port = stall_port;
        t3.kind = TargetKind::Standard;
        store.targets.push(t3);

        save_targets_with(&app_store, store).unwrap();

        let first_json = ct_json_for_period(
            "C=US, O=Let's Encrypt, CN=R11",
            "11AA22BB",
            "first.corp.local\\nsecond.corp.local",
            now,
        );
        let second_json = ct_json_for_period(
            "C=US, O=Let's Encrypt, CN=R11",
            "33CC44DD",
            "first.corp.local\\nsecond.corp.local",
            now,
        );

        // 1 件目の CT は即成功、2 件目の CT は長時間待機（その間にキャンセル発火）
        let transport = MockCtTransport::with_steps(vec![
            MockStep::Immediate(MockCtTransport::ok_json(&first_json)),
            MockStep::Delayed {
                delay: Duration::from_secs(10),
                response: MockCtTransport::ok_json(&second_json),
            },
        ]);
        let ct_ctx = make_mock_ct_context(&app_store, Arc::clone(&transport), Some(now));

        let settings = AppSettings {
            ct_master_enabled: true,
            ct_consent_by_kind: CtConsentByKind {
                internal: true,
                cloudflare: false,
            },
            ..AppSettings::default()
        };

        let cancel_manager = manager.clone();
        let mut tls_completed_count = 0usize;
        let mut ct_first_completed = false;
        let result = execute_check_run_with_ct(
            &app_store,
            &manager,
            RunnerConfig {
                max_concurrency: 3,
                timeout: Duration::from_secs(10),
                settings,
                proxy_env: ProxyEnv::default(),
                connect_host_override: Some("127.0.0.1".into()),
                ..Default::default()
            },
            ct_ctx,
            StartCheckRunRequest {
                run_id: "run-ct-cancel".into(),
                target_ids: None,
            },
            |ev| {
                if ev.ct_completed == Some(1) {
                    ct_first_completed = true;
                }
                if ev.completed > tls_completed_count {
                    tls_completed_count = ev.completed;
                }
                // t-ct-1 と t-ct-2 の TLS が完了し、かつ 1 件目の CT が完了した直後にキャンセルする
                if tls_completed_count >= 2 && ct_first_completed {
                    cancel_manager.cancel_active();
                }
            },
        )
        .await
        .expect("cancelled check run completes cleanly");

        assert!(result.cancelled);
        assert!(!manager.is_running());

        // TLS がスタールしていた t-tls-stall は完了済み更新に含まれない
        assert!(result.updates.iter().all(|u| u.target_id != "t-tls-stall"));
        assert_eq!(result.updates.len(), 2);

        // 完了済みの 1 件は CT 結果が保持され、CT キュー未実行（中断）のもう 1 件は未照合扱いになる
        let ok_ct_count = result
            .updates
            .iter()
            .filter(|u| u.snapshot.ct_result.as_ref().unwrap().status == CtStatus::Ok)
            .count();
        let not_checked_count = result
            .updates
            .iter()
            .filter(|u| u.snapshot.ct_result.as_ref().unwrap().status == CtStatus::NotChecked)
            .count();
        assert_eq!(ok_ct_count, 1);
        assert_eq!(not_checked_count, 1);

        // 既存 save_results で完了済み結果（CT 完了分＋CT 未照合分）を保存できること
        let saved = save_results_with(
            &app_store,
            SaveResultsRequest {
                last_run_at: Some(result.finished_at),
                updates: result.updates,
            },
        )
        .expect("save partial cancelled results");
        assert_eq!(
            saved
                .results
                .iter()
                .filter(|r| r.latest_snapshot.is_some())
                .count(),
            2
        );

        stall_task.abort();
    }

    #[test]
    fn ct_command_dtos_serialize_to_expected_typescript_camel_case_keys() {
        let denied = RefreshTargetCtResponse {
            target_id: "t-1".into(),
            eligible: false,
            denied_reason: Some(CtRefreshDeniedReason::InternalConsentRequired),
            denied_message: Some("内部種別の CT 照合を行うには初回同意が必要です".into()),
            ct_result: CtLookupResult::not_checked(),
            stale_cache_fallback: None,
            updated_snapshot: None,
        };
        let denied_json: serde_json::Value = serde_json::to_value(&denied).unwrap();
        assert_eq!(denied_json["targetId"], "t-1");
        assert_eq!(denied_json["eligible"], false);
        assert_eq!(denied_json["deniedReason"], "internal_consent_required");
        assert!(denied_json["deniedMessage"].is_string());
        assert_eq!(denied_json["ctResult"]["status"], "not_checked");
        assert!(denied_json.get("staleCacheFallback").is_none());
        assert!(denied_json.get("updatedSnapshot").is_none());

        let snap = CertSnapshot {
            checked_at: "2026-12-29T00:00:00Z".into(),
            status: CheckStatus::Ok,
            ct_status: Some("照合失敗".into()),
            ct_result: Some(CtLookupResult::failed("http 503")),
            ct_stale_cache_fallback: Some(CtStaleCacheFallback {
                fetched_at: "2026-12-10T00:00:00Z".into(),
                result: CtLookupResult::no_records(None, None),
            }),
            ..Default::default()
        };
        let snap_json: serde_json::Value = serde_json::to_value(&snap).unwrap();
        assert_eq!(snap_json["ctStatus"], "照合失敗");
        assert_eq!(snap_json["ctResult"]["status"], "failed");
        assert_eq!(
            snap_json["ctStaleCacheFallback"]["fetchedAt"],
            "2026-12-10T00:00:00Z"
        );
        assert_eq!(
            snap_json["ctStaleCacheFallback"]["result"]["status"],
            "no_records"
        );

        let prog = CheckProgressEventPayload {
            run_id: "run-1".into(),
            completed: 2,
            total: 3,
            target_id: "t-1".into(),
            cancelled: false,
            snapshot: Some(snap),
            ct_completed: Some(1),
            ct_total: Some(2),
        };
        let prog_json: serde_json::Value = serde_json::to_value(&prog).unwrap();
        assert_eq!(prog_json["ctCompleted"], 1);
        assert_eq!(prog_json["ctTotal"], 2);
    }

    #[test]
    fn export_csv_command_writes_file_and_serializes_dtos() {
        let dir = TempTestDir::new("export-csv-cmd");
        let output_path = dir.path().join("certkura-20261229.csv");

        let req_json = serde_json::json!({
            "defaultFileName": "certkura-20261229.csv",
            "rows": [
                {
                    "fqdn": "example.com",
                    "port": 443,
                    "kind": "通常",
                    "status": "正常",
                    "daysRemaining": -3,
                    "notAfter": "2026-12-26",
                    "issuer": "CN=R11, O=Let's Encrypt",
                    "valueSource": "direct",
                    "ctStatus": null,
                    "memo": "=1+1",
                    "checkedAt": "2026-12-29 10:00:00"
                }
            ]
        });
        let req: ExportCsvRequest = serde_json::from_value(req_json).expect("deserialize req");
        assert_eq!(
            req.default_file_name.as_deref(),
            Some("certkura-20261229.csv")
        );
        assert_eq!(req.rows.len(), 1);

        let resp = export_csv_to_path_with(&output_path, &req.rows).expect("export csv");
        assert!(!resp.cancelled);
        assert_eq!(resp.row_count, 1);
        assert!(resp.saved_path.is_some());

        let resp_json: serde_json::Value = serde_json::to_value(&resp).unwrap();
        assert_eq!(resp_json["cancelled"], false);
        assert_eq!(resp_json["rowCount"], 1);
        assert!(resp_json["savedPath"].is_string());

        let cancelled_json: serde_json::Value =
            serde_json::to_value(ExportCsvResponse::cancelled()).unwrap();
        assert_eq!(cancelled_json["cancelled"], true);
        assert_eq!(cancelled_json["rowCount"], 0);
        assert!(cancelled_json.get("savedPath").is_none());

        let raw = fs::read(&output_path).expect("read exported csv");
        assert!(raw.starts_with(crate::csv_export::UTF8_BOM));
        let text = std::str::from_utf8(&raw[3..]).expect("utf8 csv");
        assert!(text.contains(",-3,"));
        assert!(text.contains("'=1+1"));
    }
}
