//! FQDN 一覧・スナップショット・アプリ設定のデータモデル定義。

use crate::ct::CtLookupResult;
use serde::{Deserialize, Serialize};
use std::fmt;

/// 現在のデータスキーマバージョン。
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
/// 既定の TLS ポート番号。
pub const DEFAULT_TLS_PORT: u16 = 443;
/// 既定の CT キャッシュ保持日数。
pub const DEFAULT_CT_CACHE_RETENTION_DAYS: u32 = 7;
/// 既定の全体タイムアウト（秒）。
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
/// 既定の同時実行並列数。
pub const DEFAULT_MAX_CONCURRENCY: usize = 10;

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_tls_port() -> u16 {
    DEFAULT_TLS_PORT
}

fn default_ct_cache_retention_days() -> u32 {
    DEFAULT_CT_CACHE_RETENTION_DAYS
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_concurrency() -> usize {
    DEFAULT_MAX_CONCURRENCY
}

/// 監視対象 FQDN の種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// 通常（既定）。
    #[default]
    Standard,
    /// Cloudflare 配下。
    Cloudflare,
    /// 内部（社内・プライベート PKI 等）。
    Internal,
}

/// 証明書チェック結果のステータス。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// 未チェック。
    #[default]
    Unchecked,
    /// 正常。
    Ok,
    /// 期限注意。
    Warning,
    /// 期限間近（危険）。
    Critical,
    /// 期限切れ。
    Expired,
    /// 取得・検証エラー。
    Error,
    /// 直接取得不可（内部種別のネットワーク不達等。CT のみ対象）。
    DirectUnreachable,
}

/// 既存キャッシュがある状態で CT 再照合が失敗した際に併せて保持する旧キャッシュ情報（有効・期限切れを問わない）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtStaleCacheFallback {
    /// 旧キャッシュの取得時刻（RFC 3339 UTC）。
    pub fetched_at: String,
    /// 旧キャッシュの生候補から再抽出した候補・発行者グループ・代表値等。
    pub result: CtLookupResult,
}

/// 1 回分の証明書チェックスナップショット。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertSnapshot {
    /// チェック実行日時（RFC 3339 形式）。
    pub checked_at: String,
    /// 判定ステータス。
    #[serde(default)]
    pub status: CheckStatus,
    /// 証明書の Subject。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// 証明書の Issuer。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// 有効期間開始（RFC 3339 形式）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// 有効期間終了（RFC 3339 形式）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// 残り日数（期限切れ時は負数）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    /// シリアル番号（16 進表記）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// SHA-256 フィンガープリント。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_sha256: Option<String>,
    /// SAN (Subject Alternative Name) 一覧。
    #[serde(default)]
    pub san: Vec<String>,
    /// 証明書チェーン検証結果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_verified: Option<bool>,
    /// CT 照合結果サマリ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_status: Option<String>,
    /// CT 照合の詳細結果（候補・発行者グループ・代表値・3 状態・キャッシュメタデータ等）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_result: Option<CtLookupResult>,
    /// 既存キャッシュがある状態で再照合失敗した場合の旧キャッシュ情報（有効・期限切れを問わない）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ct_stale_cache_fallback: Option<CtStaleCacheFallback>,
    /// エラー時の詳細メッセージ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// FQDN 監視対象 1 件分のエントリ。
///
/// 最新スナップショットに加え、前回スナップショットを 1 世代保持する。
/// 種別が通常（[`TargetKind::Standard`]）の場合、読み込み時・保存時ともに `ct_opt_in` は常に `false` へ正規化される。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "RawTargetEntry")]
pub struct TargetEntry {
    /// エントリ識別子。
    pub id: String,
    /// 対象 FQDN。
    pub fqdn: String,
    /// 接続ポート番号（既定 443）。
    #[serde(default = "default_tls_port")]
    pub port: u16,
    /// 種別（通常 / Cloudflare 配下 / 内部。既定は通常）。
    #[serde(default)]
    pub kind: TargetKind,
    /// CT 照合オプトイン（既定 false。通常種別では常に false）。
    #[serde(default)]
    pub ct_opt_in: bool,
    /// 自由記述メモ。
    #[serde(default)]
    pub memo: String,
    /// 最新チェック結果スナップショット。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<CertSnapshot>,
    /// 前回チェック結果スナップショット（1 世代保持）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_snapshot: Option<CertSnapshot>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTargetEntry {
    id: String,
    fqdn: String,
    #[serde(default = "default_tls_port")]
    port: u16,
    #[serde(default)]
    kind: TargetKind,
    #[serde(default)]
    ct_opt_in: bool,
    #[serde(default)]
    memo: String,
    #[serde(default)]
    latest_snapshot: Option<CertSnapshot>,
    #[serde(default)]
    previous_snapshot: Option<CertSnapshot>,
}

impl From<RawTargetEntry> for TargetEntry {
    fn from(raw: RawTargetEntry) -> Self {
        let mut entry = Self {
            id: raw.id,
            fqdn: raw.fqdn,
            port: raw.port,
            kind: raw.kind,
            ct_opt_in: raw.ct_opt_in,
            memo: raw.memo,
            latest_snapshot: raw.latest_snapshot,
            previous_snapshot: raw.previous_snapshot,
        };
        entry.normalize_ct_opt_in();
        entry
    }
}

impl TargetEntry {
    /// 既定値で新しい FQDN エントリを作成する。
    pub fn new(id: impl Into<String>, fqdn: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            fqdn: fqdn.into(),
            port: DEFAULT_TLS_PORT,
            kind: TargetKind::Standard,
            ct_opt_in: false,
            memo: String::new(),
            latest_snapshot: None,
            previous_snapshot: None,
        }
    }

    /// 対象の種別を変更する。通常種別へ変更した場合は CT オプトインを自動で OFF にする。
    pub fn set_kind(&mut self, kind: TargetKind) {
        self.kind = kind;
        self.normalize_ct_opt_in();
    }

    /// 種別に応じて CT オプトインフラグを正規化する（通常種別では常に `false`）。
    pub fn normalize_ct_opt_in(&mut self) {
        if self.kind == TargetKind::Standard {
            self.ct_opt_in = false;
        }
    }

    /// 新しいスナップショットを記録し、直前の最新スナップショットを 1 世代だけ前回枠へ退避する。
    pub fn record_snapshot(&mut self, next: CertSnapshot) {
        self.previous_snapshot = self.latest_snapshot.replace(next);
    }
}

/// `targets.json` のルートデータ構造。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetsStore {
    /// スキーマバージョン。
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// 監視対象 FQDN 一覧。
    #[serde(default)]
    pub targets: Vec<TargetEntry>,
    /// 最終一括チェック実行日時（RFC 3339 形式）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
}

impl TargetsStore {
    /// 全エントリの整合性正規化（通常種別の CT オプトイン強制 OFF）を適用する。
    pub fn normalize(&mut self) {
        for entry in &mut self.targets {
            entry.normalize_ct_opt_in();
        }
    }
}

impl Default for TargetsStore {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            targets: Vec::new(),
            last_run_at: None,
        }
    }
}

/// 手動プロキシ設定。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualProxySettings {
    /// プロキシホスト名または IP。
    pub host: String,
    /// プロキシポート番号。
    pub port: u16,
    /// 任意のプロキシ認証ユーザー名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 旧形式互換読み込み用の任意プロキシ認証パスワード。
    ///
    /// 保存先を Windows Credential Manager へ移行したため、シリアライズ時（`settings.json` 保存時）
    /// には一切書き出さない。
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
}

impl fmt::Debug for ManualProxySettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManualProxySettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// 一覧のソート対象列。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListSortKey {
    /// 残り日数（既定）。
    #[default]
    DaysRemaining,
    /// 有効期限。
    NotAfter,
    /// FQDN。
    Fqdn,
    /// 種別。
    Kind,
    /// 状態。
    Status,
}

/// 一覧のソート順。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortDirection {
    /// 昇順（既定）。
    #[default]
    Asc,
    /// 降順。
    Desc,
}

/// 種別単位の CT 照合初回同意記録。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtConsentByKind {
    /// 内部種別の CT 照合に関する初回同意済みフラグ。
    #[serde(default)]
    pub internal: bool,
    /// Cloudflare 配下種別の CT 照合同意フラグ。
    #[serde(default)]
    pub cloudflare: bool,
}

/// `settings.json` のルートデータ構造。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    /// スキーマバージョン。
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// 手動プロキシ設定（未設定時は None）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_proxy: Option<ManualProxySettings>,
    /// CT キャッシュ保持日数（既定 7 日）。
    #[serde(default = "default_ct_cache_retention_days")]
    pub ct_cache_retention_days: u32,
    /// 1 ターゲットあたり全体タイムアウト（秒、既定 10 秒）。
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// 一括チェック時の同時実行並列数（既定 10）。
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    /// CT 照合の全体マスタースイッチ（既定 OFF。後続フェーズで有効化）。
    #[serde(default)]
    pub ct_master_enabled: bool,
    /// 種別単位の CT 初回同意記録。
    #[serde(default)]
    pub ct_consent_by_kind: CtConsentByKind,
    /// 一覧のソート対象列（既定: 残り日数）。
    #[serde(default)]
    pub list_sort_key: ListSortKey,
    /// 一覧のソート順（既定: 昇順）。
    #[serde(default)]
    pub list_sort_direction: SortDirection,
    /// 一覧の発行者グルーピング表示（既定: OFF）。
    #[serde(default)]
    pub group_by_issuer: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            manual_proxy: None,
            ct_cache_retention_days: DEFAULT_CT_CACHE_RETENTION_DAYS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            ct_master_enabled: false,
            ct_consent_by_kind: CtConsentByKind::default(),
            list_sort_key: ListSortKey::default(),
            list_sort_direction: SortDirection::default(),
            group_by_issuer: false,
        }
    }
}

/// フロントエンド公開用の手動プロキシ設定（パスワードを構造体レベルで除外）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicManualProxySettings {
    /// プロキシホスト名または IP。
    pub host: String,
    /// プロキシポート番号。
    pub port: u16,
    /// 任意のプロキシ認証ユーザー名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl From<&ManualProxySettings> for PublicManualProxySettings {
    fn from(value: &ManualProxySettings) -> Self {
        Self {
            host: value.host.clone(),
            port: value.port,
            username: value.username.clone(),
        }
    }
}

/// フロントエンド公開用のアプリ設定（プロキシパスワードを含めず、設定済みフラグのみ渡す）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAppSettings {
    /// スキーマバージョン。
    pub schema_version: u32,
    /// 手動プロキシ設定（パスワード除外済み）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manual_proxy: Option<PublicManualProxySettings>,
    /// プロキシ認証パスワードが設定済みかどうか。
    pub proxy_password_configured: bool,
    /// CT キャッシュ保持日数（既定 7 日）。
    pub ct_cache_retention_days: u32,
    /// 1 ターゲットあたり全体タイムアウト（秒）。
    pub timeout_secs: u64,
    /// 一括チェック時の同時実行並列数。
    pub max_concurrency: usize,
    /// CT 照合の全体マスタースイッチ。
    pub ct_master_enabled: bool,
    /// 種別単位の CT 初回同意記録。
    pub ct_consent_by_kind: CtConsentByKind,
    /// 一覧のソート対象列。
    pub list_sort_key: ListSortKey,
    /// 一覧のソート順。
    pub list_sort_direction: SortDirection,
    /// 一覧の発行者グルーピング表示。
    pub group_by_issuer: bool,
}

impl PublicAppSettings {
    /// 内部の [`AppSettings`] からパスワードを除外した公開設定を生成する。
    pub fn from_settings(settings: &AppSettings, proxy_password_configured: bool) -> Self {
        Self {
            schema_version: settings.schema_version,
            manual_proxy: settings.manual_proxy.as_ref().map(Into::into),
            proxy_password_configured,
            ct_cache_retention_days: settings.ct_cache_retention_days,
            timeout_secs: settings.timeout_secs,
            max_concurrency: settings.max_concurrency,
            ct_master_enabled: settings.ct_master_enabled,
            ct_consent_by_kind: settings.ct_consent_by_kind.clone(),
            list_sort_key: settings.list_sort_key,
            list_sort_direction: settings.list_sort_direction,
            group_by_issuer: settings.group_by_issuer,
        }
    }
}

/// 対象 1 件分の最終・前回チェック結果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetResultEntry {
    /// 対象エントリ ID（`TargetEntry.id`）。
    pub target_id: String,
    /// 最新チェック結果スナップショット。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_snapshot: Option<CertSnapshot>,
    /// 前回チェック結果スナップショット（1 世代保持）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_snapshot: Option<CertSnapshot>,
}

/// 最終チェック結果一覧のスナップショット。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResultsSnapshot {
    /// 最終一括チェック実行日時（RFC 3339 形式）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    /// 各対象のチェック結果一覧。
    #[serde(default)]
    pub results: Vec<TargetResultEntry>,
}

impl From<&TargetsStore> for CheckResultsSnapshot {
    fn from(store: &TargetsStore) -> Self {
        Self {
            last_run_at: store.last_run_at.clone(),
            results: store
                .targets
                .iter()
                .map(|entry| TargetResultEntry {
                    target_id: entry.id.clone(),
                    latest_snapshot: entry.latest_snapshot.clone(),
                    previous_snapshot: entry.previous_snapshot.clone(),
                })
                .collect(),
        }
    }
}

/// 最終チェック結果の保存用 1 件更新入力。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetResultUpdate {
    /// 対象エントリ ID（`TargetEntry.id`）。
    pub target_id: String,
    /// 新たに記録するチェック結果スナップショット。
    pub snapshot: CertSnapshot,
}

/// 最終チェック結果の保存リクエスト。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveResultsRequest {
    /// 最終一括チェック実行日時（RFC 3339 形式）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    /// 各対象の更新スナップショット一覧。
    #[serde(default)]
    pub updates: Vec<TargetResultUpdate>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_entry_defaults_match_spec() {
        let minimal_json = r#"{"id":"t-1","fqdn":"example.com"}"#;
        let entry: TargetEntry = serde_json::from_str(minimal_json).expect("deserialize entry");
        assert_eq!(entry.fqdn, "example.com");
        assert_eq!(entry.port, 443);
        assert_eq!(entry.kind, TargetKind::Standard);
        assert!(!entry.ct_opt_in);
        assert_eq!(entry.memo, "");
        assert!(entry.latest_snapshot.is_none());
        assert!(entry.previous_snapshot.is_none());
    }

    #[test]
    fn record_snapshot_keeps_exactly_one_previous_generation() {
        let mut entry = TargetEntry::new("t-1", "example.com");
        let s1 = CertSnapshot {
            checked_at: "2026-10-01T00:00:00Z".into(),
            status: CheckStatus::Ok,
            serial_number: Some("01".into()),
            ..Default::default()
        };
        let s2 = CertSnapshot {
            checked_at: "2026-11-01T00:00:00Z".into(),
            status: CheckStatus::Warning,
            serial_number: Some("02".into()),
            ..Default::default()
        };
        let s3 = CertSnapshot {
            checked_at: "2026-12-01T00:00:00Z".into(),
            status: CheckStatus::Ok,
            serial_number: Some("03".into()),
            ..Default::default()
        };

        entry.record_snapshot(s1.clone());
        assert_eq!(entry.latest_snapshot, Some(s1.clone()));
        assert_eq!(entry.previous_snapshot, None);

        entry.record_snapshot(s2.clone());
        assert_eq!(entry.latest_snapshot, Some(s2.clone()));
        assert_eq!(entry.previous_snapshot, Some(s1));

        entry.record_snapshot(s3.clone());
        assert_eq!(entry.latest_snapshot, Some(s3));
        assert_eq!(entry.previous_snapshot, Some(s2));
    }

    #[test]
    fn app_settings_defaults_and_proxy_redaction() {
        let settings: AppSettings = serde_json::from_str("{}").expect("deserialize empty settings");
        assert_eq!(settings.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(settings.manual_proxy, None);
        assert_eq!(settings.ct_cache_retention_days, 7);
        assert_eq!(settings.list_sort_key, ListSortKey::DaysRemaining);
        assert_eq!(settings.list_sort_direction, SortDirection::Asc);
        assert!(!settings.group_by_issuer);

        let proxy = ManualProxySettings {
            host: "proxy.corp.local".into(),
            port: 8080,
            username: Some("alice".into()),
            password: Some("super-secret".into()),
        };
        let debug_str = format!("{proxy:?}");
        assert!(!debug_str.contains("super-secret"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn app_settings_list_ui_preferences_backward_compat_and_roundtrip() {
        // P3 以前の settings.json（ソート・グルーピング項目なし）を既定値で読み込めること
        let legacy_json = r#"{
            "schemaVersion": 1,
            "ctCacheRetentionDays": 7,
            "timeoutSecs": 10,
            "maxConcurrency": 10,
            "ctMasterEnabled": false
        }"#;
        let parsed: AppSettings =
            serde_json::from_str(legacy_json).expect("deserialize legacy settings without list prefs");
        assert_eq!(parsed.list_sort_key, ListSortKey::DaysRemaining);
        assert_eq!(parsed.list_sort_direction, SortDirection::Asc);
        assert!(!parsed.group_by_issuer);

        // 明示値のシリアライズ（camelCase キー + snake_case enum）とラウンドトリップ
        let updated = AppSettings {
            list_sort_key: ListSortKey::Status,
            list_sort_direction: SortDirection::Desc,
            group_by_issuer: true,
            ..parsed
        };
        let serialized = serde_json::to_string(&updated).expect("serialize settings");
        assert!(serialized.contains("\"listSortKey\":\"status\""));
        assert!(serialized.contains("\"listSortDirection\":\"desc\""));
        assert!(serialized.contains("\"groupByIssuer\":true"));

        let roundtripped: AppSettings =
            serde_json::from_str(&serialized).expect("roundtrip settings");
        assert_eq!(roundtripped, updated);

        let public = PublicAppSettings::from_settings(&updated, false);
        let public_json = serde_json::to_string(&public).expect("serialize public settings");
        assert!(public_json.contains("\"listSortKey\":\"status\""));
        assert!(public_json.contains("\"listSortDirection\":\"desc\""));
        assert!(public_json.contains("\"groupByIssuer\":true"));
    }

    #[test]
    fn settings_serialization_never_writes_proxy_password_but_deserializes_legacy() {
        // 旧形式 JSON（平文パスワードあり）は互換読み込みできること
        let legacy_json = r#"{
            "schemaVersion": 1,
            "manualProxy": {
                "host": "proxy.corp.local",
                "port": 8080,
                "username": "alice",
                "password": "legacy-secret-value"
            },
            "ctCacheRetentionDays": 14
        }"#;
        let parsed: AppSettings =
            serde_json::from_str(legacy_json).expect("deserialize legacy settings");
        assert_eq!(
            parsed.manual_proxy.as_ref().unwrap().password.as_deref(),
            Some("legacy-secret-value")
        );

        // シリアライズ時は password フィールドおよび平文値が一切書き出されないこと
        let serialized = serde_json::to_string(&parsed).expect("serialize settings");
        assert!(!serialized.contains("legacy-secret-value"));
        assert!(!serialized.contains("\"password\""));

        // フロントエンド公開用構造体にもパスワードが含まれず、設定済みフラグのみ持つこと
        let public = PublicAppSettings::from_settings(&parsed, true);
        let public_json = serde_json::to_string(&public).expect("serialize public settings");
        assert!(!public_json.contains("legacy-secret-value"));
        assert!(!public_json.contains("\"password\""));
        assert!(public_json.contains("\"proxyPasswordConfigured\":true"));
    }

    #[test]
    fn changing_kind_to_standard_disables_ct_opt_in_while_others_preserve_it() {
        let mut entry = TargetEntry::new("t-1", "cdn.example.com");
        entry.set_kind(TargetKind::Cloudflare);
        entry.ct_opt_in = true;

        // Cloudflare -> Internal では CT フラグが保持される
        entry.set_kind(TargetKind::Internal);
        assert_eq!(entry.kind, TargetKind::Internal);
        assert!(entry.ct_opt_in);

        // Internal -> Standard では CT フラグが自動で OFF になる
        entry.set_kind(TargetKind::Standard);
        assert_eq!(entry.kind, TargetKind::Standard);
        assert!(!entry.ct_opt_in);

        // JSON 読み込み時にも通常種別の ctOptIn: true は false へ正規化される
        let raw_standard = r#"{"id":"t-2","fqdn":"std.example.com","kind":"standard","ctOptIn":true}"#;
        let parsed_std: TargetEntry = serde_json::from_str(raw_standard).unwrap();
        assert_eq!(parsed_std.kind, TargetKind::Standard);
        assert!(!parsed_std.ct_opt_in);

        // 通常以外（cloudflare / internal）の ctOptIn: true は読み込み時も保持される
        let raw_cf = r#"{"id":"t-3","fqdn":"cf.example.com","kind":"cloudflare","ctOptIn":true}"#;
        let parsed_cf: TargetEntry = serde_json::from_str(raw_cf).unwrap();
        assert_eq!(parsed_cf.kind, TargetKind::Cloudflare);
        assert!(parsed_cf.ct_opt_in);

        let raw_int = r#"{"id":"t-4","fqdn":"int.corp.local","kind":"internal","ctOptIn":true}"#;
        let parsed_int: TargetEntry = serde_json::from_str(raw_int).unwrap();
        assert_eq!(parsed_int.kind, TargetKind::Internal);
        assert!(parsed_int.ct_opt_in);
    }
}
