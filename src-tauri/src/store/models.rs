//! FQDN 一覧・スナップショット・アプリ設定のデータモデル定義。

use serde::{Deserialize, Serialize};
use std::fmt;

/// 現在のデータスキーマバージョン。
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
/// 既定の TLS ポート番号。
pub const DEFAULT_TLS_PORT: u16 = 443;
/// 既定の CT キャッシュ保持日数。
pub const DEFAULT_CT_CACHE_RETENTION_DAYS: u32 = 7;

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_tls_port() -> u16 {
    DEFAULT_TLS_PORT
}

fn default_ct_cache_retention_days() -> u32 {
    DEFAULT_CT_CACHE_RETENTION_DAYS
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
    /// エラー時の詳細メッセージ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// FQDN 監視対象 1 件分のエントリ。
///
/// 最新スナップショットに加え、前回スナップショットを 1 世代保持する。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
    /// CT 照合オプトイン（既定 false）。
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
    /// 任意のプロキシ認証パスワード。
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            manual_proxy: None,
            ct_cache_retention_days: DEFAULT_CT_CACHE_RETENTION_DAYS,
        }
    }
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
}
