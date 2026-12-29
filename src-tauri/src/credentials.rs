//! プロキシ資格情報ストレージ抽象化および起動時移行モジュール。
//!
//! - Windows では `keyring` クレート（`windows-native` フィーチャ）を通じて
//!   Windows Credential Manager に保存する（サービス名 `jp.monokurado.certkura`、ユーザー名 `proxy`）。
//! - 単体テストおよび非 Windows 環境では [`ProxyCredentialStore`] トレイトを差し替えて検証できる。
//! - 起動時の自動移行では、`settings.json` に残存する平文プロキシパスワードを資格情報ストアへ移し、
//!   保存成功後にのみ `settings.json` から除去する。失敗時は平文を残したまま未完了状態を返す。

use crate::store::{AppSettings, AppStore};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Mutex;

/// Windows Credential Manager のサービス名（ターゲット識別子）。
pub const PROXY_CREDENTIAL_SERVICE: &str = "jp.monokurado.certkura";
/// Windows Credential Manager のユーザー名。
pub const PROXY_CREDENTIAL_USERNAME: &str = "proxy";

/// 資格情報ストア操作エラー（メッセージ内にパスワード文字列を含めないこと）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    /// このプラットフォームでは OS 資格情報ストアが利用できない。
    Unavailable(String),
    /// OS 資格情報ストアの読み書き・削除に失敗した。
    Backend(String),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "資格情報ストアが利用できません: {msg}"),
            Self::Backend(msg) => write!(f, "資格情報ストアの操作に失敗しました: {msg}"),
        }
    }
}

impl std::error::Error for CredentialError {}

/// プロキシ認証パスワード保存先の抽象化トレイト。
pub trait ProxyCredentialStore: Send + Sync {
    /// 保存済みプロキシパスワードを取得する（未登録時は `Ok(None)`）。
    fn get_proxy_password(&self) -> Result<Option<String>, CredentialError>;

    /// プロキシパスワードを保存（既存値があれば上書き）する。
    fn set_proxy_password(&self, password: &str) -> Result<(), CredentialError>;

    /// プロキシパスワードを削除する（未登録でも `Ok(())` とする）。
    fn delete_proxy_password(&self) -> Result<(), CredentialError>;

    /// プロキシパスワードが設定済み（空でない値が登録済み）かどうかを返す。
    fn has_proxy_password(&self) -> Result<bool, CredentialError> {
        Ok(self
            .get_proxy_password()?
            .is_some_and(|password| !password.is_empty()))
    }
}

/// Windows Credential Manager をバックエンドとする本番実装。
#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct WindowsCredentialStore {
    service: String,
    username: String,
}

#[cfg(windows)]
impl Default for WindowsCredentialStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl WindowsCredentialStore {
    /// 既定のサービス名（`jp.monokurado.certkura`）・ユーザー名（`proxy`）で初期化する。
    pub fn new() -> Self {
        Self {
            service: PROXY_CREDENTIAL_SERVICE.to_string(),
            username: PROXY_CREDENTIAL_USERNAME.to_string(),
        }
    }

    fn entry(&self) -> Result<keyring::Entry, CredentialError> {
        keyring::Entry::new(&self.service, &self.username)
            .map_err(|e| CredentialError::Backend(describe_keyring_error_ja(&e).to_string()))
    }
}

#[cfg(windows)]
fn describe_keyring_error_ja(err: &keyring::Error) -> &'static str {
    match err {
        keyring::Error::NoStorageAccess(_) => {
            "Windows 資格情報マネージャーへアクセスできませんでした"
        }
        keyring::Error::TooLong(_, _) => {
            "プロキシパスワードが長すぎるため Windows 資格情報マネージャーに保存できませんでした"
        }
        keyring::Error::BadEncoding(_) => {
            "Windows 資格情報マネージャーの保存データを読み取れませんでした"
        }
        keyring::Error::Invalid(_, _) => "資格情報の指定形式が不正です",
        _ => "Windows 資格情報マネージャーとの連携に失敗しました",
    }
}

#[cfg(windows)]
impl ProxyCredentialStore for WindowsCredentialStore {
    fn get_proxy_password(&self) -> Result<Option<String>, CredentialError> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CredentialError::Backend(
                describe_keyring_error_ja(&err).to_string(),
            )),
        }
    }

    fn set_proxy_password(&self, password: &str) -> Result<(), CredentialError> {
        let entry = self.entry()?;
        entry.set_password(password).map_err(|err| {
            CredentialError::Backend(describe_keyring_error_ja(&err).to_string())
        })
    }

    fn delete_proxy_password(&self) -> Result<(), CredentialError> {
        let entry = self.entry()?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CredentialError::Backend(
                describe_keyring_error_ja(&err).to_string(),
            )),
        }
    }
}

/// 非 Windows 環境向けのフォールバック実装（Windows Credential Manager 非存在環境）。
///
/// 読み取り時は未登録（`Ok(None)`）を返し、書き込み・削除時は未対応エラーを返すことで、
/// 非対応環境で誤って平文移行を完了扱いにして平文を消去する事故を防ぐ。
#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableCredentialStore;

#[cfg(not(windows))]
impl ProxyCredentialStore for UnavailableCredentialStore {
    fn get_proxy_password(&self) -> Result<Option<String>, CredentialError> {
        Ok(None)
    }

    fn set_proxy_password(&self, _password: &str) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable(
            "Windows Credential Manager はこの OS では利用できません".to_string(),
        ))
    }

    fn delete_proxy_password(&self) -> Result<(), CredentialError> {
        Err(CredentialError::Unavailable(
            "Windows Credential Manager はこの OS では利用できません".to_string(),
        ))
    }
}

/// 実行 OS に応じた既定の資格情報ストアを返す。
pub fn default_credential_store() -> Box<dyn ProxyCredentialStore> {
    #[cfg(windows)]
    {
        Box::new(WindowsCredentialStore::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(UnavailableCredentialStore)
    }
}

/// 単体テスト向けのインメモリ資格情報ストア。
///
/// `Debug` 出力時は保持しているパスワードを `[REDACTED]` でマスクする。
#[derive(Default)]
pub struct InMemoryCredentialStore {
    secret: Mutex<Option<String>>,
    fail_read: Option<String>,
    fail_write: Option<String>,
    fail_delete: Option<String>,
}

impl fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_secret = self
            .secret
            .lock()
            .map(|guard| guard.is_some())
            .unwrap_or(false);
        f.debug_struct("InMemoryCredentialStore")
            .field("secret", &if has_secret { Some("[REDACTED]") } else { None })
            .field("fail_read", &self.fail_read.is_some())
            .field("fail_write", &self.fail_write.is_some())
            .field("fail_delete", &self.fail_delete.is_some())
            .finish()
    }
}

impl InMemoryCredentialStore {
    /// 空のインメモリストアを作成する。
    pub fn new() -> Self {
        Self::default()
    }

    /// 初期パスワード登録済みのインメモリストアを作成する。
    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            secret: Mutex::new(Some(password.into())),
            ..Self::default()
        }
    }

    /// 書き込み操作を必ず失敗させるテスト用ストアを作成する。
    pub fn failing_writes(reason: impl Into<String>) -> Self {
        Self {
            fail_write: Some(reason.into()),
            ..Self::default()
        }
    }

    /// 読み取り操作を必ず失敗させるテスト用ストアを作成する。
    pub fn failing_reads(reason: impl Into<String>) -> Self {
        Self {
            fail_read: Some(reason.into()),
            ..Self::default()
        }
    }

    /// 削除操作を必ず失敗させるテスト用ストアを作成する。
    pub fn failing_deletes(reason: impl Into<String>) -> Self {
        Self {
            fail_delete: Some(reason.into()),
            ..Self::default()
        }
    }
}

impl ProxyCredentialStore for InMemoryCredentialStore {
    fn get_proxy_password(&self) -> Result<Option<String>, CredentialError> {
        if let Some(reason) = &self.fail_read {
            return Err(CredentialError::Backend(reason.clone()));
        }
        let guard = self
            .secret
            .lock()
            .map_err(|_| CredentialError::Backend("インメモリストアのロック取得に失敗".into()))?;
        Ok(guard.clone())
    }

    fn set_proxy_password(&self, password: &str) -> Result<(), CredentialError> {
        if let Some(reason) = &self.fail_write {
            return Err(CredentialError::Backend(reason.clone()));
        }
        let mut guard = self
            .secret
            .lock()
            .map_err(|_| CredentialError::Backend("インメモリストアのロック取得に失敗".into()))?;
        *guard = Some(password.to_string());
        Ok(())
    }

    fn delete_proxy_password(&self) -> Result<(), CredentialError> {
        if let Some(reason) = &self.fail_delete {
            return Err(CredentialError::Backend(reason.clone()));
        }
        let mut guard = self
            .secret
            .lock()
            .map_err(|_| CredentialError::Backend("インメモリストアのロック取得に失敗".into()))?;
        *guard = None;
        Ok(())
    }
}

/// 起動時の平文プロキシパスワード自動移行の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationState {
    /// `settings.json` に平文パスワードが存在しなかったため移行不要。
    NotNeeded,
    /// 平文パスワードを資格情報ストアへ移行し、`settings.json` から除去した。
    Migrated,
    /// 移行に失敗したため未完了（`settings.json` に平文が残存しており次回起動時に再試行される）。
    Pending,
}

/// 起動時の平文プロキシパスワード自動移行結果（フロントエンド通知用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyPasswordMigrationStatus {
    /// 移行状態。
    pub state: MigrationState,
    /// 移行未完了時の詳細メッセージ（パスワード文字列は含めない）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl ProxyPasswordMigrationStatus {
    /// 移行不要ステータスを作成する。
    pub fn not_needed() -> Self {
        Self {
            state: MigrationState::NotNeeded,
            error_message: None,
        }
    }

    /// 移行完了ステータスを作成する。
    pub fn migrated() -> Self {
        Self {
            state: MigrationState::Migrated,
            error_message: None,
        }
    }

    /// 移行未完了ステータスを作成する。
    pub fn pending(error_message: impl Into<String>) -> Self {
        Self {
            state: MigrationState::Pending,
            error_message: Some(error_message.into()),
        }
    }
}

/// 起動時自動移行処理の総合結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsMigrationOutcome {
    /// 移行処理後のアプリ設定（移行成功時は `manual_proxy.password` が `None`）。
    pub settings: AppSettings,
    /// プロキシパスワードが設定済み（資格情報ストア登録済み、または未移行の平文が残存）かどうか。
    pub proxy_password_configured: bool,
    /// 移行状態とエラー詳細。
    pub migration: ProxyPasswordMigrationStatus,
}

/// `settings.json` に残存する平文プロキシパスワードを資格情報ストアへ自動移行する。
///
/// - 平文が存在する場合、先に資格情報ストアへ書き込む。
/// - 書き込みに成功した場合のみ `settings.json` からパスワードを除去してアトミック保存する。
/// - 資格情報ストアへの書き込み、または `settings.json` の再保存に失敗した場合は、
///   平文パスワードを消さずに [`MigrationState::Pending`] を返し、次回起動時の再試行を可能にする。
pub fn migrate_legacy_proxy_password(
    app_store: &AppStore,
    mut settings: AppSettings,
    creds: &dyn ProxyCredentialStore,
) -> SettingsMigrationOutcome {
    let legacy_password = settings
        .manual_proxy
        .as_ref()
        .and_then(|proxy| proxy.password.clone());

    let Some(plaintext) = legacy_password else {
        let configured = creds.has_proxy_password().unwrap_or(false);
        return SettingsMigrationOutcome {
            settings,
            proxy_password_configured: configured,
            migration: ProxyPasswordMigrationStatus::not_needed(),
        };
    };

    // 空文字の旧フィールドが残っていた場合は資格情報ストアには書き込まず、settings.json から除去する。
    if plaintext.is_empty() {
        if let Some(proxy) = settings.manual_proxy.as_mut() {
            proxy.password = None;
        }
        match app_store.save_settings(&settings) {
            Ok(()) => {
                let configured = creds.has_proxy_password().unwrap_or(false);
                return SettingsMigrationOutcome {
                    settings,
                    proxy_password_configured: configured,
                    migration: ProxyPasswordMigrationStatus::not_needed(),
                };
            }
            Err(err) => {
                if let Some(proxy) = settings.manual_proxy.as_mut() {
                    proxy.password = Some(plaintext);
                }
                let configured = creds.has_proxy_password().unwrap_or(false);
                return SettingsMigrationOutcome {
                    settings,
                    proxy_password_configured: configured,
                    migration: ProxyPasswordMigrationStatus::pending(format!(
                        "旧設定ファイルからの空パスワード項目除去に失敗しました: {err}"
                    )),
                };
            }
        }
    }

    // 1. 資格情報ストアへ保存する。失敗した場合は settings.json を一切書き換えない。
    if let Err(err) = creds.set_proxy_password(&plaintext) {
        return SettingsMigrationOutcome {
            settings,
            proxy_password_configured: true,
            migration: ProxyPasswordMigrationStatus::pending(format!(
                "プロキシパスワードの資格情報ストア移行に失敗しました（次回起動時に再試行します）: {err}"
            )),
        };
    }

    // 2. 資格情報ストアへの保存に成功したので、settings.json から平文パスワードを除去して保存し直す。
    if let Some(proxy) = settings.manual_proxy.as_mut() {
        proxy.password = None;
    }

    if let Err(err) = app_store.save_settings(&settings) {
        // アトミック保存に失敗した場合は元ファイルが残っているため、メモリ状態も平文保持に戻す。
        if let Some(proxy) = settings.manual_proxy.as_mut() {
            proxy.password = Some(plaintext);
        }
        return SettingsMigrationOutcome {
            settings,
            proxy_password_configured: true,
            migration: ProxyPasswordMigrationStatus::pending(format!(
                "資格情報ストアへ保存しましたが settings.json の更新に失敗しました（次回起動時に再試行します）: {err}"
            )),
        };
    }

    SettingsMigrationOutcome {
        settings,
        proxy_password_configured: true,
        migration: ProxyPasswordMigrationStatus::migrated(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::AppPaths;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "certkura-cred-test-{label}-{}-{seq}",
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
    fn in_memory_store_crud_and_debug_redaction() {
        let store = InMemoryCredentialStore::new();
        assert_eq!(store.get_proxy_password().unwrap(), None);
        assert!(!store.has_proxy_password().unwrap());

        store.set_proxy_password("top-secret-pw").unwrap();
        assert_eq!(
            store.get_proxy_password().unwrap().as_deref(),
            Some("top-secret-pw")
        );
        assert!(store.has_proxy_password().unwrap());

        let debug_str = format!("{store:?}");
        assert!(!debug_str.contains("top-secret-pw"));
        assert!(debug_str.contains("[REDACTED]"));

        store.delete_proxy_password().unwrap();
        assert_eq!(store.get_proxy_password().unwrap(), None);
        // 未登録状態での再削除も冪等に成功する
        store.delete_proxy_password().unwrap();
    }

    #[test]
    fn migration_succeeds_and_removes_plaintext_from_settings_json() {
        let dir = TempTestDir::new("migrate-ok");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let cred_store = InMemoryCredentialStore::new();

        // 旧形式の settings.json（平文パスワードあり）を配置
        let legacy_json = r#"{
  "schemaVersion": 1,
  "manualProxy": {
    "host": "proxy.corp.local",
    "port": 8080,
    "username": "alice",
    "password": "legacy-plaintext-password"
  },
  "ctCacheRetentionDays": 14
}"#;
        fs::write(app_store.paths().settings_file(), legacy_json).unwrap();

        let loaded = app_store.load_settings().unwrap();
        assert_eq!(
            loaded.data.manual_proxy.as_ref().unwrap().password.as_deref(),
            Some("legacy-plaintext-password")
        );

        let outcome = migrate_legacy_proxy_password(&app_store, loaded.data, &cred_store);
        assert_eq!(outcome.migration.state, MigrationState::Migrated);
        assert!(outcome.migration.error_message.is_none());
        assert!(outcome.proxy_password_configured);
        assert_eq!(
            outcome.settings.manual_proxy.as_ref().unwrap().password,
            None
        );
        assert_eq!(
            cred_store.get_proxy_password().unwrap().as_deref(),
            Some("legacy-plaintext-password")
        );

        // settings.json から平文パスワードが完全に除去されていること
        let raw_after = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(!raw_after.contains("legacy-plaintext-password"));
        assert!(!raw_after.contains("\"password\""));

        // 次回起動時は移行不要かつ設定済みとして扱われること
        let reloaded = app_store.load_settings().unwrap();
        let next_outcome = migrate_legacy_proxy_password(&app_store, reloaded.data, &cred_store);
        assert_eq!(next_outcome.migration.state, MigrationState::NotNeeded);
        assert!(next_outcome.proxy_password_configured);
    }

    #[test]
    fn migration_failure_preserves_plaintext_and_allows_next_startup_retry() {
        let dir = TempTestDir::new("migrate-fail");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let failing_creds = InMemoryCredentialStore::failing_writes("credential manager locked");

        let legacy_json = r#"{
  "schemaVersion": 1,
  "manualProxy": {
    "host": "proxy.corp.local",
    "port": 3128,
    "username": "bob",
    "password": "must-not-be-lost"
  },
  "ctCacheRetentionDays": 7
}"#;
        fs::write(app_store.paths().settings_file(), legacy_json).unwrap();

        let loaded = app_store.load_settings().unwrap();
        let failed = migrate_legacy_proxy_password(&app_store, loaded.data, &failing_creds);

        assert_eq!(failed.migration.state, MigrationState::Pending);
        let msg = failed.migration.error_message.as_deref().unwrap();
        assert!(msg.contains("credential manager locked"));
        assert!(!msg.contains("must-not-be-lost"));
        assert!(failed.proxy_password_configured);

        // 移行失敗時は settings.json の平文を消していないこと
        let raw_still_present = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(raw_still_present.contains("must-not-be-lost"));

        // 次回起動時に正常な資格情報ストアで再試行すると移行完了すること
        let healthy_creds = InMemoryCredentialStore::new();
        let reloaded = app_store.load_settings().unwrap();
        let retried = migrate_legacy_proxy_password(&app_store, reloaded.data, &healthy_creds);
        assert_eq!(retried.migration.state, MigrationState::Migrated);
        assert!(retried.proxy_password_configured);
        assert_eq!(
            healthy_creds.get_proxy_password().unwrap().as_deref(),
            Some("must-not-be-lost")
        );

        let raw_cleaned = fs::read_to_string(app_store.paths().settings_file()).unwrap();
        assert!(!raw_cleaned.contains("must-not-be-lost"));
        assert!(!raw_cleaned.contains("\"password\""));
    }

    #[test]
    fn migration_not_needed_when_no_legacy_password_exists() {
        let dir = TempTestDir::new("migrate-none");
        let app_store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));
        let cred_store = InMemoryCredentialStore::with_password("already-in-vault");

        let loaded = app_store.load_settings().unwrap();
        let outcome = migrate_legacy_proxy_password(&app_store, loaded.data, &cred_store);
        assert_eq!(outcome.migration.state, MigrationState::NotNeeded);
        assert!(outcome.proxy_password_configured);
        // ファイルが存在しなかった場合は不要に作成しない
        assert!(!app_store.paths().settings_file().exists());
    }
}
