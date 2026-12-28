//! Tauri コマンド層（引数検証と `store` / `credentials` への委譲のみを担当）。
//!
//! `tauri-app` フィーチャ非有効時（Linux VM 上での `cargo test --lib --no-default-features`）でも
//! コマンド層の引数検証・委譲・平文除外・自動移行ロジックを単体テストできるよう、
//! 実処理を `*_with` 関数として分離している。

use crate::credentials::{
    migrate_legacy_proxy_password, ProxyCredentialStore, ProxyPasswordMigrationStatus,
};
use crate::store::models::CURRENT_SCHEMA_VERSION;
use crate::store::{
    AppSettings, AppStore, CheckResultsSnapshot, CorruptBackupInfo, ManualProxySettings,
    PublicAppSettings, PublicManualProxySettings, SaveResultsRequest, TargetsStore,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// CT キャッシュ保持日数の最大許容値。
const MAX_CT_CACHE_RETENTION_DAYS: u32 = 3650;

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

    match &request.proxy_password {
        ProxyPasswordUpdate::Keep => {
            // 未移行の平文パスワードが settings.json に残っている場合、上書き保存で消失させないため
            // 先に資格情報ストアへの移行を試みる。移行できない場合は設定保存を中断する。
            let existing = app_store.load_settings().map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{InMemoryCredentialStore, MigrationState};
    use crate::store::{AppPaths, CertSnapshot, CheckStatus, TargetEntry, TargetResultUpdate};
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
                    schema_version: None,
                    manual_proxy: None,
                    ct_cache_retention_days: 0,
                    proxy_password: ProxyPasswordUpdate::Keep,
                }
            )
            .is_err()
        );
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    schema_version: None,
                    manual_proxy: Some(PublicManualProxySettings {
                        host: "proxy.local".into(),
                        port: 0,
                        username: None,
                    }),
                    ct_cache_retention_days: 7,
                    proxy_password: ProxyPasswordUpdate::Keep,
                }
            )
            .is_err()
        );
        assert!(
            save_settings_with(
                &app_store,
                &cred_store,
                SaveSettingsRequest {
                    schema_version: None,
                    manual_proxy: None,
                    ct_cache_retention_days: 7,
                    proxy_password: ProxyPasswordUpdate::Set {
                        password: String::new(),
                    },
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
                schema_version: None,
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Set {
                    password: "new-proxy-pw".into(),
                },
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
                schema_version: None,
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 30,
                proxy_password: ProxyPasswordUpdate::Keep,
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
                schema_version: None,
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 30,
                proxy_password: ProxyPasswordUpdate::Clear,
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
                schema_version: None,
                manual_proxy: Some(PublicManualProxySettings {
                    host: "proxy.corp.local".into(),
                    port: 8080,
                    username: Some("alice".into()),
                }),
                ct_cache_retention_days: 14,
                proxy_password: ProxyPasswordUpdate::Keep,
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
}
