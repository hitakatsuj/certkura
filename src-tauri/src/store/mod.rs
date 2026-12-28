//! データ永続化モジュール。
//!
//! - パス解決は [`paths`] に集約（既定 `%LOCALAPPDATA%\CertKura`）
//! - JSON のアトミック書き込みおよび破損ファイル退避リカバリは [`atomic`] に集約
//! - FQDN 一覧・スナップショット・設定のデータモデルは [`models`] に集約

pub mod atomic;
pub mod models;
pub mod paths;

pub use atomic::{CorruptBackupInfo, LoadOutcome, StoreError};
pub use models::{
    AppSettings, CertSnapshot, CheckResultsSnapshot, CheckStatus, ManualProxySettings,
    PublicAppSettings, PublicManualProxySettings, SaveResultsRequest, TargetEntry, TargetKind,
    TargetResultEntry, TargetResultUpdate, TargetsStore,
};
pub use paths::AppPaths;

/// アプリケーション永続化ストアのファサード。
#[derive(Debug, Clone)]
pub struct AppStore {
    paths: AppPaths,
}

impl AppStore {
    /// OS 既定の保存先（Windows では `%LOCALAPPDATA%\CertKura`）でストアを初期化する。
    pub fn resolve() -> Result<Self, StoreError> {
        Ok(Self {
            paths: AppPaths::resolve()?,
        })
    }

    /// 任意のベースディレクトリでストアを初期化する（テスト用）。
    pub fn with_paths(paths: AppPaths) -> Self {
        Self { paths }
    }

    /// 解決済みパス設定を参照する。
    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    /// FQDN 一覧を読み込む（破損時は退避して初期状態を返す）。
    pub fn load_targets(&self) -> Result<LoadOutcome<TargetsStore>, StoreError> {
        atomic::load_json_or_recover(&self.paths.targets_file())
    }

    /// FQDN 一覧をアトミックに保存する。
    pub fn save_targets(&self, data: &TargetsStore) -> Result<(), StoreError> {
        atomic::write_json_atomic(&self.paths.targets_file(), data)
    }

    /// アプリ設定を読み込む（破損時は退避して初期状態を返す）。
    pub fn load_settings(&self) -> Result<LoadOutcome<AppSettings>, StoreError> {
        atomic::load_json_or_recover(&self.paths.settings_file())
    }

    /// アプリ設定をアトミックに保存する。
    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), StoreError> {
        atomic::write_json_atomic(&self.paths.settings_file(), settings)
    }

    /// 最終チェック結果（各対象のスナップショットと最終実行日時）を読み込む。
    pub fn load_results(&self) -> Result<LoadOutcome<CheckResultsSnapshot>, StoreError> {
        let outcome = self.load_targets()?;
        Ok(LoadOutcome {
            data: CheckResultsSnapshot::from(&outcome.data),
            recovered_from_corrupt: outcome.recovered_from_corrupt,
        })
    }

    /// 最終チェック結果を `targets.json` に反映し（前回スナップショット 1 世代保持）、アトミックに保存する。
    pub fn save_results(
        &self,
        request: &SaveResultsRequest,
    ) -> Result<CheckResultsSnapshot, StoreError> {
        let mut store = self.load_targets()?.data;
        if let Some(last_run_at) = &request.last_run_at {
            store.last_run_at = Some(last_run_at.clone());
        }
        for update in &request.updates {
            if let Some(entry) = store.targets.iter_mut().find(|t| t.id == update.target_id) {
                entry.record_snapshot(update.snapshot.clone());
            }
        }
        self.save_targets(&store)?;
        Ok(CheckResultsSnapshot::from(&store))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "certkura-test-{label}-{}-{seq}",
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
    fn load_missing_files_returns_defaults_without_backup() {
        let dir = TempTestDir::new("missing");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let targets = store.load_targets().expect("load default targets");
        assert_eq!(targets.data, TargetsStore::default());
        assert!(targets.recovered_from_corrupt.is_none());

        let settings = store.load_settings().expect("load default settings");
        assert_eq!(settings.data, AppSettings::default());
        assert_eq!(settings.data.ct_cache_retention_days, 7);
        assert!(settings.recovered_from_corrupt.is_none());
    }

    #[test]
    fn atomic_save_and_overwrite_leaves_no_temp_files() {
        let dir = TempTestDir::new("atomic-write");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let mut targets = TargetsStore::default();
        let mut entry = TargetEntry::new("id-1", "api.example.com");
        entry.kind = TargetKind::Cloudflare;
        entry.ct_opt_in = true;
        entry.memo = "本番API".into();
        entry.record_snapshot(CertSnapshot {
            checked_at: "2026-12-01T00:00:00Z".into(),
            status: CheckStatus::Ok,
            days_remaining: Some(45),
            ..Default::default()
        });
        targets.targets.push(entry);

        store.save_targets(&targets).expect("first save");

        // 2 回目の保存で既存ファイルをアトミックに置換できることを確認
        targets.targets[0].record_snapshot(CertSnapshot {
            checked_at: "2026-12-22T00:00:00Z".into(),
            status: CheckStatus::Warning,
            days_remaining: Some(24),
            ..Default::default()
        });
        store.save_targets(&targets).expect("overwrite save");

        let loaded = store.load_targets().expect("reload targets");
        assert!(loaded.recovered_from_corrupt.is_none());
        assert_eq!(loaded.data, targets);
        assert!(loaded.data.targets[0].previous_snapshot.is_some());
        assert!(loaded.data.targets[0].latest_snapshot.is_some());

        // 一時ファイルが残留していないことを確認
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temp files remained: {leftovers:?}");
    }

    #[test]
    fn corrupt_json_is_evacuated_and_returns_default_state() {
        let dir = TempTestDir::new("corrupt-json");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let broken_content = b"{ not valid json !!!";
        fs::write(store.paths().targets_file(), broken_content).expect("write broken json");

        let loaded = store
            .load_targets()
            .expect("corrupt file should recover to default");
        assert_eq!(loaded.data, TargetsStore::default());

        let backup = loaded
            .recovered_from_corrupt
            .expect("corrupt backup info should be present");
        assert_eq!(backup.original_path, store.paths().targets_file());
        assert!(!store.paths().targets_file().exists());
        assert!(backup.backup_path.exists());
        assert_eq!(
            fs::read(&backup.backup_path).expect("read backup bytes"),
            broken_content
        );
    }

    #[test]
    fn invalid_utf8_settings_is_evacuated_and_returns_default_state() {
        let dir = TempTestDir::new("corrupt-utf8");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let broken_bytes = [0xFFu8, 0xFE, 0x00, 0xC3, 0x28];
        fs::write(store.paths().settings_file(), broken_bytes).expect("write invalid utf8");

        let loaded = store
            .load_settings()
            .expect("invalid utf8 should recover to default");
        assert_eq!(loaded.data, AppSettings::default());
        assert_eq!(loaded.data.ct_cache_retention_days, 7);

        let backup = loaded
            .recovered_from_corrupt
            .expect("corrupt backup info should be present");
        assert!(backup.backup_path.exists());
        assert_eq!(
            fs::read(&backup.backup_path).expect("read backup bytes"),
            broken_bytes
        );
    }

    #[test]
    fn settings_round_trip_with_manual_proxy_excludes_password_on_disk() {
        let dir = TempTestDir::new("settings-proxy");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let settings = AppSettings {
            schema_version: models::CURRENT_SCHEMA_VERSION,
            manual_proxy: Some(ManualProxySettings {
                host: "192.168.10.5".into(),
                port: 3128,
                username: Some("proxyuser".into()),
                password: Some("proxypass".into()),
            }),
            ct_cache_retention_days: 14,
        };

        store.save_settings(&settings).expect("save settings");
        let raw_json = fs::read_to_string(store.paths().settings_file()).expect("read raw settings");
        assert!(!raw_json.contains("proxypass"));
        assert!(!raw_json.contains("\"password\""));

        let loaded = store.load_settings().expect("load settings");
        assert!(loaded.recovered_from_corrupt.is_none());
        let expected = AppSettings {
            schema_version: models::CURRENT_SCHEMA_VERSION,
            manual_proxy: Some(ManualProxySettings {
                host: "192.168.10.5".into(),
                port: 3128,
                username: Some("proxyuser".into()),
                password: None,
            }),
            ct_cache_retention_days: 14,
        };
        assert_eq!(loaded.data, expected);
    }

    #[test]
    fn save_and_load_results_updates_snapshots_and_preserves_previous_generation() {
        let dir = TempTestDir::new("results-roundtrip");
        let store = AppStore::with_paths(AppPaths::with_base_dir(dir.path().to_path_buf()));

        let mut targets = TargetsStore::default();
        targets.targets.push(TargetEntry::new("t-1", "a.example.com"));
        targets.targets.push(TargetEntry::new("t-2", "b.example.com"));
        store.save_targets(&targets).expect("save targets");

        let first = store
            .save_results(&SaveResultsRequest {
                last_run_at: Some("2026-12-28T01:00:00Z".into()),
                updates: vec![TargetResultUpdate {
                    target_id: "t-1".into(),
                    snapshot: CertSnapshot {
                        checked_at: "2026-12-28T01:00:00Z".into(),
                        status: CheckStatus::Ok,
                        days_remaining: Some(60),
                        ..Default::default()
                    },
                }],
            })
            .expect("save first results");
        assert_eq!(first.last_run_at.as_deref(), Some("2026-12-28T01:00:00Z"));
        assert_eq!(first.results.len(), 2);
        assert_eq!(
            first.results[0].latest_snapshot.as_ref().unwrap().days_remaining,
            Some(60)
        );
        assert!(first.results[0].previous_snapshot.is_none());
        assert!(first.results[1].latest_snapshot.is_none());

        let second = store
            .save_results(&SaveResultsRequest {
                last_run_at: Some("2026-12-28T02:00:00Z".into()),
                updates: vec![TargetResultUpdate {
                    target_id: "t-1".into(),
                    snapshot: CertSnapshot {
                        checked_at: "2026-12-28T02:00:00Z".into(),
                        status: CheckStatus::Warning,
                        days_remaining: Some(20),
                        ..Default::default()
                    },
                }],
            })
            .expect("save second results");
        assert_eq!(
            second.results[0].latest_snapshot.as_ref().unwrap().days_remaining,
            Some(20)
        );
        assert_eq!(
            second.results[0]
                .previous_snapshot
                .as_ref()
                .unwrap()
                .days_remaining,
            Some(60)
        );

        let loaded = store.load_results().expect("load results");
        assert!(loaded.recovered_from_corrupt.is_none());
        assert_eq!(loaded.data, second);
    }
}
