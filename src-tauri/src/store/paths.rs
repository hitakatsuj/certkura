//! アプリケーションのデータ保存パス解決を一元管理するモジュール。
//!
//! すべてのファイル・ディレクトリパスの決定をこのモジュールに集約する。
//! Windows では `%LOCALAPPDATA%\CertKura` を既定のデータディレクトリとする。

use std::fmt;
use std::path::{Path, PathBuf};

/// アプリケーションデータディレクトリ名。
pub const APP_DIR_NAME: &str = "CertKura";
/// FQDN 一覧およびスナップショット保存ファイル名。
pub const TARGETS_FILE_NAME: &str = "targets.json";
/// アプリ設定保存ファイル名。
pub const SETTINGS_FILE_NAME: &str = "settings.json";
/// CT キャッシュ保存ディレクトリ名。
pub const CT_CACHE_DIR_NAME: &str = "ct_cache";
/// CT キャッシュ保存ファイル名。
pub const CT_CACHE_FILE_NAME: &str = "ct-cache.json";

/// パス解決エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathResolveError {
    /// 必須環境変数が未設定または空。
    MissingEnvVar(&'static str),
}

impl fmt::Display for PathResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEnvVar(var) => {
                write!(f, "環境変数 {var} が未設定のため保存先ディレクトリを解決できません")
            }
        }
    }
}

impl std::error::Error for PathResolveError {}

/// CertKura が使用するすべての保存先パス。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    base_dir: PathBuf,
}

impl AppPaths {
    /// OS 規約に従って既定の保存先ディレクトリを解決する。
    ///
    /// Windows では `%LOCALAPPDATA%\CertKura` を返す。
    pub fn resolve() -> Result<Self, PathResolveError> {
        #[cfg(windows)]
        {
            let local_app_data = std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .ok_or(PathResolveError::MissingEnvVar("LOCALAPPDATA"))?;
            Ok(Self {
                base_dir: PathBuf::from(local_app_data).join(APP_DIR_NAME),
            })
        }

        #[cfg(not(windows))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                return Ok(Self {
                    base_dir: PathBuf::from(xdg).join(APP_DIR_NAME),
                });
            }
            let home = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .ok_or(PathResolveError::MissingEnvVar("HOME"))?;
            Ok(Self {
                base_dir: PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join(APP_DIR_NAME),
            })
        }
    }

    /// 任意のベースディレクトリから構築する（テスト用）。
    pub fn with_base_dir(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    /// データルートディレクトリ（既定: `%LOCALAPPDATA%\CertKura`）。
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    /// FQDN 一覧ファイル（`targets.json`）。
    pub fn targets_file(&self) -> PathBuf {
        self.base_dir.join(TARGETS_FILE_NAME)
    }

    /// 設定ファイル（`settings.json`）。
    pub fn settings_file(&self) -> PathBuf {
        self.base_dir.join(SETTINGS_FILE_NAME)
    }

    /// CT キャッシュディレクトリ（`ct_cache`）。
    pub fn ct_cache_dir(&self) -> PathBuf {
        self.base_dir.join(CT_CACHE_DIR_NAME)
    }

    /// CT キャッシュファイル（`ct-cache.json`）。
    pub fn ct_cache_file(&self) -> PathBuf {
        self.base_dir.join(CT_CACHE_FILE_NAME)
    }

    /// 対象ファイルと同一ディレクトリに配置するアトミック書き込み用一時ファイルパスを生成する。
    pub fn temp_file_for(target: &Path, unique_token: &str) -> PathBuf {
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data.json");
        let tmp_name = format!(".{file_name}.{unique_token}.tmp");
        match target.parent() {
            Some(parent) => parent.join(tmp_name),
            None => PathBuf::from(tmp_name),
        }
    }

    /// 破損ファイルの退避先パスを生成する。
    pub fn corrupt_backup_for(target: &Path, timestamp_stamp: &str, attempt: u32) -> PathBuf {
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("data.json");
        let backup_name = if attempt == 0 {
            format!("{file_name}.corrupt.{timestamp_stamp}.bak")
        } else {
            format!("{file_name}.corrupt.{timestamp_stamp}.{attempt}.bak")
        };
        match target.parent() {
            Some(parent) => parent.join(backup_name),
            None => PathBuf::from(backup_name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_child_paths_under_base_dir() {
        let paths = AppPaths::with_base_dir(PathBuf::from(r"C:\Users\tester\AppData\Local\CertKura"));
        assert_eq!(
            paths.targets_file(),
            PathBuf::from(r"C:\Users\tester\AppData\Local\CertKura\targets.json")
        );
        assert_eq!(
            paths.settings_file(),
            PathBuf::from(r"C:\Users\tester\AppData\Local\CertKura\settings.json")
        );
        assert_eq!(
            paths.ct_cache_dir(),
            PathBuf::from(r"C:\Users\tester\AppData\Local\CertKura\ct_cache")
        );
    }

    #[test]
    fn temp_and_corrupt_backup_paths_stay_in_same_directory() {
        let target = PathBuf::from(r"C:\Users\tester\AppData\Local\CertKura\targets.json");
        let tmp = AppPaths::temp_file_for(&target, "1234-0");
        assert_eq!(tmp.parent(), target.parent());
        assert_eq!(
            tmp.file_name().and_then(|n| n.to_str()),
            Some(".targets.json.1234-0.tmp")
        );

        let bak0 = AppPaths::corrupt_backup_for(&target, "20261222-133000", 0);
        assert_eq!(bak0.parent(), target.parent());
        assert_eq!(
            bak0.file_name().and_then(|n| n.to_str()),
            Some("targets.json.corrupt.20261222-133000.bak")
        );

        let bak1 = AppPaths::corrupt_backup_for(&target, "20261222-133000", 1);
        assert_eq!(
            bak1.file_name().and_then(|n| n.to_str()),
            Some("targets.json.corrupt.20261222-133000.1.bak")
        );
    }

    #[cfg(windows)]
    #[test]
    fn resolve_uses_localappdata_certkura_on_windows() {
        let paths = AppPaths::resolve().expect("LOCALAPPDATA should be set on Windows");
        let expected_local = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA env");
        assert_eq!(paths.base_dir(), PathBuf::from(expected_local).join("CertKura"));
    }
}
