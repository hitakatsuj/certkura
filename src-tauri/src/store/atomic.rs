//! JSON ファイルのアトミック書き込みと破損時退避リカバリ処理。
//!
//! 書き込み手順:
//! 1. 対象ファイルと同一ディレクトリに一意な一時ファイルを作成
//! 2. JSON 全文を書き込み `sync_all()` でディスクへフラッシュ
//! 3. ファイルハンドルを完全にクローズ（Windows での置換阻害を防止）
//! 4. Windows では `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` で置換
//!    （Defender 等の瞬間ロックに備え、共有違反/アクセス拒否は短時間リトライ）

use crate::store::paths::AppPaths;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 破損ファイルを退避した際の情報。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CorruptBackupInfo {
    /// 元のファイルパス。
    pub original_path: PathBuf,
    /// 退避先ファイルパス。
    pub backup_path: PathBuf,
    /// 破損と判断した理由。
    pub reason: String,
}

/// JSON 読み込み結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOutcome<T> {
    /// 読み込まれたデータ（未存在または破損リカバリ時は初期値）。
    pub data: T,
    /// 破損ファイルから退避リカバリした場合の情報。
    pub recovered_from_corrupt: Option<CorruptBackupInfo>,
}

/// ストレージ操作エラー。
#[derive(Debug)]
pub enum StoreError {
    /// パス解決失敗。
    PathResolve(crate::store::paths::PathResolveError),
    /// ファイル I/O エラー。
    Io { path: PathBuf, source: io::Error },
    /// JSON シリアライズ失敗。
    Serialize {
        path: PathBuf,
        source: serde_json::Error,
    },
    /// 破損ファイルの退避自体に失敗。
    CorruptEvacuateFailed {
        original_path: PathBuf,
        backup_path: PathBuf,
        parse_reason: String,
        io_source: io::Error,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PathResolve(e) => write!(f, "{e}"),
            Self::Io { path, source } => {
                write!(
                    f,
                    "ファイル操作に失敗しました ({}): {}",
                    path.display(),
                    describe_store_io_error_ja(source)
                )
            }
            Self::Serialize { path, .. } => {
                write!(
                    f,
                    "データの JSON 形式への変換に失敗しました ({})",
                    path.display()
                )
            }
            Self::CorruptEvacuateFailed {
                original_path,
                backup_path,
                io_source,
                ..
            } => write!(
                f,
                "破損ファイル {} の退避 ({}) に失敗しました: {}",
                original_path.display(),
                backup_path.display(),
                describe_store_io_error_ja(io_source)
            ),
        }
    }
}

fn describe_store_io_error_ja(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::PermissionDenied => {
            "アクセス権限がないか、ファイルが他のアプリで使用中です"
        }
        io::ErrorKind::NotFound => "ファイルまたはフォルダが見つかりません",
        io::ErrorKind::AlreadyExists => "同名のファイルがすでに存在します",
        io::ErrorKind::ReadOnlyFilesystem => "保存先が読み取り専用です",
        _ => "ファイルの読み書き中にエラーが発生しました",
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PathResolve(e) => Some(e),
            Self::Io { source, .. } => Some(source),
            Self::Serialize { source, .. } => Some(source),
            Self::CorruptEvacuateFailed { io_source, .. } => Some(io_source),
        }
    }
}

impl From<crate::store::paths::PathResolveError> for StoreError {
    fn from(value: crate::store::paths::PathResolveError) -> Self {
        Self::PathResolve(value)
    }
}

/// JSON ファイルをアトミックに書き込む。
pub fn write_json_atomic<T: Serialize>(target: &Path, value: &T) -> Result<(), StoreError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|source| StoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    let bytes = serde_json::to_vec_pretty(value).map_err(|source| StoreError::Serialize {
        path: target.to_path_buf(),
        source,
    })?;

    let (temp_path, mut temp_file) = create_unique_temp_file(target)?;

    let write_res = (|| -> io::Result<()> {
        temp_file.write_all(&bytes)?;
        temp_file.write_all(b"\n")?;
        temp_file.sync_all()?;
        Ok(())
    })();

    // Windows では開いたままのハンドルがあると置換できないため、必ず先にクローズする。
    drop(temp_file);

    if let Err(source) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(StoreError::Io {
            path: temp_path,
            source,
        });
    }

    if let Err(source) = replace_file_atomic(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(StoreError::Io {
            path: target.to_path_buf(),
            source,
        });
    }

    Ok(())
}

/// JSON ファイルを読み込む。
///
/// - ファイルが存在しない場合は `T::default()` を返す。
/// - UTF-8 不正や JSON パース失敗などファイル破損時は、退避ファイルへ移動してから `T::default()` を返す。
pub fn load_json_or_recover<T: DeserializeOwned + Default>(
    target: &Path,
) -> Result<LoadOutcome<T>, StoreError> {
    let raw = match fs::read(target) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(LoadOutcome {
                data: T::default(),
                recovered_from_corrupt: None,
            });
        }
        Err(source) => {
            return Err(StoreError::Io {
                path: target.to_path_buf(),
                source,
            });
        }
    };

    let text = match std::str::from_utf8(&raw) {
        Ok(s) => s,
        Err(err) => {
            let reason = format!("UTF-8 デコードエラー: {err}");
            let info = evacuate_corrupt_file(target, reason)?;
            return Ok(LoadOutcome {
                data: T::default(),
                recovered_from_corrupt: Some(info),
            });
        }
    };

    match serde_json::from_str::<T>(text) {
        Ok(data) => Ok(LoadOutcome {
            data,
            recovered_from_corrupt: None,
        }),
        Err(err) => {
            let reason = format!("JSON パースエラー: {err}");
            let info = evacuate_corrupt_file(target, reason)?;
            Ok(LoadOutcome {
                data: T::default(),
                recovered_from_corrupt: Some(info),
            })
        }
    }
}

fn create_unique_temp_file(target: &Path) -> Result<(PathBuf, File), StoreError> {
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let token = format!("{pid}-{seq}");
        let candidate = AppPaths::temp_file_for(target, &token);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
    Err(StoreError::Io {
        path: target.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "一時ファイル名の一意な確保に失敗しました",
        ),
    })
}

fn evacuate_corrupt_file(target: &Path, reason: String) -> Result<CorruptBackupInfo, StoreError> {
    let stamp = utc_timestamp_stamp();
    for attempt in 0..1000u32 {
        let backup_path = AppPaths::corrupt_backup_for(target, &stamp, attempt);
        if backup_path.exists() {
            continue;
        }
        match move_file_without_overwrite(target, &backup_path) {
            Ok(()) => {
                return Ok(CorruptBackupInfo {
                    original_path: target.to_path_buf(),
                    backup_path,
                    reason,
                });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(io_source) => {
                return Err(StoreError::CorruptEvacuateFailed {
                    original_path: target.to_path_buf(),
                    backup_path,
                    parse_reason: reason,
                    io_source,
                });
            }
        }
    }
    Err(StoreError::CorruptEvacuateFailed {
        original_path: target.to_path_buf(),
        backup_path: AppPaths::corrupt_backup_for(target, &stamp, 999),
        parse_reason: reason,
        io_source: io::Error::new(
            io::ErrorKind::AlreadyExists,
            "退避ファイル名の確保に失敗しました",
        ),
    })
}

/// 既存ファイルを上書きしながら置換する（Windows の置換セマンティクスに配慮）。
#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    move_file_ex_with_retry(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(src, dst)
}

/// 退避先を上書きしないよう移動する。
#[cfg(windows)]
fn move_file_without_overwrite(src: &Path, dst: &Path) -> io::Result<()> {
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    move_file_ex_with_retry(src, dst, MOVEFILE_WRITE_THROUGH)
}

#[cfg(not(windows))]
fn move_file_without_overwrite(src: &Path, dst: &Path) -> io::Result<()> {
    fs::rename(src, dst)
}

#[cfg(windows)]
fn move_file_ex_with_retry(src: &Path, dst: &Path, flags: u32) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const MAX_ATTEMPTS: u32 = 5;

    unsafe extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }

    let src_wide: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    for attempt in 0..MAX_ATTEMPTS {
        // SAFETY: `src_wide` および `dst_wide` は NUL 終端済みの有効な UTF-16 スライス。
        let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), flags) };
        if ok != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        let is_transient = matches!(
            err.raw_os_error(),
            Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
        );
        if is_transient && attempt + 1 < MAX_ATTEMPTS {
            thread::sleep(Duration::from_millis(20 * u64::from(attempt + 1)));
            continue;
        }
        return Err(err);
    }

    unreachable!("loop always returns before exhausting MAX_ATTEMPTS")
}

/// 退避ファイル名向けの UTC タイムスタンプ（`YYYYMMDD-HHMMSS`）。
fn utc_timestamp_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant の civil_from_days アルゴリズム（1970-01-01 基準）
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}{m:02}{d:02}-{hour:02}{minute:02}{second:02}")
}
