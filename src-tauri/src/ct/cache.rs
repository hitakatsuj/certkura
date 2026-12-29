//! CT キャッシュ（`ct-cache.json`）の永続化・保持期間判定・期限切れ掃除モジュール。
//!
//! - 保存先は既存 [`AppStore`] / [`AppPaths::ct_cache_file`] に従う
//! - 原子的書き込み（[`write_json_atomic`]）と破損時退避リカバリ（[`load_json_or_recover`]）を再利用する
//! - 保存データには重複除去済みの生候補リスト＋取得時刻＋スキーマバージョンのみを保持し、
//!   代表値・一致判定・状態などは読み込みのたびに再計算する

use crate::ct::extract::deduplicate_raw_candidates;
use crate::ct::models::{CtCacheEntry, CtCacheStore, CtRawCandidate};
use crate::ct::parser::{normalize_fqdn, parse_crt_sh_timestamp};
use crate::store::atomic::{load_json_or_recover, write_json_atomic, LoadOutcome, StoreError};
use crate::store::AppPaths;
use crate::x509::format_rfc3339_utc;
use std::path::PathBuf;
use time::{Duration, OffsetDateTime};

/// `ct-cache.json` の読み込み・保持判定・掃除付き保存を管理するストア。
#[derive(Debug, Clone)]
pub struct CtCacheRepository {
    cache_file: PathBuf,
}

impl CtCacheRepository {
    /// [`AppPaths`] から `ct-cache.json` のパスを解決してリポジトリを作成する。
    pub fn from_paths(paths: &AppPaths) -> Self {
        Self {
            cache_file: paths.ct_cache_file(),
        }
    }

    /// 任意のファイルパスでリポジトリを作成する（テスト用）。
    pub fn with_path(cache_file: PathBuf) -> Self {
        Self { cache_file }
    }

    /// キャッシュファイルパスを参照する。
    pub fn cache_file(&self) -> &std::path::Path {
        &self.cache_file
    }

    /// `ct-cache.json` を読み込む。
    ///
    /// ファイル未存在時や破損時（UTF-8 不正・JSON パースエラー）は退避のうえ空キャッシュとして復旧する。
    pub fn load(&self) -> Result<LoadOutcome<CtCacheStore>, StoreError> {
        load_json_or_recover(&self.cache_file)
    }

    /// 指定 FQDN に対する有効なキャッシュエントリを取得する（`now - fetched_at <= retention_days`）。
    ///
    /// 保持期間を超過している場合や日時が不正な場合は `Ok(None)` を返す。
    pub fn get_valid_entry(
        &self,
        fqdn: &str,
        now: OffsetDateTime,
        retention_days: u32,
    ) -> Result<Option<CtCacheEntry>, StoreError> {
        let outcome = self.load()?;
        let key = normalize_fqdn(fqdn);
        let Some(entry) = outcome.data.entries.get(&key) else {
            return Ok(None);
        };
        if is_cache_entry_valid(entry, now, retention_days) {
            Ok(Some(entry.clone()))
        } else {
            Ok(None)
        }
    }

    /// 取得・パース成功時の生候補を重複除去してキャッシュへ反映し、期限切れエントリを掃除して原子的に書き出す。
    pub fn upsert_and_save(
        &self,
        fqdn: &str,
        raw_candidates: &[CtRawCandidate],
        fetched_at: OffsetDateTime,
        retention_days: u32,
    ) -> Result<CtCacheEntry, StoreError> {
        let mut store = self.load()?.data;
        let fetched_at_str = format_rfc3339_utc(fetched_at).map_err(|e| StoreError::Io {
            path: self.cache_file.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()),
        })?;

        let entry = CtCacheEntry {
            fetched_at: fetched_at_str,
            candidates: deduplicate_raw_candidates(raw_candidates),
        };

        let key = normalize_fqdn(fqdn);
        store.entries.insert(key, entry.clone());
        prune_expired_entries(&mut store, fetched_at, retention_days);
        write_json_atomic(&self.cache_file, &store)?;
        Ok(entry)
    }
}

/// キャッシュエントリが保持期間内（`now - fetched_at <= retention_days`）かどうかを判定する。
pub fn is_cache_entry_valid(
    entry: &CtCacheEntry,
    now: OffsetDateTime,
    retention_days: u32,
) -> bool {
    let Ok(fetched_at) = parse_crt_sh_timestamp(&entry.fetched_at) else {
        return false;
    };
    let max_age = Duration::days(i64::from(retention_days));
    let age = now - fetched_at;
    age <= max_age
}

/// 保持期間を超過した（または日時不正な）エントリをキャッシュから除去する。
pub fn prune_expired_entries(
    store: &mut CtCacheStore,
    now: OffsetDateTime,
    retention_days: u32,
) -> usize {
    let before = store.entries.len();
    store
        .entries
        .retain(|_, entry| is_cache_entry_valid(entry, now, retention_days));
    before - store.entries.len()
}
