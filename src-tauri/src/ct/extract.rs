//! CT 候補抽出パイプライン（固定順序 5 ステップ）および二重ガード照合可否判定モジュール。
//!
//! 候補抽出は以下の固定順序で実行する（順序を変えないこと）:
//! 1. **重複畳み込み**: キー「正規化した発行者＋正規化したシリアル」でプレ証明書と本証明書等を 1 件に畳む
//! 2. **SAN カバー判定**: 対象 FQDN を SAN がカバーする候補だけを残す（ワイルドカードは 1 段サブドメインのみ）
//! 3. **一致判定**: 直接取得済み証明書（存在する場合）と「発行者＋シリアル」で一致する候補にフラグを立てる
//! 4. **エッジ除外**: 直接取得証明書と同一シリアルの候補を候補一覧と代表値対象から除外する（一致フラグ確定後）
//! 5. **代表値算出（内部種別用）**: 有効な候補（`not_before <= now <= not_after`）から
//!    `not_before` 最大（タイブレーク: `not_after` 昇順 → シリアル昇順）を代表とし、早期期限切れ警告を判定する

use crate::ct::models::{
    CtCacheMetadata, CtCandidate, CtDeniedReason, CtEligibility, CtIssuerGroup, CtLookupResult,
    CtRawCandidate, CtRepresentative, CtStatus, DirectCertIdentity,
};
use crate::ct::parser::{
    normalize_fqdn, normalize_issuer_dn, normalize_serial_str, parse_crt_sh_timestamp,
};
use crate::store::{AppSettings, TargetEntry, TargetKind};
use crate::x509::dns_name_matches;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

/// 二重ガードによる CT 照合可否の判定。
///
/// 以下のすべてを満たす場合のみ [`CtEligibility::Allowed`] を返す:
/// - 対象種別が「Cloudflare 配下」または「内部」（「通常」は保存データ内容によらず絶対に照合しない）
/// - 全体設定の CT マスタースイッチ（`settings.ct_master_enabled`）が ON
/// - 対象ごとの CT オプトイン（`target.ct_opt_in`）が ON
/// - 種別が「内部」の場合は初回同意済み（`settings.ct_consent_by_kind.internal == true`）
pub fn check_ct_eligibility(target: &TargetEntry, settings: &AppSettings) -> CtEligibility {
    if target.kind == TargetKind::Standard {
        return CtEligibility::Denied(CtDeniedReason::StandardKindNotAllowed);
    }
    if !settings.ct_master_enabled {
        return CtEligibility::Denied(CtDeniedReason::MasterDisabled);
    }
    if !target.ct_opt_in {
        return CtEligibility::Denied(CtDeniedReason::TargetOptInDisabled);
    }
    if target.kind == TargetKind::Internal && !settings.ct_consent_by_kind.internal {
        return CtEligibility::Denied(CtDeniedReason::InternalConsentRequired);
    }
    CtEligibility::Allowed
}

/// 二重ガードにより CT 照合が許可されるかを bool で返す便利関数。
pub fn is_ct_eligible(target: &TargetEntry, settings: &AppSettings) -> bool {
    check_ct_eligibility(target, settings) == CtEligibility::Allowed
}

/// 対象 FQDN を SAN 一覧がカバーするかを判定する。
///
/// - 大文字小文字無視・末尾ドット正規化
/// - ワイルドカードは 1 段のサブドメインにのみ一致（`*.example.com` → `a.example.com` のみ。
///   `a.b.example.com`・apex の `example.com`・部分一致 `badexample.com` は不一致）
pub fn san_covers_fqdn(san: &[String], target_fqdn: &str) -> bool {
    let target = normalize_fqdn(target_fqdn);
    if target.is_empty() {
        return false;
    }
    san.iter().any(|pattern| dns_name_matches(pattern, &target))
}

/// ステップ 1: 重複畳み込み。
///
/// キー「正規化した発行者＋正規化したシリアル」でプレ証明書と本証明書等の重複レコードを 1 件に畳む。
/// キャッシュ保存用の重複除去済み生候補リスト生成にもそのまま使用する。
pub fn deduplicate_raw_candidates(raw: &[CtRawCandidate]) -> Vec<CtRawCandidate> {
    let mut map: BTreeMap<(String, String), CtRawCandidate> = BTreeMap::new();

    for item in raw {
        let issuer_norm = normalize_issuer_dn(&item.issuer_name);
        let serial_norm = normalize_serial_str(&item.serial_number)
            .unwrap_or_else(|_| item.serial_number.trim().to_ascii_uppercase());
        let key = (issuer_norm.canonical_key, serial_norm.clone());

        match map.get_mut(&key) {
            Some(existing) => {
                // 重複レコード間で SAN が分割・一部欠落している場合に備えて和集合を取る
                let mut merged_san: BTreeSet<String> = existing.san.iter().cloned().collect();
                for s in &item.san {
                    let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() {
                        merged_san.insert(norm);
                    }
                }
                existing.san = merged_san.into_iter().collect();
            }
            None => {
                let mut san_set = BTreeSet::new();
                for s in &item.san {
                    let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() {
                        san_set.insert(norm);
                    }
                }
                map.insert(
                    key,
                    CtRawCandidate {
                        issuer_name: item.issuer_name.trim().to_string(),
                        serial_number: serial_norm,
                        san: san_set.into_iter().collect(),
                        not_before: item.not_before.clone(),
                        not_after: item.not_after.clone(),
                    },
                );
            }
        }
    }

    map.into_values().collect()
}

/// 内部処理用のパース済み候補レコード。
#[derive(Debug, Clone)]
struct WorkingCandidate {
    issuer_name: String,
    issuer_key: String,
    issuer_display: String,
    serial_number: String,
    san: Vec<String>,
    not_before_str: String,
    not_after_str: String,
    not_before_dt: OffsetDateTime,
    not_after_dt: OffsetDateTime,
    matches_direct_cert: bool,
    is_valid_now: bool,
}

impl WorkingCandidate {
    fn into_dto(self) -> CtCandidate {
        CtCandidate {
            issuer_name: self.issuer_name,
            issuer_display: self.issuer_display,
            serial_number: self.serial_number,
            san: self.san,
            not_before: self.not_before_str,
            not_after: self.not_after_str,
            is_valid_now: self.is_valid_now,
            matches_direct_cert: self.matches_direct_cert,
        }
    }

    fn to_dto(&self) -> CtCandidate {
        CtCandidate {
            issuer_name: self.issuer_name.clone(),
            issuer_display: self.issuer_display.clone(),
            serial_number: self.serial_number.clone(),
            san: self.san.clone(),
            not_before: self.not_before_str.clone(),
            not_after: self.not_after_str.clone(),
            is_valid_now: self.is_valid_now,
            matches_direct_cert: self.matches_direct_cert,
        }
    }
}

/// 5 ステップの固定順序で CT 候補を抽出し、発行者別グルーピングと代表値を算出する。
///
/// - `raw_records` が空（crt.sh が `[]` を返却）の場合は [`CtStatus::NoRecords`] を返す。
/// - `raw_records` が非空でもフィルタ・エッジ除外・有効期間判定後に有効候補が 0 件なら
///   [`CtStatus::NoValidRecords`] を返す。
pub fn extract_ct_result(
    raw_records: &[CtRawCandidate],
    target_fqdn: &str,
    direct_cert: Option<&DirectCertIdentity>,
    now: OffsetDateTime,
    cache_meta: Option<CtCacheMetadata>,
) -> CtLookupResult {
    let direct_norm = direct_cert.map(|dc| {
        let issuer_key = normalize_issuer_dn(&dc.issuer).canonical_key;
        let serial = normalize_serial_str(&dc.serial_number)
            .unwrap_or_else(|_| dc.serial_number.trim().to_ascii_uppercase());
        (issuer_key, serial)
    });

    if raw_records.is_empty() {
        let direct_cert_matched = direct_norm.as_ref().map(|_| false);
        return CtLookupResult::no_records(direct_cert_matched, cache_meta);
    }

    // -------------------------------------------------------------------------
    // Step 1: 重複畳み込み（キー: 正規化した発行者 + 正規化したシリアル）
    // -------------------------------------------------------------------------
    let deduped = deduplicate_raw_candidates(raw_records);

    // -------------------------------------------------------------------------
    // Step 2: SAN カバー判定（対象 FQDN をカバーする候補のみ残す）
    // -------------------------------------------------------------------------
    let mut working: Vec<WorkingCandidate> = Vec::new();
    for item in deduped {
        if !san_covers_fqdn(&item.san, target_fqdn) {
            continue;
        }
        let (Ok(not_before_dt), Ok(not_after_dt)) = (
            parse_crt_sh_timestamp(&item.not_before),
            parse_crt_sh_timestamp(&item.not_after),
        ) else {
            continue;
        };
        let issuer_norm = normalize_issuer_dn(&item.issuer_name);
        let is_valid_now = not_before_dt <= now && now <= not_after_dt;

        working.push(WorkingCandidate {
            issuer_name: item.issuer_name,
            issuer_key: issuer_norm.canonical_key,
            issuer_display: issuer_norm.display_name,
            serial_number: item.serial_number,
            san: item.san,
            not_before_str: item.not_before,
            not_after_str: item.not_after,
            not_before_dt,
            not_after_dt,
            matches_direct_cert: false,
            is_valid_now,
        });
    }

    // -------------------------------------------------------------------------
    // Step 3: 一致判定（直接取得済み証明書と「発行者＋シリアル」で一致フラグを確定）
    // -------------------------------------------------------------------------
    let direct_cert_matched = if let Some((direct_issuer_key, direct_serial)) = &direct_norm {
        let mut any_matched = false;
        for cand in &mut working {
            if cand.issuer_key == *direct_issuer_key && cand.serial_number == *direct_serial {
                cand.matches_direct_cert = true;
                any_matched = true;
            }
        }
        Some(any_matched)
    } else {
        None
    };

    // -------------------------------------------------------------------------
    // Step 4: エッジ除外（直接取得証明書と同一シリアルの候補を除外。一致フラグ確定後）
    // -------------------------------------------------------------------------
    let mut excluded_direct_count = 0usize;
    if let Some((_, direct_serial)) = &direct_norm {
        let before = working.len();
        working.retain(|cand| cand.serial_number != *direct_serial);
        excluded_direct_count = before - working.len();
    }

    // 候補一覧を決定的な順序（not_before 降順 → not_after 昇順 → シリアル昇順 → 発行者キー昇順）で整列
    working.sort_by(|a, b| {
        b.not_before_dt
            .cmp(&a.not_before_dt)
            .then_with(|| a.not_after_dt.cmp(&b.not_after_dt))
            .then_with(|| a.serial_number.cmp(&b.serial_number))
            .then_with(|| a.issuer_key.cmp(&b.issuer_key))
    });

    // -------------------------------------------------------------------------
    // Step 5: 代表値算出（有効な候補: not_before <= now <= not_after のみを対象）
    //         - not_before 最大（タイブレーク: not_after 昇順 → シリアル昇順）
    //         - 代表より先に not_after を迎える有効候補が他にあれば早期期限切れ警告
    //         - 未来の not_before（not_before > now）は有効候補に含めない
    //         - 有効候補 0 件なら CtStatus::NoValidRecords
    // -------------------------------------------------------------------------
    let valid_candidates: Vec<&WorkingCandidate> =
        working.iter().filter(|cand| cand.is_valid_now).collect();

    let (status, representative) = if let Some(rep) = valid_candidates.first().copied() {
        let earliest_other = valid_candidates
            .iter()
            .skip(1)
            .filter(|other| other.not_after_dt < rep.not_after_dt)
            .min_by_key(|other| other.not_after_dt);

        let (early_expiry_warning, earliest_valid_not_after) = match earliest_other {
            Some(earlier) => (true, Some(earlier.not_after_str.clone())),
            None => (false, None),
        };

        (
            CtStatus::Ok,
            Some(CtRepresentative {
                candidate: rep.to_dto(),
                early_expiry_warning,
                earliest_valid_not_after,
            }),
        )
    } else {
        (CtStatus::NoValidRecords, None)
    };

    // 発行者別グルーピング（issuer_display 昇順 → issuer_key 昇順で決定的）
    let mut group_map: BTreeMap<(String, String), Vec<CtCandidate>> = BTreeMap::new();
    let mut flat_candidates = Vec::with_capacity(working.len());
    for cand in working {
        let group_key = (cand.issuer_display.clone(), cand.issuer_key.clone());
        let dto = cand.into_dto();
        flat_candidates.push(dto.clone());
        group_map.entry(group_key).or_default().push(dto);
    }

    let issuer_groups: Vec<CtIssuerGroup> = group_map
        .into_iter()
        .map(|((issuer_display, issuer_key), candidates)| CtIssuerGroup {
            issuer_key,
            issuer_display,
            candidates,
        })
        .collect();

    CtLookupResult {
        status,
        candidates: flat_candidates,
        issuer_groups,
        representative,
        direct_cert_matched,
        excluded_direct_count,
        cache_meta,
        error_message: None,
    }
}
