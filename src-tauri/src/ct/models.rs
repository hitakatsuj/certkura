//! CT（Certificate Transparency）照合・キャッシュのデータモデル（DTO）定義。

use crate::store::CertSnapshot;
use crate::x509::ParsedCert;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `ct-cache.json` のスキーマバージョン。
pub const CURRENT_CT_CACHE_SCHEMA_VERSION: u32 = 1;

fn default_ct_cache_schema_version() -> u32 {
    CURRENT_CT_CACHE_SCHEMA_VERSION
}

/// CT 照合結果の状態。
///
/// 3 状態（未照合・照合失敗・記録なし）に加え、有効候補の有無
/// （照合成功／有効な発行記録なし）を明確に区別する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtStatus {
    /// 未照合（CT 無効・オプトイン OFF・通常種別・内部同意未済などのマスク状態を含む）。
    #[default]
    NotChecked,
    /// 照合成功（現在時刻において有効な候補が 1 件以上存在）。
    Ok,
    /// 記録なし（crt.sh が HTTP 200 かつ空配列 `[]` を返却）。
    NoRecords,
    /// 有効な発行記録なし（SAN フィルタ・エッジ除外・有効期間判定後に有効候補が 0 件）。
    NoValidRecords,
    /// 照合失敗（HTTP 非 200・HTML・0 バイト・不正 JSON・上限超過・通信エラー等）。
    Failed,
}

/// `ct-cache.json` に保存する重複除去済みの生候補 1 件。
///
/// 抽出済みの代表値や一致フラグ・状態はここへ保存せず、読み込みのたびに再計算する。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtRawCandidate {
    /// crt.sh から取得した発行者名（`issuer_name`）。
    pub issuer_name: String,
    /// 正規化したシリアル番号（先頭 `0x00` 除去・大文字 16 進・区切りなし）。
    pub serial_number: String,
    /// 正規化した SAN 一覧（改行分割・trim・小文字化・重複除去済み）。
    #[serde(default)]
    pub san: Vec<String>,
    /// 有効期間開始（RFC 3339 UTC）。
    pub not_before: String,
    /// 有効期間終了（RFC 3339 UTC）。
    pub not_after: String,
}

/// 候補抽出後の CT 証明書候補 1 件（フロントエンド公開用 DTO）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtCandidate {
    /// crt.sh 由来の発行者名（`issuer_name`）。
    pub issuer_name: String,
    /// 表示用に整形した発行者名（例: `CN=R11, O=Let's Encrypt`）。
    pub issuer_display: String,
    /// 正規化したシリアル番号（先頭 `0x00` 除去・大文字 16 進・区切りなし）。
    pub serial_number: String,
    /// 正規化した SAN 一覧。
    #[serde(default)]
    pub san: Vec<String>,
    /// 有効期間開始（RFC 3339 UTC）。
    pub not_before: String,
    /// 有効期間終了（RFC 3339 UTC）。
    pub not_after: String,
    /// 抽出時点の現在時刻が有効期間内（`not_before <= now <= not_after`）かどうか。
    pub is_valid_now: bool,
    /// 直接取得証明書と「発行者＋シリアル」で一致したかどうか。
    pub matches_direct_cert: bool,
}

/// 発行者別にグルーピングした CT 候補グループ。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtIssuerGroup {
    /// 比較用の正規化発行者キー。
    pub issuer_key: String,
    /// 表示用の発行者名。
    pub issuer_display: String,
    /// 当該発行者に属する候補一覧。
    #[serde(default)]
    pub candidates: Vec<CtCandidate>,
}

/// 代表値算出（主に内部種別用）の結果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtRepresentative {
    /// 代表候補（有効な候補のうち `not_before` 最大、タイブレークは `not_after` 昇順→シリアル昇順）。
    pub candidate: CtCandidate,
    /// 代表より先に `not_after` を迎える有効な候補が他にある場合 `true`。
    pub early_expiry_warning: bool,
    /// 早期期限切れ警告が立つ場合の、有効候補中で最も早い `not_after`（RFC 3339 UTC）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_valid_not_after: Option<String>,
}

/// CT 結果のキャッシュメタデータ。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtCacheMetadata {
    /// crt.sh から取得した日時（RFC 3339 UTC）。
    pub fetched_at: String,
    /// キャッシュ由来の結果かどうか（`true` = キャッシュ、`false` = 新規照会）。
    pub from_cache: bool,
}

/// CT 照合の最終結果 DTO。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtLookupResult {
    /// CT 照合状態。
    pub status: CtStatus,
    /// エッジ除外後の候補一覧。
    #[serde(default)]
    pub candidates: Vec<CtCandidate>,
    /// 発行者別にグルーピングした候補一覧。
    #[serde(default)]
    pub issuer_groups: Vec<CtIssuerGroup>,
    /// 有効な候補から算出した代表値（有効候補 0 件時は `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub representative: Option<CtRepresentative>,
    /// 直接取得証明書との「発行者＋シリアル」一致判定結果（直接証明書未指定時は `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_cert_matched: Option<bool>,
    /// エッジ除外（直接取得証明書と同一シリアル）により除外された候補件数。
    #[serde(default)]
    pub excluded_direct_count: usize,
    /// キャッシュメタデータ（取得時刻・キャッシュ由来かどうか）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_meta: Option<CtCacheMetadata>,
    /// 照合失敗時の理由メッセージ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl CtLookupResult {
    /// 未照合（または二重ガードによるマスク）結果を生成する。
    pub fn not_checked() -> Self {
        Self {
            status: CtStatus::NotChecked,
            ..Self::default()
        }
    }

    /// 照合失敗結果を生成する。
    pub fn failed(reason: impl Into<String>) -> Self {
        Self {
            status: CtStatus::Failed,
            error_message: Some(reason.into()),
            ..Self::default()
        }
    }

    /// 記録なし（`[]`）結果を生成する。
    pub fn no_records(
        direct_cert_matched: Option<bool>,
        cache_meta: Option<CtCacheMetadata>,
    ) -> Self {
        Self {
            status: CtStatus::NoRecords,
            direct_cert_matched,
            cache_meta,
            ..Self::default()
        }
    }
}

/// 一致判定・エッジ除外のために呼び出し側から渡される直接取得証明書の識別子。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectCertIdentity {
    /// 証明書の発行者 DN（`ParsedCert.issuer_dn` または `CertSnapshot.issuer` 等）。
    pub issuer: String,
    /// 証明書のシリアル番号（16 進文字列。大文字小文字・先頭 00・コロン区切りを許容）。
    pub serial_number: String,
}

impl DirectCertIdentity {
    /// 発行者とシリアル番号から識別子を作成する。
    pub fn new(issuer: impl Into<String>, serial_number: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            serial_number: serial_number.into(),
        }
    }

    /// 解析済み X.509 証明書（[`ParsedCert`]）から識別子を生成する。
    pub fn from_parsed_cert(cert: &ParsedCert) -> Self {
        Self {
            issuer: cert.issuer_dn.clone(),
            serial_number: cert.serial_number.clone(),
        }
    }

    /// 保存済みスナップショット（[`CertSnapshot`]）から識別子を生成する（発行者・シリアル双方がある場合のみ）。
    pub fn from_snapshot(snapshot: &CertSnapshot) -> Option<Self> {
        let issuer = snapshot.issuer.as_ref()?.trim();
        let serial = snapshot.serial_number.as_ref()?.trim();
        if issuer.is_empty() || serial.is_empty() {
            return None;
        }
        Some(Self {
            issuer: issuer.to_string(),
            serial_number: serial.to_string(),
        })
    }
}

/// `ct-cache.json` の FQDN 1 件分のエントリ。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtCacheEntry {
    /// crt.sh から取得した時刻（RFC 3339 UTC）。
    pub fetched_at: String,
    /// 重複除去済みの生候補リスト（記録なし `[]` の場合は空配列）。
    #[serde(default)]
    pub candidates: Vec<CtRawCandidate>,
}

/// `ct-cache.json` のルートデータ構造。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CtCacheStore {
    /// スキーマバージョン。
    #[serde(default = "default_ct_cache_schema_version")]
    pub schema_version: u32,
    /// 正規化 FQDN をキーとするキャッシュエントリ一覧。
    #[serde(default)]
    pub entries: BTreeMap<String, CtCacheEntry>,
}

impl Default for CtCacheStore {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_CT_CACHE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// CT 照合可否の判定結果（二重ガード）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtEligibility {
    /// 照合可能。
    Allowed,
    /// 照合不可（理由つき）。
    Denied(CtDeniedReason),
}

/// CT 照合が拒否された理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtDeniedReason {
    /// 対象種別が「通常」のため常に照合禁止。
    StandardKindNotAllowed,
    /// 全体設定の CT マスタースイッチが OFF。
    MasterDisabled,
    /// 対象ごとの CT オプトインが OFF。
    TargetOptInDisabled,
    /// 内部種別の初回同意が未済。
    InternalConsentRequired,
}
