//! 証明書チェーン検証および失敗理由分類モジュール。
//!
//! `rustls-webpki` の検証結果と、`x509` モジュールによる補助判定
//! （自己署名・チェーンリンク成立・有効期限・SAN 一致 / CN フォールバック非対応）を組み合わせて
//! 失敗理由を分類し、[`CertSnapshot`] へ変換可能な検証結果を生成する。

use crate::store::{CertSnapshot, CheckStatus};
use crate::x509::{format_rfc3339_utc, ParsedCert, X509Parser};
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use std::fmt;
use std::time::Duration;
use time::OffsetDateTime;
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

/// 有効期限警告の既定しきい値（残り日数、以下で `Warning`）。
pub const DEFAULT_WARNING_DAYS: i64 = 30;
/// 有効期限危険の既定しきい値（残り日数、以下で `Critical`）。
pub const DEFAULT_CRITICAL_DAYS: i64 = 7;

/// 残り日数から `Ok` / `Warning` / `Critical` を判定するためのしきい値設定。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpiryThresholds {
    /// この日数以下で `CheckStatus::Warning`。
    pub warning_days: i64,
    /// この日数以下で `CheckStatus::Critical`。
    pub critical_days: i64,
}

impl Default for ExpiryThresholds {
    fn default() -> Self {
        Self {
            warning_days: DEFAULT_WARNING_DAYS,
            critical_days: DEFAULT_CRITICAL_DAYS,
        }
    }
}

/// 証明書チェーン検証の分類理由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerifyReason {
    /// WebPKI チェーン検証・期限・名前（SAN）のすべてが正常。
    Valid,
    /// リーフ証明書の有効期限切れ。
    Expired,
    /// 中間証明書などチェーン内の上位証明書が有効期限切れ。
    ChainExpired,
    /// 証明書がまだ有効期間前（notBefore より前）。
    NotYetValid,
    /// SAN 拡張が存在しない（`rustls-webpki` は CN フォールバックしないため検証失敗）。
    MissingSan {
        /// Subject CN のみは対象ホストに一致しているか（診断補助）。
        cn_matched: bool,
    },
    /// SAN 拡張は存在するが、対象ホスト名 / IP と一致しない。
    HostnameMismatch,
    /// 自己署名証明書（リーフ自身が自己発行かつ自己署名）。
    SelfSigned,
    /// 証明書チェーン不完全（中間証明書不足、またはチェーン間の署名リンク不成立）。
    IncompleteChain,
    /// 社内 CA / プライベート CA（チェーンのリンクは成立しているが WebPKI ルートに未登録）。
    PrivateCa,
    /// その他の証明書不正・WebPKI エラー（DER 破損、EKU 不足、未対応アルゴリズム等）。
    InvalidCertificate(String),
}

impl fmt::Display for ChainVerifyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid => write!(f, "証明書チェーン検証 OK"),
            Self::Expired => write!(f, "証明書の有効期限が切れています"),
            Self::ChainExpired => write!(f, "中間証明書の有効期限が切れています"),
            Self::NotYetValid => write!(f, "証明書はまだ有効期間前です"),
            Self::MissingSan { cn_matched: true } => write!(
                f,
                "証明書に SAN が設定されていません（CN は一致していますが、webpki は CN フォールバックしません）"
            ),
            Self::MissingSan { cn_matched: false } => {
                write!(f, "証明書に SAN が設定されていないためホスト名を検証できません")
            }
            Self::HostnameMismatch => {
                write!(f, "証明書の SAN が接続先ホスト名と一致しません")
            }
            Self::SelfSigned => write!(f, "自己署名証明書のため信頼できません"),
            Self::IncompleteChain => {
                write!(f, "証明書チェーンが不完全です（中間証明書不足またはリンク不成立）")
            }
            Self::PrivateCa => {
                write!(f, "社内 CA / プライベート CA 発行の証明書です（公開 WebPKI ルート未信頼）")
            }
            Self::InvalidCertificate(msg) => write!(f, "証明書の検証に失敗しました: {msg}"),
        }
    }
}

/// X.509 側の補助チェーン解析結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAuxDiagnostics {
    /// 送信された証明書枚数。
    pub chain_len: usize,
    /// リーフ証明書が自己署名かどうか。
    pub leaf_is_self_signed: bool,
    /// リーフから上位に向けて提供済みチェーンの署名リンクがすべて成立しているか。
    pub chain_links_valid: bool,
    /// リンクを辿って到達した最上位証明書が CA フラグを持つか。
    pub top_is_ca: bool,
    /// 最上位証明書が自己署名か（送信チェーン内にルート CA が含まれるか）。
    pub top_is_self_signed: bool,
    /// 中間証明書（index >= 1）に期限切れが含まれるか。
    pub intermediate_expired: bool,
    /// 中間証明書（index >= 1）に有効期間前が含まれるか。
    pub intermediate_not_yet_valid: bool,
}

/// 証明書チェーン検証の総合結果。
#[derive(Debug, Clone)]
pub struct ChainVerificationResult {
    /// チェック実行時刻（UTC）。
    pub checked_at: OffsetDateTime,
    /// 検証対象のホスト名 / IP。
    pub target_name: String,
    /// 解析済みリーフ証明書（DER パース成功時）。
    pub leaf: Option<ParsedCert>,
    /// 解析済み中間・ルート証明書一覧。
    pub intermediates: Vec<ParsedCert>,
    /// WebPKI 検証（信頼チェーン + 期限 + SAN 名前一致）がすべて通過したか。
    pub chain_verified: bool,
    /// 主要な分類理由。
    pub reason: ChainVerifyReason,
    /// 併発している補助理由を含めた全検出項目（正常時は空）。
    pub issues: Vec<ChainVerifyReason>,
    /// `rustls-webpki` が返した生エラー文字列（失敗時）。
    pub webpki_error: Option<String>,
    /// X.509 補助解析の詳細診断。
    pub diagnostics: Option<ChainAuxDiagnostics>,
}

impl ChainVerificationResult {
    /// 検証結果を [`CertSnapshot`] へ変換する。
    pub fn to_cert_snapshot(&self, thresholds: ExpiryThresholds) -> CertSnapshot {
        let checked_at = format_rfc3339_utc(self.checked_at)
            .unwrap_or_else(|_| self.checked_at.unix_timestamp().to_string());

        let status = self.compute_status(thresholds);
        let error_message = self.build_error_message();

        if let Some(leaf) = &self.leaf {
            CertSnapshot {
                checked_at,
                status,
                subject: Some(leaf.subject_display()),
                issuer: Some(leaf.issuer_display()),
                not_before: Some(leaf.not_before_rfc3339.clone()),
                not_after: Some(leaf.not_after_rfc3339.clone()),
                days_remaining: Some(leaf.days_remaining),
                serial_number: Some(leaf.serial_number.clone()),
                fingerprint_sha256: Some(leaf.fingerprint_sha256.clone()),
                san: leaf.san.clone(),
                chain_verified: Some(self.chain_verified),
                ct_status: None,
                ct_result: None,
                ct_stale_cache_fallback: None,
                error_message,
            }
        } else {
            CertSnapshot {
                checked_at,
                status,
                chain_verified: Some(false),
                error_message,
                ..Default::default()
            }
        }
    }

    fn compute_status(&self, thresholds: ExpiryThresholds) -> CheckStatus {
        if self.chain_verified {
            let Some(leaf) = &self.leaf else {
                return CheckStatus::Error;
            };
            if leaf.is_expired_at(self.checked_at) {
                return CheckStatus::Expired;
            }
            if leaf.days_remaining <= thresholds.critical_days {
                return CheckStatus::Critical;
            }
            if leaf.days_remaining <= thresholds.warning_days {
                return CheckStatus::Warning;
            }
            return CheckStatus::Ok;
        }

        match self.reason {
            ChainVerifyReason::Expired => CheckStatus::Expired,
            _ => CheckStatus::Error,
        }
    }

    fn build_error_message(&self) -> Option<String> {
        if self.chain_verified {
            return None;
        }

        let primary = match &self.reason {
            ChainVerifyReason::Expired => {
                if let Some(leaf) = &self.leaf {
                    let overdue = (-leaf.days_remaining).max(1);
                    format!("証明書の有効期限が {overdue} 日前に切れています。")
                } else {
                    self.reason.to_string()
                }
            }
            other => other.to_string(),
        };

        let extras: Vec<String> = self
            .issues
            .iter()
            .filter(|issue| *issue != &self.reason)
            .map(ToString::to_string)
            .collect();

        if extras.is_empty() {
            Some(primary)
        } else {
            Some(format!("{primary}（補足: {}）", extras.join(" / ")))
        }
    }
}

/// 証明書チェーン検証ファサード。
#[derive(Debug, Default, Clone)]
pub struct ChainVerifier;

impl ChainVerifier {
    /// 既定の Mozilla WebPKI ルート証明書（`webpki-roots`）および現在時刻（UTC）で検証する。
    pub fn verify(cert_chain_der: &[Vec<u8>], target_name: &str) -> ChainVerificationResult {
        Self::verify_with_anchors_at(
            cert_chain_der,
            target_name,
            webpki_roots::TLS_SERVER_ROOTS,
            OffsetDateTime::now_utc(),
        )
    }

    /// 任意の信頼アンカー・基準時刻を指定して証明書チェーンを検証・分類する。
    pub fn verify_with_anchors_at(
        cert_chain_der: &[Vec<u8>],
        target_name: &str,
        trust_anchors: &[TrustAnchor<'_>],
        now: OffsetDateTime,
    ) -> ChainVerificationResult {
        let target_clean = target_name
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(target_name.trim())
            .to_string();

        if cert_chain_der.is_empty() {
            let reason = ChainVerifyReason::InvalidCertificate(
                "サーバーから証明書チェーンが返されませんでした".to_string(),
            );
            return ChainVerificationResult {
                checked_at: now,
                target_name: target_clean,
                leaf: None,
                intermediates: Vec::new(),
                chain_verified: false,
                reason: reason.clone(),
                issues: vec![reason],
                webpki_error: Some("empty certificate chain".to_string()),
                diagnostics: None,
            };
        }

        // 1. リーフ証明書と中間証明書の X.509 パース
        let leaf = match X509Parser::parse_der_at(&cert_chain_der[0], now) {
            Ok(parsed) => parsed,
            Err(err) => {
                let reason = ChainVerifyReason::InvalidCertificate(err.to_string());
                return ChainVerificationResult {
                    checked_at: now,
                    target_name: target_clean,
                    leaf: None,
                    intermediates: Vec::new(),
                    chain_verified: false,
                    reason: reason.clone(),
                    issues: vec![reason],
                    webpki_error: Some(err.to_string()),
                    diagnostics: None,
                };
            }
        };

        let mut intermediates = Vec::with_capacity(cert_chain_der.len().saturating_sub(1));
        let mut intermediate_parse_err: Option<String> = None;
        for der in &cert_chain_der[1..] {
            match X509Parser::parse_der_at(der, now) {
                Ok(parsed) => intermediates.push(parsed),
                Err(err) => {
                    intermediate_parse_err = Some(err.to_string());
                    break;
                }
            }
        }

        // 2. X.509 補助解析（チェーンリンク・自己署名・中間期限）
        let diagnostics = analyze_chain_aux(cert_chain_der, &leaf, &intermediates, now);

        // 3. rustls-webpki 検証（信頼チェーン・期限・EKU と SAN 名前一致）
        let leaf_der = CertificateDer::from(cert_chain_der[0].as_slice());
        let inter_ders: Vec<CertificateDer<'_>> = cert_chain_der[1..]
            .iter()
            .map(|b| CertificateDer::from(b.as_slice()))
            .collect();

        let unix_secs = now.unix_timestamp().max(0) as u64;
        let unix_time = UnixTime::since_unix_epoch(Duration::from_secs(unix_secs));

        let end_entity = EndEntityCert::try_from(&leaf_der);
        let server_name = ServerName::try_from(target_clean.as_str());

        let (usage_res, name_res) = match (&end_entity, &server_name) {
            (Ok(ee), Ok(sn)) => {
                let u = ee.verify_for_usage(
                    ALL_VERIFICATION_ALGS,
                    trust_anchors,
                    &inter_ders,
                    unix_time,
                    KeyUsage::server_auth(),
                    None,
                    None,
                );
                let n = ee.verify_is_valid_for_subject_name(sn);
                (Some(u), Some(n))
            }
            (Ok(ee), Err(_)) => {
                let u = ee.verify_for_usage(
                    ALL_VERIFICATION_ALGS,
                    trust_anchors,
                    &inter_ders,
                    unix_time,
                    KeyUsage::server_auth(),
                    None,
                    None,
                );
                (Some(u), None)
            }
            (Err(_), _) => (None, None),
        };

        // すべて成功した場合
        if matches!(usage_res, Some(Ok(_))) && matches!(name_res, Some(Ok(_))) {
            return ChainVerificationResult {
                checked_at: now,
                target_name: target_clean,
                leaf: Some(leaf),
                intermediates,
                chain_verified: true,
                reason: ChainVerifyReason::Valid,
                issues: Vec::new(),
                webpki_error: None,
                diagnostics: Some(diagnostics),
            };
        }

        // 4. 失敗時の理由分類（X.509 補助判定 + webpki エラーを組み合わせる）
        let mut issues = Vec::new();
        let mut webpki_errors = Vec::new();

        if let Err(e) = &end_entity {
            webpki_errors.push(format!("cert parse: {e:?}"));
        }
        if let Err(e) = &server_name {
            webpki_errors.push(format!("invalid server name: {e}"));
        }
        let usage_err = match &usage_res {
            Some(Err(e)) => {
                webpki_errors.push(format!("chain: {e:?}"));
                Some(e)
            }
            _ => None,
        };
        let name_err = match &name_res {
            Some(Err(e)) => {
                webpki_errors.push(format!("name: {e:?}"));
                Some(e)
            }
            _ => None,
        };

        // 4-a. 期限切れ / 有効期間前
        if leaf.is_expired_at(now) {
            issues.push(ChainVerifyReason::Expired);
        } else if leaf.is_not_yet_valid_at(now) {
            issues.push(ChainVerifyReason::NotYetValid);
        } else if diagnostics.intermediate_expired {
            issues.push(ChainVerifyReason::ChainExpired);
        } else if diagnostics.intermediate_not_yet_valid {
            issues.push(ChainVerifyReason::NotYetValid);
        } else if matches!(usage_err, Some(webpki::Error::CertExpired { .. })) {
            issues.push(ChainVerifyReason::Expired);
        } else if matches!(usage_err, Some(webpki::Error::CertNotValidYet { .. })) {
            issues.push(ChainVerifyReason::NotYetValid);
        }

        // 4-b. 名前一致（SAN 必須、CN フォールバックなし）
        let name_failed = name_err.is_some()
            || server_name.is_err()
            || !leaf.matches_san(&target_clean);
        if name_failed {
            if !leaf.has_san() {
                issues.push(ChainVerifyReason::MissingSan {
                    cn_matched: leaf.matches_cn_only(&target_clean),
                });
            } else if !leaf.matches_san(&target_clean) || name_err.is_some() {
                issues.push(ChainVerifyReason::HostnameMismatch);
            }
        }

        // 4-c. 信頼チェーン（自己署名 / チェーン不完全 / 社内 CA の判別）
        let trust_failed = matches!(
            usage_err,
            Some(
                webpki::Error::UnknownIssuer
                    | webpki::Error::InvalidSignatureForPublicKey
                    | webpki::Error::CaUsedAsEndEntity
                    | webpki::Error::CertNotValidForName(_)
                    | webpki::Error::IssuerNotCrlSigner
            )
        ) || intermediate_parse_err.is_some();

        // 期限切れ等で webpki が UnknownIssuer より先にエラーを返した場合でも、
        // 自己署名やリンク破綻があれば補助理由として検出しておく。
        if trust_failed || usage_err.is_some() {
            if leaf.is_self_signed {
                // 自己署名リーフ（信頼アンカーに含まれない）
                if matches!(usage_err, Some(webpki::Error::UnknownIssuer))
                    || !anchor_matches_cert(trust_anchors, &leaf)
                {
                    issues.push(ChainVerifyReason::SelfSigned);
                }
            } else if intermediate_parse_err.is_some() || !diagnostics.chain_links_valid {
                issues.push(ChainVerifyReason::IncompleteChain);
            } else if diagnostics.chain_len == 1 {
                // リーフのみで自己署名でない -> 中間証明書不足（ただしリーフの発行者が直接アンカーなら別）
                if matches!(usage_err, Some(webpki::Error::UnknownIssuer)) {
                    issues.push(ChainVerifyReason::IncompleteChain);
                }
            } else if matches!(usage_err, Some(webpki::Error::UnknownIssuer)) {
                // 2 枚以上でリンクがすべて成立しており、上位が WebPKI ルートに存在しない
                if diagnostics.top_is_self_signed || diagnostics.top_is_ca {
                    issues.push(ChainVerifyReason::PrivateCa);
                } else {
                    issues.push(ChainVerifyReason::IncompleteChain);
                }
            }
        }

        if issues.is_empty() {
            let detail = if let Some(err) = intermediate_parse_err {
                err
            } else if let Some(err) = usage_err {
                describe_webpki_error_ja(err).to_string()
            } else if let Err(err) = &end_entity {
                describe_webpki_error_ja(err).to_string()
            } else if let Some(err) = name_err {
                describe_webpki_error_ja(err).to_string()
            } else if server_name.is_err() {
                "接続先ホスト名が証明書検証用の形式として不正です".to_string()
            } else {
                "証明書の検証に失敗しました".to_string()
            };
            issues.push(ChainVerifyReason::InvalidCertificate(detail));
        }

        // 重複排除（順序維持）
        let mut deduped = Vec::with_capacity(issues.len());
        for item in issues {
            if !deduped.contains(&item) {
                deduped.push(item);
            }
        }

        let primary = select_primary_reason(&deduped);

        ChainVerificationResult {
            checked_at: now,
            target_name: target_clean,
            leaf: Some(leaf),
            intermediates,
            chain_verified: false,
            reason: primary,
            issues: deduped,
            webpki_error: if webpki_errors.is_empty() {
                None
            } else {
                Some(webpki_errors.join("; "))
            },
            diagnostics: Some(diagnostics),
        }
    }
}

/// `rustls-webpki` の検証エラーを利用者向けの日本語文言へ変換する（内部診断用の `webpki_error` 文字列は別途保持）。
fn describe_webpki_error_ja(err: &webpki::Error) -> &'static str {
    match err {
        webpki::Error::BadDer | webpki::Error::BadDerTime => {
            "証明書のデータ形式が破損しているか不正です"
        }
        webpki::Error::CaUsedAsEndEntity => "CA 証明書がサーバー証明書として使用されています",
        webpki::Error::CertExpired { .. } => "証明書の有効期限が切れています",
        webpki::Error::CertNotValidYet { .. } => "証明書はまだ有効期間前です",
        webpki::Error::CertNotValidForName(_) => "証明書の対象名が接続先ホスト名と一致しません",
        webpki::Error::InvalidSignatureForPublicKey => "証明書のデジタル署名が不正です",
        webpki::Error::RequiredEkuNotFoundContext(_) => {
            "証明書にサーバー認証用の拡張キー使用法（EKU）が含まれていません"
        }
        webpki::Error::UnknownIssuer => "信頼できる認証局（CA）から発行された証明書ではありません",
        webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            "サポートされていない署名アルゴリズムが使用されています"
        }
        webpki::Error::UnsupportedCertVersion => "サポートされていない証明書バージョンです",
        _ => "証明書チェーンの検証に失敗しました",
    }
}

/// 優先度順に主要理由を決定する。
///
/// 優先順位: リーフ期限切れ > 有効期間前 > 中間期限切れ > SAN なし > 名前不一致 >
/// 自己署名 > チェーン不完全 > 社内 CA > その他。
fn select_primary_reason(issues: &[ChainVerifyReason]) -> ChainVerifyReason {
    let rank = |r: &ChainVerifyReason| -> u8 {
        match r {
            ChainVerifyReason::Expired => 1,
            ChainVerifyReason::NotYetValid => 2,
            ChainVerifyReason::ChainExpired => 3,
            ChainVerifyReason::MissingSan { .. } => 4,
            ChainVerifyReason::HostnameMismatch => 5,
            ChainVerifyReason::SelfSigned => 6,
            ChainVerifyReason::IncompleteChain => 7,
            ChainVerifyReason::PrivateCa => 8,
            ChainVerifyReason::InvalidCertificate(_) => 9,
            ChainVerifyReason::Valid => 10,
        }
    };

    issues
        .iter()
        .min_by_key(|r| rank(r))
        .cloned()
        .unwrap_or_else(|| ChainVerifyReason::InvalidCertificate("検証失敗".to_string()))
}

/// X.509 側の補助解析（チェーンリンク成立・自己署名・中間期限）を行う。
///
/// サーバーが中間証明書を順不同で送信した場合にも対応できるよう、
/// リーフから開始して未訪問の候補から発行者を探索する。
fn analyze_chain_aux(
    cert_chain_der: &[Vec<u8>],
    leaf: &ParsedCert,
    intermediates: &[ParsedCert],
    now: OffsetDateTime,
) -> ChainAuxDiagnostics {
    let intermediate_expired = intermediates.iter().any(|c| c.is_expired_at(now));
    let intermediate_not_yet_valid = intermediates.iter().any(|c| c.is_not_yet_valid_at(now));

    if cert_chain_der.len() <= 1 || intermediates.len() != cert_chain_der.len() - 1 {
        return ChainAuxDiagnostics {
            chain_len: cert_chain_der.len(),
            leaf_is_self_signed: leaf.is_self_signed,
            chain_links_valid: cert_chain_der.len() == 1,
            top_is_ca: leaf.is_ca,
            top_is_self_signed: leaf.is_self_signed,
            intermediate_expired,
            intermediate_not_yet_valid,
        };
    }

    let mut visited = vec![false; cert_chain_der.len()];
    visited[0] = true;
    let mut current_idx = 0usize;
    let mut linked_count = 1usize;

    loop {
        let current_parsed = if current_idx == 0 {
            leaf
        } else {
            &intermediates[current_idx - 1]
        };
        if current_parsed.is_self_signed {
            break;
        }

        let mut next_found = None;
        for candidate_idx in 1..cert_chain_der.len() {
            if visited[candidate_idx] {
                continue;
            }
            if X509Parser::verify_issued_by(
                &cert_chain_der[current_idx],
                &cert_chain_der[candidate_idx],
            )
            .unwrap_or(false)
            {
                next_found = Some(candidate_idx);
                break;
            }
        }

        match next_found {
            Some(next_idx) => {
                visited[next_idx] = true;
                current_idx = next_idx;
                linked_count += 1;
            }
            None => break,
        }
    }

    let top_parsed = if current_idx == 0 {
        leaf
    } else {
        &intermediates[current_idx - 1]
    };

    // リーフから辿れた証明書が少なくとも 2 枚以上かつ全送信証明書がリンクしていること
    let chain_links_valid = linked_count == cert_chain_der.len();

    ChainAuxDiagnostics {
        chain_len: cert_chain_der.len(),
        leaf_is_self_signed: leaf.is_self_signed,
        chain_links_valid,
        top_is_ca: top_parsed.is_ca,
        top_is_self_signed: top_parsed.is_self_signed,
        intermediate_expired,
        intermediate_not_yet_valid,
    }
}

/// 信頼アンカーの中に `cert` の Subject と一致するエントリがあるかを簡易確認する。
fn anchor_matches_cert(trust_anchors: &[TrustAnchor<'_>], cert: &ParsedCert) -> bool {
    // `TrustAnchor.subject` は X.509 Name の外側 SEQUENCE タグ/長さを除いた内容バイト列。
    // `cert.subject_raw` は外側の SEQUENCE を含む DER なので、末尾一致または完全一致で照合する。
    trust_anchors.iter().any(|anchor| {
        let subj = anchor.subject.as_ref();
        !subj.is_empty() && (cert.subject_raw.as_slice() == subj || cert.subject_raw.ends_with(subj))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use time::Duration;

    struct TestCa {
        cert: Certificate,
        key: KeyPair,
    }

    fn make_ca(
        cn: &str,
        org: &str,
        now: OffsetDateTime,
        not_before_offset: Duration,
        not_after_offset: Duration,
        parent: Option<&TestCa>,
    ) -> TestCa {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, cn);
        params.distinguished_name.push(DnType::OrganizationName, org);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now + not_before_offset;
        params.not_after = now + not_after_offset;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = match parent {
            Some(p) => params.signed_by(&key, &p.cert, &p.key).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        TestCa { cert, key }
    }

    fn make_leaf(
        cn: &str,
        sans: Vec<String>,
        now: OffsetDateTime,
        not_before_offset: Duration,
        not_after_offset: Duration,
        issuer: Option<&TestCa>,
    ) -> Vec<u8> {
        let mut params = if sans.is_empty() {
            let mut p = CertificateParams::default();
            p.subject_alt_names.clear();
            p
        } else {
            CertificateParams::new(sans).unwrap()
        };
        params.distinguished_name.push(DnType::CommonName, cn);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = now + not_before_offset;
        params.not_after = now + not_after_offset;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = match issuer {
            Some(ca) => params.signed_by(&key, &ca.cert, &ca.key).unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        cert.der().to_vec()
    }

    fn to_anchor(ca: &TestCa) -> TrustAnchor<'static> {
        let der = CertificateDer::from(ca.cert.der().to_vec());
        webpki::anchor_from_trusted_cert(&der)
            .expect("valid anchor")
            .to_owned()
    }

    #[test]
    fn valid_trusted_chain_maps_to_ok_warning_critical_snapshots() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let root = make_ca("Public Test Root", "Test Root Org", now, Duration::days(-30), Duration::days(365), None);
        let inter = make_ca("Public Test Inter", "Test Inter Org", now, Duration::days(-20), Duration::days(300), Some(&root));
        let anchor = to_anchor(&root);

        // 1. 残 60 日 -> Ok
        let leaf_ok = make_leaf(
            "api.example.com",
            vec!["api.example.com".into()],
            now,
            Duration::days(-1),
            Duration::days(60),
            Some(&inter),
        );
        let res_ok = ChainVerifier::verify_with_anchors_at(
            &[leaf_ok, inter.cert.der().to_vec()],
            "api.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(res_ok.chain_verified);
        assert_eq!(res_ok.reason, ChainVerifyReason::Valid);
        let snap_ok = res_ok.to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap_ok.status, CheckStatus::Ok);
        assert_eq!(snap_ok.chain_verified, Some(true));
        assert_eq!(snap_ok.days_remaining, Some(60));
        assert_eq!(snap_ok.error_message, None);
        assert_eq!(snap_ok.issuer.as_deref(), Some("CN=Public Test Inter, O=Test Inter Org"));
        assert_eq!(snap_ok.san, vec!["api.example.com"]);

        // 2. 残 20 日 -> Warning
        let leaf_warn = make_leaf(
            "api.example.com",
            vec!["api.example.com".into()],
            now,
            Duration::days(-1),
            Duration::days(20),
            Some(&inter),
        );
        let snap_warn = ChainVerifier::verify_with_anchors_at(
            &[leaf_warn, inter.cert.der().to_vec()],
            "api.example.com",
            std::slice::from_ref(&anchor),
            now,
        )
        .to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap_warn.status, CheckStatus::Warning);

        // 3. 残 5 日 -> Critical
        let leaf_crit = make_leaf(
            "api.example.com",
            vec!["api.example.com".into()],
            now,
            Duration::days(-1),
            Duration::days(5),
            Some(&inter),
        );
        let snap_crit = ChainVerifier::verify_with_anchors_at(
            &[leaf_crit, inter.cert.der().to_vec()],
            "api.example.com",
            std::slice::from_ref(&anchor),
            now,
        )
        .to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap_crit.status, CheckStatus::Critical);
    }

    #[test]
    fn classifies_self_signed_certificate() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let self_signed = make_leaf(
            "self.local",
            vec!["self.local".into()],
            now,
            Duration::days(-1),
            Duration::days(90),
            None,
        );

        let res = ChainVerifier::verify_with_anchors_at(&[self_signed], "self.local", &[], now);
        assert!(!res.chain_verified);
        assert_eq!(res.reason, ChainVerifyReason::SelfSigned);

        let snap = res.to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap.status, CheckStatus::Error);
        assert_eq!(snap.chain_verified, Some(false));
        assert!(snap.error_message.as_deref().unwrap().contains("自己署名"));
    }

    #[test]
    fn classifies_incomplete_chain_when_intermediate_missing_or_wrong() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let root = make_ca("Root CA", "Org", now, Duration::days(-30), Duration::days(365), None);
        let inter = make_ca("Inter CA", "Org", now, Duration::days(-20), Duration::days(300), Some(&root));
        let unrelated_inter = make_ca("Wrong CA", "Other", now, Duration::days(-20), Duration::days(300), None);
        let anchor = to_anchor(&root);

        let leaf = make_leaf(
            "app.example.com",
            vec!["app.example.com".into()],
            now,
            Duration::days(-1),
            Duration::days(90),
            Some(&inter),
        );

        // パターン 1: 中間証明書を送り忘れ（リーフのみ送信）
        let res_missing = ChainVerifier::verify_with_anchors_at(
            std::slice::from_ref(&leaf),
            "app.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_missing.chain_verified);
        assert_eq!(res_missing.reason, ChainVerifyReason::IncompleteChain);

        // パターン 2: 無関係な中間証明書を送信（リンク不成立）
        let res_broken = ChainVerifier::verify_with_anchors_at(
            &[leaf, unrelated_inter.cert.der().to_vec()],
            "app.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_broken.chain_verified);
        assert_eq!(res_broken.reason, ChainVerifyReason::IncompleteChain);
    }

    #[test]
    fn classifies_private_corporate_ca_when_chain_links_to_untrusted_root() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let corp_root = make_ca("Corp Internal Root CA", "Example Corp", now, Duration::days(-30), Duration::days(365), None);
        let corp_inter = make_ca("Corp Issuing CA", "Example Corp", now, Duration::days(-20), Duration::days(300), Some(&corp_root));
        let leaf = make_leaf(
            "intranet.corp.local",
            vec!["intranet.corp.local".into()],
            now,
            Duration::days(-1),
            Duration::days(90),
            Some(&corp_inter),
        );

        // パターン 1: leaf -> corp_inter -> corp_root の完全チェーン（未信頼ルート）
        let res_full = ChainVerifier::verify_with_anchors_at(
            &[
                leaf.clone(),
                corp_inter.cert.der().to_vec(),
                corp_root.cert.der().to_vec(),
            ],
            "intranet.corp.local",
            &[],
            now,
        );
        assert!(!res_full.chain_verified);
        assert_eq!(res_full.reason, ChainVerifyReason::PrivateCa);

        // パターン 2: leaf -> corp_inter（リンク成立、未信頼ルート省略）
        let res_inter = ChainVerifier::verify_with_anchors_at(
            &[leaf, corp_inter.cert.der().to_vec()],
            "intranet.corp.local",
            &[],
            now,
        );
        assert!(!res_inter.chain_verified);
        assert_eq!(res_inter.reason, ChainVerifyReason::PrivateCa);
    }

    #[test]
    fn classifies_missing_san_without_cn_fallback_even_when_root_is_trusted() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let root = make_ca("Trusted Root", "Org", now, Duration::days(-30), Duration::days(365), None);
        let inter = make_ca("Trusted Inter", "Org", now, Duration::days(-20), Duration::days(300), Some(&root));
        let anchor = to_anchor(&root);

        // CN は一致しているが SAN が空の証明書
        let leaf_no_san = make_leaf(
            "legacy.example.com",
            vec![],
            now,
            Duration::days(-1),
            Duration::days(90),
            Some(&inter),
        );

        let res = ChainVerifier::verify_with_anchors_at(
            &[leaf_no_san, inter.cert.der().to_vec()],
            "legacy.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res.chain_verified);
        assert_eq!(res.reason, ChainVerifyReason::MissingSan { cn_matched: true });
        let snap = res.to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap.status, CheckStatus::Error);
        assert!(snap.error_message.as_deref().unwrap().contains("SAN"));
    }

    #[test]
    fn classifies_hostname_mismatch_and_expired_certificates() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let root = make_ca("Trusted Root", "Org", now, Duration::days(-365), Duration::days(365), None);
        let inter = make_ca("Trusted Inter", "Org", now, Duration::days(-300), Duration::days(300), Some(&root));
        let anchor = to_anchor(&root);

        // 1. SAN 名前不一致
        let leaf_wrong_name = make_leaf(
            "other.example.com",
            vec!["other.example.com".into()],
            now,
            Duration::days(-1),
            Duration::days(90),
            Some(&inter),
        );
        let res_mismatch = ChainVerifier::verify_with_anchors_at(
            &[leaf_wrong_name, inter.cert.der().to_vec()],
            "target.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_mismatch.chain_verified);
        assert_eq!(res_mismatch.reason, ChainVerifyReason::HostnameMismatch);

        // 2. リーフ期限切れ（4 日超過）
        let leaf_expired = make_leaf(
            "expired.example.com",
            vec!["expired.example.com".into()],
            now,
            Duration::days(-100),
            Duration::days(-4),
            Some(&inter),
        );
        let res_expired = ChainVerifier::verify_with_anchors_at(
            &[leaf_expired, inter.cert.der().to_vec()],
            "expired.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_expired.chain_verified);
        assert_eq!(res_expired.reason, ChainVerifyReason::Expired);
        let snap_expired = res_expired.to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap_expired.status, CheckStatus::Expired);
        assert_eq!(snap_expired.days_remaining, Some(-4));
        assert_eq!(snap_expired.chain_verified, Some(false));
        assert!(snap_expired.error_message.as_deref().unwrap().contains("4 日前"));
    }

    #[test]
    fn classifies_chain_expired_not_yet_valid_and_combined_issues() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let root = make_ca("Trusted Root", "Org", now, Duration::days(-365), Duration::days(365), None);
        let expired_inter = make_ca(
            "Expired Inter",
            "Org",
            now,
            Duration::days(-200),
            Duration::days(-2),
            Some(&root),
        );
        let valid_inter = make_ca(
            "Valid Inter",
            "Org",
            now,
            Duration::days(-200),
            Duration::days(200),
            Some(&root),
        );
        let anchor = to_anchor(&root);

        // 1. リーフは有効だが中間証明書が期限切れ
        let leaf_under_expired_inter = make_leaf(
            "ok-leaf.example.com",
            vec!["ok-leaf.example.com".into()],
            now,
            Duration::days(-10),
            Duration::days(60),
            Some(&expired_inter),
        );
        let res_chain_exp = ChainVerifier::verify_with_anchors_at(
            &[leaf_under_expired_inter, expired_inter.cert.der().to_vec()],
            "ok-leaf.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_chain_exp.chain_verified);
        assert_eq!(res_chain_exp.reason, ChainVerifyReason::ChainExpired);

        // 2. リーフが有効期間前（notBefore > now）
        let leaf_future = make_leaf(
            "future.example.com",
            vec!["future.example.com".into()],
            now,
            Duration::days(5),
            Duration::days(90),
            Some(&valid_inter),
        );
        let res_future = ChainVerifier::verify_with_anchors_at(
            &[leaf_future, valid_inter.cert.der().to_vec()],
            "future.example.com",
            std::slice::from_ref(&anchor),
            now,
        );
        assert!(!res_future.chain_verified);
        assert_eq!(res_future.reason, ChainVerifyReason::NotYetValid);

        // 3. 併発（期限切れ + 自己署名）: 主要理由は Expired、補足に SelfSigned が入る
        let expired_self = make_leaf(
            "both.local",
            vec!["both.local".into()],
            now,
            Duration::days(-60),
            Duration::days(-3),
            None,
        );
        let res_both = ChainVerifier::verify_with_anchors_at(&[expired_self], "both.local", &[], now);
        assert_eq!(res_both.reason, ChainVerifyReason::Expired);
        assert!(res_both.issues.contains(&ChainVerifyReason::SelfSigned));
        let snap_both = res_both.to_cert_snapshot(ExpiryThresholds::default());
        assert_eq!(snap_both.status, CheckStatus::Expired);
        assert!(snap_both.error_message.as_deref().unwrap().contains("自己署名"));
    }
}
