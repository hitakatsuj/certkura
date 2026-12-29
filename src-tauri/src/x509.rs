//! X.509 証明書の解析モジュール。
//!
//! DER 形式の X.509 証明書から有効期間・残日数・発行者（O/CN）・サブジェクト CN・
//! SAN 一覧・正規化シリアル番号・SHA-256 フィンガープリント・署名アルゴリズム・
//! 公開鍵種別および鍵長を抽出する。
//!
//! また、`rustls-webpki` と同様に SAN のない証明書に対する CN フォールバックを行わない
//! 名前一致判定および親子証明書間の署名リンク検証を提供する。

use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{parse_x509_certificate, X509Certificate};
use x509_parser::public_key::PublicKey;

/// X.509 解析エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509Error {
    /// DER パースまたは拡張解析に失敗。
    ParseFailed(String),
    /// 日時の RFC 3339 フォーマットに失敗。
    TimestampFormat(String),
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseFailed(_) => {
                write!(f, "X.509 証明書の解析に失敗しました（証明書データの形式が不正です）")
            }
            Self::TimestampFormat(_) => {
                write!(f, "証明書の有効期間日時の形式を処理できませんでした")
            }
        }
    }
}

impl std::error::Error for X509Error {}

/// 公開鍵アルゴリズム種別。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKeyKind {
    Rsa,
    Ecdsa,
    Ed25519,
    Ed448,
    Dsa,
    Unknown(String),
}

impl fmt::Display for PublicKeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa => write!(f, "RSA"),
            Self::Ecdsa => write!(f, "ECDSA"),
            Self::Ed25519 => write!(f, "Ed25519"),
            Self::Ed448 => write!(f, "Ed448"),
            Self::Dsa => write!(f, "DSA"),
            Self::Unknown(oid) => write!(f, "Unknown({oid})"),
        }
    }
}

/// 公開鍵情報（鍵種・鍵長・曲線名）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// 鍵種。
    pub kind: PublicKeyKind,
    /// 鍵長（ビット数。判定不能な場合は `None`）。
    pub bits: Option<usize>,
    /// ECDSA の曲線名（例: `P-256`, `P-384`）。
    pub curve: Option<String>,
}

impl fmt::Display for PublicKeyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.curve, self.bits) {
            (Some(curve), Some(bits)) => write!(f, "{} {} ({bits}-bit)", self.kind, curve),
            (Some(curve), None) => write!(f, "{} {}", self.kind, curve),
            (None, Some(bits)) => write!(f, "{} {bits}-bit", self.kind),
            (None, None) => write!(f, "{}", self.kind),
        }
    }
}

/// 解析済み X.509 証明書情報。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCert {
    /// Subject の完全な DN 文字列表現。
    pub subject_dn: String,
    /// Subject の Common Name (CN)。
    pub subject_cn: Option<String>,
    /// Issuer の完全な DN 文字列表現。
    pub issuer_dn: String,
    /// Issuer の Organization (O)。
    pub issuer_o: Option<String>,
    /// Issuer の Common Name (CN)。
    pub issuer_cn: Option<String>,
    /// 有効期間開始（UTC）。
    pub not_before: OffsetDateTime,
    /// 有効期間終了（UTC）。
    pub not_after: OffsetDateTime,
    /// 有効期間開始（RFC 3339 形式）。
    pub not_before_rfc3339: String,
    /// 有効期間終了（RFC 3339 形式）。
    pub not_after_rfc3339: String,
    /// 基準時刻からの残り日数（期限切れ時は負数）。
    pub days_remaining: i64,
    /// SAN (Subject Alternative Name) 一覧（DNS / IP）。
    pub san: Vec<String>,
    /// SAN の DNS 名一覧。
    pub san_dns: Vec<String>,
    /// SAN の IP アドレス一覧。
    pub san_ips: Vec<IpAddr>,
    /// 正規化した 16 進表記のシリアル番号（先頭符号パディング `0x00` を除去した大文字 16 進、最小 `"00"`）。
    pub serial_number: String,
    /// 証明書全体の SHA-256 フィンガープリント（コロン区切り大文字 16 進）。
    pub fingerprint_sha256: String,
    /// 署名アルゴリズム名（未知 OID の場合は OID 文字列）。
    pub signature_algorithm: String,
    /// 公開鍵種別および鍵長。
    pub public_key: PublicKeyInfo,
    /// BasicConstraints 拡張の CA フラグ。
    pub is_ca: bool,
    /// `Subject == Issuer` かどうか（DER 生バイト比較）。
    pub is_self_issued: bool,
    /// 自己発行かつ自身の公開鍵で署名検証が成立するかどうか。
    pub is_self_signed: bool,
    /// Subject Key Identifier（存在する場合）。
    pub subject_key_id: Option<Vec<u8>>,
    /// Authority Key Identifier（存在する場合）。
    pub authority_key_id: Option<Vec<u8>>,
    /// Subject の生 DER バイト列（チェーンリンク判定用）。
    pub(crate) subject_raw: Vec<u8>,
    /// Issuer の生 DER バイト列（チェーンリンク判定用）。
    pub(crate) issuer_raw: Vec<u8>,
}

impl ParsedCert {
    /// 指定時刻において有効期限切れかどうか（`now > not_after`）。
    pub fn is_expired_at(&self, now: OffsetDateTime) -> bool {
        now > self.not_after
    }

    /// 指定時刻においてまだ有効期間前かどうか（`now < not_before`）。
    pub fn is_not_yet_valid_at(&self, now: OffsetDateTime) -> bool {
        now < self.not_before
    }

    /// `CertSnapshot.subject` 向けの表示文字列を返す。
    pub fn subject_display(&self) -> String {
        if !self.subject_dn.is_empty() {
            self.subject_dn.clone()
        } else if let Some(cn) = &self.subject_cn {
            format!("CN={cn}")
        } else {
            String::new()
        }
    }

    /// `CertSnapshot.issuer` 向けの表示文字列を返す（発行者 CN / O を優先して整形）。
    pub fn issuer_display(&self) -> String {
        match (&self.issuer_cn, &self.issuer_o) {
            (Some(cn), Some(o)) => format!("CN={cn}, O={o}"),
            (Some(cn), None) => format!("CN={cn}"),
            (None, Some(o)) => format!("O={o}"),
            (None, None) => self.issuer_dn.clone(),
        }
    }

    /// SAN（DNS または IP）が 1 件以上含まれるかどうか。
    pub fn has_san(&self) -> bool {
        !self.san_dns.is_empty() || !self.san_ips.is_empty()
    }

    /// 対象ホスト名または IP が SAN に一致するかを判定する（CN フォールバックは行わない）。
    pub fn matches_san(&self, target_host: &str) -> bool {
        let stripped = strip_ip_brackets(target_host.trim());
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            return self.san_ips.contains(&ip);
        }
        self.san_dns
            .iter()
            .any(|pattern| dns_name_matches(pattern, stripped))
    }

    /// SAN が存在しない証明書で、Subject CN のみに対象ホスト名が一致するかを補助判定する。
    ///
    /// `rustls-webpki` では CN フォールバックが行われないため、診断メッセージ生成専用として使用する。
    pub fn matches_cn_only(&self, target_host: &str) -> bool {
        if self.has_san() {
            return false;
        }
        let Some(cn) = &self.subject_cn else {
            return false;
        };
        let stripped = strip_ip_brackets(target_host.trim());
        if let Ok(target_ip) = stripped.parse::<IpAddr>() {
            return cn.trim().parse::<IpAddr>().ok() == Some(target_ip);
        }
        dns_name_matches(cn, stripped)
    }
}

/// X.509 証明書の解析ファサード。
#[derive(Debug, Default)]
pub struct X509Parser;

impl X509Parser {
    /// 現在時刻（UTC）を基準に DER 証明書を解析する。
    pub fn parse_der(der: &[u8]) -> Result<ParsedCert, X509Error> {
        Self::parse_der_at(der, OffsetDateTime::now_utc())
    }

    /// 指定した基準時刻で DER 証明書を解析する。
    pub fn parse_der_at(der: &[u8], now: OffsetDateTime) -> Result<ParsedCert, X509Error> {
        let (_, cert) =
            parse_x509_certificate(der).map_err(|e| X509Error::ParseFailed(e.to_string()))?;

        let subject_dn = cert.subject().to_string();
        let subject_cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(ToOwned::to_owned);

        let issuer_dn = cert.issuer().to_string();
        let issuer_o = cert
            .issuer()
            .iter_organization()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(ToOwned::to_owned);
        let issuer_cn = cert
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(ToOwned::to_owned);

        let validity = cert.validity();
        let not_before = validity.not_before.to_datetime();
        let not_after = validity.not_after.to_datetime();
        let not_before_rfc3339 = format_rfc3339_utc(not_before)?;
        let not_after_rfc3339 = format_rfc3339_utc(not_after)?;
        let days_remaining = calculate_days_remaining(not_after, now);

        let (san, san_dns, san_ips) = extract_san(&cert)?;
        let serial_number = normalize_serial_hex(cert.raw_serial());
        let fingerprint_sha256 = format_sha256_fingerprint(der);
        let signature_algorithm =
            signature_algorithm_name(&cert.signature_algorithm.algorithm.to_id_string());
        let public_key = extract_public_key_info(&cert);

        let is_ca = cert
            .basic_constraints()
            .ok()
            .flatten()
            .map(|ext| ext.value.ca)
            .unwrap_or(false);

        let subject_raw = cert.subject().as_raw().to_vec();
        let issuer_raw = cert.issuer().as_raw().to_vec();
        let is_self_issued = subject_raw == issuer_raw;
        let is_self_signed = is_self_issued && cert.verify_signature(None).is_ok();

        let subject_key_id = extract_ski(&cert);
        let authority_key_id = extract_aki(&cert);

        Ok(ParsedCert {
            subject_dn,
            subject_cn,
            issuer_dn,
            issuer_o,
            issuer_cn,
            not_before,
            not_after,
            not_before_rfc3339,
            not_after_rfc3339,
            days_remaining,
            san,
            san_dns,
            san_ips,
            serial_number,
            fingerprint_sha256,
            signature_algorithm,
            public_key,
            is_ca,
            is_self_issued,
            is_self_signed,
            subject_key_id,
            authority_key_id,
            subject_raw,
            issuer_raw,
        })
    }

    /// `child_der` が `issuer_der` によって発行・署名されているか（DN 一致・AKI/SKI 整合・暗号署名検証）を確認する。
    pub fn verify_issued_by(child_der: &[u8], issuer_der: &[u8]) -> Result<bool, X509Error> {
        let (_, child) =
            parse_x509_certificate(child_der).map_err(|e| X509Error::ParseFailed(e.to_string()))?;
        let (_, issuer) =
            parse_x509_certificate(issuer_der).map_err(|e| X509Error::ParseFailed(e.to_string()))?;

        if child.issuer().as_raw() != issuer.subject().as_raw() {
            return Ok(false);
        }

        let child_aki = extract_aki(&child);
        let issuer_ski = extract_ski(&issuer);

        if let (Some(aki), Some(ski)) = (child_aki, issuer_ski)
            && aki != ski
        {
            return Ok(false);
        }

        Ok(child.verify_signature(Some(issuer.public_key())).is_ok())
    }
}

/// シリアル番号の生バイト列を正規化した 16 進表記へ変換する。
///
/// - ASN.1 INTEGER の正数符号パディング由来の先頭 `0x00` バイトを除去する
/// - すべて `0x00` または空の場合は `"00"` を返す
/// - 各バイトを 2 桁の大文字 16 進（区切り文字なし）で連結する
pub fn normalize_serial_hex(raw_bytes: &[u8]) -> String {
    let trimmed = match raw_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &raw_bytes[idx..],
        None => return "00".to_string(),
    };

    let mut out = String::with_capacity(trimmed.len() * 2);
    for &b in trimmed {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// DER バイト列の SHA-256 フィンガープリントをコロン区切り大文字 16 進で返す。
pub fn format_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 3 - 1);
    for (idx, &b) in digest.iter().enumerate() {
        use std::fmt::Write as _;
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

/// `OffsetDateTime` を UTC の RFC 3339 文字列へ変換する。
pub fn format_rfc3339_utc(dt: OffsetDateTime) -> Result<String, X509Error> {
    dt.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|e| X509Error::TimestampFormat(e.to_string()))
}

/// `not_after` と基準時刻 `now` の差分から残り日数を算出する。
///
/// フロア除算（`div_euclid(86_400)`）を用いるため、`now > not_after`（1 秒でも期限超過）で
/// 必ず負数（`-1` 以下）になり、`now <= not_after` では `0` 以上になる。
pub fn calculate_days_remaining(not_after: OffsetDateTime, now: OffsetDateTime) -> i64 {
    let diff_secs = (not_after - now).whole_seconds();
    diff_secs.div_euclid(86_400)
}

/// RFC 6125 に基づく DNS 名一致判定（大文字小文字無視・末尾ドット正規化・先頭単一ラベルのワイルドカードのみ許可）。
pub fn dns_name_matches(pattern: &str, hostname: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();

    if pat.is_empty() || host.is_empty() {
        return false;
    }

    if pat == host {
        return true;
    }

    // 先頭ラベル全体が `*` である場合のみワイルドカードとして扱う（例: `*.example.com`）。
    if let Some(rest) = pat.strip_prefix("*.") {
        // ベースドメインが最低 2 ラベル以上であることを要求（`*.com` のような過度なワイルドカードを抑止）。
        if !rest.contains('.') || rest.starts_with('.') || rest.contains('*') {
            return false;
        }
        if let Some(prefix) = host.strip_suffix(rest)
            && let Some(left_label) = prefix.strip_suffix('.')
        {
            return !left_label.is_empty() && !left_label.contains('.');
        }
    }

    false
}

fn extract_ski(cert: &X509Certificate<'_>) -> Option<Vec<u8>> {
    cert.extensions().iter().find_map(|ext| match ext.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.0.to_vec()),
        _ => None,
    })
}

fn extract_aki(cert: &X509Certificate<'_>) -> Option<Vec<u8>> {
    cert.extensions().iter().find_map(|ext| match ext.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(aki) => {
            aki.key_identifier.as_ref().map(|k| k.0.to_vec())
        }
        _ => None,
    })
}

fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn extract_san(cert: &X509Certificate<'_>) -> Result<(Vec<String>, Vec<String>, Vec<IpAddr>), X509Error> {
    let mut san = Vec::new();
    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();

    let ext = cert
        .subject_alternative_name()
        .map_err(|e| X509Error::ParseFailed(format!("SAN 拡張の解析に失敗: {e}")))?;

    if let Some(ext) = ext {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => {
                    let s = (*dns).to_string();
                    san.push(s.clone());
                    san_dns.push(s);
                }
                GeneralName::IPAddress(bytes) => {
                    if let Some(ip) = parse_san_ip(bytes) {
                        san.push(ip.to_string());
                        san_ips.push(ip);
                    }
                }
                _ => {}
            }
        }
    }

    Ok((san, san_dns, san_ips))
}

fn parse_san_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => {
            let arr: [u8; 4] = bytes.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(arr)))
        }
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

fn extract_public_key_info(cert: &X509Certificate<'_>) -> PublicKeyInfo {
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();

    // EdDSA (Ed25519 / Ed448) は `spki.parsed()` で `Unknown` になるため OID で先に判定する。
    match alg_oid.as_str() {
        "1.3.101.112" => {
            return PublicKeyInfo {
                kind: PublicKeyKind::Ed25519,
                bits: Some(256),
                curve: None,
            };
        }
        "1.3.101.113" => {
            return PublicKeyInfo {
                kind: PublicKeyKind::Ed448,
                bits: Some(456),
                curve: None,
            };
        }
        _ => {}
    }

    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => PublicKeyInfo {
            kind: PublicKeyKind::Rsa,
            bits: Some(asn1_uint_bit_len(rsa.modulus)),
            curve: None,
        },
        Ok(PublicKey::EC(ec)) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            let (curve, bits) = match curve_oid.as_deref() {
                Some("1.2.840.10045.3.1.7") => (Some("P-256".to_string()), Some(256)),
                Some("1.3.132.0.34") => (Some("P-384".to_string()), Some(384)),
                Some("1.3.132.0.35") => (Some("P-521".to_string()), Some(521)),
                Some("1.3.132.0.10") => (Some("secp256k1".to_string()), Some(256)),
                other => {
                    // 非圧縮 EC 点 (0x04 || X || Y) からビット長を推定するフォールバック
                    let data = ec.data();
                    let inferred = if data.first() == Some(&0x04) && data.len() > 1 && (data.len() - 1) % 2 == 0 {
                        Some(((data.len() - 1) / 2) * 8)
                    } else {
                        None
                    };
                    (other.map(ToOwned::to_owned), inferred)
                }
            };
            PublicKeyInfo {
                kind: PublicKeyKind::Ecdsa,
                bits,
                curve,
            }
        }
        Ok(PublicKey::DSA(dsa)) => PublicKeyInfo {
            kind: PublicKeyKind::Dsa,
            bits: Some(asn1_uint_bit_len(dsa)),
            curve: None,
        },
        Ok(PublicKey::GostR3410(_)) | Ok(PublicKey::GostR3410_2012(_)) => PublicKeyInfo {
            kind: PublicKeyKind::Unknown(alg_oid),
            bits: None,
            curve: None,
        },
        Ok(PublicKey::Unknown(_)) | Err(_) => PublicKeyInfo {
            kind: PublicKeyKind::Unknown(alg_oid),
            bits: None,
            curve: None,
        },
    }
}

/// ASN.1 正整数のビッグエンディアンバイト列から有効ビット長を計算する（先頭 `0x00` 符号パディングを除外）。
fn asn1_uint_bit_len(bytes: &[u8]) -> usize {
    let Some(first_nz) = bytes.iter().position(|&b| b != 0) else {
        return 0;
    };
    let slice = &bytes[first_nz..];
    let top_bits = 8 - slice[0].leading_zeros() as usize;
    (slice.len() - 1) * 8 + top_bits
}

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.4" => "MD5withRSA".to_string(),
        "1.2.840.113549.1.1.5" => "SHA1withRSA".to_string(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".to_string(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".to_string(),
        "1.2.840.113549.1.1.14" => "SHA224withRSA".to_string(),
        "1.2.840.10045.4.1" => "ECDSAwithSHA1".to_string(),
        "1.2.840.10045.4.3.1" => "ECDSAwithSHA224".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSAwithSHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSAwithSHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSAwithSHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType, SerialNumber,
        PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
    };
    use time::Duration;

    #[test]
    fn normalize_serial_hex_strips_leading_zero_padding_and_uppercases() {
        // 正数 MSB >= 0x80 の ASN.1 パディング 0x00 を除去
        assert_eq!(normalize_serial_hex(&[0x00, 0x9A, 0x2C, 0x01]), "9A2C01");
        // 先頭が複数 0x00 の場合
        assert_eq!(normalize_serial_hex(&[0x00, 0x00, 0x04, 0x0F]), "040F");
        // 1 バイトの小さい値も 2 桁ゼロ埋め
        assert_eq!(normalize_serial_hex(&[0x01]), "01");
        // ゼロや空は "00"
        assert_eq!(normalize_serial_hex(&[0x00]), "00");
        assert_eq!(normalize_serial_hex(&[0x00, 0x00]), "00");
        assert_eq!(normalize_serial_hex(&[]), "00");
    }

    #[test]
    fn calculate_days_remaining_uses_floor_division() {
        let base = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        // ちょうど 10 日後
        assert_eq!(calculate_days_remaining(base + Duration::days(10), base), 10);
        // 1 秒残り -> 0 日（期限内）
        assert_eq!(calculate_days_remaining(base + Duration::seconds(1), base), 0);
        // ちょうど期限時刻 -> 0 日
        assert_eq!(calculate_days_remaining(base, base), 0);
        // 1 秒超過 -> -1 日（期限切れ）
        assert_eq!(calculate_days_remaining(base - Duration::seconds(1), base), -1);
        // ちょうど 4 日超過 -> -4 日
        assert_eq!(calculate_days_remaining(base - Duration::days(4), base), -4);
        // 4 日と 1 秒超過 -> -5 日
        assert_eq!(
            calculate_days_remaining(base - Duration::days(4) - Duration::seconds(1), base),
            -5
        );
    }

    #[test]
    fn dns_name_matching_handles_exact_wildcard_and_rejects_multi_label() {
        assert!(dns_name_matches("example.com", "example.com"));
        assert!(dns_name_matches("EXAMPLE.COM", "example.com."));
        assert!(dns_name_matches("*.example.com", "api.example.com"));
        assert!(dns_name_matches("*.example.com", "API.Example.COM"));
        // ワイルドカードは apex や複数ラベルに一致しない
        assert!(!dns_name_matches("*.example.com", "example.com"));
        assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
        // TLD ワイルドカードは拒否
        assert!(!dns_name_matches("*.com", "example.com"));
    }

    #[test]
    fn parse_ecdsa_p256_cert_extracts_all_metadata() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let mut params = CertificateParams::new(vec![
            "portal.example.co.jp".to_string(),
            "*.portal.example.co.jp".to_string(),
        ])
        .unwrap();
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        params.distinguished_name.push(DnType::CommonName, "portal.example.co.jp");
        params.distinguished_name.push(DnType::OrganizationName, "CertKura Test Org");
        params.not_before = now - Duration::days(10);
        params.not_after = now + Duration::days(60);
        params.serial_number = Some(SerialNumber::from_slice(&[0x00, 0x9A, 0x2C, 0x71]));

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();

        let parsed = X509Parser::parse_der_at(cert.der().as_ref(), now).expect("parse cert");
        assert_eq!(parsed.subject_cn.as_deref(), Some("portal.example.co.jp"));
        assert_eq!(parsed.issuer_cn.as_deref(), Some("portal.example.co.jp"));
        assert_eq!(parsed.issuer_o.as_deref(), Some("CertKura Test Org"));
        assert_eq!(
            parsed.issuer_display(),
            "CN=portal.example.co.jp, O=CertKura Test Org"
        );
        assert_eq!(parsed.days_remaining, 60);
        assert!(!parsed.is_expired_at(now));
        assert!(!parsed.is_not_yet_valid_at(now));
        assert_eq!(parsed.serial_number, "9A2C71");
        assert_eq!(parsed.signature_algorithm, "ECDSAwithSHA256");
        assert_eq!(parsed.public_key.kind, PublicKeyKind::Ecdsa);
        assert_eq!(parsed.public_key.bits, Some(256));
        assert_eq!(parsed.public_key.curve.as_deref(), Some("P-256"));
        assert!(parsed.is_self_issued);
        assert!(parsed.is_self_signed);
        assert_eq!(
            parsed.san,
            vec![
                "portal.example.co.jp",
                "*.portal.example.co.jp",
                "127.0.0.1"
            ]
        );
        assert!(parsed.matches_san("portal.example.co.jp"));
        assert!(parsed.matches_san("www.portal.example.co.jp"));
        assert!(parsed.matches_san("127.0.0.1"));
        assert!(!parsed.matches_san("other.example.com"));
        // SHA-256 fingerprint は 32 バイト = 95 文字 (XX:XX:...)
        assert_eq!(parsed.fingerprint_sha256.len(), 95);
    }

    #[test]
    fn parse_ecdsa_p384_and_ed25519_key_info() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();

        let mut p384_params = CertificateParams::new(vec!["p384.example.com".to_string()]).unwrap();
        p384_params.not_before = now - Duration::days(1);
        p384_params.not_after = now + Duration::days(30);
        let p384_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let p384_cert = p384_params.self_signed(&p384_key).unwrap();
        let parsed_p384 = X509Parser::parse_der_at(p384_cert.der().as_ref(), now).unwrap();
        assert_eq!(parsed_p384.signature_algorithm, "ECDSAwithSHA384");
        assert_eq!(parsed_p384.public_key.kind, PublicKeyKind::Ecdsa);
        assert_eq!(parsed_p384.public_key.bits, Some(384));
        assert_eq!(parsed_p384.public_key.curve.as_deref(), Some("P-384"));

        let mut ed_params = CertificateParams::new(vec!["ed.example.com".to_string()]).unwrap();
        ed_params.not_before = now - Duration::days(1);
        ed_params.not_after = now + Duration::days(30);
        let ed_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let ed_cert = ed_params.self_signed(&ed_key).unwrap();
        let parsed_ed = X509Parser::parse_der_at(ed_cert.der().as_ref(), now).unwrap();
        assert_eq!(parsed_ed.signature_algorithm, "Ed25519");
        assert_eq!(parsed_ed.public_key.kind, PublicKeyKind::Ed25519);
        assert_eq!(parsed_ed.public_key.bits, Some(256));
    }

    #[test]
    fn cert_without_san_does_not_fallback_to_cn() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names.clear();
        params.distinguished_name.push(DnType::CommonName, "legacy.example.com");
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(90);

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let parsed = X509Parser::parse_der_at(cert.der().as_ref(), now).unwrap();

        assert!(!parsed.has_san());
        assert_eq!(parsed.subject_cn.as_deref(), Some("legacy.example.com"));
        // SAN なしでは CN フォールバックしない
        assert!(!parsed.matches_san("legacy.example.com"));
        // 診断用ヘルパーは「CN のみ一致」を検知できる
        assert!(parsed.matches_cn_only("legacy.example.com"));
    }

    #[test]
    fn verify_issued_by_distinguishes_valid_and_unrelated_issuer() {
        let now = OffsetDateTime::from_unix_timestamp(1_760_000_000).unwrap();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "Test Root CA");
        ca_params.distinguished_name.push(DnType::OrganizationName, "Test Org");
        ca_params.not_before = now - Duration::days(30);
        ca_params.not_after = now + Duration::days(365);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["app.example.com".to_string()]).unwrap();
        leaf_params.distinguished_name.push(DnType::CommonName, "app.example.com");
        leaf_params.not_before = now - Duration::days(1);
        leaf_params.not_after = now + Duration::days(90);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let mut other_ca_params = CertificateParams::default();
        other_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        other_ca_params.distinguished_name.push(DnType::CommonName, "Other CA");
        let other_ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other_ca_cert = other_ca_params.self_signed(&other_ca_key).unwrap();

        assert!(X509Parser::verify_issued_by(leaf_cert.der().as_ref(), ca_cert.der().as_ref()).unwrap());
        assert!(!X509Parser::verify_issued_by(leaf_cert.der().as_ref(), other_ca_cert.der().as_ref()).unwrap());

        let parsed_leaf = X509Parser::parse_der_at(leaf_cert.der().as_ref(), now).unwrap();
        assert!(!parsed_leaf.is_self_issued);
        assert!(!parsed_leaf.is_self_signed);
        assert_eq!(parsed_leaf.issuer_cn.as_deref(), Some("Test Root CA"));
        assert_eq!(parsed_leaf.issuer_o.as_deref(), Some("Test Org"));
    }

    #[test]
    fn rsa_modulus_bit_len_and_signature_algorithm_names() {
        // 2048-bit RSA modulus は最上位ビットが 1 のため ASN.1 正数パディング 0x00 を含む 257 バイトになる
        let mut rsa2048_modulus = vec![0x00u8; 257];
        rsa2048_modulus[1] = 0x80;
        assert_eq!(asn1_uint_bit_len(&rsa2048_modulus), 2048);

        let mut rsa4096_modulus = vec![0x00u8; 513];
        rsa4096_modulus[1] = 0xFF;
        assert_eq!(asn1_uint_bit_len(&rsa4096_modulus), 4096);

        assert_eq!(asn1_uint_bit_len(&[0x00, 0x00]), 0);
        assert_eq!(signature_algorithm_name("1.2.840.113549.1.1.11"), "SHA256withRSA");
        assert_eq!(signature_algorithm_name("1.2.840.113549.1.1.12"), "SHA384withRSA");
        assert_eq!(signature_algorithm_name("1.2.840.113549.1.1.10"), "RSASSA-PSS");
    }
}
