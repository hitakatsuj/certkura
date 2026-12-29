//! crt.sh JSON 応答のパースおよびシリアル・発行者 DN・SAN・日時の正規化モジュール。
//!
//! ## 発行者 DN（Issuer）の比較規則
//!
//! crt.sh の `issuer_name`（例: `C=US, O=Let's Encrypt, CN=R11` や
//! `C=US, O="Cloudflare, Inc.", CN=Cloudflare Inc ECC CA-3`）と、
//! TLS 側（`x509-parser` の `issuer_dn` や `CertSnapshot.issuer` の `CN=..., O=...`）の
//! 表記揺れを吸収するため、以下の規則で正規化キーを生成して比較する:
//!
//! 1. **RDN 分解**: カンマ区切り（RFC 2253 / OpenSSL 形式）、スラッシュ区切り
//!    （`/C=US/O=.../CN=...`）、およびマルチ値 RDN（`+`）を属性ペア `(key, value)` に分解する。
//!    引用符（`"..."`）内のカンマ、バックスラッシュエスケープ（`\,`）、および
//!    `O=Cloudflare, Inc.` のように直後が `<属性名>=` で始まらないリテラルカンマは値の一部として保持する。
//! 2. **属性名正規化**: 属性名を大文字の標準短縮名へ統一する
//!    （`commonName`/`2.5.4.3` → `CN`, `organizationName`/`2.5.4.10` → `O`,
//!    `organizationalUnitName`/`2.5.4.11` → `OU`, `countryName`/`2.5.4.6` → `C`,
//!    `stateOrProvinceName`/`S`/`2.5.4.8` → `ST`, `localityName`/`2.5.4.7` → `L`,
//!    `domainComponent`/`0.9.2342.19200300.100.1.25` → `DC`）。
//! 3. **値正規化**: 外側の引用符除去・バックスラッシュエスケープ解除・連続空白の単一スペース化・
//!    前後空白除去・小文字化を行う。
//! 4. **主要属性集合による比較キー生成**:
//!    - `CN` または `O` が 1 つ以上抽出できた場合は、主要属性 `{CN, O}` の重複除去・ソート済み集合
//!      として比較キーを構成する（RDN の出現順序や `C`/`OU`/`L`/`ST` の有無による差異を吸収する）。
//!    - `CN`・`O` がともに存在しない場合は、抽出できた全 RDN 属性の重複除去・ソート済み集合を使う。
//!    - RDN 形式として解釈できない文字列は、空白正規化・小文字化した文字列全体を比較キーとする。

use crate::ct::models::CtRawCandidate;
use crate::x509::{format_rfc3339_utc, normalize_serial_hex};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// crt.sh 応答ボディの最大許容サイズ（10 MiB）。
pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

/// crt.sh 応答パース・正規化エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtParseError {
    /// HTTP ステータスが 200 以外。
    HttpStatus(u16),
    /// 応答サイズが上限（10 MiB）を超過。
    ResponseTooLarge { limit: usize },
    /// 応答ボディが 0 バイトまたは空白のみ。
    EmptyBody,
    /// HTML ページ（障害画面・メンテナンス画面等）が返された。
    HtmlResponse(String),
    /// UTF-8 としてデコードできない。
    InvalidUtf8(String),
    /// JSON 構文不正またはトップレベルが配列でない。
    InvalidJson(String),
    /// レコード内の必須項目（シリアル・日時・発行者等）が不正。
    InvalidRecord(String),
}

impl fmt::Display for CtParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpStatus(code) => {
                write!(f, "crt.sh が HTTP {code} を返しました")
            }
            Self::ResponseTooLarge { limit } => {
                write!(
                    f,
                    "crt.sh の応答サイズが上限 ({limit} バイト) を超えたため中断しました"
                )
            }
            Self::EmptyBody => write!(f, "crt.sh の応答が空（0 バイト）でした"),
            Self::HtmlResponse(detail) => {
                write!(f, "crt.sh が JSON ではなく HTML 応答を返しました: {detail}")
            }
            Self::InvalidUtf8(msg) => {
                write!(f, "crt.sh の応答が不正な UTF-8 でした: {msg}")
            }
            Self::InvalidJson(msg) => {
                write!(f, "crt.sh の JSON 解析に失敗しました: {msg}")
            }
            Self::InvalidRecord(msg) => {
                write!(f, "crt.sh のレコード内容が不正です: {msg}")
            }
        }
    }
}

impl std::error::Error for CtParseError {}

/// crt.sh HTTP 応答のパース結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedCrtShResponse {
    /// HTTP 200 かつ空 JSON 配列 `[]`（記録なし）。
    NoRecords,
    /// HTTP 200 かつ 1 件以上のレコードを取得。
    Records(Vec<CtRawCandidate>),
}

/// crt.sh JSON 配列の 1 レコード。
#[derive(Debug, Deserialize)]
struct CrtShJsonRow {
    issuer_name: String,
    serial_number: String,
    #[serde(default)]
    name_value: Option<String>,
    not_before: String,
    not_after: String,
}

/// HTTP ステータス・Content-Type・生バイト列から crt.sh 応答を判定・パースする。
///
/// - HTTP 200 かつ `[]` → [`ParsedCrtShResponse::NoRecords`]
/// - HTTP 200 かつレコードあり → [`ParsedCrtShResponse::Records`]
/// - HTTP 非 200・HTML・0 バイト・10 MiB 超過・不正 JSON → `Err(CtParseError)`
pub fn parse_crt_sh_http_response(
    status_code: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<ParsedCrtShResponse, CtParseError> {
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(CtParseError::ResponseTooLarge {
            limit: MAX_RESPONSE_BYTES,
        });
    }

    if status_code != 200 {
        return Err(CtParseError::HttpStatus(status_code));
    }

    if body.is_empty() {
        return Err(CtParseError::EmptyBody);
    }

    let text = std::str::from_utf8(body).map_err(|_| {
        CtParseError::InvalidUtf8("応答の文字コードを UTF-8 として解釈できませんでした".to_string())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(CtParseError::EmptyBody);
    }

    if let Some(ct) = content_type
        && ct.to_ascii_lowercase().contains("text/html")
    {
        return Err(CtParseError::HtmlResponse(format!("Content-Type: {ct}")));
    }

    if looks_like_html(trimmed) {
        return Err(CtParseError::HtmlResponse(
            "ボディが HTML タグで始まっています".to_string(),
        ));
    }

    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|_| CtParseError::InvalidJson("応答データの JSON 形式が不正です".to_string()))?;

    let arr = value.as_array().ok_or_else(|| {
        CtParseError::InvalidJson("トップレベル JSON が配列ではありません".to_string())
    })?;

    if arr.is_empty() {
        return Ok(ParsedCrtShResponse::NoRecords);
    }

    let rows: Vec<CrtShJsonRow> = serde_json::from_value(value).map_err(|_| {
        CtParseError::InvalidJson("レコードに必要な項目が不足しているか形式が不正です".to_string())
    })?;

    let mut candidates = Vec::with_capacity(rows.len());
    for (idx, row) in rows.into_iter().enumerate() {
        let issuer_name = row.issuer_name.trim().to_string();
        if issuer_name.is_empty() {
            return Err(CtParseError::InvalidRecord(format!(
                "レコード #{idx} の発行者名が空です"
            )));
        }

        let serial_number = normalize_serial_str(&row.serial_number).map_err(|e| {
            CtParseError::InvalidRecord(format!("レコード #{idx} のシリアル番号が不正です: {e}"))
        })?;

        let not_before_dt = parse_crt_sh_timestamp(&row.not_before).map_err(|e| {
            CtParseError::InvalidRecord(format!("レコード #{idx} の有効開始日時が不正です: {e}"))
        })?;
        let not_after_dt = parse_crt_sh_timestamp(&row.not_after).map_err(|e| {
            CtParseError::InvalidRecord(format!("レコード #{idx} の有効期限日時が不正です: {e}"))
        })?;

        let not_before = format_rfc3339_utc(not_before_dt)
            .map_err(|e| CtParseError::InvalidRecord(e.to_string()))?;
        let not_after = format_rfc3339_utc(not_after_dt)
            .map_err(|e| CtParseError::InvalidRecord(e.to_string()))?;

        let san = normalize_san_value(row.name_value.as_deref().unwrap_or(""));

        candidates.push(CtRawCandidate {
            issuer_name,
            serial_number,
            san,
            not_before,
            not_after,
        });
    }

    Ok(ParsedCrtShResponse::Records(candidates))
}

/// HTTP 200 の JSON ボディのみを直接パースする便利関数。
pub fn parse_crt_sh_json(body: &[u8]) -> Result<ParsedCrtShResponse, CtParseError> {
    parse_crt_sh_http_response(200, Some("application/json"), body)
}

fn looks_like_html(trimmed: &str) -> bool {
    if !trimmed.starts_with('<') {
        return false;
    }
    let head: String = trimmed.chars().take(32).collect();
    let lower = head.to_ascii_lowercase();
    lower.starts_with("<!doctype")
        || lower.starts_with("<html")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || lower.starts_with("<!--")
        || lower.starts_with("<title")
        || lower.starts_with("<h1")
        || lower.starts_with("<p")
        || lower.starts_with("<div")
}

/// crt.sh の `name_value`（改行区切り SAN 一覧）を分割・trim・小文字化・重複除去する。
pub fn normalize_san_value(name_value: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for line in name_value.lines() {
        let normalized = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if !normalized.is_empty() {
            set.insert(normalized);
        }
    }
    set.into_iter().collect()
}

/// 対象 FQDN を正規化する（前後空白除去・末尾ドット除去・ASCII 小文字化）。
pub fn normalize_fqdn(fqdn: &str) -> String {
    fqdn.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// シリアル番号文字列を既存 `x509::normalize_serial_hex` と同一規則へ正規化する。
///
/// - 大文字・小文字の 16 進表記を受理
/// - 先頭 `0x` / `0X` プレフィックスおよび区切り文字（`:`, `-`, 空白）を除去
/// - 奇数桁の場合は先頭に `0` を補完してバイト列化
/// - [`normalize_serial_hex`] により先頭 `0x00` バイト除去・大文字 16 進・区切りなしへ変換
pub fn normalize_serial_str(raw: &str) -> Result<String, CtParseError> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    let mut hex_digits = String::with_capacity(without_prefix.len());
    for ch in without_prefix.chars() {
        if matches!(ch, ':' | '-' | ' ' | '\t') {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return Err(CtParseError::InvalidRecord(format!(
                "シリアル番号に 16 進以外の文字が含まれています: {raw}"
            )));
        }
        hex_digits.push(ch);
    }

    if hex_digits.is_empty() {
        return Err(CtParseError::InvalidRecord(
            "シリアル番号が空です".to_string(),
        ));
    }

    let padded = if hex_digits.len() % 2 == 1 {
        format!("0{hex_digits}")
    } else {
        hex_digits
    };

    let bytes: Vec<u8> = padded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let hi = hex_nibble(pair[0]).expect("validated hex digit");
            let lo = hex_nibble(pair[1]).expect("validated hex digit");
            (hi << 4) | lo
        })
        .collect();

    Ok(normalize_serial_hex(&bytes))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// crt.sh の日時文字列（タイムゾーンなし ISO 形式を含む）を UTC の [`OffsetDateTime`] として解釈する。
///
/// 対応形式:
/// - RFC 3339（例: `2026-01-15T12:34:56Z`, `2026-01-15T21:34:56+09:00`）
/// - タイムゾーンなし ISO 8601（例: `2026-01-15T12:34:56`, `2026-01-15T12:34:56.123456`, `2026-01-15 12:34:56`）
/// - コロンなしオフセット（例: `2026-01-15T12:34:56+0000`）
pub fn parse_crt_sh_timestamp(raw: &str) -> Result<OffsetDateTime, CtParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtParseError::InvalidRecord("日時が空です".to_string()));
    }

    // 1. そのまま RFC 3339 として解釈できる場合
    if let Ok(dt) = OffsetDateTime::parse(trimmed, &Rfc3339) {
        return Ok(dt.to_offset(UtcOffset::UTC));
    }

    // 2. 日付と時刻の区切りが空白の場合は 'T' へ正規化
    let normalized_sep = if trimmed.len() >= 19
        && trimmed.as_bytes().get(10) == Some(&b' ')
    {
        let mut s = trimmed.to_string();
        s.replace_range(10..11, "T");
        s
    } else {
        trimmed.to_string()
    };

    if let Ok(dt) = OffsetDateTime::parse(&normalized_sep, &Rfc3339) {
        return Ok(dt.to_offset(UtcOffset::UTC));
    }

    // 3. 末尾が `+HHMM` / `-HHMM` のようなコロンなしオフセットの場合は `+HH:MM` へ補完
    if let Some(with_colon) = normalize_compact_tz_offset(&normalized_sep)
        && let Ok(dt) = OffsetDateTime::parse(&with_colon, &Rfc3339)
    {
        return Ok(dt.to_offset(UtcOffset::UTC));
    }

    // 4. タイムゾーン指定がない ISO 形式は UTC (`Z`) として解釈
    if !has_timezone_suffix(&normalized_sep) {
        let with_z = format!("{normalized_sep}Z");
        if let Ok(dt) = OffsetDateTime::parse(&with_z, &Rfc3339) {
            return Ok(dt.to_offset(UtcOffset::UTC));
        }
    }

    Err(CtParseError::InvalidRecord(format!(
        "日時を UTC として解釈できません: {raw}"
    )))
}

fn has_timezone_suffix(iso: &str) -> bool {
    let Some((_, time_part)) = iso.split_once(['T', 't']) else {
        return false;
    };
    time_part.ends_with(['Z', 'z']) || time_part.contains(['+', '-'])
}

fn normalize_compact_tz_offset(iso: &str) -> Option<String> {
    let bytes = iso.as_bytes();
    if bytes.len() < 6 {
        return None;
    }
    let sign_pos = bytes.len() - 5;
    if matches!(bytes[sign_pos], b'+' | b'-')
        && bytes[sign_pos + 1..].iter().all(u8::is_ascii_digit)
    {
        let mut out = String::with_capacity(iso.len() + 1);
        out.push_str(&iso[..sign_pos + 3]);
        out.push(':');
        out.push_str(&iso[sign_pos + 3..]);
        return Some(out);
    }
    None
}

/// 正規化済みの発行者 DN 情報。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedIssuer {
    /// 比較・グルーピング用の正規化キー。
    pub canonical_key: String,
    /// 表示用に整形した発行者名（`CN=..., O=...` 等）。
    pub display_name: String,
    /// 抽出された CN（元の大小文字・空白整形済み）。
    pub cn: Option<String>,
    /// 抽出された O（元の大小文字・空白整形済み）。
    pub o: Option<String>,
}

/// 発行者 DN を RDN 単位に分解し、主要属性（`CN`・`O`）の集合として比較可能な正規化表現を生成する。
///
/// 規則の詳細はモジュール先頭のドキュメントコメントを参照。
pub fn normalize_issuer_dn(raw: &str) -> NormalizedIssuer {
    let trimmed = raw.trim();
    let pairs = parse_dn_attributes(trimmed);

    if pairs.is_empty() {
        let collapsed = collapse_whitespace(trimmed);
        return NormalizedIssuer {
            canonical_key: format!("RAW={}", collapsed.to_lowercase()),
            display_name: collapsed,
            cn: None,
            o: None,
        };
    }

    let mut first_cn: Option<String> = None;
    let mut first_o: Option<String> = None;
    let mut primary_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut all_set: BTreeSet<(String, String)> = BTreeSet::new();

    for (key, value) in &pairs {
        let norm_val = value.to_lowercase();
        if key == "CN" && first_cn.is_none() {
            first_cn = Some(value.clone());
        }
        if key == "O" && first_o.is_none() {
            first_o = Some(value.clone());
        }
        if matches!(key.as_str(), "CN" | "O") {
            primary_set.insert((key.clone(), norm_val.clone()));
        }
        all_set.insert((key.clone(), norm_val));
    }

    let key_source = if !primary_set.is_empty() {
        &primary_set
    } else {
        &all_set
    };

    let canonical_key = key_source
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\x1f");

    let display_name = match (&first_cn, &first_o) {
        (Some(cn), Some(o)) => format!("CN={cn}, O={o}"),
        (Some(cn), None) => format!("CN={cn}"),
        (None, Some(o)) => format!("O={o}"),
        (None, None) => collapse_whitespace(trimmed),
    };

    NormalizedIssuer {
        canonical_key,
        display_name,
        cn: first_cn,
        o: first_o,
    }
}

/// 2 つの発行者 DN 文字列が比較規則のもとで同一発行者とみなせるかを判定する。
pub fn issuers_match(a: &str, b: &str) -> bool {
    normalize_issuer_dn(a).canonical_key == normalize_issuer_dn(b).canonical_key
}

/// DN 文字列を `(正規化属性キー, 整形済み値)` のリストへ分解する。
fn parse_dn_attributes(input: &str) -> Vec<(String, String)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // OpenSSL オンラインスラッシュ表記（例: `/C=US/O=Let's Encrypt/CN=R11`）の判定
    let (body, slash_mode) = if let Some(rest) = trimmed.strip_prefix('/')
        && starts_with_rdn_key_eq(rest)
    {
        (rest, true)
    } else {
        (trimmed, false)
    };

    let segments = split_dn_segments(body, slash_mode);
    let mut pairs = Vec::new();
    for seg in segments {
        let Some((raw_key, raw_val)) = seg.split_once('=') else {
            continue;
        };
        let key_trimmed = raw_key.trim();
        if !is_valid_rdn_key(key_trimmed) {
            continue;
        }
        let norm_key = canonical_rdn_key(key_trimmed);
        let cleaned_val = clean_dn_value(raw_val);
        if !cleaned_val.is_empty() {
            pairs.push((norm_key, cleaned_val));
        }
    }
    pairs
}

/// 引用符・エスケープ・値内カンマ（`O=Cloudflare, Inc.`）を考慮して RDN セグメントに分割する。
fn split_dn_segments(input: &str, slash_mode: bool) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut i = 0;
    while i < chars.len() {
        let (byte_idx, ch) = chars[i];
        if escaped {
            current.push(ch);
            escaped = false;
            i += 1;
            continue;
        }
        if ch == '\\' {
            current.push(ch);
            escaped = true;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            i += 1;
            continue;
        }

        let is_sep = if slash_mode {
            ch == '/' || ch == '+'
        } else {
            ch == ',' || ch == ';' || ch == '+'
        };

        if !in_quotes && is_sep {
            let next_start = byte_idx + ch.len_utf8();
            let rest = &input[next_start..];
            if starts_with_rdn_key_eq(rest) {
                let seg = current.trim().to_string();
                if !seg.is_empty() {
                    segments.push(seg);
                }
                current.clear();
                i += 1;
                continue;
            }
        }

        current.push(ch);
        i += 1;
    }

    let tail = current.trim().to_string();
    if !tail.is_empty() {
        segments.push(tail);
    }
    segments
}

/// 文字列の先頭（空白除去後）が `<有効なRDN属性名>=` で始まっているかを判定する。
fn starts_with_rdn_key_eq(s: &str) -> bool {
    let trimmed = s.trim_start();
    let Some((candidate_key, _)) = trimmed.split_once('=') else {
        return false;
    };
    is_valid_rdn_key(candidate_key.trim_end())
}

fn is_valid_rdn_key(key: &str) -> bool {
    if key.is_empty() || key.len() > 48 {
        return false;
    }
    // 数値 OID（例: `2.5.4.3`）
    if key.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return key.contains('.')
            && !key.starts_with('.')
            && !key.ends_with('.')
            && !key.contains("..");
    }
    // 標準/拡張属性名（先頭英字、残りは英数字・ハイフン・アンダースコア）
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn canonical_rdn_key(key: &str) -> String {
    let upper = key.trim().to_ascii_uppercase();
    match upper.as_str() {
        "CN" | "COMMONNAME" | "2.5.4.3" => "CN".to_string(),
        "O" | "ORGANIZATIONNAME" | "2.5.4.10" => "O".to_string(),
        "OU" | "ORGANIZATIONALUNITNAME" | "2.5.4.11" => "OU".to_string(),
        "C" | "COUNTRYNAME" | "2.5.4.6" => "C".to_string(),
        "L" | "LOCALITYNAME" | "2.5.4.7" => "L".to_string(),
        "ST" | "S" | "STATEORPROVINCENAME" | "2.5.4.8" => "ST".to_string(),
        "DC" | "DOMAINCOMPONENT" | "0.9.2342.19200300.100.1.25" => "DC".to_string(),
        _ => upper,
    }
}

fn clean_dn_value(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    let mut unescaped = String::with_capacity(unquoted.len());
    let mut chars = unquoted.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                unescaped.push(next);
            }
        } else {
            unescaped.push(ch);
        }
    }

    collapse_whitespace(&unescaped)
}

fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}
