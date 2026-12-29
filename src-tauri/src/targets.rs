//! 監視対象 FQDN の正規化・入力検証・一括取り込みパーサーモジュール。
//!
//! - 既存の [`crate::tls_fetch::parse_host_port`] を再利用して `host[:port]` を分解する
//! - 末尾ドット除去・大文字小文字統一・IDN（Punycode）変換による正規化を提供する
//! - テキスト貼り付けおよびヘッダなし CSV（1 列目のみ使用、2 列目以降は無視）を同一経路で取り込む
//! - 空行・コメント行（`#` 始まり）の除去、入力内および既存登録済み対象との重複検出、
//!   URL 形式・パス付き等の不正入力の理由付き拒否、非 UTF-8 入力の全体エラー化を行う

use crate::store::models::DEFAULT_TLS_PORT;
use crate::store::{TargetEntry, TargetKind};
use crate::tls_fetch::parse_host_port;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static IMPORT_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// 正規化済みの接続対象（FQDN または IP + ポート番号）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedTarget {
    /// 正規化済み FQDN（小文字・末尾ドットなし・IDN は Punycode）または正規化済み IP 文字列表記。
    pub fqdn: String,
    /// 接続先ポート番号（省略時は 443）。
    pub port: u16,
}

impl NormalizedTarget {
    /// 重複判定用の正規化キー（`(fqdn, port)`）を返す。
    pub fn dedup_key(&self) -> (String, u16) {
        (self.fqdn.clone(), self.port)
    }
}

/// 対象入力の検証エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetValidationError {
    /// 入力が空。
    Empty,
    /// 空白や制御文字を含む。
    ControlOrWhitespace,
    /// URL 形式（`https://` 等のスキーム付き）。
    UrlSchemeNotAllowed,
    /// パス区切り（`/` や `\`）を含む。
    PathNotAllowed,
    /// クエリ文字列（`?`）やフラグメント（`#`）を含む。
    QueryOrFragmentNotAllowed,
    /// ユーザー情報（`@`）を含む。
    UserInfoNotAllowed,
    /// ワイルドカード（`*`）を含む。
    WildcardNotAllowed,
    /// `host[:port]` の構文やポート番号が不正。
    InvalidHostPort(String),
    /// IDN（国際化ドメイン名）の Punycode 変換に失敗。
    InvalidIdn(String),
    /// ホスト名（ラベル長・使用可能文字等）が不正。
    InvalidHostname(String),
}

impl fmt::Display for TargetValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "ホスト名が空です"),
            Self::ControlOrWhitespace => {
                write!(f, "ホスト名に空白や制御文字は含められません")
            }
            Self::UrlSchemeNotAllowed => {
                write!(f, "URL 形式（スキーム付き）は指定できません。ホスト名のみ入力してください")
            }
            Self::PathNotAllowed => {
                write!(f, "パス付き入力は指定できません。ホスト名のみ入力してください")
            }
            Self::QueryOrFragmentNotAllowed => {
                write!(f, "クエリ文字列やフラグメントは指定できません")
            }
            Self::UserInfoNotAllowed => {
                write!(f, "ユーザー情報（@）は指定できません")
            }
            Self::WildcardNotAllowed => {
                write!(f, "ワイルドカード（*）は接続対象として指定できません")
            }
            Self::InvalidHostPort(msg) => write!(f, "{msg}"),
            Self::InvalidIdn(msg) => {
                write!(f, "国際化ドメイン名（IDN）の変換に失敗しました: {msg}")
            }
            Self::InvalidHostname(msg) => write!(f, "ホスト名が不正です: {msg}"),
        }
    }
}

impl std::error::Error for TargetValidationError {}

/// 一括取り込みの入力全体エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkImportError {
    /// 入力バイト列が有効な UTF-8 ではない。
    InvalidUtf8(std::str::Utf8Error),
}

impl fmt::Display for BulkImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8(err) => {
                write!(
                    f,
                    "入力データが有効な UTF-8 ではありません（Shift_JIS 等で保存されている場合は UTF-8 形式で保存し直してください。位置 {} バイト付近）",
                    err.valid_up_to()
                )
            }
        }
    }
}

impl std::error::Error for BulkImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidUtf8(err) => Some(err),
        }
    }
}

/// 一括取り込みで不正と判定された行の情報。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkImportInvalidLine {
    /// 1 始まりの行番号。
    pub line_number: usize,
    /// 元の行文字列。
    pub raw: String,
    /// 不正と判定した理由。
    pub reason: String,
}

/// 重複の発生元種別。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BulkImportDuplicateKind {
    /// 同じ取り込み入力内の先行行と重複。
    InInput,
    /// 既存の登録済み対象と重複。
    Existing,
}

/// 一括取り込みで重複として除外された行の情報。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkImportDuplicateLine {
    /// 1 始まりの行番号。
    pub line_number: usize,
    /// 元の行文字列。
    pub raw: String,
    /// 正規化済み FQDN。
    pub fqdn: String,
    /// ポート番号。
    pub port: u16,
    /// 重複元種別（入力内 / 既存登録済み）。
    pub kind: BulkImportDuplicateKind,
}

/// テキスト／CSV 一括取り込みの結果。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkImportResult {
    /// 取り込み対象として確定したエントリ一覧（種別は「通常」、CT オプトインは必ず OFF）。
    pub imported: Vec<TargetEntry>,
    /// 除去した空行の件数。
    pub skipped_empty_lines: usize,
    /// 除去したコメント行（`#` 始まり）の件数。
    pub skipped_comment_lines: usize,
    /// 取り込み行同士の重複により除去した件数。
    pub duplicate_in_input_count: usize,
    /// 既存の登録済み対象との重複により除去した件数。
    pub duplicate_existing_count: usize,
    /// 重複により除去した行の詳細一覧。
    pub duplicates: Vec<BulkImportDuplicateLine>,
    /// 不正入力として弾いた行の一覧（行番号と理由）。
    pub invalid_lines: Vec<BulkImportInvalidLine>,
}

impl BulkImportResult {
    /// 重複（入力内＋既存登録済み）により除去した合計件数。
    pub fn total_duplicate_count(&self) -> usize {
        self.duplicate_in_input_count + self.duplicate_existing_count
    }

    /// 空行・コメント行として除去した合計件数。
    pub fn total_skipped_lines(&self) -> usize {
        self.skipped_empty_lines + self.skipped_comment_lines
    }

    /// 不正行の件数。
    pub fn invalid_count(&self) -> usize {
        self.invalid_lines.len()
    }
}

/// 単一の `host[:port]` 入力を検証・正規化する。
///
/// - URL スキーム（`https://` 等）・パス（`/`）・クエリ（`?`）・フラグメント（`#`）・
///   ユーザー情報（`@`）・ワイルドカード（`*`）・空白/制御文字を理由付きで拒否する
/// - [`parse_host_port`] を再利用してポート番号（既定 443）を分離・検証する
/// - ホスト名は末尾ドット除去・小文字統一・IDN の Punycode 変換を行う
pub fn normalize_target_input(raw: &str) -> Result<NormalizedTarget, TargetValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TargetValidationError::Empty);
    }

    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TargetValidationError::ControlOrWhitespace);
    }

    if trimmed.contains("://") {
        return Err(TargetValidationError::UrlSchemeNotAllowed);
    }

    if trimmed.contains('/') || trimmed.contains('\\') {
        return Err(TargetValidationError::PathNotAllowed);
    }

    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(TargetValidationError::QueryOrFragmentNotAllowed);
    }

    if trimmed.contains('@') {
        return Err(TargetValidationError::UserInfoNotAllowed);
    }

    if trimmed.contains('*') {
        return Err(TargetValidationError::WildcardNotAllowed);
    }

    let (raw_host, port) = parse_host_port(trimmed, DEFAULT_TLS_PORT)
        .map_err(|err| TargetValidationError::InvalidHostPort(err.to_string()))?;

    let fqdn = normalize_host(&raw_host)?;

    Ok(NormalizedTarget { fqdn, port })
}

/// ホスト名または IP アドレス文字列を正規化・検証する。
pub fn normalize_host(raw_host: &str) -> Result<String, TargetValidationError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(TargetValidationError::Empty);
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }

    if trimmed.starts_with(['.', '。', '．', '｡']) {
        return Err(TargetValidationError::InvalidHostname(
            "先頭にドットは指定できません".to_string(),
        ));
    }

    // 末尾ドットは FQDN 表記として 1 つだけ除去を許容する（連続ドットは不正）
    let without_trailing_dot = trimmed
        .strip_suffix('.')
        .or_else(|| trimmed.strip_suffix('。'))
        .or_else(|| trimmed.strip_suffix('．'))
        .or_else(|| trimmed.strip_suffix('｡'))
        .unwrap_or(trimmed);

    if without_trailing_dot.is_empty() {
        return Err(TargetValidationError::InvalidHostname(
            "ホスト名が空です".to_string(),
        ));
    }

    if without_trailing_dot.ends_with(['.', '。', '．', '｡']) {
        return Err(TargetValidationError::InvalidHostname(
            "末尾に連続したドットは指定できません".to_string(),
        ));
    }

    let ascii = idna::domain_to_ascii_strict(without_trailing_dot)
        .map_err(|_| {
            TargetValidationError::InvalidIdn(
                "ドメイン名の表記が不正です（使用できない文字が含まれています）".to_string(),
            )
        })?
        .to_ascii_lowercase();

    validate_ascii_hostname(&ascii)?;

    ServerName::try_from(ascii.as_str()).map_err(|_| {
        TargetValidationError::InvalidHostname(format!(
            "TLS SNI として使用できないホスト名です: {ascii}"
        ))
    })?;

    Ok(ascii)
}

/// 既存ターゲットとの重複判定用に `(正規化済み FQDN, ポート)` キーを生成する。
pub fn normalize_target_key(fqdn: &str, port: u16) -> (String, u16) {
    let normalized = normalize_host(fqdn).unwrap_or_else(|_| {
        fqdn.trim()
            .trim_end_matches('.')
            .to_ascii_lowercase()
    });
    (normalized, port)
}

/// UTF-8 バイト列からテキスト／CSV を一括取り込みする入口。
///
/// UTF-8 変換に失敗した場合は入力全体のエラー（[`BulkImportError::InvalidUtf8`]）を返す。
pub fn parse_bulk_targets_bytes(
    bytes: &[u8],
    existing: &[TargetEntry],
) -> Result<BulkImportResult, BulkImportError> {
    let text = std::str::from_utf8(bytes).map_err(BulkImportError::InvalidUtf8)?;
    Ok(parse_bulk_targets(text, existing))
}

/// テキスト貼り付け／ヘッダなし CSV 文字列から監視対象を一括取り込みする。
///
/// - 1 行 1 件。CSV の場合は 1 列目のみを読み取り、2 列目以降は無視する
/// - 空行と `#` 始まりのコメント行は除去し、それぞれの件数を記録する
/// - 正規化済み `(FQDN, ポート)` で入力内重複および既存登録済み対象との重複を検出する
/// - 取り込み対象は常に「種別 = 通常（[`TargetKind::Standard`]）」「CT オプトイン = OFF」で初期化する
pub fn parse_bulk_targets(input: &str, existing: &[TargetEntry]) -> BulkImportResult {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);

    let mut existing_keys: HashSet<(String, u16)> = HashSet::with_capacity(existing.len());
    let mut used_ids: HashSet<String> = HashSet::with_capacity(existing.len());
    for entry in existing {
        existing_keys.insert(normalize_target_key(&entry.fqdn, entry.port));
        used_ids.insert(entry.id.clone());
    }

    let mut seen_in_input: HashSet<(String, u16)> = HashSet::new();
    let mut result = BulkImportResult::default();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_number = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            result.skipped_empty_lines += 1;
            continue;
        }

        if trimmed.starts_with('#') {
            result.skipped_comment_lines += 1;
            continue;
        }

        let first_column = match extract_first_csv_column(trimmed) {
            Ok(col) => col,
            Err(reason) => {
                result.invalid_lines.push(BulkImportInvalidLine {
                    line_number,
                    raw: raw_line.to_string(),
                    reason,
                });
                continue;
            }
        };

        let normalized = match normalize_target_input(&first_column) {
            Ok(norm) => norm,
            Err(err) => {
                result.invalid_lines.push(BulkImportInvalidLine {
                    line_number,
                    raw: raw_line.to_string(),
                    reason: err.to_string(),
                });
                continue;
            }
        };

        let key = normalized.dedup_key();
        if existing_keys.contains(&key) {
            result.duplicate_existing_count += 1;
            result.duplicates.push(BulkImportDuplicateLine {
                line_number,
                raw: raw_line.to_string(),
                fqdn: normalized.fqdn,
                port: normalized.port,
                kind: BulkImportDuplicateKind::Existing,
            });
            continue;
        }

        if !seen_in_input.insert(key) {
            result.duplicate_in_input_count += 1;
            result.duplicates.push(BulkImportDuplicateLine {
                line_number,
                raw: raw_line.to_string(),
                fqdn: normalized.fqdn,
                port: normalized.port,
                kind: BulkImportDuplicateKind::InInput,
            });
            continue;
        }

        let id = next_unique_target_id(&mut used_ids);
        let mut entry = TargetEntry::new(id, normalized.fqdn);
        entry.port = normalized.port;
        entry.kind = TargetKind::Standard;
        entry.ct_opt_in = false;
        result.imported.push(entry);
    }

    result
}

/// CSV 行（または単一テキスト行）から 1 列目だけを取り出す。2 列目以降は無視する。
fn extract_first_csv_column(trimmed_line: &str) -> Result<String, String> {
    if let Some(rest) = trimmed_line.strip_prefix('"') {
        let mut field = String::new();
        let mut chars = rest.chars().peekable();
        let mut closed = false;

        while let Some(ch) = chars.next() {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    closed = true;
                    break;
                }
            } else {
                field.push(ch);
            }
        }

        if !closed {
            return Err("CSV の 1 列目の引用符（\"）が閉じられていません".to_string());
        }

        // 閉じ引用符の後ろは末尾またはカンマ区切り（空白許容）のみ許可
        while let Some(&next) = chars.peek() {
            if next == ' ' || next == '\t' {
                chars.next();
            } else if next == ',' {
                break;
            } else {
                return Err("CSV の 1 列目の引用符の後に不正な文字があります".to_string());
            }
        }

        return Ok(field);
    }

    let first = trimmed_line
        .split(',')
        .next()
        .unwrap_or(trimmed_line)
        .trim();
    Ok(first.to_string())
}

fn validate_ascii_hostname(ascii: &str) -> Result<(), TargetValidationError> {
    if ascii.is_empty() {
        return Err(TargetValidationError::InvalidHostname(
            "ホスト名が空です".to_string(),
        ));
    }
    if ascii.len() > 253 {
        return Err(TargetValidationError::InvalidHostname(
            "ホスト名が 253 文字を超えています".to_string(),
        ));
    }
    if ascii.starts_with('.') || ascii.ends_with('.') {
        return Err(TargetValidationError::InvalidHostname(
            "先頭または末尾のドットが不正です".to_string(),
        ));
    }

    let labels: Vec<&str> = ascii.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err(TargetValidationError::InvalidHostname(
                "空のラベル（連続ドット）は指定できません".to_string(),
            ));
        }
        if label.len() > 63 {
            return Err(TargetValidationError::InvalidHostname(format!(
                "ラベル長が 63 文字を超えています: {label}"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TargetValidationError::InvalidHostname(format!(
                "ラベルの先頭・末尾にハイフンは指定できません: {label}"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(TargetValidationError::InvalidHostname(format!(
                "ホスト名に使用できない文字が含まれています: {label}"
            )));
        }
    }

    // 末尾ラベルがすべて数字の場合は不正な IPv4（例: 999.999.999.999）や数値 TLD として拒否
    if let Some(last) = labels.last()
        && last.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(TargetValidationError::InvalidHostname(format!(
            "不正な IP アドレスまたは数値のみの TLD です: {ascii}"
        )));
    }

    Ok(())
}

fn next_unique_target_id(used_ids: &mut HashSet<String>) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    loop {
        let seq = IMPORT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("target-{millis}-{seq}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_target_input_handles_case_trailing_dot_port_idn_and_ip() {
        let a = normalize_target_input("  Example.COM.  ").unwrap();
        assert_eq!(a.fqdn, "example.com");
        assert_eq!(a.port, 443);

        let b = normalize_target_input("API.Example.Com.:8443").unwrap();
        assert_eq!(b.fqdn, "api.example.com");
        assert_eq!(b.port, 8443);

        // IDN -> Punycode 変換（末尾ドット・ポート付き含む）
        let idn = normalize_target_input("日本語.jp.:9443").unwrap();
        assert_eq!(idn.fqdn, "xn--wgv71a119e.jp");
        assert_eq!(idn.port, 9443);

        let idn_latin = normalize_target_input("CAFÉ.example.com").unwrap();
        assert_eq!(idn_latin.fqdn, "xn--caf-dma.example.com");
        assert_eq!(idn_latin.port, 443);

        // IPv4 / IPv6 リテラル
        let ipv4 = normalize_target_input("192.168.10.1:8443").unwrap();
        assert_eq!(ipv4.fqdn, "192.168.10.1");
        assert_eq!(ipv4.port, 8443);

        let ipv6 = normalize_target_input("[2001:0DB8::1]:8443").unwrap();
        assert_eq!(ipv6.fqdn, "2001:db8::1");
        assert_eq!(ipv6.port, 8443);
    }

    #[test]
    fn normalize_target_input_rejects_urls_paths_wildcards_and_malformed_hosts() {
        assert!(matches!(
            normalize_target_input("https://example.com"),
            Err(TargetValidationError::UrlSchemeNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("http://example.com:8443/path"),
            Err(TargetValidationError::UrlSchemeNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("example.com/login"),
            Err(TargetValidationError::PathNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("example.com:443/api"),
            Err(TargetValidationError::PathNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("example.com?foo=bar"),
            Err(TargetValidationError::QueryOrFragmentNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("example.com#section"),
            Err(TargetValidationError::QueryOrFragmentNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("user@example.com"),
            Err(TargetValidationError::UserInfoNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("*.example.com"),
            Err(TargetValidationError::WildcardNotAllowed)
        ));
        assert!(matches!(
            normalize_target_input("example.com extra"),
            Err(TargetValidationError::ControlOrWhitespace)
        ));
        assert!(matches!(
            normalize_target_input("example.com:0"),
            Err(TargetValidationError::InvalidHostPort(_))
        ));
        assert!(matches!(
            normalize_target_input("example.com:70000"),
            Err(TargetValidationError::InvalidHostPort(_))
        ));
        assert!(matches!(
            normalize_target_input("example.com:abc"),
            Err(TargetValidationError::InvalidHostPort(_))
        ));
        assert!(normalize_target_input(".example.com").is_err());
        assert!(normalize_target_input("example.com..").is_err());
        assert!(normalize_target_input("a..b.example.com").is_err());
        assert!(normalize_target_input("-bad.example.com").is_err());
        assert!(normalize_target_input("bad-.example.com").is_err());
        assert!(normalize_target_input("999.999.999.999").is_err());
    }

    #[test]
    fn bulk_import_imports_only_valid_rows_and_sets_standard_kind_and_ct_off() {
        let input = "\
# コメント行
api.example.com
APP.EXAMPLE.COM.:8443,メモ列は無視,さらに3列目も無視
\"日本語.jp\",引用符付きCSVの1列目だけ採用
";

        let res = parse_bulk_targets(input, &[]);
        assert_eq!(res.skipped_empty_lines, 0);
        assert_eq!(res.skipped_comment_lines, 1);
        assert_eq!(res.invalid_count(), 0);
        assert_eq!(res.total_duplicate_count(), 0);
        assert_eq!(res.imported.len(), 3);

        assert_eq!(res.imported[0].fqdn, "api.example.com");
        assert_eq!(res.imported[0].port, 443);
        assert_eq!(res.imported[1].fqdn, "app.example.com");
        assert_eq!(res.imported[1].port, 8443);
        assert_eq!(res.imported[2].fqdn, "xn--wgv71a119e.jp");
        assert_eq!(res.imported[2].port, 443);

        // 初期値: 種別=通常、CT オプトイン=OFF、メモ空
        for entry in &res.imported {
            assert_eq!(entry.kind, TargetKind::Standard);
            assert!(!entry.ct_opt_in);
            assert!(entry.memo.is_empty());
            assert!(!entry.id.is_empty());
        }
    }

    #[test]
    fn bulk_import_counts_empty_comments_duplicates_and_invalid_reasons() {
        let mut existing_a = TargetEntry::new("existing-1", "Existing.Example.COM.");
        existing_a.port = 443;
        existing_a.kind = TargetKind::Cloudflare;
        existing_a.ct_opt_in = true;

        let mut existing_idn = TargetEntry::new("existing-2", "日本語.jp");
        existing_idn.port = 443;

        let input = "\u{FEFF}\
# ヘッダコメント

   
existing.example.com
existing.example.com:8443
xn--wgv71a119e.jp,既存IDNと重複
new.example.com
NEW.EXAMPLE.COM.,入力内重複（末尾ドット・大文字違い）
new.example.com:443,入力内重複（明示443）
https://bad-scheme.example.com
bad-path.example.com/admin
*.wildcard.example.com
# 末尾コメント
\"unclosed.example.com,foo
,空の1列目
";

        let res = parse_bulk_targets(input, &[existing_a, existing_idn]);

        // 正常取り込みは existing.example.com:8443（ポート違い）と new.example.com:443 の 2 件のみ
        assert_eq!(res.imported.len(), 2);
        assert_eq!(res.imported[0].fqdn, "existing.example.com");
        assert_eq!(res.imported[0].port, 8443);
        assert_eq!(res.imported[0].kind, TargetKind::Standard);
        assert!(!res.imported[0].ct_opt_in);
        assert_eq!(res.imported[1].fqdn, "new.example.com");
        assert_eq!(res.imported[1].port, 443);

        // 空行: 2 行（2, 3 行目）、コメント行: 2 行（1, 13 行目）
        assert_eq!(res.skipped_empty_lines, 2);
        assert_eq!(res.skipped_comment_lines, 2);
        assert_eq!(res.total_skipped_lines(), 4);

        // 重複: 既存 2 件（4, 6 行目）+ 入力内 2 件（8, 9 行目）
        assert_eq!(res.duplicate_existing_count, 2);
        assert_eq!(res.duplicate_in_input_count, 2);
        assert_eq!(res.total_duplicate_count(), 4);
        assert_eq!(res.duplicates[0].line_number, 4);
        assert_eq!(res.duplicates[0].kind, BulkImportDuplicateKind::Existing);
        assert_eq!(res.duplicates[1].line_number, 6);
        assert_eq!(res.duplicates[1].kind, BulkImportDuplicateKind::Existing);
        assert_eq!(res.duplicates[2].line_number, 8);
        assert_eq!(res.duplicates[2].kind, BulkImportDuplicateKind::InInput);
        assert_eq!(res.duplicates[3].line_number, 9);
        assert_eq!(res.duplicates[3].kind, BulkImportDuplicateKind::InInput);

        // 不正行: 5 件（10, 11, 12, 14, 15 行目）それぞれ行番号と理由あり
        assert_eq!(res.invalid_lines.len(), 5);
        assert_eq!(res.invalid_lines[0].line_number, 10);
        assert!(res.invalid_lines[0].reason.contains("URL 形式"));
        assert_eq!(res.invalid_lines[1].line_number, 11);
        assert!(res.invalid_lines[1].reason.contains("パス"));
        assert_eq!(res.invalid_lines[2].line_number, 12);
        assert!(res.invalid_lines[2].reason.contains("ワイルドカード"));
        assert_eq!(res.invalid_lines[3].line_number, 14);
        assert!(res.invalid_lines[3].reason.contains("引用符"));
        assert_eq!(res.invalid_lines[4].line_number, 15);
        assert!(res.invalid_lines[4].reason.contains("空"));
    }

    #[test]
    fn bulk_import_bytes_rejects_non_utf8_input_as_overall_error() {
        let invalid_utf8: &[u8] = &[0x80, 0xFF, 0xFE, b'\n'];
        let err = parse_bulk_targets_bytes(invalid_utf8, &[]).unwrap_err();
        assert!(matches!(err, BulkImportError::InvalidUtf8(_)));
        assert!(err.to_string().contains("UTF-8"));

        // 有効な UTF-8 バイト列（CRLF 混在）は正常に取り込める
        let valid_bytes = b"alpha.example.com\r\nbeta.example.com:8443,note\r\n";
        let ok = parse_bulk_targets_bytes(valid_bytes, &[]).expect("valid utf8");
        assert_eq!(ok.imported.len(), 2);
        assert_eq!(ok.imported[0].fqdn, "alpha.example.com");
        assert_eq!(ok.imported[1].fqdn, "beta.example.com");
        assert_eq!(ok.imported[1].port, 8443);
    }
}
