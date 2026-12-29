//! チェック結果の CSV エクスポートモジュール。
//!
//! - BOM 付き UTF-8 で出力し、Excel での文字化けを防止する
//! - 改行・引用符・カンマのエスケープは `csv` クレート（RFC 4180 準拠）に委譲する
//! - 数式インジェクション対策（先頭が `=` `+` `-` `@` またはタブ・CR の場合に `'` を前置）は
//!   テキスト列のみに適用し、数値列（ポート・残り日数）は対象外とする
//! - 欠損値（未チェック等で値がない項目）は空欄とする

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

/// UTF-8 BOM バイト列（`EF BB BF`）。
pub const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// CSV の列見出し（固定順 11 列）。
pub const CSV_HEADERS: [&str; 11] = [
    "FQDN",
    "ポート",
    "種別",
    "状態",
    "残り日数",
    "有効期限",
    "発行者",
    "値の出所",
    "CT状態",
    "メモ",
    "最終チェック日時",
];

/// 一覧表示値の出所（CT の発行記録ベースの値を実証明書と取り違えないための区分）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CsvValueSource {
    /// TLS 直接接続で取得した実証明書。
    Direct,
    /// CT（crt.sh）の発行記録から算出した代表値。
    CtRepresentative,
    /// 証明書情報なし（未確認・取得失敗・CT 記録なし等）。
    None,
}

impl CsvValueSource {
    /// CSV の「値の出所」列に出力する日本語ラベルを返す。
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "直接取得",
            Self::CtRepresentative => "CT代表値",
            Self::None => "なし",
        }
    }
}

/// CSV 出力の 1 行分の入力モデル（フロントエンドの解決済み表示値 `listDisplay` から構築）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CsvExportRow {
    /// 対象 FQDN（または IP）。
    pub fqdn: String,
    /// 接続先ポート番号（数値列・無害化対象外）。
    pub port: u16,
    /// 対象種別の表示名（通常 / Cloudflare配下 / 内部）。
    pub kind: String,
    /// 一覧の主表示状態ラベル。
    pub status: String,
    /// 残り日数（数値列・無害化対象外。欠損時は空欄）。
    #[serde(default)]
    pub days_remaining: Option<i64>,
    /// 有効期限（欠損時は空欄）。
    #[serde(default)]
    pub not_after: Option<String>,
    /// 発行者（欠損時は空欄）。
    #[serde(default)]
    pub issuer: Option<String>,
    /// 表示値の出所（直接取得 / CT代表値 / なし）。
    pub value_source: CsvValueSource,
    /// CT 照合状態の表示文言（対象外・欠損時は空欄）。
    #[serde(default)]
    pub ct_status: Option<String>,
    /// メモ（空文字時は空欄）。
    #[serde(default)]
    pub memo: String,
    /// 最終チェック日時（未チェック時は空欄）。
    #[serde(default)]
    pub checked_at: Option<String>,
}

/// CSV 生成・保存エラー。
#[derive(Debug)]
pub enum CsvExportError {
    /// CSV データ組み立て時のエラー。
    Build(String),
    /// ファイル書き込み時の I/O エラー。
    Io {
        path: PathBuf,
        kind: io::ErrorKind,
        detail: String,
    },
}

impl fmt::Display for CsvExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(_) => write!(f, "CSV データの生成に失敗しました。"),
            Self::Io { kind, .. } => match kind {
                io::ErrorKind::PermissionDenied => write!(
                    f,
                    "CSV ファイルへの書き込み権限がありません。ファイルが Excel 等の別アプリで開かれていないか、保存先フォルダの権限を確認してください。"
                ),
                io::ErrorKind::NotFound => write!(
                    f,
                    "CSV ファイルの保存先フォルダが見つかりませんでした。保存先を確認してください。"
                ),
                io::ErrorKind::ReadOnlyFilesystem => write!(
                    f,
                    "保存先が読み取り専用のため CSV ファイルを書き込めませんでした。"
                ),
                _ => write!(
                    f,
                    "CSV ファイルの保存に失敗しました。保存先フォルダの状態や空き容量を確認してください。"
                ),
            },
        }
    }
}

impl std::error::Error for CsvExportError {}

/// テキスト列セルに対して数式インジェクション対策を適用する。
///
/// 先頭文字が `=` `+` `-` `@`、またはタブ（`\t`）・CR（`\r`）の場合に先頭へ `'` を前置する。
/// 数値列（ポート・残り日数）には呼び出さないこと。
pub fn sanitize_csv_text_cell(value: &str) -> Cow<'_, str> {
    match value.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => {
            let mut sanitized = String::with_capacity(value.len() + 1);
            sanitized.push('\'');
            sanitized.push_str(value);
            Cow::Owned(sanitized)
        }
        _ => Cow::Borrowed(value),
    }
}

/// 日付から既定の CSV ファイル名（`certkura-YYYYMMDD.csv`）を生成する。
pub fn default_export_filename(date: OffsetDateTime) -> String {
    let utc = date.to_offset(time::UtcOffset::UTC);
    format!(
        "certkura-{:04}{:02}{:02}.csv",
        utc.year(),
        u8::from(utc.month()),
        utc.day()
    )
}

/// フロントエンド等から受け取った既定ファイル名候補を検証し、安全な単一ファイル名へ正規化する。
///
/// パス区切り文字や制御文字が含まれる場合は安全側の既定名（`certkura-YYYYMMDD.csv`）へフォールバックする。
pub fn sanitize_export_filename(candidate: Option<&str>, fallback_now: OffsetDateTime) -> String {
    let Some(raw) = candidate else {
        return default_export_filename(fallback_now);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return default_export_filename(fallback_now);
    }

    if trimmed.to_ascii_lowercase().ends_with(".csv") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.csv")
    }
}

/// 行一覧から BOM 付き UTF-8 の CSV バイト列を生成する純関数。
pub fn generate_csv_bytes(rows: &[CsvExportRow]) -> Result<Vec<u8>, CsvExportError> {
    let mut buffer = Vec::with_capacity(UTF8_BOM.len() + 256 + rows.len() * 128);
    buffer.extend_from_slice(UTF8_BOM);

    let mut writer = csv::WriterBuilder::new().from_writer(buffer);
    writer
        .write_record(CSV_HEADERS)
        .map_err(|e| CsvExportError::Build(e.to_string()))?;

    for row in rows {
        let port_str = row.port.to_string();
        let days_str = row
            .days_remaining
            .map(|days| days.to_string())
            .unwrap_or_default();
        let not_after = row
            .not_after
            .as_deref()
            .map(sanitize_csv_text_cell)
            .unwrap_or(Cow::Borrowed(""));
        let issuer = row
            .issuer
            .as_deref()
            .map(sanitize_csv_text_cell)
            .unwrap_or(Cow::Borrowed(""));
        let ct_status = row
            .ct_status
            .as_deref()
            .map(sanitize_csv_text_cell)
            .unwrap_or(Cow::Borrowed(""));
        let checked_at = row
            .checked_at
            .as_deref()
            .map(sanitize_csv_text_cell)
            .unwrap_or(Cow::Borrowed(""));

        let fqdn = sanitize_csv_text_cell(&row.fqdn);
        let kind = sanitize_csv_text_cell(&row.kind);
        let status = sanitize_csv_text_cell(&row.status);
        let value_source = row.value_source.label();
        let memo = sanitize_csv_text_cell(&row.memo);

        writer
            .write_record([
                fqdn.as_ref(),
                port_str.as_str(),
                kind.as_ref(),
                status.as_ref(),
                days_str.as_str(),
                not_after.as_ref(),
                issuer.as_ref(),
                value_source,
                ct_status.as_ref(),
                memo.as_ref(),
                checked_at.as_ref(),
            ])
            .map_err(|e| CsvExportError::Build(e.to_string()))?;
    }

    writer
        .flush()
        .map_err(|e| CsvExportError::Build(e.to_string()))?;

    writer
        .into_inner()
        .map_err(|e| CsvExportError::Build(e.to_string()))
}

/// CSV バイト列を生成して指定パスへ書き出す（戻り値は書き出したデータ行数）。
pub fn write_csv_to_path(path: &Path, rows: &[CsvExportRow]) -> Result<usize, CsvExportError> {
    let bytes = generate_csv_bytes(rows)?;
    let mut file = File::create(path).map_err(|err| CsvExportError::Io {
        path: path.to_path_buf(),
        kind: err.kind(),
        detail: err.to_string(),
    })?;
    file.write_all(&bytes).map_err(|err| CsvExportError::Io {
        path: path.to_path_buf(),
        kind: err.kind(),
        detail: err.to_string(),
    })?;
    file.sync_all().map_err(|err| CsvExportError::Io {
        path: path.to_path_buf(),
        kind: err.kind(),
        detail: err.to_string(),
    })?;
    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

    fn parse_generated_csv(bytes: &[u8]) -> (Vec<String>, Vec<Vec<String>>) {
        assert!(
            bytes.starts_with(UTF8_BOM),
            "generated CSV must start with UTF-8 BOM"
        );
        let body = &bytes[UTF8_BOM.len()..];
        let mut reader = csv::ReaderBuilder::new()
            .has_headers(true)
            .from_reader(body);
        let headers = reader
            .headers()
            .expect("read csv headers")
            .iter()
            .map(ToOwned::to_owned)
            .collect();
        let records = reader
            .records()
            .map(|r| {
                r.expect("read csv record")
                    .iter()
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .collect();
        (headers, records)
    }

    #[test]
    fn bom_and_headers_match_specification_even_with_zero_rows() {
        let bytes = generate_csv_bytes(&[]).expect("generate empty csv");
        assert_eq!(&bytes[..3], UTF8_BOM);

        let (headers, records) = parse_generated_csv(&bytes);
        assert_eq!(
            headers,
            CSV_HEADERS.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()
        );
        assert!(records.is_empty());
    }

    #[test]
    fn formula_injection_sanitization_handles_all_trigger_boundaries_and_skips_numeric_columns() {
        // 6 種のトリガー文字（= + - @ \t \r）は先頭に ' を前置する
        assert_eq!(sanitize_csv_text_cell("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(sanitize_csv_text_cell("+1+2"), "'+1+2");
        assert_eq!(sanitize_csv_text_cell("-5"), "'-5");
        assert_eq!(sanitize_csv_text_cell("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(sanitize_csv_text_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_text_cell("\r=1+1"), "'\r=1+1");

        // 非トリガー境界（空文字・先頭以外・単一引用符・先頭スペース・LF）は変換しない
        assert_eq!(sanitize_csv_text_cell(""), "");
        assert_eq!(sanitize_csv_text_cell("normal=text"), "normal=text");
        assert_eq!(sanitize_csv_text_cell("a-b+c@d"), "a-b+c@d");
        assert_eq!(sanitize_csv_text_cell("'=already"), "'=already");
        assert_eq!(sanitize_csv_text_cell(" =leading-space"), " =leading-space");
        assert_eq!(sanitize_csv_text_cell("\n=leading-lf"), "\n=leading-lf");

        // 数値列（残り日数の負数 -14・ポート 443）は無害化されず、テキスト列（メモの -14 や =CMD...）のみ無害化される
        let row = CsvExportRow {
            fqdn: "expired.example.com".to_string(),
            port: 443,
            kind: "通常".to_string(),
            status: "期限切れ".to_string(),
            days_remaining: Some(-14),
            not_after: Some("2026-12-15".to_string()),
            issuer: Some("=FakeCA".to_string()),
            value_source: CsvValueSource::Direct,
            ct_status: Some("@ct-status".to_string()),
            memo: "=HYPERLINK(\"http://example.invalid\")".to_string(),
            checked_at: Some("2026-12-29 10:00:00".to_string()),
        };

        let bytes = generate_csv_bytes(&[row]).expect("generate csv");
        let (_, records) = parse_generated_csv(&bytes);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0][1], "443");
        assert_eq!(records[0][4], "-14"); // 負の残り日数に ' が付かないこと
        assert_eq!(records[0][6], "'=FakeCA");
        assert_eq!(records[0][8], "'@ct-status");
        assert_eq!(records[0][9], "'=HYPERLINK(\"http://example.invalid\")");
    }

    #[test]
    fn csv_escaping_preserves_commas_quotes_and_newlines_via_csv_crate() {
        let row = CsvExportRow {
            fqdn: "cdn.example.com".to_string(),
            port: 8443,
            kind: "Cloudflare配下".to_string(),
            status: "正常".to_string(),
            days_remaining: Some(60),
            not_after: Some("2027-02-27".to_string()),
            issuer: Some("CN=Cloudflare Inc ECC CA-3, O=\"Cloudflare, Inc.\"".to_string()),
            value_source: CsvValueSource::Direct,
            ct_status: Some("CT照合済".to_string()),
            memo: "1行目, \"引用\"\n2行目\r\n3行目".to_string(),
            checked_at: Some("2026-12-29 12:34:56".to_string()),
        };

        let bytes = generate_csv_bytes(&[row]).expect("generate escaped csv");
        let (_, records) = parse_generated_csv(&bytes);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0][6],
            "CN=Cloudflare Inc ECC CA-3, O=\"Cloudflare, Inc.\""
        );
        assert_eq!(records[0][9], "1行目, \"引用\"\n2行目\r\n3行目");
    }

    #[test]
    fn missing_values_render_as_empty_cells() {
        let unchecked = CsvExportRow {
            fqdn: "unchecked.example.com".to_string(),
            port: 443,
            kind: "通常".to_string(),
            status: "未確認".to_string(),
            days_remaining: None,
            not_after: None,
            issuer: None,
            value_source: CsvValueSource::None,
            ct_status: None,
            memo: String::new(),
            checked_at: None,
        };

        let bytes = generate_csv_bytes(&[unchecked]).expect("generate missing csv");
        let (_, records) = parse_generated_csv(&bytes);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0],
            vec![
                "unchecked.example.com",
                "443",
                "通常",
                "未確認",
                "",
                "",
                "",
                "なし",
                "",
                "",
                "",
            ]
        );
    }

    #[test]
    fn value_source_distinguishes_direct_ct_representative_and_none_in_order() {
        let rows = vec![
            CsvExportRow {
                fqdn: "direct.example.com".to_string(),
                port: 443,
                kind: "通常".to_string(),
                status: "正常".to_string(),
                days_remaining: Some(50),
                not_after: Some("2027-02-17".to_string()),
                issuer: Some("CN=R11, O=Let's Encrypt".to_string()),
                value_source: CsvValueSource::Direct,
                ct_status: None,
                memo: "直接".to_string(),
                checked_at: Some("2026-12-29 09:00:00".to_string()),
            },
            CsvExportRow {
                fqdn: "internal.corp.local".to_string(),
                port: 443,
                kind: "内部".to_string(),
                status: "警告（CT）".to_string(),
                days_remaining: Some(15),
                not_after: Some("2027-01-13".to_string()),
                issuer: Some("CN=E5, O=Let's Encrypt".to_string()),
                value_source: CsvValueSource::CtRepresentative,
                ct_status: Some("CT照合済（12月29日キャッシュ）".to_string()),
                memo: "CT代表".to_string(),
                checked_at: Some("2026-12-29 09:00:05".to_string()),
            },
            CsvExportRow {
                fqdn: "unreachable.corp.local".to_string(),
                port: 443,
                kind: "内部".to_string(),
                status: "有効な発行記録なし（不明）".to_string(),
                days_remaining: None,
                not_after: None,
                issuer: None,
                value_source: CsvValueSource::None,
                ct_status: Some("有効な発行記録なし（不明）".to_string()),
                memo: String::new(),
                checked_at: Some("2026-12-29 09:00:10".to_string()),
            },
        ];

        let bytes = generate_csv_bytes(&rows).expect("generate rows");
        let (_, records) = parse_generated_csv(&bytes);
        assert_eq!(records.len(), 3);
        assert_eq!(records[0][0], "direct.example.com");
        assert_eq!(records[0][7], "直接取得");
        assert_eq!(records[1][0], "internal.corp.local");
        assert_eq!(records[1][7], "CT代表値");
        assert_eq!(records[2][0], "unreachable.corp.local");
        assert_eq!(records[2][7], "なし");
    }

    #[test]
    fn default_and_sanitized_export_filename_prevent_path_traversal() {
        let dt = OffsetDateTime::from_unix_timestamp(1_798_502_400).unwrap(); // 2026-12-29T00:00:00Z
        assert_eq!(default_export_filename(dt), "certkura-20261229.csv");
        assert_eq!(
            sanitize_export_filename(None, dt),
            "certkura-20261229.csv"
        );
        assert_eq!(
            sanitize_export_filename(Some("certkura-20261230.csv"), dt),
            "certkura-20261230.csv"
        );
        assert_eq!(
            sanitize_export_filename(Some("certkura-20261230"), dt),
            "certkura-20261230.csv"
        );
        assert_eq!(
            sanitize_export_filename(Some("../evil.csv"), dt),
            "certkura-20261229.csv"
        );
        assert_eq!(
            sanitize_export_filename(Some("dir/file.csv"), dt),
            "certkura-20261229.csv"
        );
        assert_eq!(
            sanitize_export_filename(Some(r"dir\file.csv"), dt),
            "certkura-20261229.csv"
        );
    }

    #[test]
    fn write_csv_to_path_writes_bom_utf8_file_and_returns_row_count() {
        let seq = TEST_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "certkura-csv-export-test-{}-{seq}.csv",
            std::process::id()
        ));

        let rows = vec![CsvExportRow {
            fqdn: "example.com".to_string(),
            port: 443,
            kind: "通常".to_string(),
            status: "正常".to_string(),
            days_remaining: Some(90),
            not_after: Some("2027-03-29".to_string()),
            issuer: Some("CN=R11, O=Let's Encrypt".to_string()),
            value_source: CsvValueSource::Direct,
            ct_status: None,
            memo: "+note".to_string(),
            checked_at: Some("2026-12-29 10:00:00".to_string()),
        }];

        let count = write_csv_to_path(&path, &rows).expect("write csv file");
        assert_eq!(count, 1);

        let raw = fs::read(&path).expect("read written csv");
        let _ = fs::remove_file(&path);

        let (_, records) = parse_generated_csv(&raw);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0][0], "example.com");
        assert_eq!(records[0][9], "'+note");
    }
}
