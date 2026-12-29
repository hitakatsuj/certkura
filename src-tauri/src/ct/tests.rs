//! CT モジュール単体テスト（すべてフィクスチャとモックで完結、実通信なし）。

use super::*;
use crate::credentials::InMemoryCredentialStore;
use crate::store::{
    AppPaths, AppSettings, CtConsentByKind, ManualProxySettings, TargetEntry, TargetKind,
};
use crate::tls_fetch::{ProxyEnv, ProxySource};
use std::collections::VecDeque;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::{Duration as TimeDuration, OffsetDateTime};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "certkura-ct-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn cache_repo(&self) -> CtCacheRepository {
        let paths = AppPaths::with_base_dir(self.0.clone());
        CtCacheRepository::from_paths(&paths)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// 事前に積んだ応答列を順番に返し、呼び出し回数と受信リクエストを記録するモックトランスポート。
struct MockCtTransport {
    responses: Mutex<VecDeque<Result<CtHttpResponse, CtFetchError>>>,
    recorded_requests: Mutex<Vec<CtHttpRequest>>,
    call_count: AtomicUsize,
}

impl MockCtTransport {
    fn with_responses(responses: Vec<Result<CtHttpResponse, CtFetchError>>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            recorded_requests: Mutex::new(Vec::new()),
            call_count: AtomicUsize::new(0),
        })
    }

    fn single_ok_json(json: &str) -> Arc<Self> {
        Self::with_responses(vec![Ok(CtHttpResponse {
            status_code: 200,
            content_type: Some("application/json".to_string()),
            body: json.as_bytes().to_vec(),
        })])
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn last_request(&self) -> Option<CtHttpRequest> {
        self.recorded_requests.lock().unwrap().last().cloned()
    }
}

impl CtHttpTransport for MockCtTransport {
    fn fetch<'a>(
        &'a self,
        request: &'a CtHttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CtHttpResponse, CtFetchError>> + Send + 'a>> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        self.recorded_requests
            .lock()
            .unwrap()
            .push(request.clone());
        let next = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(CtFetchError::Network(
                    "mock queue exhausted (unexpected extra request)".to_string(),
                ))
            });
        Box::pin(async move { next })
    }
}

fn zero_rate_client(transport: Arc<dyn CtHttpTransport>) -> CtClient {
    CtClient::with_transport_and_rate_limiter(
        transport,
        Arc::new(GlobalRateLimiter::new(Duration::ZERO)),
    )
}

fn utc(iso: &str) -> OffsetDateTime {
    parse_crt_sh_timestamp(iso).expect("valid test timestamp")
}

fn make_raw(
    issuer_name: &str,
    serial_number: &str,
    san: &[&str],
    not_before: &str,
    not_after: &str,
) -> CtRawCandidate {
    CtRawCandidate {
        issuer_name: issuer_name.to_string(),
        serial_number: normalize_serial_str(serial_number).unwrap(),
        san: san.iter().map(|s| s.to_string()).collect(),
        not_before: not_before.to_string(),
        not_after: not_after.to_string(),
    }
}

fn make_target(fqdn: &str, kind: TargetKind, ct_opt_in: bool) -> TargetEntry {
    let mut entry = TargetEntry::new("t-1", fqdn);
    entry.kind = kind;
    entry.ct_opt_in = ct_opt_in;
    entry
}

fn enabled_settings(internal_consent: bool) -> AppSettings {
    AppSettings {
        ct_master_enabled: true,
        ct_consent_by_kind: CtConsentByKind {
            internal: internal_consent,
            cloudflare: false,
        },
        ct_cache_retention_days: 7,
        ..AppSettings::default()
    }
}

// =============================================================================
// 1. 応答パース・切り分け（[]・空ボディ・HTML・非200・不正JSON・巨大応答・UTC解釈）
// =============================================================================

#[test]
fn response_classification_distinguishes_no_records_from_failures() {
    // HTTP 200 + [] -> 記録なし
    assert_eq!(
        parse_crt_sh_http_response(200, Some("application/json"), b"[]"),
        Ok(ParsedCrtShResponse::NoRecords)
    );
    assert_eq!(
        parse_crt_sh_http_response(200, Some("application/json"), b"  [ ] \n"),
        Ok(ParsedCrtShResponse::NoRecords)
    );

    // 0 バイト / 空白のみ -> 照合失敗 (EmptyBody)
    assert!(matches!(
        parse_crt_sh_http_response(200, Some("application/json"), b""),
        Err(CtParseError::EmptyBody)
    ));
    assert!(matches!(
        parse_crt_sh_http_response(200, Some("application/json"), b"   \r\n\t "),
        Err(CtParseError::EmptyBody)
    ));

    // HTML（200 でも HTML なら照合失敗）
    assert!(matches!(
        parse_crt_sh_http_response(200, Some("text/html; charset=utf-8"), b"<!DOCTYPE html><html><body>502</body></html>"),
        Err(CtParseError::HtmlResponse(_))
    ));
    assert!(matches!(
        parse_crt_sh_http_response(200, None, b"<html><head><title>crt.sh</title></head></html>"),
        Err(CtParseError::HtmlResponse(_))
    ));

    // HTTP 非 200 -> 照合失敗 (HttpStatus)
    for status in [400u16, 404, 429, 500, 502, 503] {
        assert_eq!(
            parse_crt_sh_http_response(status, Some("application/json"), b"[]"),
            Err(CtParseError::HttpStatus(status))
        );
    }

    // 不正 JSON（構文エラー・途中切れ・オブジェクト・必須欠落）
    assert!(matches!(
        parse_crt_sh_json(b"{not-json"),
        Err(CtParseError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_crt_sh_json(b"[{\"issuer_name\":\"CN=R11\""),
        Err(CtParseError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_crt_sh_json(b"{\"error\":\"rate limited\"}"),
        Err(CtParseError::InvalidJson(_))
    ));
    assert!(matches!(
        parse_crt_sh_json(b"[{\"issuer_name\":\"CN=R11\"}]"),
        Err(CtParseError::InvalidJson(_))
    ));
    // 不正なシリアル・不正な日時
    assert!(matches!(
        parse_crt_sh_json(
            br#"[{"issuer_name":"CN=R11","serial_number":"ZZZZ","name_value":"a.example.com","not_before":"2026-01-01T00:00:00","not_after":"2026-04-01T00:00:00"}]"#
        ),
        Err(CtParseError::InvalidRecord(_))
    ));
    assert!(matches!(
        parse_crt_sh_json(
            br#"[{"issuer_name":"CN=R11","serial_number":"01","name_value":"a.example.com","not_before":"invalid-date","not_after":"2026-04-01T00:00:00"}]"#
        ),
        Err(CtParseError::InvalidRecord(_))
    ));
}

#[test]
fn parses_timezone_less_iso_timestamps_as_utc_and_normalizes_san() {
    let json = r#"[
      {
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "serial_number": "00:04:0f:a1",
        "name_value": "  API.Example.COM. \r\n *.example.com \n api.example.com \n\n",
        "not_before": "2026-01-15T09:30:00",
        "not_after": "2026-04-15 09:30:00"
      },
      {
        "issuer_name": "C=US, O=Google Trust Services, CN=WE1",
        "serial_number": "0x00ab12",
        "name_value": "api.example.com",
        "not_before": "2026-01-15T18:30:00+09:00",
        "not_after": "2026-04-15T09:30:00.500"
      }
    ]"#;

    let parsed = parse_crt_sh_json(json.as_bytes()).expect("parse crt.sh json");
    let ParsedCrtShResponse::Records(records) = parsed else {
        panic!("expected records");
    };
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].serial_number, "040FA1");
    assert_eq!(records[0].san, vec!["*.example.com", "api.example.com"]);
    assert_eq!(records[0].not_before, "2026-01-15T09:30:00Z");
    assert_eq!(records[0].not_after, "2026-04-15T09:30:00Z");

    assert_eq!(records[1].serial_number, "AB12");
    assert_eq!(records[1].not_before, "2026-01-15T09:30:00Z");
    assert_eq!(records[1].not_after, "2026-04-15T09:30:00.5Z");
}

#[tokio::test]
async fn oversized_response_is_aborted_during_chunk_read_and_treated_as_failure() {
    // 1. ストリーミングチャンク読み込みの上限超過で即座に中断すること
    let chunks: Vec<Vec<u8>> = vec![vec![b'a'; 600], vec![b'b'; 600], vec![b'c'; 600]];
    let err = collect_chunks_with_limit(chunks, 1024).expect_err("must abort above limit");
    assert_eq!(err, CtFetchError::ResponseTooLarge { limit: 1024 });

    // ちょうど上限は通過
    let exact = collect_chunks_with_limit(vec![vec![b'a'; 512], vec![b'b'; 512]], 1024).unwrap();
    assert_eq!(exact.len(), 1024);

    // 2. クライアント経由で上限超過ボディを受け取った場合、CtStatus::Failed になること
    let dir = TempTestDir::new("oversized");
    let cache = dir.cache_repo();
    let huge = vec![b' '; 2049];
    let transport = MockCtTransport::with_responses(vec![Ok(CtHttpResponse {
        status_code: 200,
        content_type: Some("application/json".to_string()),
        body: huge,
    })]);
    let client = zero_rate_client(transport).with_max_response_bytes(2048);

    let target = make_target("api.example.com", TargetKind::Cloudflare, true);
    let settings = enabled_settings(false);
    let creds = InMemoryCredentialStore::new();
    let result = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &ProxyEnv::default(),
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: utc("2026-06-01T00:00:00Z"),
        })
        .await;

    assert_eq!(result.status, CtStatus::Failed);
    assert!(result
        .error_message
        .as_deref()
        .unwrap()
        .contains("上限"));

    // 3. 10 MiB 超過の直接パースも拒否されること
    let over_10mb = vec![b' '; MAX_RESPONSE_BYTES + 1];
    assert_eq!(
        parse_crt_sh_json(&over_10mb),
        Err(CtParseError::ResponseTooLarge {
            limit: MAX_RESPONSE_BYTES
        })
    );
}

// =============================================================================
// 2. 候補抽出・発行者別グルーピング・大量候補と重複除去
// =============================================================================

#[test]
fn extraction_deduplicates_large_fixture_and_groups_by_issuer() {
    let now = utc("2026-06-01T00:00:00Z");

    // 300 組（プレ証明書 + 本証明書 = 600 レコード）を生成し、2 つの発行者に振り分ける
    let mut raw = Vec::with_capacity(600);
    for i in 1u32..=300 {
        let issuer = if i % 2 == 0 {
            "C=US, O=Let's Encrypt, CN=R11"
        } else {
            "C=US, O=Google Trust Services, CN=WE1"
        };
        let issuer_alt = if i % 2 == 0 {
            "CN=R11, O=Let's Encrypt, C=US"
        } else {
            "CN=WE1, O=Google Trust Services"
        };
        let serial_hex = format!("{i:06x}");
        let serial_padded = format!("00:{:02x}:{:02x}:{:02x}", (i >> 16) & 0xff, (i >> 8) & 0xff, i & 0xff);

        // プレ証明書レコード（SAN が一部のみ）
        raw.push(CtRawCandidate {
            issuer_name: issuer.to_string(),
            serial_number: normalize_serial_str(&serial_hex).unwrap(),
            san: vec!["app.example.com".to_string()],
            not_before: "2026-05-01T00:00:00Z".to_string(),
            not_after: "2026-08-01T00:00:00Z".to_string(),
        });
        // 本証明書レコード（発行者表記違い・シリアル 00 パディング違い・SAN 追加あり）
        raw.push(CtRawCandidate {
            issuer_name: issuer_alt.to_string(),
            serial_number: normalize_serial_str(&serial_padded).unwrap(),
            san: vec!["app.example.com".to_string(), "*.example.com".to_string()],
            not_before: "2026-05-01T00:00:00Z".to_string(),
            not_after: "2026-08-01T00:00:00Z".to_string(),
        });
    }

    let result = extract_ct_result(&raw, "app.example.com", None, now, None);
    assert_eq!(result.status, CtStatus::Ok);
    assert_eq!(result.candidates.len(), 300);
    assert_eq!(result.issuer_groups.len(), 2);

    assert_eq!(
        result.issuer_groups[0].issuer_display,
        "CN=R11, O=Let's Encrypt"
    );
    assert_eq!(result.issuer_groups[0].candidates.len(), 150);
    assert_eq!(
        result.issuer_groups[1].issuer_display,
        "CN=WE1, O=Google Trust Services"
    );
    assert_eq!(result.issuer_groups[1].candidates.len(), 150);

    // 重複畳み込み時に SAN の和集合が保持されていること
    assert_eq!(
        result.candidates[0].san,
        vec!["*.example.com", "app.example.com"]
    );
}

// =============================================================================
// 3. ワイルドカード SAN 判定（正例・負例・大小文字・末尾ドット）
// =============================================================================

#[test]
fn wildcard_san_matching_covers_positive_negative_case_and_trailing_dot() {
    let wildcard = vec!["*.example.com".to_string()];

    // 正例: 1 段サブドメイン・大文字小文字・末尾ドット
    assert!(san_covers_fqdn(&wildcard, "a.example.com"));
    assert!(san_covers_fqdn(&wildcard, "A.Example.COM"));
    assert!(san_covers_fqdn(&wildcard, "a.example.com."));
    assert!(san_covers_fqdn(
        &["*.EXAMPLE.COM.".to_string()],
        "sub.example.com."
    ));

    // 負例: 多段サブドメイン・apex・部分一致・過度なワイルドカード
    assert!(!san_covers_fqdn(&wildcard, "a.b.example.com"));
    assert!(!san_covers_fqdn(&wildcard, "example.com"));
    assert!(!san_covers_fqdn(&wildcard, "badexample.com"));
    assert!(!san_covers_fqdn(&wildcard, "a.badexample.com"));
    assert!(!san_covers_fqdn(&["*.com".to_string()], "example.com"));
    assert!(!san_covers_fqdn(
        &["a*.example.com".to_string()],
        "ab.example.com"
    ));

    // 抽出パイプライン Step 2 でもワイルドカード規則で厳密にフィルタされること
    let now = utc("2026-06-01T00:00:00Z");
    let raw = vec![
        make_raw(
            "CN=R11, O=Let's Encrypt",
            "01",
            &["*.example.com"],
            "2026-05-01T00:00:00Z",
            "2026-08-01T00:00:00Z",
        ),
        make_raw(
            "CN=R11, O=Let's Encrypt",
            "02",
            &["badexample.com"],
            "2026-05-01T00:00:00Z",
            "2026-08-01T00:00:00Z",
        ),
    ];

    let ok_sub = extract_ct_result(&raw, "A.Example.COM.", None, now, None);
    assert_eq!(ok_sub.status, CtStatus::Ok);
    assert_eq!(ok_sub.candidates.len(), 1);
    assert_eq!(ok_sub.candidates[0].serial_number, "01");

    let deep_sub = extract_ct_result(&raw, "a.b.example.com", None, now, None);
    assert_eq!(deep_sub.status, CtStatus::NoValidRecords);
    assert!(deep_sub.candidates.is_empty());

    let apex = extract_ct_result(&raw, "example.com", None, now, None);
    assert_eq!(apex.status, CtStatus::NoValidRecords);
    assert!(apex.candidates.is_empty());
}

// =============================================================================
// 4. 二重ガード（照合可否判定とキャッシュマスク）
// =============================================================================

#[tokio::test]
async fn double_guard_blocks_standard_master_off_opt_in_off_and_unconsented_internal() {
    // 通常 × 全体ON × オプトインON（メモリ上で強制的に true にしても拒否）
    let std_target = make_target("std.example.com", TargetKind::Standard, true);
    let settings_all_on = enabled_settings(true);
    assert_eq!(
        check_ct_eligibility(&std_target, &settings_all_on),
        CtEligibility::Denied(CtDeniedReason::StandardKindNotAllowed)
    );
    assert!(!is_ct_eligible(&std_target, &settings_all_on));

    // Cloudflare配下 × 全体OFF × オプトインON
    let cf_target = make_target("cf.example.com", TargetKind::Cloudflare, true);
    let mut settings_master_off = enabled_settings(true);
    settings_master_off.ct_master_enabled = false;
    assert_eq!(
        check_ct_eligibility(&cf_target, &settings_master_off),
        CtEligibility::Denied(CtDeniedReason::MasterDisabled)
    );

    // Cloudflare配下 × 全体ON × オプトインOFF
    let cf_opt_off = make_target("cf.example.com", TargetKind::Cloudflare, false);
    assert_eq!(
        check_ct_eligibility(&cf_opt_off, &settings_all_on),
        CtEligibility::Denied(CtDeniedReason::TargetOptInDisabled)
    );

    // Cloudflare配下 × 全体ON × オプトインON（同意不要）-> 許可
    assert_eq!(
        check_ct_eligibility(&cf_target, &enabled_settings(false)),
        CtEligibility::Allowed
    );

    // 内部 × 全体ON × オプトインON × 初回同意未済 -> 拒否
    let internal_target = make_target("int.corp.local", TargetKind::Internal, true);
    assert_eq!(
        check_ct_eligibility(&internal_target, &enabled_settings(false)),
        CtEligibility::Denied(CtDeniedReason::InternalConsentRequired)
    );

    // 内部 × 全体ON × オプトインON × 初回同意済み -> 許可
    assert_eq!(
        check_ct_eligibility(&internal_target, &enabled_settings(true)),
        CtEligibility::Allowed
    );

    // キャッシュが存在しても全体OFF・オプトインOFF・通常・同意未済なら未照合にマスクし通信もしないこと
    let dir = TempTestDir::new("double-guard-mask");
    let cache = dir.cache_repo();
    let now = utc("2026-06-01T00:00:00Z");
    let sample = vec![make_raw(
        "CN=R11, O=Let's Encrypt",
        "AA01",
        &["cf.example.com", "std.example.com", "int.corp.local"],
        "2026-05-01T00:00:00Z",
        "2026-08-01T00:00:00Z",
    )];
    for host in ["cf.example.com", "std.example.com", "int.corp.local"] {
        cache.upsert_and_save(host, &sample, now, 7).unwrap();
    }

    let transport = MockCtTransport::with_responses(vec![]);
    let client = zero_rate_client(Arc::clone(&transport) as Arc<dyn CtHttpTransport>);
    let creds = InMemoryCredentialStore::new();
    let env = ProxyEnv::default();

    for (target, settings) in [
        (&std_target, &settings_all_on),
        (&cf_target, &settings_master_off),
        (&cf_opt_off, &settings_all_on),
        (&internal_target, &enabled_settings(false)),
    ] {
        let res = client
            .lookup_target(CtLookupParams {
                target,
                settings,
                proxy_env: &env,
                credentials: &creds,
                cache: &cache,
                direct_cert: None,
                force_refresh: false,
                now,
            })
            .await;
        assert_eq!(res.status, CtStatus::NotChecked);
        assert!(res.candidates.is_empty());
        assert!(res.representative.is_none());
        assert!(res.cache_meta.is_none());
    }
    assert_eq!(transport.calls(), 0);
}

// =============================================================================
// 5. 代表値の境界値テスト
// =============================================================================

#[test]
fn representative_picks_max_not_before_even_when_not_after_is_not_max() {
    let now = utc("2026-06-01T00:00:00Z");
    let raw = vec![
        // 古く発行されたが有効期限は長い（notAfter 最大）
        make_raw(
            "CN=CA1, O=OrgA",
            "01",
            &["srv.corp.local"],
            "2026-01-01T00:00:00Z",
            "2026-12-31T00:00:00Z",
        ),
        // より新しく発行されたが有効期限は短い（notBefore 最大）
        make_raw(
            "CN=CA2, O=OrgB",
            "02",
            &["srv.corp.local"],
            "2026-05-15T00:00:00Z",
            "2026-08-15T00:00:00Z",
        ),
    ];

    let res = extract_ct_result(&raw, "srv.corp.local", None, now, None);
    assert_eq!(res.status, CtStatus::Ok);
    let rep = res.representative.expect("representative present");
    assert_eq!(rep.candidate.serial_number, "02");
    // 他の有効候補は代表より後に期限切れなので早期期限切れ警告は出ない
    assert!(!rep.early_expiry_warning);
    assert!(rep.earliest_valid_not_after.is_none());
}

#[test]
fn representative_early_expiry_warning_on_and_off() {
    let now = utc("2026-06-01T00:00:00Z");

    // 警告あり: 代表（serial 02, notAfter=09-01）より先に期限切れする有効候補（serial 01, notAfter=06-15）がある
    let with_warning = vec![
        make_raw(
            "CN=CA1, O=OrgA",
            "01",
            &["srv.corp.local"],
            "2026-03-01T00:00:00Z",
            "2026-06-15T00:00:00Z",
        ),
        make_raw(
            "CN=CA1, O=OrgA",
            "02",
            &["srv.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
        ),
        make_raw(
            "CN=CA1, O=OrgA",
            "03",
            &["srv.corp.local"],
            "2026-04-01T00:00:00Z",
            "2026-07-01T00:00:00Z",
        ),
    ];
    let res_warn = extract_ct_result(&with_warning, "srv.corp.local", None, now, None);
    let rep_warn = res_warn.representative.unwrap();
    assert_eq!(rep_warn.candidate.serial_number, "02");
    assert!(rep_warn.early_expiry_warning);
    assert_eq!(
        rep_warn.earliest_valid_not_after.as_deref(),
        Some("2026-06-15T00:00:00Z")
    );

    // 警告なし: 期限切れ済み候補は有効候補でないため早期期限切れ警告の対象外
    let expired_other = vec![
        make_raw(
            "CN=CA1, O=OrgA",
            "01",
            &["srv.corp.local"],
            "2026-01-01T00:00:00Z",
            "2026-05-31T23:59:59Z", // now より前（期限切れ）
        ),
        make_raw(
            "CN=CA1, O=OrgA",
            "02",
            &["srv.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
        ),
    ];
    let res_no_warn = extract_ct_result(&expired_other, "srv.corp.local", None, now, None);
    let rep_no_warn = res_no_warn.representative.unwrap();
    assert_eq!(rep_no_warn.candidate.serial_number, "02");
    assert!(!rep_no_warn.early_expiry_warning);
    assert!(rep_no_warn.earliest_valid_not_after.is_none());
}

#[test]
fn representative_tie_breaks_by_not_after_asc_then_serial_asc() {
    let now = utc("2026-06-01T00:00:00Z");

    // notBefore 同一 → notAfter 昇順（より早い notAfter が勝つ）
    let same_nb = vec![
        make_raw(
            "CN=CA1, O=OrgA",
            "01",
            &["tie.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
        ),
        make_raw(
            "CN=CA1, O=OrgA",
            "FF",
            &["tie.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-07-01T00:00:00Z",
        ),
    ];
    let res1 = extract_ct_result(&same_nb, "tie.corp.local", None, now, None);
    let rep1 = res1.representative.unwrap();
    assert_eq!(rep1.candidate.serial_number, "FF");
    assert!(!rep1.early_expiry_warning);

    // notBefore も notAfter も同一 → シリアル昇順で決定的
    let same_both = vec![
        make_raw(
            "CN=CA1, O=OrgA",
            "0B",
            &["tie.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-08-01T00:00:00Z",
        ),
        make_raw(
            "CN=CA1, O=OrgA",
            "0A",
            &["tie.corp.local"],
            "2026-05-01T00:00:00Z",
            "2026-08-01T00:00:00Z",
        ),
    ];
    let res2 = extract_ct_result(&same_both, "tie.corp.local", None, now, None);
    let rep2 = res2.representative.unwrap();
    assert_eq!(rep2.candidate.serial_number, "0A");
    assert!(!rep2.early_expiry_warning);
}

#[test]
fn edge_exclusion_leaving_zero_candidates_returns_no_valid_records_and_preserves_direct_match() {
    let now = utc("2026-06-01T00:00:00Z");
    let raw = vec![make_raw(
        "C=US, O=Google Trust Services, CN=WE1",
        "00:aa:bb:cc",
        &["edge.example.com"],
        "2026-05-01T00:00:00Z",
        "2026-08-01T00:00:00Z",
    )];
    let direct = DirectCertIdentity::new("CN=WE1, O=Google Trust Services", "aabbcc");

    let res = extract_ct_result(&raw, "edge.example.com", Some(&direct), now, None);
    // Step 3 の一致フラグは確定済み、Step 4 で除外されて候補 0 件 → 有効な発行記録なし
    assert_eq!(res.direct_cert_matched, Some(true));
    assert_eq!(res.excluded_direct_count, 1);
    assert!(res.candidates.is_empty());
    assert!(res.representative.is_none());
    assert_eq!(res.status, CtStatus::NoValidRecords);
}

#[test]
fn future_not_before_is_excluded_from_valid_candidates() {
    let now = utc("2026-06-01T00:00:00Z");

    // 未来の notBefore のみ → 有効な発行記録なし
    let only_future = vec![make_raw(
        "CN=R11, O=Let's Encrypt",
        "10",
        &["future.corp.local"],
        "2026-06-01T00:00:01Z", // now より 1 秒未来
        "2026-09-01T00:00:00Z",
    )];
    let res_only_future = extract_ct_result(&only_future, "future.corp.local", None, now, None);
    assert_eq!(res_only_future.status, CtStatus::NoValidRecords);
    assert!(res_only_future.representative.is_none());
    assert_eq!(res_only_future.candidates.len(), 1);
    assert!(!res_only_future.candidates[0].is_valid_now);

    // 未来の notBefore と現在有効な候補（ちょうど境界 not_before == now）が共存 → 現在有効な方が代表
    let mixed = vec![
        make_raw(
            "CN=R11, O=Let's Encrypt",
            "10",
            &["future.corp.local"],
            "2026-06-10T00:00:00Z", // 未来（notBefore 最大だが無効）
            "2026-07-01T00:00:00Z",
        ),
        make_raw(
            "CN=R11, O=Let's Encrypt",
            "05",
            &["future.corp.local"],
            "2026-06-01T00:00:00Z", // ちょうど now（有効）
            "2026-08-01T00:00:00Z",
        ),
    ];
    let res_mixed = extract_ct_result(&mixed, "future.corp.local", None, now, None);
    assert_eq!(res_mixed.status, CtStatus::Ok);
    let rep = res_mixed.representative.unwrap();
    assert_eq!(rep.candidate.serial_number, "05");
    // 未来候補は有効候補でないため早期期限切れ警告も立てない
    assert!(!rep.early_expiry_warning);
}

// =============================================================================
// 6. 一致判定の表記揺れ（シリアル・発行者 DN）
// =============================================================================

#[test]
fn direct_match_absorbs_serial_and_issuer_dn_variations_and_detects_mismatch() {
    // 発行者 DN 比較規則の単体確認
    assert!(issuers_match(
        "C=US, O=Let's Encrypt, CN=R11",
        "CN=R11, O=Let's Encrypt"
    ));
    assert!(issuers_match(
        r#"C=US, O="Cloudflare, Inc.", CN=Cloudflare Inc ECC CA-3"#,
        r"CN=Cloudflare Inc ECC CA-3, O=Cloudflare\, Inc., C=US"
    ));
    assert!(issuers_match(
        r#"C=US, O="Cloudflare, Inc.", CN=Cloudflare Inc ECC CA-3"#,
        "CN=Cloudflare Inc ECC CA-3, O=Cloudflare, Inc."
    ));
    assert!(issuers_match(
        "/C=US/O=Let's Encrypt/CN=R11",
        "commonName = r11 , organizationName = Let's   Encrypt"
    ));
    assert!(!issuers_match(
        "C=US, O=Let's Encrypt, CN=R11",
        "C=US, O=Let's Encrypt, CN=R10"
    ));

    // シリアル表記揺れの単体確認
    assert_eq!(normalize_serial_str("00:9a:2c:01").unwrap(), "9A2C01");
    assert_eq!(normalize_serial_str("0x009A2C01").unwrap(), "9A2C01");
    assert_eq!(normalize_serial_str("0000040f").unwrap(), "040F");
    assert_eq!(normalize_serial_str("40f").unwrap(), "040F");
    assert_eq!(normalize_serial_str("00:00").unwrap(), "00");

    let now = utc("2026-06-01T00:00:00Z");
    let raw = vec![
        make_raw(
            r#"C=US, O="Cloudflare, Inc.", CN=Cloudflare Inc ECC CA-3"#,
            "00:04:0f:9a:2c",
            &["cdn.example.com"],
            "2026-05-01T00:00:00Z",
            "2026-08-01T00:00:00Z",
        ),
        make_raw(
            "C=US, O=Let's Encrypt, CN=R11",
            "112233",
            &["cdn.example.com"],
            "2026-05-10T00:00:00Z",
            "2026-08-10T00:00:00Z",
        ),
    ];

    // 一致あり（シリアルの大文字小文字・先頭00・コロンなし＋発行者DN表記差を吸収）
    let matched_direct = DirectCertIdentity::new(
        "CN=Cloudflare Inc ECC CA-3, O=Cloudflare, Inc.",
        "40f9a2c",
    );
    let res_matched = extract_ct_result(&raw, "cdn.example.com", Some(&matched_direct), now, None);
    assert_eq!(res_matched.direct_cert_matched, Some(true));
    assert_eq!(res_matched.excluded_direct_count, 1);
    assert_eq!(res_matched.candidates.len(), 1);
    assert_eq!(res_matched.candidates[0].serial_number, "112233");

    // 一致なし（シリアルが異なる）
    let unmatched_serial = DirectCertIdentity::new(
        "CN=Cloudflare Inc ECC CA-3, O=Cloudflare, Inc.",
        "999999",
    );
    let res_unmatched =
        extract_ct_result(&raw, "cdn.example.com", Some(&unmatched_serial), now, None);
    assert_eq!(res_unmatched.direct_cert_matched, Some(false));
    assert_eq!(res_unmatched.excluded_direct_count, 0);
    assert_eq!(res_unmatched.candidates.len(), 2);

    // 一致なし（シリアルは同一だが発行者が異なる → Step 3 は不一致、Step 4 で同一シリアル除外）
    let unmatched_issuer = DirectCertIdentity::new("CN=Other CA, O=Other Org", "00:04:0f:9a:2c");
    let res_diff_issuer =
        extract_ct_result(&raw, "cdn.example.com", Some(&unmatched_issuer), now, None);
    assert_eq!(res_diff_issuer.direct_cert_matched, Some(false));
    assert_eq!(res_diff_issuer.excluded_direct_count, 1);
    assert_eq!(res_diff_issuer.candidates.len(), 1);
}

// =============================================================================
// 7. キャッシュ動作（ヒット・期限超過・失敗非キャッシュ・強制再照合失敗保護・破損復旧・掃除）
// =============================================================================

#[tokio::test]
async fn cache_reuses_valid_entry_recalculates_and_refreshes_after_retention() {
    let dir = TempTestDir::new("cache-lifecycle");
    let cache = dir.cache_repo();

    let first_json = r#"[
      {
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "serial_number": "00aa01",
        "name_value": "cf.example.com",
        "not_before": "2026-05-01T00:00:00",
        "not_after": "2026-08-01T00:00:00"
      },
      {
        "issuer_name": "C=US, O=Let's Encrypt, CN=R11",
        "serial_number": "aa01",
        "name_value": "cf.example.com\n*.example.com",
        "not_before": "2026-05-01T00:00:00",
        "not_after": "2026-08-01T00:00:00"
      }
    ]"#;
    let second_json = r#"[
      {
        "issuer_name": "C=US, O=Google Trust Services, CN=WE1",
        "serial_number": "bb02",
        "name_value": "cf.example.com",
        "not_before": "2026-06-05T00:00:00",
        "not_after": "2026-09-05T00:00:00"
      }
    ]"#;

    let transport = MockCtTransport::with_responses(vec![
        Ok(CtHttpResponse {
            status_code: 200,
            content_type: Some("application/json".to_string()),
            body: first_json.as_bytes().to_vec(),
        }),
        Ok(CtHttpResponse {
            status_code: 200,
            content_type: Some("application/json".to_string()),
            body: second_json.as_bytes().to_vec(),
        }),
    ]);
    let client = zero_rate_client(Arc::clone(&transport) as Arc<dyn CtHttpTransport>);
    let target = make_target("cf.example.com", TargetKind::Cloudflare, true);
    let settings = enabled_settings(false); // retention = 7 days
    let creds = InMemoryCredentialStore::new();
    let env = ProxyEnv::default();

    let t0 = utc("2026-06-01T00:00:00Z");
    let res1 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t0,
        })
        .await;
    assert_eq!(transport.calls(), 1);
    assert_eq!(res1.status, CtStatus::Ok);
    assert_eq!(res1.candidates.len(), 1);
    assert_eq!(res1.candidates[0].serial_number, "AA01");
    assert_eq!(res1.cache_meta.as_ref().unwrap().from_cache, false);
    assert_eq!(res1.cache_meta.as_ref().unwrap().fetched_at, "2026-06-01T00:00:00Z");

    // ct-cache.json に抽出済み代表値や状態が保存されていないことを確認
    let raw_disk = fs::read_to_string(cache.cache_file()).unwrap();
    assert!(raw_disk.contains("\"schemaVersion\""));
    assert!(raw_disk.contains("\"fetchedAt\""));
    assert!(!raw_disk.contains("\"representative\""));
    assert!(!raw_disk.contains("\"earlyExpiryWarning\""));
    assert!(!raw_disk.contains("\"directCertMatched\""));

    // ちょうど 7 日後（境界: now - fetched_at == 7 days <= 7 days）は再照会せずキャッシュ利用
    let t_boundary = t0 + TimeDuration::days(7);
    let direct = DirectCertIdentity::new("CN=R11, O=Let's Encrypt", "AA01");
    let res2 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: Some(&direct),
            force_refresh: false,
            now: t_boundary,
        })
        .await;
    assert_eq!(transport.calls(), 1, "有効キャッシュ時は再照会しないこと");
    assert_eq!(res2.cache_meta.as_ref().unwrap().from_cache, true);
    // 読み込み時に direct_cert を反映して再計算されていること
    assert_eq!(res2.direct_cert_matched, Some(true));
    assert_eq!(res2.excluded_direct_count, 1);
    assert_eq!(res2.status, CtStatus::NoValidRecords);

    // 7 日 + 1 秒後 → 保持超過のため再照会する
    let t_expired = t0 + TimeDuration::days(7) + TimeDuration::seconds(1);
    let res3 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t_expired,
        })
        .await;
    assert_eq!(transport.calls(), 2, "保持超過時は再照会すること");
    assert_eq!(res3.status, CtStatus::Ok);
    assert_eq!(res3.cache_meta.as_ref().unwrap().from_cache, false);
    assert_eq!(res3.candidates[0].serial_number, "BB02");
}

#[tokio::test]
async fn failed_lookup_is_not_cached_and_failed_force_refresh_preserves_existing_cache() {
    let dir = TempTestDir::new("cache-failure-safety");
    let cache = dir.cache_repo();
    let target = make_target("cf.example.com", TargetKind::Cloudflare, true);
    let settings = enabled_settings(false);
    let creds = InMemoryCredentialStore::new();
    let env = ProxyEnv::default();
    let t0 = utc("2026-06-01T00:00:00Z");

    let valid_json = r#"[{"issuer_name":"CN=R11, O=Let's Encrypt","serial_number":"1001","name_value":"cf.example.com","not_before":"2026-05-01T00:00:00","not_after":"2026-08-01T00:00:00"}]"#;
    let transport = MockCtTransport::with_responses(vec![
        // 1 回目: HTTP 503 失敗 → キャッシュされないこと
        Ok(CtHttpResponse {
            status_code: 503,
            content_type: Some("text/html".to_string()),
            body: b"<html>Service Unavailable</html>".to_vec(),
        }),
        // 2 回目: 成功 → キャッシュ作成
        Ok(CtHttpResponse {
            status_code: 200,
            content_type: Some("application/json".to_string()),
            body: valid_json.as_bytes().to_vec(),
        }),
        // 3 回目: force_refresh で不正 JSON 失敗 → 既存キャッシュが壊れないこと
        Ok(CtHttpResponse {
            status_code: 200,
            content_type: Some("application/json".to_string()),
            body: b"{broken".to_vec(),
        }),
    ]);
    let client = zero_rate_client(Arc::clone(&transport) as Arc<dyn CtHttpTransport>);

    // 1 回目: 失敗（キャッシュファイルは作られない）
    let res1 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t0,
        })
        .await;
    assert_eq!(res1.status, CtStatus::Failed);
    assert!(!cache.cache_file().exists());

    // 2 回目: 成功してキャッシュ保存
    let res2 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t0,
        })
        .await;
    assert_eq!(res2.status, CtStatus::Ok);
    assert_eq!(res2.candidates[0].serial_number, "1001");
    assert!(cache.cache_file().exists());
    let saved_before = fs::read_to_string(cache.cache_file()).unwrap();

    // 3 回目: 強制再照合が失敗しても既存キャッシュは変更・破壊されないこと
    let res3 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: true,
            now: t0 + TimeDuration::hours(1),
        })
        .await;
    assert_eq!(res3.status, CtStatus::Failed);
    assert_eq!(transport.calls(), 3);
    assert_eq!(fs::read_to_string(cache.cache_file()).unwrap(), saved_before);

    // 4 回目: 通常照合で既存キャッシュから正常に結果が返り、追加の HTTP 呼び出しも発生しないこと
    let res4 = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &env,
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t0 + TimeDuration::hours(2),
        })
        .await;
    assert_eq!(transport.calls(), 3);
    assert_eq!(res4.status, CtStatus::Ok);
    assert_eq!(res4.cache_meta.as_ref().unwrap().from_cache, true);
    assert_eq!(res4.candidates[0].serial_number, "1001");
}

#[tokio::test]
async fn corrupt_cache_json_recovers_as_empty_and_prunes_expired_entries_on_save() {
    let dir = TempTestDir::new("cache-corrupt-prune");
    let cache = dir.cache_repo();

    // 破損した ct-cache.json を配置
    fs::write(cache.cache_file(), b"{ broken cache json !!!").unwrap();

    let loaded = cache.load().expect("corrupt cache must recover");
    assert!(loaded.data.entries.is_empty());
    let backup = loaded
        .recovered_from_corrupt
        .expect("corrupt backup info should be recorded");
    assert!(backup.backup_path.exists());
    assert!(!cache.cache_file().exists());

    // 保存時に期限切れエントリが掃除されることを確認
    let t0 = utc("2026-06-01T00:00:00Z");
    cache
        .upsert_and_save("old.example.com", &[], t0, 7)
        .unwrap();
    let t_later = t0 + TimeDuration::days(10);
    cache
        .upsert_and_save("fresh.example.com", &[], t_later, 7)
        .unwrap();

    let after = cache.load().unwrap().data;
    assert!(!after.entries.contains_key("old.example.com"));
    assert!(after.entries.contains_key("fresh.example.com"));

    // 破損ファイルがあってもクライアント照合が自動的に復旧して成功すること
    fs::write(cache.cache_file(), [0xFFu8, 0xFE, 0x00]).unwrap();
    let transport = MockCtTransport::single_ok_json("[]");
    let client = zero_rate_client(Arc::clone(&transport) as Arc<dyn CtHttpTransport>);
    let target = make_target("empty.example.com", TargetKind::Cloudflare, true);
    let settings = enabled_settings(false);
    let creds = InMemoryCredentialStore::new();

    let res = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &ProxyEnv::default(),
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: t_later,
        })
        .await;
    assert_eq!(res.status, CtStatus::NoRecords);
    assert_eq!(res.cache_meta.as_ref().unwrap().from_cache, false);
    assert_eq!(transport.calls(), 1);
}

// =============================================================================
// 8. クライアント設定（URL・User-Agent・プロキシ連携・レート制御・DTO JSON）
// =============================================================================

#[tokio::test]
async fn client_sends_expected_url_user_agent_timeout_and_resolved_proxy() {
    let dir = TempTestDir::new("client-headers-proxy");
    let cache = dir.cache_repo();
    let transport = MockCtTransport::single_ok_json("[]");
    let client = zero_rate_client(Arc::clone(&transport) as Arc<dyn CtHttpTransport>);

    let target = make_target("App.Example.COM.", TargetKind::Cloudflare, true);
    let mut settings = enabled_settings(false);
    settings.manual_proxy = Some(ManualProxySettings {
        host: "proxy.corp.local".to_string(),
        port: 8080,
        username: Some("alice".to_string()),
        password: None,
    });
    let creds = InMemoryCredentialStore::with_password("vault-secret");

    let res = client
        .lookup_target(CtLookupParams {
            target: &target,
            settings: &settings,
            proxy_env: &ProxyEnv::default(),
            credentials: &creds,
            cache: &cache,
            direct_cert: None,
            force_refresh: false,
            now: utc("2026-06-01T00:00:00Z"),
        })
        .await;
    assert_eq!(res.status, CtStatus::NoRecords);

    let req = transport.last_request().expect("request recorded");
    assert_eq!(
        req.url,
        "https://crt.sh/?q=app.example.com&output=json&exclude=expired"
    );
    assert_eq!(req.user_agent, format!("CertKura/{}", env!("CARGO_PKG_VERSION")));
    assert_eq!(req.timeout, Duration::from_secs(30));
    assert_eq!(req.max_response_bytes, MAX_RESPONSE_BYTES);
    let proxy = req.proxy.as_ref().expect("manual proxy resolved");
    assert_eq!(proxy.host, "proxy.corp.local");
    assert_eq!(proxy.port, 8080);
    assert_eq!(proxy.username.as_deref(), Some("alice"));
    assert_eq!(proxy.password.as_deref(), Some("vault-secret"));
    assert_eq!(proxy.source, ProxySource::Manual);

    // ReqwestCtTransport のクライアント構築自体も手動プロキシ / 直接接続の両方で成功すること
    assert!(ReqwestCtTransport::new().build_client(&req).is_ok());
    let mut direct_req = req.clone();
    direct_req.proxy = None;
    assert!(ReqwestCtTransport::new().build_client(&direct_req).is_ok());
}

#[tokio::test]
async fn global_rate_limiter_serializes_requests_and_defaults_to_1_5_seconds() {
    assert_eq!(
        GlobalRateLimiter::global().min_interval(),
        Duration::from_millis(1500)
    );

    let interval = Duration::from_millis(60);
    let limiter = Arc::new(GlobalRateLimiter::new(interval));
    let start = tokio::time::Instant::now();

    let mut handles = Vec::new();
    for _ in 0..3 {
        let lim = Arc::clone(&limiter);
        handles.push(tokio::spawn(async move {
            let _permit = lim.acquire().await;
            tokio::time::Instant::now()
        }));
    }

    let mut timestamps = Vec::new();
    for h in handles {
        timestamps.push(h.await.unwrap());
    }
    timestamps.sort();

    assert_eq!(timestamps.len(), 3);
    // タイマー粒度の微小誤差を考慮しつつ、直列化と最小間隔待機を確認する
    assert!(timestamps[1].duration_since(timestamps[0]) >= Duration::from_millis(50));
    assert!(timestamps[2].duration_since(timestamps[1]) >= Duration::from_millis(50));
    assert!(timestamps[2].duration_since(start) >= Duration::from_millis(100));
}

#[test]
fn ct_lookup_result_serializes_to_camel_case_dto_matching_typescript() {
    let now = utc("2026-06-01T00:00:00Z");
    let raw = vec![make_raw(
        "C=US, O=Let's Encrypt, CN=R11",
        "01",
        &["api.example.com"],
        "2026-05-01T00:00:00Z",
        "2026-08-01T00:00:00Z",
    )];
    let result = extract_ct_result(
        &raw,
        "api.example.com",
        None,
        now,
        Some(CtCacheMetadata {
            fetched_at: "2026-06-01T00:00:00Z".to_string(),
            from_cache: true,
        }),
    );

    let val = serde_json::to_value(&result).unwrap();
    assert_eq!(val["status"], "ok");
    assert_eq!(val["cacheMeta"]["fetchedAt"], "2026-06-01T00:00:00Z");
    assert_eq!(val["cacheMeta"]["fromCache"], true);
    assert_eq!(val["issuerGroups"][0]["issuerDisplay"], "CN=R11, O=Let's Encrypt");
    assert_eq!(val["representative"]["candidate"]["serialNumber"], "01");
    assert_eq!(val["representative"]["earlyExpiryWarning"], false);
    assert_eq!(val["excludedDirectCount"], 0);
}
