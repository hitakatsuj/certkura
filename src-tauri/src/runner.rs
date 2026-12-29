//! 一括チェック実行・並列制御ランナーモジュール。
//!
//! - セマフォによる同時実行数制限（既定 10 並列）
//! - 接続・HTTP CONNECT・TLS ハンドシェイク・検証全体を通じた 1 本のタイムアウト制御
//! - リトライなし（1 ターゲット 1 試行。アドレスファミリ跨ぎは接続確立内の Happy Eyeballs として処理）
//! - `CancellationToken` による全体キャンセル伝播

use crate::chain_verify::{ChainVerificationResult, ChainVerifier, ExpiryThresholds};
use crate::store::{AppSettings, CertSnapshot, CheckStatus, TargetEntry, TargetKind};
use crate::tls_fetch::{
    resolve_proxy_from_settings, ProxyEnv, TlsFetchError, TlsFetchRequest, TlsFetcher,
    DEFAULT_HAPPY_EYEBALLS_DELAY,
};
use crate::x509::format_rfc3339_utc;
use rustls::pki_types::TrustAnchor;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// 既定の最大同時実行数。
pub const DEFAULT_MAX_CONCURRENCY: usize = 10;
/// 既定の 1 ターゲットあたり全体タイムアウト（接続〜ハンドシェイク〜解析まで 1 本）。
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// 内部種別ターゲットの直接取得タイムアウト上限（3 秒）。
pub const INTERNAL_DIRECT_TIMEOUT_CAP: Duration = Duration::from_secs(3);

/// 対象種別に応じた直接取得タイムアウトを算出する。
///
/// 内部種別（[`TargetKind::Internal`]）では `min(base_timeout, 3秒)` とし、
/// 通常・Cloudflare 配下では `base_timeout` をそのまま返す。
pub fn effective_timeout_for_kind(base_timeout: Duration, kind: TargetKind) -> Duration {
    match kind {
        TargetKind::Internal => base_timeout.min(INTERNAL_DIRECT_TIMEOUT_CAP),
        TargetKind::Standard | TargetKind::Cloudflare => base_timeout,
    }
}

/// 内部種別ターゲットの直接接続（プロキシなし）において、
/// ネットワーク不達として「直接取得不可（CTのみ）」に分類すべきエラーかを判定する。
///
/// プロキシ経由時はプロキシ側の障害やポリシー拒否と対象不達を切り分けられないため `false` を返す。
pub fn is_internal_direct_unreachable_error(
    kind: TargetKind,
    used_proxy: bool,
    err: &TlsFetchError,
) -> bool {
    if kind != TargetKind::Internal || used_proxy {
        return false;
    }
    matches!(
        err,
        TlsFetchError::DnsResolution { .. } | TlsFetchError::TcpConnect { .. }
    )
}

/// ランナー実行設定。
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// 同時実行数上限（既定 10、1 未満は 1 に丸める）。
    pub max_concurrency: usize,
    /// 1 ターゲット全体のタイムアウト（接続・ハンドシェイク全体を通して 1 本）。
    pub timeout: Duration,
    /// Happy Eyeballs（IPv4/IPv6 アドレスファミリ跨ぎ）のスタガー間隔。
    pub happy_eyeballs_delay: Duration,
    /// 有効期限の警告 / 危険しきい値。
    pub expiry_thresholds: ExpiryThresholds,
    /// アプリ設定（手動プロキシ参照用）。
    pub settings: AppSettings,
    /// プロキシ環境変数スナップショット（既定はプロセス環境変数から取得）。
    pub proxy_env: ProxyEnv,
    /// テスト・カスタム検証用の信頼アンカー上書き（`None` の場合は既定の WebPKI ルート）。
    pub custom_trust_anchors: Option<Arc<Vec<TrustAnchor<'static>>>>,
    /// テスト用の接続先ホスト上書き（`None` の場合は各対象の `fqdn` へ接続）。
    pub connect_host_override: Option<String>,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            timeout: DEFAULT_CHECK_TIMEOUT,
            happy_eyeballs_delay: DEFAULT_HAPPY_EYEBALLS_DELAY,
            expiry_thresholds: ExpiryThresholds::default(),
            settings: AppSettings::default(),
            proxy_env: ProxyEnv::from_system(),
            custom_trust_anchors: None,
            connect_host_override: None,
        }
    }
}

/// 1 件分のチェック対象仕様。
#[derive(Debug, Clone)]
pub struct TargetCheckSpec {
    /// `TargetEntry.id` に対応する識別子。
    pub target_id: String,
    /// 検証・SNI に使用する対象 FQDN（または IP）。
    pub fqdn: String,
    /// 接続先ポート番号。
    pub port: u16,
    /// 実際の TCP 接続先ホストを上書きする場合に指定（`None` の場合は `fqdn` へ接続）。
    pub connect_host_override: Option<String>,
}

impl From<&TargetEntry> for TargetCheckSpec {
    fn from(entry: &TargetEntry) -> Self {
        Self {
            target_id: entry.id.clone(),
            fqdn: entry.fqdn.clone(),
            port: entry.port,
            connect_host_override: None,
        }
    }
}

/// 1 ターゲットのチェック実行結果。
#[derive(Debug, Clone)]
pub struct TargetCheckOutcome {
    /// 対象エントリ ID。
    pub target_id: String,
    /// 対象 FQDN。
    pub fqdn: String,
    /// 対象ポート番号。
    pub port: u16,
    /// キャンセルにより中断されたか。
    pub cancelled: bool,
    /// 生成されたスナップショット（キャンセル時は `None`）。
    pub snapshot: Option<CertSnapshot>,
    /// 証明書チェーン検証の詳細結果（証明書取得成功時）。
    pub verification: Option<ChainVerificationResult>,
    /// ネゴシエートされた TLS バージョン。
    pub protocol_version: Option<String>,
    /// ネゴシエートされた暗号スイート。
    pub cipher_suite: Option<String>,
}

impl TargetCheckOutcome {
    /// 内部種別の直接取得不可（CT のみ対象）として分類された結果かを返す。
    pub fn is_direct_unreachable(&self) -> bool {
        self.snapshot
            .as_ref()
            .is_some_and(|snap| snap.status == CheckStatus::DirectUnreachable)
    }
}

/// 一括チェック実行時に 1 件完了するごとに通知される進捗イベント。
#[derive(Debug, Clone)]
pub struct BatchProgressEvent {
    /// これまでに完了した件数（`1..=total`）。
    pub completed: usize,
    /// バッチ全体の対象件数。
    pub total: usize,
    /// 完了した対象の入力配列インデックス（`0..total`）。
    pub index: usize,
    /// 完了した対象の結果。
    pub outcome: TargetCheckOutcome,
}

#[derive(Debug, Clone)]
struct ExecutionSpec {
    spec: TargetCheckSpec,
    kind: TargetKind,
}

#[derive(Debug, Default, Clone, Copy)]
struct AttemptStage {
    used_proxy: bool,
    transport_connected: bool,
}

/// 一括チェック実行レポート。
#[derive(Debug, Clone)]
pub struct BatchRunReport {
    /// 入力順に対応する各ターゲットの結果一覧。
    pub outcomes: Vec<TargetCheckOutcome>,
    /// 実行中にキャンセルが発火したか。
    pub cancelled: bool,
    /// バッチ開始時刻（RFC 3339 UTC）。
    pub started_at: String,
    /// バッチ終了時刻（RFC 3339 UTC）。
    pub finished_at: String,
}

/// 一括チェック実行ランナー。
#[derive(Debug, Clone)]
pub struct CheckRunner {
    config: RunnerConfig,
    fetcher: TlsFetcher,
}

impl Default for CheckRunner {
    fn default() -> Self {
        Self::new(RunnerConfig::default())
    }
}

impl CheckRunner {
    /// 指定設定でランナーを作成する。
    pub fn new(mut config: RunnerConfig) -> Self {
        if config.max_concurrency == 0 {
            config.max_concurrency = 1;
        }
        Self {
            config,
            fetcher: TlsFetcher::new(),
        }
    }

    /// 現在のランナー設定を参照する。
    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    /// 複数の [`TargetEntry`] に対して並列チェックを実行する（既定 10 並列・リトライなし・キャンセル対応）。
    pub async fn run_batch(
        &self,
        targets: &[TargetEntry],
        cancel: CancellationToken,
    ) -> BatchRunReport {
        self.run_batch_with_progress(targets, cancel, |_| {}).await
    }

    /// 複数の [`TargetEntry`] に対して並列チェックを実行し、1 件完了するごとに進捗シンクへ通知する。
    pub async fn run_batch_with_progress<F>(
        &self,
        targets: &[TargetEntry],
        cancel: CancellationToken,
        on_progress: F,
    ) -> BatchRunReport
    where
        F: FnMut(BatchProgressEvent),
    {
        let items: Vec<ExecutionSpec> = targets
            .iter()
            .map(|entry| ExecutionSpec {
                spec: TargetCheckSpec::from(entry),
                kind: entry.kind,
            })
            .collect();
        self.run_execution_specs(&items, cancel, on_progress).await
    }

    /// 複数の [`TargetCheckSpec`] に対して並列チェックを実行し、入力順の結果を返す。
    pub async fn run_specs(
        &self,
        specs: &[TargetCheckSpec],
        cancel: CancellationToken,
    ) -> BatchRunReport {
        self.run_specs_with_progress(specs, cancel, |_| {}).await
    }

    /// 複数の [`TargetCheckSpec`] に対して並列チェックを実行し、1 件完了するごとに進捗シンクへ通知する。
    pub async fn run_specs_with_progress<F>(
        &self,
        specs: &[TargetCheckSpec],
        cancel: CancellationToken,
        on_progress: F,
    ) -> BatchRunReport
    where
        F: FnMut(BatchProgressEvent),
    {
        let items: Vec<ExecutionSpec> = specs
            .iter()
            .cloned()
            .map(|spec| ExecutionSpec {
                spec,
                kind: TargetKind::Standard,
            })
            .collect();
        self.run_execution_specs(&items, cancel, on_progress).await
    }

    async fn run_execution_specs<F>(
        &self,
        items: &[ExecutionSpec],
        cancel: CancellationToken,
        mut on_progress: F,
    ) -> BatchRunReport
    where
        F: FnMut(BatchProgressEvent),
    {
        let started_dt = OffsetDateTime::now_utc();
        let started_at = format_rfc3339_utc(started_dt)
            .unwrap_or_else(|_| started_dt.unix_timestamp().to_string());

        let total = items.len();
        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        let mut join_set: JoinSet<(usize, TargetCheckOutcome)> = JoinSet::new();

        for (index, item) in items.iter().cloned().enumerate() {
            let runner = self.clone();
            let sem = Arc::clone(&semaphore);
            let task_cancel = cancel.child_token();

            join_set.spawn(async move {
                // セマフォ取得待機中もキャンセルを即座に検知する
                let _permit = tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => {
                        return (index, cancelled_outcome(&item.spec));
                    }
                    permit = sem.acquire_owned() => {
                        match permit {
                            Ok(p) => p,
                            Err(_) => return (index, cancelled_outcome(&item.spec)),
                        }
                    }
                };

                if task_cancel.is_cancelled() {
                    return (index, cancelled_outcome(&item.spec));
                }

                let outcome = runner
                    .check_spec_with_kind(&item.spec, item.kind, task_cancel)
                    .await;
                (index, outcome)
            });
        }

        let mut completed = 0usize;
        let mut ordered: Vec<Option<TargetCheckOutcome>> = vec![None; total];
        while let Some(joined) = join_set.join_next().await {
            if let Ok((idx, outcome)) = joined
                && idx < ordered.len()
            {
                completed += 1;
                on_progress(BatchProgressEvent {
                    completed,
                    total,
                    index: idx,
                    outcome: outcome.clone(),
                });
                ordered[idx] = Some(outcome);
            }
        }

        let outcomes = ordered
            .into_iter()
            .enumerate()
            .map(|(idx, slot)| slot.unwrap_or_else(|| cancelled_outcome(&items[idx].spec)))
            .collect();

        let finished_dt = OffsetDateTime::now_utc();
        let finished_at = format_rfc3339_utc(finished_dt)
            .unwrap_or_else(|_| finished_dt.unix_timestamp().to_string());

        BatchRunReport {
            outcomes,
            cancelled: cancel.is_cancelled(),
            started_at,
            finished_at,
        }
    }

    /// 単一の [`TargetEntry`] をチェックする（全体タイムアウト 1 本・リトライなし・キャンセル対応）。
    pub async fn check_one(
        &self,
        target: &TargetEntry,
        cancel: CancellationToken,
    ) -> TargetCheckOutcome {
        let spec = TargetCheckSpec::from(target);
        self.check_spec_with_kind(&spec, target.kind, cancel).await
    }

    /// 単一の [`TargetCheckSpec`] をチェックする（種別は [`TargetKind::Standard`] 扱い）。
    pub async fn check_spec(
        &self,
        spec: &TargetCheckSpec,
        cancel: CancellationToken,
    ) -> TargetCheckOutcome {
        self.check_spec_with_kind(spec, TargetKind::Standard, cancel)
            .await
    }

    /// 単一の [`TargetCheckSpec`] を指定した [`TargetKind`] のルールでチェックする。
    pub async fn check_spec_with_kind(
        &self,
        spec: &TargetCheckSpec,
        kind: TargetKind,
        cancel: CancellationToken,
    ) -> TargetCheckOutcome {
        if cancel.is_cancelled() {
            return cancelled_outcome(spec);
        }

        let effective_timeout = effective_timeout_for_kind(self.config.timeout, kind);
        let mut stage = AttemptStage::default();

        let timed = {
            let check_future = self.execute_single_attempt(spec, kind, &mut stage);
            tokio::select! {
                biased;
                () = cancel.cancelled() => return cancelled_outcome(spec),
                res = tokio::time::timeout(effective_timeout, check_future) => res,
            }
        };

        match timed {
            Ok(outcome) => outcome,
            Err(_) => {
                if kind == TargetKind::Internal && !stage.used_proxy && !stage.transport_connected {
                    direct_unreachable_outcome(
                        spec,
                        format!(
                            "接続がタイムアウトしました（制限時間: {} 秒）",
                            effective_timeout.as_secs_f64()
                        ),
                    )
                } else {
                    error_outcome(
                        spec,
                        format!(
                            "タイムアウトしました（制限時間: {} 秒）",
                            effective_timeout.as_secs_f64()
                        ),
                    )
                }
            }
        }
    }

    /// リトライなしで 1 回だけ TLS 取得と証明書チェーン検証を実行する。
    async fn execute_single_attempt(
        &self,
        spec: &TargetCheckSpec,
        kind: TargetKind,
        stage: &mut AttemptStage,
    ) -> TargetCheckOutcome {
        let connect_host = spec
            .connect_host_override
            .as_deref()
            .or(self.config.connect_host_override.as_deref())
            .unwrap_or(spec.fqdn.as_str());

        let proxy = match resolve_proxy_from_settings(
            connect_host,
            spec.port,
            &self.config.settings,
            &self.config.proxy_env,
        ) {
            Ok(p) => p,
            Err(err) => return error_outcome(spec, err.to_string()),
        };

        stage.used_proxy = proxy.is_some();

        let mut request = TlsFetchRequest::new(connect_host, spec.port)
            .with_sni(spec.fqdn.clone())
            .with_proxy(proxy);
        request.happy_eyeballs_delay = self.config.happy_eyeballs_delay;

        // 検証なし経路で 1 回のみ接続して DER チェーンを取得し、その後 rustls-webpki + X.509 補助判定で分類する。
        // これにより期限切れ・自己署名・社内 CA・名前不一致でも 1 回の接続・単一タイムアウト予算で詳細情報を得られる。
        let fetch_res = match self
            .fetcher
            .fetch_unverified_with_transport_flag(&request, &mut stage.transport_connected)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                if is_internal_direct_unreachable_error(kind, stage.used_proxy, &err) {
                    return direct_unreachable_outcome(spec, err.to_string());
                }
                return error_outcome(spec, err.to_string());
            }
        };

        let now = OffsetDateTime::now_utc();
        let verification = match &self.config.custom_trust_anchors {
            Some(anchors) => ChainVerifier::verify_with_anchors_at(
                &fetch_res.cert_chain_der,
                &spec.fqdn,
                anchors.as_slice(),
                now,
            ),
            None => ChainVerifier::verify_with_anchors_at(
                &fetch_res.cert_chain_der,
                &spec.fqdn,
                webpki_roots::TLS_SERVER_ROOTS,
                now,
            ),
        };

        let snapshot = verification.to_cert_snapshot(self.config.expiry_thresholds);

        TargetCheckOutcome {
            target_id: spec.target_id.clone(),
            fqdn: spec.fqdn.clone(),
            port: spec.port,
            cancelled: false,
            snapshot: Some(snapshot),
            verification: Some(verification),
            protocol_version: fetch_res.protocol_version,
            cipher_suite: fetch_res.cipher_suite,
        }
    }
}

fn cancelled_outcome(spec: &TargetCheckSpec) -> TargetCheckOutcome {
    TargetCheckOutcome {
        target_id: spec.target_id.clone(),
        fqdn: spec.fqdn.clone(),
        port: spec.port,
        cancelled: true,
        snapshot: None,
        verification: None,
        protocol_version: None,
        cipher_suite: None,
    }
}

fn direct_unreachable_outcome(spec: &TargetCheckSpec, detail: String) -> TargetCheckOutcome {
    let now = OffsetDateTime::now_utc();
    let checked_at =
        format_rfc3339_utc(now).unwrap_or_else(|_| now.unix_timestamp().to_string());
    let snapshot = CertSnapshot {
        checked_at,
        status: CheckStatus::DirectUnreachable,
        chain_verified: None,
        error_message: Some(format!("直接取得不可（CTのみ）: {detail}")),
        ..Default::default()
    };

    TargetCheckOutcome {
        target_id: spec.target_id.clone(),
        fqdn: spec.fqdn.clone(),
        port: spec.port,
        cancelled: false,
        snapshot: Some(snapshot),
        verification: None,
        protocol_version: None,
        cipher_suite: None,
    }
}

fn error_outcome(spec: &TargetCheckSpec, message: String) -> TargetCheckOutcome {
    let now = OffsetDateTime::now_utc();
    let checked_at =
        format_rfc3339_utc(now).unwrap_or_else(|_| now.unix_timestamp().to_string());
    let snapshot = CertSnapshot {
        checked_at,
        status: CheckStatus::Error,
        chain_verified: Some(false),
        error_message: Some(message),
        ..Default::default()
    };

    TargetCheckOutcome {
        target_id: spec.target_id.clone(),
        fqdn: spec.fqdn.clone(),
        port: spec.port,
        cancelled: false,
        snapshot: Some(snapshot),
        verification: None,
        protocol_version: None,
        cipher_suite: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_verify::ChainVerifyReason;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::ServerConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::Duration as TimeDuration;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn spawn_local_tls_server(
        cert_chain: Vec<Vec<u8>>,
        key_der: Vec<u8>,
        accept_delay: Duration,
        in_flight_counter: Option<(Arc<AtomicUsize>, Arc<AtomicUsize>)>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let provider = crate::tls_fetch::ring_crypto_provider();
        let certs: Vec<CertificateDer<'static>> =
            cert_chain.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::try_from(key_der).unwrap();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let port = std_listener.local_addr().unwrap().port();
        let listener = TcpListener::from_std(std_listener).unwrap();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let counter = in_flight_counter.clone();
                tokio::spawn(async move {
                    if let Some((cur, max)) = &counter {
                        let now_active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                        max.fetch_max(now_active, Ordering::SeqCst);
                    }
                    if !accept_delay.is_zero() {
                        tokio::time::sleep(accept_delay).await;
                    }
                    let _ = acc.accept(stream).await;
                    if let Some((cur, _)) = &counter {
                        cur.fetch_sub(1, Ordering::SeqCst);
                    }
                });
            }
        });

        (port, handle)
    }

    #[tokio::test]
    async fn runner_checks_local_server_and_classifies_trusted_and_self_signed() {
        let now = OffsetDateTime::now_utc();

        // 1. 信頼済み CA + リーフ証明書
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "Local Test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca_params.not_before = now - TimeDuration::days(10);
        ca_params.not_after = now + TimeDuration::days(365);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let anchor = webpki::anchor_from_trusted_cert(&CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap()
            .to_owned();

        let mut leaf_params = CertificateParams::new(vec!["trusted.local".to_string()]).unwrap();
        leaf_params.distinguished_name.push(DnType::CommonName, "trusted.local");
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.not_before = now - TimeDuration::days(1);
        leaf_params.not_after = now + TimeDuration::days(60);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let (trusted_port, h1) = spawn_local_tls_server(
            vec![leaf_cert.der().to_vec()],
            leaf_key.serialize_der(),
            Duration::ZERO,
            None,
        );

        // 2. 自己署名証明書サーバー
        let mut self_params = CertificateParams::new(vec!["self.local".to_string()]).unwrap();
        self_params.distinguished_name.push(DnType::CommonName, "self.local");
        self_params.not_before = now - TimeDuration::days(1);
        self_params.not_after = now + TimeDuration::days(60);
        let self_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let self_cert = self_params.self_signed(&self_key).unwrap();

        let (self_port, h2) = spawn_local_tls_server(
            vec![self_cert.der().to_vec()],
            self_key.serialize_der(),
            Duration::ZERO,
            None,
        );

        let runner = CheckRunner::new(RunnerConfig {
            custom_trust_anchors: Some(Arc::new(vec![anchor])),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });

        let specs = vec![
            TargetCheckSpec {
                target_id: "t-1".into(),
                fqdn: "trusted.local".into(),
                port: trusted_port,
                connect_host_override: Some("127.0.0.1".into()),
            },
            TargetCheckSpec {
                target_id: "t-2".into(),
                fqdn: "self.local".into(),
                port: self_port,
                connect_host_override: Some("127.0.0.1".into()),
            },
        ];

        let report = runner.run_specs(&specs, CancellationToken::new()).await;
        assert!(!report.cancelled);
        assert_eq!(report.outcomes.len(), 2);

        let o1 = &report.outcomes[0];
        assert_eq!(o1.target_id, "t-1");
        assert!(!o1.cancelled);
        assert_eq!(o1.snapshot.as_ref().unwrap().status, CheckStatus::Ok);
        assert_eq!(o1.snapshot.as_ref().unwrap().chain_verified, Some(true));

        let o2 = &report.outcomes[1];
        assert_eq!(o2.target_id, "t-2");
        assert!(!o2.cancelled);
        assert_eq!(o2.snapshot.as_ref().unwrap().status, CheckStatus::Error);
        assert_eq!(
            o2.verification.as_ref().unwrap().reason,
            ChainVerifyReason::SelfSigned
        );

        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn runner_enforces_concurrency_limit_via_semaphore() {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(vec!["conc.local".to_string()]).unwrap();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(30);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();

        let current = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let (port, handle) = spawn_local_tls_server(
            vec![cert.der().to_vec()],
            key.serialize_der(),
            Duration::from_millis(60),
            Some((Arc::clone(&current), Arc::clone(&max_seen))),
        );

        let runner = CheckRunner::new(RunnerConfig {
            max_concurrency: 2,
            timeout: Duration::from_secs(5),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });

        let specs: Vec<TargetCheckSpec> = (0..6)
            .map(|i| TargetCheckSpec {
                target_id: format!("t-{i}"),
                fqdn: "conc.local".into(),
                port,
                connect_host_override: Some("127.0.0.1".into()),
            })
            .collect();

        let report = runner.run_specs(&specs, CancellationToken::new()).await;
        assert_eq!(report.outcomes.len(), 6);
        assert!(
            max_seen.load(Ordering::SeqCst) <= 2,
            "concurrency exceeded limit: {}",
            max_seen.load(Ordering::SeqCst)
        );
        handle.abort();
    }

    #[tokio::test]
    async fn runner_applies_single_timeout_and_propagates_cancellation() {
        // 応答を返さないローカル TCP リスナー（接続は受けるが TLS ハンドシェイクを進めない）
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stall_listener.accept().await {
                held.push(stream);
            }
        });

        // 1. 単一タイムアウト検証
        let runner_timeout = CheckRunner::new(RunnerConfig {
            timeout: Duration::from_millis(120),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });
        let spec = TargetCheckSpec {
            target_id: "stall-1".into(),
            fqdn: "stall.local".into(),
            port: stall_port,
            connect_host_override: Some("127.0.0.1".into()),
        };
        let timed_out = runner_timeout
            .check_spec(&spec, CancellationToken::new())
            .await;
        assert!(!timed_out.cancelled);
        let snap = timed_out.snapshot.expect("error snapshot on timeout");
        assert_eq!(snap.status, CheckStatus::Error);
        assert!(snap.error_message.as_deref().unwrap().contains("タイムアウト"));

        // 2. キャンセル伝播検証（セマフォ待機中 + 実行中タスクの両方が即座に中断される）
        let runner_cancel = CheckRunner::new(RunnerConfig {
            max_concurrency: 1,
            timeout: Duration::from_secs(10),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });
        let token = CancellationToken::new();
        let token_trigger = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            token_trigger.cancel();
        });

        let specs = vec![
            spec.clone(),
            TargetCheckSpec {
                target_id: "stall-2".into(),
                ..spec
            },
        ];
        let start = std::time::Instant::now();
        let report = runner_cancel.run_specs(&specs, token).await;
        assert!(report.cancelled);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "cancellation took too long: {:?}",
            start.elapsed()
        );
        assert!(report.outcomes.iter().all(|o| o.cancelled && o.snapshot.is_none()));

        stall_task.abort();
    }

    #[tokio::test]
    async fn runner_default_concurrency_is_10_and_performs_no_retries() {
        assert_eq!(RunnerConfig::default().max_concurrency, 10);

        // 接続を受けたら即切断するサーバー（リトライしないため接続回数は必ず 1 回）
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_server = Arc::clone(&attempts);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                attempts_server.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });

        let runner = CheckRunner::new(RunnerConfig {
            timeout: Duration::from_secs(2),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });
        let spec = TargetCheckSpec {
            target_id: "no-retry".into(),
            fqdn: "noretry.local".into(),
            port,
            connect_host_override: Some("127.0.0.1".into()),
        };
        let outcome = runner.check_spec(&spec, CancellationToken::new()).await;
        assert_eq!(outcome.snapshot.unwrap().status, CheckStatus::Error);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        server.abort();
    }

    #[tokio::test]
    async fn runner_progress_sink_emits_for_every_item_and_preserves_completed_on_cancel() {
        let now = OffsetDateTime::now_utc();
        let mut params = CertificateParams::new(vec!["prog.local".to_string()]).unwrap();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(45);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();

        let (live_port, live_handle) = spawn_local_tls_server(
            vec![cert.der().to_vec()],
            key.serialize_der(),
            Duration::ZERO,
            None,
        );

        // 1. 通常実行: 進捗が全件数どおり 1..=N で届くこと
        let runner = CheckRunner::new(RunnerConfig {
            max_concurrency: 2,
            timeout: Duration::from_secs(5),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });
        let specs: Vec<TargetCheckSpec> = (0..4)
            .map(|i| TargetCheckSpec {
                target_id: format!("p-{i}"),
                fqdn: "prog.local".into(),
                port: live_port,
                connect_host_override: Some("127.0.0.1".into()),
            })
            .collect();

        let mut events = Vec::new();
        let report = runner
            .run_specs_with_progress(&specs, CancellationToken::new(), |ev| events.push(ev))
            .await;
        assert!(!report.cancelled);
        assert_eq!(report.outcomes.len(), 4);
        assert_eq!(events.len(), 4);
        for (i, ev) in events.iter().enumerate() {
            assert_eq!(ev.completed, i + 1);
            assert_eq!(ev.total, 4);
            assert!(!ev.outcome.cancelled);
            assert_eq!(ev.outcome.target_id, format!("p-{}", ev.index));
            assert!(ev.outcome.snapshot.is_some());
        }
        let mut seen_indices: Vec<usize> = events.iter().map(|e| e.index).collect();
        seen_indices.sort_unstable();
        assert_eq!(seen_indices, vec![0, 1, 2, 3]);

        // 2. 途中キャンセル: 1 件目完了直後にキャンセルし、完了分が保持され未実行分は未確認相当（cancelled=true, snapshot=None）になること
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_port = stall_listener.local_addr().unwrap().port();
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = stall_listener.accept().await {
                held.push(stream);
            }
        });

        let seq_runner = CheckRunner::new(RunnerConfig {
            max_concurrency: 1,
            timeout: Duration::from_secs(10),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });
        let cancel = CancellationToken::new();
        let cancel_on_first = cancel.clone();
        let mixed_specs = vec![
            TargetCheckSpec {
                target_id: "fast-done".into(),
                fqdn: "prog.local".into(),
                port: live_port,
                connect_host_override: Some("127.0.0.1".into()),
            },
            TargetCheckSpec {
                target_id: "slow-1".into(),
                fqdn: "stall.local".into(),
                port: stall_port,
                connect_host_override: Some("127.0.0.1".into()),
            },
            TargetCheckSpec {
                target_id: "slow-2".into(),
                fqdn: "stall.local".into(),
                port: stall_port,
                connect_host_override: Some("127.0.0.1".into()),
            },
        ];

        let mut cancel_events = Vec::new();
        let cancelled_report = seq_runner
            .run_specs_with_progress(&mixed_specs, cancel, |ev| {
                if ev.index == 0 && !ev.outcome.cancelled {
                    cancel_on_first.cancel();
                }
                cancel_events.push(ev);
            })
            .await;

        assert!(cancelled_report.cancelled);
        assert_eq!(cancelled_report.outcomes.len(), 3);
        assert_eq!(cancel_events.len(), 3);
        // 完了済みの 1 件目はスナップショットが保持されている
        assert!(!cancelled_report.outcomes[0].cancelled);
        assert!(cancelled_report.outcomes[0].snapshot.is_some());
        // 中止された残りは未確認相当（cancelled=true, snapshot=None）
        assert!(cancelled_report.outcomes[1].cancelled);
        assert!(cancelled_report.outcomes[1].snapshot.is_none());
        assert!(cancelled_report.outcomes[2].cancelled);
        assert!(cancelled_report.outcomes[2].snapshot.is_none());

        live_handle.abort();
        stall_task.abort();
    }

    #[test]
    fn effective_timeout_caps_internal_targets_at_3_seconds_and_keeps_others() {
        // 内部種別は min(base, 3秒)
        assert_eq!(
            effective_timeout_for_kind(Duration::from_secs(10), TargetKind::Internal),
            Duration::from_secs(3)
        );
        assert_eq!(
            effective_timeout_for_kind(Duration::from_secs(3), TargetKind::Internal),
            Duration::from_secs(3)
        );
        assert_eq!(
            effective_timeout_for_kind(Duration::from_millis(1500), TargetKind::Internal),
            Duration::from_millis(1500)
        );

        // 通常・Cloudflare 配下は全体設定のタイムアウトをそのまま維持
        assert_eq!(
            effective_timeout_for_kind(Duration::from_secs(10), TargetKind::Standard),
            Duration::from_secs(10)
        );
        assert_eq!(
            effective_timeout_for_kind(Duration::from_secs(10), TargetKind::Cloudflare),
            Duration::from_secs(10)
        );
    }

    #[test]
    fn internal_unreachable_error_classification_respects_kind_and_proxy_boundary() {
        let dns_err = TlsFetchError::DnsResolution {
            host: "internal.corp.local".into(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "nxdomain"),
        };
        let tcp_err = TlsFetchError::TcpConnect {
            host: "10.0.0.10".into(),
            port: 443,
            detail: "connection refused".into(),
        };
        let proxy_err = TlsFetchError::ProxyConnectFailed {
            status_line: "HTTP/1.1 502 Bad Gateway".into(),
            detail: "proxy failed".into(),
        };
        let tls_err = TlsFetchError::TlsHandshakeFailed("unexpected eof".into());

        // 内部 + 直接接続 -> DNS/TCP 失敗は直接取得不可（CTのみ）
        assert!(is_internal_direct_unreachable_error(
            TargetKind::Internal,
            false,
            &dns_err
        ));
        assert!(is_internal_direct_unreachable_error(
            TargetKind::Internal,
            false,
            &tcp_err
        ));
        // TLS ハンドシェイク異常は到達後のエラー扱い
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Internal,
            false,
            &tls_err
        ));
        // プロキシ経由時は無理に不達分類しない
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Internal,
            true,
            &dns_err
        ));
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Internal,
            true,
            &tcp_err
        ));
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Internal,
            true,
            &proxy_err
        ));
        // 通常・Cloudflare 配下は従来どおりエラー扱い
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Standard,
            false,
            &dns_err
        ));
        assert!(!is_internal_direct_unreachable_error(
            TargetKind::Cloudflare,
            false,
            &tcp_err
        ));
    }

    #[tokio::test]
    async fn internal_target_unreachable_returns_direct_unreachable_while_standard_and_cf_return_error() {
        // 閉じているローカルポートを用意して確実に TCP 接続不可を再現
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let runner = CheckRunner::new(RunnerConfig {
            timeout: Duration::from_secs(5),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });

        let mut internal_entry = TargetEntry::new("t-int", "127.0.0.1");
        internal_entry.port = closed_port;
        internal_entry.kind = TargetKind::Internal;

        let mut standard_entry = TargetEntry::new("t-std", "127.0.0.1");
        standard_entry.port = closed_port;
        standard_entry.kind = TargetKind::Standard;

        let mut cf_entry = TargetEntry::new("t-cf", "127.0.0.1");
        cf_entry.port = closed_port;
        cf_entry.kind = TargetKind::Cloudflare;

        let mut progress_count = 0usize;
        let report = runner
            .run_batch_with_progress(
                &[internal_entry, standard_entry, cf_entry],
                CancellationToken::new(),
                |ev| {
                    progress_count += 1;
                    assert_eq!(ev.completed, progress_count);
                    assert_eq!(ev.total, 3);
                },
            )
            .await;

        assert_eq!(progress_count, 3);
        assert_eq!(report.outcomes.len(), 3);

        // 内部種別の TCP 接続不可 -> DirectUnreachable（直接取得不可（CTのみ））
        let int_out = &report.outcomes[0];
        assert!(int_out.is_direct_unreachable());
        let int_snap = int_out.snapshot.as_ref().unwrap();
        assert_eq!(int_snap.status, CheckStatus::DirectUnreachable);
        assert!(int_snap
            .error_message
            .as_deref()
            .unwrap()
            .contains("直接取得不可（CTのみ）"));

        // 通常・Cloudflare 配下は変わらず Error
        assert!(!report.outcomes[1].is_direct_unreachable());
        assert_eq!(
            report.outcomes[1].snapshot.as_ref().unwrap().status,
            CheckStatus::Error
        );
        assert!(!report.outcomes[2].is_direct_unreachable());
        assert_eq!(
            report.outcomes[2].snapshot.as_ref().unwrap().status,
            CheckStatus::Error
        );
    }

    #[tokio::test]
    async fn internal_target_reachable_tls_anomalies_are_classified_via_chain_verify() {
        let now = OffsetDateTime::now_utc();

        // 1. 自己署名証明書サーバー
        let mut self_params = CertificateParams::new(vec!["self.corp.local".to_string()]).unwrap();
        self_params
            .distinguished_name
            .push(DnType::CommonName, "self.corp.local");
        self_params.not_before = now - TimeDuration::days(1);
        self_params.not_after = now + TimeDuration::days(60);
        let self_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let self_cert = self_params.self_signed(&self_key).unwrap();
        let (self_port, h_self) = spawn_local_tls_server(
            vec![self_cert.der().to_vec()],
            self_key.serialize_der(),
            Duration::ZERO,
            None,
        );

        // 2. 期限切れ証明書サーバー（信頼済み CA 発行だが期限切れ）
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Internal Test Root");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        ca_params.not_before = now - TimeDuration::days(365);
        ca_params.not_after = now + TimeDuration::days(365);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let anchor = webpki::anchor_from_trusted_cert(&CertificateDer::from(ca_cert.der().to_vec()))
            .unwrap()
            .to_owned();

        let mut exp_params = CertificateParams::new(vec!["expired.corp.local".to_string()]).unwrap();
        exp_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        exp_params.not_before = now - TimeDuration::days(60);
        exp_params.not_after = now - TimeDuration::days(2);
        let exp_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let exp_cert = exp_params.signed_by(&exp_key, &ca_cert, &ca_key).unwrap();
        let (exp_port, h_exp) = spawn_local_tls_server(
            vec![exp_cert.der().to_vec()],
            exp_key.serialize_der(),
            Duration::ZERO,
            None,
        );

        // 3. チェーン不備（中間証明書未送信）
        let mut inter_params = CertificateParams::default();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "Internal Test Inter");
        inter_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        inter_params.not_before = now - TimeDuration::days(30);
        inter_params.not_after = now + TimeDuration::days(300);
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let inter_cert = inter_params
            .signed_by(&inter_key, &ca_cert, &ca_key)
            .unwrap();

        let mut inc_params =
            CertificateParams::new(vec!["incomplete.corp.local".to_string()]).unwrap();
        inc_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        inc_params.not_before = now - TimeDuration::days(1);
        inc_params.not_after = now + TimeDuration::days(60);
        let inc_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let inc_cert = inc_params
            .signed_by(&inc_key, &inter_cert, &inter_key)
            .unwrap();
        let (inc_port, h_inc) = spawn_local_tls_server(
            vec![inc_cert.der().to_vec()],
            inc_key.serialize_der(),
            Duration::ZERO,
            None,
        );

        let runner = CheckRunner::new(RunnerConfig {
            timeout: Duration::from_secs(10),
            custom_trust_anchors: Some(Arc::new(vec![anchor])),
            proxy_env: ProxyEnv::default(),
            ..Default::default()
        });

        let out_self = runner
            .check_spec_with_kind(
                &TargetCheckSpec {
                    target_id: "i-self".into(),
                    fqdn: "self.corp.local".into(),
                    port: self_port,
                    connect_host_override: Some("127.0.0.1".into()),
                },
                TargetKind::Internal,
                CancellationToken::new(),
            )
            .await;
        assert!(!out_self.is_direct_unreachable());
        assert_eq!(
            out_self.snapshot.as_ref().unwrap().status,
            CheckStatus::Error
        );
        assert_eq!(
            out_self.verification.as_ref().unwrap().reason,
            ChainVerifyReason::SelfSigned
        );

        let out_exp = runner
            .check_spec_with_kind(
                &TargetCheckSpec {
                    target_id: "i-exp".into(),
                    fqdn: "expired.corp.local".into(),
                    port: exp_port,
                    connect_host_override: Some("127.0.0.1".into()),
                },
                TargetKind::Internal,
                CancellationToken::new(),
            )
            .await;
        assert!(!out_exp.is_direct_unreachable());
        assert_eq!(
            out_exp.snapshot.as_ref().unwrap().status,
            CheckStatus::Expired
        );
        assert_eq!(
            out_exp.verification.as_ref().unwrap().reason,
            ChainVerifyReason::Expired
        );

        let out_inc = runner
            .check_spec_with_kind(
                &TargetCheckSpec {
                    target_id: "i-inc".into(),
                    fqdn: "incomplete.corp.local".into(),
                    port: inc_port,
                    connect_host_override: Some("127.0.0.1".into()),
                },
                TargetKind::Internal,
                CancellationToken::new(),
            )
            .await;
        assert!(!out_inc.is_direct_unreachable());
        assert_eq!(
            out_inc.snapshot.as_ref().unwrap().status,
            CheckStatus::Error
        );
        assert_eq!(
            out_inc.verification.as_ref().unwrap().reason,
            ChainVerifyReason::IncompleteChain
        );

        h_self.abort();
        h_exp.abort();
        h_inc.abort();
    }
}
