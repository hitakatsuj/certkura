//! 一括チェック実行・並列制御ランナーモジュール。
//!
//! - セマフォによる同時実行数制限（既定 10 並列）
//! - 接続・HTTP CONNECT・TLS ハンドシェイク・検証全体を通じた 1 本のタイムアウト制御
//! - リトライなし（1 ターゲット 1 試行。アドレスファミリ跨ぎは接続確立内の Happy Eyeballs として処理）
//! - `CancellationToken` による全体キャンセル伝播

use crate::chain_verify::{ChainVerificationResult, ChainVerifier, ExpiryThresholds};
use crate::store::{AppSettings, CertSnapshot, CheckStatus, TargetEntry};
use crate::tls_fetch::{
    resolve_proxy_from_settings, ProxyEnv, TlsFetchRequest, TlsFetcher,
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
        let specs: Vec<TargetCheckSpec> = targets.iter().map(TargetCheckSpec::from).collect();
        self.run_specs(&specs, cancel).await
    }

    /// 複数の [`TargetCheckSpec`] に対して並列チェックを実行し、入力順の結果を返す。
    pub async fn run_specs(
        &self,
        specs: &[TargetCheckSpec],
        cancel: CancellationToken,
    ) -> BatchRunReport {
        let started_dt = OffsetDateTime::now_utc();
        let started_at = format_rfc3339_utc(started_dt)
            .unwrap_or_else(|_| started_dt.unix_timestamp().to_string());

        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency));
        let mut join_set: JoinSet<(usize, TargetCheckOutcome)> = JoinSet::new();

        for (index, spec) in specs.iter().cloned().enumerate() {
            let runner = self.clone();
            let sem = Arc::clone(&semaphore);
            let task_cancel = cancel.child_token();

            join_set.spawn(async move {
                // セマフォ取得待機中もキャンセルを即座に検知する
                let _permit = tokio::select! {
                    biased;
                    () = task_cancel.cancelled() => {
                        return (index, cancelled_outcome(&spec));
                    }
                    permit = sem.acquire_owned() => {
                        match permit {
                            Ok(p) => p,
                            Err(_) => return (index, cancelled_outcome(&spec)),
                        }
                    }
                };

                if task_cancel.is_cancelled() {
                    return (index, cancelled_outcome(&spec));
                }

                let outcome = runner.check_spec(&spec, task_cancel).await;
                (index, outcome)
            });
        }

        let mut ordered: Vec<Option<TargetCheckOutcome>> = vec![None; specs.len()];
        while let Some(joined) = join_set.join_next().await {
            if let Ok((idx, outcome)) = joined
                && idx < ordered.len()
            {
                ordered[idx] = Some(outcome);
            }
        }

        let outcomes = ordered
            .into_iter()
            .enumerate()
            .map(|(idx, slot)| slot.unwrap_or_else(|| cancelled_outcome(&specs[idx])))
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
        self.check_spec(&spec, cancel).await
    }

    /// 単一の [`TargetCheckSpec`] をチェックする。
    pub async fn check_spec(
        &self,
        spec: &TargetCheckSpec,
        cancel: CancellationToken,
    ) -> TargetCheckOutcome {
        if cancel.is_cancelled() {
            return cancelled_outcome(spec);
        }

        let check_future = self.execute_single_attempt(spec);

        tokio::select! {
            biased;
            () = cancel.cancelled() => cancelled_outcome(spec),
            timed = tokio::time::timeout(self.config.timeout, check_future) => {
                match timed {
                    Ok(outcome) => outcome,
                    Err(_) => error_outcome(
                        spec,
                        format!(
                            "タイムアウトしました（制限時間: {} 秒）",
                            self.config.timeout.as_secs_f64()
                        ),
                    ),
                }
            }
        }
    }

    /// リトライなしで 1 回だけ TLS 取得と証明書チェーン検証を実行する。
    async fn execute_single_attempt(&self, spec: &TargetCheckSpec) -> TargetCheckOutcome {
        let connect_host = spec
            .connect_host_override
            .as_deref()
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

        let mut request = TlsFetchRequest::new(connect_host, spec.port)
            .with_sni(spec.fqdn.clone())
            .with_proxy(proxy);
        request.happy_eyeballs_delay = self.config.happy_eyeballs_delay;

        // 検証なし経路で 1 回のみ接続して DER チェーンを取得し、その後 rustls-webpki + X.509 補助判定で分類する。
        // これにより期限切れ・自己署名・社内 CA・名前不一致でも 1 回の接続・単一タイムアウト予算で詳細情報を得られる。
        let fetch_res = match self.fetcher.fetch_unverified(&request).await {
            Ok(res) => res,
            Err(err) => return error_outcome(spec, err.to_string()),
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
}
