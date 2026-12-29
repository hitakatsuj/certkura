//! crt.sh HTTP クライアント・グローバルレート制御・キャッシュ統合照合フロー。
//!
//! - 照会 URL: `https://crt.sh/?q=<FQDN>&output=json&exclude=expired`
//! - 通信経路: 既存の [`resolve_proxy_with_credentials`]（手動プロキシ＋資格情報ストア＋環境変数）を利用し、
//!   プロキシ未設定時は直接接続する
//! - レート制御: グローバルに 1 リクエスト / 1.5 秒（直列化）
//! - タイムアウト: 60 秒・リトライなし
//! - 応答サイズ上限: 10 MiB（ストリーム読み込み中に上限超過で即中断）
//! - User-Agent: `CertKura/<version>`
//! - テスト可能性: HTTP 取得境界を [`CtHttpTransport`] トレイトで分離し、単体テストでモック差し替え可能にする

use crate::credentials::{default_credential_store, ProxyCredentialStore};
use crate::ct::cache::CtCacheRepository;
use crate::ct::extract::{check_ct_eligibility, deduplicate_raw_candidates, extract_ct_result};
use crate::ct::models::{
    CtCacheMetadata, CtEligibility, CtLookupResult, DirectCertIdentity,
};
use crate::ct::parser::{
    normalize_fqdn, parse_crt_sh_http_response, CtParseError, ParsedCrtShResponse,
    MAX_RESPONSE_BYTES,
};
use crate::store::{AppSettings, TargetEntry};
use crate::tls_fetch::{resolve_proxy_with_credentials, ProxyEnv, ResolvedProxy};
use crate::x509::format_rfc3339_utc;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::{Mutex, MutexGuard};
use tokio::time::Instant;

/// crt.sh への既定 HTTP タイムアウト（60 秒・リトライなし）。
pub const DEFAULT_CT_TIMEOUT: Duration = Duration::from_secs(60);
/// crt.sh へのグローバルレート制御間隔（1 リクエスト / 1.5 秒）。
pub const DEFAULT_RATE_LIMIT_INTERVAL: Duration = Duration::from_millis(1500);
/// crt.sh のホスト名（プロキシ解決用）。
pub const CRT_SH_HOST: &str = "crt.sh";
/// crt.sh の HTTPS ポート番号（プロキシ解決用）。
pub const CRT_SH_PORT: u16 = 443;

/// `User-Agent: CertKura/<version>` 文字列を返す。
pub fn certkura_user_agent() -> String {
    format!("CertKura/{}", env!("CARGO_PKG_VERSION"))
}

/// FQDN から crt.sh 照会 URL（`https://crt.sh/?q=<FQDN>&output=json&exclude=expired`）を構築する。
pub fn build_crt_sh_url(fqdn: &str) -> String {
    let normalized = normalize_fqdn(fqdn);
    let encoded = percent_encode_query_component(&normalized);
    format!("https://crt.sh/?q={encoded}&output=json&exclude=expired")
}

fn percent_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// crt.sh 取得エラー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtFetchError {
    /// プロキシ設定解決・構築に失敗。
    ProxyConfig(String),
    /// HTTP クライアント初期化に失敗。
    ClientBuild(String),
    /// タイムアウト。
    Timeout(String),
    /// ネットワーク・TLS・HTTP 転送エラー。
    Network(String),
    /// 応答サイズが上限（10 MiB）を超過したため読み込み途中で中断。
    ResponseTooLarge { limit: usize },
    /// 応答の検証・パースに失敗（HTTP 非 200・HTML・0 バイト・不正 JSON 等）。
    Parse(CtParseError),
}

impl fmt::Display for CtFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProxyConfig(msg) => write!(f, "プロキシ設定エラー: {msg}"),
            Self::ClientBuild(msg) => write!(f, "HTTP クライアント初期化に失敗しました: {msg}"),
            Self::Timeout(msg) => write!(f, "crt.sh 照会がタイムアウトしました: {msg}"),
            Self::Network(msg) => write!(f, "crt.sh への通信に失敗しました: {msg}"),
            Self::ResponseTooLarge { limit } => {
                write!(
                    f,
                    "crt.sh の応答サイズが上限 ({limit} バイト) を超えたため中断しました"
                )
            }
            Self::Parse(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CtFetchError {}

impl From<CtParseError> for CtFetchError {
    fn from(value: CtParseError) -> Self {
        match value {
            CtParseError::ResponseTooLarge { limit } => Self::ResponseTooLarge { limit },
            other => Self::Parse(other),
        }
    }
}

/// グローバルレート制御器（1 リクエスト / 1.5 秒・直列化）。
///
/// [`GlobalRateLimiter::acquire`] が返す [`RateLimitPermit`] をリクエスト完了まで保持することで、
/// 並列呼び出しを直列化しつつ、前回開始時刻から最低 `min_interval` 以上の間隔を保証する。
#[derive(Debug)]
pub struct GlobalRateLimiter {
    min_interval: Duration,
    last_started: Mutex<Option<Instant>>,
}

/// レート制御の直列化許可トークン（ドロップされるまで次のリクエストを待機させる）。
pub struct RateLimitPermit<'a> {
    _guard: MutexGuard<'a, Option<Instant>>,
}

impl GlobalRateLimiter {
    /// プロセス全体で共有される既定（1.5 秒間隔）のレート制御器を取得する。
    pub fn global() -> Arc<Self> {
        static GLOBAL: OnceLock<Arc<GlobalRateLimiter>> = OnceLock::new();
        Arc::clone(GLOBAL.get_or_init(|| Arc::new(Self::new(DEFAULT_RATE_LIMIT_INTERVAL))))
    }

    /// 任意の最小間隔でレート制御器を作成する（テスト用）。
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_started: Mutex::new(None),
        }
    }

    /// 設定されている最小間隔を返す。
    pub fn min_interval(&self) -> Duration {
        self.min_interval
    }

    /// 次のリクエスト送信権を取得する（必要なら `min_interval` を満たすまで待機）。
    pub async fn acquire(&self) -> RateLimitPermit<'_> {
        let mut guard = self.last_started.lock().await;
        if let Some(prev) = *guard {
            let elapsed = prev.elapsed();
            if elapsed < self.min_interval {
                tokio::time::sleep(self.min_interval - elapsed).await;
            }
        }
        *guard = Some(Instant::now());
        RateLimitPermit { _guard: guard }
    }
}

/// 差し替え可能な HTTP トランスポートへのリクエスト記述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtHttpRequest {
    /// 照会 URL（`https://crt.sh/?q=<FQDN>&output=json&exclude=expired`）。
    pub url: String,
    /// 正規化済み対象 FQDN。
    pub fqdn: String,
    /// 付与する `User-Agent` ヘッダ値（`CertKura/<version>`）。
    pub user_agent: String,
    /// タイムアウト（既定 60 秒）。
    pub timeout: Duration,
    /// 応答サイズ上限（バイト、既定 10 MiB）。
    pub max_response_bytes: usize,
    /// 解決済みプロキシ設定（`None` の場合は直接接続）。
    pub proxy: Option<ResolvedProxy>,
}

/// 差し替え可能な HTTP トランスポートからの応答。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtHttpResponse {
    /// HTTP ステータスコード。
    pub status_code: u16,
    /// `Content-Type` ヘッダ値（存在する場合）。
    pub content_type: Option<String>,
    /// 受信した生ボディバイト列。
    pub body: Vec<u8>,
}

/// crt.sh HTTP 取得の差し替え境界トレイト。
pub trait CtHttpTransport: Send + Sync {
    /// 指定された HTTP リクエストを実行し、ステータス・ヘッダ・ボディを返す。
    fn fetch<'a>(
        &'a self,
        request: &'a CtHttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CtHttpResponse, CtFetchError>> + Send + 'a>>;
}

/// チャンク列を上限バイト数以内でバッファへ追記するヘルパー（ストリーム上限中断の共通実装）。
pub fn append_chunk_with_limit(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    limit: usize,
) -> Result<(), CtFetchError> {
    if buf.len().saturating_add(chunk.len()) > limit {
        return Err(CtFetchError::ResponseTooLarge { limit });
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// チャンク反復子を上限サイズ付きで読み込み、上限超過時点で即中断するヘルパー（テスト検証用）。
pub fn collect_chunks_with_limit<I, B>(chunks: I, limit: usize) -> Result<Vec<u8>, CtFetchError>
where
    I: IntoIterator<Item = B>,
    B: AsRef<[u8]>,
{
    let mut buf = Vec::new();
    for chunk in chunks {
        append_chunk_with_limit(&mut buf, chunk.as_ref(), limit)?;
    }
    Ok(buf)
}

/// `ResolvedProxy` から `reqwest::Proxy` を構築する。
pub fn build_reqwest_proxy(resolved: &ResolvedProxy) -> Result<reqwest::Proxy, CtFetchError> {
    let proxy_url = if resolved.host.contains(':') {
        format!("http://[{}]:{}", resolved.host, resolved.port)
    } else {
        format!("http://{}:{}", resolved.host, resolved.port)
    };

    let mut proxy = reqwest::Proxy::all(&proxy_url)
        .map_err(|_| CtFetchError::ProxyConfig("プロキシのアドレス形式が不正です".to_string()))?;

    if let Some(username) = &resolved.username {
        let password = resolved.password.as_deref().unwrap_or("");
        proxy = proxy.basic_auth(username, password);
    }

    Ok(proxy)
}

#[allow(deprecated)]
fn ensure_rustls_ring_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// `reqwest`（rustls + ring）による本番用 crt.sh HTTP トランスポート。
#[derive(Debug, Default, Clone)]
pub struct ReqwestCtTransport;

impl ReqwestCtTransport {
    /// 新しい `ReqwestCtTransport` を作成する。
    pub fn new() -> Self {
        Self
    }

    /// リクエスト仕様（タイムアウト・User-Agent・プロキシ）に応じた `reqwest::Client` を構築する。
    pub fn build_client(&self, request: &CtHttpRequest) -> Result<reqwest::Client, CtFetchError> {
        ensure_rustls_ring_provider();

        // プロキシ解決は `tls_fetch` の優先順位（手動プロキシ > NO_PROXY > HTTPS_PROXY > HTTP_PROXY）
        // に一元化するため、reqwest 独自の自動プロキシ検出を無効化して明示指定する。
        let mut builder = reqwest::Client::builder()
            .timeout(request.timeout)
            .user_agent(&request.user_agent)
            .no_proxy();

        if let Some(resolved) = &request.proxy {
            let proxy = build_reqwest_proxy(resolved)?;
            builder = builder.proxy(proxy);
        }

        builder
            .build()
            .map_err(|_| CtFetchError::ClientBuild("HTTP クライアントの初期化に失敗しました".to_string()))
    }
}

fn describe_reqwest_error_ja(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "応答が制限時間内に返りませんでした"
    } else if err.is_connect() {
        "crt.sh へ接続できませんでした（ネットワークまたはプロキシ設定を確認してください）"
    } else if err.is_body() || err.is_decode() {
        "応答データの受信中に通信が中断されました"
    } else if err.is_redirect() {
        "リダイレクト処理に失敗しました"
    } else {
        "通信中にエラーが発生しました（ネットワークまたはプロキシ設定を確認してください）"
    }
}

impl CtHttpTransport for ReqwestCtTransport {
    fn fetch<'a>(
        &'a self,
        request: &'a CtHttpRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CtHttpResponse, CtFetchError>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.build_client(request)?;

            let mut response = client.get(&request.url).send().await.map_err(|e| {
                let detail = describe_reqwest_error_ja(&e).to_string();
                if e.is_timeout() {
                    CtFetchError::Timeout(detail)
                } else {
                    CtFetchError::Network(detail)
                }
            })?;

            let status_code = response.status().as_u16();
            let content_type = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);

            // Content-Length が事前に上限を超えていれば読み込まず即中断
            if let Some(len) = response.content_length()
                && len > request.max_response_bytes as u64
            {
                return Err(CtFetchError::ResponseTooLarge {
                    limit: request.max_response_bytes,
                });
            }

            // チャンク単位で読み込み、途中で上限を超えたら即中断（リトライなし）
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| {
                let detail = describe_reqwest_error_ja(&e).to_string();
                if e.is_timeout() {
                    CtFetchError::Timeout(detail)
                } else {
                    CtFetchError::Network(detail)
                }
            })? {
                append_chunk_with_limit(&mut body, &chunk, request.max_response_bytes)?;
            }

            Ok(CtHttpResponse {
                status_code,
                content_type,
                body,
            })
        })
    }
}

/// 対象 1 件の CT 照合パラメータ。
pub struct CtLookupParams<'a> {
    /// 照合対象エントリ。
    pub target: &'a TargetEntry,
    /// アプリ設定（CT マスタースイッチ・同意状態・キャッシュ保持日数・手動プロキシ）。
    pub settings: &'a AppSettings,
    /// プロキシ環境変数スナップショット。
    pub proxy_env: &'a ProxyEnv,
    /// プロキシ資格情報ストア。
    pub credentials: &'a dyn ProxyCredentialStore,
    /// CT キャッシュリポジトリ（`ct-cache.json`）。
    pub cache: &'a CtCacheRepository,
    /// 直接取得済み証明書の識別子（未取得・不達時は `None`）。
    pub direct_cert: Option<&'a DirectCertIdentity>,
    /// 強制再照会フラグ（`true` の場合は有効キャッシュがあっても再照会する）。
    pub force_refresh: bool,
    /// 判定基準時刻（UTC）。
    pub now: OffsetDateTime,
}

/// crt.sh 照合・レート制御・キャッシュ統合クライアント。
#[derive(Clone)]
pub struct CtClient {
    transport: Arc<dyn CtHttpTransport>,
    rate_limiter: Arc<GlobalRateLimiter>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for CtClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CtClient")
            .field("rate_limit_interval", &self.rate_limiter.min_interval())
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl Default for CtClient {
    fn default() -> Self {
        Self::new()
    }
}

impl CtClient {
    /// 既定構成（`ReqwestCtTransport`・グローバル 1.5 秒レート制御・タイムアウト 60 秒・上限 10 MiB）でクライアントを作成する。
    pub fn new() -> Self {
        Self {
            transport: Arc::new(ReqwestCtTransport::new()),
            rate_limiter: GlobalRateLimiter::global(),
            timeout: DEFAULT_CT_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// 任意の [`CtHttpTransport`] を差し替えてクライアントを作成する（既定のグローバルレート制御を使用）。
    pub fn with_transport(transport: Arc<dyn CtHttpTransport>) -> Self {
        Self {
            transport,
            rate_limiter: GlobalRateLimiter::global(),
            timeout: DEFAULT_CT_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// 任意の [`CtHttpTransport`] と [`GlobalRateLimiter`] を注入してクライアントを作成する（テスト用）。
    pub fn with_transport_and_rate_limiter(
        transport: Arc<dyn CtHttpTransport>,
        rate_limiter: Arc<GlobalRateLimiter>,
    ) -> Self {
        Self {
            transport,
            rate_limiter,
            timeout: DEFAULT_CT_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// 応答サイズ上限を上書きする（テスト用）。
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// タイムアウトを上書きする（テスト用）。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// レート制御を適用して crt.sh へ 1 回照会し、応答パースまで行う（リトライなし）。
    pub async fn fetch_raw(
        &self,
        fqdn: &str,
        proxy: Option<ResolvedProxy>,
    ) -> Result<ParsedCrtShResponse, CtFetchError> {
        let normalized_fqdn = normalize_fqdn(fqdn);
        if normalized_fqdn.is_empty() {
            return Err(CtFetchError::Parse(CtParseError::InvalidRecord(
                "照会対象 FQDN が空です".to_string(),
            )));
        }

        let request = CtHttpRequest {
            url: build_crt_sh_url(&normalized_fqdn),
            fqdn: normalized_fqdn,
            user_agent: certkura_user_agent(),
            timeout: self.timeout,
            max_response_bytes: self.max_response_bytes,
            proxy,
        };

        // グローバル 1 req / 1.5s の直列化パーミットを取得して実行
        let _permit = self.rate_limiter.acquire().await;
        let response = self.transport.fetch(&request).await?;

        if response.body.len() > self.max_response_bytes {
            return Err(CtFetchError::ResponseTooLarge {
                limit: self.max_response_bytes,
            });
        }

        let parsed = parse_crt_sh_http_response(
            response.status_code,
            response.content_type.as_deref(),
            &response.body,
        )?;
        Ok(parsed)
    }

    /// 二重ガード・キャッシュ判定・プロキシ解決・照会・候補抽出（5 ステップ）を一貫実行する。
    ///
    /// - 二重ガード不通過（全体 OFF・オプトイン OFF・通常種別・内部同意未済）時は、
    ///   有効キャッシュが存在しても結果を返さず [`CtStatus::NotChecked`] にマスクする。
    /// - 有効キャッシュがあり `force_refresh == false` の場合は再照会せず、生候補から毎回再計算する。
    /// - 照合失敗時はキャッシュへ書き込まず、既存の有効キャッシュも上書きしない。
    pub async fn lookup_target(&self, params: CtLookupParams<'_>) -> CtLookupResult {
        // 1. 二重ガード判定（不通過時はキャッシュがあっても未照合にマスク）
        if check_ct_eligibility(params.target, params.settings) != CtEligibility::Allowed {
            return CtLookupResult::not_checked();
        }

        // 2. 有効キャッシュ確認（force_refresh でない場合のみ）
        if !params.force_refresh
            && let Ok(Some(cached)) = params.cache.get_valid_entry(
                &params.target.fqdn,
                params.now,
                params.settings.ct_cache_retention_days,
            )
        {
            let cache_meta = CtCacheMetadata {
                fetched_at: cached.fetched_at,
                from_cache: true,
            };
            return extract_ct_result(
                &cached.candidates,
                &params.target.fqdn,
                params.direct_cert,
                params.now,
                Some(cache_meta),
            );
        }

        // 3. プロキシ解決（既存の tls_fetch + credentials 仕組みを再利用）
        let proxy = match resolve_proxy_with_credentials(
            CRT_SH_HOST,
            CRT_SH_PORT,
            params.settings.manual_proxy.as_ref(),
            params.proxy_env,
            params.credentials,
        ) {
            Ok(resolved) => resolved,
            Err(err) => {
                return CtLookupResult::failed(format!("プロキシ設定の解決に失敗しました: {err}"));
            }
        };

        // 4. crt.sh へ照会・パース（失敗時はキャッシュに触れずそのまま失敗を返す）
        let parsed = match self.fetch_raw(&params.target.fqdn, proxy).await {
            Ok(parsed) => parsed,
            Err(err) => return CtLookupResult::failed(err.to_string()),
        };

        let raw_candidates = match parsed {
            ParsedCrtShResponse::NoRecords => Vec::new(),
            ParsedCrtShResponse::Records(records) => records,
        };

        // 5. 取得・パース成功時のみキャッシュを原子的に上書き（期限切れエントリ掃除込み）
        let (deduped_candidates, fetched_at_str) = match params.cache.upsert_and_save(
            &params.target.fqdn,
            &raw_candidates,
            params.now,
            params.settings.ct_cache_retention_days,
        ) {
            Ok(saved) => (saved.candidates, saved.fetched_at),
            Err(_) => {
                let fallback_ts = format_rfc3339_utc(params.now)
                    .unwrap_or_else(|_| params.now.to_string());
                (deduplicate_raw_candidates(&raw_candidates), fallback_ts)
            }
        };

        let cache_meta = CtCacheMetadata {
            fetched_at: fetched_at_str,
            from_cache: false,
        };

        // 6. 5 ステップ固定順序の候補抽出を実行して返却
        extract_ct_result(
            &deduped_candidates,
            &params.target.fqdn,
            params.direct_cert,
            params.now,
            Some(cache_meta),
        )
    }

    /// システム環境変数・OS 資格情報ストア・現在時刻（UTC）を使って照合する本番向け便利関数。
    pub async fn lookup_target_now(
        &self,
        target: &TargetEntry,
        settings: &AppSettings,
        cache: &CtCacheRepository,
        direct_cert: Option<&DirectCertIdentity>,
        force_refresh: bool,
    ) -> CtLookupResult {
        let proxy_env = ProxyEnv::from_system();
        let credentials = default_credential_store();
        self.lookup_target(CtLookupParams {
            target,
            settings,
            proxy_env: &proxy_env,
            credentials: credentials.as_ref(),
            cache,
            direct_cert,
            force_refresh,
            now: OffsetDateTime::now_utc(),
        })
        .await
    }
}
