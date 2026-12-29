//! TLS 接続およびサーバー証明書チェーン（DER）取得モジュール。
//!
//! - `tokio` + `rustls`（`ring` プロバイダ）で TLS ハンドシェイクを行い証明書チェーンを取得する
//! - 検証なし取得経路（[`TlsFetcher::fetch_unverified`]）と WebPKI 検証経路（[`TlsFetcher::fetch_verified`]）を分離
//! - SNI の明示指定および `host:port`（IPv6 ブラケット表記含む）に対応
//! - IPv4 / IPv6 の片系が応答不能でも長時間待たない Happy Eyeballs 風のアドレスファミリ跨ぎ接続
//! - 手動プロキシ（`AppSettings.manual_proxy`）および環境変数（`HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`）による
//!   HTTP CONNECT トンネル（Basic 認証対応、PAC / NTLM / SOCKS は対象外）

use crate::credentials::{default_credential_store, ProxyCredentialStore};
use crate::store::{AppSettings, ManualProxySettings};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

/// Happy Eyeballs 接続試行の既定スタガー間隔。
pub const DEFAULT_HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
/// HTTP CONNECT レスポンスヘッダの最大許容サイズ（16 KiB）。
const MAX_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

/// TLS 取得エラー。
#[derive(Debug)]
pub enum TlsFetchError {
    /// ホスト・ポート・SNI 等の入力不正。
    InvalidTarget(String),
    /// プロキシ設定不正または非対応スキーム（SOCKS 等）。
    InvalidProxy(String),
    /// DNS 名前解決に失敗。
    DnsResolution { host: String, source: io::Error },
    /// TCP 接続に失敗（全候補アドレス失敗）。
    TcpConnect { host: String, port: u16, detail: String },
    /// HTTP CONNECT プロキシ認証要求（407）。
    ProxyAuthRequired { status_line: String, detail: String },
    /// HTTP CONNECT トンネル確立失敗。
    ProxyConnectFailed { status_line: String, detail: String },
    /// WebPKI 検証を伴う TLS ハンドシェイクに失敗。
    TlsVerifyFailed(String),
    /// TLS ハンドシェイク（プロトコル・I/O）に失敗。
    TlsHandshakeFailed(String),
    /// サーバーが証明書チェーンを返さなかった。
    NoPeerCertificates,
}

impl fmt::Display for TlsFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTarget(msg) => write!(f, "接続先指定が不正です: {msg}"),
            Self::InvalidProxy(msg) => write!(f, "プロキシ設定が不正です: {msg}"),
            Self::DnsResolution { host, .. } => {
                write!(
                    f,
                    "DNS 名前解決に失敗しました ({host})。ホスト名やネットワーク接続を確認してください"
                )
            }
            Self::TcpConnect { host, port, detail } => {
                write!(f, "TCP 接続に失敗しました ({host}:{port}): {detail}")
            }
            Self::ProxyAuthRequired {
                status_line,
                detail,
            } => write!(f, "プロキシ認証が必要です ({status_line}): {detail}"),
            Self::ProxyConnectFailed {
                status_line,
                detail,
            } => write!(f, "HTTP CONNECT トンネル確立に失敗しました ({status_line}): {detail}"),
            Self::TlsVerifyFailed(msg) => write!(f, "TLS 証明書検証に失敗しました: {msg}"),
            Self::TlsHandshakeFailed(msg) => write!(f, "TLS ハンドシェイクに失敗しました: {msg}"),
            Self::NoPeerCertificates => write!(f, "サーバーから証明書が提示されませんでした"),
        }
    }
}

fn describe_io_error_ja(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => "接続が拒否されました",
        io::ErrorKind::ConnectionReset => "相手側から接続がリセットされました",
        io::ErrorKind::ConnectionAborted => "接続が中断されました",
        io::ErrorKind::NotConnected => "接続が確立されていません",
        io::ErrorKind::TimedOut => "接続がタイムアウトしました",
        io::ErrorKind::UnexpectedEof => "通信の途中で接続が切断されました",
        io::ErrorKind::HostUnreachable => "対象ホストに到達できません",
        io::ErrorKind::NetworkUnreachable => "ネットワークに到達できません",
        io::ErrorKind::PermissionDenied => "通信がアクセス権限またはファイアウォールで拒否されました",
        io::ErrorKind::AddrNotAvailable => "接続先アドレスを利用できません",
        io::ErrorKind::BrokenPipe => "通信経路が切断されました",
        _ => "通信中にエラーが発生しました",
    }
}

fn describe_rustls_error_ja(err: &rustls::Error) -> String {
    match err {
        rustls::Error::InvalidCertificate(_) => {
            "サーバー証明書を信頼できないか、証明書の内容が不正です".to_string()
        }
        rustls::Error::AlertReceived(alert) => match alert {
            rustls::AlertDescription::HandshakeFailure => {
                "サーバーと TLS プロトコルまたは暗号スイートが合意できませんでした".to_string()
            }
            rustls::AlertDescription::ProtocolVersion => {
                "サーバーが対応していない TLS バージョンです".to_string()
            }
            rustls::AlertDescription::UnrecognisedName => {
                "サーバーが指定されたホスト名（SNI）を認識しませんでした".to_string()
            }
            rustls::AlertDescription::CertificateExpired => {
                "サーバーから証明書期限切れの通知を受け取りました".to_string()
            }
            rustls::AlertDescription::BadCertificate => {
                "サーバーからクライアント証明書不正の通知を受け取りました".to_string()
            }
            rustls::AlertDescription::CertificateRequired => {
                "サーバーがクライアント証明書（mTLS）を要求しています".to_string()
            }
            rustls::AlertDescription::InternalError => {
                "サーバー側で TLS 内部エラーが発生しました".to_string()
            }
            _ => "サーバーから TLS エラー通知（Alert）を受け取りました".to_string(),
        },
        rustls::Error::InappropriateMessage { .. }
        | rustls::Error::InappropriateHandshakeMessage { .. }
        | rustls::Error::InvalidMessage(_) => {
            "サーバーから不正な TLS 応答を受信しました（HTTPS 非対応ポートの可能性があります）"
                .to_string()
        }
        rustls::Error::PeerIncompatible(_) => {
            "サーバーと互換性のある TLS 設定が見つかりませんでした".to_string()
        }
        rustls::Error::PeerMisbehaved(_) => {
            "サーバーが TLS プロトコル仕様に反する応答を返しました".to_string()
        }
        rustls::Error::NoCertificatesPresented => {
            "サーバーから証明書が提示されませんでした".to_string()
        }
        _ => "TLS 通信中にプロトコルエラーが発生しました".to_string(),
    }
}

impl std::error::Error for TlsFetchError {}

/// プロキシ設定の解決元。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySource {
    /// `AppSettings.manual_proxy`（最優先）。
    Manual,
    /// `HTTPS_PROXY` / `https_proxy`。
    HttpsProxyEnv,
    /// `HTTP_PROXY` / `http_proxy`。
    HttpProxyEnv,
}

/// 解決済みの HTTP CONNECT プロキシ設定。
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
    /// プロキシホスト名または IP。
    pub host: String,
    /// プロキシポート番号。
    pub port: u16,
    /// Basic 認証ユーザー名（任意）。
    pub username: Option<String>,
    /// Basic 認証パスワード（任意）。
    pub password: Option<String>,
    /// 解決元。
    pub source: ProxySource,
}

impl fmt::Debug for ResolvedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedProxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("source", &self.source)
            .finish()
    }
}

/// 環境変数から読み込むプロキシ設定スナップショット（テストでの差し替え用）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    pub https_proxy: Option<String>,
    pub http_proxy: Option<String>,
    pub no_proxy: Option<String>,
}

impl ProxyEnv {
    /// 現在のプロセス環境変数から `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` を読み込む。
    pub fn from_system() -> Self {
        Self {
            https_proxy: read_env_pair("HTTPS_PROXY", "https_proxy"),
            http_proxy: read_env_pair("HTTP_PROXY", "http_proxy"),
            no_proxy: read_env_pair("NO_PROXY", "no_proxy"),
        }
    }
}

fn read_env_pair(upper: &str, lower: &str) -> Option<String> {
    std::env::var(upper)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var(lower).ok().filter(|s| !s.trim().is_empty()))
}

/// プロキシ設定を優先順位に従って解決する。
///
/// 解決順序:
/// 1. `manual_proxy`（`AppSettings.manual_proxy`）が有効な場合は最優先で使用（環境変数を上書き）
/// 2. 環境変数 `NO_PROXY` / `no_proxy` に一致する場合は直接接続（`Ok(None)`）
/// 3. 環境変数 `HTTPS_PROXY` / `https_proxy`
/// 4. 環境変数 `HTTP_PROXY` / `http_proxy`
/// 5. いずれも未設定の場合は直接接続（`Ok(None)`）
///
/// PAC / NTLM / SOCKS は対象外とし、SOCKS スキーム指定時は明示的にエラーを返す。
pub fn resolve_proxy(
    target_host: &str,
    target_port: u16,
    manual_proxy: Option<&ManualProxySettings>,
    env: &ProxyEnv,
) -> Result<Option<ResolvedProxy>, TlsFetchError> {
    let store = default_credential_store();
    resolve_proxy_with_credentials(target_host, target_port, manual_proxy, env, store.as_ref())
}

/// 資格情報ストア（Credential Manager 抽象化層）を明示指定してプロキシ設定を解決する内部関数。
pub(crate) fn resolve_proxy_with_credentials(
    target_host: &str,
    target_port: u16,
    manual_proxy: Option<&ManualProxySettings>,
    env: &ProxyEnv,
    credentials: &dyn ProxyCredentialStore,
) -> Result<Option<ResolvedProxy>, TlsFetchError> {
    if let Some(manual) = manual_proxy {
        let host = manual.host.trim();
        if !host.is_empty() {
            if manual.port == 0 {
                return Err(TlsFetchError::InvalidProxy(
                    "手動プロキシのポート番号は 1 以上である必要があります".to_string(),
                ));
            }
            validate_no_crlf(host, "プロキシホスト")?;
            let username = manual.username.clone().filter(|s| !s.is_empty());
            if let Some(user) = &username {
                validate_no_crlf(user, "プロキシユーザー名")?;
            }
            let password = match &manual.password {
                Some(pass) => Some(pass.clone()),
                None if username.is_some() => credentials.get_proxy_password().map_err(|err| {
                    TlsFetchError::InvalidProxy(format!(
                        "プロキシパスワードの取得に失敗しました: {err}"
                    ))
                })?,
                None => None,
            };
            if let Some(pass) = &password {
                validate_no_crlf(pass, "プロキシパスワード")?;
            }
            return Ok(Some(ResolvedProxy {
                host: strip_ip_brackets(host).to_string(),
                port: manual.port,
                username,
                password,
                source: ProxySource::Manual,
            }));
        }
    }

    if let Some(no_proxy) = &env.no_proxy
        && matches_no_proxy(target_host, target_port, no_proxy)
    {
        return Ok(None);
    }

    if let Some(raw) = env.https_proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return parse_env_proxy_url(raw, ProxySource::HttpsProxyEnv).map(Some);
    }

    if let Some(raw) = env.http_proxy.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return parse_env_proxy_url(raw, ProxySource::HttpProxyEnv).map(Some);
    }

    Ok(None)
}

/// `AppSettings` とプロセス環境変数からプロキシを解決する便利関数。
pub fn resolve_proxy_from_settings(
    target_host: &str,
    target_port: u16,
    settings: &AppSettings,
    env: &ProxyEnv,
) -> Result<Option<ResolvedProxy>, TlsFetchError> {
    resolve_proxy(target_host, target_port, settings.manual_proxy.as_ref(), env)
}

/// `host` または `host:port`（`[::1]:8443` 含む）を分解する。
pub fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16), TlsFetchError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(TlsFetchError::InvalidTarget("ホスト名が空です".to_string()));
    }
    validate_no_crlf(trimmed, "ホスト名")?;

    // ブラケット付き IPv6: `[::1]` または `[::1]:8443`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(TlsFetchError::InvalidTarget(format!(
                "IPv6 アドレスの閉じ括弧が不足しています: {trimmed}"
            )));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(TlsFetchError::InvalidTarget("IPv6 ホストが空です".to_string()));
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(TlsFetchError::InvalidTarget(format!(
                "ポート指定の形式が不正です: {trimmed}"
            )));
        };
        let port = parse_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    // 生 IPv6 リテラル（コロンが 2 つ以上）はポートなしとして扱う
    if trimmed.matches(':').count() >= 2 {
        if trimmed.parse::<Ipv6Addr>().is_ok() {
            return Ok((trimmed.to_string(), default_port));
        }
        return Err(TlsFetchError::InvalidTarget(format!(
            "不正な IPv6 または host:port 表記です: {trimmed}"
        )));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(TlsFetchError::InvalidTarget(format!(
                "ホスト名が空です: {trimmed}"
            )));
        }
        let port = parse_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    Ok((trimmed.to_string(), default_port))
}

fn parse_port(port_str: &str) -> Result<u16, TlsFetchError> {
    let port: u16 = port_str.parse().map_err(|_| {
        TlsFetchError::InvalidTarget(format!("ポート番号が不正です: {port_str}"))
    })?;
    if port == 0 {
        return Err(TlsFetchError::InvalidTarget(
            "ポート番号に 0 は指定できません".to_string(),
        ));
    }
    Ok(port)
}

fn parse_env_proxy_url(raw: &str, source: ProxySource) -> Result<ResolvedProxy, TlsFetchError> {
    validate_no_crlf(raw, "プロキシURL")?;

    let (scheme, remainder) = match raw.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, raw),
    };

    if let Some(s) = &scheme {
        match s.as_str() {
            "http" => {}
            "socks" | "socks4" | "socks4a" | "socks5" | "socks5h" => {
                return Err(TlsFetchError::InvalidProxy(format!(
                    "SOCKS プロキシ ({s}://) は対象外です"
                )));
            }
            "https" => {
                return Err(TlsFetchError::InvalidProxy(
                    "HTTPS プロキシ（TLS-to-Proxy）は対象外です。HTTP プロキシ（http://host:port）を指定してください".to_string(),
                ));
            }
            other => {
                return Err(TlsFetchError::InvalidProxy(format!(
                    "非対応のプロキシスキームです: {other}"
                )));
            }
        }
    }

    // パス部（末尾 `/` など）があれば除去
    let authority = remainder.split('/').next().unwrap_or(remainder);
    if authority.is_empty() {
        return Err(TlsFetchError::InvalidProxy(format!(
            "プロキシホストが空です: {raw}"
        )));
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (username, password) = match userinfo {
        Some(u) if !u.is_empty() => match u.split_once(':') {
            Some((user, pass)) => (Some(percent_decode(user)), Some(percent_decode(pass))),
            None => (Some(percent_decode(u)), None),
        },
        _ => (None, None),
    };

    let (host, port) = parse_host_port(hostport, 80).map_err(|e| {
        TlsFetchError::InvalidProxy(format!("プロキシ指定の解析に失敗しました ({raw}): {e}"))
    })?;

    Ok(ResolvedProxy {
        host,
        port,
        username,
        password,
        source,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `NO_PROXY` ルールに対して対象ホスト・ポートが一致するかを判定する。
pub fn matches_no_proxy(target_host: &str, target_port: u16, no_proxy: &str) -> bool {
    let target_clean = strip_ip_brackets(target_host.trim())
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let target_ip = target_clean.parse::<IpAddr>().ok();

    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }

        // CIDR 表記（例: 10.0.0.0/8, fd00::/8）
        if let Some((net_str, prefix_str)) = entry.split_once('/') {
            if let (Some(t_ip), Ok(net_ip), Ok(prefix)) = (
                target_ip,
                strip_ip_brackets(net_str.trim()).parse::<IpAddr>(),
                prefix_str.trim().parse::<u8>(),
            ) && ip_in_cidr(t_ip, net_ip, prefix)
            {
                return true;
            }
            continue;
        }

        // 任意のポート指定分離（IPv6 ブラケット `[::1]:8443` や `example.com:443`）
        let (pattern_host, pattern_port) = split_no_proxy_entry(entry);
        if let Some(p) = pattern_port
            && p != target_port
        {
            continue;
        }

        let pat_clean = pattern_host.trim_end_matches('.').to_ascii_lowercase();
        if pat_clean.is_empty() {
            continue;
        }

        if let (Some(t_ip), Ok(p_ip)) = (target_ip, pat_clean.parse::<IpAddr>()) {
            if t_ip == p_ip {
                return true;
            }
            continue;
        }

        // 先頭ドット（`.example.com`）またはドメイン（`example.com`）のラベル境界一致
        let base = pat_clean.trim_start_matches('.');
        if base.is_empty() {
            continue;
        }
        if target_clean == base {
            return true;
        }
        if let Some(prefix) = target_clean.strip_suffix(base)
            && prefix.ends_with('.')
        {
            return true;
        }
    }

    false
}

fn split_no_proxy_entry(entry: &str) -> (&str, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }

    // 生 IPv6 リテラル
    if entry.matches(':').count() >= 2 {
        return (entry, None);
    }

    if let Some((host, port_str)) = entry.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host, Some(port));
    }

    (entry, None)
}

fn ip_in_cidr(target: IpAddr, network: IpAddr, prefix_len: u8) -> bool {
    match (target, network) {
        (IpAddr::V4(t), IpAddr::V4(n)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            (u32::from(t) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(t), IpAddr::V6(n)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            (u128::from(t) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn validate_no_crlf(value: &str, label: &str) -> Result<(), TlsFetchError> {
    if value.contains('\r') || value.contains('\n') {
        return Err(TlsFetchError::InvalidTarget(format!(
            "{label} に改行文字は含められません"
        )));
    }
    Ok(())
}

fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// TLS 証明書取得リクエスト。
#[derive(Debug, Clone)]
pub struct TlsFetchRequest {
    /// 接続先ホスト名または IP アドレス。
    pub connect_host: String,
    /// 接続先ポート番号。
    pub port: u16,
    /// 明示的な SNI（`None` の場合は `connect_host` を使用）。
    pub sni: Option<String>,
    /// 経由するプロキシ（`None` の場合は直接接続）。
    pub proxy: Option<ResolvedProxy>,
    /// Happy Eyeballs のアドレスファミリ跨ぎスタガー間隔。
    pub happy_eyeballs_delay: Duration,
}

impl TlsFetchRequest {
    /// ホスト名・ポートから直接接続リクエストを作成する。
    pub fn new(connect_host: impl Into<String>, port: u16) -> Self {
        Self {
            connect_host: connect_host.into(),
            port,
            sni: None,
            proxy: None,
            happy_eyeballs_delay: DEFAULT_HAPPY_EYEBALLS_DELAY,
        }
    }

    /// `host` または `host:port` 文字列からリクエストを作成する。
    pub fn from_host_port(input: &str, default_port: u16) -> Result<Self, TlsFetchError> {
        let (host, port) = parse_host_port(input, default_port)?;
        Ok(Self::new(host, port))
    }

    /// SNI を明示的に設定する。
    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    /// プロキシを設定する。
    pub fn with_proxy(mut self, proxy: Option<ResolvedProxy>) -> Self {
        self.proxy = proxy;
        self
    }

    /// 実効 SNI 文字列を返す。
    pub fn effective_sni(&self) -> &str {
        self.sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.connect_host.as_str())
    }
}

/// TLS 取得結果（DER 形式の証明書チェーンおよびハンドシェイクメタデータ）。
#[derive(Debug, Clone)]
pub struct TlsFetchResult {
    /// サーバーが提示した証明書チェーン（DER、先頭がリーフ証明書）。
    pub cert_chain_der: Vec<Vec<u8>>,
    /// ネゴシエートされた TLS プロトコルバージョン文字列表現。
    pub protocol_version: Option<String>,
    /// ネゴシエートされた暗号スイート名。
    pub cipher_suite: Option<String>,
    /// 実際に接続した TCP ピアアドレス（プロキシ経由時はプロキシのアドレス）。
    pub peer_addr: Option<SocketAddr>,
    /// 経由したプロキシ解決元（直接接続時は `None`）。
    pub proxy_source: Option<ProxySource>,
}

/// Windows / Linux のビルド移植性のため `ring` 暗号プロバイダを明示的に生成する。
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// TLS 接続およびサーバー証明書チェーン取得ファサード。
#[derive(Debug, Default, Clone)]
pub struct TlsFetcher;

impl TlsFetcher {
    /// 新しい `TlsFetcher` インスタンスを作成する。
    pub fn new() -> Self {
        Self
    }

    /// **検証なし経路**: 証明書チェーンの信頼性・期限・名前検証を行わずに TLS ハンドシェイクを完了し、
    /// サーバーが提示した証明書チェーン（DER）を取得する。
    ///
    /// 期限切れ・自己署名・社内 CA・名前不一致の証明書でも詳細解析のためにチェーンを取得する用途に使用する。
    pub async fn fetch_unverified(
        &self,
        request: &TlsFetchRequest,
    ) -> Result<TlsFetchResult, TlsFetchError> {
        let mut connected = false;
        self.fetch_unverified_with_transport_flag(request, &mut connected)
            .await
    }

    /// 検証なし取得の内部版。トランスポート（DNS + TCP、プロキシ時は CONNECT 完了）が確立した時点で
    /// `transport_connected` を `true` に立てることで、呼び出し元のタイムアウト種別判定を補助する。
    pub(crate) async fn fetch_unverified_with_transport_flag(
        &self,
        request: &TlsFetchRequest,
        transport_connected: &mut bool,
    ) -> Result<TlsFetchResult, TlsFetchError> {
        let provider = ring_crypto_provider();
        let verifier = Arc::new(NoCertificateVerification::new(Arc::clone(&provider)));
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| {
                TlsFetchError::TlsHandshakeFailed("TLS クライアントの初期化に失敗しました".to_string())
            })?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        self.execute_handshake_inner(request, Arc::new(config), false, Some(transport_connected))
            .await
    }

    /// **WebPKI 検証経路（既定ルート証明書）**: Mozilla WebPKI ルート証明書（`webpki-roots`）を用いて
    /// TLS ハンドシェイク時に `rustls-webpki` 検証を行い、検証通過時のみ証明書チェーン（DER）を返す。
    pub async fn fetch_verified(
        &self,
        request: &TlsFetchRequest,
    ) -> Result<TlsFetchResult, TlsFetchError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        self.fetch_verified_with_roots(request, roots).await
    }

    /// **WebPKI 検証経路（カスタムルート指定）**: 指定した `RootCertStore` を信頼アンカーとして
    /// TLS ハンドシェイク検証を行う（テスト・カスタム CA 検証用）。
    pub async fn fetch_verified_with_roots(
        &self,
        request: &TlsFetchRequest,
        roots: RootCertStore,
    ) -> Result<TlsFetchResult, TlsFetchError> {
        let provider = ring_crypto_provider();
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| {
                TlsFetchError::TlsHandshakeFailed("TLS クライアントの初期化に失敗しました".to_string())
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();

        self.execute_handshake_inner(request, Arc::new(config), true, None)
            .await
    }

    async fn execute_handshake_inner(
        &self,
        request: &TlsFetchRequest,
        client_config: Arc<ClientConfig>,
        verify_mode: bool,
        transport_connected: Option<&mut bool>,
    ) -> Result<TlsFetchResult, TlsFetchError> {
        let sni_str = strip_ip_brackets(request.effective_sni());
        let server_name = ServerName::try_from(sni_str.to_string()).map_err(|_| {
            TlsFetchError::InvalidTarget(format!("SNI に指定できないホスト名です: {sni_str}"))
        })?;

        let (stream, proxy_source) = establish_transport(request).await?;
        if let Some(flag) = transport_connected {
            *flag = true;
        }
        let peer_addr = stream.peer_addr().ok();

        let connector = TlsConnector::from(client_config);
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| classify_tls_io_error(e, verify_mode))?;

        let (_, conn) = tls_stream.get_ref();
        let certs = conn
            .peer_certificates()
            .ok_or(TlsFetchError::NoPeerCertificates)?;
        if certs.is_empty() {
            return Err(TlsFetchError::NoPeerCertificates);
        }

        let cert_chain_der = certs.iter().map(|c| c.as_ref().to_vec()).collect();
        let protocol_version = conn.protocol_version().map(|v| format!("{v:?}"));
        let cipher_suite = conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()));

        Ok(TlsFetchResult {
            cert_chain_der,
            protocol_version,
            cipher_suite,
            peer_addr,
            proxy_source,
        })
    }
}

fn classify_tls_io_error(err: io::Error, verify_mode: bool) -> TlsFetchError {
    if let Some(inner) = err.get_ref()
        && let Some(rustls_err) = inner.downcast_ref::<rustls::Error>()
    {
        let message = describe_rustls_error_ja(rustls_err);
        if verify_mode {
            return TlsFetchError::TlsVerifyFailed(message);
        }
        return TlsFetchError::TlsHandshakeFailed(message);
    }
    let message = describe_io_error_ja(&err).to_string();
    if verify_mode {
        TlsFetchError::TlsVerifyFailed(message)
    } else {
        TlsFetchError::TlsHandshakeFailed(message)
    }
}

async fn establish_transport(
    request: &TlsFetchRequest,
) -> Result<(TcpStream, Option<ProxySource>), TlsFetchError> {
    if let Some(proxy) = &request.proxy {
        let mut stream = connect_tcp_dual_stack(
            &proxy.host,
            proxy.port,
            request.happy_eyeballs_delay,
        )
        .await?;
        perform_http_connect(&mut stream, &request.connect_host, request.port, proxy).await?;
        Ok((stream, Some(proxy.source)))
    } else {
        let stream = connect_tcp_dual_stack(
            &request.connect_host,
            request.port,
            request.happy_eyeballs_delay,
        )
        .await?;
        Ok((stream, None))
    }
}

/// HTTP CONNECT トンネルを確立する。
///
/// レスポンスヘッダ終端（`\r\n\r\n`）まで 1 バイトずつ読み取ることで、
/// トンネル確立直後の TLS バイト列を誤って先読み消費することを防ぐ。
async fn perform_http_connect(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    proxy: &ResolvedProxy,
) -> Result<(), TlsFetchError> {
    validate_no_crlf(target_host, "接続先ホスト")?;

    let target_authority = format_authority(target_host, target_port);
    let mut req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );

    if let Some(username) = &proxy.username {
        let password = proxy.password.as_deref().unwrap_or("");
        let credentials = format!("{username}:{password}");
        let encoded = BASE64_STANDARD.encode(credentials.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| TlsFetchError::ProxyConnectFailed {
            status_line: "送信エラー".to_string(),
            detail: describe_io_error_ja(&e).to_string(),
        })?;
    stream
        .flush()
        .await
        .map_err(|e| TlsFetchError::ProxyConnectFailed {
            status_line: "送信エラー".to_string(),
            detail: describe_io_error_ja(&e).to_string(),
        })?;

    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= MAX_CONNECT_RESPONSE_BYTES {
            return Err(TlsFetchError::ProxyConnectFailed {
                status_line: "応答サイズ超過".to_string(),
                detail: "プロキシの CONNECT レスポンスヘッダが上限サイズを超えました".to_string(),
            });
        }
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| TlsFetchError::ProxyConnectFailed {
                status_line: "受信エラー".to_string(),
                detail: describe_io_error_ja(&e).to_string(),
            })?;
        if n == 0 {
            return Err(TlsFetchError::ProxyConnectFailed {
                status_line: "接続切断".to_string(),
                detail: "CONNECT レスポンス受信前にプロキシ接続が閉じられました".to_string(),
            });
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let header_text = String::from_utf8_lossy(&buf);
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("").trim().to_string();

    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    if !http_ver.starts_with("HTTP/1.") {
        return Err(TlsFetchError::ProxyConnectFailed {
            status_line,
            detail: "プロキシから有効な HTTP/1.x レスポンスが返されませんでした".to_string(),
        });
    }

    if status_code == 200 {
        return Ok(());
    }

    if status_code == 407 {
        let auth_schemes: Vec<String> = lines
            .filter_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("proxy-authenticate") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .collect();
        let mentions_ntlm = auth_schemes.iter().any(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("ntlm") || lower.contains("negotiate")
        });
        let detail = if mentions_ntlm {
            "プロキシが NTLM / Negotiate 認証を要求していますが対象外です（Basic 認証のみ対応）"
                .to_string()
        } else if auth_schemes.is_empty() {
            "プロキシの認証情報（ユーザー名・パスワード）を確認してください".to_string()
        } else {
            format!("Proxy-Authenticate: {}", auth_schemes.join(", "))
        };
        return Err(TlsFetchError::ProxyAuthRequired {
            status_line,
            detail,
        });
    }

    Err(TlsFetchError::ProxyConnectFailed {
        status_line,
        detail: format!("プロキシがステータスコード {status_code} を返しました"),
    })
}

fn format_authority(host: &str, port: u16) -> String {
    let bare = strip_ip_brackets(host.trim());
    if bare.parse::<Ipv6Addr>().is_ok() {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

/// DNS 解決を行い、IPv4 / IPv6 を交互に並べて Happy Eyeballs 風に TCP 接続する。
pub async fn connect_tcp_dual_stack(
    host: &str,
    port: u16,
    stagger_delay: Duration,
) -> Result<TcpStream, TlsFetchError> {
    let bare = strip_ip_brackets(host.trim());
    let resolved: Vec<SocketAddr> = if let Ok(ip) = bare.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((bare, port))
            .await
            .map_err(|source| TlsFetchError::DnsResolution {
                host: bare.to_string(),
                source,
            })?
            .collect()
    };

    if resolved.is_empty() {
        return Err(TlsFetchError::TcpConnect {
            host: bare.to_string(),
            port,
            detail: "DNS 名前解決結果が空でした".to_string(),
        });
    }

    let ordered = interleave_address_families(resolved);
    connect_addrs_happy_eyeballs(ordered, stagger_delay)
        .await
        .map_err(|detail| TlsFetchError::TcpConnect {
            host: bare.to_string(),
            port,
            detail,
        })
}

/// IPv6 と IPv4 のアドレスファミリを交互に配置し、片系障害時に別ファミリへ即座に移行できるようにする。
pub(crate) fn interleave_address_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_is_v6 = addrs.first().map(|a| a.is_ipv6()).unwrap_or(true);
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }

    let mut result = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();

    let mut pick_v6 = first_is_v6;
    loop {
        let next = if pick_v6 {
            i6.next().or_else(|| i4.next())
        } else {
            i4.next().or_else(|| i6.next())
        };
        match next {
            Some(addr) => {
                result.push(addr);
                pick_v6 = !pick_v6;
            }
            None => break,
        }
    }
    result
}

/// 候補 `SocketAddr` 列に対し、スタガー間隔付きで並列接続を試み、最初に確立した `TcpStream` を返す。
///
/// 先行試行が即時失敗した場合はスタガー間隔を待たずに次のアドレス（別アドレスファミリ含む）を起動する。
pub(crate) async fn connect_addrs_happy_eyeballs(
    addrs: Vec<SocketAddr>,
    stagger_delay: Duration,
) -> Result<TcpStream, String> {
    let mut iter = addrs.into_iter();
    let mut in_flight: JoinSet<(SocketAddr, io::Result<TcpStream>)> = JoinSet::new();
    let mut last_error: Option<String> = None;

    if let Some(first) = iter.next() {
        in_flight.spawn(async move { (first, TcpStream::connect(first).await) });
    } else {
        return Err("接続候補アドレスがありません".to_string());
    }

    loop {
        // `JoinSet` から結果を受けるか、スタガー間隔経過で次アドレスを投入する。
        let sleep = tokio::time::sleep(stagger_delay);
        tokio::pin!(sleep);

        tokio::select! {
            res = in_flight.join_next(), if !in_flight.is_empty() => {
                match res {
                    Some(Ok((_addr, Ok(stream)))) => {
                        in_flight.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok((addr, Err(err)))) => {
                        last_error = Some(format!("{addr}: {}", describe_io_error_ja(&err)));
                        // 先行失敗時は待たずにすぐ次のアドレスを試す
                        if let Some(next_addr) = iter.next() {
                            in_flight.spawn(async move {
                                (next_addr, TcpStream::connect(next_addr).await)
                            });
                        } else if in_flight.is_empty() {
                            break;
                        }
                    }
                    Some(Err(_)) => {
                        last_error = Some("接続処理が予期せず中断されました".to_string());
                        if in_flight.is_empty() {
                            if let Some(next_addr) = iter.next() {
                                in_flight.spawn(async move {
                                    (next_addr, TcpStream::connect(next_addr).await)
                                });
                            } else {
                                break;
                            }
                        }
                    }
                    None => break,
                }
            }
            () = &mut sleep => {
                if let Some(next_addr) = iter.next() {
                    in_flight.spawn(async move {
                        (next_addr, TcpStream::connect(next_addr).await)
                    });
                } else {
                    // 全候補投入済み：残りの in_flight が終わるまで待機する
                    while let Some(res) = in_flight.join_next().await {
                        match res {
                            Ok((_addr, Ok(stream))) => {
                                in_flight.abort_all();
                                return Ok(stream);
                            }
                            Ok((addr, Err(err))) => {
                                last_error = Some(format!("{addr}: {}", describe_io_error_ja(&err)));
                            }
                            Err(_) => {
                                last_error = Some("接続処理が予期せず中断されました".to_string());
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    Err(last_error.unwrap_or_else(|| "すべてのアドレスへの接続に失敗しました".to_string()))
}

/// 証明書検証をスキップして DER チェーンを取得するためのカスタム `ServerCertVerifier`。
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<CryptoProvider>,
}

impl NoCertificateVerification {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parse_host_port_handles_domain_ipv4_and_ipv6() {
        assert_eq!(
            parse_host_port("example.com", 443).unwrap(),
            ("example.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("example.com:8443", 443).unwrap(),
            ("example.com".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("127.0.0.1:9443", 443).unwrap(),
            ("127.0.0.1".to_string(), 9443)
        );
        assert_eq!(
            parse_host_port("[::1]:8443", 443).unwrap(),
            ("::1".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("[::1]", 443).unwrap(),
            ("::1".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("::1", 443).unwrap(),
            ("::1".to_string(), 443)
        );
        assert!(parse_host_port("", 443).is_err());
        assert!(parse_host_port("example.com:0", 443).is_err());
        assert!(parse_host_port("example.com:abc", 443).is_err());
    }

    #[test]
    fn proxy_resolution_prioritizes_manual_over_env_and_no_proxy() {
        let manual = ManualProxySettings {
            host: "manual-proxy.corp.local".to_string(),
            port: 3128,
            username: Some("alice".to_string()),
            password: Some("s3cr3t".to_string()),
        };
        let env = ProxyEnv {
            https_proxy: Some("http://env-https.local:8443".to_string()),
            http_proxy: Some("http://env-http.local:8080".to_string()),
            no_proxy: Some("*".to_string()),
        };

        let resolved = resolve_proxy("example.com", 443, Some(&manual), &env)
            .unwrap()
            .expect("manual proxy should be selected");
        assert_eq!(resolved.source, ProxySource::Manual);
        assert_eq!(resolved.host, "manual-proxy.corp.local");
        assert_eq!(resolved.port, 3128);
        assert_eq!(resolved.username.as_deref(), Some("alice"));
        assert_eq!(resolved.password.as_deref(), Some("s3cr3t"));
        // Debug 出力にパスワードが漏れないこと
        let debug_str = format!("{resolved:?}");
        assert!(!debug_str.contains("s3cr3t"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn proxy_resolution_uses_https_proxy_before_http_proxy() {
        let env = ProxyEnv {
            https_proxy: Some("http://user:p%40ss@https-proxy.local:8080".to_string()),
            http_proxy: Some("http://http-proxy.local:3128".to_string()),
            no_proxy: None,
        };

        let resolved = resolve_proxy("example.com", 443, None, &env)
            .unwrap()
            .expect("HTTPS_PROXY should be selected");
        assert_eq!(resolved.source, ProxySource::HttpsProxyEnv);
        assert_eq!(resolved.host, "https-proxy.local");
        assert_eq!(resolved.port, 8080);
        assert_eq!(resolved.username.as_deref(), Some("user"));
        assert_eq!(resolved.password.as_deref(), Some("p@ss"));

        let env_http_only = ProxyEnv {
            https_proxy: None,
            http_proxy: Some("http://http-proxy.local:3128".to_string()),
            no_proxy: None,
        };
        let resolved2 = resolve_proxy("example.com", 443, None, &env_http_only)
            .unwrap()
            .expect("HTTP_PROXY should be fallback");
        assert_eq!(resolved2.source, ProxySource::HttpProxyEnv);
        assert_eq!(resolved2.host, "http-proxy.local");
        assert_eq!(resolved2.port, 3128);
    }

    #[test]
    fn proxy_resolution_honors_no_proxy_rules() {
        let env = ProxyEnv {
            https_proxy: Some("http://proxy.local:8080".to_string()),
            http_proxy: None,
            no_proxy: Some("localhost, .corp.local, exact.example.com:8443, 10.0.0.0/8, 127.0.0.1".to_string()),
        };

        assert!(resolve_proxy("localhost", 443, None, &env).unwrap().is_none());
        assert!(resolve_proxy("api.corp.local", 443, None, &env).unwrap().is_none());
        assert!(resolve_proxy("corp.local", 443, None, &env).unwrap().is_none());
        // ラベル境界不一致（notcorp.local）はプロキシを通す
        assert!(resolve_proxy("notcorp.local", 443, None, &env).unwrap().is_some());
        // ポート指定一致 / 不一致
        assert!(resolve_proxy("exact.example.com", 8443, None, &env).unwrap().is_none());
        assert!(resolve_proxy("exact.example.com", 443, None, &env).unwrap().is_some());
        // IP / CIDR 一致
        assert!(resolve_proxy("10.20.30.40", 443, None, &env).unwrap().is_none());
        assert!(resolve_proxy("127.0.0.1", 443, None, &env).unwrap().is_none());
        assert!(resolve_proxy("192.168.1.1", 443, None, &env).unwrap().is_some());
    }

    #[test]
    fn proxy_resolution_rejects_socks_scheme() {
        let env = ProxyEnv {
            https_proxy: Some("socks5://127.0.0.1:1080".to_string()),
            http_proxy: None,
            no_proxy: None,
        };
        let err = resolve_proxy("example.com", 443, None, &env).unwrap_err();
        assert!(matches!(err, TlsFetchError::InvalidProxy(_)));
        assert!(err.to_string().contains("SOCKS"));
    }

    #[test]
    fn interleave_address_families_alternates_v6_and_v4() {
        let v6_a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v4_a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v4_b: SocketAddr = "192.0.2.2:443".parse().unwrap();

        let ordered = interleave_address_families(vec![v6_a, v6_b, v4_a, v4_b]);
        assert_eq!(ordered, vec![v6_a, v4_a, v6_b, v4_b]);

        let ordered_v4_first = interleave_address_families(vec![v4_a, v4_b, v6_a]);
        assert_eq!(ordered_v4_first, vec![v4_a, v6_a, v4_b]);
    }

    #[tokio::test]
    async fn local_tls_fetch_distinguishes_unverified_and_verified_paths() {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();

        let provider = ring_crypto_provider();
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            // 3 回接続を受ける（unverified, verified(default roots -> fail), verified(custom root -> ok)）
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = acc.accept(stream).await;
                    });
                }
            }
        });

        let fetcher = TlsFetcher::new();
        let req = TlsFetchRequest::new("127.0.0.1", addr.port()).with_sni("localhost");

        // 1. 検証なし経路は自己署名証明書でも DER チェーンを取得できる
        let unverified = fetcher.fetch_unverified(&req).await.expect("unverified fetch");
        assert_eq!(unverified.cert_chain_der.len(), 1);
        assert_eq!(unverified.cert_chain_der[0], cert_der);

        // 2. 既定 WebPKI 検証経路は自己署名証明書を拒否する
        let verified_default = fetcher.fetch_verified(&req).await;
        assert!(matches!(verified_default, Err(TlsFetchError::TlsVerifyFailed(_))));

        // 3. 該当証明書を信頼アンカーに含めた WebPKI 検証経路は成功する
        let mut custom_roots = RootCertStore::empty();
        custom_roots
            .add(CertificateDer::from(cert_der.clone()))
            .unwrap();
        let verified_custom = fetcher
            .fetch_verified_with_roots(&req, custom_roots)
            .await
            .expect("verified fetch with custom root");
        assert_eq!(verified_custom.cert_chain_der, vec![cert_der]);

        server_task.abort();
    }

    #[tokio::test]
    async fn local_http_connect_proxy_tunnel_with_basic_auth() {
        // 1. ローカル TLS サーバー起動
        let params = CertificateParams::new(vec!["proxy-target.local".to_string()]).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();

        let provider = ring_crypto_provider();
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();

        let tls_server = tokio::spawn(async move {
            if let Ok((stream, _)) = tls_listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        // 2. ローカル HTTP CONNECT プロキシ起動（Basic 認証を検証）
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let expected_auth = format!(
            "proxy-authorization: basic {}",
            BASE64_STANDARD.encode(b"alice:secret")
        );

        let proxy_server = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                client.read_exact(&mut b).await.unwrap();
                req_buf.push(b[0]);
                if req_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            let lower = req_text.to_ascii_lowercase();
            assert!(
                lower.contains(&expected_auth.to_ascii_lowercase()),
                "missing expected basic auth header in:\n{req_text}"
            );

            let first_line = req_text.lines().next().unwrap();
            let target_authority = first_line.split_whitespace().nth(1).unwrap();
            let mut upstream = TcpStream::connect(target_authority).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        // 3. プロキシ経由で TLS 取得
        let proxy = ResolvedProxy {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: Some("alice".to_string()),
            password: Some("secret".to_string()),
            source: ProxySource::Manual,
        };
        let req = TlsFetchRequest::new("127.0.0.1", tls_addr.port())
            .with_sni("proxy-target.local")
            .with_proxy(Some(proxy));

        let res = TlsFetcher::new()
            .fetch_unverified(&req)
            .await
            .expect("fetch via HTTP CONNECT proxy");
        assert_eq!(res.cert_chain_der, vec![cert_der]);
        assert_eq!(res.proxy_source, Some(ProxySource::Manual));

        tls_server.abort();
        proxy_server.abort();
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_when_first_address_fails() {
        // 閉じているポートを確保（一時バインドして即 drop）
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let _ = live_listener.accept().await;
        });

        let stream = connect_addrs_happy_eyeballs(
            vec![dead_addr, live_addr],
            Duration::from_millis(50),
        )
        .await
        .expect("should fall back to live address");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        accept_task.abort();
    }

    #[tokio::test]
    async fn local_http_connect_proxy_407_ntlm_reports_unsupported_auth() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let proxy_server = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                client.read_exact(&mut b).await.unwrap();
                req_buf.push(b[0]);
                if req_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let proxy = ResolvedProxy {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: None,
            password: None,
            source: ProxySource::Manual,
        };
        let req = TlsFetchRequest::new("example.com", 443).with_proxy(Some(proxy));
        let err = TlsFetcher::new().fetch_unverified(&req).await.unwrap_err();
        assert!(matches!(err, TlsFetchError::ProxyAuthRequired { .. }));
        assert!(err.to_string().contains("NTLM"));

        proxy_server.abort();
    }

    #[test]
    fn resolve_proxy_with_credentials_reads_password_from_store_and_redacts_debug() {
        let manual = ManualProxySettings {
            host: "proxy.corp.local".to_string(),
            port: 8080,
            username: Some("alice".to_string()),
            password: None,
        };
        let cred_store = crate::credentials::InMemoryCredentialStore::with_password("vault-pw-123");
        let resolved = resolve_proxy_with_credentials(
            "example.com",
            443,
            Some(&manual),
            &ProxyEnv::default(),
            &cred_store,
        )
        .unwrap()
        .expect("resolved manual proxy");

        assert_eq!(resolved.username.as_deref(), Some("alice"));
        assert_eq!(resolved.password.as_deref(), Some("vault-pw-123"));
        let debug_str = format!("{resolved:?}");
        assert!(!debug_str.contains("vault-pw-123"));
        assert!(debug_str.contains("[REDACTED]"));

        // 資格情報ストア読み取りエラー時は InvalidProxy として返却されること
        let failing = crate::credentials::InMemoryCredentialStore::failing_reads("access denied");
        let err = resolve_proxy_with_credentials(
            "example.com",
            443,
            Some(&manual),
            &ProxyEnv::default(),
            &failing,
        )
        .unwrap_err();
        assert!(matches!(err, TlsFetchError::InvalidProxy(_)));
        assert!(err.to_string().contains("access denied"));
    }

    #[tokio::test]
    async fn local_http_connect_proxy_tunnel_uses_password_from_credential_store() {
        let params = CertificateParams::new(vec!["cred-proxy.local".to_string()]).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().to_vec();
        let key_der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();

        let provider = ring_crypto_provider();
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();

        let tls_server = tokio::spawn(async move {
            if let Ok((stream, _)) = tls_listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let expected_auth = format!(
            "proxy-authorization: basic {}",
            BASE64_STANDARD.encode(b"alice:from-cred-manager")
        );

        let proxy_server = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                client.read_exact(&mut b).await.unwrap();
                req_buf.push(b[0]);
                if req_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(
                req_text
                    .to_ascii_lowercase()
                    .contains(&expected_auth.to_ascii_lowercase()),
                "expected credential-store basic auth header in:\n{req_text}"
            );
            let first_line = req_text.lines().next().unwrap();
            let target_authority = first_line.split_whitespace().nth(1).unwrap();
            let mut upstream = TcpStream::connect(target_authority).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let manual = ManualProxySettings {
            host: "127.0.0.1".to_string(),
            port: proxy_addr.port(),
            username: Some("alice".to_string()),
            password: None,
        };
        let cred_store =
            crate::credentials::InMemoryCredentialStore::with_password("from-cred-manager");
        let resolved = resolve_proxy_with_credentials(
            "127.0.0.1",
            tls_addr.port(),
            Some(&manual),
            &ProxyEnv::default(),
            &cred_store,
        )
        .unwrap();

        let req = TlsFetchRequest::new("127.0.0.1", tls_addr.port())
            .with_sni("cred-proxy.local")
            .with_proxy(resolved);
        let res = TlsFetcher::new()
            .fetch_unverified(&req)
            .await
            .expect("fetch via proxy authenticated by credential store");
        assert_eq!(res.cert_chain_der, vec![cert_der]);

        tls_server.abort();
        proxy_server.abort();
    }
}
