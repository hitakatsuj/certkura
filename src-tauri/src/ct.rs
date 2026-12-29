//! Certificate Transparency (CT) 照合・候補抽出・キャッシュモジュール。
//!
//! - [`client`]: crt.sh クライアント（プロキシ解決・グローバル 1 req / 1.5s レート制御・
//!   タイムアウト 60 秒・上限 10 MiB・差し替え可能な HTTP トランスポート境界）
//! - [`parser`]: crt.sh JSON 応答の検証・パース・シリアル／発行者 DN／SAN／UTC 日時正規化
//! - [`extract`]: 固定順序 5 ステップの候補抽出パイプライン・発行者別グルーピング・
//!   代表値算出・二重ガード照合可否判定
//! - [`cache`]: `ct-cache.json` の原子的永続化・保持期間判定・期限切れ掃除・破損復旧
//! - [`models`]: CT 結果・候補・キャッシュメタデータの DTO 定義

pub mod cache;
pub mod client;
pub mod extract;
pub mod models;
pub mod parser;

#[cfg(test)]
mod tests;

pub use cache::{is_cache_entry_valid, prune_expired_entries, CtCacheRepository};
pub use client::{
    append_chunk_with_limit, build_crt_sh_url, build_reqwest_proxy, certkura_user_agent,
    collect_chunks_with_limit, CtClient, CtFetchError, CtHttpRequest, CtHttpResponse,
    CtHttpTransport, CtLookupParams, GlobalRateLimiter, RateLimitPermit, ReqwestCtTransport,
    CRT_SH_HOST, CRT_SH_PORT, DEFAULT_CT_TIMEOUT, DEFAULT_RATE_LIMIT_INTERVAL,
};
pub use extract::{
    check_ct_eligibility, deduplicate_raw_candidates, extract_ct_result, is_ct_eligible,
    san_covers_fqdn,
};
pub use models::{
    CtCacheEntry, CtCacheMetadata, CtCacheStore, CtCandidate, CtDeniedReason, CtEligibility,
    CtIssuerGroup, CtLookupResult, CtRawCandidate, CtRepresentative, CtStatus, DirectCertIdentity,
    CURRENT_CT_CACHE_SCHEMA_VERSION,
};
pub use parser::{
    issuers_match, normalize_fqdn, normalize_issuer_dn, normalize_san_value, normalize_serial_str,
    parse_crt_sh_http_response, parse_crt_sh_json, parse_crt_sh_timestamp, CtParseError,
    NormalizedIssuer, ParsedCrtShResponse, MAX_RESPONSE_BYTES,
};
