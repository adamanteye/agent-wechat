//! MMTLS short-link early-data exchange helpers for standard and opt-in raw RPCs.

use super::*;

/// Asynchronous MMTLS short-link exchange using a pluggable [`HttpTransport`]
/// and [`Clock`].
pub async fn short_exchange_async(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    timeout: Duration,
    http: &dyn HttpTransport,
    clock: &dyn Clock,
) -> Result<Vec<u8>> {
    short_exchange_inner(session, host, path, payload, timeout, http, clock, false).await
}

/// Asynchronous MMTLS short-link exchange for opt-in raw authenticated RPCs,
/// validating `path` with [`crate::raw_rpc::validate_raw_rpc_path`] instead of
/// the standard route allowlist.
pub(crate) async fn short_exchange_raw_async(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    timeout: Duration,
    http: &dyn HttpTransport,
    clock: &dyn Clock,
) -> Result<Vec<u8>> {
    short_exchange_inner(session, host, path, payload, timeout, http, clock, true).await
}

#[allow(clippy::too_many_arguments)]
async fn short_exchange_inner(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    timeout: Duration,
    http: &dyn HttpTransport,
    clock: &dyn Clock,
    allow_raw_path: bool,
) -> Result<Vec<u8>> {
    let (exchange, wire) = ShortExchange::start(
        session,
        host,
        path,
        payload,
        clock.unix_time_secs()?,
        allow_raw_path,
    )?;
    let url = url::Url::parse(&format!(
        "http://{host}/mmtls/{}",
        hex::encode(random::<4>()?)
    ))?;
    let response = http
        .send(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("User-Agent".into(), "MicroMessenger Client".into()),
                ("Upgrade".into(), "mmtls".into()),
                ("Accept".into(), "*/*".into()),
                ("Cache-Control".into(), "no-cache".into()),
                ("Connection".into(), "close".into()),
            ],
            body: wire,
            timeout,
            max_response_bytes: crate::MAX_MESSAGE_BYTES,
        })
        .await?;
    ensure!(
        response.status == 200,
        "Native shortlink HTTP status {}",
        response.status
    );
    exchange.finish(&response.body)
}
