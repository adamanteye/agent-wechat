//! resumable QR login with one credential exchange per approved challenge.
use super::{App, Error, renewal};
use anyhow::{Result, bail};
use axum::{
    Json,
    extract::{Path, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;
use wechat_client::{
    AccountState, DeviceProfile, LoginAttempt, LoginStatus, NativeClient, NativeOptions,
    ServiceRejected, is_retryable_login_poll_error,
};

const QR_TIMEOUT: Duration = Duration::from_secs(35);
// keep the host or pod name out of login requests.
pub const COMPUTER_NAME: &str = "deepin";

/// issue a QR challenge and persist it before advertising its location.
pub async fn create(State(app): State<App>) -> Result<impl IntoResponse, Error> {
    let client = NativeClient::with_transport(NativeOptions::default(), app.transport)?;
    let device = DeviceProfile::generate("UnifiedPCLinux x86_64".into())?;
    let attempt = timeout(QR_TIMEOUT, client.start_qr_login_async(device, COMPUTER_NAME))
        .await
        .map_err(|_| Error::Upstream)?
        .map_err(|_| Error::Upstream)?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO logins (id, status, attempt) VALUES ($1, 'pending', $2)")
        .bind(id)
        .bind(app.vault.seal(&format!("login/{id}"), &attempt)?)
        .execute(&app.db)
        .await?;

    let location = format!("/v1/logins/{id}");
    let body = json!({
        "id": id, "status": "pending", "expires_at": attempt.expires_at,
        "qr_url": format!("{location}/qr"),
    });
    Ok((StatusCode::CREATED, [(header::LOCATION, location)], Json(body)))
}

/// reading a login never starts or repeats a WeChat operation.
pub async fn get(
    State(app): State<App>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, Error> {
    let (status, account_id): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, account_id FROM logins WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or(Error::NotFound)?;
    Ok(Json(json!({ "id": id, "status": status, "account_id": account_id })))
}

/// a scanned challenge can outlive its QR image while awaiting phone approval.
pub async fn qr(
    State(app): State<App>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, Error> {
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT attempt FROM logins WHERE id = $1")
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or(Error::NotFound)?;
    let sealed = sealed.ok_or(Error::Conflict("qr_unavailable"))?;
    let mut attempt: LoginAttempt = app.vault.open(&format!("login/{id}"), &sealed)?;
    if app.transport.clock.unix_time_secs()? >= attempt.expires_at {
        return Err(Error::Conflict("qr_expired"));
    }
    let headers =
        [(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "no-store")];
    Ok((headers, std::mem::take(&mut attempt.qr_png)))
}

/// reserve one poll without holding a database connection over network I/O.
pub async fn poll(app: &App) -> Result<bool> {
    let claim: Option<(Uuid, Vec<u8>, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE logins SET next_poll = now() + interval '60 seconds'
         WHERE id = (
             SELECT id FROM logins
             WHERE status IN ('pending', 'scanned') AND next_poll <= now()
             ORDER BY next_poll LIMIT 1 FOR UPDATE SKIP LOCKED
         ) RETURNING id, attempt, next_poll",
    )
    .fetch_optional(&app.db)
    .await?;
    let Some((id, encrypted, lease)) = claim else {
        return Ok(false);
    };

    let client =
        NativeClient::with_transport(NativeOptions::default(), app.transport.clone())?;
    let key = format!("login/{id}");
    let mut attempt: LoginAttempt = app.vault.open(&key, &encrypted)?;
    let polled = timeout(QR_TIMEOUT, client.poll_login_async(&mut attempt)).await;
    let state = match polled {
        Ok(Ok(status)) => Some(status),
        Ok(Err(ref e)) if is_retryable_login_poll_error(e) => Some(attempt.status),
        Err(_) => Some(attempt.status),
        Ok(Err(_)) => None,
    };
    let status = match state {
        Some(LoginStatus::Pending) => "pending",
        Some(LoginStatus::Scanned) => "scanned",
        Some(LoginStatus::Approved) => "completing",
        Some(LoginStatus::Expired) => "expired",
        Some(LoginStatus::Cancelled) => "cancelled",
        Some(LoginStatus::Rejected) => "rejected",
        Some(LoginStatus::Completed) | None => "failed",
    };

    // discard approved secrets and commit the non-repeatable step before
    // handing off to WeChat. a stale poll must not overwrite a newer claim.
    let next = matches!(status, "pending" | "scanned")
        .then(|| app.vault.seal(&key, &attempt))
        .transpose()?;
    let saved = sqlx::query(
        "UPDATE logins SET status = $3, attempt = $4,
             next_poll = now() + CASE WHEN $3 = 'completing' THEN interval '120 seconds'
                                      ELSE interval '2 seconds' END
         WHERE id = $1 AND next_poll = $2 AND status IN ('pending', 'scanned')",
    )
    .bind(id)
    .bind(lease)
    .bind(status)
    .bind(next)
    .execute(&app.db)
    .await?;
    if status == "completing" && saved.rows_affected() == 1 {
        let exchange = client.complete_login_async(&mut attempt);
        let outcome = match timeout(Duration::from_secs(90), exchange).await {
            Ok(Ok(state)) => {
                activate(app, id, &state).await?;
                return Ok(true);
            }
            Ok(Err(e)) if ServiceRejected::find(&e).is_some() => "rejected",
            _ => "unknown",
        };
        sqlx::query(
            "UPDATE logins SET status = $2 WHERE id = $1 AND status = 'completing'",
        )
        .bind(id)
        .bind(outcome)
        .execute(&app.db)
        .await?;
    }
    Ok(true)
}

/// publish the account and completed login together. a fresh generation
/// prevents a concurrent send with old credentials from replacing this session.
pub async fn activate(app: &App, id: Uuid, state: &AccountState) -> Result<()> {
    let username = &state.own_username;
    let sealed = app.vault.seal(&format!("account/{username}"), state)?;
    let mut tx = app.db.begin().await?;
    let account: Uuid = sqlx::query_scalar(
        "INSERT INTO accounts (id, username, credentials, status, renew_at)
         VALUES ($1, $2, $3, 'active', now() + $4::bigint * interval '1 second')
         ON CONFLICT (username) DO UPDATE SET credentials = EXCLUDED.credentials,
             generation = accounts.generation + 1, status = 'active',
             renew_at = EXCLUDED.renew_at, renew_failures = 0
         RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(username)
    .bind(sealed)
    .bind(renewal::interval(app, state))
    .fetch_one(&mut *tx)
    .await?;
    let done = sqlx::query(
        "UPDATE logins SET status = 'completed', account_id = $2
         WHERE id = $1 AND status = 'completing'",
    )
    .bind(id)
    .bind(account)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() == 0 {
        // release the account lock before another replica polls with SKIP LOCKED.
        tx.rollback().await?;
        bail!("login no longer completing");
    }
    tx.commit().await?;
    Ok(())
}
