//! renew saved sessions across replicas without holding a database lock over I/O.
use super::{App, login::COMPUTER_NAME};
use anyhow::Result;
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;
use wechat_client::{
    AccountState, NativeClient, NativeOptions, NativeRequestNotSubmitted,
};

/// accounts without a saved login can still send until the current session expires.
pub fn interval(app: &App, state: &AccountState) -> Option<i64> {
    (!state.auto_auth_key.is_empty()).then_some(i64::from(app.renewal_seconds))
}

#[derive(sqlx::FromRow)]
pub struct Renewal {
    id: Uuid,
    username: String,
    credentials: Vec<u8>,
    generation: i64,
    required: bool,
    failures: i16,
}

/// serialize with message claims. the second statement sees sends that committed
/// while the first statement was acquiring the account lock.
pub async fn claim(app: &App) -> Result<Option<Renewal>> {
    let mut tx = app.db.begin().await?;
    let due: Option<Renewal> = sqlx::query_as(
        "SELECT id, username, credentials, generation, renew_failures AS failures,
                status='renew_pending' AS required
         FROM accounts WHERE renew_at <= now()
           AND (status='renew_pending' OR (status='active' AND $1))
         ORDER BY renew_at LIMIT 1 FOR UPDATE SKIP LOCKED",
    )
    .bind(app.renewal_seconds != 0)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(job) = due else {
        tx.commit().await?;
        return Ok(None);
    };
    let started = sqlx::query(
        "UPDATE accounts SET status='renewing', renew_at=now()+interval '2 minutes'
         WHERE id=$1 AND NOT EXISTS (
             SELECT 1 FROM messages WHERE account_id=$1 AND is_head AND status='sending'
         )",
    )
    .bind(job.id)
    .execute(&mut *tx)
    .await?;
    if started.rows_affected() == 0 {
        sqlx::query("UPDATE accounts SET renew_at=now()+interval '1 minute' WHERE id=$1")
            .bind(job.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(None);
    }
    tx.commit().await?;
    Ok(Some(job))
}

/// replace credentials only if a fresh QR login or recovery has not won the race.
pub async fn finish(app: &App, job: Renewal, result: Result<AccountState>) -> Result<()> {
    let (status, sealed, delay, failures) = match result {
        Ok(state) => {
            let bytes = app.vault.seal(&format!("account/{}", job.username), &state)?;
            ("active", Some(bytes), interval(app, &state), 0)
        }
        Err(e) if job.required && !e.is::<NativeRequestNotSubmitted>() => {
            ("login_required", None, None, 0)
        }
        Err(e) => {
            // failure of scheduled maintenance alone does not invalidate the session.
            let status = if job.required { "renew_pending" } else { "active" };
            let sent = !e.is::<NativeRequestNotSubmitted>();
            let failures = (job.failures + i16::from(sent)).min(7);
            let seconds = (600_i64 << (failures - 1).max(0)).min(6 * 3600);
            (status, None, Some(seconds), failures)
        }
    };
    let updated = sqlx::query(
        "UPDATE accounts SET status=$3, credentials=COALESCE($4, credentials),
             generation=generation+1, renew_at=now()+$5::bigint * interval '1 second',
             renew_failures=$6
         WHERE id=$1 AND generation=$2 AND status='renewing'",
    )
    .bind(job.id)
    .bind(job.generation)
    .bind(status)
    .bind(sealed.as_deref())
    .bind(delay)
    .bind(failures)
    .execute(&app.db)
    .await?;
    if updated.rows_affected() == 1 && sealed.is_none() {
        // protocol errors can contain identifiers or credentials.
        tracing::warn!(status, retry_seconds = delay, "session renewal failed");
    }
    Ok(())
}

/// submit one automatic login with the same device and name used at QR login.
pub async fn once(app: &App) -> Result<bool> {
    let Some(job) = claim(app).await? else { return Ok(false) };
    let state = app
        .vault
        .open(&format!("account/{}", job.username), &job.credentials)?;
    let client = NativeClient::from_account_with_transport(
        state,
        NativeOptions::default(),
        app.transport.clone(),
    )?;
    let result = timeout(Duration::from_secs(90), async {
        client.renew_session(COMPUTER_NAME).await?;
        client.quiesce_and_export().await
    })
    .await
    .unwrap_or_else(|elapsed| Err(elapsed.into()));
    finish(app, job, result).await?;
    Ok(true)
}
