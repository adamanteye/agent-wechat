//! idempotent message admission and exclusive per-account delivery.
use super::{App, Error};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgTransaction;
use uuid::Uuid;
use wechat_client::wire;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Send {
    Text { to: String, text: String },
    File { to: String, media_id: Uuid, filename: String },
}

impl Send {
    fn validate(&self) -> Result<(), Error> {
        let to = match self {
            Self::Text { to, text } => {
                // enforce the protocol's byte limits before admitting the request.
                wire::text_send_request(to, text, 1, 1)
                    .map_err(|_| Error::Invalid("invalid_text"))?;
                to
            }
            Self::File { to, filename, .. } => {
                // WeChat expects a single filename component, never a path.
                if filename.is_empty()
                    || filename.len() > 255
                    || matches!(filename.as_str(), "." | "..")
                    || filename.contains(['/', '\\'])
                    || filename.chars().any(char::is_control)
                {
                    return Err(Error::Invalid("invalid_filename"));
                }
                to
            }
        };
        // only accept an exact WeChat username or room identifier.
        if to.is_empty()
            || to.len() > 256
            || to.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(Error::Invalid("invalid_recipient"));
        }
        Ok(())
    }
}

#[derive(sqlx::FromRow, Serialize)]
struct Message {
    id: Uuid,
    account_id: Uuid,
    status: String,
    created_at: DateTime<Utc>,
    server_id: Option<String>,
    reason: Option<String>,
}

const FIELDS: &str = "id, account_id, status, created_at, server_id, reason";

/// serialize admission with head changes. a replay works even after sign-out.
pub async fn enqueue(
    State(app): State<App>,
    Path(account): Path<Uuid>,
    headers: HeaderMap,
    Json(request): Json<Send>,
) -> Result<impl IntoResponse, Error> {
    let mut keys = headers.get_all("idempotency-key").iter();
    let key = keys
        .next()
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            (1..=128).contains(&v.len())
                && v.bytes().all(|b| b.is_ascii_graphic())
                && keys.next().is_none()
        })
        .ok_or(Error::Invalid("invalid_idempotency_key"))?;
    request.validate()?;
    let mut tx = app.db.begin().await?;
    let status: String =
        sqlx::query_scalar("SELECT status FROM accounts WHERE id=$1 FOR UPDATE")
            .bind(account)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Error::NotFound)?;
    let existing: Option<(Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT id, payload FROM messages WHERE account_id=$1 AND request_key=$2",
    )
    .bind(account)
    .bind(key)
    .fetch_optional(&mut *tx)
    .await?;
    let (id, code) = if let Some((id, bytes)) = existing {
        // one key must never refer to two different recipients or messages.
        let old: Send = app.vault.open(&format!("message/{account}/{id}"), &bytes)?;
        if old != request {
            return Err(Error::Conflict("idempotency_conflict"));
        }
        (id, StatusCode::OK)
    } else {
        if status == "login_required" {
            return Err(Error::Conflict("login_required"));
        }
        if let Send::File { media_id, .. } = &request {
            sqlx::query("SELECT 1 FROM media WHERE id=$1 AND status='ready'")
                .bind(media_id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(Error::NotFound)?;
        }
        let id = Uuid::new_v4();
        let sealed = app.vault.seal(&format!("message/{account}/{id}"), &request)?;
        sqlx::query(
            "INSERT INTO messages (id, account_id, request_key, payload, status, is_head)
             VALUES ($1, $2, $3, $4, 'queued',
                     NOT EXISTS (SELECT 1 FROM messages WHERE account_id=$2 AND is_head))",
        )
        .bind(id)
        .bind(account)
        .bind(key)
        .bind(sealed)
        .execute(&mut *tx)
        .await?;
        (id, StatusCode::ACCEPTED)
    };
    let row: Message =
        sqlx::query_as(&format!("SELECT {FIELDS} FROM messages WHERE id=$1"))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok((code, [(header::LOCATION, format!("/v1/messages/{id}"))], Json(row)))
}

/// report acceptance and uncertainty without echoing message content.
pub async fn get(
    State(app): State<App>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, Error> {
    let row: Message =
        sqlx::query_as(&format!("SELECT {FIELDS} FROM messages WHERE id=$1"))
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or(Error::NotFound)?;
    Ok(Json(row))
}

#[derive(sqlx::FromRow)]
pub struct Job {
    pub id: Uuid,
    pub account_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub payload: Vec<u8>,
    pub username: String,
    pub generation: i64,
    pub credentials: Vec<u8>,
}

/// commit the handoff marker before network I/O. skipped account locks let
/// another replica advance a different account without breaking FIFO order.
pub async fn claim(app: &App) -> Result<Option<Job>, sqlx::Error> {
    sqlx::query_as(
        "WITH next AS (
             SELECT m.id, a.username, a.credentials, a.generation
             FROM messages m JOIN accounts a ON a.id = m.account_id
             WHERE m.is_head AND m.status = 'queued' AND a.status = 'active'
             ORDER BY m.seq LIMIT 1 FOR UPDATE OF a SKIP LOCKED
         )
         UPDATE messages m SET status='sending', started_at=now()
         FROM next WHERE m.id=next.id AND m.is_head AND m.status='queued'
         RETURNING m.id, m.account_id, m.created_at, m.payload,
                   next.username, next.generation, next.credentials",
    )
    .fetch_optional(&app.db)
    .await
}

/// retire a sending head and promote its successor. callers hold the account lock.
/// a late reply after recovery must leave both the queue and credentials alone.
pub async fn complete(
    tx: &mut PgTransaction<'_>,
    id: Uuid,
    status: &str,
    server_id: Option<&str>,
    reason: Option<&str>,
) -> Result<bool, sqlx::Error> {
    let account: Option<Uuid> = sqlx::query_scalar(
        "UPDATE messages SET status=$2, server_id=$3, reason=$4, is_head=false
         WHERE id=$1 AND is_head AND status='sending' RETURNING account_id",
    )
    .bind(id)
    .bind(status)
    .bind(server_id)
    .bind(reason)
    .fetch_optional(tx.as_mut())
    .await?;
    let Some(account) = account else { return Ok(false) };
    sqlx::query(
        "UPDATE messages SET is_head=true WHERE id=(
             SELECT id FROM messages WHERE account_id=$1 AND status='queued'
             ORDER BY seq LIMIT 1
         )",
    )
    .bind(account)
    .execute(tx.as_mut())
    .await?;
    Ok(true)
}

/// bound the number of account locks held together after a service outage.
pub async fn recover(app: &App) -> Result<bool, sqlx::Error> {
    let mut tx = app.db.begin().await?;
    let expired: Vec<Uuid> = sqlx::query_scalar(
        "SELECT m.id FROM messages m JOIN accounts a ON a.id=m.account_id
         WHERE m.is_head AND m.status='sending'
           AND m.started_at < now() - interval '2 minutes'
         LIMIT 32 FOR UPDATE OF a SKIP LOCKED",
    )
    .fetch_all(&mut *tx)
    .await?;
    let recovered = !expired.is_empty();
    for id in expired {
        complete(&mut tx, id, "unknown", None, Some("worker_interrupted")).await?;
    }
    tx.commit().await?;
    Ok(recovered)
}
