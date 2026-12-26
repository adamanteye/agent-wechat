//! authenticated JSON resources, probes and the state transition log.
use super::{App, login, media, queue};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Duration;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub enum Error {
    Unauthorized,
    NotFound,
    Invalid(&'static str),
    Conflict(&'static str),
    Unavailable,
    Upstream,
    Internal,
    TooLarge,
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        // database detail can contain request parameters.
        tracing::error!(code = ?error.as_database_error().and_then(|e| e.code()),
            "database request failed");
        Self::Unavailable
    }
}

impl From<anyhow::Error> for Error {
    fn from(_: anyhow::Error) -> Self {
        tracing::error!("internal request failed");
        Self::Internal
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        use StatusCode as Code;
        let (status, code) = match self {
            Self::Unauthorized => (Code::UNAUTHORIZED, "unauthorized"),
            Self::NotFound => (Code::NOT_FOUND, "not_found"),
            Self::Invalid(code) => (Code::BAD_REQUEST, code),
            Self::Conflict(code) => (Code::CONFLICT, code),
            Self::Unavailable => (Code::SERVICE_UNAVAILABLE, "unavailable"),
            Self::Upstream => (Code::BAD_GATEWAY, "upstream_failure"),
            Self::TooLarge => (Code::PAYLOAD_TOO_LARGE, "payload_too_large"),
            Self::Internal => (Code::INTERNAL_SERVER_ERROR, "internal_error"),
        };
        let mut response = (status, Json(json!({"error": code}))).into_response();
        if status == Code::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        response
    }
}

async fn protect(State(app): State<App>, request: Request, next: Next) -> Response {
    // authenticate before consuming bodies or starting protocol exchanges.
    let mut auth = request.headers().get_all(header::AUTHORIZATION).iter();
    let value = auth.next().map(|h| h.as_bytes()).unwrap_or_default();
    if auth.next().is_some() || !bool::from(value.ct_eq(app.authorization.as_bytes())) {
        return Error::Unauthorized.into_response();
    }
    let mut response = tokio::time::timeout(Duration::from_secs(60), next.run(request))
        .await
        .unwrap_or_else(|_| Error::Unavailable.into_response());
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

async fn ready(State(app): State<App>) -> Result<StatusCode, Error> {
    sqlx::query("SELECT 1").execute(&app.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
struct Account {
    id: Uuid,
    username: String,
    status: String,
}

async fn accounts(State(app): State<App>) -> Result<Json<Vec<Account>>, Error> {
    let rows =
        sqlx::query_as("SELECT id, username, status FROM accounts ORDER BY username")
            .fetch_all(&app.db)
            .await?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct History {
    resource_id: Uuid,
    before: Option<i64>,
}

#[derive(Serialize, sqlx::FromRow)]
struct Event {
    id: i64,
    occurred_at: DateTime<Utc>,
    resource: String,
    resource_id: Uuid,
    status: String,
}

async fn events(
    State(app): State<App>,
    Query(query): Query<History>,
) -> Result<Json<Vec<Event>>, Error> {
    let rows = sqlx::query_as(
        "SELECT id, occurred_at, resource, resource_id, status FROM events
         WHERE resource_id = $1 AND id < $2 ORDER BY id DESC LIMIT 100",
    )
    .bind(query.resource_id)
    .bind(query.before.unwrap_or(i64::MAX))
    .fetch_all(&app.db)
    .await?;
    Ok(Json(rows))
}

/// only liveness and readiness are accessible without a service token.
pub fn router(app: App) -> Router {
    let api = Router::new()
        .route("/accounts", get(accounts))
        .route("/logins", post(login::create))
        .route("/logins/{id}", get(login::get))
        .route("/logins/{id}/qr", get(login::qr))
        .route(
            "/accounts/{id}/messages",
            post(queue::enqueue).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route("/messages/{id}", get(queue::get))
        .route("/media", post(media::upload).layer(DefaultBodyLimit::max(media::LIMIT)))
        .route("/media/{id}", get(media::download))
        .route("/events", get(events))
        .layer(middleware::from_fn_with_state(app.clone(), protect));
    Router::new()
        .route("/livez", get(|| async { StatusCode::NO_CONTENT }))
        .route("/readyz", get(ready))
        .nest("/v1", api)
        .with_state(app)
}
