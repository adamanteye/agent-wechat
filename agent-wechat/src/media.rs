//! opaque media objects. only bytes belong in S3.
use super::{App, Error};
use axum::{
    Json,
    body::Bytes,
    extract::{FromRequest, Path, Request, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use serde_json::json;
use uuid::Uuid;

/// cap resident buffers for both S3 and the single-object WeChat file upload.
pub const LIMIT: usize = 16 * 1024 * 1024;

fn key(id: Uuid) -> object_store::path::Path {
    format!("media/{id}").into()
}

/// publish the object only after S3 acknowledges the write.
pub async fn upload(
    State(app): State<App>,
    req: Request,
) -> Result<impl IntoResponse, Error> {
    let _permit = app.transfers.try_acquire().map_err(|_| Error::Unavailable)?;
    let bytes = Bytes::from_request(req, &app).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            Error::TooLarge
        } else {
            Error::Invalid("invalid_media_body")
        }
    })?;
    // the upstream CDN rejects zero-length files.
    if bytes.is_empty() {
        return Err(Error::Invalid("empty_media"));
    }
    let id = Uuid::new_v4();
    let size = bytes.len() as i32;
    sqlx::query("INSERT INTO media (id, size, status) VALUES ($1, $2, 'uploading')")
        .bind(id)
        .bind(size)
        .execute(&app.db)
        .await?;
    let result = app.bucket.put(&key(id), bytes.into()).await;
    let status = if result.is_ok() { "ready" } else { "failed" };
    sqlx::query("UPDATE media SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(&app.db)
        .await?;
    result.map_err(|_| Error::Upstream)?;
    Ok((
        StatusCode::CREATED,
        [(header::LOCATION, format!("/v1/media/{id}"))],
        Json(json!({"id":id, "size":size})),
    ))
}

/// use the same object lookup for downloads and queued file sends.
pub async fn read(app: &App, id: Uuid) -> Result<Bytes, Error> {
    let size: i32 =
        sqlx::query_scalar("SELECT size FROM media WHERE id=$1 AND status='ready'")
            .bind(id)
            .fetch_optional(&app.db)
            .await?
            .ok_or(Error::NotFound)?;
    let result = app.bucket.get(&key(id)).await.map_err(|_| Error::Upstream)?;
    // a truncated or oversized object must not reach the WeChat CDN.
    if result.meta.size != size as u64 {
        return Err(Error::Upstream);
    }
    result.bytes().await.map_err(|_| Error::Upstream)
}

/// serve untrusted files as attachments under the API authorization policy.
pub async fn download(
    State(app): State<App>,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, Error> {
    let _permit = app.transfers.try_acquire().map_err(|_| Error::Unavailable)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_DISPOSITION, "attachment"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        read(&app, id).await?,
    ))
}
