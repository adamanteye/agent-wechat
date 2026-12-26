//! service boundary tests with synthetic accounts and independent replica pools.
use super::{App, Vault, api, database, delivery, login, queue, renewal, worker};
use anyhow::Result;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{Request, StatusCode, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use object_store::{ObjectStore, aws::AmazonS3Builder, memory::InMemory};
use serde_json::{Value, json};
use std::{env, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::timeout};
use tower::ServiceExt;
use uuid::Uuid;
use wechat_client::{AccountState, DeviceProfile, transport::ProtocolTransport};

const AUTH: &str = "Bearer example-test-token";
const TEXT: &str = r#"{"type":"text","to":"peer","text":"confidential"}"#;

fn vault(byte: u8) -> Vault {
    Vault::new(&STANDARD.encode([byte; 32])).unwrap()
}

#[test]
fn state_is_bound_to_one_key_and_resource() -> Result<()> {
    let key = vault(1);
    let mut encrypted = key.seal("account/a", &42)?;
    assert_eq!(key.open::<i32>("account/a", &encrypted)?, 42);
    assert!(key.open::<i32>("account/b", &encrypted).is_err());
    assert!(vault(2).open::<i32>("account/a", &encrypted).is_err());
    encrypted[12] ^= 1;
    assert!(key.open::<i32>("account/a", &encrypted).is_err());
    Ok(())
}

async fn replica(url: &str, bucket: Arc<dyn ObjectStore>) -> Result<App> {
    let vault = Arc::new(vault(1));
    Ok(App {
        db: database(url, &vault).await?,
        vault,
        bucket,
        // a regression in the fixture must never reach a real WeChat host.
        transport: ProtocolTransport::headless(Some("http://127.0.0.1:1"))?,
        renewal_seconds: 86_400,
        authorization: AUTH.into(),
        transfers: Arc::new(Semaphore::new(2)),
    })
}

fn state() -> AccountState {
    AccountState {
        schema: 1,
        device: DeviceProfile::generate("UnifiedPCLinux x86_64".into()).unwrap(),
        uin: 1,
        own_username: "test_self".into(),
        cookie: vec![1],
        session_key: vec![1; 16],
        request_key: vec![],
        response_key: vec![],
        auto_auth_key: vec![],
        key_info: vec![],
        database_password: vec![],
        auth_snapshot: Default::default(),
        long_host: "long.weixin.qq.com".into(),
        short_host: "short.weixin.qq.com".into(),
    }
}

async fn activate(app: &App, state: &AccountState) -> Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO logins (id, status) VALUES ($1, 'completing')")
        .bind(id)
        .execute(&app.db)
        .await?;
    login::activate(app, id, state).await?;
    let account = sqlx::query_scalar("SELECT account_id FROM logins WHERE id=$1")
        .bind(id)
        .fetch_one(&app.db)
        .await?;
    // the caller can claim work immediately after a duplicate completion fails.
    assert!(login::activate(app, id, state).await.is_err());
    Ok(account)
}

async fn http(router: &Router, path: &str, key: &str, body: &str) -> (u16, Bytes) {
    let req = Request::builder()
        .uri(path)
        .method(if body.is_empty() { "GET" } else { "POST" })
        .header(header::AUTHORIZATION, AUTH)
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", key)
        .body(Body::from(body.to_owned()))
        .unwrap();
    let response = router.clone().oneshot(req).await.unwrap();
    let status = response.status().as_u16();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    (status, to_bytes(response.into_body(), 4096).await.unwrap())
}

async fn get(router: &Router, path: &str) -> Value {
    let (status, body) = http(router, path, "", "").await;
    assert_eq!(status, 200);
    serde_json::from_slice(&body).unwrap()
}

async fn enqueue(router: &Router, path: &str, key: &str) -> Result<Uuid> {
    let (status, body) = http(router, path, key, TEXT).await;
    assert_eq!(status, 202);
    let message: Value = serde_json::from_slice(&body)?;
    assert!(message.get("is_head").is_none());
    Ok(serde_json::from_value(message["id"].clone())?)
}

async fn independent_heads(a: &App, b: &App) -> Result<()> {
    let router = api::router(a.clone());
    let mut alice = state();
    alice.own_username = "alice".into();
    let mut bob = state();
    bob.own_username = "bob".into();
    let account = activate(a, &alice).await?;
    let other = activate(b, &bob).await?;
    let path = format!("/v1/accounts/{account}/messages");
    let other_path = format!("/v1/accounts/{other}/messages");
    let first = enqueue(&router, &path, "first").await?;
    let second = enqueue(&router, &path, "second").await?;
    let third = enqueue(&router, &other_path, "third").await?;

    // a locked account must not block another account or let its own tail skip ahead.
    let mut tx = a.db.begin().await?;
    sqlx::query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(account)
        .fetch_one(&mut *tx)
        .await?;
    let other_job = timeout(Duration::from_secs(5), queue::claim(b)).await??.unwrap();
    assert_eq!(other_job.id, third);
    tx.commit().await?;
    let job = queue::claim(a).await?.unwrap();
    assert_eq!(job.id, first);
    assert!(queue::claim(b).await?.is_none());
    delivery::finish(a, &job, &alice, delivery::Outcome::Failed).await?;
    let job = queue::claim(b).await?.unwrap();
    assert_eq!(job.id, second);
    delivery::finish(b, &job, &alice, delivery::Outcome::Rejected).await?;

    // either transaction may get the account lock first as the queue empties.
    let (done, added) = tokio::join!(
        delivery::finish(b, &other_job, &bob, delivery::Outcome::Unknown),
        enqueue(&router, &other_path, "fourth")
    );
    done?;
    let id = added?;
    let events = get(&router, &format!("/v1/events?resource_id={id}")).await;
    assert_eq!(events.as_array().unwrap().len(), 1);
    let job = queue::claim(a).await?.unwrap();
    assert_eq!(job.id, id);
    delivery::finish(a, &job, &bob, delivery::Outcome::Rejected).await?;
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM messages WHERE is_head")
            .fetch_one(&a.db)
            .await?;
    assert_eq!(remaining, 0);
    Ok(())
}

async fn expired_login(a: &App, b: &App) -> Result<()> {
    let id = Uuid::new_v4();
    let challenge = json!({
        "schema":1, "device":state().device.clone(), "computer_name":"test",
        "qr_png":[1], "width":1, "height":1, "created_at":1, "expires_at":2,
        "identifier":[1], "notify_key":[1], "cookie":[], "key_version":10014,
        "long_host":"long.weixin.qq.com", "short_host":"short.weixin.qq.com",
        "status":"pending", "credential3":null, "credential4":null
    });
    sqlx::query("INSERT INTO logins (id,status,attempt) VALUES($1,'pending',$2)")
        .bind(id)
        .bind(a.vault.seal(&format!("login/{id}"), &challenge)?)
        .execute(&a.db)
        .await?;
    let (p, q) = tokio::join!(login::poll(a), login::poll(b));
    assert_ne!(p?, q?);
    let expired: (String, bool) =
        sqlx::query_as("SELECT status, attempt IS NULL FROM logins WHERE id=$1")
            .bind(id)
            .fetch_one(&b.db)
            .await?;
    assert_eq!(expired, ("expired".into(), true));
    Ok(())
}

async fn lifecycle(a: &App, b: &App) -> Result<()> {
    let first = api::router(a.clone());
    let second = api::router(b.clone());
    let no_token = Request::get("/v1/accounts").body(Body::empty())?;
    assert_eq!(first.clone().oneshot(no_token).await?.status(), StatusCode::UNAUTHORIZED);
    expired_login(a, b).await?;

    let mut session = state();
    let account = activate(a, &session).await?;
    let path = format!("/v1/accounts/{account}/messages");
    assert_eq!(http(&first, &path, "", TEXT).await.0, 400);
    let (x, y) = tokio::join!(
        http(&first, &path, "same", TEXT),
        http(&second, &path, "same", TEXT)
    );
    assert!(matches!((x.0, y.0), (202, 200) | (200, 202)));
    assert_eq!(x.1, y.1);
    let changed = r#"{"type":"text","to":"other","text":"confidential"}"#;
    assert_eq!(http(&first, &path, "same", changed).await.0, 409);
    let second_id = enqueue(&first, &path, "second").await?;

    // a second queued message cannot bypass this account's in-flight one.
    let (x, y) = tokio::join!(queue::claim(a), queue::claim(b));
    let (x, y) = (x?, y?);
    assert_ne!(x.is_some(), y.is_some());
    let job = x.or(y).unwrap();
    assert!(!String::from_utf8_lossy(&job.payload).contains("confidential"));
    assert!(queue::claim(b).await?.is_none());
    let mut newer = session.clone();
    newer.cookie = vec![5];
    assert_eq!(activate(b, &newer).await?, account);
    delivery::finish(a, &job, &session, delivery::Outcome::Accepted("42".into())).await?;
    let msg = get(&second, &format!("/v1/messages/{}", job.id)).await;
    assert_eq!(msg["server_id"], "42");
    let log = get(&first, &format!("/v1/events?resource_id={}", job.id)).await;
    assert_eq!(log[0]["status"], "accepted");
    assert_eq!(log[1]["status"], "sending");
    assert_eq!(log[2]["status"], "queued");

    let next = queue::claim(b).await?.unwrap();
    assert_eq!(next.id, second_id);
    session = a.vault.open("account/test_self", &next.credentials)?;
    assert_eq!(session.cookie, [5]);
    // a crashed worker cannot cause an automatic replay or a stale write.
    let expired = enqueue(&first, &path, "expired").await?;
    let pending_id = enqueue(&second, &path, "pending").await?;
    assert!(queue::claim(a).await?.is_none());
    sqlx::query("UPDATE messages SET started_at=now()-interval '3 minutes' WHERE id=$1")
        .bind(next.id)
        .execute(&a.db)
        .await?;
    tokio::try_join!(worker::recover(a), worker::recover(b))?;
    let job = queue::claim(a).await?.unwrap();
    assert_eq!(job.id, expired);
    delivery::finish(b, &next, &session, delivery::Outcome::SessionRejected).await?;
    assert!(queue::claim(a).await?.is_none());
    let accounts = get(&first, "/v1/accounts").await;
    assert!(accounts.as_array().unwrap().iter().all(|a| a["status"] == "active"));
    let msg = get(&first, &format!("/v1/messages/{}", next.id)).await;
    assert_eq!(msg["status"], "unknown");
    assert_eq!(msg["reason"], "worker_interrupted");
    // expired sessions pause pending work. old keys still identify their original task.
    delivery::finish(a, &job, &session, delivery::Outcome::SessionRejected).await?;
    assert!(queue::claim(b).await?.is_none());
    assert_eq!(http(&second, &path, "expired", TEXT).await.0, 200);
    assert_eq!(http(&second, &path, "fresh", TEXT).await.0, 409);
    assert_eq!(activate(b, &session).await?, account);
    let pending = queue::claim(a).await?.unwrap();
    assert_eq!(pending.id, pending_id);
    delivery::finish(a, &pending, &session, delivery::Outcome::Rejected).await?;

    let (code, upload) = http(&first, "/v1/media", "", "synthetic bytes").await;
    assert_eq!(code, 201);
    let media: Uuid = serde_json::from_slice::<Value>(&upload)?["id"]
        .as_str()
        .unwrap()
        .parse()?;
    let (code, bytes) = http(&second, &format!("/v1/media/{media}"), "", "").await;
    assert_eq!(code, 200);
    assert_eq!(&bytes[..], b"synthetic bytes");
    let file =
        json!({"type":"file", "to":"peer", "media_id":media, "filename":"test.bin"});
    let (code, message) = http(&first, &path, "attachment", &file.to_string()).await;
    assert_eq!(code, 202);
    let task: Value = serde_json::from_slice(&message)?;
    // remove the test object before dispatch. the worker must stop before the CDN.
    a.bucket.delete(&format!("media/{media}").into()).await?;
    assert!(delivery::once(b).await?);
    let path = format!("/v1/messages/{}", task["id"].as_str().unwrap());
    let failed = get(&first, &path).await;
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["reason"], "not_submitted");
    Ok(())
}

async fn due(app: &App, account: Uuid) -> Result<()> {
    sqlx::query("UPDATE accounts SET renew_at=now()-interval '1 second' WHERE id=$1")
        .bind(account)
        .execute(&app.db)
        .await?;
    Ok(())
}

async fn schedule(app: &App, account: Uuid, status: &str, seconds: i64) -> Result<()> {
    let (actual, delay): (String, i64) = sqlx::query_as(
        "SELECT status, extract(epoch FROM renew_at-now())::bigint
         FROM accounts WHERE id=$1",
    )
    .bind(account)
    .fetch_one(&app.db)
    .await?;
    assert_eq!(actual, status);
    assert!((seconds - 10..=seconds).contains(&delay), "delay {delay}");
    Ok(())
}

async fn renewals(a: &App, b: &App) -> Result<()> {
    use wechat_client::protobuf as p;

    let mut session = state();
    session.own_username = "renewable".into();
    session.auto_auth_key = p::message(&[
        p::bytes(1, &p::buffer(&[1; 32])),
        p::bytes(2, &p::buffer(b"test")),
    ])?;
    let account = activate(a, &session).await?;
    let path = format!("/v1/accounts/{account}/messages");
    let router = api::router(b.clone());
    schedule(a, account, "active", 86_400).await?;
    assert!(renewal::claim(b).await?.is_none());
    due(a, account).await?;
    let mut disabled = b.clone();
    disabled.renewal_seconds = 0;
    assert!(renewal::claim(&disabled).await?.is_none());

    // one worker may rotate the credentials. admissions continue during renewal.
    let (x, y) = tokio::try_join!(renewal::claim(a), renewal::claim(b))?;
    assert_ne!(x.is_some(), y.is_some());
    let id = enqueue(&router, &path, "before").await?;
    assert!(queue::claim(a).await?.is_none());
    session.cookie = vec![2];
    renewal::finish(a, x.or(y).unwrap(), Ok(session.clone())).await?;
    schedule(a, account, "active", 86_400).await?;
    let job = queue::claim(b).await?.unwrap();
    assert_eq!(job.id, id);
    let saved: AccountState = a.vault.open("account/renewable", &job.credentials)?;
    assert_eq!(saved.cookie, [2]);
    due(a, account).await?;
    assert!(renewal::claim(a).await?.is_none());
    schedule(a, account, "active", 60).await?;

    // a rejected send triggers renewal even with periodic maintenance disabled.
    let next = enqueue(&router, &path, "after").await?;
    delivery::finish(b, &job, &session, delivery::Outcome::SessionRejected).await?;
    assert!(queue::claim(a).await?.is_none());
    // the unavailable local proxy fails before the request can leave the host.
    assert!(renewal::once(&disabled).await?);
    schedule(b, account, "renew_pending", 600).await?;
    assert!(queue::claim(a).await?.is_none());
    due(a, account).await?;
    let retry = renewal::claim(a).await?.unwrap();
    renewal::finish(a, retry, Ok(session.clone())).await?;
    let job = queue::claim(b).await?.unwrap();
    assert_eq!(job.id, next);
    let original = get(&router, &format!("/v1/messages/{id}")).await;
    assert_eq!(original["status"], "rejected");
    delivery::finish(a, &job, &session, delivery::Outcome::SessionRejected).await?;
    let retry = renewal::claim(b).await?.unwrap();
    renewal::finish(b, retry, Err(anyhow::anyhow!("rejected"))).await?;
    assert_eq!(http(&router, &path, "paused", TEXT).await.0, 409);

    // scheduled failures keep the old session usable and persist backoff.
    activate(a, &session).await?;
    for seconds in [600, 1200, 2400, 4800, 9600, 19200, 21600, 21600] {
        due(a, account).await?;
        let renew = renewal::claim(b).await?.unwrap();
        renewal::finish(b, renew, Err(anyhow::anyhow!("declined"))).await?;
        schedule(a, account, "active", seconds).await?;
    }
    due(a, account).await?;
    let old = renewal::claim(a).await?.unwrap();
    let mut newer = session.clone();
    newer.cookie = vec![3];
    activate(b, &newer).await?;
    renewal::finish(a, old, Ok(session.clone())).await?;
    schedule(a, account, "active", 86_400).await?;
    enqueue(&router, &path, "newer").await?;
    let job = queue::claim(a).await?.unwrap();
    let saved: AccountState = a.vault.open("account/renewable", &job.credentials)?;
    assert_eq!(saved.cookie, [3]);
    delivery::finish(a, &job, &newer, delivery::Outcome::Rejected).await?;

    // an interrupted exchange cannot silently retry or adopt a late reply.
    due(a, account).await?;
    let abandoned = renewal::claim(b).await?.unwrap();
    due(a, account).await?;
    worker::recover(a).await?;
    renewal::finish(b, abandoned, Ok(session)).await?;
    assert_eq!(http(&router, &path, "late", TEXT).await.0, 409);
    Ok(())
}

#[tokio::test]
#[ignore = "requires an isolated TEST_DATABASE_URL"]
async fn postgres_replicas() -> Result<()> {
    let url = env::var("TEST_DATABASE_URL")?;
    let admin = sqlx::PgPool::connect(&url).await?;
    let schema = format!("test_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&admin)
        .await?;
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}options[search_path]={schema}");
    let bucket: Arc<dyn ObjectStore> = match env::var("TEST_S3_BUCKET") {
        Ok(name) => Arc::new(AmazonS3Builder::from_env().with_bucket_name(name).build()?),
        Err(_) => Arc::new(InMemory::new()),
    };
    let a = replica(&url, bucket.clone()).await?;
    let b = replica(&url, bucket).await?;
    assert!(database(&url, &vault(2)).await.is_err());
    independent_heads(&a, &b).await?;
    lifecycle(&a, &b).await?;
    renewals(&a, &b).await?;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&admin)
        .await?;
    Ok(())
}
