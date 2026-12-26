//! stateless HTTP service for WeChat notifications.
mod api;
mod delivery;
mod login;
mod media;
mod queue;
mod renewal;
mod vault;
mod worker;

#[cfg(test)]
mod tests;

use self::{api::Error, vault::Vault};
use anyhow::{Context, Result, ensure};
use object_store::{ObjectStore, aws::AmazonS3Builder};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{env, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::{Semaphore, watch},
};
use wechat_client::transport::ProtocolTransport;

/// only connection pools, fixed configuration and local resource limits are shared.
#[derive(Clone)]
struct App {
    db: PgPool,
    vault: Arc<Vault>,
    bucket: Arc<dyn ObjectStore>,
    transport: ProtocolTransport,
    renewal_seconds: u32,
    authorization: Arc<str>,
    transfers: Arc<Semaphore>,
}

fn required(name: &str) -> Result<String> {
    env::var(name).with_context(|| format!("missing {name}"))
}

fn bucket() -> Result<Arc<dyn ObjectStore>> {
    let store = AmazonS3Builder::from_env().with_bucket_name(required("S3_BUCKET")?);
    Ok(Arc::new(store.build()?))
}

async fn database(url: &str, vault: &Vault) -> Result<PgPool> {
    let db = PgPoolOptions::new()
        .acquire_timeout(Duration::from_secs(5))
        .connect(url)
        .await?;
    sqlx::migrate!().run(&db).await?;
    sqlx::query("INSERT INTO vault_check (sealed) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(vault.seal("vault", &())?)
        .execute(&db)
        .await?;
    // refuse a wrong key before it can make queued work unreadable.
    let sentinel: Vec<u8> = sqlx::query_scalar("SELECT sealed FROM vault_check")
        .fetch_one(&db)
        .await?;
    vault.open::<()>("vault", &sentinel).context("STATE_KEY mismatch")?;
    Ok(db)
}

impl App {
    async fn load() -> Result<Self> {
        let token = required("API_TOKEN")?;
        // an empty or truncated secret would expose all accounts on a dual-stack bind.
        ensure!(
            token.len() >= 32 && token.bytes().all(|c| c.is_ascii_graphic()),
            "API_TOKEN needs at least 32 visible ASCII characters"
        );
        let vault = Arc::new(Vault::new(&required("STATE_KEY")?)?);
        let transport =
            ProtocolTransport::headless(env::var("WECHAT_PROXY").ok().as_deref())?;
        let bucket = bucket()?;
        let renewal_seconds = match env::var("SESSION_RENEWAL_SECONDS") {
            Ok(s) => s.parse().context("invalid SESSION_RENEWAL_SECONDS")?,
            Err(env::VarError::NotPresent) => 86_400,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            renewal_seconds == 0 || renewal_seconds >= 300,
            "SESSION_RENEWAL_SECONDS must be zero or at least 300"
        );
        Ok(Self {
            db: database(&required("DATABASE_URL")?, &vault).await?,
            vault,
            transport,
            renewal_seconds,
            bucket,
            authorization: format!("Bearer {token}").into(),
            transfers: Arc::new(Semaphore::new(4)),
        })
    }
}

/// let the HTTP listener and background workers drain together on SIGTERM.
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_max_level(tracing::Level::INFO).init();
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let app = App::load().await?;
    let listen = env::var("LISTEN").unwrap_or_else(|_| "[::]:8080".into());
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!(%listen, "listening");
    let (stop, mut shutdown) = watch::channel(false);
    let server = axum::serve(listener, api::router(app.clone())).with_graceful_shutdown(
        async move {
            let _ = shutdown.changed().await;
        },
    );
    let run = async {
        tokio::try_join!(
            async { server.await.map_err(anyhow::Error::from) },
            worker::run(&app, stop.subscribe()),
        )?;
        Ok(())
    };
    tokio::pin!(run);
    tokio::select! {
        result = &mut run => return result,
        _ = terminate.recv() => {},
        _ = interrupt.recv() => {},
    }
    stop.send_replace(true);
    tokio::time::timeout(Duration::from_secs(140), run)
        .await
        .context("shutdown timed out")?
}
