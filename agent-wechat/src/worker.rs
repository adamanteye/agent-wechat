//! independent, bounded polling loops driven by the server's runtime.
use super::{App, delivery, login, queue, renewal};
use anyhow::Result;
use std::time::Duration;
use tokio::{sync::watch, time::sleep};

/// ambiguous sends and credential exchanges must never re-enter the queue.
pub async fn recover(app: &App) -> Result<bool> {
    sqlx::raw_sql(
        "UPDATE accounts SET status='login_required', renew_at=NULL
         WHERE status='renewing' AND renew_at < now();
         UPDATE logins SET status='unknown', attempt=NULL
         WHERE status='completing' AND next_poll < now();
         UPDATE media SET status='failed'
         WHERE status='uploading' AND created_at < now() - interval '2 minutes';",
    )
    .execute(&app.db)
    .await?;
    Ok(queue::recover(app).await?)
}

async fn drive(
    mut stop: watch::Receiver<bool>,
    idle: Duration,
    name: &'static str,
    work: impl AsyncFn() -> Result<bool>,
) -> Result<()> {
    while !*stop.borrow() {
        let delay = match work().await {
            Ok(true) => continue,
            Ok(false) => idle,
            Err(_) => {
                // never relay a protocol error containing identifiers to stdout.
                tracing::error!(worker = name, "worker operation failed");
                Duration::from_secs(2)
            }
        };
        tokio::select! {
            _ = stop.changed() => break,
            _ = sleep(delay) => {},
        }
    }
    Ok(())
}

/// stop claiming work immediately on shutdown and finish admitted operations.
pub async fn run(app: &App, stop: watch::Receiver<bool>) -> Result<()> {
    let idle = Duration::from_millis(500);
    tokio::try_join!(
        drive(stop.clone(), idle, "login", async || login::poll(app).await),
        drive(stop.clone(), idle, "send", async || delivery::once(app).await),
        drive(stop.clone(), Duration::from_secs(2), "renew", async || {
            renewal::once(app).await
        }),
        drive(stop, Duration::from_secs(15), "recovery", async || recover(app).await),
    )?;
    Ok(())
}
