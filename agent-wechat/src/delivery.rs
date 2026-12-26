//! submit one durable intent and interpret only correlated receipts as acceptance.
use super::{
    App, media,
    queue::{self, Job, Send},
};
use anyhow::Result;
use std::time::Duration;
use tokio::time::timeout;
use wechat_client::{
    AccountState, NativeClient, NativeOptions, NativeRequestNotSubmitted,
    ServiceRejected, TextSendOptions, TextSendResult, is_session_rejected,
    media::{CdnClient, MediaQuality, PreparedUpload},
    media_send::SendStatus,
    wire,
};

pub enum Outcome {
    Accepted(String),
    Rejected,
    SessionRejected,
    Failed,
    Unknown,
}

fn error(e: &anyhow::Error) -> Outcome {
    if is_session_rejected(e) {
        Outcome::SessionRejected
    } else if e.is::<NativeRequestNotSubmitted>() {
        Outcome::Failed
    } else if ServiceRejected::find(e).is_some() {
        Outcome::Rejected
    } else {
        Outcome::Unknown
    }
}

fn text_receipt(reply: TextSendResult) -> Outcome {
    if !reply.accepted {
        if reply.outer_code == ServiceRejected::SESSION_REJECTED
            || reply.item_code == Some(ServiceRejected::SESSION_REJECTED)
        {
            return Outcome::SessionRejected;
        }
        return Outcome::Rejected;
    }
    // a misdirected receipt is not proof of acceptance for this message.
    if reply.returned_destination_matches
        && reply.returned_client_id_matches
        && let Some(id) = reply.server_message_id
    {
        return Outcome::Accepted(id);
    }
    Outcome::Unknown
}

async fn submit(
    app: &App,
    client: &NativeClient,
    job: &Job,
    send: Send,
) -> Result<Outcome> {
    let task = job.id.to_string();
    let created_at = u32::try_from(job.created_at.timestamp())?;
    match send {
        Send::Text { to, text } => {
            let options = TextSendOptions {
                created_at,
                client_message_id: wire::client_message_id(task.as_bytes()).max(1),
                source: None,
            };
            Ok(match client.send_text(&to, &text, options).await {
                Ok(reply) => text_receipt(reply),
                Err(e) => error(&e),
            })
        }
        Send::File { to, media_id, filename } => {
            // CDN failure occurs before submission to the recipient.
            let Ok(bytes) = media::read(app, media_id).await else {
                return Ok(Outcome::Failed);
            };
            let prepared =
                PreparedUpload::prepare(&bytes, MediaQuality::File, &filename, &to)?;
            let cdn =
                CdnClient::new(client.cdn_config().await?, Duration::from_secs(30))?;
            let upload = cdn
                .upload_async(
                    &prepared,
                    app.transport.http.as_ref(),
                    app.transport.clock.as_ref(),
                )
                .await?;
            Ok(match client.send_file(&to, &task, created_at, &upload, None).await {
                Ok(reply) => match (reply.status, reply.server_message_id) {
                    (SendStatus::ServerAccepted, Some(id))
                        if reply.client_id_matches == Some(true) =>
                    {
                        Outcome::Accepted(id)
                    }
                    (SendStatus::Rejected, _)
                        if reply.service_code == ServiceRejected::SESSION_REJECTED =>
                    {
                        Outcome::SessionRejected
                    }
                    (SendStatus::Rejected, _) => Outcome::Rejected,
                    _ => Outcome::Unknown,
                },
                Err(e) => error(&e),
            })
        }
    }
}

/// persist the receipt and any rotated cookies together. a more recent QR
/// login owns a new generation and must never be overwritten by a late reply.
pub async fn finish(
    app: &App,
    job: &Job,
    state: &AccountState,
    outcome: Outcome,
) -> Result<()> {
    let mut account_status = "active";
    let (status, server_id, reason) = match outcome {
        Outcome::Accepted(id) => ("accepted", Some(id), None),
        Outcome::Rejected => ("rejected", None, Some("wechat_rejected")),
        Outcome::SessionRejected if !state.auto_auth_key.is_empty() => {
            // renew for the next message only. never replay this submission.
            account_status = "renew_pending";
            ("rejected", None, Some("session_rejected"))
        }
        Outcome::SessionRejected => {
            account_status = "login_required";
            ("rejected", None, Some("login_required"))
        }
        Outcome::Failed => ("failed", None, Some("not_submitted")),
        Outcome::Unknown => ("unknown", None, Some("unconfirmed")),
    };
    let sealed = app.vault.seal(&format!("account/{}", job.username), state)?;
    let mut tx = app.db.begin().await?;
    // serialize the handoff with enqueue even if a fresh login changed generation.
    sqlx::query("SELECT id FROM accounts WHERE id=$1 FOR UPDATE")
        .bind(job.account_id)
        .fetch_one(&mut *tx)
        .await?;
    if queue::complete(&mut tx, job.id, status, server_id.as_deref(), reason).await? {
        sqlx::query(
            "UPDATE accounts SET credentials=$3, status=$4,
                 renew_at=CASE $4 WHEN 'renew_pending' THEN now()
                                  WHEN 'login_required' THEN NULL ELSE renew_at END
             WHERE id=$1 AND generation=$2",
        )
        .bind(job.account_id)
        .bind(job.generation)
        .bind(sealed)
        .bind(account_status)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// bound the full transfer, including S3 reads. an interrupted send is never retried.
pub async fn once(app: &App) -> Result<bool> {
    let Some(job) = queue::claim(app).await? else { return Ok(false) };
    let state: AccountState = app
        .vault
        .open(&format!("account/{}", job.username), &job.credentials)?;
    let request = app
        .vault
        .open(&format!("message/{}/{}", job.account_id, job.id), &job.payload)?;
    let client = NativeClient::from_account_with_transport(
        state,
        NativeOptions::default(),
        app.transport.clone(),
    )?;
    let result =
        timeout(Duration::from_secs(90), submit(app, &client, &job, request)).await;
    let outcome = match result {
        Err(_) => Outcome::Unknown,
        Ok(Err(e)) if is_session_rejected(&e) => Outcome::SessionRejected,
        Ok(Err(_)) => Outcome::Failed,
        Ok(Ok(outcome)) => outcome,
    };
    let state = client.quiesce_and_export().await?;
    finish(app, &job, &state, outcome).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acceptance_requires_both_identifiers_and_a_server_id() {
        let mut reply = TextSendResult {
            accepted: true,
            outer_code: 0,
            item_code: Some(0),
            server_message_id: Some("42".into()),
            returned_destination_matches: true,
            returned_client_id_matches: true,
        };
        assert!(
            matches!(text_receipt(reply.clone()), Outcome::Accepted(id) if id == "42")
        );
        reply.returned_destination_matches = false;
        assert!(matches!(text_receipt(reply.clone()), Outcome::Unknown));
        reply.returned_destination_matches = true;
        reply.returned_client_id_matches = false;
        assert!(matches!(text_receipt(reply.clone()), Outcome::Unknown));
        reply.returned_client_id_matches = true;
        reply.server_message_id = None;
        assert!(matches!(text_receipt(reply.clone()), Outcome::Unknown));
        reply.accepted = false;
        reply.outer_code = ServiceRejected::SESSION_REJECTED;
        assert!(matches!(text_receipt(reply), Outcome::SessionRejected));
    }
}
