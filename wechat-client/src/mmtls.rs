//! drive the Sans-I/O MMTLS handshake and record layer over caller-owned I/O.
use crate::crypto::random;
use crate::transport::{
    AsyncByteStream, Clock, HttpMethod, HttpRequest, HttpTransport, ReadOutcome, StreamTransport,
    TransportError,
};
use anyhow::{ensure, Context, Result};
use std::{sync::Arc, time::Duration};
pub use wechat_protocol::mmtls::*;
/// Longest reuse of one short-link ticket, even when its lifetime is longer.
const SHORT_LINK_MAX_REUSE: Duration = Duration::from_secs(3600);
/// Stop reusing a ticket this long before its advertised lifetime ends.
const SHORT_LINK_EXPIRY_MARGIN: Duration = Duration::from_secs(60);

/// Longest reuse of one short-link ticket for a call request. A call request
/// with an unknown outcome is never resent and leaves its call needing review,
/// so calls take less risk of a stale ticket than other requests.
const CALL_SHORT_LINK_MAX_REUSE: Duration = Duration::from_secs(15 * 60);

struct CachedShortLink {
    host: String,
    session: ShortSession,
    issued_ms: u64,
    /// Wall-clock issue time, when the issuer had one.
    issued_unix_ms: Option<u64>,
}
impl CachedShortLink {
    fn reusable(&self, host: &str, now_ms: u64) -> bool {
        let lifetime_ms = u64::from(self.session.ticket.lifetime)
            .saturating_mul(1000)
            .saturating_sub(SHORT_LINK_EXPIRY_MARGIN.as_millis() as u64)
            .min(SHORT_LINK_MAX_REUSE.as_millis() as u64);
        self.host == host && now_ms.saturating_sub(self.issued_ms) < lifetime_ms
    }
    /// Whether the ticket is younger than `max_age` on both clocks. A
    /// monotonic clock may pause while the host sleeps, and a wall clock may be
    /// set; a ticket from the future, or of unknown wall age, is not younger.
    fn younger_than(&self, max_age: Duration, now_ms: u64, now_unix_ms: u64) -> bool {
        let max_age_ms = max_age.as_millis() as u64;
        let younger =
            |now: u64, issued: u64| now.checked_sub(issued).is_some_and(|age| age < max_age_ms);
        younger(now_ms, self.issued_ms)
            && self
                .issued_unix_ms
                .is_some_and(|issued| younger(now_unix_ms, issued))
    }
}

/// The short-link resumption ticket an account's owner reuses between
/// requests. The long-link handshake issues an access PSK and ticket with a
/// lifetime; short-link requests present it, so a new long-link handshake is
/// only needed when no ticket is cached for the host, the cached one is near
/// the end of its lifetime or too old for the request, or a short exchange that
/// used it failed. Held only in memory and zeroized with the session when
/// replaced.
#[derive(Default)]
pub(crate) struct ShortLinkCache {
    entry: std::sync::Mutex<Option<CachedShortLink>>,
}
impl ShortLinkCache {
    /// A clone of the cached ticket for `host` while it is still reusable.
    pub(crate) fn get_at_ms(&self, host: &str, now_ms: u64) -> Option<ShortSession> {
        let entry = self.entry.lock().ok()?;
        let cached = entry.as_ref()?;
        cached
            .reusable(host, now_ms)
            .then(|| cached.session.clone())
    }
    /// The cached ticket for `host` while it is fresh enough for a call request.
    pub(crate) fn get_for_call(&self, host: &str, clock: &dyn Clock) -> Option<ShortSession> {
        let now_ms = clock.monotonic_ms();
        let now_unix_ms = clock.unix_time_ms().ok()?;
        let entry = self.entry.lock().ok()?;
        let cached = entry.as_ref()?;
        (cached.reusable(host, now_ms)
            && cached.younger_than(CALL_SHORT_LINK_MAX_REUSE, now_ms, now_unix_ms))
        .then(|| cached.session.clone())
    }
    /// Remember the ticket a long-link handshake to `host` just issued.
    pub(crate) fn put_issued(&self, host: &str, session: ShortSession, clock: &dyn Clock) {
        self.put_entry(
            host,
            session,
            clock.monotonic_ms(),
            clock.unix_time_ms().ok(),
        );
    }
    /// Remember a ticket whose wall-clock issue time is unknown.
    #[cfg(test)]
    pub(crate) fn put_at_ms(&self, host: &str, session: ShortSession, issued_ms: u64) {
        self.put_entry(host, session, issued_ms, None);
    }
    fn put_entry(
        &self,
        host: &str,
        session: ShortSession,
        issued_ms: u64,
        issued_unix_ms: Option<u64>,
    ) {
        if let Ok(mut entry) = self.entry.lock() {
            *entry = Some(CachedShortLink {
                host: host.to_string(),
                session,
                issued_ms,
                issued_unix_ms,
            });
        }
    }
    /// Forget the cached ticket so the next request performs a handshake.
    pub(crate) fn invalidate(&self) {
        if let Ok(mut entry) = self.entry.lock() {
            *entry = None;
        }
    }
}

/// Asynchronous MMTLS long-link session backed by a pluggable [`AsyncByteStream`].
pub struct AsyncSession {
    stream: Box<dyn AsyncByteStream>,
    clock: Arc<dyn Clock>,
    timeout: Duration,
    /// Resumption ticket and access PSK issued by this long-link handshake.
    pub short: ShortSession,
    /// Server certificate region advertised during the handshake.
    pub certificate_region: u32,
    /// Server certificate pin version verified during the handshake.
    pub certificate_version: u32,
    core: SessionCore,
}

async fn read_exact_async_deadline(
    stream: &mut dyn AsyncByteStream,
    mut bytes: &mut [u8],
    clock: &dyn Clock,
    deadline_ms: u64,
) -> Result<()> {
    while !bytes.is_empty() {
        let now = clock.monotonic_ms();
        ensure!(now < deadline_ms, "MMTLS deadline exceeded");
        let remaining = Duration::from_millis(deadline_ms - now);
        match stream.read(bytes, remaining).await? {
            ReadOutcome::Bytes(0) => anyhow::bail!("Empty transport stream read"),
            ReadOutcome::Bytes(n) => {
                ensure!(n <= bytes.len(), "Transport stream read exceeded buffer");
                bytes = &mut bytes[n..];
            }
            ReadOutcome::Eof => {
                return Err(anyhow::Error::new(TransportError::Disconnected)
                    .context("MMTLS connection closed"));
            }
            ReadOutcome::TimedOut => {
                return Err(
                    anyhow::Error::new(TransportError::Timeout).context("MMTLS deadline exceeded")
                );
            }
        }
    }
    Ok(())
}

async fn read_record_async(
    stream: &mut dyn AsyncByteStream,
    clock: &dyn Clock,
    deadline_ms: u64,
    handshake: &Handshake,
) -> Result<Record> {
    let mut h = [0; 5];
    read_exact_async_deadline(stream, &mut h, clock, deadline_ms).await?;
    let n = handshake.body_len(&h)?;
    let mut body = vec![0; n];
    read_exact_async_deadline(stream, &mut body, clock, deadline_ms).await?;
    Ok(Record { header: h, body })
}

fn validate_connect_params(host: &str, timeout: Duration, receive_budget: usize) -> Result<()> {
    validate_host(host)?;
    ensure!(
        (1024..=crate::MAX_MESSAGE_BYTES).contains(&receive_budget),
        "Invalid receive budget"
    );
    ensure!(
        !timeout.is_zero() && timeout <= Duration::from_secs(120),
        "Invalid MMTLS timeout"
    );
    Ok(())
}

impl AsyncSession {
    pub(crate) async fn send_sticker_records(
        &mut self,
        command: u32,
        sequence: u32,
        payload: &[u8],
    ) -> Result<()> {
        let bytes = self.core.seal_sticker_records(command, sequence, payload)?;
        self.stream.write_all(&bytes, self.timeout).await
    }

    /// Open and authenticate an MMTLS long-link session over `streams`,
    /// enforcing host allowlists, pinned ECDSA verification, Finished MACs,
    /// and the handshake receive budget.
    pub async fn connect(
        host: &str,
        timeout: Duration,
        receive_budget: usize,
        streams: &dyn StreamTransport,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        validate_connect_params(host, timeout, receive_budget)?;
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let deadline_ms = clock.monotonic_ms().saturating_add(timeout_ms);
        let remaining_for = |clock: &dyn Clock| -> Result<Duration> {
            let now = clock.monotonic_ms();
            ensure!(now < deadline_ms, "MMTLS deadline exceeded");
            Ok(Duration::from_millis(deadline_ms - now))
        };
        let mut stream = streams
            .connect(host, 80, remaining_for(&*clock)?)
            .await
            .context("Native connection failed")?;
        let core_result: Result<SessionCore> = async {
            let (mut handshake, hello_wire) =
                Handshake::start(clock.unix_time_secs()?, receive_budget)?;
            stream
                .write_all(&hello_wire, remaining_for(&*clock)?)
                .await?;
            loop {
                let record =
                    read_record_async(&mut *stream, &*clock, deadline_ms, &handshake).await?;
                handshake = match handshake.accept(record)? {
                    HandshakeStep::Read(next) => next,
                    HandshakeStep::Write(next, bytes) => {
                        stream.write_all(&bytes, remaining_for(&*clock)?).await?;
                        next
                    }
                    HandshakeStep::Ready(session) => break Ok(session),
                };
            }
        }
        .await;
        let core = match core_result {
            Ok(core) => core,
            Err(error) => {
                let _ = stream.close().await;
                return Err(error);
            }
        };
        let short = core.short.clone();
        let certificate_region = core.certificate_region;
        let certificate_version = core.certificate_version;
        Ok(Self {
            stream,
            clock,
            timeout,
            short,
            certificate_region,
            certificate_version,
            core,
        })
    }

    /// Seal and send one encrypted MMTLS application record containing a
    /// long-link frame.
    pub async fn send_application(
        &mut self,
        command: u32,
        sequence: u32,
        payload: &[u8],
    ) -> Result<()> {
        let bytes = self.core.seal_application(command, sequence, payload)?;
        self.stream.write_all(&bytes, self.timeout).await
    }

    /// Bounded async wait for the next decrypted long-link packet. Partial
    /// encrypted records and application packets survive a timeout.
    pub async fn poll_application(&mut self, timeout: Duration) -> Result<Option<Longlink>> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(120),
            "Invalid longlink poll timeout"
        );
        let timeout_ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let deadline_ms = self.clock.monotonic_ms().saturating_add(timeout_ms);
        let mut bytes = vec![0u8; 65540];
        loop {
            if let Some(packet) = self.core.drain_pending_packet()? {
                return Ok(Some(packet));
            }
            let now = self.clock.monotonic_ms();
            if now >= deadline_ms {
                return Ok(None);
            }
            let remaining = Duration::from_millis(deadline_ms - now);
            match self.stream.read(&mut bytes, remaining).await? {
                ReadOutcome::Bytes(0) => anyhow::bail!("Empty transport stream read"),
                ReadOutcome::Bytes(n) => {
                    ensure!(n <= bytes.len(), "Transport stream read exceeded buffer");
                    self.core.push_pending_bytes(&bytes[..n])?;
                }
                ReadOutcome::TimedOut => return Ok(None),
                ReadOutcome::Eof => {
                    return Err(anyhow::Error::new(TransportError::Disconnected)
                        .context("MMTLS connection closed"));
                }
            }
        }
    }

    /// Best-effort graceful close of the underlying stream.
    pub async fn close(mut self) -> Result<()> {
        self.stream.close().await
    }
}
#[path = "mmtls_short.rs"]
mod short;
pub use short::short_exchange_async;
pub(crate) use short::short_exchange_raw_async;

#[cfg(test)]
pub(crate) mod tests {
    mod application_tests;
    #[test]
    fn call_requests_reuse_only_tickets_younger_than_15_minutes_on_both_clocks() {
        use super::*;
        struct At(u64, Option<u64>);
        impl Clock for At {
            fn monotonic_ms(&self) -> u64 {
                self.0
            }
            fn unix_time_ms(&self) -> Result<u64> {
                self.1.context("no wall clock")
            }
        }
        let session = |lifetime: u32| ShortSession {
            access_psk: vec![0x42; 32],
            ticket: Ticket {
                kind: 1,
                lifetime,
                reserved: 0,
                nonce: vec![0; 12],
                opaque: vec![1],
            },
        };
        let (mono, wall) = (10_000u64, 1_700_000_000_000u64);
        let at = |mono_age: i64, wall_age: i64| {
            At(
                mono.saturating_add_signed(mono_age),
                Some(wall.saturating_add_signed(wall_age)),
            )
        };
        const LIMIT: i64 = 15 * 60 * 1000;
        let cache = ShortLinkCache::default();
        let fresh = |clock: At| cache.get_for_call("long.example", &clock).is_some();
        assert!(!fresh(at(0, 0)));
        cache.put_issued("long.example", session(7200), &at(0, 0));
        assert!(fresh(at(0, 0)));
        assert!(fresh(at(LIMIT - 1, LIMIT - 1)));
        // Either clock reaching the limit is enough: a monotonic clock that
        // paused during sleep, or a wall clock that stood still.
        assert!(!fresh(at(1_000, LIMIT)));
        assert!(!fresh(at(LIMIT, 1_000)));
        // So is a wall clock set back before the ticket was issued, or missing.
        assert!(!fresh(at(1_000, -1)));
        assert!(!fresh(At(mono, None)));
        assert!(cache.get_for_call("other.example", &at(0, 0)).is_none());
        // The call limit leaves the ticket cached for other requests.
        assert!(cache
            .get_at_ms("long.example", mono + LIMIT as u64)
            .is_some());
        // A shorter ticket lifetime still applies to calls.
        cache.put_issued("long.example", session(600), &at(0, 0));
        assert!(fresh(at(539_000, 539_000)));
        assert!(!fresh(at(540_000, 540_000)));
        // A ticket whose wall age is unknown is never used for a call.
        cache.put_issued("long.example", session(7200), &At(mono, None));
        assert!(!fresh(at(0, 0)));
        cache.put_at_ms("long.example", session(7200), mono);
        assert!(!fresh(at(0, 0)));
    }

    use super::*;
    pub(crate) use testing::handle_mock_short_exchange;
    pub(crate) fn async_session_for_test(
        stream: Box<dyn AsyncByteStream>,
        clock: Arc<dyn Clock>,
        key: Vec<u8>,
        iv: Vec<u8>,
    ) -> AsyncSession {
        let short = ShortSession {
            access_psk: vec![0x42; 32],
            ticket: Ticket {
                kind: 1,
                lifetime: 3600,
                reserved: 0,
                nonce: vec![0x24; 12],
                opaque: vec![0x17; 32],
            },
        };
        AsyncSession {
            stream,
            clock,
            timeout: Duration::from_secs(5),
            short: short.clone(),
            certificate_region: 1,
            certificate_version: 5,
            core: testing::session(short, key, iv),
        }
    }

    struct ScriptedClock(std::sync::atomic::AtomicU64);
    impl Clock for ScriptedClock {
        fn monotonic_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::Acquire)
        }
        fn unix_time_ms(&self) -> Result<u64> {
            Ok(1_700_000_000_000 + self.monotonic_ms())
        }
    }

    enum StreamStep {
        Bytes(Vec<u8>),
        TimedOut,
    }

    struct ScriptedStream {
        steps: std::collections::VecDeque<StreamStep>,
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        closed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl AsyncByteStream for ScriptedStream {
        fn read<'a>(
            &'a mut self,
            buf: &'a mut [u8],
            _timeout: Duration,
        ) -> crate::transport::TransportFuture<'a, Result<ReadOutcome>> {
            let outcome = match self.steps.pop_front() {
                Some(StreamStep::Bytes(mut chunk)) => {
                    let take = chunk.len().min(buf.len());
                    buf[..take].copy_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        chunk.drain(..take);
                        self.steps.push_front(StreamStep::Bytes(chunk));
                    }
                    ReadOutcome::Bytes(take)
                }
                Some(StreamStep::TimedOut) => ReadOutcome::TimedOut,
                None => ReadOutcome::Eof,
            };
            Box::pin(async move { Ok(outcome) })
        }

        fn write_all<'a>(
            &'a mut self,
            buf: &'a [u8],
            _timeout: Duration,
        ) -> crate::transport::TransportFuture<'a, Result<()>> {
            self.written.lock().unwrap().extend_from_slice(buf);
            Box::pin(async { Ok(()) })
        }

        fn close<'a>(&'a mut self) -> crate::transport::TransportFuture<'a, Result<()>> {
            self.closed
                .store(true, std::sync::atomic::Ordering::Release);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn async_session_idle_timeout_keeps_partial_record_and_packet_bytes() {
        let first = pack_longlink(24, 0, &6u32.to_be_bytes()).unwrap();
        let second = pack_longlink(1000000006, u32::MAX, &[]).unwrap();
        let key = vec![1; 16];
        let iv = vec![2; 12];
        let r1 = seal(0x17, &first[..10], &key, &iv, 5).unwrap();
        let r2 = seal(0x17, &[first[10..].to_vec(), second].concat(), &key, &iv, 6).unwrap();
        let mut corrupt = seal(0x17, &first, &key, &iv, 7).unwrap();
        *corrupt.last_mut().unwrap() ^= 1;

        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = ScriptedStream {
            steps: [
                StreamStep::Bytes(r1[..3].to_vec()),
                StreamStep::TimedOut,
                StreamStep::Bytes(r1[3..].to_vec()),
                StreamStep::Bytes(r2),
                StreamStep::Bytes(corrupt),
            ]
            .into_iter()
            .collect(),
            written: written.clone(),
            closed: closed.clone(),
        };
        let clock = Arc::new(ScriptedClock(std::sync::atomic::AtomicU64::new(100)));
        let mut session = async_session_for_test(Box::new(stream), clock, key, iv);

        session.send_application(6, u32::MAX, &[]).await.unwrap();
        assert!(!written.lock().unwrap().is_empty());
        assert!(session
            .poll_application(Duration::from_millis(50))
            .await
            .unwrap()
            .is_none());
        assert_eq!(testing::read_progress(&session.core).0, 3);
        assert_eq!(
            session
                .poll_application(Duration::from_secs(1))
                .await
                .unwrap()
                .unwrap()
                .command,
            24
        );
        assert_eq!(
            session
                .poll_application(Duration::from_secs(1))
                .await
                .unwrap()
                .unwrap()
                .sequence,
            u32::MAX
        );
        assert!(session
            .poll_application(Duration::from_secs(1))
            .await
            .is_err());
        assert_eq!(testing::read_progress(&session.core).1, 7);
        session.close().await.unwrap();
        assert!(closed.load(std::sync::atomic::Ordering::Acquire));
    }

    #[tokio::test]
    async fn short_exchange_async_roundtrips_over_http_over_stream() {
        let session = ShortSession {
            access_psk: vec![0x42; 32],
            ticket: Ticket {
                kind: 1,
                lifetime: 3600,
                reserved: 0,
                nonce: vec![0x24; 12],
                opaque: vec![0x17; 32],
            },
        };
        let session_for_server = session.clone();
        struct ShortLinkServerStream {
            session: ShortSession,
            written: Vec<u8>,
            reply_bytes: Option<Vec<u8>>,
            offset: usize,
        }
        impl AsyncByteStream for ShortLinkServerStream {
            fn write_all<'a>(
                &'a mut self,
                buf: &'a [u8],
                _timeout: Duration,
            ) -> crate::transport::TransportFuture<'a, Result<()>> {
                self.written.extend_from_slice(buf);
                Box::pin(async { Ok(()) })
            }
            fn read<'a>(
                &'a mut self,
                buf: &'a mut [u8],
                _timeout: Duration,
            ) -> crate::transport::TransportFuture<'a, Result<ReadOutcome>> {
                if self.reply_bytes.is_none() {
                    let sep = self
                        .written
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .expect("http header separator");
                    let wire = &self.written[sep + 4..];
                    let (path, host, payload, reply_wire) =
                        handle_mock_short_exchange(&self.session, wire, b"synthetic-short-reply")
                            .expect("valid shortlink request");
                    assert_eq!(path, "/cgi-bin/micromsg-bin/heartbeat");
                    assert_eq!(host, "short.weixin.qq.com");
                    assert_eq!(payload, b"synthetic-short-req");
                    let mut http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply_wire.len()
                    )
                    .into_bytes();
                    http.extend_from_slice(&reply_wire);
                    self.reply_bytes = Some(http);
                }
                let data = self.reply_bytes.as_ref().unwrap();
                let outcome = if self.offset >= data.len() {
                    ReadOutcome::Eof
                } else {
                    let take = (data.len() - self.offset).min(buf.len());
                    buf[..take].copy_from_slice(&data[self.offset..self.offset + take]);
                    self.offset += take;
                    ReadOutcome::Bytes(take)
                };
                Box::pin(async move { Ok(outcome) })
            }
            fn close<'a>(&'a mut self) -> crate::transport::TransportFuture<'a, Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }
        struct ShortLinkServerTransport(ShortSession);
        impl StreamTransport for ShortLinkServerTransport {
            fn connect<'a>(
                &'a self,
                host: &'a str,
                port: u16,
                _timeout: Duration,
            ) -> crate::transport::TransportFuture<'a, Result<Box<dyn AsyncByteStream>>>
            {
                assert_eq!(host, "short.weixin.qq.com");
                assert_eq!(port, 80);
                let stream: Box<dyn AsyncByteStream> = Box::new(ShortLinkServerStream {
                    session: self.0.clone(),
                    written: Vec::new(),
                    reply_bytes: None,
                    offset: 0,
                });
                Box::pin(async move { Ok(stream) })
            }
        }

        let clock: Arc<dyn Clock> = Arc::new(ScriptedClock(std::sync::atomic::AtomicU64::new(500)));
        let transport = crate::transport::ProtocolTransport::from_streams(
            Arc::new(ShortLinkServerTransport(session_for_server)),
            clock.clone(),
        );
        let reply = short_exchange_async(
            &session,
            "short.weixin.qq.com",
            "/cgi-bin/micromsg-bin/heartbeat",
            b"synthetic-short-req",
            Duration::from_secs(5),
            &*transport.http,
            &*clock,
        )
        .await
        .unwrap();
        assert_eq!(reply, b"synthetic-short-reply");
    }
}
