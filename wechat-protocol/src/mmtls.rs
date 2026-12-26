//! Fresh pinned MMTLS handshake and authenticated shortlink exchange.
use crate::crypto::*;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

mod application;

pub const MAX_STICKER_CHUNK: usize = 128 * 1024;
pub const VERSION: u16 = 0xf104;
const MAX_RECORD_PLAINTEXT: usize = u16::MAX as usize - 16;
pub struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.bytes.len() - self.offset, "Truncated structure");
        let b = &self.bytes[self.offset..self.offset + n];
        self.offset += n;
        Ok(b)
    }
    pub fn uint(&mut self, n: usize) -> Result<u64> {
        ensure!(n <= 8, "Integer too wide");
        Ok(self.take(n)?.iter().fold(0, |a, &b| (a << 8) | b as u64))
    }
    pub fn sized(&mut self, width: usize) -> Result<&'a [u8]> {
        let n = usize::try_from(self.uint(width)?)?;
        self.take(n)
    }
    pub fn end(&self) -> Result<()> {
        ensure!(self.offset == self.bytes.len(), "Trailing structure bytes");
        Ok(())
    }
}
pub fn section(b: &[u8]) -> Vec<u8> {
    [(b.len() as u32).to_be_bytes().as_slice(), b].concat()
}
fn sized(b: &[u8]) -> Result<Vec<u8>> {
    ensure!(b.len() <= u16::MAX as usize, "Section too large");
    Ok([(b.len() as u16).to_be_bytes().as_slice(), b].concat())
}
#[derive(Clone)]
pub struct Record {
    pub header: [u8; 5],
    pub body: Vec<u8>,
}

impl Record {
    /// determine how many bytes to read before allocating a record body.
    pub fn body_len(header: &[u8; 5]) -> Result<usize> {
        ensure!(
            (0x15..=0x19).contains(&header[0])
                && u16::from_be_bytes([header[1], header[2]]) == VERSION,
            "Unexpected MMTLS header"
        );
        Ok(u16::from_be_bytes([header[3], header[4]]) as usize)
    }
}

pub fn frame(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        (0x15..=0x19).contains(&kind) && body.len() <= 65535,
        "Invalid MMTLS record"
    );
    Ok([
        vec![kind],
        VERSION.to_be_bytes().to_vec(),
        (body.len() as u16).to_be_bytes().to_vec(),
        body.to_vec(),
    ]
    .concat())
}
pub fn nonce(iv: &[u8], sequence: u64) -> Result<[u8; 12]> {
    ensure!(iv.len() == 12, "Invalid IV");
    let mut b: [u8; 12] = iv.try_into()?;
    for (i, v) in sequence.to_be_bytes().iter().enumerate() {
        b[i + 4] ^= v;
    }
    Ok(b)
}
pub fn seal(kind: u8, plain: &[u8], key: &[u8], iv: &[u8], sequence: u64) -> Result<Vec<u8>> {
    ensure!(
        plain.len() <= MAX_RECORD_PLAINTEXT,
        "MMTLS plaintext too large"
    );
    let header = frame(kind, &vec![0; plain.len() + 16])?[..5].to_vec();
    let aad = [sequence.to_be_bytes().as_slice(), &header].concat();
    let (cipher, tag) = gcm_seal(key, &nonce(iv, sequence)?, &aad, plain)?;
    Ok([header, cipher, tag.to_vec()].concat())
}
pub fn open(record: &Record, key: &[u8], iv: &[u8], sequence: u64) -> Result<Vec<u8>> {
    ensure!(record.body.len() >= 16, "Missing authentication tag");
    let n = record.body.len() - 16;
    gcm_open(
        key,
        &nonce(iv, sequence)?,
        &[sequence.to_be_bytes().as_slice(), &record.header].concat(),
        &record.body[..n],
        &record.body[n..],
    )
}
struct Traffic {
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: Vec<u8>,
    server_iv: Vec<u8>,
}
impl Drop for Traffic {
    fn drop(&mut self) {
        self.client_key.zeroize();
        self.server_key.zeroize();
        self.client_iv.zeroize();
        self.server_iv.zeroize();
    }
}
fn traffic(secret: &[u8], label: &str, transcript: &[u8]) -> Result<Traffic> {
    let mut b = expand(
        secret,
        &[label.as_bytes(), &sha256(transcript)].concat(),
        56,
    )?;
    let t = Traffic {
        client_key: b[..16].to_vec(),
        server_key: b[16..32].to_vec(),
        client_iv: b[32..44].to_vec(),
        server_iv: b[44..].to_vec(),
    };
    b.zeroize();
    Ok(t)
}
fn handshake_secret(shared_x: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        shared_x.len() == 32,
        "Invalid MMTLS P256 shared secret width"
    );
    // The P256 coordinate has a fixed width. A leading zero is part of the
    // shared secret and must participate in the key schedule.
    Ok(sha256(shared_x))
}
fn signed_payload(bytes: &[u8], kind: u8) -> Result<Vec<u8>> {
    let mut top = Cursor::new(bytes);
    let mut body = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(body.uint(1)? == kind as u64, "Unexpected handshake message");
    let value = body.sized(2)?.to_vec();
    body.end()?;
    Ok(value)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Ticket {
    pub kind: u8,
    pub lifetime: u32,
    pub reserved: u32,
    pub nonce: Vec<u8>,
    pub opaque: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct ShortSession {
    pub access_psk: Vec<u8>,
    pub ticket: Ticket,
}
impl Drop for ShortSession {
    fn drop(&mut self) {
        self.access_psk.zeroize();
        self.ticket.opaque.zeroize();
        self.ticket.nonce.zeroize();
    }
}

/// Sans-I/O cryptographic and framing state for an established MMTLS long-link
/// session. feed bounded chunks and drain complete application packets.
pub struct SessionCore {
    pub short: ShortSession,
    pub certificate_region: u32,
    pub certificate_version: u32,
    traffic: Traffic,
    outgoing: u64,
    incoming: u64,
    record_pending: Vec<u8>,
    application_pending: LonglinkDecoder,
}

impl SessionCore {
    /// return the next authenticated packet or wait for another chunk.
    pub fn drain_pending_packet(&mut self) -> Result<Option<Longlink>> {
        loop {
            if let Some(packet) = self.application_pending.next_packet()? {
                return Ok(Some(packet));
            }
            if self.record_pending.len() < 5 {
                return Ok(None);
            }
            let h: [u8; 5] = self.record_pending[..5].try_into()?;
            let n = Record::body_len(&h)?;
            if self.record_pending.len() < n + 5 {
                return Ok(None);
            }
            ensure!(h[0] == 0x17, "Unexpected persistent MMTLS record");
            let record = Record {
                header: h,
                body: self.record_pending[5..n + 5].to_vec(),
            };
            let plain = open(
                &record,
                &self.traffic.server_key,
                &self.traffic.server_iv,
                self.incoming,
            )?;
            self.incoming = self
                .incoming
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("Sequence exhausted"))?;
            self.record_pending.drain(..n + 5);
            self.application_pending.feed(&plain)?;
        }
    }

    /// append network bytes after draining all available packets.
    pub fn push_pending_bytes(&mut self, chunk: &[u8]) -> Result<()> {
        // At most one incomplete record precedes a socket read.
        ensure!(
            self.record_pending.len().saturating_add(chunk.len()) <= 131080,
            "MMTLS pending record limit"
        );
        self.record_pending.extend_from_slice(chunk);
        Ok(())
    }
}

/// in-progress long-link handshake. transitions consume the previous state
/// so a failed signature or Finished check cannot be skipped or replayed.
pub struct Handshake {
    phase: Phase,
    limit: usize,
    remaining: usize,
}

enum Phase {
    Hello(HandshakeClient),
    Signature(HandshakeVerify),
    Tickets(HandshakeVerify),
    Finished(HandshakeVerify),
    Noop(HandshakeEstablished),
}

/// outbound data, a request for the next record, or an authenticated session.
pub enum HandshakeStep {
    Read(Handshake),
    Write(Handshake, Vec<u8>),
    Ready(SessionCore),
}

impl Handshake {
    /// initialize a fresh handshake and return its ClientHello record.
    pub fn start(now_secs: u32, receive_budget: usize) -> Result<(Self, Vec<u8>)> {
        // bound the peer-controlled handshake and subsequent message buffers.
        ensure!(
            (1024..=crate::MAX_MESSAGE_BYTES).contains(&receive_budget),
            "Invalid receive budget"
        );
        let (client, hello) = HandshakeClient::start(now_secs)?;
        Ok((
            Self {
                phase: Phase::Hello(client),
                limit: receive_budget,
                remaining: receive_budget,
            },
            hello,
        ))
    }

    /// tell the driver how many bytes to read for this handshake record.
    pub fn body_len(&self, header: &[u8; 5]) -> Result<usize> {
        let n = Record::body_len(header)?;
        ensure!(
            n + header.len() <= self.remaining,
            "MMTLS receive budget exceeded"
        );
        ensure!(header[0] != 0x15, "Server returned MMTLS alert");
        Ok(n)
    }

    /// consume a complete peer record. write any returned bytes in order
    /// before supplying the next record.
    pub fn accept(mut self, record: Record) -> Result<HandshakeStep> {
        use HandshakeStep::*;
        // other drivers may hand in a record directly without calling body_len.
        let n = self.body_len(&record.header)?;
        ensure!(record.body.len() == n, "Wrong MMTLS record length");
        self.remaining -= n + record.header.len();
        self.phase = match self.phase {
            Phase::Hello(client) => Phase::Signature(client.process_server_hello(record)?),
            Phase::Signature(mut verify) => {
                verify.verify_signature(record)?;
                Phase::Tickets(verify)
            }
            Phase::Tickets(mut verify) => {
                verify.process_tickets(record)?;
                Phase::Finished(verify)
            }
            Phase::Finished(verify) => {
                let (server, mut finish, noop) = verify.finish(record)?;
                finish.extend(noop);
                self.phase = Phase::Noop(server);
                return Ok(Write(self, finish));
            }
            Phase::Noop(server) => return Ok(Ready(server.verify_noop(record, self.limit)?)),
        };
        Ok(Read(self))
    }
}

struct HandshakeClient {
    keys: [Ecdh; 2],
    hello: Vec<u8>,
}

struct HandshakeVerify {
    server: ServerHello,
    secret: Vec<u8>,
    handshake: Traffic,
    transcript: Vec<u8>,
    access_psk: Option<Vec<u8>>,
    ticket: Option<Ticket>,
}

impl Drop for HandshakeVerify {
    fn drop(&mut self) {
        self.secret.zeroize();
        if let Some(psk) = &mut self.access_psk {
            psk.zeroize();
        }
        if let Some(ticket) = &mut self.ticket {
            ticket.opaque.zeroize();
            ticket.nonce.zeroize();
        }
    }
}

struct HandshakeEstablished {
    server: ServerHello,
    short: ShortSession,
    application: Traffic,
}

impl HandshakeClient {
    fn start(now_secs: u32) -> Result<(Self, Vec<u8>)> {
        let keys = [
            Ecdh::generate_for(Curve::P256).context("MMTLS key generation")?,
            Ecdh::generate_for(Curve::P256).context("MMTLS key generation")?,
        ];
        let mut shares = vec![];
        for (i, k) in keys.iter().enumerate() {
            let point = k.public().context("MMTLS public key encoding")?;
            shares.extend(section(
                &[((i + 5) as u32).to_be_bytes().to_vec(), sized(&point)?].concat(),
            ));
        }
        let mut extra = vec![0; 4];
        extra.push(2);
        extra.extend(5u32.to_be_bytes());
        extra.extend(1000u32.to_be_bytes());
        let extension = section(&[0x10u16.to_be_bytes().to_vec(), vec![2], shares, extra].concat());
        let hello = section(
            &[
                vec![1],
                VERSION.to_le_bytes().to_vec(),
                vec![1],
                0xc02bu16.to_be_bytes().to_vec(),
                random::<32>().context("MMTLS hello random")?.to_vec(),
                now_secs.to_be_bytes().to_vec(),
                section(&[vec![1], extension].concat()),
            ]
            .concat(),
        );
        let wire = frame(0x16, &hello)?;
        Ok((Self { keys, hello }, wire))
    }

    fn process_server_hello(self, server_record: Record) -> Result<HandshakeVerify> {
        ensure!(server_record.header[0] == 0x16, "Expected handshake");
        let server = parse_server_hello(&server_record.body)?;
        let index = server
            .key_id
            .checked_sub(5)
            .ok_or_else(|| anyhow::anyhow!("Unoffered key"))? as usize;
        ensure!(index < 2, "Unoffered key");
        let mut x = self.keys[index]
            .derive(&server.point)
            .context("MMTLS shared secret derivation")?;
        let secret = handshake_secret(&x)?;
        x.zeroize();
        let transcript = [self.hello, server_record.body].concat();
        let handshake = traffic(&secret, "handshake key expansion", &transcript)
            .context("MMTLS handshake key derivation")?;
        Ok(HandshakeVerify {
            server,
            secret,
            handshake,
            transcript,
            access_psk: None,
            ticket: None,
        })
    }
}

impl HandshakeVerify {
    fn verify_signature(&mut self, record: Record) -> Result<()> {
        ensure!(record.header[0] == 0x16, "Expected signature record");
        let signature_body = open(
            &record,
            &self.handshake.server_key,
            &self.handshake.server_iv,
            1,
        )
        .context("MMTLS signature record authentication")?;
        let signature = signed_payload(&signature_body, 0x0f)?;
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/mmtls-public-keys.json"))?;
        let pin = pins["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["version"].as_u64() == Some(self.server.version as u64))
            .ok_or_else(|| anyhow::anyhow!("Unsupported MMTLS certificate version"))?;
        ensure!(
            [5, 1000].contains(&self.server.version),
            "Unoffered MMTLS pin"
        );
        verify_signature(
            pin["ecdsaPEM"].as_str().unwrap(),
            &sha256(&self.transcript),
            &signature,
        )
        .context("MMTLS signature verification")?;
        self.transcript.extend(signature_body);
        Ok(())
    }

    fn process_tickets(&mut self, record: Record) -> Result<()> {
        ensure!(record.header[0] == 0x16, "Expected ticket record");
        let ticket_body = open(
            &record,
            &self.handshake.server_key,
            &self.handshake.server_iv,
            2,
        )
        .context("MMTLS ticket record authentication")?;
        let tickets = parse_tickets(&ticket_body)?;
        let access_psk = expand(
            &self.secret,
            &[b"PSK_ACCESS".as_slice(), &sha256(&self.transcript)].concat(),
            32,
        )?;
        self.transcript.extend(ticket_body);
        self.access_psk = Some(access_psk);
        self.ticket = Some(tickets[0].clone());
        Ok(())
    }

    fn finish(mut self, record: Record) -> Result<(HandshakeEstablished, Vec<u8>, Vec<u8>)> {
        ensure!(record.header[0] == 0x16, "Expected Finished");
        let finish = signed_payload(
            &open(
                &record,
                &self.handshake.server_key,
                &self.handshake.server_iv,
                3,
            )
            .context("MMTLS finished record authentication")?,
            0x14,
        )?;
        let expected = hmac(
            &expand(&self.secret, b"server finished", 32)?,
            &sha256(&self.transcript),
        )?;
        ensure!(
            constant_time_eq(&finish, &expected),
            "Server Finished verification failed"
        );
        let client_finish = hmac(
            &expand(&self.secret, b"client finished", 32)?,
            &sha256(&self.transcript),
        )?;
        let client_finish_wire = seal(
            0x16,
            &section(&[vec![0x14], sized(&client_finish)?].concat()),
            &self.handshake.client_key,
            &self.handshake.client_iv,
            1,
        )?;
        let mut expanded = expand(
            &self.secret,
            &[b"expanded secret".as_slice(), &sha256(&self.transcript)].concat(),
            32,
        )?;
        let application = traffic(
            &expanded,
            "application data key expansion",
            &self.transcript,
        )
        .context("MMTLS application key derivation")?;
        expanded.zeroize();
        let noop = pack_longlink(6, u32::MAX, &[])?;
        let noop_wire = seal(
            0x17,
            &noop,
            &application.client_key,
            &application.client_iv,
            2,
        )
        .context("MMTLS noop record sealing")?;
        let access_psk = self
            .access_psk
            .take()
            .ok_or_else(|| anyhow::anyhow!("Missing MMTLS access PSK"))?;
        let ticket = self
            .ticket
            .take()
            .ok_or_else(|| anyhow::anyhow!("Missing MMTLS shortlink ticket"))?;
        let established = HandshakeEstablished {
            server: ServerHello {
                key_id: self.server.key_id,
                point: std::mem::take(&mut self.server.point),
                region: self.server.region,
                version: self.server.version,
            },
            short: ShortSession { access_psk, ticket },
            application,
        };
        Ok((established, client_finish_wire, noop_wire))
    }
}

impl HandshakeEstablished {
    fn verify_noop(self, record: Record, receive_budget: usize) -> Result<SessionCore> {
        ensure!(record.header[0] == 0x17, "Expected NOOP reply");
        let p = unpack_longlink(
            &open(
                &record,
                &self.application.server_key,
                &self.application.server_iv,
                4,
            )
            .context("MMTLS noop record authentication")?,
        )?;
        ensure!(
            p.command == 0x3b9aca06 && p.sequence == u32::MAX && p.payload.is_empty(),
            "Unexpected NOOP reply"
        );
        Ok(SessionCore {
            short: self.short,
            certificate_region: self.server.region,
            certificate_version: self.server.version,
            traffic: self.application,
            outgoing: 3,
            incoming: 5,
            record_pending: Vec::new(),
            application_pending: LonglinkDecoder {
                pending: Vec::new(),
                max_payload: receive_budget,
            },
        })
    }
}

fn host_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.is_ascii()
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !s.starts_with('-')
                && !s.ends_with('-')
        })
        && (name.ends_with(".wechat.com") || name.ends_with(".weixin.qq.com"))
}
pub fn validate_host(name: &str) -> Result<()> {
    ensure!(host_valid(name), "Unsupported native server host");
    Ok(())
}
struct ServerHello {
    key_id: u32,
    point: Vec<u8>,
    region: u32,
    version: u32,
}
fn parse_server_hello(bytes: &[u8]) -> Result<ServerHello> {
    let mut top = Cursor::new(bytes);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(
        b.uint(1)? == 2 && b.take(2)? == VERSION.to_le_bytes() && b.uint(2)? == 0xc02b,
        "Unsupported ServerHello"
    );
    b.take(32)?;
    let mut e = Cursor::new(b.sized(4)?);
    b.end()?;
    let count = e.uint(1)?;
    let mut seen = std::collections::HashSet::new();
    let mut share = None;
    let mut cert = None;
    for _ in 0..count {
        let mut x = Cursor::new(e.sized(4)?);
        let kind = x.uint(2)?;
        ensure!(seen.insert(kind), "Duplicate extension");
        match kind {
            0x11 => {
                let id = x.uint(4)? as u32;
                let point = x.sized(2)?.to_vec();
                ensure!(point.len() == 65 && point[0] == 4, "Invalid ECDH point");
                x.end()?;
                share = Some((id, point));
            }
            0x13 => {
                let region = x.uint(4)? as u32;
                let version = x.uint(4)? as u32;
                x.end()?;
                cert = Some((region, version));
            }
            _ => {}
        }
    }
    e.end()?;
    let (key_id, point) = share.ok_or_else(|| anyhow::anyhow!("Missing ECDH selection"))?;
    let (region, version) = cert.ok_or_else(|| anyhow::anyhow!("Missing certificate selection"))?;
    Ok(ServerHello {
        key_id,
        point,
        region,
        version,
    })
}
fn parse_tickets(input: &[u8]) -> Result<Vec<Ticket>> {
    let mut top = Cursor::new(input);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(b.uint(1)? == 4, "Expected tickets");
    let count = b.uint(1)?;
    ensure!((1..=4).contains(&count), "Invalid ticket count");
    let mut out = vec![];
    for _ in 0..count {
        let mut t = Cursor::new(b.sized(4)?);
        let kind = t.uint(1)? as u8;
        let lifetime = t.uint(4)? as u32;
        t.sized(2)?;
        let reserved = t.uint(4)? as u32;
        let nonce = t.sized(2)?.to_vec();
        let opaque = t.sized(2)?.to_vec();
        t.end()?;
        ensure!(
            nonce.len() == 12 && !opaque.is_empty(),
            "Invalid shortlink ticket"
        );
        out.push(Ticket {
            kind,
            lifetime,
            reserved,
            nonce,
            opaque,
        });
    }
    b.end()?;
    Ok(out)
}
pub struct Longlink {
    pub command: u32,
    pub sequence: u32,
    pub payload: Vec<u8>,
}
struct LonglinkDecoder {
    pending: Vec<u8>,
    max_payload: usize,
}
impl Default for LonglinkDecoder {
    fn default() -> Self {
        Self {
            pending: Vec::new(),
            max_payload: crate::MAX_MESSAGE_BYTES,
        }
    }
}
impl LonglinkDecoder {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.pending.len().saturating_add(bytes.len()) <= self.max_payload + 65540,
            "Longlink pending packet limit"
        );
        self.pending.extend_from_slice(bytes);
        Ok(())
    }
    fn next_packet(&mut self) -> Result<Option<Longlink>> {
        if self.pending.len() < 4 {
            return Ok(None);
        }
        let n = u32::from_be_bytes(self.pending[..4].try_into()?) as usize;
        ensure!(
            (16..=self.max_payload + 16).contains(&n),
            "Invalid longlink packet length"
        );
        if self.pending.len() >= 8 {
            ensure!(
                self.pending[4..8] == [0, 16, 0, 1],
                "Invalid longlink envelope"
            );
        }
        if self.pending.len() < n {
            return Ok(None);
        }
        let packet = unpack_longlink(&self.pending[..n])?;
        self.pending.drain(..n);
        Ok(Some(packet))
    }
}
pub fn pack_longlink(command: u32, sequence: u32, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= MAX_RECORD_PLAINTEXT - 16,
        "Longlink body too large"
    );
    longlink_envelope(command, sequence, payload)
}
fn longlink_envelope(command: u32, sequence: u32, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= crate::MAX_MESSAGE_BYTES,
        "Longlink body too large"
    );
    Ok([
        ((16 + payload.len()) as u32).to_be_bytes().to_vec(),
        0x10u16.to_be_bytes().to_vec(),
        1u16.to_be_bytes().to_vec(),
        command.to_be_bytes().to_vec(),
        sequence.to_be_bytes().to_vec(),
        payload.to_vec(),
    ]
    .concat())
}
pub fn unpack_longlink(input: &[u8]) -> Result<Longlink> {
    let mut c = Cursor::new(input);
    ensure!(
        c.uint(4)? == input.len() as u64 && c.uint(2)? == 0x10 && c.uint(2)? == 1,
        "Invalid longlink envelope"
    );
    let command = c.uint(4)? as u32;
    let sequence = c.uint(4)? as u32;
    let payload = c.take(input.len() - 16)?.to_vec();
    Ok(Longlink {
        command,
        sequence,
        payload,
    })
}

#[path = "mmtls_routes.rs"]
mod routes;
pub use routes::*;
#[path = "mmtls_short.rs"]
mod short;
#[cfg(test)]
use short::prepare_short_exchange_at;
pub use short::ShortExchange;

fn early_hello_at(ticket: &Ticket, now: u32) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(
        ticket.nonce.len() == 12 && !ticket.opaque.is_empty(),
        "Invalid short ticket"
    );
    let encoded = [
        vec![ticket.kind],
        ticket.lifetime.to_be_bytes().to_vec(),
        sized(&[])?,
        ticket.reserved.to_be_bytes().to_vec(),
        sized(&ticket.nonce)?,
        sized(&ticket.opaque)?,
    ]
    .concat();
    let ext = section(&[0x0fu16.to_be_bytes().to_vec(), vec![1], section(&encoded)].concat());
    let hello = section(
        &[
            vec![1],
            VERSION.to_le_bytes().to_vec(),
            vec![1],
            0xa8u16.to_be_bytes().to_vec(),
            random::<32>()?.to_vec(),
            now.to_be_bytes().to_vec(),
            section(&[vec![1], ext].concat()),
        ]
        .concat(),
    );
    let extensions = section(
        &[
            vec![8],
            section(
                &[
                    vec![1],
                    section(&[0x12u16.to_be_bytes().to_vec(), now.to_be_bytes().to_vec()].concat()),
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    Ok((hello, extensions))
}
fn decode_short_reply(
    input: &[u8],
    session: &ShortSession,
    hello: &[u8],
    extensions: &[u8],
) -> Result<Vec<u8>> {
    let mut c = Cursor::new(input);
    let mut records = vec![];
    while c.offset < input.len() {
        let h: [u8; 5] = c.take(5)?.try_into()?;
        ensure!(
            (0x15..=0x19).contains(&h[0]) && u16::from_be_bytes([h[1], h[2]]) == VERSION,
            "Invalid shortlink header"
        );
        records.push(Record {
            header: h,
            body: c.take(u16::from_be_bytes([h[3], h[4]]) as usize)?.to_vec(),
        });
    }
    ensure!(
        records.len() >= 4
            && records[0].header[0] == 0x16
            && records[1].header[0] == 0x16
            && records.last().unwrap().header[0] == 0x15
            && records[2..records.len() - 1]
                .iter()
                .all(|r| r.header[0] == 0x17),
        "Invalid shortlink sequence"
    );
    let server = &records[0];
    let mut top = Cursor::new(&server.body);
    let mut b = Cursor::new(top.sized(4)?);
    top.end()?;
    ensure!(
        b.uint(1)? == 2 && b.take(2)? == VERSION.to_le_bytes() && b.uint(2)? == 0xa8,
        "Unsupported shortlink selection"
    );
    b.take(32)?;
    let mut e = Cursor::new(b.sized(4)?);
    b.end()?;
    ensure!(e.uint(1)? == 0, "Unsupported shortlink extensions");
    e.end()?;
    let transcript = [hello, extensions, &server.body].concat();
    let keys = expand(
        &session.access_psk,
        &[b"handshake key expansion".as_slice(), &sha256(&transcript)].concat(),
        28,
    )?;
    let finish = signed_payload(&open(&records[1], &keys[..16], &keys[16..], 1)?, 0x14)?;
    let expected = hmac(
        &expand(&session.access_psk, b"server finished", 32)?,
        &sha256(&transcript),
    )?;
    ensure!(
        constant_time_eq(&finish, &expected),
        "Shortlink Finished failed"
    );
    let mut plain = vec![];
    for (i, r) in records[2..records.len() - 1].iter().enumerate() {
        plain.extend(open(r, &keys[..16], &keys[16..], i as u64 + 2)?);
        ensure!(
            plain.len() <= crate::MAX_MESSAGE_BYTES,
            "Shortlink plaintext too large"
        );
    }
    ensure!(
        open(
            records.last().unwrap(),
            &keys[..16],
            &keys[16..],
            records.len() as u64 - 1
        )? == section(&[0, 1, 1]),
        "Unexpected shortlink close"
    );
    Ok(plain)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod testing;
#[cfg(test)]
mod tests {
    mod application_tests;

    #[test]
    fn handshake_uses_the_supplied_clock_and_limits_the_peer_before_body_reads() {
        let now = 1_700_000_000u32;
        let (handshake, hello) = Handshake::start(now, 1024).unwrap();
        // The driver can size a read from a header before allocating a body.
        let header = |n: u16| -> [u8; 5] {
            let [hi, lo] = n.to_be_bytes();
            [0x16, 0xf1, 0x04, hi, lo]
        };
        assert_eq!(header((hello.len() - 5) as u16), hello[..5]);
        assert!(hello.windows(4).any(|value| value == now.to_be_bytes()));
        assert_eq!(handshake.body_len(&header(1019)).unwrap(), 1019);
        assert!(handshake.body_len(&header(1020)).is_err());
        assert!(handshake
            .accept(Record {
                header: header(1),
                body: vec![]
            })
            .is_err());
    }

    #[test]
    fn short_reply_is_bound_to_the_outbound_request() {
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
        let start = || {
            ShortExchange::start(
                &session,
                "short.weixin.qq.com",
                "/cgi-bin/micromsg-bin/heartbeat",
                b"hello",
                1_700_000_000,
                false,
            )
            .unwrap()
        };
        let (exchange, wire) = start();
        let (_, _, body, reply) =
            testing::handle_mock_short_exchange(&session, &wire, b"response").unwrap();
        assert_eq!(body, b"hello");
        assert!(start().0.finish(&reply).is_err());
        assert_eq!(exchange.finish(&reply).unwrap(), b"response");
    }
    #[test]
    fn short_requests_split_large_uploads_and_authenticate_the_close_sequence() {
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
        for size in [0, 60_000, 98_400, 200_000] {
            let payload = vec![0xa5; size];
            let (hello, extensions, wire) = prepare_short_exchange_at(
                &session,
                "short.weixin.qq.com",
                "/cgi-bin/micromsg-bin/mmemojiupload",
                &payload,
                1_700_000_000,
            )
            .unwrap();
            let keys = expand(
                &session.access_psk,
                &[b"early data key expansion".as_slice(), &sha256(&hello)].concat(),
                28,
            )
            .unwrap();
            let mut cursor = Cursor::new(&wire);
            let mut records = Vec::new();
            while cursor.offset < wire.len() {
                let header: [u8; 5] = cursor.take(5).unwrap().try_into().unwrap();
                let length = u16::from_be_bytes([header[3], header[4]]) as usize;
                records.push(Record {
                    header,
                    body: cursor.take(length).unwrap().to_vec(),
                });
            }
            assert_eq!(records[0].header[0], 0x19);
            assert_eq!(records[0].body, hello);
            assert_eq!(
                open(&records[1], &keys[..16], &keys[16..], 1).unwrap(),
                extensions
            );
            let mut route = Vec::new();
            for (sequence, record) in records[2..records.len() - 1].iter().enumerate() {
                assert_eq!(record.header[0], 0x17);
                route.extend(open(record, &keys[..16], &keys[16..], sequence as u64 + 2).unwrap());
            }
            let expected = section(
                &[
                    sized(b"/cgi-bin/micromsg-bin/mmemojiupload").unwrap(),
                    sized(b"short.weixin.qq.com").unwrap(),
                    section(&payload),
                ]
                .concat(),
            );
            assert_eq!(route, expected);
            let close = records.last().unwrap();
            assert_eq!(close.header[0], 0x15);
            assert_eq!(
                open(close, &keys[..16], &keys[16..], records.len() as u64 - 1).unwrap(),
                section(&[0, 1, 1])
            );
            assert!(open(close, &keys[..16], &keys[16..], records.len() as u64).is_err());
            if size <= 60_000 {
                assert_eq!(records.len(), 4);
            } else {
                assert!(records.len() > 4);
            }
        }
    }

    #[test]
    fn fresh_handshake_secret_requires_the_selected_p256_width() {
        for wrong in [0, 28, 31, 33] {
            assert!(handshake_secret(&vec![1; wrong]).is_err());
        }
        assert_eq!(handshake_secret(&[1; 32]).unwrap(), sha256(&[1; 32]));
    }
    #[test]
    fn zero_prefixed_p256_secret_authenticates_an_independent_server_record() {
        // Synthetic P256 private scalars 1 and 379. The shared coordinate and
        // record were calculated independently using Python cryptography,
        // hashlib and hmac. No account data or captured traffic is used.
        let own = Ecdh::from_private_for(Curve::P256, &[1]).unwrap();
        let peer = Ecdh::from_private_for(Curve::P256, &[1, 123]).unwrap();
        let shared = own.derive(&peer.public().unwrap()).unwrap();
        assert_eq!(
            hex::encode(&shared),
            "005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a"
        );
        let keys = traffic(
            &handshake_secret(&shared).unwrap(),
            "handshake key expansion",
            b"synthetic client hellosynthetic server hello",
        )
        .unwrap();
        let wire = hex::decode("16f10400314bbd4e0fa2f28903e143496cf3f42dd756b3e792e8359afb180b5bfaff820fcb03742b63ba60e98e9e3ac32f99f851f031").unwrap();
        let record = Record {
            header: wire[..5].try_into().unwrap(),
            body: wire[5..].to_vec(),
        };
        assert_eq!(
            open(&record, &keys.server_key, &keys.server_iv, 1).unwrap(),
            b"synthetic server signature record"
        );
        assert!(open(&record, &keys.server_key, &keys.server_iv, 2).is_err());
        let mut tampered = record;
        *tampered.body.last_mut().unwrap() ^= 1;
        assert!(open(&tampered, &keys.server_key, &keys.server_iv, 1).is_err());
    }
    use super::*;
    #[test]
    fn longlink_frames_can_split_or_share_records_and_reject_bad_lengths_early() {
        let a = pack_longlink(24, 0, &6u32.to_be_bytes()).unwrap();
        let b = pack_longlink(1000000238, 23, &[2; 256]).unwrap();
        let both = [a.as_slice(), b.as_slice()].concat();
        for cut in 0..a.len() {
            let mut decoder = LonglinkDecoder::default();
            decoder.feed(&both[..cut]).unwrap();
            assert!(decoder.next_packet().unwrap().is_none());
            decoder.feed(&both[cut..]).unwrap();
            assert_eq!(decoder.next_packet().unwrap().unwrap().command, 24);
            assert_eq!(decoder.next_packet().unwrap().unwrap().sequence, 23);
            assert!(decoder.next_packet().unwrap().is_none());
        }
        for n in [0u32, 15, (crate::MAX_MESSAGE_BYTES + 17) as u32, u32::MAX] {
            let mut decoder = LonglinkDecoder::default();
            decoder.feed(&n.to_be_bytes()).unwrap();
            assert!(decoder.next_packet().is_err());
        }
        let mut invalid = a.clone();
        invalid[7] = 2;
        let mut decoder = LonglinkDecoder::default();
        decoder.feed(&invalid[..8]).unwrap();
        assert!(decoder.next_packet().is_err());
        let mut limited = LonglinkDecoder {
            pending: Vec::new(),
            max_payload: 128,
        };
        limited.feed(&b[..4]).unwrap();
        assert!(limited.next_packet().is_err());
        let payload = vec![7; 200_000];
        let large = [
            (payload.len() as u32 + 16).to_be_bytes().to_vec(),
            vec![0, 16, 0, 1],
            1000000121u32.to_be_bytes().to_vec(),
            9u32.to_be_bytes().to_vec(),
            payload.clone(),
        ]
        .concat();
        let mut decoder = LonglinkDecoder::default();
        for part in large.chunks(20_000) {
            decoder.feed(part).unwrap();
        }
        assert_eq!(decoder.next_packet().unwrap().unwrap().payload, payload);
    }
    #[test]
    fn published_mmtls_vector() {
        let key = hex::decode("29b37affd98238fb0370c564d8fa992e").unwrap();
        let wire_nonce = hex::decode("36ee037a258fbb83ca1f9762").unwrap();
        let base = nonce(&wire_nonce, 1).unwrap();
        let plain = hex::decode(
            "0000002314002009d6fc43a65a48dd64e3b6846562d13752f5abc2cb254539906ecd429df71082",
        )
        .unwrap();
        let expected=hex::decode("16f1040037e4bdea652cd80a273fd2ef549df4c87c1083c23f658fcc2d4152d163bc809f35a56fd0f4a62caa138d765a086eec02e21704892a981cf7").unwrap();
        assert_eq!(seal(0x16, &plain, &key, &base, 1).unwrap(), expected);
        let r = Record {
            header: expected[..5].try_into().unwrap(),
            body: expected[5..].to_vec(),
        };
        assert_eq!(open(&r, &key, &base, 1).unwrap(), plain);
        assert!(open(&r, &key, &base, 2).is_err());
    }
    #[test]
    fn hosts_restricted() {
        for s in [
            "localhost",
            "127.0.0.1",
            "long.weixin.qq.com.attacker.org",
            "-x.wechat.com",
            "x.wechat.com:80",
        ] {
            assert!(validate_host(s).is_err());
        }
        assert!(validate_host("long.weixin.qq.com").is_ok());
    }
    #[test]
    fn malformed_envelopes() {
        assert!(unpack_longlink(&[]).is_err());
        assert!(parse_server_hello(&[0; 4]).is_err());
        let mut v = pack_longlink(6, 123, &[1, 2]).unwrap();
        v[3] ^= 1;
        assert!(unpack_longlink(&v).is_err());
    }
}
