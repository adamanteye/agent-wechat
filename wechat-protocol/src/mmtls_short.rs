//! encode a short-link request and bind its authenticated reply to this exchange.
use super::*;

/// transcript retained while the caller transfers the request body.
pub struct ShortExchange<'a> {
    session: &'a ShortSession,
    hello: Vec<u8>,
    extensions: Vec<u8>,
}

impl<'a> ShortExchange<'a> {
    /// return the reply verifier and bytes to submit on a new short link.
    pub fn start(
        session: &'a ShortSession,
        host: &str,
        path: &str,
        payload: &[u8],
        now_secs: u32,
        allow_raw_path: bool,
    ) -> Result<(Self, Vec<u8>)> {
        let (hello, extensions, wire) = prepare_short_exchange_at_inner(
            session,
            host,
            path,
            payload,
            now_secs,
            allow_raw_path,
        )?;
        Ok((
            Self {
                session,
                hello,
                extensions,
            },
            wire,
        ))
    }

    /// authenticate a complete short-link reply before exposing its payload.
    pub fn finish(self, input: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            input.len() <= crate::MAX_MESSAGE_BYTES,
            "Shortlink receive budget exceeded"
        );
        decode_short_reply(input, self.session, &self.hello, &self.extensions)
    }
}

#[cfg(test)]
pub(super) fn prepare_short_exchange_at(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    now_secs: u32,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    prepare_short_exchange_at_inner(session, host, path, payload, now_secs, false)
}

fn prepare_short_exchange_at_inner(
    session: &ShortSession,
    host: &str,
    path: &str,
    payload: &[u8],
    now_secs: u32,
    allow_raw_path: bool,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    validate_host(host)?;
    if allow_raw_path {
        validate_raw_rpc_path(path)?;
    } else {
        validate_short_route(path)?;
    }
    ensure!(
        payload.len() <= crate::MAX_MESSAGE_BYTES,
        "Payload too large"
    );
    let (hello, extensions) = early_hello_at(&session.ticket, now_secs)?;
    let keys = expand(
        &session.access_psk,
        &[b"early data key expansion".as_slice(), &sha256(&hello)].concat(),
        28,
    )?;
    let route = section(
        &[
            sized(path.as_bytes())?,
            sized(host.as_bytes())?,
            section(payload),
        ]
        .concat(),
    );
    let mut wire = [
        frame(0x19, &hello)?,
        seal(0x19, &extensions, &keys[..16], &keys[16..], 1)?,
    ]
    .concat();
    // The route is one application message, but large encrypted upload chunks
    // span records. Every data record and the close use consecutive nonces.
    let mut sequence = 2;
    for chunk in route.chunks(MAX_RECORD_PLAINTEXT) {
        wire.extend(seal(0x17, chunk, &keys[..16], &keys[16..], sequence)?);
        sequence += 1;
    }
    wire.extend(seal(
        0x15,
        &section(&[0, 1, 1]),
        &keys[..16],
        &keys[16..],
        sequence,
    )?);
    Ok((hello, extensions, wire))
}
