//! synthetic records for exercising application drivers in tests.
use super::*;
/// Decrypt one client MMTLS short-link request and build an authenticated
/// synthetic MMTLS short-link reply for `reply_payload`.
pub fn handle_mock_short_exchange(
    session: &ShortSession,
    wire: &[u8],
    reply_payload: &[u8],
) -> Result<(String, String, Vec<u8>, Vec<u8>)> {
    let mut c = Cursor::new(wire);
    let mut records = Vec::new();
    while c.offset < wire.len() {
        let h: [u8; 5] = c.take(5)?.try_into()?;
        let n = u16::from_be_bytes([h[3], h[4]]) as usize;
        records.push(Record {
            header: h,
            body: c.take(n)?.to_vec(),
        });
    }
    ensure!(records.len() >= 4, "Shortlink request too short");
    let hello = &records[0].body;
    let early_keys = expand(
        &session.access_psk,
        &[b"early data key expansion".as_slice(), &sha256(hello)].concat(),
        28,
    )?;
    let extensions = open(&records[1], &early_keys[..16], &early_keys[16..], 1)?;
    let mut route_bytes = Vec::new();
    for (i, rec) in records[2..records.len() - 1].iter().enumerate() {
        route_bytes.extend(open(
            rec,
            &early_keys[..16],
            &early_keys[16..],
            i as u64 + 2,
        )?);
    }
    let close = open(
        records.last().unwrap(),
        &early_keys[..16],
        &early_keys[16..],
        records.len() as u64 - 1,
    )?;
    ensure!(close == section(&[0, 1, 1]), "Unexpected request close");
    let mut top = Cursor::new(&route_bytes);
    let mut route = Cursor::new(top.sized(4)?);
    top.end()?;
    let path = std::str::from_utf8(route.sized(2)?)?.to_string();
    let host = std::str::from_utf8(route.sized(2)?)?.to_string();
    let payload = route.sized(4)?.to_vec();
    route.end()?;

    let server_hello = section(
        &[
            vec![2],
            VERSION.to_le_bytes().to_vec(),
            0xa8u16.to_be_bytes().to_vec(),
            vec![0x55; 32],
            section(&[0]),
        ]
        .concat(),
    );
    let transcript = [
        hello.as_slice(),
        extensions.as_slice(),
        server_hello.as_slice(),
    ]
    .concat();
    let reply_keys = expand(
        &session.access_psk,
        &[b"handshake key expansion".as_slice(), &sha256(&transcript)].concat(),
        28,
    )?;
    let finish = hmac(
        &expand(&session.access_psk, b"server finished", 32)?,
        &sha256(&transcript),
    )?;
    let finish_body = section(&[vec![0x14], sized(&finish)?].concat());
    let mut out = Vec::new();
    out.extend(frame(0x16, &server_hello)?);
    out.extend(seal(
        0x16,
        &finish_body,
        &reply_keys[..16],
        &reply_keys[16..],
        1,
    )?);
    let mut seq = 2u64;
    if reply_payload.is_empty() {
        out.extend(seal(0x17, &[], &reply_keys[..16], &reply_keys[16..], seq)?);
        seq += 1;
    } else {
        for chunk in reply_payload.chunks(MAX_RECORD_PLAINTEXT) {
            out.extend(seal(
                0x17,
                chunk,
                &reply_keys[..16],
                &reply_keys[16..],
                seq,
            )?);
            seq += 1;
        }
    }
    out.extend(seal(
        0x15,
        &section(&[0, 1, 1]),
        &reply_keys[..16],
        &reply_keys[16..],
        seq,
    )?);
    Ok((path, host, payload, out))
}

pub fn session(short: ShortSession, key: Vec<u8>, iv: Vec<u8>) -> SessionCore {
    SessionCore {
        short,
        certificate_region: 1,
        certificate_version: 5,
        traffic: Traffic {
            client_key: key.clone(),
            server_key: key,
            client_iv: iv.clone(),
            server_iv: iv,
        },
        outgoing: 3,
        incoming: 5,
        record_pending: Vec::new(),
        application_pending: LonglinkDecoder::default(),
    }
}

pub fn read_progress(session: &SessionCore) -> (usize, u64) {
    (session.record_pending.len(), session.incoming)
}
