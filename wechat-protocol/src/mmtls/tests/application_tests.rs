use super::*;
fn fixture() -> SessionCore {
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
    testing::session(short, vec![1; 16], vec![2; 12])
}

#[test]
fn sticker_records_keep_one_header_and_the_next_command_in_sync() {
    for (size, lengths) in [
        (8192, vec![8208]),
        (65503, vec![65519]),
        (65504, vec![65519, 1]),
        (131072, vec![65519, 65519, 50]),
    ] {
        let mut session = fixture();
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut bytes = session.seal_sticker_records(68, 9, &payload).unwrap();
        bytes.extend(session.seal_application(6, 10, &[]).unwrap());
        let mut cursor = Cursor::new(&bytes);
        let mut decoder = LonglinkDecoder::default();
        for (index, len) in lengths.iter().copied().chain([16]).enumerate() {
            let header: [u8; 5] = cursor.take(5).unwrap().try_into().unwrap();
            assert_eq!(header[0], 0x17);
            assert_eq!(
                usize::from(u16::from_be_bytes([header[3], header[4]])),
                len + 16
            );
            let record = Record {
                header,
                body: cursor.take(len + 16).unwrap().to_vec(),
            };
            let sequence = 3 + index as u64;
            let plain = open(&record, &[1; 16], &[2; 12], sequence).unwrap();
            assert!(open(&record, &[1; 16], &[2; 12], sequence + 1).is_err());
            decoder.feed(&plain).unwrap();
            let packet = decoder.next_packet().unwrap();
            if index + 1 < lengths.len() {
                assert!(packet.is_none());
            } else if index < lengths.len() {
                let packet = packet.unwrap();
                assert_eq!((packet.command, packet.sequence), (68, 9));
                assert_eq!(packet.payload, payload);
            } else {
                let packet = packet.unwrap();
                assert_eq!((packet.command, packet.sequence), (6, 10));
                assert!(packet.payload.is_empty());
            }
        }
        cursor.end().unwrap();
        assert_eq!(session.outgoing, 4 + lengths.len() as u64);
    }
}

#[test]
fn oversized_or_exhausted_send_writes_nothing() {
    let mut session = fixture();
    assert!(session.seal_application(68, 9, &vec![1; 65504]).is_err());
    assert!(session
        .seal_sticker_records(68, 9, &vec![1; 144 * 1024 + 1])
        .is_err());
    assert_eq!(session.outgoing, 3);
    session.outgoing = u64::MAX - 1;
    assert!(session
        .seal_sticker_records(68, 9, &vec![1; 65504])
        .is_err());
    assert_eq!(session.outgoing, u64::MAX - 1);
}
