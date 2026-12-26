//! WeChat SILK packet framing and duration limits.
use anyhow::{ensure, Result};

pub const SAMPLE_RATE: u32 = 16000;
pub const BIT_RATE: u32 = 40000;
/// Duration of one encoded SILK packet in the voice profile.
pub const FRAME_MS: u32 = 20;
/// Longest single voice note: the official 60-second voice-message limit.
pub const MAX_NOTE_MS: u32 = 60_000;
pub const MAX_SAMPLES: usize = (MAX_NOTE_MS / 1000 * SAMPLE_RATE) as usize;
/// largest encoded stream buffer for outgoing notes.
pub const MAX_STREAM_BYTES: usize = 512 * 1024;
/// Longest incoming voice note accepted by SILK decoding (5 minutes, exceeding
/// mobile clients' 70-second recording ceiling while staying bounded).
const MAX_DECODE_MS: u32 = 300_000;
const MAX_DECODE_SAMPLES: usize = (MAX_DECODE_MS / 1000 * SAMPLE_RATE) as usize;
const MAX_DECODE_STREAM_BYTES: usize = 4 * 1024 * 1024;
/// Encoded-size bound for one maximum-length note from the voice profile:
/// the 10-byte header plus, per 20 ms packet, a 2-byte length prefix and the
/// payload budget at [`BIT_RATE`] (100 bytes) with 1.5x headroom. SILK rate
/// control is soft, so single packets may exceed the budget.
pub const MAX_NOTE_BYTES: usize = 10
    + (MAX_NOTE_MS / FRAME_MS) as usize * (2 + (BIT_RATE / 8 * FRAME_MS / 1000) as usize * 3 / 2);
const _: () = assert!(MAX_NOTE_BYTES <= MAX_STREAM_BYTES);

fn header_offset(input: &[u8]) -> Option<usize> {
    if input.len() >= 10 && input[1..10] == *b"#!SILK_V3" {
        Some(10)
    } else if input.len() >= 9 && input[0..9] == *b"#!SILK_V3" {
        Some(9)
    } else {
        None
    }
}

/// Returns true when `input` begins with a WeChat SILK v3 header (either with
/// its leading byte prefix or bare `#!SILK_V3`).
pub fn is_silk(input: &[u8]) -> bool {
    header_offset(input).is_some()
}

/// Validate a WeChat-prefixed `#!SILK_V3` stream's header, packet lengths and
/// duration bounds, returning the total duration in milliseconds.
pub fn validate_framing(input: &[u8]) -> Result<u32> {
    let Some(mut p) = header_offset(input) else {
        anyhow::bail!("invalid_silk_stream");
    };
    ensure!(
        input.len() >= p + 2 && input.len() <= MAX_DECODE_STREAM_BYTES,
        "invalid_silk_stream"
    );
    let mut packets = 0u32;
    while p < input.len() {
        ensure!(p + 2 <= input.len(), "invalid_silk_packet");
        let n = i16::from_le_bytes(input[p..p + 2].try_into()?) as i32;
        p += 2;
        // Negative signed lengths (such as 0xFFFF = -1) mark end-of-stream.
        if n < 0 {
            break;
        }
        // Length 0 (0x0000) is a valid DTX silence / comfort-noise frame.
        ensure!(
            n <= 5120 && n as usize <= input.len() - p,
            "invalid_silk_packet"
        );
        p += n as usize;
        packets += 1;
        ensure!(packets <= MAX_DECODE_MS / FRAME_MS, "voice_duration_limit");
    }
    ensure!(packets > 0, "empty_silk_stream");
    Ok(packets * FRAME_MS)
}

/// Wrap mono 16 kHz signed 16-bit PCM samples in an uncompressed RIFF/WAVE
/// container.
pub fn wav(pcm: &[i16]) -> Result<Vec<u8>> {
    ensure!(pcm.len() <= MAX_DECODE_SAMPLES, "voice_duration_limit");
    let n = u32::try_from(pcm.len() * 2)?;
    let mut out = Vec::with_capacity(44 + n as usize);
    out.extend(b"RIFF");
    out.extend((36 + n).to_le_bytes());
    out.extend(b"WAVEfmt ");
    out.extend(16u32.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(1u16.to_le_bytes());
    out.extend(SAMPLE_RATE.to_le_bytes());
    out.extend((SAMPLE_RATE * 2).to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(16u16.to_le_bytes());
    out.extend(b"data");
    out.extend(n.to_le_bytes());
    for s in pcm {
        out.extend(s.to_le_bytes());
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_validation_and_wav_work_without_c_codec() {
        let mut valid = vec![2];
        valid.extend_from_slice(b"#!SILK_V3");
        valid.extend_from_slice(&4i16.to_le_bytes());
        valid.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(validate_framing(&valid).unwrap(), FRAME_MS);

        valid.extend_from_slice(&2i16.to_le_bytes());
        valid.extend_from_slice(&[5, 6]);
        assert_eq!(validate_framing(&valid).unwrap(), FRAME_MS * 2);

        let mut too_many_packets = vec![2];
        too_many_packets.extend_from_slice(b"#!SILK_V3");
        for _ in 0..=(MAX_DECODE_MS / FRAME_MS) {
            too_many_packets.extend_from_slice(&1i16.to_le_bytes());
            too_many_packets.push(0);
        }
        assert!(validate_framing(&too_many_packets).is_err());

        // Headerless #!SILK_V3, alternate leading byte, DTX 0x0000, and 0xFFFF EOF are valid.
        assert!(is_silk(&[b"#!SILK_V3".as_slice(), &[1, 0, 0]].concat()));
        assert_eq!(
            validate_framing(&[vec![4], b"#!SILK_V3".to_vec(), vec![1, 0, 0]].concat()).unwrap(),
            FRAME_MS
        );
        assert_eq!(
            validate_framing(&[vec![2], b"#!SILK_V3".to_vec(), vec![0, 0]].concat()).unwrap(),
            FRAME_MS
        );
        assert_eq!(
            validate_framing(&[vec![2], b"#!SILK_V3".to_vec(), vec![1, 0, 0, 255, 255]].concat())
                .unwrap(),
            FRAME_MS
        );

        for bad in [
            vec![],
            b"not-silk".to_vec(),
            [vec![2], b"#!SILK_V3".to_vec()].concat(),
            [vec![2], b"#!SILK_V3".to_vec(), vec![255, 255]].concat(),
            [vec![2], b"#!SILK_V3".to_vec(), vec![5, 0, 1, 2]].concat(),
            [
                vec![2],
                b"#!SILK_V3".to_vec(),
                5121i16.to_le_bytes().to_vec(),
            ]
            .concat(),
        ] {
            assert!(validate_framing(&bad).is_err());
        }

        let wav_bytes = wav(&[0, 1000, -1000, i16::MAX]).unwrap();
        assert_eq!(&wav_bytes[..4], b"RIFF");
        assert_eq!(&wav_bytes[8..12], b"WAVE");
        assert_eq!(wav_bytes.len(), 44 + 8);
        assert!(wav(&vec![0i16; MAX_DECODE_SAMPLES + 1]).is_err());
    }
}
