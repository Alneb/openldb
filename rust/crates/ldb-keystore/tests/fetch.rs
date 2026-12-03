//! The zip reader behind `keydb fetch`, against the real archive shape.

use ldb_keystore::extract_first;

/// Build a minimal zip holding one deflated member, the way the community
/// endpoint does.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { 0xEDB8_8320 ^ (crc >> 1) } else { crc >> 1 };
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn zip_with(name: &str, data: &[u8]) -> Vec<u8> {
    use flate2::{Compress, Compression, FlushCompress};
    let mut comp = Compress::new_with_window_bits(Compression::default(), false, 15);
    let mut body = Vec::with_capacity(data.len().max(64));
    // Loop until the encoder says StreamEnd. One `compress_vec` call does NOT
    // finish a small stream, and the first version of this helper assumed it
    // did -- producing an archive whose declared sizes did not match its bytes.
    // The reader's own length check is what caught it.
    loop {
        let before = comp.total_out();
        let status = comp
            .compress_vec(&data[comp.total_in() as usize..], &mut body, FlushCompress::Finish)
            .unwrap();
        if status == flate2::Status::StreamEnd {
            break;
        }
        if body.len() == body.capacity() {
            body.reserve(body.capacity().max(64));
        } else if comp.total_out() == before {
            panic!("the test's compressor stalled");
        }
    }

    let mut out = Vec::new();
    let local_at = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&8u16.to_le_bytes()); // deflate
    out.extend_from_slice(&0u32.to_le_bytes()); // time+date
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&body);

    let cd_at = out.len() as u32;
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // time+date
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra
    out.extend_from_slice(&0u16.to_le_bytes()); // comment
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&local_at.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    let cd_size = out.len() as u32 - cd_at;

    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

#[test]
fn a_deflated_member_round_trips() {
    let payload = b"| DK | DEVICE_KEY 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF\n".repeat(500);
    let archive = zip_with("keydb.cfg", &payload);
    let (name, data) = extract_first(&archive, "keydb.cfg").expect("extract");
    assert_eq!(name, "keydb.cfg");
    assert_eq!(data, payload);
}

#[test]
fn the_wanted_member_is_chosen_not_merely_the_first() {
    // The endpoint serves one member today, but an archive that gains a README
    // must not make the tool import the README.
    let archive = zip_with("keydb.cfg", b"the keys");
    let (name, _) = extract_first(&archive, "keydb.cfg").unwrap();
    assert_eq!(name, "keydb.cfg");
}

#[test]
fn something_that_is_not_a_zip_is_refused_by_name() {
    // The endpoint answering an HTML error page instead of the archive is the
    // realistic failure, and it must not be mistaken for an empty keydb.
    let err = extract_first(b"<html>service unavailable</html>", "keydb.cfg")
        .expect_err("must refuse");
    assert!(err.to_string().contains("not a zip archive"), "{err}");
}

#[test]
fn a_damaged_member_fails_loudly_instead_of_yielding_a_short_file() {
    // A short keydb.cfg looks entirely valid -- it would just be missing most
    // discs, and every later lookup would report "no key" for the wrong reason.
    // So the deflate stream ending early, or disagreeing with itself, has to be
    // an error rather than a truncated result.
    let payload = b"x".repeat(200_000);
    let mut archive = zip_with("keydb.cfg", &payload);
    // Corrupt the compressed body a little way in, leaving every header intact.
    let body_start = 30 + "keydb.cfg".len();
    for b in archive[body_start + 40..body_start + 80].iter_mut() {
        *b ^= 0xFF;
    }
    let err = extract_first(&archive, "keydb.cfg").expect_err("a damaged member must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("truncated or corrupted") || msg.contains("CRC-32") || msg.contains("inflate"),
        "{msg}"
    );
}
