//! The codec, on its own: no socket, no JVM.
//!
//! These pin the two things that are easy to get *almost* right and that fail
//! far away from their cause: values straddling block-data records, and Java's
//! modified UTF-8.

use ldb_blues::blob::Blob;
use ldb_blues::wire::{decode_modified_utf8, encode_modified_utf8, JavaIn, JavaOut, WireError};

/// A byte sink that can be read back as a stream, so a writer and a reader can
/// be put nose to tail without a socket.
fn round_trip(write: impl FnOnce(&mut JavaOut<&mut Vec<u8>>)) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        write(&mut out);
        out.flush().unwrap();
    }
    buf
}

#[test]
fn the_stream_starts_with_javas_own_header() {
    let bytes = round_trip(|o| o.write_i32(7).unwrap());
    assert_eq!(
        &bytes[..4],
        &[0xAC, 0xED, 0x00, 0x05],
        "a peer's ObjectInputStream checks this"
    );
    assert_eq!(bytes[4], 0x77, "then a short block-data record");
    assert_eq!(bytes[5], 4, "holding four bytes");
}

#[test]
fn a_long_run_uses_the_long_record_form_like_java_does() {
    let payload = vec![0xABu8; 900];
    let bytes = round_trip(|o| o.write_bytes(&payload).unwrap());
    assert_eq!(bytes[4], 0x7A, "over 255 bytes must be TC_BLOCKDATALONG");
    assert_eq!(u32::from_be_bytes(bytes[5..9].try_into().unwrap()), 900);
}

#[test]
fn a_value_split_across_two_records_still_reads_back() {
    // Java flushes whenever its 1024-byte buffer fills, so a u32 can begin in
    // one record and end in the next. A reader that assumes values are aligned
    // to records works on every small message and fails on the first big one.
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        out.write_bytes(&vec![0u8; 1022]).unwrap();
        out.write_i32(0x0A0B_0C0D).unwrap(); // straddles the boundary
        out.write_utf("after the split").unwrap();
        out.flush().unwrap();
    }
    let mut inp = JavaIn::new(&buf[..]).unwrap();
    assert_eq!(inp.read_bytes(1022).unwrap().len(), 1022);
    assert_eq!(inp.read_i32().unwrap(), 0x0A0B_0C0D);
    assert_eq!(inp.read_utf().unwrap(), "after the split");
}

#[test]
fn modified_utf8_encodes_nul_and_astral_characters_javas_way() {
    // NUL is C0 80, never 00 -- a 00 would terminate the string for a C reader
    // and that is exactly why Java's variant exists.
    assert_eq!(encode_modified_utf8("a\0b"), vec![b'a', 0xC0, 0x80, b'b']);
    // Outside the BMP, Java writes the surrogate PAIR, six bytes, not the
    // four-byte UTF-8 form Rust would produce.
    let astral = "\u{1F600}";
    let enc = encode_modified_utf8(astral);
    assert_eq!(enc.len(), 6, "two three-byte sequences, one per surrogate");
    assert_eq!(
        decode_modified_utf8(&enc).unwrap(),
        astral,
        "and it must survive the round trip"
    );
    assert_eq!(
        decode_modified_utf8(&encode_modified_utf8("a\0b")).unwrap(),
        "a\0b"
    );
}

#[test]
fn a_truncated_utf8_sequence_is_an_error_not_a_shrug() {
    // Class names and file paths from a disc are attacker-controlled input.
    assert!(decode_modified_utf8(&[0xE0, 0x80]).is_err());
    assert!(
        decode_modified_utf8(&[0xF0, 0x9F, 0x98, 0x80]).is_err(),
        "0xF0 starts nothing in \
            modified UTF-8: real Java never writes a four-byte sequence"
    );
}

#[test]
fn a_blob_survives_the_round_trip_with_every_field_populated() {
    let b = Blob::new(51)
        .with_args(&[1, 2, -3])
        .with_strings(&["/BDMV/index.bdmv", ""])
        .with_data(vec![9, 8, 7]);
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        b.write(&mut out).unwrap();
    }
    let mut inp = JavaIn::new(&buf[..]).unwrap();
    assert_eq!(Blob::read(&mut inp).unwrap(), Some(b));
}

#[test]
fn the_null_blob_is_a_value_and_not_an_absence() {
    // `pollRequest` answers with it constantly; reading it as an error would
    // turn "nothing to do" into a failed session.
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        Blob::write_none(&mut out).unwrap();
    }
    let mut inp = JavaIn::new(&buf[..]).unwrap();
    assert_eq!(Blob::read(&mut inp).unwrap(), None);
}

#[test]
fn a_blob_written_in_the_trailing_form_is_read_correctly() {
    // Flags 16 and 32 move the strings and the data after the id. Java's own
    // reader does not implement them, so we never WRITE them -- but the C++ host
    // this crate replaces can, and a reader that ignores the flags would take
    // the length field for content.
    let mut body: Vec<u8> = Vec::new();
    body.push(1 | 4 | 8 | 16 | 32);
    body.extend_from_slice(&1u32.to_be_bytes()); // one string, written later
    body.extend_from_slice(&77i32.to_be_bytes()); // id
    body.extend_from_slice(&3u32.to_be_bytes()); // data length, bytes later
    body.extend_from_slice(&[0, 2, b'h', b'i']); // the string, as writeUTF
    body.extend_from_slice(&[1, 2, 3]); // the data
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        out.write_bytes(&body).unwrap();
        out.flush().unwrap();
    }
    let mut inp = JavaIn::new(&buf[..]).unwrap();
    let b = Blob::read(&mut inp).unwrap().unwrap();
    assert_eq!(b.id, 77);
    assert_eq!(b.strings, vec!["hi".to_string()]);
    assert_eq!(b.data, vec![1, 2, 3]);
}

#[test]
fn something_that_is_not_a_java_stream_is_refused_at_the_header() {
    assert!(JavaIn::new(&b"not java at all"[..]).is_err());
}

#[test]
fn the_policy_path_is_cut_by_bytes_and_survives_non_ascii_names() {
    use ldb_blues::jvm::policy_path;
    use std::path::Path;
    assert_eq!(
        policy_path(Path::new("/opt/blues.jar")).unwrap(),
        Path::new("/opt/blues.policy")
    );
    // A name ending in a multi-byte character used to slice mid-character.
    assert_eq!(policy_path(Path::new("/opt/blués")), None);
    assert_eq!(
        policy_path(Path::new("/opt/ñ/blues.jar")).unwrap(),
        Path::new("/opt/ñ/blues.policy")
    );
}

/// A stream whose header and block framing are valid but whose *payload* is
/// whatever the test wants a peer to have sent.
fn raw_stream(body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut out = JavaOut::new(&mut buf).unwrap();
        out.write_bytes(body).unwrap();
        out.flush().unwrap();
    }
    buf
}

/// A reader over `body`, owning its bytes so it can outlive this call.
fn raw_input(body: &[u8]) -> JavaIn<std::io::Cursor<Vec<u8>>> {
    JavaIn::new(std::io::Cursor::new(raw_stream(body))).unwrap()
}

fn assert_too_large(err: WireError, what: &str, value: usize, max: usize) {
    match err {
        WireError::TooLarge {
            what: got_what,
            value: got_value,
            max: got_max,
        } => {
            assert_eq!(got_what, what);
            assert_eq!(got_value, value);
            assert_eq!(got_max, max);
        }
        other => panic!("expected a TooLarge rejection, got {other:?}"),
    }
}

#[test]
fn a_forged_argument_count_is_rejected_before_any_argument_is_reserved() {
    // flags = present|args, then the count. Nothing follows: an implementation
    // that collects over `0..n` tries to reserve 16 GiB and read 4 GiB here.
    let mut body = vec![1 | 2];
    body.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut inp = raw_input(&body);
    let err = Blob::read(&mut inp).unwrap_err();
    assert_too_large(err, "arguments", u32::MAX as usize, 4096);
}

#[test]
fn a_forged_string_count_is_rejected_before_any_string_is_reserved() {
    // Inline form (flag 4 without 16).
    let mut body = vec![1 | 4];
    body.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut inp = raw_input(&body);
    let err = Blob::read(&mut inp).unwrap_err();
    assert_too_large(err, "strings", u32::MAX as usize, 1024);

    // Trailing form (flag 16): the count is still known before the id and must
    // be checked where it is read, not where the strings are.
    let mut body = vec![1 | 4 | 16];
    body.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut inp = raw_input(&body);
    let err = Blob::read(&mut inp).unwrap_err();
    assert_too_large(err, "strings", u32::MAX as usize, 1024);
}

#[test]
fn a_forged_block_data_length_is_rejected_before_the_buffer_is_reserved() {
    // Only the stream header, TC_BLOCKDATALONG and its 4-byte length. A reader
    // without a cap tries `vec![0u8; 0xFFFF_FFFF]` from these 9 bytes.
    let mut stream = vec![0xAC, 0xED, 0x00, 0x05, 0x7A];
    stream.extend_from_slice(&u32::MAX.to_be_bytes());
    let mut inp = JavaIn::new(&stream[..]).unwrap();
    let err = inp.read_u8().unwrap_err();
    assert_too_large(
        err,
        "bytes in a block-data record",
        u32::MAX as usize,
        1 << 20,
    );
}

#[test]
fn the_declared_maxima_are_inclusive() {
    // One past each maximum is refused (above); exactly at it must still work,
    // so an off-by-one does not reject a legitimate peer.
    let mut body = vec![1 | 2];
    body.extend_from_slice(&4096u32.to_be_bytes());
    body.resize(body.len() + 4096 * 4, 0);
    body.extend_from_slice(&7i32.to_be_bytes()); // every Blob carries an id
    let mut inp = raw_input(&body);
    assert_eq!(Blob::read(&mut inp).unwrap().unwrap().args.len(), 4096);

    let mut body = vec![1 | 4];
    body.extend_from_slice(&1024u32.to_be_bytes());
    body.resize(body.len() + 1024 * 2, 0); // 1024 empty writeUTFs
    body.extend_from_slice(&7i32.to_be_bytes());
    let mut inp = raw_input(&body);
    assert_eq!(Blob::read(&mut inp).unwrap().unwrap().strings.len(), 1024);
}
