//! The TLV walk's shape discipline: an oversized length is a shape violation,
//! never a silently truncated payload (found by the 2026-11-04 audit).

use ldb_evm1::{iter_tlv, tlv_wellformed};

fn rec(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + payload.len());
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

#[test]
fn an_oversized_length_stops_the_walk_without_yielding_a_short_record() {
    let mut blob = rec(1, b"abcd");
    // A record claiming 0xFFFF_FFFF bytes with no payload behind it.
    blob.extend_from_slice(&2u32.to_be_bytes());
    blob.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    blob.extend_from_slice(b"tail");
    let got: Vec<_> = iter_tlv(&blob).collect();
    assert_eq!(got.len(), 1, "the malformed record must end the walk");
    assert_eq!(got[0].0, 1);
    assert_eq!(got[0].1, b"abcd");
    assert!(!tlv_wellformed(&blob));
}

#[test]
fn a_wellformed_walk_ends_on_the_last_record_boundary() {
    let blob = [rec(1, b"ab"), rec(0x0802_0001, b"cde")].concat();
    assert!(tlv_wellformed(&blob));
    assert_eq!(iter_tlv(&blob).count(), 2);
}

#[test]
fn a_short_trailing_tail_is_padding_not_a_violation() {
    let mut blob = rec(1, b"abcd");
    blob.extend_from_slice(&[0x00, 0x00, 0x00]); // 3 bytes: no header fits
    assert!(tlv_wellformed(&blob));
    assert_eq!(iter_tlv(&blob).count(), 1);
}
