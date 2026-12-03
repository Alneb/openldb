//! `sha1.rs` — the exposed-state SHA-1 the SHA trap needs.
//!
//! Cross-checked two ways: against the workspace `sha1` crate over a corpus
//! that straddles every block boundary, and against its own streaming
//! behaviour (INIT/UPDATE/FINAL == one shot).

use ldb_bdplus::sha1::{self, Sha1};

/// Blocks of 0..=140 bytes: empty, both sides of 55/56/63/64/65/128, and two
/// full blocks plus one — every place padding and buffering can differ.
fn corpus() -> Vec<Vec<u8>> {
    (0..=140u32)
        .map(|n| (0..n).map(|i| (i * 7 + n * 13) as u8).collect())
        .collect()
}

#[test]
fn one_shot_matches_the_crate() {
    for msg in corpus() {
        let ours = sha1::sha1(&msg);
        let theirs = sha1_sha1(&msg);
        assert_eq!(ours, theirs, "length {}", msg.len());
    }
}

#[test]
fn streaming_equals_one_shot() {
    for msg in corpus() {
        let mut h = Sha1::new();
        // Feed in ragged chunks: 7, 61, 64, the rest — the buffering has to
        // be seamless across arbitrary cut points.
        let mut at = 0;
        for take in [7, 61, 64] {
            let end = at + take.min(msg.len() - at);
            if at < end {
                h.update(&msg[at..end]);
            }
            at = end;
        }
        if at < msg.len() {
            h.update(&msg[at..]);
        }
        assert_eq!(h.finalize(), sha1::sha1(&msg), "length {}", msg.len());
    }
}

#[test]
fn mid_hash_state_is_the_real_state() {
    // 100 bytes: one block compressed, 36 buffered.
    let msg: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
    let mut h = Sha1::new();
    h.update(&msg);
    assert_eq!(h.total_len(), 100);
    assert_eq!(h.buffered_bytes().len(), 36);
    assert_eq!(h.buffered_bytes(), &msg[64..100]);

    // The compressed state must equal a context that has consumed exactly
    // the first block, because that is what the state IS. (A hash FINALIZED
    // over 64 bytes adds padding — a second block — and is not the state.)
    let mut prefix = Sha1::new();
    prefix.update(&msg[..64]);
    assert_eq!(h.state_be(), prefix.state_be());

    // Continue: the resumed hash equals the one-shot of the whole message.
    h.update(&[0xAA; 40]);
    let mut rest = msg.clone();
    rest.extend_from_slice(&[0xAA; 40]);
    assert_eq!(h.finalize(), sha1::sha1(&rest));
}

#[test]
fn long_input_matches_the_crate() {
    // 10 000 bytes of a simple pattern: many full blocks through the
    // streaming path, padding on a non-aligned boundary.
    let msg: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let mut h = Sha1::new();
    for chunk in msg.chunks(333) {
        h.update(chunk);
    }
    let theirs = sha1_sha1(&msg);
    assert_eq!(h.finalize(), theirs);
}

/// The workspace `sha1` crate, referenced as `sha1_sha1` so the test file
/// does not collide with `ldb_bdplus::sha1::sha1`.
fn sha1_sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1Crate::new();
    h.update(data);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h.finalize());
    out
}

use sha1::Sha1 as Sha1Crate;
