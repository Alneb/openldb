//! Every disc-structure parser, fed bytes no disc should contain.
//!
//! # Why this is worth its own file
//!
//! A `.mpls`, `.clpi`, `index.bdmv` or `.IFO` is **input from outside** — a
//! pressed disc, but also a scratched one, a partially-read one, or one authored
//! to be hostile. These parsers index into that data constantly (`header[0]`,
//! `raw[1]`, `cp[0]`), and every such index is a panic if the guard above it is
//! ever loosened.
//!
//! Spot-reading found the guards in place: each is a `data.get(range)` yielding
//! a fixed-size slice before anything indexes it. But spot-reading is what this
//! whole session has been demonstrating the weakness of, and a guard that is
//! correct today has nothing keeping it correct.
//!
//! So: **truncation at every length, and structured garbage**, asserting only
//! that the parser RETURNS. What it returns is the business of the tests that
//! know the format; that it does not take the process down is this file's.
//!
//! The corpus is deterministic — a fixed LCG, not a random source — so a failure
//! is reproducible from the seed printed in this comment (0x5EED_1234) rather
//! than being a flake someone re-runs until it passes.

fn lcg(seed: u32, n: usize) -> Vec<u8> {
    let mut st = seed;
    (0..n)
        .map(|_| {
            st = st.wrapping_mul(1_103_515_245).wrapping_add(12345);
            ((st >> 16) & 0xff) as u8
        })
        .collect()
}

/// Run every parser over one buffer. Not panicking IS the assertion.
///
/// Returns how many parsers accepted it, which exists for one reason: a fuzz
/// test whose corpus is rejected at byte 0 by every parser passes VACUOUSLY and
/// proves nothing. The callers assert that the corpus gets THROUGH sometimes —
/// "a check that cannot fail loudly is not a check", applied to the check
/// itself.
fn feed_all(data: &[u8]) -> usize {
    let mut accepted = 0;
    accepted += usize::from(ldb_disc::mpls::parse(data).is_some());
    accepted += usize::from(ldb_disc::clpi::parse(data).is_some());
    accepted += usize::from(ldb_disc::index::parse(data).is_some());
    accepted += usize::from(ldb_disc::mobj::parse(data).is_some());
    accepted += usize::from(ldb_disc::ifo::Vmg::parse(data).is_some());
    accepted += usize::from(ldb_disc::ifo::Vts::parse(data).is_some());
    accepted
}

/// Truncation at EVERY length, which is the shape a partial read produces.
#[test]
fn no_parser_panics_on_a_truncated_buffer() {
    let mut reached = 0usize;
    // Plausible magics up front, so the parsers get past their first check and
    // reach the offset arithmetic that is actually at risk. A buffer that is
    // rejected at byte 0 exercises nothing.
    for magic in [
        &b"MPLS0200"[..],
        &b"HDMV0200"[..],
        &b"INDX0200"[..],
        &b"MOBJ0200"[..],
        &b"DVDVIDEO-VMG "[..],
        &b"DVDVIDEO-VTS "[..],
        &b"\x00\x00\x00\x00"[..],
    ] {
        let mut buf = magic.to_vec();
        buf.extend(lcg(0x5EED_1234, 4096));
        for len in 0..buf.len().min(600) {
            reached += feed_all(&buf[..len]);
        }
        // And the long ones, at coarser steps.
        for len in (600..buf.len()).step_by(97) {
            reached += feed_all(&buf[..len]);
        }
    }
    assert!(
        reached > 0,
        "no parser accepted ANY buffer -- the corpus is being rejected at the magic and this \
         test is proving nothing about the offset arithmetic it was written for"
    );
}

/// Structured garbage: valid-looking headers with hostile lengths and offsets.
///
/// The interesting failures are not random bytes — they are a header that says
/// "there are 65535 entries" or "the table starts at 0xFFFFFFFF", which is what
/// an offset-and-length format lets an author write.
#[test]
fn no_parser_panics_on_hostile_lengths_and_offsets() {
    let mut reached = 0usize;
    for magic in [
        &b"MPLS0200"[..],
        &b"HDMV0200"[..],
        &b"INDX0200"[..],
        &b"MOBJ0200"[..],
    ] {
        for filler in [0x00u8, 0xFF, 0x7F, 0x80] {
            let mut buf = magic.to_vec();
            buf.extend(std::iter::repeat_n(filler, 4088));
            reached += feed_all(&buf);
            // Every 4-byte field set to a huge value in turn, which is how an
            // offset table invites an out-of-range read.
            for at in (magic.len()..buf.len().min(256)).step_by(4) {
                let mut poked = buf.clone();
                poked[at..at + 4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
                reached += feed_all(&poked);
                poked[at..at + 4].copy_from_slice(&0x7FFF_FFFFu32.to_be_bytes());
                reached += feed_all(&poked);
            }
        }
    }
    assert!(
        reached > 0,
        "the hostile corpus never got past a magic check"
    );
}

/// The degenerate inputs, which are easy to forget and cheap to check.
#[test]
fn no_parser_panics_on_empty_or_tiny_buffers() {
    feed_all(&[]);
    for n in 1..64 {
        feed_all(&vec![0u8; n]);
        feed_all(&vec![0xFFu8; n]);
        feed_all(&lcg(0x5EED_1234, n));
    }
}
