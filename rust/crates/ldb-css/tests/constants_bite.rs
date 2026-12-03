//! The CSS constants the mutation audit found undefended.
//!
//! # What these are for
//!
//! `docs/CONSTANT-AUDIT.md` changes each constant to a wrong-but-plausible
//! value and runs the whole suite. Four of `ldb-css`'s came back **UNDEFENDED** —
//! nothing anywhere noticed:
//!
//! | constant | mutation that nothing caught |
//! |---|---|
//! | `DISC_KEY_ENTRIES` | 409 → 408 |
//! | `PACK_START` | `…01 BA` → `…01 BB` |
//! | `UNSCRAMBLED_STREAM_IDS` | `0xbb` → `0xba` |
//! | `AGREEMENTS_REQUIRED` | 2 → 1 |
//!
//! The suite was not thin — `ldb-css` has the best-defended constant in the
//! project, `SCRAMBLED_FROM`, pinned by an FNV digest of a whole descrambled
//! sector against libdvdcss's own output. What it had was a *shape*: excellent
//! coverage of the cipher, and none at all of the four values that decide
//! **which bytes the cipher is pointed at** and **when an answer is believed**.
//!
//! Two rules from the audit are applied throughout, and the second is the one
//! that is easy to miss:
//!
//! 1. never build the expectation out of the constant under test — the
//!    assertion would move with it and pass either way;
//! 2. and still call the real code path, because a test that merely restates a
//!    literal is honest but blind. (Round one of the AACS work satisfied (1)
//!    and failed (2): `SOURCE_PACKET` stayed undefended until a test actually
//!    invoked the function that consumes it.)

use ldb_css::crack::{is_attackable, AGREEMENTS_REQUIRED};
use ldb_css::{disc_key, is_video_pack, CssError, SECTOR};

/// The MPEG-2 program stream pack start code, written out here as the
/// specification gives it and NOT imported from `ldb_css::PACK_START`.
const SPEC_PACK_START: [u8; 4] = [0x00, 0x00, 0x01, 0xBA];

/// A sector that a crack should be willing to attack.
///
/// Real in every respect the code under test looks at: a pack start code, the
/// `PES_scrambling_control` bits set in byte `0x14`, a stream id in byte `0x11`
/// that is not one of the header/padding types, and a clear region whose tail
/// repeats — which is the whole premise of the pattern attack.
fn attackable_sector(stream_id: u8) -> Vec<u8> {
    let mut s = vec![0u8; SECTOR];
    s[..4].copy_from_slice(&SPEC_PACK_START);
    s[0x11] = stream_id;
    s[0x14] |= 0x30; // PES_scrambling_control: scrambled
                     // A 4-byte pattern repeated through the tail of the clear region, so
                     // `attack_pattern` has something to extrapolate from. The bytes are
                     // arbitrary; what matters is that they repeat.
    for i in 0x40..0x80 {
        s[i] = [0xDE, 0xAD, 0xBE, 0xEF][i % 4];
    }
    // Something other than zeroes in the scrambled region.
    for (i, b) in s.iter_mut().enumerate().skip(0x80) {
        *b = (i * 7 % 251) as u8;
    }
    s
}

// ---------------------------------------------------------------------------
// DISC_KEY_ENTRIES
// ---------------------------------------------------------------------------

/// A disc-key block is 409 entries of five bytes, and 2044 is not enough.
///
/// This is the boundary the constant *is*: `disc_key` rejects anything shorter
/// than `DISC_KEY_ENTRIES * 5`. At 409 that threshold is **2045**; drop the
/// constant to 408 and it becomes 2040, so a 2044-byte block sails past the
/// length check and comes back `NoPlayerKey` — a completely different answer to
/// a completely different question.
///
/// Stated in bytes rather than in entries on purpose: 2045 is a fact about the
/// disc format, and it does not move when the constant does.
#[test]
fn a_disc_key_block_shorter_than_2045_bytes_is_rejected_as_short() {
    match disc_key(&[0u8; 2044]) {
        Err(CssError::ShortKeyBlock(n)) => assert_eq!(n, 2044),
        other => panic!(
            "2044 bytes is not a disc-key block (409 x 5 = 2045), but it was accepted \
             as one: {other:?}"
        ),
    }
    // One byte more IS a well-formed block, so it gets as far as the search and
    // fails there instead. Both halves are needed: without this, a `disc_key`
    // that rejected everything would pass the assertion above.
    match disc_key(&[0u8; 2045]) {
        Err(CssError::NoPlayerKey) => {}
        other => panic!("2045 bytes is a full block; it should reach the search: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// PACK_START
// ---------------------------------------------------------------------------

/// A real pack begins `00 00 01 BA`, and the recogniser must say so.
///
/// The existing test `only_an_mpeg_pack_can_be_scrambled` checks the NEGATIVE
/// direction — that a UDF descriptor is not mistaken for a pack — which is why
/// changing the start code broke nothing: no test ever asserted that a genuine
/// pack is recognised. A recogniser that says "no" to everything passes every
/// negative test there is.
#[test]
fn a_real_pack_start_code_is_recognised_and_a_near_miss_is_not() {
    let mut sector = vec![0u8; SECTOR];
    sector[..4].copy_from_slice(&SPEC_PACK_START);
    assert!(
        is_video_pack(&sector),
        "00 00 01 BA is an MPEG-2 program stream pack"
    );

    // Every single-byte neighbour must be rejected, so the check is the whole
    // four bytes and not a prefix of them.
    for (i, wrong) in [
        [0x01, 0x00, 0x01, 0xBA],
        [0x00, 0x01, 0x01, 0xBA],
        [0x00, 0x00, 0x00, 0xBA],
        [0x00, 0x00, 0x01, 0xBB], // a system header's code, not a pack's
        [0x00, 0x00, 0x01, 0xE0], // a video PES packet, not a pack
    ]
    .iter()
    .enumerate()
    {
        let mut s = vec![0u8; SECTOR];
        s[..4].copy_from_slice(wrong);
        assert!(
            !is_video_pack(&s),
            "case {i}: {wrong:02x?} is not a pack start code"
        );
    }

    // And a sector too short to hold the code is not a pack either.
    assert!(!is_video_pack(&[0x00, 0x00, 0x01]));
}

// ---------------------------------------------------------------------------
// UNSCRAMBLED_STREAM_IDS
// ---------------------------------------------------------------------------

/// `0xbb`, `0xbe` and `0xbf` reuse the scrambling bits for something else, so
/// their "scrambled" flag is not a flag and attacking them is nonsense.
///
/// The ids are written out here from what they MEAN — system header, padding
/// stream, private stream 2 — rather than imported, so the assertion cannot
/// follow the constant around.
#[test]
fn the_three_header_stream_types_are_never_attacked() {
    for (id, what) in [
        (0xbbu8, "system header"),
        (0xbe, "padding stream"),
        (0xbf, "private stream 2"),
    ] {
        let s = attackable_sector(id);
        assert!(
            !is_attackable(&s),
            "a {what} (0x{id:02x}) carries no PES_scrambling_control, so its flag means \
             nothing and it must not be attacked"
        );
    }
    // The control: an ordinary video stream id, identical in every other
    // respect, IS attacked. Without this the test would pass on an
    // `is_attackable` that always said no.
    assert!(
        is_attackable(&attackable_sector(0xE0)),
        "an ordinary scrambled video pack is exactly what a crack should attack"
    );
    assert_eq!(
        ldb_css::crack::UNSCRAMBLED_STREAM_IDS.len(),
        3,
        "three ids, no more: every extra id here is content a crack refuses to look at"
    );
}

// ---------------------------------------------------------------------------
// AGREEMENTS_REQUIRED
// ---------------------------------------------------------------------------

/// One sector's word is not enough; two must agree.
///
/// libdvdcss stops at the first sector whose attack validates. This crate
/// deliberately does not, because a wrong pattern guess can still solve and
/// yields a key that descrambles the sector it came from and turns the rest of
/// the title into noise. That decision lived only in `AGREEMENTS_REQUIRED` and
/// in a comment — drop it to 1 and the crate silently became libdvdcss again,
/// with no test to notice.
///
/// # Why these are real bytes off a real disc
///
/// The first version of this test built a synthetic sector: pack start code,
/// scrambling bits set, a repeating tail for the attack to extrapolate from. It
/// looked entirely right and it was useless — `attack_pattern` returned `None`,
/// because `recover_title_key` verifies its answer and invented ciphertext does
/// not verify. Nothing was ever counted, and the "one sector is not enough"
/// assertion passed **for the wrong reason**. Only demanding a positive outcome
/// from the second sector exposed it.
///
/// So these are two genuinely scrambled sectors from TWELVE_ANGRY_MEN
/// (`/dev/sr1`, raw read at LBA 400000, offsets +264 and +2694), selected by
/// `examples/pick_crack_fixture.rs` precisely because they independently yield
/// the same five bytes. In that 16384-sector window 4094 sectors were
/// attackable, 70 yielded a key at all, and this was the agreeing pair — which
/// is a fair measure of how sparse the attack is and why a scan reads many.
///
/// The key's VALUE is deliberately not asserted: what is under test is the
/// counting rule, not the crack's correctness.
#[test]
fn one_agreeing_sector_is_not_enough_and_two_are() {
    const A: &[u8] = include_bytes!("fixtures/scrambled_sector_a.bin");
    const B: &[u8] = include_bytes!("fixtures/scrambled_sector_b.bin");

    assert_eq!(
        AGREEMENTS_REQUIRED, 2,
        "the documented policy is two independent sectors"
    );
    assert!(
        is_attackable(A),
        "fixture A must be a scrambled pack the cracker will attack"
    );
    assert!(
        is_attackable(B),
        "fixture B must be a scrambled pack the cracker will attack"
    );

    // The premise: the two really do agree, and each really does yield a key.
    // Without this the test below could pass because nothing was counted.
    let ka = ldb_css::crack::attack_pattern(A).expect("fixture A must yield a key");
    let kb = ldb_css::crack::attack_pattern(B).expect("fixture B must yield a key");
    assert_eq!(ka, kb, "the fixtures were chosen because they agree");

    let mut cracker = ldb_css::crack::Cracker::new();
    let first = cracker.feed(A);
    assert!(
        first.is_none(),
        "one sector produced a verdict: the crack has become first-hit-wins, which is the \
         behaviour this crate exists not to have"
    );

    match cracker.feed(B) {
        Some(ldb_css::crack::CrackOutcome::Found {
            key,
            agreements,
            attacked,
            ..
        }) => {
            assert_eq!(agreements, 2, "and it reports the evidence it actually had");
            assert_eq!(key, ka, "the agreed key is the one both sectors produced");
            assert_eq!(attacked, 2);
        }
        other => panic!("two agreeing sectors should decide it: {other:?}"),
    }
}
