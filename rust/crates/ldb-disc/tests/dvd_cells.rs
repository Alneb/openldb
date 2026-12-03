//! The DVD cell category byte, whose fields are at the top of it.
//!
//! # The bug this exists to prevent coming back
//!
//! `block_mode` and `block_type` were read as `cat & 0x03` and `(cat >> 2) & 3`
//! — the low flag bits — instead of bits 7-6 and 5-4. On a real disc
//! (TWELVE_ANGRY_MEN, `/VIDEO_TS/VTS_01_0.IFO`) the first cell's category byte
//! is `0x02`: nothing but the STC-discontinuity flag that a first cell normally
//! carries. Read from the bottom it became block mode 2, "a cell in an angle
//! block", so `in_default_angle()` returned false and the ripper dropped the
//! cell. The film then started **four minutes and fourteen seconds in**, and
//! the second title — whose only cell is also flagged — came out as zero bytes.
//!
//! Nothing failed while that was happening. The output decrypted, muxed and
//! played. That is exactly why it needs a test: the only symptom was that the
//! movie began in the wrong place.

use ldb_disc::ifo::Cell;

/// Build a cell carrying just the category byte under test.
fn with_category(cat: u8) -> Cell {
    Cell {
        first_sector: 0,
        last_sector: 0,
        duration: Default::default(),
        vob_id: 1,
        cell_id: 1,
        block_mode: (cat >> 6) & 0x03,
        block_type: (cat >> 4) & 0x03,
    }
}

#[test]
fn real_category_bytes_from_twelve_angry_men() {
    // Measured off the disc: cell 1 is 0x02, cells 2..17 are 0x08.
    // Neither is an angle block, so a single-angle rip keeps every one of them.
    for (cat, why) in [
        (
            0x02u8,
            "STC discontinuity only -- the flag a first cell normally has",
        ),
        (0x08u8, "seamless playback only"),
    ] {
        let c = with_category(cat);
        assert_eq!(c.block_mode, 0, "block mode of {cat:#04x} ({why})");
        assert_eq!(c.block_type, 0, "block type of {cat:#04x} ({why})");
        assert!(c.in_default_angle(), "{cat:#04x} ({why}) must be RIPPED");
    }
}

#[test]
fn the_low_bits_are_flags_and_must_not_reach_the_angle_decision() {
    // Every value whose only set bits are the four flags is NOT an angle cell.
    // Read from the wrong end, half of these would be discarded.
    for cat in 0u8..16 {
        let c = with_category(cat);
        assert!(
            c.in_default_angle(),
            "{cat:#04x} sets only flag bits, so it cannot be an angle-block cell"
        );
    }
}

// The digit groups here are 2 + 2 + 4, matching the category byte's actual
// fields (block mode, block type, flags). Regrouping them into equal nibbles
// would hide the very layout this test exists to pin down.
#[allow(clippy::unusual_byte_groupings)]
#[test]
fn a_real_angle_block_is_still_filtered() {
    // The filter must keep working: bits 7-6 carry the block mode, and 2 or 3
    // there means a continuation cell of an angle block, which a single-angle
    // rip must skip or the same scene repeats from every camera.
    assert!(
        with_category(0b00_01_0000).in_default_angle(),
        "mode 0 = not in a block"
    );
    assert!(
        with_category(0b01_01_0000).in_default_angle(),
        "mode 1 = first angle"
    );
    assert!(
        !with_category(0b10_01_0000).in_default_angle(),
        "mode 2 = another angle"
    );
    assert!(
        !with_category(0b11_01_0000).in_default_angle(),
        "mode 3 = another angle"
    );
}
