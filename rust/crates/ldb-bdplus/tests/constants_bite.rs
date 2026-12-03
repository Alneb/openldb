//! The BD+ constants the mutation audit found undefended.
//!
//! `docs/CONSTANT-AUDIT.md` mutates each constant and runs the whole suite.
//! Four of `ldb-bdplus`'s survived unnoticed:
//!
//! | constant | mutation nothing caught |
//! |---|---|
//! | `dlx::START_ADDR` | `0x1000` → `0x1004` |
//! | `dlx::WATCHDOG_RELOAD` | `0xFA0` → `0xFA1` |
//! | `svm::HEADER_LEN` | `0x18` → `0x1C` |
//! | `config::MIN_AES_KEYS` | 7 → 6 |
//!
//! The shape is familiar from the CSS work: the crate's *behaviour* is very
//! well covered — `MEMORY_SIZE` is caught by eight DLX seed vectors run against
//! libbdplus — while the values that decide **where a program starts**, **how
//! long it may run**, **where its bytes begin** and **when a player image counts
//! as licensed** had nothing looking at them.
//!
//! As everywhere in this audit, the expectations below are written as the facts
//! they are (`0x1000`, 24 bytes, 4000 instructions, 7 keys) and never imported
//! from the constant under test — an assertion built from the constant moves
//! with it and passes either way.

use ldb_bdplus::dlx::{Step, Stop, Vm};

/// A `.svm` file with a header of exactly 24 bytes and `declared` body bytes.
///
/// Only the fields `parse` reads are filled: the magic at 0..8, the date at
/// 0x0D..0x11, and the declared image length at 0x14..0x18 — which is itself
/// evidence that the header is 24 bytes, since its last field ends at 0x18.
fn svm_file(declared: usize, body: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 0x18];
    f[..8].copy_from_slice(b"BDSVM_CC");
    f[0x0D] = 0x07; // year 2009
    f[0x0E] = 0xD9;
    f[0x0F] = 5; // month
    f[0x10] = 19; // day
    f[0x14..0x18].copy_from_slice(&(declared as u32).to_be_bytes());
    f.extend_from_slice(body);
    f
}

// ---------------------------------------------------------------------------
// svm::HEADER_LEN
// ---------------------------------------------------------------------------

/// A content-code header is 24 bytes: 23 is too short, and the body starts at 24.
///
/// Two independent statements, because either alone is weak. The length check
/// alone would pass on a `HEADER_LEN` that was too LARGE; the body-offset check
/// alone would pass on one that was too small but consistent.
#[test]
fn a_content_code_header_is_twenty_four_bytes_and_the_body_follows_it() {
    // 23 bytes cannot hold the header, and the declared-length field at
    // 0x14..0x18 is the proof: it does not fit.
    match ldb_bdplus::svm::parse(&[0u8; 23]) {
        Err(ldb_bdplus::svm::SvmError::TooShort(n)) => assert_eq!(n, 23),
        other => panic!("23 bytes is not a content-code file: {other:?}"),
    }

    // And the image really does begin at byte 24, not 20 or 28. A body whose
    // first bytes are distinctive shows any shift immediately.
    let body: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    let code = ldb_bdplus::svm::parse(&svm_file(body.len(), &body)).expect("parse");
    assert_eq!(
        code.image, body,
        "the image must be exactly the bytes after the 24-byte header -- a different \
         header length reads the image at an offset and every address in it is wrong"
    );
    assert!(code.signed, "the magic is at 0..8 regardless");
}

// ---------------------------------------------------------------------------
// dlx::START_ADDR
// ---------------------------------------------------------------------------

/// Content code is entered at `0x1000`, and everything below it is scratch.
///
/// `svm::load` writes the image at address 0, zeroes the first `SCRATCH_LEN`
/// (= `START_ADDR`) bytes, and leaves the PC at `START_ADDR`. All three facts
/// pivot on the same number, so a mutation shows up three ways: the wrong
/// amount of memory is cleared, the byte at the entry point is the wrong one,
/// and the PC is somewhere else.
#[test]
fn content_code_is_entered_at_0x1000_and_everything_below_is_scratch() {
    // An image that covers the entry point, with a marker exactly there and
    // non-zero filler below it, so the scratch boundary is visible.
    let mut image = vec![0xAAu8; 0x1010];
    image[0x1000..0x1004].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let code = ldb_bdplus::svm::parse(&svm_file(image.len(), &image)).expect("parse");

    let mut vm = Vm::new();
    ldb_bdplus::svm::load(&mut vm, &code);

    assert!(
        vm.memory[..0x1000].iter().all(|&b| b == 0),
        "everything below the entry point is scratch and must be cleared, even though \
         the image legitimately covered it"
    );
    assert_eq!(
        &vm.memory[0x1000..0x1004],
        &[0xDE, 0xAD, 0xBE, 0xEF],
        "the entry point itself is NOT scratch -- clearing one byte too many would eat \
         the first instruction"
    );

    // `set_pc` returns the PREVIOUS pc, which is how the loaded value is read
    // back without adding an accessor that exists only for a test.
    let previous = vm.set_pc(0);
    assert_eq!(previous, 0x1000, "execution begins at 0x1000");
}

// ---------------------------------------------------------------------------
// dlx::WATCHDOG_RELOAD
// ---------------------------------------------------------------------------

/// After a break the machine gets exactly 4000 more instructions.
///
/// A fresh `Vm` starts with `watchdog == 0`, so the first instruction breaks
/// immediately; the break reloads the watchdog, and the run after it is the one
/// that measures the constant. Counting single steps between the first break
/// and the second is therefore a direct reading of `WATCHDOG_RELOAD` — no
/// accessor, no arithmetic, just how far the machine got.
///
/// The program is all-zero words. Whatever the zero word decodes to, it must
/// not stop the machine for it to be usable here — asserted rather than
/// assumed, so a decoder change turns into a clear failure instead of a
/// mysterious count.
#[test]
fn a_break_gives_the_machine_exactly_four_thousand_more_instructions() {
    let image = vec![0u8; 0x1000 + 4 * 8192]; // entry point plus room to run
    let code = ldb_bdplus::svm::parse(&svm_file(image.len(), &image)).expect("parse");
    let mut vm = Vm::new();
    ldb_bdplus::svm::load(&mut vm, &code);

    // The first step breaks: a fresh machine has no watchdog credit at all.
    assert_eq!(
        vm.run(Step::One),
        Stop::Break,
        "a fresh Vm breaks on its first instruction"
    );

    // Now count how far it gets before the next break.
    let mut steps = 0usize;
    loop {
        match vm.run(Step::One) {
            Stop::Stepped => steps += 1,
            Stop::Break => break,
            other => panic!(
                "the zero instruction stopped the machine ({other:?}) after {steps} steps -- \
                 this test needs a word that simply advances the PC"
            ),
        }
    }
    // `steps` counts the Stepped results; the breaking instruction is the one
    // after them, so the credit consumed is steps + 1.
    assert_eq!(
        steps + 1,
        4000,
        "a break must reload the watchdog to 4000 instructions (0xFA0); got {}",
        steps + 1
    );
}

// ---------------------------------------------------------------------------
// config::MIN_AES_KEYS
// ---------------------------------------------------------------------------

/// libbdplus wants seven AES keys, and six is not enough.
///
/// `complete()` is the only place the number is consulted, and nothing had ever
/// called it with a count near the boundary — so 7 and 6 were indistinguishable
/// to the suite. Both sides are asserted: six must fail and seven must pass, or
/// a `complete()` that always said no would satisfy half of this.
#[test]
fn a_player_image_needs_seven_aes_keys_and_six_will_not_do() {
    let image = |keys: usize| ldb_bdplus::config::PlayerImage {
        root: std::path::PathBuf::from("/nonexistent"),
        regions: vec![ldb_bdplus::config::Region {
            start: 0,
            source: "memory.map".into(),
            bytes: vec![0; 16],
            live_registers: false,
        }],
        aes_keys: vec![[0u8; 16]; keys],
        ecdsa_keys: Vec::new(),
        // Whatever the discovery requirement is, satisfy it generously so this
        // test can only ever fail on the key count.
        device_discovery: vec![vec![0u8; 8]; 16],
    };

    assert!(
        !image(6).complete(),
        "six AES keys is short of what libbdplus insists on"
    );
    assert!(
        image(7).complete(),
        "seven is the documented minimum and must be accepted"
    );
    assert!(
        image(10).complete(),
        "and more than the minimum is still complete"
    );
}
