//! The AACS content layer, against a fixture this crate did not make.
//!
//! # Why this file exists, and what was wrong with the test it replaces
//!
//! `docs/CONSTANT-AUDIT.md` mutated every constant in the project and ran the
//! suite after each. `AACS_CONTENT_IV` — the constant that was actually WRONG
//! in session-038, corrupting every Blu-ray this project decrypted — came back
//! **UNDEFENDED**: change one byte of it and all 312 tests still pass.
//!
//! Not because it was untested. Because the test that touches it,
//! `validate_unit_key_answers_yes_or_no_and_returns_no_content`, builds its
//! fixture by ENCRYPTING with `AACS_CONTENT_IV` and then decrypts with
//! `AACS_CONTENT_IV`. Both sides move together under any mutation, so it can
//! only ever report self-consistency. The same circularity covers
//! `ALIGNED_UNIT`, `SOURCE_PACKET` and `TS_SYNC`, whose values shape the
//! fixture *and* the assertion about it.
//!
//! **A fixture computed at test time from the constants under test cannot fail.**
//!
//! So the fixture here is frozen, committed, and was produced by
//! `tests/fixtures/make_aligned_unit.py` using
//!
//!   * python-`cryptography` for the AES — a third-party implementation, not
//!     this crate's;
//!   * the IV read out of the bytes of `/lib64/libaacs.so.0` — an external
//!     artefact, not a copy of our source.
//!
//! That last point is what makes these tests about the VALUE and not merely
//! about internal agreement. The IV now has three independent sightings: the
//! bytes session-038 recovered arithmetically by differencing our rip against
//! MakeMKV's, MakeMKV's own container IV in `sdf.bin`, and libaacs's `.rodata`.

use ldb_aacs::{decrypt_aligned_unit, ALIGNED_UNIT, CLEAR_PREFIX};
use sha2::{Digest, Sha256};

/// The committed ciphertext: one Aligned Unit, encrypted by the Python oracle.
const CIPHER: &[u8] = include_bytes!("fixtures/aligned_unit.cipher.bin");

/// The unit key the oracle used.
const UNIT_KEY: [u8; 16] = [0x5A; 16];

/// SHA-256 of the plaintext the oracle started from.
const PLAIN_SHA256: &str = "776f6891dae5f382ed20da54acdee73cf0ffb28c737e35d4e721a89c2eebf167";

/// SHA-256 of the ciphertext, so a corrupted or regenerated fixture is a
/// distinct, named failure rather than a confusing decryption mismatch.
const CIPHER_SHA256: &str = "0e14eb425328ae9f6c1832c26c9e0b400010753a6843b91f4b453208bc3ace70";

/// The source-packet stride and sync byte, restated here as literals.
///
/// Deliberately NOT `ldb_aacs::SOURCE_PACKET` / `TS_SYNC`. Importing them would
/// rebuild the exact circularity this file exists to break: the assertion would
/// move with the constant and pass either way.
const PACKET: usize = 192;
const SYNC: u8 = 0x47;

fn sha256(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{x:02x}")).collect()
}

/// The fixture is the one that was committed.
#[test]
fn the_fixture_is_the_bytes_the_oracle_produced() {
    assert_eq!(CIPHER.len(), 6144, "an Aligned Unit is 6144 bytes");
    assert_eq!(
        sha256(CIPHER),
        CIPHER_SHA256,
        "the committed ciphertext has changed -- regenerate the digests deliberately, \
         never silently, or every assertion below is measuring something else"
    );
}

/// **The regression the audit asked for.** A wrong IV fails here, loudly.
///
/// Nothing in this test derives from `AACS_CONTENT_IV`: the ciphertext is frozen
/// bytes and the expected plaintext is a frozen digest. Mutate the constant and
/// the decryption diverges from the first block onward.
#[test]
fn a_frozen_aligned_unit_decrypts_to_the_frozen_plaintext() {
    let plain = decrypt_aligned_unit(&UNIT_KEY, CIPHER).expect("decrypt");
    assert_eq!(plain.len(), 6144);
    assert_eq!(
        sha256(&plain),
        PLAIN_SHA256,
        "the content layer no longer reproduces the oracle's plaintext -- an IV, a \
         block-key derivation, a unit size or a clear-prefix length has changed"
    );
}

/// Every source packet, not a sample. This is the check the old one should
/// have been.
///
/// The AACS IV bug survived a test that looked at sync bytes at offsets
/// `4 + 192k` — the right idea, applied to a sample that happened to miss the
/// damage. Here the same property is asserted over ALL 32 packets of the unit
/// and the failure names the packet, so "most of it looked fine" is not an
/// available outcome.
#[test]
fn every_source_packet_in_the_decrypted_unit_carries_its_sync_byte() {
    let plain = decrypt_aligned_unit(&UNIT_KEY, CIPHER).expect("decrypt");
    let packets = 6144 / PACKET;
    assert_eq!(packets, 32);
    let bad: Vec<usize> = (0..packets)
        .filter(|k| plain[k * PACKET + 4] != SYNC)
        .collect();
    assert!(
        bad.is_empty(),
        "{} of {packets} source packets lost their sync byte, at packets {bad:?}",
        bad.len()
    );
}

/// The cleartext prefix passes through untouched, and is really 16 bytes.
///
/// Pins `CLEAR_PREFIX` against the fixture rather than against itself: byte 16
/// must be the first byte the cipher touched, so a prefix of 8 or 32 shows up
/// as a plaintext mismatch above AND as a changed boundary here.
#[test]
fn the_clear_prefix_passes_through_and_is_sixteen_bytes() {
    let plain = decrypt_aligned_unit(&UNIT_KEY, CIPHER).expect("decrypt");
    assert_eq!(
        &plain[..16],
        &CIPHER[..16],
        "the first 16 bytes are cleartext"
    );
    assert_eq!(
        CLEAR_PREFIX, 16,
        "and the crate agrees that is where it ends"
    );
    assert_ne!(
        &plain[16..32],
        &CIPHER[16..32],
        "byte 16 onward must actually have been decrypted, not passed through"
    );
}

/// A wrong unit key must not quietly produce something that looks like video.
#[test]
fn a_wrong_unit_key_does_not_reproduce_the_plaintext() {
    let plain = decrypt_aligned_unit(&[0u8; 16], CIPHER).expect("decrypt");
    assert_ne!(sha256(&plain), PLAIN_SHA256);
    let syncs = (0..6144 / PACKET)
        .filter(|k| plain[k * PACKET + 4] == SYNC)
        .count();
    assert!(
        syncs < 4,
        "garbage should not look like TS; {syncs}/32 sync bytes survived"
    );
}

/// `ALIGNED_UNIT` is the fixture's size, stated independently of the constant.
#[test]
fn the_aligned_unit_size_is_what_the_fixture_is() {
    assert_eq!(ALIGNED_UNIT, 6144);
    assert_eq!(ALIGNED_UNIT, CIPHER.len());
    assert_eq!(ALIGNED_UNIT % PACKET, 0, "32 whole source packets");
    // 6144 - 16 = 6128, a whole number of AES blocks. If either end moved, CBC
    // would need padding and the decrypt above would already have failed.
    assert_eq!((ALIGNED_UNIT - 16) % 16, 0);
}

/// The IV, checked against libaacs's own copy when libaacs is installed.
///
/// Skipped rather than failed when it is not: an environment without libaacs
/// is legitimate, and a test that fails on a clean machine teaches people to
/// ignore it. When it CAN run it is the strongest statement available here --
/// our constant is byte-identical to an unrelated project's.
#[test]
fn the_content_iv_agrees_with_libaacs_when_libaacs_is_installed() {
    let Some(blob) = [
        "/lib64/libaacs.so.0",
        "/usr/lib/x86_64-linux-gnu/libaacs.so.0",
    ]
    .iter()
    .find_map(|p| std::fs::read(p).ok()) else {
        if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
            panic!("MISSING FIXTURE: libaacs.so.0 (LDB_STRICT_FIXTURES is set)");
        }
        eprintln!(
            "SKIPPED: libaacs.so.0 is not installed; install libaacs to compare the content IV"
        );
        return;
    };
    let iv = ldb_aacs::AACS_CONTENT_IV;
    assert!(
        blob.windows(16).any(|w| w == iv),
        "our AACS_CONTENT_IV does not appear anywhere in libaacs -- one of the two is wrong, \
         and session-038 already paid for this being wrong once"
    );
}

// ---------------------------------------------------------------------------
// The constants the first round of these tests still did not reach
// ---------------------------------------------------------------------------
//
// Re-running the audit after the tests above showed `AACS_CONTENT_IV` and
// `ALIGNED_UNIT` newly caught, and `SOURCE_PACKET` / `TS_SYNC` still
// UNDEFENDED. The reason is instructive: the tests above deliberately use LOCAL
// literals (`PACKET`, `SYNC`) to break circularity, and a local literal is not
// affected when the crate's constant moves. Breaking the circularity is
// necessary, but on its own it only guarantees the test cannot lie -- it does
// not guarantee the test looks at anything.
//
// So these exercise the LIBRARY functions that consume those constants, on the
// same frozen fixture. Both halves are needed: a frozen fixture to be honest,
// and a call into the real code path to be relevant.

/// `validate_unit_key` reads the fixture as TS — which is what uses
/// `SOURCE_PACKET` and `TS_SYNC`.
///
/// A correct key must yield a sync byte in EVERY source packet, so the ratio is
/// exactly 1.0 and not merely "high". Mutate `SOURCE_PACKET` to 188 and the
/// stride walks off the packet boundaries; mutate `TS_SYNC` and nothing matches
/// at all. Either way this number moves and the assertion fails.
#[test]
fn the_frozen_unit_validates_as_transport_stream_under_the_right_key() {
    let good = ldb_aacs::validate_unit_key(&UNIT_KEY, CIPHER).expect("validate");
    assert!(good.correct, "{}", good.reason);
    assert_eq!(
        good.decrypted_sync_ratio, 1.0,
        "every one of the 32 source packets must carry its sync byte, not most of them \
         -- 'most' is exactly how the wrong IV survived: {}",
        good.reason
    );
    assert!(good.reason.contains("MPEG-2 TS"), "{}", good.reason);

    let bad = ldb_aacs::validate_unit_key(&[0u8; 16], CIPHER).expect("validate");
    assert!(!bad.correct);
    assert!(
        bad.decrypted_sync_ratio < 0.2,
        "garbage scored {}",
        bad.decrypted_sync_ratio
    );
}

/// The Verify Media Key Record [CE 3.2.5], against a frozen `(Km, Dv)` pair.
///
/// `Dv` was produced by the Python oracle as `AES-128E(Km, prefix ‖ …)`, so
/// `AES-128D(Km, Dv)` yields the prefix by construction — while
/// `VERIFICATION_PREFIX` still says what it said when the fixture was made.
///
/// This is the constant the session-038 handoff called **"Safe"**, reasoning
/// that a value used to VERIFY must fail loudly if wrong. It did not: the audit
/// found it UNDEFENDED, because nothing in the suite ever called this function.
/// A checking value is only self-checking if something actually runs the check.
#[test]
fn a_correct_media_key_is_recognised_by_its_verification_data() {
    const VMK: &[u8] = include_bytes!("fixtures/verify_media_key.bin");
    let (km, dv) = VMK.split_at(16);
    assert!(
        ldb_aacs::verify_media_key(km, dv).expect("verify"),
        "the frozen media key no longer verifies against its own verification data"
    );
    // And a wrong Media Key must be rejected, or the check means nothing.
    assert!(!ldb_aacs::verify_media_key(&[0u8; 16], dv).expect("verify"));
    let mut tampered = dv.to_vec();
    tampered[0] ^= 1;
    assert!(!ldb_aacs::verify_media_key(km, &tampered).expect("verify"));
}
