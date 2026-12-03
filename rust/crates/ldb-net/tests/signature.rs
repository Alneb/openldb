//! **The ECDSA verify, against a real signed container.**
//!
//! The curve arithmetic moved to `ldb-ec` when it turned out to be the AACS
//! curve rather than a MakeMKV invention. That refactor is only safe if the
//! thing it must still do keeps working, and this is that thing: `sdf.bin` is
//! ECDSA-signed by MakeMKV, the signature covers everything before the
//! signature block, and it verifies.
//!
//! A wrong curve, key, digest range or offset fails here. Flipping one byte
//! inside the signed range fails too, which is what says the check is live
//! rather than vacuous.
//!
//! Uses the container the repo already carries at
//! `data/libredrive/container/sdf.bin`; skipped loudly if it is absent, since
//! it is gitignored (it is derived from MakeMKV's own files).

/// An absent fixture prints `SKIPPED: <path>` and the caller returns; under
/// `LDB_STRICT_FIXTURES=1` the same path is a hard failure. Only `NotFound`
/// skips — a present but unreadable file still fails.
fn missing(path: &std::path::Path) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- extract it from the AppImage; set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
        path.display()
    );
}

fn read_fixture(path: &std::path::Path) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

fn container() -> Option<Vec<u8>> {
    read_fixture(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/libredrive/container/sdf.bin"),
    )
}

#[test]
fn the_real_container_verifies() {
    let Some(data) = container() else { return };
    let v = ldb_net::verify(&data).expect("the shipped container must verify");
    eprintln!(
        "[sig]    version {}, {} records, {} signed bytes",
        v.version, v.records, v.signed_len
    );
    assert!(v.records > 0 && v.signed_len > 0);
    // 1.18.4 reads the RSA signature and ignores r and s, so a pass that
    // covered only ECDSA would not be the check MakeMKV makes.
    assert_eq!(v.signed_by, ldb_net::SignedBy::EcdsaAndRsa);
}

/// Where the signature block starts, read the way `verify` reads it.
fn sig_at(data: &[u8]) -> usize {
    let be = |at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
    0x20 + be(8) * 0x30 + (be(12) & 0x00ff_ffff) * 0x10
}

#[test]
fn a_flipped_rsa_byte_fails_though_ecdsa_still_holds() {
    let Some(mut data) = container() else { return };
    // Outside the digest and outside r and s: only the RSA check can see it.
    let at = sig_at(&data) + 0x30 + 100;
    data[at] ^= 0x01;
    assert_eq!(
        ldb_net::verify(&data).unwrap_err(),
        ldb_net::VerifyError::BadRsaSignature
    );
}

#[test]
fn without_the_marker_the_container_is_ecdsa_only() {
    let Some(mut data) = container() else { return };
    // Clearing the marker is what an older, ECDSA-only container looks like.
    let at = sig_at(&data) + 0x2c;
    data[at] = 0;
    let v = ldb_net::verify(&data).expect("r and s are untouched");
    assert_eq!(v.signed_by, ldb_net::SignedBy::Ecdsa);
}

#[test]
fn the_marker_ignores_bits_18_and_19() {
    let Some(mut data) = container() else { return };
    // The word is little-endian; bits 18..19 sit in its third byte.
    let at = sig_at(&data) + 0x2c + 2;
    data[at] |= 0x0c;
    let v = ldb_net::verify(&data).expect("the mask drops those bits");
    assert_eq!(v.signed_by, ldb_net::SignedBy::EcdsaAndRsa);
}

#[test]
fn every_container_on_hand_passes_both_signatures() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for rel in [
        "data/keystore/extracted/members/sdf_000000a6.bin",
        "data/keystore/extracted/members/sdf_00000098.bin",
        "python/libredrive/capture-kit/sdf.bin",
    ] {
        let Some(data) = read_fixture(&root.join(rel)) else {
            continue;
        };
        let v = ldb_net::verify(&data).unwrap_or_else(|e| panic!("{rel}: {e}"));
        eprintln!(
            "[sig]    {rel}: version {}, {}",
            v.version,
            v.signed_by.describe()
        );
        assert_eq!(v.signed_by, ldb_net::SignedBy::EcdsaAndRsa, "{rel}");
    }
}

#[test]
fn one_flipped_byte_inside_the_signed_range_fails() {
    let Some(mut data) = container() else { return };
    // 0x100 is inside the record table and therefore inside the digest.
    data[0x100] ^= 0x01;
    assert!(
        ldb_net::verify(&data).is_err(),
        "a check that passes on modified bytes is not a check"
    );
}
