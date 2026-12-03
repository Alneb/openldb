//! The workspace's remaining duplicated helpers must AGREE.
//!
//! `ldb-scsi` and `ldb-openldb` are both dependency-free root crates, so neither
//! can call the other's `unhex` without inventing a dependency edge between the
//! SCSI transport and the dataset reader -- an edge that would exist purely to
//! share nine lines. The duplicate therefore stays, but it stays **pinned**:
//! this crate depends on both, so the two can be compared, and a drift between
//! them fails a test instead of surviving as a difference nobody looks for.
//!
//! That is not hypothetical. `ldb-keystore` held a third copy written with
//! `u8::from_str_radix`, which accepts a leading `+` -- so `"+f+f"` decoded to
//! `[0x0f, 0x0f]` there and was rejected by the other two, in a function that
//! parses key material. That copy now delegates to `ldb_openldb::unhex`; this
//! test exists so the same thing cannot happen again silently.

/// Inputs chosen for the ways a hex decoder can disagree: case, whitespace,
/// odd length, non-hex, and the `+`/`-` that `from_str_radix` quietly accepts.
const CASES: &[&str] = &[
    "",
    "00",
    "ff",
    "FF",
    "deadbeef",
    "DEADbeef",
    "de ad be ef",
    "de\tad\nbe ef",
    "f",   // odd length
    "abc", // odd length
    "gg",  // not hex
    "0x",  // not hex
    "+f",  // from_str_radix says Ok(15); a hex decoder must not
    "-f",  // likewise
    "+f+f",
    " +f",
];

#[test]
fn the_two_remaining_unhex_implementations_agree_on_every_input() {
    for case in CASES {
        let scsi = ldb_scsi::unhex(case).ok();
        let openldb = ldb_openldb::unhex(case).ok();
        assert_eq!(
            scsi, openldb,
            "ldb_scsi::unhex and ldb_openldb::unhex disagree on {case:?}: \
             {scsi:?} vs {openldb:?}"
        );
    }
}

/// And the one that used to be a third copy now answers exactly like the rest.
#[test]
fn the_keystore_decoder_no_longer_accepts_a_leading_plus() {
    assert!(
        ldb_keystore::unhex("+f+f").is_err(),
        "`+` must not decode as hex"
    );
    assert!(
        ldb_keystore::unhex("-f-f").is_err(),
        "`-` must not decode as hex"
    );
    assert_eq!(
        ldb_keystore::unhex("DEADbeef").unwrap(),
        vec![0xde, 0xad, 0xbe, 0xef]
    );
    assert_eq!(
        ldb_keystore::unhex("de ad be ef").unwrap(),
        vec![0xde, 0xad, 0xbe, 0xef]
    );
    for case in CASES {
        assert_eq!(
            ldb_keystore::unhex(case).ok(),
            ldb_openldb::unhex(case).ok(),
            "the keystore decoder must agree with the one it delegates to, on {case:?}"
        );
    }
}
