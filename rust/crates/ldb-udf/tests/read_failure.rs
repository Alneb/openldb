//! What a read failure can tell a person about itself.
//!
//! # Why this exists
//!
//! `UdfError::Read` used to carry only a String, so the answer `ldb-mmc` had
//! already worked out from the SCSI sense — *was this a copy-protection refusal,
//! or a scratch?* — was thrown away at the crate boundary. Three symptoms came
//! from that one fact: a short-read message that HARDCODED a CSS guess and duly
//! told a Blu-ray owner about CSS; a rip that could only say "read failed" 3.7
//! GB into a clip; and two predicates (`is_protection`,
//! `is_authentication_required`) with nowhere to be used.
//!
//! The vocabulary is deliberately coarse — it answers what a caller acts on,
//! and refuses to become a mirror of the sense-key table, which would put the
//! decoding in two places.

use ldb_udf::{ReadFailure, UdfError};

/// The message is unchanged by classification; the explanation is additive.
#[test]
fn the_kind_adds_a_sentence_without_changing_the_message() {
    let e = UdfError::Read {
        message: "READ(12) lba=12051264: the drive returned 0 B".into(),
        kind: ReadFailure::Protection,
    };
    // `Display` still reads exactly as before — callers that only print it are
    // unaffected, which is what made this safe to add.
    assert_eq!(
        e.to_string(),
        "read failed: READ(12) lba=12051264: the drive returned 0 B"
    );
    assert!(e.explain().contains("copy-protection"), "{}", e.explain());
    assert!(
        e.explain().contains("different thing from a damaged disc"),
        "the whole point is telling those two apart: {}",
        e.explain()
    );
}

/// Authentication is its own answer, because the remedy is different.
#[test]
fn an_authentication_failure_says_so_rather_than_blaming_the_disc() {
    let e = UdfError::Read {
        message: "READ(10) lba=400000".into(),
        kind: ReadFailure::AuthenticationRequired,
    };
    assert!(e.explain().contains("authentication"), "{}", e.explain());
    // NOT the protection wording: a lost session and a refusal are different
    // problems with different fixes, and collapsing them was the old behaviour.
    assert!(!e.explain().contains("copy-protection"), "{}", e.explain());
}

/// Silence when nothing specific is known.
///
/// A sentence appended to every failure stops being read. This is the reason
/// `Other` is the default and says nothing.
#[test]
fn an_unclassified_failure_adds_nothing() {
    let e = UdfError::Read {
        message: "input/output error".into(),
        kind: ReadFailure::Other,
    };
    assert_eq!(e.explain(), "");
    assert_eq!(ReadFailure::default(), ReadFailure::Other);

    // And a structural error is not a read failure at all, so it explains
    // nothing either -- the separation `UdfError` was built around.
    let structural = UdfError::NotUdf {
        tried: "0, 256, 512".into(),
    };
    assert_eq!(structural.explain(), "");
    assert!(structural.to_string().contains("not a UDF volume"));
}
