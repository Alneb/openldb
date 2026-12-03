//! How sizes and rates are shown to a person.
//!
//! # Why a formatter gets tests at all
//!
//! `docs/CONSTANT-AUDIT.md` is about values that nothing would notice if they
//! were wrong. A unit ladder is exactly that shape: it is a pile of thresholds
//! and rounding choices, none of which any other test looks at, and getting one
//! wrong produces output that is merely *odd* rather than broken — which is how
//! `read 0.0 MiB in 0.2s -- 0.0 MB/s` survived long enough to be reported as a
//! complaint.
//!
//! So the boundaries are pinned, in both directions.

use ldb_mmc::{describe_rate, human, human_rate, DiscFamily};
use std::time::Duration;

/// Sizes step at 1024, and small ones must NOT round to zero.
#[test]
fn a_size_is_shown_in_the_largest_unit_that_leaves_a_number() {
    // The regression: a 12 KiB read reported as "0.0 MiB".
    assert_eq!(human(12 * 1024), "12.0 KiB");
    assert_eq!(human(0), "0 B");
    assert_eq!(human(1), "1 B");
    // Bytes get no decimal point -- "1023.0 B" is worse than "1023 B".
    assert_eq!(human(1023), "1023 B");
    // The boundary itself, from both sides.
    assert_eq!(human(1024), "1.0 KiB");
    assert_eq!(human(1024 * 1024 - 1), "1024.0 KiB");
    assert_eq!(human(1024 * 1024), "1.0 MiB");
    assert_eq!(human(1024 * 1024 * 1024), "1.0 GiB");
    // BINARY, not decimal: 5.81 GB of DVD is 5.4 GiB, and mixing the two is
    // how a size stops matching the capacity printed next to it.
    assert_eq!(human(5_812_676_608), "5.4 GiB");
    // The ladder stops at TiB rather than inventing a unit above it.
    assert_eq!(human(2u64 << 50), "2048.0 TiB");
}

/// Rates step at 1000, and a slow read must not read as a stalled one.
#[test]
fn a_rate_is_decimal_and_never_rounds_a_real_read_to_zero() {
    // THE BUG: anything under 50 kB/s printed "0.0 MB/s", so a small cat, a
    // seek-bound read and a genuinely stalled drive all looked identical.
    assert_eq!(human_rate(260_900.0), "260.9 kB/s");
    assert_eq!(human_rate(1_000.0), "1.0 kB/s");
    assert_eq!(human_rate(999.0), "999 B/s");
    // Bytes per second get no decimal; everything above does.
    assert_eq!(human_rate(0.0), "0 B/s");
    assert_eq!(human_rate(1.0), "1 B/s");
    // DECIMAL, not binary -- every `1x` figure in this crate is decimal, so a
    // binary MB/s beside a decimal multiple would be inconsistent with itself.
    assert_eq!(human_rate(1_000_000.0), "1.0 MB/s");
    assert_eq!(human_rate(1_048_576.0), "1.0 MB/s");
    assert_eq!(human_rate(11_080_000.0), "11.1 MB/s");
    assert_eq!(human_rate(2_000_000_000.0), "2.0 GB/s");
}

/// The rate line a read reports, end to end.
#[test]
fn describe_rate_pairs_the_rate_with_the_drives_own_multiple() {
    // 1x DVD is 1_385_000 B/s; two seconds of 2.77 MB is exactly 1x.
    let out = describe_rate(2_770_000, Duration::from_secs(2), DiscFamily::Dvd);
    assert_eq!(out, "1.4 MB/s (1.0x DVD)");

    // A small read keeps a real number instead of collapsing to 0.0.
    let small = describe_rate(12_288, Duration::from_millis(47), DiscFamily::Dvd);
    assert!(small.starts_with("261.4 kB/s"), "{small}");
    assert!(small.contains("x DVD"), "{small}");

    // A family with no reference speed gets the rate alone -- never an invented
    // multiple of a speed that does not apply to it.
    let other = describe_rate(1_000_000, Duration::from_secs(1), DiscFamily::Other(0));
    assert_eq!(other, "1.0 MB/s");
    assert!(
        !other.contains('x'),
        "no multiple without a reference speed: {other}"
    );

    // Nothing read is not a rate of zero, it is an absence of measurement.
    assert_eq!(
        describe_rate(0, Duration::from_secs(1), DiscFamily::Dvd),
        "no measurable read"
    );
    assert_eq!(
        describe_rate(100, Duration::ZERO, DiscFamily::Dvd),
        "no measurable read"
    );
}

fn refused(asc: u8, ascq: u8) -> ldb_mmc::DiscError {
    let mut sense = vec![0x70, 0, 0x05, 0, 0, 0, 0, 10, 0, 0, 0, 0, asc, ascq];
    sense.resize(18, 0);
    ldb_mmc::DiscError {
        what: "READ(12)".into(),
        sense_text: String::new(),
        sense,
        ret: 0,
        status: 2,
    }
}

#[test]
fn a_region_refusal_is_protection_and_a_missing_key_exchange_is_authentication() {
    use ldb_udf::ReadFailure;
    // Protection used to be unreachable: every 0x6F matched "needs auth" first.
    assert_eq!(
        ldb_mmc::read_failure(&refused(0x6F, 0x04)),
        ReadFailure::Protection
    );
    assert_eq!(
        ldb_mmc::read_failure(&refused(0x6F, 0x03)),
        ReadFailure::AuthenticationRequired
    );
    assert_eq!(
        ldb_mmc::read_failure(&refused(0x2C, 0x00)),
        ReadFailure::AuthenticationRequired
    );
    assert_eq!(
        ldb_mmc::read_failure(&refused(0x11, 0x00)),
        ReadFailure::Other
    );
}
