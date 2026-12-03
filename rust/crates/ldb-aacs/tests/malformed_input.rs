//! The AACS-side parsers, fed input from outside.
//!
//! # What is actually untrusted here
//!
//! - **`parse_mkb`** reads `/AACS/MKB_RO.inf` off the disc: pressed, scratched,
//!   partially read, or authored to be awkward.
//! - **`keydb::parse`** reads a **community catalogue** — a text file people
//!   download from third parties. It is the least trustworthy input this
//!   project takes and the one most likely to be malformed by accident.
//!
//! The assertion is that they RETURN. What they return is the business of the
//! tests that know the formats. Each test also carries a vacuity guard, because
//! a corpus rejected at byte 0 proves nothing about the loop it was aimed at.

fn lcg(seed: u32, n: usize) -> Vec<u8> {
    let mut st = seed;
    (0..n)
        .map(|_| {
            st = st.wrapping_mul(1_103_515_245).wrapping_add(12345);
            ((st >> 16) & 0xff) as u8
        })
        .collect()
}

/// An MKB is length-prefixed records; a wrong length is the classic hazard.
#[test]
fn the_mkb_reader_survives_truncation_and_hostile_record_lengths() {
    let mut saw_records = false;
    for filler in [0x00u8, 0xFF, 0x10, 0x81] {
        let mut buf = vec![filler; 4096];
        // A plausible record header up front so the record walk is entered.
        buf[0] = 0x10;
        buf[1..4].copy_from_slice(&[0x00, 0x00, 0x0C]);
        for len in 0..buf.len().min(512) {
            saw_records |= !ldb_aacs::parse_mkb(&buf[..len]).records.is_empty();
        }
        // Record lengths that run past the buffer -- a damaged or hostile MKB.
        for at in (0..buf.len().min(256)).step_by(4) {
            let mut poked = buf.clone();
            poked[at..at + 4].copy_from_slice(&[0x10, 0xFF, 0xFF, 0xFF]);
            saw_records |= !ldb_aacs::parse_mkb(&poked).records.is_empty();
        }
        let _ = ldb_aacs::parse_mkb(&lcg(0x5EED_1234, 4096));
    }
    let _ = ldb_aacs::parse_mkb(&[]);
    assert!(
        saw_records,
        "no MKB record was ever parsed -- the record walk was never reached"
    );
}

/// The community catalogue is text from a third party.
#[test]
fn the_key_catalogue_survives_whatever_a_third_party_ships() {
    let mut cases: Vec<String> = [
        "",
        "\n\n\n",
        "|",
        "| | | | |",
        "0x = | V | 0x",
        "0xZZZZ = NOT_HEX | V | 0xZZZZ",
        // Every field present, each value truncated mid-hex.
        "0x0102 = X | D | 2009 | M | 0xAB | I | 0xC | V | 0x | U | 1-0x | HC | x",
        // A note that swallows the line.
        "0x01 = X | V | 0xAB ; ",
        // Control characters inside a title.
        "0x01 = X\u{0}\u{1}\u{7f} | V | 0xAB",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // An enormous field count on one line.
    cases.push(format!("0x01 = X{}", " | V | 0xAB".repeat(500)));
    // What a truncated download looks like.
    cases.push(String::from_utf8_lossy(&lcg(0x5EED_1234, 8192)).to_string());

    for text in &cases {
        let db = ldb_aacs::keydb::parse(text);
        let _ = db.discs.len();
    }

    // Vacuity guard: a well-formed row must still parse, or the cases above are
    // only exercising a rejection.
    let good = ldb_aacs::keydb::parse(
        "0x0102030405060708090A0B0C0D0E0F1011121314 = SOME_MOVIE \
         | V | 0xABADCAFEABADCAFEABADCAFEABADCAFE\n",
    );
    assert_eq!(
        good.discs.len(),
        1,
        "the parser must still accept a good row"
    );
}
