//! A title set's VOBs read as one sector array, on a synthetic disc.
//!
//! # The bug this exists to prevent coming back
//!
//! `TitleVobs::read` once returned a trailing partial sector, and the rip loop
//! advances by whole sectors: `at += len / 2048` added zero and the loop span
//! forever on any VOB whose length is not a multiple of 2048. It shipped
//! without a test because nothing above `ldb-udf` could build a volume to read.

use ldb_disc::dvd::TitleVobs;
use ldb_udf::{testimage, BytesSectors, UdfVolume};

const SECTOR: usize = 2048;

/// `n` sectors, each filled with its own number counted from `first`.
fn sectors(first: u8, n: usize) -> Vec<u8> {
    (0..n).flat_map(|i| vec![first + i as u8; SECTOR]).collect()
}

fn disc(files: &[(&str, &[u8])]) -> UdfVolume<BytesSectors> {
    UdfVolume::open(BytesSectors::new(testimage::build(files))).expect("open the synthetic DVD")
}

#[test]
fn a_read_crosses_from_one_vob_into_the_next() {
    let (one, two) = (sectors(0, 3), sectors(3, 2));
    let mut vol = disc(&[
        ("VIDEO_TS/VTS_01_1.VOB", &one),
        ("VIDEO_TS/VTS_01_2.VOB", &two),
    ]);
    let vobs = TitleVobs::open(&mut vol, 1);
    assert_eq!(vobs.sectors(), 5);
    assert_eq!(vobs.files().len(), 2);
    let got = vobs.read(&mut vol, 2, 2).expect("read");
    assert_eq!(
        got,
        sectors(2, 2),
        "sector 2 is the end of the first file, 3 the start of the second"
    );
}

#[test]
fn a_trailing_partial_sector_is_never_returned() {
    let mut tail = sectors(0, 2);
    tail.extend_from_slice(&[0xEE; 100]);
    let mut vol = disc(&[("VIDEO_TS/VTS_01_1.VOB", &tail)]);
    let vobs = TitleVobs::open(&mut vol, 1);
    // The partial sector is counted (the file does occupy it) ...
    assert_eq!(vobs.sectors(), 3);
    // ... but a read hands back whole sectors only, and then nothing: the
    // caller sees a short read it can report, not a length it cannot advance by.
    assert_eq!(vobs.read(&mut vol, 0, 3).expect("read"), sectors(0, 2));
    assert!(vobs.read(&mut vol, 2, 1).expect("read").is_empty());
}

#[test]
fn a_gap_in_the_numbering_ends_the_title_set() {
    let body = sectors(0, 1);
    let mut vol = disc(&[
        ("VIDEO_TS/VTS_01_1.VOB", &body),
        ("VIDEO_TS/VTS_01_3.VOB", &body),
    ]);
    let vobs = TitleVobs::open(&mut vol, 1);
    assert_eq!(
        vobs.files(),
        ["/VIDEO_TS/VTS_01_1.VOB"],
        "continuing past a gap would shift every later cell"
    );
    assert!(TitleVobs::open(&mut vol, 2).is_empty());
}
