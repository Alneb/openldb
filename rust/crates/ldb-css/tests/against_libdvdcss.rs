//! Known-answer tests taken from **libdvdcss's own C**, compiled and run.
//!
//! # Why the vectors come from an oracle and not from a book
//!
//! The first version of this crate was written from memory of how CSS works. It
//! compiled, it looked plausible, and it was structurally wrong in four ways at
//! once — one output table where CSS has five, a bit-serial LFSR where CSS is
//! table-driven, a single-pass output mangle where CSS does two, and inverted
//! stage flags. Nothing about it would have failed except the answers.
//!
//! So these vectors were produced by extracting `DecryptKey` and
//! `dvdcss_unscramble` from libdvdcss `src/css.c`, compiling them with gcc, and
//! printing what they return for deterministic inputs. A test that a wrong
//! implementation still passes is not a test; this one cannot be satisfied by
//! anything except the same function.
//!
//! Regenerating them: the oracle is eight pseudo-random (key, ciphertext) pairs
//! run through both stage flags, plus one scrambled sector, seeded from a fixed
//! LCG so the same inputs come back every time.

use ldb_css::{decrypt_key, unscramble, Key};

fn k(h: &str) -> Key {
    let b: Vec<u8> = (0..5)
        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    [b[0], b[1], b[2], b[3], b[4]]
}

/// `(invert, key, crypted, expected)` — straight from the oracle's stdout.
const VECTORS: &[(u8, &str, &str, &str)] = &[
    (0x00, "71471d94ec", "8993c744bc", "57cecc7908"),
    (0xff, "71471d94ec", "8993c744bc", "c52442a6a2"),
    (0x00, "d8cfcb3cc5", "a66819a8e6", "406ca9a4b6"),
    (0xff, "d8cfcb3cc5", "a66819a8e6", "210c80845b"),
    (0x00, "caa4e23b69", "bd418941da", "bbc2fb0796"),
    (0xff, "caa4e23b69", "bd418941da", "99f577e529"),
    (0x00, "1edc4ed836", "13c682494c", "3dc2b4bb9c"),
    (0xff, "1edc4ed836", "13c682494c", "059bcfb24e"),
    (0x00, "19e2740ea9", "4a4f394920", "80cf89494d"),
    (0xff, "19e2740ea9", "4a4f394920", "d7d9b52419"),
    (0x00, "c6ae776db8", "be59255154", "b7be6950e9"),
    (0xff, "c6ae776db8", "be59255154", "df3342208f"),
    (0x00, "7a3428e141", "4d180a3571", "65923af01a"),
    (0xff, "7a3428e141", "4d180a3571", "5840478924"),
    (0x00, "de14f24177", "0bea0537b5", "81eacb420d"),
    (0xff, "de14f24177", "0bea0537b5", "e48d5782f4"),
];

#[test]
fn the_key_ladder_matches_libdvdcss_byte_for_byte() {
    for (invert, key, crypted, want) in VECTORS {
        let got = decrypt_key(*invert, &k(key), &k(crypted));
        assert_eq!(
            got,
            k(want),
            "decrypt_key(0x{invert:02x}, {key}, {crypted}) gave {got:02x?}, libdvdcss gives {want}"
        );
    }
}

/// The same LCG the oracle used, so the sector is the identical 2048 bytes.
fn lcg_sector() -> (Vec<u8>, Key, u32) {
    let mut st: u32 = 0x1234_5678;
    let mut next = || {
        st = st.wrapping_mul(1_103_515_245).wrapping_add(12345);
        ((st >> 16) & 0xff) as u8
    };
    // The oracle draws eight (key, crypted) pairs first; the sector follows.
    for _ in 0..8 {
        for _ in 0..10 {
            next();
        }
    }
    let mut sec: Vec<u8> = (0..2048).map(|_| next()).collect();
    sec[0x14] |= 0x30;
    let key: Key = [next(), next(), next(), next(), next()];
    let fnv = |b: &[u8]| {
        b.iter().fold(2_166_136_261u32, |h, &x| {
            (h ^ u32::from(x)).wrapping_mul(16_777_619)
        })
    };
    let before = fnv(&sec);
    (sec, key, before)
}

#[test]
fn a_scrambled_sector_descrambles_to_what_libdvdcss_produces() {
    let (mut sec, key, before) = lcg_sector();
    // The oracle printed the digest of the sector BEFORE descrambling too, so a
    // drift in the pseudo-random input fails here rather than being blamed on
    // the cipher.
    assert_eq!(
        format!("{before:08x}"),
        "4c4cf543",
        "the test input drifted from the oracle's"
    );
    assert_eq!(
        format!("{:02x?}", key).replace(['[', ']', ',', ' '], ""),
        "b3f46b2aa1"
    );

    assert!(
        unscramble(&key, &mut sec).unwrap(),
        "a sector with 0x30 set is scrambled"
    );
    let fnv = sec.iter().fold(2_166_136_261u32, |h, &x| {
        (h ^ u32::from(x)).wrapping_mul(16_777_619)
    });
    assert_eq!(
        format!("{fnv:08x}"),
        "ba04ae39",
        "the descrambled sector differs from libdvdcss's"
    );
}

#[test]
fn an_unscrambled_sector_is_left_alone() {
    // The failure this guards: descrambling a clear sector turns it into noise,
    // and on a real disc most of the menu domain is clear.
    let mut sec = vec![0xAAu8; 2048];
    sec[0x14] = 0x00;
    let untouched = sec.clone();
    assert!(!unscramble(&[1, 2, 3, 4, 5], &mut sec).unwrap());
    assert_eq!(sec, untouched);
}

#[test]
fn only_an_mpeg_pack_can_be_scrambled() {
    // The regression this pins: a UDF Anchor Volume Descriptor Pointer whose
    // byte 0x14 happens to have a 0x30 bit set is NOT a scrambled sector, and
    // treating it as one made a whole disc read as "not a UDF volume".
    let mut avdp = vec![0u8; 2048];
    avdp[0] = 0x02; // AVDP tag identifier -- plainly not a pack start code
    avdp[0x14] = 0x30;
    assert!(ldb_css::is_scrambled(&avdp), "the raw flag alone says yes");
    assert!(
        !ldb_css::is_scrambled_pack(&avdp),
        "but it is not a video pack"
    );

    let mut pack = vec![0u8; 2048];
    pack[..4].copy_from_slice(&ldb_css::PACK_START);
    pack[0x14] = 0x30;
    assert!(ldb_css::is_scrambled_pack(&pack));
    pack[0x14] = 0x00;
    assert!(
        !ldb_css::is_scrambled_pack(&pack),
        "a clear pack is not scrambled"
    );
}
