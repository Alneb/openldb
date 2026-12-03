//! `crypt_key` against libdvdcss's own `CryptKey()`, compiled with gcc.
//!
//! # Why an oracle and not a handful of hand-picked values
//!
//! The CSS *sector* cipher was once written in this crate from memory and was
//! structurally wrong in four separate ways while compiling cleanly. The
//! authentication cipher is worse in one respect: it has **32 variants**, and a
//! transcription error confined to the variant permutation would reproduce
//! variant 0 perfectly and fail only against a drive that happened to pick a
//! different one — in the field, months later, as an uninterpretable sense code.
//!
//! So the whole cross-product is checked: 3 challenges x 3 key kinds x 32
//! variants = 288 vectors, produced by compiling libdvdcss's `CryptKey()`
//! verbatim with `gcc -O2` and printing every output. The generator is recorded
//! in this session's log; the vectors are pasted below so the test needs no C
//! toolchain to run.
//!
//! The third challenge is all-`0xff` on purpose: every masking or sign-extension
//! mistake this transcription could make shows up there and nowhere else.

use ldb_css::auth::{crypt_key, find_variant, unobfuscate, KeyKind, HOST_CHALLENGE};

/// The three challenges the oracle was run on, in the oracle's own order.
const CHALLENGES: [[u8; 10]; 3] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    [0xff; 10],
];

/// `(challenge index, kind, variant, expected key as hex)`.
#[rustfmt::skip]
const VECTORS: &[(usize, KeyKind, usize, &str)] = &[
    (0, KeyKind::Key1, 0, "fd14d4742a"),
    (0, KeyKind::Key1, 1, "f24fd09587"),
    (0, KeyKind::Key1, 2, "2c9999d6b9"),
    (0, KeyKind::Key1, 3, "f9caf29cc0"),
    (0, KeyKind::Key1, 4, "0968903490"),
    (0, KeyKind::Key1, 5, "b19374a23e"),
    (0, KeyKind::Key1, 6, "af94bd212e"),
    (0, KeyKind::Key1, 7, "ebe911ba8a"),
    (0, KeyKind::Key1, 8, "6980cdf8b6"),
    (0, KeyKind::Key1, 9, "52af473e0d"),
    (0, KeyKind::Key1, 10, "795eb8b77a"),
    (0, KeyKind::Key1, 11, "9ab17829be"),
    (0, KeyKind::Key1, 12, "40ddc6375e"),
    (0, KeyKind::Key1, 13, "ad3b721a2c"),
    (0, KeyKind::Key1, 14, "2f01525a44"),
    (0, KeyKind::Key1, 15, "0661f6c8e9"),
    (0, KeyKind::Key1, 16, "4763b5312c"),
    (0, KeyKind::Key1, 17, "d7de7bcb6f"),
    (0, KeyKind::Key1, 18, "25c9640732"),
    (0, KeyKind::Key1, 19, "e7ec337002"),
    (0, KeyKind::Key1, 20, "277c07311d"),
    (0, KeyKind::Key1, 21, "d28da3cfc8"),
    (0, KeyKind::Key1, 22, "ca125c73d6"),
    (0, KeyKind::Key1, 23, "df043c01c8"),
    (0, KeyKind::Key1, 24, "3ae72dc04d"),
    (0, KeyKind::Key1, 25, "c30199aad0"),
    (0, KeyKind::Key1, 26, "359397005d"),
    (0, KeyKind::Key1, 27, "ac0fde2d44"),
    (0, KeyKind::Key1, 28, "9ab465c61e"),
    (0, KeyKind::Key1, 29, "40663e1605"),
    (0, KeyKind::Key1, 30, "54de85d3cf"),
    (0, KeyKind::Key1, 31, "189109141d"),
    (0, KeyKind::Key2, 0, "e99ede2c09"),
    (0, KeyKind::Key2, 1, "3c3ca42c7c"),
    (0, KeyKind::Key2, 2, "191d46d2bb"),
    (0, KeyKind::Key2, 3, "1e9b17038a"),
    (0, KeyKind::Key2, 4, "c7283ff90b"),
    (0, KeyKind::Key2, 5, "16523ffe1e"),
    (0, KeyKind::Key2, 6, "f4bd759340"),
    (0, KeyKind::Key2, 7, "e2fe6e6b1b"),
    (0, KeyKind::Key2, 8, "7e16f7a7bb"),
    (0, KeyKind::Key2, 9, "faa45400b4"),
    (0, KeyKind::Key2, 10, "0ba22f9580"),
    (0, KeyKind::Key2, 11, "2a5f37f3c0"),
    (0, KeyKind::Key2, 12, "940217a516"),
    (0, KeyKind::Key2, 13, "bd212f37f6"),
    (0, KeyKind::Key2, 14, "e734fed990"),
    (0, KeyKind::Key2, 15, "17c12c92fa"),
    (0, KeyKind::Key2, 16, "d9ec15eea0"),
    (0, KeyKind::Key2, 17, "a4d231f3b7"),
    (0, KeyKind::Key2, 18, "bef08d6650"),
    (0, KeyKind::Key2, 19, "3a2c9ac38e"),
    (0, KeyKind::Key2, 20, "fa59c860b0"),
    (0, KeyKind::Key2, 21, "22e4232fd4"),
    (0, KeyKind::Key2, 22, "003546a0b2"),
    (0, KeyKind::Key2, 23, "2461a3ab85"),
    (0, KeyKind::Key2, 24, "426acecd4c"),
    (0, KeyKind::Key2, 25, "6f5dcc269e"),
    (0, KeyKind::Key2, 26, "50252ce334"),
    (0, KeyKind::Key2, 27, "24205f1f80"),
    (0, KeyKind::Key2, 28, "b2592f70ef"),
    (0, KeyKind::Key2, 29, "9349e3c7cf"),
    (0, KeyKind::Key2, 30, "1911c449eb"),
    (0, KeyKind::Key2, 31, "b06d44ab4c"),
    (0, KeyKind::Bus, 0, "9aff00c740"),
    (0, KeyKind::Bus, 1, "412d0cb56f"),
    (0, KeyKind::Bus, 2, "73e4f3f53e"),
    (0, KeyKind::Bus, 3, "5d9779f285"),
    (0, KeyKind::Bus, 4, "ff05c81e25"),
    (0, KeyKind::Bus, 5, "eb01a4fcd9"),
    (0, KeyKind::Bus, 6, "0286b43c80"),
    (0, KeyKind::Bus, 7, "02dfb9e733"),
    (0, KeyKind::Bus, 8, "b3840850ac"),
    (0, KeyKind::Bus, 9, "8d16789927"),
    (0, KeyKind::Bus, 10, "1edc8586ee"),
    (0, KeyKind::Bus, 11, "725fa2b52d"),
    (0, KeyKind::Bus, 12, "46f42d9ea0"),
    (0, KeyKind::Bus, 13, "8532baab34"),
    (0, KeyKind::Bus, 14, "8865cd77e4"),
    (0, KeyKind::Bus, 15, "cddbaf50c8"),
    (0, KeyKind::Bus, 16, "d2e04ae7a4"),
    (0, KeyKind::Bus, 17, "1ca228a499"),
    (0, KeyKind::Bus, 18, "54704719d7"),
    (0, KeyKind::Bus, 19, "7490b15fee"),
    (0, KeyKind::Bus, 20, "c4edbea5c2"),
    (0, KeyKind::Bus, 21, "d1018960bc"),
    (0, KeyKind::Bus, 22, "fd81df76b2"),
    (0, KeyKind::Bus, 23, "d09a3a448d"),
    (0, KeyKind::Bus, 24, "cb5d06e12d"),
    (0, KeyKind::Bus, 25, "21c20a05f9"),
    (0, KeyKind::Bus, 26, "61d6b05569"),
    (0, KeyKind::Bus, 27, "d3a74de64b"),
    (0, KeyKind::Bus, 28, "ed20cfe4c1"),
    (0, KeyKind::Bus, 29, "d400b08699"),
    (0, KeyKind::Bus, 30, "e7ba4bd354"),
    (0, KeyKind::Bus, 31, "5065715ee5"),
    (1, KeyKind::Key1, 0, "e3ed6f841d"),
    (1, KeyKind::Key1, 1, "88755bdb49"),
    (1, KeyKind::Key1, 2, "c557874f61"),
    (1, KeyKind::Key1, 3, "21a3660206"),
    (1, KeyKind::Key1, 4, "2bd0ca4e8a"),
    (1, KeyKind::Key1, 5, "6691231fb4"),
    (1, KeyKind::Key1, 6, "1afed10403"),
    (1, KeyKind::Key1, 7, "506e1478d6"),
    (1, KeyKind::Key1, 8, "01f5d442c7"),
    (1, KeyKind::Key1, 9, "47ec8e02d9"),
    (1, KeyKind::Key1, 10, "aa2dea8e0a"),
    (1, KeyKind::Key1, 11, "46af66fd8c"),
    (1, KeyKind::Key1, 12, "49602a7606"),
    (1, KeyKind::Key1, 13, "7a8287a2b7"),
    (1, KeyKind::Key1, 14, "1a2de86f91"),
    (1, KeyKind::Key1, 15, "0c16fa1c7a"),
    (1, KeyKind::Key1, 16, "7465e45339"),
    (1, KeyKind::Key1, 17, "c7c5da2f92"),
    (1, KeyKind::Key1, 18, "20471c24c9"),
    (1, KeyKind::Key1, 19, "48c16e61ba"),
    (1, KeyKind::Key1, 20, "ea35722ec9"),
    (1, KeyKind::Key1, 21, "43264919f9"),
    (1, KeyKind::Key1, 22, "6500b472bc"),
    (1, KeyKind::Key1, 23, "eae37d2f72"),
    (1, KeyKind::Key1, 24, "af08385a31"),
    (1, KeyKind::Key1, 25, "8ea7db0200"),
    (1, KeyKind::Key1, 26, "651e3e1d53"),
    (1, KeyKind::Key1, 27, "30ae5f3c73"),
    (1, KeyKind::Key1, 28, "10ffc04d51"),
    (1, KeyKind::Key1, 29, "f54bdbbad9"),
    (1, KeyKind::Key1, 30, "2620a47b8c"),
    (1, KeyKind::Key1, 31, "e3f8f59afe"),
    (1, KeyKind::Key2, 0, "de7f1fd37e"),
    (1, KeyKind::Key2, 1, "ec9b836141"),
    (1, KeyKind::Key2, 2, "6d0d947be4"),
    (1, KeyKind::Key2, 3, "68410698ea"),
    (1, KeyKind::Key2, 4, "50638d56f4"),
    (1, KeyKind::Key2, 5, "15e4147657"),
    (1, KeyKind::Key2, 6, "2112461343"),
    (1, KeyKind::Key2, 7, "a485a9dc5f"),
    (1, KeyKind::Key2, 8, "31ba6c5a5f"),
    (1, KeyKind::Key2, 9, "9bd3b8a96e"),
    (1, KeyKind::Key2, 10, "8626eac270"),
    (1, KeyKind::Key2, 11, "50464359d0"),
    (1, KeyKind::Key2, 12, "4fd039a6f3"),
    (1, KeyKind::Key2, 13, "16f54c17d9"),
    (1, KeyKind::Key2, 14, "65ada7ad8f"),
    (1, KeyKind::Key2, 15, "13a7ff620e"),
    (1, KeyKind::Key2, 16, "715a9b9e92"),
    (1, KeyKind::Key2, 17, "3509223eb1"),
    (1, KeyKind::Key2, 18, "0321a30de4"),
    (1, KeyKind::Key2, 19, "de18c81ea1"),
    (1, KeyKind::Key2, 20, "effa6edce9"),
    (1, KeyKind::Key2, 21, "448431f329"),
    (1, KeyKind::Key2, 22, "a1b046f69b"),
    (1, KeyKind::Key2, 23, "e7ff8b14ae"),
    (1, KeyKind::Key2, 24, "010ed6145b"),
    (1, KeyKind::Key2, 25, "5811eff4a5"),
    (1, KeyKind::Key2, 26, "9734c204da"),
    (1, KeyKind::Key2, 27, "ab096bd340"),
    (1, KeyKind::Key2, 28, "bf6dcda07c"),
    (1, KeyKind::Key2, 29, "9d9886da4f"),
    (1, KeyKind::Key2, 30, "da90ee63a7"),
    (1, KeyKind::Key2, 31, "57a85db102"),
    (1, KeyKind::Bus, 0, "e55f13a71f"),
    (1, KeyKind::Bus, 1, "a3f52ab5d1"),
    (1, KeyKind::Bus, 2, "392acd27fc"),
    (1, KeyKind::Bus, 3, "44ecabaa36"),
    (1, KeyKind::Bus, 4, "e060c4d696"),
    (1, KeyKind::Bus, 5, "e7a0d23f99"),
    (1, KeyKind::Bus, 6, "9f8874ffc1"),
    (1, KeyKind::Bus, 7, "24f7f33c6e"),
    (1, KeyKind::Bus, 8, "1a29ebecf7"),
    (1, KeyKind::Bus, 9, "a53a2944de"),
    (1, KeyKind::Bus, 10, "c80c3be29a"),
    (1, KeyKind::Bus, 11, "cfa9553021"),
    (1, KeyKind::Bus, 12, "416b7cfd99"),
    (1, KeyKind::Bus, 13, "7e9e08f2ba"),
    (1, KeyKind::Bus, 14, "765ce99743"),
    (1, KeyKind::Bus, 15, "0ff6038818"),
    (1, KeyKind::Bus, 16, "de3a3b17df"),
    (1, KeyKind::Bus, 17, "e02e1860b0"),
    (1, KeyKind::Bus, 18, "9a7fbbb5f2"),
    (1, KeyKind::Bus, 19, "a8e0703f16"),
    (1, KeyKind::Bus, 20, "90c68e734c"),
    (1, KeyKind::Bus, 21, "0447010a25"),
    (1, KeyKind::Bus, 22, "8ee8ed7810"),
    (1, KeyKind::Bus, 23, "b2bf0840ca"),
    (1, KeyKind::Bus, 24, "ac7f340fa3"),
    (1, KeyKind::Bus, 25, "8056bb2cf9"),
    (1, KeyKind::Bus, 26, "95422173ef"),
    (1, KeyKind::Bus, 27, "a51d96cbf8"),
    (1, KeyKind::Bus, 28, "2f2b229a73"),
    (1, KeyKind::Bus, 29, "f426cc4f3c"),
    (1, KeyKind::Bus, 30, "84e9dd2e87"),
    (1, KeyKind::Bus, 31, "c067b1d489"),
    (2, KeyKind::Key1, 0, "c177d7970b"),
    (2, KeyKind::Key1, 1, "b76b098cb7"),
    (2, KeyKind::Key1, 2, "3c0b9adbad"),
    (2, KeyKind::Key1, 3, "8429a44342"),
    (2, KeyKind::Key1, 4, "2bafd0dff0"),
    (2, KeyKind::Key1, 5, "608d3fc108"),
    (2, KeyKind::Key1, 6, "735b76ec32"),
    (2, KeyKind::Key1, 7, "12ebe11bb2"),
    (2, KeyKind::Key1, 8, "f8c28c947d"),
    (2, KeyKind::Key1, 9, "9403a39a45"),
    (2, KeyKind::Key1, 10, "3f920e4f5c"),
    (2, KeyKind::Key1, 11, "40e7bd8b28"),
    (2, KeyKind::Key1, 12, "f6cc92a302"),
    (2, KeyKind::Key1, 13, "81e8cc9ebf"),
    (2, KeyKind::Key1, 14, "1b7f178391"),
    (2, KeyKind::Key1, 15, "f0418df3a6"),
    (2, KeyKind::Key1, 16, "c9e7795d0f"),
    (2, KeyKind::Key1, 17, "4e1853fc0e"),
    (2, KeyKind::Key1, 18, "6acf53029e"),
    (2, KeyKind::Key1, 19, "e167dfe65f"),
    (2, KeyKind::Key1, 20, "00a31d331e"),
    (2, KeyKind::Key1, 21, "b9955cbe53"),
    (2, KeyKind::Key1, 22, "320195c7d9"),
    (2, KeyKind::Key1, 23, "a61a47b24f"),
    (2, KeyKind::Key1, 24, "6fd13be29f"),
    (2, KeyKind::Key1, 25, "f3f8119cc7"),
    (2, KeyKind::Key1, 26, "e5d8978e13"),
    (2, KeyKind::Key1, 27, "56fd5c4ca4"),
    (2, KeyKind::Key1, 28, "26aedf3a1d"),
    (2, KeyKind::Key1, 29, "cffeb5b2c6"),
    (2, KeyKind::Key1, 30, "2c1badc409"),
    (2, KeyKind::Key1, 31, "1b748e5f15"),
    (2, KeyKind::Key2, 0, "3f920e4f5c"),
    (2, KeyKind::Key2, 1, "f8c28c947d"),
    (2, KeyKind::Key2, 2, "1b7f178391"),
    (2, KeyKind::Key2, 3, "f6cc92a302"),
    (2, KeyKind::Key2, 4, "40e7bd8b28"),
    (2, KeyKind::Key2, 5, "9403a39a45"),
    (2, KeyKind::Key2, 6, "f0418df3a6"),
    (2, KeyKind::Key2, 7, "81e8cc9ebf"),
    (2, KeyKind::Key2, 8, "e5d8978e13"),
    (2, KeyKind::Key2, 9, "6fd13be29f"),
    (2, KeyKind::Key2, 10, "2c1badc409"),
    (2, KeyKind::Key2, 11, "26aedf3a1d"),
    (2, KeyKind::Key2, 12, "56fd5c4ca4"),
    (2, KeyKind::Key2, 13, "f3f8119cc7"),
    (2, KeyKind::Key2, 14, "1b748e5f15"),
    (2, KeyKind::Key2, 15, "cffeb5b2c6"),
    (2, KeyKind::Key2, 16, "3c0b9adbad"),
    (2, KeyKind::Key2, 17, "c177d7970b"),
    (2, KeyKind::Key2, 18, "735b76ec32"),
    (2, KeyKind::Key2, 19, "2bafd0dff0"),
    (2, KeyKind::Key2, 20, "8429a44342"),
    (2, KeyKind::Key2, 21, "b76b098cb7"),
    (2, KeyKind::Key2, 22, "12ebe11bb2"),
    (2, KeyKind::Key2, 23, "608d3fc108"),
    (2, KeyKind::Key2, 24, "6acf53029e"),
    (2, KeyKind::Key2, 25, "c9e7795d0f"),
    (2, KeyKind::Key2, 26, "320195c7d9"),
    (2, KeyKind::Key2, 27, "00a31d331e"),
    (2, KeyKind::Key2, 28, "e167dfe65f"),
    (2, KeyKind::Key2, 29, "4e1853fc0e"),
    (2, KeyKind::Key2, 30, "a61a47b24f"),
    (2, KeyKind::Key2, 31, "b9955cbe53"),
    (2, KeyKind::Bus, 0, "6acf53029e"),
    (2, KeyKind::Bus, 1, "e5d8978e13"),
    (2, KeyKind::Bus, 2, "320195c7d9"),
    (2, KeyKind::Bus, 3, "2c1badc409"),
    (2, KeyKind::Bus, 4, "3c0b9adbad"),
    (2, KeyKind::Bus, 5, "3f920e4f5c"),
    (2, KeyKind::Bus, 6, "735b76ec32"),
    (2, KeyKind::Bus, 7, "1b7f178391"),
    (2, KeyKind::Bus, 8, "c9e7795d0f"),
    (2, KeyKind::Bus, 9, "6fd13be29f"),
    (2, KeyKind::Bus, 10, "00a31d331e"),
    (2, KeyKind::Bus, 11, "26aedf3a1d"),
    (2, KeyKind::Bus, 12, "c177d7970b"),
    (2, KeyKind::Bus, 13, "f8c28c947d"),
    (2, KeyKind::Bus, 14, "2bafd0dff0"),
    (2, KeyKind::Bus, 15, "f6cc92a302"),
    (2, KeyKind::Bus, 16, "e167dfe65f"),
    (2, KeyKind::Bus, 17, "56fd5c4ca4"),
    (2, KeyKind::Bus, 18, "a61a47b24f"),
    (2, KeyKind::Bus, 19, "1b748e5f15"),
    (2, KeyKind::Bus, 20, "8429a44342"),
    (2, KeyKind::Bus, 21, "40e7bd8b28"),
    (2, KeyKind::Bus, 22, "12ebe11bb2"),
    (2, KeyKind::Bus, 23, "f0418df3a6"),
    (2, KeyKind::Bus, 24, "4e1853fc0e"),
    (2, KeyKind::Bus, 25, "f3f8119cc7"),
    (2, KeyKind::Bus, 26, "b9955cbe53"),
    (2, KeyKind::Bus, 27, "cffeb5b2c6"),
    (2, KeyKind::Bus, 28, "b76b098cb7"),
    (2, KeyKind::Bus, 29, "9403a39a45"),
    (2, KeyKind::Bus, 30, "608d3fc108"),
    (2, KeyKind::Bus, 31, "81e8cc9ebf"),];

fn hex(k: &[u8; 5]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn crypt_key_matches_libdvdcss_for_every_variant() {
    assert_eq!(
        VECTORS.len(),
        3 * 3 * 32,
        "the oracle produced the full cross-product"
    );
    for &(c, kind, variant, want) in VECTORS {
        let got = crypt_key(kind, variant, &CHALLENGES[c]);
        assert_eq!(
            hex(&got),
            want,
            "challenge {c:?} kind {kind:?} variant {variant}"
        );
    }
}

#[test]
fn the_host_challenge_is_the_one_the_vectors_were_made_with() {
    // Guards the test INPUT, not just the output: if `HOST_CHALLENGE` is ever
    // edited, the vectors above stop describing what the code does and the
    // suite would keep passing while testing nothing.
    assert_eq!(HOST_CHALLENGE, CHALLENGES[0]);
}

#[test]
fn find_variant_recovers_the_variant_that_produced_a_key1() {
    // The drive's half of the handshake, simulated: for every variant, produce
    // the key1 that variant would give and check the search finds it back.
    for variant in 0..32 {
        let key1 = crypt_key(KeyKind::Key1, variant, &HOST_CHALLENGE);
        assert_eq!(find_variant(&HOST_CHALLENGE, &key1), Some(variant));
    }
}

#[test]
fn a_key1_no_variant_produces_is_rejected() {
    // A drive that cannot authenticate must be reported as such, never
    // defaulted to variant 0.
    let impossible = [0xde, 0xad, 0xbe, 0xef, 0x00];
    assert_eq!(find_variant(&HOST_CHALLENGE, &impossible), None);
}

#[test]
fn unobfuscate_is_its_own_inverse_and_wraps_every_five_bytes() {
    let bus = [0x11, 0x22, 0x33, 0x44, 0x55];
    let original: Vec<u8> = (0..=255u8).collect();
    let mut data = original.clone();
    unobfuscate(&bus, &mut data);
    // Byte i is XORed with bus[4 - i%5]: byte 0 with bus[4], byte 1 with bus[3].
    assert_eq!(data[0], original[0] ^ 0x55);
    assert_eq!(data[1], original[1] ^ 0x44);
    assert_eq!(data[5], original[5] ^ 0x55);
    unobfuscate(&bus, &mut data);
    assert_eq!(data, original, "applying it twice returns the input");
}
