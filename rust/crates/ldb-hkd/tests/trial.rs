//! The clear-key trial: a store key decrypts a synthetic unit, a wrong key does
//! not, and the search stays inside its bound.
//!
//! The unit here is encrypted by this test with the SAME construction the
//! content layer documents (`Kb = AES-128E(Ku, seed) XOR seed`, CBC under the
//! AACS content IV), so a key that decrypts proves the path end to end. The IV
//! and the decrypt direction themselves are pinned independently against a
//! third-party fixture in `ldb-aacs/tests/content_layer.rs`; this file is about
//! the route, not about the constant.

use aes::Aes128;
use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
use ldb_hkd::{trial_unit_key, TRIAL_MAX_KEYS, TRIAL_MIN_SYNC};

const UNIT: usize = 6144;
const PACKET: usize = 192;
const SYNC: u8 = 0x47;
const IV: [u8; 16] = [
    0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f, 0x78,
];

/// Encrypt one TS-shaped unit under `key`, the way a disc's authoring tool does.
fn encrypt_unit(key: &[u8; 16]) -> Vec<u8> {
    let mut plain = [0u8; UNIT];
    for (i, b) in plain.iter_mut().enumerate().skip(16) {
        *b = (i as u8).wrapping_mul(37);
    }
    // The copy-permission indicator: the unit must read as encrypted.
    plain[0] = 0xC0;
    // Every source packet's sync byte, at the only position that counts.
    for k in 0..UNIT / PACKET {
        plain[k * PACKET + 4] = SYNC;
    }
    let seed = &plain[..16];
    let enc = ldb_aacs::aes_e(key, seed).expect("16-byte seed");
    let mut kb = [0u8; 16];
    for i in 0..16 {
        kb[i] = enc[i] ^ seed[i];
    }
    let mut body = plain[16..].to_vec();
    let n = body.len();
    let cipher = cbc::Encryptor::<Aes128>::new_from_slices(&kb, &IV).expect("key/iv");
    cipher
        .encrypt_padded_mut::<NoPadding>(&mut body, n)
        .expect("whole blocks");
    let mut out = plain[..16].to_vec();
    out.extend_from_slice(&body);
    out
}

#[test]
fn the_store_key_decrypts_and_a_wrong_key_does_not() {
    let key = [0x5Au8; 16];
    let unit = encrypt_unit(&key);
    assert_eq!(unit.len(), UNIT);

    let right = trial_unit_key(&[key], &unit, TRIAL_MIN_SYNC).expect("trial runs");
    let hit = right.hit.expect("the key that encrypted it decrypts it");
    assert_eq!(hit.index, 0);
    assert_eq!(hit.sync, 32, "all 32 source packets carry the sync byte");
    assert_eq!(hit.total, 32);
    assert_eq!(right.tried, 1);

    let wrong = trial_unit_key(&[[0u8; 16]], &unit, TRIAL_MIN_SYNC).expect("trial runs");
    assert!(
        wrong.hit.is_none(),
        "a wrong key must not be accepted: {:?}",
        wrong.hit
    );
    assert_eq!(wrong.tried, 1);
}

#[test]
fn the_first_hit_stops_the_search_and_names_its_index() {
    // Three wrong keys in front of the right one: the trial must stop at index
    // 3 and must not report the key itself, only where it sat.
    let key = [0x77u8; 16];
    let unit = encrypt_unit(&key);
    let keys = [
        [0x01u8; 16],
        [0x02u8; 16],
        [0x03u8; 16],
        key,
        [0x04u8; 16],
    ];
    let report = trial_unit_key(&keys, &unit, TRIAL_MIN_SYNC).expect("trial runs");
    assert_eq!(report.hit.expect("index 3 is the key").index, 3);
    assert_eq!(report.tried, 4, "early exit on the first hit");
}

#[test]
fn the_trial_respects_its_bound() {
    // The measured live store holds 1,686 clear keys; all-wrong is the worst
    // case, and the count actually attempted must never exceed what was given
    // (nor the hard cap).
    let keys: Vec<[u8; 16]> = (0..1_686u32)
        .map(|i| {
            let mut k = [0u8; 16];
            k[..4].copy_from_slice(&i.to_be_bytes());
            k
        })
        .collect();
    let unit = encrypt_unit(&[0x5Au8; 16]);
    let report = trial_unit_key(&keys, &unit, TRIAL_MIN_SYNC).expect("trial runs");
    assert!(report.hit.is_none(), "none of these keys is the unit key");
    assert_eq!(report.tried, keys.len().min(TRIAL_MAX_KEYS));
    assert!(report.tried <= keys.len(), "never more tries than candidates");
}

#[test]
fn an_unencrypted_unit_cannot_prove_a_key() {
    let unit = vec![0u8; UNIT];
    let err = trial_unit_key(&[[0u8; 16]], &unit, TRIAL_MIN_SYNC)
        .expect_err("a clear unit proves nothing");
    assert!(
        err.to_string().contains("not encrypted"),
        "the refusal says why: {err}"
    );
}
