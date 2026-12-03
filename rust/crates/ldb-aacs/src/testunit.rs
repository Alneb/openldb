//! Test support: build Aligned Units the way a disc holds them.
//!
//! The crates above this one need encrypted content to test against, and a
//! real disc's cannot be committed. The encryption here is CBC written by hand
//! over [`aes_e`], so a test built on it does not lean on [`decrypt_unit`] or
//! the cipher wrapper it is checking.
//!
//! [`decrypt_unit`]: crate::decrypt_unit

use crate::{
    aes_e, AACS_CONTENT_IV, ALIGNED_UNIT, BDAV_TIMECODE, CLEAR_PREFIX, CPI_MASK, SOURCE_PACKET,
    TS_SYNC,
};

/// A CLEAR unit shaped like BDAV: 32 source packets, each with its sync byte
/// and a zero indicator, the rest `fill`.
pub fn plain_unit(fill: u8) -> Vec<u8> {
    let mut unit = vec![fill; ALIGNED_UNIT];
    for packet in unit.chunks_mut(SOURCE_PACKET) {
        packet[0] = fill & !CPI_MASK;
        packet[BDAV_TIMECODE] = TS_SYNC;
    }
    unit
}

/// `plain` as a disc would hold it under `unit_key`, flagged with `indicator`
/// (`0x40`, `0x80` or `0xC0`). Decrypting gives `plain` back exactly.
pub fn encrypt_unit(plain: &[u8], unit_key: &[u8; 16], indicator: u8) -> Vec<u8> {
    assert_eq!(
        plain.len(),
        ALIGNED_UNIT,
        "testunit: one whole Aligned Unit"
    );
    let mut unit = plain.to_vec();
    unit[0] |= indicator & CPI_MASK;
    let seed = unit[..CLEAR_PREFIX].to_vec();
    let mut block_key = aes_e(unit_key, &seed).expect("a 16-byte key and seed");
    for (k, s) in block_key.iter_mut().zip(&seed) {
        *k ^= s;
    }
    let mut chain = AACS_CONTENT_IV;
    for block in unit[CLEAR_PREFIX..].chunks_mut(16) {
        for (b, c) in block.iter_mut().zip(&chain) {
            *b ^= c;
        }
        chain = aes_e(&block_key, block).expect("a 16-byte block");
        block.copy_from_slice(&chain);
    }
    unit
}
