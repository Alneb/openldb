//! Recovering a title key from **ciphertext alone** — no drive key exchange.
//!
//! # Why this is the route that matters
//!
//! CSS has two independent gates, and they fail independently:
//!
//! * the drive will not **return** scrambled sectors until the host completes
//!   the mutual authentication in [`crate::auth`], and
//! * the drive will not **hand over a title key** unless its region matches the
//!   disc's.
//!
//! A drive with no region set passes the first and fails the second: the bus
//! key is agreed, the disc key comes back and opens, and then every
//! `REPORT KEY` format 4 answers `5/6F/04 REGION MISMATCH`. So the sectors are
//! readable and the key for them is not — and a region is a **consumable**, five
//! changes burned into the drive's flash for the life of the unit.
//!
//! This module closes that gap without spending one. The title key is a
//! function of the keystream, and the keystream is exposed wherever the
//! plaintext is guessable: CSS's LFSRs are small enough that **ten known
//! plaintext bytes determine the key**, by searching the 2^16 possible states of
//! the shorter register and solving for the longer one. That is Frank
//! Stevenson's observation, implemented as Ethan Hawke's `DeCSSPlus` attack and
//! carried in libdvdcss as `RecoverTitleKey`; this is a transcription of it.
//!
//! # Where the known plaintext comes from
//!
//! MPEG-2 pack headers are padded with repeating byte patterns right up to the
//! start of the scrambled region at `0x80`. If the last stretch of *clear*
//! bytes repeats with some period, the first scrambled bytes are almost always
//! that same pattern continuing. [`attack_pattern`] finds the period, assumes
//! the continuation, and hands the ten bytes to [`recover_title_key`]. A wrong
//! guess simply fails to validate and costs a millisecond.
//!
//! # Provenance
//!
//! Transcribed from libdvdcss `src/css.c` (`RecoverTitleKey`, `AttackPattern`,
//! `CrackTitleKey`; VideoLAN, **GPLv2**).

use crate::{Key, CSS_TAB1, CSS_TAB2, CSS_TAB3, CSS_TAB4, CSS_TAB5, SECTOR};

/// How many known plaintext bytes the attack needs.
const KNOWN: usize = 10;

/// Recover the title key from ten bytes of ciphertext and their plaintext.
///
/// `sector_seed` is the sector's own five key bytes at offset `0x54`; the key
/// this returns has already been XORed with them, so it is the *title* key and
/// not the per-sector seed.
///
/// Returns the key and the search position **after** the match, so a caller can
/// resume; `None` when no state in `start..0x10000` reproduces the stream.
///
/// # Why the LAST match wins
///
/// The search can validate more than one candidate, and libdvdcss keeps
/// overwriting rather than returning at the first — the later candidate is the
/// one its callers have always received. Returning early here would be a
/// *different* algorithm that agrees with the reference almost always, which is
/// the worst kind of difference.
pub fn recover_title_key(
    start: u32,
    crypted: &[u8],
    decrypted: &[u8],
    sector_seed: &[u8],
) -> Option<(Key, u32)> {
    if crypted.len() < KNOWN || decrypted.len() < KNOWN || sector_seed.len() < 5 {
        return None;
    }
    // The cipher's output mangle is invertible given the ciphertext and the
    // plaintext, so this is the keystream we have to reproduce.
    let mut want = [0u8; KNOWN];
    for i in 0..KNOWN {
        want[i] = CSS_TAB1[crypted[i] as usize] ^ decrypted[i];
    }

    let mut found: Option<Key> = None;
    let mut at = 0u32;

    for try_ in start..0x1_0000 {
        // LFSR1's whole state is the 16 bits being tried.
        let mut t1 = (try_ >> 8) | 0x100;
        let mut t2 = try_ & 0xff;
        let mut t3: u32 = 0;
        let mut t5: u32 = 0;

        // Four rounds run the cipher forwards while *solving* for LFSR2's
        // output, which reconstructs its state a byte at a time.
        for &b in want.iter().take(4) {
            let mut t4 = u32::from(CSS_TAB2[t2 as usize] ^ CSS_TAB3[t1 as usize]);
            t2 = t1 >> 1;
            t1 = ((t1 & 1) << 8) ^ t4;
            t4 = u32::from(CSS_TAB5[t4 as usize]);

            let mut t6 = u32::from(b);
            if t5 != 0 {
                t6 = (t6 + 0xff) & 0xff;
            }
            if t6 < t4 {
                t6 += 0x100;
            }
            t6 -= t4;
            t5 += t6 + t4;
            t6 = u32::from(CSS_TAB4[t6 as usize]);
            t3 = (t3 << 8) | t6;
            t5 >>= 8;
        }

        let candidate = t3;

        // Six more rounds run both registers forwards and must reproduce the
        // remaining keystream exactly. Six bytes of agreement is what makes a
        // false positive vanishingly unlikely.
        let mut i = 4;
        while i < KNOWN {
            let mut t4 = u32::from(CSS_TAB2[t2 as usize] ^ CSS_TAB3[t1 as usize]);
            t2 = t1 >> 1;
            t1 = ((t1 & 1) << 8) ^ t4;
            t4 = u32::from(CSS_TAB5[t4 as usize]);
            let t6 = ((((((t3 >> 3) ^ t3) >> 1) ^ t3) >> 8) ^ t3) >> 5 & 0xff;
            t3 = (t3 << 8) | t6;
            t5 += u32::from(CSS_TAB4[t6 as usize]) + t4;
            if (t5 & 0xff) as u8 != want[i] {
                break;
            }
            t5 >>= 8;
            i += 1;
        }
        if i != KNOWN {
            continue;
        }

        // Wind LFSR2 back four bytes to its initial state. The shifted-in byte
        // is found by trying all 256 -- cheaper to write than to invert, and it
        // runs 256 times per validated candidate, not per key tried.
        let mut t3 = candidate;
        for _ in 0..4 {
            let target = t3 & 0xff;
            t3 >>= 8;
            for j in 0..256u32 {
                t3 = (t3 & 0x1_ffff) | (j << 17);
                let t6 = ((((((t3 >> 3) ^ t3) >> 1) ^ t3) >> 8) ^ t3) >> 5 & 0xff;
                if t6 == target {
                    break;
                }
            }
        }

        // The seed was built as `(k*2 + 8 - (k & 7))`, which is not injective;
        // eight candidates are tried and the one that reproduces the state is
        // the key.
        let t4 = (t3 >> 1).wrapping_sub(4);
        for t5 in 0..8u32 {
            let k = t4.wrapping_add(t5);
            if k.wrapping_mul(2).wrapping_add(8).wrapping_sub(k & 7) == t3 {
                found = Some([
                    (try_ >> 8) as u8,
                    (try_ & 0xff) as u8,
                    (k & 0xff) as u8,
                    ((k >> 8) & 0xff) as u8,
                    ((k >> 16) & 0xff) as u8,
                ]);
                at = try_ + 1;
            }
        }
    }

    found.map(|mut k| {
        for i in 0..5 {
            k[i] ^= sector_seed[i];
        }
        (k, at)
    })
}

/// Pack types that carry no `PES_scrambling_control` field.
///
/// A system header (`0xbb`), a padding stream (`0xbe`) and a private stream 2
/// (`0xbf`) reuse those bits for something else, so the "scrambled" flag on one
/// of them is not a flag at all. libdvdcss skips them and so does this.
pub const UNSCRAMBLED_STREAM_IDS: [u8; 3] = [0xbb, 0xbe, 0xbf];

/// Is this sector worth attacking — a genuinely scrambled MPEG pack?
pub fn is_attackable(sector: &[u8]) -> bool {
    crate::is_scrambled_pack(sector)
        && sector.len() > 0x14
        && !UNSCRAMBLED_STREAM_IDS.contains(&sector[0x11])
}

/// The Ethan Hawke / `DeCSSPlus` pattern attack on one sector.
///
/// Finds the longest repeating byte pattern in the clear bytes ending at
/// `0x7f`, assumes the scrambled bytes continue it, and solves. Returns `None`
/// when the sector's tail does not repeat enough to guess from — which is most
/// sectors, and is why a crack scans many.
pub fn attack_pattern(sector: &[u8]) -> Option<Key> {
    if sector.len() < SECTOR {
        return None;
    }
    let mut best_len = 0usize;
    let mut best_period = 0usize;
    // Periods of 2..0x30 bytes, matched backwards from the last clear byte.
    for period in 2..0x30usize {
        let mut j = period + 1;
        while j < 0x80 && sector[0x7F - (j % period)] == sector[0x7F - j] {
            if j > best_len {
                best_len = j;
                best_period = period;
            }
            j += 1;
        }
    }
    // At least four repeating bytes AND at least two full cycles: one cycle
    // proves nothing, and guessing from it produces keys that validate on the
    // sector they came from and nothing else.
    if best_len <= 3 || best_period == 0 || best_len / best_period < 2 {
        return None;
    }
    let plain_at = 0x80 - (best_len / best_period) * best_period;
    recover_title_key(0, &sector[0x80..], &sector[plain_at..], &sector[0x54..]).map(|(k, _)| k)
}

/// What a scan of a title's sectors concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrackOutcome {
    /// A key that two or more sectors independently agreed on.
    Found {
        /// The recovered title key.
        key: Key,
        /// How many sectors produced this key.
        agreements: usize,
        /// Sectors offered to the cracker.
        sectors_scanned: usize,
        /// Scrambled sectors that were actually attacked.
        attacked: usize,
    },
    /// Sectors were scanned and none of them was scrambled: the title is in the
    /// clear and needs no key at all.
    NothingScrambled {
        /// Sectors offered to the cracker.
        sectors_scanned: usize,
    },
    /// Scrambled sectors were found and none yielded a key.
    Failed {
        /// Sectors offered to the cracker.
        sectors_scanned: usize,
        /// Scrambled sectors that were actually attacked.
        attacked: usize,
    },
}

/// Feed sectors in; it says when it is sure.
///
/// # Why agreement between sectors, and not the first hit
///
/// libdvdcss stops at the first sector whose attack validates. That is one
/// sector's word: the pattern guess can be wrong in a way that still solves,
/// and the result is a key that descrambles that sector and turns the rest of
/// the title into noise — a failure that looks like a damaged disc rather than
/// a wrong key. Requiring **two sectors to independently produce the same five
/// bytes** costs a few more milliseconds of scanning and makes a wrong key
/// essentially impossible; the count is reported so the evidence is visible.
#[derive(Default)]
pub struct Cracker {
    seen: std::collections::HashMap<Key, usize>,
    scanned: usize,
    attacked: usize,
    best: Option<(Key, usize)>,
}

/// How many independent sectors must agree before a key is accepted.
pub const AGREEMENTS_REQUIRED: usize = 2;

impl Cracker {
    /// A fresh scan with no candidates.
    pub fn new() -> Self {
        Self::default()
    }

    /// Offer one sector. Returns the outcome once it is decided.
    pub fn feed(&mut self, sector: &[u8]) -> Option<CrackOutcome> {
        self.scanned += 1;
        if !is_attackable(sector) {
            return None;
        }
        self.attacked += 1;
        let key = attack_pattern(sector)?;
        let n = self.seen.entry(key).or_insert(0);
        *n += 1;
        let n = *n;
        if self.best.is_none_or(|(_, b)| n > b) {
            self.best = Some((key, n));
        }
        (n >= AGREEMENTS_REQUIRED).then_some(CrackOutcome::Found {
            key,
            agreements: n,
            sectors_scanned: self.scanned,
            attacked: self.attacked,
        })
    }

    /// No more sectors. Report what the scan established, if anything.
    ///
    /// A single unconfirmed candidate is returned with `agreements: 1` rather
    /// than discarded — it is the best evidence there is, and the caller can
    /// see exactly how thin it is.
    pub fn finish(self) -> CrackOutcome {
        if let Some((key, agreements)) = self.best {
            return CrackOutcome::Found {
                key,
                agreements,
                sectors_scanned: self.scanned,
                attacked: self.attacked,
            };
        }
        if self.attacked == 0 && self.scanned > 0 {
            return CrackOutcome::NothingScrambled {
                sectors_scanned: self.scanned,
            };
        }
        CrackOutcome::Failed {
            sectors_scanned: self.scanned,
            attacked: self.attacked,
        }
    }

    /// Sectors offered so far, including unscrambled ones.
    pub fn scanned(&self) -> usize {
        self.scanned
    }
}
