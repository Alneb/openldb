//! Processing a Media Key Block: the subset-difference tree, and the Media Key.
//!
//! Ported from `python/disc/aacs_mkb.py`.

use serde::Serialize;

use crate::crypto::{aes_d, aes_g, hex, verify_media_key};
use crate::keydb::DeviceKey;
use crate::mkb::{parse_mkb, Generation, MKB_EXPLICIT_SUBSET_DIFF, MKB_MEDIA_KEY_DATA};
use crate::AacsError;

/// AACS CE 3.2.2: "For each AES-G3 calculation, the seed register is initialized
/// by the 128-bit value `s0`, which is given by the following constant."
/// Quoted verbatim from the specification.
pub const S0: [u8; 16] = [
    0x7B, 0x10, 0x3C, 0x5D, 0xCB, 0x08, 0xC4, 0xE5, 0x1A, 0x27, 0xB0, 0x17, 0x99, 0x05, 0x3B, 0xD9,
];

const MASK32: u32 = 0xFFFF_FFFF;

/// `s0 + n`, as a 128-bit big-endian register [CE 3.2.2].
///
/// The spec describes a *seed register* incremented by one between the three
/// AES-G3 steps, so the addition is over the **whole 128 bits**, not over the
/// last word. Written out rather than special-cased because `s0`'s low bytes
/// happen not to overflow for `n` in {0,1,2} -- relying on that would be a
/// latent bug the day someone reuses this helper.
pub fn seed(n: u8) -> [u8; 16] {
    let mut out = S0;
    let mut carry = u16::from(n);
    for i in (0..16).rev() {
        let v = u16::from(out[i]) + carry;
        out[i] = (v & 0xFF) as u8;
        carry = v >> 8;
        if carry == 0 {
            break;
        }
    }
    out
}

/// The 384 bits AES-G3 produces from one key: the two child Device Keys with the
/// Processing Key **between** them.
///
/// Named rather than a bare tuple because the ORDER is load-bearing and easy to
/// get wrong: the middle output is the Processing Key, not the first.
pub struct G3 {
    /// Left child key (`AES-G3(k, s0)`).
    pub left: [u8; 16],
    /// The Processing Key -- which is why a Device Key is strictly more powerful
    /// than a `| PK |` line in a keydb.
    pub processing_key: [u8; 16],
    /// Right child key (`AES-G3(k, s0+2)`).
    pub right: [u8; 16],
}

/// AES-G3: one Device Key in, 384 bits out [CE 3.2.2, Figure 3-3].
///
/// Returns `(left_child, processing_key, right_child)`:
///
/// ```text
/// left  = AES-128D(k, s0)   XOR s0
/// Kp    = AES-128D(k, s0+1) XOR (s0+1)
/// right = AES-128D(k, s0+2) XOR (s0+2)
/// ```
///
/// The **middle** output is the Processing Key -- which is why a Device Key is
/// strictly more powerful than the `| PK |` lines in a keydb: those are
/// precomputed middles of this very function for particular MKB versions.
pub fn aes_g3(key: &[u8]) -> Result<G3, AacsError> {
    if key.len() != 16 {
        return Err(AacsError::Size {
            what: "AES-G3 key",
            want: 16,
            got: key.len(),
        });
    }
    Ok(G3 {
        left: aes_g(key, &seed(0))?,
        processing_key: aes_g(key, &seed(1))?,
        right: aes_g(key, &seed(2))?,
    })
}

/// The `v` mask implied by a uv number [CE 3.2.3].
///
/// The spec gives this as C:
///
/// ```c
/// long v_mask = 0xFFFFFFFF;
/// while ((uv & ~v_mask) == 0) v_mask <<= 1;
/// ```
///
/// i.e. the mask stops just below the first low-order 1-bit of `uv`. A `uv` of
/// **zero** has no 1-bit at all, which would spin that loop forever; the spec's
/// fragment relies on 32-bit truncation to terminate, and here the width is
/// explicit so the guard has to be too.
pub fn v_mask(uv: u32) -> u32 {
    let mut mask = MASK32;
    while uv & !mask == 0 {
        mask <<= 1;
        if mask == 0 {
            return 0;
        }
    }
    mask
}

/// A `u` mask from the stored shift [CE 3.2.5.1.5].
///
/// Table 3-7: the u mask byte "is treated as a number, the number of low-order
/// 0-bits in the mask. For example, the value 01 denotes a mask of FFFFFFFE;
/// value 0A denotes a mask of FFFFFC00."
pub fn u_mask(shift: u8) -> u32 {
    if shift >= 32 {
        0
    } else {
        MASK32 << shift
    }
}

/// Does the subset-difference `(uv, mu, mv)` apply to this device node?
///
/// CE 3.2.4, verbatim:
///
/// ```text
/// ((Dnode & mu) == (uv & mu)) and ((Dnode & mv) != (uv & mv))
/// ```
///
/// "The first part tests that the device's node is in the sub-tree rooted in u.
/// The second part tests that the device's node is NOT in the sub-tree rooted in
/// v."
///
/// This is a **different question** from "which stored Device Key serves this
/// subset-difference" (the `(mu == m'u) and ((uv & m'v) == (uv' & m'v))` rule
/// used in [`process`]), and conflating the two is easy: the storage rule is
/// about our KEY's node, this one is about our DEVICE's node, and only this one
/// contains the `!=` that expresses "we are not the revoked branch". Without it
/// there is no way to answer "am I revoked?" -- the honest answer to which is a
/// result, not an error.
pub fn applies_to_device(device_node: u32, mu: u32, mv: u32, uv: u32) -> bool {
    (device_node & mu) == (uv & mu) && (device_node & mv) != (uv & mv)
}

/// One `(u mask, uv)` pair from the Explicit Subset-Difference Record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SubsetDifference {
    /// Position in the record == index into the key data.
    pub index: usize,
    /// Table 3-7's u-mask shift byte (low-order zero-bit count).
    pub u_mask_shift: u8,
    /// The 32-bit uv node number.
    pub uv: u32,
}

impl SubsetDifference {
    /// The u mask this row describes.
    pub fn mu(&self) -> u32 {
        u_mask(self.u_mask_shift)
    }
    /// The v mask implied by `uv`.
    pub fn mv(&self) -> u32 {
        v_mask(self.uv)
    }
}

/// Table 3-7: 5-byte rows of `u_mask_shift || uv`, big-endian.
///
/// Terminates on the **spec's own end marker** rather than on the record length:
/// "if a device encounters a u mask value whose high-order two bits are non-zero
/// ... this marks the end of the list", and the record is padded to a multiple
/// of 4 bytes, so trailing bytes are NOT subset-differences. Reading to the end
/// of the record instead would append phantom entries and push the one-for-one
/// correspondence with the key data out of alignment.
pub fn parse_subset_differences(body: &[u8]) -> Vec<SubsetDifference> {
    let mut out = Vec::new();
    for i in 0..body.len() / 5 {
        let shift = body[i * 5];
        if shift & 0xC0 != 0 {
            // Not of the form 00xxxxxx.
            break;
        }
        let uv = u32::from_be_bytes([
            body[i * 5 + 1],
            body[i * 5 + 2],
            body[i * 5 + 3],
            body[i * 5 + 4],
        ]);
        out.push(SubsetDifference {
            index: i,
            u_mask_shift: shift,
            uv,
        });
    }
    out
}

/// Table 3-9: the 16-byte C values, one per subset-difference.
pub fn parse_media_key_data(body: &[u8]) -> Vec<[u8; 16]> {
    body.chunks_exact(16)
        .map(|c| c.try_into().expect("16 bytes"))
        .collect()
}

/// Walk down the tree from a stored Device Key to the one this SD needs.
///
/// CE 3.2.4, verbatim in structure:
///
/// 1. `m` = the stored v mask `m'v`. `Dk` = the starting Device Key.
/// 2. AES-G3 on `Dk` -> left, Processing Key, right.
/// 3. Look at the most significant zero bit in `m`. If the corresponding bit in
///    the incoming `uv` number is 0, `Dk = left`, else `Dk = right`.
/// 4. Arithmetic shift `m` right one bit. If it `!= mv`, repeat from 2.
///
/// **"Arithmetic" in step 4 matters**: `m` has its high bit set, so the shift
/// must carry that 1 down, which is what makes the mask grow deeper by one level
/// per iteration instead of decaying to zero.
pub fn derive_device_key(
    stored_key: &[u8],
    stored_v_mask: u32,
    sd: &SubsetDifference,
) -> Result<[u8; 16], AacsError> {
    let mut m = stored_v_mask;
    let mut dk: [u8; 16] = stored_key.try_into().map_err(|_| AacsError::Size {
        what: "device key",
        want: 16,
        got: stored_key.len(),
    })?;
    let target = sd.mv();
    // Each iteration descends exactly one tree level; the tree is 32 deep, so a
    // loop that has not converged by then means the masks were inconsistent.
    // BOUNDED rather than `loop` so bad input fails fast instead of hanging.
    for _ in 0..32 {
        if m == target {
            return Ok(dk);
        }
        let g3 = aes_g3(&dk)?;
        // Trailing zeros of m: bits [0, z) are zero, so the most significant
        // zero bit is bit z-1.
        let z = if m == 0 { 32 } else { m.trailing_zeros() };
        if z == 0 {
            break;
        }
        let bit = z - 1;
        dk = if (sd.uv >> bit) & 1 == 1 {
            g3.right
        } else {
            g3.left
        };
        m = (m >> 1) | 0x8000_0000;
    }
    if m != target {
        return Err(AacsError::Structure(format!(
            "device key descent did not reach the subset-difference v mask \
             (m=0x{m:08X}, target=0x{target:08X})"
        )));
    }
    Ok(dk)
}

/// `Km = AES-128D(K, C) XOR (0^96 || uv)` [CE 3.2.4].
///
/// The trailing XOR is what binds the Media Key to **which** subset-difference
/// produced it; omitting it yields a key that looks structurally fine and fails
/// verification -- exactly the failure mode the Verify Media Key Record exists to
/// catch.
pub fn media_key_from(
    processing_key: &[u8],
    c_value: &[u8],
    uv: u32,
) -> Result<[u8; 16], AacsError> {
    let mut km = aes_d(processing_key, c_value)?;
    let tail = uv.to_be_bytes();
    for i in 0..4 {
        km[12 + i] ^= tail[i];
    }
    Ok(km)
}

/// The outcome of processing one MKB. **Always explains itself.**
///
/// `media_key` is `None` unless a candidate passed the disc's own Verify Media
/// Key Record, so a caller **cannot accidentally use an unverified key**: there
/// is no field holding one.
#[derive(Clone, Debug, Default, Serialize)]
pub struct MkbResult {
    /// The verified Media Key as lowercase hex; `None` when nothing verified.
    pub media_key: Option<String>,
    /// The Processing Key the winning candidate came from.
    pub processing_key: Option<String>,
    /// The subset-difference that produced the verified key.
    pub subset_difference: Option<SubsetDifference>,
    /// Which held key produced the result, in words.
    pub device_key_note: String,
    /// MKB version, when the block stated one.
    pub mkb_version: Option<u32>,
    /// Disc generation as `parse_mkb` classified it.
    pub generation: Option<Generation>,
    /// Explicit subset-differences parsed.
    pub subset_differences: usize,
    /// 16-byte C values parsed.
    pub key_data_entries: usize,
    /// Needs a device node to answer; `None` means it was not asked.
    pub applicable_subset_differences: Option<usize>,
    /// `(SD, C)` candidates that reached a verification attempt.
    pub candidates_tried: usize,
    /// Everything worth telling the operator, including refusals.
    pub notes: Vec<String>,
}

impl MkbResult {
    /// True when a Media Key verified against the disc's own Dv.
    pub fn ok(&self) -> bool {
        self.media_key.is_some()
    }
}

/// Derive and **verify** this disc's Media Key.
///
/// Two independent routes, both ending at the same verification:
///
/// * a **Device Key** -- the general case, works on any disc, walks the tree;
/// * a bare **Processing Key** -- the shortcut, when a keydb happens to carry a
///   precomputed one for this MKB version. It cannot be attributed to a
///   subset-difference in advance, so every `(SD, C)` pair is tried and the
///   Verify Media Key Record decides.
///
/// An `MkbResult` is returned in every case, including failure: "this disc's MKB
/// does not admit any key we hold" is a **finding to report**, not an error.
pub fn process(
    mkb: &[u8],
    device_keys: &[DeviceKey],
    processing_keys: &[Vec<u8>],
) -> Result<MkbResult, AacsError> {
    let info = parse_mkb(mkb);
    let mut res = MkbResult {
        mkb_version: info.version,
        generation: info.generation,
        notes: info.notes.clone(),
        ..Default::default()
    };

    let sd_rec = info
        .records
        .iter()
        .find(|r| r.rtype == MKB_EXPLICIT_SUBSET_DIFF);
    let kd_rec = info.records.iter().find(|r| r.rtype == MKB_MEDIA_KEY_DATA);
    let (Some(sd_rec), Some(kd_rec)) = (sd_rec, kd_rec) else {
        res.notes.push(
            "the MKB has no Explicit Subset-Difference (0x04) and/or Media Key Data (0x05) \
             record; nothing to process"
                .into(),
        );
        return Ok(res);
    };
    let Some(dv) = info.verification_data else {
        // REFUSE rather than return an unchecked key. An unverified Media Key is
        // worse than none: it propagates silently into the VUK and only surfaces
        // as "the video did not decrypt", miles from the cause.
        res.notes.push(
            "the MKB has no Verify Media Key Record (0x81 on AACS 1.x, 0x86 on AACS 2.0); \
             a derived key could not be checked, so none is returned"
                .into(),
        );
        return Ok(res);
    };

    let sds = parse_subset_differences(&sd_rec.body);
    let cvalues = parse_media_key_data(&kd_rec.body);
    res.subset_differences = sds.len();
    res.key_data_entries = cvalues.len();
    if cvalues.len() < sds.len() {
        res.notes.push(format!(
            "{} subset-difference(s) but only {} key data entries; pairs beyond the shorter \
             list are skipped",
            sds.len(),
            cvalues.len()
        ));
    } else if cvalues.len() > sds.len() {
        // MEASURED on MY_OWN_PRIVATE_IDAHO: 558 subset-differences (the list
        // ends with a 0xC0 marker row at index 558) but 559 sixteen-byte C
        // values, the last of which is non-zero. The spec says the key data is
        // "one-for-one with the identified subset-differences", so one C value
        // is spare. REPORTED, never silently consumed.
        res.notes.push(format!(
            "{} key data entries for {} subset-difference(s): {} spare, unpaired and \
             unused. Not an error -- the 1:1 offset rule is what pairs them, and it is \
             confirmed by verification -- but unexplained.",
            cvalues.len(),
            sds.len(),
            cvalues.len() - sds.len()
        ));
    }

    // --- Route 1: Device Keys, the general case ---------------------------
    for dk in device_keys {
        let (Some(uv), Some(shift)) = (dk.uv, dk.u_mask_shift) else {
            res.notes.push(
                "a device key lacks KEY_UV / KEY_U_MASK_SHIFT and cannot be placed in the \
                 tree; skipped"
                    .into(),
            );
            continue;
        };
        let mu_prime = u_mask(shift);
        let mv_prime = v_mask(uv);

        // The spec's applicability test (3.2.4) needs the DEVICE NODE, which a
        // keydb DK line carries. When we have it, record which
        // subset-differences actually apply: that is the only way to distinguish
        // "we hold no key for this disc" from "this device is REVOKED in this
        // MKB", and those are completely different findings to report.
        if let Some(node) = dk.node {
            let applicable = sds
                .iter()
                .filter(|sd| applies_to_device(node, sd.mu(), sd.mv(), sd.uv))
                .count();
            res.applicable_subset_differences = Some(applicable);
            if applicable == 0 {
                res.notes.push(format!(
                    "no subset-difference in this MKB (v{}) applies to device node \
                     0x{node:08X}: per CE 3.2.4 that device is REVOKED in this MKB. The \
                     storage rule is still tried below, so a wrong DEVICE_NODE convention \
                     cannot cost us a key we really hold -- it would only cost us this \
                     diagnostic.",
                    info.version.unwrap_or(0)
                ));
            }
        }

        for (sd, c) in sds.iter().zip(cvalues.iter()) {
            // CE 3.2.4: the stored key that serves this subset-difference is the
            // one with the same u mask whose uv agrees under the stored v mask.
            // Checking this instead of trying every pair is NOT an optimisation
            // -- a mismatched pair would descend the tree along a path the key
            // was never on and yield a confident wrong answer.
            if sd.mu() != mu_prime {
                continue;
            }
            if (sd.uv & mv_prime) != (uv & mv_prime) {
                continue;
            }
            let final_key = match derive_device_key(&dk.key, mv_prime, sd) {
                Ok(k) => k,
                Err(e) => {
                    res.notes
                        .push(format!("subset-difference {}: {e}", sd.index));
                    continue;
                }
            };
            let kp = aes_g3(&final_key)?.processing_key;
            let km = media_key_from(&kp, c, sd.uv)?;
            res.candidates_tried += 1;
            if verify_media_key(&km, &dv)? {
                res.media_key = Some(hex(&km));
                res.processing_key = Some(hex(&kp));
                res.subset_difference = Some(*sd);
                res.device_key_note = format!(
                    "device key {} (uv=0x{uv:08X}, shift=0x{shift:02X})",
                    if dk.note.is_empty() {
                        "unnamed"
                    } else {
                        &dk.note
                    }
                );
                return Ok(res);
            }
        }
    }

    // --- Route 2: bare Processing Keys ------------------------------------
    //
    // MakeMKV does not brute-force pairs: makemkvcon 1.18.4 `FUN_006b1d70`
    // scans the subset-difference entries for twelve KNOWN (u_mask_shift, uv)
    // marker shapes, and the first match selects BOTH the C value (by the
    // matching entry's index) and the key that processes it:
    //
    //   (0x17, 0x00000001) -> the leaked "09-F9" processing key, in cleartext
    //                         in .rodata at objdump 0x2b5875
    //   (0x17, 0x00000080), (0x17, 0x00200000), (0x17, 0x00400000),
    //   (0x0b, 0x00080040), (0x0b, 0x00090080), (0x0b, 0x00090000),
    //   (0x0b, 0x000a0000), (0x04, 0x0000c012), (0x04, 0x0000c09c),
    //   (0x15, 0x0080d800), (0x09, 0x000e0040) -> eleven embedded device-key
    //                         generations, fused into its whitebox engine
    //
    // Trying every (SD, C) pair as this route does is a SUPERSET of that: the
    // Verify Media Key Record makes the decision either way, so a processing
    // key that covers any entry verifies here exactly as it would there. The
    // difference is only work, not results — recorded because "the original
    // routes by shape" is a fact about the format, not a behaviour to copy
    // without the embedded keys to route to.
    for kp in processing_keys {
        for (sd, c) in sds.iter().zip(cvalues.iter()) {
            let km = media_key_from(kp, c, sd.uv)?;
            res.candidates_tried += 1;
            if verify_media_key(&km, &dv)? {
                res.media_key = Some(hex(&km));
                res.processing_key = Some(hex(kp));
                res.subset_difference = Some(*sd);
                res.device_key_note = format!("processing key {}", hex(kp));
                return Ok(res);
            }
        }
    }

    res.notes.push(format!(
        "no Media Key verified against this disc after {} candidate(s). Either the keys we \
         hold are revoked in MKB version {}, or none of them covers this disc's \
         subset-differences.",
        res.candidates_tried,
        info.version.unwrap_or(0)
    ));
    if info.generation == Some(Generation::Aacs2) {
        // The honest boundary for UHD, corrected against the original program
        // (makemkvcon 1.18.4, reversed 2026-11): the LADDER above is not what
        // stops a UHD disc. This MKB's Media Key still needs an AACS 2.0
        // Device Key — a distinct key set this project does not hold — but the
        // VUK does NOT wait for one: a Media Key from any source (a keydb `M`
        // line, or the drive's own media-key answer) plus the drive-provided
        // candidates yields `VUK = AES-G(Km, candidate_i)`, and the CPS unit
        // keys follow with the per-unit `.cci` addition. That route is
        // implemented — crypto::derive_ladder_aacs2 — and needs an
        // authenticated drive session (ake), not a leaked device key.
        res.notes.push(
            "this is an AACS 2.0 (UHD) MKB: its Media Key needs an AACS 2.0 Device Key, but a \
             Media Key from any other source plus the drive's REPORT KEY candidates derives \
             the VUK -- see crypto::derive_ladder_aacs2 (VUK = AES-G(Km, candidate), unit \
             keys XOR the per-unit .cci addition)."
                .into(),
        );
    }
    Ok(res)
}
