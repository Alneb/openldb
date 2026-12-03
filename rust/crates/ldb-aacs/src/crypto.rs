//! The AACS key ladder, and the one place content is decrypted.
//!
//! Ported from `python/disc/aacs_crypto.py`.
//!
//! # What this does, stated plainly
//!
//! This DOES decrypt AACS content — it is the real thing, and on measured discs
//! it produces valid MPEG-2 TS. Two operations are offered, and they are kept
//! separate because they answer different questions:
//!
//! * [`validate_unit_key`] — *"is this key right?"*. Decrypts internally,
//!   measures the result, drops it, and returns a [`KeyVerdict`] that has no
//!   field able to carry plaintext. This is what every key-derivation path uses,
//!   so a route that only wants to check a key cannot accidentally materialise a
//!   stream.
//! * [`decrypt_aligned_unit`] / [`decrypt_stream`] — *"give me the plaintext"*.
//!   The extraction path, for a disc the user owns and a key they hold.
//!
//! No key ever leaves MakeMKV and none ships in this repository: Device Keys
//! come from the user's own `keydb.cfg` and everything else is derived from the
//! disc's own MKB. That is the boundary that matters — provenance, not
//! capability.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;

use crate::AacsError;

/// The 64-bit constant every compliant Media Key must reproduce, [CE 3.2.5].
pub const VERIFICATION_PREFIX: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];

/// AACS content CBC IV.
///
/// # This constant was WRONG, and the comment that used to sit here is why
///
/// It previously read `…fe 5f e7 88 4d 61 33 22 47 63 a7 90` and claimed to be
/// "confirmed on real data" because two discs decrypted to 100 % TS sync. That
/// argument was **structurally incapable of detecting an error in this value**,
/// and it is worth spelling out because the shape of the mistake matters more
/// than the mistake:
///
/// * A wrong IV corrupts **only the first cipher block** of each Aligned Unit —
///   offsets 16..32. CBC recovers by itself from block 1 onward, because the
///   chaining input for block *n* is *ciphertext* block *n-1*, which is known.
/// * The TS-sync test samples one byte per source packet, at unit offsets
///   `4 + 192k`. For `k = 0` that lands in the 16-byte cleartext prefix; every
///   other sample is at offset >= 196 — past block 0. **Not one sample point
///   can see the corrupted region.**
/// * So the sync ratio reads 100 % with any IV whatsoever, as does the
///   continuity-counter check (offsets `7 + 192k`, same reasoning). Both were
///   cited as proof. Neither could ever have disproved it.
///
/// The damage was 16 bytes in every 6144 — 0.26 % of the stream — which is
/// invisible to every structural check and *devastating* to the video: those
/// bytes land at the head of the slice data, so the CABAC decoder desynchronises
/// and most CTUs never decode. That is the "ALIEN rips corrupt" report.
///
/// # How the correct value was established
///
/// Differentially, against MakeMKV's own rip of the same disc (session-038).
/// Both streams were reduced to elementary HEVC and compared NAL by NAL: the
/// parameter sets and SEI NALs were byte-identical, and the slice NALs had
/// **identical lengths and differing content** — 187 bytes of 101,027, all of
/// them at unit offsets 21..31, and nowhere else. Only an IV can produce that
/// footprint.
///
/// The value was then *recovered* rather than guessed. For each differing byte,
/// `IV_correct[i] = IV_wrong[i] XOR plaintext_ours[i] XOR plaintext_makemkv[i]`,
/// which is exact because everything else in the CBC equation cancels. Across
/// all 17 Aligned Units of that slice every recovered byte agreed — one distinct
/// value per position, no exceptions — which is what proves it is a constant and
/// not a per-unit artefact.
///
/// Only positions 5..15 are observable that way (0..4 fall in a TS adaptation
/// field rather than in the elementary stream), and they matched this constant
/// exactly. The same 16 bytes appear independently as MakeMKV's own container IV
/// in `sdf.bin` — the vendor reuses the AACS constant — which is where the first
/// five bytes come from and is a second, independent sighting of the value.
///
/// Regression: `tests/content_layer.rs`, against a frozen Aligned Unit that a
/// THIRD-PARTY AES encrypted under the IV read out of `libaacs.so.0` — so a
/// wrong byte here fails without the fixture moving with it. The earlier
/// comment here named a test (`iv_is_the_one_recovered_from_real_discs`) that
/// has never existed in this repository, and the one test that did touch the
/// IV encrypted its own fixture with it; the constant audit found the value
/// UNDEFENDED as a result. See `docs/CONSTANT-AUDIT.md`.
pub const AACS_CONTENT_IV: [u8; 16] = [
    0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f, 0x78,
];

/// Bytes; 32 source packets of 192 B.
///
/// An Aligned Unit is the AACS content unit: 16 cleartext bytes then 6128
/// ciphertext bytes under a per-unit key.
pub const ALIGNED_UNIT: usize = 6144;
/// BDAV source-packet size: the 4-byte arrival timecode plus a 188-byte TS
/// packet.
pub const SOURCE_PACKET: usize = 192;
/// MPEG-2 TS packet sync byte.
pub const TS_SYNC: u8 = 0x47;
/// Cleartext bytes at the head of each unit.
pub const CLEAR_PREFIX: usize = 16;
/// The 4-byte arrival timecode that precedes the TS packet in a source packet.
pub const BDAV_TIMECODE: usize = 4;

fn block(data: &[u8]) -> Result<[u8; 16], AacsError> {
    data.try_into().map_err(|_| AacsError::Size {
        what: "AES block",
        want: 16,
        got: data.len(),
    })
}

/// AES-128 decrypt, exposed under the AACS spec's name for it [CE 2.2].
pub fn aes_d(key: &[u8], data: &[u8]) -> Result<[u8; 16], AacsError> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| AacsError::Size {
        what: "AES key",
        want: 16,
        got: key.len(),
    })?;
    let mut b = aes::Block::from(block(data)?);
    cipher.decrypt_block(&mut b);
    Ok(b.into())
}

/// AES-128 encrypt, the spec's AES-128E [CE 2.2].
pub fn aes_e(key: &[u8], data: &[u8]) -> Result<[u8; 16], AacsError> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| AacsError::Size {
        what: "AES key",
        want: 16,
        got: key.len(),
    })?;
    let mut b = aes::Block::from(block(data)?);
    cipher.encrypt_block(&mut b);
    Ok(b.into())
}

/// AES-G, the AACS one-way function [CE 2.3]: `AES-G(k, x) = AES-128D(k, x) XOR x`.
///
/// "One-way" because recovering `x` from the output would require inverting AES
/// under an unknown relationship between key and data; the XOR of the input back
/// over the decryption is what destroys the invertibility the bare cipher would
/// otherwise have. It is the load-bearing primitive of the whole ladder: both
/// the Processing Key step and the Volume Unique Key are AES-G.
pub fn aes_g(key: &[u8], data: &[u8]) -> Result<[u8; 16], AacsError> {
    let dec = aes_d(key, data)?;
    let x = block(data)?;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = dec[i] ^ x[i];
    }
    Ok(out)
}

/// Check a candidate Media Key against a Verify Media Key Record [CE 3.2.5].
///
/// A correct Km satisfies `MSB_64(AES-128D(Km, Dv)) == 0x0123456789ABCDEF`,
/// where `Dv` is the 16-byte verification data carried in the MKB's type-`0x81`
/// record. This is how MKB processing knows it derived the right key **without
/// ever seeing the content** — and how a caller-supplied Media Key can be
/// confirmed before anything is derived from it, so a wrong key fails here with
/// a clear message instead of silently producing a wrong VUK.
pub fn verify_media_key(media_key: &[u8], verification_data: &[u8]) -> Result<bool, AacsError> {
    Ok(aes_d(media_key, verification_data)?[..8] == VERIFICATION_PREFIX)
}

/// Derive the Volume Unique Key: `Kvu = AES-G(Km, VID)` [CE 3.2.5].
///
/// **The AACS 1.x formula only.** Mass-verified against the community
/// catalogue: 180,643 of 180,649 `M`+`I`+`V` rows in `keydb.cfg` satisfy
/// exactly this relation (the 6 holdouts are old, `NOTVALIDATED` community
/// rows, not a second formula).
///
/// # AACS 2.0 diverges HERE, and the original shows where
///
/// makemkvcon 1.18.4 runs the same VUK step (`FUN_006b4310 @ 0x5b4310`, its
/// 1.17.6 twin `0x69ae90`) in two modes:
///
/// * `param_3 != 3` (AACS 1.x): the single operand is the Volume ID at
///   `ctx+0xa0` — the formula above;
/// * `param_3 == 3` (AACS 2.0): the operands are **up to four 16-byte
///   candidates** at `ctx+0xe0+16i`, gated by the *non-zero dwords of the VID*
///   at `ctx+0xd0+4i`, fetched from the drive by authenticated `REPORT KEY`
///   (one query per VID dword), and `VUK_i = AES-G(Km, candidate_i)`.
///   This is the VUK step's own parameter, not [`crate::di::Di::mode`].
///
/// The candidate is **not** the VID: on a UHD disc `AES-G(Km, VID)` is simply
/// a wrong number. The AACS 2.0 route is [`derive_ladder_aacs2`].
///
/// The Media Key stays an ARGUMENT rather than something this function fetches,
/// and that is deliberate: it can come from a keydb entry somebody else
/// catalogued, or from `crate::process::process`, which computes it from the
/// disc's own MKB using a Device Key out of the user's keydb. Either way this
/// rung does not care, and neither route puts a key inside this repository.
/// What remains licensed is *possession* of a Device Key; the algorithm that
/// uses one is implemented in full.
pub fn volume_unique_key(media_key: &[u8], volume_id: &[u8]) -> Result<[u8; 16], AacsError> {
    if media_key.len() != 16 || volume_id.len() != 16 {
        return Err(AacsError::Size {
            what: "media key and volume id are 16 bytes each",
            want: 16,
            got: media_key.len().max(volume_id.len()),
        });
    }
    aes_g(media_key, volume_id)
}

/// Unwrap one CPS unit key: `Ku = AES-128D(Kvu, encrypted_unit_key)`.
///
/// **NOT AES-G.** This rung is a plain AES-128 ECB *decrypt* of the encrypted
/// unit key under the VUK (libaacs `_calc_uks` -> `crypto_aes128d`). Verified
/// end to end against real disc content: the result decrypts an Aligned Unit to
/// 100 % TS sync, where AES-G produced noise. The earlier AES-G here was a
/// misreading — AES-G is the Media-Key-to-VUK step, not this one.
///
/// This is the **AACS 1.x shape** — and also the shape of the measured UHD
/// disc AKIRA, whose variant carries no addition (docs/disc/AACS2.md §4b).
/// The gen-3 UHD variant adds a per-unit XOR — [`cps_unit_key_with_addition`]
/// — and on such a disc this function yields a key exactly `Y` away from
/// correct.
pub fn cps_unit_key(vuk: &[u8], encrypted_unit_key: &[u8]) -> Result<[u8; 16], AacsError> {
    aes_d(vuk, encrypted_unit_key)
}

// ---------------------------------------------------------------------------
// The AACS 2.0 (UHD) route
// ---------------------------------------------------------------------------
// Reversed from makemkvcon 1.18.4 (`FUN_006b14a0`, `FUN_006b4310`,
// `FUN_006b7b00`, all decompiled under makemkv/1.18.4/decomp/), where the
// AACS 2.0 ladder diverges from AACS 1.x in two places:
//
//   * the VUK step takes up to four DRIVE-PROVIDED candidates instead of the
//     Volume ID: `VUK_i = AES-G(Km, candidate_i)`, tried per candidate;
//   * each CPS unit key *may* unwrap with a per-unit XOR addition:
//     `Ku = AES-128D(VUK, X) XOR Y`, with `Y` derived from the unit's own
//     `CPSUnit%05u.cci` file.
//
// The addition is PER-DISC VARIANT, not unconditional: the original selects
// the generation with `(*(int*)(ctx+0x1f8) == 1) ^ 3` at the consumer-creator
// call site (`FUN_006e7780`), i.e. gen 2 (plain unwrap) or gen 3 (with the
// addition). AKIRA — the one UHD disc this project measured end to end —
// decrypts 100/100 Aligned Units to byte-exact TS with the PLAIN unwrap
// (`docs/disc/AACS2.md` §4b), so its variant carries no addition. Passing no
// `.cci` stream here reproduces that disc's behaviour; passing the streams
// reproduces the gen-3 variant.
//
// Everything else — AES-G, the Dv verification, the unit-key ECB unwrap — is
// the AACS 1.x ladder already implemented above.

/// The key MakeMKV folds a CPS unit's `.cci` file under to make its AACS 2.0
/// addition (makemkvcon 1.18.4 `.rodata` @ objdump `0x2907e0`).
///
/// A public constant of the original program, not a key to anything: it is the
/// equivalent of the AES-G3 seed `S0` — a domain-separation value baked into the
/// format. The unit key it helps derive still requires the disc's VUK.
pub const AACS2_ADDITION_KEY: [u8; 16] = [
    0x2d, 0xc2, 0xdf, 0x39, 0x42, 0x03, 0x21, 0xd0, 0xce, 0xf1, 0xfe, 0x23, 0x74, 0x02, 0x9d, 0x95,
];

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

/// The AACS 2.0 per-unit key addition `Y`, from the unit's own `.cci` file.
///
/// Applies to the **gen-3 UHD variant only** — see the module note: the one
/// measured UHD disc (AKIRA) carries no addition, and its units unwrap plainly.
/// When a disc's variant does carry one, this reproduces it.
///
/// Mirrors makemkvcon 1.18.4 `FUN_006b14a0 @ 0x5b14a0` (the `param_4 == 3`
/// branch) instruction for instruction:
///
/// ```text
/// state = AACS2_ADDITION_KEY
/// for each 16-byte block b of the stream:
///     state ^= AES-128D(b, state)          # i.e. state = AES-G(b, state)
/// tail  = len % 16
/// tail == 0:      pad8 = [0x80, 0*7]
/// tail in 1..=7:  pad8 = tail || [0x80] || zeros   # NOT folded; carried in L
/// tail in 8..=15: the padded tail block (tail || [0x80] || zeros) is folded
///                 into the state as above, and pad8 = zeros
/// L = pad8 || BE64(len * 8)                       # the 16-byte length block
/// Y = state ^ AES-128D(L, state)
/// ```
///
/// The block direction is the reverse of a CBC-MAC (the block is the *key*,
/// the running state the *data*), and the final block is the AACS
/// "pad || bit-length" construction. Verified against the disassembly at
/// `0x5b15b0..0x5b16c0`, not just the decompiler's output.
///
/// No committed fixture carries a real `.cci`-derived `Y` next to a real unit
/// key, so this function is validated by construction round-trips (a wrapped
/// key unwraps) rather than against disc data — stated plainly because every
/// AACS 1.x rung here has the opposite provenance.
pub fn aacs2_unit_key_addition(stream: &[u8]) -> Result<[u8; 16], AacsError> {
    let mut state = AACS2_ADDITION_KEY;
    for b in stream.chunks_exact(16) {
        let out = aes_d(b, &state)?;
        xor16(&mut state, &out);
    }
    let tail = stream.len() % 16;
    let mut pad8 = [0u8; 8];
    if tail == 0 {
        pad8[0] = 0x80;
    } else if tail < 8 {
        pad8[..tail].copy_from_slice(&stream[stream.len() - tail..]);
        pad8[tail] = 0x80;
    } else {
        // tail in 8..=15: the padded tail is itself a full block; fold it now
        // and leave L's pad half zero.
        let mut block = [0u8; 16];
        block[..tail].copy_from_slice(&stream[stream.len() - tail..]);
        block[tail] = 0x80;
        let out = aes_d(&block, &state)?;
        xor16(&mut state, &out);
    }
    let mut l = [0u8; 16];
    l[..8].copy_from_slice(&pad8);
    l[8..].copy_from_slice(&((stream.len() as u64) * 8).to_be_bytes());
    let out = aes_d(&l, &state)?;
    xor16(&mut state, &out);
    Ok(state)
}

/// Unwrap one AACS 2.0 CPS unit key:
/// `Ku = AES-128D(VUK, X) XOR Y` (makemkvcon 1.18.4 `FUN_006b7b00 @ 0x5b7b00`,
/// plain path, consumers at `+0x20`/`+0x40`).
///
/// `Y` is the unit's own addition ([`aacs2_unit_key_addition`]) — or `[0; 16]`,
/// which reduces to the AACS 1.x unwrap, exactly as the original does when a
/// unit has no `.cci` stream to fold (`FUN_006b14a0` leaves the addition zero).
pub fn cps_unit_key_with_addition(
    vuk: &[u8],
    encrypted_unit_key: &[u8],
    addition: &[u8; 16],
) -> Result<[u8; 16], AacsError> {
    let mut ku = cps_unit_key(vuk, encrypted_unit_key)?;
    xor16(&mut ku, addition);
    Ok(ku)
}

/// The AACS 2.0 VUK step: `VUK_i = AES-G(Km, candidate_i)`, one per candidate
/// (makemkvcon 1.18.4 `FUN_006b4310 @ 0x5b4310`, `param_3 == 3`).
///
/// The candidates are **drive-provided**, not derived: the original fetches
/// them over the authenticated bus with one `REPORT KEY` per non-zero VID
/// dword (`FUN_00699fc0 @ 0x599fc0`, CDB bytes 1..5 = the dword, format
/// `class+0x21`), at most four. The caller gates and orders them — here that
/// means: pass only the candidates whose VID dword is non-zero, in dword
/// order, as the original does.
///
/// Returns all candidate VUKs in order; [`derive_ladder_aacs2`] picks the one
/// that unwraps working unit keys, the same way the original lets every CPS
/// consumer judge each candidate.
pub fn aacs2_vuk_candidates(
    media_key: &[u8],
    candidates: &[[u8; 16]],
) -> Result<Vec<[u8; 16]>, AacsError> {
    candidates.iter().map(|c| aes_g(media_key, c)).collect()
}

/// The media-key verification rung, shared by both ladder walkers
/// ([`derive_ladder_aacs2`] and [`derive_ladder`]): run the verification, note
/// the verdict in the ladder's own words, and answer it. A FAILED verification
/// stops each walker at [`Rung::MediaKeyVerification`]; the note is pushed here
/// so neither walker can word the failure differently.
fn verify_media_key_step(
    media_key: &[u8],
    verification_data: &[u8],
    notes: &mut Vec<String>,
) -> Result<bool, AacsError> {
    let ok = verify_media_key(media_key, verification_data)?;
    notes.push(if ok {
        "Media Key verified against the MKB's verification data".into()
    } else {
        "Media Key FAILED verification -- it does not match this disc's MKB; nothing \
         derived from it would be valid"
            .to_string()
    });
    Ok(ok)
}

/// Walk the AACS 2.0 ladder: verify Km -> candidate VUKs -> unit keys with the
/// `.cci` addition -> the candidate that decrypts real content wins.
///
/// This is the UHD answer to [`derive_ladder`], mirroring the original's mode-3
/// flow end to end:
///
/// 1. the media key is verified against the MKB's Verify Media Key Record (the
///    `0x86` record on AACS 2.0) exactly as in AACS 1.x — same `Dv`, same
///    `MSB64 == 0x0123456789ABCDEF` test (`FUN_006a4160`);
/// 2. `VUK_i = AES-G(Km, candidate_i)` for every candidate the drive handed
///    over ([`aacs2_vuk_candidates`]);
/// 3. for each candidate, every CPS unit key is unwrapped with the unit's own
///    `.cci` addition ([`cps_unit_key_with_addition`]);
/// 4. the first candidate whose unit key decrypts the sample unit to valid TS
///    wins, and is reported — the measurement-based selection this crate uses
///    everywhere, and the same "consumer checks the candidate" shape as the
///    original's per-consumer vtable check.
///
/// A unit without a matching entry in `cci_streams` unwraps with `Y = 0`, as
/// the original does for a unit with no stream; a note says so, because on a
/// real UHD disc a missing `.cci` usually means the file list is wrong, and a
/// silent zero would look exactly like a wrong VUK.
#[allow(clippy::too_many_arguments)]
pub fn derive_ladder_aacs2(
    media_key: &[u8],
    candidates: &[[u8; 16]],
    verification_data: Option<&[u8]>,
    unit_key_file: &[u8],
    cci_streams: &[&[u8]],
    sample_unit: &[u8],
) -> Result<LadderResult, AacsError> {
    let mut notes: Vec<String> = Vec::new();
    if candidates.is_empty() {
        return Ok(LadderResult {
            media_key_verified: None,
            volume_unique_key: None,
            cps_unit_keys: Vec::new(),
            stopped_at: Rung::Candidates,
            notes: vec![
                "No drive candidates supplied. On AACS 2.0 the VUK is not a function of the \
                 Volume ID alone: the drive hands over up to four 16-byte candidates over the \
                 authenticated bus (REPORT KEY per non-zero VID dword), and \
                 VUK = AES-G(Km, candidate). Without an authenticated session there is no \
                 candidate -- see ake::authenticate."
                    .into(),
            ],
        });
    }

    let mut verified = None;
    if let Some(dv) = verification_data {
        let ok = verify_media_key_step(media_key, dv, &mut notes)?;
        verified = Some(ok);
        if !ok {
            return Ok(LadderResult {
                media_key_verified: Some(false),
                volume_unique_key: None,
                cps_unit_keys: Vec::new(),
                stopped_at: Rung::MediaKeyVerification,
                notes,
            });
        }
    }

    let parsed = parse_unit_key_file(unit_key_file)?;
    notes.push(format!(
        "AACS 2.0: {} candidate(s) from the drive, {} CPS unit key(s)",
        candidates.len(),
        parsed.encrypted_keys.len()
    ));

    // Pre-fold each unit's addition: it does not depend on the candidate.
    let mut additions: Vec<[u8; 16]> = Vec::with_capacity(parsed.encrypted_keys.len());
    for (i, _ek) in parsed.encrypted_keys.iter().enumerate() {
        match cci_streams.get(i) {
            Some(stream) => additions.push(aacs2_unit_key_addition(stream)?),
            None => {
                additions.push([0u8; 16]);
                notes.push(format!(
                    "unit {i}: no CPSUnit stream supplied; the addition Y is ZERO. The \
                     plain (gen-2) variant is tried regardless; a gen-3 disc needs its .cci"
                ));
            }
        }
    }

    let vuks = aacs2_vuk_candidates(media_key, candidates)?;
    for (ci, vuk) in vuks.iter().enumerate() {
        // The addition is PER-DISC VARIANT: gen 2 unwraps plainly (AKIRA),
        // gen 3 folds the unit's .cci stream. The HKD ladder cannot know
        // which a caller's streams describe, so both are tried, plain first.
        let plain: Vec<[u8; 16]> = parsed
            .encrypted_keys
            .iter()
            .map(|ek| cps_unit_key(vuk, ek))
            .collect::<Result<_, _>>()?;
        let mut added = Vec::with_capacity(plain.len());
        for (ek, y) in parsed.encrypted_keys.iter().zip(additions.iter()) {
            added.push(cps_unit_key_with_addition(vuk, ek, y)?);
        }
        for (variant, keys) in [
            ("plain (gen-2)", &plain),
            ("with the .cci addition (gen-3)", &added),
        ] {
            for (ui, ku) in keys.iter().enumerate() {
                if let Ok(v) = validate_unit_key(ku, sample_unit) {
                    if v.correct {
                        notes.push(format!(
                            "candidate {ci} unwraps unit {ui} to valid TS with the {variant} \
                             variant: VUK = AES-G(Km, candidate_{ci}) is the disc's Volume \
                             Unique Key"
                        ));
                        return Ok(LadderResult {
                            media_key_verified: verified,
                            volume_unique_key: Some(hex(vuk)),
                            cps_unit_keys: keys.iter().map(|k| hex(k)).collect(),
                            stopped_at: Rung::Complete,
                            notes,
                        });
                    }
                }
            }
        }
    }

    notes.push(format!(
        "none of the {} candidate(s) unwrapped a unit key that decrypts the sample unit: \
         either the Media Key is wrong for this MKB, the candidates are not this disc's, or \
         the .cci additions do not belong to these units",
        candidates.len()
    ));
    Ok(LadderResult {
        media_key_verified: verified,
        volume_unique_key: None,
        cps_unit_keys: Vec::new(),
        stopped_at: Rung::Candidates,
        notes,
    })
}

// ---------------------------------------------------------------------------
// Unit_Key_RO.inf
// ---------------------------------------------------------------------------

/// A parsed `Unit_Key_RO.inf`: the encrypted CPS unit keys and how they were found.
#[derive(Clone, Debug)]
pub struct UnitKeyFile {
    /// The `u32` at offset 0: **where the unit-key section starts** (libaacs's
    /// `uk_pos`). It was once read as "the number of titles"; the real files
    /// say otherwise -- MY_OWN_PRIVATE_IDAHO has `0x50` and its one key at
    /// `0x80`, RESURRECTION `0x30` and its key at `0x60`: `offset + 48`.
    pub key_section_offset: u32,
    /// The AACS type byte at `0x10` -- part of MakeMKV's cache address.
    pub type_byte: Option<u8>,
    /// 16 bytes each, still encrypted, in CPS-unit order.
    pub encrypted_keys: Vec<[u8; 16]>,
    /// Which locator produced [`Self::encrypted_keys`].
    pub layout: UnitKeyLayout,
    /// The first 48 bytes verbatim, for cache-address hashing and reports.
    pub raw_header: Vec<u8>,
}

/// How the keys were located. The structure is the rule; the entropy scan is
/// the fallback for a file whose declared layout does not hold, and says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitKeyLayout {
    /// `u16` key count at the section offset, key *i* at `offset + 48 * (i + 1)`.
    Structural,
    /// The declared layout was absent or inconsistent; 16-byte blocks of
    /// near-maximal entropy were taken instead.
    EntropyScan,
}

/// Bytes between consecutive keys in the unit-key section.
const UK_STRIDE: usize = 48;

/// Shannon entropy over 16 bytes, in bits/byte (max 4.0 at 16 distinct values).
fn key_block_entropy(b: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &x in b {
        counts[usize::from(x)] += 1;
    }
    let n = b.len() as f64;
    -counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            p * p.log2()
        })
        .sum::<f64>()
}

/// 16 bytes of ciphertext almost always have 15 or 16 distinct values
/// (entropy >= 3.75); structure and padding sit far below.
///
/// Measured on the two real discs this project has seen, every true key scored
/// 4.00 and no non-key block in `Unit_Key_RO.inf` exceeded 3.0 — so the
/// threshold is not finely balanced, it separates two well-clustered
/// populations.
pub const KEY_ENTROPY_MIN: f64 = 3.5;

/// Every 16-byte-aligned block that looks like an encrypted key.
///
/// Order is preserved (file order == CPS unit order) and duplicates are kept:
/// two CPS units may legitimately share a wrapped key, and silently collapsing
/// them would renumber every unit after the duplicate.
pub fn find_key_blocks(data: &[u8]) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= data.len() {
        let b = &data[off..off + 16];
        if key_block_entropy(b) >= KEY_ENTROPY_MIN {
            out.push(b.try_into().expect("16 bytes"));
        }
        off += 16;
    }
    out
}

/// The keys as the file's own layout places them, or `None` if it does not hold.
fn structural_keys(data: &[u8], offset: usize) -> Option<Vec<[u8; 16]>> {
    let count = usize::from(u16::from_be_bytes([
        *data.get(offset)?,
        *data.get(offset + 1)?,
    ]));
    if count == 0 {
        return None;
    }
    let keys: Vec<[u8; 16]> = (1..=count)
        .map(|i| {
            data.get(offset + UK_STRIDE * i..offset + UK_STRIDE * i + 16)?
                .try_into()
                .ok()
        })
        .collect::<Option<_>>()?;
    // An all-zero "key" is padding: the declared layout does not describe this file.
    (!keys.iter().any(|k| k == &[0u8; 16])).then_some(keys)
}

/// Parse `Unit_Key_RO.inf` and locate the encrypted CPS unit keys.
///
/// The layout libaacs reads: the `u32` at 0 is the offset of the unit-key
/// section, a `u16` key count sits there, and key *i* follows at
/// `offset + 48 * (i + 1)`. That is checked against both real discs here and is
/// what `ldb-hkd` hashes into MakeMKV's cache address.
///
/// # Why there is still a fallback
///
/// An earlier reading treated that `u32` as a key COUNT and took a fixed stride
/// from the end of a 48-byte header -- returning 80 slices of zero padding on
/// MY_OWN_PRIVATE_IDAHO and never the real key. The fix then was to find keys
/// by entropy. The structure is now the rule; the entropy scan remains for a
/// file whose declared layout does not hold, and [`UnitKeyFile::layout`] says
/// which one produced the keys.
pub fn parse_unit_key_file(data: &[u8]) -> Result<UnitKeyFile, AacsError> {
    if data.len() < 4 {
        return Err(AacsError::Structure(
            "Unit_Key_RO.inf is too short to hold a header".into(),
        ));
    }
    let offset = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let (encrypted_keys, layout) = match structural_keys(data, offset as usize) {
        Some(keys) => (keys, UnitKeyLayout::Structural),
        None => (find_key_blocks(data), UnitKeyLayout::EntropyScan),
    };
    Ok(UnitKeyFile {
        key_section_offset: offset,
        type_byte: data.get(0x10).copied(),
        encrypted_keys,
        layout,
        raw_header: data[..48.min(data.len())].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// The ladder
// ---------------------------------------------------------------------------

/// The rung the ladder stopped at.
///
/// # Why this is an enum and not a string
///
/// For a project whose whole point is the boundary, the interesting thing about
/// this ladder is precisely **which rung you cannot climb without the licensed
/// key** — so that answer is a value a caller can match on, not prose it has to
/// parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rung {
    /// No Media Key supplied.
    MediaKey,
    /// A Media Key was supplied and it does NOT match this disc's MKB.
    MediaKeyVerification,
    /// No Volume ID supplied. Reachable with the right hardware — the drive
    /// releases it once LibreDrive has removed enforcement.
    VolumeId,
    /// No **drive candidates** supplied — the AACS 2.0 equivalent of
    /// [`Rung::VolumeId`]: the VUK is `AES-G(Km, candidate)` with candidates
    /// the drive hands over per non-zero VID dword over an authenticated bus.
    Candidates,
    /// Everything the inputs allow was derived.
    Complete,
}

/// The outcome of walking the key ladder as far as inputs allow.
#[derive(Clone, Debug, serde::Serialize)]
pub struct LadderResult {
    /// `Some(true/false)` when a Dv was available and checked; `None` when not.
    pub media_key_verified: Option<bool>,
    /// The VUK as lowercase hex, once derived.
    pub volume_unique_key: Option<String>,
    /// CPS unit keys as lowercase hex, in unit order.
    pub cps_unit_keys: Vec<String>,
    /// The first rung the walk could not climb.
    pub stopped_at: Rung,
    /// Why it stopped there, and what was derived, in order.
    pub notes: Vec<String>,
}

/// Walk Media Key -> VUK -> CPS unit keys, stopping at the first missing input.
///
/// One function that says exactly where it stopped and why, because that is the
/// answer worth having — a stated result, not an exception.
pub fn derive_ladder(
    media_key: Option<&[u8]>,
    volume_id: Option<&[u8]>,
    verification_data: Option<&[u8]>,
    unit_key_file: Option<&[u8]>,
) -> Result<LadderResult, AacsError> {
    let mut notes: Vec<String> = Vec::new();
    let Some(km) = media_key else {
        return Ok(LadderResult {
            media_key_verified: None,
            volume_unique_key: None,
            cps_unit_keys: Vec::new(),
            stopped_at: Rung::MediaKey,
            notes: vec![
                "No Media Key supplied. It is obtained by processing the disc's own MKB \
                 with a Device Key -- see mkb::process, which does exactly that with the \
                 Device Keys in the user's own keydb and verifies the result against the \
                 MKB's Verify Media Key Record. This project ships no keys, so the \
                 boundary is possession of a Device Key, not the algorithm."
                    .into(),
            ],
        });
    };

    let mut verified = None;
    if let Some(dv) = verification_data {
        let ok = verify_media_key_step(km, dv, &mut notes)?;
        verified = Some(ok);
        if !ok {
            return Ok(LadderResult {
                media_key_verified: Some(false),
                volume_unique_key: None,
                cps_unit_keys: Vec::new(),
                stopped_at: Rung::MediaKeyVerification,
                notes,
            });
        }
    }

    let Some(vid) = volume_id else {
        notes.push(
            "No Volume ID supplied. It is not secret -- the drive releases it once \
             LibreDrive has removed enforcement -- so this rung is reachable with the \
             right hardware."
                .into(),
        );
        return Ok(LadderResult {
            media_key_verified: verified,
            volume_unique_key: None,
            cps_unit_keys: Vec::new(),
            stopped_at: Rung::VolumeId,
            notes,
        });
    };

    let kvu = volume_unique_key(km, vid)?;
    notes.push("Volume Unique Key derived: Kvu = AES-G(Km, VID)".into());

    let mut unit_keys = Vec::new();
    if let Some(ukf) = unit_key_file {
        let parsed = parse_unit_key_file(ukf)?;
        for ek in &parsed.encrypted_keys {
            unit_keys.push(hex(&cps_unit_key(&kvu, ek)?));
        }
        notes.push(format!(
            "{} CPS unit key(s) unwrapped with the VUK",
            unit_keys.len()
        ));
    }
    Ok(LadderResult {
        media_key_verified: verified,
        volume_unique_key: Some(hex(&kvu)),
        cps_unit_keys: unit_keys,
        stopped_at: Rung::Complete,
        notes,
    })
}

pub use ldb_hex::encode as hex;

// ---------------------------------------------------------------------------
// The content layer
// ---------------------------------------------------------------------------
// This DOES decrypt AACS content -- it is the real thing, and on measured discs
// it produces valid MPEG-2 TS. What it does not do is hand the plaintext back:
// `validate_unit_key` and `analyse_stream` compute it, measure it, and let it
// drop, and neither `KeyVerdict` nor `TsReport` has a field that could carry
// content. That is a description of the code as it stands.

/// The per-unit block key: `Kb = AES-128E(Ku, seed) XOR seed` [CE, content].
///
/// Note this uses the **encrypt** primitive, unlike AES-G which uses decrypt.
/// The content layer and the key ladder differ here, and swapping them is a
/// silent way to get noise on real data while every synthetic self-test still
/// passes.
fn content_block_key(unit_key: &[u8], seed: &[u8]) -> Result<[u8; 16], AacsError> {
    let enc = aes_e(unit_key, seed)?;
    let s = block(seed)?;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = enc[i] ^ s[i];
    }
    Ok(out)
}

/// The copy-permission indicator: the top two bits of a source packet's first
/// byte. Non-zero on a unit's first packet means the unit is encrypted.
pub const CPI_MASK: u8 = 0xC0;

/// Whether this Aligned Unit is encrypted at all.
///
/// An AACS stream may carry clear units among encrypted ones; a player decides
/// per unit, from the unit itself, and so must we.
pub fn unit_is_encrypted(unit: &[u8]) -> bool {
    unit.first().is_some_and(|b| b & CPI_MASK != 0)
}

/// Decrypt one Aligned Unit **the way a player does**.
///
/// makemkvcon 1.18.4 `0x7b6130` and libaacs `aacs_decrypt_unit` agree: a unit
/// whose indicator is zero is not encrypted and passes through untouched, and a
/// unit that was decrypted has the indicator of all 32 packets cleared, so the
/// output never claims to be ciphertext. [`decrypt_aligned_unit`] is the cipher
/// alone and does neither.
///
/// A unit without the TS sync byte at offset 4 (cleartext, so it is readable
/// before any key) is not a BDAV unit; makemkvcon's stream loop (`0x714ad0`)
/// hands it back untouched rather than deciphering whatever it is.
pub fn decrypt_unit(unit_key: &[u8], unit: &[u8]) -> Result<Vec<u8>, AacsError> {
    if unit.len() != ALIGNED_UNIT {
        return Err(AacsError::Size {
            what: "aligned unit",
            want: ALIGNED_UNIT,
            got: unit.len(),
        });
    }
    if unit[BDAV_TIMECODE] != TS_SYNC || !unit_is_encrypted(unit) {
        return Ok(unit.to_vec());
    }
    let mut out = decrypt_aligned_unit(unit_key, unit)?;
    for packet in out.chunks_mut(SOURCE_PACKET) {
        packet[0] &= !CPI_MASK;
    }
    Ok(out)
}

/// The AACS content cipher over one 6144-byte Aligned Unit, unconditionally.
///
/// The first 16 bytes are cleartext and pass through; the remaining 6128 (a
/// whole number of AES blocks) are CBC-decrypted under the block key, which is
/// derived from the unit key and that cleartext prefix — so every unit has its
/// own key and units cannot be reordered.
pub fn decrypt_aligned_unit(unit_key: &[u8], unit: &[u8]) -> Result<Vec<u8>, AacsError> {
    if unit.len() != ALIGNED_UNIT {
        return Err(AacsError::Size {
            what: "aligned unit",
            want: ALIGNED_UNIT,
            got: unit.len(),
        });
    }
    let seed = &unit[..CLEAR_PREFIX];
    let kb = content_block_key(unit_key, seed)?;

    use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
    type Dec = cbc::Decryptor<Aes128>;
    let mut body = unit[CLEAR_PREFIX..].to_vec();
    let dec = Dec::new_from_slices(&kb, &AACS_CONTENT_IV)
        .map_err(|e| AacsError::Structure(format!("content CBC: {e}")))?;
    let n = body.len();
    dec.decrypt_padded_mut::<NoPadding>(&mut body[..n])
        .map_err(|e| AacsError::Structure(format!("content CBC: {e}")))?;
    let mut out = seed.to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Walk `.m2ts` payload one Aligned Unit at a time, decrypting each with
/// `per_unit` and passing the tail through undecrypted.
///
/// # The tail, and why it is passed through rather than padded
///
/// An `.m2ts` on a pressed disc is a whole number of 6144-byte units, so a
/// remainder means the caller read a PREFIX of the file (a `--limit`, a sampled
/// read). Padding it out to a unit would decrypt 6144 bytes of which some were
/// never on the disc, and CBC would turn that into plausible-looking rubbish at
/// the end of the output. Copying it through instead leaves the truncation
/// visible as ciphertext, which is the honest representation of "you did not
/// read enough to decrypt this part", and `tail_bytes` says exactly how much.
///
/// This is the ONE statement of that contract: [`decrypt_stream`] and
/// [`crate::ake::decrypt_stream_bus`] both walk units through here, so neither
/// can grow its own tail policy.
pub(crate) fn decrypt_stream_with(
    data: &[u8],
    mut per_unit: impl FnMut(&[u8]) -> Result<Vec<u8>, AacsError>,
) -> Result<(Vec<u8>, usize), AacsError> {
    let whole = data.len() / ALIGNED_UNIT;
    let mut out = Vec::with_capacity(data.len());
    for i in 0..whole {
        let unit = &data[i * ALIGNED_UNIT..(i + 1) * ALIGNED_UNIT];
        out.extend_from_slice(&per_unit(unit)?);
    }
    let tail = &data[whole * ALIGNED_UNIT..];
    out.extend_from_slice(tail);
    Ok((out, tail.len()))
}

/// Decrypt a whole `.m2ts` payload: every complete Aligned Unit in `data`.
///
/// Returns the plaintext and how many trailing bytes were NOT decrypted; the
/// tail contract is `decrypt_stream_with`'s, stated there once.
pub fn decrypt_stream(unit_key: &[u8], data: &[u8]) -> Result<(Vec<u8>, usize), AacsError> {
    decrypt_stream_with(data, |unit| decrypt_unit(unit_key, unit))
}

/// Fraction of source-packet positions in a unit that carry a TS sync byte.
pub(crate) fn ts_sync_ratio(unit: &[u8]) -> f64 {
    let (mut hits, mut total) = (0u32, 0u32);
    for k in 0..(ALIGNED_UNIT / SOURCE_PACKET) {
        let pos = k * SOURCE_PACKET + 4;
        if pos < unit.len() {
            total += 1;
            if unit[pos] == TS_SYNC {
                hits += 1;
            }
        }
    }
    if total == 0 {
        0.0
    } else {
        f64::from(hits) / f64::from(total)
    }
}

/// The result of testing a unit key against an encrypted unit.
///
/// Carries the evidence (sync ratios) and the yes/no, and **nothing derived from
/// the content itself** — by construction there is no field here that could hold
/// decrypted video.
#[derive(Clone, Debug, serde::Serialize)]
pub struct KeyVerdict {
    /// Did decryption produce valid TS (sync ratio >= 0.9)?
    pub correct: bool,
    /// Sync-byte fraction after decrypting; ~1.0 for a right key.
    pub decrypted_sync_ratio: f64,
    /// Sync-byte fraction before, i.e. in the ciphertext.
    pub encrypted_sync_ratio: f64,
    /// The evidence, worded so a wrong key names what it ruled out.
    pub reason: String,
}

/// Decrypt one unit internally and report ONLY whether the key is correct.
///
/// This is the "does the VUK decrypt the video" test, drawn so that it cannot
/// become "produce the video": the plaintext is computed, measured, and dropped
/// inside this function. A correct key turns the unit into valid TS (interior
/// sync ~100 %); a wrong key leaves noise (~0 %, the same as the still-encrypted
/// input).
pub fn validate_unit_key(unit_key: &[u8], encrypted_unit: &[u8]) -> Result<KeyVerdict, AacsError> {
    // A clear unit reads as valid TS under ANY key, so it can prove nothing.
    if !unit_is_encrypted(encrypted_unit) {
        return Err(AacsError::Structure(
            "this Aligned Unit is not encrypted (its copy-permission bits are clear), so it \
             cannot prove a key -- sample an encrypted unit"
                .into(),
        ));
    }
    let before = ts_sync_ratio(encrypted_unit);
    let plain = decrypt_aligned_unit(unit_key, encrypted_unit)?;
    let after = ts_sync_ratio(&plain);
    // `plain` is dropped here; nothing returns it.
    drop(plain);
    let correct = after >= 0.9;
    let reason = if correct {
        format!(
            "decryption produced valid MPEG-2 TS: the sync byte 0x47 appears at {:.0}% of \
             source-packet positions, up from {:.0}% in the ciphertext. The unit key is \
             correct.",
            after * 100.0,
            before * 100.0
        )
    } else {
        format!(
            "decryption did not yield TS structure ({:.0}% sync, vs {:.0}% in the \
             ciphertext); the unit key is wrong, or a constant (IV / block-key direction) \
             does not match this disc.",
            after * 100.0,
            before * 100.0
        )
    };
    Ok(KeyVerdict {
        correct,
        decrypted_sync_ratio: after,
        encrypted_sync_ratio: before,
        reason,
    })
}

/// Emit a standard libaacs `keydb.cfg` entry for a disc.
///
/// This produces **interoperability metadata** — the same line shape libaacs
/// reads — for a disc the user owns. It contains the VUK (an input the user
/// already holds or has derived) and public media information; it is not a
/// device key and unlocks nothing else.
pub fn format_keydb_entry(
    title: &str,
    vuk: &[u8],
    disc_id: Option<&[u8]>,
    comment: &str,
) -> String {
    let mut lines = Vec::new();
    if !comment.is_empty() {
        lines.push(format!("; {comment}"));
    }
    lines.push(format!("| \"{title}\""));
    let idhex = match disc_id {
        Some(d) => hex(d).to_uppercase(),
        None => "00".repeat(20),
    };
    lines.push(format!("  {idhex} | V | {}", hex(vuk).to_uppercase()));
    lines.join("\n") + "\n"
}

/// Everything known about one disc, as a **single-line keydb entry** — the
/// FindVUK / aacskeys dialect, which is the one that can carry every field.
///
/// ```text
/// 0x<disc id> = <title> | D | <date> | M | 0x<media key> | I | 0x<volume id>
///                       | V | 0x<vuk> | U | 1-0x<unit key> ; <note>
/// ```
///
/// The block dialect (`| "Title"` then a `V` line) can only carry the VUK, so a
/// disc whose Media Key and Volume ID were also recovered would lose them on the
/// way out. This one keeps everything, which is the point: what is emitted
/// should be everything that was learned.
#[allow(clippy::too_many_arguments)]
pub fn format_keydb_entry_full(
    disc_id: &[u8],
    title: &str,
    date: Option<(u32, u32, u32)>,
    media_key: Option<&[u8]>,
    volume_id: Option<&[u8]>,
    vuk: Option<&[u8]>,
    unit_keys: &[Vec<u8>],
    note: &str,
) -> String {
    let up = |b: &[u8]| hex(b).to_uppercase();
    let mut line = format!("0x{} = {title}", up(disc_id));
    if let Some((y, m, d)) = date {
        line.push_str(&format!(" | D | {y:04}-{m:02}-{d:02}"));
    }
    if let Some(k) = media_key {
        line.push_str(&format!(" | M | 0x{}", up(k)));
    }
    if let Some(v) = volume_id {
        line.push_str(&format!(" | I | 0x{}", up(v)));
    }
    if let Some(v) = vuk {
        line.push_str(&format!(" | V | 0x{}", up(v)));
    }
    for (i, k) in unit_keys.iter().enumerate() {
        line.push_str(&format!(" | U | {}-0x{}", i + 1, up(k)));
    }
    if !note.is_empty() {
        line.push_str(&format!(" ; {note}"));
    }
    line.push('\n');
    line
}
