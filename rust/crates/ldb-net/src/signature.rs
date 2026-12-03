//! ECDSA verification of an SDF container, reimplemented from `makemkvcon`.
//!
//! Transcribed from `FUN_008308e0` (the second ECDSA verify site, `0x830d6e`;
//! the other, `0x69616e`, is the licence check and is a different key). The
//! function builds the curve from decimal string constants with
//! `BN_dec2bn`/`EC_GROUP_new_curve_GFp`, loads a public key from two 20-byte
//! literals in `.rodata`, and calls `ECDSA_do_verify_rs(digest, 20, r, s, key)`.
//!
//! # Why this can be stated as fact
//!
//! It is not a plausible reading — it **verifies real containers**: both the
//! server's current `sdf.dat.gz` payload (version 156, 1013 records) and the
//! copy cached in `~/.MakeMKV/fw/sdf.bin` (version 166, 1032 records) pass.
//! Two independently-sourced files, two different versions, one implementation.
//! A wrong curve, a wrong key, a wrong digest range or a wrong signature offset
//! would each fail on both.
//!
//! # The curve
//!
//! A **custom 160-bit prime curve**, not any of the named NIST/SEC ones, with
//! `a = -3` and cofactor 1. The parameters are MakeMKV's own; they are public
//! constants sitting in a shipped binary, and they are *verification* material
//! — a public key verifies signatures and cannot make them.
//!
//! # Layout of the signed container
//!
//! ```text
//!   0x00  "SDF0"
//!   0x08  u32 be  record count
//!   0x0c  u32 be  top bit set; low 24 bits x 0x10 = size of the blob area
//!   0x10  u16 be  a second count, <= record count
//!
//!   table  = 0x20 + count * 0x30
//!   sig_at = table + blob_area
//!
//!   sig_at + 0x00  u32 be  0x0100000a   (byte 1 x 4 = 0x28 = len(r) + len(s))
//!   sig_at + 0x04  20 bytes  r
//!   sig_at + 0x18  20 bytes  s
//! ```
//!
//! **The digest is SHA-1 over `[0 .. sig_at]`** — everything before the
//! signature block, which is what leaves 560 trailing bytes unsigned in both
//! files.
//!
//! # The second signature, and which one MakeMKV actually checks
//!
//! Those 560 bytes hold more than the 44 the ECDSA block needs. Read from
//! 1.18.4's loader (`0x825ce0` -> `0x825f40`):
//!
//! ```text
//!   sig_at + 0x2c  u32 le  0x80000001, bits 18..19 ignored
//!   sig_at + 0x30  512 bytes, little-endian  RSA-4096 signature
//! ```
//!
//! When the block is at least 0x230 bytes and that marker is present, 1.18.4
//! checks **only the RSA signature** (`0x826d50`) and never looks at r and s;
//! otherwise it falls back to ECDSA (`0x827000`). The RSA check is two
//! Montgomery multiplications -- `s*s`, then `*s` -- with no conversion in or
//! out, so what it recovers is `s^3 * R^-2 mod n`, and it must read:
//!
//! ```text
//!   0x000  SHA-1 of [0 .. sig_at]            (the same digest ECDSA signs)
//!   0x014  "ScriptKiddieSignatureForSDF.BIN\0"
//!   0x034  ff ff
//!   0x036  2 bytes the check does not read
//!   0x038  ff .. ff
//!   0x1fc  ff ff ff 01
//! ```
//!
//! [`verify`] demands **both** where both are present, which is stricter than
//! either version of MakeMKV and is what every real container satisfies.

use ldb_ec::{Curve, SIG_BYTES};
use num_bigint::{BigInt, BigUint};
use sha1::{Digest, Sha1};

use crate::rsa_modulus::MODULUS_LE;

// The curve itself now lives in [`ldb_ec`], because it is not MakeMKV's: it is
// the **AACS LA's** curve, which `keydb.cfg`'s own host key pair proves --
// `HOST_PRIV_KEY * G` computed on it lands exactly on the public key inside
// `HOST_CERT`. The same arithmetic is what a compliant drive's authentication
// needs, and one copy of five 48-digit constants is one chance to mistype them
// instead of two.

/// MakeMKV's public key, from `.rodata` at `0x402e10` / `0x402e24` (1.17.6).
pub const QX_HEX: &str = "4b2cca22b1d7dd96d520f8b8359d22d49994127b";
/// MakeMKV's public key y-coordinate (`.rodata` `0x402e24`, 1.17.6).
pub const QY_HEX: &str = "55e4cce22f30a1f140353e2b387429de8df79c79";

/// The word at the start of the signature block in every observed container.
const SIG_HEADER: u32 = 0x0100_000a;
const SIG_BLOCK_LEN: usize = 4 + 20 + 20;

/// The RSA half of the block: marker word, then the signature.
const RSA_BLOCK_LEN: usize = 0x230;
const RSA_MARKER_AT: usize = 0x2c;
const RSA_MARKER: u32 = 0x8000_0001;
/// Bits 18..19 of the marker are masked off before the compare.
const RSA_MARKER_MASK: u32 = 0xfff3_ffff;
const RSA_SIG_AT: usize = 0x30;
const RSA_BYTES: usize = 512;
const RSA_BITS: u64 = 4096;
/// What follows the digest in the recovered message, NUL included.
const RSA_LABEL: &[u8; 32] = b"ScriptKiddieSignatureForSDF.BIN\0";

/// Which signatures a container carried. A container with the RSA block has
/// passed both; there is no variant for "RSA present, not checked".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedBy {
    /// Only r and s: the block ends before the RSA marker, or has none.
    Ecdsa,
    /// The form 1.18.4 reads: both signatures present, both verified.
    EcdsaAndRsa,
}

impl SignedBy {
    /// What was actually checked, for a report.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Ecdsa => "ECDSA",
            Self::EcdsaAndRsa => "ECDSA and RSA-4096",
        }
    }
}

/// Why a container failed to verify.
///
/// Structural problems are distinguished from a bad signature, because they
/// mean completely different things: the first says the bytes are not a
/// container of this shape, the second says they are but have been altered.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    /// The file does not begin with `SDF0`.
    NotSdf0,
    /// Fewer bytes than the header (or signature block) needs.
    TooShort {
        /// Bytes required.
        need: usize,
        /// Bytes present.
        have: usize,
    },
    /// The signature block is not where the header says, or is malformed.
    BadSignatureBlock {
        /// Offset the header pointed at.
        at: usize,
        /// The word found there.
        header: u32,
    },
    /// Well-formed, correctly located, and does not verify.
    BadSignature,
    /// The ECDSA signature holds but the RSA one -- the one 1.18.4 reads -- does not.
    BadRsaSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSdf0 => write!(f, "does not start with SDF0"),
            Self::TooShort { need, have } => {
                write!(f, "container declares {need} bytes but only {have} present")
            }
            Self::BadSignatureBlock { at, header } => write!(
                f,
                "signature block at {at} has header 0x{header:08x}, expected 0x{SIG_HEADER:08x}"
            ),
            Self::BadSignature => write!(f, "SIGNATURE DOES NOT VERIFY -- the container is not authentic"),
            Self::BadRsaSignature => write!(
                f,
                "RSA SIGNATURE DOES NOT VERIFY -- the ECDSA one does, but MakeMKV would refuse this container"
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

/// A container whose signature has been checked against MakeMKV's public key.
///
/// The only way to obtain one is [`verify`], so a value of this type is
/// evidence rather than a claim: a function taking `Verified` cannot be handed
/// unchecked bytes by mistake.
#[derive(Debug)]
pub struct Verified {
    /// Container version — the `u32` at offset 4. 166 locally, 156 on the server.
    pub version: u32,
    /// Record count from the header.
    pub records: u32,
    /// Where the signature block starts; also the length of the signed prefix.
    pub signed_len: usize,
    /// Which signatures were checked.
    pub signed_by: SignedBy,
}

/// One Montgomery multiplication as `0x826d50` does it: `a*b*R^-1`, **not**
/// reduced, refused when its top word reaches the modulus's.
fn montgomery(a: &BigUint, b: &BigUint, n: &BigUint, n_neg_inv: &BigUint) -> Option<BigUint> {
    let low = |v: &BigUint| v % (BigUint::from(1u8) << RSA_BITS);
    let t = a * b;
    let m = low(&(low(&t) * n_neg_inv));
    let out = (t + m * n) >> RSA_BITS;
    ((&out >> (RSA_BITS - 32)) < (n >> (RSA_BITS - 32))).then_some(out)
}

/// The RSA check of `0x826d50` against `digest`. `sig` is the 512 raw bytes.
fn rsa_verifies(digest: &[u8], sig: &[u8]) -> bool {
    let n = BigUint::from_bytes_le(&MODULUS_LE);
    let r = BigUint::from(1u8) << RSA_BITS;
    let Some(inv) = n.modinv(&r) else {
        return false;
    };
    let n_neg_inv = &r - inv;
    let s = BigUint::from_bytes_le(sig);
    let Some(m) =
        montgomery(&s, &s, &n, &n_neg_inv).and_then(|sq| montgomery(&sq, &s, &n, &n_neg_inv))
    else {
        return false;
    };
    let mut msg = m.to_bytes_le();
    msg.resize(RSA_BYTES, 0);
    // 0x36..0x38 is skipped on purpose: the binary never reads those two bytes.
    msg[..20] == *digest
        && msg[0x14..0x34] == *RSA_LABEL
        && msg[0x34..0x36] == [0xff; 2]
        && msg[0x38..0x1fc].iter().all(|&b| b == 0xff)
        && msg[0x1fc..] == [0xff, 0xff, 0xff, 0x01]
}

/// The RSA signature bytes, when the block is long enough and carries the marker.
fn rsa_block(block: &[u8]) -> Option<&[u8]> {
    if block.len() < RSA_BLOCK_LEN {
        return None;
    }
    let marker = u32::from_le_bytes(block[RSA_MARKER_AT..RSA_MARKER_AT + 4].try_into().unwrap());
    (marker & RSA_MARKER_MASK == RSA_MARKER).then(|| &block[RSA_SIG_AT..RSA_SIG_AT + RSA_BYTES])
}

fn be32(d: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(d[at..at + 4].try_into().unwrap())
}

/// Affine point; `None` is the point at infinity.
pub fn verify(data: &[u8]) -> Result<Verified, VerifyError> {
    if data.len() < 0x20 {
        return Err(VerifyError::TooShort {
            need: 0x20,
            have: data.len(),
        });
    }
    if &data[0..4] != b"SDF0" {
        return Err(VerifyError::NotSdf0);
    }
    let version = be32(data, 4);
    let records = be32(data, 8);
    let table = records as usize * 0x30 + 0x20;
    // Top bit set marks the field; the low 24 bits count 16-byte units.
    let blob = (be32(data, 12) & 0x00ff_ffff) as usize * 0x10;
    let sig_at = table + blob;
    if data.len() < sig_at + SIG_BLOCK_LEN {
        return Err(VerifyError::TooShort {
            need: sig_at + SIG_BLOCK_LEN,
            have: data.len(),
        });
    }
    let header = be32(data, sig_at);
    if header != SIG_HEADER {
        return Err(VerifyError::BadSignatureBlock { at: sig_at, header });
    }

    let curve = Curve::aacs();
    let q = Some((
        BigInt::parse_bytes(QX_HEX.as_bytes(), 16).unwrap(),
        BigInt::parse_bytes(QY_HEX.as_bytes(), 16).unwrap(),
    ));

    // SHA-1 over everything before the signature block, verified against
    // MakeMKV's key on the AACS curve. `verify_sha1` range-checks r and s
    // itself, so a degenerate signature is refused before any arithmetic.
    if !curve.verify_sha1(
        &data[..sig_at],
        &data[sig_at + 4..sig_at + 4 + SIG_BYTES],
        &q,
    ) {
        return Err(VerifyError::BadSignature);
    }
    let signed_by = match rsa_block(&data[sig_at..]) {
        None => SignedBy::Ecdsa,
        Some(sig) if rsa_verifies(&Sha1::digest(&data[..sig_at]), sig) => SignedBy::EcdsaAndRsa,
        Some(_) => return Err(VerifyError::BadRsaSignature),
    };
    Ok(Verified {
        version,
        records,
        signed_len: sig_at,
        signed_by,
    })
}

#[cfg(test)]
mod tests {
    // The curve's own constants are pinned by `ldb-ec`'s `tests/curve.rs`, which
    // is where they live now. What is still this module's to prove is the
    // CONTAINER layout -- where the signature block sits and what is signed --
    // and that is what `tests/signature.rs` does against the two real files.
}
