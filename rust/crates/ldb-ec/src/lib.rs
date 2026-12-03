//! **The 160-bit AACS elliptic curve, and ECDSA over it.**
//!
//! One curve, defined once, because two unrelated-looking things in this project
//! turn out to use it: the signature on MakeMKV's own `sdf.bin` container, and
//! the AACS drive-host authentication that a compliant drive demands before it
//! will discuss a disc.
//!
//! # How we know they are the same curve
//!
//! `docs/NETWORK.md` §7h read the curve out of `makemkvcon`'s `FUN_008308e0`,
//! which builds it from decimal string constants and hands it to
//! `ECDSA_do_verify_rs`. It is not any named NIST/SEC curve, which was recorded
//! as a curiosity.
//!
//! It is the **AACS LA's** curve, and the proof needs no external document:
//! `keydb.cfg` carries a host key pair — `HOST_PRIV_KEY` (20 bytes) and
//! `HOST_CERT` (92 bytes). Computing `d * G` on *this* curve and searching for
//! the resulting 40-byte point inside the certificate finds it at **offset 12**,
//! which is where the AACS host certificate carries its public key. A curve that
//! was merely similar would not reproduce a point that is already written down;
//! the odds of hitting a 40-byte value by accident are 2⁻¹⁶⁰.
//!
//! That is why this crate exists rather than a second copy of the arithmetic
//! living in `ldb-aacs`: the same five constants had to be right in two places,
//! and two copies of a curve are two chances to mistype a 48-digit number.
//!
//! # Scope
//!
//! Deliberately small: point arithmetic, ECDSA sign and verify, and the fixed
//! 20-byte-per-coordinate encoding AACS uses on the wire. **No key material and
//! no certificates** — a certificate is a layout, and layouts belong with the
//! protocol that defines them ([`ldb_aacs::ake`](../ldb_aacs/ake/index.html)).
//!
//! Performance is a non-issue: a disc costs a handful of point multiplications,
//! not one per sector, so plain bigint modular arithmetic is the right trade
//! against pulling in a curve library that does not carry this curve anyway.

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, Signed, Zero};
use sha1::{Digest, Sha1};

/// Field prime. `a` is the literal `-3`; `b`, `G` and `n` follow.
pub const P_DEC: &str = "900812823637587646514106462588455890498729007071";
/// Curve coefficient `b`.
pub const B_DEC: &str = "366394034647231750324370400222002566844354703832";
/// Generator, x then y.
pub const GX_DEC: &str = "264865613959729647018113670854605162895977008838";
/// Generator y-coordinate.
pub const GY_DEC: &str = "51841075954883162510413392745168936296187808697";
/// Group order.
pub const N_DEC: &str = "900812823637587646514106555566573588779770753047";

/// Bytes per coordinate on the wire. AACS writes a point as `x || y`, each
/// **fixed-width and left-padded**, so a coordinate that happens to be short
/// still occupies 20 bytes. Writing it minimally is a silent wire error that
/// only shows up as a signature the far side rejects.
pub const COORD_BYTES: usize = 20;
/// A point on the wire: `x || y`.
pub const POINT_BYTES: usize = 2 * COORD_BYTES;
/// A signature on the wire: `r || s`.
pub const SIG_BYTES: usize = 2 * COORD_BYTES;

/// An affine point, or the point at infinity (`None`).
pub type Point = Option<(BigInt, BigInt)>;

/// The curve's parameters, resolved once from the decimal constants.
///
/// Parsing five decimal strings on every call would be wasteful and, worse,
/// would put five `unwrap`s at every call site. [`Curve::aacs`] and
/// [`Curve::bdplus`] are the only ways to get one, so there is no way to
/// assemble a curve out of mismatched constants.
pub struct Curve {
    /// Field prime `p` (160-bit).
    pub p: BigInt,
    /// Curve coefficient `a` (= p - 3).
    pub a: BigInt,
    /// Curve coefficient `b`.
    pub b: BigInt,
    /// Generator point `G`.
    pub g: Point,
    /// Group order `n`.
    pub n: BigInt,
}

impl Curve {
    /// The AACS curve. Infallible: the constants are literals in this file and
    /// are checked by `tests/curve.rs`, which verifies `G` is on the curve and
    /// that `n·G` is the point at infinity.
    pub fn aacs() -> Curve {
        let p = dec(P_DEC);
        let a = modp(&BigInt::from(-3), &p);
        Curve {
            b: dec(B_DEC),
            g: Some((dec(GX_DEC), dec(GY_DEC))),
            n: dec(N_DEC),
            a,
            p,
        }
    }

    /// The BD+ player curve — libbdplus's `trap.c` (`CA_q`, `CA_b`, `CA_Gx`,
    /// `CA_Gy`, `CA_n`), as hex literals. **Not** the AACS curve: the two are
    /// distinct 160-bit curves, and which one answers is measured, not
    /// assumed — the real `keydb.cfg` host certificate satisfies `d·G == Q`
    /// on the AACS constants only (see `ldb-aacs`'s `ake` test), while the
    /// vm0 player image's own key pair satisfies it on these constants only.
    /// Kept as hex for the same reason the sources keep them as hex: no
    /// transcription between bases to get wrong twice.
    pub fn bdplus() -> Curve {
        let p = hexint("96609D9E935E52C683DBFC3A7D783EA942BDE8CB");
        let a = modp(&BigInt::from(-3), &p);
        Curve {
            b: hexint("3E567D8DEC27873BCF86F5FBB595DB288C62C721"),
            g: Some((
                hexint("05FC5B0B2360AC50A76E1511BC5C9AF67A004D0D"),
                hexint("09B0D43F319B09A5B679CCF264E1ABA4D56594EA"),
            )),
            n: hexint("96609D9E935E52C683DAFDC49216143F9A24373D"),
            a,
            p,
        }
    }

    /// Is this point on the curve? `y² == x³ + ax + b (mod p)`.
    ///
    /// The point at infinity is on every curve, and answering `false` for it
    /// would make an otherwise-valid chain fail at its cheapest check.
    pub fn contains(&self, pt: &Point) -> bool {
        let Some((x, y)) = pt else { return true };
        let lhs = modp(&(y * y), &self.p);
        let rhs = modp(&(x * x * x + &self.a * x + &self.b), &self.p);
        lhs == rhs
    }

    /// `p1 + p2`.
    pub fn add(&self, p1: &Point, p2: &Point) -> Point {
        add(p1, p2, &self.a, &self.p)
    }

    /// `k · pt`, by double-and-add.
    pub fn mul(&self, k: &BigInt, pt: &Point) -> Point {
        mul(k, pt, &self.a, &self.p)
    }

    /// The public key for a private scalar: `d · G`.
    pub fn public_key(&self, d: &BigInt) -> Point {
        self.mul(d, &self.g)
    }

    /// Verify an ECDSA signature over `digest` (the raw hash bytes, not a
    /// message) against public key `q`.
    ///
    /// `r` and `s` are range-checked before any arithmetic: a signature with
    /// `r = 0` is not merely invalid, it makes the verification equation
    /// degenerate, and a check performed afterwards would be a check performed
    /// too late.
    pub fn verify(&self, digest: &[u8], r: &BigInt, s: &BigInt, q: &Point) -> bool {
        if !(r.is_positive() && r < &self.n && s.is_positive() && s < &self.n) {
            return false;
        }
        // A public key at infinity or off the curve verifies nothing; reject it
        // before it reaches the arithmetic.
        if q.is_none() || !self.contains(q) {
            return false;
        }
        let e = truncated(digest, &self.n);
        let w = inv(s, &self.n);
        let u1 = modp(&(&e * &w), &self.n);
        let u2 = modp(&(r * &w), &self.n);
        let pt = self.add(&self.mul(&u1, &self.g), &self.mul(&u2, q));
        match pt {
            None => false,
            Some((x, _)) => modp(&x, &self.n) == *r,
        }
    }

    /// Sign `digest` with private scalar `d` and per-message secret `k`.
    ///
    /// **`k` is the caller's**, and that is deliberate. It must be uniform,
    /// secret and never reused — reusing one across two signatures leaks the
    /// private key outright — and this crate has no business deciding where a
    /// caller's randomness comes from. Returning `None` when the arithmetic
    /// degenerates (`r == 0` or `s == 0`) is the correct answer, not an error:
    /// the fix is a different `k`, which is the caller's to supply.
    pub fn sign(&self, digest: &[u8], d: &BigInt, k: &BigInt) -> Option<(BigInt, BigInt)> {
        let k = modp(k, &self.n);
        if k.is_zero() {
            return None;
        }
        let (x, _) = self.mul(&k, &self.g)?;
        let r = modp(&x, &self.n);
        if r.is_zero() {
            return None;
        }
        let e = truncated(digest, &self.n);
        let s = modp(&(inv(&k, &self.n) * (e + d * &r)), &self.n);
        if s.is_zero() {
            return None;
        }
        Some((r, s))
    }

    /// Sign the SHA-1 of `message`. The digest AACS signs is always SHA-1.
    pub fn sign_sha1(&self, message: &[u8], d: &BigInt, k: &BigInt) -> Option<(BigInt, BigInt)> {
        self.sign(&Sha1::digest(message), d, k)
    }

    /// Verify a signature over the SHA-1 of `message`.
    pub fn verify_sha1(&self, message: &[u8], sig: &[u8], q: &Point) -> bool {
        if sig.len() != SIG_BYTES {
            return false;
        }
        let (r, s) = (be(&sig[..COORD_BYTES]), be(&sig[COORD_BYTES..]));
        self.verify(&Sha1::digest(message), &r, &s, q)
    }
}

/// Read a wire point: 40 bytes, `x || y`, each 20 big-endian bytes.
///
/// Returns `None` for the wrong length rather than padding or truncating —
/// a short buffer here means the caller sliced the wrong field, and quietly
/// interpreting it produces a point that fails verification for a reason that
/// looks like a bad key.
pub fn point_from_bytes(bytes: &[u8]) -> Option<Point> {
    if bytes.len() != POINT_BYTES {
        return None;
    }
    Some(Some((be(&bytes[..COORD_BYTES]), be(&bytes[COORD_BYTES..]))))
}

/// Write a wire point: 40 bytes, `x || y`, each left-padded to 20.
///
/// The point at infinity has no encoding in this protocol, so it is `None`
/// rather than a buffer of zeros that would read as a legitimate point.
pub fn point_to_bytes(pt: &Point) -> Option<[u8; POINT_BYTES]> {
    let (x, y) = pt.as_ref()?;
    let mut out = [0u8; POINT_BYTES];
    put(&mut out[..COORD_BYTES], x)?;
    put(&mut out[COORD_BYTES..], y)?;
    Some(out)
}

/// Write a wire signature: 40 bytes, `r || s`.
pub fn sig_to_bytes(r: &BigInt, s: &BigInt) -> Option<[u8; SIG_BYTES]> {
    let mut out = [0u8; SIG_BYTES];
    put(&mut out[..COORD_BYTES], r)?;
    put(&mut out[COORD_BYTES..], s)?;
    Some(out)
}

/// A big-endian unsigned integer from bytes.
pub fn be(bytes: &[u8]) -> BigInt {
    BigInt::from_biguint(Sign::Plus, BigUint::from_bytes_be(bytes))
}

/// Left-pad a non-negative integer into a fixed-width slot, or `None` if it
/// does not fit. Truncating would produce a valid-looking wrong number.
fn put(slot: &mut [u8], v: &BigInt) -> Option<()> {
    let (sign, bytes) = v.to_bytes_be();
    if sign == Sign::Minus || bytes.len() > slot.len() {
        return None;
    }
    let at = slot.len() - bytes.len();
    slot[at..].copy_from_slice(&bytes);
    Some(())
}

fn dec(s: &str) -> BigInt {
    BigInt::parse_bytes(s.as_bytes(), 10).expect("a decimal literal in this file")
}

/// A hex literal as an integer — the counterpart of [`dec`], and the same
/// story: `parse_bytes` means no `Num` trait import for one call.
fn hexint(s: &str) -> BigInt {
    BigInt::parse_bytes(s.as_bytes(), 16).expect("a hex literal in this file")
}

/// The leftmost `bitlen(n)` bits of the digest, as ECDSA defines `e`.
///
/// SHA-1 and this curve's order are both 160 bits, so nothing is actually
/// shifted off here — but writing the rule instead of the special case is what
/// keeps it correct if a different digest is ever fed in.
fn truncated(digest: &[u8], n: &BigInt) -> BigInt {
    let e = be(digest);
    let excess = (digest.len() as i64) * 8 - (n.bits() as i64);
    if excess > 0 {
        e >> (excess as usize)
    } else {
        e
    }
}

/// `x mod m`, always non-negative. Rust's `%` keeps the sign of the dividend,
/// which is not what modular arithmetic wants.
pub fn modp(x: &BigInt, m: &BigInt) -> BigInt {
    let r = x % m;
    if r.is_negative() {
        r + m
    } else {
        r
    }
}

/// Modular inverse by Fermat's little theorem. `m` is prime for both moduli
/// used here (the field prime and the group order).
fn inv(x: &BigInt, m: &BigInt) -> BigInt {
    x.modpow(&(m - BigInt::from(2)), m)
}

fn add(p1: &Point, p2: &Point, a: &BigInt, p: &BigInt) -> Point {
    match (p1, p2) {
        (None, _) => p2.clone(),
        (_, None) => p1.clone(),
        (Some((x1, y1)), Some((x2, y2))) => {
            if x1 == x2 && modp(&(y1 + y2), p).is_zero() {
                return None;
            }
            let lam = if p1 == p2 {
                let num = modp(&(BigInt::from(3) * x1 * x1 + a), p);
                modp(&(num * inv(&modp(&(BigInt::from(2) * y1), p), p)), p)
            } else {
                let num = modp(&(y2 - y1), p);
                modp(&(num * inv(&modp(&(x2 - x1), p), p)), p)
            };
            let x3 = modp(&(&lam * &lam - x1 - x2), p);
            let y3 = modp(&(lam * (x1 - &x3) - y1), p);
            Some((x3, y3))
        }
    }
}

fn mul(k: &BigInt, pt: &Point, a: &BigInt, p: &BigInt) -> Point {
    let mut acc: Point = None;
    let mut addend = pt.clone();
    let mut k = k.clone();
    while k.is_positive() {
        if (&k & BigInt::one()).is_one() {
            acc = add(&acc, &addend, a, p);
        }
        addend = add(&addend, &addend, a, p);
        k >>= 1;
    }
    acc
}
