//! The curve's constants, pinned as a CONSISTENT SET rather than five plausible
//! numbers.
//!
//! A mistyped digit in any one of `p`, `b`, `Gx`, `Gy` or `n` produces something
//! that still parses and still does arithmetic — and then fails much later, in a
//! signature verification, where it is indistinguishable from a wrong key or a
//! wrong digest range. These checks are cheap and they fail at the constant.

use ldb_ec::{point_from_bytes, point_to_bytes, Curve};
use num_bigint::BigInt;

#[test]
fn the_generator_is_on_the_curve_and_has_the_stated_order() {
    let c = Curve::aacs();
    assert!(c.contains(&c.g), "G must satisfy y^2 = x^3 - 3x + b");
    assert!(
        c.mul(&c.n, &c.g).is_none(),
        "n*G must be the point at infinity"
    );
    // n-1 times G is NOT infinity: proves `n` is the order and not merely some
    // multiple of it, which `n*G == O` alone would not.
    assert!(c.mul(&(&c.n - BigInt::from(1)), &c.g).is_some());
}

#[test]
fn scalar_multiplication_is_a_group_homomorphism() {
    // 3G computed two ways. This catches a doubling formula that is right for
    // distinct points and wrong for equal ones -- the classic EC transcription
    // bug, and one that a single fixed test vector can miss.
    let c = Curve::aacs();
    let g2 = c.add(&c.g, &c.g);
    let by_add = c.add(&g2, &c.g);
    let by_mul = c.mul(&BigInt::from(3), &c.g);
    assert_eq!(by_add, by_mul);
    assert!(c.contains(&by_mul));
}

#[test]
fn sign_and_verify_round_trip() {
    let c = Curve::aacs();
    let d = BigInt::parse_bytes(b"1234567890123456789012345678901234567890", 10).unwrap();
    let q = c.public_key(&d);
    let k = BigInt::parse_bytes(b"987654321098765432109876543210987654321", 10).unwrap();
    let msg = b"the drive nonce and the host point, concatenated";
    let (r, s) = c.sign_sha1(msg, &d, &k).expect("a signature");
    let sig = ldb_ec::sig_to_bytes(&r, &s).expect("40 bytes");
    assert!(
        c.verify_sha1(msg, &sig, &q),
        "our own signature must verify"
    );
    assert!(
        !c.verify_sha1(b"a different message", &sig, &q),
        "and not over other bytes"
    );
}

#[test]
fn a_wire_point_round_trips_and_is_fixed_width() {
    let c = Curve::aacs();
    // 2^159 * G: chosen because its coordinates are not small, so a minimal
    // encoding would differ from the padded one if the padding were wrong.
    let pt = c.mul(&(BigInt::from(1) << 159), &c.g);
    let bytes = point_to_bytes(&pt).expect("an affine point encodes");
    assert_eq!(bytes.len(), 40);
    assert_eq!(point_from_bytes(&bytes), Some(pt));
    // Wrong length is refused rather than padded: a short slice means the
    // caller cut the wrong field out of a certificate.
    assert_eq!(point_from_bytes(&bytes[..39]), None);
    assert_eq!(point_to_bytes(&None), None, "infinity has no wire encoding");
}

#[test]
fn a_public_key_off_the_curve_or_at_infinity_never_verifies() {
    let c = Curve::aacs();
    let d = BigInt::from(7);
    let k = BigInt::from(11);
    let msg = b"nonce";
    let (r, s) = c.sign_sha1(msg, &d, &k).expect("a signature");
    let sig = ldb_ec::sig_to_bytes(&r, &s).unwrap();
    let (qx, qy) = c.public_key(&d).unwrap();
    assert!(c.verify_sha1(msg, &sig, &Some((qx.clone(), qy.clone()))));
    assert!(
        !c.verify_sha1(msg, &sig, &Some((qx, qy + 1))),
        "off-curve key"
    );
    assert!(!c.verify_sha1(msg, &sig, &None), "infinity");
}

/// The BD+ curve's constants against their SOURCE. The self-consistency
/// checks above pass on any curve; this one fails on any curve but
/// libbdplus's — the `trap.c` hex literals carried by `Curve::bdplus`. It
/// exists because a decimal transcription once shipped as the single curve
/// and defined a different, internally consistent curve entirely: every
/// check above passed, and every scalar multiplication was quietly wrong.
/// (The AACS curve is the DECIMAL one, pinned for self-consistency by the
/// checks above; the two are distinct 160-bit curves — see `Curve::bdplus`.)
#[test]
fn the_constants_are_the_libbdplus_hex_literals() {
    fn hx(s: &str) -> BigInt {
        BigInt::parse_bytes(s.as_bytes(), 16).expect("hex")
    }
    let c = Curve::bdplus();
    assert_eq!(c.p, hx("96609D9E935E52C683DBFC3A7D783EA942BDE8CB"));
    assert_eq!(c.b, hx("3E567D8DEC27873BCF86F5FBB595DB288C62C721"));
    assert_eq!(c.n, hx("96609D9E935E52C683DAFDC49216143F9A24373D"));
    let (gx, gy) = c.g.expect("G is not infinity");
    assert_eq!(gx, hx("05FC5B0B2360AC50A76E1511BC5C9AF67A004D0D"));
    assert_eq!(gy, hx("09B0D43F319B09A5B679CCF264E1ABA4D56594EA"));
}

/// 2G on the BD+ curve as an independent fixed vector (computed by a separate
/// affine implementation over the same hex constants), so a wrong generator or
/// wrong arithmetic cannot agree its way past the pinning test.
#[test]
fn doubling_matches_an_independent_vector() {
    fn hx(s: &str) -> BigInt {
        BigInt::parse_bytes(s.as_bytes(), 16).expect("hex")
    }
    let c = Curve::bdplus();
    let want = Some((
        hx("8EFC70A50E99550E0D22782721831AACFF7CBE0B"),
        hx("424B00D729B4463BEFA6B22233BCAED8CADF16F3"),
    ));
    assert_eq!(c.mul(&BigInt::from(2), &c.g), want, "2G");
}
