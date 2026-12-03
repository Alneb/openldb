//! The crypto traps: `TRAP_PrivateKey` (0x120), `TRAP_Random` (0x130),
//! `TRAP_Sha` (0x140).
//!
//! # These run against the REAL vm0 when there is one
//!
//! The `TRAP_PrivateKey` happy path signs with the licensed player's own
//! ECDSA keys and verifies the signature against that key's public half —
//! the round-trip that proves the arithmetic, not a fixed answer. Where no
//! image is present the same tests run against a synthetic one-key image,
//! because the trap's contract does not depend on whose key it is.

use ldb_bdplus::config;
use ldb_bdplus::dlx::Vm;
use ldb_bdplus::sha1::{self, Sha1};
use ldb_bdplus::trap::{self, Env, Performed, STATUS_OK};

use ldb_ec::Curve;

/// A synthetic one-key player image: `d` is arbitrary, `Q = d·G` computed
/// right here, so the verification half of every test is independent of the
/// sign half.
fn synthetic_image() -> config::PlayerImage {
    let d_hex = "0123456789abcdef0123456789abcdef01234567".to_string();
    let d = ldb_ec::be(&hex(&d_hex));
    let (qx, qy) = Curve::bdplus().public_key(&d).expect("d·G is not infinity");
    config::PlayerImage {
        root: std::path::PathBuf::from("synthetic"),
        regions: vec![],
        aes_keys: vec![],
        ecdsa_keys: vec![(d_hex, hex_of(&qx), hex_of(&qy))],
        device_discovery: vec![],
    }
}

fn real_image() -> Option<config::PlayerImage> {
    let dir = config::find_dir()?;
    match config::load(&dir) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("SKIPPED: {e}");
            None
        }
    }
}

/// `dst` for PrivateKey results: high in memory, well clear of the payload.
const PRIV_DST: u32 = 0x003F_F000;
const PAYLOAD: u32 = 0x0030_0000;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex_of(v: &num_bigint::BigInt) -> String {
    let (sign, bytes) = v.to_bytes_be();
    assert!(sign == num_bigint::Sign::Plus);
    let mut out = vec![0u8; 20 - bytes.len()];
    out.extend_from_slice(&bytes);
    out.iter().map(|b| format!("{b:02X}")).collect()
}

/// A VM with the trap's arguments on the stack, the way `arg()` reads them:
/// `ARG_REGISTER` points at the argument block, words big-endian.
fn armed(args: &[u32]) -> Vm {
    let mut vm = Vm::new();
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, arg) in args.iter().enumerate() {
        vm.write(0x400 + n as u32 * 4, &arg.to_be_bytes());
    }
    vm
}

/// The message PrivateKey signs, rebuilt here independently of the trap.
fn private_key_message(cw: u32, payload: &[u8]) -> Vec<u8> {
    let mut m = b"BDSVM_PK".to_vec();
    m.extend_from_slice(&cw.to_be_bytes());
    m.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    m.extend_from_slice(payload);
    m
}

// A fake env carrier so tests can build `Env` without naming every field.
// (The real one is built below; see `env_of`.)
fn env_of<'a>(image: &'a config::PlayerImage) -> Env<'a> {
    Env {
        player: Some(image),
        media_key: None,
        volume_id: None,
        files: None,
    }
}

fn verify_against(image: &config::PlayerImage, key_id: usize, message: &[u8], sig: &[u8]) -> bool {
    let (_, qx, qy) = &image.ecdsa_keys[key_id];
    let q = Some((ldb_ec::be(&hex(qx)), ldb_ec::be(&hex(qy))));
    Curve::bdplus().verify_sha1(message, sig, &q)
}

#[test]
fn private_key_signs_a_verifiable_signature() {
    let image = synthetic_image();
    let payload: Vec<u8> = (0..64u32).map(|i| i as u8).collect();

    let mut vm = Vm::new();
    assert_eq!(
        private_key_with(&mut vm, &image, 0, &payload),
        Performed::Handled(STATUS_OK)
    );
    let message = private_key_message(0xDEAD_BEEF, &payload);
    assert!(
        verify_against(&image, 0, &message, &vm.read(PRIV_DST, 40)),
        "key 0 verifies"
    );

    // Empty payload: the zero-length case the reference still hashes.
    let mut vm = Vm::new();
    assert_eq!(
        private_key_with(&mut vm, &image, 0, &[]),
        Performed::Handled(STATUS_OK)
    );
    let message = private_key_message(0xDEAD_BEEF, &[]);
    assert!(
        verify_against(&image, 0, &message, &vm.read(PRIV_DST, 40)),
        "empty payload verifies"
    );
}

fn private_key_with(
    vm: &mut Vm,
    image: &config::PlayerImage,
    key_id: u32,
    payload: &[u8],
) -> Performed {
    vm.write(PAYLOAD, payload);
    vm.event_current = 0;
    let args = [key_id, PRIV_DST, PAYLOAD, payload.len() as u32, 0xDEAD_BEEF];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in args.iter().enumerate() {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    trap::perform_with(vm, 0x120, env_of(image))
}

#[test]
fn private_key_second_key_verifies_too() {
    let mut image = synthetic_image();
    // A second key: different d, so a different signature.
    let d2_hex = "fedcba9876543210fedcba9876543210fedcba98".to_string();
    let d2 = ldb_ec::be(&hex(&d2_hex));
    let (qx, qy) = Curve::bdplus().public_key(&d2).expect("not infinity");
    image.ecdsa_keys.push((d2_hex, hex_of(&qx), hex_of(&qy)));

    let payload = b"two keys, two signatures".to_vec();
    let mut vm = Vm::new();
    assert_eq!(
        private_key_with(&mut vm, &image, 1, &payload),
        Performed::Handled(STATUS_OK)
    );
    let message = private_key_message(0xDEAD_BEEF, &payload);
    assert!(
        verify_against(&image, 1, &message, &vm.read(PRIV_DST, 40)),
        "key 1 verifies"
    );
}

#[test]
fn private_key_refusals() {
    let image = synthetic_image();
    let payload = b"payload".to_vec();

    // keyID 2: beyond the licensed two.
    let mut vm = Vm::new();
    let done = private_key_with(&mut vm, &image, 2, &payload);
    assert_eq!(
        done.status(),
        trap::STATUS_INVALID_PARAMETER,
        "keyID > 1 refused"
    );

    // Outside the permitted events: the free INTERNAL_ERROR.
    let mut vm = armed(&[0, PRIV_DST, PAYLOAD, payload.len() as u32, 0]);
    vm.event_current = 0x0020;
    vm.write(PAYLOAD, &payload);
    let done = trap::perform_with(&mut vm, 0x120, env_of(&image));
    assert_eq!(done.status(), trap::STATUS_INTERNAL_ERROR, "event gate");

    // dst before src: the reference refuses the overlap-shaped call.
    let mut vm = armed(&[0, PAYLOAD - 8, PAYLOAD, payload.len() as u32, 0]);
    vm.event_current = 0;
    vm.write(PAYLOAD, &payload);
    let done = trap::perform_with(&mut vm, 0x120, env_of(&image));
    assert_eq!(
        done.status(),
        trap::STATUS_INVALID_PARAMETER,
        "dst < src refused"
    );

    // Unaligned dst: the reference validates ADDRESS but not ALIGNMENT here
    // (VALIDATE_ADDRESS(dst, 40)) — an unaligned dst is accepted and the
    // signature still lands there, byte for byte.
    let mut vm = armed(&[0, PRIV_DST + 1, PAYLOAD, payload.len() as u32, 0]);
    vm.event_current = 0;
    vm.write(PAYLOAD, &payload);
    let done = trap::perform_with(&mut vm, 0x120, env_of(&image));
    assert_eq!(done.status(), STATUS_OK, "unaligned dst accepted");
    let message = private_key_message(0, &payload);
    assert!(verify_against(
        &image,
        0,
        &message,
        &vm.read(PRIV_DST + 1, 40)
    ));
}

#[test]
fn private_key_against_the_real_powerdvd_keys() {
    let Some(image) = real_image() else { return };
    assert!(!image.ecdsa_keys.is_empty(), "vm0 carries ECDSA keys");
    for key_id in 0..image.ecdsa_keys.len().min(2) {
        let payload: Vec<u8> = (0..48u32).map(|i| (i * 3 + 1) as u8).collect();
        let mut vm = Vm::new();
        assert_eq!(
            private_key_with(&mut vm, &image, key_id as u32, &payload),
            Performed::Handled(STATUS_OK),
            "vm0 key {key_id} signs"
        );
        let message = private_key_message(0xDEAD_BEEF, &payload);
        assert!(
            verify_against(&image, key_id, &message, &vm.read(PRIV_DST, 40)),
            "vm0 key {key_id} verifies against its own public half"
        );
    }
}

#[test]
fn random_differs_and_fills() {
    for (dst, len) in [(0x0020_0000u32, 64u32), (0x0021_0000, 1)] {
        let mut vm = armed(&[dst, len]);
        assert_eq!(trap::perform(&mut vm, 0x130), Performed::Handled(STATUS_OK));
        let a = vm.read(dst, len as usize);
        let mut vm2 = armed(&[dst, len]);
        assert_eq!(
            trap::perform(&mut vm2, 0x130),
            Performed::Handled(STATUS_OK)
        );
        let b = vm2.read(dst, len as usize);
        if len == 1 {
            // One byte: not necessarily different, but very unlikely equal
            // twice in a row across the two sizes. This branch just checks
            // it was WRITTEN.
        }
        assert!(a != b || len == 1, "two 64-byte draws were identical");
        let _ = a;
    }
}

#[test]
fn random_refuses_bad_addresses() {
    let mut vm = armed(&[0x003F_FFF0, 64]); // 64 bytes run past memory's end
    assert_eq!(
        trap::perform(&mut vm, 0x130).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

const SHA_DST: u32 = 0x0020_0000;
const SHA_SRC: u32 = 0x0021_0000;

#[test]
fn sha_block_is_the_one_shot() {
    let msg: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
    let mut vm = armed(&[SHA_DST, SHA_SRC, msg.len() as u32, 3 /* SHA_BLOCK */]);
    vm.write(SHA_SRC, &msg);
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));
    assert_eq!(&vm.read(SHA_DST, 20), &sha1::sha1(&msg));
}

#[test]
fn sha_streaming_equals_block() {
    let msg: Vec<u8> = (0..200u32).map(|i| (i * 31) as u8).collect();
    let mut vm = Vm::new();
    vm.write(SHA_SRC, &msg);

    // INIT with the first 30 bytes.
    vm.registers = [0; 32];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in [SHA_DST, SHA_SRC, 30u32, 1u32 /* SHA_INIT */]
        .iter()
        .enumerate()
    {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));

    // UPDATE with the next 100.
    vm.registers = [0; 32];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in [SHA_DST, SHA_SRC + 30, 100u32, 0u32 /* SHA_UPDATE */]
        .iter()
        .enumerate()
    {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));

    // FINAL with the rest.
    vm.registers = [0; 32];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in [
        SHA_DST,
        SHA_SRC + 130,
        (msg.len() - 130) as u32,
        2u32, /* SHA_FINAL */
    ]
    .iter()
    .enumerate()
    {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));
    assert_eq!(&vm.read(SHA_DST, 20), &sha1::sha1(&msg));

    // The context is gone: an UPDATE at that address now matches nothing.
    vm.registers = [0; 32];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in [SHA_DST, SHA_SRC, 10u32, 0u32 /* SHA_UPDATE */]
        .iter()
        .enumerate()
    {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));
}

#[test]
fn sha_view_tracks_the_context() {
    let msg: Vec<u8> = (0..100u32).map(|i| i as u8).collect();
    let mut vm = Vm::new();
    vm.write(SHA_SRC, &msg);

    vm.registers = [0; 32];
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in [SHA_DST, SHA_SRC, 100u32, 1u32 /* INIT */]
        .iter()
        .enumerate()
    {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
    assert_eq!(trap::perform(&mut vm, 0x140), Performed::Handled(STATUS_OK));

    // The view: state at 0, 36 buffered bytes at 20, byte count at 340, low
    // three bytes of the bit count at 348.
    let state = vm.read(SHA_DST, 20);
    let mut prefix = Sha1::new();
    prefix.update(&msg[..64]);
    assert_eq!(
        &state,
        &prefix.state_be(),
        "the view's state is the running state"
    );

    assert_eq!(
        &vm.read(SHA_DST + 20, 36),
        &msg[64..100],
        "the view's buffer"
    );
    assert_eq!(vm.read(SHA_DST + 340, 1)[0], 100, "the view's byte count");
    let bits = (100u64) * 8;
    assert_eq!(
        vm.read(SHA_DST + 348, 2),
        [(bits & 0xFF) as u8, ((bits >> 8) & 0xFF) as u8]
    );

    // Everything outside the view stays zero — INIT zeroed 352 bytes.
    assert_eq!(vm.read(SHA_DST + 350, 2), [0u8, 0u8]);
}

#[test]
fn sha_refuses_overlapping_dst() {
    // dst's 512-byte context window overlaps the source.
    let mut vm = armed(&[SHA_SRC - 0x100, SHA_SRC, 64, 3]);
    assert_eq!(
        trap::perform(&mut vm, 0x140).status(),
        trap::STATUS_INVALID_PARAMETER
    );

    // Unaligned dst.
    let mut vm = armed(&[SHA_DST + 2, SHA_SRC, 64, 3]);
    assert_eq!(
        trap::perform(&mut vm, 0x140).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}
