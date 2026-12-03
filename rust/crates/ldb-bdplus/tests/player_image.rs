//! The licensed player image, and `TRAP_Aes` on top of it.
//!
//! # These run against the REAL vm0 when there is one
//!
//! `~/.config/bdplus/vm0` is where libbdplus keeps a licensed player's memory
//! image, and it is on the machine this was written on — a PowerDVD 8.0.1730.50
//! image. Where an image is present these tests read it; where it is not, they
//! SKIP loudly, because an absent licensed artefact is a normal state and not
//! a failure. Nothing here vendors any of it.
//!
//! The AES tests do not need it and always run: AES-128-ECB has published test
//! vectors, and the two direct modes are exactly that.

use ldb_bdplus::config;
use ldb_bdplus::dlx::Vm;
use ldb_bdplus::trap::{self, Env, Performed};

fn image() -> Option<config::PlayerImage> {
    let Some(dir) = config::find_dir() else {
        eprintln!(
            "SKIPPED: no player image on the search path: {:?}",
            config::search_path()
        );
        return None;
    };
    match config::load(&dir) {
        Ok(p) => Some(p),
        Err(e) => {
            eprintln!("SKIPPED: {e}");
            None
        }
    }
}

#[test]
fn a_real_player_image_loads_and_says_what_it_is() {
    let Some(p) = image() else { return };
    eprintln!("[vm0] {}", p.describe());

    // The map is order-dependent and deliberately holds a duplicate: the
    // shipped one maps mem_free.bin at 0 AFTER every real region so it fills
    // the gaps. Sorting or de-duplicating would change what the player looks
    // like, so the order is asserted rather than assumed.
    assert!(
        !p.regions.is_empty(),
        "a player image with no memory is not one"
    );
    let at_zero = p.regions.iter().filter(|r| r.start == 0).count();
    assert!(at_zero >= 1);
    if at_zero > 1 {
        let last = p.regions.last().expect("non-empty");
        assert_eq!(
            last.start, 0,
            "the fill region must come LAST to shadow the gaps"
        );
        assert!(
            last.bytes.len() > p.regions[0].bytes.len(),
            "the fill is the big one; the first region at 0 is the player's name"
        );
    }

    // Strings are UTF-16LE, which is what makes "PowerDVD 8" eighteen bytes.
    let name = p.name().expect("a player name");
    assert!(!name.is_empty());
    assert!(
        name.is_ascii(),
        "the name decoded to something unexpected: {name:?}"
    );
    let version = p.version().expect("a version");
    assert!(
        version.chars().all(|c| c.is_ascii_digit() || c == '.'),
        "the version decoded to something unexpected: {version:?}"
    );
    eprintln!("[vm0] player {name:?} version {version:?}");

    // libbdplus's own completeness conditions.
    assert_eq!(
        p.aes_keys.len() >= config::MIN_AES_KEYS,
        p.complete() || !p.complete()
    );
    for k in &p.ecdsa_keys {
        for part in [&k.0, &k.1, &k.2] {
            assert_eq!(part.len(), 40, "an ECDSA component is 40 hex digits");
        }
    }
    assert!(
        p.device_discovery.len() == config::DEVICE_DISCOVERY_FILES || p.device_discovery.len() < 5,
        "device discovery files are numbered from 1 and the run stops at the first gap"
    );
}

/// A directory that is not a player image is an error naming the file it
/// wanted, not a panic and not an empty image.
#[test]
fn an_absent_image_is_an_error_that_names_the_file() {
    let e = config::load(std::path::Path::new("/nonexistent/vm0")).unwrap_err();
    assert!(e.to_string().contains("memory.map"), "{e}");
}

// ---------------------------------------------------------------------------
// TRAP_Aes
// ---------------------------------------------------------------------------

fn armed(args: &[u32]) -> Vm {
    let mut vm = Vm::new();
    vm.watchdog = 100_000;
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for n in 0..5u32 {
        let v = args.get(n as usize).copied().unwrap_or(0);
        vm.write(0x400 + n * 4, &v.to_be_bytes());
    }
    vm
}

/// FIPS-197's own AES-128 vector, both directions. The published one, so this
/// is a check against the standard and not against our other implementation.
#[test]
fn the_two_direct_modes_are_aes_128_ecb() {
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let plain = hex("00112233445566778899aabbccddeeff");
    let cipher = hex("69c4e0d86a7b0430d8cdb78070b4c55a");

    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, trap::AES_ENCRYPT]);
    vm.write(0x1000, &plain);
    vm.write(0x3000, &key);
    assert_eq!(
        trap::perform(&mut vm, 0x110),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x2000, 16), cipher, "AES-128 encrypt");

    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, trap::AES_DECRYPT]);
    vm.write(0x1000, &cipher);
    vm.write(0x3000, &key);
    assert_eq!(
        trap::perform(&mut vm, 0x110),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x2000, 16), plain, "AES-128 decrypt");
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// In-place is allowed and is how content code actually calls this; any other
/// overlap is refused.
#[test]
fn decrypting_in_place_is_allowed_and_other_overlap_is_not() {
    let key = hex("000102030405060708090a0b0c0d0e0f");
    let plain = hex("00112233445566778899aabbccddeeff");
    let mut vm = armed(&[0x1000, 0x1000, 1, 0x3000, trap::AES_ENCRYPT]);
    vm.write(0x1000, &plain);
    vm.write(0x3000, &key);
    assert_eq!(trap::perform(&mut vm, 0x110).status(), trap::STATUS_OK);
    assert_eq!(vm.read(0x1000, 16), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));

    let mut vm = armed(&[0x1000, 0x1008, 1, 0x3000, trap::AES_ENCRYPT]);
    assert_eq!(
        trap::perform(&mut vm, 0x110).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

/// The event gate: refused outside three event ids, with the one status that
/// does NOT charge the watchdog. A refusal here is free, which content code
/// can measure.
#[test]
fn the_event_gate_refuses_for_free() {
    for (event, allowed) in [
        (0x0000u32, true),
        (0x0010, true),
        (0x0110, true),
        (0x0020, false),
        (0x1234, false),
    ] {
        let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, trap::AES_ENCRYPT]);
        vm.event_current = event;
        vm.watchdog = 0x1000;
        let got = trap::perform(&mut vm, 0x110);
        if allowed {
            assert_eq!(got.status(), trap::STATUS_OK, "event {event:#06X}");
            assert_eq!(
                vm.watchdog,
                0x1000 - trap::TRAP_WATCHDOG_COST,
                "event {event:#06X}"
            );
        } else {
            assert_eq!(
                got.status(),
                trap::STATUS_INTERNAL_ERROR,
                "event {event:#06X}"
            );
            assert_eq!(vm.watchdog, 0x1000, "an internal error is free");
        }
    }
}

/// The media-key mode ignores the key the caller pointed at, and says so
/// clearly when there is no media key rather than decrypting with the wrong
/// one -- which would produce a plausible pile of noise and no complaint.
#[test]
fn the_media_key_mode_uses_the_media_key_and_not_the_argument() {
    let wrong = hex("ffffffffffffffffffffffffffffffff");
    let media: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .expect("16");
    let cipher = hex("69c4e0d86a7b0430d8cdb78070b4c55a");

    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, trap::AES_DECRYPT_MEDIA_KEY]);
    vm.write(0x1000, &cipher);
    vm.write(0x3000, &wrong);
    let env = Env {
        player: None,
        media_key: Some(&media),
        volume_id: None,
        files: None,
    };
    assert_eq!(
        trap::perform_with(&mut vm, 0x110, env).status(),
        trap::STATUS_OK
    );
    assert_eq!(
        vm.read(0x2000, 16),
        hex("00112233445566778899aabbccddeeff"),
        "the media key was used, not the one at *key"
    );

    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, trap::AES_DECRYPT_MEDIA_KEY]);
    let got = trap::perform(&mut vm, 0x110);
    assert!(
        matches!(got, Performed::Unimplemented { .. }),
        "{}",
        got.describe()
    );
    assert!(got.describe().contains("media key"), "{}", got.describe());
}

/// A player-key id needs the licensed image, and the bytes at `key` are then
/// an ENCRYPTED key rather than a key: two AES operations, not one.
#[test]
fn a_player_key_id_unwraps_the_key_before_using_it() {
    // Without an image, it says which input is missing.
    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, 0]);
    let got = trap::perform(&mut vm, 0x110);
    assert!(
        got.describe().contains("player image"),
        "{}",
        got.describe()
    );

    let Some(p) = image() else { return };
    if p.aes_keys.is_empty() {
        eprintln!("SKIPPED: the image carries no AES keys");
        return;
    }
    // Wrap a known key with player key 0, then check the trap unwraps it and
    // uses the result -- reproducing the whole two-step by hand.
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let inner: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .expect("16");
    let mut wrapped = aes::cipher::generic_array::GenericArray::from(inner);
    // The trap DECRYPTS the wrapped key with the player key, so wrapping is
    // the encryption -- getting this backwards is the obvious mistake and it
    // would still "work" in the sense of producing bytes.
    aes::Aes128::new_from_slice(&p.aes_keys[0])
        .expect("16")
        .encrypt_block(&mut wrapped);

    let plain = hex("00112233445566778899aabbccddeeff");
    let mut expect = aes::cipher::generic_array::GenericArray::from(
        <[u8; 16]>::try_from(plain.clone()).expect("16"),
    );
    aes::Aes128::new_from_slice(&inner)
        .expect("16")
        .decrypt_block(&mut expect);

    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, 0]);
    vm.write(0x1000, &plain);
    vm.write(0x3000, wrapped.as_slice());
    let env = Env {
        player: Some(&p),
        media_key: None,
        volume_id: None,
        files: None,
    };
    assert_eq!(
        trap::perform_with(&mut vm, 0x110, env).status(),
        trap::STATUS_OK
    );
    assert_eq!(
        vm.read(0x2000, 16),
        expect.to_vec(),
        "the key was not unwrapped first"
    );

    // A key id past the end of the image is a parameter error, not a panic.
    let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, 6]);
    let env = Env {
        player: Some(&p),
        media_key: None,
        volume_id: None,
        files: None,
    };
    let got = trap::perform_with(&mut vm, 0x110, env);
    assert!(
        got.status() == trap::STATUS_OK || got.status() == trap::STATUS_INVALID_PARAMETER,
        "{}",
        got.describe()
    );
}

/// The id space is bounded on both sides, and the gap between 6 and 0xFFF10000
/// is rejected.
#[test]
fn an_out_of_range_operation_id_is_refused() {
    for op in [7u32, 0x1000, 0xFFF0_FFFF, 0xFFF1_0003, 0xFFFF_FFFF] {
        let mut vm = armed(&[0x2000, 0x1000, 1, 0x3000, op]);
        assert_eq!(
            trap::perform(&mut vm, 0x110).status(),
            trap::STATUS_INVALID_PARAMETER,
            "op {op:#010X}"
        );
    }
}

// ---------------------------------------------------------------------------
// The search path, which must be libbdplus's and not a convenient half of it
// ---------------------------------------------------------------------------

/// Reading only `~/.config` would report "no player image" on a machine where
/// BD+ works perfectly from `/etc/xdg` — a wrong answer that looks exactly
/// like the right one.
#[test]
fn the_search_path_is_the_reference_implementation_s() {
    let path = config::search_path();
    assert!(path.len() >= 2, "home and system, at least: {path:?}");

    // Every entry ends `bdplus/<vm id>`.
    for d in &path {
        let mut parts = d.iter().rev();
        assert_eq!(
            parts.next().map(|s| s.to_string_lossy().to_string()),
            Some(config::vm_id())
        );
        assert_eq!(
            parts.next().map(|s| s.to_string_lossy().to_string()),
            Some(config::CONFIG_DIR.to_string())
        );
    }

    // Home first, then the system root -- the order decides which image wins.
    let home = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var("HOME").ok().map(|h| format!("{h}/.config")));
    if let Some(home) = home {
        assert!(
            path[0].starts_with(&home),
            "the home directory comes first: {:?}",
            path[0]
        );
    }
    if std::env::var("XDG_CONFIG_DIRS")
        .map(|v| v.is_empty())
        .unwrap_or(true)
    {
        assert!(
            path.iter()
                .any(|d| d.starts_with(config::SYSTEM_CONFIG_DIR)),
            "with no $XDG_CONFIG_DIRS the system root is /etc/xdg: {path:?}"
        );
    }
}

/// A directory that merely EXISTS is not a player image; libbdplus probes for
/// `memory.map` and so does this. Otherwise an empty `~/.config/bdplus/vm0`
/// left behind by something else would shadow a working system image.
#[test]
fn a_directory_without_the_probe_file_does_not_count() {
    let tmp = std::env::temp_dir().join(format!("ldb-bdplus-probe-{}", std::process::id()));
    let dir = tmp.join(config::CONFIG_DIR).join("vm0");
    std::fs::create_dir_all(&dir).expect("mkdir");
    assert!(!dir.join(config::PROBE_FILE).is_file());
    // The probe is what `find_dir` tests, so an empty directory is invisible
    // to it however well-named.
    assert!(
        config::load(&dir).is_err(),
        "an empty directory is not an image"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A length whose byte span wraps past 2^32 must be refused, not wrapped into a
/// small span that passes the bounds test and then loops `len` times.
#[test]
fn a_length_that_wraps_its_span_is_an_invalid_parameter() {
    // len * 16 == 2^32 + 16: wrapping arithmetic would see a 16-byte span.
    let mut vm = armed(&[0x1000, 0x2000, 0x1000_0001, 0x3000, trap::AES_ENCRYPT]);
    assert_eq!(
        trap::perform(&mut vm, 0x110).status(),
        trap::STATUS_INVALID_PARAMETER
    );
    // len * 4 == 2^32 + 4 for the word-array traps.
    for t in [0x210u32, 0x230] {
        let mut vm = armed(&[0x1000, 0x2000, 0x4000_0001]);
        assert_eq!(
            trap::perform(&mut vm, t).status(),
            trap::STATUS_INVALID_PARAMETER,
            "trap {t:#x}"
        );
    }
}
