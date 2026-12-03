//! The player-image and disc traps (0x510..0x550).
//!
//! # These run against the REAL vm0 when there is one
//!
//! Same deal as `player_image.rs`: `~/.config/bdplus/vm0` is read where it
//! exists (a PowerDVD 8 image here) and the tests SKIP loudly without it.
//! The disc-facing traps (`0x540`, `0x550`) are driven by a synthetic file
//! source, which is what `Env::files` is for; their refusals and their
//! arithmetic are checked against the reference's conditions one by one.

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

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn armed(args: &[u32]) -> Vm {
    let mut vm = Vm::new();
    vm.watchdog = 100_000;
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for n in 0..6u32 {
        let v = args.get(n as usize).copied().unwrap_or(0);
        vm.write(0x400 + n * 4, &v.to_be_bytes());
    }
    vm
}

fn env<'a>(p: &'a config::PlayerImage) -> Env<'a> {
    Env {
        player: Some(p),
        media_key: None,
        volume_id: None,
        files: None,
    }
}

// ---------------------------------------------------------------------------
// 0x510 ApplicationLayer
// ---------------------------------------------------------------------------

#[test]
fn application_layer_round_trips_through_the_player_registers() {
    let Some(p) = image() else { return };

    let e = env(&p);

    // opID 1 SENDS: buf's word goes into PSR 102+dev.
    let vm = &mut armed(&[0, 1, 0x2000]);
    vm.event_current = 0x0210;
    vm.write(0x2000, &0xAA55_1234u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x510, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.psr[102], 0xAA55_1234, "dev 0 writes PSR 102");

    // opID 0 RECEIVES: PSR 102+dev lands in buf, big-endian.
    let vm = &mut armed(&[0, 0, 0x2000]);
    vm.event_current = 0x0210;
    vm.psr[102] = 0xAA55_1234;
    assert_eq!(
        trap::perform_with(vm, 0x510, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x2000, 4), hex("aa551234"));

    // dev 2 answers PSR 104.
    let vm = &mut armed(&[2, 1, 0x2000]);
    vm.event_current = 0x0210;
    vm.write(0x2000, &7u32.to_be_bytes());
    trap::perform_with(vm, 0x510, e);
    assert_eq!(vm.psr[104], 7);
}

#[test]
fn application_layer_refuses_its_defined_corners() {
    let Some(_p) = image() else { return };

    // dev >= 3, opID > 1, and the dev-1/opID-1 pair the reference refuses.
    for args in [[3u32, 0, 0x2000], [0, 2, 0x2000], [1, 1, 0x2000]] {
        let mut vm = armed(&args);
        vm.event_current = 0x0210;
        assert_eq!(
            trap::perform(&mut vm, 0x510),
            Performed::Handled(trap::STATUS_INVALID_PARAMETER),
            "args {args:?}"
        );
    }
    // A misaligned buf: the interface's own word-alignment check — which
    // only runs OUTSIDE the loading events, since the event gate is first.
    let vm = &mut armed(&[0, 0, 0x2002]);
    vm.event_current = 0x0210;
    assert_eq!(
        trap::perform(vm, 0x510),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // And the event gate: refused exactly DURING the loading events.
    for event in [0x0000u32, 0x0010, 0x0110] {
        let vm = &mut armed(&[0, 0, 0x2000]);
        vm.event_current = event;
        assert_eq!(
            trap::perform(vm, 0x510),
            Performed::Handled(trap::STATUS_INTERNAL_ERROR),
            "event {event:#06x}"
        );
    }
    // Outside them it runs — even with NO image, where it is a silent no-op.
    let vm = &mut armed(&[0, 1, 0x2000]);
    vm.event_current = 0x0210;
    let none = Env::default();
    assert_eq!(
        trap::perform_with(vm, 0x510, none),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.psr[102], 0, "a no-op when there are no player registers");
}

// ---------------------------------------------------------------------------
// 0x520 DeviceDiscovery
// ---------------------------------------------------------------------------

#[test]
fn device_discovery_answers_with_the_player_blobs() {
    let Some(p) = image() else { return };
    let e = env(&p);
    let Some(blob1) = p.device_discovery.first() else {
        eprintln!("SKIPPED: image has no discovery blobs");
        return;
    };

    // dev 1, qID 1: discovery blob 1, and *len updated to its size.
    let want = blob1.len() as u32;
    let vm = &mut armed(&[1, 1, 0x3000, 0x2000]);
    vm.write(0x2000, &want.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, blob1.len()), *blob1, "blob 1 verbatim");
    assert_eq!(
        vm.read(0x2000, 4),
        want.to_be_bytes(),
        "*len is the blob's size"
    );

    // dev 1, qID 2: blob 2.
    let Some(blob2) = p.device_discovery.get(1) else {
        eprintln!("SKIPPED: image has no second blob");
        return;
    };
    let vm = &mut armed(&[1, 2, 0x3000, 0x2000]);
    vm.write(0x2000, &(blob2.len() as u32).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, blob2.len()), *blob2, "blob 2 verbatim");
}

#[test]
fn device_discovery_qid3_carries_the_volume_id_and_the_time() {
    let Some(p) = image() else { return };
    let volume_id: [u8; 16] = hex("00112233445566778899aabbccddeeff")
        .try_into()
        .expect("16");
    let e = Env {
        player: Some(&p),
        volume_id: Some(&volume_id),
        ..Env::default()
    };
    let Some(blob3) = p.device_discovery.get(2) else {
        eprintln!("SKIPPED: image has no third blob");
        return;
    };

    let vm = &mut armed(&[1, 3, 0x3000, 0x2000]);
    vm.write(0x2000, &(blob3.len() as u32).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_OK)
    );
    // The volume ID lands at offset 24, over whatever the blob had there.
    assert_eq!(
        vm.read(0x3000 + 24, 16),
        volume_id.to_vec(),
        "volume ID at offset 24"
    );
    // The first eight bytes are a timestamp: year big-endian (the
    // reference stores tm_year+1900), then month, day, hour, min, sec,
    // milliseconds.
    let year = u16::from_be_bytes(vm.read(0x3000, 2).try_into().expect("2"));
    assert!(year >= 2026, "full year (tm_year+1900): {year}");
    let rest: Vec<u8> = vm.read(0x3000 + 2, 6);
    assert!(rest[0] < 12, "month, 0-based");
    assert!(rest[1] >= 1 && rest[1] <= 31, "day of month");
    assert!(rest[2] < 24, "hour");
    // *len back to the blob's own size.
    assert_eq!(vm.read(0x2000, 4), (blob3.len() as u32).to_be_bytes());
}

#[test]
fn device_discovery_dev2_and_the_refusals() {
    let Some(p) = image() else { return };
    let e = env(&p);

    // dev 2, qID 0: blob 4, copied WITHOUT a length check, and *len left
    // alone — the interface writes the unchanged value back.
    let Some(blob4) = p.device_discovery.get(3) else {
        eprintln!("SKIPPED: image has no fourth blob");
        return;
    };
    let vm = &mut armed(&[2, 0, 0x3000, 0x2000]);
    vm.write(0x2000, &99u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, blob4.len()), *blob4);
    assert_eq!(
        vm.read(0x2000, 4),
        99u32.to_be_bytes(),
        "dev 2 leaves *len alone"
    );

    // dev 2, qID 2 is INVALID_PARAMETER (the inner case; the prologue's
    // NOT_SUPPORTED does not apply to qIDs 0..2).
    let vm = &mut armed(&[2, 2, 0x3000, 0x2000]);
    vm.write(0x2000, &64u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // dev 2, qID 3 is the prologue's NOT_SUPPORTED.
    let vm = &mut armed(&[2, 3, 0x3000, 0x2000]);
    vm.write(0x2000, &64u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_NOT_SUPPORTED)
    );
    // dev 0 does not exist.
    let vm = &mut armed(&[0, 1, 0x3000, 0x2000]);
    vm.write(0x2000, &64u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // A short buffer: nonzero and aligned, but smaller than the blob.
    let vm = &mut armed(&[1, 1, 0x3000, 0x2000]);
    vm.write(0x2000, &4u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // *len 0 is refused.
    let vm = &mut armed(&[1, 1, 0x3000, 0x2000]);
    vm.write(0x2000, &0u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x520, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
}

// ---------------------------------------------------------------------------
// 0x530 DiscoveryRAM
// ---------------------------------------------------------------------------

#[test]
fn discovery_ram_copies_the_player_memory() {
    let Some(p) = image() else { return };
    let e = env(&p);
    // A file region: the player's NAME at real address 0.
    let name = p.regions.first().expect("regions").clone();
    assert!(
        !name.live_registers && name.bytes.len() >= 8,
        "the first region is a file"
    );

    let vm = &mut armed(&[0, 0x3000, 8]);
    assert_eq!(
        trap::perform_with(vm, 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(
        vm.read(0x3000, 8),
        name.bytes[..8].to_vec(),
        "real memory verbatim"
    );
}

#[test]
fn discovery_ram_reads_the_xor_band_and_the_register_banks() {
    // Synthetic image: a file region INSIDE the XOR band, and PSR/GPR
    // entries — the real vm0 has no register entries, so this is where the
    // bank wiring is exercised.
    let p = config::PlayerImage {
        root: "synthetic".into(),
        regions: vec![
            config::Region {
                start: 0x0025_0000,
                source: "band.bin".into(),
                bytes: vec![0xFF; 0x200],
                live_registers: false,
            },
            config::Region {
                start: 0x0024_0000,
                source: "PSR".into(),
                bytes: vec![],
                live_registers: true,
            },
            config::Region {
                start: 0x0024_1000,
                source: "GPR".into(),
                bytes: vec![],
                live_registers: true,
            },
        ],
        aes_keys: vec![],
        ecdsa_keys: vec![],
        device_discovery: vec![],
    };
    let e = env(&p);

    // The band: 0xFF reads back XORed with (3a²+1) & 0xFF.
    let vm = &mut armed(&[0x0025_0100, 0x3000, 4]);
    assert_eq!(
        trap::perform_with(vm, 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    let address = 0x0025_0100u32;
    for (i, b) in vm.read(0x3000, 4).iter().enumerate() {
        let a = address + i as u32;
        assert_eq!(
            *b,
            (0xFF ^ (3u32.wrapping_mul(a).wrapping_mul(a).wrapping_add(1))) as u8,
            "at {a:#x}"
        );
    }

    // The PSR bank, big-endian byte by byte: 0xAABBCCDD reads as AA BB CC DD.
    let vm = &mut armed(&[0x0024_000C, 0x3000, 4]); // word 3 of the PSR bank
    vm.psr[3] = 0xAABB_CCDD;
    assert_eq!(
        trap::perform_with(vm, 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(
        vm.read(0x3000, 4),
        hex("aabbccdd"),
        "PSR word 3, big-endian"
    );

    // The GPR bank at ITS OWN address — not the PSR one.
    let vm = &mut armed(&[0x0024_1000, 0x3000, 4]);
    vm.gpr[0] = 0x0102_0304;
    assert_eq!(
        trap::perform_with(vm, 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, 4), hex("01020304"), "GPR word 0");

    // An unmapped address BELOW the real space: the reference writes
    // NOTHING — the destination byte keeps its old value.
    let vm = &mut armed(&[0x0040_0000 - 0x10, 0x3000, 4]);
    vm.write(0x3000, b"KEPT");
    assert_eq!(
        trap::perform_with(vm, 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, 4), b"KEPT".to_vec());
}

#[test]
fn discovery_ram_refuses_what_the_reference_refuses() {
    let Some(p) = image() else { return };
    let e = env(&p);

    // len > 0x100000: NOT_SUPPORTED, a different status.
    assert_eq!(
        trap::perform_with(&mut armed(&[0, 0x3000, 0x10_0001]), 0x530, e),
        Performed::Handled(trap::STATUS_NOT_SUPPORTED)
    );
    // src at the top of the real space: the reference's own two checks
    // (src >= 0x400000, src+len >= 0x400000).
    assert_eq!(
        trap::perform_with(&mut armed(&[0x0040_0000, 0x3000, 1]), 0x530, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    assert_eq!(
        trap::perform_with(&mut armed(&[0x003F_FFFF, 0x3000, 2]), 0x530, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // A VM dst out of range: INVALID.
    assert_eq!(
        trap::perform_with(&mut armed(&[0, 0x0040_0000, 4]), 0x530, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // len 0: OK, nothing copied.
    assert_eq!(
        trap::perform_with(&mut armed(&[0, 0x3000, 0]), 0x530, e),
        Performed::Handled(trap::STATUS_OK)
    );
    // No image at all: the reference's "data not loaded".
    assert_eq!(
        trap::perform(&mut armed(&[0, 0x3000, 4]), 0x530),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
}

// ---------------------------------------------------------------------------
// 0x540 LoadContentCode and 0x550 MediaCheck, on a synthetic disc
// ---------------------------------------------------------------------------

/// A file source over a fixed map: paths and their bytes. Reads are
/// positional, as `Env::files` promises.
struct Disc(std::collections::HashMap<&'static str, Vec<u8>>);

impl Disc {
    /// A positional read, as `Env::files` promises. Build a closure over this
    /// at the call site and hand `Env` a reference to it, so the closure
    /// outlives the (borrowing) `Env`.
    fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(file) = self.0.get(path) else {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, path));
        };
        let at = offset as usize;
        if at > file.len() {
            return Ok(0);
        }
        let n = (file.len() - at).min(buf.len());
        buf[..n].copy_from_slice(&file[at..at + n]);
        Ok(n)
    }
}

#[test]
fn load_content_code_pulls_a_named_section() {
    // BDSVM/00001.svm: 0x18-byte header, section 0, then section 1 at
    // 0x18 + 2 MiB — the section seek is the trap's own arithmetic.
    let mut svm = vec![0u8; 0x18];
    svm.extend_from_slice(b"SECTION-0-PAYLOAD!"); // section 0 at 0x18
    svm.resize(0x18 + 0x20_0000, 0); // pad to the 2 MiB section stride
    svm.extend_from_slice(b"SECTION-1-BYTES!"); // section 1 at 0x18 + 2 MiB

    let disc = Disc([("BDSVM/00001.svm", svm)].into_iter().collect());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    // Section 1, 16 bytes, into dst; *len written back.
    let vm = &mut armed(&[0x1000, 1, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"00001\0");
    vm.write(0x2000, &16u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, 16), b"SECTION-1-BYTES!".to_vec());
    assert_eq!(
        vm.read(0x2000, 4),
        16u32.to_be_bytes(),
        "*len is the read size"
    );

    // Section 0 as well, to pin the section arithmetic from both sides.
    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"00001\0");
    vm.write(0x2000, &18u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(vm.read(0x3000, 18), b"SECTION-0-PAYLOAD!".to_vec());
}

#[test]
fn load_content_code_wraps_memory_when_the_content_code_says_so() {
    let mut svm = vec![0u8; 0x18];
    svm.extend_from_slice(b"0123456789ABCDEF");
    let disc = Disc([("BDSVM/00002.svm", svm)].into_iter().collect());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    // dst at the very top: 8 bytes wrap back to the start of VM memory.
    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x003F_FFFC]);
    vm.write(0x1000, b"00002\0");
    vm.write(0x2000, &8u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_OK)
    );
    assert_eq!(
        vm.read(0, 4),
        b"4567".to_vec(),
        "the load wrapped to address 0"
    );
}

#[test]
fn load_content_code_refuses_its_defined_corners() {
    let disc = Disc(std::collections::HashMap::new());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    // Refused OUTSIDE the loading events — the mirror of 0x510's gate.
    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x3000]);
    vm.event_current = 0x0210;
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_INTERNAL_ERROR)
    );

    // A file that is not there: INVALID, the reference's "cant open".
    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"00001\0");
    vm.write(0x2000, &16u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );

    // No file source at all: the same status, honestly.
    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"00001\0");
    vm.write(0x2000, &16u32.to_be_bytes());
    assert_eq!(
        trap::perform(vm, 0x540),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );

    // A misaligned len pointer: the interface's word check.
    let e2 = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };
    let vm = &mut armed(&[0x1000, 0, 0, 0x2002, 0x3000]);
    assert_eq!(
        trap::perform_with(vm, 0x540, e2),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
}

#[test]
fn load_content_code_refuses_a_length_larger_than_vm_memory_without_allocating_it() {
    // `*len` is a disc-supplied u32 and the VM's write wraps, so the
    // reference tolerates it; host memory does not. The buffer must be capped
    // at MEMORY_SIZE *before* it is allocated and the file source must not be
    // asked for 4 GiB.
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let files = |_p: &str, _o: u64, b: &mut [u8]| {
        calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert!(
            b.len() <= ldb_bdplus::dlx::MEMORY_SIZE,
            "the file source was handed a {}-byte buffer",
            b.len()
        );
        Err::<usize, std::io::Error>(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "synthetic",
        ))
    };
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    let vm = &mut armed(&[0x1000, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"00001\0");
    vm.write(0x2000, &u32::MAX.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x540, e),
        Performed::Handled(trap::STATUS_NOT_SUPPORTED)
    );
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "an over-large length must be refused before the disc is read"
    );
}

#[test]
fn media_check_hashes_the_disc_in_512_byte_blocks() {
    // Three full blocks, then a stub to make the file longer than hashed.
    let mut file = vec![0xABu8; 3 * 512];
    file.extend_from_slice(&[0; 100]);
    let disc = Disc([("BDMV/STREAM/file.m2ts", file)].into_iter().collect());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    let vm = &mut armed(&[0x1000, 21, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"BDMV/STREAM/file.m2ts\0");
    vm.write(0x2000, &(3 * 512u32).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_OK)
    );
    // Every block's digest is the standard SHA-1 of those bytes — checked
    // against the crate's own SHA-1, which the sha1_state tests pin.
    for j in 0..3 {
        let block = [0xABu8; 512];
        assert_eq!(
            vm.read(0x3000 + j as u32 * 20, 20),
            ldb_bdplus::sha1::sha1(&block).to_vec(),
            "digest {j}"
        );
    }
    assert_eq!(
        vm.read(0x2000, 4),
        1536u32.to_be_bytes(),
        "*len is the hashed byte count"
    );
}

#[test]
fn media_check_stops_at_a_short_file_and_reports_what_it_hashed() {
    // 1.5 blocks of data, where the code asked for 3: block 0 is a full
    // 512-byte read, block 1 is a short 256-byte read that stops the hashing.
    let file = vec![0x5Au8; 768];
    let disc = Disc([("BDMV/short.bin", file)].into_iter().collect());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    let vm = &mut armed(&[0x1000, 14, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"BDMV/short.bin\0");
    vm.write(0x2000, &(3 * 512u32).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_OK)
    );
    let j = vm.read(0x3000, 40);
    assert_eq!(
        j[..20].to_vec(),
        ldb_bdplus::sha1::sha1(&[0x5Au8; 512]).to_vec(),
        "block 0"
    );
    assert!(
        j[20..].iter().all(|&b| b == 0),
        "block 1 and 2 never hashed"
    );
    assert_eq!(
        vm.read(0x2000, 4),
        512u32.to_be_bytes(),
        "*len says one block"
    );
}

#[test]
fn media_check_refuses_its_defined_corners() {
    let disc = Disc(std::collections::HashMap::new());
    let files = |p: &str, o: u64, b: &mut [u8]| disc.read(p, o, b);
    let e = Env {
        player: None,
        media_key: None,
        volume_id: None,
        files: Some(&files),
    };

    // MediaCheck runs ONLY in event 0x0000.
    let vm = &mut armed(&[0x1000, 5, 0, 0, 0x2000, 0x3000]);
    vm.event_current = 0x0010;
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_INTERNAL_ERROR)
    );

    // More than 2 MiB per call: NOT_SUPPORTED. (*len comes from MEMORY.)
    let vm = &mut armed(&[0x1000, 5, 0, 0, 0x2000, 0x3000]);
    vm.write(0x2000, &(0x20_0001u32).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_NOT_SUPPORTED)
    );

    // A length that is not whole 512-byte blocks: INVALID.
    let vm = &mut armed(&[0x1000, 5, 0, 0, 0x2000, 0x3000]);
    vm.write(0x2000, &(512u32 + 1).to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );

    // An empty or over-long name: INVALID.
    let vm = &mut armed(&[0x1000, 0, 0, 0, 0x2000, 0x3000]);
    vm.write(0x2000, &512u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    let vm = &mut armed(&[0x1000, 0x401, 0, 0, 0x2000, 0x3000]);
    vm.write(0x2000, &512u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );

    // A missing file: INVALID — the reference's "failed to open".
    let vm = &mut armed(&[0x1000, 5, 0, 0, 0x2000, 0x3000]);
    vm.write(0x1000, b"MISSING\0");
    vm.write(0x2000, &512u32.to_be_bytes());
    assert_eq!(
        trap::perform_with(vm, 0x550, e),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
    // And the missing disc: same status, honestly.
    assert_eq!(
        trap::perform(&mut armed(&[0x1000, 5, 0, 0, 0x2000, 0x3000]), 0x550),
        Performed::Handled(trap::STATUS_INVALID_PARAMETER)
    );
}
