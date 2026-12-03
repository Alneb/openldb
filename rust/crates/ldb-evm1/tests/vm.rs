//! `ldb-evm1` against real records and real drive transcripts.
//!
//! The anchor is the Pioneer BDR-UD04's 71-byte salt, which session-003 captured
//! under gdb at makemkvcon `0x8304FD`. If the VM, the host ABI, the container
//! crypto and the SCSI layer are all right, `codegen_get(0x400)` reproduces it
//! byte for byte from a recorded transcript — and if any one of them is wrong,
//! it does not.

use ldb_evm1::{
    consts::*, Builtin, CodegenContext, EvmImage, HostCall, MemoryItemStore, NullHostServices,
    VmHost,
};
use ldb_openldb::{load_sdf, ROOT_KEY};
use ldb_scsi::{Drive, NullDrive, ReplayDrive};

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits at <repo>/rust/crates/ldb-evm1")
        .to_path_buf()
}

/// The documented skip for an absent fixture. Only `NotFound` skips: a present
/// but unreadable file, or a malformed dataset, still fails.
fn missing(path: &std::path::Path) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
        path.display()
    );
}

fn dataset() -> Option<ldb_openldb::OpenLdb> {
    let path = repo_root().join("data/libredrive/openldb");
    match ldb_openldb::OpenLdb::open(&path) {
        Ok(db) => Some(db),
        Err(ldb_openldb::OpenLdbError::Open { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The decrypted root index, straight out of the open dataset.
fn root_index() -> Option<Vec<u8>> {
    let path = repo_root().join("data/libredrive/openldb");
    let sdf = match load_sdf(&path) {
        Ok(sdf) => sdf,
        Err(ldb_openldb::OpenLdbError::Open { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            missing(&path);
            return None;
        }
        Err(e) => panic!("{}: {e}", path.display()),
    };
    let (payload, _) = sdf
        .get(&sdf.root, &ROOT_KEY)
        .expect("decrypt the root index");
    Some(payload)
}

fn replay(slug: &str) -> Option<ReplayDrive> {
    let p = repo_root()
        .join("data/libredrive/drives")
        .join(slug)
        .join("capture/libredrive-status.json");
    match std::fs::File::open(&p) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&p);
            return None;
        }
        Err(e) => panic!("{}: {e}", p.display()),
    }
    Some(ReplayDrive::from_file(&p).unwrap_or_else(|e| {
        panic!(
            "{}: {e}\n  regenerate with: python3 python/libredrive/libredrive.py identify \
             --device /dev/srN --save-capture {}",
            p.display(),
            p.display()
        )
    }))
}

// ---------------------------------------------------------------------------
// THE anchor
// ---------------------------------------------------------------------------

/// `codegen_get(0x400)` -> the drive's autodetect string ("the salt").
///
/// Ground truth, captured under gdb at makemkvcon `0x8304FD` (session-003) and
/// reproduced by the Python oracle from the same transcript today:
///
/// ```text
/// pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-
/// ```
///
/// Note the runs of spaces are **significant** — they are INQUIRY bytes, and a
/// whitespace "tidy" once rewrote them and the drive stopped matching its own
/// records.
#[test]
fn pioneer_salt_is_reproduced_byte_for_byte() {
    const WANT: &str = "pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-";

    let Some(mut drive) = replay("pioneer-bdr-ud04") else { return };
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    let Some(idx) = root_index() else { return };
    let mut ctx = CodegenContext::new(idx);

    let salt = ctx
        .get(0x400, &[], 0x200, &mut host)
        .expect("codegen_get(0x400)");
    assert_eq!(salt.len(), 71, "the salt is 71 bytes");
    assert_eq!(String::from_utf8_lossy(&salt), WANT);
}

#[test]
fn bu40n_salt_is_reproduced_byte_for_byte() {
    // The MediaTek family's salt has a completely different shape, which is the
    // point: one code path, no drive-specific host branch.
    const WANT: &str = "mtk:19:59:BU51:HL-DT-ST:BD-RE BU40N     1.03:NM00000:-";

    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    let Some(idx) = root_index() else { return };
    let mut ctx = CodegenContext::new(idx);

    let salt = ctx
        .get(0x400, &[], 0x200, &mut host)
        .expect("codegen_get(0x400)");
    assert_eq!(String::from_utf8_lossy(&salt), WANT);
}

/// With no drive, the identification program must fail with makemkvcon's own
/// code. This is the baseline the emulator has to match before any positive
/// result is believable: stock `makemkvcon f --info -f sdf.bin -n` fails exactly
/// this way.
#[test]
fn no_drive_produces_makemkvcons_own_error_code() {
    let mut drive = NullDrive;
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    let Some(idx) = root_index() else { return };
    let mut ctx = CodegenContext::new(idx);

    let err = ctx
        .get(0x400, &[], 0x200, &mut host)
        .expect_err("no drive -> the salt cannot form");
    assert_eq!(
        err.code, 0xFF04_F006,
        "got 0x{:08X}, want makemkvcon's 0xFF04F006",
        err.code
    );
}

// ---------------------------------------------------------------------------
// the ABI is complete, and provably so -- in BOTH directions
// ---------------------------------------------------------------------------

/// Ported from `test_evm1.py::_check_abi_completeness`. The dataset and the enum
/// must agree in both directions, so neither can grow a call the other lacks.
#[test]
fn host_calls_and_builtins_match_the_dataset() {
    let Some(db) = dataset() else { return };
    let evm1 = &db.core["evm1"];

    let declared: Vec<u64> = evm1["host_calls"]
        .as_array()
        .expect("core.evm1.host_calls")
        .iter()
        .map(|c| c["n"].as_u64().expect("host call `n`"))
        .collect();
    let ours: Vec<u64> = HostCall::ALL.iter().map(|c| *c as u32 as u64).collect();
    assert_eq!(
        ours, declared,
        "host calls differ from core.evm1.host_calls"
    );
    assert_eq!(
        ours,
        (0..=0x11).collect::<Vec<u64>>(),
        "host calls must be contiguous 0..=0x11"
    );

    let declared_b: Vec<u64> = evm1["builtins"]
        .as_array()
        .expect("core.evm1.builtins")
        .iter()
        .map(|b| b["n"].as_u64().expect("builtin `n`"))
        .collect();
    let ours_b: Vec<u64> = Builtin::ALL.iter().map(|b| *b as u32 as u64).collect();
    assert_eq!(
        ours_b, declared_b,
        "builtins differ from core.evm1.builtins"
    );
    assert_eq!(ours_b.len(), 12);

    // Round-trip: every declared number must decode, and every decoded value
    // must round-trip back to its number.
    for n in declared {
        let c = HostCall::from_num(n as u32).unwrap_or_else(|| panic!("host call {n} missing"));
        assert_eq!(c as u32 as u64, n);
    }
    for n in declared_b {
        let b = Builtin::from_num(n as u32).unwrap_or_else(|| panic!("builtin {n} missing"));
        assert_eq!(b as u32 as u64, n);
    }
}

/// The magic-window constants are part of the open format; pin ours to it.
#[test]
fn magic_window_constants_match_the_dataset() {
    let Some(db) = dataset() else { return };
    let w = &db.core["evm1"]["magic_window"];
    let as_u64 = |v: &serde_json::Value| {
        let s = v.as_str().expect("hex string");
        u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("parse")
    };
    assert_eq!(as_u64(&w["base"]), MAGIC_BASE);
    assert_eq!(as_u64(&w["hostcall_idx_base"]), HOSTCALL_IDX_BASE);
    assert_eq!(
        db.core["evm1"]["abi_version"]
            .as_u64()
            .expect("abi_version"),
        2,
        "the CODEGEN_SUB wrapper refuses to call at all below host ABI version 2"
    );
    assert_eq!(db.core["evm1"]["image_magic"].as_str(), Some("evm1"));
}

// ---------------------------------------------------------------------------
// the image loader's validation is the original's, in the original's order
// ---------------------------------------------------------------------------

#[test]
fn image_loader_refuses_what_makemkvcon_refuses() {
    let Some(idx) = root_index() else { return };
    let payload = ldb_evm1::iter_tlv(&idx)
        .find(|(id, _, _)| *id == TLV_ID_IMAGE)
        .map(|(_, p, _)| p.to_vec())
        .expect("the root index carries an evm1 section");
    let good = EvmImage::parse(&payload).expect("the real image parses");
    assert!(good.entry & 1 == 1, "the entry point is Thumb");
    assert!(good.base & 0xF == 0, "base is 16-byte aligned");
    assert!(good.mem_size >= (good.data_end - good.base) + STACK_HEADROOM);

    assert!(
        EvmImage::parse(b"nope").is_err(),
        "a non-evm1 blob must be refused"
    );
    assert!(
        EvmImage::parse(&payload[..0x1F]).is_err(),
        "a truncated header must be refused"
    );

    // Clear the Thumb bit on the entry point: the original refuses this.
    let mut bad = payload.clone();
    bad[20] &= !1;
    let err = EvmImage::parse(&bad).expect_err("a non-Thumb entry must be refused");
    assert!(err.to_string().contains("not Thumb"), "{err}");
}

// ---------------------------------------------------------------------------
// the item store
// ---------------------------------------------------------------------------

#[test]
fn item_store_matches_the_originals_slot_split_and_name_filter() {
    use ldb_evm1::HostServices;
    let mut store = MemoryItemStore::new();

    // Created outputs start at slot 8; 0..7 are host-provided inputs.
    let slot = store.item_create(16, "firmware.bin").expect("create");
    assert_eq!(
        slot, 8,
        "created items start at slot 8 (FUN_00831E60's free-slot scan)"
    );

    // The name filter turns anything outside [0-9A-Za-z!#+,-.=@[]^_{}~] into '_'.
    let slot2 = store.item_create(4, "a b/c*d.bin").expect("create");
    let (_, name) = store.item_stat(slot2).expect("stat");
    assert_eq!(name, "a_b_c_d.bin");

    // Round-trip through write/read.
    store.item_write(slot, 0, b"hello").expect("write");
    let back = store.item_read(slot, 0, 5).expect("read");
    assert_eq!(&back, b"hello");

    // A read past the end is zero-filled, not refused.
    let tail = store.item_read(slot, 14, 8).expect("read past EOF");
    assert_eq!(tail.len(), 8);

    // An unknown item declines with makemkvcon's own -9.
    let e = store.item_stat(0x999).expect_err("no such item");
    assert_eq!(e.0, RET_NO_SUCH_ITEM);

    assert_eq!(store.created_items().len(), 2);

    // A 64-bit offset near the top must be refused, not wrap into range (and
    // not panic the host): it is the program's number, not ours.
    let e = store
        .item_write(slot, u64::MAX - 2, b"hello")
        .expect_err("offset overflows");
    assert_eq!(e.0, ldb_evm1::consts::RET_OUT_OF_BUDGET);
}

#[test]
fn a_null_host_declines_with_minus_38_except_question_which_returns_zero() {
    use ldb_evm1::HostServices;
    let mut null = NullHostServices;
    assert_eq!(null.log("x").unwrap_err().0, RET_NO_CALLBACK);
    assert_eq!(null.item_stat(0).unwrap_err().0, RET_NO_CALLBACK);
    // Uniquely among the slots, a NULL `question` returns 0, not -38: dispatcher
    // case -0x3ffffff6 falls through with eax already zeroed.
    assert_eq!(
        null.question("really?").expect("question never declines"),
        0
    );
}

// ---------------------------------------------------------------------------
// error codes are makemkvcon's, as unsigned
// ---------------------------------------------------------------------------

#[test]
fn codegen_error_codes_are_the_originals() {
    // Python writes these as negative literals; ours are the unsigned reading,
    // which is how they appear in captures and decompilation.
    assert_eq!(
        ERR_NO_SECTION,
        (-0x72FF_FFFFi64 as u64 & 0xFFFF_FFFF) as u32
    );
    assert_eq!(ERR_NO_IMAGE, (-0x71FF_FDD5i64 as u64 & 0xFFFF_FFFF) as u32);
    assert_eq!(
        ERR_RUN_FAILED,
        (-0x71FF_FDD1i64 as u64 & 0xFFFF_FFFF) as u32
    );
    assert_eq!(ERR_BAD_KIND, (-0x75DF_FEF9i64 as u64 & 0xFFFF_FFFF) as u32);
    assert_eq!(RET_NO_CALLBACK, 0xFFFF_FFDA); // -38
    assert_eq!(RET_BAD_ARG, 0xFFFF_FFEA); // -22
    assert_eq!(RET_NO_SUBCONTEXT, 0xFABA_BE13);
}

/// A root index with no evm1 section must fail the way makemkvcon does.
#[test]
fn a_root_index_without_an_image_fails_with_err_no_image() {
    let mut drive = NullDrive;
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    // A well-formed KIND-1 entry that simply is not accompanied by an image
    // section. It has to be kind 1, because `get` validates the kind BEFORE it
    // boots the VM -- a kind-0 payload fails earlier, with ERR_BAD_KIND, and
    // would not exercise the missing-image path at all.
    let mut tlv = Vec::new();
    tlv.extend_from_slice(&0x0800_0400u32.to_be_bytes());
    tlv.extend_from_slice(&16u32.to_be_bytes());
    tlv.extend_from_slice(&1u32.to_be_bytes()); // kind = 1, a direct VM call
    tlv.extend_from_slice(&[0u8; 12]); // selector, arg_a, arg_b
    let mut ctx = CodegenContext::new(tlv);
    let err = ctx.get(0x400, &[], 0x200, &mut host).expect_err("no image");
    assert_eq!(err.code, ERR_NO_IMAGE, "got 0x{:08X}", err.code);
    assert!(!drive.is_real());
}

/// A kind OTHER than 0 or 1 is refused with ERR_BAD_KIND before anything runs.
///
/// (Kind-0 is no longer a refusal: since session-046 it walks the message
/// resources — see `message.rs` and `docs/libredrive/MESSAGE-RESOURCES.md`.
/// The kind-0 walk itself is pinned by `ldb-libredrive`'s `tests/message.rs`
/// against both drives' real records, rendering the LibreDrive banner.)
#[test]
fn a_kind_other_than_0_or_1_is_refused_with_err_bad_kind() {
    let mut drive = NullDrive;
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    let mut tlv = Vec::new();
    tlv.extend_from_slice(&0x0800_0400u32.to_be_bytes());
    tlv.extend_from_slice(&16u32.to_be_bytes());
    tlv.extend_from_slice(&2u32.to_be_bytes()); // kind = 2: neither call nor list
    tlv.extend_from_slice(&[0u8; 12]);
    let mut ctx = CodegenContext::new(tlv);
    let err = ctx.get(0x400, &[], 0x200, &mut host).expect_err("kind 2");
    assert_eq!(err.code, ERR_BAD_KIND, "got 0x{:08X}", err.code);
}
