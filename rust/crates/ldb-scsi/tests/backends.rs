//! `ldb-scsi` against the project's real, committed capture transcripts.
//!
//! The fixtures are the same files `python/libredrive/test_libredrive.py` replays, read
//! in place rather than copied — a copy would drift, and drift here is
//! invisible until a drive misbehaves.

use ldb_scsi::{
    decode_sense, detect_degraded, hex, is_read_only_opcode, Direction, Drive, DryRunDrive,
    NullDrive, ReplayDrive, ScsiRequest, ScsiResult, Transferred,
};

/// Repo root, from this crate's manifest dir (`rust/crates/ldb-scsi`).
fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits at <repo>/rust/crates/ldb-scsi")
        .to_path_buf()
}

/// A replay capture, or the documented skip when it is absent. Only
/// `NotFound` skips; a present but unreadable file still fails.
fn capture(slug: &str, name: &str) -> Option<std::path::PathBuf> {
    let path = repo_root()
        .join("data/libredrive/drives")
        .join(slug)
        .join("capture")
        .join(name);
    match std::fs::File::open(&path) {
        Ok(_) => Some(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&format!(
                "the status capture at {} (regenerate: python3 \
                 python/libredrive/libredrive.py identify --device /dev/sr1 --save-capture {})",
                path.display(),
                path.display()
            ));
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// A replay fixture is absent: loud skip, strict failure under the gate.
fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

// ---------------------------------------------------------------------------
// the transfer-count bug (session-021) -- see docs/HOST-VALUE-BUGS.md
// ---------------------------------------------------------------------------

/// The regression that cost eight sessions: a data-OUT command must report the
/// bytes the DRIVE ACCEPTED, not `len(data_in)` (which is 0 for a write).
///
/// Record #274's enable compares this word against 1888 at VM `0x083d8` and
/// takes a `bne` to `0xFF127000` when it disagrees.
#[test]
fn data_out_reports_bytes_accepted_not_zero() {
    let payload = vec![0xABu8; 1888];
    let res = ScsiResult::new(
        0,
        0,
        Vec::new(),
        Vec::new(),
        Transferred::Out(payload.len()),
        "test",
    );
    assert_eq!(
        res.transferred(),
        1888,
        "a write must not report 0 bytes moved"
    );

    // And a short write must report the short count, not the request length.
    let short = ScsiResult::new(0, 0, Vec::new(), Vec::new(), Transferred::Out(1000), "test");
    assert_eq!(short.transferred(), 1000);
}

#[test]
fn inbound_reports_data_in_length() {
    let res = ScsiResult::new(0, 0, vec![0u8; 96], Vec::new(), Transferred::In(96), "test");
    assert_eq!(res.transferred(), 96);
}

// ---------------------------------------------------------------------------
// request shape
// ---------------------------------------------------------------------------

#[test]
fn direction_precedence_matches_python() {
    // evm1.py tests data_in_len FIRST and data_out only in the elif, so a
    // request carrying both is inbound. Reproduced, not "cleaned up".
    let both = ScsiRequest::new(vec![0x12], 30, vec![1, 2, 3], 96);
    assert_eq!(both.direction(), Direction::FromDrive);
    assert_eq!(
        ScsiRequest::write(vec![0x3b], 30, vec![1]).direction(),
        Direction::ToDrive
    );
    assert_eq!(
        ScsiRequest::none(vec![0x00], 30).direction(),
        Direction::None
    );
}

#[test]
fn empty_cdb_opcode_is_minus_one() {
    assert_eq!(ScsiRequest::none(Vec::new(), 1).opcode(), -1);
}

// ---------------------------------------------------------------------------
// NullDrive -- the baseline the emulator must match
// ---------------------------------------------------------------------------

#[test]
fn null_drive_refuses_with_minus_two() {
    let mut d = NullDrive;
    let res = d.execute(&ScsiRequest::read(vec![0x12], 30, 96));
    assert_eq!(
        res.ret, -2,
        "makemkvcon:0x83A4A0 returns -2 for the dummy drive"
    );
    assert!(!d.is_real());
}

// ---------------------------------------------------------------------------
// DryRunDrive -- the safety floor
// ---------------------------------------------------------------------------

#[test]
fn dry_run_allowlist_excludes_the_two_stateful_opcodes() {
    // 0x1E PREVENT/ALLOW and 0xBB SET CD SPEED are deliberately NOT read-only:
    // 0xBB is the open/close bracket around the VID peek.
    assert!(
        !is_read_only_opcode(0x1E),
        "PREVENT/ALLOW must not be passed through"
    );
    assert!(
        !is_read_only_opcode(0xBB),
        "SET CD SPEED must not be passed through"
    );
    assert!(is_read_only_opcode(0x12), "INQUIRY is read-only");
    assert!(is_read_only_opcode(0x3C), "READ BUFFER is read-only");
    // Default-deny: an opcode nobody classified must be intercepted.
    assert!(
        !is_read_only_opcode(0x3B),
        "WRITE BUFFER must never be read-only"
    );
    assert!(
        !is_read_only_opcode(0x55),
        "MODE SELECT(10) must never be read-only"
    );
    assert!(
        !is_read_only_opcode(0xF0),
        "an unknown vendor opcode defaults to write"
    );
}

#[test]
fn dry_run_intercepts_the_vendor_write_and_never_forwards_it() {
    let mut dry = DryRunDrive::new(NullDrive).silent();
    let payload = vec![0x5Au8; 1248];
    let res = dry.execute(&ScsiRequest::write(
        vec![0x55, 0x10, 0, 0, 0, 0, 0, 0x04, 0xE0, 0x00],
        30,
        payload.clone(),
    ));
    assert_eq!(dry.intercepted.len(), 1);
    assert_eq!(dry.intercepted[0].opcode, 0x55);
    assert_eq!(dry.intercepted[0].data_out, hex(&payload));
    // The synthetic GOOD must claim the FULL transfer, or a program that checks
    // "did all my bytes land?" cannot run far enough to reveal its intent.
    assert!(res.ok());
    assert_eq!(res.transferred(), 1248);
    assert!(res.explanation.contains("synthetic GOOD"));
}

#[test]
fn dry_run_passes_read_only_commands_through() {
    let mut dry = DryRunDrive::new(NullDrive).silent();
    let res = dry.execute(&ScsiRequest::read(vec![0x12, 0, 0, 0, 0x60, 0], 30, 96));
    assert!(
        dry.intercepted.is_empty(),
        "INQUIRY must reach the inner drive"
    );
    // NullDrive refused it, which proves it was forwarded rather than faked.
    assert_eq!(res.ret, -2);
}

#[test]
fn dry_run_intercepts_a_read_only_opcode_that_carries_a_payload() {
    // Read-only AND no outbound payload is the rule; an allowlisted opcode with
    // data_out is still a write.
    let mut dry = DryRunDrive::new(NullDrive).silent();
    dry.execute(&ScsiRequest::write(vec![0x12], 30, vec![1, 2, 3]));
    assert_eq!(dry.intercepted.len(), 1);
}

// ---------------------------------------------------------------------------
// ReplayDrive against the real committed transcripts
// ---------------------------------------------------------------------------

#[test]
fn replays_the_pioneer_status_transcript() {
    let Some(path) = capture("pioneer-bdr-ud04", "libredrive-status.json") else { return };
    let mut d = ReplayDrive::from_file(&path).expect("the captured transcript parses");

    // INQUIRY is the first thing every path sends, and this drive's identity is
    // the anchor the whole project is pinned to.
    let res = d.execute(&ScsiRequest::read(vec![0x12, 0, 0, 0, 0x60, 0], 15, 96));
    assert!(res.ok(), "INQUIRY replayed: {}", res.explanation);
    let vendor = String::from_utf8_lossy(&res.data_in[8..16]).to_string();
    let product = String::from_utf8_lossy(&res.data_in[16..32]).to_string();
    assert_eq!(vendor.trim(), "PIONEER");
    assert_eq!(product.trim(), "BD-RW   BDR-UD04");
}

#[test]
fn replays_the_bu40n_status_transcript() {
    let Some(path) = capture("hl-dt-st-bu40n", "libredrive-status.json") else {
        return;
    };
    let mut d = ReplayDrive::from_file(&path).expect("the captured transcript parses");
    let res = d.execute(&ScsiRequest::read(vec![0x12, 0, 0, 0, 0x60, 0], 15, 96));
    assert!(res.ok());
    let vendor = String::from_utf8_lossy(&res.data_in[8..16]).to_string();
    assert_eq!(vendor.trim(), "HL-DT-ST");
}

#[test]
fn replay_refuses_a_cdb_it_never_saw() {
    let Some(path) = capture("pioneer-bdr-ud04", "libredrive-status.json") else {
        return;
    };
    let mut d = ReplayDrive::from_file(path).expect("fixture");
    let res = d.execute(&ScsiRequest::read(vec![0xDE, 0xAD, 0xBE, 0xEF], 5, 8));
    assert_eq!(res.ret, -2);
    assert!(res.explanation.contains("not in the transcript"));
    // A replay is never a real drive, whatever it is replaying.
    assert!(!d.is_real());
}

// ---------------------------------------------------------------------------
// degraded detection
// ---------------------------------------------------------------------------

struct FakeInquiry(Vec<u8>);
impl Drive for FakeInquiry {
    fn name(&self) -> String {
        "fake".into()
    }
    fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
        ScsiResult::new(
            0,
            0,
            self.0.clone(),
            Vec::new(),
            Transferred::In(self.0.len()),
            "fake",
        )
    }
}

#[test]
fn degraded_is_detected_by_shape_not_by_a_drive_name() {
    // All zeros on a GOOD status: the post-partial-unlock state.
    let mut zeros = FakeInquiry(vec![0u8; 96]);
    assert!(detect_degraded(&mut zeros).is_some());

    // A healthy INQUIRY, with the vendor field populated.
    let mut good = FakeInquiry({
        let mut v = vec![0u8; 96];
        v[8..16].copy_from_slice(b"PIONEER ");
        v
    });
    assert!(detect_degraded(&mut good).is_none());

    // Spaces are as blank as NULs -- a drive that pads with spaces and has
    // nothing to say is still degraded.
    let mut spaces = FakeInquiry({
        let mut v = vec![0u8; 96];
        v[8..32].fill(b' ');
        v
    });
    assert!(detect_degraded(&mut spaces).is_some());
}

// ---------------------------------------------------------------------------
// sense decoding
// ---------------------------------------------------------------------------

#[test]
fn decodes_the_unlock_mode_selects_expected_refusal() {
    // 5/26/00 INVALID FIELD IN PARAMETER LIST, offending byte = parameter list[9].
    // This exact refusal is what the LibreDrive unlock MODE SELECT(10) gets, from
    // MakeMKV too -- it is expected and load-bearing, not a failure.
    let mut s = vec![0u8; 18];
    s[0] = 0x70;
    s[2] = 0x05;
    s[7] = 10;
    s[12] = 0x26;
    s[13] = 0x00;
    s[15] = 0x80; // SKSV, C/D = 0 -> parameter list
    s[16] = 0x00;
    s[17] = 0x09;
    let text = decode_sense(&s);
    assert!(text.contains("ILLEGAL REQUEST"), "{text}");
    assert!(text.contains("INVALID FIELD IN PARAMETER LIST"), "{text}");
    assert!(text.contains("parameter list[9]"), "{text}");
}

#[test]
fn short_or_unknown_sense_degrades_to_hex() {
    assert_eq!(decode_sense(&[1, 2, 3]), "unparsed sense: 01 02 03");
    assert_eq!(decode_sense(&[]), "no sense data");
}

#[test]
fn descriptor_format_sense_is_read_from_its_own_offsets() {
    // 0x72: key in byte 1, ASC/ASCQ in 2/3 -- and no fixed-format field pointer.
    let text = decode_sense(&[0x72, 0x05, 0x6F, 0x03, 0, 0, 0, 0]);
    assert!(text.contains("ILLEGAL REQUEST"), "{text}");
    assert!(text.contains("SCRAMBLED SECTOR"), "{text}");
    assert!(!text.contains("offending byte"), "{text}");
    assert_eq!(
        ldb_scsi::asc_ascq(&[0x72, 0x05, 0x6F, 0x03]),
        Some((0x6F, 0x03))
    );
}

// ---------------------------------------------------------------------------
// live hardware -- read-only, and #[ignore] so it never runs by accident
// ---------------------------------------------------------------------------

/// INQUIRY against the real drives. Read-only: this cannot change drive state.
///
///     cargo test -p ldb-scsi -- --ignored --nocapture live_inquiry
#[test]
#[ignore = "needs a real optical drive"]
fn live_inquiry() {
    use ldb_scsi::SgioDrive;
    for dev in ["/dev/sr0", "/dev/sr1"] {
        let Ok(mut d) = SgioDrive::open(dev) else {
            eprintln!("{dev}: cannot open (skipped)");
            continue;
        };
        // The sysfs upgrade must have happened: vendor commands need /dev/sgN.
        eprintln!("{dev} -> opened {} as {}", d.path.display(), d.name());
        assert!(d.is_real());
        let res = d.execute(&ScsiRequest::read(vec![0x12, 0, 0, 0, 0x60, 0], 15, 96));
        assert!(res.ok(), "{dev}: INQUIRY failed: {}", res.explanation);
        assert!(res.data_in.len() >= 36, "{dev}: short INQUIRY");
        assert_eq!(res.transferred(), res.data_in.len());
        eprintln!(
            "  vendor={:?} product={:?} rev={:?}",
            String::from_utf8_lossy(&res.data_in[8..16]).trim(),
            String::from_utf8_lossy(&res.data_in[16..32]).trim(),
            String::from_utf8_lossy(&res.data_in[32..36]).trim(),
        );
    }
}

#[test]
fn a_transcript_with_corrupt_hex_is_refused_at_load_not_replayed_empty() {
    let bad = r#"[{"cdb":"12000000600000","timeout_s":10,"data_out":"","data_in_len":96,
                  "ret":0,"status":0,"data_in":"zz","sense":"","explanation":"x"}]"#;
    assert!(
        ReplayDrive::from_json(bad).is_err(),
        "corrupt data_in must fail loudly"
    );
}

#[test]
fn a_dry_run_reports_no_transfer_for_a_command_with_no_data_phase() {
    use ldb_scsi::DryRunDrive;
    let mut d = DryRunDrive::new(NullDrive).silent();
    // START STOP UNIT: not read-only, no data phase.
    let res = d.execute(&ScsiRequest::none(vec![0x1B, 0, 0, 0, 0x02, 0], 10));
    assert_eq!(res.transfer(), Transferred::None);
}
