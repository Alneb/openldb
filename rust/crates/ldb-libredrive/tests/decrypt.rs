//! The decrypt-route gate — makemkvcon's branch at `disc+0x9c` bit 0 — as a
//! value, and the plain-READ transport that `DriveDecrypted` rides on.
//!
//! Ground truth: `FUN_00698a20` @ 0x699b99 (the gate), `FUN_006b36f0`
//! (the transport whose only opcode special-cases are 0x28/0x08/0xA8 — the
//! proof that drive-decrypt reads are ordinary READs), and the strings that
//! mark the boundary ("video can't be decrypted"; the random VID reported to
//! BD+ when the gate is clear).

use ldb_libredrive::{route_from, DecryptRoute, DriveDecrypt, LibreDrive, LibreDriveState};
use ldb_scsi::ReplayDrive;

mod common;

use common::{dataset as open_sdf, replay};

fn state(mode: LibreDrive) -> DriveStatusFixture {
    DriveStatusFixture { mode }
}

/// `DriveStatus` needs the identification source; a tiny local pair keeps the
/// fixtures honest without importing the whole status plumbing.
struct DriveStatusFixture {
    mode: LibreDrive,
}

impl DriveStatusFixture {
    fn status(&self) -> ldb_libredrive::DriveStatus {
        ldb_libredrive::DriveStatus {
            state: LibreDriveState {
                mode: self.mode,
                marker: true,
                cdb: Some("3c 01 44 00 00 00 00 00 40 00".into()),
                raw: String::new(),
                record_index: Some(1012),
                code: None,
                explanation: "fixture".into(),
            },
            identity: ldb_libredrive::IdentitySource::Remembered { exchanges: 0 },
        }
    }
}

fn vid_ok() -> ldb_libredrive::VolumeId {
    ldb_libredrive::VolumeId {
        vid: "aabbccddeeff00112233445566778899".into(),
        bytes: [0xaa; 16],
        record_index: 1012,
        entry: 0x002,
        vid_address: Some("0x104e64".into()),
        peek_cdb: Some("3c 01 77 01 04 e6 4 00 00 00".replace('4', "04")),
        peeks: vec![],
        explanation: "fixture VID".into(),
    }
}

fn vid_refusal() -> ldb_libredrive::VidRefusal {
    ldb_libredrive::VidRefusal {
        attempts: vec!["#274: returned 0 B, not 16".into()],
    }
}

// ---------------------------------------------------------------------------
// route_from — the literal gate
// ---------------------------------------------------------------------------

/// VID present → the host ladder runs. This is the route the whole crate
/// recommends: it feeds `ldb_aacs::volume_unique_key`/`cps_unit_key`.
#[test]
fn a_served_vid_routes_to_the_host_ladder() {
    let route = route_from(Ok(&vid_ok()), &state(LibreDrive::Active).status());
    assert!(
        matches!(route, DecryptRoute::HostLadder { .. }),
        "{route:?}"
    );
}

/// The BU40N shape: no VID served, LibreDrive ACTIVE → the drive decrypts.
/// This is the pair makemkvcon actually runs on the MediaTek family — the
/// ladder is skipped, reads stay plain, and the rip works.
#[test]
fn a_refused_vid_on_an_active_drive_routes_to_drive_decryption() {
    let route = route_from(Err(&vid_refusal()), &state(LibreDrive::Active).status());
    match &route {
        DecryptRoute::DriveDecrypted { state, refusal } => {
            assert_eq!(state.record_index, Some(1012));
            assert_eq!(refusal.attempts.len(), 1);
        }
        other => panic!("expected DriveDecrypted, got {other:?}"),
    }
}

/// No VID and LibreDrive not answering → makemkvcon's capability error; there
/// is no third silent path.
#[test]
fn a_refused_vid_on_an_inactive_drive_is_undetermined() {
    for mode in [LibreDrive::Inactive, LibreDrive::Unknown] {
        let route = route_from(Err(&vid_refusal()), &state(mode).status());
        assert!(
            matches!(route, DecryptRoute::Undetermined { .. }),
            "{mode:?}: {route:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// DriveDecrypt — the transport is plain READ(10)
// ---------------------------------------------------------------------------

fn replay_one_read() -> ReplayDrive {
    // `ReplayDrive` keys exchanges on compact hex of the CDB — the same
    // `ldb_scsi::hex` the transport itself uses.
    let cdb = ldb_scsi::hex(&[0x28, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00]);
    let exchanges = vec![ldb_scsi::Exchange {
        cdb,
        timeout_s: 30,
        data_out: String::new(),
        data_in_len: 2048,
        ret: 0,
        status: 0,
        data_in: ldb_scsi::hex(&vec![0x47; 2048]),
        sense: String::new(),
        explanation: "READ(10) LBA 0x1000, 1 block".into(),
    }];
    ReplayDrive::new(exchanges).expect("one READ(10)")
}

/// A READ(10) whose recorded answer can be anything — the status and byte
/// count are what the route has to judge.
fn replay_read_with(
    lba: u32,
    blocks: u16,
    status: u8,
    data_in: Vec<u8>,
    sense: &str,
) -> ReplayDrive {
    let mut cdb = vec![0x28, 0];
    cdb.extend_from_slice(&lba.to_be_bytes());
    cdb.push(0);
    cdb.extend_from_slice(&blocks.to_be_bytes());
    cdb.push(0);
    let exchanges = vec![ldb_scsi::Exchange {
        cdb: ldb_scsi::hex(&cdb),
        timeout_s: 30,
        data_out: String::new(),
        data_in_len: data_in.len(),
        ret: 0,
        status,
        data_in: ldb_scsi::hex(&data_in),
        sense: sense.into(),
        explanation: "recorded READ(10)".into(),
    }];
    ReplayDrive::new(exchanges).expect("one READ(10)")
}

/// `DriveDecrypt::read_decrypted` issues exactly READ(10) — opcode 0x28, BE
/// LBA at [2..6], BE block count at [7..9] — the shape the transport itself
/// builds, and the shape a capture of a BU40N rip shows.
#[test]
fn drive_decrypt_reads_are_plain_read10() {
    let state = state(LibreDrive::Active).status();
    let dd = DriveDecrypt::from_active(&state.state).expect("active state builds the route");

    let mut drive = replay_one_read();
    let got = dd
        .read_decrypted(&mut drive, 0x1000, 1)
        .expect("the replay answers");
    assert_eq!(got.len(), 2048);
    assert!(
        got.iter().all(|&b| b == 0x47),
        "the replayed payload comes back"
    );
}

/// `from_active` refuses to build the route without ACTIVE evidence — a caller
/// that cannot show the state cannot claim the verdict.
#[test]
fn drive_decrypt_requires_active_evidence() {
    for mode in [LibreDrive::Inactive, LibreDrive::Unknown] {
        let st = state(mode).status();
        assert!(DriveDecrypt::from_active(&st.state).is_none(), "{mode:?}");
    }
}

/// A refusing read is an error value, not a panic — "the drive refused the
/// read" and "decryption is unavailable" are different claims.
#[test]
fn a_failing_read_is_an_error() {
    let state = state(LibreDrive::Active).status();
    let dd = DriveDecrypt::from_active(&state.state).unwrap();
    // No exchanges: the replay refuses everything with ret = -2.
    let mut drive = ReplayDrive::new(vec![]).expect("empty replay");
    let err = dd.read_decrypted(&mut drive, 0, 1);
    assert!(err.is_err(), "the empty replay must refuse, got {err:?}");
}

/// `ret == 0` is the transport answer, not the SCSI verdict: the command was
/// delivered. A CHECK CONDITION must be an error here, with its status and
/// sense, rather than an `Ok` carrying an empty buffer.
#[test]
fn a_check_condition_read_is_an_error_even_with_a_zero_transport_result() {
    let state = state(LibreDrive::Active).status();
    let dd = DriveDecrypt::from_active(&state.state).unwrap();
    let mut drive = replay_read_with(
        0x1000,
        1,
        0x02,
        Vec::new(),
        // 70 00 05 00 00 00 00 0A: fixed-format ILLEGAL REQUEST/INVALID FIELD.
        "700005000000000a",
    );
    let err = dd
        .read_decrypted(&mut drive, 0x1000, 1)
        .expect_err("a CHECK CONDITION is not plaintext");
    assert!(
        err.contains("status 0x02"),
        "the status must be in the error: {err}"
    );
    assert!(
        err.contains("70 00 05"),
        "the sense must be in the error: {err}"
    );
}

/// A GOOD status that transferred less than the requested sectors is still an
/// error: handing back the short buffer would misalign every sector after it.
#[test]
fn a_short_read_is_an_error() {
    let state = state(LibreDrive::Active).status();
    let dd = DriveDecrypt::from_active(&state.state).unwrap();
    let mut drive = replay_read_with(0x1000, 2, 0, vec![0x47; 2048], "");
    let err = dd
        .read_decrypted(&mut drive, 0x1000, 2)
        .expect_err("2 blocks must transfer 4096 bytes");
    assert!(
        err.contains("2048"),
        "the short count must be in the error: {err}"
    );
    assert!(
        err.contains("4096"),
        "the expected count must be in the error: {err}"
    );
}
// ---------------------------------------------------------------------------
// decrypt_route_with -- the stage-2 option (fixture replays)
// ---------------------------------------------------------------------------

/// The BU40N with the DriveDecrypt preference: the verdict is
/// `DriveDecrypted` with the sweep recorded as its evidence. The record's
/// entries are what load the stage; the replay refuses them (nothing in the
/// transcript), which the refusal trail shows without changing the verdict.
#[test]
fn bu40n_with_drive_decrypt_preference_verdicts_drive_decrypted() {
    use ldb_libredrive::{decrypt_route_with, DecryptPreference};
    let Some(sdf) = open_sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let cache = ldb_libredrive::IdentityCache::disabled();
    let mut ready = ldb_scsi::ReadyDrive::bypass(&mut drive, "test");
    let route = decrypt_route_with(
        &sdf,
        &mut ready,
        &cache,
        DecryptPreference::DriveDecrypt,
        false,
        &mut |_| false,
    )
    .expect("the route resolves");
    match route {
        DecryptRoute::DriveDecrypted { state, refusal } => {
            assert!(
                matches!(state.mode, ldb_libredrive::LibreDrive::Active),
                "the BU40N capture is an active session: {state:?}"
            );
            assert!(
                refusal.attempts.iter().any(|a| a.contains("stage-2 sweep")),
                "the sweep must be recorded: {:?}",
                refusal.attempts
            );
        }
        other => panic!("expected DriveDecrypted, got {other:?}"),
    }
}

/// The same drive with the default HostKeys preference, on a replay that
/// carries only the status traffic: entry `0x002` is refused (nothing in the
/// transcript), LibreDrive answers ACTIVE — so the honest verdict is the
/// `DriveDecrypted` fallback. A richer capture (or a live drive) is what
/// serves the VID; the fixture records that boundary rather than papering
/// over it.
#[test]
fn bu40n_with_host_keys_preference_falls_back_when_no_vid_traffic() {
    use ldb_libredrive::{decrypt_route_with, DecryptPreference};
    let Some(sdf) = open_sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let cache = ldb_libredrive::IdentityCache::disabled();
    let mut ready = ldb_scsi::ReadyDrive::bypass(&mut drive, "test");
    let route = decrypt_route_with(
        &sdf,
        &mut ready,
        &cache,
        DecryptPreference::HostKeys,
        false,
        &mut |_| false,
    )
    .expect("the route resolves");
    match route {
        DecryptRoute::DriveDecrypted { refusal, .. } => {
            assert!(
                refusal.attempts.iter().any(|a| a.contains("0xFF159101")),
                "the VID refusal is recorded: {:?}",
                refusal.attempts
            );
        }
        other => panic!("expected the DriveDecrypted fallback, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// BusEncryptionFlags — makemkvcon's warn condition as a value
// ---------------------------------------------------------------------------

/// The exact warn mask measured at `FUN_00698a20` @ 0x699b31: BE required and
/// bus key unknown → msg `0xd0f`, then CONTINUE.
#[test]
fn bus_encryption_flags_reproduce_the_warn_condition() {
    use ldb_libredrive::BusEncryptionFlags;
    // BE required + bus key unknown: makemkvcon warns and continues.
    assert!(BusEncryptionFlags(0x100_0000).warns_and_continues());
    assert!(BusEncryptionFlags(0x100_0000).required());
    assert!(!BusEncryptionFlags(0x100_0000).bus_key_known());
    // Bus key known: no warn — the AKE already answered.
    assert!(!BusEncryptionFlags(0x100_0002).warns_and_continues());
    assert!(BusEncryptionFlags(0x100_0002).bus_key_known());
    // VID available alone (the plain host-ladder case): neither.
    assert!(!BusEncryptionFlags(1).warns_and_continues());
    // Nothing set: quiet.
    assert!(!BusEncryptionFlags::default().warns_and_continues());
}
