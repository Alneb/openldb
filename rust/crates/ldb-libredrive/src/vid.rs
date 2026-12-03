//! Reading the disc's AACS Volume ID, the generic way.

use ldb_evm1::MemoryItemStore;
use ldb_openldb::Sdf;
use ldb_scsi::{hex, Drive, Readiness, ReadyDrive};

use crate::cache::IdentityCache;
use crate::entries::{record_entry_points, ENTRY_DRIVE_INFO, ENTRY_SECOND_VALUE, ENTRY_VOLUME_ID};
use crate::identify::{identify_cached, run_record_entry, IdentitySource};
use crate::unlock::{unlock_drive, UnlockPlan, UnlockReport};
use crate::LibreDriveError;

/// The answer to "what is this disc's Volume ID?".
#[derive(Clone, Debug, serde::Serialize)]
pub struct VolumeId {
    pub vid: String,
    #[serde(skip)]
    pub bytes: [u8; 16],
    pub record_index: i32,
    pub entry: u32,
    /// The address inside the record's own vendor peek — evidence, not a
    /// constant we supplied.
    pub vid_address: Option<String>,
    pub peek_cdb: Option<String>,
    /// Every non-zero-address peek the record made, in order — the evidence
    /// trail, so this route yields what the old loader-replay route did.
    pub peeks: Vec<String>,
    pub explanation: String,
}

/// Why no record could serve the Volume ID, per record tried.
#[derive(Clone, Debug, serde::Serialize)]
pub struct VidRefusal {
    pub attempts: Vec<String>,
}

/// Ask the drive-specific record for the Volume ID: entry `0x002`.
///
/// # This is THE generic route, and finding it is what got a VID off the BU40N
///
/// Everything this project did before went the other way round: pull the
/// VID-loader microcode out of the record, replay the bracket and the upload
/// from the host, and peek the addresses ourselves. That is a faithful
/// transcription of what the **Pioneer's** record does — and being a
/// transcription, it did not survive the change of family. The BU40N's records
/// carry no such loader, so the conclusion drawn was that this family has no VID
/// route at all.
///
/// It does. The record already knows how to read the VID on its own hardware:
/// entry `0x002` runs the whole sequence inside the VM and returns the 16 bytes.
/// On the BU40N that is ten SCSI commands, **all reads** — so no upload, no
/// bracket, and nothing for the host to replay.
///
/// Measured: LG BU40N + disc RESURRECTION -> `<withheld>`,
/// identical across three runs and identical to what session-008 read from the
/// same disc in the Pioneer by the completely different loader route. Two
/// drives, two mechanisms, one value — that cross-check is what makes this a
/// Volume ID and not a lucky 16 bytes.
///
/// The drive must already be in LibreDrive mode. This function does **not**
/// enable anything; the caller decides whether to run `ENTRY_ENABLE` first.
///
/// # Why the argument is a [`ReadyDrive`] and not a `&mut dyn Drive`
///
/// **A Volume ID is disc data.** It is the AACS identifier of the medium in the
/// tray, so asking for one before the drive has admitted to having a medium is
/// asking a question with no subject. Worse, on the BU40N the answer during
/// loading is a *readiness* refusal that is indistinguishable from the
/// `0xFF014002` a cold LibreDrive channel gives — the confound that cost
/// session-021 three withdrawn readings.
///
/// Requiring the token makes that ordering structural: there is no way to reach
/// this function without having either waited for the medium or explicitly said
/// you were skipping the wait, and which of the two happened is recorded in
/// [`VidRead::readiness`].
pub fn volume_id(
    sdf: &Sdf,
    drive: &mut ReadyDrive<'_>,
    cache: &IdentityCache,
) -> Result<Result<VolumeId, VidRefusal>, LibreDriveError> {
    let (mut id, _identity) = identify_cached(sdf, &mut *drive, cache, None)?;
    let candidates = id.candidates.clone();
    let mut attempts = Vec::new();

    for c in &candidates {
        if !record_entry_points(&c.payload).contains(&ENTRY_VOLUME_ID) {
            attempts.push(format!("#{}: does not declare entry 0x002", c.index));
            continue;
        }
        // Full ABI here too -- see the note in `perform_unlock`. A Volume ID
        // entry that decided to return its answer through an item store rather
        // than the return buffer would come back empty against NULL slots, and
        // "returned 0 B" is indistinguishable from "the drive refused".
        let mut services = MemoryItemStore::new();
        let run = run_record_entry(
            &c.payload,
            &mut id.ident_ctx,
            &mut *drive,
            ENTRY_VOLUME_ID,
            0x100,
            &mut services,
            None,
        );
        if run.code != 0 {
            attempts.push(format!("#{}: 0x{:08X}", c.index, run.code));
            continue;
        }
        if run.returned.len() != 16 {
            // Not an error to paper over: a Volume ID is 16 bytes, and anything
            // else means we are reading something we have not identified.
            attempts.push(format!(
                "#{}: returned {} B, not 16",
                c.index,
                run.returned.len()
            ));
            continue;
        }

        // Report the peek the RECORD performed, so this route yields the same
        // evidence the loader-replay route did: the family's vendor peek CDB and
        // the address inside it. On the BU40N that is `3c 01 44 10 e2 91 ...`,
        // READ BUFFER mode 0x44 -- NOT the 0x77 the Pioneer uses, which is
        // exactly why a cold 0x77 signature probe reported "not implemented" on
        // a drive whose LibreDrive is enabled.
        // Every non-zero-address READ BUFFER the record performed, in order.
        // Address 0 is the status/window buffer, not a peek at a value.
        let peeks: Vec<(u32, String)> = run
            .commands
            .iter()
            .filter(|x| x.opcode == 0x3C)
            .filter_map(|x| peek_address(&x.cdb).map(|a| (a, x.cdb.clone())))
            .filter(|(a, _)| *a != 0)
            .collect();
        // The LAST peek is the one that yielded the value; the earlier ones are
        // the record setting itself up (on the Pioneer, the microcode window at
        // 0x000e20). Taking the FIRST reported the window address as the VID
        // address -- the value was right and its provenance was wrong, which is
        // the more insidious of the two failures.
        let peek = peeks.last();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&run.returned);
        return Ok(Ok(VolumeId {
            vid: hex(&run.returned),
            bytes,
            record_index: c.index,
            entry: ENTRY_VOLUME_ID,
            vid_address: peek.map(|(a, _)| format!("0x{a:06x}")),
            peek_cdb: peek.map(|(_, c)| c.clone()),
            peeks: peeks
                .iter()
                .map(|(a, c)| format!("0x{a:06x} via {c}"))
                .collect(),
            explanation: "the drive-specific record's own Volume ID entry (0x002); \
                          the record performs the read itself, so no host-side loader replay"
                .into(),
        }));
    }
    Ok(Err(VidRefusal { attempts }))
}

/// Bytes 3..6 of a READ BUFFER CDB are the 24-bit address it peeks at.
///
/// The CDB arrives as a space-separated hex string from the record's own SCSI
/// log, so it is parsed rather than indexed.
fn peek_address(cdb_hex: &str) -> Option<u32> {
    let bytes: Vec<u8> = cdb_hex
        .split_whitespace()
        .filter_map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    if bytes.len() < 6 {
        return None;
    }
    Some((u32::from(bytes[3]) << 16) | (u32::from(bytes[4]) << 8) | u32::from(bytes[5]))
}

/// What the drive-info sweep did. Run for **faithfulness**, not because the VID
/// needs it, so its outcome is reported and never fatal.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DriveInfo {
    pub ran: bool,
    pub commands: usize,
    pub items: usize,
    pub returned: usize,
    pub why: Option<String>,
}

/// The full Volume ID read, composed the way makemkvcon does it.
#[derive(Clone, Debug, serde::Serialize)]
pub struct VidRead {
    pub volume_id: VolumeId,
    /// Present when this call enabled (or found already-enabled) the drive.
    pub enable: Option<EnableSummary>,
    pub drive_info: Option<DriveInfo>,
    /// The second tagged peek makemkvcon makes during an open (entry 0x003).
    pub second_value: Option<SecondValue>,
    /// How the drive's readiness was established -- confirmed after waiting,
    /// trivially true because this is not hardware, or **bypassed**, with the
    /// reason. It travels with the value for the same reason the peek CDB does:
    /// a Volume ID read from a drive that was still loading is not the same
    /// measurement as one read from a settled drive, and only this field can
    /// tell them apart afterwards.
    pub readiness: Readiness,
    /// How the drive was identified. Same class of evidence as `readiness`: a
    /// VID read after our own identification VM has run is a different
    /// measurement from one read after replaying a stored transcript, because on
    /// the MediaTek family the asking can be what breaks the channel.
    pub identity: IdentitySource,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct EnableSummary {
    pub already: bool,
    pub enabled: bool,
}

/// The tagged value entry `0x003` peeks; deliberately unnamed.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SecondValue {
    pub raw: String,
    pub tag: Option<u16>,
    pub record_index: i32,
    pub entry: u32,
    pub explanation: String,
}

/// Entry `0x003`: the second tagged 128-bit value makemkvcon peeks per open.
///
/// Deliberately unnamed. It differs per record, and on AKIRA it is measurably
/// NOT the AACS-1 Media Key (`AES-G(value, VID)` does not produce the VUK, while
/// `AES-G(keydb Km, VID)` does). The bytes are reported with their tag and no
/// interpretation.
fn second_value(
    sdf: &Sdf,
    drive: &mut ReadyDrive<'_>,
    cache: &IdentityCache,
) -> Option<SecondValue> {
    let (mut id, _identity) = identify_cached(sdf, &mut *drive, cache, None).ok()?;
    let candidates = id.candidates.clone();
    for c in &candidates {
        if !record_entry_points(&c.payload).contains(&ENTRY_SECOND_VALUE) {
            continue;
        }
        let mut services = MemoryItemStore::new();
        let run = run_record_entry(
            &c.payload,
            &mut id.ident_ctx,
            &mut *drive,
            ENTRY_SECOND_VALUE,
            0x100,
            &mut services,
            None,
        );
        if run.code != 0 || run.returned.is_empty() {
            continue;
        }
        // The frame is the peek payload minus its header; the tag tells the
        // Volume ID's 0x0050 from the second value's 0x0055.
        let tag = run
            .commands
            .iter()
            .rfind(|x| x.opcode == 0x3C && x.data_in.len() >= 4)
            .map(|x| u16::from_be_bytes([x.data_in[2], x.data_in[3]]));
        return Some(SecondValue {
            raw: hex(&run.returned),
            tag,
            record_index: c.index,
            entry: ENTRY_SECOND_VALUE,
            explanation: "entry 0x003, the second tagged value makemkvcon peeks \
                          (tag 0x0055); NOT identified -- see the docstring"
                .into(),
        });
    }
    None
}

/// Read the disc's AACS Volume ID, **enabling the drive first if it is cold**.
///
/// # Why this is not just `volume_id()`
///
/// `volume_id()` asks entry `0x002` and nothing else. On a drive that is already
/// in LibreDrive mode that is the whole job — and every drive this project
/// measured for three sessions *was* already enabled, because an earlier command
/// in the same session had enabled it. So the omission was invisible.
///
/// On a drive in its **power-on state** it is the whole failure: entry `0x002`
/// returns `0xFF014002`, because the vendor peek it performs is answered
/// INVALID FIELD IN CDB by a drive that is not in LibreDrive mode.
///
/// GROUND TRUTH (`makemkvcon-bu40n-unlock.sgio`, diffed with `sgio_diff`) —
/// makemkvcon's first three vendor commands on a cold drive are:
///
/// ```text
/// 3c 01 44 00 00 00 00 00 40 00   READ BUFFER -> 5/24/00 INVALID FIELD IN CDB
///                                 = "not in LibreDrive mode"
/// 3b 06 00 00 00 00 00 07 60 00   WRITE BUFFER, 1888 B of microcode = the enable
/// 3c 01 44 00 00 00 00 00 40 00   READ BUFFER -> 64 B. It answers now.
/// ```
///
/// and only afterwards does it peek the Volume ID. So: status, enable if the
/// status says so, then read.
///
/// `enable = false` exists for the caller who wants to know what a COLD drive
/// answers (a measurement, not a mistake) and for replay/synthetic drives.
pub fn read_volume_id(
    sdf: &Sdf,
    drive: &mut ReadyDrive<'_>,
    cache: &IdentityCache,
    enable: bool,
    full_open: bool,
    confirm: &mut dyn FnMut(&UnlockPlan) -> bool,
) -> Result<Result<VidRead, VidRefusal>, LibreDriveError> {
    let readiness = drive.readiness().clone();
    let mut enabled_here: Option<UnlockReport> = None;
    // Identify ONCE here so the source can be reported even when the enable is
    // skipped. Every later call in this function hits the same transcript.
    let (_id, identity) = identify_cached(sdf, &mut *drive, cache, None)?;

    // -- STEP 1: reach LibreDrive mode, because makemkvcon does it here -----
    if enable {
        let report = unlock_drive(sdf, &mut *drive, cache, confirm)?;
        // Not fatal, and not silently swallowed either: entry 0x002 is still
        // attempted, because "the enable reported failure" and "the drive will
        // not serve the VID" are different claims, and only the second one is
        // this function's to make.
        enabled_here = Some(report);
    }

    // -- STEP 1b: the drive-info enumeration, because makemkvcon does it ----
    //
    // Between the enable and the Volume ID peek, makemkvcon issues `3c 01 44
    // 12 02 ...` and then sweeps ~256 vendor registers. Those are not
    // host-invented CDBs: they are what entry 0x004 emits when it is allowed to
    // run. `full_open = false` skips it for a caller who wants the shortest path
    // to the VID rather than makemkvcon's sequence.
    let drive_info = if full_open {
        Some(run_drive_info(sdf, &mut *drive, cache))
    } else {
        None
    };

    // -- STEP 2: ask the record for the Volume ID ---------------------------
    match volume_id(sdf, drive, cache)? {
        Ok(v) => Ok(Ok(VidRead {
            volume_id: v,
            second_value: second_value(sdf, drive, cache),
            enable: enabled_here.map(|r| EnableSummary {
                already: r.already,
                enabled: r.enabled,
            }),
            drive_info,
            readiness,
            identity,
        })),
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// The full drive-info sweep, run by the decrypt route to load a family's
/// stage-2 decrypt microcode (the record's own entry `0x004` program emits
/// the uploads; the host builds nothing).
pub(crate) fn run_drive_info(sdf: &Sdf, drive: &mut dyn Drive, cache: &IdentityCache) -> DriveInfo {
    let (mut id, _identity) = match identify_cached(sdf, drive, cache, None) {
        Ok(pair) => pair,
        Err(e) => {
            return DriveInfo {
                ran: false,
                commands: 0,
                items: 0,
                returned: 0,
                why: Some(e.to_string()),
            }
        }
    };
    let candidates = id.candidates.clone();
    let (mut commands, mut items, mut returned) = (0usize, 0usize, 0usize);
    let mut ran = false;
    for c in &candidates {
        if !record_entry_points(&c.payload).contains(&ENTRY_DRIVE_INFO) {
            continue;
        }
        let mut services = MemoryItemStore::new();
        let run = run_record_entry(
            &c.payload,
            &mut id.ident_ctx,
            drive,
            ENTRY_DRIVE_INFO,
            0x1000,
            &mut services,
            None,
        );
        ran = true;
        commands += run.commands.len();
        items += services.created_items().len();
        returned += run.returned.len();
    }
    DriveInfo {
        ran,
        commands,
        items,
        returned,
        why: None,
    }
}
