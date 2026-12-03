//! Identify a drive, then decrypt every record that addresses it.

use ldb_evm1::{CodegenContext, HostServices, NullHostServices, SubContextAdapter, VmHost};
use ldb_openldb::{Sdf, ROOT_KEY};
use ldb_scsi::{Drive, DryRunDrive, RecordingDrive};

use crate::addressing::{present_record_types, unseal_for_salt, unseal_for_seed};
use crate::LibreDriveError;

/// One record that addresses this drive, with how it was reached.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub index: i32,
    pub payload: Vec<u8>,
    /// The record's 10-bit key (its "type").
    pub key: u16,
    pub how: String,
}

/// The result of identifying a drive: the salt it answered with, the records
/// that address it, and **the identification context**.
///
/// The context must travel with the records, because a record's program calls
/// BACK into it via host call `CODEGEN_SUB`. Discarding it is what left record
/// #1012 asking ident `0x15` of nothing.
pub struct Identified {
    pub salt: Vec<u8>,
    pub candidates: Vec<Candidate>,
    pub ident_ctx: CodegenContext,
    /// Types whose seed was unavailable, with the reason — a SKIP, never fatal.
    pub skipped: Vec<String>,
}

/// Run the identification VM and unseal every record this drive can open.
///
/// # Why every record and not just type-5's
///
/// Type 5 is the unlock record on the Renesas/Pioneer branch, and hard-coding it
/// made "this drive family stores its microcode under a different key"
/// indistinguishable from "this drive is not supported". MEASURED on the LG
/// BU40N (session-013): the type-5 seed program returns `0xFF09E002` — no seed —
/// while types 1 and 2 resolve records #274 and #332 for the very same drive.
///
/// So a type whose seed is unavailable is a **skip with a reason**, never a
/// fatal error, and the search only fails once every type has been tried and no
/// record was found.
pub fn identify(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    trace: Option<&mut dyn FnMut(&str)>,
) -> Result<Identified, LibreDriveError> {
    let (root, _) = sdf.get(&sdf.root, &ROOT_KEY)?;
    let mut ctx = CodegenContext::new(root);
    let mut services = NullHostServices;
    let mut host = VmHost {
        drive,
        services: &mut services,
        sub_context: None,
        trace,
    };

    let salt = ctx.get(0x400, &[], 0x200, &mut host).map_err(|e| {
        LibreDriveError::Identify(format!("the drive did not answer identification: {e}"))
    })?;
    if let Some(t) = host.trace.as_deref_mut() {
        t(&format!("salt {:?}", String::from_utf8_lossy(&salt)));
    }

    let mut candidates: Vec<Candidate> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();

    // Every key type the container holds, not a hardcoded three.
    for key in present_record_types(sdf) {
        let seed = match ctx.get(0x100 + u32::from(key), &[], 0x200, &mut host) {
            Ok(s) => s,
            Err(e) => {
                skipped.push(format!("type-{key}: no seed ({e})"));
                continue;
            }
        };
        let hits = match unseal_for_seed(sdf, key, &seed) {
            Ok(h) => h,
            Err(e) => {
                skipped.push(format!("type-{key}: {e}"));
                continue;
            }
        };
        if hits.is_empty() {
            skipped.push(format!(
                "type-{key}: seed names no record in this container"
            ));
            continue;
        }
        for (index, _aes, payload) in hits {
            candidates.push(Candidate {
                index,
                payload,
                key,
                how: format!("the type-{key} seed"),
            });
        }
    }

    // -- the SECOND addressing route: by name, not by seed (session-020) -----
    //
    // A record is reachable two ways, and this search used to know only one.
    // MEASURED on the LG BU40N: the type-3 and type-4 seeds come back 2 bytes
    // long and name NOTHING, while name `auto` at prefix `mtk:19` reaches
    // #1024 — that family's drive tool, the MediaTek counterpart of the
    // Pioneer's #1017. The seed route CANNOT reach it, so a search that only
    // asked for seeds reported this drive as having two records when it has
    // three, and every caller inherited that blind spot.
    //
    // Appended AFTER the seed hits rather than merged into the loop, so the
    // existing ordering promise (read-only types first) is untouched and a
    // name-addressed record is only ever an addition.
    let seen: std::collections::BTreeSet<i32> = candidates.iter().map(|c| c.index).collect();
    for hit in unseal_for_salt(sdf, &salt) {
        if seen.contains(&hit.index) {
            continue;
        }
        candidates.push(Candidate {
            index: hit.index,
            key: hit.key,
            payload: hit.payload,
            how: format!(
                "the name route (user={:?} prefix={:?})",
                hit.user_name,
                String::from_utf8_lossy(&hit.salt_prefix)
            ),
        });
    }

    if candidates.is_empty() {
        return Err(LibreDriveError::NoRecord {
            salt: String::from_utf8_lossy(&salt).into_owned(),
            skipped: skipped.join("; "),
        });
    }
    Ok(Identified {
        salt,
        candidates,
        ident_ctx: ctx,
        skipped,
    })
}

/// Run one entry point of one record, with the identification context wired in
/// as its sub-context.
///
/// This is the single place a record's program is executed, so every caller
/// inherits the same two invariants: the record gets its sub-context (or it asks
/// `0x15` of nothing), and the drive is whatever the caller handed in (so a
/// `DryRunDrive` really does mean no writes).
pub fn run_record_entry(
    payload: &[u8],
    ident_ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    entry: u32,
    out_cap: usize,
    services: &mut dyn HostServices,
    trace: Option<&mut dyn FnMut(&str)>,
) -> RecordRun {
    let mut ctx = CodegenContext::new(payload.to_vec());
    let mut ident_services = NullHostServices;
    let mut sub = SubContextAdapter::new(ident_ctx, &mut ident_services);
    // makemkvcon's session object intercepts the VM's SCSI callback and answers
    // host-object services (`FUN_006ba1b0`) before anything reaches a drive.
    // Wrapping here — the single place a record runs — gives every run that
    // boundary, so a program asking for one never sends opcode 0 to hardware.
    let mut objects = ldb_scsi::HostObjectServices::new(&mut *drive);
    let mut host = VmHost {
        drive: &mut objects,
        services,
        sub_context: Some(&mut sub),
        trace,
    };

    let (returned, code) = match ctx.get(entry, &[], out_cap, &mut host) {
        Ok(out) => (out, 0),
        Err(e) => (Vec::new(), e.code),
    };
    let (commands, log) = match &ctx.vm {
        Some(vm) => (
            vm.scsi_log
                .iter()
                .map(|(req, res)| ScsiExchange {
                    cdb: ldb_scsi::hex_spaced(&req.cdb),
                    opcode: req.opcode(),
                    status: res.status,
                    data_in: res.data_in.clone(),
                })
                .collect(),
            vm.log_lines.clone(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    RecordRun {
        entry,
        code,
        returned,
        commands,
        log,
    }
}

/// One SCSI exchange a record's program issued.
#[derive(Clone, Debug)]
pub struct ScsiExchange {
    pub cdb: String,
    pub opcode: i16,
    pub status: u8,
    pub data_in: Vec<u8>,
}

/// What running one entry point produced.
#[derive(Clone, Debug)]
pub struct RecordRun {
    pub entry: u32,
    /// 0, or the record's own failure code.
    pub code: u32,
    pub returned: Vec<u8>,
    pub commands: Vec<ScsiExchange>,
    pub log: Vec<String>,
}

// ---------------------------------------------------------------------------
// Identification through the transcript cache
// ---------------------------------------------------------------------------

/// Where an identification came from — evidence that travels with the answer.
///
/// The distinction is not cosmetic. "Identified from a stored transcript" means
/// **the drive was not touched**, which is the whole reason the cache exists
/// (see [`crate::cache`]). A caller reporting a LibreDrive verdict needs to be
/// able to say which of the two it was, exactly as it reports the medium state
/// and the peek CDB.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum IdentitySource {
    /// Replayed from `$XDG_CACHE_HOME/openldb/identify/<key>.json`. No command
    /// reached the hardware.
    StoredTranscript { path: String, exchanges: usize },
    /// Identified against the drive and stored, so no later run has to.
    MeasuredAndStored { path: String, exchanges: usize },
    /// Identified against the drive; storing it did not happen, and why.
    Measured { why: String },
    /// Replayed from a measurement made earlier in this same process (the disk
    /// cache was off or unwritable). No command reached the hardware.
    Remembered { exchanges: usize },
    /// Not a physical drive (replay, synthetic, null), so there is nothing to
    /// cache and nothing to protect.
    NotPhysical,
}

impl IdentitySource {
    pub fn describe(&self) -> String {
        match self {
            IdentitySource::StoredTranscript { path, exchanges } => format!(
                "identified from the stored transcript ({exchanges} exchanges, {path}); \
                 the drive was not touched"
            ),
            IdentitySource::MeasuredAndStored { path, exchanges } => format!(
                "identified against the drive and cached ({exchanges} exchanges, {path}); \
                 later runs will not touch the drive to identify it"
            ),
            IdentitySource::Measured { why } => {
                format!("identified against the drive, not cached ({why})")
            }
            IdentitySource::Remembered { exchanges } => format!(
                "identified from this run's own earlier measurement ({exchanges} exchanges); \
                 the drive was not touched"
            ),
            IdentitySource::NotPhysical => "identified from a non-physical backend".into(),
        }
    }

    /// Did this identification issue commands to real hardware?
    pub fn touched_the_drive(&self) -> bool {
        matches!(
            self,
            IdentitySource::MeasuredAndStored { .. } | IdentitySource::Measured { .. }
        )
    }
}

/// Identify a drive, preferring its stored transcript over touching it.
///
/// **This is what callers should use.** Bare [`identify`] is the primitive; it
/// always runs the identification VM against whatever backend it is handed,
/// which on the MediaTek family is precisely the traffic that takes the vendor
/// channel down before the enable (see [`crate::cache`] for the measurement).
///
/// On a **real** drive:
///
/// 1. a stored transcript is replayed if there is one — zero commands to the
///    hardware beyond the single INQUIRY that names it;
/// 2. otherwise the VM runs **behind a [`DryRunDrive`]**, because a *seed*
///    program can write: MEASURED on the BU40N (session-013), generating the
///    type-5 seed issued a real 16-byte vendor `3b 06` WRITE BUFFER. Identifying
///    a drive must not change it;
/// 3. and the resulting transcript is stored, so step 1 applies from then on —
///    including for the *next call in this same process*, which is how this one
///    mechanism replaces Python's in-process memo as well as its disk cache.
///
/// On a non-physical backend the drive is used directly: there is no hardware to
/// protect, and wrapping a replay transcript in an interceptor would answer its
/// own synthetic GOOD instead of the recorded reply.
pub fn identify_cached(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    cache: &crate::cache::IdentityCache,
    mut trace: Option<&mut dyn FnMut(&str)>,
) -> Result<(Identified, IdentitySource), LibreDriveError> {
    if !drive.is_real() {
        let id = identify(sdf, drive, reborrow_trace(&mut trace))?;
        return Ok((id, IdentitySource::NotPhysical));
    }

    if let Some((path, mut replay)) = cache.load(drive) {
        let exchanges = replay.len();
        // A transcript that parses is not necessarily one that still answers.
        // A stored run can be truncated or stale (the same hardware keyed it,
        // but its exchanges no longer cover a command identification requires),
        // and the cache contract says such a file degrades to re-measuring, not
        // to refusing every future identification.
        if let Ok(id) = identify(sdf, &mut replay, reborrow_trace(&mut trace)) {
            return Ok((
                id,
                IdentitySource::StoredTranscript {
                    path: path.display().to_string(),
                    exchanges,
                },
            ));
        }
        cache.forget(drive);
    }

    if let Some(mut replay) = cache.recall(drive) {
        let exchanges = replay.len();
        if let Ok(id) = identify(sdf, &mut replay, reborrow_trace(&mut trace)) {
            return Ok((id, IdentitySource::Remembered { exchanges }));
        }
        cache.forget(drive);
    }

    // Measure it once. `silent()` because a dry run is expected here and the
    // intercepted-write notice would read as an alarm rather than as the normal
    // course of identifying a drive.
    let mut recorder = RecordingDrive::new(DryRunDrive::new(&mut *drive).silent());
    let id = identify(sdf, &mut recorder, reborrow_trace(&mut trace))?;
    let exchanges = recorder.exchanges;
    cache.remember(drive, &exchanges);

    if !cache.is_enabled() {
        return Ok((
            id,
            IdentitySource::Measured {
                why: "the transcript cache is disabled".into(),
            },
        ));
    }
    match cache.save(drive, &exchanges) {
        Ok(path) => Ok((
            id,
            IdentitySource::MeasuredAndStored {
                path: path.display().to_string(),
                exchanges: exchanges.len(),
            },
        )),
        Err(why) => Ok((id, IdentitySource::Measured { why })),
    }
}

/// Re-lend the optional tracer to one `identify` call.
///
/// `Option<&mut dyn FnMut>` cannot be moved more than once; a reborrow keeps
/// the same callback available for the replay *and* the measurement that may
/// follow it.
fn reborrow_trace<'a>(
    trace: &'a mut Option<&mut dyn FnMut(&str)>,
) -> Option<&'a mut dyn FnMut(&str)> {
    trace.as_mut().map(|f| &mut **f as &mut dyn FnMut(&str))
}
