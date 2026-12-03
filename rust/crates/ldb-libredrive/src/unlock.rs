//! Putting a drive into LibreDrive mode. **The one state-changing path.**
//!
//! Ported from `libredrive.py:1244-2320`.

use ldb_evm1::{CodegenContext, MemoryItemStore};
use ldb_openldb::Sdf;
use ldb_scsi::{detect_degraded, hex_spaced, unhex, Drive, DryRunDrive};

use crate::cache::IdentityCache;
use crate::entries::{microcode_verdict, probe_order, record_entry_points, MICROCODE_BANNER};
use crate::identify::{identify_cached, run_record_entry, Candidate, IdentitySource};
use crate::prologue::{arm_vendor_channel, ArmedChannel, CountingDrive};
use crate::status::{libredrive_state, status_from_record, LibreDriveState};
use crate::LibreDriveError;

/// A microcode upload discovered by dry run, and the evidence that it is one.
///
/// **Constructible only by [`plan_unlock`]**, which builds it from a write that
/// a `DryRunDrive` intercepted. There is no way to fabricate a plan for a write
/// nobody observed the record wanting to make.
#[derive(Clone, Debug)]
pub struct UnlockPlan {
    pub record_index: i32,
    pub entry: u32,
    pub cdb: Vec<u8>,
    pub data_out: Vec<u8>,
    /// Why this write was judged to be microcode — never a bare bool.
    pub why: String,
    record_payload: Vec<u8>,
}

impl UnlockPlan {
    pub fn describe(&self) -> String {
        format!(
            "record #{} entry 0x{:03x}: {} with {} B of payload ({})",
            self.record_index,
            self.entry,
            hex_spaced(&self.cdb),
            self.data_out.len(),
            self.why
        )
    }

    /// The payload's own words, quoted to whoever approves the write.
    pub fn banner(&self) -> String {
        let at = self
            .data_out
            .windows(MICROCODE_BANNER.len())
            .position(|w| w == MICROCODE_BANNER);
        match at {
            Some(i) => {
                let end = (i + 96).min(self.data_out.len());
                String::from_utf8_lossy(&self.data_out[i..end])
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect()
            }
            None => "(no banner in the payload)".into(),
        }
    }
}

/// Find, by dry run against THIS drive, which entry point unlocks it.
///
/// Every candidate runs inside a [`DryRunDrive`], so the reads are real and the
/// writes are captured and dropped. The known entry point is tried first for
/// speed; if it is not the one — another drive family, a newer container — the
/// rest are tried, so the tool degrades to a **search** instead of to a wrong
/// answer.
pub fn plan_unlock(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    cache: &IdentityCache,
) -> Result<(UnlockPlan, Vec<Candidate>), LibreDriveError> {
    let (mut id, _identity) = identify_cached(sdf, drive, cache, None)?;
    let candidates = id.candidates.clone();
    let mut inspected = 0usize;
    for c in &candidates {
        let found = find_microcode_write(&c.payload, &mut id.ident_ctx, drive, &mut inspected);
        if let Some(w) = found {
            return Ok((
                UnlockPlan {
                    record_index: c.index,
                    entry: w.entry,
                    cdb: w.cdb,
                    data_out: w.data_out,
                    why: w.why,
                    record_payload: c.payload.clone(),
                },
                candidates,
            ));
        }
    }
    Err(LibreDriveError::NoUnlockEntry {
        records: candidates.len(),
        inspected,
    })
}

/// A microcode upload one record's entry point wanted to make, as seen by a dry
/// run.
#[derive(Clone, Debug)]
pub struct MicrocodeWrite {
    pub entry: u32,
    pub cdb: Vec<u8>,
    pub data_out: Vec<u8>,
    pub why: String,
}

/// Probe ONE already-unsealed record for the entry point that uploads the
/// enable microcode.
///
/// Split out of [`plan_unlock`] so the dataset builder can ask the same question
/// of a record it already holds — **reusing an unsealed payload so the drive is
/// not re-identified.** Re-identifying after a peek cycle perturbs the identity
/// read and fails; identification happens once, from a clean state.
///
/// Discovering which entry uploads microcode must never upload it, so probing is
/// ALWAYS behind the interceptor regardless of what the caller asked for. An
/// entry point that faults or returns an error code is a normal outcome here —
/// most refuse until the drive is unlocked. What matters is only what it tried
/// to WRITE on the way.
pub fn find_microcode_write(
    payload: &[u8],
    ident_ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    inspected: &mut usize,
) -> Option<MicrocodeWrite> {
    for entry in probe_order(&record_entry_points(payload)) {
        *inspected += 1;
        let mut probe = DryRunDrive::new(&mut *drive).silent();
        let mut services = MemoryItemStore::new();
        let _ = run_record_entry(
            payload,
            ident_ctx,
            &mut probe,
            entry,
            0x4000,
            &mut services,
            None,
        );
        for w in &probe.intercepted {
            let cdb = unhex(&w.cdb).unwrap_or_default();
            let data = unhex(&w.data_out).unwrap_or_default();
            if let Some(why) = microcode_verdict(&cdb, &data) {
                return Some(MicrocodeWrite {
                    entry,
                    cdb,
                    data_out: data,
                    why,
                });
            }
        }
    }
    None
}

/// What a real unlock attempt did.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct UnlockOutcome {
    pub ok: bool,
    /// Whether the write was actually sent.
    pub performed: bool,
    pub reason: Option<String>,
    pub code: Option<u32>,
    /// Did an accepted vendor WRITE BUFFER really go over the wire?
    pub wrote_window: bool,
    pub settled: Vec<u32>,
    pub settle_skipped: Option<String>,
    pub exchanges: Vec<String>,
}

/// Run the planned entry point **for real**. The state-changing step.
///
/// `armed` is CHECKED, not trusted: if any command slipped in between arming and
/// here, the write would be accepted and do nothing (measured on the LG BU40N),
/// which is the single most confusing failure this tool can produce — a success
/// status and no effect. Refusing to send it, and saying exactly how many
/// commands intervened, turns that into a bug report instead of a mystery.
///
/// The `ArmedChannel` is taken **by value** and is not `Clone`, so it cannot be
/// reused for a second write.
pub fn perform_unlock(
    plan: &UnlockPlan,
    drive: &mut dyn Drive,
    ident_ctx: &mut CodegenContext,
    armed: Option<ArmedChannel>,
    current_count: usize,
) -> UnlockOutcome {
    let mut out = UnlockOutcome::default();

    match &armed {
        Some(a) => {
            let stale = a.intervening(current_count);
            if stale != 0 {
                out.reason = Some(format!(
                    "vendor channel was disarmed: {stale} command(s) reached the drive \
                     between the enumeration prologue and the unlock write. The write \
                     would be accepted and inert. Re-arm immediately before writing."
                ));
                return out;
            }
        }
        None if drive.is_real() => {
            out.reason = Some(
                "refusing to write without an armed vendor channel: call \
                 arm_vendor_channel() and pass its ArmedChannel -- on a real drive the \
                 unlock write is inert without the prologue immediately before it"
                    .into(),
            );
            return out;
        }
        None => {}
    }

    // THE FULL HOST ABI, not NULL slots (session-021).
    //
    // A context built without services is NullHostServices, every callback slot
    // NULL, and a record that wants to hand something back gets -38 from
    // item_create, shrugs, and takes a different path -- silently. The enable is
    // not exempt. MEASURED (LG BU40N): with NULL slots the enable program writes
    // and then loops `3c 01 44` four times and gives up with 0xFF127000, never
    // issuing the `3c 01 45` probe that sits right beside the write in its own
    // CDB table. The real makemkvcon's wire order on the same drive is
    // write -> `3c 01 45` -> `3c 01 44` -> 64 B of status. Same record, same
    // payload, different path: the difference is what the host OFFERED the
    // program, so offer it everything.
    let mut services = MemoryItemStore::new();
    let run = run_record_entry(
        &plan.record_payload,
        ident_ctx,
        drive,
        plan.entry,
        0x4000,
        &mut services,
        None,
    );
    out.performed = true;
    out.ok = run.code == 0;
    if !out.ok {
        out.code = Some(run.code);
        out.reason = Some(format!("the unlock program returned 0x{:08X}", run.code));
    }

    // Did an accepted vendor WRITE BUFFER actually go over the wire? Derived
    // from the TRAFFIC rather than from the program's return code, which cannot
    // distinguish "did not run" from "ran and was refused".
    out.wrote_window = run
        .commands
        .iter()
        .any(|c| matches!(c.opcode, 0x3B | 0x55) && c.status == 0);

    // The VM's error code says the PROGRAM gave up; it does not say what the
    // DRIVE said. That distinction is the whole diagnosis -- a rejected write
    // and a write the drive never saw produce the same VM code -- so the last
    // exchanges and their status are always reported, success or failure.
    out.exchanges = run
        .commands
        .iter()
        .rev()
        .take(6)
        .map(|c| format!("{} -> status {}", c.cdb, c.status))
        .collect();

    // Settle ONLY if the enable did not take.
    //
    // Session-007 measured, on the Pioneer, that stopping right after the write
    // leaves the drive degraded while running the record's remaining entry
    // points leaves it healthy. True, and the repair is kept. But "the write did
    // not complete" was generalised into "always", and the follow-up entries are
    // exactly the record's TEARDOWN: they UNDO the enable.
    //
    // GROUND TRUTH: after its enable write, makemkvcon issues `3c 01 45`,
    // `3c 01 44` and then goes straight to the disc. It never sweeps the
    // record's entry points. A completed enable IS the healthy state.
    //
    // The condition is NOT `ok`: the enable program returns a non-zero code on
    // the Pioneer even when the drive ends up active. So ask the DRIVE, through
    // the record's own status entry.
    let active = if drive.is_real() {
        status_from_record(&plan.record_payload, ident_ctx, drive, plan.record_index).active()
    } else {
        false
    };
    if active {
        out.settle_skipped = Some(
            "the drive reports LibreDrive ACTIVE; settling would run the record's \
             teardown entries and undo it"
                .into(),
        );
    } else {
        out.settled = settle(&plan.record_payload, ident_ctx, drive, plan.entry);
    }
    out
}

/// Run the record's remaining entry points so the drive is not left half-patched.
fn settle(
    payload: &[u8],
    ident_ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    skip: u32,
) -> Vec<u32> {
    let mut done = Vec::new();
    for entry in record_entry_points(payload) {
        if entry == skip {
            continue;
        }
        let mut services = MemoryItemStore::new();
        let _ = run_record_entry(
            payload,
            ident_ctx,
            drive,
            entry,
            0x1000,
            &mut services,
            None,
        );
        done.push(entry);
    }
    done
}

/// The full report of an unlock attempt.
#[derive(Clone, Debug, serde::Serialize)]
pub struct UnlockReport {
    pub already: bool,
    pub enabled: bool,
    pub mid_patch: bool,
    pub before: LibreDriveState,
    pub after: LibreDriveState,
    pub plan: Option<String>,
    pub result: Option<UnlockOutcome>,
    /// Present only when the drive was left mid-patch.
    pub power_cycle_advice: Option<String>,
    /// How the drive was identified — stored transcript or fresh measurement.
    /// Evidence, for the same reason the peek CDB travels with the Volume ID: a
    /// failed enable preceded by our own identification traffic is a different
    /// claim from one preceded by makemkvcon's exact sequence.
    pub identity: IdentitySource,
}

/// Put the drive into LibreDrive mode: plan, confirm, run, verify.
///
/// # Order is the whole algorithm here
///
/// Everything that READS the drive — state, identification, entry-point
/// discovery — happens FIRST; the prologue is replayed LAST; the write is the
/// very next command after it.
///
/// It used to be the other way round (arm, then identify, then probe, then
/// write) and that is why the LG BU40N never unlocked: diffed against
/// `sgio-trace` output from the real makemkvcon (session-013), our first 21
/// commands were byte-identical to its prologue and our unlock payload was
/// byte-identical to its write — but we inserted 21 more commands of our own
/// discovery traffic in between, and the drive accepted the write **as a no-op**.
///
/// `confirm` is a callback returning whether to proceed; it is handed the plan's
/// description and the payload's own banner, so whoever approves is reading the
/// drive vendor's words rather than ours.
pub fn unlock_drive<D: Drive>(
    sdf: &Sdf,
    drive: D,
    cache: &IdentityCache,
    confirm: &mut dyn FnMut(&UnlockPlan) -> bool,
) -> Result<UnlockReport, LibreDriveError> {
    // Wrapped in a counter so `perform_unlock` can PROVE nothing intervened,
    // instead of us believing it did not.
    let mut counting = CountingDrive::new(drive);

    // -- read-only phase: learn everything, touch nothing that matters -------
    let status = libredrive_state(sdf, &mut counting, cache)?;
    let before = status.state;
    let identity = status.identity;
    if before.active() {
        return Ok(UnlockReport {
            already: true,
            enabled: true,
            mid_patch: false,
            after: before.clone(),
            before,
            plan: None,
            result: None,
            power_cycle_advice: None,
            identity,
        });
    }

    let (plan, _candidates) = plan_unlock(sdf, &mut counting, cache)?;
    // The ident context has to be rebuilt here because `plan_unlock` consumed
    // its own; a record's program needs one to call back into (host call
    // CODEGEN_SUB) or it asks ident 0x15 of nothing. With the transcript cache
    // in play this rebuild costs the drive nothing: it replays.
    let (mut id, _again) = identify_cached(sdf, &mut counting, cache, None)?;

    if !confirm(&plan) {
        return Ok(UnlockReport {
            already: false,
            enabled: false,
            mid_patch: false,
            after: before.clone(),
            before,
            plan: Some(plan.describe()),
            result: Some(UnlockOutcome {
                reason: Some("confirmation declined".into()),
                ..Default::default()
            }),
            power_cycle_advice: None,
            identity,
        });
    }

    // -- arming phase: the last thing before the write -----------------------
    // The record's status entry runs between the prologue and the enable; it is
    // what made the BU40N accept the upload, so it belongs inside arming and
    // must precede the `at_count` sample.
    let armed = if counting.is_real() {
        let mut status = |d: &mut CountingDrive<D>| {
            let _ = status_from_record(
                &plan.record_payload,
                &mut id.ident_ctx,
                d,
                plan.record_index,
            );
        };
        Some(arm_vendor_channel(&mut counting, Some(&mut status)))
    } else {
        None
    };
    let count = counting.count;
    let result = perform_unlock(&plan, &mut counting, &mut id.ident_ctx, armed, count);

    let after = libredrive_state(sdf, &mut counting, cache)?.state;

    // Mid-patch is "the window was written AND the drive is now answering with
    // empty data". NOT "the signature is absent": settling deliberately clears
    // the signature, so keying on that reported a healthy, settled drive as
    // broken. `detect_degraded` asks the only question that matters to a user --
    // is the drive still able to answer -- and it is the exact symptom observed.
    let mid_patch =
        result.wrote_window && counting.is_real() && detect_degraded(&mut counting).is_some();

    Ok(UnlockReport {
        already: false,
        enabled: after.active(),
        mid_patch,
        before,
        after,
        plan: Some(plan.describe()),
        result: Some(result),
        power_cycle_advice: mid_patch.then(|| ldb_scsi::POWER_CYCLE_ADVICE.to_string()),
        identity,
    })
}
