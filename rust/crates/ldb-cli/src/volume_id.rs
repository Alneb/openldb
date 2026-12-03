//! **One** implementation of "get this disc's Volume ID".
//!
//! # Why this is a module and not three call sites
//!
//! Three commands need the same sixteen bytes, and each had grown its own way
//! of asking for them:
//!
//! ```text
//!   disc vid    the licensed AACS key class first, LibreDrive as the fallback
//!   disc vuk    the same -- a second copy of it, in a different file
//!   rip/extract/dump   nothing at all. `ensure_keys` ran the key ladder with
//!                      `volume_id: None`, so on a disc in no catalogue it
//!                      reached the Media Key and stopped one rung short of the
//!                      VUK, and reported "no key" for a disc it could have
//!                      opened.
//! ```
//!
//! Three copies of a question is three answers. The first two had already
//! drifted once — `vuk` used to go straight to LibreDrive and never ask the
//! legitimate route at all — and the third simply did not ask. So the question
//! is asked in one place, and the commands differ only in the plan they
//! pass.
//!
//! # The order, and why it is not negotiable
//!
//! **Host verification first.** `REPORT KEY (Volume ID)` is the dialogue a
//! licensed player has with a drive, using the host certificate the key store
//! holds. It costs one command, and on an enforcing drive its refusal is itself
//! the measurement of enforcement. Only then the LibreDrive vendor peek, which
//! reads the value out of the drive's own memory.
//!
//! When both answer, they are compared. Agreement is the evidence that the peek
//! is reading *this disc's* Volume ID rather than a stale buffer — which is a
//! real failure mode, and the reason the two routes are worth running together
//! rather than stopping at the first.
//!
//! # The write is confirmed, always
//!
//! The peek may need a vendor microcode upload to the drive. That is a WRITE, it
//! is what `--unlock` (or the shared `-y`) pre-authorises, and with neither it
//! prompts. A closed stdin reads as "no". Automation that wants it must say so.

use std::path::Path;

use crate::device::{DriveArgs, Gated};

/// What to ask, and how far to go to get an answer.
///
/// Named fields rather than a row of `bool` arguments: `acquire(g, d, c, true,
/// false, true, false)` is unreadable at the call site and swapping two of them
/// compiles.
#[derive(Clone, Copy, Debug)]
pub struct VidPlan {
    /// Ask the AACS key class (host verification) first.
    pub report_key: bool,
    /// Fall back to the LibreDrive vendor peek.
    pub libredrive: bool,
    /// Enable the drive at all. `false` measures what a cold drive answers.
    pub enable: bool,
    /// Run the drive-info sweep (entry 0x004), as makemkvcon does.
    pub drive_info: bool,
}

impl VidPlan {
    /// What a command that just wants the key should ask: both routes, the
    /// legitimate one first, the enable announced as it happens.
    pub fn full() -> Self {
        Self {
            report_key: true,
            libredrive: true,
            enable: true,
            drive_info: true,
        }
    }
}

/// The answer, with everything needed to report how it was reached.
///
/// `why` is mandatory and never empty — a Volume ID with no account of where it
/// came from is not reportable, and the two routes are not interchangeable.
pub struct VolumeId {
    /// The 16 bytes, when anything answered.
    pub vid: Option<Vec<u8>>,
    /// `"report_key"`, `"libredrive"`, or `""` when nothing answered.
    pub route: &'static str,
    /// How the answer was reached, in words; never empty.
    pub why: String,
    /// What the AACS key class said, for `--json`. Null when it was not asked.
    pub key_class: serde_json::Value,
    /// What the LibreDrive read returned, for `--json`.
    pub libredrive: serde_json::Value,
    /// The peek's refusals, in order, when it would not answer.
    pub refusals: Vec<String>,
    /// Set when BOTH routes answered: whether they agree.
    pub agreement: Option<&'static str>,
    /// The value the key class returned, kept separately so a caller can record
    /// that this drive serves it — a fact about the DRIVE, not the disc.
    pub report_key_vid: Option<String>,
    /// The value the LibreDrive route returned, when it was the one used.
    pub libredrive_vid: Option<String>,
}

/// Ask the drive for the disc's Volume ID.
///
/// `announce` takes every line of narration, so the caller decides whether this
/// is a headline (`disc vid`) or a step inside something larger (`rip`), without
/// this function having to know.
pub fn acquire_volume_id(
    gated: &mut Gated<'_>,
    args: &DriveArgs,
    dataset: Option<&Path>,
    plan: &VidPlan,
    announce: &mut dyn FnMut(&str),
) -> VolumeId {
    let mut got = VolumeId {
        vid: None,
        route: "",
        why: "nothing was asked".into(),
        key_class: serde_json::Value::Null,
        libredrive: serde_json::Value::Null,
        refusals: Vec::new(),
        agreement: None,
        report_key_vid: None,
        libredrive_vid: None,
    };

    // -- 1. the legitimate route -------------------------------------------
    if plan.report_key {
        announce("[report] asking the AACS key class -- the dialogue a licensed player uses");
        let asked = ldb_aacs::interrogate_key_class(gated.drive());
        let rk = &asked.volume_id;
        announce(&format!(
            "[report] {} -- {}",
            if rk.served { "SERVED" } else { "refused" },
            rk.reason
        ));
        if rk.served {
            if let Some(v) = &rk.vid {
                got.report_key_vid = Some(v.clone());
                got.vid = ldb_keystore_hex(v);
                got.route = "report_key";
                got.why = "served by the AACS key class (host verification)".into();
            }
        }
        got.key_class = serde_json::json!({ "volume_id": rk, "formats": asked.formats });
    }

    // -- 2. the vendor peek, only because the first would not --------------
    if plan.libredrive {
        if got.vid.is_some() {
            // Still worth running: two independent readings that agree are the
            // only evidence the peek is not reading a stale buffer. But it is
            // NOT worth a write to the drive, so a cold drive stops here.
            if !plan.enable {
                return got;
            }
        }
        let sdf = match ldb_openldb::locate_dataset(dataset)
            .map_err(|e| e.to_string())
            .and_then(|loc| {
                announce(&format!("[dataset] {}", loc.describe()));
                ldb_openldb::load_sdf(&loc.path).map_err(|e| e.to_string())
            }) {
            Ok(s) => s,
            Err(e) => {
                announce(&format!("[vid]    no dataset, so no vendor peek: {e}"));
                return got;
            }
        };
        let cache = args.identity_cache();
        let ready = match gated.ready() {
            Ok(r) => r,
            Err(why) => {
                announce(&format!("[vid]    no disc, so no Volume ID: {why}"));
                return got;
            }
        };
        if got.vid.is_none() && plan.report_key {
            announce("[vid]    falling back to LibreDrive -- the drive's own record, by peek");
        }
        let mut confirm = crate::announce_unlock();
        match ldb_libredrive::read_volume_id(
            &sdf,
            ready,
            &cache,
            plan.enable,
            plan.drive_info,
            &mut confirm,
        ) {
            Ok(Ok(r)) => {
                announce(&format!(
                    "[vid]    {}   (record #{} entry 0x{:03x})",
                    r.volume_id.vid, r.volume_id.record_index, r.volume_id.entry
                ));
                got.libredrive_vid = Some(r.volume_id.vid.clone());
                if got.vid.is_none() {
                    got.vid = ldb_keystore_hex(&r.volume_id.vid);
                    got.route = "libredrive";
                    got.why = "read from the drive by LibreDrive vendor peek".into();
                }
                got.libredrive = serde_json::to_value(&r).unwrap_or(serde_json::Value::Null);
            }
            Ok(Err(refusal)) => {
                announce("[vid]    not served by the LibreDrive route");
                for a in &refusal.attempts {
                    announce(&format!("         {a}"));
                }
                got.refusals = refusal.attempts;
            }
            Err(e) => announce(&format!("[vid]    the LibreDrive read failed: {e}")),
        }
    }

    // -- 3. the comparison, when there is one to make ----------------------
    got.agreement = match (&got.report_key_vid, &got.libredrive_vid) {
        (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
            announce(
                "[vid]    BOTH SOURCES AGREE -- the key class and the vendor peek returned \
                 the same 16 bytes, which is evidence the peek is reading THIS disc",
            );
            Some("agree")
        }
        (Some(_), Some(_)) => {
            announce(
                "[vid]    THE TWO SOURCES DISAGREE. One of them is not this disc's Volume \
                 ID; nothing derived from either should be trusted until it is known which",
            );
            Some("conflict")
        }
        (Some(_), None) => Some("report_key_only"),
        (None, Some(_)) => Some("libredrive_only"),
        (None, None) => {
            got.why = "neither route served a Volume ID".into();
            None
        }
    };
    got
}

/// Hex -> bytes, dropping a malformed value rather than propagating it.
///
/// A drive that answered with something that is not 32 hex characters has not
/// answered, and carrying `Some(garbage)` into a key ladder produces a wrong key
/// with a confident provenance.
fn ldb_keystore_hex(s: &str) -> Option<Vec<u8>> {
    ldb_openldb::unhex(s).ok().filter(|v| v.len() == 16)
}

/// Is LibreDrive active on this drive right now?
///
/// # Why a command that is about to DECRYPT asks this
///
/// A drive that is not in LibreDrive mode does not refuse an AACS stream — it
/// serves one, with the 16-byte cleartext head of every Aligned Unit correct and
/// the encrypted body **substituted**. Nothing downstream can see that: the
/// sample fails to validate, the payload is written as ciphertext, and every
/// explanation on offer is about keys. So the commands that decrypt ask this
/// FIRST and enable when the answer is no, rather than inferring it afterwards
/// from a key that did not work.
///
/// It deliberately does **not** compare two reads. That test (`ldb_disc::
/// content_trust`, read-comparison fallback) trusts a drive when a unit reads the same
/// twice, and session-040 measured a locked BDR-UD04 returning byte-identical
/// substituted data across three separate processes — so it can answer "fine"
/// about a drive that is withholding. Asking the drive's own record is a
/// different question with no such blind spot.
///
/// **False on any doubt.** No dataset, no disc, a refused status read and an
/// unidentifiable drive all return `false`, because the caller's next move —
/// enable it and say so — is the safe one in every one of those cases, and an
/// optimistic `true` here is exactly how 25 GB of ciphertext got written.
pub fn libredrive_is_active(
    gated: &mut Gated<'_>,
    args: &DriveArgs,
    dataset: Option<&Path>,
) -> bool {
    let Ok(sdf) = ldb_openldb::locate_dataset(dataset)
        .map_err(|e| e.to_string())
        .and_then(|loc| ldb_openldb::load_sdf(&loc.path).map_err(|e| e.to_string()))
    else {
        return false;
    };
    let cache = args.identity_cache();
    ldb_libredrive::libredrive_state(&sdf, gated.drive(), &cache)
        .map(|s| s.state.active())
        .unwrap_or(false)
}

/// The decrypt-path rule: no content is decrypted against a drive whose
/// LibreDrive state was never checked. A stock drive on a BEE-flagged AACS 2.0
/// disc scrambles content reads, and every route then fails indistinguishably
/// from a wrong key — the sentence below is what explains the failure.
///
/// Returns the Volume ID the enable sequence read, when it ran and got one; a
/// caller that still needs one asks again only when this is `None`.
pub fn ensure_libredrive_active(
    gated: &mut Gated<'_>,
    args: &DriveArgs,
    dataset: Option<&Path>,
) -> Option<Vec<u8>> {
    if libredrive_is_active(gated, args, dataset) {
        // Logged even though nothing was done: "the drive was already unlocked"
        // and "nobody ever checked" look identical in a log otherwise, and
        // telling those apart is most of what this line is for.
        eprintln!("[unlock] LibreDrive already active");
        return None;
    }
    eprintln!("[unlock] LibreDrive not active -- enabling it before decrypting");
    let got = acquire_volume_id(gated, args, dataset, &VidPlan::full(), &mut |line| {
        eprintln!("{line}");
    });
    let now = libredrive_is_active(gated, args, dataset);
    if now {
        eprintln!("[unlock] LibreDrive now active");
    } else {
        // NOT an error: writing ciphertext is a legitimate outcome, and a person
        // who asked for three titles should not lose them to one refusal. But it
        // is said plainly, because this is the sentence that explains every
        // "the key does not work" that follows it.
        eprintln!(
            "[unlock] LibreDrive still not active -- expect decryption to fail ({})",
            got.why
        );
    }
    got.vid
}
