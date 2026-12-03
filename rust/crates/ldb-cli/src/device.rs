//! Turning `--device` (or its absence) into a drive.
//!
//! # Why the one/many/none decision lives HERE and not in `ldb-scsi`
//!
//! Enumerating drives is a capability; *refusing to guess between two of them
//! and telling a person to pass a flag* is interface behaviour. A library that
//! another program embeds should hand back the list and let the caller decide —
//! a daemon with two drives wants to use both, not be told off.

use std::path::PathBuf;

use ldb_libredrive::IdentityCache;
use ldb_scsi::{
    discover_drives, Drive, DriveNode, NotReady, Readiness, ReadyDrive, ReplayDrive, SgioDrive,
    WaitOptions, DEFAULT_MEDIUM_TIMEOUT,
};

/// Where the drive comes from. Exactly one of these, enforced by clap.
// `Default` so a command that never touches a drive (every `store` one) can
// construct the callee's Cli without inventing values for flags it does not have.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct DriveArgs {
    /// The drive to talk to, e.g. /dev/sr0. Omit it and the single attached
    /// drive is used; with more than one attached this is required.
    #[arg(long, global = true)]
    pub device: Option<PathBuf>,

    /// Replay a recorded transcript instead of touching hardware.
    #[arg(long, global = true, conflicts_with = "device")]
    pub replay: Option<PathBuf>,

    /// Do not wait for the disc to finish loading.
    ///
    /// The escape hatch for the case where *not-ready is the thing being
    /// measured*. Every answer obtained this way is stamped
    /// `readiness: bypassed` in the JSON, so it can never be confused with one
    /// taken from a settled drive.
    #[arg(long, global = true)]
    pub no_wait_medium: bool,

    /// How long to wait for the disc, in seconds. The BU40N routinely needs
    /// 30-40s from a cold tray close.
    #[arg(long, global = true, value_name = "S", default_value_t = DEFAULT_MEDIUM_TIMEOUT.as_secs())]
    pub medium_timeout: u64,

    /// Identify the drive by asking it, never from the stored transcript.
    ///
    /// This is how you MEASURE a cold identification deliberately. It is not a
    /// neutral choice: on the MediaTek family the identification VM's own
    /// vendor `3c 06` READ BUFFERs take the channel down before the enable, so
    /// this flag can make a subsequent unlock inert. That is exactly why it is
    /// a flag and not the default.
    #[arg(long, global = true)]
    pub no_identity_cache: bool,

    /// Where identification transcripts live.
    /// Default: $XDG_CACHE_HOME/openldb/identify (i.e. ~/.cache/openldb/identify).
    #[arg(long, global = true, value_name = "DIR")]
    pub identity_cache: Option<PathBuf>,

    /// Delete this drive's stored transcript first, so it is identified afresh
    /// and re-cached. For the case where the stored one is believed wrong.
    #[arg(long, global = true)]
    pub forget_identity: bool,
}

impl DriveArgs {
    /// The identification transcript store these flags describe.
    ///
    /// Built HERE rather than read from the environment inside the library,
    /// because which cache (or none) was used changes what the drive was asked
    /// — and a library that consults `$OPENLDB_NO_IDENTITY_CACHE` behind its
    /// caller's back makes that unanswerable from the call site.
    pub fn identity_cache(&self) -> IdentityCache {
        if self.no_identity_cache {
            return IdentityCache::disabled();
        }
        match &self.identity_cache {
            Some(dir) => IdentityCache::at(dir.clone()),
            None => IdentityCache::from_env(),
        }
    }
}

/// The backend a command was told to use.
pub enum Resolved {
    /// Real hardware over SG_IO.
    Real(SgioDrive),
    /// A recorded transcript.
    Replay(ReplayDrive),
}

impl Resolved {
    /// The backend as the `Drive` trait object every library function takes.
    pub fn as_drive(&mut self) -> &mut dyn Drive {
        match self {
            Resolved::Real(d) => d,
            Resolved::Replay(d) => d,
        }
    }
    /// The backend's name, for the report header.
    pub fn name(&self) -> String {
        match self {
            Resolved::Real(d) => d.name(),
            Resolved::Replay(d) => d.name(),
        }
    }
}

/// Resolve the drive, refusing to guess when the answer is ambiguous.
///
/// * `--replay FILE` — use the transcript.
/// * `--device PATH` — use that node.
/// * neither, and **exactly one** optical drive attached — use it, and say so.
/// * neither, and **several** — refuse, list them, ask for `--device`.
/// * neither, and **none** — refuse, saying no drive was found.
pub fn resolve(args: &DriveArgs) -> Result<Resolved, String> {
    if let Some(path) = &args.replay {
        return ReplayDrive::from_file(path)
            .map(Resolved::Replay)
            .map_err(|e| format!("cannot read the transcript {}: {e}", path.display()));
    }
    if let Some(path) = &args.device {
        return SgioDrive::open(path)
            .map(Resolved::Real)
            .map_err(|e| format!("{e}"));
    }

    let found = discover_drives();
    match found.len() {
        0 => Err(
            "no optical drive found on this machine (looked for /dev/sr*). \
                  Pass --device explicitly, or --replay to work from a transcript."
                .into(),
        ),
        1 => {
            let only = &found[0];
            // Say which drive was picked. Autodetection that is silent is
            // indistinguishable from the user having chosen, and on a
            // state-changing command that difference matters.
            eprintln!("[drive]  autodetected {}", only.describe());
            SgioDrive::open(&only.block)
                .map(Resolved::Real)
                .map_err(|e| format!("{e}"))
        }
        _ => Err(ambiguous(&found)),
    }
}

fn ambiguous(found: &[DriveNode]) -> String {
    let mut msg = format!(
        "{} optical drives are attached, so there is nothing to autodetect. \
         Pass --device with one of:\n",
        found.len()
    );
    // The suggested lines must be COPY-PASTEABLE. Appending the human
    // description straight after the path produced
    // `--device /dev/sr0 HL-DT-ST BD-RE BU40N 1.03`, which is a command that
    // does not parse -- an error message that tells you to type something
    // broken is worse than one that says less.
    let width = found
        .iter()
        .map(|d| d.block.as_os_str().len())
        .max()
        .unwrap_or(0);
    for d in found {
        let path = d.block.display().to_string();
        let note = if d.readable {
            format!(
                "{} {} {}",
                d.vendor.trim(),
                d.product.trim(),
                d.revision.trim()
            )
        } else {
            "cannot open: permission denied?".to_string()
        };
        msg.push_str(&format!("    --device {path:<width$}    # {note}\n"));
    }
    msg.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// The readiness gate at the CLI's choke point
// ---------------------------------------------------------------------------

/// A resolved drive that has been through the readiness gate — either way.
///
/// # Why this is an enum and not a `Result` that ends the command
///
/// The two kinds of question this tool asks want opposite things from an empty
/// tray. `identify`, `status`, `plan-unlock` and `unlock` are about the *drive*:
/// they work perfectly on a drive with no disc in it, and refusing to run them
/// because the tray is empty would be absurd. `vid` — and every disc read
/// Milestone 3 adds — is about the *disc*, and without one there is no question
/// to answer.
///
/// So the gate runs **once**, at the single point every command passes through,
/// and its outcome is carried rather than acted on: [`Gated::drive`] serves the
/// drive-level commands whatever happened, and [`Gated::ready`] is the only way
/// to the disc-level ones. The type does the enforcing — a future subcommand
/// that reads sectors cannot silently skip the wait, because it cannot obtain a
/// `ReadyDrive` any other way.
pub enum Gated<'d> {
    /// The medium is ready; disc-level commands may proceed.
    Ready(ReadyDrive<'d>),
    /// No disc (or the wait timed out). The backend is handed back, because the
    /// drive-level commands still have work to do.
    Cold(
        &'d mut dyn Drive,
        /// Why it is not ready.
        NotReady,
    ),
}

impl<'d> Gated<'d> {
    /// Run the gate. `announce` goes to stderr so `--json` stays pipeable.
    pub fn open(drive: &'d mut dyn Drive, args: &DriveArgs) -> Self {
        if args.no_wait_medium {
            return Gated::Ready(ReadyDrive::bypass(
                drive,
                "--no-wait-medium was given, so the disc was never confirmed",
            ));
        }
        let opts = WaitOptions::timeout_secs(args.medium_timeout);
        let mut announce = |line: &str| eprintln!("{line}");
        match ReadyDrive::wait_or_return(drive, &opts, &mut announce) {
            Ok(ready) => Gated::Ready(ready),
            Err((drive, why)) => Gated::Cold(drive, why),
        }
    }

    /// The backend, for drive-level work. Always available.
    pub fn drive(&mut self) -> &mut dyn Drive {
        match self {
            Gated::Ready(r) => r.as_drive(),
            Gated::Cold(d, _) => *d,
        }
    }

    /// The token, for disc-level work. **The only way to get one.**
    pub fn ready(&mut self) -> Result<&mut ReadyDrive<'d>, &NotReady> {
        match self {
            Gated::Ready(r) => Ok(r),
            Gated::Cold(_, why) => Err(why),
        }
    }

    /// What to put in every JSON document, so an answer always carries the
    /// medium state it was taken under.
    pub fn medium_json(&self) -> serde_json::Value {
        match self {
            Gated::Ready(r) => serde_json::json!({
                "ready": true,
                "readiness": r.readiness(),
                "note": r.readiness().describe(),
            }),
            Gated::Cold(_, why) => serde_json::json!({
                "ready": false,
                "state": why.state,
                "waited_s": why.waited_s,
                "note": why.to_string(),
            }),
        }
    }

    /// What the medium was doing, always. Used by `status`, whose verdict is
    /// the one this project has actually misread: a `not active` taken while
    /// the disc was still loading looks exactly like a `not active` from a cold
    /// LibreDrive channel. Printing the medium state beside every verdict is
    /// what stops that reading being repeatable.
    pub fn note(&self) -> String {
        match self {
            Gated::Ready(r) => r.readiness().describe(),
            Gated::Cold(_, why) => why.to_string(),
        }
    }

    /// The one-line human report, or `None` when there is nothing worth saying
    /// (a settled drive, or a replay with no tray).
    pub fn describe(&self) -> Option<String> {
        match self {
            // A CONFIRMED wait has already narrated itself line by line
            // (`loading the disc` ... `ready after 18s`), so repeating the
            // summary here just prints the same fact twice. Only the two states
            // the wait loop does NOT announce are reported: a bypass, and a
            // drive that never became ready.
            Gated::Ready(r) => match r.readiness() {
                Readiness::Bypassed { .. } => Some(r.readiness().describe()),
                _ => None,
            },
            Gated::Cold(_, why) => Some(why.to_string()),
        }
    }
}
