//! What every `ldb` binary shares: drive resolution, the readiness gate, exit
//! codes, and the write confirmation.
//!
//! # Why this is a crate and not duplicated in each binary
//!
//! `ldb-disc` and `ldb-aacs` both need to find a drive, refuse to guess between
//! two of them, wait for the medium, and ask before a write. Duplicating that
//! would mean two copies of the safety-critical parts — and the confirmation
//! prompt in particular must exist **once**, or one binary eventually forgets to
//! ask.
//!
//! It is still *interface* behaviour, not library behaviour, which is why it
//! lives here and not in `ldb-scsi`: a daemon with two drives wants to use both,
//! not be told off.

pub mod choose;
pub mod device;
pub mod paths;
pub mod volume_id;

pub use choose::{Choice, Chosen, Fallback};
pub use device::{resolve, DriveArgs, Gated, Resolved};
pub use paths::PathArgs;
pub use volume_id::{
    acquire_volume_id, ensure_libredrive_active, libredrive_is_active, VidPlan, VolumeId,
};

/// Exit codes, so a shell pipeline can branch on WHY something failed rather
/// than on the text of a message.
pub mod exit {
    /// The command ran and answered.
    pub const OK: u8 = 0;
    /// The command ran and the answer was "no" (drive not enabled, VID not
    /// served, a key that does not decrypt).
    pub const NEGATIVE: u8 = 1;
    /// Bad usage: no drive, several drives, a file that will not parse.
    pub const USAGE: u8 = 2;
    /// The drive or the dataset failed in a way worth reporting.
    pub const FAILED: u8 = 3;
}

/// Why a command could not answer.
///
/// The distinction is what makes the exit codes worth branching on: "you asked
/// wrongly" and "the drive would not answer" want different reactions from a
/// script.
pub enum CliError {
    /// The command line, a path or a file was wrong: exit [`exit::USAGE`].
    Usage(String),
    /// The drive or the dataset failed for a reason worth reporting: exit
    /// [`exit::FAILED`].
    Failed(String),
}

/// So a caller that catches a `CliError` and carries on -- an optional step
/// that failed but must not abort the command -- can SAY what went wrong
/// instead of printing a debug dump or swallowing it.
impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Usage(m) | CliError::Failed(m) => f.write_str(m),
        }
    }
}

// (no `impl Error`: `CliError` is a CLI verdict, not a cause chain -- Display
// is the whole of what a caller needs.)

impl CliError {
    /// Print the message on stderr and return the exit code it implies.
    pub fn report(self) -> u8 {
        match self {
            CliError::Usage(m) => {
                eprintln!("[usage]  {m}");
                exit::USAGE
            }
            CliError::Failed(m) => {
                eprintln!("[fail]   {m}");
                exit::FAILED
            }
        }
    }
}

/// Announce the vendor microcode upload, and proceed.
///
/// # Why this no longer asks
///
/// It used to demand that the word `unlock` be typed, on the reasoning that a
/// write to a drive is irreversible. That reasoning turned out to be wrong about
/// this particular write, and the evidence accumulated over many sessions in
/// this repository: the upload is **RAM-only** — it is not a firmware flash, a
/// power cycle undoes it completely, and the worst observed outcome (a drive
/// left half-initialised by a partial upload) also clears with a power cycle.
/// Nothing it does survives unplugging the drive.
///
/// Meanwhile the cost of asking was not zero and not theoretical. Reading an
/// AACS disc at all requires the drive to be in this mode — without it the drive
/// returns different bytes on every read of the same protected sectors — so the
/// prompt stood between the user and *every* Blu-ray operation, once per run,
/// and a pipeline that could not answer it silently got a drive that hands back
/// noise. See `ldb_disc::ContentTrust` for the measurement.
///
/// So: **the caller's decision to work with this disc is the authorisation**,
/// and this is now a log line rather than a gate. It still quotes the payload's
/// OWN banner, because what is being uploaded and whose words they are remains
/// worth stating out loud every single time; it is simply stated, not asked.
///
/// One shared implementation, so no call site can drift into a different
/// policy. The old `--unlock` flags are still accepted (hidden) and do nothing.
pub fn announce_unlock() -> impl FnMut(&ldb_libredrive::UnlockPlan) -> bool {
    move |plan| {
        eprintln!("[libredrive] enabling: {}", plan.describe());
        eprintln!("[libredrive] payload says: {}", plan.banner());
        eprintln!("[libredrive] RAM-only upload -- a power cycle undoes it");
        true
    }
}

/// Ask a yes/no question on the terminal. **Silence is NO.**
///
/// A closed stdin (a pipeline, a cron job, a test) must never be read as
/// consent. This one is for
/// actions that reach OUTSIDE the machine -- fetching the community catalogue --
/// where the cost of a wrong "yes" is a download nobody asked for.
///
/// `assume_yes` is how a non-interactive caller authorises it deliberately,
/// which is a different thing from being unable to answer.
pub fn ask(question: &str, assume_yes: bool) -> bool {
    if assume_yes {
        return true;
    }
    eprint!("   {question} [y/N]: ");
    use std::io::{BufRead, Write};
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => matches!(line.trim().to_lowercase().as_str(), "y" | "yes"),
    }
}

/// The facts every document shares: which dataset, which backend, what the
/// medium was doing, and how the drive was identified.
///
/// Merged in one place rather than repeated per subcommand, because these are
/// exactly the fields that make an answer **reproducible** — and the one command
/// that forgot them would be the one whose output is later impossible to place.
pub struct Context {
    /// The dataset actually used, or `None` when not located yet.
    pub dataset: Option<ldb_openldb::DatasetLocation>,
    /// The backend's name (`sgio:/dev/sg2`, `replay`, ...).
    pub backend: String,
    /// The readiness token's report, as JSON.
    pub medium: serde_json::Value,
}

/// Print a command's result for a program reading `--json`: ONE compact line,
/// tagged `"type":"result"`, after any `"type":"progress"` lines. Every `--json`
/// result goes through here, which is what makes it a contract
/// (see `docs/CLI-CONTRACT.md`).
pub fn emit_result(doc: impl serde::Serialize) {
    let mut v = serde_json::to_value(doc).expect("a result document serialises");
    match v.as_object_mut() {
        Some(m) => {
            m.insert("type".into(), "result".into());
        }
        None => v = serde_json::json!({ "type": "result", "value": v }),
    }
    println!("{v}");
}

/// One log line, with the tag padded the same way everywhere.
///
/// Hand-padded tags (`"[disc]   "`, `"[rip]    "`, `"[unlock] "`) are why the
/// key report came out ragged the moment it started using a runtime tag: the
/// literals were aligned by eye and `[{tag}]` had no padding at all. Eight
/// columns plus a space reproduces the alignment the literals already had,
/// without anyone counting spaces again. One shared implementation so no binary
/// can drift back to unpadded tags (openldb-play's copy already had).
pub fn say(tag: &str, msg: impl AsRef<str>) {
    eprintln!("{:<8} {}", format!("[{tag}]"), msg.as_ref());
}

impl Context {
    /// Merge the shared fields into a document and print it, if `--json`.
    pub fn emit(&self, json: bool, doc: serde_json::Value) {
        if !json {
            return;
        }
        let mut doc = doc;
        if let Some(map) = doc.as_object_mut() {
            map.insert("backend".into(), serde_json::json!(self.backend));
            if let Some(d) = &self.dataset {
                map.insert(
                    "dataset".into(),
                    serde_json::json!({
                        "path": d.path, "kind": d.kind, "origin": d.origin,
                        "note": d.describe(),
                    }),
                );
            }
            map.insert("medium".into(), self.medium.clone());
        }
        emit_result(&doc);
    }
}
