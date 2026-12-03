//! Where the store's inputs come from, in one place.
//!
//! # The problem this solves
//!
//! The store (`keystore.json`) used to appear only if a person ran
//! `openldb store fetch` and then `openldb store build`, in that order, by
//! hand. Every consumer opened the store with `Store::open`, which returns an
//! **empty** store when the file is missing — so a fresh machine silently ran
//! with no keys at all, and nothing in the output said why.
//!
//! The rule now is: **the store is the input.** When it is not there, the
//! program builds it before using it, from sources in this order:
//!
//! 1. what is already on the machine, in the folders the tools already search
//!    (`ldb_openldb::locate_container` for the SDF; MakeMKV's
//!    `_private_data.tar`, then MakeMKV's own `hkd/` shard directory, for the
//!    HKD records),
//! 2. **the server** (`makemkv.top`), for whichever of the two is missing —
//!    and a download reaches outside the machine, so it asks first
//!    ([`ldb_cli::ask`]); `--yes` answers for a non-interactive run.
//!
//! Every step narrates what it found and why. A machine with no sources and no
//! network still gets an honest note, never a silent empty store.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use ldb_cli::PathArgs;
use ldb_net::File;

/// The inputs the ensure step needs. Nothing here is a baked-in path: every
/// location goes through `ldb_openldb::locate`.
#[derive(Debug, Clone)]
pub struct Inputs<'a> {
    /// The caller's `--store`, if it named one.
    pub store: Option<&'a Path>,
    /// The caller's `--dataset`, if it named one: the override
    /// [`ldb_openldb::locate_container`] honors. Without it the SDF stage
    /// searches only the default locations and would offer to download a
    /// container the user already has at the named path.
    pub dataset: Option<&'a Path>,
    /// Answer the download confirmations without asking (`--yes`).
    pub yes: bool,
    /// Machine mode for the stage commands this runs.
    ///
    /// Consumers that produce their own stdout (a rip, `vuk`, every
    /// `ldb-aacs` verb) MUST pass `false`: a stage command's JSON line would
    /// interleave with the caller's own machine output on the same stream.
    /// `openldb store build` passes its own flag because it owns the output
    /// channel end to end.
    pub json: bool,
    /// Run the warm-core engine decode of the sealed records as part of the
    /// HKD stage: the part that turns sealed records into keys, one-time
    /// expensive, and skipped for already-decoded records on later runs.
    pub engine: bool,
    /// `--offline` for the caller that owns it: **no stage may reach the
    /// network**. A missing source is then a `Skipped` stage naming the source
    /// it could not find, never a prompt and never a GET. Local sources
    /// (a container on disk, MakeMKV's tar, an existing catalogue, a copy
    /// beside the store) are still used.
    pub offline: bool,
}

impl<'a> Inputs<'a> {
    /// The inputs as a command line states them, for every consumer that is
    /// not `store build` itself: the two path overrides from the shared flag
    /// set, the consent flag, and the engine choice. `--yes` is how a script
    /// authorises the download a build may make; `engine: false` at every
    /// verb, because that one-time pass belongs to an explicit
    /// `store build --engine`, never to the middle of some other command's
    /// work.
    ///
    /// Machine mode is deliberately NOT a parameter. A verb that produces its
    /// own stdout (a rip, `vuk`, every `ldb-aacs` verb) passes `json: false`
    /// always: a stage command's JSON line would interleave with the caller's
    /// own machine output on the same stream. The one exception is
    /// `openldb store build`, which owns the output channel end to end and
    /// overwrites [`Inputs::json`] with its own flag.
    pub fn for_cli(paths: &'a ldb_cli::PathArgs, yes: bool, engine: bool) -> Self {
        Self {
            store: paths.store.as_deref(),
            dataset: paths.dataset.as_deref(),
            yes,
            json: false,
            engine,
            offline: offline_mode(),
        }
    }
}

/// Process-wide "no stage may reach the network".
///
/// `openldb store build --offline` also delegates its catalogue stage to the
/// `ldb-aacs` import command, which then runs the ensure pipeline in the same
/// process. Without a process-wide flag the delegated stage would still offer
/// the HKD download the user just refused. The explicit `Inputs.offline` field
/// remains the per-call truth; this is how a parent command makes that truth
/// hold for a delegated one.
static OFFLINE: AtomicBool = AtomicBool::new(false);

/// Make every later [`Inputs::for_cli`] in this process offline (or stop).
pub fn set_offline(on: bool) {
    OFFLINE.store(on, Ordering::Relaxed);
}

/// Whether [`set_offline`] was set for this process.
pub fn offline_mode() -> bool {
    OFFLINE.load(Ordering::Relaxed)
}

/// What one build stage produced.
#[derive(Debug)]
pub enum StageResult {
    /// The stage wrote into the store; the string names the input it used.
    Built(String),
    /// Nothing was built and someone chose it — no source on the machine and
    /// the download declined, unanswered, or unavailable. Not a failure.
    Skipped(String),
    /// A build attempt ran and failed.
    Failed(String),
}

impl StageResult {
    /// The one-line summary a caller prints; `None` when the stage said
    /// nothing worth a line of its own.
    pub fn line(&self, stage: &str) -> Option<String> {
        match self {
            StageResult::Built(what) => Some(format!("[{stage}]   built from {what}")),
            StageResult::Skipped(why) => Some(format!("[{stage}]   skipped -- {why}")),
            StageResult::Failed(why) => Some(format!("[{stage}]   FAILED -- {why}")),
        }
    }

    /// True when a build attempt ran and failed.
    pub fn is_failure(&self) -> bool {
        matches!(self, StageResult::Failed(_))
    }
}

/// What happened to the store as a whole.
#[derive(Debug)]
pub enum Outcome {
    /// `keystore.json` was already there — the common case, and the reason
    /// every consumer runs this check before opening the store.
    Existing { root: PathBuf },
    /// The store was built this run; one entry per stage that contributed.
    Built { root: PathBuf, sources: Vec<String> },
    /// Nothing usable came together. `notes` carries every attempt and its
    /// reason, so the caller can print them instead of failing silently.
    Incomplete { root: PathBuf, notes: Vec<String> },
}

impl Outcome {
    /// The store directory, whatever the outcome.
    pub fn root(&self) -> &Path {
        match self {
            Outcome::Existing { root }
            | Outcome::Built { root, .. }
            | Outcome::Incomplete { root, .. } => root,
        }
    }

    /// The one-line summary a consumer prints before opening the store.
    pub fn summary(&self) -> String {
        match self {
            Outcome::Existing { root } => format!("already built at {}", root.display()),
            Outcome::Built { root, sources } => {
                format!("built at {} from {}", root.display(), sources.join(", "))
            }
            Outcome::Incomplete { notes, .. } => {
                format!("not fully built: {}", notes.join("; "))
            }
        }
    }
}

/// Every reason the store is not complete, in the user's terms.
///
/// **Presence is not enough.** Measured failure mode: a zero-byte or truncated
/// half passed the old `is_file()` rule, so `ensure` short-circuited into
/// `Existing`, and the verb that needed the store failed later with an error
/// that looked like a different bug. The probes here are deliberately cheap
/// (two small typed files, a header prefix of the sealed table, a 64 KiB
/// keystore prefix) because this runs before every command; `verify_store` is
/// the deep check.
pub fn store_gaps(root: &Path) -> Vec<String> {
    let mut gaps = Vec::new();
    let keystore = root.join(ldb_keystore::STORE_FILE);
    match ldb_keystore::probe_store(&keystore) {
        Ok(()) => {}
        Err(e) => gaps.push(format!("keystore.json: {e}")),
    }
    if let Err(e) = ldb_openldb::probe_dataset(root) {
        gaps.push(format!("dataset: {e}"));
    }
    let keydb = root.join(ldb_keystore::KEYDB_FILE);
    match probe_keydb(&keydb) {
        Ok(()) => {}
        Err(e) => gaps.push(format!("keydb.cfg: {e}")),
    }
    gaps
}

/// A catalogue is complete when it exists and has at least one non-blank byte.
/// Reading 66 MB to learn that would defeat the point of a cheap gate.
fn probe_keydb(path: &Path) -> std::io::Result<()> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut head = [0u8; 4096];
    let n = f.read(&mut head)?;
    if head[..n].iter().any(|b| !b.is_ascii_whitespace()) {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty",
        ))
    }
}

/// Whether the drive verbs can work on this store.
///
/// `keystore.json` alone was the old rule, and it let a verb run on a store
/// that had keys but no dataset — which the drive layer then completed by
/// downloading, narrating a `[store] not fully built` line nobody could act
/// on. A complete store has both halves and the catalogue, and each one must
/// pass the cheap probes in [`store_gaps`].
pub fn store_complete(root: &Path) -> bool {
    store_gaps(root).is_empty()
}

/// The deep check: typography of every stored record, every dataset blob and
/// index entry, and the catalogue. Returns findings, never repairs anything.
#[derive(Debug)]
pub struct StoreVerify {
    pub root: PathBuf,
    pub gaps: Vec<String>,
    pub keystore: Option<ldb_keystore::StoreVerify>,
    pub dataset: Option<ldb_openldb::VerifyReport>,
    pub keydb: Option<KeydbReport>,
}

#[derive(Debug)]
pub struct KeydbReport {
    pub path: PathBuf,
    pub bytes: u64,
    pub discs: usize,
    pub device_keys: usize,
    pub processing_keys: usize,
    pub host_certs: usize,
    pub parse_notes: usize,
}

impl StoreVerify {
    pub fn ok(&self) -> bool {
        self.gaps.is_empty()
            && self.keystore.as_ref().is_some_and(|k| k.ok())
            && self.dataset.as_ref().is_some_and(|d| d.ok())
            && self.keydb.is_some()
    }
}

/// Verify the store at `root` with the one loader each half has.
pub fn verify_store(root: &Path) -> StoreVerify {
    let mut out = StoreVerify {
        root: root.to_path_buf(),
        gaps: store_gaps(root),
        keystore: None,
        dataset: None,
        keydb: None,
    };
    match ldb_keystore::Store::open(root.to_path_buf()) {
        Ok(store) => out.keystore = Some(store.verify()),
        Err(e) => out.gaps.push(format!("keystore.json: {e}")),
    }
    match ldb_openldb::schema::Dataset::load(root) {
        Ok(db) => match ldb_openldb::verify_dataset(&db) {
            Ok(report) => out.dataset = Some(report),
            Err(e) => out.gaps.push(format!("dataset: verify did not run: {e}")),
        },
        Err(e) => out.gaps.push(format!("dataset: {e}")),
    }
    let path = root.join(ldb_keystore::KEYDB_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let db = ldb_aacs::keydb::parse(&String::from_utf8_lossy(&bytes));
            out.keydb = Some(KeydbReport {
                path,
                bytes: bytes.len() as u64,
                discs: db.discs.len(),
                device_keys: db.device_keys.len(),
                processing_keys: db.processing_keys.len(),
                host_certs: db.host_certs.len(),
                parse_notes: db.parse_notes.len(),
            });
        }
        Err(e) => out.gaps.push(format!("keydb.cfg: {e}")),
    }
    out
}

/// Make sure the store exists and is COMPLETE, building whichever of its three
/// halves is missing.
///
/// Returns [`Outcome::Incomplete`] — not an error — when nothing could be
/// built: a consumer that can continue without a store SHOULD, but only after
/// saying what it tried. Only a machine with no home at all is an error.
pub fn ensure(inputs: &Inputs) -> Result<Outcome, String> {
    let root = ldb_keystore::locate(inputs.store).map_err(|e| e.to_string())?;
    if store_complete(&root) {
        return Ok(Outcome::Existing { root });
    }
    // Each stage runs only when its output is missing, so a half-built store
    // completes instead of rebuilding everything; each is idempotent anyway.
    //
    // Order matters: the keydb is the catalogue the HKD stage classifies its
    // clear keys against. Running HKD first on a fresh store produced a view
    // that called all 1,594 clear keys novel and was never republished. The
    // needs are computed BEFORE any stage runs: the keydb stage itself writes
    // `keystore.json`, so probing it after that stage would look like the HKD
    // build had already happened.
    let need_sdf = ldb_openldb::probe_dataset(&root).is_err();
    let need_keydb = probe_keydb(&root.join(ldb_keystore::KEYDB_FILE)).is_err();
    let need_hkd = ldb_keystore::probe_store(&root.join(ldb_keystore::STORE_FILE)).is_err();
    let mut stages = Vec::new();
    if need_sdf {
        stages.push(build_sdf_stage(&root, inputs));
    }
    if need_keydb {
        stages.push(build_keydb_stage(&root, inputs));
    }
    if need_hkd {
        stages.push(build_hkd_stage(&root, inputs));
    }
    let mut sources = Vec::new();
    let mut notes = Vec::new();
    for stage in &stages {
        match stage {
            StageResult::Built(what) => sources.push(what.clone()),
            StageResult::Skipped(why) | StageResult::Failed(why) => notes.push(why.clone()),
        }
    }
    if store_complete(&root) {
        Ok(Outcome::Built { root, sources })
    } else {
        // Say what DID build, so "not fully built" is never a bare shrug, and
        // name every remaining gap rather than only the stages that ran.
        if !sources.is_empty() {
            notes.insert(
                0,
                format!(
                    "built {} but the store is still incomplete",
                    sources.join(", ")
                ),
            );
        }
        for gap in store_gaps(&root) {
            if !notes.iter().any(|n| n.contains(&gap)) {
                notes.push(gap);
            }
        }
        Ok(Outcome::Incomplete { root, notes })
    }
}

/// [`ensure`], with its outcome narrated on stderr — the one shape every
/// consumer wants: a `[store]` line saying what the store ended up as, before
/// it is opened. Returns `None` only when the home itself cannot be resolved,
/// which the caller turns into its own error shape.
pub fn ensure_reported(inputs: &Inputs) -> Option<Outcome> {
    match ensure(inputs) {
        Ok(outcome) => {
            eprintln!("[store]  {}", outcome.summary());
            Some(outcome)
        }
        Err(e) => {
            eprintln!("[store]  cannot resolve the store's home ({e})");
            None
        }
    }
}

/// [`ensure`], narrated, and DEMANDING a complete store.
///
/// For the verbs that cannot do their work without the whole store — every
/// drive operation needs the dataset, every key derivation needs the keys.
/// An incomplete outcome is an error here, carrying every stage's reason and
/// the exact remediation, instead of the old behaviour of continuing into a
/// `[store] not fully built` note and then failing further along with
/// something that looked like a different bug.
pub fn require(inputs: &Inputs, verb: &str) -> Result<Outcome, String> {
    let outcome = ensure_reported(inputs)
        .ok_or_else(|| "cannot resolve the store's home -- pass --store or set HOME".to_string())?;
    if store_complete(outcome.root()) {
        return Ok(outcome);
    }
    let Outcome::Incomplete { notes, .. } = &outcome else {
        return Err(format!(
            "the store lost required files between the check and the use ({verb})"
        ));
    };
    Err(format!(
        "the store is not usable for {verb}: {}\n           finish it with `openldb store build --yes` (or pass --yes here to allow the downloads)",
        notes.join("; ")
    ))
}

/// The SDF stage: locate the container, build the dataset half of the store
/// from it — and if no container exists anywhere the tools search, offer to
/// download MakeMKV's own copy first.
///
/// The caller's `--dataset` is deliberately NOT consulted here. It names where
/// an OPEN dataset may already sit (a JSON directory); using it as the
/// container override made a store build that ran beside such a dataset look
/// ONLY there for `sdf.bin`, refuse to search MakeMKV's own `fw/sdf.bin`,
/// decline into a download question and end the run "not fully built" —
/// measured on emserv 2026-11-08, where every drive verb ran on a partial
/// store for two days because of it. The container is found by
/// [`ldb_openldb::locate_container`]'s own rule or not at all.
pub fn build_sdf_stage(root: &Path, inputs: &Inputs) -> StageResult {
    match ldb_openldb::locate_container(None) {
        Ok(sdf) => finish(run_sdf(root, inputs), &sdf.display().to_string()),
        Err(_) => {
            // A download lands at MakeMKV's fw/sdf.bin, which
            // `locate_container` already searches — the second attempt needs
            // no new rule.
            if let Err(why) = download(File::Sdf, inputs) {
                return StageResult::Skipped(format!("no container on the machine, {why}"));
            }
            match ldb_openldb::locate_container(None) {
                Ok(sdf) => finish(
                    run_sdf(root, inputs),
                    &format!("{} (downloaded)", sdf.display()),
                ),
                Err(e) => {
                    StageResult::Skipped(format!("container downloaded but still not found ({e})"))
                }
            }
        }
    }
}

/// The HKD stage: MakeMKV's `_private_data.tar`, then its `hkd/` shard
/// directory, then the server's bundle unpacked into that same directory.
pub fn build_hkd_stage(root: &Path, inputs: &Inputs) -> StageResult {
    let hkd_dir = ldb_openldb::makemkv_dir().map(|d| d.join("hkd"));
    let source = match hkd_source(&hkd_dir) {
        Some(s) => s,
        None => {
            if let Err(why) = download(File::Hkd, inputs) {
                return StageResult::Skipped(format!(
                    "no _private_data.tar and no shard directory, {why}"
                ));
            }
            match hkd_source(&hkd_dir) {
                Some(s) => s,
                None => return StageResult::Skipped("downloaded but no shards landed".into()),
            }
        }
    };
    finish(run_hkd(root, inputs, &source), &source.describe())
}

/// The keydb stage: the catalogue (`keydb.cfg`) every key lookup reads.
///
/// Sources, in order:
///
/// 1. a catalogue already in the store root — the common case, a no-op;
/// 2. MakeMKV's own `KEYDB.cfg`, which the machine that runs MakeMKV always
///    has and which we then keep a merged copy of;
/// 3. libaacs's `~/.config/aacs/keydb.cfg`, same idea;
/// 4. the community catalogue from the FindVUK server — a download, so it
///    asks first ([`ldb_cli::ask`]; `--yes` answers for a script).
///
/// Whichever source wins is CONVERTED: [`Store::import_keydb`] parses the
/// catalogue and merges every device key, processing key and disc row into
/// the store's JSON, so both views — the ecosystem's `keydb.cfg` and our
/// `keystore.json` — exist and agree. The import is sha-tracked
/// ([`Store::import_need`]); when the file has not changed, a later ensure
/// re-parses nothing.
///
/// MakeMKV's file is `KEYDB.cfg`, libaacs's is `keydb.cfg`; case only
/// matters on case-sensitive filesystems, and both spellings are searched
/// under each directory.
pub fn build_keydb_stage(root: &Path, inputs: &Inputs) -> StageResult {
    // A fresh machine has no store directory yet: the copy below used to fail
    // with ENOENT before `Store::open`/`save` ever created it, so a local
    // catalogue could never complete the store that did not exist. Create the
    // requested root first; a creation failure is this stage's failure.
    if let Err(e) = std::fs::create_dir_all(root) {
        return StageResult::Failed(format!("creating {}: {e}", root.display()));
    }
    let cfg = root.join(ldb_keystore::KEYDB_FILE);
    // Present is not the same as usable: an empty or whitespace-only catalogue
    // is a gap `store_gaps` reports, so it is a gap this stage must REPAIR --
    // otherwise an interrupted ensure wedges every verb behind a file no run
    // will replace.
    if probe_keydb(&cfg).is_ok() {
        return StageResult::Built("keydb.cfg (already present)".into());
    }
    let sources = catalogue_sources();
    let found = sources.iter().find(|(p, _)| p.is_file());
    match found {
        Some((path, what)) => {
            if let Err(e) = std::fs::copy(path, &cfg) {
                return StageResult::Failed(format!(
                    "copying the catalogue from {}: {e}",
                    path.display()
                ));
            }
            match keydb_import(root, &cfg) {
                Ok(counts) => StageResult::Built(format!("{what} (copied, {counts})")),
                Err(e) => StageResult::Failed(e),
            }
        }
        None => {
            if let Err(why) = download_keydb(inputs, &cfg) {
                return StageResult::Skipped(format!("no catalogue on the machine, {why}"));
            }
            match keydb_import(root, &cfg) {
                Ok(counts) => {
                    StageResult::Built(format!("the community catalogue (downloaded, {counts})"))
                }
                Err(e) => StageResult::Failed(e),
            }
        }
    }
}

/// The catalogue's off-store homes, in the order the keydb stage searches
/// them: MakeMKV's directory first (it is the fuller file — device keys,
/// processing keys, host certificates and the disc rows), libaacs's second.
fn catalogue_sources() -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    if let Some(dir) = ldb_openldb::makemkv_dir() {
        out.push((dir.join("KEYDB.cfg"), "MakeMKV's KEYDB.cfg"));
        out.push((dir.join("keydb.cfg"), "MakeMKV's keydb.cfg"));
    }
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    if let Some(cfg) = config {
        out.push((cfg.join("aacs/keydb.cfg"), "libaacs's keydb.cfg"));
        out.push((cfg.join("aacs/KEYDB.cfg"), "libaacs's KEYDB.cfg"));
    }
    out
}

/// Fetch the community catalogue. A download reaches outside the machine, so
/// it asks first; `--yes` answers for a non-interactive run.
fn download_keydb(inputs: &Inputs, dest: &Path) -> Result<(), String> {
    // The catalogue comes off the same network as the container and the HKD
    // records, so `--offline` refuses it here too: a stage-local prompt must
    // not be the one place a network promise is forgotten.
    if inputs.offline {
        return Err("--offline: downloads are disabled".into());
    }
    let url = ldb_keystore::FINDVUK_URL;
    let question = format!(
        "download the community key catalogue ({url}) into {}?",
        dest.display()
    );
    if !ldb_cli::ask(&question, inputs.yes) {
        return Err("the download was declined".into());
    }
    let mut say = |line: &str| eprintln!("[keydb]  {line}");
    ldb_keystore::fetch_keydb(url, dest, &mut say)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Parse a catalogue file and merge it into the store's JSON. Returns the
/// added counts as a short phrase for the stage summary.
fn keydb_import(root: &Path, path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let db = ldb_aacs::keydb::parse(&String::from_utf8_lossy(&bytes));
    let mut store = ldb_keystore::Store::open(root).map_err(|e| e.to_string())?;
    let (dk, pk, discs) = store.import_keydb(path, &db).map_err(|e| e.to_string())?;
    store.save().map_err(|e| e.to_string())?;
    Ok(format!("+{dk} device, +{pk} processing, +{discs} disc(s)"))
}

/// Turn a stage's exit code into its [`StageResult`], with the source named.
fn finish(code: std::process::ExitCode, what: &str) -> StageResult {
    if code == std::process::ExitCode::SUCCESS {
        StageResult::Built(what.to_string())
    } else {
        StageResult::Failed(format!("build from {what} failed (exit {code:?})"))
    }
}

/// The one SDF build a stage performs: the container from
/// [`ldb_openldb::locate_container`]'s rule, the dataset half of the store as
/// its output.
fn run_sdf(root: &Path, inputs: &Inputs) -> std::process::ExitCode {
    ldb_sdf_cli::main_with(ldb_sdf_cli::Cli {
        cmd: ldb_sdf_cli::Command::Build {
            // No container override: the container is found by
            // `locate_container`'s rule (see `build_sdf_stage` for why the
            // caller's `--dataset` must not leak in here).
            sdf: None,
            out: root.to_path_buf(),
            drives: None,
            check_against: None,
            // `store build` is a store build, not a publication build: a
            // private corpus beside the container is used when present.
            public: false,
        },
        paths: PathArgs {
            store: inputs.store.map(Path::to_path_buf),
            dataset: inputs.dataset.map(Path::to_path_buf),
            ..Default::default()
        },
        json: inputs.json,
        verbose: false,
        yes: inputs.yes,
    })
}

/// The one HKD build a stage performs, from whichever source was resolved.
fn run_hkd(root: &Path, inputs: &Inputs, source: &HkdSource) -> std::process::ExitCode {
    let (tar, dir) = match source {
        HkdSource::Tar(t) => (Some(t.clone()), None),
        HkdSource::Dir(d) => (None, Some(d.clone())),
    };
    // The catalogue the keydb stage just landed, so novelty is classified
    // against it rather than against an empty set. Passed explicitly AND as
    // `store`, because the HKD view and the harvest must both read/write the
    // store this stage was asked to build, not the default one.
    let keydb = root.join(ldb_keystore::KEYDB_FILE);
    let keydb = keydb.is_file().then_some(keydb);
    ldb_hkd_cli::main_with(ldb_hkd_cli::Cli {
        tar,
        dir,
        store: Some(root.to_path_buf()),
        json: inputs.json,
        engine: inputs.engine,
        // The lookup-table decode is out-of-band (whitebox/hkd_decode_mass.py);
        // the harvest auto-detects `openldb-hkd-decoded.jsonl` in the store
        // root, so nothing to pass here.
        decoded: None,
        cmd: ldb_hkd_cli::Cmd::Json {
            keydb,
            out: Some(root.to_path_buf()),
        },
    })
}

/// Where the HKD records can come from, checked in order.
enum HkdSource {
    /// MakeMKV's own key cache archive.
    Tar(PathBuf),
    /// A directory of `hkd_*.bin` members (MakeMKV merges these into the tar
    /// at startup; a fresh download lands here first).
    Dir(PathBuf),
}

impl HkdSource {
    fn describe(&self) -> String {
        match self {
            HkdSource::Tar(t) => t.display().to_string(),
            HkdSource::Dir(d) => d.display().to_string(),
        }
    }
}

fn hkd_source(hkd_dir: &Option<PathBuf>) -> Option<HkdSource> {
    if let Some(tar) = ldb_openldb::makemkv_private_data().filter(|p| p.is_file()) {
        return Some(HkdSource::Tar(tar));
    }
    if let Some(dir) = hkd_dir {
        let has_shards = std::fs::read_dir(dir)
            .map(|entries| {
                entries.filter_map(|e| e.ok()).any(|e| {
                    let name = e.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with("hkd_") && name.ends_with(".bin")
                })
            })
            .unwrap_or(false);
        if has_shards {
            return Some(HkdSource::Dir(dir.clone()));
        }
    }
    None
}

/// Download one of the server's files into MakeMKV's directory — **after
/// asking**. The question names the file and the destination; `--yes` answers
/// it for a non-interactive run. `Err` carries the reason the download did not
/// happen (no destination, not confirmed, fetch failed) so the caller's
/// `Skipped` note is the ONE place the refusal is narrated.
fn download(file: File, inputs: &Inputs) -> Result<(), String> {
    // One gate for SDF, HKD and the catalogue: `--offline` is a promise about
    // the process, not a hint to three separate stages.
    if inputs.offline {
        return Err("--offline: downloads are disabled".into());
    }
    let Some(out) = ldb_openldb::makemkv_dir() else {
        return Err("no MakeMKV directory to download into".into());
    };
    let question = format!(
        "download {} from https://{}/{} into {}?",
        file.filename(),
        ldb_net::HOST,
        ldb_net::SECTION,
        out.display()
    );
    if !ldb_cli::ask(&question, inputs.yes) {
        return Err("download not confirmed".into());
    }
    // The stages add their own "built from" entry naming the path the download
    // was found at; this only reports the transfer itself (via `fetch_one`).
    ldb_net_cli::fetch_one(file, &out, false, true).map_err(|e| format!("download failed ({e})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(key: &[u8; 16]) -> String {
        key.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// One HKD member with clear type-0x02 records.
    fn member(keys: &[[u8; 16]]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"HKD");
        b.push(0x02);
        b.extend_from_slice(&[0, 0]); // one block per record, stored minus one
        b.extend_from_slice(&(keys.len() as u16 - 1).to_be_bytes());
        for k in keys {
            b.extend_from_slice(&[0, 0, 0, 0]); // clear header
            b.extend_from_slice(k);
        }
        b
    }

    /// The HKD build receives the catalogue that the keydb stage put in the
    /// store, so a key it lists is NOT reported novel. With the old order this
    /// build ran first, `known` was empty, and all clear keys were novel.
    #[test]
    fn the_hkd_build_classifies_novelty_against_the_stores_keydb() {
        let root = std::env::temp_dir().join(format!("ldb-ensure-hkd-{}", std::process::id()));
        let members = root.join("members");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&members).unwrap();
        let known = [0x11u8; 16];
        let novel = [0x22u8; 16];
        std::fs::write(members.join("hkd_0000005b.bin"), member(&[known, novel])).unwrap();
        std::fs::write(
            root.join(ldb_keystore::KEYDB_FILE),
            format!(
                "0x{} = TEST | U | 0x{} ; test\n",
                "ab".repeat(20),
                hex(&known)
            ),
        )
        .unwrap();

        let inputs = Inputs {
            store: Some(&root),
            dataset: None,
            yes: false,
            json: false,
            engine: false,
            offline: true,
        };
        let code = run_hkd(&root, &inputs, &HkdSource::Dir(members));
        assert!(
            code == std::process::ExitCode::SUCCESS,
            "the HKD build succeeds"
        );

        let doc: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(ldb_hkd_cli::HKD_FILE)).unwrap(),
        )
        .unwrap();
        let opened = doc["opened"].as_array().unwrap();
        let row = |key: &str| {
            opened
                .iter()
                .find(|r| r["unit_key"] == key)
                .unwrap_or_else(|| panic!("{key} is in the view"))
        };
        assert_eq!(row(&hex(&known))["novel"], false, "in the catalogue");
        assert_eq!(row(&hex(&novel))["novel"], true, "absent from it");

        // The unsealed view is the union with the durable store: both keys.
        let unsealed: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join(ldb_openldb::UNSEALED_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(unsealed["hkd"]["opened"].as_array().unwrap().len(), 2);
        std::fs::remove_dir_all(&root).ok();
    }
}
