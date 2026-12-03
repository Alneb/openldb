//! `ldb-sdf` -- open the closed SDF0 container, and build the open dataset from it.
//!
//! This binary is a **shell**, like `ldb-disc`: every decision it appears to make
//! is made by a library function it calls (`ldb_sdf` for the builder,
//! `ldb_openldb` for the container and the dataset reader), so any other program
//! can make the same one.
//!
//! # What this tool is for, and what it is NOT needed for
//!
//! `docs/GOAL.md` asks for a program that needs only the open dataset. Every
//! other tool in this repository honours that. **This one is the exception, and
//! deliberately so**: its job is to open the closed container, which is exactly
//! what the rest is designed never to require. Nothing here is on the path of
//! reading a disc.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ldb_cli::PathArgs;
use ldb_openldb::{load_sdf, OpenLdb};
use ldb_sdf::{
    build_core, build_drives, build_keys, build_salts, build_sealed, verify_dataset, BuildOutput,
};

// `exit` and `CliError` come from `ldb-cli`. This binary used to define its own
// copies with the same four codes and the same two variants -- two definitions
// of one policy, which only stay in agreement while nobody edits either. The
// exit codes in particular are a documented interface: a script branches on
// them, and "1 means the answer was no" drifting in one binary is a silent
// break for whoever wrote that script.
use ldb_cli::{exit, CliError};

#[derive(Parser)]
#[command(
    name = "ldb-sdf",
    about = "Open the closed SDF0 container and build the open dataset from it.",
    long_about = "The ONE tool in this repository that needs sdf.bin. Everything else \
                  reads the dataset this produces.\n\n\
                  `build` emits the five files; `verify` checks the invariants that make \
                  the dataset's claim falsifiable; `rebuild` reassembles the original \
                  container byte for byte."
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Command,

    /// `--dataset` (alias `--dir`), `--store`, `--cache`: the shared flag set,
    /// defined once in `ldb-cli`. This binary used to give six subcommands
    /// their own `--dir` defaulting to the cwd-relative `data/libredrive/openldb`, which is gone.
    #[command(flatten)]
    pub paths: PathArgs,

    /// Emit a versioned JSON document on stdout instead of human text.
    #[arg(long, global = true)]
    pub json: bool,

    /// Explain every decision instead of summarising it. The default view is
    /// counts and short tags; this is the one that prints a line per item.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Answer yes to any confirmation this run would otherwise ask for.
    ///
    /// A command that is missing something another part of this tool can produce
    /// SHOULD just produce it rather than telling you to run a second command.
    /// The ones that reach outside the machine, or write to a drive, ask first —
    /// and this is how a script authorises them deliberately, which is a
    /// different thing from being unable to answer. Silence is always NO.
    #[arg(short = 'y', long, global = true)]
    pub yes: bool,
}

#[derive(Subcommand)]
pub enum Command {
    /// Build all five dataset files from a container.
    Build {
        /// The closed container to read. Default: located XDG-first --
        /// ~/.config/openldb/sdf.bin, ~/.cache/openldb/sdf.bin, then
        /// `data/libredrive/container/sdf.bin` walking up from the working directory.
        #[arg(long, value_name = "FILE")]
        sdf: Option<PathBuf>,
        /// Where to write the five files.
        #[arg(short, long)]
        out: PathBuf,
        /// The per-drive capture directory. Default: the `drives` directory
        /// beside the container's parent, i.e. `data/libredrive/drives`.
        #[arg(long)]
        drives: Option<PathBuf>,
        /// Compare against an existing dataset instead of writing anything.
        ///
        /// THE Milestone-2 gate: the build must be byte-identical to what
        /// `openldb.py build` produces.
        #[arg(long, value_name = "DIR")]
        check_against: Option<PathBuf>,
        /// Build from PUBLIC inputs only: never inject the measured constants
        /// from `private/disc-keys/vectors.txt`, even when that untracked
        /// corpus sits beside the container.
        ///
        /// The tracked `openldb-core.json` is this build. Without the flag the
        /// old behaviour stands: a corpus beside `sdf.bin` is used, and a
        /// container with none emits the public zero placeholders. The corpus
        /// is never required.
        #[arg(long)]
        public: bool,
    },
    /// Check the invariants of OPENLDB.spec.md section 4.
    Verify,
    /// Reassemble the original sdf.bin from the dataset alone.
    Rebuild {
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Summarise a dataset.
    Info,
    /// Show one sealed record.
    Record { index: i64 },
    /// Show one opened drive.
    Drive { slug: String },
    /// Look inside a raw container, without building anything.
    Container {
        #[command(subcommand)]
        what: ContainerCmd,
        /// The container. Also accepts a dataset directory, which is rebuilt
        /// in memory first -- so these views work with no sdf.bin at all.
        /// Default: the located dataset (XDG first), else the located sdf.bin.
        #[arg(long, value_name = "PATH")]
        sdf: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ContainerCmd {
    /// Header, record classes and data-area accounting.
    Info,
    /// The 48-byte record table.
    Records {
        /// Only this key class, e.g. 5.
        #[arg(long)]
        key: Option<u16>,
        #[arg(long, default_value_t = 40)]
        limit: usize,
    },
    /// Decrypt and inflate the root index -- no key needed, it is all zeros.
    Root,
    /// Dump one record's ciphertext, untouched.
    Raw {
        index: i32,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

/// The whole binary, callable as a library so `openldb` can nest it.
pub fn main_impl() -> ExitCode {
    main_with(Cli::parse())
}

/// Run an ALREADY-PARSED command line. `openldb` builds this `Cli` from its own
/// flags and calls straight in, so there is one implementation of both the
/// dispatch and of "how a failure is printed and which code it exits with".
pub fn main_with(cli: Cli) -> ExitCode {
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => ExitCode::from(e.report()),
    }
}

pub fn run(cli: &Cli) -> Result<u8, CliError> {
    match &cli.cmd {
        Command::Build {
            sdf,
            out,
            drives,
            check_against,
            public,
        } => cmd_build(
            cli,
            &container(sdf.as_deref())?,
            out,
            drives.as_deref(),
            check_against.as_deref(),
            *public,
        ),
        Command::Verify => cmd_verify(cli, &dataset_dir(cli)?),
        Command::Rebuild { out } => cmd_rebuild(cli, &dataset_dir(cli)?, out.as_deref()),
        Command::Info => cmd_info(cli, &dataset_dir(cli)?),
        Command::Record { index } => cmd_record(cli, &dataset_dir(cli)?, *index),
        Command::Drive { slug } => cmd_drive(cli, &dataset_dir(cli)?, slug),
        Command::Container { what, sdf } => cmd_container(
            cli,
            what,
            &container_or_dataset(sdf.as_deref().or(cli.paths.dataset.as_deref()))?,
        ),
    }
}

/// Where the dataset is, when the user did not say.
///
/// **XDG first, the checkout only as a fallback** -- see
/// `ldb_openldb::locate_dataset` for the full order. This replaced a
/// `default_value = "data/libredrive/openldb"` on six separate arguments: a path relative to
/// the working directory, so every one of those commands worked at the top of a
/// checkout and nowhere else.
///
/// The rule that chose the path is PRINTED, for the same reason `ldb-disc`
/// prints it: two datasets answer the same question differently, and nothing in
/// an answer says which one produced it.
fn dataset_dir(cli: &Cli) -> Result<PathBuf, CliError> {
    // `locate_dataset` normalizes an explicit path that names one of the
    // dataset's own files to its directory. Passing the file straight to
    // `OpenLdb::open` made `--dataset openldb-core.json` fail as if the file
    // were a directory.
    let loc = ldb_openldb::locate_dataset(cli.paths.dataset.as_deref())
        .map_err(|e| CliError::Usage(e.to_string()))?;
    eprintln!("[dataset] {}", loc.describe());
    // These commands read an OPEN dataset. Being handed a container is a
    // legitimate state (a checkout with sdf.bin and no build yet), so it is
    // named as such rather than failing later inside a JSON parser.
    if loc.kind == ldb_openldb::DatasetKind::Container {
        return Err(CliError::Usage(format!(
            "{} is an sdf.bin container, not an open dataset -- build one first:\n                 openldb store sdf build --sdf {} --out <DIR>",
            loc.path.display(),
            loc.path.display()
        )));
    }
    Ok(loc.path)
}

/// Where `sdf.bin` is, when the user did not say. Was `"data/libredrive/container/sdf.bin"`.
fn container(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    let p = ldb_openldb::locate_container(explicit).map_err(|e| CliError::Usage(e.to_string()))?;
    if explicit.is_none() {
        eprintln!("[sdf]     {}", p.display());
    }
    Ok(p)
}

/// `container` view: EITHER a container or a dataset is fine, because
/// `load_sdf` rebuilds the container in memory from a dataset. The dataset is
/// preferred when both exist -- it is the open artefact, and the whole point of
/// `docs/GOAL.md` is that nothing needs the closed one.
fn container_or_dataset(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        // A dataset-owned file names its directory; anything else (a real
        // `sdf.bin`, a directory) is returned as given. Calling
        // `locate_dataset` here is what distinguishes the two, and it keeps
        // `--dataset openldb-core.json sdf container` from reading JSON as an
        // SDF0 image.
        let loc =
            ldb_openldb::locate_dataset(Some(p)).map_err(|e| CliError::Usage(e.to_string()))?;
        return Ok(loc.path);
    }
    match ldb_openldb::locate_dataset(None) {
        Ok(loc) => {
            eprintln!("[dataset] {}", loc.describe());
            Ok(loc.path)
        }
        Err(e) => container(None).map_err(|_| CliError::Usage(e.to_string())),
    }
}

fn open_dataset(dir: &Path) -> Result<OpenLdb, CliError> {
    OpenLdb::open(dir).map_err(|e| CliError::Failed(format!("{}: {e}", dir.display())))
}

/// The `data` root the container belongs to, named by the container's own path.
///
/// The private capture constants live beside the corpus, at
/// `private/disc-keys/vectors.txt` under this root. The builder takes the root
/// from its caller and never discovers one from the working directory: in a
/// checkout the container is `data/libredrive/container/sdf.bin`, so three
/// parents up is `data/`. A container installed anywhere else simply has no
/// corpus at that root -- the builder then emits the public placeholders,
/// exactly as a fresh clone does.
fn container_data_root(container: &Path) -> Option<PathBuf> {
    Some(container.parent()?.parent()?.parent()?.to_path_buf())
}

/// Build the five files.
fn cmd_build(
    cli: &Cli,
    sdf_path: &Path,
    out: &Path,
    drives: Option<&Path>,
    check_against: Option<&Path>,
    public: bool,
) -> Result<u8, CliError> {
    let raw = std::fs::read(sdf_path)
        .map_err(|e| CliError::Usage(format!("{}: {e}", sdf_path.display())))?;
    // The loader's signature gate, not a bare parse: a tampered or unsigned
    // `sdf.bin` must be refused here exactly as `sdf container` refuses it,
    // instead of being transcribed into a dataset whose provenance vouches for
    // the tampered file. `load_sdf` also accepts a dataset directory, but a
    // build needs the container bytes, which `raw` above already read.
    let sdf = load_sdf(sdf_path)
        .map_err(|e| CliError::Failed(format!("{}: {e}", sdf_path.display())))?;
    let source_name = sdf_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| sdf_path.display().to_string());
    eprintln!(
        "[1/4] reading the closed container   {}",
        sdf_path.display()
    );
    eprintln!("      SDF0 v0x{:04x}, {} records", sdf.version, sdf.count);

    // Where the per-drive CAPTURES live, if there are any.
    //
    // This used to be guessed relative to the container -- `data/libredrive/container/sdf.bin`
    // implies `data/libredrive/drives` -- which is a repo layout, and outside a checkout it
    // resolves to `~/.MakeMKV/drives`, a directory that has never existed. The
    // build then FAILED on it. A capture directory is now used only when one
    // was actually given or actually exists; otherwise the drives are carried
    // forward from the installed dataset (see below).
    let drives_dir = drives.map(Path::to_path_buf).or_else(|| {
        let guess = sdf_path.parent().and_then(Path::parent)?.join("drives");
        guess.is_dir().then_some(guess)
    });

    eprintln!("[2/4] core   -- root index, preset dictionaries, host behaviour");
    // `--public` is the tracked artifact's mode: the private corpus may be
    // sitting beside the container in a maintainer's checkout, and a build for
    // publication must ignore it. Without the flag the corpus is used when
    // present and the public zeros stand when it is not; it is never required.
    let data_root = if public {
        None
    } else {
        container_data_root(sdf_path)
    };
    let core = build_core(&sdf, &raw, &source_name, data_root.as_deref())
        .map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[3/4] sealed -- records that need a physical drive, verbatim");
    let sealed =
        build_sealed(&sdf, &raw, &source_name).map_err(|e| CliError::Failed(e.to_string()))?;
    // The drives already opened. Two sources, in this order:
    //
    //  1. a capture directory, when one exists -- the only way a NEW drive can
    //     enter the dataset, since it needs that drive's identification;
    //  2. otherwise the dataset already installed at `out`.
    //
    // (2) is not a fallback for tidiness: without it, every rebuild of the
    // container on a machine with no captures would silently empty
    // `openldb-unsealed.json` and `openldb-salts.txt`, throwing away the salts
    // that are the whole reason a stranger's drive can be opened. A rebuild
    // must never lose what a previous run learned.
    let drives_doc = match &drives_dir {
        Some(dir) => {
            eprintln!("[4/4] drives -- from the captures in {}", dir.display());
            build_drives(&sdf, dir).map_err(|e| CliError::Failed(e.to_string()))?
        }
        None => {
            let modern = out.join(ldb_openldb::UNSEALED_FILE);
            let legacy = out.join(ldb_openldb::UNSEALED_FILE_LEGACY);
            let installed: Vec<&PathBuf> =
                [&modern, &legacy].into_iter().filter(|p| p.exists()).collect();
            if installed.is_empty() {
                eprintln!("[4/4] drives -- none yet: no captures, and nothing installed");
                build_drives(&sdf, Path::new("/nonexistent")).unwrap_or_else(|_| {
                    // The header is not decoration: a reader refuses any
                    // dataset file without `format.id`, and this doc is the
                    // one every drive verb opens first. Writing it bare made
                    // a fresh install unable to ever talk to a drive.
                    serde_json::json!({
                        "format": ldb_openldb::format_header("drives"),
                        "drives": []
                    })
                })
            } else {
                // A corrupt installed half must FAIL and leave its bytes
                // untouched. The old code parsed `.ok()` and fell through to an
                // empty document, silently discarding every drive a previous
                // run had learned. The legacy name is tried only when the
                // canonical file cannot be read, and the recovery is narrated.
                let read = |p: &Path| -> Result<serde_json::Value, String> {
                    let text = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
                    serde_json::from_str(&text).map_err(|e| e.to_string())
                };
                let mut failures = Vec::new();
                let mut carried = None;
                for path in installed {
                    match read(path) {
                        Ok(doc) => {
                            carried = Some((path.clone(), doc));
                            break;
                        }
                        Err(e) => failures.push(format!("{}: {e}", path.display())),
                    }
                }
                let Some((from, doc)) = carried else {
                    return Err(CliError::Failed(format!(
                        "the installed dataset half is unreadable and was left untouched ({}); \
                         fix or remove it, or pass --drives",
                        failures.join("; ")
                    )));
                };
                if from != modern && modern.exists() {
                    eprintln!(
                        "[4/4] WARNING: {} is unreadable; carrying forward {}",
                        modern.display(),
                        from.display()
                    );
                }
                let n = doc
                    .get("drives")
                    .and_then(|d| d.as_array())
                    .map_or(0, Vec::len);
                eprintln!("[4/4] drives -- {n} carried forward from {}", from.display());
                doc
            }
        }
    };

    let keys = build_keys(&core);
    let salts = build_salts(&core, &drives_doc);
    let output = BuildOutput {
        core,
        sealed,
        drives: drives_doc,
        keys,
        salts,
    };
    let files = output
        .files()
        .map_err(|e| CliError::Failed(e.to_string()))?;

    if let Some(against) = check_against {
        return compare(cli, &files, against);
    }

    // All five outputs are created 0600 from birth (the builder's own atomic
    // writer uses O_CREAT mode 0600), not written at the umask and chmodded:
    // the unsealed half can hold clear content keys and the core carries
    // record material, so there must be no interval with a looser mode.
    ldb_sdf::write_files(out, &files)
        .map_err(|e| CliError::Failed(format!("{}: {e}", out.display())))?;
    let mut written = Vec::new();
    for (name, text) in &files {
        eprintln!("      {name:<22} {:>9} B", text.len());
        written.push(serde_json::json!({ "file": name, "bytes": text.len() }));
    }
    let legacy = out.join(ldb_openldb::UNSEALED_FILE_LEGACY);
    if legacy.exists() {
        eprintln!(
            "      {} is superseded by {} and is no longer read; it can be deleted",
            legacy.display(),
            ldb_openldb::UNSEALED_FILE
        );
    }
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-sdf/build/1", "out": out, "files": written,
        }));
    }
    Ok(exit::OK)
}

/// The Milestone-2 gate: byte-identical to a reference build.
fn compare(cli: &Cli, files: &[(&'static str, String)], against: &Path) -> Result<u8, CliError> {
    let mut results = Vec::new();
    let mut bad = 0usize;
    for (name, text) in files {
        // A dataset written before the rename holds the unsealed file under its
        // legacy name; the loader reads it there, and so must the comparison.
        let mut path = against.join(name);
        if *name == ldb_openldb::UNSEALED_FILE && !path.exists() {
            path = against.join(ldb_openldb::UNSEALED_FILE_LEGACY);
        }
        let theirs = std::fs::read_to_string(&path).unwrap_or_default();
        let same = theirs == *text;
        if !same {
            bad += 1;
        }
        // Byte counts, and the FIRST differing offset -- "the files differ" with
        // no offset is the least actionable message a diff can produce.
        let at = if same {
            None
        } else {
            first_difference(text, &theirs)
        };
        eprintln!(
            "  {} {name:<22} ours {:>9} B  theirs {:>9} B{}",
            if same { "same" } else { "DIFF" },
            text.len(),
            theirs.len(),
            at.map(|i| format!("   first differs at byte {i}"))
                .unwrap_or_default()
        );
        results.push(serde_json::json!({
            "file": name, "identical": same,
            "ours_bytes": text.len(), "theirs_bytes": theirs.len(),
            "first_difference": at,
        }));
    }
    eprintln!(
        "\n  {} of {} file(s) byte-identical to {}",
        files.len() - bad,
        files.len(),
        against.display()
    );
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-sdf/build-check/1",
            "against": against, "files": results, "identical": bad == 0,
        }));
    }
    Ok(if bad == 0 { exit::OK } else { exit::NEGATIVE })
}

fn first_difference(a: &str, b: &str) -> Option<usize> {
    a.as_bytes()
        .iter()
        .zip(b.as_bytes())
        .position(|(x, y)| x != y)
        .or_else(|| (a.len() != b.len()).then(|| a.len().min(b.len())))
}

fn cmd_verify(cli: &Cli, dir: &Path) -> Result<u8, CliError> {
    let db = open_dataset(dir)?;
    let report = verify_dataset(&db).map_err(|e| CliError::Failed(e.to_string()))?;
    for c in &report.checks {
        eprintln!("{} {}", c.tag(), c.what);
    }
    eprintln!(
        "\n{} ok, {} failed, {} skipped",
        report.passed(),
        report.failed(),
        report.skipped()
    );
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-sdf/verify/1",
            "passed": report.passed(), "failed": report.failed(),
            "skipped": report.skipped(),
            "checks": report.checks.iter().map(|c| serde_json::json!({
                "ok": c.ok(), "skipped": c.skipped(), "what": c.what,
            })).collect::<Vec<_>>(),
        }));
    }
    Ok(if report.failed() == 0 {
        exit::OK
    } else {
        exit::NEGATIVE
    })
}

fn cmd_rebuild(cli: &Cli, dir: &Path, out: Option<&Path>) -> Result<u8, CliError> {
    let db = open_dataset(dir)?;
    let data = db
        .rebuild_container()
        .map_err(|e| CliError::Failed(e.to_string()))?;
    let got = ldb_sdf::blob::hex(&sha2::Sha256::digest(&data));
    let want = db.source_sha256().unwrap_or("").to_string();
    eprintln!("rebuilt {} B   sha256 {got}", data.len());
    eprintln!("expected              {want}");
    let same = got == want;
    if same {
        eprintln!("identical to the source container");
    } else {
        eprintln!("MISMATCH -- the dataset does not carry every byte");
    }
    if let Some(path) = out {
        if same {
            std::fs::write(path, &data)
                .map_err(|e| CliError::Failed(format!("{}: {e}", path.display())))?;
            eprintln!("wrote {}", path.display());
        } else {
            // Refusing to write a container that does not match is the whole
            // point of checking: a file named sdf.bin that is NOT sdf.bin is
            // worse than no file.
            eprintln!("NOT written, because it does not match the recorded sha256");
        }
    }
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-sdf/rebuild/1",
            "bytes": data.len(), "sha256": got, "expected": want, "identical": same,
        }));
    }
    Ok(if same { exit::OK } else { exit::NEGATIVE })
}

fn cmd_info(cli: &Cli, dir: &Path) -> Result<u8, CliError> {
    let db = open_dataset(dir)?;
    let p = &db.core["provenance"];
    eprintln!(
        "openldb/1  <- {} v{} ({} B)",
        p["source"].as_str().unwrap_or("?"),
        p["sdf_version"].as_str().unwrap_or("?"),
        p["source_bytes"]
    );
    eprintln!("  sha256 {}", p["source_sha256"].as_str().unwrap_or("?"));
    let dicts = db.core["dictionaries"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let calls = db.core["evm1"]["host_calls"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let prologue = db.core["host_behaviour"]["enumeration_prologue"]["commands"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    eprintln!(
        "\ncore    root index {} B, {dicts} dicts, {calls} calls, {prologue}-cmd prologue",
        db.core["root_index"]["length"]
    );
    eprintln!("        record classes:");
    if let Some(classes) = db.core["record_classes"].as_object() {
        let mut keys: Vec<&String> = classes.keys().collect();
        keys.sort();
        for k in keys {
            let cls = &classes[k];
            let count = p["record_key_histogram"]
                .get(k)
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let state = if cls["sealed"].as_bool().unwrap_or(true) {
                "sealed"
            } else {
                "open"
            };
            eprintln!(
                "          {k}  {count:>4}  {state:<6} {}",
                cls["name"].as_str().unwrap_or("")
            );
        }
    }
    eprintln!(
        "\nsealed  {} records",
        db.sealed()
            .map(|s| s["provenance"]["sealed_records"].clone())
            .unwrap_or_default()
    );
    eprintln!("\ndrives  {} opened", db.drives["provenance"]["drives"]);
    for d in db
        .drive_entries()
        .map_err(|e| CliError::Failed(e.to_string()))?
    {
        let ident = &d["identity"];
        let recs: Vec<String> = d["records"]
            .as_array()
            .map(|rs| {
                rs.iter()
                    .map(|r| format!("#{}({})", r["index"], r["class"].as_str().unwrap_or("")))
                    .collect()
            })
            .unwrap_or_default();
        eprintln!(
            "          {:<22} {} {}  ->  {}",
            d["slug"].as_str().unwrap_or(""),
            ident["vendor"].as_str().unwrap_or("").trim(),
            ident["product"].as_str().unwrap_or("").trim(),
            recs.join(", ")
        );
    }
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-sdf/info/1", "provenance": db.core["provenance"],
        }));
    }
    Ok(exit::OK)
}

fn cmd_record(cli: &Cli, dir: &Path, index: i64) -> Result<u8, CliError> {
    let db = open_dataset(dir)?;
    let rec = db
        .sealed_record(index)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({ "schema": "ldb-sdf/record/1", "record": rec }));
    } else {
        eprintln!("{}", serde_json::to_string_pretty(rec).expect("serialise"));
    }
    Ok(exit::OK)
}

fn cmd_drive(cli: &Cli, dir: &Path, slug: &str) -> Result<u8, CliError> {
    let db = open_dataset(dir)?;
    let d = db.drive(slug).map_err(|e| CliError::Usage(e.to_string()))?;
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({ "schema": "ldb-sdf/drive/1", "drive": d }));
    } else {
        eprintln!("{}", serde_json::to_string_pretty(d).expect("serialise"));
    }
    Ok(exit::OK)
}

/// Views of a raw container.
///
/// `--sdf` accepts a **dataset directory** as well as an `sdf.bin`, because
/// `load_sdf` rebuilds the container in memory from the dataset. So every one of
/// these views works for someone who has never had the closed file -- which is
/// the whole claim the dataset makes.
fn cmd_container(cli: &Cli, what: &ContainerCmd, path: &Path) -> Result<u8, CliError> {
    let sdf = load_sdf(path).map_err(|e| CliError::Failed(format!("{}: {e}", path.display())))?;
    match what {
        ContainerCmd::Info => {
            eprintln!(
                "SDF0 v0x{:04x}   {} records   flags 0x{:02x}",
                sdf.version, sdf.count, sdf.flags
            );
            let mut hist: std::collections::BTreeMap<u16, usize> = Default::default();
            for r in &sdf.records {
                *hist.entry(r.key()).or_default() += 1;
            }
            for (k, n) in &hist {
                eprintln!("  class 0x{k:03x}  {n:>4} record(s)");
            }
            let bytes: usize = sdf.records.iter().map(|r| r.byte_len()).sum();
            eprintln!(
                "  {bytes} B of blob data across {} records",
                sdf.records.len()
            );
            if cli.json {
                ldb_cli::emit_result(serde_json::json!({
                    "schema": "ldb-sdf/container-info/1",
                    "version": format!("0x{:04x}", sdf.version),
                    "records": sdf.count,
                    "classes": hist.iter().map(|(k, n)| serde_json::json!({
                        "class": format!("0x{k:03x}"), "count": n })).collect::<Vec<_>>(),
                    "blob_bytes": bytes,
                }));
            }
        }
        ContainerCmd::Records { key, limit } => {
            let mut shown = 0usize;
            for r in &sdf.records {
                if key.is_some_and(|k| k != r.key()) {
                    continue;
                }
                if shown >= *limit {
                    eprintln!("  ... (raise --limit to see more)");
                    break;
                }
                shown += 1;
                eprintln!(
                    "  #{:<5} class 0x{:03x}  off {:>8}u  len {:>6}u ({:>7} B)  tag {}",
                    r.index,
                    r.key(),
                    r.off,
                    r.len,
                    r.byte_len(),
                    r.tag.map(|t| ldb_sdf::blob::hex(&t)).unwrap_or_default()
                );
            }
        }
        ContainerCmd::Root => {
            let (pt, how) = sdf
                .get(&sdf.root, &ldb_openldb::ROOT_KEY)
                .map_err(|e| CliError::Failed(e.to_string()))?;
            eprintln!("root index: {} B, {how} in the container", pt.len());
            if !ldb_evm1::tlv_wellformed(&pt) {
                return Err(CliError::Failed(
                    "root index has a TLV record running past its end — mis-parsed or corrupt"
                        .into(),
                ));
            }
            for (ident, section, _) in ldb_evm1::iter_tlv(&pt) {
                eprintln!("  0x{ident:08x}  {:>7} B", section.len());
            }
        }
        ContainerCmd::Raw { index, out } => {
            let rec = sdf
                .records
                .iter()
                .find(|r| r.index == *index)
                .ok_or_else(|| CliError::Usage(format!("no record #{index}")))?;
            let ct = &sdf.data[rec.byte_off()..rec.byte_off() + rec.byte_len()];
            match out {
                Some(p) => {
                    std::fs::write(p, ct)
                        .map_err(|e| CliError::Failed(format!("{}: {e}", p.display())))?;
                    eprintln!("wrote {} B to {}", ct.len(), p.display());
                }
                None => eprintln!("{}", ldb_sdf::blob::hex(ct)),
            }
        }
    }
    Ok(exit::OK)
}

use sha2::Digest;

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ldb-sdf-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn repo_container() -> Option<PathBuf> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/libredrive/container/sdf.bin");
        if !path.is_file() {
            eprintln!("SKIPPED: {} -- the tracked container is missing", path.display());
            return None;
        }
        Some(path)
    }

    fn build_cli(sdf: PathBuf, out: PathBuf, public: bool) -> Cli {
        Cli {
            cmd: Command::Build {
                sdf: Some(sdf),
                out,
                drives: None,
                check_against: None,
                public,
            },
            paths: PathArgs::default(),
            json: false,
            verbose: false,
            yes: false,
        }
    }

    /// A container copied out of the checkout, so the sibling `drives` guess
    /// does not fire. `data_root` is the copy's third parent.
    fn copied_container(root: &Path) -> PathBuf {
        let dir = root.join("a/b");
        std::fs::create_dir_all(&dir).unwrap();
        let src = repo_container().expect("tracked container");
        let dst = dir.join("sdf.bin");
        std::fs::copy(src, &dst).unwrap();
        dst
    }

    /// `ldb-sdf build` must go through `load_sdf`'s signature gate, not a bare
    /// `Sdf::parse`: a tampered container must be refused before anything is
    /// transcribed, not accepted with a provenance hash of the tampered file.
    #[test]
    fn build_refuses_a_container_that_fails_the_signature_gate() {
        let root = scratch("tampered");
        let sdf = copied_container(&root);
        let mut raw = std::fs::read(&sdf).unwrap();
        // A signed byte (the table begins here), so ECDSA/RSA both fail.
        raw[0x20] ^= 0x01;
        std::fs::write(&sdf, raw).unwrap();
        let out = root.join("out");
        let err = run(&build_cli(sdf, out.clone(), true)).expect_err("must refuse");
        assert!(err.to_string().contains("signature"), "{err}");
        assert!(!out.join(ldb_openldb::CORE_FILE).exists(), "nothing written");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A corrupt installed `openldb-unsealed.json` used to parse as `.ok()` ->
    /// `None` -> an empty document written over it, losing every drive. It must
    /// now fail and leave the bytes untouched. (A readable legacy file is still
    /// carried forward, with a warning, when the canonical one is corrupt.)
    #[test]
    fn a_corrupt_installed_unsealed_document_is_not_overwritten() {
        let root = scratch("corrupt-unsealed");
        let sdf = copied_container(&root);
        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let modern = out.join(ldb_openldb::UNSEALED_FILE);
        let legacy = out.join(ldb_openldb::UNSEALED_FILE_LEGACY);
        let bad = b"{ not json\n".to_vec();
        std::fs::write(&modern, &bad).unwrap();
        std::fs::write(&legacy, &bad).unwrap();

        let err = run(&build_cli(sdf, out.clone(), true)).expect_err("must refuse");
        assert!(err.to_string().contains("unreadable"), "{err}");
        assert_eq!(std::fs::read(&modern).unwrap(), bad, "modern untouched");
        assert_eq!(std::fs::read(&legacy).unwrap(), bad, "legacy untouched");
        assert!(!out.join(ldb_openldb::CORE_FILE).exists(), "nothing written");

        // A valid legacy is a real recoverable source: the canonical file is
        // replaced by it (loudly), not by an empty document.
        std::fs::write(
            &legacy,
            r#"{"format":{"id":"openldb/1"},"drives":[{"slug":"kept"}]}"#,
        )
        .unwrap();
        let sdf = copied_container(&root);
        run(&build_cli(sdf, out.clone(), true)).unwrap_or_else(|e| panic!("legacy build: {e}"));
        let text = std::fs::read_to_string(&modern).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            doc["drives"].as_array().map(Vec::len),
            Some(1),
            "the readable legacy document was carried forward"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `--public` ignores a corpus that IS beside the container, and the
    /// default build still injects it. This is the switch that regenerates the
    /// tracked artifact without requiring (or ever reading) the private file.
    #[test]
    fn public_mode_ignores_a_private_corpus_beside_the_container() {
        let root = scratch("public-mode");
        let sdf = copied_container(&root);
        let vectors = root.join("private/disc-keys/vectors.txt");
        std::fs::create_dir_all(vectors.parent().unwrap()).unwrap();
        std::fs::write(
            &vectors,
            "mask.fallback_key = 11\n\
             mask.request = 22\n\
             mask.wire_1248 = 33\n\
             mask.wire_1904 = 44\n\
             resurrection.vid = 55\n\
             window.locked = 66\n",
        )
        .unwrap();
        // Deliberately malformed: a private build must FAIL on it, proving the
        // default path actually reads the corpus.
        let bad_out = root.join("bad");
        let err = run(&build_cli(sdf.clone(), bad_out, false)).expect_err("must read the corpus");
        assert!(err.to_string().contains("mask.fallback_key"), "{err}");

        std::fs::write(
            &vectors,
            "mask.fallback_key = 11111111111111111111111111111111\n\
             mask.request = 2222222222222222222222222222222222222222\n\
             mask.wire_1248 = 33333333333333333333333333333333\n\
             mask.wire_1904 = 44444444444444444444444444444444\n\
             resurrection.vid = 55555555555555555555555555555555\n\
             window.locked = 66666666666666666666666666666666\n",
        )
        .unwrap();

        let public_out = root.join("public");
        run(&build_cli(sdf.clone(), public_out.clone(), true))
            .unwrap_or_else(|e| panic!("public build: {e}"));
        let public_core: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(public_out.join("openldb-core.json")).unwrap())
                .unwrap();
        assert_ne!(
            public_core["host_behaviour"]["mask_splice"]["fallback_key"],
            serde_json::json!("1".repeat(32)),
            "--public must not inject the corpus"
        );
        assert_eq!(
            public_core["host_behaviour"]["mask_splice"]["fallback_key"]
                .as_str()
                .map(str::len),
            Some(32),
            "the public build carries the record's public fallback"
        );

        let private_out = root.join("private");
        run(&build_cli(sdf, private_out.clone(), false))
            .unwrap_or_else(|e| panic!("private build: {e}"));
        let private_core: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(private_out.join("openldb-core.json")).unwrap())
                .unwrap();
        assert_eq!(
            private_core["host_behaviour"]["mask_splice"]["fallback_key"],
            serde_json::json!("1".repeat(32)),
            "the default build still injects a corpus beside the container"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An explicit `openldb-core.json` names the dataset directory, so the
    /// container/dataset view opens it instead of reading JSON as an SDF0
    /// image.
    #[test]
    fn an_explicit_core_file_is_read_as_its_dataset() {
        let root = scratch("explicit-core");
        let dir = root.join("ds");
        std::fs::create_dir_all(&dir).unwrap();
        let core = dir.join(ldb_openldb::CORE_FILE);
        std::fs::write(&core, b"{}").unwrap();
        let found = container_or_dataset(Some(&core)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(found, dir);
        let _ = std::fs::remove_dir_all(&root);
    }
}
