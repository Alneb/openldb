//! `ldb-aacs` — the key ladder, the keystore, and the community catalogue.
//!
//! A **shell**: every decision is made by a library function it calls
//! (`ldb_aacs` for the ladder, `ldb_keystore` for what we have learned,
//! `ldb_disc` for the end-to-end flow), so any other program can make the same
//! one.
//!
//! # Where the files live
//!
//! One folder, `~/.config/openldb` (honouring `$XDG_CONFIG_HOME`), holds the
//! open dataset, `keydb.cfg`, `keystore.json` and `learned.keydb.cfg` — anything
//! a person installs, edits or backs up. `~/.cache/openldb` holds what is
//! derived and discardable: identification transcripts and cached MKB dumps.
//! `--store` moves the first, `--cache` the second, `--dataset` the dataset
//! alone.
//!
//! # What this tool will not do
//!
//! It never outputs content. `vuk` decrypts exactly one Aligned Unit, measures
//! whether the result is valid MPEG-2 TS, drops the plaintext and reports
//! yes/no — see [`ldb_aacs::validate_unit_key`], whose result type has no field
//! that could hold video.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ldb_cli::{exit, CliError, Context, DriveArgs, Gated, PathArgs};
use ldb_disc::{derive_disc_keys, DeriveInputs};
use ldb_keystore::Store;

use sha1::Digest as _;

/// The command line, exactly as clap declares it.
#[derive(Parser)]
#[command(
    name = "ldb-aacs",
    about = "The AACS key ladder, the keystore, and the community catalogue.",
    long_about = "Derives a disc's keys and remembers them.\n\n\
                  Lookup order is the STORE first, a keydb.cfg only on a miss, and the \
                  disc's own MKB last -- so a disc seen once needs neither the drive nor \
                  the ladder again. Every derived key is written back, and the ones this \
                  tool derived itself are appended to learned.keydb.cfg in libaacs' own \
                  line shape, ready to contribute upstream."
)]
pub struct Cli {
    /// Which command to run, and its arguments.
    #[command(subcommand)]
    pub cmd: Command,

    /// `--dataset`, `--store`, `--cache`: defined once in `ldb-cli` so every
    /// binary in this workspace resolves them identically. XDG by default,
    /// each overridable by its flag.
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

    /// Which drive to talk to (or which transcript to replay).
    #[command(flatten)]
    pub drive: DriveArgs,
}

/// Every `ldb-aacs` command, as ONE dispatch type.
///
/// # Why it is a union of two enums instead of one flat list
///
/// The two halves mount in different places. `openldb store aacs …` offers the
/// offline half; `openldb vuk` offers the ladder, because the user's
/// architecture puts everything that touches a drive under `disc` — *"disc are
/// all disc related operations … vuk does the same thing it already does"*.
///
/// Flattening two enums rather than declaring two lists means every flag is
/// declared exactly ONCE and the two mount points cannot drift, which is the
/// same rule the rest of this front end follows.
#[derive(Subcommand)]
pub enum Command {
    /// The offline half: store, catalogue, MKB processing.
    #[command(flatten)]
    Store(StoreSide),
    /// The half that reads a disc.
    #[command(flatten)]
    Disc(DiscSide),
}

/// The half that needs no drive: the store and the community catalogue.
#[derive(Subcommand)]
pub enum StoreSide {
    /// Show what the store holds. Counts only -- no key material is printed.
    Keys,
    /// The community catalogue.
    Keydb {
        /// Which catalogue operation.
        #[command(subcommand)]
        what: KeydbCmd,
    },
    /// Look in the store.
    Store {
        /// Which store operation.
        #[command(subcommand)]
        what: StoreCmd,
    },
    /// Parse (and, with keys, process) a Media Key Block.
    Mkb {
        /// An MKB file. Omit it to read /AACS/MKB_RO.inf from the disc.
        #[arg(long)]
        mkb: Option<PathBuf>,
        /// A cached MKB, by its sha1.
        #[arg(long)]
        sha1: Option<String>,
    },
    /// Build makemkvcon's queued MKB report archive (what MSG:3348 points at).
    ///
    /// On an MKB it cannot resolve, makemkvcon queues a dump for the user to
    /// submit — a gzip of a ustar tar holding `AACS/MKB_RO.inf`, named
    /// `MKB<type>_v<version>_<volume>.tgz`. It is written to the machine, not
    /// uploaded: MSG:3348 prints a `file://` URL, and no upload path exists in
    /// the binary. This reproduces that artifact offline.
    MkbReport {
        /// An MKB file. Omit it to read /AACS/MKB_RO.inf from the disc.
        #[arg(long)]
        mkb: Option<PathBuf>,
        /// A cached MKB, by its sha1.
        #[arg(long)]
        sha1: Option<String>,
        /// The volume label the app appends (the disc's volume name, or
        /// "unkn0wn" when it has none).
        #[arg(long)]
        name: Option<String>,
        /// Where to write. Default: <cache>/mkb-report.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// The half that reads a disc. Mounted under `openldb disc`.
#[derive(Subcommand)]
pub enum DiscSide {
    /// Read the disc's AACS Volume ID: **host verification first, LibreDrive
    /// only if that will not answer.**
    ///
    /// # Why there is exactly one `vid` command
    ///
    /// There used to be two -- this one, and a pure-LibreDrive `ldb-disc vid`
    /// that skipped the licensed dialogue entirely. Two commands answering the
    /// same question in different orders is a way to get two different answers
    /// and no way to tell which was asked. So there is one, and the order is
    /// the honest one: **ask the way a licensed player asks first**
    /// (REPORT KEY, with the host credential the store holds), and fall back to
    /// the drive's own record by vendor peek only because the legitimate route
    /// would not answer. `--no-report-key` reproduces the old pure-LibreDrive
    /// behaviour when that is deliberately what is being measured.
    ///
    /// When both answer, they are COMPARED -- agreement is the evidence that
    /// the vendor peek is reading this disc's Volume ID and not some stale
    /// buffer.
    Vid {
        /// Accepted and ignored: the RAM-only enable is announced, never asked.
        #[arg(long, hide = true)]
        unlock: bool,
        /// Do not enable the drive. Reports what a COLD drive answers -- a
        /// measurement, not a mistake.
        #[arg(long, conflicts_with = "unlock")]
        no_unlock: bool,
        /// Do not fall back to LibreDrive. Ask only the AACS key class, and
        /// report what it said. No write, no vendor command.
        #[arg(long, conflicts_with = "unlock")]
        only_report_key: bool,
        /// Skip host verification and go straight to LibreDrive. The old
        /// `ldb-disc vid`, kept because "what does the vendor peek alone say?"
        /// is a real question to ask a drive.
        #[arg(long, conflicts_with = "only_report_key")]
        no_report_key: bool,
        /// Skip the drive-info sweep (entry 0x004). Shortest path to the VID
        /// rather than makemkvcon's full sequence.
        #[arg(long)]
        quick: bool,
    },
    /// The whole ladder: store, then keydb, then the disc's own MKB, then the
    /// clear CPS unit keys in MakeMKV's HKD cache as the last resort.
    Vuk {
        /// The Volume ID, if it is already known. Omit it to read it from the
        /// drive through LibreDrive.
        #[arg(long)]
        vid: Option<String>,
        /// Accepted and ignored: the RAM-only enable is announced, never asked.
        #[arg(long, hide = true)]
        unlock: bool,
        /// Do not enable the drive. Reports what a COLD drive answers -- a
        /// measurement, not a mistake.
        #[arg(long, conflicts_with = "unlock")]
        no_unlock: bool,
        /// Do not decrypt a sample unit to prove the key works.
        ///
        /// The check reads ONE 6144-byte Aligned Unit and keeps nothing; it is
        /// the only thing that turns "derived" into "verified", so skipping it
        /// is a deliberate downgrade.
        #[arg(long)]
        no_verify: bool,
        /// How many Aligned Units to decrypt and check. One can be luck; a run
        /// of them at 100% against a negative control that fails is evidence.
        #[arg(long, default_value_t = 1, value_name = "N")]
        units: usize,
        /// Ignore the catalogue: derive from the disc's own MKB with nothing
        /// but a Device Key. AACS 1.x in practice -- no AACS 2.0 device key
        /// exists publicly, so on a UHD disc this reports that and stops.
        #[arg(long)]
        from_disc: bool,
        /// When nothing opens the disc, fetch a fresh catalogue without asking.
        ///
        /// The offer is made interactively either way; this is how a script
        /// authorises it, which is a different thing from a script being unable
        /// to answer (silence is always NO).
        #[arg(long)]
        refresh_keydb: bool,
        /// Do not process the disc's own MKB even if the catalogue misses.
        #[arg(long, conflicts_with = "from_disc")]
        no_derive: bool,
        /// Force ONE route and refuse the rest: supplied, store, keydb-disc-id,
        /// keydb-volume-id, keydb-media-key, mkb, hkd.
        ///
        /// The search normally stops at the first route that VERIFIES, which is
        /// what you want day to day and exactly what you do NOT want when the
        /// question is "can this disc be opened WITHOUT the catalogue?". With
        /// this flag every other route reports itself skipped and names the
        /// flag, so a failure is attributable to a route rather than to the
        /// search.
        #[arg(long, value_name = "ROUTE")]
        route: Option<String>,
        /// A VUK derived elsewhere (the HKD lane, another tool), tried FIRST
        /// and verified against a real sample unit like every other route.
        /// 32 hex digits, optional `0x`.
        #[arg(long, value_name = "HEX")]
        vuk: Option<String>,
        /// Do not try the clear type-0x02 CPS unit keys from MakeMKV's HKD
        /// cache. They are the last route in the search and need no VID and no
        /// AKE, so disabling them can only remove a fallback.
        #[arg(long)]
        no_hkd: bool,
    },
}

/// Catalogue operations: fetch, import, sync, contribute.
#[derive(Subcommand)]
pub enum KeydbCmd {
    /// Download the community keydb.cfg and install it in the store folder.
    Fetch {
        /// Where to fetch from; the FindVUK-canonical URL by default.
        #[arg(long, default_value = ldb_keystore::FINDVUK_URL)]
        url: String,
    },
    /// Parse a keydb.cfg into the store, merging.
    Import {
        /// Default: `<store>`/keydb.cfg.
        #[arg(long)]
        keydb: Option<PathBuf>,
        /// Take only the device and processing keys, not the disc rows.
        ///
        /// MEASURED on the community catalogue (186,245 entries): mirroring
        /// every row gives a 99 MB keystore.json that every later command
        /// parses. The KEYS are 7 rows and are what make the ladder work; the
        /// disc rows are a lookup table keydb.cfg already is, and it stays in
        /// this same folder with its sha256 recorded.
        #[arg(long)]
        keys_only: bool,
    },
    /// Fetch if the source changed, then import.
    Sync {
        /// Where to fetch from; the FindVUK-canonical URL by default.
        #[arg(long, default_value = ldb_keystore::FINDVUK_URL)]
        url: String,
        /// Take only the device and processing keys, not the disc rows (same
        /// measured reason as `Import`).
        #[arg(long)]
        keys_only: bool,
    },
    /// Build FindVUK OnlineDB submissions for discs this store derived itself.
    ///
    /// The FindVUK tool's "synchronise" uploads local keydb.cfg rows the
    /// OnlineDB lacks (they land there as LegacyEntries); the same rows in
    /// MetaXML form go to `fv_upload.php` as a raw-body POST. This builds
    /// those documents from the store -- only rows DERIVED HERE
    /// (`source` = none) and DECRYPT-VERIFIED, and only discs the imported
    /// keydb.cfg does not already have -- and, with `--send`, POSTs them.
    /// Without `--send` nothing leaves the machine.
    Contribute {
        /// Actually POST the documents. Without this: build and show only.
        #[arg(long)]
        send: bool,
        /// The upload endpoint. `--url null` = the tool's own test endpoint
        /// (`fv_upload_null.php`), which echoes the body and touches nothing.
        #[arg(long)]
        url: Option<String>,
        /// Contribute ONLY these disc ids (repeatable). The default is every
        /// store-derived, decrypt-verified disc the catalogue lacks -- which
        /// can include rows whose "verified" predates a drive substitution;
        /// name the discs you have actually checked.
        #[arg(long = "disc")]
        discs: Vec<String>,
    },
}

/// Store inspection: what has been learned, and which MKB dumps are cached.
#[derive(Subcommand)]
pub enum StoreCmd {
    /// List every disc the store knows.
    Ls,
    /// Show one disc.
    Get {
        /// The keydb disc id: SHA1(/AACS/Unit_Key_RO.inf).
        disc_id: String,
    },
    /// List the MKB dumps in the cache -- what has been backed up off a disc.
    ///
    /// The cache is the source of truth for WHICH dumps exist (a file can be
    /// deleted by hand, and the store must not claim a backup it no longer
    /// has); the store supplies the titles, since one MKB is shared by every
    /// pressing that carries it.
    Mkbs,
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

/// Open the store, building it first if it is not there.
///
/// `strict` selects how a store that came up short is treated. The disc verbs
/// pass `true` (they DERIVE keys — see `run_disc`); the store-management
/// verbs pass `false`, because `store ls` and `keydb import` are how an
/// incomplete store gets fixed and must run on one. `strict = true` also
/// skips the ensure narration: `require` has already printed the one `[store]`
/// line, and the contract is one narration per run, not two.
fn open_store(cli: &Cli, strict: bool) -> Result<Store, CliError> {
    let cache = ldb_keystore::locate_cache(cli.paths.cache.as_deref())
        .map_err(|e| CliError::Usage(e.to_string()))?;
    // The store is the input: if it is not there yet, build it first — from
    // what the machine has, or from the server after asking. A build that
    // comes up short is narrated; opening continues either way, because some
    // verbs work against an empty store and the note says what is missing.
    let inputs = ldb_ensure::Inputs::for_cli(&cli.paths, cli.yes, false);
    let outcome = if strict {
        ldb_ensure::require(&inputs, "the disc verbs -- they derive keys")
            .map_err(CliError::Failed)?
    } else {
        ldb_ensure::ensure_reported(&inputs)
            .ok_or_else(|| CliError::Usage("cannot resolve the store's home".into()))?
    };
    // The root comes from the outcome, not from a second `locate`: when the
    // ensure pass just BUILT the store at the caller's `--store`, the build's
    // root is the only correct answer.
    let root = outcome.root();
    eprintln!("[store]  {}   (cache {})", root.display(), cache.display());
    let mut store =
        Store::open_at(root.to_path_buf(), cache).map_err(|e| CliError::Failed(e.to_string()))?;
    // A format conversion is automatic but never SILENT. The user opened a file
    // in one format and now has it in another; being told is the difference
    // between an upgrade and an unexplained rewrite.
    if let Some(from) = store.migrated_from.clone() {
        eprintln!(
            "[store]  detected schema {from}; converting to {} automatically",
            ldb_keystore::SCHEMA
        );
        // The message names the change for THIS conversion, not a fixed
        // sentence: a migration note that describes an older step is worse than
        // none, because it is read as a description of what just happened.
        eprintln!(
            "[store]  what changes: {}",
            match from.as_str() {
                "ldb-keystore/1" =>
                    "unit keys, release date and the source note are kept \
                                     per disc; device-key coordinates in hex; timestamps \
                                     ISO-8601 UTC",
                "ldb-keystore/2" =>
                    "`derived_by` becomes a token (`keydb-v`) instead of a sentence, and \
                      the `legacy` flag goes -- it repeated `validated:false` on exactly \
                      the same rows",
                "ldb-keystore/3" =>
                    "HKD rows are typed: record kind, source (clear / engine / lookup / \
                      engine-encoded / lookup-encoded) and the record address. Engine and \
                      lookup values are reclassified as engine-internal encodings: kept as \
                      evidence, never offered as keys. Deduplication is by key value for a \
                      clear row and by (selector, ciphertext) for a protected one",
                _ => "the document is rewritten in the current shape; nothing is deleted",
            }
        );
        eprintln!(
            "[store]  nothing is deleted; anything the converter cannot classify is preserved and named here"
        );
        for note in &store.migration_notes {
            eprintln!("[store]  {note}");
        }
        match store.finish_migration() {
            Ok(Some((_, path, published))) => {
                eprintln!("[store]  converted and saved {}", path.display());
                if published > 0 {
                    eprintln!(
                        "[store]  republished {} in the full dialect",
                        store.learned_path().display()
                    );
                }
            }
            Ok(None) => {}
            // A store that cannot be written is still perfectly usable in
            // memory, so this is a warning and not a failure: refusing to run
            // because a rewrite failed would be a worse outcome than running on
            // the old file.
            Err(e) => eprintln!("[store]  WARNING: could not write the converted store: {e}"),
        }
    }
    Ok(store)
}

/// Dispatch one parsed command. Every arm ends in the shared exit-code mapping.
pub fn run(cli: &Cli) -> Result<u8, CliError> {
    match &cli.cmd {
        Command::Store(what) => run_store(cli, what),
        Command::Disc(what) => run_disc(cli, what),
    }
}

fn run_store(cli: &Cli, cmd: &StoreSide) -> Result<u8, CliError> {
    match cmd {
        StoreSide::Keys => cmd_keys(cli),
        StoreSide::Keydb { what } => cmd_keydb(cli, what),
        StoreSide::Store { what } => cmd_store(cli, what),
        StoreSide::Mkb { mkb, sha1 } => cmd_mkb(cli, mkb.as_deref(), sha1.as_deref()),
        StoreSide::MkbReport {
            mkb,
            sha1,
            name,
            out,
        } => cmd_mkb_report(
            cli,
            mkb.as_deref(),
            sha1.as_deref(),
            name.as_deref(),
            out.as_deref(),
        ),
    }
}

fn run_disc(cli: &Cli, cmd: &DiscSide) -> Result<u8, CliError> {
    // The disc verbs open their store STRICTLY (see open_store): they derive
    // keys, so an incomplete store is a failed run with the reason named, not
    // a note the output carries further down. The store-side commands stay
    // loose: `store ls` and `keydb import` are how a store gets fixed.
    match cmd {
        DiscSide::Vid {
            unlock: _,
            no_unlock,
            only_report_key,
            no_report_key,
            quick,
        } => cmd_vid(
            cli,
            VidHow {
                enable: !*no_unlock,
                report_key: !*no_report_key,
                only_report_key: *only_report_key,
                drive_info: !*quick,
            },
        ),
        DiscSide::Vuk {
            vid,
            unlock: _,
            no_unlock,
            no_verify,
            units,
            from_disc,
            refresh_keydb,
            no_derive,
            route,
            vuk,
            no_hkd,
        } => {
            // Parsed here, not by clap's ValueEnum: the names live on VukRoute
            // in ldb-disc, which has no clap dependency and should not grow one.
            let only = match route {
                None => None,
                Some(r) => Some(r.parse().map_err(CliError::Usage)?),
            };
            if only == Some(ldb_disc::VukRoute::Hkd) && *no_hkd {
                return Err(CliError::Usage(
                    "--route hkd and --no-hkd ask for opposite things".into(),
                ));
            }
            // Normalised the way every key in this project is spelled: bare
            // lowercase hex, no 0x. An unusable string is a usage error NOW,
            // not a route that fails after a minute of drive I/O.
            let supplied_vuk = vuk
                .as_ref()
                .map(|v| {
                    let bare = v
                        .trim()
                        .strip_prefix("0x")
                        .unwrap_or(v.trim())
                        .to_lowercase();
                    if bare.len() != 32 || !bare.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CliError::Usage(format!(
                            "--vuk must be 32 hex digits (a VUK), got {v:?}"
                        )));
                    }
                    Ok(bare)
                })
                .transpose()?;
            cmd_vuk(
                cli,
                vid.as_deref(),
                if *no_verify { 0 } else { *units },
                *from_disc,
                !*no_derive,
                *refresh_keydb,
                only,
                supplied_vuk,
                !*no_unlock,
                !*no_hkd,
            )
        }
    }
}

/// One generation's key metadata **without the key bytes**, for `--json`.
fn key_report(g: &ldb_keystore::Generation) -> serde_json::Value {
    serde_json::json!({
        "device_keys": g.device_keys.iter().map(|k| serde_json::json!({
            "node": k.node, "uv": k.uv, "u_mask_shift": k.u_mask_shift,
            "note": k.note, "mkb_versions": k.mkb_versions,
        })).collect::<Vec<_>>(),
        "processing_keys": g.processing_keys.iter().map(|k| serde_json::json!({
            "note": k.note, "mkb_versions": k.mkb_versions,
        })).collect::<Vec<_>>(),
        "hosts": g.hosts.iter().map(|h| serde_json::json!({
            "cert_bytes": h.cert.len() / 2,
            "has_private_key": !h.private_key.is_empty(),
            "note": h.note, "revoked_from_mkb": h.revoked_from_mkb,
        })).collect::<Vec<_>>(),
    })
}

/// Counts, never key material. A tool that prints device keys to a terminal
/// puts them in a scrollback buffer and a shell history nobody meant to keep.
fn cmd_keys(cli: &Cli) -> Result<u8, CliError> {
    let s = open_store(cli, false)?;
    let d = &s.doc;
    // Counts first, then the METADATA of each key -- never the key bytes. What
    // a person needs from this command is "which of my keys covers this disc",
    // and that lives entirely in the tree coordinates and the MKB range.
    for (name, g) in [("AACS 1.x", &d.aacs1), ("AACS 2.0", &d.aacs2)] {
        eprintln!(
            "[keys]   {name}: {} device, {} processing, {} host cert(s)",
            g.device_keys.len(),
            g.processing_keys.len(),
            g.hosts.len()
        );
        for k in &g.device_keys {
            eprintln!(
                "           device key  node {:<8} uv {:<12} u_mask_shift {:<5} {}",
                k.node
                    .map(|v| format!("0x{v:04X}"))
                    .unwrap_or_else(|| "?".into()),
                k.uv.map(|v| format!("0x{v:08X}"))
                    .unwrap_or_else(|| "?".into()),
                k.u_mask_shift
                    .map(|v| format!("0x{v:02X}"))
                    .unwrap_or_else(|| "?".into()),
                if k.note.is_empty() {
                    "(no MKB range stated)"
                } else {
                    &k.note
                },
            );
        }
        for k in &g.processing_keys {
            eprintln!(
                "           processing key  {}",
                if k.note.is_empty() {
                    "(no MKB range stated)"
                } else {
                    &k.note
                }
            );
        }
        for h in &g.hosts {
            // The revocation status is the whole value of a host certificate:
            // presenting a revoked one to a compliant drive fails, and knowing
            // that beforehand is the difference between a bug and a fact.
            eprintln!(
                "           host cert   {} bytes, private key {}, {}",
                h.cert.len() / 2,
                if h.private_key.is_empty() {
                    "ABSENT"
                } else {
                    "present"
                },
                match h.revoked_from_mkb {
                    Some(v) => format!("REVOKED from MKBv{v}"),
                    None if h.note.is_empty() => "no revocation stated".into(),
                    None => h.note.clone(),
                }
            );
        }
    }
    eprintln!(
        "[keys]   {} disc(s), {} drive(s)",
        d.discs.len(),
        d.drives.len()
    );
    for (key, dr) in &d.drives {
        eprintln!(
            "           drive  {key}  seen at {}  LibreDrive {}  {} VID read(s)",
            if dr.seen_at.is_empty() {
                "(unknown)".into()
            } else {
                dr.seen_at.join(", ")
            },
            match dr.libredrive {
                Some(true) => "has been ACTIVE",
                Some(false) => "never seen active",
                None => "never asked",
            },
            dr.vid_reads.len(),
        );
    }
    for src in &d.sources {
        eprintln!(
            "         imported {} ({} entries, sha256 {}...)",
            src.path,
            src.entries,
            &src.sha256[..16.min(src.sha256.len())]
        );
    }
    let verified = d
        .discs
        .values()
        .filter(|r| r.verified == Some(true))
        .count();
    let with_vuk = d.discs.values().filter(|r| r.vuk.is_some()).count();
    eprintln!("[keys]   {with_vuk} disc(s) have a VUK, {verified} of them PROVED to decrypt");
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-aacs/keys/1",
            // Counts AND the per-key metadata, minus the key bytes: a JSON
            // consumer needs the tree coordinates for exactly the reason the
            // human report prints them.
            "aacs1": key_report(&d.aacs1),
            "aacs2": key_report(&d.aacs2),
            // The whole drive table, not a count: it is small, and "which
            // drives has this store met, and what did they hand over" is the
            // question `keys` exists to answer.
            "drive_records": d.drives,
            "discs": d.discs.len(), "drives": d.drives.len(),
            "discs_with_vuk": with_vuk, "discs_verified": verified,
            "sources": d.sources,
        }));
    }
    Ok(exit::OK)
}

fn cmd_keydb(cli: &Cli, what: &KeydbCmd) -> Result<u8, CliError> {
    // LOOSE on purpose: `keydb import` is one of the ways an incomplete store
    // gets completed -- the strict gate here would be the chicken and the egg.
    let mut store = open_store(cli, false)?;
    let default_keydb = store.root.join("keydb.cfg");
    match what {
        KeydbCmd::Fetch { url } => {
            let f = fetch(url, &default_keydb)?;
            report_fetch(cli, &f, true);
            Ok(exit::OK)
        }
        KeydbCmd::Import { keydb, keys_only } => {
            let path = keydb.clone().unwrap_or(default_keydb);
            import(cli, &mut store, &path, !*keys_only, true)
        }
        KeydbCmd::Sync { url, keys_only } => {
            // Fetch first, then import only if the bytes actually changed --
            // re-parsing 65 MB to learn nothing is a minute nobody needs.
            let f = fetch(url, &default_keydb)?;
            report_fetch(cli, &f, false);
            if !f.changed && !store.source_changed(&default_keydb).unwrap_or(true) {
                eprintln!("[keydb]  unchanged since the last import; nothing to do");
                if cli.json {
                    ldb_cli::emit_result(fetch_doc(&f));
                }
                return Ok(exit::OK);
            }
            import(cli, &mut store, &default_keydb, !*keys_only, true)
        }
        KeydbCmd::Contribute { send, url, discs } => {
            cmd_contribute(cli, &store, *send, url.as_deref(), discs)
        }
    }
}

/// The FindVUK OnlineDB upload endpoint, FindVUK.exe's INI default
/// (`UploadUrl`, FindVUK-INI-settings: `fv_upload.php`).
const FV_UPLOAD_URL: &str = "http://fvonline-db.bplaced.net/fv_upload.php";
/// The tool's own test endpoint: echoes the body, touches nothing -- what
/// FindVUK itself uses to exercise the upload path.
const FV_UPLOAD_NULL_URL: &str = "http://fvonline-db.bplaced.net/fv_upload_null.php";

/// The disc ids the imported catalogue carries. Disc rows are
/// `0x<40hex> = <title> | D | ...` -- the id is the first whitespace-delimited
/// token (`|` comes AFTER the title), while key rows start with `| DK |` and
/// fail the hex test. Titles may contain `|`, so splitting on `|` is wrong
/// here -- measured, twice.
fn keydb_disc_ids(root: &std::path::Path) -> std::collections::HashSet<String> {
    std::fs::read_to_string(root.join("keydb.cfg"))
        .map(|text| {
            text.lines()
                .filter_map(|line| {
                    let head = line.split_whitespace().next()?.trim().to_lowercase();
                    let id = head.strip_prefix("0x").unwrap_or(&head);
                    (id.len() == 40 && id.chars().all(|c| c.is_ascii_hexdigit()))
                        .then(|| id.to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Build (and optionally POST) FindVUK OnlineDB submissions.
///
/// Candidate rows: the store's OWN derivations (`source` = none -- the
/// catalogue-imported rows are upstream's already) that are decrypt-VERIFIED
/// and hold a VUK. A row the imported keydb.cfg already has is skipped -- that
/// is the same test the tool's synchronize applies before uploading.
///
/// The POST is the same wire shape FindVUK.exe uses: the XML document as the
/// request body (measured: `fv_upload_null.php` echoes `php://input`; an
/// empty POST to the real endpoint is a silent 400). Publishing is opt-in
/// (`--send`); the default only writes documents and says where.
fn cmd_contribute(
    cli: &Cli,
    store: &Store,
    send: bool,
    url: Option<&str>,
    discs: &[String],
) -> Result<u8, CliError> {
    let target = match url {
        Some("null") => FV_UPLOAD_NULL_URL.to_string(),
        Some(u) => u.to_string(),
        None => FV_UPLOAD_URL.to_string(),
    };
    // The catalogue's disc ids, for the "already upstream" test.
    let upstream = keydb_disc_ids(&store.root);
    if upstream.is_empty() {
        eprintln!(
            "[keydb]  note: {} absent or empty -- every candidate uploads",
            store.root.join("keydb.cfg").display()
        );
    }

    let dir = store.cache.join("metaxml");
    let mut built = 0usize;
    let mut sent = 0usize;
    let mut failed = 0usize;
    for (id, rec) in &store.doc.discs {
        if rec.source.is_some() || rec.verified != Some(true) || rec.vuk.is_none() {
            continue;
        }
        if !discs.is_empty()
            && !discs.iter().any(|d| {
                id.eq_ignore_ascii_case(d)
                    || id.get(..d.len()).is_some_and(|p| p.eq_ignore_ascii_case(d))
            })
        {
            continue;
        }
        if upstream.contains(&id.to_lowercase()) {
            eprintln!("[keydb]  {id} already in the catalogue -- skipped");
            continue;
        }
        let doc = ldb_aacs::metaxml::MetaXml {
            disc_id: id.clone(),
            date: rec.date.clone().filter(|d| !d.is_empty()),
            volume_id: rec.vid.clone(),
            media_key: rec.media_key.clone(),
            volume_unique_key: rec.vuk.clone(),
            volume_label: (!rec.volume_label.is_empty()).then(|| rec.volume_label.clone()),
            bus_encryption_enabled: None,
            mkb_rev: rec.mkb_version,
            main_playlist: rec.main_playlist.clone(),
            unit_keys: rec.unit_keys.clone(),
            // The volume label IS the only title we hold; "eng" is the
            // assumption the FindVUK language files make about labels too.
            meta_titles: if rec.title.is_empty() {
                Vec::new()
            } else {
                vec![("eng".to_string(), rec.title.clone())]
            },
        };
        let xml = doc.render();
        std::fs::create_dir_all(&dir).map_err(|e| CliError::Failed(e.to_string()))?;
        let path = dir.join(format!("{id}.xml"));
        std::fs::write(&path, &xml).map_err(|e| CliError::Failed(e.to_string()))?;
        built += 1;
        eprintln!("[keydb]  MetaXML for {id} -> {}", path.display());
        eprintln!("[keydb]  {}", xml.lines().next().unwrap_or_default());
        if !send {
            continue;
        }
        let mut curl = std::process::Command::new("curl");
        curl.arg("-fsS").arg("--max-time").arg("120");
        curl.arg("--data-binary")
            .arg(format!("@{}", path.display()));
        curl.arg(&target);
        eprintln!("[keydb]  curl --data-binary @{path:?} {target:?}");
        let out = curl
            .output()
            .map_err(|e| CliError::Failed(format!("curl: {e}")))?;
        let body = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() {
            sent += 1;
            eprintln!("[keydb]  uploaded: {body}");
        } else {
            failed += 1;
            eprintln!("[keydb]  upload FAILED ({}): {body}", out.status);
        }
    }
    if built == 0 {
        eprintln!(
            "[keydb]  nothing to contribute: no store-derived disc is decrypt-verified, \
             holds a VUK, and is missing from the catalogue"
        );
        return Ok(exit::NEGATIVE);
    }
    eprintln!(
        "[keydb]  {built} document(s) built in {}, {sent} uploaded, {failed} failed",
        dir.display()
    );
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-aacs/keydb-contribute/1",
            "built": built, "sent": sent, "failed": failed, "url": target,
        }));
    }
    Ok(if failed == 0 {
        exit::OK
    } else {
        exit::NEGATIVE
    })
}

/// Load the catalogue, keeping the store in step with it **automatically**.
///
/// Three behaviours, all of them things a person would otherwise have to
/// remember:
///
/// 1. **No catalogue** -> say so and print the exact command that gets one.
///    "none at /path" is a true statement and a useless one.
/// 2. **A catalogue the store has never imported, or one whose bytes have
///    changed** -> import it now. The store records each source's sha256 for
///    exactly this comparison, and it was only ever being used by `keydb sync`.
///    A user who replaced `keydb.cfg` by hand got a stale store and no hint.
/// 3. **Unchanged** -> say nothing beyond what was loaded, and do no work.
///
/// The import is a MERGE, so keys derived here are never overwritten by it.
fn load_keydb(cli: &Cli, store: &mut Store, path: &std::path::Path) -> Option<ldb_aacs::KeyDb> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(_) => {
            // Fetch it rather than instruct: a command missing something this
            // tool can produce should produce it. Downloading reaches OUTSIDE
            // the machine, so it asks first -- and `-y` is how a script says yes
            // deliberately, which is not the same as a closed stdin.
            eprintln!("[keydb]  no community catalogue at {}", path.display());
            if !ldb_cli::ask("fetch it now?", cli.yes) {
                eprintln!("[keydb]  not fetched -- the MKB route needs a key from it too");
                return None;
            }
            match fetch(ldb_keystore::FINDVUK_URL, path) {
                Ok(f) => {
                    report_fetch(cli, &f, false);
                    match std::fs::read(path) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("[keydb]  fetched but unreadable: {e}");
                            return None;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[keydb]  fetch failed: {e}");
                    return None;
                }
            }
        }
    };
    let db = ldb_aacs::keydb::parse(&String::from_utf8_lossy(&bytes));
    eprintln!(
        "[keydb]  {} ({} discs, {} device key(s), {} host cert(s))",
        path.display(),
        db.discs.len(),
        db.device_keys.len(),
        db.host_certs.len()
    );
    // Three reasons to import, and the user is told WHICH: never imported, the
    // bytes moved, or -- the case that hid missing keys for a whole session --
    // the stored rows were read by an older parser that could not see fields
    // this build can. `import_need` carries its own explanation so this call
    // site cannot report one reason and act on another.
    let need = store
        .import_need(path)
        .unwrap_or(ldb_keystore::ImportNeed::NeverImported);
    if need.needed() {
        eprintln!("[keydb]  {}", need.explain());
        eprintln!("[keydb]  importing it into the keystore automatically");
        match import(cli, store, path, true, false) {
            Ok(_) => {}
            // A failed import must not stop the derivation: the parsed
            // catalogue in hand is still perfectly usable for this run.
            Err(e) => eprintln!("[keydb]  import failed ({e}) -- using the file as read"),
        }
    }
    Some(db)
}

/// A disc nothing could open: offer the one thing that might change that.
///
/// The community catalogue gains entries continuously, so "no key for this
/// disc" and "no key for this disc **yet**" are different states and the user is
/// the only one who can tell them apart -- by refreshing. Offered rather than
/// done: this reaches the network.
fn offer_keydb_refresh(cli: &Cli, store: &mut Store, url: &str, assume_yes: bool) {
    let path = store.root.join("keydb.cfg");
    eprintln!(
        "\n[keydb]  nothing here opens this disc (imported {})",
        store
            .doc
            .sources
            .iter()
            .find(|s| s.path == path.display().to_string())
            .map(|s| s.imported.clone())
            .unwrap_or_else(|| "never".into())
    );
    if !ldb_cli::ask(
        "fetch the latest catalogue from upstream and retry?",
        assume_yes,
    ) {
        eprintln!("[keydb]  not fetched. When you want to:  openldb store aacs keydb sync");
        return;
    }
    match fetch(url, &path) {
        Ok(f) => {
            report_fetch(cli, &f, false);
            if !f.changed {
                eprintln!("[keydb]  upstream is identical -- this disc is not in it yet");
                return;
            }
            if let Err(e) = import(cli, store, &path, true, false) {
                eprintln!("[keydb]  the new catalogue could not be imported: {e}");
                return;
            }
            eprintln!("[keydb]  imported. Re-run this command to use it.");
        }
        Err(e) => eprintln!("[keydb]  fetch failed: {e}"),
    }
}

fn fetch(url: &str, dest: &std::path::Path) -> Result<ldb_keystore::Fetched, CliError> {
    eprintln!("[keydb]  fetching the community catalogue");
    eprintln!("[keydb]  {url}");
    let mut say = |line: &str| eprintln!("[keydb]  {line}");
    ldb_keystore::fetch_keydb(url, dest, &mut say).map_err(|e| CliError::Failed(e.to_string()))
}

fn fetch_doc(f: &ldb_keystore::Fetched) -> serde_json::Value {
    serde_json::json!({
        "schema": "ldb-aacs/keydb-fetch/1",
        "url": f.url, "archive_bytes": f.archive_bytes, "member": f.member,
        "written": f.written, "written_bytes": f.written_bytes, "changed": f.changed,
    })
}

/// `result`: whether this is the command's final answer. A fetch or import
/// done ON THE WAY to something else must not print a result line of its own:
/// the contract is exactly one per run (docs/CLI-CONTRACT.md).
fn report_fetch(cli: &Cli, f: &ldb_keystore::Fetched, result: bool) {
    eprintln!(
        "[keydb]  {} B archive -> {} ({} B){}",
        f.archive_bytes,
        f.written.display(),
        f.written_bytes,
        if f.changed { "" } else { "  (unchanged)" }
    );
    if cli.json && result {
        ldb_cli::emit_result(fetch_doc(f));
    }
}

fn import(
    cli: &Cli,
    store: &mut Store,
    path: &std::path::Path,
    with_discs: bool,
    result: bool,
) -> Result<u8, CliError> {
    let text =
        std::fs::read(path).map_err(|e| CliError::Usage(format!("{}: {e}", path.display())))?;
    let db = ldb_aacs::keydb::parse(&String::from_utf8_lossy(&text));
    eprintln!(
        "[keydb]  {} disc(s), {} device, {} processing, {} unparsed",
        db.discs.len(),
        db.device_keys.len(),
        db.processing_keys.len(),
        db.parse_notes.len()
    );
    let (dk, pk, discs) = store
        .import_keydb_with(path, &db, with_discs)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    let where_ = store.save().map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[keydb]  merged: +{dk} device, +{pk} processing, +{discs} disc(s)");
    let size = std::fs::metadata(&where_).map(|m| m.len()).unwrap_or(0);
    eprintln!("[store]  {} ({size} B)", where_.display());
    if !with_discs {
        eprintln!(
            "[keydb]  disc rows were NOT mirrored; lookups fall back to {}",
            path.display()
        );
    }
    if cli.json && result {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-aacs/keydb-import/1",
            "source": path, "parsed": { "discs": db.discs.len(),
                "device_keys": db.device_keys.len(),
                "processing_keys": db.processing_keys.len(),
                "parse_notes": db.parse_notes.len() },
            "added": { "device_keys": dk, "processing_keys": pk, "discs": discs },
            "store": where_,
        }));
    }
    Ok(exit::OK)
}

fn cmd_store(cli: &Cli, what: &StoreCmd) -> Result<u8, CliError> {
    let s = open_store(cli, false)?;
    match what {
        StoreCmd::Ls => {
            eprintln!("  {:<40} {:<28} {:<5} state", "disc id", "title", "keys");
            for (id, rec) in &s.doc.discs {
                eprintln!(
                    "  {id}  {:<28} {:<5} {}",
                    if rec.title.is_empty() {
                        "(untitled)"
                    } else {
                        &rec.title
                    },
                    // I/M/V/Un -- which keys this row actually holds. A plain
                    // "VUK"/"---" could not tell a row carrying the CONTENT
                    // keys from one carrying a VUK and nothing else.
                    rec.key_flags(),
                    match rec.verified {
                        Some(true) => "verified",
                        Some(false) => "DID NOT DECRYPT",
                        None => "",
                    }
                );
            }
            eprintln!("  keys column: I volume id - M media key - V VUK - Un n CPS unit keys");
            eprintln!("[store]  {} disc(s)", s.doc.discs.len());
            if cli.json {
                ldb_cli::emit_result(serde_json::json!({
                    "schema": "ldb-aacs/store-ls/1", "discs": s.doc.discs,
                }));
            }
            Ok(exit::OK)
        }
        StoreCmd::Mkbs => {
            let index = s.mkb_index();
            if index.is_empty() {
                eprintln!("[mkb]    none cached -- every key derivation files the disc's own");
                return Ok(exit::NEGATIVE);
            }
            for m in &index {
                eprintln!(
                    "  {}  {:>10} B  {:<5} {}",
                    m.sha1,
                    m.bytes,
                    m.version
                        .map(|v| format!("v{v}"))
                        .unwrap_or_else(|| "v?".into()),
                    m.discs.join(", ")
                );
            }
            eprintln!(
                "  {} dump(s) in {}",
                index.len(),
                s.cache.join("mkb").display()
            );
            if cli.json {
                ldb_cli::emit_result(serde_json::json!({
                    "schema": "ldb-aacs/mkbs/1", "mkbs": index,
                }));
            }
            Ok(exit::OK)
        }
        StoreCmd::Get { disc_id } => match s.disc(disc_id) {
            Some(rec) => {
                // Everything the record holds, from the record itself: the
                // field list is built by the library, so a field added to the
                // store cannot go missing from the report.
                eprintln!("[store]  {disc_id}");
                for (k, v) in rec.summary() {
                    eprintln!("  {k:<14} {v}");
                }
                if let Some(line) = s.learned_line_for(disc_id) {
                    eprintln!("\n[keydb]  as a catalogue line:\n{line}");
                }
                if cli.json {
                    ldb_cli::emit_result(rec);
                }
                Ok(exit::OK)
            }
            None => {
                eprintln!("[store]  no disc {disc_id}");
                Ok(exit::NEGATIVE)
            }
        },
    }
}

/// Everything that needs a drive shares this: resolve it, gate it, and report
/// the medium beside the answer.
struct Live<'a> {
    ctx: Context,
    gated: Gated<'a>,
}

fn open_drive<'a>(cli: &Cli, resolved: &'a mut ldb_cli::Resolved) -> Live<'a> {
    let backend = resolved.name();
    let gated = Gated::open(resolved.as_drive(), &cli.drive);
    if let Some(note) = gated.describe() {
        eprintln!("[disc]   {note}");
    }
    let medium = gated.medium_json();
    Live {
        ctx: Context {
            dataset: None,
            backend,
            medium,
        },
        gated,
    }
}

/// File what this run learned about the DRIVE under its INQUIRY name, and save
/// the store when anything changed. `vid` calls it with what the acquisition
/// reported, `vuk` with the ladder's result; `saved` carries each caller's own
/// success wording, kept verbatim so the two reports stay distinguishable.
///
/// The INQUIRY name is a precondition, not a branch: a caller with no name has
/// nothing to file under, and it says so itself (`vid` does; `vuk` stays
/// silent, as it always has).
fn note_drive_reads<'r>(
    store: &mut Store,
    name: &str,
    node: Option<&str>,
    libredrive: Option<bool>,
    reads: impl IntoIterator<Item = (&'r str, &'r str, &'r str)>,
    saved: &str,
) {
    let mut changed = store.note_drive(name, node, None, libredrive);
    for (vid, route, label) in reads {
        changed |= store.note_vid_read(name, vid, route, label);
    }
    if changed {
        match store.save() {
            Ok(_) => eprintln!("[store]  {saved}"),
            Err(e) => eprintln!("[store]  WARNING: could not save the drive: {e}"),
        }
    }
}

fn cmd_mkb(cli: &Cli, file: Option<&std::path::Path>, sha1: Option<&str>) -> Result<u8, CliError> {
    let store = open_store(cli, false)?;
    let data = match (file, sha1) {
        (Some(p), _) => {
            std::fs::read(p).map_err(|e| CliError::Usage(format!("{}: {e}", p.display())))?
        }
        (None, Some(h)) => store
            .read_mkb(h)
            .ok_or_else(|| CliError::Usage(format!("no cached MKB {h}")))?,
        (None, None) => {
            // From the disc. Everything below is gated: an MKB is disc data.
            let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
            let mut live = open_drive(cli, &mut resolved);
            let ready = live
                .gated
                .ready()
                .map_err(|w| CliError::Usage(w.to_string()))?;
            let src = ldb_mmc::DriveSectors::new(ready, 2048);
            let mut vol =
                ldb_udf::UdfVolume::open(src).map_err(|e| CliError::Failed(e.to_string()))?;
            ldb_disc::read_file(&mut vol, "/AACS/MKB_RO.inf")
                .map_err(|e| CliError::Failed(e.to_string()))?
        }
    };
    let (block, padding) = ldb_aacs::trim_mkb(&data);
    let info = ldb_aacs::parse_mkb(block);
    // The WHOLE file, not `block`: the cache is named by SHA1 of the artefact
    // as it sits on the disc, which is the same name `mkb_sha1` carries in a
    // disc row -- so `--sha1 <what a row printed>` finds it.
    let (hash, path, fresh) = store
        .note_mkb(&data)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!(
        "[mkb]    {} B block (+{padding} B padding), version {}, {} record(s), {}",
        block.len(),
        info.version
            .map(|v| v.to_string())
            .unwrap_or_else(|| "?".into()),
        info.records.len(),
        match info.generation {
            Some(ldb_aacs::Generation::Aacs2) => "AACS 2.0 (UHD)",
            Some(ldb_aacs::Generation::Aacs1) => "AACS 1.x",
            None => "generation unknown",
        }
    );
    eprintln!(
        "[mkb]    sha1 {hash}  ->  {} {}",
        path.display(),
        if fresh {
            "(cached now)"
        } else {
            "(already cached)"
        }
    );
    for r in &info.records {
        eprintln!(
            "           0x{:02X} {:<32} {:>10} B",
            r.rtype,
            r.name(),
            r.length
        );
    }
    for n in &info.notes {
        eprintln!("[mkb]    {n}");
    }

    let gen = if info.is_aacs2() { 2 } else { 1 };
    let res = ldb_aacs::process(block, &store.device_keys(gen), &store.processing_keys(gen))
        .map_err(|e| CliError::Failed(e.to_string()))?;
    match &res.media_key {
        Some(_km) => {
            // Not printed to the terminal: with a Volume ID it unlocks the disc.
            // Not filed either -- an MKB alone names no disc to file it under;
            // `openldb vuk` runs the whole ladder and files the result.
            eprintln!(
                "[mkb]    Media Key derived and VERIFIED via {}",
                res.device_key_note
            );
            eprintln!(
                "[mkb]    (not filed: an MKB names no disc -- `openldb vuk` files the ladder)"
            );
        }
        None => eprintln!(
            "[mkb]    no Media Key: {}",
            res.notes.last().cloned().unwrap_or_default()
        ),
    }
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-aacs/mkb/1", "mkb": info, "sha1": hash, "cached": path,
            "processed": res,
        }));
    }
    Ok(if res.ok() { exit::OK } else { exit::NEGATIVE })
}

/// Queue one MKB report archive. Shared by the standalone `mkb-report`
/// command and the `vuk` ladder's failure tail (makemkvcon queues the dump
/// on every unresolvable AACS MKB; same rule here). The MKB goes in whole
/// and byte-exact (`AACS/MKB_RO.inf`, the padded file as it sat on the disc
/// — the same shape the store's own `MKB*_save.tgz` members carry, which is
/// what the vendor's bundle feeds back once a submitted report is
/// processed). Named per the decomp's template table; the live `_%04X`
/// stamp is a hash of two app-internal fields and is written only when the
/// app has a drive session — see [`ldb_aacs::report`].
///
/// `hash` is the SHA1 the MKB was filed under, so the queued report names
/// the same artefact the store cache does.
fn queue_mkb_report(
    store: &Store,
    data: &[u8],
    hash: &str,
    volume: &str,
    out: Option<&std::path::Path>,
) -> Result<(std::path::PathBuf, String), CliError> {
    let (block, _padding) = ldb_aacs::trim_mkb(data);
    let info = ldb_aacs::parse_mkb(block);

    let dir = match out {
        Some(p) => p.to_path_buf(),
        None => store.cache.join("mkb-report"),
    };
    let name = ldb_aacs::report::dump_name(&info, volume);
    let path = dir.join(&name);
    // makemkvcon stats the target before queueing (decomp `sub_5a0c60`:
    // `"%s/%s.tgz"` with SYS_nstat) and skips a dump it already has; same
    // rule here — a queued report is not rewritten.
    if path.exists() {
        eprintln!("[mkb]    report already queued: {}", path.display());
        return Ok((path, name));
    }
    std::fs::create_dir_all(&dir).map_err(|e| CliError::Failed(e.to_string()))?;
    ldb_aacs::report::write_ustar_gz(&path, &[("AACS/MKB_RO.inf", data)])
        .map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[mkb]    report queued: {}", path.display());
    eprintln!(
        "[mkb]    MKB {} ({}), sha1 {hash}",
        block.len(),
        match info.generation {
            Some(ldb_aacs::Generation::Aacs2) => "AACS 2.0 (UHD)",
            Some(ldb_aacs::Generation::Aacs1) => "AACS 1.x",
            None => "generation unknown",
        }
    );
    eprintln!("[mkb]    submit by email to svq@makemkv.com (the dump file itself)");
    Ok((path, name))
}

fn cmd_mkb_report(
    cli: &Cli,
    file: Option<&std::path::Path>,
    sha1: Option<&str>,
    volume: Option<&str>,
    out: Option<&std::path::Path>,
) -> Result<u8, CliError> {
    let store = open_store(cli, false)?;
    let (data, hash) = load_mkb(cli, &store, file, sha1)?;
    let (path, name) = queue_mkb_report(&store, &data, &hash, volume.unwrap_or("unkn0wn"), out)?;
    if cli.json {
        ldb_cli::emit_result(serde_json::json!({
            "schema": "ldb-aacs/mkb-report/1", "report": path, "sha1": hash,
            "name": name,
        }));
    }
    Ok(exit::OK)
}

/// The MKB bytes for `mkb`/`mkb-report`: a file, a cached dump by sha1, or
/// read off the disc. Returns the whole artefact plus its sha1 (the cache key
/// the `mkb` command prints).
fn load_mkb(
    cli: &Cli,
    store: &Store,
    file: Option<&std::path::Path>,
    sha1: Option<&str>,
) -> Result<(Vec<u8>, String), CliError> {
    let data = match (file, sha1) {
        (Some(p), _) => {
            std::fs::read(p).map_err(|e| CliError::Usage(format!("{}: {e}", p.display())))?
        }
        (None, Some(h)) => store
            .read_mkb(h)
            .ok_or_else(|| CliError::Usage(format!("no cached MKB {h}")))?,
        (None, None) => {
            // From the disc. Everything below is gated: an MKB is disc data.
            let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
            let mut live = open_drive(cli, &mut resolved);
            let ready = live
                .gated
                .ready()
                .map_err(|w| CliError::Usage(w.to_string()))?;
            let src = ldb_mmc::DriveSectors::new(ready, 2048);
            let mut vol =
                ldb_udf::UdfVolume::open(src).map_err(|e| CliError::Failed(e.to_string()))?;
            ldb_disc::read_file(&mut vol, "/AACS/MKB_RO.inf")
                .map_err(|e| CliError::Failed(e.to_string()))?
        }
    };
    let hash = ldb_hex::encode(&sha1::Sha1::digest(&data));
    Ok((data, hash))
}

/// How to ask for the Volume ID.
///
/// A struct rather than four positional `bool`s: `cmd_vid(cli, true, false,
/// true, false)` is unreadable at the call site and swapping two of them
/// compiles. Named fields make the mistake impossible to write.
pub struct VidHow {
    /// Enable the drive at all. False reports what a cold drive answers.
    pub enable: bool,
    /// Ask the AACS key class (host verification) first.
    pub report_key: bool,
    /// Ask ONLY the key class -- no vendor command, no write.
    pub only_report_key: bool,
    /// Run the drive-info sweep (entry 0x004) as makemkvcon does.
    pub drive_info: bool,
}

/// Read the Volume ID **as an AACS question**: the legitimate route first, and
/// LibreDrive only if that route will not answer.
///
/// # Why this order, and why this command exists beside `ldb-disc vid`
///
/// The two are different questions, so they are different commands:
///
/// * `ldb-disc vid` is the **pure LibreDrive** route -- a question about the
///   drive and its record.
/// * this one wants the Volume ID *by the book*. `REPORT KEY(Volume ID)` on AACS
///   key class `0x02` is the dialogue a licensed player uses; a compliant drive
///   answers it only after an AKE with a Host Certificate. So it is tried FIRST,
///   what it says is reported, and LibreDrive is the fallback that is reached
///   only when the legitimate route declines.
///
/// That ordering also makes every run a measurement of enforcement: the AACS
/// route answering would mean the drive is no longer gating the key class, and
/// it refusing is the enforcer speaking. Either way it is stated before any
/// vendor command is sent.
///
/// When both answer they are compared -- two completely different mechanisms
/// reading the same 16 bytes, so agreement is evidence the peek returns THIS
/// disc's value and disagreement would mean one of them is not a Volume ID at
/// all.
fn cmd_vid(cli: &Cli, how: VidHow) -> Result<u8, CliError> {
    let mut store = open_store(cli, true)?;
    let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
    let node = resolved.name();
    let mut live = open_drive(cli, &mut resolved);
    // Who this drive IS, asked once and used for the write-back below. The
    // INQUIRY is read-only and the enumeration prologue issues one anyway.
    let drive_name = ldb_scsi::inquiry_name(live.gated.drive());

    // The one implementation, shared with `disc vuk` and with the ripper's
    // `ensure_keys`. This command is the shared code plus a report.
    let plan = ldb_cli::VidPlan {
        report_key: how.report_key,
        libredrive: !how.only_report_key,
        enable: how.enable,
        drive_info: how.drive_info,
    };
    let got = ldb_cli::acquire_volume_id(
        &mut live.gated,
        &cli.drive,
        cli.paths.dataset.as_deref(),
        &plan,
        &mut |line| eprintln!("{line}"),
    );

    // -- SAVE what this run learned about the DRIVE --------------------------
    //
    // A Volume ID read is a fact about a drive as much as about a disc: it
    // establishes that this drive will hand one over, and by which route. That
    // was being printed and then thrown away.
    if let Some(name) = &drive_name {
        // LibreDrive served a VID => it was active. The absence of a peek is
        // NOT evidence it never works, so only a success is recorded.
        let reads = [
            got.libredrive_vid.as_deref().map(|v| (v, "libredrive", "")),
            got.report_key_vid.as_deref().map(|v| (v, "report_key", "")),
        ];
        note_drive_reads(
            &mut store,
            name,
            Some(&node),
            got.libredrive_vid.is_some().then_some(true),
            reads.into_iter().flatten(),
            &format!("{name} recorded, with this read"),
        );
    } else {
        eprintln!("[store]  the drive did not answer INQUIRY, so nothing was filed under it");
    }

    live.ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-aacs/vid/2",
            "libredrive": got.libredrive, "libredrive_refusals": got.refusals,
            "key_class": got.key_class,
            "vid_libredrive": got.libredrive_vid, "vid_report_key": got.report_key_vid,
            "agreement": got.agreement,
            "drive": drive_name,
        }),
    );
    Ok(if got.vid.is_some() {
        exit::OK
    } else {
        exit::NEGATIVE
    })
}

/// The shape the plan says must work in one command.
#[allow(clippy::too_many_arguments)]
fn cmd_vuk(
    cli: &Cli,
    vid: Option<&str>,
    units: usize,
    from_disc: bool,
    try_mkb: bool,
    refresh_keydb: bool,
    only: Option<ldb_disc::VukRoute>,
    supplied_vuk: Option<String>,
    unlock: bool,
    hkd_enabled: bool,
) -> Result<u8, CliError> {
    let mut store = open_store(cli, true)?;
    let only_hkd = only == Some(ldb_disc::VukRoute::Hkd);
    // The clear keys are the one route that needs neither a Volume ID nor an
    // AKE, so name them before any drive question is asked. The list is sorted
    // by the store, so "candidate N" is stable across runs.
    let hkd_unit_keys: Vec<[u8; 16]> = if hkd_enabled {
        store
            .clear_unit_keys()
            .filter_map(|k| {
                let bytes = ldb_hex::decode(&k.key).ok()?;
                <[u8; 16]>::try_from(bytes.as_slice()).ok()
            })
            .collect()
    } else {
        Vec::new()
    };
    if hkd_enabled {
        eprintln!(
            "[hkd]    {} clear type-0x02 CPS unit key(s) available as the last route",
            hkd_unit_keys.len()
        );
    } else {
        eprintln!("[hkd]    disabled (--no-hkd)");
    }
    let keydb_path = store.root.join("keydb.cfg");
    let keydb = if from_disc {
        eprintln!("[keydb]  ignored (--from-disc): using the disc's own MKB");
        None
    } else {
        load_keydb(cli, &mut store, &keydb_path)
    };

    let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
    let backend = resolved.name();
    // The same resolve → name → gate → describe → medium preamble `vid` and
    // `mkb` run, and the hand-built `Context` at the bottom of this function
    // was a fifth copy of it.
    let mut live = open_drive(cli, &mut resolved);

    // -- UNLOCK FIRST, the same rule the keys command enforces ---------------
    //
    // vuk decrypts, and a decrypt against a stock drive reads whatever the
    // drive's bus layer hands out: on a BEE-flagged AACS 2.0 disc a stock
    // Pioneer scrambles content reads, and every route then fails
    // indistinguishably from a wrong key. The unlock's own VID read is
    // reused below when it produces one, so the drive is not asked the same
    // question twice. `--no-unlock` measures a cold drive deliberately.
    let mut vid_from_unlock: Option<Vec<u8>> = None;
    if unlock {
        vid_from_unlock = ldb_cli::ensure_libredrive_active(
            &mut live.gated,
            &cli.drive,
            cli.paths.dataset.as_deref(),
        );
    }

    // -- the Volume ID: from the flag, or read from the hardware -------------
    //
    // Who this drive IS, for the write-back below. Read-only INQUIRY, and the
    // enumeration prologue issues one anyway, so it costs nothing new.
    let drive_name = ldb_scsi::inquiry_name(live.gated.drive());
    let mut vid_route = "";
    let mut vid_from = "the --vid flag".to_string();
    let volume_id = if only_hkd {
        // `--route hkd` is a deliberate measurement of the cache, and asking
        // the drive for a Volume ID first would make it depend on the very
        // routes it was told to exclude.
        vid_from = "not read (--route hkd: this route needs no Volume ID)".to_string();
        None
    } else {
        match vid {
        Some(h) => Some(ldb_keystore::unhex(h).map_err(|e| CliError::Usage(e.to_string()))?),
        None if vid_from_unlock.is_some() => {
            vid_route = "the LibreDrive enable";
            vid_from = "read while enabling LibreDrive".to_string();
            vid_from_unlock
        }
        None => {
            // THE SAME CODE `disc vid` runs, and the same code the ripper's
            // `ensure_keys` runs. This used to be a second copy that went
            // straight to LibreDrive and never asked the licensed route at all
            // -- two commands answering one question in different orders.
            let plan = ldb_cli::VidPlan::full();
            let got = ldb_cli::acquire_volume_id(
                &mut live.gated,
                &cli.drive,
                cli.paths.dataset.as_deref(),
                &plan,
                &mut |line| eprintln!("{line}"),
            );
            vid_route = got.route;
            vid_from = got.why.clone();
            if got.vid.is_none() {
                eprintln!(
                    "[vid]    not served -- the ladder can still run as far as the Media Key"
                );
            }
            got.vid
        }
        }
    };

    // -- the disc's filesystem ----------------------------------------------
    let ready = live
        .gated
        .ready()
        .map_err(|w| CliError::Usage(w.to_string()))?;
    let src = ldb_mmc::DriveSectors::new(ready, 2048);
    let mut vol = ldb_udf::UdfVolume::open(src).map_err(|e| CliError::Failed(e.to_string()))?;
    let label = vol.info.volume_identifier.clone();
    eprintln!("[disc]   volume {label:?}  (UDF {})", vol.info.udf_revision);

    // Read N consecutive Aligned Units from the first stream. Read ONCE, before
    // any key exists, so the same bytes are used whichever route answers.
    let mut samples: Vec<Vec<u8>> = Vec::new();
    if units > 0 {
        match ldb_disc::sample_stream(&mut vol) {
            Some(path) => match ldb_disc::aligned_units(&mut vol, &path, units) {
                Ok(u) => {
                    eprintln!("[vuk]    {} Aligned Unit(s) sampled from {path}", u.len());
                    samples = u;
                }
                Err(e) => eprintln!("[vuk]    could not sample {path}: {e}"),
            },
            None => eprintln!("[vuk]    no .m2ts to test -- a derived key stays unverified"),
        }
    }

    // `vid_from` is whatever the acquisition reported, not a guess made here.
    // The old version hardcoded "by LibreDrive vendor peek" for every read,
    // which was a lie the moment the licensed route started answering first.
    let inputs = DeriveInputs {
        volume_id,
        volume_id_from: vid_from,
        keydb: keydb.as_ref(),
        sample_units: samples,
        try_mkb: try_mkb || from_disc,
        only,
        bus_encryption_enabled: ldb_disc::bus_encryption_enabled(&mut vol),
        supplied_vuk: supplied_vuk.clone(),
        hkd_unit_keys: hkd_unit_keys.clone(),
        bus_rdks: Vec::new(),
    };
    let mut d = derive_disc_keys(&mut vol, &store, &inputs);

    // -- the bus-encryption question (session-055, ALIEN) --------------------
    //
    // A verified-NO whose ciphertext sync stays at ~3% AFTER the unit key is
    // the shape of the drive's own wrapper, not of a wrong key: the unit is
    // encrypted twice and the key peeled only the author's layer. When that
    // shape appears and no bus keys were in play, the AKE is offered — once,
    // and only here, because the handshake changes drive state (an AGID, an
    // authenticated mode). A drive/disc pair that does not require it is never
    // asked.
    if d.verified != Some(true) && !inputs.sample_units.is_empty() && !only_hkd {
        let bus =
            ldb_disc::bus::BusKeys::acquire(vol.source_mut().drive_mut().as_drive(), &store.root);
        match bus {
            Ok(bus) => {
                for line in &bus.log {
                    eprintln!("[ake]    {line}");
                }
                let retry = DeriveInputs {
                    // The one thing this pass adds: the bus keys just acquired.
                    bus_rdks: bus.rdks,
                    supplied_vuk,
                    ..inputs
                };
                let d2 = derive_disc_keys(&mut vol, &store, &retry);
                if d2.verified == Some(true) {
                    eprintln!(
                        "[vuk]    verified on the second pass -- the reads were bus-encrypted"
                    );
                    d = d2;
                }
            }
            Err(e) => {
                eprintln!("[ake]    not acquired: {e}");
            }
        }
    }

    // -- what was consulted, in the order it was consulted ------------------
    eprintln!("\n[vuk]    routes, in order -- the FIRST that works wins:");
    for a in &d.attempts {
        eprintln!(
            "           {:<26} {}  {}",
            format!("{:?}", a.route),
            if a.hit() {
                "HIT "
            } else if a.tried {
                "miss"
            } else {
                "skip"
            },
            a.note
        );
    }
    for n in &d.notes {
        eprintln!("[vuk]    {n}");
    }
    // The disc's MKB is filed on every derivation, not only when the ladder
    // needed it -- it is a backup of the disc, not a by-product of a route.
    if let Some(m) = &d.mkb_dump {
        eprintln!(
            "[mkb]    {} {}",
            m.sha1,
            if m.fresh { "dumped" } else { "already cached" }
        );
    }

    // -- every key, and where it came from ----------------------------------
    eprintln!("\n[keys]   value                                and where it came from");
    let show = |name: &str, o: &Option<ldb_disc::Origin>| match o {
        Some(o) => eprintln!("  {name:<11} {:<34} {}", o.value, o.from),
        None => eprintln!("  {name:<11} {:<34} --", "(not recovered)"),
    };
    show(
        "disc id",
        &d.disc_id.clone().map(|v| ldb_disc::Origin {
            value: v,
            from: "SHA1(/AACS/Unit_Key_RO.inf)".into(),
        }),
    );
    show("volume id", &d.volume_id);
    show("media key", &d.media_key);
    show("vuk", &d.vuk);
    let hkd_route = d.route == Some(ldb_disc::VukRoute::Hkd);
    for (i, k) in d.unit_keys.iter().enumerate() {
        if hkd_route {
            // The route's whole log contract is "candidate index, never the
            // key": a cache key printed to a terminal is key material in a
            // scrollback nobody meant to keep. `--json` still carries it for a
            // destination that asked.
            eprintln!("  unit key {:<2}  {:<34} {}", i + 1, "(withheld)", d.unit_keys_from);
        } else {
            eprintln!("  unit key {:<2}  {:<34} {}", i + 1, k, d.unit_keys_from);
        }
    }
    if let Some(ts) = &d.ts {
        eprintln!(
            "\n[ts]     {}/{} framed, {} CC, {} break(s), {} PES, {} PCR\n\
             [ts]     {} PID(s): {:?}",
            ts.sync_ok,
            ts.packets,
            ts.cc_transitions,
            ts.cc_breaks,
            ts.pes_starts,
            ts.pcr_samples,
            ts.pids.len(),
            ts.pids
                .iter()
                .take(6)
                .map(|p| format!("0x{p:04x}"))
                .collect::<Vec<_>>()
        );
        eprintln!("[ts]     {}", ts.verdict);
    }
    match d.verified {
        Some(true) => eprintln!("\n[vuk]    VERIFIED -- these keys decrypt this disc"),
        Some(false) => eprintln!("\n[vuk]    the key did NOT decrypt the sample unit"),
        None => eprintln!("\n[vuk]    not tested against content"),
    }

    // -- the catalogue line, carrying EVERYTHING that was learned -----------
    let mut keydb_line = String::new();
    if let (Some(id), Some(vuk)) = (&d.disc_id, &d.vuk) {
        let hexed = |s: &str| ldb_keystore::unhex(s).ok();
        keydb_line = ldb_aacs::format_keydb_entry_full(
            &hexed(id).unwrap_or_default(),
            &label,
            None,
            d.media_key
                .as_ref()
                .and_then(|o| hexed(&o.value))
                .as_deref(),
            d.volume_id
                .as_ref()
                .and_then(|o| hexed(&o.value))
                .as_deref(),
            hexed(&vuk.value).as_deref(),
            &d.unit_keys
                .iter()
                .filter_map(|k| hexed(k))
                .collect::<Vec<_>>(),
            &format!(
                "ldb-aacs via {}{}",
                d.route.map(|r| r.describe()).unwrap_or("?"),
                match d.verified {
                    Some(true) => ", decrypt-verified",
                    Some(false) => ", DID NOT DECRYPT",
                    None => "",
                }
            ),
        );
        eprintln!("\n[keydb]  the entry, with everything recovered:\n{keydb_line}");
    }

    // -- SAVE the DRIVE too, not just the disc -------------------------------
    //
    // `vuk` reads the Volume ID from the drive exactly as `vid` does, and was
    // recording only the disc -- so a store could hold a fully derived disc and
    // an empty `drives` table, which is what the user caught. A VID read is a
    // fact about the drive as much as about the disc: it establishes that this
    // drive hands one over, and by which route.
    if let Some(name) = &drive_name {
        if !vid_route.is_empty() {
            note_drive_reads(
                &mut store,
                name,
                Some(&backend),
                Some(true),
                d.volume_id
                    .as_ref()
                    .map(|o| (&*o.value, vid_route, &*label)),
                &format!("drive {name} recorded, with this VID read"),
            );
        }
    }

    if d.vuk.is_some() || !d.unit_keys.is_empty() {
        if let Some(id) = &d.disc_id {
            let rec = ldb_disc::as_record(&d, &label, &label);
            let published = store
                .learn(id, rec)
                .map_err(|e| CliError::Failed(e.to_string()))?;
            let at = store.save().map_err(|e| CliError::Failed(e.to_string()))?;
            eprintln!("[store]  written to {}", at.display());
            // Print the MERGED record, not the derivation: the store may hold
            // more about this disc than this run found (a catalogue import
            // knows the release date and the volume size; a live run does not),
            // and what was SAVED is what the next run will read.
            if let Some(rec) = store.disc(id) {
                eprintln!("[store]  everything now known about this disc:");
                for (k, v) in rec.summary() {
                    // The HKD route's contract is candidate index, not key
                    // bytes; the `[keys]` section above already withholds it,
                    // and this summary must not undo that.
                    if hkd_route && k == "CPS unit key" {
                        eprintln!("  {k:<14} (withheld; the candidate index is above)");
                        continue;
                    }
                    eprintln!("  {k:<14} {v}");
                }
            }
            // Reported from what the write RETURNED, never guessed from the
            // route: an earlier version announced an append that had correctly
            // not happened.
            if published {
                eprintln!(
                    "[store]  and appended to {}",
                    store.learned_path().display()
                );
            } else {
                eprintln!(
                    "[store]  not added to {} -- already in a keydb",
                    store.learned_path().display()
                );
            }
        }
    }

    // A verified derivation the catalogue lacks is exactly what `contribute`
    // exists to publish -- and the contribution is a separate, explicit act.
    if d.verified == Some(true) {
        if let Some(id) = &d.disc_id {
            if !keydb_disc_ids(&store.root).contains(&id.to_lowercase()) {
                eprintln!(
                    "\n[keydb]  this disc's verified keys are not in the catalogue yet;\n\
                     [keydb]  contribute them when ready (nothing is sent without --send):\n\
                     [keydb]    openldb store aacs keydb contribute --disc {id} --send"
                );
            }
        }
    }

    // Nothing opened it. The catalogue gains entries continuously, so this is
    // the one action that can change the answer -- offered, not taken.
    if d.vuk.is_none() && d.route != Some(ldb_disc::VukRoute::Hkd) && !from_disc {
        offer_keydb_refresh(cli, &mut store, ldb_keystore::FINDVUK_URL, refresh_keydb);
    }

    // The ladder failed on an AACS disc whose MKB is in hand: queue the MKB
    // report, exactly as makemkvcon does for an MKB it cannot resolve
    // (MSG:3348). The dedup gate in `queue_mkb_report` keeps repeated runs
    // quiet; the submission itself stays a human act (email to
    // svq@makemkv.com), never an automatic send.
    let mut mkb_report = None;
    if d.vuk.is_none() && d.route != Some(ldb_disc::VukRoute::Hkd) {
        if let Some(m) = &d.mkb_dump {
            match std::fs::read(&m.path) {
                Ok(data) => match queue_mkb_report(&store, &data, &m.sha1, &label, None) {
                    Ok((path, name)) => {
                        mkb_report = Some(serde_json::json!({ "report": path, "name": name }));
                    }
                    Err(e) => eprintln!("[mkb]    could not queue the report: {e}"),
                },
                Err(e) => eprintln!("[mkb]    could not read the cached MKB for the report: {e}"),
            }
        }
    }

    live.ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-aacs/vuk/2",
            "derivation": d,
            "keydb_entry": keydb_line,
            "mkb_report": mkb_report,
        }),
    );
    Ok(
        if d.vuk.is_some() || d.route == Some(ldb_disc::VukRoute::Hkd) {
            exit::OK
        } else {
            exit::NEGATIVE
        },
    )
}
