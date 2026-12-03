//! `openldb` — the one command, split the way the work actually splits.
//!
//! # Why one binary, and why exactly two verbs
//!
//! Five binaries meant five `--help` pages, five path conventions and five
//! places to look for "the thing that reads a disc". The split that survives
//! contact with the work is not by *implementation* (sdf / hkd / aacs / disc)
//! but by **whether a drive is involved**:
//!
//! ```text
//! openldb store …   nothing is plugged in. Dump MakeMKV's own files, fetch and
//!                   parse the community catalogue, build and update the store.
//! openldb disc …    a disc is in a drive. Identify, unlock, read, list,
//!                   extract, derive keys, rip.
//! ```
//!
//! The split is by that question and NOT by which crate implements a command:
//! `vuk` is implemented in `ldb-aacs` and mounted under `disc`, because a VUK
//! is derived from a disc that is in a drive.
//!
//! A person knows which of those two they are doing before they know which
//! subsystem answers it, so that is the question the tool asks first.
//!
//! # Everything a disc teaches goes back into the store
//!
//! The rule that makes the split work: **`openldb disc` writes what it learns.**
//! A VID read off a drive, a VUK derived through any route, an MKB dumped from
//! a disc, the media key that decrypts it — all of it is recorded, without an
//! export step, and mirrored into plaintext text files beside the JSON so a
//! mishap with one file cannot lose key material. See `docs/REFACTOR-openldb-hkd.md`.
//!
//! # This is a front end, not a fork
//!
//! Every subcommand below is the SAME code the old `ldb-*` binaries ran: those
//! became libraries and their `main` is now a three-line shim. There is one
//! declaration of every flag, so the two front ends cannot drift while both
//! exist — and the old names can be deleted without touching behaviour.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ldb_cli::{DriveArgs, PathArgs};

#[derive(Parser)]
#[command(
    name = "openldb",
    about = "Read Blu-ray drives and discs with an open dataset -- no makemkvcon, no network.",
    long_about = "The drive and disc verbs are top-level (`openldb rip`, `openldb titles`, \
                  `openldb status`); `store` holds everything that works offline. The old \
                  `openldb disc <verb>` spelling still works.\n\n\
                  Whatever a disc teaches is written back to the store automatically.\n\n\
                  For programs: --json puts NDJSON on stdout (progress lines, then one \
                  {\"type\":\"result\"} line); exit codes 0 ok, 1 negative answer, 2 usage, 3 failed."
)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Top,

    /// `--dataset`, `--store`, `--cache`, defined once in `ldb-cli`.
    #[command(flatten)]
    paths: PathArgs,

    /// Emit a versioned JSON document on stdout instead of human text.
    #[arg(long, global = true)]
    json: bool,

    /// Explain every decision instead of summarising it.
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Answer yes to any confirmation this run would otherwise ask for.
    #[arg(short = 'y', long, global = true)]
    yes: bool,

    /// `--device`, and the disc-readiness escape hatches. Harmless under
    /// `store`, which never opens a drive; declared once so the two verbs
    /// cannot disagree about what `--device` means.
    #[command(flatten)]
    drive: DriveArgs,
}

#[derive(Subcommand)]
enum Top {
    /// Offline: build and update the store. No drive is touched.
    Store {
        #[command(subcommand)]
        cmd: StoreCmd,
    },
    /// Everything that touches a drive or the disc in it.
    /// The old spelling, `openldb disc <verb>`: still accepted, hidden from help.
    #[command(hide = true)]
    Disc {
        #[command(subcommand)]
        cmd: DiscCmd,
    },
    /// Every drive and disc verb at the top level: `openldb rip`, `openldb titles`.
    #[command(flatten)]
    Direct(DiscCmd),
    /// `makemkvcon f`: run a drive-tool command out of the drive's own SDF
    /// record (`help`, `dump`, ... — whatever the record declares).
    /// Dry-run by default; `--allow-write` is the only way anything writes.
    Sdftool(ldb_sdftool_cli::Cli),
    /// **Check the store**: the keystore's records, every dataset blob and
    /// index entry, both sides of every opened drive, and the catalogue.
    ///
    /// Reads only. Exit 0 when everything checks out, 1 when it does not.
    Verify {
        /// The store directory. Default: resolved `--store` (the folder every
        /// other command reads).
        #[arg(long, value_name = "DIR")]
        dir: Option<std::path::PathBuf>,
    },
}

/// The disc verb, assembled from two crates.
///
/// `ldb-disc` answers questions about the DRIVE and the filesystem; `ldb-aacs`
/// answers the key ladder. Both are disc operations, and the user's
/// architecture says so — *"disc are all disc related operation vid gets the
/// vid, vuk does the same thing it already does, ls, cat, extract, dump, etc"*
/// — so `vuk` is mounted here rather than under `store`, where it used to sit
/// purely because that is which crate implements it.
///
/// Flattened, not re-declared: the flags live in their own crates and this is
/// only where they are mounted.
#[derive(Subcommand)]
enum DiscCmd {
    #[command(flatten)]
    Drive(Box<ldb_disc_cli::Command>),
    #[command(flatten)]
    Keys(Box<ldb_aacs_cli::DiscSide>),
}

/// One source of the store, for `--only`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SourceKind {
    /// MakeMKV's `sdf.bin` -> the five openldb dataset files.
    Sdf,
    /// MakeMKV's `_private_data.tar` -> the HKD key-cache view.
    Hkd,
    /// The community catalogue, fetched if it changed, then imported.
    Keydb,
}

#[derive(Subcommand)]
enum StoreCmd {
    /// **Build or update the whole store**, from every source it has.
    ///
    /// Four sources, and each one is optional at run time — a missing source is
    /// reported and skipped, never fatal, because a machine with no MakeMKV
    /// installed can still hold a perfectly good store built somewhere else:
    ///
    /// ```text
    /// sdf     ~/.MakeMKV/fw/sdf.bin           -> openldb-{core,sealed,drives,keys,salts}
    /// hkd     ~/.MakeMKV/_private_data.tar    -> the HKD key-cache view
    /// keydb   fetched from the community URL  -> device keys + the catalogue
    /// warm    the warm-core dump              -> reported; built by its own tool
    /// ```
    ///
    /// Nothing here needs a drive.
    Build {
        /// Where the store goes. Default: the resolved `--store` folder, i.e.
        /// `~/.config/openldb` — the same place every other command READS from,
        /// which is the point of building into it.
        #[arg(short, long, value_name = "DIR")]
        out: Option<std::path::PathBuf>,
        /// Build only this source. Repeatable. Omit for all of them.
        #[arg(long, value_name = "SOURCE")]
        only: Vec<SourceKind>,
        /// Do not reach the network: keydb is imported from the copy already in
        /// the store, if there is one.
        #[arg(long)]
        offline: bool,
        /// Skip the warm-core engine decode of the sealed records (the
        /// one-time expensive pass; already-decoded records skip themselves).
        /// A consumer's automatic build runs without it — only this explicit
        /// command pays the cost by default.
        #[arg(long)]
        no_engine: bool,
        /// Import only the device and processing keys from the catalogue, not
        /// its 180k disc rows.
        #[arg(long)]
        keys_only: bool,
    },
    /// The closed SDF0 container: build, verify and rebuild the open dataset.
    Sdf {
        #[command(subcommand)]
        cmd: ldb_sdf_cli::Command,
    },
    /// MakeMKV's HKD key cache: what it holds, and the offline record lookup.
    Hkd {
        /// MakeMKV's `_private_data.tar`. Default: $MAKEMKV_HOME, else
        /// ~/.MakeMKV/. Resolved by the library, never a literal "~/…".
        #[arg(long, value_name = "FILE")]
        tar: Option<std::path::PathBuf>,
        /// ... or a directory of already-extracted `hkd_*.bin` members.
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
        /// Also decode the sealed records with the warm-core engine (one-time
        /// expensive; later runs skip them). `store build` always passes true.
        #[arg(long)]
        engine: bool,
        /// File the keys a lookup-table decode of the sealed records produced
        /// (whitebox/hkd_decode_mass.py's JSONL). Default: a decode file in
        /// the store root, when present.
        #[arg(long, value_name = "FILE")]
        decoded: Option<std::path::PathBuf>,
        #[command(subcommand)]
        cmd: ldb_hkd_cli::Cmd,
    },
    /// The key store and the community catalogue: keys, keydb, store, mkb.
    Aacs {
        #[command(subcommand)]
        cmd: ldb_aacs_cli::StoreSide,
    },
    /// Alias of the top-level `verify`: check the store without touching it.
    Verify {
        #[arg(long, value_name = "DIR")]
        dir: Option<std::path::PathBuf>,
    },
    /// Download and unwrap MakeMKV's update files (sdf.bin, hkd shards, sd0).
    /// Contacts MakeMKV's servers, so it only prints the plan unless --yes.
    Fetch {
        /// Where to write. Default: MakeMKV's own directory ($MAKEMKV_HOME, else ~/.MakeMKV).
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
        /// Replace files that already exist.
        #[arg(long)]
        force: bool,
        /// Fetch only one file. `shard` fetches hkd shards: those named by
        /// `--shard`, or with none, every served shard missing locally.
        #[arg(long, value_parser = ["sdf", "hkd", "store", "shard"])]
        only: Option<String>,
        /// One hkd shard id (hex). Repeatable; needs `--only shard`.
        #[arg(long, value_name = "HEX_ID")]
        shard: Vec<String>,
        /// Keep the enveloped `.dat.gz` alongside the unwrapped output.
        #[arg(long)]
        keep_raw: bool,
    },
}

/// The ensure-step inputs `store build` runs its stages with: the same store
/// override and consent flag the CLI was given, engine decode on unless
/// `--no-engine` (this is the update-everything command, not a casual run).
fn ensure_inputs<'a>(
    paths: &'a PathArgs,
    json: bool,
    yes: bool,
    engine: bool,
    offline: bool,
) -> ldb_ensure::Inputs<'a> {
    // The one consumer that varies `json` and `offline`: `store build` owns its
    // output channel end to end, and `--offline` must reach every stage, not
    // only the keydb one.
    ldb_ensure::Inputs {
        json,
        offline,
        ..ldb_ensure::Inputs::for_cli(paths, yes, engine)
    }
}

/// Run every source in turn, narrating each and letting a missing one pass.
///
/// The stages are independent on purpose: `sdf` needs MakeMKV's container,
/// `hkd` needs its private tar, `keydb` needs the network or a previous
/// download. A machine has some subset of those, and the useful behaviour is to
/// build what it can and SAY what it could not, rather than to fail whole.
#[allow(clippy::too_many_arguments)]
fn store_build(
    paths: &PathArgs,
    json: bool,
    verbose: bool,
    yes: bool,
    out: Option<std::path::PathBuf>,
    only: &[SourceKind],
    offline: bool,
    keys_only: bool,
    engine: bool,
) -> ExitCode {
    let wanted = |k: SourceKind| only.is_empty() || only.contains(&k);
    // The catalogue stage delegates to the `ldb-aacs` import command, which
    // runs the ensure pipeline in this same process; the flag has to reach it.
    ldb_ensure::set_offline(offline);
    let dir = match out.or_else(|| paths.store_dir().ok()) {
        Some(d) => d,
        None => {
            eprintln!("[build]  cannot work out where the store goes -- pass --out");
            return ExitCode::from(2);
        }
    };
    // `--out` is the store for EVERY stage, not only for the dataset half.
    // The catalogue and the HKD merge used to keep reading and writing
    // `paths.store` (the default `~/.config/openldb`), so a successful run
    // could leave `DIR` without `keydb.cfg`/`keystore.json` and still exit 0.
    // Rebinding the shared path set here is the one place that redirects all
    // three stages and the delegated `ldb-aacs` import.
    let paths = &PathArgs {
        store: Some(dir.clone()),
        ..paths.clone()
    };
    eprintln!("[build]  into {}", dir.display());
    // Honouring the requested output is part of the contract: if `DIR` cannot
    // be created (a file is in the way, a parent is read-only), say so and
    // fail rather than reporting a build that wrote somewhere else.
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("[build]  cannot write the requested output {}: {e}", dir.display());
        return ExitCode::from(1);
    }
    let mut failed = 0u8;

    if wanted(SourceKind::Sdf) {
        // One shared implementation of "find the container, else ask to fetch
        // it" lives in ldb-ensure; this command and every store consumer run
        // the same rule, so a build here and a build behind `mkv` agree.
        let stage =
            ldb_ensure::build_sdf_stage(&dir, &ensure_inputs(paths, json, yes, engine, offline));
        if let Some(line) = stage.line("build") {
            eprintln!("{line}");
        }
        failed += u8::from(stage.is_failure());
    }

    if wanted(SourceKind::Keydb) {
        let cmd = if offline {
            eprintln!("[build]  keydb offline -- importing the copy already in the store");
            ldb_aacs_cli::Command::Store(ldb_aacs_cli::StoreSide::Keydb {
                what: ldb_aacs_cli::KeydbCmd::Import {
                    keydb: None,
                    keys_only,
                },
            })
        } else {
            ldb_aacs_cli::Command::Store(ldb_aacs_cli::StoreSide::Keydb {
                what: ldb_aacs_cli::KeydbCmd::Sync {
                    url: ldb_keystore::FINDVUK_URL.to_string(),
                    keys_only,
                },
            })
        };
        // The catalogue lands in the DIRECTORY THIS BUILD targets, and it runs
        // BEFORE the HKD stage: the HKD view classifies its clear keys against
        // it. With the old order a fresh build called every clear key novel.
        let mut stage_paths = paths.clone();
        stage_paths.store = Some(dir.clone());
        let code = ldb_aacs_cli::main_with(ldb_aacs_cli::Cli {
            cmd,
            paths: stage_paths,
            json,
            verbose,
            yes,
            drive: Default::default(),
        });
        failed += u8::from(code != ExitCode::SUCCESS);
    }

    if wanted(SourceKind::Hkd) {
        // Same shared rule: MakeMKV's tar, its hkd/ shard directory, then the
        // server bundle unpacked there -- asking before any download.
        let stage =
            ldb_ensure::build_hkd_stage(&dir, &ensure_inputs(paths, json, yes, engine, offline));
        if let Some(line) = stage.line("build") {
            eprintln!("{line}");
        }
        failed += u8::from(stage.is_failure());
    }

    // The fourth source is not built here. The warm core is dumped by the
    // session-030 tooling from a LIVE makemkvcon, which is a different kind of
    // act from reading files, and pretending this command could do it would be
    // a promise it cannot keep. Reporting whether it is present is useful.
    let warm = dir.join("minimal_core.bin");
    eprintln!(
        "[build]  warm  {}",
        if warm.exists() {
            format!("{} present", warm.display())
        } else {
            "absent -- dumped from a live makemkvcon by its own tool, not from here".into()
        }
    );

    // The plaintext files the store keeps beside the JSON, listed so their
    // absence is visible rather than assumed.
    //
    // There is deliberately NO fourth file summarising the AACS keys. One was
    // written and then removed: `keydb.cfg` already carries the device keys,
    // the processing keys and the host credentials in the format the whole
    // ecosystem reads, so a second plaintext copy of them was a file to keep in
    // sync for no information gained.
    for f in [
        "openldb-keys.txt",
        "openldb-salts.txt",
        ldb_keystore::LEARNED_FILE,
        "keydb.cfg",
    ] {
        let p = dir.join(f);
        match std::fs::metadata(&p) {
            Ok(m) => eprintln!("[build]  {:<22} {:>10} B", f, m.len()),
            Err(_) => eprintln!("[build]  {f:<22}    absent"),
        }
    }
    if failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// `openldb verify` / `openldb store verify`.
///
/// One report, built from the one loader each half has. A finding is printed
/// with the record it names; a pass prints what was checked, so "ok" cannot be
/// mistaken for "nothing was looked at".
fn store_verify(
    paths: &PathArgs,
    json: bool,
    verbose: bool,
    dir: Option<std::path::PathBuf>,
) -> ExitCode {
    let root = match dir.or_else(|| paths.store_dir().ok()) {
        Some(d) => d,
        None => {
            eprintln!("[verify] cannot work out where the store is -- pass --dir");
            return ExitCode::from(2);
        }
    };
    let report = ldb_ensure::verify_store(&root);
    if json {
        let doc = serde_json::json!({
            "schema": "openldb-verify/1",
            "root": root.display().to_string(),
            "ok": report.ok(),
            "gaps": &report.gaps,
            "keystore": &report.keystore,
            "dataset": &report.dataset,
            "keydb": report.keydb.as_ref().map(|k| serde_json::json!({
                "path": k.path.display().to_string(),
                "bytes": k.bytes,
                "discs": k.discs,
                "device_keys": k.device_keys,
                "processing_keys": k.processing_keys,
                "host_certs": k.host_certs,
                "parse_notes": k.parse_notes,
            })),
        });
        println!(
            "{}",
            serde_json::to_string(&doc).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
        );
    } else {
        println!("[verify] {}", root.display());
        for gap in &report.gaps {
            println!("  GAP   {gap}");
        }
        match &report.keystore {
            Some(k) => {
                println!(
                    "  store {}: {} disc(s), {} drive(s), {} HKD record(s), {} source(s), {} error(s), {} warning(s)",
                    k.schema, k.discs, k.drives, k.hkd, k.sources, k.errors(), k.warnings()
                );
                for f in &k.findings {
                    let tag = match f.severity {
                        ldb_keystore::Severity::Error => "ERROR",
                        ldb_keystore::Severity::Warning => "warn ",
                    };
                    println!("    {tag} {}: {}", f.at, f.what);
                }
            }
            None => println!("  store MISSING"),
        }
        match &report.dataset {
            Some(d) => {
                println!(
                    "  dataset: {} passed, {} failed, {} skipped",
                    d.passed(),
                    d.failed(),
                    d.skipped()
                );
                for c in &d.checks {
                    if c.outcome == ldb_openldb::Outcome::Fail
                        || verbose
                        || (c.outcome == ldb_openldb::Outcome::Skipped && verbose)
                    {
                        println!("    {:4} {}", c.outcome.tag(), c.what);
                    }
                }
            }
            None => println!("  dataset INCOMPLETE"),
        }
        match &report.keydb {
            Some(k) => println!(
                "  keydb: {} disc(s), {} device key(s), {} processing key(s), {} host cert(s), {} parse note(s), {} bytes",
                k.discs, k.device_keys, k.processing_keys, k.host_certs, k.parse_notes, k.bytes
            ),
            None => println!("  keydb MISSING"),
        }
        println!("  {}", if report.ok() { "OK" } else { "FAILED" });
    }
    if report.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.json {
        // The machine contract: progress as NDJSON lines on stdout, before the
        // one `"type":"result"` line (docs/CLI-CONTRACT.md).
        ldb_disc::rip::set_progress_sink(|p| {
            if let Ok(line) = serde_json::to_string(p) {
                println!("{line}");
            }
        });
    }
    match cli.cmd {
        // Delegation, not reimplementation: each arm rebuilds the callee's own
        // `Cli` from the shared flags and hands it to the callee's own `run`.
        Top::Store { cmd } => match cmd {
            StoreCmd::Build {
                out,
                only,
                offline,
                keys_only,
                no_engine,
            } => store_build(
                &cli.paths,
                cli.json,
                cli.verbose,
                cli.yes,
                out,
                &only,
                offline,
                keys_only,
                !no_engine,
            ),
            StoreCmd::Sdf { cmd } => ldb_sdf_cli::main_with(ldb_sdf_cli::Cli {
                cmd,
                paths: cli.paths,
                json: cli.json,
                verbose: cli.verbose,
                yes: cli.yes,
            }),
            StoreCmd::Hkd {
                tar,
                dir,
                cmd,
                engine,
                decoded,
            } => ldb_hkd_cli::main_with(ldb_hkd_cli::Cli {
                tar,
                dir,
                store: cli.paths.store.clone(),
                json: cli.json,
                engine,
                decoded,
                cmd,
            }),
            StoreCmd::Fetch {
                out,
                force,
                only,
                shard,
                keep_raw,
            } => ldb_net_cli::main_with(
                ldb_net_cli::Args {
                    out,
                    force,
                    yes: cli.yes,
                    only,
                    shard,
                    keep_raw,
                },
                cli.json,
            ),
            StoreCmd::Verify { dir } => store_verify(&cli.paths, cli.json, cli.verbose, dir),
            StoreCmd::Aacs { cmd } => ldb_aacs_cli::main_with(ldb_aacs_cli::Cli {
                cmd: ldb_aacs_cli::Command::Store(cmd),
                paths: cli.paths,
                json: cli.json,
                verbose: cli.verbose,
                yes: cli.yes,
                drive: cli.drive,
            }),
        },
        Top::Sdftool(sub) => ldb_sdftool_cli::main_with(sub, u32::from(cli.verbose)),
        Top::Verify { dir } => store_verify(&cli.paths, cli.json, cli.verbose, dir),
        Top::Disc { cmd } | Top::Direct(cmd) => match cmd {
            DiscCmd::Drive(cmd) => ldb_disc_cli::main_with(ldb_disc_cli::Cli {
                cmd: *cmd,
                paths: cli.paths,
                json: cli.json,
                verbose: cli.verbose,
                yes: cli.yes,
                drive: cli.drive,
            }),
            DiscCmd::Keys(cmd) => ldb_aacs_cli::main_with(ldb_aacs_cli::Cli {
                cmd: ldb_aacs_cli::Command::Disc(*cmd),
                paths: cli.paths,
                json: cli.json,
                verbose: cli.verbose,
                yes: cli.yes,
                drive: cli.drive,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("openldb-store-build-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `store build --out DIR` must put EVERY half of the store in `DIR`, not
    /// just the dataset. The catalogue stage delegates to `ldb-aacs`, which
    /// resolves the store through `--store`; `--out` used to leave that path
    /// alone, so `keydb.cfg` and `keystore.json` landed in the default store
    /// while the command printed success.
    ///
    /// One function because the store environment is process-global.
    #[test]
    fn store_build_out_redirects_the_catalogue_and_creates_a_fresh_root() {
        let root = scratch("out");
        let mkv = root.join("mkv");
        let cfg = root.join("cfg");
        fs::create_dir_all(&mkv).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::write(
            mkv.join("KEYDB.cfg"),
            "0xB90B36427038A3E9461BAF4FC8534057B0B51587 = Test Disc | D | 2019-01-31 \
             | V | 0x32784A4A000000000000000000000000 ; store-build out test\n",
        )
        .unwrap();
        std::env::set_var("XDG_CONFIG_HOME", &cfg);
        std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
        std::env::set_var("MAKEMKV_HOME", &mkv);
        std::env::remove_var("LDB_HOME");
        std::env::remove_var("LDB_DATASET");
        std::env::remove_var("LDB_SDF");

        // A directory that does not exist yet at all.
        let out = root.join("out/store");
        let code = store_build(
            &PathArgs::default(),
            false,
            false,
            false,
            Some(out.clone()),
            &[SourceKind::Keydb],
            true,
            false,
            false,
        );
        assert_eq!(code, ExitCode::SUCCESS, "the requested output is writable");
        assert!(
            out.join("keydb.cfg").is_file(),
            "the catalogue went into --out"
        );
        assert!(
            fs::metadata(out.join("keydb.cfg")).unwrap().len() > 0,
            "the catalogue is not empty"
        );
        assert!(
            out.join("keystore.json").is_file(),
            "the imported keystore went into --out"
        );
        assert!(
            !cfg.join("openldb/keydb.cfg").exists(),
            "nothing was written into the default store instead"
        );

        // An output that cannot be honoured is a non-zero exit, not a success
        // reported after writing elsewhere.
        let blocked = root.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        let code = store_build(
            &PathArgs::default(),
            false,
            false,
            false,
            Some(blocked),
            &[SourceKind::Keydb],
            true,
            false,
            false,
        );
        assert_ne!(code, ExitCode::SUCCESS, "an unusable --out must fail");

        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::remove_var("XDG_CACHE_HOME");
        std::env::remove_var("MAKEMKV_HOME");
        let _ = fs::remove_dir_all(&root);
    }
}
