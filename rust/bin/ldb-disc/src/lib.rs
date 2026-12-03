//! `ldb-disc` — the drive, the disc, its filesystem, and LibreDrive.
//!
//! This binary is a **shell**. Every decision it appears to make is made by a
//! library function it calls, so any other program can make the same one:
//! `ldb_scsi` for the transport, `ldb_openldb` for the dataset, and
//! `ldb_libredrive` for identify / status / unlock / VID.
//!
//! The only things that live here are argument parsing, output formatting, and
//! the one/many/none drive-autodetection rule — which is interface behaviour,
//! not a library rule (see `ldb_cli::device`).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ldb_cli::{announce_unlock, exit, say, CliError, Context, DriveArgs, Gated, PathArgs};
use ldb_disc::EntryOf;
use ldb_libredrive::{identify_cached, libredrive_state, plan_unlock, unlock_drive};
use ldb_openldb::locate_dataset;
use ldb_scsi::discover_drives;

#[derive(Parser)]
#[command(
    name = "ldb-disc",
    about = "The drive, the disc, its filesystem, and LibreDrive.",
    long_about = "Reads a drive and the disc in it using nothing but the open dataset \
                  (~/.config/openldb) -- no makemkvcon, no sdf.bin, no network.\n\n\
                  Every subcommand takes --json and prints a versioned document on stdout; \
                  human text goes to stderr, so `ldb-disc ... --json | jq` always works."
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Command,

    /// `--dataset` (alias `--dir`), `--store`, `--cache`: the shared flag set,
    /// defined once in `ldb-cli` so no two binaries in this workspace can
    /// disagree about where anything lives.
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

    #[command(flatten)]
    pub drive: DriveArgs,
}

/// The keys a person can supply by hand, for any command that decrypts.
///
/// # Why a group and not two fields on four subcommands
///
/// `cat`, `rip`, `extract` and `dump` each declared their own `--unit-key` and
/// `--vuk`, and the four copies had already drifted: two documented that a VUK
/// is "unwrapped against the disc", one did not, and `dump` had no help text on
/// either. Four copies of an option is four chances for the help to disagree
/// with the other three, and every new decrypting command would have made a
/// fifth. Flattened, there is one description and clap gives every command the
/// same flags.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct KeyArgs {
    /// A CPS unit key, 32 hex characters. Used as-is, and refused if it does
    /// not decrypt this disc.
    #[arg(long, value_name = "HEX")]
    pub unit_key: Option<String>,
    /// A Volume Unique Key, 32 hex characters. Unwrapped against the disc's own
    /// `/AACS/Unit_Key_RO.inf` to get the unit key.
    #[arg(long, value_name = "HEX")]
    pub vuk: Option<String>,
    /// Do not fall back to MakeMKV's HKD cache.
    ///
    /// After the store and the Volume-ID routes fail, the clear type-0x02 CPS
    /// unit keys in the store are tried against a real Aligned Unit: bounded,
    /// early-exiting, and requiring no VID and no AKE. This disables that last
    /// resort, e.g. when the cache is known stale.
    #[arg(long)]
    pub no_hkd: bool,
}

#[derive(Subcommand)]

pub enum Command {
    /// List the optical drives attached to this machine.
    Drives,
    /// Identify the drive and show which records address it.
    Identify,
    /// Ask the drive's own record whether LibreDrive is on.
    Status,
    /// Show the microcode upload that would enable LibreDrive. Sends nothing.
    PlanUnlock,
    /// Enable LibreDrive. THIS WRITES TO THE DRIVE.
    Unlock {
        /// Accepted and ignored: the RAM-only upload is announced, never asked.
        #[arg(long, hide = true)]
        unlock: bool,
    },
    /// What the drive and the disc say they are.
    Info,
    /// Read raw sectors. The command the whole LibreDrive claim rests on.
    Read {
        #[arg(long, default_value_t = 0)]
        lba: u64,
        #[arg(long, default_value_t = 1)]
        count: usize,
        /// Write the bytes here instead of summarising them.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List a directory of the disc's UDF filesystem.
    Ls {
        #[arg(long, default_value = "/")]
        path: String,
        /// Recurse.
        #[arg(short = 'R', long)]
        recursive: bool,
    },
    /// Read one file out of the filesystem.
    ///
    /// On an AACS disc the UDF metadata is plaintext but a stream's payload is
    /// NOT: `cat` of an .m2ts yields ciphertext, and says so.
    Cat {
        path: String,
        #[arg(long)]
        out: Option<PathBuf>,
        /// Stop after this many bytes.
        #[arg(long)]
        limit: Option<u64>,
        /// Decrypt the AACS content layer on the way out.
        ///
        /// The key comes from `--unit-key`, or from `--vuk` unwrapped against
        /// this disc's own `/AACS/Unit_Key_RO.inf`, or -- with neither -- from
        /// the keystore, if this disc has been derived before. Whichever it is,
        /// it is TRIED against a real Aligned Unit first and the extraction is
        /// refused if it does not decrypt: a wrong key writes a file-shaped
        /// pile of noise, and that is worse than an error.
        #[arg(long)]
        decrypt: bool,
        #[command(flatten)]
        keys: KeyArgs,
    },
    /// **Rip titles**: decrypt, assemble and mux to playable files.
    ///
    /// Selects titles exactly as `titles` does, writes each one's clips out
    /// decrypted, and hands the assembly to ffmpeg with the disc's own chapter
    /// marks. Streams are COPIED, never re-encoded.
    ///
    /// Without ffmpeg the decrypted `.m2ts` is still written and still playable;
    /// the report says the mux was skipped and why.
    Rip {
        /// Which titles, by the number `titles` printed. Repeatable. Omit for
        /// every title.
        #[arg(short, long, value_name = "N")]
        title: Vec<usize>,
        /// Where to write. Created if missing.
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
        /// Hide titles shorter than this many seconds -- the same option
        /// `titles` takes, applied identically, so the numbers match.
        #[arg(long, value_name = "S", default_value_t = DEFAULT_MIN_LENGTH)]
        min_length: u64,
        /// Keep the decrypted per-clip streams beside the muxed file.
        #[arg(long)]
        keep_streams: bool,
        /// Write the streams and skip the mux even if ffmpeg is present.
        #[arg(long)]
        no_mux: bool,
        #[command(flatten)]
        keys: KeyArgs,
    },

    /// Copy a file or directory off the disc, decrypting AACS content when a key fits.
    Extract {
        /// A file or a directory on the disc, e.g. `/BDMV/STREAM/00274.m2ts`.
        path: String,
        /// Where to write. A directory for a tree; a file (or a directory) for
        /// a single file. Defaults to the current directory.
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Do not decrypt: write content as it sits on the disc.
        #[arg(long)]
        raw: bool,
        #[command(flatten)]
        keys: KeyArgs,
        /// How deep to recurse into directories.
        #[arg(long, default_value_t = 32)]
        depth: usize,
    },
    /// Copy the WHOLE disc structure off, decrypting what can be decrypted.
    ///
    /// `extract` of `/BDMV`, plus `/AACS` and `/CERTIFICATE` when they are
    /// there, so what lands on disk is a complete, self-describing copy rather
    /// than a pile of streams with nothing to say what plays them.
    Dump {
        /// The directory to write the copy into. Created if absent.
        #[arg(long, short, default_value = ".")]
        out: PathBuf,
        /// Only this subtree, instead of the whole disc.
        #[arg(long)]
        path: Option<String>,
        /// Do not decrypt.
        #[arg(long)]
        raw: bool,
        #[command(flatten)]
        keys: KeyArgs,
    },
    /// List the disc's TITLES -- every playlist, longest first, with the
    /// streams each one needs.
    ///
    /// This is the answer to playlist obfuscation: a title's length comes from
    /// summing its PlayItems' IN/OUT times, which a decoy cannot fake without
    /// actually containing the content.
    Titles {
        /// Run the disc's own code for the titles the filesystem does not
        /// resolve, and remember the answer.
        ///
        /// A BD-J title does not state which playlist it plays -- the disc's
        /// Java decides at run time, so the only way to an answer is to run it.
        /// This dumps the navigation structure, starts a JVM with the BD-J
        /// server this binary carries, and writes down what each title
        /// selected.
        ///
        /// Opt-in because it is EXPENSIVE, not because it is exotic: tens of
        /// minutes on a 91-title disc. The result is CACHED, so it is paid once
        /// and every later `titles` and `rip` reads it for free -- which is why
        /// there is no BD-J command to remember.
        #[arg(long)]
        resolve: bool,
        /// Hide titles shorter than this many seconds.
        ///
        /// MakeMKV's own default, and the reason a disc that lists 149
        /// "titles" really has a handful: the rest are logos, warnings,
        /// transitions and obfuscation decoys. `0` shows everything, which is
        /// what you want when hunting for a decoy rather than for a film.
        ///
        /// `rip` takes the same option and applies it identically, so a number
        /// read here rips the same title there.
        #[arg(long, value_name = "S", default_value_t = DEFAULT_MIN_LENGTH)]
        min_length: u64,
    },
    /// **Testing and diagnostics** -- measurements, not the workflow.
    ///
    /// Everything here answers a question ABOUT the machinery rather than
    /// producing a rip, and the ordinary commands need none of it: `titles`
    /// runs the disc's own BD-J by itself when a title will not resolve
    /// statically, and every disc command authenticates CSS by itself on a
    /// DVD. These exist to MEASURE one of those steps in isolation when it
    /// misbehaves -- which is a different job from doing it, and is why they
    /// are no longer in the way of someone who only wants their disc.
    Test {
        #[command(subcommand)]
        what: TestCmd,
    },
    /// Inventory /AACS: every file, its size and its digest.
    Aacs {
        #[arg(long, default_value = "/AACS")]
        path: String,
    },
}

/// Every option of the BD-J runner.
///
/// A struct rather than fields on a variant so [`run_bdj`] can TAKE it. While
/// these lived on `Command::Bdj`, the runner had to re-destructure `cli.cmd`
/// and carry an "unreachable by construction" error for the case where it had
/// been called for some other command. Passing the options makes that case
/// impossible to write, which is the same reasoning as the rest of this
/// codebase: a comment saying "this cannot happen" is weaker than a type that
/// says it.
impl Default for BdjOptions {
    /// Clap's OWN declared defaults, obtained by parsing an empty argument
    /// list — never restated here.
    ///
    /// `#[derive(Default)]` would be actively wrong: it yields `0` for every
    /// numeric field, while the `#[arg(default_value = ...)]` attributes give
    /// the timeouts and deadlines their real values. A hand-written `impl`
    /// mirroring those literals would be a SECOND list of defaults to keep in
    /// step with the first, which is the exact duplication this session has
    /// spent its time removing. So the defaults are asked of the one thing that
    /// already knows them.
    fn default() -> Self {
        use clap::Parser;
        #[derive(clap::Parser)]
        struct JustTheOptions {
            #[command(flatten)]
            opts: BdjOptions,
        }
        JustTheOptions::parse_from(["openldb"]).opts
    }
}

#[derive(clap::Args, Clone, Debug)]
pub struct BdjOptions {
    /// An already-dumped disc tree (the output of `openldb dump`).
    /// Omit it to dump the structure from the drive into the cache.
    #[arg(long, value_name = "DIR")]
    from: Option<PathBuf>,
    /// Walk the MENU instead of starting each title directly. For discs
    /// whose titles are only reachable by pressing keys.
    #[arg(long)]
    menu: bool,
    /// Run exactly ONE title and report it in detail, instead of sweeping
    /// the disc. `0` is the top menu, `65535` first playback.
    ///
    /// The sweep gives every title the same few seconds; this gives one
    /// title as long as it needs, and is how a title that reports nothing
    /// gets diagnosed.
    #[arg(long, value_name = "N", conflicts_with = "menu")]
    title: Option<i32>,
    /// --title only: how long to let it run, in milliseconds.
    #[arg(long, default_value_t = 8000, value_name = "MS")]
    wait_ms: i32,
    /// --title only: a remote-control script, e.g. `enter,down,enter`.
    /// Empty means just watch, which is the more interesting measurement:
    /// what a title does UNPROMPTED is what a ripper needs to know.
    #[arg(long, default_value = "", value_name = "KEYS")]
    keys: String,
    /// --title only: milliseconds between those key presses.
    #[arg(long, default_value_t = 1500, value_name = "MS")]
    gap_ms: i32,
    /// --title only: steer the disc's own `selectTitleN` at one title,
    /// which is how MakeMKV explores a BD-J disc. -1 leaves it alone.
    #[arg(long, default_value_t = -1, value_name = "N")]
    force_title: i32,
    /// How long to WAIT for a BD-J title to choose, at most.
    ///
    /// A deadline, not a duration: the scan returns as soon as the title
    /// selects something, so only the slow titles cost the full budget.
    /// Measured on a real UHD disc, a 2.5s budget reported "plays nothing"
    /// for every title on it -- which looks exactly like the truth.
    #[arg(long, default_value_t = 20000, value_name = "MS")]
    bdj_ms: i32,
    /// The same for an HDMV title, which is an interpreter and settles
    /// faster.
    #[arg(long, default_value_t = 4000, value_name = "MS")]
    hdmv_ms: i32,
    /// Milliseconds to let the disc boot before the first title.
    #[arg(long, default_value_t = 2000, value_name = "MS")]
    boot_ms: i32,
    /// The whole scan's deadline, in seconds.
    ///
    /// Must be able to cover `titles x --bdj-ms` in the worst case: a
    /// deadline shorter than the work reports NOTHING rather than a partial
    /// answer, which is how a 28-minute run on a 91-title disc came back
    /// empty.
    #[arg(long, default_value_t = 2400, value_name = "S")]
    deadline: u64,
    /// How many titles one round trip walks. Bounds each page's TIME, and
    /// is how often progress is printed.
    #[arg(long, default_value_t = 8, value_name = "N")]
    page_titles: i32,
    /// Run EVERY title, even ones pointing at a program already run.
    ///
    /// The default runs each distinct program once and attributes it to
    /// every title that points at it -- measured on a real disc, 93 titles
    /// share nine programs. This forces the exhaustive sweep, which is
    /// tens of times slower and is how you would check that assumption.
    #[arg(long)]
    no_group: bool,
    /// Forward these of the disc's own Java log sources, comma-separated.
    /// Off by default: a chatty disc drowns the answer.
    #[arg(long, default_value = "", value_name = "LIST")]
    log: String,
    /// Echo every host request the JVM makes. For finding out why a disc's
    /// code stalled, and far too loud for anything else.
    #[arg(long)]
    trace: bool,
    /// --menu only: which title carries the menu (0 = first playback).
    #[arg(long, default_value_t = 0, value_name = "N")]
    menu_title: i32,
    /// --menu only: how many entries deep to walk.
    #[arg(long, default_value_t = 10, value_name = "N")]
    depth: i32,
    /// --menu only: milliseconds between key presses.
    #[arg(long, default_value_t = 2000, value_name = "MS")]
    step_ms: i32,
    /// --menu only: milliseconds to let a selection settle.
    #[arg(long, default_value_t = 5000, value_name = "MS")]
    settle_ms: i32,
    /// --menu only: the key that moves between entries.
    #[arg(long, default_value = "down", value_name = "KEY")]
    nav: String,
    /// --menu only: the key that activates one.
    #[arg(long, default_value = "enter", value_name = "KEY")]
    wake: String,
}

/// The diagnostic commands, kept together and out of the ordinary path.
///
/// Each of these was once a top-level command, and each of them measures a
/// step that a normal `titles` or `rip` now performs on its own. They are
/// preserved rather than deleted because every one of them was, at some
/// point, the only way a wrong answer got caught.
#[derive(Subcommand, Debug)]
pub enum TestCmd {
    /// **Run the disc's own BD-J** and record what each title plays.
    ///
    /// A BD-J title does not say in the filesystem which playlist it plays --
    /// the disc's Java decides at run time, so the only way to an answer is to
    /// run it. This starts a JVM with the BD-J server this binary carries
    /// (compiled from its GPLv2 sources), starts each title, and writes down
    /// what it selected.
    ///
    /// Needs the disc as a DIRECTORY, not a drive: the disc's code does
    /// thousands of small reads and seeks backwards constantly, and would spend
    /// the whole scan waiting on optical seek times. With `--from` absent, the
    /// structure is dumped from the drive first -- the command produces what it
    /// needs rather than telling you to run another one.
    Bdj(BdjOptions),
    /// Disassemble the disc's HDMV navigation programs (`MovieObject.bdmv`).
    ///
    /// The programs are what an HDMV title actually runs, and the playlist a
    /// title plays is an operand inside them. Reading them is how a title is
    /// resolved without executing anything.
    Mobj {
        /// Print every command of this movie object, in order.
        #[arg(long, value_name = "ID")]
        disasm: Option<u16>,
    },
    /// **The AACS drive-host handshake** — what a compliant drive demands.
    ///
    /// LibreDrive bypasses this: it replaces the drive's microcode and sectors
    /// come off raw. Every *other* drive requires it, and it is what produces
    /// the bus key that a bus-encrypted disc's content is wrapped in. This runs
    /// the five-step exchange, says what each step did, and reads the Volume ID
    /// with its MAC — which is the check that the whole handshake was right.
    ///
    /// Needs a host certificate: `keydb.cfg`'s `HC` line carries one.
    Ake,
    /// The drive's **region** setting, and what it costs to change it. Reads only.
    Region,
    /// **CSS**: what the DVD declares, and whether the drive will authenticate.
    ///
    /// The DVD counterpart of `vid`/`vuk`: it runs the handshake, recovers the
    /// disc key and reports a title key, without reading a frame of content.
    Css {
        /// Report the title key covering this LBA as well. Defaults to the
        /// first stream file found, which is the one a rip would start at.
        #[arg(long, value_name = "LBA")]
        lba: Option<u32>,
    },
    /// Sample sectors across the disc and state whether the drive enforces.
    Probe {
        #[arg(long, default_value_t = 12)]
        samples: u64,
    },
}

mod bdj;
/// The whole binary, callable as a library so `openldb` can nest it.
pub mod keys;
mod ripping;
use bdj::*;
pub(crate) use keys::*;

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
    bdj::set_cache_root(cli.paths.cache_dir().ok());
    // `drives` needs no drive and no dataset, so it is handled before either is
    // resolved -- otherwise "which drives are there?" would fail with "several
    // drives are attached", which is a genuinely absurd thing to be told. It is
    // also the one command with no Context, so it prints its document directly.
    if matches!(cli.cmd, Command::Drives) {
        let found = discover_drives();
        for d in &found {
            eprintln!("  {}", d.describe());
        }
        if found.is_empty() {
            eprintln!("  (none found)");
        }
        if cli.json {
            // drives/2 (2026-10-30): each drive also carries `mechanism` — the serial and firmware
            // date the MECHANISM reports, which over a USB bridge the INQUIRY fields above do not
            // (they are often the enclosure's). bd-archive keys its drive history on this; it is
            // what MakeMKV's `DRV:` line used to supply. Additive: every /1 field is unchanged.
            let drives: Vec<serde_json::Value> = found
                .iter()
                .map(|d| {
                    let mut v = serde_json::to_value(d).unwrap_or_default();
                    let mech = d
                        .readable
                        .then(|| ldb_scsi::SgioDrive::open(&d.block).ok())
                        .flatten()
                        .map(|mut drive| ldb_mmc::mechanism::mechanism(&mut drive, &d.vendor));
                    v["mechanism"] = serde_json::to_value(mech).unwrap_or_default();
                    v
                })
                .collect();
            let doc = serde_json::json!({ "schema": "ldb-disc/drives/2", "drives": drives });
            ldb_cli::emit_result(&doc);
        }
        return Ok(if found.is_empty() {
            exit::NEGATIVE
        } else {
            exit::OK
        });
    }

    // `bdj --from <tree>` reads a directory and runs a JVM. It needs no drive,
    // no dataset and no keys, so it must not be made to resolve one: with two
    // drives attached it failed with "pass --device", about hardware it was
    // never going to touch. Same reasoning as `drives` above -- a command that
    // needs nothing should ask for nothing.
    if let Command::Test {
        what: TestCmd::Bdj(opts),
    } = &cli.cmd
    {
        if let Some(root) = &opts.from {
            return run_bdj(cli, opts, &root.clone(), None, true);
        }
    }

    // -- the store, complete, before anything drives -------------------------
    //
    // Every verb past this point opens the dataset, and the dataset is one
    // half of the store; completing the store first is what keeps a failure
    // at the dataset line from looking like a UDF bug when the real cause is
    // a store nobody built. Strict on purpose: an incomplete store is a
    // failed run, not a note the output carries further down.
    ldb_ensure::require(
        &ldb_ensure::Inputs::for_cli(&cli.paths, cli.yes, false),
        "drive operations",
    )
    .map_err(CliError::Failed)?;

    // -- the dataset, and SAYING WHICH ONE ----------------------------------
    //
    // Printed before it is opened, so a failure to load names the file that
    // failed rather than leaving the user to guess which of the candidate
    // locations was reached.
    let location =
        locate_dataset(cli.paths.dataset.as_deref()).map_err(|e| CliError::Usage(e.to_string()))?;
    eprintln!("[dataset] {}", location.describe());
    let sdf = ldb_openldb::load_sdf(&location.path).map_err(|e| {
        CliError::Failed(format!(
            "cannot open the dataset {}: {e}",
            location.path.display()
        ))
    })?;

    // Resolving the drive is a USAGE question -- no drive, too many drives, a
    // transcript that will not parse are all things the caller can fix.
    let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
    let backend = resolved.name();

    // -- THE READINESS GATE, at the one point every command passes through ---
    //
    // See `device::Gated`. Drive-level commands run either way; disc-level
    // commands can only be reached through the token this produces.
    let mut gated = Gated::open(resolved.as_drive(), &cli.drive);
    if let Some(note) = gated.describe() {
        eprintln!("[disc]   {note}");
    }

    // -- the identification transcript store --------------------------------
    //
    // Not an optimisation: identifying a MediaTek drive perturbs the very
    // vendor channel the enable then uses (see `ldb_libredrive::cache`). Which
    // way it went is printed and carried into the JSON, exactly like the
    // dataset origin and the medium state.
    let cache = cli.drive.identity_cache();
    if cli.drive.forget_identity {
        match cache.forget(gated.drive()) {
            Some(p) => eprintln!("[ident]  removed the stored transcript {}", p.display()),
            None => eprintln!("[ident]  no stored transcript to remove"),
        }
    }

    let ctx = Context {
        dataset: Some(location),
        backend,
        medium: gated.medium_json(),
    };

    match &cli.cmd {
        Command::Drives => unreachable!("handled above"),

        Command::Identify => cmd_identify(cli, &ctx, &sdf, &cache, &mut gated),

        Command::Status => cmd_status(cli, &ctx, &sdf, &cache, &mut gated),

        Command::PlanUnlock => cmd_plan_unlock(cli, &ctx, &sdf, &cache, &mut gated),

        Command::Unlock { unlock: _ } => cmd_unlock(cli, &ctx, &sdf, &cache, &mut gated),

        // -- the disc-level commands ----------------------------------------
        //
        // Every one of these needs the readiness token, and `gated.ready()` is
        // the only way to one. A drive with no disc gets a sentence, not a
        // refusal from three layers down that reads like content protection.
        Command::Info => cmd_info(cli, &ctx, &mut gated),

        Command::Read { lba, count, out } => cmd_read(cli, &ctx, &mut gated, *lba, *count, out),

        Command::Ls { path, recursive } => cmd_ls(cli, &ctx, &mut gated, path, *recursive),

        Command::Cat {
            path,
            out,
            limit,
            decrypt,
            keys: k,
        } => cmd_cat(cli, &ctx, &mut gated, path, out, *limit, *decrypt, k),

        Command::Test {
            what: TestCmd::Probe { samples },
        } => cmd_test_probe(cli, &ctx, &mut gated, *samples),

        Command::Titles {
            resolve,
            min_length,
        } => cmd_titles(cli, &ctx, &mut gated, *resolve, *min_length),

        Command::Test {
            what: TestCmd::Bdj(opts),
        } => cmd_test_bdj(cli, ctx, &mut gated, opts),

        Command::Test {
            what: TestCmd::Mobj { disasm },
        } => cmd_test_mobj(cli, &ctx, &mut gated, *disasm),

        Command::Rip {
            title,
            out,
            min_length,
            keep_streams,
            no_mux,
            keys: k,
        } => ripping::rip(
            cli,
            &ctx,
            &mut gated,
            title,
            out,
            min_length,
            keep_streams,
            no_mux,
            k,
        ),

        Command::Extract {
            path,
            out,
            raw,
            keys: k,
            depth,
        } => cmd_extract(cli, &ctx, &mut gated, path, out, *raw, k, *depth),

        Command::Dump {
            out,
            path,
            raw,
            keys: k,
        } => cmd_dump(cli, &ctx, &mut gated, out, path, *raw, k),

        Command::Test {
            what: TestCmd::Region,
        } => cmd_test_region(cli, &ctx, &mut gated),

        Command::Test { what: TestCmd::Ake } => cmd_test_ake(cli, &ctx, &mut gated),

        Command::Test {
            what: TestCmd::Css { lba },
        } => cmd_test_css(cli, &ctx, &mut gated, *lba),

        Command::Aacs { path } => cmd_aacs(cli, &ctx, &mut gated, path),
    }
}

// -- the verbs ---------------------------------------------------------------
//
// One function per arm, the `ripping::rip` shape: `run` stays the shell --
// argument parsing, the shared preamble, one dispatch -- and each verb owns
// its narration. The bodies below are the arms that used to live inline in
// `run`, which at ~1000 lines was this module's own recorded bug factory: a
// fix applied in one arm silently missed its twin further down. Each body is
// the arm verbatim, so the human and JSON output is byte-for-byte what it was.

/// `identify`: what the drive's own records say, and where they were read.
fn cmd_identify(
    cli: &Cli,
    ctx: &Context,
    sdf: &ldb_openldb::Sdf,
    cache: &ldb_libredrive::IdentityCache,
    gated: &mut Gated<'_>,
) -> Result<u8, CliError> {
    let (id, source) = identify_cached(sdf, gated.drive(), cache, None)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[ident]  {}", source.describe());
    eprintln!("[salt]   {}", String::from_utf8_lossy(&id.salt));
    for c in &id.candidates {
        eprintln!("  #{:<5} type-{:#05x}  via {}", c.index, c.key, c.how);
    }
    for s in &id.skipped {
        eprintln!("  skipped: {s}");
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/identify/1",
            "salt": String::from_utf8_lossy(&id.salt),
            "records": id.candidates.iter().map(|c| serde_json::json!({
                "index": c.index, "key": c.key, "how": c.how,
                "entry_points": ldb_libredrive::record_entry_points(&c.payload)
                    .iter().map(|e| format!("0x{e:03x}")).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "skipped": id.skipped,
            "identity": source,
        }),
    );
    Ok(exit::OK)
}

/// `status`: whether LibreDrive is on, with the medium state stated beside the
/// verdict -- the confound that cost three withdrawn readings.
fn cmd_status(
    cli: &Cli,
    ctx: &Context,
    sdf: &ldb_openldb::Sdf,
    cache: &ldb_libredrive::IdentityCache,
    gated: &mut Gated<'_>,
) -> Result<u8, CliError> {
    let status =
        libredrive_state(sdf, gated.drive(), cache).map_err(|e| CliError::Failed(e.to_string()))?;
    let st = status.state;
    eprintln!(
        "[status] LibreDrive: {}",
        match st.mode {
            ldb_libredrive::LibreDrive::Active => "ACTIVE",
            ldb_libredrive::LibreDrive::Inactive => "not active",
            ldb_libredrive::LibreDrive::Unknown => "UNKNOWN",
        }
    );
    eprintln!("         {}", st.explanation);
    if let Some(c) = &st.cdb {
        eprintln!("         the record's own status CDB: {c}");
    }
    // The confound this project paid three withdrawn readings for: a
    // status taken while the disc was still loading reads exactly like a
    // status taken from a cold LibreDrive channel. Saying which one this
    // was, right next to the verdict, is what makes it unrepeatable.
    eprintln!("         medium at the time: {}", gated.note());
    eprintln!("         {}", status.identity.describe());
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/status/1",
            "status": st,
            "identity": status.identity,
        }),
    );
    Ok(if st.active() {
        exit::OK
    } else {
        exit::NEGATIVE
    })
}

/// `plan-unlock`: the microcode upload this drive WOULD get. Sends nothing.
fn cmd_plan_unlock(
    cli: &Cli,
    ctx: &Context,
    sdf: &ldb_openldb::Sdf,
    cache: &ldb_libredrive::IdentityCache,
    gated: &mut Gated<'_>,
) -> Result<u8, CliError> {
    let (plan, _) =
        plan_unlock(sdf, gated.drive(), cache).map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[plan]   {}", plan.describe());
    eprintln!("[plan]   payload says: {}", plan.banner());
    eprintln!("[plan]   NOTHING WAS SENT -- this was a dry run.");
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/plan-unlock/1",
            "record_index": plan.record_index,
            "entry": format!("0x{:03x}", plan.entry),
            "cdb": ldb_scsi::hex_spaced(&plan.cdb),
            "payload_bytes": plan.data_out.len(),
            "why": plan.why,
            "banner": plan.banner(),
            "performed": false,
        }),
    );
    Ok(exit::OK)
}

/// `unlock`: enable LibreDrive. The one command that writes to the drive, and
/// it says so even when there was nothing to do.
fn cmd_unlock(
    cli: &Cli,
    ctx: &Context,
    sdf: &ldb_openldb::Sdf,
    cache: &ldb_libredrive::IdentityCache,
    gated: &mut Gated<'_>,
) -> Result<u8, CliError> {
    let mut confirm = announce_unlock();
    let report = unlock_drive(sdf, gated.drive(), cache, &mut confirm)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    if report.already {
        eprintln!("[unlock] already active; nothing to do");
    } else {
        eprintln!(
            "[unlock] LibreDrive is now {}",
            if report.enabled {
                "ACTIVE"
            } else {
                "not active"
            }
        );
    }
    if let Some(advice) = &report.power_cycle_advice {
        eprintln!("\n{}", "!".repeat(72));
        eprintln!("THE DRIVE WAS LEFT MID-PATCH.\n\n{advice}");
        eprintln!("{}", "!".repeat(72));
    }
    ctx.emit(
        cli.json,
        serde_json::json!({ "schema": "ldb-disc/unlock/1", "report": report }),
    );
    Ok(if report.enabled {
        exit::OK
    } else {
        exit::NEGATIVE
    })
}

/// `info`: drive, disc, capacity -- the answer to "what is in the bay?".
fn cmd_info(cli: &Cli, ctx: &Context, gated: &mut Gated<'_>) -> Result<u8, CliError> {
    let inq = ldb_mmc::inquiry(gated.drive()).map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[drive]  {} {} {}", inq.vendor, inq.product, inq.revision);
    let prof = ldb_mmc::current_profile(gated.drive()).ok();
    if let Some(p) = &prof {
        eprintln!("[disc]   {} (profile 0x{:04X})", p.name, p.profile);
    }
    let cap = match gated.ready() {
        Ok(r) => ldb_mmc::read_capacity(r).ok(),
        Err(why) => {
            eprintln!("[disc]   no capacity: {why}");
            None
        }
    };
    if let Some(c) = &cap {
        eprintln!(
            "[disc]   {} blocks x {} B = {:.2} GB (last LBA {})",
            c.blocks,
            c.block_size,
            c.bytes as f64 / 1e9,
            c.last_lba
        );
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/info/1", "inquiry": inq, "profile": prof, "capacity": cap,
        }),
    );
    Ok(exit::OK)
}

/// `read`: raw sectors -- the command the whole LibreDrive claim rests on.
fn cmd_read(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    lba: u64,
    count: usize,
    out: &Option<PathBuf>,
) -> Result<u8, CliError> {
    let ready = require_disc(gated)?;
    let data =
        ldb_mmc::read12(ready, lba, count, 2048).map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[read]   lba={lba} count={count} -> {} B", data.len());
    eprintln!(
        "[read]   first 32 B: {}",
        ldb_scsi::hex_spaced(&data[..32.min(data.len())])
    );
    if data.iter().all(|&b| b == 0) {
        // A sector of zeros reads fine but carries nothing. Saying so
        // stops an empty region being mistaken for a successful read of
        // protected content.
        eprintln!("[read]   every byte is zero -- readable, but carrying nothing");
    }
    if let Some(p) = out {
        std::fs::write(p, &data).map_err(|e| CliError::Failed(format!("{}: {e}", p.display())))?;
        eprintln!("[read]   wrote {}", p.display());
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/read/1", "lba": lba, "count": count,
            "bytes": data.len(),
            "head": ldb_scsi::hex_spaced(&data[..32.min(data.len())]),
        }),
    );
    Ok(exit::OK)
}

/// `ls`: one directory of the disc's UDF filesystem, optionally recursive.
fn cmd_ls(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    path: &str,
    recursive: bool,
) -> Result<u8, CliError> {
    let (mut vol, _family) = open_disc_fs(gated)?;
    eprintln!(
        "[disc]   volume {:?}  UDF {}  ({})",
        vol.info.volume_identifier,
        vol.info.udf_revision,
        vol.info.partition_kinds.join(", ")
    );
    for n in &vol.info.notes {
        eprintln!("[disc]   {n}");
    }
    let entry = vol
        .resolve(path)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let mut rows = Vec::new();
    if recursive {
        for (p, child, sub) in vol
            .walk(Some(&entry), path.trim_end_matches('/'), 32)
            .map_err(|e| CliError::Failed(e.to_string()))?
        {
            rows.push(row(&p, &child, &sub, &vol));
        }
    } else {
        for child in vol
            .listdir(&entry)
            .map_err(|e| CliError::Failed(e.to_string()))?
        {
            let sub = match vol.entry_of(&child) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let p = format!("{}/{}", path.trim_end_matches('/'), child.name);
            rows.push(row(&p, &child, &sub, &vol));
        }
    }
    for r in &rows {
        eprintln!(
            "  {:>12}  {:<9} {}",
            r["size"],
            r["kind"].as_str().unwrap_or(""),
            r["path"].as_str().unwrap_or("")
        );
    }
    eprintln!("[ls]     {} entr(ies)", rows.len());
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/ls/1", "path": path, "volume": vol.info, "entries": rows,
        }),
    );
    Ok(exit::OK)
}

/// `cat`: one file, held in memory; decrypts only when asked and proved.
#[allow(clippy::too_many_arguments)]
fn cmd_cat(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    path: &str,
    out: &Option<PathBuf>,
    limit: Option<u64>,
    decrypt: bool,
    k: &KeyArgs,
) -> Result<u8, CliError> {
    // BEFORE the read, not merely before the decrypt: a locked drive
    // substitutes the encrypted body on the way out, so unlocking after
    // reading would faithfully decrypt the substitute. `Some` exactly
    // when decryption was asked for, which is what makes the `if let`
    // below both the unlock check and the decrypt branch.
    let unlocked = if decrypt {
        Some(ensure_unlocked_for_decrypt(&cli.key_context(), gated))
    } else {
        None
    };
    let (mut vol, family) = open_disc_fs(gated)?;
    let entry = vol
        .resolve(path)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    // `cat` holds the file in memory. Without -o only a preview is shown,
    // so only a preview is read; with -o a stream-sized file belongs to
    // `extract`, which writes as it reads.
    const PREVIEW: u64 = 64 * 1024;
    const CAT_MAX: u64 = 1 << 30;
    let limit = match (out, limit) {
        (None, None) => Some(PREVIEW),
        (Some(_), None) if entry.information_length > CAT_MAX => {
            return Err(CliError::Usage(format!(
                "{path} is {} -- too big to hold in memory; `openldb extract {path} \
                 -o DIR` streams it (and decrypts it the same way)",
                ldb_mmc::human(entry.information_length)
            )));
        }
        (_, l) => l,
    };
    let started = std::time::Instant::now();
    let mut data = vol
        .read_entry_data(&entry, 0, limit)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!(
        "[cat]    {path}  {} B of {} B",
        data.len(),
        entry.information_length
    );
    report_read("cat", data.len() as u64, started, family);

    let mut key_doc = serde_json::Value::Null;
    let mut tail_bytes = 0usize;
    if let Some(unlocked) = &unlocked {
        let (k, tail) = decrypt_in_place(
            cli,
            &mut vol,
            path,
            &mut data,
            k.unit_key.as_deref(),
            k.vuk.as_deref(),
            k.no_hkd,
            unlocked,
        )?;
        key_doc = serde_json::to_value(&k).unwrap_or(serde_json::Value::Null);
        tail_bytes = tail;
    } else if path.to_uppercase().ends_with(".M2TS") {
        // Stated, never hidden: the filesystem is plaintext and the
        // payload is not, and a user who wrote this to a file should
        // know what they have.
        eprintln!("[cat]    ciphertext -- pass --decrypt to decrypt it");
    }
    match out {
        Some(p) => {
            std::fs::write(p, &data)
                .map_err(|e| CliError::Failed(format!("{}: {e}", p.display())))?;
            eprintln!("[cat]    wrote {}", p.display());
        }
        None => eprintln!(
            "[cat]    first 64 B: {}",
            ldb_scsi::hex_spaced(&data[..64.min(data.len())])
        ),
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/cat/2", "path": path, "bytes": data.len(),
            "declared_length": entry.information_length,
            "decrypted": decrypt, "key": key_doc,
            "undecrypted_tail_bytes": tail_bytes,
        }),
    );
    Ok(exit::OK)
}

/// `test probe`: sample sectors across the disc and state whether the drive
/// enforces. A measurement of the unlock, not a use of it.
fn cmd_test_probe(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    samples: u64,
) -> Result<u8, CliError> {
    let profile = ldb_mmc::current_profile(gated.drive()).ok();
    let ready = require_disc(gated)?;
    let cap = ldb_mmc::read_capacity(ready).map_err(|e| CliError::Failed(e.to_string()))?;
    let rows = ldb_mmc::probe_layout(ready, cap.blocks, cap.block_size as usize, samples);
    for r in &rows {
        match r.ok {
            true => eprintln!(
                "  {:>10}  ok    {}{}",
                r.lba,
                r.head.clone().unwrap_or_default(),
                if r.all_zero == Some(true) {
                    "   (all zero)"
                } else {
                    ""
                }
            ),
            false => eprintln!(
                "  {:>10}  FAIL  {}",
                r.lba,
                r.sense.clone().unwrap_or_default()
            ),
        }
    }
    let (v, why) = ldb_mmc::verdict(&rows, profile.as_ref().map(|p| p.profile));
    eprintln!("\n[probe]  {}", v.label());
    eprintln!("         {why}");
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/probe/1", "profile": profile, "capacity": cap,
            "rows": rows, "verdict": v, "why": why,
        }),
    );
    Ok(exit::OK)
}

/// `titles`: every playlist, longest first, with the streams each one needs.
///
/// Six phases -- keys, volume, the BD-J answers, the disc's own tables, the
/// protection survey, the selection -- and every one of them narrates, because
/// a number on this screen is a decision a rip will act on.
fn cmd_titles(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    resolve: bool,
    min_length: u64,
) -> Result<u8, CliError> {
    // Keys FIRST when the disc's own code is to be run: copying the
    // navigation structure off needs them, and both they and the volume
    // borrow the drive -- so settling them after the volume is open does
    // not compile. Stated here rather than discovered there.
    let keys = if resolve {
        let mut k = build_keys(false, None, None, false)?;
        ensure_keys_for(&cli.key_context(), gated, &mut k)?;
        Some(k)
    } else {
        None
    };
    let (mut vol, _family) = open_disc_fs(gated)?;
    // A DVD has no playlists, no index.bdmv and no HDMV objects, so
    // there is nothing for the Blu-ray survey to say about one. The
    // branch is on what the disc HAS, not on what the drive reported.
    if ldb_disc::dvd::is_dvd_video(&mut vol) {
        return titles_dvd(cli, ctx, &mut vol, min_length);
    }
    // The disc's own recorded choices, BEFORE the survey -- because
    // they decide which playlist the survey calls the feature. Reading
    // the scan after the survey (which is what happened before) meant
    // running the disc's Java and then picking the feature by length
    // anyway: the answer was printed and not used, which is the one
    // thing a BD-J scan exists to prevent.
    let label = vol.info.volume_identifier.clone();
    let mut scan = load_bdj_scan(&label);
    let reachable = bdj_reachable(scan.as_ref());
    let mut d = ldb_disc::survey_disc_titles_with(&mut vol, reachable.as_ref());
    // -- what the disc's own CODE chose -----------------------------
    //
    // Read from the cache unconditionally, and only RUN when asked. So
    // the expensive part is opt-in and its answer is not: once any
    // command has resolved this disc, every later one is complete for
    // free. That is the whole reason `bdj` is no longer a command.
    let mut scan_is_fresh = false;
    if let Some(keys) = &keys {
        let missing = d.unresolved().len();
        if missing == 0 {
            eprintln!("[titles] --resolve: every title already resolves");
        } else if scan.is_some() {
            eprintln!(
                "[titles] --resolve: remembered run covers it; delete {}",
                bdj_cache_path(&label)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "the cache".into())
            );
        } else {
            eprintln!("[titles] {missing} unresolved -- running the disc's own code");
            let root = bdj_dir()
                .ok_or_else(|| CliError::Usage("no cache directory".into()))?
                .join(ldb_disc::rip::disc_slug(&label));
            copy_navigation(&mut vol, keys, &root)?;
            let got = scan_bdj_tree(&root)?;
            remember_bdj_scan(&root, &got);
            scan = Some(got);
            scan_is_fresh = true;
            // Survey again: the feature must be chosen WITH the run that
            // was just made, not only on the next invocation that finds
            // it in the cache.
            let reachable = bdj_reachable(scan.as_ref());
            d = ldb_disc::survey_disc_titles_with(&mut vol, reachable.as_ref());
        }
    }
    let bdj_filled = match &scan {
        Some(sc) => {
            let pairs: Vec<(i32, Vec<String>)> = sc
                .titles
                .iter()
                .map(|t| (t.title, t.playlists.clone()))
                .collect();
            let n = d.apply_bdj(&pairs);
            eprintln!(
                "[titles] the disc's own code accounts for {n} title(s){}",
                if scan_is_fresh {
                    " (just run)"
                } else {
                    " (from a remembered run)"
                }
            );
            n
        }
        None => 0,
    };
    // The protection survey used to be its own command, which was the
    // wrong shape: BD+ and BD-J are not a separate subject, they are the
    // REASON a title resolves the way it does. A disc with BD+ decrypts
    // correctly under AACS and still does not play, and a person reading
    // a title list needs to know that on the same screen.
    let prot = ldb_disc::survey_protections(&mut vol);

    // The disc's OWN table first: what a player would offer, and what
    // each entry plays. A playlist listing is a measurement; this is the
    // disc's statement, and the two are different kinds of evidence.
    eprintln!(
        "[titles] index.bdmv: {} title(s) + first_playback + top_menu",
        d.declared()
    );
    // The route tag is IN the table, not a second block under it: a row
    // saying "--" because the title is Java-driven must not read like a
    // row saying "this plays nothing", and thirteen copies of one
    // sentence is scrolling. `-v` restores the sentences.
    if cli.verbose {
        eprintln!("  {:<15} {:<18} {:<22} plays", "slot", "object", "route");
        for t in &d.titles {
            // Marked with `~` when the answer came from RUNNING the disc
            // rather than from reading it: same column, because a person
            // wants one list, but never the same notation, because they are
            // not the same claim.
            let plays = match (t.playlists.is_empty(), t.ran.is_empty()) {
                (false, _) => t.playlists.join(" "),
                (true, false) => format!("~ {}", t.ran.join(" ")),
                (true, true) => "--".into(),
            };
            eprintln!(
                "  {:<15} {:<18} {:<22} {}",
                t.slot,
                t.object,
                t.route.short(),
                plays
            );
        }
        if bdj_filled > 0 {
            eprintln!("  `~` = the disc's code was RUN; the rest is what it STATES.");
        }
    } // -v: the full index table is 93 rows on a real disc
    if cli.verbose {
        for t in &d.titles {
            eprintln!("  {:<15} {}", t.slot, t.route.explain());
        }
    }
    for n in &d.notes {
        eprintln!("[titles] {n}");
    }
    if let Some(n) = d.index.notes.first() {
        eprintln!("[titles] index.bdmv: {n}");
    }

    // The clip tables, for size and stream detail -- through the SAME
    // reader `rip` uses, so a size printed here is the size rip needs.
    let mut bdmv_notes = Vec::new();
    let (_, clipinf) = ldb_disc::read_bdmv(&mut vol, &mut bdmv_notes);
    for n in &bdmv_notes {
        eprintln!("[titles] {n}");
    }

    eprintln!();
    eprintln!(
        "  {:<12} {:>9} {:>9} {:>5} {:>5} {:>9} {:>4}  {:<18} {:<11} {:<11} shape",
        "playlist", "content", "playtime", "items", "clips", "size", "ch", "video", "audio", "subs"
    );
    for t in &d.playlists {
        let reached = d.titles.iter().any(|x| x.playlists.contains(&t.playlist));
        let det = ldb_disc::title_detail(&mut vol, t, &clipinf);
        eprintln!(
            "  {:<12} {:>9} {:>9} {:>5} {:>5} {:>9} {:>4}  {:<18} {:<11} {:<11} {}{}{}",
            t.playlist,
            t.unique_duration,
            t.duration,
            t.play_items,
            t.distinct_clips,
            ldb_mmc::human(det.bytes),
            t.chapters,
            if det.video.is_empty() {
                "--"
            } else {
                &det.video
            },
            brief_langs(&det.audio, det.audio_tracks),
            brief_langs(&det.subs, det.sub_tracks),
            t.shape.describe(),
            if reached { "  [played]" } else { "" },
            if Some(&t.playlist) == d.feature.as_ref() {
                "   <== FEATURE"
            } else {
                ""
            },
        );
        if cli.verbose && !det.audio.is_empty() {
            eprintln!("               audio {}", det.audio);
            eprintln!("               subs  {}", det.subs);
        }
    }
    eprintln!("  'content' is DISTINCT material; 'playtime' counts repeats.");
    eprintln!("  'size' counts each clip once; 'ch' is chapter marks.");

    match &d.feature {
        Some(f) => eprintln!("[titles] the feature is {f}: {}", d.feature_reason),
        None => eprintln!("[titles] no feature could be chosen: {}", d.feature_reason),
    }
    let unresolved = d.unresolved();
    if !unresolved.is_empty() {
        let answered = unresolved.iter().filter(|t| !t.ran.is_empty()).count();
        eprintln!(
            "[titles] {}/{} index entries unresolved; disc code answers {answered}{}",
            unresolved.len(),
            d.titles.len(),
            if answered < unresolved.len() {
                " (--resolve runs it)"
            } else {
                ""
            }
        );
    }
    for o in &d.orphan_objects {
        eprintln!(
            "[titles] MovieObject #{} ({} cmds) plays {} unreached: {}",
            o.object,
            o.commands,
            o.playlists.len(),
            o.playlists.join(" ")
        );
    }
    if !d.unreferenced.is_empty() {
        // The NAMES are 167 of them on a real disc, which is a screen
        // of scrolling for a fact the count already carries.
        if cli.verbose {
            eprintln!(
                "[titles] {} playlist(s) no title reaches: {}",
                d.unreferenced.len(),
                d.unreferenced.join(", ")
            );
        } else {
            eprintln!(
                "[titles] {} playlist(s) no title reaches (-v lists them)",
                d.unreferenced.len()
            );
        }
    }

    // The protection layers, on the same screen as the titles they
    // explain. BD+ FIRST, because it is the one that makes a correctly
    // decrypted stream still not play -- and a person who reads a title
    // list without knowing that will blame the key ladder.
    eprintln!(
        "[titles] {}",
        ldb_disc::aacs_generation(&mut vol).describe()
    );
    match s_bdplus_present(&prot) {
        true => {
            eprintln!(
                "[titles] BD+ present ({} file(s)) -- streams need it to play",
                prot.bdplus.content_code.len()
            );
            if let Some(g) = &prot.bdplus.generation {
                eprintln!("[titles] BD+ {g}");
            }
        }
        false => eprintln!("[titles] no BD+ on this disc"),
    }
    for f in &prot.bdplus.content_code {
        eprintln!(
            "           BD+  {:<22} {:>10} B  sha1 {}",
            f.name, f.size, f.sha1
        );
    }
    eprintln!(
        "[titles] BD-J: {} object(s), {} jar(s), {} certificate(s)",
        prot.bdj.bdjo.len(),
        prot.bdj.jars.len(),
        prot.bdj.certificates.len()
    );
    if cli.verbose {
        for n in &prot.notes {
            eprintln!("[titles] {n}");
        }
    }

    // THE TITLE LIST a ripper should act on. Everything above is the
    // disc's own structure; this is the selection, and it reproduces
    // `makemkvcon info` exactly on the reference disc (19 for 19 --
    // crates/ldb-disc/tests/against_makemkv.rs asserts it).
    let mut parsed = std::collections::BTreeMap::new();
    for summary in &d.playlists {
        let path = format!("/BDMV/PLAYLIST/{}", summary.playlist);
        if let Ok(bytes) = ldb_disc::read_file(&mut vol, &path) {
            if let Some(m) = ldb_disc::mpls::parse(&bytes) {
                parsed.insert(summary.playlist.clone(), m);
            }
        }
    }
    // The CLIPINF layer. A clip is offered as a title only when its
    // application_type is 1 -- MakeMKV's own gate (FUN_006dbc00 at
    // 0x6dcf8d), and what omits the first-playback stream without any
    // special case for first playback.
    let mut clips = std::collections::BTreeMap::new();
    let mut clip_notes = Vec::new();
    for name in ldb_disc::list_names(&mut vol, "/BDMV/CLIPINF", &mut clip_notes) {
        if !name.to_ascii_lowercase().ends_with(".clpi") {
            continue;
        }
        let path = format!("/BDMV/CLIPINF/{name}");
        if let Ok(bytes) = ldb_disc::read_file(&mut vol, &path) {
            if let Some(c) = ldb_disc::clpi::parse(&bytes) {
                clips.insert(name.trim_end_matches(".clpi").to_string(), c);
            }
        }
    }
    eprintln!("[titles] {} CLIPINF file(s) read", clips.len());
    for n in &clip_notes {
        eprintln!("[titles] {n}");
    }
    // The segment map: the disc's HDMV navigation, a remembered BD-J run, and
    // the JAR harvest as a fallback -- `bdj_segment_map` owns the precedence.
    //
    // This used to be a hardcoded `SegmentMap::Absent` with a comment
    // saying the condition could not be evaluated -- written before
    // there was a BD-J runner, and left standing after there was one.
    // Consulted with `MovieObject.bdmv` it covers 166 of ALIEN's 167
    // playlists and matches 138 of MakeMKV's 143 titles; it is NOT a strict
    // subset (00601 is an extra), which is why the harvest is subordinate and
    // `segment_map_from_jars.rs` pins the direction.
    let map = bdj_segment_map(scan.as_ref(), &label);
    eprintln!("[titles] deciding with {}", map.explain());
    let mut selection = ldb_disc::titles::select(&parsed, &clips, &map);
    // The streams each title carries, from the CLIPINF already read. Done
    // BEFORE the length filter so a hidden row would still have been measured
    // if a caller ever asks for it, and cheap: no extra disc reads.
    for t in &mut selection.titles {
        if let ldb_disc::titles::Source::Playlist(name) = &t.source {
            if let Some(m) = parsed.get(name) {
                t.detail = Some(ldb_disc::title_streams(&m.clips(), &clips));
            }
        }
    }
    let hidden = apply_min_length(&mut selection, min_length);
    eprintln!("\n[titles] {} title(s) to rip", selection.titles.len());
    // Said here as well as in `rip`, and for the same reason: a title
    // missing from this list because of a filter must not look like a
    // title the disc does not have.
    if hidden > 0 {
        eprintln!(
            "[titles] {hidden} title(s) under {min_length}s hidden (--min-length 0 \
             shows them)"
        );
    }
    for (i, t) in selection.titles.iter().enumerate() {
        eprintln!(
            "  {i:>3}  {:<14} {:>9}  {:>5}",
            t.source.name(),
            t.duration,
            t.tag()
        );
    }
    // Counts by default; the per-item reason only when asked. Sixteen
    // copies of one sentence is scrolling, not information -- and the
    // full detail is always in --json.
    eprintln!(
        "[titles] dropped {} ({})  [{}]",
        selection.dropped.len(),
        selection.dropped_summary(),
        selection.decided_with
    );
    if cli.verbose {
        for d in &selection.dropped {
            eprintln!(
                "           {:<14} {:<14} {}",
                d.name,
                d.reason.short(),
                d.detail
            );
        }
    }

    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/titles/5", "disc_titles": d, "protections": prot,
            "selection": selection,
        }),
    );
    Ok(if d.playlists.is_empty() {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}

/// `test bdj`: the arm that has to PRODUCE the navigation tree (the `--from`
/// case returns in `run` before a drive is resolved), then run the disc's code.
fn cmd_test_bdj(
    cli: &Cli,
    ctx: Context,
    gated: &mut Gated<'_>,
    opts: &BdjOptions,
) -> Result<u8, CliError> {
    let from = &opts.from;
    // The `--from` case never reaches here (it returns above, before a
    // drive is resolved); this is the case that has to produce the tree.
    let root = match from {
        Some(d) => d.clone(),
        None => {
            let into = bdj_dir().ok_or_else(|| CliError::Usage("no cache directory".into()))?;
            let (mut vol, keys, _family) = open_disc_content(cli, gated, false, &KeyArgs::default())?;
            let label = vol.info.volume_identifier.clone();
            let root = into.join(ldb_disc::rip::disc_slug(&label));
            copy_navigation(&mut vol, &keys, &root)?;
            root
        }
    };
    run_bdj(cli, opts, &root, Some(ctx), true)
}

/// `test mobj`: disassemble the disc's HDMV navigation programs.
fn cmd_test_mobj(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    disasm: Option<u16>,
) -> Result<u8, CliError> {
    let (mut vol, _family) = open_disc_fs(gated)?;
    let bytes = ldb_disc::read_file(&mut vol, "/BDMV/MovieObject.bdmv")
        .map_err(|e| CliError::Failed(format!("/BDMV/MovieObject.bdmv: {e}")))?;
    let m = ldb_disc::mobj::parse(&bytes).ok_or_else(|| {
        CliError::Failed("/BDMV/MovieObject.bdmv does not carry the MOBJ magic".into())
    })?;
    eprintln!(
        "[mobj]   {} B, v{}, {} object(s); walk ended {:#x}, section {:#x}",
        bytes.len(),
        m.version,
        m.objects.len(),
        m.walked_to,
        m.section_end
    );
    for n in &m.notes {
        eprintln!("[mobj]   {n}");
    }
    for o in &m.objects {
        let r = m.resolve(o.id);
        let plays = if r.playlists.is_empty() {
            if r.runtime_chosen {
                "a playlist chosen at run time".to_string()
            } else {
                "nothing".to_string()
            }
        } else {
            r.playlist_files().join(" ")
        };
        eprintln!(
            "  object {:<4} {:>5} command(s)  plays {}{}",
            o.id,
            o.commands.len(),
            plays,
            if r.titles.is_empty() {
                String::new()
            } else {
                format!(
                    "; jumps to title(s) {}",
                    r.titles
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
    }
    if let Some(&id) = disasm.as_ref() {
        match m.get(id) {
            None => eprintln!("[mobj]   there is no movie object {id}"),
            Some(o) => {
                let blocks = o.block_starts();
                eprintln!(
                    "[mobj]   object {id}, {} command(s), {} basic block(s)",
                    o.commands.len(),
                    blocks.len()
                );
                for (i, c) in o.commands.iter().enumerate() {
                    eprintln!(
                        "  {}{i:5}  {}",
                        if blocks.contains(&i) { ">" } else { " " },
                        c.disassemble()
                    );
                }
            }
        }
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/mobj/1", "movie_objects": m,
        }),
    );
    Ok(exit::OK)
}

/// `extract`: copy a file or tree off the disc, decrypting what a key fits.
#[allow(clippy::too_many_arguments)]
fn cmd_extract(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    path: &str,
    out: &Option<PathBuf>,
    raw: bool,
    k: &KeyArgs,
    depth: usize,
) -> Result<u8, CliError> {
    // Derive rather than instruct: a command that is missing something
    // this tool can produce should produce it -- which is what
    // `open_disc_content` does before it opens anything.
    let (mut vol, keys, family) =
        open_disc_content(cli, gated, raw, k)?;
    describe_keys("extract", &keys);
    // Before a single content byte: is the drive giving us the disc?
    require_content_trust(&cli.key_context(), &mut vol, &keys)?;

    let entry = vol
        .resolve(path)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let started = std::time::Instant::now();
    let got = if entry.is_directory() {
        let into = out.clone().unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&into)
            .map_err(|e| CliError::Failed(format!("{}: {e}", into.display())))?;
        ldb_disc::extract::tree(&mut vol, path, &into, &keys, depth, |p| {
            eprintln!("[extract] {p}");
        })
        .map_err(CliError::Failed)?
    } else {
        let target = ldb_disc::extract::target_for(path, out.as_deref());
        let one = ldb_disc::extract::file(&mut vol, path, &target, &keys, |_, _| {})
            .map_err(CliError::Failed)?;
        let mut got = ldb_disc::extract::Extraction {
            bytes: one.bytes,
            ..Default::default()
        };
        got.files.push(one);
        got
    };
    report_extraction(&got);
    report_read("extract", got.bytes, started, family);
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/extract/1", "path": path, "extraction": got,
        }),
    );
    // A file that should have been decrypted and was not is not a crash,
    // but it is not a success either. `--raw` ciphertext was asked for.
    Ok(if got.undecrypted() > 0 || !got.failures.is_empty() {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}

/// `dump`: the WHOLE disc structure off, decrypting what can be decrypted.
fn cmd_dump(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    out: &PathBuf,
    path: &Option<String>,
    raw: bool,
    k: &KeyArgs,
) -> Result<u8, CliError> {
    let (mut vol, keys, family) =
        open_disc_content(cli, gated, raw, k)?;
    describe_keys("dump", &keys);
    // Before a single content byte: is the drive giving us the disc?
    require_content_trust(&cli.key_context(), &mut vol, &keys)?;

    // -- which ladder this disc needs ------------------------------
    //
    // A warning, not a refusal: a dump's product is the disc's
    // STRUCTURE -- playlists, clip info, the navigation programs -- and
    // every bit of that is plaintext on any disc. Only the streams
    // inside it come out as ciphertext, and saying so once is enough.
    let generation = ldb_disc::aacs_generation(&mut vol);
    eprintln!("[dump]   {}", generation.describe());
    if !generation.ladder_applies() {
        eprintln!("[dump]   navigation will be complete; streams stay ciphertext");
    }

    std::fs::create_dir_all(out)
        .map_err(|e| CliError::Failed(format!("{}: {e}", out.display())))?;

    // The whole disc means the structure a player needs, not just the
    // streams: /BDMV alone is missing the AACS files this project's own
    // key ladder reads back, and a copy you cannot re-derive a key from
    // is a copy you can only use once.
    //
    // Both disc families are listed rather than branched on, and roots
    // that are not present are skipped with a line saying so -- a DVD
    // has no /BDMV and a Blu-ray has no /VIDEO_TS, and one list that
    // covers both cannot fall out of step with a detector.
    let roots: Vec<String> = match path {
        Some(p) => vec![p.clone()],
        None => ["/BDMV", "/AACS", "/CERTIFICATE", "/VIDEO_TS", "/AUDIO_TS"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
    };
    let mut all = ldb_disc::extract::Extraction::default();
    let started = std::time::Instant::now();
    for root in &roots {
        if vol.resolve(root).is_err() {
            eprintln!("[dump]    {root} is not on this disc -- skipped");
            continue;
        }
        eprintln!("[dump]    {root}");
        let got = ldb_disc::extract::tree(&mut vol, root, out, &keys, 32, |p| {
            eprintln!("[dump]      {p}");
        })
        .map_err(CliError::Failed)?;
        all.bytes += got.bytes;
        all.directories += got.directories;
        all.files.extend(got.files);
        all.failures.extend(got.failures);
    }
    report_extraction(&all);
    report_read("dump", all.bytes, started, family);
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/dump/1", "roots": roots,
            "out": out.display().to_string(), "extraction": all,
        }),
    );
    Ok(if all.undecrypted() > 0 || !all.failures.is_empty() {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}

/// `test region`: the drive's region setting, and what changing it costs.
fn cmd_test_region(cli: &Cli, ctx: &Context, gated: &mut Gated<'_>) -> Result<u8, CliError> {
    let rpc =
        ldb_mmc::key::rpc_state(gated.drive()).map_err(|e| CliError::Failed(e.to_string()))?;
    eprintln!("[region] {}", rpc.describe());
    if rpc.scheme == 1 && rpc.type_code == 0 {
        for line in [
            "A drive with NO region set refuses CSS key exchange outright: the",
            "handshake completes, then the disc key and every title key come back",
            "0x6F/0x04 REGION MISMATCH. Playing a CSS DVD in this drive requires",
            "choosing a region, and that spends one of a fixed, non-renewable",
            "allowance the drive keeps in its own flash.",
        ] {
            eprintln!("[region] {line}");
        }
        eprintln!(
            "[region] {} user, {} vendor change(s) left",
            rpc.user_changes, rpc.vendor_resets
        );
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/region/1", "rpc": rpc,
            "region": rpc.region(),
        }),
    );
    Ok(exit::OK)
}

/// `test ake`: the AACS drive-host handshake, end to end, with the Volume ID
/// and its MAC as the proof the exchange was right.
fn cmd_test_ake(cli: &Cli, ctx: &Context, gated: &mut Gated<'_>) -> Result<u8, CliError> {
    // The host key pair FIRST, before a slot is taken: a missing or
    // mismatched pair is our problem, and taking one of the drive's
    // four authentication slots to discover it is rude and leaves the
    // slot wedged.
    let db = ldb_keystore::locate(cli.paths.store.as_deref())
        .ok()
        .and_then(|root| ldb_aacs::keydb::load(root.join("keydb.cfg")).ok())
        .ok_or_else(|| CliError::Usage("no keydb.cfg in the store".into()))?;
    let Some(hc) = db.host_certs.first() else {
        return Err(CliError::Usage(
            "no host certificate: keydb.cfg needs an HC line".into(),
        ));
    };
    let keys = ldb_aacs::ake::HostKeys {
        cert: &hc.cert,
        private_key: &hc.private_key,
    };
    if !keys.agree() {
        return Err(CliError::Failed(
            "HOST_PRIV_KEY does not match HOST_CERT".into(),
        ));
    }
    eprintln!("[ake]    host key pair agrees on the AACS curve");
    let ready = require_disc(gated)?;
    let session = ldb_aacs::ake::authenticate(ready.as_drive(), &keys)
        .map_err(|e| CliError::Failed(e.to_string()))?;
    for line in &session.log {
        eprintln!("[ake]    {line}");
    }
    if !session.drive_cert_verified {
        eprintln!("[ake]    the drive certificate was NOT checked against the AACS LA");
    }
    let vid = ldb_aacs::ake::read_volume_id(ready.as_drive(), &session);
    let answer = match &vid {
        Ok(v) => {
            eprintln!("[ake]    Volume ID (MAC verified): {}", ldb_disc::hex(v));
            serde_json::json!({ "volume_id": ldb_disc::hex(v), "mac_verified": true })
        }
        Err(e) => {
            eprintln!("[ake]    no Volume ID: {e}");
            serde_json::json!({ "volume_id": null, "why": e.to_string() })
        }
    };
    ldb_aacs::ake::close(ready.as_drive(), &session);
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/ake/1",
            "agid": session.agid,
            "drive_cert_verified": session.drive_cert_verified,
            "steps": session.log,
            "answer": answer,
        }),
    );
    Ok(if vid.is_ok() { exit::OK } else { exit::FAILED })
}

/// `test css`: what the DVD declares, and whether the drive will authenticate.
fn cmd_test_css(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    lba: Option<u32>,
) -> Result<u8, CliError> {
    let ready = require_disc(gated)?;
    // Reported before anything takes an AGID: this one command answers
    // "is it even a CSS disc" and a NO ends the story cheaply.
    let declared = ldb_disc::css::ProtectionDeclaration::read(ready);
    eprintln!("[css]    the disc declares {}", declared.describe());
    // The region state is reported FIRST because a mismatch makes every
    // later step fail in a way that does not name it: the drive answers
    // a title-key request with 0x6F/0x04 and nothing else explains why.
    let rpc = ldb_mmc::key::rpc_state(ready.as_drive()).ok();
    match &rpc {
        Some(r) => eprintln!("[css]    drive region: {}", r.describe()),
        None => eprintln!("[css]    drive region: the drive would not say"),
    }
    if !declared.worth_authenticating() {
        ctx.emit(
            cli.json,
            serde_json::json!({
                "schema": "ldb-disc/css/1", "declared": declared.describe(),
                "authenticated": false,
                "why": "the disc declares no copy protection",
            }),
        );
        return Ok(exit::OK);
    }
    let session =
        ldb_disc::css::CssSession::open(ready).map_err(|e| CliError::Failed(e.to_string()))?;
    for line in &session.log {
        eprintln!("[css]    {line}");
    }
    let disc_key = session.disc_key.map(|k| {
        serde_json::json!({
            "key": ldb_disc::hex(&k.key), "player_key": k.player, "position": k.position,
        })
    });
    match &session.disc_key {
        Some(k) => eprintln!("[css]    disc key   {}", ldb_disc::hex(&k.key)),
        None => eprintln!("[css]    disc key   NONE -- the block did not open"),
    }
    let at = lba.unwrap_or(0);
    let title = match session.title_key_at(ready, at) {
        Ok(Some(k)) => {
            eprintln!(
                "[css]    title key  {} (covering LBA {at})",
                ldb_disc::hex(&k)
            );
            Some(ldb_disc::hex(&k))
        }
        Ok(None) => {
            eprintln!("[css]    LBA {at} carries no copyright protection (CPM clear)");
            None
        }
        Err(e) => {
            eprintln!("[css]    title key at LBA {at}: {e}");
            None
        }
    };
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/css/1", "declared": declared.describe(),
            "authenticated": true,
            "variant": session.variant, "bus_key": ldb_disc::hex(&session.bus_key),
            "asf": session.asf, "rpc": rpc,
            "disc_key": disc_key, "title_key": title, "title_key_lba": at,
            "log": session.log,
        }),
    );
    session.close(ready);
    Ok(exit::OK)
}

/// `aacs`: inventory /AACS -- every file, its size and its digest, plus both
/// disc-id conventions.
fn cmd_aacs(cli: &Cli, ctx: &Context, gated: &mut Gated<'_>, path: &str) -> Result<u8, CliError> {
    let (mut vol, _family) = open_disc_fs(gated)?;
    let scan = ldb_disc::scan_aacs(&mut vol, path);
    for f in &scan.files {
        eprintln!(
            "  {:<22} {:>10} B  sha1 {}  {}",
            f.name,
            f.size,
            f.sha1,
            f.lba.map(|l| format!("LBA {l}")).unwrap_or_default()
        );
    }
    for n in &scan.notes {
        eprintln!("[aacs]   {n}");
    }
    let ids = ldb_disc::disc_ids(&mut vol);
    // BOTH conventions, named. Mixing them silently produces an id that
    // matches nothing.
    if let Some(id) = &ids.keydb_id {
        eprintln!("[aacs]   disc id (keydb, SHA1 of Unit_Key_RO.inf): {id}");
    }
    if let Some(id) = &ids.mkb_id {
        eprintln!("[aacs]   fixture id (SHA1 of MKB_RO.inf):          {id}");
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/aacs/1", "scan": scan, "ids": ids,
        }),
    );
    Ok(if scan.files.is_empty() {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}

pub(crate) fn build_keys(
    raw: bool,
    unit_key: Option<&str>,
    vuk: Option<&str>,
    no_hkd: bool,
) -> Result<ldb_disc::extract::Keys, CliError> {
    Ok(ldb_disc::extract::Keys {
        unit_key: unhex_arg(unit_key, "unit-key")?,
        vuk: unhex_arg(vuk, "vuk")?,
        stored: None,
        bus_rdks: Vec::new(),
        hkd: Vec::new(),
        no_hkd,
        decrypt: !raw,
    })
}

/// Parse a caller-supplied key argument, or explain it as a usage error.
///
/// Was the same closure written out twice (`build_keys`, `decrypt_in_place`);
/// one private function so the wording of the error cannot drift between them.
fn unhex_arg(s: Option<&str>, what: &str) -> Result<Option<Vec<u8>>, CliError> {
    match s {
        None => Ok(None),
        Some(v) => ldb_keystore::unhex(v)
            .map(Some)
            .map_err(|e| CliError::Usage(format!("--{what}: {e}"))),
    }
}

/// Does this disc carry BD+ content code?
///
/// A named predicate rather than `!x.is_empty()` inline, because "BD+ is
/// present" is a claim about the disc that other code will want to make the
/// same way.
fn s_bdplus_present(p: &ldb_disc::ProtectionSurvey) -> bool {
    !p.bdplus.content_code.is_empty()
}

/// `eng,spa,+6 (8)` — the first two languages, how many more, and the count.
///
/// ALIEN declares 8 audio and 16 subtitle languages; joined in full that is
/// seventy characters and it destroys every column after it. Shared by the
/// `titles` table and the `rip` chooser so the two cannot drift.
fn brief_langs(langs: &str, tracks: usize) -> String {
    if tracks == 0 {
        return String::new();
    }
    let all: Vec<&str> = langs.split(',').filter(|x| !x.is_empty()).collect();
    match all.len() {
        0 => format!("{tracks}x ?"),
        1..=2 => format!("{} ({tracks})", all.join(",")),
        _ => format!("{},+{} ({tracks})", all[..2].join(","), all.len() - 2),
    }
}

/// What this command has to open the disc with, and where it came from.
///
/// Ordered by SUBJECT, not by when each fact was learned: everything about the
/// disc first, then everything about the keys. The first version interleaved
/// them -- `[disc]`, `[rip]`, `[disc]`, `[rip]` -- because it printed in the
/// order the values happened to be read.
fn describe_keys(tag: &str, keys: &ldb_disc::extract::Keys) {
    if !keys.decrypt {
        say(tag, "--raw: content is written as it sits on the disc");
        return;
    }
    // -- what the DISC is ------------------------------------------------
    if let Some(v) = keys.stored.as_ref().and_then(|r| r.vid.as_ref()) {
        say("disc", format!("VID {v}"));
    }

    // -- what we have to open it with -------------------------------------
    let mut source: Vec<&str> = Vec::new();
    if keys.unit_key.is_some() {
        source.push("--unit-key");
    }
    if keys.vuk.is_some() {
        source.push("--vuk");
    }
    if keys.stored.is_some() {
        source.push("the keystore");
    }
    if !keys.hkd.is_empty() {
        source.push("MakeMKV's HKD cache");
    }
    if source.is_empty() {
        say(tag, "no key -- streams stay encrypted");
        return;
    }
    say(
        tag,
        format!(
            "keys from {}{}",
            source.join(", "),
            match keys.stored.as_ref().and_then(|r| r.verified) {
                Some(true) => " -- proved on this disc",
                Some(false) => " -- FAILED on this disc before",
                None => "",
            }
        ),
    );
    // The values themselves, one per line: three 32-character hex strings on
    // one line is 110 characters and unreadable.
    if let Some(r) = &keys.stored {
        if let Some(v) = &r.vuk {
            say(tag, format!("VUK {v}"));
        }
        for (i, k) in r.unit_keys.iter().enumerate() {
            say(tag, format!("CPS unit key {} {k}", i + 1));
        }
    }
    if let Some(v) = &keys.vuk {
        say(tag, format!("VUK {}", ldb_disc::hex(v)));
    }
    if let Some(k) = &keys.unit_key {
        say(tag, format!("CPS unit key {}", ldb_disc::hex(k)));
    }
}

/// Print an extraction, file by file, then the one line that matters.
fn report_extraction(got: &ldb_disc::extract::Extraction) {
    for f in &got.files {
        eprintln!("  {:>12}  {}", f.bytes, f.target);
        // Only the interesting payloads get a sentence: a plain file that copied
        // is not news, an undecryptable stream is.
        if !matches!(f.payload, ldb_disc::extract::Payload::Plain) {
            eprintln!("               {}", f.payload.explain());
        }
        if f.bytes != f.declared {
            eprintln!(
                "               SHORT: the disc declares {} byte(s)",
                f.declared
            );
        }
    }
    for why in &got.failures {
        eprintln!("  UNREADABLE   {why}");
    }
    eprintln!("[extract] {}", got.summary());
}

/// Decrypt `data` in place, or say precisely why it could not be.
///
/// Returns the key that was used and how many trailing bytes stayed ciphertext
/// because they were not a whole Aligned Unit.
///
/// # Why the keystore is consulted here and not in the library
///
/// [`ldb_disc::resolve_unit_key`] takes the stored record as an argument rather
/// than opening a store itself: the decision *which* store, and whether to use
/// one at all, is a command-line question. What the library owns is the part
/// that must not vary -- trying each candidate against the disc's own bytes.
fn decrypt_in_place<S: ldb_udf::SectorSource>(
    cli: &Cli,
    vol: &mut ldb_udf::UdfVolume<S>,
    path: &str,
    data: &mut Vec<u8>,
    unit_key: Option<&str>,
    vuk: Option<&str>,
    no_hkd: bool,
    // Unused as a value, mandatory as a parameter: it is the compile-time proof
    // that `ensure_unlocked_for_decrypt` ran before these bytes were read. See
    // [`Unlocked`] for why the rule is a type rather than a remembered call.
    _unlocked: &Unlocked,
) -> Result<(Option<ldb_disc::ExtractionKey>, usize), CliError> {
    let given_uk = unhex_arg(unit_key, "unit-key")?;
    let given_vuk = unhex_arg(vuk, "vuk")?;

    if data.len() < ldb_aacs::ALIGNED_UNIT {
        return Err(CliError::Usage(format!(
            "--decrypt needs at least one whole {}-byte Aligned Unit, and only {} bytes were \
             read (--limit too small, or the file is not AACS content)",
            ldb_aacs::ALIGNED_UNIT,
            data.len()
        )));
    }

    // The store is optional: an explicit key must work with no store at all.
    // Optional is not SILENT, though: a store that is not there yet is built
    // first (local sources, then the server after asking), and whatever the
    // attempt concluded is narrated.
    let store =
        ldb_ensure::ensure_reported(&ldb_ensure::Inputs::for_cli(&cli.paths, cli.yes, false))
            .and_then(|outcome| ldb_keystore::Store::open(outcome.root().to_path_buf()).ok());
    // The store-side ladder (own row, then cross-pressing unit keys) lives in
    // one place, shared with the rip path: `keys::stored_record_for`.
    let stored = crate::keys::stored_record_for(store.as_ref(), vol, true, "cat");
    if store.is_some() && stored.is_none() {
        eprintln!("[cat]    no keystore entry -- try `openldb vuk` or --vuk");
    }
    // LAST, and only if not refused: MakeMKV's clear cache, proved against this
    // file's own sample like every other candidate.
    let hkd: Vec<[u8; 16]> = if no_hkd {
        Vec::new()
    } else {
        store
            .as_ref()
            .map(|s| {
                s.clear_unit_keys()
                    .filter_map(|k| {
                        let bytes = ldb_keystore::unhex(&k.key).ok()?;
                        <[u8; 16]>::try_from(bytes.as_slice()).ok()
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    if !hkd.is_empty() {
        eprintln!(
            "[cat]    and {} clear CPS unit key(s) from MakeMKV's cache as the last candidate",
            hkd.len()
        );
    }

    // The sample MUST come from the file being extracted: a disc with several
    // CPS units has a different key per unit. And it must be an ENCRYPTED unit:
    // a stream may open with clear ones, which prove no key.
    let Some(sample) = data
        .chunks_exact(ldb_aacs::ALIGNED_UNIT)
        .find(|unit| ldb_aacs::unit_is_encrypted(unit))
        .map(<[u8]>::to_vec)
    else {
        eprintln!(
            "[cat]    none of the {} Aligned Unit(s) read is flagged encrypted -- nothing to \
             decrypt, the bytes are as the disc has them",
            data.len() / ldb_aacs::ALIGNED_UNIT
        );
        return Ok((None, data.len() % ldb_aacs::ALIGNED_UNIT));
    };
    let found = ldb_disc::resolve_unit_key(
        vol,
        given_uk.as_deref(),
        given_vuk.as_deref(),
        stored.as_ref(),
        &hkd,
        &sample,
        // `cat` has no bus-encryption plumbing yet: the AKE is acquired by the
        // rip/vuk paths when the evidence asks for it.
        &[],
    )
    .map_err(|e| CliError::Failed(e.to_string()))?;

    let Some(k) = found else {
        return Err(CliError::Failed(format!(
            "no available key decrypts {path}. Tried: {}. A key that does not decrypt would \
             write a file of noise, so nothing was written.",
            [
                given_uk.is_some().then_some("--unit-key"),
                given_vuk.is_some().then_some("--vuk"),
                stored.is_some().then_some("the keystore"),
                (!hkd.is_empty()).then_some("MakeMKV's HKD cache"),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
            .as_str()
            .to_string()
                + if given_uk.is_none()
                    && given_vuk.is_none()
                    && stored.is_none()
                    && hkd.is_empty()
                {
                    "nothing -- pass --vuk or --unit-key"
                } else {
                    ""
                }
        )));
    };
    eprintln!(
        "[cat]    key: {}{}",
        k.source.describe(),
        k.cps_unit
            .map(|i| format!(" (candidate #{})", i + 1))
            .unwrap_or_default()
    );
    eprintln!("[cat]    {}", k.verdict.reason);

    let (plain, tail) =
        ldb_aacs::decrypt_stream(&k.unit_key, data).map_err(|e| CliError::Failed(e.to_string()))?;
    if tail > 0 {
        eprintln!("[cat]    last {tail} B: partial Aligned Unit, left as ciphertext");
    }
    *data = plain;
    Ok((Some(k), tail))
}

/// The token, or a sentence saying why there is no disc to read.
fn require_disc<'a, 'd>(
    gated: &'a mut Gated<'d>,
) -> Result<&'a mut ldb_scsi::ReadyDrive<'d>, CliError> {
    match gated.ready() {
        Ok(r) => Ok(r),
        Err(why) => Err(CliError::Usage(format!(
            "{why} -- this command reads the DISC. Insert one, or pass --no-wait-medium to \
             ask anyway."
        ))),
    }
}

/// What kind of medium is loaded, for reporting read speed the way a drive is
/// labelled.
///
/// A failure here is not worth stopping for -- it only costs the `6.2x BD` half
/// of a progress line -- so it degrades to `Other`, which prints MB/s alone
/// rather than inventing a multiple of a reference speed that does not apply.
fn family_of(ready: &mut ldb_scsi::ReadyDrive<'_>) -> ldb_mmc::DiscFamily {
    ldb_mmc::current_profile(ready.as_drive())
        .map(|p| ldb_mmc::DiscFamily::from_profile(p.profile))
        .unwrap_or(ldb_mmc::DiscFamily::Other(0))
}

/// Say what a read achieved: how much, how long, and how fast in both units.
///
/// One implementation for `cat`, `extract` and `dump` so the three cannot report
/// throughput three different ways -- and because the thing being reported is
/// the same fact in all three: how fast this drive read this disc.
///
/// Silent on an empty read: "0.0 MB/s" for a command that read nothing is noise
/// dressed as a measurement.
fn report_read(tag: &str, bytes: u64, started: std::time::Instant, family: ldb_mmc::DiscFamily) {
    if bytes == 0 {
        return;
    }
    let secs = started.elapsed().as_secs_f64();
    // The tag is padded so this line sits in the same column as the command's
    // other output, whether the tag is `cat` or `extract`.
    eprintln!(
        "{:<9}read {} in {:.1}s -- {}",
        format!("[{tag}]"),
        ldb_mmc::human(bytes),
        secs,
        ldb_mmc::describe_rate(bytes, started.elapsed(), family)
    );
}

/// The volume type every disc command opens: the UDF reader over the
/// CSS-descrambling sector source, named once so every signature agrees.
type Volume<'a, 'd> = ldb_udf::UdfVolume<ldb_disc::css::CssSectors<'a, 'd>>;

/// Open the disc for FILESYSTEM work: no key ladder, and no keys to misuse.
///
/// `ls`, `aacs` and the object-code dumps read structures that are in the clear
/// on every disc, so running an AACS ladder for them would be pure cost — and on
/// a DVD it would offer to write vendor microcode to the drive for a Volume ID
/// that does not exist.
///
/// # Everything a command needs before it can read a disc
///
/// The order here is the one order that works, obtained together so it cannot
/// be assembled wrongly. This preamble was written out at ten call sites:
///
/// ```text
/// let mut keys = build_keys(raw, unit_key, vuk)?;   // sometimes
/// ensure_keys_for(&cli.key_context(), &mut gated, &mut keys)?;     // sometimes
/// let ready = require_disc(&mut gated)?;
/// let family = family_of(ready);                    // sometimes
/// let mut vol = open_volume(ready)?;
/// ```
///
/// and the ORDER of those lines is not a style choice, it is a borrow-checker
/// fact with a reason behind it: [`ensure_keys_for`] needs the **drive**, and it
/// may open its own volumes to reach the disc's MKB, so it cannot run while a
/// command's own volume is alive. That rule was recorded as a comment, repeated
/// at several of the sites — *"Keys FIRST when the disc's own code is to be run
/// … so settling them after the volume is open does not compile"*.
///
/// A comment is what the eleventh command forgets. Here the order is the
/// function body, written once.
///
/// # Why two entry points and not one with a flag
///
/// [`open_disc_fs`] returns no keys **by type**, and [`open_disc_content`]
/// returns them unwrapped. A single function with an `Option` would hand every
/// content command an `Option<Keys>` it must unwrap, which is a runtime
/// assertion standing in for something the caller already knows — the project's
/// standing preference is the other way round. Both delegate to one body, so
/// there is still exactly one implementation of the order.
///
/// # Not usable from `ensure_keys_for`
///
/// [`ensure_keys_for`] opens volumes of its own (three of them), and it is what
/// this calls — so it must keep using [`require_disc`] and [`open_volume`]
/// directly. That is not an oversight; making it use this would be infinite
/// recursion.
fn open_disc_fs<'a, 'd>(
    gated: &'a mut Gated<'d>,
) -> Result<(Volume<'a, 'd>, ldb_mmc::DiscFamily), CliError> {
    let ready = require_disc(gated)?;
    // Before the volume takes `ready`: the volume holds it for its whole life.
    let family = family_of(ready);
    Ok((open_volume(ready)?, family))
}

/// Open the disc for CONTENT: settle the keys first, then the volume.
///
/// Returns the keys unwrapped, because asking for content and getting
/// `Option<Keys>` would only move the question to the caller.
fn open_disc_content<'a, 'd>(
    cli: &Cli,
    gated: &'a mut Gated<'d>,
    raw: bool,
    k: &KeyArgs,
) -> Result<(Volume<'a, 'd>, ldb_disc::extract::Keys, ldb_mmc::DiscFamily), CliError> {
    // FIRST, while nothing else is borrowing the drive. See the type comment.
    let mut keys = build_keys(raw, k.unit_key.as_deref(), k.vuk.as_deref(), k.no_hkd)?;
    ensure_keys_for(&cli.key_context(), gated, &mut keys)?;
    let (vol, family) = open_disc_fs(gated)?;
    Ok((vol, keys, family))
}

/// The volume, read through a source that descrambles CSS when the disc needs it.
///
/// # Why the CSS handshake happens HERE and not in each command
///
/// On a DVD, CSS is not a decryption step layered over readable bytes — a
/// compliant drive **refuses to return scrambled sectors at all** until the
/// host has authenticated. So it is not optional and not deferrable: without
/// it, `ls` works (the filesystem is in the clear) and `cat` on a VOB fails
/// with `5/6F/03` three layers down, which reads like a broken disc.
///
/// Doing it in the one function every command already calls means DVD support
/// arrives everywhere at once — `ls`, `cat`, `extract`, `dump`, `rip`,
/// `titles` — with no per-command flag and no second code path to drift.
///
/// The order is chosen to spend the least: the copyright structure needs no
/// authentication slot, so a disc that turns out to be unprotected never takes
/// one. Failure is **never fatal**: a drive that will not authenticate still
/// reads the filesystem, and saying so beats refusing to open the disc.
/// Name the disc, once, however many volumes a command opens.
///
/// # Why this needs a memory
///
/// Putting the line in `open_volume` is right -- every command that touches a
/// disc goes through there, so no call site has to remember. But `ensure_keys_for`
/// opens three volumes of its own before the command opens the one it will use,
/// and the line came out three times. Reported by the user: *"its repeated"*.
///
/// So it announces on CHANGE rather than on call. Suppressing repeats outright
/// would be the wrong rule: a command can legitimately see a different medium
/// (an eject and reload between phases), and silently keeping the first name
/// would then be a lie rather than merely noise.
fn announce_volume(info: &ldb_udf::VolumeInfo) {
    static LAST: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let label = info.volume_identifier.trim().to_string();
    let name = if label.is_empty() {
        "unnamed volume".to_string()
    } else {
        format!("\"{label}\"")
    };
    let line = format!("[disc]   volume {name} (UDF {})", info.udf_revision);
    // A poisoned lock is not a reason to lose the disc's name.
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last.as_deref() != Some(line.as_str()) {
        eprintln!("{line}");
        *last = Some(line);
    }
}

fn open_volume<'a, 'd>(
    ready: &'a mut ldb_scsi::ReadyDrive<'d>,
) -> Result<ldb_udf::UdfVolume<ldb_disc::css::CssSectors<'a, 'd>>, CliError> {
    let session = css_session_if_needed(ready);
    ldb_udf::UdfVolume::open(ldb_disc::css::CssSectors::new(
        ldb_mmc::DriveSectors::new(ready, 2048),
        session,
    ))
    // `{e}{explain}` rather than `{e}`: this is the exact failure this
    // function's header describes -- without a CSS session a content read
    // "fails with 5/6F/03 three layers down, which reads like a broken disc".
    // It no longer has to read like one.
    .map_err(|e| CliError::Failed(format!("{e}{}", e.explain())))
    .inspect(|v| announce_volume(&v.info))
}

/// Authenticate for CSS if, and only if, this disc says it is CSS-scrambled.
///
/// Every branch narrates itself, because the three ways this ends -- not a CSS
/// disc, authenticated, refused -- produce very different later behaviour and a
/// silent one would be indistinguishable from the others.
fn css_session_if_needed(
    ready: &mut ldb_scsi::ReadyDrive<'_>,
) -> Option<ldb_disc::css::CssSession> {
    // Only DVDs have CSS. Asking a Blu-ray drive for a DVD structure costs a
    // refusal on every single command, so the profile decides first.
    let profile = ldb_mmc::current_profile(ready.as_drive()).ok()?;
    if ldb_mmc::DiscFamily::from_profile(profile.profile) != ldb_mmc::DiscFamily::Dvd {
        return None;
    }
    let declared = ldb_disc::css::ProtectionDeclaration::read(ready);
    if !declared.worth_authenticating() {
        eprintln!(
            "[css]    the disc declares {} -- nothing to descramble",
            declared.describe()
        );
        return None;
    }
    eprintln!("[css]    the disc declares {}", declared.describe());
    match ldb_disc::css::CssSession::open(ready) {
        Ok(s) => {
            for line in &s.log {
                eprintln!("[css]    {line}");
            }
            match s.disc_key {
                Some(k) => eprintln!("[css]    disc key {}", ldb_disc::hex(&k.key)),
                None => eprintln!("[css]    no disc key -- sectors readable but not descrambled"),
            }
            Some(s)
        }
        Err(e) => {
            eprintln!("[css]    authentication FAILED: {e}");
            eprintln!("[css]    the filesystem is still readable; scrambled sectors are not");
            None
        }
    }
}

fn row<S: ldb_udf::SectorSource>(
    path: &str,
    child: &ldb_udf::DirEntry,
    sub: &ldb_udf::FileEntry,
    vol: &ldb_udf::UdfVolume<S>,
) -> serde_json::Value {
    serde_json::json!({
        "path": path,
        "name": child.name,
        "kind": if sub.is_directory() { "dir" } else { "file" },
        "size": sub.information_length,
        "lba": sub.ads.first().and_then(|a| vol.to_lba(a.partition, a.block)),
        "hidden": child.is_hidden,
    })
}

/// Copy the disc's NAVIGATION structure — never its streams.
///
/// # Why it is named subtree by subtree
///
/// The first version copied `"/BDMV"`, which **contains `/BDMV/STREAM`**, so it
/// began copying every `.m2ts` on the disc: measured on ALIEN, 188 MB written in
/// under a minute, heading for 100 GB, to answer a question that needs none of
/// it. Naming the subtrees makes the exclusion structural rather than something
/// a reader has to notice.
///
/// The disc's Java decides what to play from the navigation data and its own
/// JARs. It may then try to OPEN a stream in order to play it, and will fail —
/// by which point the selection this exists to record has already been made.
fn copy_navigation<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    root: &std::path::Path,
) -> Result<(), CliError> {
    const WANTED: &[&str] = &[
        "/BDMV/PLAYLIST",
        "/BDMV/CLIPINF",
        "/BDMV/BDJO",
        "/BDMV/JAR",
        "/BDMV/AUXDATA",
        "/BDMV/META",
        "/CERTIFICATE",
    ];
    // The marker is written LAST: a copy interrupted half-way has index.bdmv
    // but not its JARs, and reusing it would fail inside the disc's own Java.
    let complete = root.join(".copy-complete");
    if complete.is_file() {
        eprintln!("[bdj]    using the structure already at {}", root.display());
        return Ok(());
    }
    eprintln!(
        "[bdj]    copying the navigation structure to {}",
        root.display()
    );
    std::fs::create_dir_all(root.join("BDMV"))
        .map_err(|e| CliError::Failed(format!("{}: {e}", root.display())))?;
    let mut files = 0usize;
    for name in ["index.bdmv", "MovieObject.bdmv"] {
        ldb_disc::extract::file(
            vol,
            &format!("/BDMV/{name}"),
            &root.join("BDMV").join(name),
            keys,
            |_, _| {},
        )
        .map_err(CliError::Failed)?;
        files += 1;
    }
    // What did not come across. A copy with holes must not be marked complete:
    // it would be reused on every later run and fail inside the disc's own Java.
    let mut missed: Vec<String> = Vec::new();
    for dir in WANTED {
        // A disc without AUXDATA or META is normal, so an ABSENT subtree is
        // skipped -- which is a different thing from one that failed to copy.
        if vol.resolve(dir).is_err() {
            continue;
        }
        //
        // `into` is the PARENT, because `tree` appends the source's own
        // basename. Passing the full destination produced `BDMV/BDJO/BDJO/…`
        // for every subtree -- and the JVM then found no BDJO, no PLAYLIST and
        // no JAR, which is why all 91 BD-J titles reported nothing. The disc
        // was there; it was one directory deeper than the disc's own code looks.
        let into = root
            .join(dir.trim_start_matches('/'))
            .parent()
            .expect("every WANTED path has a parent")
            .to_path_buf();
        // Narrated per subtree. This is the slow, silent part of `--resolve`:
        // pulling a disc's JAR tree off optical media is tens of seconds during
        // which nothing was printed at all, which is indistinguishable from a
        // hang -- the same complaint the playlist read already answers. `-v`
        // names each file; the default says which subtree and how many.
        eprint!("[bdj]    {dir} ... ");
        let _ = std::io::Write::flush(&mut std::io::stderr());
        match ldb_disc::extract::tree(vol, dir, &into, keys, 16, |_| {}) {
            Ok(got) => {
                eprintln!("{} file(s)", got.files.len());
                files += got.files.len();
                missed.extend(got.failures);
            }
            Err(e) => {
                eprintln!("{e}");
                missed.push(format!("{dir}: {e}"));
            }
        }
    }
    eprintln!("[bdj]    {files} file(s), no streams");
    if missed.is_empty() {
        std::fs::write(&complete, b"")
            .map_err(|e| CliError::Failed(format!("{}: {e}", complete.display())))?;
    } else {
        for why in &missed {
            eprintln!("[bdj]    NOT COPIED: {why}");
        }
        eprintln!(
            "[bdj]    {} item(s) missing, so this copy is not marked complete and will be \
             made again next time",
            missed.len()
        );
    }
    Ok(())
}

/// MakeMKV's own default minimum title length, in seconds.
///
/// Its `minlength` setting, and the reason a disc with 149 "titles" is really
/// a disc with a handful: the rest are logos, warnings, transitions and the
/// decoys that playlist obfuscation scatters about.
pub const DEFAULT_MIN_LENGTH: u64 = 120;

/// Drop titles shorter than `min` seconds, and say how many went.
///
/// # Why this is one function and not two filters
///
/// `titles` and `rip` MUST agree: a number read from one has to rip the same
/// thing in the other, and two copies of a length test agree only until
/// someone edits one. So both call this, on the same `Selection`, before
/// either of them numbers anything.
fn apply_min_length(selection: &mut ldb_disc::titles::Selection, min: u64) -> usize {
    if min == 0 {
        selection.hidden_under_min_length = 0;
        return 0;
    }
    let before = selection.titles.len();
    selection.titles.retain(|t| t.seconds >= min as f64);
    let hidden = before - selection.titles.len();
    selection.hidden_under_min_length = hidden;
    hidden
}

/// Drop DVD titles shorter than `min` seconds, keeping the UNRESOLVED ones.
///
/// An unresolved title's `duration_ms` is `0` because NOTHING resolved, not
/// because the title is short. Filtering it out hid the only row that says why
/// the disc's own table did not resolve — and made `titles` disagree with
/// `rip`, whose prompt keeps it. Both paths call this, so the numbers and the
/// rows agree by construction.
fn retain_dvd_titles(survey: &mut ldb_disc::dvd::DvdSurvey, min: u64) -> usize {
    if min == 0 {
        return 0;
    }
    let before = survey.titles.len();
    survey
        .titles
        .retain(|t| t.unresolved.is_some() || t.duration_ms / 1000 >= min);
    before - survey.titles.len()
}

/// Apply the DVD filter, then read the feature off the RESULT.
///
/// `titles` and `rip` must name the same feature for the same survey and
/// `--min-length`. Capturing it before the filter let `titles` name a title
/// whose row (and whose JSON `feature`) the filter had just removed, while
/// `rip`'s fallback — read after the same filter — named nothing. Doing both
/// in one call keeps the order from drifting.
fn filtered_dvd_feature(
    survey: &mut ldb_disc::dvd::DvdSurvey,
    min: u64,
) -> (usize, Option<ldb_disc::dvd::DvdTitle>) {
    let hidden = retain_dvd_titles(survey, min);
    (hidden, survey.feature().cloned())
}

/// `titles` for a DVD-Video disc.
///
/// The Blu-ray listing has two halves — what `index.bdmv` declares, and what
/// the playlists measure — because on a Blu-ray those can disagree and the
/// disagreement is the interesting part. A DVD has one table: `TT_SRPT` names
/// the titles and each resolves to exactly one program chain. So the listing is
/// one table too, and pretending otherwise would be decoration.
fn titles_dvd<S: ldb_udf::SectorSource>(
    cli: &Cli,
    ctx: &Context,
    vol: &mut ldb_udf::UdfVolume<S>,
    min_length: u64,
) -> Result<u8, CliError> {
    let mut survey = ldb_disc::dvd::survey(vol)
        .ok_or_else(|| CliError::Failed("VIDEO_TS.IFO is not a video manager".into()))?;
    // The same filter the Blu-ray branch applies, and the same one `rip` uses.
    // It used to be skipped here because this path returns before the common
    // filter runs, so a DVD's menus and trailers were listed beside the feature
    // no matter what `--min-length` said. The FEATURE is read off the FILTERED
    // listing, exactly as `rip`'s default is: a feature whose row the filter
    // removed cannot be the feature the listing names. UNRESOLVED rows survive
    // the filter -- their length is unknown, and the row is the only place the
    // reason is printed. With `--min-length 0` nothing is filtered, so the
    // longest resolved title is still the feature.
    let (hidden, feature) = filtered_dvd_feature(&mut survey, min_length);
    eprintln!(
        "[titles] DVD-Video {}.{}, {} title set(s), provider {:?}",
        survey.specification_version >> 4,
        survey.specification_version & 0x0f,
        survey.title_sets,
        survey.provider
    );
    eprintln!(
        "  {:<6} {:<5} {:>9} {:>6} {:>7} {:>9} {:>5} {:>5}  angles",
        "title", "vts", "playtime", "chaps", "sectors", "size", "audio", "subs"
    );
    for t in &survey.titles {
        if let Some(why) = &t.unresolved {
            eprintln!("  {:<6} {:<5} UNRESOLVED -- {why}", t.title, t.title_set);
            continue;
        }
        eprintln!(
            "  {:<6} {:<5} {:>9} {:>6} {:>7} {:>9} {:>5} {:>5}  {}{}",
            t.title,
            t.title_set,
            t.duration,
            t.chapters,
            t.sectors,
            ldb_mmc::human(t.bytes),
            t.audio_streams,
            t.subpicture_streams,
            t.angles,
            if feature.as_ref().map(|f| f.title) == Some(t.title) {
                "   <== FEATURE"
            } else {
                ""
            },
        );
    }
    if cli.verbose {
        for t in &survey.titles {
            eprintln!("[titles] title {} cells:", t.title);
            for (i, c) in t.cells.iter().enumerate() {
                eprintln!(
                    "  {:>4}  sectors {:>8}..{:<8} {:>9}  vob {:>3} cell {:>3}{}",
                    i + 1,
                    c.first_sector,
                    c.last_sector,
                    c.duration.hms(),
                    c.vob_id,
                    c.cell_id,
                    if c.in_default_angle() {
                        ""
                    } else {
                        "   (other angle -- not ripped)"
                    },
                );
            }
        }
    }
    if hidden > 0 {
        eprintln!(
            "[titles] {hidden} title(s) under {min_length}s hidden (--min-length 0 \
             shows them)"
        );
    }
    match &feature {
        Some(f) => eprintln!(
            "[titles] feature = title {} ({}), the longest resolved",
            f.title, f.duration
        ),
        // Every resolved title was under the cut; the rows above are the
        // unresolved ones the filter keeps. Saying "nothing resolved" here
        // would contradict a survey whose title DID resolve.
        None if hidden > 0 => eprintln!(
            "[titles] no title at least {min_length}s resolves; the long ones are \
             hidden (--min-length 0 shows them)"
        ),
        None => eprintln!("[titles] no title resolved to a program chain"),
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/titles-dvd/1",
            "survey": survey,
            "feature": feature.as_ref().map(|f| f.title),
        }),
    );
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldb_disc::dvd::{DvdSurvey, DvdTitle};

    fn title(n: u16, duration_ms: u64, unresolved: Option<&str>) -> DvdTitle {
        DvdTitle {
            title: n,
            title_set: 1,
            title_in_set: 1,
            angles: 1,
            chapters: 1,
            duration_ms,
            duration: "--:--:--".into(),
            audio_streams: 0,
            subpicture_streams: 0,
            sectors: 0,
            bytes: 0,
            cells: Vec::new(),
            tracks: Vec::new(),
            unresolved: unresolved.map(str::to_string),
        }
    }

    /// One short title, one that did not resolve, and the feature.
    fn survey() -> DvdSurvey {
        DvdSurvey {
            provider: "test".into(),
            specification_version: 0x10,
            title_sets: 1,
            titles: vec![
                title(1, 30_000, None),
                title(2, 0, Some("VTS_01_0.IFO is missing or unreadable")),
                title(3, 600_000, None),
            ],
        }
    }

    /// An unresolved title's length is UNKNOWN (0), not short. Filtering it out
    /// hid the only row that says why the disc's table did not resolve.
    #[test]
    fn dvd_min_length_keeps_an_unresolved_title() {
        let mut s = survey();
        let hidden = retain_dvd_titles(&mut s, 120);
        assert_eq!(
            hidden, 1,
            "only the 30-second resolved title is under the cut"
        );
        let numbers: Vec<u16> = s.titles.iter().map(|t| t.title).collect();
        assert_eq!(numbers, vec![2, 3]);
        assert!(
            s.titles[0].unresolved.is_some(),
            "the row that explains the broken title must survive the filter"
        );
    }

    /// `rip --min-length` and `titles --min-length` share one filter. The
    /// prompt must not show the short title, must keep the unresolved one, and
    /// the default must be the longest title STILL LISTED.
    #[test]
    fn dvd_rip_prompt_uses_the_same_min_length_filter() {
        let mut s = survey();
        let (rows, fallback, hidden) = crate::ripping::dvd_prompt(&mut s, 120);
        assert_eq!(hidden, 1);
        let numbers: Vec<usize> = rows.iter().map(|r| r.number).collect();
        assert_eq!(
            numbers,
            vec![2, 3],
            "the 30-second title is not in the prompt"
        );
        assert!(
            rows.iter().any(|r| r.note.starts_with("UNRESOLVED")),
            "the unresolved row is in the prompt, as it is in `titles`"
        );
        assert_eq!(
            fallback.titles,
            vec![3],
            "the default is the longest title still listed"
        );
    }

    /// When every resolved title is under the cut, there is no feature to
    /// default to. Naming the filtered-out longest title would make the
    /// fallback rip a title the prompt never showed.
    #[test]
    fn dvd_rip_fallback_never_names_a_filtered_out_title() {
        let mut s = survey();
        s.titles.retain(|t| t.title != 3); // 30 s resolved + the unresolved row
        let (rows, fallback, _) = crate::ripping::dvd_prompt(&mut s, 120);
        assert_eq!(rows.iter().map(|r| r.number).collect::<Vec<_>>(), vec![2]);
        assert!(
            fallback.titles.is_empty(),
            "no default: nothing resolved is long enough"
        );
        assert!(
            fallback.because.contains("no title at least 120s resolves"),
            "the title DID resolve, it is just under the cut: {}",
            fallback.because
        );
    }

    /// The feature the listing names is read off the FILTERED survey, the same
    /// way `rip`'s default is. When every resolved title is under the cut,
    /// naming the discarded longest title would print a FEATURE marker for a
    /// row (and a JSON `feature`) the listing does not contain.
    #[test]
    fn dvd_titles_feature_is_absent_when_every_resolved_title_is_short() {
        let mut s = survey();
        s.titles.retain(|t| t.title != 3); // 30 s resolved + the unresolved row
        let (hidden, feature) = filtered_dvd_feature(&mut s, 120);
        assert_eq!(hidden, 1, "the 30-second resolved title is under the cut");
        assert!(
            feature.is_none(),
            "no title in the filtered listing can be the feature"
        );
        assert_eq!(
            s.titles.iter().map(|t| t.title).collect::<Vec<_>>(),
            vec![2],
            "only the unresolved row survives"
        );
    }

    /// With no filter there is nothing to remove, so the longest resolved
    /// title is still the feature -- `--min-length 0` must keep showing it.
    #[test]
    fn dvd_titles_feature_is_the_longest_resolved_at_min_length_zero() {
        let mut s = survey();
        let (hidden, feature) = filtered_dvd_feature(&mut s, 0);
        assert_eq!(hidden, 0);
        assert_eq!(feature.map(|f| f.title), Some(3));
        assert_eq!(s.titles.len(), 3, "no row is hidden");
    }

    /// The empty fallback is only half of it: `rip`'s final error must name the
    /// filter as the reason, not claim that nothing resolved at all.
    #[test]
    fn dvd_rip_reports_the_min_length_when_nothing_is_left_to_rip() {
        let mut s = survey();
        s.titles.retain(|t| t.title != 3);
        let (rows, fallback, _) = crate::ripping::dvd_prompt(&mut s, 120);
        // The decision `rip_dvd` makes for a pipeline / `--yes`: the fallback
        // applies, and with no feature that is an empty selection.
        let chosen = ldb_cli::choose::choose(&rows, &[], fallback, true)
            .expect("choose answers with the fallback");
        assert!(
            matches!(&chosen, ldb_cli::Chosen::Titles(t) if t.is_empty()),
            "nothing may be chosen when every resolved title is under the cut"
        );
        let why = crate::ripping::no_dvd_title_error(120).to_string();
        assert!(why.contains("no title at least 120s resolves"), "{why}");
        assert!(why.contains("--min-length 0"), "{why}");
        assert_eq!(
            crate::ripping::no_dvd_title_error(0).to_string(),
            "no title resolved to a program chain",
            "with no filter, that sentence is the true one"
        );
    }
}
