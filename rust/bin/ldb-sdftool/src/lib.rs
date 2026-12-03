//! `sdftool` — `makemkvcon f`, the SDF drive tool, as a command.
//!
//! All behaviour lives in `ldb-libredrive::sdftool`; this crate only parses
//! arguments and formats output (the workspace's layout rule).
//!
//! The command vocabulary (`help`, `dump`, `flash`, ...) is **declared by the
//! drive's own record**, not by this tool — `openldb sdftool help` asks the
//! record what exists. Everything state-changing runs dry by default:
//! `--allow-write` is the only way a `rawflash` reaches a drive, and nobody
//! should flash a drive by accident.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use ldb_cli::{exit, resolve, CliError, DriveArgs, PathArgs};
use ldb_libredrive::sdftool::{run_tool, ToolHost};

/// `makemkvcon f`'s arguments: which record, which inputs, and what command.
#[derive(Parser, Debug)]
#[command(
    name = "sdftool",
    about = "Run a drive-tool command from the SDF record -- makemkvcon's own `f`"
)]
pub struct Cli {
    /// The dataset and store locations.
    #[command(flatten)]
    pub paths: PathArgs,

    /// Which drive to talk to (or which transcript to replay).
    #[command(flatten)]
    pub drive: DriveArgs,

    /// Which drive-tool record to open, by name (the -t of the original).
    #[arg(
        short = 't',
        long = "sdf-type",
        value_name = "NAME",
        default_value = "auto"
    )]
    pub sdf_type: String,

    /// An input file, in slot order. Repeatable: the first -i is item #0.
    #[arg(short = 'i', long = "in", value_name = "PATH")]
    pub inputs: Vec<PathBuf>,

    /// Directory to save whatever the command produces.
    #[arg(short = 'o', long = "out", value_name = "DIR")]
    pub outdir: Option<PathBuf>,

    /// Answer yes to the record's questions. WITHOUT this, a question nobody
    /// can answer is declined -- and some of them guard a firmware flash.
    #[arg(long)]
    pub all_yes: bool,

    /// Let the command issue state-changing SCSI. WITHOUT this every write is
    /// intercepted and refused, read-only SCSI still reaches the drive.
    #[arg(long)]
    pub allow_write: bool,

    /// Print every VM host call.
    #[arg(long)]
    pub trace: bool,

    /// The drive-tool command and its parameters, e.g. `help`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

/// `verbose` is a caller-supplied level (the multicall parent owns the
/// `--verbose` flag), not a flag of this Cli — two spellings of one verbosity
/// is exactly the drift the single front end exists to avoid.
///
/// Failures go through [`CliError::report`] like every other command in the
/// workspace: `[usage]`/`[fail]` with the shared exit codes. This used to be a
/// private `sdftool: …` style with ad-hoc `ExitCode::from(2/3/1)` — the same
/// defect `ldb-sdf` was cured of, in the same way.
pub fn main_with(cli: Cli, verbose: u32) -> ExitCode {
    match run(&cli, verbose) {
        Ok(code) => ExitCode::from(code),
        Err(e) => ExitCode::from(e.report()),
    }
}

fn run(cli: &Cli, verbose: u32) -> Result<u8, CliError> {
    if cli.command.is_empty() {
        return Err(CliError::Usage("missing command (try `help`)".into()));
    }

    let located = ldb_openldb::locate_dataset(cli.paths.dataset.as_deref())
        .map_err(|e| CliError::Usage(e.to_string()))?;
    eprintln!("[sdf]   {}", located.describe());
    let sdf = ldb_openldb::load_sdf(&located.path)
        .map_err(|e| CliError::Failed(format!("{}: {e}", located.path.display())))?;

    let mut resolved = resolve(&cli.drive).map_err(|e| CliError::Usage(e.to_string()))?;
    let drive = resolved.as_drive();

    let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
    for path in &cli.inputs {
        let data = std::fs::read(path)
            .map_err(|e| CliError::Failed(format!("cannot read {}: {e}", path.display())))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        inputs.push((name, data));
    }

    let mut host = ToolHost::new(&inputs, cli.all_yes, verbose);
    let mut trace_fn = |msg: &str| println!("[vm] {msg}");
    let trace = cli.trace.then_some(&mut trace_fn as &mut dyn FnMut(&str));

    let run = run_tool(
        &sdf,
        drive,
        &cli.sdf_type,
        &cli.command,
        &mut host,
        cli.allow_write,
        trace,
    )
    .map_err(|e| CliError::Failed(e.to_string()))?;

    // The console, replayed in order — the tool's real output.
    for line in &host.lines {
        println!("{line}");
    }
    if !host.statuses.is_empty() && verbose > 0 {
        for (text, code) in &host.statuses {
            eprintln!("[status] code=0x{code:x} {}", text.as_deref().unwrap_or(""));
        }
    }
    eprintln!(
        "[tool]  record #{}{} -- code 0x{:08x}, {} SCSI exchange(s)",
        run.tool_index,
        run.drive_index
            .map(|i| format!(" (drive-specific #{i})"))
            .unwrap_or_default(),
        run.code,
        run.commands.len() + run.drive_commands.len()
    );

    // A dry run must never look like the write happened. The wrapper returned
    // a synthetic GOOD so the record could keep running; say which commands
    // never reached the drive and how to send them.
    if !run.intercepted.is_empty() {
        for w in &run.intercepted {
            eprintln!(
                "[dry-run] INTERCEPTED write, NOT sent to drive: opcode 0x{:02x} cdb={} out={}B",
                w.opcode,
                w.cdb,
                w.data_out.len() / 2
            );
        }
        eprintln!(
            "[dry-run] {} write(s) intercepted and withheld; re-run with --allow-write to send them",
            run.intercepted.len()
        );
    }

    // Everything a command created, saved or reported.
    for (slot, item) in host.created() {
        match &cli.outdir {
            Some(dir) => {
                let path = dir.join(&item.name);
                match std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&path, &item.data)) {
                    Ok(()) => eprintln!(
                        "[out]   #{slot} -> {} ({} B)",
                        path.display(),
                        item.data.len()
                    ),
                    Err(e) => eprintln!("[out]   #{slot}: cannot save: {e}"),
                }
            }
            None => {
                eprintln!(
                    "[item]  #{slot} {} ({} B) -- discarded, pass -o to save",
                    item.name,
                    item.data.len()
                );
            }
        }
    }

    Ok(if run.code != 0 {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}
