//! `ldb-wbgen`: regenerate `ldb-wb`'s ANF-reduced tables from `makemkvcon`.
//!
//! All extraction, reduction and verification lives in the `ldb-wbgen`
//! library; this binary parses arguments and formats the report.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "ldb-wbgen",
    version,
    about = "Regenerate ldb-wb's ANF-reduced whitebox tables from a makemkvcon binary",
    long_about = "Regenerate ldb-wb's ANF-reduced whitebox tables from a makemkvcon binary.

The 24 lookup tables and the two byte blobs are read from the binary's .rodata
at the pinned 1.18.4 addresses, reduced over each table's live index cube, and
expanded back through the inverse Mobius transform for an exhaustive round-trip
check. The generated tables.rs is byte-for-byte the file the historical Python
generator produced.

Default action: write the generated tables.rs to stdout (diagnostics go to
stderr). Use --pack to write the runtime cache pack that ldb-wb loads at first
use, --out to write tables.rs for development, or --check --against FILE to
verify a known-good copy.

Examples:
  ldb-wbgen makemkv/1.18.4/bin/makemkvcon --pack ~/.cache/openldb/whitebox-tables-v1.bin
  ldb-wbgen makemkv/1.18.4/bin/makemkvcon --out /tmp/tables.rs
  ldb-wbgen makemkv/1.18.4/bin/makemkvcon --check --against /tmp/tables.rs"
)]
struct Cli {
    /// Path to the shipped makemkvcon binary (1.18.4).
    #[arg(value_name = "MAKEMKVCON")]
    makemkvcon: PathBuf,

    /// Write the generated tables.rs here ("-" writes stdout).
    #[arg(short, long, value_name = "FILE", conflicts_with = "check")]
    out: Option<PathBuf>,

    /// Verify an existing tables.rs instead of writing the generated one.
    #[arg(long, conflicts_with = "out")]
    check: bool,

    /// The tables.rs compared against by --check (required with --check; the
    /// tree no longer ships one).
    #[arg(long, value_name = "FILE", requires = "check")]
    against: Option<PathBuf>,

    /// Write the binary cache pack here (what `ldb-wb` loads at first use).
    #[arg(long, value_name = "FILE", conflicts_with_all = ["check", "out"])]
    pack: Option<PathBuf>,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ldb-wbgen: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let tables = ldb_wbgen::from_binary(&cli.makemkvcon)?;

    for table in &tables.reduced {
        let spec = table.spec;
        eprintln!(
            "{:<7} {:#x} alloc={:5} live={:5} ({:2}b) coeffs={:5}",
            spec.variant.label(),
            spec.vaddr,
            spec.alloc,
            spec.live(),
            table.bits,
            table.coeffs.len()
        );
    }
    eprintln!(
        "consts {:#x}..{:#x} ({} B), out_salt {:#x}",
        ldb_wbgen::CONSTS_LO,
        ldb_wbgen::CONSTS_HI,
        tables.consts.len(),
        ldb_wbgen::OUT_SALT_VA
    );
    eprintln!(
        "tables: {} banks, {} live words, {} coefficients",
        tables.reduced.len(),
        tables.total_live(),
        tables.total_coefficients()
    );

    let generated = ldb_wbgen::emit(&tables);
    if let Some(path) = cli.pack.as_deref() {
        let pack = ldb_wbgen::to_pack(&tables);
        std::fs::write(path, &pack)?;
        eprintln!("wrote {} ({} bytes)", path.display(), pack.len());
        return Ok(());
    }
    if cli.check {
        let Some(against) = cli.against.as_deref() else {
            return Err(
                "`--check` needs `--against FILE`; the tree no longer ships tables.rs".into(),
            );
        };
        let committed =
            std::fs::read_to_string(against).map_err(|source| ldb_wbgen::Error::Reference {
                path: against.to_path_buf(),
                source,
            })?;
        if !ldb_wbgen::same_tokens(&generated, &committed) {
            return Err(format!(
                "regenerated tables differ from {} (content comparison: whitespace \
                 and optional trailing commas ignored)",
                against.display()
            )
            .into());
        }
        eprintln!(
            "ldb-wbgen: OK — {} banks reproduce {}",
            tables.reduced.len(),
            against.display()
        );
        return Ok(());
    }

    match cli.out.as_deref() {
        None => print!("{generated}"),
        Some(path) if path.as_os_str() == "-" => print!("{generated}"),
        Some(path) => {
            std::fs::write(path, &generated)?;
            eprintln!("wrote {}", path.display());
        }
    }
    Ok(())
}
