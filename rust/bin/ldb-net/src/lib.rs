//! `ldb-net` -- fetch MakeMKV's update files and unwrap them.
//!
//! One command downloads every current file, unwraps the envelope and writes
//! the contents out: `sdf.bin` as a bare `SDF0` container, the hkd bundle as one
//! `hkd_%08x.bin` per shard (the same names MakeMKV's own `_private_data.tar`
//! uses), and the store bundle verbatim.
//!
//! # Where it writes
//!
//! By default, into **MakeMKV's own directory** (`$MAKEMKV_HOME`, else
//! `~/.MakeMKV`), resolved by [`ldb_openldb::makemkv_dir`] rather than by a
//! second copy of that rule here — the container goes to `fw/sdf.bin`, which is
//! where MakeMKV actually reads it from.
//!
//! Because that is **another program's** directory, an existing file is never
//! silently replaced: without `--force` the tool reports what it would have
//! overwritten and leaves it alone. The hkd shards are written to `hkd/` as
//! loose files and **not** merged into `_private_data.tar` — rewriting a live
//! archive that MakeMKV depends on is not something this tool should do behind
//! the user's back.
//!
//! Two deliberate refusals, both because a tool that quietly does the wrong
//! thing is worse than one that stops:
//!
//! * **Nothing is downloaded without `--yes`.** These requests go to a third
//!   party. `--dry-run` (the default) prints exactly what would be fetched.
//! * **An SDF container that fails its signature is not written.** The payloads
//!   are ECDSA-signed and that check is now implemented, so a file that does not
//!   verify is a file we refuse to produce -- writing it with a warning would
//!   leave a bad container on disk for something else to pick up.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Parser;
use ldb_net::{Envelope, File};
use std::process::ExitCode;

/// The command line: where to write, and how much to actually do.
#[derive(Parser)]
#[command(
    name = "ldb-net",
    about = "Download and unwrap MakeMKV's update files",
    long_about = None,
)]
pub struct Args {
    /// Where to write. Defaults to MakeMKV's own directory ($MAKEMKV_HOME,
    /// else ~/.MakeMKV); created if absent.
    #[arg(short, long)]
    pub out: Option<PathBuf>,

    /// Replace files that already exist. Off by default because the default
    /// destination belongs to another program.
    #[arg(long)]
    pub force: bool,

    /// Actually perform the downloads. Without this the tool only prints the
    /// plan: these requests go to a third party, so sending them is a decision
    /// the caller makes explicitly.
    #[arg(long)]
    pub yes: bool,

    /// Fetch only one file instead of all three. `shard` fetches the hkd
    /// shards listed with `--shard`, or, with none listed, every served shard
    /// missing from the local store.
    #[arg(long, value_parser = ["sdf", "hkd", "store", "shard"])]
    pub only: Option<String>,

    /// One hkd shard id to fetch (hex, `0x` prefix optional). Repeatable.
    /// Only meaningful with `--only shard`; empty with it, the full served
    /// range is checked against the local store instead.
    #[arg(long, value_name = "HEX_ID")]
    pub shard: Vec<String>,

    /// Keep the enveloped `.dat.gz` alongside the unwrapped output.
    #[arg(long)]
    pub keep_raw: bool,
}

/// One line per file, saying plainly whether it changed anything.
fn report(path: &Path, wrote: bool) {
    if wrote {
        eprintln!("  wrote {}", path.display());
    } else {
        eprintln!(
            "  kept  {} (already present; --force to replace)",
            path.display()
        );
    }
}

/// Run one fetch. Narration goes to stderr; with `json`, one result line goes
/// to stdout (docs/CLI-CONTRACT.md). Exit codes are the shared ones: 0 ok,
/// 3 failed.
pub fn main_with(args: Args, json: bool) -> ExitCode {
    let (yes, only) = (args.yes, args.only.clone());
    match run(args) {
        Ok(out) => {
            if json {
                ldb_cli::emit_result(serde_json::json!({
                    "schema": "ldb-net/fetch/1",
                    "out": out,
                    "only": only,
                    "downloaded": yes,
                }));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[fail]   ldb-net: {e}");
            ExitCode::from(3)
        }
    }
}

/// Resolve the destination, preferring MakeMKV's own directory.
fn destination(explicit: Option<PathBuf>) -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    ldb_openldb::makemkv_dir().ok_or_else(|| {
        "cannot locate MakeMKV's directory (no $MAKEMKV_HOME and no $HOME); \
         pass --out to say where to write"
            .into()
    })
}

/// Write unless the file exists and `--force` was not given.
///
/// Returns whether it wrote. Skipping is reported by the caller rather than
/// being silent: a run that quietly changed nothing looks exactly like a run
/// that worked.
fn write_guarded(path: &Path, bytes: &[u8], force: bool) -> std::io::Result<bool> {
    if path.exists() && !force {
        return Ok(false);
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    Ok(true)
}

fn run(args: Args) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let out = destination(args.out.clone())?;
    let wanted: Vec<File> = match args.only.as_deref() {
        Some("sdf") => vec![File::Sdf],
        Some("hkd") => vec![File::Hkd],
        Some("store") => vec![File::Store],
        Some("shard") => {
            if !args.shard.is_empty() {
                args.shard
                    .iter()
                    .map(|s| {
                        let hex = s.trim_start_matches("0x");
                        u32::from_str_radix(hex, 16)
                            .map(File::Shard)
                            .map_err(|e| format!("bad --shard id {s:?}: {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                // The full served range, against the local store: the ids the
                // range probe of NETWORK.md §7j measured, minus what the
                // machine already has. This is the "make sure we hold every
                // shard the server distributes" check.
                let dir = out.join("hkd");
                std::fs::create_dir_all(&dir)?;
                let missing: Vec<File> = ldb_net::SERVED_HKD_SHARDS
                    .clone()
                    .filter(|id| !dir.join(format!("hkd_{id:08x}.bin")).is_file())
                    .map(File::Shard)
                    .collect();
                if missing.is_empty() {
                    eprintln!(
                        "all hkd shards 0x{:x}..0x{:x} ({} ids) already present in {}",
                        ldb_net::SERVED_HKD_SHARDS.start(),
                        ldb_net::SERVED_HKD_SHARDS.end(),
                        ldb_net::SERVED_HKD_SHARDS.count(),
                        dir.display()
                    );
                    return Ok(out);
                }
                eprintln!(
                    "{} of {} served shard ids missing from {}",
                    missing.len(),
                    ldb_net::SERVED_HKD_SHARDS.clone().count(),
                    dir.display()
                );
                missing
            }
        }
        _ => File::all().to_vec(),
    };

    if !args.yes {
        eprintln!("Would download (pass --yes to do it):\n");
        for f in &wanted {
            eprintln!("  GET {}", f.url());
        }
        eprintln!(
            "\nPlain GET, no authentication: the real client sends none.\n\
             Output would go to {}  (MakeMKV's own directory)\n\
             The container would land at {}",
            out.display(),
            out.join("fw/sdf.bin").display()
        );
        return Ok(out);
    }

    std::fs::create_dir_all(&out)?;
    eprintln!("writing into {}\n", out.display());
    let sweeping = args.only.as_deref() == Some("shard") && args.shard.is_empty();
    for f in &wanted {
        // In a sweep, a 404 means "the server retired this id since the range
        // was measured" -- report and keep walking rather than aborting half a
        // fill. Explicit --shard ids still fail loudly, since the caller asked
        // for that one id by name.
        match fetch_one(*f, &out, args.keep_raw, args.force) {
            Ok(()) => continue,
            Err(e) if sweeping && e.to_string().contains("404") => {
                eprintln!("  server no longer serves this id -- skipping");
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    // The hkd shards and the store bundle carry no signature of their own -- only
    // the SDF container does -- so say which of the outputs is actually attested.
    eprintln!(
        "\nThe SDF container's ECDSA signature was checked against MakeMKV's own \
         public key.\nThe hkd shards and sd0.dat.gz carry no signature of their own."
    );
    Ok(out)
}

/// Fetch one server file and write its unwrapped contents where MakeMKV reads
/// them from (`fw/sdf.bin` for the container, `hkd/hkd_*.bin` for the shards).
///
/// Public so the store-ensure step can run the same verified download the CLI
/// does, instead of growing a second copy of the envelope/verify/write rules.
pub fn fetch_one(
    file: File,
    out: &Path,
    keep_raw: bool,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("GET {}", file.url());
    let payload = ldb_net::fetch(file)?;
    eprintln!("  {} bytes", payload.bytes.len());

    if keep_raw {
        let p = out.join(file.filename());
        report(&p, write_guarded(&p, &payload.bytes, force)?);
    }

    // The store bundle is gzip-framed but not deflate, so there is nothing to
    // decode; that is a property of the file, not a failure.
    let Some(decompressed) = payload.decompress() else {
        let p = out.join(file.filename());
        eprintln!("  gzip-framed but not deflate -- storing verbatim");
        report(&p, write_guarded(&p, &payload.bytes, force)?);
        return Ok(());
    };
    let data = decompressed?;
    eprintln!("  ungzipped to {} bytes", data.len());

    // A per-shard fetch (§7j) is a plain gzip of the raw shard -- no envelope,
    // no signature, nothing to parse. Write it and return.
    if let File::Shard(id) = file {
        let dir = out.join("hkd");
        std::fs::create_dir_all(&dir)?;
        let p = dir.join(format!("hkd_{id:08x}.bin"));
        if write_guarded(&p, &data, force)? {
            eprintln!("  wrote {}", p.display());
        } else {
            eprintln!("  kept existing {}", p.display());
        }
        std::io::stderr().flush()?;
        return Ok(());
    }

    let env = Envelope::parse(&data)?;
    let payloads: Vec<_> = env.payloads().collect();
    eprintln!("  envelope: {} content record(s)", payloads.len());

    match file {
        File::Sdf => {
            let rec = payloads
                .first()
                .ok_or("no content record in the SDF envelope")?;
            if !rec.body.starts_with(b"SDF0") {
                return Err(format!(
                    "unwrapped to {:?}, not an SDF0 container",
                    &rec.body[..4.min(rec.body.len())]
                )
                .into());
            }
            // Verify BEFORE writing: a container that fails is not written at
            // all, so nothing downstream can pick up an unauthentic one.
            let v = ldb_net::verify(&rec.body)?;
            eprintln!(
                "  signature VERIFIED by {} (version {}, {} records, {} signed bytes)",
                v.signed_by.describe(),
                v.version,
                v.records,
                v.signed_len
            );
            // fw/sdf.bin is where MakeMKV reads the container from.
            let p = out.join("fw").join("sdf.bin");
            report(&p, write_guarded(&p, &rec.body, force)?);
        }
        File::Hkd => {
            // One file per shard, named as MakeMKV's own store names them, so
            // the output drops straight into a `_private_data.tar` layout.
            let dir = out.join("hkd");
            std::fs::create_dir_all(&dir)?;
            let (mut lo, mut hi, mut wrote, mut kept) = (u32::MAX, 0u32, 0usize, 0usize);
            for rec in &payloads {
                let p = dir.join(format!("hkd_{:08x}.bin", rec.id));
                if write_guarded(&p, &rec.body, force)? {
                    wrote += 1
                } else {
                    kept += 1
                }
                lo = lo.min(rec.id);
                hi = hi.max(rec.id);
            }
            eprintln!(
                "  {} shards 0x{lo:x}..0x{hi:x} -> {}: {wrote} written, {kept} already present",
                payloads.len(),
                dir.display()
            );
            eprintln!(
                "  (loose files; NOT merged into _private_data.tar, which MakeMKV \
                 reads and this tool will not rewrite)"
            );
        }
        File::Shard(_) => unreachable!("handled above: plain gzip, early return"),
        File::Store => unreachable!("handled above: not deflate"),
    }
    std::io::stderr().flush()?;
    Ok(())
}
