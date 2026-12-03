//! `ldb-keydump` -- run makemkvcon under the [`ldb_keydump`] ptrace tracer and
//! print the VUKs it recovers, one per line, on stdout.
//!
//! # This is a WRAPPER, and the contract is deliberately tiny
//!
//! It takes the path to a makemkvcon binary as an **argument** -- there is no
//! default, because there is no correct one: the binary being traced is
//! whichever copy the caller has, and the previous default
//! (`makemkv/makemkvcon/makemkvcon`) resolved only at the top of a checkout of this
//! repository and silently failed anywhere else.
//!
//! It has **no options**. Everything that used to be a flag is either an
//! argument or the caller's job:
//!
//! | was | now |
//! |---|---|
//! | `--makemkvcon PATH` | the first positional argument, required |
//! | `--disc N` | the second positional argument, default 0 |
//! | `--lib DIR` | `LD_LIBRARY_PATH=DIR ldb-keydump ...` -- the tracer adds to the inherited environment, so the shell's own variable reaches the child |
//! | `--keydb FILE` | not this tool's business: `ldb-aacs` owns the catalogue and the keystore |
//!
//! **stdout is the VUKs and nothing else** -- one lowercase 32-hex-digit line
//! each, so `$(ldb-keydump ...)` is a usable value and a pipe is a usable
//! stream. Progress, warnings and failures go to stderr, where they cannot
//! corrupt that. The VID and the CPS unit keys the tracer also recovers are
//! still available through the library (`ldb_keydump::trace`) for a caller that
//! wants them; a wrapper that printed four kinds of thing on one stream would
//! make every consumer parse it.
//!
//! It never touches the drive itself -- it observes a `makemkvcon info` run the
//! way gdb would, but as one small static binary with no gdb dependency.

use std::collections::HashSet;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(makemkvcon) = args.next().filter(|a| !a.starts_with('-')) else {
        eprintln!("usage: ldb-keydump <path-to-makemkvcon> [disc-index]");
        eprintln!();
        eprintln!("  Traces makemkvcon and prints each recovered VUK on stdout, one per line.");
        eprintln!("  Set LD_LIBRARY_PATH for a makemkvcon that needs its own lib directory.");
        return ExitCode::from(2);
    };
    // A bad index is a usage error, not a silent 0: `ldb-keydump mmcon disk1`
    // would otherwise trace the wrong disc and report nothing, which reads like
    // "no keys on this disc".
    let disc: u32 = match args.next() {
        None => 0,
        Some(a) => match a.parse() {
            Ok(n) => n,
            Err(_) => {
                eprintln!("ldb-keydump: disc index must be a number, got {a:?}");
                return ExitCode::from(2);
            }
        },
    };

    // `-r --cache=1 info disc:N` -- the invocation the gdb-based tool used, kept
    // identical because the hook addresses are pinned to what that run executes.
    let argv: Vec<String> = ["-r", "--cache=1", "info", &format!("disc:{disc}")]
        .map(String::from)
        .to_vec();

    eprintln!("[ldb-keydump] tracing {makemkvcon} info disc:{disc} ...");
    // No environment overrides: `trace` ADDS to the inherited environment, so
    // whatever the caller exported (LD_LIBRARY_PATH, MAKEMKV settings) is
    // already in place. That is what makes this a wrapper rather than a shell.
    let cap = match ldb_keydump::trace(&makemkvcon, &argv, &[]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[ldb-keydump] trace failed: {e}");
            return ExitCode::from(3); // failed (1 is reserved for "no VUK found")
        }
    };

    let mut seen = HashSet::new();
    for (vuk, _vid) in &cap.vuk_vid {
        let h = hex(vuk);
        if seen.insert(h.clone()) {
            println!("{h}");
        }
    }
    if seen.is_empty() {
        // Nothing on stdout, and the reason on stderr: an empty stdout with a
        // non-zero status is unambiguous to the caller that "manages it".
        eprintln!("[ldb-keydump] no VUK -- empty drive, non-AACS disc, or missing libs");
        return ExitCode::from(1);
    }
    eprintln!("[ldb-keydump] {} VUK(s)", seen.len());
    ExitCode::SUCCESS
}

use ldb_hex::encode as hex;
