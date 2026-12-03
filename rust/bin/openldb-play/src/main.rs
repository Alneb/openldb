//! `openldb-play` — play a disc's own menus, live from the drive or a tree.
//!
//! Split out of `openldb` in session-041, on the user's instruction that
//! **openldb is command-line only**. Two reasons it was the right cut:
//!
//! 1. Playing a disc is not a command-line activity. It wants a window, a video
//!    sink and a keyboard; the other commands print tables and write files.
//! 2. [`ldb_bdnav`] links **libbluray** through `pkg-config`, and its build
//!    script fails loudly when the development package is absent. While the
//!    player lived in the `ldb-disc` command tree that made libbluray a hard
//!    build dependency of `openldb titles`.
//!
//! Keys are settled **exactly** as `rip` settles them — `ldb_disc_cli::keys`,
//! the same functions, not a copy — because two implementations of "may this
//! command decrypt" can disagree, and the one that disagrees silently is the
//! one that writes 25 GB of ciphertext.
//!
//! `--disc-dir` is the headless path: it needs no drive and no key, so a
//! decrypted tree (or the tiny BD-J fixture under `data/disc/discs/bdj-mini`)
//! exercises the same navigation, overlay and input code the live disc does.
//!
//! `--mpv-socket` is the live path: mpv owns the window (on Wayland it cannot
//! be embedded), this binary runs the session headless and publishes each menu
//! frame over mpv's own IPC socket, and mpv's keys come back over the same
//! socket. See [`ldb_play::mpv`] for the protocol and `scripts/openldb-bdj.lua`
//! for the mpv half.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser;
use ldb_cli::{exit, say, CliError, DriveArgs, Gated, PathArgs};
use ldb_disc_cli::keys::{ensure_keys_for, KeyContext};
use ldb_play::{EventFeed, InputScript, Mpv, MpvSink, Options, PngSink, Session};

/// Play a Blu-ray's own menus, decrypting live from the drive.
///
/// libbluray does the navigation, BD-J and the menu graphics. This project does
/// the decryption -- the half libaacs cannot do on an AACS 2.0 disc -- by
/// serving libbluray a filesystem that decrypts on the way out. libaacs is
/// never loaded.
#[derive(Parser, Debug)]
#[command(name = "openldb-play", version, about, long_about = None)]
struct Cli {
    /// Which drive, and how it is named. Defined once in `ldb-cli`, so this
    /// binary and `openldb` cannot disagree about what `--device` means.
    #[command(flatten)]
    drive: DriveArgs,

    /// `--dataset`, `--store`, `--cache`: the shared path flags.
    #[command(flatten)]
    paths: PathArgs,

    /// Play a disc tree instead of a drive: no key resolution, no AACS.
    ///
    /// Headless proof path. Point this at a decrypted dump, or at a committed
    /// BD-J fixture, and the navigation, overlay and input code are the same.
    #[arg(long, value_name = "DIR")]
    disc_dir: Option<PathBuf>,

    /// Start one title directly instead of the disc's own first playback.
    #[arg(long, value_name = "N")]
    title: Option<u32>,

    /// Stop after this many navigation events. `0` means no limit.
    #[arg(long, default_value_t = 0)]
    events: usize,

    /// How long to run. `0` means until mpv goes away (which needs
    /// `--mpv-socket`; without one, `--seconds 0` is a usage error).
    ///
    /// BD-J needs SECONDS to load a menu Xlet, so a short value reports a disc
    /// that never got started as a disc with no menu.
    #[arg(long, value_name = "SECS")]
    seconds: Option<u64>,

    /// Serve a running mpv: publish each menu frame over its IPC socket and
    /// take its keyboard back. The live path.
    ///
    /// The path is the one mpv is listening on (`--input-ipc-server`), not one
    /// this program creates. mpv owns the window because on Wayland it cannot
    /// be embedded; load `scripts/openldb-bdj.lua` in mpv to bridge frames and
    /// keys. Closing mpv ends the session cleanly.
    ///
    /// Wins over `--png`, with a note: one frame sink per session, and this is
    /// the one a person asked to look at.
    #[arg(long, value_name = "PATH")]
    mpv_socket: Option<PathBuf>,

    /// Write the first menu frame here as PNG (`frame-00000.png`).
    #[arg(long, value_name = "DIR")]
    png: Option<PathBuf>,

    /// Write every flushed menu frame instead of only the first.
    ///
    /// `--png` must then name a directory; a named `.png` file still receives
    /// one frame. Bounded at 1000 frames so a long run cannot fill a disk.
    #[arg(long)]
    png_all: bool,

    /// Write every navigation event, key and frame as JSON Lines here.
    #[arg(long, value_name = "FILE")]
    events_file: Option<PathBuf>,

    /// Press keys on a schedule, e.g. `"2000:DOWN,2500:ENTER"`.
    ///
    /// Milliseconds since playback started, then a key name from
    /// `ldb_bdnav::key`. A script is an input, not a closure: the same command
    /// line replays the same interaction.
    #[arg(long, value_name = "MS:KEY,...")]
    input: Option<String>,

    /// No window. Currently the player has none; the flag exists so the
    /// headless intent is stated on the command line rather than inferred.
    #[arg(long)]
    headless: bool,

    /// A CPS unit key, hex. Skips the ladder; still proved against the disc.
    #[arg(long, value_name = "HEX")]
    unit_key: Option<String>,

    /// A Volume Unique Key, hex. Unwrapped against the disc's own key file.
    #[arg(long, value_name = "HEX")]
    vuk: Option<String>,

    /// Emit a versioned JSON document on stdout instead of human text.
    #[arg(long)]
    json: bool,

    /// Explain every decision instead of summarising it.
    #[arg(short, long)]
    verbose: bool,

    /// Answer yes to any confirmation this run would otherwise ask for.
    #[arg(short = 'y', long)]
    yes: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // `exit::*` are `u8` so every binary in this workspace agrees on what a
    // code MEANS; the conversion to `ExitCode` happens once, here.
    match run(&cli) {
        Ok(code) => exit_now(code),
        Err(e) => {
            eprintln!("{e}");
            exit_now(match e {
                CliError::Usage(_) => exit::USAGE,
                _ => exit::FAILED,
            })
        }
    }
}

/// Leave the process without running `atexit`/JVM teardown.
///
/// libbluray keeps the BD-J JVM alive after `bd_close` (it is a library and
/// may open another disc); its non-daemon threads then make a normal return
/// from `main` hang at process teardown. Everything we own is already flushed
/// by the time this is called, so `_exit` is the honest primitive.
fn exit_now(code: u8) -> ! {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    extern "C" {
        fn _exit(status: i32) -> !;
    }
    unsafe { _exit(i32::from(code)) }
}

/// `--png` names a DIRECTORY unless it names a file (or ends in `.png`).
/// A directory gets `frame-NNNNN.png`; a file gets exactly that path.
/// `--png-all` asks for every flushed frame, not only the first.
fn png_target(path: &std::path::Path, all: bool) -> (PngSink, PathBuf) {
    let file = path.is_file()
        || (!path.is_dir()
            && path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("png")));
    if file {
        (PngSink::to_file(path), path.to_path_buf())
    } else {
        let sink = if all {
            PngSink::every_frame(path, 1000)
        } else {
            PngSink::first_frame(path)
        };
        let resolved = sink.path_for(0);
        (sink, resolved)
    }
}

fn options(cli: &Cli, mpv: Option<&Mpv>) -> Result<(Options, Option<PathBuf>), CliError> {
    let mut options = Options::default();
    let mut png_resolved = None;
    if let Some(mpv) = mpv {
        // mpv is the sink. `--png` is not refused (a caller may pass the same
        // flags it passes headless) but it cannot be honoured as well: one sink
        // per session, and the person is looking at this one.
        options = options.with_sink(MpvSink::new(mpv.clone()));
    } else if let Some(dir) = &cli.png {
        let (sink, resolved) = png_target(dir, cli.png_all);
        png_resolved = Some(resolved);
        options = options.with_sink(sink);
    }
    if let Some(path) = &cli.events_file {
        options = options.with_feed(
            EventFeed::create(path)
                .map_err(|e| CliError::Usage(format!("{}: {e}", path.display())))?,
        );
    }
    if let Some(script) = &cli.input {
        options = options.with_input(
            InputScript::parse(script).map_err(|e| CliError::Usage(format!("--input: {e}")))?,
        );
    }
    if let Some(mpv) = mpv {
        options = options.with_mpv(mpv.clone());
    }
    Ok((options, png_resolved))
}

/// Keep libbluray's JVM from corrupting `--json` on stdout.
///
/// The BD-J JVM writes JDK warnings and Xlet stack traces to process stdout, not
/// stderr. A machine-readable document has to survive that: while the disc runs,
/// fd 1 is `/dev/null`; the JSON is printed after it is restored.
struct SilenceStdout {
    saved: i32,
}

impl SilenceStdout {
    fn new() -> Option<SilenceStdout> {
        use std::os::fd::AsRawFd;
        extern "C" {
            fn dup(fd: i32) -> i32;
            fn dup2(old: i32, new: i32) -> i32;
            fn close(fd: i32) -> i32;
        }
        let saved = unsafe { dup(1) };
        if saved < 0 {
            return None;
        }
        let null = match std::fs::OpenOptions::new().write(true).open("/dev/null") {
            Ok(f) => f,
            Err(_) => {
                unsafe { close(saved) };
                return None;
            }
        };
        if unsafe { dup2(null.as_raw_fd(), 1) } < 0 {
            unsafe { close(saved) };
            return None;
        }
        Some(SilenceStdout { saved })
    }
}

impl Drop for SilenceStdout {
    fn drop(&mut self) {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        extern "C" {
            fn dup2(old: i32, new: i32) -> i32;
            fn close(fd: i32) -> i32;
        }
        unsafe {
            dup2(self.saved, 1);
            close(self.saved);
        }
    }
}

fn run(cli: &Cli) -> Result<u8, CliError> {
    if let Some(j) = ldb_bdnav::use_a_jvm_bdj_supports() {
        say("play", format!("BD-J needs Java <= 17; using {j}"));
    }
    // A deadline is the headless shape; mpv is its own clock. Stated once,
    // here, rather than two defaults that can disagree.
    let seconds = match cli.seconds {
        Some(n) => n,
        None if cli.mpv_socket.is_some() => 0,
        None => 45,
    };
    if seconds == 0 && cli.mpv_socket.is_none() {
        return Err(CliError::Usage(
            "--seconds 0 waits for mpv to close; without --mpv-socket pass a deadline".into(),
        ));
    }
    if cli.mpv_socket.is_some() && cli.png.is_some() {
        say(
            "play",
            "--mpv-socket wins: --png is ignored (mpv is the sink)",
        );
    }
    // Connect before anything expensive: a missing mpv is a usage answer, not
    // a disc that loads for 20 seconds and then shows nothing. The wait is for
    // a *whole mpv start*, not for a socket read: on a loaded machine mpv's VO
    // and its IPC server can take seconds to come up, and the two commands are
    // normally typed one after the other.
    let mpv = match &cli.mpv_socket {
        Some(path) => Some(Mpv::connect(path, Duration::from_secs(10)).map_err(CliError::Failed)?),
        None => None,
    };
    let (options, png_resolved) = options(cli, mpv.as_ref())?;
    let silence = if cli.json {
        let _ = std::io::Write::flush(&mut std::io::stdout());
        SilenceStdout::new()
    } else {
        None
    };

    let mut session = if let Some(dir) = &cli.disc_dir {
        // A TREE, not a drive: no unlock, no keys, no AACS. This is the path a
        // test and a headless proof take, and it exercises every layer below
        // the decrypting reader.
        Session::open_dir_with(dir, options).map_err(CliError::Failed)?
    } else {
        // -- keys first, on the drive we are about to hand to the reader ------
        let ctx = KeyContext {
            drive: &cli.drive,
            paths: &cli.paths,
            verbose: cli.verbose,
            yes: cli.yes,
        };
        // The SAME path `rip` takes: unlock, then settle the keys. One
        // implementation of "may this command decrypt", not two that can disagree.
        let mut resolved = ldb_cli::resolve(&cli.drive).map_err(CliError::Usage)?;
        let mut gated = Gated::open(resolved.as_drive(), &cli.drive);
        let mut keys =
            ldb_disc_cli::keys::playback_keys(cli.unit_key.as_deref(), cli.vuk.as_deref())?;
        ensure_keys_for(&ctx, &mut gated, &mut keys)?;

        // The reader opens the drive on its own thread, so this one must let go
        // of it first -- two openers of one drive is a fight over the head, not
        // two readers.
        drop(gated);
        drop(resolved);

        let source: Arc<dyn ldb_bdnav::Source> =
            Arc::new(ldb_play::DiscSource::open(cli.drive.clone(), keys)?);
        Session::open_with(source, options).map_err(CliError::Failed)?
    };

    say(
        "play",
        format!("libbluray offers {} title(s)", session.titles()),
    );
    for note in session.notes() {
        say("play", note);
    }
    if let Some(x) = session.xlet() {
        say("play", format!("Xlet {} [{}]", x.app(), x.state().name()));
    }

    if let Some(m) = &mpv {
        say(
            "play",
            format!(
                "mpv bridge on {} (one PNG per frame under /dev/shm/openldb-bdj-{}-*)",
                cli.mpv_socket
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                std::process::id()
            ),
        );
    }

    session.start(cli.title).map_err(CliError::Failed)?;
    let r = session
        .pump(seconds, cli.events, |e| say("play", format!("{e:?}")))
        .map_err(CliError::Failed)?;

    // The run is over, whichever ended it: take the overlay down and close the
    // socket before the session tears the Xlet down. `close` is idempotent, so
    // an mpv that already quit is just finalised here.
    let (presented, ignored) = match &mpv {
        Some(m) => {
            let counts = (m.presented(), m.ignored());
            m.close();
            counts
        }
        None => (0, 0),
    };

    // Capture everything the document needs, then let the session (and its
    // JVM) finish while stdout is still silenced. The watchdog is not
    // decoration: libbluray's JVM can leave a non-daemon thread behind and a
    // teardown that waits on it would hang forever. Two seconds, then a named
    // error and a non-zero exit.
    let app = session.xlet().map(|x| x.app().to_string());
    let notes = session.notes().to_vec();
    let teardown_done = Arc::new(AtomicBool::new(false));
    let snapshot = Arc::new(Mutex::new(format!(
        "phase={} frames={} events={}",
        r.phase.name(),
        r.frames,
        r.events
    )));
    {
        let done = teardown_done.clone();
        let snap = snapshot.clone();
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                if done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let state = snap
                .lock()
                .map(|s| s.clone())
                .unwrap_or_else(|e| e.into_inner().clone());
            eprintln!("[play]   teardown timeout after 2 s ({state})");
            exit_now(exit::FAILED);
        });
    }
    session.stop(); // also flushes the events feed
    drop(session);
    teardown_done.store(true, Ordering::SeqCst);
    drop(silence);

    let (pw, ph) = r.plane;
    say(
        "play",
        format!(
            "{} stream byte(s), {} event(s), {} draw(s), {} frame(s) on {pw}x{ph}{}{}",
            ldb_mmc::human(r.bytes),
            r.events,
            r.draws,
            r.frames,
            if r.invalid == 0 {
                String::new()
            } else {
                format!(", {} refused draw(s)", r.invalid)
            },
            match r.xlet {
                Some(x) => format!(", Xlet {}", x.name()),
                None => String::new(),
            },
        ),
    );
    say("play", format!("phases ended {}", r.phase.name()));
    if cli.mpv_socket.is_some() {
        say(
            "play",
            format!(
                "mpv: {presented} frame(s) published, {ignored} key(s) with no BD-J ordinal"
            ),
        );
    }
    if let Some(path) = &png_resolved {
        say("play", format!("PNG frame: {}", path.display()));
    }
    if cli.json {
        let mut doc = serde_json::json!({
            "schema": "openldb-play/1",
            "bytes": r.bytes,
            "events": r.events,
            "draws": r.draws,
            "frames": r.frames,
            "invalid": r.invalid,
            "plane": { "w": pw, "h": ph },
            "titles": r.titles,
            "phase": r.phase.name(),
            "xlet": r.xlet.map(|x| x.name()),
            "app": app,
            "notes": notes,
            "png": png_resolved.as_ref().map(|p| p.display().to_string()),
            "events_file": cli.events_file.as_ref().map(|p| p.display().to_string()),
        });
        // Only when there was an mpv: a headless document keeps its old shape,
        // and a reader that never asks about mpv sees no change.
        if cli.mpv_socket.is_some() {
            doc["mpv"] = serde_json::json!({
                "socket": cli.mpv_socket.as_ref().map(|p| p.display().to_string()),
                "presented": presented,
                "ignored": ignored,
            });
        }
        ldb_cli::emit_result(doc);
    }
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--png` means the file the caller names when it ends in `.png`; a bare
    /// path is a directory that receives `frame-NNNNN.png`.
    #[test]
    fn png_target_tells_a_file_from_a_directory() {
        let tmp = std::env::temp_dir().join(format!("openldb-png-{}", std::process::id()));
        let file = tmp.join("menu.png");
        let (sink, resolved) = png_target(&file, false);
        assert_eq!(resolved, file);
        assert_eq!(sink.path_for(0), file);

        let dir = tmp.join("frames");
        let (sink, resolved) = png_target(&dir, false);
        assert_eq!(resolved, dir.join("frame-00000.png"));
        assert_eq!(sink.path_for(0), resolved);
        assert_eq!(sink.path_for(3), dir.join("frame-00003.png"));

        // --png-all also writes into a directory; only the bound differs, so
        // the first path is the same and later frames exist as paths.
        let (all, resolved) = png_target(&dir, true);
        assert_eq!(resolved, dir.join("frame-00000.png"));
        assert_eq!(all.path_for(1), dir.join("frame-00001.png"));
    }
}
