//! The codec against the REAL server — the only oracle that can say it is right.
//!
//! `blues.Comm` command 100 builds a Blob out of constants written by MakeMKV,
//! in Java, years before this crate existed:
//!
//! ```java
//! Blob blob = new Blob(0x12345678);
//! blob.args    = new int[] { 1, 2, 3, 4, 5 };
//! blob.strings = new String[] { "string1", "Str2", "sTringstring3" };
//! ```
//!
//! If our reader agrees with that byte for byte, then the stream header, the
//! block-data framing, the flag byte, the array counts, `writeUTF` and the field
//! order are all correct — and if any one of them were wrong, the strings would
//! come out as mojibake or the read would desynchronise. That is a test that can
//! fail loudly, which is the only kind worth having here.
//!
//! **Skipped, loudly, when no JVM or jar is available**, so the suite still runs
//! on a machine with neither. Point it at one with `$LDB_BLUES_JAR`.

use ldb_blues::{Blues, JvmSetup};
use std::time::Duration;

fn setup() -> Option<JvmSetup> {
    match JvmSetup::locate() {
        Ok(s) => {
            eprintln!(
                "[blues]  java {} + jar {} ({})",
                s.java.display(),
                s.jar.display(),
                s.how
            );
            Some(s)
        }
        Err(e) => {
            eprintln!("[blues]  SKIPPED: {e}");
            None
        }
    }
}

#[test]
fn the_real_server_answers_our_framing() {
    let Some(setup) = setup() else { return };
    let (mut child, stream) = setup
        .start(Duration::from_secs(30))
        .expect("the JVM must start");
    let mut blues = Blues::on_socket(stream).expect("the streams must agree on a header");

    // 1. The version. Wrong framing shows up here first.
    assert_eq!(
        blues.version().unwrap(),
        2,
        "blues.Comm.cmdGetVersion writes 2"
    );

    // 2. MakeMKV's own test Blob, field for field.
    let b = blues
        .test_blob()
        .unwrap()
        .expect("command 100 always answers");
    assert_eq!(b.id, 0x1234_5678);
    assert_eq!(b.args, vec![1, 2, 3, 4, 5]);
    assert_eq!(b.strings, vec!["string1", "Str2", "sTringstring3"]);
    assert!(
        b.data.is_empty(),
        "the test Blob's data line is commented out in Comm.java"
    );

    // 3. Containers: the unit an action runs in.
    let id = blues.create_container().unwrap();
    assert_eq!(id, 0, "the first container of a fresh session is 0");
    let second = blues.create_container().unwrap();
    assert_eq!(second, 1, "and they are handed out in order");
    assert_eq!(blues.destroy_container(second).unwrap(), 0);
    assert_eq!(blues.destroy_container(id).unwrap(), 0);

    // 4. Nothing is queued when nothing has been asked for.
    assert_eq!(blues.poll_request().unwrap(), None);
    // And a wait that times out is not an error either.
    assert_eq!(
        blues.wait_request(Duration::from_millis(200)).unwrap(),
        None
    );

    // 5. The session ends cleanly and the JVM exits by itself.
    blues.end_session().unwrap();
    let status = child.wait().expect("the JVM must be reapable");
    assert!(
        status.success(),
        "blues.Main exits 0 after a clean session, got {status}"
    );
}

#[test]
fn an_unknown_command_is_answered_and_the_session_survives_it() {
    // `AbstractComm.runServerLoop` answers an unrecognised command with a zero
    // int and keeps going. Knowing that is what makes it safe to probe.
    let Some(setup) = setup() else { return };
    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    assert_eq!(blues.version().unwrap(), 2);
    assert_eq!(
        blues.unknown_command(4242).unwrap(),
        0,
        "the loop answers 0 and carries on"
    );
    assert_eq!(
        blues.version().unwrap(),
        2,
        "and the session is still usable afterwards"
    );
    blues.end_session().unwrap();
    let _ = child.wait();
}

/// Compile `java/ldb/Boot.java` against the jar, into a temporary directory.
/// Returns `None` when there is no `javac`, which is a legitimate machine.
fn compile_driver(jar: &std::path::Path, tag: &str) -> Option<std::path::PathBuf> {
    // One directory PER TEST: cargo runs tests in parallel, and two of them
    // sharing an output directory meant one deleted the classes the other was
    // still serving -- which failed as a ClassNotFoundException inside the JVM,
    // a very long way from the cause.
    let out = std::env::temp_dir().join(format!("ldb-blues-driver-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&out).ok()?;
    // EVERY driver source, not just Boot: the jail map and the bytecode
    // transformer live in their own files and Boot does not compile without
    // them. Compiling one file and skipping on failure hid that as "javac could
    // not build Boot.java", which reads like a broken toolchain.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("java/ldb");
    let mut srcs: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "java"))
        .collect();
    srcs.sort();
    assert!(!srcs.is_empty(), "no driver sources in {}", dir.display());
    // `--release 8` and not the default: the JVM that runs this is whatever the
    // operator has, and blues.jar is Java-5-era. Compiling with a modern javac's
    // default produced class file version 69 against a Java 17 runtime, which
    // fails INSIDE the sandbox loader as an UnsupportedClassVersionError -- a
    // failure that reads like "the bridge is broken" when it is just a flag.
    // blues.jar stores everything outside the `blues` package as `.class.gz`
    // resources, which javac cannot see, so the compile classpath needs them
    // extracted. `java/build.sh` does that; the tree is MakeMKV-derived, so a
    // checkout without it skips above rather than compiling against the jar
    // alone (which fails, confusingly, inside the driver sources).
    let extracted = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("java/target/classpath");
    // MakeMKV's jar stores everything outside `blues` as `.class.gz` resources,
    // which javac cannot read; `java/build.sh` inflates them here. That tree is
    // MakeMKV-derived and is never published, so the public tree has no way to
    // compile the driver: SKIP, loudly, instead of failing a run that cannot
    // even have the inputs. A javac that HAS the classpath and still refuses is
    // a bug, and still panics below.
    if !extracted.is_dir() {
        eprintln!(
            "[blues]  SKIPPED: {} — generated by crates/ldb-blues/java/build.sh from \
             MakeMKV's GPLv2 jar sources; not shipped",
            extracted.display()
        );
        return None;
    }
    let cp = format!("{}:{}", jar.display(), extracted.display());
    for release in ["8", "11"] {
        let status = std::process::Command::new("javac")
            .args(["-nowarn", "--release", release, "-cp"])
            .arg(&cp)
            .arg("-d")
            .arg(&out)
            .args(&srcs)
            .status()
            .ok()?;
        if status.success() {
            return Some(out);
        }
    }
    // NOT a skip. A missing javac is a reason to skip; a javac that ran and
    // refused the sources is this project's own bug, and a test that shrugs at
    // it is a test that cannot fail.
    panic!(
        "javac rejected the driver sources in {} (output above)",
        dir.display()
    );
}

#[test]
fn our_own_action_provider_is_served_to_the_jvm_and_runs_there() {
    const TAG: &str = "hello";
    // THE end-to-end proof of the bridge: a class that is NOT on the JVM's
    // classpath is asked for by the sandbox loader, served by this host over the
    // socket, defined, found by name, run on the container's own thread, and its
    // answer comes back up the request queue as `id + 0x10000000`.
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();

    let container = blues.create_container().unwrap();
    let mut host = ldb_blues::ClassDir::new(&classes);
    let request = ldb_blues::Blob::new(42).with_strings(&["from the Rust host"]);
    blues
        .exec_action(container, "ldb.Boot.hello", &request)
        .unwrap();

    let answer = blues
        .run_until(&mut host, Some(42), Duration::from_secs(30))
        .expect("the action must answer");

    assert_eq!(answer.id, 42 + ldb_blues::blob::ACTION_RESPONSE);
    assert_eq!(answer.strings[0], "ldb.Boot");
    assert_eq!(
        answer.strings[3], "from the Rust host",
        "the request's payload reached it"
    );
    assert_eq!(answer.args[0], 1, "ldb.Boot.VERSION");
    // The loader really did come to us for it, rather than finding it somewhere.
    assert!(
        host.asked.iter().any(|(n, ok)| n == "ldb.Boot" && *ok),
        "the JVM must have asked this host for ldb.Boot: {:?}",
        host.asked
    );
    assert!(
        host.missing().is_empty(),
        "nothing may be left unserved: {:?}",
        host.missing()
    );

    // NOT destroy_container: a container holding a live Xlet is torn down by
    // asking the Xlet to stop and then waiting out a STOP timeout it never
    // answers ("release(): STOP timeout, killing Xlet"), which added MINUTES to
    // every run. The measurement is already in hand by this point, so the JVM is
    // simply killed -- `JvmProcess` does it on drop anyway, and a killed JVM
    // holds nothing this host cares about.
    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}

/// A BDMV tree to run the disc's own Java against. `$LDB_BLUES_VFS` or skip:
/// no disc content lives in this repository.
fn vfs() -> Option<std::path::PathBuf> {
    let p = std::env::var("LDB_BLUES_VFS").ok()?;
    let p = std::path::PathBuf::from(p);
    if p.join("BDMV/index.bdmv").is_file() {
        Some(p)
    } else {
        eprintln!("[blues]  SKIPPED: {} has no BDMV/index.bdmv", p.display());
        None
    }
}

#[test]
fn libbluray_reads_the_disc_through_this_host_and_returns_its_title_table() {
    const TAG: &str = "titles";
    // The step that makes the bridge useful rather than merely correct: the
    // BD-J stack inside the JVM opens `/BDMV/index.bdmv`, and every byte of it
    // arrives over this socket, from this process. If the title table comes back
    // matching what our own reader found in the same file, then the two halves
    // agree -- and one of them is libbluray.
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };
    let Some(root) = vfs() else { return };

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();
    let container = blues.create_container().unwrap();

    let mut host = ldb_blues::Bridge::new(
        ldb_blues::ClassDir::new(&classes),
        ldb_blues::DirHost::new(&root, "/mnt/vfs"),
    )
    .verbose(std::env::var("LDB_BLUES_TRACE").is_ok());

    // strings: where the JVM sees the disc, and the prefix we get back.
    // args: LB.init's (timeout ms, player profile PSR, 3D/UHD mode).
    // The third string turns on the platform's own log. It is read from the
    // environment so a normal run stays quiet and a diagnostic run says
    // everything -- `LDB_BLUES_LOG=all` is the setting that made the silent
    // failure below readable in the first place.
    let log_sources = std::env::var("LDB_BLUES_LOG").unwrap_or_default();
    let open = ldb_blues::Blob::new(7)
        .with_strings(&["/mnt/vfs", "/mnt/vfs", &log_sources])
        .with_args(&[2000, 0, 0]);
    blues
        .exec_action(container, "ldb.Boot.open", &open)
        .unwrap();
    let answer = blues
        .run_until(&mut host, Some(7), Duration::from_secs(120))
        .expect("libbluray must open the disc");

    let n = answer.args[0];
    assert!(n > 0, "the disc declares titles: {:?}", answer.args);
    eprintln!("[blues]  libbluray reports {n} title(s)");
    for row in answer.args[1..].chunks(4) {
        eprintln!(
            "[blues]    title {} kind {} playback {} hdmv-oid {}",
            row[0], row[1], row[2], row[3]
        );
    }
    // The disc really was read from here.
    assert!(
        host.files.log.iter().any(|l| l.contains("BDMV/index.bdmv")),
        "index.bdmv must have been served by this host: {:?}",
        host.files.log
    );
    assert!(
        host.classes.missing().is_empty(),
        "{:?}",
        host.classes.missing()
    );

    // NOT destroy_container: a container holding a live Xlet is torn down by
    // asking the Xlet to stop and then waiting out a STOP timeout it never
    // answers ("release(): STOP timeout, killing Xlet"), which added MINUTES to
    // every run. The measurement is already in hand by this point, so the JVM is
    // simply killed -- `JvmProcess` does it on drop anyway, and a killed JVM
    // holds nothing this host cares about.
    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}

/// Walk the disc's MENU and record where each entry leads.
///
/// The playlists a BD-J disc offers beyond its index entries are behind menu
/// buttons. Each probe restarts the title (a known state), moves N steps with
/// the navigation key, presses ENTER, and attributes whatever plays to entry N.
/// Two repetition detectors end it when the menu starts repeating -- the same
/// rule MakeMKV's own `f(5,30)` / `f(3,30)` apply.
#[test]
fn the_menu_is_explored_and_each_entry_is_attributed() {
    const TAG: &str = "explore";
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };
    let Some(root) = vfs() else { return };

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();
    let container = blues.create_container().unwrap();
    let mut host = ldb_blues::Bridge::new(
        ldb_blues::ClassDir::new(&classes),
        ldb_blues::DirHost::new(&root, "/mnt/vfs"),
    )
    .verbose(std::env::var("LDB_BLUES_TRACE").is_ok());

    let log_sources = std::env::var("LDB_BLUES_LOG").unwrap_or_default();
    let open = ldb_blues::Blob::new(31)
        .with_strings(&["/mnt/vfs", "/mnt/vfs", &log_sources])
        .with_args(&[2000, 0, 0]);
    blues
        .exec_action(container, "ldb.Boot.open", &open)
        .unwrap();
    blues
        .run_until(&mut host, Some(31), Duration::from_secs(120))
        .unwrap();

    let menu: i32 = std::env::var("LDB_BLUES_MENU")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let depth: i32 = std::env::var("LDB_BLUES_DEPTH")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let nav = std::env::var("LDB_BLUES_NAV").unwrap_or_else(|_| "down".into());
    let step: i32 = std::env::var("LDB_BLUES_STEP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let settle: i32 = std::env::var("LDB_BLUES_SETTLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5000);
    let wake = std::env::var("LDB_BLUES_WAKE").unwrap_or_else(|_| "enter".into());
    let go = ldb_blues::Blob::new(32)
        .with_args(&[menu, depth, step, settle])
        .with_strings(&[&nav, &wake]);
    blues
        .exec_action(container, "ldb.Boot.explore", &go)
        .unwrap();
    let answer = blues
        .run_until(&mut host, Some(32), Duration::from_secs(1800))
        .expect("the explore action must answer");

    for note in &answer.strings {
        eprintln!("[menu]   {note}");
    }
    let mut by_entry: std::collections::BTreeMap<i32, Vec<String>> = Default::default();
    for row in answer.args[1..].chunks(4) {
        let what = if row[1] < 0 {
            format!("jump to title {}", row[2])
        } else {
            format!("{:05}.mpls", row[1])
        };
        let seen = by_entry.entry(row[0]).or_default();
        if !seen.contains(&what) {
            seen.push(what);
        }
    }
    eprintln!("[menu]   ---- what each hijacked title plays ----");
    for (entry, what) in &by_entry {
        eprintln!("[menu]   title {entry}: {}", what.join(" "));
    }

    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}

/// The movie object NO title reaches, run through the disc's own VM.
///
/// MEASURED: this disc's seven HDMV titles all bind movie object 0, which plays
/// nothing, while object 3 plays its 22 playlists and is reachable only from
/// code. Running it directly is how the disc's real navigation is read.
#[test]
fn a_hidden_movie_object_is_executed_and_yields_its_playlists() {
    const TAG: &str = "object";
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };
    let Some(root) = vfs() else { return };

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();
    let container = blues.create_container().unwrap();
    let mut host = ldb_blues::Bridge::new(
        ldb_blues::ClassDir::new(&classes),
        ldb_blues::DirHost::new(&root, "/mnt/vfs"),
    )
    .verbose(std::env::var("LDB_BLUES_TRACE").is_ok());

    let log_sources = std::env::var("LDB_BLUES_LOG").unwrap_or_default();
    let open = ldb_blues::Blob::new(21)
        .with_strings(&["/mnt/vfs", "/mnt/vfs", &log_sources])
        .with_args(&[2000, 0, 0]);
    blues
        .exec_action(container, "ldb.Boot.open", &open)
        .unwrap();
    blues
        .run_until(&mut host, Some(21), Duration::from_secs(120))
        .unwrap();

    let object: i32 = std::env::var("LDB_BLUES_OBJECT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    // The selector register the dispatcher switches on. 4075 is what
    // `ldb_disc::mobj` reads out of this disc's own PLAY_PL operands.
    let gpr: i32 = std::env::var("LDB_BLUES_GPR")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4075);
    let last: i32 = std::env::var("LDB_BLUES_SWEEP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let run = ldb_blues::Blob::new(22).with_args(&[object, gpr, 0, last, 2500]);
    blues
        .exec_action(container, "ldb.Boot.dispatch", &run)
        .unwrap();
    let answer = blues
        .run_until(&mut host, Some(22), Duration::from_secs(900))
        .expect("the dispatch action must answer");

    for note in &answer.strings {
        eprintln!("[object] {note}");
    }
    let mut seen: Vec<String> = Vec::new();
    for row in answer.args[1..].chunks(4) {
        let name = format!("selector {:>3} -> {:05}.mpls", row[0], row[1]);
        if !seen.contains(&name) {
            seen.push(name);
        }
    }
    eprintln!(
        "[object] movie object {object} via GPR {gpr}: {} mapping(s)",
        seen.len()
    );
    for name in &seen {
        eprintln!("[object]   {name}");
    }

    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}

/// EVERY title on the disc, and what each one plays.
///
/// The measurement this whole crate exists for: an HDMV title's program is RUN
/// (`LB.selectTitleN` drives `hdmv.VM`, and every PLAY_PL becomes a recorded
/// `selectPlaylistN`), a BD-J title is started and watched. The result is a
/// title -> playlist map read out of the disc's own navigation rather than
/// guessed from file sizes.
#[test]
fn every_title_on_the_disc_is_scanned_for_what_it_plays() {
    // Through the LIBRARY, not by hand. This test used to be forty lines of
    // exec_action/run_until steered by eight environment variables -- which is
    // how the scan sequence came to exist only inside a test, where no command
    // could reach it. Now the test asks exactly what `openldb bdj` asks,
    // so a change that breaks the command breaks this too.
    let Some(root) = vfs() else { return };
    if ldb_blues::scan::built_driver().is_none() {
        eprintln!("[blues]  SKIPPED: this build compiled no BD-J driver classes");
        return;
    }
    let opts = ldb_blues::ScanOptions {
        // Shorter than the default: this runs in a test suite, and the defaults
        // are tuned for a disc that animates before it decides.
        bdj_ms: 3000,
        hdmv_ms: 2000,
        timeout: std::time::Duration::from_secs(600),
        ..Default::default()
    };
    let got = ldb_blues::scan(&root, &opts).expect("the scan must answer");
    for n in &got.notes {
        eprintln!("[scan]   {n}");
    }
    for t in &got.titles {
        eprintln!("[scan]   title {}: {}", t.title, t.playlists.join(" "));
    }
    eprintln!(
        "[scan]   {} selection(s) over {} title(s)",
        got.selections,
        got.titles.len()
    );
    // Every playlist named must be a real one on the disc. A scan that invents
    // names, or that reports the raw integer as a title id, would pass a test
    // that only counted rows.
    for t in &got.titles {
        for p in &t.playlists {
            assert!(
                root.join("BDMV/PLAYLIST").join(p).is_file(),
                "title {} names {p}, which is not on the disc",
                t.title
            );
        }
    }
}

#[test]
fn a_bdj_title_is_started_and_what_it_plays_is_recorded() {
    const TAG: &str = "play";
    // The question no static reading of this disc can answer: title 1 is BD-J
    // and its object grants access to EVERY playlist, so the only way to learn
    // what it plays is to let its Java run and write down what it asks for.
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };
    let Some(root) = vfs() else { return };

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();
    let container = blues.create_container().unwrap();
    let mut host = ldb_blues::Bridge::new(
        ldb_blues::ClassDir::new(&classes),
        ldb_blues::DirHost::new(&root, "/mnt/vfs"),
    )
    .verbose(std::env::var("LDB_BLUES_TRACE").is_ok());

    // The third string turns on the platform's own log. It is read from the
    // environment so a normal run stays quiet and a diagnostic run says
    // everything -- `LDB_BLUES_LOG=all` is the setting that made the silent
    // failure below readable in the first place.
    let log_sources = std::env::var("LDB_BLUES_LOG").unwrap_or_default();
    let open = ldb_blues::Blob::new(7)
        .with_strings(&["/mnt/vfs", "/mnt/vfs", &log_sources])
        .with_args(&[2000, 0, 0]);
    blues
        .exec_action(container, "ldb.Boot.open", &open)
        .unwrap();
    blues
        .run_until(&mut host, Some(7), Duration::from_secs(120))
        .unwrap();

    let title: i32 = std::env::var("LDB_BLUES_TITLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let wait_ms: i32 = std::env::var("LDB_BLUES_WAIT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8000);
    // A BD-J menu waits for a person. `LDB_BLUES_KEYS=enter,down,enter` presses
    // the buttons instead; empty means "just watch", which is still the default
    // because what a title does UNPROMPTED is the more interesting measurement.
    let keys = std::env::var("LDB_BLUES_KEYS").unwrap_or_default();
    let gap: i32 = std::env::var("LDB_BLUES_KEY_GAP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1500);
    // `LDB_BLUES_FORCE_TITLE` steers the disc's own `selectTitleN` at one title,
    // which is how MakeMKV explores a BD-J disc (see ldb.Boot.Watcher.forceTitle).
    let force: i32 = std::env::var("LDB_BLUES_FORCE_TITLE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(-1);
    let play = ldb_blues::Blob::new(8)
        .with_args(&[title, wait_ms, gap, force])
        .with_strings(&[&keys]);
    blues
        .exec_action(container, "ldb.Boot.play", &play)
        .unwrap();
    let answer = blues
        .run_until(&mut host, Some(8), Duration::from_secs(180))
        .expect("the play action must answer");

    eprintln!(
        "[blues]  title {title}: started={} selections={}",
        answer.args[0], answer.args[1]
    );
    for row in answer.args[2..].chunks(4) {
        if row[0] < 0 {
            eprintln!(
                "[blues]    title {} asks to JUMP to title {}",
                row[3], row[1]
            );
        } else {
            eprintln!(
                "[blues]    title {} plays playlist {:05}.mpls (item {}, mark {})",
                row[3], row[0], row[1], row[2]
            );
        }
    }
    for s in &answer.strings {
        eprintln!("[blues]    saw {s}");
    }
    eprintln!(
        "[blues]  the host served {} file request(s)",
        host.files.log.len()
    );
    for m in host.files.missing.iter().take(10) {
        eprintln!("[blues]    NOT FOUND: {m}");
    }

    // NOT destroy_container: a container holding a live Xlet is torn down by
    // asking the Xlet to stop and then waiting out a STOP timeout it never
    // answers ("release(): STOP timeout, killing Xlet"), which added MINUTES to
    // every run. The measurement is already in hand by this point, so the JVM is
    // simply killed -- `JvmProcess` does it on drop anyway, and a killed JVM
    // holds nothing this host cares about.
    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}

/// A probe action built on `ldb.Boot`'s own page arithmetic.
///
/// It is compiled into the driver directory so the sandbox loads it exactly
/// like `ldb.Boot`, and it answers with the numbers the test checks. The last
/// value is a CONTROL: it asks the real serialiser to write 62 rows, which is
/// the first count that does not fit, so a build whose limit silently vanished
/// cannot pass on an empty assertion.
const PAGING_PROBE: &str = r#"
package ldb;

import blues.Action;
import blues.Blob;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.util.ArrayList;
import java.util.List;

public class PagingProbe {
    public static Action getAction(String name) {
        return "run".equals(name) ? new Run() : null;
    }

    static class Run implements Action {
        public Blob action(Blob in) throws Exception {
            // One row short of the budget, then a title that selects TWO
            // playlists. The pre-title check cannot see the second.
            List<int[]> rows = new ArrayList<int[]>();
            for (int i = 0; i < 59; i++) {
                rows.add(new int[] { 1, i, 0, 0 });
            }
            int dropped = Boot.addSelectionRows(rows, 2, new int[] { 700, 0, 0, 701, 0, 0 });
            int[] args = Boot.pageArgs(rows, 3, 10);
            int serialised = serialises(args);

            // The MEASURED overflow: 59 rows plus THREE selections reached 62
            // rows, 251 args, and `writeExternal` threw mid-answer.
            List<int[]> three = new ArrayList<int[]>();
            for (int i = 0; i < 59; i++) {
                three.add(new int[] { 1, i, 0, 0 });
            }
            int droppedThree =
                Boot.addSelectionRows(three, 3, new int[] { 800, 0, 0, 801, 0, 0, 802, 0, 0 });
            int[] threeArgs = Boot.pageArgs(three, 4, 10);
            int serialisedThree = serialises(threeArgs);

            // The same shape on an EMPTY page: the budget itself must cut a
            // title whose selections alone exceed it.
            List<int[]> many = new ArrayList<int[]>();
            int[] hundred = new int[300];
            for (int i = 0; i < hundred.length; i++) {
                hundred[i] = i;
            }
            int droppedMany = Boot.addSelectionRows(many, 1, hundred);

            // 62 rows = 3 + 248 = 251 args, i.e. 2 + 1004 bytes: refused.
            List<int[]> over = new ArrayList<int[]>();
            for (int i = 0; i < 62; i++) {
                over.add(new int[] { 1, i, 0, 0 });
            }
            int refuses = serialises(Boot.pageArgs(over, 0, 0)) == 0 ? 1 : 0;

            Blob out = new Blob(in.id);
            out.args = new int[] {
                dropped, rows.size(), args.length, serialised,
                droppedThree, three.size(), threeArgs.length, serialisedThree,
                droppedMany, many.size(), refuses,
            };
            return out;
        }

        static int serialises(int[] args) {
            Blob b = new Blob(1);
            b.args = args;
            try {
                ObjectOutputStream o = new ObjectOutputStream(new ByteArrayOutputStream());
                b.writeExternal(o);
                o.flush();
                return 1;
            } catch (IOException e) {
                return 0;
            }
        }
    }
}
"#;

/// Compile a probe class into the driver directory, so `ClassDir` serves it to
/// the sandbox the same way it serves `ldb.Boot`.
fn compile_probe(jar: &std::path::Path, classes: &std::path::Path, source: &str) {
    let src = classes.join("PagingProbe.java");
    std::fs::write(&src, source).expect("the probe source must be writable");
    // `Boot` comes from the freshly compiled driver, `blues.*` from the jar;
    // the extracted tree (when present) is what javac needs to see platform
    // classes that live in `.class.gz` resources, exactly as in compile_driver.
    let extracted = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("java/target/classpath");
    let cp = if extracted.is_dir() {
        format!(
            "{}:{}:{}",
            classes.display(),
            jar.display(),
            extracted.display()
        )
    } else {
        format!("{}:{}", classes.display(), jar.display())
    };
    let status = std::process::Command::new("javac")
        .args(["-nowarn", "--release", "8", "-cp"])
        .arg(&cp)
        .arg("-d")
        .arg(classes)
        .arg(&src)
        .status()
        .expect("javac must be runnable when the driver compiled");
    assert!(status.success(), "javac rejected the paging probe");
    let _ = std::fs::remove_file(&src);
}

/// THE row-budget boundary: a title that selects twice with one row of room
/// must be CUT, not serialised.
///
/// The scan loop checked the budget only BEFORE a title. At 60 rows a title
/// making two selections reached 62, and `blues.Blob.writeExternal` throws at
/// `2 + 4*args.length > 1000` -- the JVM died mid-answer and the host saw a
/// truncated stream. `ldb.Boot.addSelectionRows` now cuts the page after every
/// title; this drives that method and `pageArgs` in the sandbox and hands the
/// result to the REAL serialiser, so raising the budget, or dropping the
/// truncation, turns this red rather than dying on a disc.
#[test]
fn a_page_at_the_row_budget_serialises_and_a_title_cannot_overflow_it() {
    const TAG: &str = "paging";
    let Some(setup) = setup() else { return };
    let Some(classes) = compile_driver(&setup.jar, TAG) else {
        return;
    };
    compile_probe(&setup.jar, &classes, PAGING_PROBE);

    let (mut child, stream) = setup.start(Duration::from_secs(30)).unwrap();
    let mut blues = Blues::on_socket(stream).unwrap();
    blues.handshake().unwrap();
    let container = blues.create_container().unwrap();
    let mut host = ldb_blues::ClassDir::new(&classes);
    blues
        .exec_action(container, "ldb.PagingProbe.run", &ldb_blues::Blob::new(61))
        .unwrap();
    let answer = blues
        .run_until(&mut host, Some(61), Duration::from_secs(30))
        .expect("the paging probe must answer");

    // 59 rows + the first of the title's two selections = 60; the second has
    // nowhere to go and must be reported, not written.
    assert_eq!(
        answer.args[0], 1,
        "59 rows + 2 selections leaves exactly one dropped"
    );
    assert_eq!(answer.args[1], 60, "the page is cut at the budget");
    assert_eq!(answer.args[2], 243, "3 header ints + 60 rows of 4");
    assert!(
        2 + 4 * answer.args[2] <= 1000,
        "the page must fit Blob.writeExternal's 1000-byte limit, got {}",
        2 + 4 * answer.args[2]
    );
    assert_eq!(
        answer.args[3], 1,
        "the real serialiser must accept the cut page"
    );

    // The exact regression: 59 rows + 3 selections is the 62-row page that
    // used to reach `writeExternal` and throw. It must be cut to 60, and the
    // real serialiser must accept the result.
    assert_eq!(
        answer.args[4], 2,
        "59 rows + 3 selections drops the last two"
    );
    assert_eq!(answer.args[5], 60, "and the page stops at the budget");
    assert_eq!(answer.args[6], 243, "same size as any full page");
    assert_eq!(
        answer.args[7], 1,
        "the 62-row answer that used to die must serialise"
    );

    // A title whose selections alone exceed the page is truncated too, rather
    // than trusted to fit because it started on an empty page.
    assert_eq!(answer.args[8], 40, "100 selections: 60 kept, 40 dropped");
    assert_eq!(answer.args[9], 60);

    // The control: without the cut, this is what the old code reached at 62
    // rows, and the real serialiser refuses it.
    assert_eq!(
        answer.args[10], 1,
        "62 rows must be refused by Blob.writeExternal"
    );
    assert!(
        host.missing().is_empty(),
        "nothing may be left unserved: {:?}",
        host.missing()
    );

    drop(blues);
    let _ = child.kill();
    let _ = child.wait();
}
