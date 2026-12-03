//! **The headless proof**: a BD-J disc paints a frame into a sink.
//!
//! `data/disc/discs/bdj-mini` is a disc with one Xlet (`TestXlet`) that fills
//! the plane blue and draws a yellow rectangle. It is not a real title; it is
//! the smallest disc that can prove the chain "libbluray -> BDJO -> JVM ->
//! Xlet -> ARGB overlay -> sink", with every link observable:
//!
//! ```text
//!   index.bdmv FirstPlayback -> BDJO 00001 -> JAR 00001.jar -> TestXlet
//!   TestXlet paints -> INIT 1920x1080, DRAW ..., FLUSH -> one PNG
//! ```
//!
//! The fixture is a *file tree*, not a drive image, so this needs no drive, no
//! key and no AACS. It does need libbluray's J2SE jar and a Java <= 17, because
//! BD-J is libbluray's; those are skipped explicitly and loudly, and
//! `LDB_STRICT_FIXTURES=1` turns the skip into a failure.

use std::path::Path;
use std::process::Command;

use ldb_play::{InputScript, Options, PngSink, Session};

fn strict() -> bool {
    std::env::var_os("LDB_STRICT_FIXTURES").is_some()
}

fn skip(what: &str) {
    if strict() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}");
}

/// The installed BD-J JVM has to be at most 17: libbluray 1.4's Java AWT bridge
/// uses internal APIs that later JVMs removed. Return the major version we
/// would actually run, or `None` when there is no java at all.
fn java_major() -> Option<u32> {
    let java = std::env::var_os("JAVA_HOME")
        .map(|h| Path::new(&h).join("bin/java"))
        .unwrap_or_else(|| "java".into());
    let out = Command::new(java).arg("-version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    let after = text.split("version \"").nth(1)?;
    let major = after.split(['.', '"']).next()?;
    // 1.8 is the old spelling; every other version starts with the major.
    let major: u32 = major.parse().ok()?;
    Some(if major == 1 {
        after.split('.').nth(1)?.parse().ok()?
    } else {
        major
    })
}

fn have_j2se() -> bool {
    ["/usr/share/java", "/usr/lib/java", "/usr/lib64/java"]
        .iter()
        .map(Path::new)
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .flatten()
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("libbluray-j2se-")
        })
}

#[test]
fn the_smallest_bd_j_disc_paints_one_frame_into_the_sink() {
    let disc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/bdj-mini");
    if !disc.join("BDMV/index.bdmv").is_file() {
        skip(&format!("BD-J fixture at {}", disc.display()));
        return;
    }
    if !have_j2se() {
        skip("libbluray-j2se (BD-J needs libbluray's Java classes)");
        return;
    }
    let Some(major) = java_major() else {
        skip("java (BD-J needs a JVM)");
        return;
    };
    if major > 17 {
        // `use_a_jvm_bdj_supports` would pick 17 below when JAVA_HOME is unset,
        // but an explicit JAVA_HOME pointing at 21 is a real answer: skip.
        if std::env::var_os("JAVA_HOME").is_some() {
            skip(&format!(
                "java {major} at JAVA_HOME; libbluray's BD-J needs <= 17"
            ));
            return;
        }
    }
    let _ = ldb_bdnav::use_a_jvm_bdj_supports();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let out = std::env::temp_dir().join(format!("openldb-bdj-{}-{stamp}", std::process::id()));
    let feed_path = out.join("events.jsonl");
    std::fs::create_dir_all(&out).unwrap();

    let options = Options::default()
        .with_sink(PngSink::first_frame(out.join("frames")))
        .with_feed(ldb_play::EventFeed::create(&feed_path).unwrap())
        .with_input(InputScript::parse("300:ENTER").unwrap())
        .stop_after_frames(1);
    let mut session = Session::open_dir_with(&disc, options).expect("fixture opens");

    // The static half first: the disc names this Xlet, and the JAR is really
    // there. Without this a frame would still pass, but a frame from the wrong
    // class would be indistinguishable.
    let app = session
        .xlet()
        .expect("FirstPlayback should resolve to a BDJO application")
        .app()
        .clone();
    assert_eq!(app.class_name, "TestXlet");
    assert_eq!(app.jar.as_deref(), Some("BDMV/JAR/00001.jar"));
    assert!(app.jar_exists);

    session.start(None).expect("disc starts");
    let report = session.pump(25, 0, |_| {}).expect("pump");

    let png = out.join("frames/frame-00000.png");
    assert!(
        report.frames >= 1,
        "no frame reached the sink: {report:?}; is BD-J running? (events feed: {})",
        feed_path.display()
    );
    assert!(report.draws >= 1, "a frame with no draw: {report:?}");
    assert_eq!(report.plane, (1920, 1080), "{report:?}");
    assert_eq!(report.phase.name(), "stopped");
    assert_eq!(
        report.xlet.map(|s| s.name()),
        Some("active"),
        "a completed frame means initXlet and startXlet returned"
    );
    assert!(png.is_file(), "{} was not written", png.display());

    let png_bytes = std::fs::read(&png).unwrap();
    assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
    let w = u32::from_be_bytes(png_bytes[16..20].try_into().unwrap());
    let h = u32::from_be_bytes(png_bytes[20..24].try_into().unwrap());
    assert_eq!((w, h), (1920, 1080));

    drop(session);
    let feed = std::fs::read_to_string(&feed_path).unwrap();
    assert!(feed.contains("\"kind\":\"frame\""), "{feed}");
    assert!(
        feed.contains("\"kind\":\"input\""),
        "input was not fed:\n{feed}"
    );
    assert!(
        feed.contains("\"name\":\"menu\",\"code\":30,\"param\":1"),
        "the menu plane did not open:\n{feed}"
    );

    let _ = std::fs::remove_dir_all(&out);
}
