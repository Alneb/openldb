//! The CLI must EXIT after `stopped`, not be left alive by libbluray's JVM.
//!
//! This is separate from the frame test on purpose: that one proves the sink,
//! this one proves the process reaches its exit path with the events file
//! flushed. libbluray keeps the BD-J JVM alive after `bd_close`; a normal return
//! from `main` then waits on its non-daemon threads forever.
//!
//! Skipped explicitly without the fixture, libbluray-j2se or a Java <= 17.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn skip(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}");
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

fn java_major() -> Option<u32> {
    let java = std::env::var_os("JAVA_HOME")
        .map(|h| Path::new(&h).join("bin/java"))
        .unwrap_or_else(|| "java".into());
    let out = Command::new(java).arg("-version").output().ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    let after = text.split("version \"").nth(1)?;
    let major: u32 = after.split(['.', '"']).next()?.parse().ok()?;
    Some(if major == 1 {
        after.split('.').nth(1)?.parse().ok()?
    } else {
        major
    })
}

#[test]
fn the_headless_cli_exits_and_writes_its_events_file() {
    let disc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/bdj-mini");
    if !disc.join("BDMV/index.bdmv").is_file() {
        skip("BD-J fixture");
        return;
    }
    if !have_j2se() {
        skip("libbluray-j2se");
        return;
    }
    if java_major().is_none_or(|m| m > 17) {
        skip("a Java <= 17 (libbluray's BD-J)");
        return;
    }
    let _ = ldb_bdnav::use_a_jvm_bdj_supports();

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("openldb-exit-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let png = dir.join("menu.png");
    let feed = dir.join("events.jsonl");

    let mut child = Command::new(env!("CARGO_BIN_EXE_openldb-play"))
        .arg("--disc-dir")
        .arg(&disc)
        .arg("--headless")
        .arg("--seconds")
        .arg("3")
        .arg("--png")
        .arg(&png)
        .arg("--events-file")
        .arg(&feed)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("openldb-play starts");

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                panic!(
                    "openldb-play did not exit within 20 s; its JVM kept the process alive \
                     (events file {} B)",
                    std::fs::metadata(&feed).map(|m| m.len()).unwrap_or(0)
                );
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    assert!(
        status.success(),
        "openldb-play exited with {status}; teardown was not clean"
    );
    assert!(
        png.is_file(),
        "{} is not a file (PNG semantics)",
        png.display()
    );
    let bytes = std::fs::metadata(&feed).expect("events file exists").len();
    assert!(bytes > 0, "events file was never flushed");
    let _ = std::fs::remove_dir_all(&dir);
}
