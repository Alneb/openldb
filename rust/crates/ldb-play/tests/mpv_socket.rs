//! **The daemon's end of the mpv bridge**, against a fake mpv.
//!
//! This is the wire contract `scripts/openldb-bdj.lua` implements, tested
//! without mpv: a frame becomes a file of premultiplied BGRA plus a
//! `script-message` naming it, and an IPC property-change becomes a BD-J key
//! ordinal. Both are the parts that would fail silently — a wrong stride or a
//! message the script cannot parse shows up as "no menu", which this project has
//! already misdiagnosed twice.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ldb_bdnav::PlaneSize;
use ldb_play::{Mpv, Plane};

fn temp_dir() -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("openldb-mpv-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Poll `f` until it returns `Some` or the deadline passes. The bridge is two
/// threads, so "it happened" is a race to observe, not a value to read.
fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_frame_becomes_a_png_and_a_message_and_a_key_comes_back() {
    let dir = temp_dir();
    let sock = dir.join("mpv.sock");
    let listener = UnixListener::bind(&sock).expect("bind the fake mpv socket");

    // The fake mpv: accept exactly one client, then hand the test both halves.
    let accept = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("the daemon connects");
        let writer = stream.try_clone().expect("clone the socket");
        (writer, BufReader::new(stream))
    });

    let mpv = Mpv::connect(&sock, Duration::from_secs(2)).expect("connects to the fake mpv");
    let (mut writer, mut reader) = accept.join().expect("accept thread");

    // First line, before any frame: the key observation.
    let mut line = String::new();
    reader.read_line(&mut line).expect("observe_property");
    assert!(
        line.contains("observe_property") && line.contains("user-data/openldb/key"),
        "the daemon must ask for keys first: {line}"
    );

    // A 2x2 plane: one opaque red pixel, one half-alpha green pixel and two
    // untouched pixels, so the PNG carries both a colour and transparency.
    let size = PlaneSize::new(2, 2).unwrap();
    let mut plane = Plane::new(size);
    plane.apply(0, 0, 1, 1, &[0xffff_0000]).unwrap();
    plane.apply(1, 0, 1, 1, &[0x8000_ff00]).unwrap();
    mpv.publish(&plane).expect("publishes the frame");

    line.clear();
    reader.read_line(&mut line).expect("the frame message");
    let message: serde_json::Value = serde_json::from_str(&line).expect("valid JSON command");
    let args = message["command"].as_array().expect("a command array");
    assert_eq!(args[0], "script-message");
    assert_eq!(args[1], "openldb-frame");
    assert_eq!(args[2], "add", "an add, not a remove");
    let file = args[3].as_str().expect("a file path");
    assert!(
        file.starts_with("/dev/shm/openldb-bdj-") && file.ends_with("-1.png"),
        "one PNG per frame, named by its sequence: {file}"
    );
    assert_eq!(args[4].as_str(), Some("1"), "the first frame is sequence 1");
    assert_eq!(
        mpv.last_frame().as_deref(),
        Some(Path::new(file)),
        "the frame the report names is the frame mpv was told to load"
    );

    // The file the script loads: a real PNG, at the plane's size.
    let bytes = std::fs::read(file).expect("the frame file exists");
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "a PNG, not raw pixels");
    let width = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
    assert_eq!((width, height), (2, 2), "the PNG keeps the plane's size");

    // The way back: the script's property change becomes the key `--input`
    // would have pressed.
    writer
        .write_all(
            b"{\"event\":\"property-change\",\"id\":1,\"name\":\"user-data/openldb/key\",\
              \"data\":\"{\\\"name\\\":\\\"DOWN\\\",\\\"seq\\\":1}\"}\n",
        )
        .expect("send a key");
    let keys = wait_for("the key to arrive", || {
        let keys = mpv.keys();
        (!keys.is_empty()).then_some(keys)
    });
    assert_eq!(keys, vec![ldb_bdnav::key::DOWN]);

    // mpv going away ends the session, which is how a closed window stops a
    // disc: the same clean stop a deadline takes.
    writer
        .write_all(b"{\"event\":\"shutdown\"}\n")
        .expect("send shutdown");
    wait_for("the shutdown event", || mpv.is_done().then_some(()));

    mpv.close();
    assert!(
        !Path::new(file).exists(),
        "closing must remove the frame file from /dev/shm"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
