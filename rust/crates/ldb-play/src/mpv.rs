//! **The mpv bridge** — the player as a daemon, mpv as the window.
//!
//! mpv cannot be embedded on Wayland (`--wid` is an X11 contract), so this
//! player does not own a window at all. It runs the BD-J session headless, and
//! hands each completed menu plane to a **running mpv** over mpv's own IPC
//! socket:
//!
//! ```text
//!   libbluray -> Plane -> /dev/shm/openldb-bdj-<pid>-<seq>.png
//!                      -> {"command":["script-message","openldb-frame","add",...]}
//!                      -> scripts/openldb-bdj.lua -> loadfile replace
//!
//!   mpv key binding -> user-data/openldb/key -> property-change over IPC
//!                   -> this reader -> bd_user_input  (the --input path)
//! ```
//!
//! # Why PNG + loadfile and not `overlay-add`
//!
//! Measured on mpv 0.41: `overlay-add` accepts a `.bgra` *path* and reports
//! success, but mpv treats the argument as an image the OSD layer must decode,
//! not as raw pixels to map; the frame does not appear. Passing the raw bytes
//! inline fails outright (`argument file has incompatible type`) as soon as a
//! real 1920x1080 plane is 8 MiB of binary with NULs in it. `loadfile` of a PNG,
//! by contrast, is a path mpv's image demuxer is built for, and it is verified
//! end to end by the desktop capture in the session report. The cost is stated
//! plainly: `loadfile ... replace` **replaces the video**. That is right for
//! menus and wrong the day there is a video plane, at which point the frame
//! becomes an OSD layer (`osd-overlay` with `data`), not a new file.
//!
//! # Why the script and not this module runs the command
//!
//! mpv's IPC is one-way for commands *into* mpv; a client cannot make a script
//! run. The script is the only thing that can turn a notification into a
//! `loadfile`, so this module sends it a `script-message` and the script issues
//! the command. mpv's Lua has no socket API, which is why the script does not
//! connect anywhere: the *player* connects to mpv, and the script talks to mpv
//! in-process. Keys travel the other way through a `user-data` property the
//! script sets and this module observes over the same socket — event-driven in
//! both directions, no timer and no polling.
//!
//! # The socket is mpv's
//!
//! `--mpv-socket` is the path mpv is listening on (`--input-ipc-server`). The
//! player is the client, which is what lets one long-lived player serve an mpv
//! that outlives it: closing the connection (or mpv's `shutdown` event) ends
//! the session through [`crate::Session::pump`]'s normal stop.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::input;
use crate::sink::{encode_png, Plane, Sink};

/// The property the Lua script writes a key press into. `user-data` is mpv's
/// script-to-client channel and is observable over IPC.
pub const KEY_PROPERTY: &str = "user-data/openldb/key";

/// The observe id this module registers for [`KEY_PROPERTY`]. Any number is
/// legal; it only has to match the events that come back.
const OBSERVE_ID: u64 = 1;

/// What an incoming IPC line meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeEvent {
    /// A key press, with the BD-J ordinal when the name means something to
    /// BD-J and `None` when it does not (a letter, an unmapped key).
    Key { name: String, code: Option<u32> },
    /// mpv is going away: the window was closed, or it was quit.
    Shutdown,
    /// Replies, logs, property changes for other ids: not ours.
    Other,
}

/// Where frame `seq` is written. One file per flush, named by the sequence, so
/// mpv can still read frame N while frame N+1 is being written and nothing has
/// to be deleted before the loader is done.
pub fn frame_path(seq: u64) -> PathBuf {
    PathBuf::from(format!(
        "/dev/shm/openldb-bdj-{}-{seq}.png",
        std::process::id()
    ))
}

/// The `loadfile` notification, as the Lua script's `script-message` args:
/// `openldb-frame add <file> <seq>`.
///
/// Every argument is a **string**: mpv's `script-message` command takes only
/// strings, and a number there is rejected with `argument N has incompatible
/// type` — which the player would otherwise see as "no menu". Pure, so the wire
/// format has a test that no reader thread can mask.
pub fn frame_message(path: &Path, seq: u64) -> Value {
    json!({
        "command": [
            "script-message", "openldb-frame", "add",
            path.display().to_string(),
            seq.to_string()
        ]
    })
}

/// The notification that the plane is gone (`CLOSE`), so the script stops the
/// image instead of leaving the last menu frozen in the window.
pub fn clear_message(seq: u64) -> Value {
    json!({
        "command": ["script-message", "openldb-frame", "remove", "-", seq.to_string()]
    })
}

/// The `observe_property` that asks mpv to push key presses to us.
pub fn observe_message() -> Value {
    json!({ "command": ["observe_property", OBSERVE_ID, KEY_PROPERTY] })
}

/// Decode one IPC line. Every line is a JSON object; anything else (a shell
/// echo, a partial write) is `Other` rather than an error, because one bad
/// line must not stop a disc.
pub fn event_from_line(line: &[u8]) -> BridgeEvent {
    let Ok(value) = serde_json::from_slice::<Value>(line) else {
        return BridgeEvent::Other;
    };
    match value["event"].as_str() {
        Some("shutdown") => BridgeEvent::Shutdown,
        Some("property-change") if value["id"].as_u64() == Some(OBSERVE_ID) => {
            // `data` is the JSON string the script wrote; a `null` data is the
            // initial answer to `observe_property`, not a press.
            let Some(data) = value["data"].as_str() else {
                return BridgeEvent::Other;
            };
            let Ok(pressed) = serde_json::from_str::<Value>(data) else {
                return BridgeEvent::Other;
            };
            let Some(name) = pressed["name"].as_str() else {
                return BridgeEvent::Other;
            };
            BridgeEvent::Key {
                name: name.to_string(),
                code: input::key_by_name(name),
            }
        }
        _ => BridgeEvent::Other,
    }
}

struct Inner {
    /// The write half of mpv's socket. `None` after [`Mpv::close`].
    out: Mutex<Option<UnixStream>>,
    keys: Mutex<VecDeque<u32>>,
    /// Every frame file this run wrote, so `close` can take them all away.
    frames: Mutex<Vec<PathBuf>>,
    seq: AtomicU64,
    presented: AtomicU64,
    ignored: AtomicU64,
    done: AtomicBool,
}

/// The player's end of the bridge: publish frames, take keys, learn when mpv
/// goes away.
///
/// Cloning is an `Arc` bump. The sink holds one clone, the socket reader another
/// and the pump a third, so no ownership has to move between them.
#[derive(Clone)]
pub struct Mpv {
    inner: Arc<Inner>,
}

impl Mpv {
    /// Connect to `path`, which must be mpv's `--input-ipc-server`.
    ///
    /// Waits up to `wait` for the socket to exist: mpv takes a moment to bind
    /// it, and the two commands are usually typed one after the other. A
    /// timeout is an error that names the mpv flag, because "no such file" from
    /// a Unix socket is the least helpful message in this whole path.
    pub fn connect(path: impl AsRef<Path>, wait: Duration) -> Result<Mpv, String> {
        let path = path.as_ref();
        let started = Instant::now();
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(stream) => break stream,
                Err(_) if started.elapsed() < wait => thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    return Err(format!(
                        "mpv is not listening on {} ({e}); start mpv with \
                         --input-ipc-server={}",
                        path.display(),
                        path.display()
                    ))
                }
            }
        };
        // A read timeout lets the reader notice `done` and exit; it is not how
        // frames are polled (there is nothing to poll).
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));

        let write_half = stream
            .try_clone()
            .map_err(|e| format!("duplicating the mpv socket: {e}"))?;
        let mpv = Mpv {
            inner: Arc::new(Inner {
                out: Mutex::new(Some(write_half)),
                keys: Mutex::new(VecDeque::new()),
                frames: Mutex::new(Vec::new()),
                seq: AtomicU64::new(0),
                presented: AtomicU64::new(0),
                ignored: AtomicU64::new(0),
                done: AtomicBool::new(false),
            }),
        };
        // Before any frame: ask for key presses. mpv answers immediately with a
        // `null` property-change, which `event_from_line` ignores.
        mpv.send(observe_message())?;

        let reader = mpv.clone();
        thread::Builder::new()
            .name("ldb-mpv".into())
            .spawn(move || read_loop(reader, stream))
            .map_err(|e| format!("cannot start the mpv reader thread: {e}"))?;
        Ok(mpv)
    }

    fn lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
        lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn send(&self, value: Value) -> Result<(), String> {
        let mut line = serde_json::to_string(&value).map_err(|e| e.to_string())?;
        line.push('\n');
        let mut out = Self::lock(&self.inner.out);
        let Some(stream) = out.as_mut() else {
            return Err("the mpv connection is closed".into());
        };
        stream
            .write_all(line.as_bytes())
            .map_err(|e| format!("writing to mpv: {e}"))
    }

    /// Hand the newest plane to mpv: write its PNG, then tell the script to
    /// load it.
    ///
    /// The write happens first and the message second, so the file is complete
    /// when mpv opens it. The sequence number in the name means mpv never reads
    /// a frame that is being overwritten; they are all removed at `close`.
    pub fn publish(&self, plane: &Plane) -> Result<(), String> {
        let size = plane.size();
        let seq = self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let path = frame_path(seq);
        let png = encode_png(size, plane.argb());
        std::fs::write(&path, &png)
            .map_err(|e| format!("writing the frame {}: {e}", path.display()))?;
        Self::lock(&self.inner.frames).push(path.clone());
        self.send(frame_message(&path, seq))?;
        self.inner.presented.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// The plane is gone: take the image down rather than freeze the last menu
    /// in the window.
    pub fn clear(&self) {
        let seq = self.inner.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = self.send(clear_message(seq));
    }

    /// Every key mpv sent since the last call, as BD-J ordinals.
    pub fn keys(&self) -> Vec<u32> {
        Self::lock(&self.inner.keys).drain(..).collect()
    }

    /// Queue one BD-J key for the pump. Bounded: a connection that outlives its
    /// session for a moment must not grow a queue nobody reads.
    pub fn press(&self, key: u32) {
        let mut keys = Self::lock(&self.inner.keys);
        if keys.len() < 256 {
            keys.push_back(key);
        } else {
            self.inner.ignored.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A press whose name means nothing to BD-J. Counted so the report can say
    /// so instead of pretending the key was delivered.
    pub fn note_ignored(&self) {
        self.inner.ignored.fetch_add(1, Ordering::SeqCst);
    }

    /// Frames handed to mpv.
    pub fn presented(&self) -> u64 {
        self.inner.presented.load(Ordering::SeqCst)
    }

    /// Presses with no BD-J ordinal.
    pub fn ignored(&self) -> u64 {
        self.inner.ignored.load(Ordering::SeqCst)
    }

    /// The newest frame file, if any. The report and the tests use it to prove
    /// what mpv was told to show.
    pub fn last_frame(&self) -> Option<PathBuf> {
        Self::lock(&self.inner.frames).last().cloned()
    }

    /// The session is over: from the deadline, or from mpv going away.
    pub fn finish(&self) {
        self.inner.done.store(true, Ordering::SeqCst);
    }

    pub fn is_done(&self) -> bool {
        self.inner.done.load(Ordering::SeqCst)
    }

    /// Close the bridge: take the image down, drop the socket, delete every
    /// frame file this run wrote. Safe to call twice and after a natural end
    /// (mpv's `shutdown`): every step is already idempotent. The CLI calls it
    /// explicitly because it leaves the process with `_exit`, which runs no
    /// destructors.
    pub fn close(&self) {
        self.finish();
        self.clear();
        if let Some(stream) = Self::lock(&self.inner.out).take() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        for path in Self::lock(&self.inner.frames).drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Ok(frames) = self.frames.lock() {
            for path in frames.iter() {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// A sink that publishes completed frames to mpv. Everything else the session
/// counts — draws, invalid rectangles, the event feed — is unchanged.
pub struct MpvSink {
    mpv: Mpv,
}

impl MpvSink {
    pub fn new(mpv: Mpv) -> MpvSink {
        MpvSink { mpv }
    }
}

impl Sink for MpvSink {
    fn on_frame(&mut self, plane: &Plane) {
        if let Err(e) = self.mpv.publish(plane) {
            // A frame that cannot reach mpv is not a reason to abandon a disc
            // mid-menu: the session keeps its counters and the report says so.
            // The next successful write recovers.
            eprintln!("[play] mpv: {e}");
        }
    }

    fn on_close(&mut self) {
        self.mpv.clear();
    }
}

/// Read mpv's side of the socket, in lines.
///
/// A 250 ms read timeout is checked against `done` so the thread ends when the
/// session does; the timeout never triggers a frame — frames come from the
/// pump, not from here.
fn read_loop(mpv: Mpv, mut stream: UnixStream) {
    let mut buf = [0u8; 65536];
    let mut pending: Vec<u8> = Vec::new();
    loop {
        if mpv.is_done() {
            return;
        }
        match stream.read(&mut buf) {
            Ok(0) => {
                // mpv closed the connection: the window is gone.
                mpv.finish();
                return;
            }
            Ok(n) => {
                pending.extend_from_slice(&buf[..n]);
                while let Some(end) = pending.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = pending.drain(..=end).collect();
                    match event_from_line(&line[..line.len() - 1]) {
                        BridgeEvent::Key {
                            code: Some(code), ..
                        } => mpv.press(code),
                        BridgeEvent::Key { code: None, .. } => mpv.note_ignored(),
                        BridgeEvent::Shutdown => {
                            mpv.finish();
                            return;
                        }
                        BridgeEvent::Other => {}
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => {
                mpv.finish();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The message the script receives names the file and the sequence, in the
    /// argument order the script reads — and it is all strings, because mpv's
    /// `script-message` rejects numbers.
    #[test]
    fn a_frame_message_carries_the_png_and_the_sequence() {
        let path = frame_path(3);
        assert_eq!(
            path,
            PathBuf::from(format!(
                "/dev/shm/openldb-bdj-{}-3.png",
                std::process::id()
            ))
        );
        assert_eq!(
            frame_message(&path, 3)["command"],
            json!([
                "script-message",
                "openldb-frame",
                "add",
                path.display().to_string(),
                "3"
            ])
        );
        assert_eq!(
            clear_message(4)["command"],
            json!(["script-message", "openldb-frame", "remove", "-", "4"]),
            "a clear must not be read as a frame"
        );
        assert_eq!(
            observe_message()["command"],
            json!(["observe_property", 1, "user-data/openldb/key"])
        );
    }

    /// A key the script sends becomes the ordinal `--input` would have pressed;
    /// a name BD-J does not know is reported, not guessed.
    #[test]
    fn a_property_change_named_key_becomes_its_ordinal() {
        use ldb_bdnav::key;
        let line = br#"{"event":"property-change","id":1,"name":"user-data/openldb/key","data":"{\"name\":\"UP\",\"seq\":1}"}"#;
        assert_eq!(
            event_from_line(line),
            BridgeEvent::Key {
                name: "UP".into(),
                code: Some(key::UP)
            }
        );

        let escape = br#"{"event":"property-change","id":1,"data":"{\"name\":\"ESCAPE\",\"seq\":2}"}"#;
        assert_eq!(
            event_from_line(escape),
            BridgeEvent::Key {
                name: "ESCAPE".into(),
                code: Some(key::POPUP)
            }
        );

        let unknown = br#"{"event":"property-change","id":1,"data":"{\"name\":\"F5\",\"seq\":3}"}"#;
        assert_eq!(
            event_from_line(unknown),
            BridgeEvent::Key {
                name: "F5".into(),
                code: None
            }
        );

        // Not ours: the initial observe answer, other properties, garbage.
        assert_eq!(
            event_from_line(br#"{"event":"property-change","id":1,"data":null}"#),
            BridgeEvent::Other
        );
        assert_eq!(
            event_from_line(br#"{"event":"property-change","id":9,"data":"{}"}"#),
            BridgeEvent::Other
        );
        assert_eq!(event_from_line(b"not json"), BridgeEvent::Other);
        assert_eq!(
            event_from_line(br#"{"event":"shutdown"}"#),
            BridgeEvent::Shutdown
        );
    }
}
