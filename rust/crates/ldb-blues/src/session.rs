//! The host half of the `blues` session: the seven commands, and the loop that
//! answers what the JVM asks for.
//!
//! # Which end connects, and how that was established
//!
//! From the decompiled `makemkvcon` (`FUN_007c6390`, session-033): the host
//! **listens** on a loopback port and spawns
//!
//! ```text
//! <java> -Djava.security.policy=<jar dir>/blues.policy \
//!        -cp <blues.jar> -Djava.security.manager=default \
//!        [--add-opens=java.base/java.lang=ALL-UNNAMED] \
//!        blues.Main connect 127.0.0.1 <port>
//! ```
//!
//! so the JVM is the one that dials in. [`crate::jvm`] reproduces that argv
//! exactly, and this type is what sits on the other end of the socket.
//!
//! # The command set (`blues.Comm.processCommand`)
//!
//! | id | meaning | reply |
//! |----|---------|-------|
//! | 1 | protocol version | `i32` (2) |
//! | 2 | poll for a request | Blob or the null byte |
//! | 3 | wait for a request, `i64` ms | Blob or the null byte |
//! | 4 | submit a response to the request at the head | nothing |
//! | 5 | run an action: `i32` container, UTF name, Blob | nothing *here* |
//! | 6 | create a container | `i32` id |
//! | 7 | destroy a container: `i32` id | `i32` 0 |
//! | 100 | a fixed test Blob | Blob |
//! | `0xffffffff` | end the session | nothing |
//!
//! Command 5 is the one that surprises: the action runs on its own thread and
//! its result comes back later as a *request* (`id + 0x10000000`), so a caller
//! that waits for a reply on the socket waits forever. That asymmetry is why
//! [`Blues::run_until`] exists.

use crate::blob::{Blob, BlobKind};
use crate::wire::{JavaIn, JavaOut, WireError};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum BluesError {
    #[error("{0}")]
    Wire(#[from] WireError),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("the JVM answered protocol version {0}; this host speaks 2")]
    Version(i32),
    #[error("the JVM never sent {what} within {secs}s")]
    Timeout { what: String, secs: u64 },
    #[error("the disc's Java threw {class}: {message}")]
    JavaThrew {
        class: String,
        message: String,
        trace: String,
    },
}

type Result<T> = std::result::Result<T, BluesError>;

/// The protocol version `blues.Comm.cmdGetVersion` returns.
pub const PROTOCOL_VERSION: i32 = 2;

/// What the host does with a request the JVM sends up.
///
/// # Why a trait and not a match in the loop
///
/// The file requests must be answered from *the disc being examined*, and the
/// class requests from a jar; neither belongs in a protocol module. Keeping them
/// behind this trait is also what makes the loop testable without a drive: a
/// test implements it over a directory.
pub trait Host {
    /// Class bytes for a binary name (`com.example.Xlet`), or `None` for
    /// "no such class", which the loader treats as a `ClassNotFoundException`.
    fn find_class(&mut self, _name: &str) -> Option<Vec<u8>> {
        None
    }
    /// `stat`. `want_handle` is the peer's `args[0]`: a file asks for a handle,
    /// a directory does not.
    fn stat(&mut self, _path: &str, _want_handle: bool) -> Option<FileStat> {
        None
    }
    fn read(&mut self, _handle: i32, _offset: u64, _len: usize) -> Option<Vec<u8>> {
        None
    }
    fn close(&mut self, _handle: i32) {}
    /// Directory entries, already in the peer's encoding
    /// (`D`/`N`/`R`/`F`, name, and a native path for `N` and `F`).
    fn list_dir(&mut self, _path: &str) -> Option<Vec<DirEntry>> {
        None
    }
    /// Called for every request, before it is dispatched. The default does
    /// nothing; a CLI passes a closure that narrates the exchange.
    fn trace(&mut self, _direction: &str, _what: &str) {}
}

/// What `stat` (Blob 50) answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    /// Milliseconds since the epoch, as Java measures time.
    pub modified_ms: i64,
    pub length: u64,
    /// The handle later reads refer to. Must be non-zero: the peer treats 0 as
    /// "the stat failed" and will not read.
    pub handle: i32,
}

/// One entry of a directory listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirEntry {
    /// A directory with no path of its own.
    Dir(String),
    /// A directory backed by a host path.
    NativeDir(String, String),
    /// A file with no path of its own.
    File(String),
    /// A file backed by a host path.
    NativeFile(String, String),
}

impl DirEntry {
    /// The peer parses one flat colon-separated string, so that is what is built
    /// here rather than in the loop.
    fn encode(&self, out: &mut String) {
        let (tag, name, path) = match self {
            DirEntry::Dir(n) => ('D', n, None),
            DirEntry::NativeDir(n, p) => ('N', n, Some(p)),
            DirEntry::File(n) => ('R', n, None),
            DirEntry::NativeFile(n, p) => ('F', n, Some(p)),
        };
        if !out.is_empty() {
            out.push(':');
        }
        out.push(tag);
        out.push(':');
        out.push_str(name);
        if let Some(p) = path {
            out.push(':');
            out.push_str(p);
        }
    }
}

/// A connected `blues` session, from the host's side.
pub struct Blues<R: Read, W: Write> {
    inp: JavaIn<R>,
    out: JavaOut<W>,
    /// Action responses that arrived while waiting for something else. Dropping
    /// one because it was not what the caller asked for would lose the answer.
    pending: Vec<Blob>,
}

impl Blues<TcpStream, TcpStream> {
    /// Take over a socket the JVM dialled in on.
    pub fn on_socket(stream: TcpStream) -> Result<Self> {
        stream.set_nodelay(true)?;
        let reader = stream.try_clone()?;
        Blues::new(reader, stream)
    }
}

impl<R: Read, W: Write> Blues<R, W> {
    /// Order matters: our header goes out before theirs is read, because the
    /// peer's `ObjectInputStream` constructor is blocked on ours.
    pub fn new(reader: R, writer: W) -> Result<Self> {
        let out = JavaOut::new(writer)?;
        let inp = JavaIn::new(reader)?;
        Ok(Blues {
            inp,
            out,
            pending: Vec::new(),
        })
    }

    fn command(&mut self, id: i32) -> Result<()> {
        self.out.write_i32(id)?;
        Ok(())
    }

    /// Command 1. Also the handshake worth doing first: it proves the framing is
    /// right before anything harder is attempted.
    pub fn version(&mut self) -> Result<i32> {
        self.command(1)?;
        self.out.flush()?;
        Ok(self.inp.read_i32()?)
    }

    /// Command 1, and refuse anything but the version this host implements.
    pub fn handshake(&mut self) -> Result<()> {
        let v = self.version()?;
        if v != PROTOCOL_VERSION {
            return Err(BluesError::Version(v));
        }
        Ok(())
    }

    /// Command 2: is there a request waiting?
    pub fn poll_request(&mut self) -> Result<Option<Blob>> {
        self.command(2)?;
        self.out.flush()?;
        Ok(Blob::read(&mut self.inp)?)
    }

    /// Command 3: wait up to `timeout` for one. The peer's `Object.wait` treats
    /// 0 as "forever", so a zero timeout is turned into a poll instead — an
    /// accidental infinite block inside a library is not a useful behaviour.
    pub fn wait_request(&mut self, timeout: Duration) -> Result<Option<Blob>> {
        let ms = timeout.as_millis().min(i64::MAX as u128) as i64;
        if ms == 0 {
            return self.poll_request();
        }
        self.command(3)?;
        self.out.write_i64(ms)?;
        self.out.flush()?;
        Ok(Blob::read(&mut self.inp)?)
    }

    /// Command 4: answer the request at the head of the peer's queue.
    /// SCAN-KEEP: one of blues.Comm's seven commands; the protocol is implemented
    /// whole so an unexpected command is answered rather than hung on.
    pub fn submit_response(&mut self, b: &Blob) -> Result<()> {
        self.command(4)?;
        b.write(&mut self.out)?;
        Ok(())
    }

    /// Command 4 with the null Blob: "I cannot answer that". The peer's caller
    /// gets `null`, which every one of its call sites already handles.
    /// SCAN-KEEP: one of blues.Comm's seven commands; see submit_response.
    pub fn submit_nothing(&mut self) -> Result<()> {
        self.command(4)?;
        Blob::write_none(&mut self.out)?;
        Ok(())
    }

    /// Command 5. Returns nothing: the action's answer arrives later as a
    /// request with id `blob.id + ACTION_RESPONSE`.
    pub fn exec_action(&mut self, container: i32, name: &str, b: &Blob) -> Result<()> {
        self.command(5)?;
        self.out.write_i32(container)?;
        self.out.write_utf(name)?;
        b.write(&mut self.out)?;
        Ok(())
    }

    /// Command 6.
    pub fn create_container(&mut self) -> Result<i32> {
        self.command(6)?;
        self.out.flush()?;
        Ok(self.inp.read_i32()?)
    }

    /// Command 7.
    pub fn destroy_container(&mut self, id: i32) -> Result<i32> {
        self.command(7)?;
        self.out.write_i32(id)?;
        self.out.flush()?;
        Ok(self.inp.read_i32()?)
    }

    /// Command 100: a Blob the peer builds from constants. It is the protocol's
    /// own self-test, and the only oracle that can tell a Rust codec it is right
    /// without a disc, a drive or a guess.
    /// SCAN-KEEP: one of blues.Comm's seven commands; see submit_response.
    pub fn test_blob(&mut self) -> Result<Option<Blob>> {
        self.command(100)?;
        self.out.flush()?;
        Ok(Blob::read(&mut self.inp)?)
    }

    /// Send a command this protocol does not define, and read the `i32` 0 that
    /// `AbstractComm.runServerLoop` answers it with. Exists so that behaviour
    /// can be *tested* rather than assumed: a host that probes for a command
    /// needs to know an unknown one is survivable.
    /// SCAN-KEEP: the fallback arm of blues.Comm's dispatch -- reached only by a
    /// command we do not implement, which is exactly when it matters.
    pub fn unknown_command(&mut self, id: i32) -> Result<i32> {
        self.command(id)?;
        self.out.flush()?;
        Ok(self.inp.read_i32()?)
    }

    /// The `0xffffffff` that ends `blues.AbstractComm.runServerLoop`.
    pub fn end_session(&mut self) -> Result<()> {
        self.command(-1)?;
        self.out.flush()?;
        Ok(())
    }

    /// Serve the JVM's requests until an action response with `want` arrives,
    /// or `deadline` passes.
    ///
    /// This is the shape the whole protocol forces: an action's result and the
    /// file reads it needs on the way travel the *same* queue, so a host that
    /// asks for one without serving the other stalls the JVM it is waiting on.
    pub fn run_until<H: Host>(
        &mut self,
        host: &mut H,
        want: Option<i32>,
        deadline: Duration,
    ) -> Result<Blob> {
        if let Some(id) = want {
            if let Some(pos) = self
                .pending
                .iter()
                .position(|b| b.id == id + crate::blob::ACTION_RESPONSE)
            {
                return Ok(self.pending.remove(pos));
            }
        }
        let started = Instant::now();
        loop {
            if started.elapsed() >= deadline {
                return Err(BluesError::Timeout {
                    what: match want {
                        Some(id) => format!("the response to action {id}"),
                        None => "a request".into(),
                    },
                    secs: deadline.as_secs(),
                });
            }
            // A short wait rather than one long one, so the deadline is checked
            // and the caller can be interrupted.
            let Some(req) = self.wait_request(Duration::from_millis(250))? else {
                continue;
            };
            match req.kind() {
                BlobKind::ActionException => {
                    let trace = String::from_utf8_lossy(&req.data)
                        .trim_end_matches('\0')
                        .to_string();
                    return Err(BluesError::JavaThrew {
                        class: req.string_at(0).unwrap_or("?").to_string(),
                        message: req.string_at(1).unwrap_or("").to_string(),
                        trace,
                    });
                }
                BlobKind::ActionResponse(id) => {
                    host.trace("<-", &format!("action {id} answered"));
                    match want {
                        Some(w) if w == id => return Ok(req),
                        _ => self.pending.push(req),
                    }
                }
                kind => {
                    let answer = self.answer(host, &req, kind)?;
                    match answer {
                        Some(b) => self.submit_response(&b)?,
                        None => self.submit_nothing()?,
                    }
                }
            }
        }
    }

    /// Turn one request into its response. Split out so the dispatch can be
    /// tested on its own, without a socket.
    fn answer<H: Host>(
        &mut self,
        host: &mut H,
        req: &Blob,
        kind: BlobKind,
    ) -> Result<Option<Blob>> {
        Ok(match kind {
            BlobKind::FindClass => {
                let name = req.string_at(0).unwrap_or_default();
                let found = host.find_class(name);
                host.trace(
                    "->",
                    &format!(
                        "class {name}: {}",
                        found
                            .as_ref()
                            .map_or("NOT FOUND".into(), |b| format!("{} bytes", b.len()))
                    ),
                );
                // `args[0]` is READ UNCONDITIONALLY by ClientClassLoader
                // (`if (data.args[0] != 0)`), so a response without it throws an
                // ArrayIndexOutOfBounds inside the class loader and surfaces as
                // a ClassNotFoundException three frames away from the cause.
                // args[0] = compression method (0 = none, 8 = deflate),
                // args[1] = the uncompressed size that goes with it.
                found.map(|bytes| {
                    let n = bytes.len() as i32;
                    Blob::new(req.id).with_args(&[0, n]).with_data(bytes)
                })
            }
            BlobKind::FileStat => {
                let path = req.string_at(0).unwrap_or_default();
                let want_handle = req.args.first().copied().unwrap_or(0) != 0;
                let st = host.stat(path, want_handle);
                host.trace(
                    "->",
                    &format!(
                        "stat {path}: {}",
                        st.map_or("no such path".into(), |s| format!(
                            "{} bytes, handle {}",
                            s.length, s.handle
                        ))
                    ),
                );
                st.map(|s| {
                    Blob::new(req.id).with_args(&[
                        (s.modified_ms >> 32) as i32,
                        s.modified_ms as i32,
                        (s.length >> 32) as i32,
                        s.length as i32,
                        s.handle,
                    ])
                })
            }
            BlobKind::FileRead => {
                let handle = req.args.first().copied().unwrap_or(0);
                let len = req.args.get(1).copied().unwrap_or(0).max(0) as usize;
                let offset = ((req.args.get(2).copied().unwrap_or(0) as i64) << 32
                    | i64::from(req.args.get(3).copied().unwrap_or(0) as u32))
                    as u64;
                let got = host.read(handle, offset, len);
                host.trace(
                    "->",
                    &format!(
                        "read handle {handle} @{offset} +{len}: {}",
                        got.as_ref()
                            .map_or("refused".into(), |b| format!("{} bytes", b.len()))
                    ),
                );
                got.map(|d| Blob::new(req.id).with_data(d))
            }
            BlobKind::FileClose => {
                let handle = req.args.first().copied().unwrap_or(0);
                host.close(handle);
                host.trace("->", &format!("close handle {handle}"));
                Some(Blob::new(req.id))
            }
            BlobKind::DirList => {
                let path = req.string_at(0).unwrap_or_default();
                let entries = host.list_dir(path);
                host.trace(
                    "->",
                    &format!(
                        "list {path}: {}",
                        entries
                            .as_ref()
                            .map_or("no such directory".into(), |e| format!(
                                "{} entry(s)",
                                e.len()
                            ))
                    ),
                );
                entries.map(|es| {
                    let mut s = String::new();
                    for e in &es {
                        e.encode(&mut s);
                    }
                    Blob::new(req.id).with_strings(&[&s])
                })
            }
            other => {
                // Never invented: an unmodelled request gets the null answer,
                // which the peer's every call site already handles, and the fact
                // that it happened is reported rather than swallowed.
                host.trace("->", &format!("UNANSWERED: {}", other.describe()));
                None
            }
        })
    }
}
