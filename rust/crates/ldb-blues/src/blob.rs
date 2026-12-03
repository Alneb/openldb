//! `blues.Blob` — the one message type the whole protocol carries.
//!
//! A Blob is `{ int id; int[] args; String[] strings; byte[] data }`. The `id`
//! says what it means, and it means different things in each direction:
//!
//! | id | direction | meaning |
//! |----|-----------|---------|
//! | 1 | JVM -> host | find this class, give me its bytes |
//! | 50 | JVM -> host | stat this path: modified time, length, a file handle |
//! | 51 | JVM -> host | read `args[1]` bytes at `args[2..3]` from handle `args[0]` |
//! | 52 | JVM -> host | close handle `args[0]` |
//! | 53 | JVM -> host | list this directory |
//! | `n + 0x10000000` | JVM -> host | the response to the action whose Blob id was `n` |
//! | `0x1ffffff1` | JVM -> host | that action threw; `strings` name the exception |
//!
//! # The encoding, and its one asymmetry
//!
//! ```text
//! u8 flags   1 = present (always) | 2 = args | 4 = strings | 8 = data
//!           16 = strings are written AFTER the body | 32 = so is data
//! [u32 n, n x i32]        args      when flag 2
//! [u32 n, n x utf]        strings   when flag 4 and NOT flag 16
//!  i32 id
//! [u32 n, n bytes]        data      when flag 8 and NOT flag 32
//! [n x utf]               strings   when flag 16
//! [n bytes]               data      when flag 32
//! ```
//!
//! Java's own `readObjectBody` reads strings and data **inline and always** — it
//! does not implement flags 16 and 32 at all. So a Blob we send must never set
//! them, or the peer silently reads the length as content. This reader does
//! implement them, because the writer that emits them is the *host* side we are
//! replacing, and refusing to parse the format's own trailing form would be a
//! gap that only shows up on a large payload.

use crate::wire::{JavaIn, JavaOut, WireError};
use std::io::{Read, Write};

/// Every Blob id this protocol gives a meaning to, plus the ones it does not.
///
/// A bare `i32` would let a caller compare against the wrong constant and still
/// compile; this makes the classification happen exactly once, here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobKind {
    /// A class the JVM's loader wants; `strings[0]` is its binary name.
    FindClass,
    /// `stat`: `strings[0]` is the path.
    FileStat,
    /// `read(fd = args[0], len = args[1], offset = args[2] << 32 | args[3])`.
    FileRead,
    /// `close(fd = args[0])`.
    FileClose,
    /// List the directory named by `strings[0]`.
    DirList,
    /// The result of the action whose request id was this.
    ActionResponse(i32),
    /// The action threw. `strings[0]` is the class, `strings[1]` the message,
    /// and `data` is a NUL-terminated stack trace.
    ActionException,
    /// Something this host does not model. Never guessed at.
    Other(i32),
}

/// `Server.ACTION_RESPONSE` — added to an action's own id to mark its answer.
pub const ACTION_RESPONSE: i32 = 0x1000_0000;
/// `Server.ACTION_EXCEPTION`.
pub const ACTION_EXCEPTION: i32 = 0x1fff_fff1;

/// The largest `args` array this host accepts. A real request carries a handful
/// (an id, a length, two offset halves); the field is a 4-byte count, so without
/// a bound `0xFFFF_FFFF` asks a `Vec` to reserve 16 GiB before any argument has
/// arrived.
const MAX_ARGS: usize = 4096;
/// The largest `strings` array this host accepts. Real requests carry one or two;
/// the same forged count would reserve roughly 100 GiB of `String`s.
const MAX_STRINGS: usize = 1024;

/// Reject a peer count past this protocol's maximum before it reaches a `Vec`.
fn checked_count(count: u32, max: usize, what: &'static str) -> Result<usize, WireError> {
    let count = count as usize;
    if count > max {
        return Err(WireError::TooLarge {
            what,
            value: count,
            max,
        });
    }
    Ok(count)
}

impl BlobKind {
    pub fn of(id: i32) -> BlobKind {
        match id {
            1 => BlobKind::FindClass,
            50 => BlobKind::FileStat,
            51 => BlobKind::FileRead,
            52 => BlobKind::FileClose,
            53 => BlobKind::DirList,
            ACTION_EXCEPTION => BlobKind::ActionException,
            other if other > ACTION_RESPONSE && other < ACTION_EXCEPTION => {
                BlobKind::ActionResponse(other - ACTION_RESPONSE)
            }
            other => BlobKind::Other(other),
        }
    }
    /// What to print in a log line. Every branch says something specific,
    /// because "blob 51" in a trace is useless when the question is why the
    /// disc's Java stopped asking for bytes.
    pub fn describe(self) -> String {
        match self {
            BlobKind::FindClass => "find a class".into(),
            BlobKind::FileStat => "stat a file".into(),
            BlobKind::FileRead => "read a file".into(),
            BlobKind::FileClose => "close a file".into(),
            BlobKind::DirList => "list a directory".into(),
            BlobKind::ActionResponse(n) => format!("the response to action {n}"),
            BlobKind::ActionException => "an exception thrown by an action".into(),
            BlobKind::Other(n) => format!("blob id {n}, which this host does not model"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blob {
    pub id: i32,
    pub args: Vec<i32>,
    pub strings: Vec<String>,
    pub data: Vec<u8>,
}

impl Blob {
    pub fn new(id: i32) -> Blob {
        Blob {
            id,
            ..Default::default()
        }
    }
    pub fn kind(&self) -> BlobKind {
        BlobKind::of(self.id)
    }
    /// `Blob.getLong`: two `args` making one 64-bit value, high word first.
    /// Returns 0 when the pair is not there, exactly as Java's does — the
    /// protocol relies on that for a field the peer chose not to fill in.
    /// Unused today, and KEPT for the same reason as `wire::read_i64`: this is
    /// `Blob.getLong` and the faithfulness of the mapping is what makes the
    /// protocol auditable against the Java it reimplements.
    /// SCAN-KEEP: mirrors Java's Blob accessors; deleting the unused half of a
    /// symmetric reader makes the next message harder to add and the mapping harder to
    /// check.
    pub fn long_at(&self, index: usize) -> i64 {
        match (self.args.get(index), self.args.get(index + 1)) {
            (Some(hi), Some(lo)) => (i64::from(*hi) << 32) | i64::from(*lo as u32),
            _ => 0,
        }
    }
    pub fn string_at(&self, index: usize) -> Option<&str> {
        self.strings.get(index).map(String::as_str)
    }
    pub fn with_args(mut self, args: &[i32]) -> Blob {
        self.args = args.to_vec();
        self
    }
    pub fn with_strings(mut self, s: &[&str]) -> Blob {
        self.strings = s.iter().map(|x| (*x).to_string()).collect();
        self
    }
    pub fn with_data(mut self, d: Vec<u8>) -> Blob {
        self.data = d;
        self
    }

    /// Write the Blob inline — the only form Java's reader understands.
    pub fn write<W: Write>(&self, out: &mut JavaOut<W>) -> Result<(), WireError> {
        let mut flags = 1u8;
        if !self.args.is_empty() {
            flags |= 2;
        }
        if !self.strings.is_empty() {
            flags |= 4;
        }
        if !self.data.is_empty() {
            flags |= 8;
        }
        out.write_u8(flags)?;
        if flags & 2 != 0 {
            out.write_u32(self.args.len() as u32)?;
            for a in &self.args {
                out.write_i32(*a)?;
            }
        }
        if flags & 4 != 0 {
            out.write_u32(self.strings.len() as u32)?;
            for s in &self.strings {
                out.write_utf(s)?;
            }
        }
        out.write_i32(self.id)?;
        if flags & 8 != 0 {
            out.write_u32(self.data.len() as u32)?;
            out.write_bytes(&self.data)?;
        }
        out.flush()
    }

    /// `Blob.writeBlob(out, null)` is a single zero byte, and it is a real
    /// value: "there is no request", which `pollRequest` returns constantly.
    pub fn write_none<W: Write>(out: &mut JavaOut<W>) -> Result<(), WireError> {
        out.write_u8(0)?;
        out.flush()
    }

    /// Read one Blob, or `None` for the zero flags byte.
    pub fn read<R: Read>(inp: &mut JavaIn<R>) -> Result<Option<Blob>, WireError> {
        let flags = inp.read_u8()?;
        if flags == 0 {
            return Ok(None);
        }
        let mut b = Blob::default();
        let mut n_strings = 0usize;
        if flags & 2 != 0 {
            let n = checked_count(inp.read_u32()?, MAX_ARGS, "arguments")?;
            for _ in 0..n {
                b.args.push(inp.read_i32()?);
            }
        }
        if flags & 4 != 0 {
            n_strings = checked_count(inp.read_u32()?, MAX_STRINGS, "strings")?;
            if flags & 16 == 0 {
                for _ in 0..n_strings {
                    b.strings.push(inp.read_utf()?);
                }
            }
        }
        b.id = inp.read_i32()?;
        let mut data_len = 0usize;
        if flags & 8 != 0 {
            data_len = inp.read_u32()? as usize;
            if flags & 32 == 0 {
                b.data = inp.read_bytes(data_len)?;
            }
        }
        if flags & 16 != 0 {
            for _ in 0..n_strings {
                b.strings.push(inp.read_utf()?);
            }
        }
        if flags & 32 != 0 {
            b.data = inp.read_bytes(data_len)?;
        }
        Ok(Some(b))
    }
}
