//! Java's serialization stream, as far as this protocol actually uses it.
//!
//! # Why a Rust program has to speak this at all
//!
//! `blues` puts a `java.io.ObjectOutputStream` on the socket. Every value it
//! sends is a *primitive* — `writeInt`, `writeUTF`, `write(byte[])` — and no
//! object is ever serialised, so none of Java's class-descriptor machinery is
//! needed. What IS needed is the framing those primitives are wrapped in:
//!
//! ```text
//! AC ED 00 05                 stream header: magic, version 5 (written once)
//! 77 <u8 len>  <len bytes>    TC_BLOCKDATA      -- a buffered run of primitives
//! 7A <u32 len> <len bytes>    TC_BLOCKDATALONG  -- the same, over 255 bytes
//! ```
//!
//! An `ObjectOutputStream` buffers primitives and emits one record per flush, so
//! a reader may NOT assume a record boundary sits between two values: a `u32`
//! can straddle two records. Both types here therefore treat block data as a
//! byte stream and refill across records, which is the one design decision in
//! this file that matters.
//!
//! Strings are Java's **modified UTF-8**: a `u16` byte count, then bytes in
//! which `U+0000` is encoded as `C0 80` and characters outside the BMP appear as
//! a surrogate pair encoded as two three-byte sequences. Both are implemented,
//! because a BD-J disc's file names and class names are attacker-controlled
//! input and "we assumed ASCII" is how a parser gets walked off the end.

use std::io::{Read, Write};

/// `AC ED` — `java.io.ObjectStreamConstants.STREAM_MAGIC`.
pub const STREAM_MAGIC: u16 = 0xACED;
/// `00 05` — `STREAM_VERSION`, the only version Java has ever written.
pub const STREAM_VERSION: u16 = 5;
const TC_BLOCKDATA: u8 = 0x77;
const TC_ENDBLOCKDATA: u8 = 0x78;
const TC_RESET: u8 = 0x79;
const TC_BLOCKDATALONG: u8 = 0x7A;
/// Java's own buffer size for block data. Matching it keeps our records the same
/// shape as the peer's, which makes a captured stream comparable byte for byte.
const BLOCK_MAX: usize = 1024;
/// The largest `TC_BLOCKDATALONG` record this reader accepts. Java never writes
/// more than [`BLOCK_MAX`], but the field is a 4-byte length, so without a cap a
/// six-byte record makes the reader reserve 4 GiB before a byte of it arrives.
const BLOCK_DATA_MAX: usize = 1 << 20;
/// `DataInput.readUTF`'s byte count is a `u16`, so this can never be exceeded
/// today; stating the protocol maximum keeps a future widening from silently
/// removing the bound.
const MAX_STRING_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("the peer's stream header is {0:#06x} {1:#06x}, not Java's AC ED 00 05")]
    NotAJavaStream(u16, u16),
    #[error("expected block data, found stream tag {0:#04x}")]
    UnexpectedTag(u8),
    #[error("the stream ended in the middle of a value ({0} of {1} byte(s) read)")]
    Truncated(usize, usize),
    #[error("a modified-UTF-8 string is malformed: {0}")]
    BadUtf8(String),
    #[error("the peer declared {value} {what}, past the protocol maximum of {max}")]
    TooLarge {
        what: &'static str,
        value: usize,
        max: usize,
    },
}

type Result<T> = std::result::Result<T, WireError>;

/// The writing half: primitives in, block-data records out.
pub struct JavaOut<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> JavaOut<W> {
    /// Writes the stream header immediately, exactly as Java's constructor does.
    /// The peer's `ObjectInputStream` constructor blocks until it has read this,
    /// so a host that delays it deadlocks against a peer doing the same.
    pub fn new(mut inner: W) -> Result<Self> {
        inner.write_all(&STREAM_MAGIC.to_be_bytes())?;
        inner.write_all(&STREAM_VERSION.to_be_bytes())?;
        inner.flush()?;
        Ok(JavaOut {
            inner,
            buf: Vec::with_capacity(BLOCK_MAX),
        })
    }

    fn push(&mut self, bytes: &[u8]) -> Result<()> {
        for chunk in bytes.chunks(BLOCK_MAX) {
            if self.buf.len() + chunk.len() > BLOCK_MAX {
                self.drain()?;
            }
            self.buf.extend_from_slice(chunk);
        }
        Ok(())
    }

    /// Emit whatever is buffered as one record. Java picks the short form
    /// whenever it fits, and so does this, so the two produce identical bytes.
    fn drain(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if self.buf.len() <= 255 {
            self.inner
                .write_all(&[TC_BLOCKDATA, self.buf.len() as u8])?;
        } else {
            self.inner.write_all(&[TC_BLOCKDATALONG])?;
            self.inner
                .write_all(&(self.buf.len() as u32).to_be_bytes())?;
        }
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    pub fn write_u8(&mut self, v: u8) -> Result<()> {
        self.push(&[v])
    }
    pub fn write_i32(&mut self, v: i32) -> Result<()> {
        self.push(&v.to_be_bytes())
    }
    pub fn write_u32(&mut self, v: u32) -> Result<()> {
        self.push(&v.to_be_bytes())
    }
    /// SCAN-KEEP: half of a symmetric read/write pair mirroring Java's
    /// DataInput/DataOutput; deleting the unused half makes the next message harder to
    /// add and the mapping harder to check.
    pub fn write_i64(&mut self, v: i64) -> Result<()> {
        self.push(&v.to_be_bytes())
    }
    pub fn write_bytes(&mut self, v: &[u8]) -> Result<()> {
        self.push(v)
    }
    /// `DataOutput.writeUTF`: a `u16` byte count, then modified UTF-8.
    pub fn write_utf(&mut self, s: &str) -> Result<()> {
        let encoded = encode_modified_utf8(s);
        // Java throws on a string whose encoding exceeds 65535 bytes rather than
        // truncating it; refusing here keeps the failure at the same place.
        let len = u16::try_from(encoded.len()).map_err(|_| {
            WireError::BadUtf8(format!(
                "{} bytes is past writeUTF's 65535 limit",
                encoded.len()
            ))
        })?;
        self.push(&len.to_be_bytes())?;
        self.push(&encoded)
    }
    pub fn flush(&mut self) -> Result<()> {
        self.drain()?;
        self.inner.flush()?;
        Ok(())
    }
}

/// The reading half: block-data records in, primitives out.
pub struct JavaIn<R: Read> {
    inner: R,
    buf: Vec<u8>,
    at: usize,
}

impl<R: Read> JavaIn<R> {
    /// Consumes and checks the peer's stream header.
    pub fn new(mut inner: R) -> Result<Self> {
        let mut hdr = [0u8; 4];
        inner.read_exact(&mut hdr)?;
        let magic = u16::from_be_bytes([hdr[0], hdr[1]]);
        let version = u16::from_be_bytes([hdr[2], hdr[3]]);
        if magic != STREAM_MAGIC || version != STREAM_VERSION {
            return Err(WireError::NotAJavaStream(magic, version));
        }
        Ok(JavaIn {
            inner,
            buf: Vec::new(),
            at: 0,
        })
    }

    /// Pull the next block-data record. `TC_RESET` and `TC_ENDBLOCKDATA` carry
    /// no payload and are skipped rather than treated as an error: Java may emit
    /// them, and stopping on one would strand a perfectly good stream.
    fn refill(&mut self) -> Result<()> {
        loop {
            let mut tag = [0u8; 1];
            self.inner.read_exact(&mut tag)?;
            let len = match tag[0] {
                TC_BLOCKDATA => {
                    let mut n = [0u8; 1];
                    self.inner.read_exact(&mut n)?;
                    usize::from(n[0])
                }
                TC_BLOCKDATALONG => {
                    let mut n = [0u8; 4];
                    self.inner.read_exact(&mut n)?;
                    u32::from_be_bytes(n) as usize
                }
                TC_RESET | TC_ENDBLOCKDATA => continue,
                other => return Err(WireError::UnexpectedTag(other)),
            };
            if len > BLOCK_DATA_MAX {
                return Err(WireError::TooLarge {
                    what: "bytes in a block-data record",
                    value: len,
                    max: BLOCK_DATA_MAX,
                });
            }
            self.buf = vec![0u8; len];
            self.inner.read_exact(&mut self.buf)?;
            self.at = 0;
            if len > 0 {
                return Ok(());
            }
        }
    }

    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        // `n` is the peer's number: grow as bytes actually arrive rather than
        // reserving whatever it declared.
        let mut out = Vec::with_capacity(n.min(1 << 20));
        while out.len() < n {
            if self.at >= self.buf.len() {
                // A value that straddles two records is normal, not an error --
                // the writer flushed in the middle of it.
                if let Err(e) = self.refill() {
                    return match e {
                        WireError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                            Err(WireError::Truncated(out.len(), n))
                        }
                        other => Err(other),
                    };
                }
            }
            let want = (n - out.len()).min(self.buf.len() - self.at);
            out.extend_from_slice(&self.buf[self.at..self.at + want]);
            self.at += want;
        }
        Ok(out)
    }

    /// SCAN-KEEP: half of a symmetric read/write pair; see write_i64.
    pub fn read_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn read_i32(&mut self) -> Result<i32> {
        Ok(i32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    pub fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    /// Unused today, and KEPT. This type mirrors Java's `DataInput`/`DataOutput`
    /// pair, and the completeness of that mapping is the point: dropping the
    /// half of a symmetric protocol our current messages happen not to use makes
    /// the next message harder to add and the mirror harder to check against the
    /// thing it mirrors. See `rust/tests/codebase_scan.py` on triaging its list.
    /// SCAN-KEEP: half of a symmetric read/write pair; see write_i64.
    pub fn read_i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    pub fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        self.take(n)
    }
    pub fn read_utf(&mut self) -> Result<String> {
        let n = usize::from(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ));
        if n > MAX_STRING_BYTES {
            return Err(WireError::TooLarge {
                what: "bytes in a string",
                value: n,
                max: MAX_STRING_BYTES,
            });
        }
        let raw = self.take(n)?;
        decode_modified_utf8(&raw)
    }
}

/// Java's modified UTF-8: NUL becomes `C0 80`, and anything outside the BMP is
/// written as its UTF-16 surrogate pair, each half encoded separately.
pub fn encode_modified_utf8(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() + 8);
    for unit in s.encode_utf16() {
        match unit {
            0 => out.extend_from_slice(&[0xC0, 0x80]),
            0x0001..=0x007F => out.push(unit as u8),
            0x0080..=0x07FF => {
                out.push(0xC0 | (unit >> 6) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
            _ => {
                out.push(0xE0 | (unit >> 12) as u8);
                out.push(0x80 | ((unit >> 6) & 0x3F) as u8);
                out.push(0x80 | (unit & 0x3F) as u8);
            }
        }
    }
    out
}

/// The inverse. Decodes to UTF-16 units first and then to a `String`, because
/// that is what makes a surrogate pair reassemble into one character.
pub fn decode_modified_utf8(b: &[u8]) -> Result<String> {
    let mut units: Vec<u16> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (unit, size) = match c {
            0x00..=0x7F => (u16::from(c), 1),
            0xC0..=0xDF => {
                let c2 = *b.get(i + 1).ok_or_else(|| {
                    WireError::BadUtf8(format!("a two-byte sequence at {i} is cut short"))
                })?;
                ((u16::from(c & 0x1F) << 6) | u16::from(c2 & 0x3F), 2)
            }
            0xE0..=0xEF => {
                let c2 = *b.get(i + 1).ok_or_else(|| {
                    WireError::BadUtf8(format!("a three-byte sequence at {i} is cut short"))
                })?;
                let c3 = *b.get(i + 2).ok_or_else(|| {
                    WireError::BadUtf8(format!("a three-byte sequence at {i} is cut short"))
                })?;
                (
                    (u16::from(c & 0x0F) << 12)
                        | (u16::from(c2 & 0x3F) << 6)
                        | u16::from(c3 & 0x3F),
                    3,
                )
            }
            other => {
                return Err(WireError::BadUtf8(format!(
                    "byte {other:#04x} at {i} starts nothing"
                )))
            }
        };
        units.push(unit);
        i += size;
    }
    String::from_utf16(&units).map_err(|e| WireError::BadUtf8(e.to_string()))
}
