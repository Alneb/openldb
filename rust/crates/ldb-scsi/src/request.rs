//! One SCSI command and its answer.
//!
//! Ported from `python/libredrive/evm1.py:530-600`. The shapes here are load-bearing;
//! the comments say which bug each one prevents.

use std::fmt;

/// One host-call-#6 invocation, as assembled from the VM's request block.
#[derive(Clone, PartialEq, Eq)]
pub struct ScsiRequest {
    /// The command descriptor block, as the record assembled it. Length is
    /// significant: 16 bytes with a zero opcode is a host-object service, not a
    /// command (see [`crate::HostObjectServices`]).
    pub cdb: Vec<u8>,
    /// Per-command timeout, in seconds, as the record's request block gave it.
    pub timeout_s: u32,
    /// Bytes the VM wants sent TO the drive (may be empty).
    pub data_out: Vec<u8>,
    /// Bytes the VM expects back FROM the drive.
    pub data_in_len: usize,
}

/// Which data phase a request uses.
///
/// NOTE this is a *precedence*, not an exclusivity: `evm1.py`'s `SgioDrive`
/// tests `data_in_len` first and `data_out` only in the `elif`, so a request
/// carrying both is treated as inbound. Reproduced exactly rather than
/// "cleaned up", because a record that sets both must keep behaving the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// No data phase.
    None,
    /// Data phase into the drive (data-OUT).
    ToDrive,
    /// Data phase out of the drive (data-IN).
    FromDrive,
}

impl ScsiRequest {
    /// Assemble a request with an explicit data phase. Prefer the named
    /// [`ScsiRequest::none`] / [`ScsiRequest::read`] / [`ScsiRequest::write`]
    /// constructors, which cannot set both directions at once.
    pub fn new(
        cdb: impl Into<Vec<u8>>,
        timeout_s: u32,
        data_out: impl Into<Vec<u8>>,
        data_in_len: usize,
    ) -> Self {
        Self {
            cdb: cdb.into(),
            timeout_s,
            data_out: data_out.into(),
            data_in_len,
        }
    }

    /// A command with no data phase.
    pub fn none(cdb: impl Into<Vec<u8>>, timeout_s: u32) -> Self {
        Self::new(cdb, timeout_s, Vec::new(), 0)
    }

    /// A command that reads `data_in_len` bytes back.
    pub fn read(cdb: impl Into<Vec<u8>>, timeout_s: u32, data_in_len: usize) -> Self {
        Self::new(cdb, timeout_s, Vec::new(), data_in_len)
    }

    /// A command that sends `data_out` to the drive.
    pub fn write(cdb: impl Into<Vec<u8>>, timeout_s: u32, data_out: impl Into<Vec<u8>>) -> Self {
        Self::new(cdb, timeout_s, data_out, 0)
    }

    /// Group-0 opcode, or `-1` for an empty CDB. `i16` (not `u8`) because that
    /// is the value the VM and the dry-run log carry, and a negative cannot be
    /// confused with a real opcode.
    pub fn opcode(&self) -> i16 {
        self.cdb.first().map_or(-1, |b| i16::from(*b))
    }

    /// Which data phase this request will use, applying the Python oracle's
    /// precedence (inbound wins when both are set).
    pub fn direction(&self) -> Direction {
        if self.data_in_len != 0 {
            Direction::FromDrive
        } else if !self.data_out.is_empty() {
            Direction::ToDrive
        } else {
            Direction::None
        }
    }
}

impl fmt::Display for ScsiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cdb={} timeout={}s out={}B in={}B",
            hex_spaced(&self.cdb),
            self.timeout_s,
            self.data_out.len(),
            self.data_in_len
        )
    }
}

impl fmt::Debug for ScsiRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// How many bytes moved, and in which direction.
///
/// # The bug this type exists to make unrepresentable (session-021)
///
/// In Python this was an `Optional[int]` field with a `None` default, and
/// `transferred` fell back to `len(data_in)` — so **every data-OUT command
/// reported 0 bytes transferred**, however well it went.
///
/// That silently broke the LibreDrive enable. Record #274's own program, at VM
/// `0x083d8`, does:
///
/// ```text
///   0x083d8  ldr  r3, [sp, #0x10]   ; bytes transferred, as WE report it
///   0x083da  cmp  r3, r4            ; == the 1888 we asked it to send?
///   0x083dc  bne  #0x83f6           ; no  -> the error path
///   0x083de  movs r3, #4            ; yes -> issue the next CDB, `3c 01 45`
///   ...
///   0x08400  ldr  r0, =0xff127000   ; the not-equal path's error code
/// ```
///
/// The drive accepted all 1888 bytes with status 0; we told the program 0 had
/// moved; it took the `bne`, returned `0xFF127000`, and never issued the
/// `3c 01 45` that follows the upload in makemkvcon's own wire trace. The
/// enable looked "accepted but inert" for four sessions and the drive was never
/// at fault. See `docs/HOST-VALUE-BUGS.md`.
///
/// Here there is no default and no fallback: a backend must *say* which case it
/// is, and `Out` can only be built from a count the backend actually computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transferred {
    /// No data phase; nothing moved.
    None,
    /// Inbound: the count is the length of `data_in`.
    In(usize),
    /// Outbound: bytes the drive ACCEPTED. For a real drive this is
    /// `data_out.len() - resid`, taken from the kernel — never assumed equal
    /// to the request.
    Out(usize),
}

impl Transferred {
    /// Bytes moved, whichever direction. Never a fallback: the variant must
    /// have been chosen by the backend.
    pub fn count(self) -> usize {
        match self {
            Transferred::None => 0,
            Transferred::In(n) | Transferred::Out(n) => n,
        }
    }
}

/// The answer to a [`ScsiRequest`].
///
/// Both `explanation` and `transferred` are mandatory constructor arguments and
/// neither has a default. Every backend must say in words where its answer came
/// from, because a silently-wrong drive answer produces a silently-wrong salt,
/// and a wrong salt merely looks like "record not found" three layers up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScsiResult {
    /// The value the VM sees in r0. `0` = ok, negative = failure.
    ///
    /// This is the **transport** result, NOT the SCSI status. A CHECK CONDITION
    /// is a *delivered, answered* command and comes back as `ret == 0` with a
    /// non-zero `status`; the record's program inspects `status` and the sense
    /// itself. Ground truth (session-007): the LibreDrive unlock's MODE
    /// SELECT(10) is refused with `5/26/00` and MakeMKV's program carries on,
    /// issuing the WRITE BUFFER that actually unlocks the drive as its very next
    /// command. Reporting that refusal as `ret = -2` aborted our VM one command
    /// before the unlock.
    pub ret: i32,
    /// SCSI status byte. 0 = GOOD.
    pub status: u8,
    /// Inbound bytes, truncated to what the kernel says actually arrived
    /// (`data_in_len - resid`). Empty for data-OUT and dataless commands.
    pub data_in: Vec<u8>,
    /// Sense bytes, fetched separately via the SENSE_READ host call.
    pub sense: Vec<u8>,
    /// Where the answer came from, in words. Mandatory: a silently-wrong drive
    /// answer produces a silently-wrong salt, which looks like "record not
    /// found" three layers up.
    pub explanation: String,
    /// Bytes moved, with the direction that decides how to read the count.
    transferred: Transferred,
}

impl ScsiResult {
    /// Build an answer. Both `transferred` and `explanation` are mandatory and
    /// have no default; see [`Transferred`] for the bug that removed the default.
    pub fn new(
        ret: i32,
        status: u8,
        data_in: Vec<u8>,
        sense: Vec<u8>,
        transferred: Transferred,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            ret,
            status,
            data_in,
            sense,
            explanation: explanation.into(),
            transferred,
        }
    }

    /// A refusal that never reached a drive. `ret = -2` is makemkvcon's own
    /// dummy-dispatcher answer (`0x83A4A0` is a one-liner returning `0xFFFFFFFE`).
    pub fn refused(explanation: impl Into<String>) -> Self {
        Self::new(
            -2,
            0,
            Vec::new(),
            Vec::new(),
            Transferred::None,
            explanation,
        )
    }

    /// Bytes that moved, in whichever direction this command used.
    pub fn transferred(&self) -> usize {
        self.transferred.count()
    }

    /// The transferred count together with its direction.
    pub fn transfer(&self) -> Transferred {
        self.transferred
    }

    /// True when the command was delivered AND the drive liked it.
    pub fn ok(&self) -> bool {
        self.ret == 0 && self.status == 0
    }
}

pub use ldb_hex::{encode as hex, encode_spaced as hex_spaced};

/// Parse lowercase/uppercase hex, ignoring ASCII whitespace.
pub fn unhex(s: &str) -> Result<Vec<u8>, crate::ScsiError> {
    ldb_hex::decode(s).map_err(|_| crate::ScsiError::BadHex(s.to_string()))
}
