//! SCSI passthrough and the drive backends an evm1 record runs against.
//!
//! This crate is the bottom of the stack: it knows how to send a CDB to a Linux
//! optical drive and nothing whatsoever about MakeMKV, LibreDrive or AACS. The
//! knowledge runs one way — the drive-side and disc-side crates depend on this
//! one, never the reverse.
//!
//! Ported from `python/libredrive/evm1.py:530-1799`, which remains the reference oracle:
//! `rust/tests/` replays the same committed capture transcripts through both
//! implementations and diffs the results mechanically.
//!
//! # The safety posture
//!
//! Nothing in this crate writes to a drive unless the caller explicitly builds a
//! request that does. [`DryRunDrive`] is the enforcement point for "inspect
//! without performing", and its opcode policy is an **allowlist**: an opcode we
//! have not classified is treated as state-changing. See the module docs there.

mod backend;
mod degraded;
mod discover;
mod host_objects;
mod medium;
mod request;
mod sense;
mod sgio;
mod synthetic;
mod wrappers;

pub use backend::{Drive, NullDrive};
pub use degraded::{detect_degraded, POWER_CYCLE_ADVICE};
pub use discover::{discover_drives, inquiry_identity, inquiry_name, inquiry_request, DriveNode};
pub use host_objects::{
    HostObjectServices, Issued, HANDLE_BASE, SERVICE_BASE, SERVICE_OBJECT_CREATE, SERVICE_STATUS,
};
pub use medium::{
    classify, probe_medium, MediumState, NotReady, Readiness, ReadyDrive, WaitOptions,
    DEFAULT_MEDIUM_TIMEOUT, DEFAULT_POLL_INTERVAL,
};
pub use request::{hex, hex_spaced, unhex, Direction, ScsiRequest, ScsiResult, Transferred};
pub use sense::{asc_ascq, decode_sense};
pub use sgio::SgioDrive;
pub use synthetic::{DriveIdentity, SyntheticDrive};
pub use wrappers::{
    is_read_only_opcode, DryRunDrive, Exchange, Intercepted, RecordingDrive, ReplayDrive,
};

use std::path::PathBuf;

/// Every way a drive handle, a capture, or a hex field can fail before the VM
/// ever sees a CDB. A *SCSI* failure (CHECK CONDITION) is **not** an error here:
/// it is a delivered answer, and lives in [`ScsiResult`].
#[derive(Debug, thiserror::Error)]
pub enum ScsiError {
    /// Opening the block or generic node failed, or a capture file could not be
    /// read. `path` is the node actually attempted, after the `/dev/srN` ->
    /// `/dev/sgM` upgrade in [`SgioDrive::open`].
    #[error("cannot open {path}: {source}")]
    Open {
        /// The path that was actually opened when the error occurred.
        path: PathBuf,
        /// The OS error (`ENOENT`, `EACCES`, ...).
        #[source]
        source: std::io::Error,
    },
    /// A hex string in a CDB, payload, capture or argument is malformed.
    /// [`unhex`] is the only producer; see `ldb-hex` for what is accepted.
    #[error("not valid hex: {0}")]
    BadHex(String),
    /// A capture file parsed as JSON but is not a transcript: its root is
    /// neither an array of exchanges nor an object with an `exchanges` key.
    #[error("bad capture: {0}")]
    Capture(String),
    /// Invalid JSON in a capture or identity file.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}
