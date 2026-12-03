//! Backends that wrap another backend: capture, dry-run, replay.

use std::collections::HashMap;

use crate::{hex, hex_spaced, unhex, Drive, ScsiError, ScsiRequest, ScsiResult, Transferred};

/// One recorded request/response pair, as stored in a capture JSON file.
///
/// Field names match the Python `RecordingDrive` transcript exactly, so the two
/// implementations read and write the same files.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Exchange {
    /// CDB, lowercase hex.
    pub cdb: String,
    /// Timeout the request carried, seconds.
    pub timeout_s: u32,
    /// Data-OUT payload, lowercase hex (empty when there was none).
    pub data_out: String,
    /// Capacity the VM asked for.
    pub data_in_len: usize,
    /// Transport result: `0` delivered, negative never reached the drive.
    pub ret: i32,
    /// SCSI status byte; `0` = GOOD.
    pub status: u8,
    /// Inbound bytes actually returned, lowercase hex.
    pub data_in: String,
    /// Sense bytes, lowercase hex.
    pub sense: String,
    /// The backend's explanation, kept so a replay names its origin.
    pub explanation: String,
}

/// Wraps another backend and keeps every exchange, so a run against real
/// hardware becomes a replayable, checkable artifact.
pub struct RecordingDrive<D: Drive> {
    inner: D,
    /// Every exchange, in order, including refused ones — the transcript is a
    /// log, not a success log.
    pub exchanges: Vec<Exchange>,
}

impl<D: Drive> RecordingDrive<D> {
    /// Wrap a backend. Nothing is recorded until a command runs.
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            exchanges: Vec::new(),
        }
    }
    /// Recover the wrapped backend once the run is over, keeping its recorder
    /// attached; the exchanges are read through `self.exchanges` before this.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: Drive> Drive for RecordingDrive<D> {
    fn name(&self) -> String {
        format!("recording:{}", self.inner.name())
    }
    fn is_real(&self) -> bool {
        self.inner.is_real()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        let res = self.inner.execute(req);
        self.exchanges.push(Exchange {
            cdb: hex(&req.cdb),
            timeout_s: req.timeout_s,
            data_out: hex(&req.data_out),
            data_in_len: req.data_in_len,
            ret: res.ret,
            status: res.status,
            data_in: hex(&res.data_in),
            sense: hex(&res.sense),
            explanation: res.explanation.clone(),
        });
        res
    }
}

/// A command the dry run refused to send.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Intercepted {
    /// CDB, lowercase hex.
    pub cdb: String,
    /// Data-OUT payload that would have been sent, lowercase hex.
    pub data_out: String,
    /// Capacity the program asked for.
    pub data_in_len: usize,
    /// Opcode, or `-1` for an empty CDB.
    pub opcode: i16,
}

/// MMC/SPC opcodes that only READ. Anything not here is assumed to write.
///
/// The policy is **allowlist, not denylist**, and that direction is the whole
/// point: a new or vendor opcode we have not classified must be treated as
/// potentially state-changing, not waved through. Getting this backwards once
/// would defeat the entire purpose of a dry run.
///
/// `0x1E` (PREVENT/ALLOW MEDIUM REMOVAL) and `0xBB` (SET CD SPEED) are
/// deliberately **absent**: both can perturb drive state, and `0xBB` in
/// particular is the open/close bracket around the VID peek.
const READ_ONLY_OPCODES: &[u8] = &[
    0x00, // TEST UNIT READY
    0x03, // REQUEST SENSE
    0x12, // INQUIRY
    0x1A, // MODE SENSE(6)
    0x23, // READ FORMAT CAPACITIES
    0x25, // READ CAPACITY(10)
    0x28, // READ(10)
    0x3C, // READ BUFFER  <- the 0xB0 microcode-window read
    0x43, // READ TOC/PMA/ATIP
    0x46, // GET CONFIGURATION
    0x4A, // GET EVENT STATUS NOTIFICATION
    0x51, // READ DISC INFORMATION
    0x52, // READ TRACK INFORMATION
    0x5A, // MODE SENSE(10)
    0xA4, // REPORT KEY (read side of the key class)
    0xA8, // READ(12)
    0xAC, // GET PERFORMANCE
    0xAD, // READ DISC STRUCTURE
    0xBA, // SCAN
];

/// Is this opcode classed as read-only by [`DryRunDrive`]? Unknown opcodes are
/// **not**: the policy is an allowlist, so a vendor command nobody classified
/// counts as a write.
pub fn is_read_only_opcode(op: u8) -> bool {
    READ_ONLY_OPCODES.contains(&op)
}

/// Pass read-only commands to a real drive; intercept every write.
///
/// This is the safety wrapper that makes "inspect the unlock sequence without
/// performing it" a real, enforceable operation rather than a promise. The
/// type-5 seed program needs to read the drive's microcode window (READ BUFFER
/// `0xB0`) *and* issue a vendor WRITE BUFFER that changes firmware state.
/// Wrapping the real drive in this backend lets the program run and read, so we
/// learn the exact write CDB and data it wants — while that write is CAPTURED
/// and NEVER sent to the hardware.
pub struct DryRunDrive<D: Drive> {
    inner: D,
    /// Every command the run tried to send, in order. This is the artifact the
    /// dry run exists to produce.
    pub intercepted: Vec<Intercepted>,
    /// Print an "INTERCEPTED" notice per write; `false` silences them (tests).
    pub announce: bool,
}

impl<D: Drive> DryRunDrive<D> {
    /// Wrap a backend. Interceptions announce themselves on stderr by default.
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            intercepted: Vec::new(),
            announce: true,
        }
    }
    /// Suppress the per-write stderr notice; the intercept log is unaffected.
    pub fn silent(mut self) -> Self {
        self.announce = false;
        self
    }
    /// Recover the wrapped backend and its log.
    pub fn into_inner(self) -> D {
        self.inner
    }
    /// The wrapped drive, for the `--allow-write` path that must bypass the
    /// interceptor while still owning the wrapper (and its intercept log).
    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }
}

impl<D: Drive> Drive for DryRunDrive<D> {
    fn name(&self) -> String {
        format!("dry-run:{}", self.inner.name())
    }
    fn is_real(&self) -> bool {
        self.inner.is_real()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        let op = req.cdb.first().copied();
        if let Some(op) = op {
            if is_read_only_opcode(op) && req.data_out.is_empty() {
                // Read-only AND carrying no outbound payload: safe to pass through.
                return self.inner.execute(req);
            }
        }
        // Everything else is a (possible) write. Capture it, refuse to send it,
        // and hand the VM a benign success so the program keeps running far
        // enough to reveal what it intended.
        self.intercepted.push(Intercepted {
            cdb: hex(&req.cdb),
            data_out: hex(&req.data_out),
            data_in_len: req.data_in_len,
            opcode: req.opcode(),
        });
        if self.announce {
            eprintln!(
                "[dry-run] INTERCEPTED write, NOT sent to drive: cdb={} out={}B",
                hex_spaced(&req.cdb),
                req.data_out.len()
            );
        }
        // The synthetic GOOD claims the full transfer, because a program that
        // checks "did all my bytes land?" must be able to keep running in a dry
        // run -- that is the whole point of the interceptor. It is a fiction, and
        // it is named as one in the explanation.
        let transferred = match req.direction() {
            crate::Direction::FromDrive => Transferred::In(req.data_in_len),
            crate::Direction::ToDrive => Transferred::Out(req.data_out.len()),
            crate::Direction::None => Transferred::None,
        };
        ScsiResult::new(
            0,
            0,
            vec![0u8; req.data_in_len],
            Vec::new(),
            transferred,
            "DryRunDrive intercepted a state-changing command and returned a \
             synthetic GOOD without touching the drive",
        )
    }
}

/// Replays a `RecordingDrive` transcript, matched by CDB.
///
/// First occurrence wins (`setdefault` in Python), so a transcript that asked
/// the same question twice answers with the first reply both times.
pub struct ReplayDrive {
    by_cdb: HashMap<String, Replayed>,
}

/// One exchange with its hex already decoded, so a corrupt transcript fails at
/// load rather than replaying as a silent empty answer.
struct Replayed {
    ret: i32,
    status: u8,
    data_in: Vec<u8>,
    sense: Vec<u8>,
}

impl ReplayDrive {
    /// Index a transcript by CDB. Fails on the first exchange whose `data_in` or
    /// `sense` is not hex, so a corrupt capture fails at load rather than
    /// replaying as a silent empty answer.
    pub fn new(exchanges: impl IntoIterator<Item = Exchange>) -> Result<Self, ScsiError> {
        let mut by_cdb = HashMap::new();
        for e in exchanges {
            if by_cdb.contains_key(&e.cdb) {
                continue;
            }
            let replayed = Replayed {
                ret: e.ret,
                status: e.status,
                data_in: unhex(&e.data_in)?,
                sense: unhex(&e.sense)?,
            };
            by_cdb.insert(e.cdb, replayed);
        }
        Ok(Self { by_cdb })
    }

    /// Load a capture file. Accepts either a bare JSON array of exchanges or an
    /// object with an `exchanges` key, which is how the drive captures under
    /// `data/libredrive/drives/*/capture/` are written.
    pub fn from_json(text: &str) -> Result<Self, ScsiError> {
        let v: serde_json::Value = serde_json::from_str(text)?;
        let arr = match &v {
            serde_json::Value::Array(_) => v.clone(),
            serde_json::Value::Object(map) => map
                .get("exchanges")
                .cloned()
                .ok_or_else(|| ScsiError::Capture("no `exchanges` key in capture object".into()))?,
            _ => {
                return Err(ScsiError::Capture(
                    "capture is neither array nor object".into(),
                ))
            }
        };
        let exchanges: Vec<Exchange> = serde_json::from_value(arr)?;
        Self::new(exchanges)
    }

    /// Read and index a capture from disk. Any I/O error becomes
    /// [`ScsiError::Open`] naming the path.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self, ScsiError> {
        let text = std::fs::read_to_string(path.as_ref()).map_err(|source| ScsiError::Open {
            path: path.as_ref().to_path_buf(),
            source,
        })?;
        Self::from_json(&text)
    }

    /// Number of distinct CDBs indexed (duplicates collapsed, first wins).
    pub fn len(&self) -> usize {
        self.by_cdb.len()
    }
    /// True when the transcript contained no usable exchange.
    pub fn is_empty(&self) -> bool {
        self.by_cdb.is_empty()
    }
}

impl Drive for ReplayDrive {
    fn name(&self) -> String {
        "replay".into()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        let Some(e) = self.by_cdb.get(&hex(&req.cdb)) else {
            return ScsiResult::refused(format!(
                "CDB {} not in the transcript",
                hex_spaced(&req.cdb)
            ));
        };
        let (data_in, sense) = (e.data_in.clone(), e.sense.clone());
        // A transcript records what came back, so the transfer count follows the
        // recorded direction rather than being re-derived from the request.
        let transferred = if !data_in.is_empty() {
            Transferred::In(data_in.len())
        } else if !req.data_out.is_empty() {
            Transferred::Out(req.data_out.len())
        } else {
            Transferred::None
        };
        ScsiResult::new(
            e.ret,
            e.status,
            data_in,
            sense,
            transferred,
            "replayed from a recorded transcript",
        )
    }
}
