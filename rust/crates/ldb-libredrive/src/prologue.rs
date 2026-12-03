//! The enumeration prologue and the armed-channel token.

use ldb_scsi::{unhex, Drive, ScsiRequest, ScsiResult};

/// The 21 read-only commands makemkvcon sends before the unlock write.
///
/// `(cdb_hex, allocation_length)`.
///
/// # It ends with ONE `46 00 01 0c … 1c 00`, not two (session-021)
///
/// This list is a replay of what `sgio-trace` saw makemkvcon send, and it once
/// carried a DUPLICATE of its own last command. Diffed same-state against
/// makemkvcon on the LG BU40N — both streams captured minutes apart on a drive
/// in the identical not-enabled state — the duplicate is the ONLY difference in
/// the entire pre-write window:
///
/// ```text
/// THEIRS  … 12 …60 00 | 46 00 01 0c …1c 00 |                     3c 01 44 | 3b 06 …1888 -> ENABLED
/// OURS    … 12 …60 00 | 46 00 01 0c …1c 00 | 46 00 01 0c …1c 00 | 3c 01 44 | 3b 06 …1888 -> INERT
/// ```
///
/// Same CDB, same 1888 payload bytes, one extra GET CONFIGURATION between the
/// prologue and the status probe, and the drive accepts the upload with status 0
/// and does nothing with it.
///
/// The 22nd entry was read off a **Pioneer** capture, where makemkvcon does send
/// it twice. That is the hazard of replaying a captured list instead of
/// reproducing the code that generates it: a command that is incidental on one
/// family is load-bearing on another, and nothing in the list says which.
///
/// This is why [`crate::FamilyAssumption`] marks the prologue `confirmed:
/// false`. It is the single most likely reason an unseen drive family fails.
pub const ENUMERATION_PROLOGUE: [(&str, usize); 21] = [
    ("120000002400", 36),
    ("120000002400", 36),
    ("120000006000", 96),
    ("46020000000000014000", 320),
    ("120000006000", 96),
    ("4600010c000000010000", 256),
    ("46000108000000010000", 256),
    ("46020000000000014000", 320),
    ("000000000000", 0),
    ("000000000000", 0),
    ("120000006000", 96),
    ("46020000000000014000", 320),
    ("46020001000000010000", 256),
    ("46020010000000010000", 256),
    ("000000000000", 0),
    ("25000000000000000000", 8),
    ("120000006000", 96),
    ("4600010c000000010000", 256),
    ("46000108000000010000", 256),
    ("120000006000", 96),
    ("4600010c000000001c00", 28),
];

/// A drive that counts what passes through it. Nothing else.
///
/// Exists so the "nothing between the prologue and the write" invariant can be
/// **checked** rather than merely intended — see [`ArmedChannel`].
pub struct CountingDrive<D: Drive> {
    inner: D,
    pub count: usize,
}

impl<D: Drive> CountingDrive<D> {
    pub fn new(inner: D) -> Self {
        Self { inner, count: 0 }
    }
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: Drive> Drive for CountingDrive<D> {
    fn name(&self) -> String {
        self.inner.name()
    }
    fn is_real(&self) -> bool {
        self.inner.is_real()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.count += 1;
        self.inner.execute(req)
    }
}

/// Proof that the enumeration prologue was just replayed, and when.
///
/// # Ground truth (session-013, LG BU40N, `sgio-trace` on both sides)
///
/// MakeMKV issues exactly 21 read-only commands and then the unlock write, with
/// NOTHING in between. Our own capture, diffed command-for-command, matched
/// those 21 byte-for-byte and then inserted 21 more of its own — a READ BUFFER
/// `0x77` signature check, three further runs of the identification VM, and the
/// dry-run probing of the record's entry points — before writing. The write was
/// accepted (status 0) and **inert**. So the prologue ARMS the channel and any
/// traffic after it DISARMS it.
///
/// # Why this is a type and not a comment
///
/// The ordering had already been written down correctly in prose ("the arming
/// must be the LAST thing before the real write") while the code did
/// arm → identify → probe → write anyway. A sentence in a docstring cannot fail.
///
/// This token is **not `Clone`** and `perform_unlock` takes it **by value**, so
/// it cannot be reused for a second write; and [`ArmedChannel::intervening`]
/// must still be 0 at write time, so a channel that was armed and then disturbed
/// is refused rather than silently written through.
#[derive(Debug)]
pub struct ArmedChannel {
    /// The drive's command count at the moment arming finished.
    pub at_count: usize,
    /// How many prologue commands were accepted.
    pub sent: usize,
    /// Prologue commands the drive refused, as `(cdb_hex, reason)`.
    pub refused: Vec<(String, String)>,
}

impl ArmedChannel {
    /// How many commands slipped in since arming. **Must be 0 at write time.**
    pub fn intervening(&self, now: usize) -> usize {
        now.saturating_sub(self.at_count)
    }
}

/// Replay the enumeration prologue.
///
/// A drive that refuses one of these is interesting, but none is individually
/// load-bearing as far as we know, so a refusal is recorded and the sequence
/// continues.
///
/// Returns an [`ArmedChannel`] — a token the write path demands — rather than a
/// plain summary, so "we armed the channel" and "the channel is still armed"
/// cannot drift apart.
/// Optional before/after hook used while arming the vendor channel.
#[allow(type_alias_bounds)]
type StatusHook<'a, D: Drive> = Option<&'a mut dyn FnMut(&mut CountingDrive<D>)>;

pub fn arm_vendor_channel<D: Drive>(
    drive: &mut CountingDrive<D>,
    status: StatusHook<'_, D>,
) -> ArmedChannel {
    let mut sent = 0;
    let mut refused = Vec::new();
    for (cdb_hex, alloc) in ENUMERATION_PROLOGUE {
        let cdb = unhex(cdb_hex).expect("the prologue is a compile-time constant");
        let res = drive.execute(&ScsiRequest::read(cdb, 30, alloc));
        if res.ok() {
            sent += 1;
        } else {
            refused.push((
                cdb_hex.to_string(),
                format!(
                    "ret={} status={} {}",
                    res.ret,
                    res.status,
                    ldb_scsi::decode_sense(&res.sense)
                ),
            ));
        }
    }
    // The record's status entry is the last thing makemkvcon runs before the
    // enable, and it is load-bearing: on the BU40N the 1888-byte upload is
    // accepted and inert without it. `at_count` must be sampled AFTER it, or
    // `perform_unlock` cannot see that the status step was the last command.
    if let Some(status) = status {
        status(drive);
    }
    ArmedChannel {
        at_count: drive.count,
        sent,
        refused,
    }
}
