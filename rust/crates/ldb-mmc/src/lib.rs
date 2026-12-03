//! The MMC layer: plain reads, capacity, profiles, and the enforcement verdict.
//!
//! Ported from `python/disc/disc.py:63-419`.
//!
//! # The one claim this file exists to test
//!
//! On a drive whose enforcer has been removed there is **no separate "raw read"
//! command** to find: protected sectors come back through exactly the same
//! `READ(12)`, as ciphertext. On a compliant drive the same CDB against the same
//! LBA returns `0x6F/0x03` instead. One command, two outcomes, and the
//! difference is the entire LibreDrive claim.

use ldb_scsi::{Drive, ReadyDrive, ScsiRequest, ScsiResult};

pub mod aacs;
pub mod key;
/// The mechanism's own serial + firmware date (not the USB bridge's INQUIRY).
pub mod mechanism;
use serde::Serialize;

/// INQUIRY — identity.
pub const OP_INQUIRY: u8 = 0x12;
/// READ CAPACITY(10) — last LBA and block size.
pub const OP_READ_CAPACITY_10: u8 = 0x25;
/// READ(12) — the 12-byte read the whole LibreDrive claim rests on.
pub const OP_READ_12: u8 = 0xA8;
/// GET CONFIGURATION — current profile and feature list.
pub const OP_GET_CONFIGURATION: u8 = 0x46;
/// Default per-command timeout, seconds.
pub const DEFAULT_TIMEOUT_S: u32 = 20;

/// GET CONFIGURATION "current profile" — what the drive thinks is loaded.
///
/// Shape matters more than the list: an unknown profile is **reported by
/// number** rather than swallowed, so a disc type nobody here has seen still
/// degrades to a useful answer instead of "unknown".
pub fn profile_name(p: u16) -> String {
    match p {
        0x00 => "No current profile (no disc / not determined)".into(),
        0x08 => "CD-ROM".into(),
        0x09 => "CD-R".into(),
        0x0A => "CD-RW".into(),
        0x10 => "DVD-ROM".into(),
        0x11 => "DVD-R sequential".into(),
        0x12 => "DVD-RAM".into(),
        0x13 => "DVD-RW restricted overwrite".into(),
        0x14 => "DVD-RW sequential".into(),
        0x1A => "DVD+RW".into(),
        0x1B => "DVD+R".into(),
        0x40 => "BD-ROM".into(),
        0x41 => "BD-R sequential (SRM)".into(),
        0x42 => "BD-R random (RRM)".into(),
        0x43 => "BD-RE".into(),
        0x50 => "HD DVD-ROM".into(),
        other => format!("unknown profile 0x{other:04X}"),
    }
}

/// Which family of optical medium a profile belongs to.
///
/// # Why an enum and not three `is_*_profile` predicates
///
/// There were two of those in the disc CLI (`is_dvd_profile`, `is_bd_profile`),
/// they answered overlapping questions, and a third caller wanting "how fast is
/// 1x here?" would have grown a third. A family is one fact about the loaded
/// disc, so it is read once and matched exhaustively — a profile that belongs to
/// no known family is `Other`, which callers must handle rather than silently
/// falling into a `false`.
///
/// The ranges are MMC's own reservations rather than the handful of values in
/// use, so a profile added later still lands in the right family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum DiscFamily {
    /// CD family (`0x0008..=0x000F`).
    Cd,
    /// DVD family (`0x0010..=0x001F`).
    Dvd,
    /// Blu-ray family (`0x0040..=0x004F`).
    Bd,
    /// Including "no disc" (`0x00`) and HD DVD.
    Other(u16),
}

impl DiscFamily {
    /// Classify an MMC profile number by its reserved range.
    pub fn from_profile(p: u16) -> Self {
        match p {
            0x0008..=0x000F => DiscFamily::Cd,
            0x0010..=0x001F => DiscFamily::Dvd,
            0x0040..=0x004F => DiscFamily::Bd,
            other => DiscFamily::Other(other),
        }
    }

    /// Bytes per second at **1x** for this family, when the notion applies.
    ///
    /// These are the defined reference speeds, not measurements: CD 1x is
    /// 150 KiB/s, DVD 1x is 1.385 MB/s (11.08 Mbit/s), BD 1x is 4.5 MB/s
    /// (36 Mbit/s). They are what a drive's advertised "6x" is a multiple of,
    /// which is the only reason to carry them — a throughput in MB/s is the
    /// honest number, and the X figure is what is written on the drive.
    ///
    /// `None` for a family with no such convention, so a caller cannot print a
    /// meaningless multiple.
    pub fn one_x_bytes_per_second(self) -> Option<f64> {
        match self {
            DiscFamily::Cd => Some(153_600.0),
            DiscFamily::Dvd => Some(1_385_000.0),
            DiscFamily::Bd => Some(4_500_000.0),
            DiscFamily::Other(_) => None,
        }
    }

    /// The short name used in the `6.2x BD` form.
    pub fn short(self) -> &'static str {
        match self {
            DiscFamily::Cd => "CD",
            DiscFamily::Dvd => "DVD",
            DiscFamily::Bd => "BD",
            DiscFamily::Other(_) => "",
        }
    }
}

/// A throughput, reported the two ways a person reads them.
///
/// Asked for directly: *"it should say the speed of the disc, both in MB/s and
/// in 4X or 6X etc"*. Both, because they answer different questions — MB/s says
/// how long the rip will take, and the X figure says whether the drive is
/// running at the speed written on it.
///
/// MB here is 10^6 bytes, deliberately: the X speeds above are defined against
/// decimal megabytes, so mixing in MiB would make the two halves of the same
/// line disagree by 5 %.
pub fn describe_rate(bytes: u64, elapsed: std::time::Duration, family: DiscFamily) -> String {
    let secs = elapsed.as_secs_f64();
    if secs <= 0.0 || bytes == 0 {
        return "no measurable read".into();
    }
    let per_sec = bytes as f64 / secs;
    match family.one_x_bytes_per_second() {
        Some(one_x) => {
            format!(
                "{} ({:.1}x {})",
                human_rate(per_sec),
                per_sec / one_x,
                family.short()
            )
        }
        None => human_rate(per_sec),
    }
}

/// A size in bytes, in the largest unit that leaves a number worth reading.
///
/// # Why this lives here and not where it was
///
/// It existed already — in `ldb_disc::rip` — and **four call sites used it while
/// eight others hand-rolled `bytes as f64 / (1024.0 * 1024.0)`**, because
/// `ldb-mmc` and the crates below it cannot depend on `ldb-disc`. So the good
/// implementation was unreachable from most of the places that needed it, and
/// each of those places re-derived a worse one.
///
/// That is the whole of the "terminal logs are not good" complaint: a `cat` of a
/// 4 KB file reported `read 0.0 MiB`, not because anyone chose to print zero but
/// because the only formatter that would have said `4.0 KiB` was in a crate that
/// site could not reach. Moving it down one level is the fix; there is now
/// exactly one implementation and everything can see it.
///
/// Binary units (KiB/MiB), because this measures **stored bytes**.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// A transfer rate, in the largest unit that leaves a number worth reading.
///
/// **Decimal** units, unlike [`human`], and the difference is deliberate: drive
/// speeds are quoted decimally by every manufacturer and every `1x` figure in
/// this crate is a decimal number, so reporting MB/s in binary megabytes would
/// make the `6.2x BD` multiple beside it inconsistent with its own units.
///
/// The reason it is adaptive: `{:.1} MB/s` prints **`0.0 MB/s`** for anything
/// under 50 kB/s. A small `cat`, a seek-bound read of a few sectors and a drive
/// that has genuinely stalled all looked identical — and "0.0 MB/s" reads as a
/// measurement rather than as the rounding artefact it was.
pub fn human_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 4] = ["B/s", "kB/s", "MB/s", "GB/s"];
    let mut v = bytes_per_sec;
    let mut u = 0;
    while v >= 1000.0 && u + 1 < UNITS.len() {
        v /= 1000.0;
        u += 1;
    }
    // Bytes per second is never worth a decimal; everything above it is.
    if u == 0 {
        format!("{v:.0} {}", UNITS[u])
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Profiles where a plain sector read proves **nothing** about enforcement.
///
/// This distinction cost a wrong conclusion once (session-006) and is the single
/// most important thing in this file. CSS-era DVD drives refuse to READ a
/// scrambled sector without authentication — that is what `0x6F/0x03` exists for
/// — so on a DVD, reads succeeding really is evidence. **AACS does not work that
/// way**: BD-ROM sectors are ordinary readable data and the content itself is
/// encrypted, so EVERY stock drive returns them. Reporting "all sectors read, so
/// the drive is unenforced" on a Blu-ray describes the baseline behaviour of all
/// hardware, not LibreDrive.
pub const BD_PROFILES: [u16; 4] = [0x40, 0x41, 0x42, 0x43];

/// The 0x6F family is the copy-protection family. `0x6F/0x03` is the exact code
/// a compliant drive returns when a host tries to read protected content without
/// having authenticated — the fingerprint of the enforcer still being in place.
pub const PROTECTION_ASC: u8 = 0x6F;

pub use ldb_scsi::{asc_ascq, decode_sense};

/// True when a refusal means "authenticate first", **on the KEY CLASS path**.
///
/// Separate from [`is_protection_refusal`] because the two answer different
/// questions and a real drive proved they do not overlap: a Pioneer BDR-UD04
/// refused REPORT KEY with `0x55/0x00` and `0x2C/0x00`, neither of which is in
/// the `0x6F` family, while cheerfully serving every sector read. Folding these
/// into the `0x6F` test would have reported an enforcing drive as unenforced.
pub fn is_authentication_required(sense: &[u8]) -> bool {
    matches!(asc_ascq(sense), Some((asc, _)) if asc == PROTECTION_ASC || asc == 0x2C || asc == 0x55)
}

/// True when the drive refused **specifically on copy-protection grounds**.
pub fn is_protection_refusal(sense: &[u8]) -> bool {
    matches!(asc_ascq(sense), Some((asc, _)) if asc == PROTECTION_ASC)
}

/// Classify a failed read for the layers that cannot decode sense.
///
/// A refusal that is about WHO may read (region mismatch, region-count error,
/// insufficient permission: `6F/04`, `6F/05`, `6F/08`) is `Protection`; one that
/// a key exchange would cure (the rest of `6F`, `2C`, `55`) is
/// `AuthenticationRequired`. Testing "needs auth" first, as this used to, made
/// every `0x6F` authentication and `Protection` unreachable.
pub fn read_failure(e: &DiscError) -> ldb_udf::ReadFailure {
    match asc_ascq(&e.sense) {
        Some((PROTECTION_ASC, 0x04 | 0x05 | 0x08)) => ldb_udf::ReadFailure::Protection,
        _ if e.is_authentication_required() => ldb_udf::ReadFailure::AuthenticationRequired,
        _ if e.is_protection() => ldb_udf::ReadFailure::Protection,
        _ => ldb_udf::ReadFailure::Other,
    }
}

/// A drive command failed; carries the decoded sense for the report.
#[derive(Debug, thiserror::Error)]
#[error("{what}: {sense_text}")]
pub struct DiscError {
    /// The command, as the caller named it.
    pub what: String,
    /// Decoded sense, in words.
    pub sense_text: String,
    /// The raw sense bytes, always kept.
    pub sense: Vec<u8>,
    /// Transport result; a delivered CHECK CONDITION is `0`.
    pub ret: i32,
    /// SCSI status byte; `0` = GOOD.
    pub status: u8,
}

impl DiscError {
    /// A command that succeeded but returned fewer bytes than its structure
    /// needs -- no sense data, so the length IS the explanation.
    pub fn short(what: impl Into<String>, got: usize, need: usize) -> Self {
        Self::without_sense(what, format!("returned {got} B, need {need}"))
    }

    /// A failure with no sense bytes behind it, explained in words.
    pub fn without_sense(what: impl Into<String>, why: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            sense_text: why.into(),
            sense: Vec::new(),
            ret: 0,
            status: 0,
        }
    }

    fn from(what: &str, res: &ScsiResult) -> Self {
        Self {
            what: what.to_string(),
            sense_text: decode_sense(&res.sense),
            sense: res.sense.clone(),
            ret: res.ret,
            status: res.status,
        }
    }
    /// A copy-protection refusal (the `0x6F` family, or 0x55/0x2C).
    pub fn is_protection(&self) -> bool {
        is_protection_refusal(&self.sense)
    }
    /// A refusal consistent with "authenticate first" (`0x6F/0x03` et al.).
    pub fn is_authentication_required(&self) -> bool {
        is_authentication_required(&self.sense)
    }
}

/// Issue one command and return its data, or a `DiscError` carrying the decoded
/// sense.
///
/// **No command silently returns a default**: a wrong answer here would be
/// indistinguishable from a real one three layers up, which is the exact failure
/// mode the SDF work already got burned by once.
pub fn run(
    drive: &mut dyn Drive,
    cdb: &[u8],
    want: usize,
    what: &str,
) -> Result<Vec<u8>, DiscError> {
    let res = drive.execute(&ScsiRequest::read(cdb.to_vec(), DEFAULT_TIMEOUT_S, want));
    if res.ret != 0 || res.status != 0 {
        return Err(DiscError::from(what, &res));
    }
    Ok(res.data_in)
}

/// Standard INQUIRY, parsed: who the drive says it is.
#[derive(Clone, Debug, Serialize)]
pub struct Inquiry {
    /// `INQUIRY[8:16]`, trimmed.
    pub vendor: String,
    /// `INQUIRY[16:32]`, trimmed.
    pub product: String,
    /// `INQUIRY[32:36]`, trimmed.
    pub revision: String,
    /// The whole 96-byte response, space-separated hex.
    pub raw: String,
}

/// Standard INQUIRY — vendor/product/revision, so a capture names its drive.
pub fn inquiry(drive: &mut dyn Drive) -> Result<Inquiry, DiscError> {
    let d = run(drive, &[OP_INQUIRY, 0, 0, 0, 0x60, 0], 0x60, "INQUIRY")?;
    let field = |a: usize, b: usize| -> String {
        d.get(a..b)
            .map(|s| String::from_utf8_lossy(s).trim().to_string())
            .unwrap_or_default()
    };
    Ok(Inquiry {
        vendor: field(8, 16),
        product: field(16, 32),
        revision: field(32, 36),
        raw: ldb_scsi::hex(&d),
    })
}

/// The drive's current profile.
#[derive(Clone, Debug, Serialize)]
pub struct Profile {
    /// The MMC profile number.
    pub profile: u16,
    /// [`profile_name`] of it.
    pub name: String,
}

/// GET CONFIGURATION with RT=0 — bytes 6..8 of the header are the profile.
///
/// This is how the drive answers "what kind of disc is loaded", and it is the
/// first thing that distinguishes "no disc" from "BD-ROM" — a distinction every
/// later result depends on.
pub fn current_profile(drive: &mut dyn Drive) -> Result<Profile, DiscError> {
    let cdb = [OP_GET_CONFIGURATION, 0x00, 0, 0, 0, 0, 0, 0x00, 0x20, 0];
    let d = run(drive, &cdb, 0x20, "GET CONFIGURATION")?;
    if d.len() < 8 {
        return Err(DiscError::short("GET CONFIGURATION", d.len(), 8));
    }
    let profile = u16::from_be_bytes([d[6], d[7]]);
    Ok(Profile {
        profile,
        name: profile_name(profile),
    })
}

/// The disc's addressable extent.
#[derive(Clone, Debug, Serialize)]
pub struct Capacity {
    /// Address of the LAST block, as the drive reports it.
    pub last_lba: u32,
    /// Block count (`last_lba + 1`), made explicit to avoid the off-by-one.
    pub blocks: u64,
    /// Bytes per block, normally 2048.
    pub block_size: u32,
    /// Total bytes.
    pub bytes: u64,
}

/// READ CAPACITY(10) — last LBA and block size.
///
/// Note the returned value is the address of the **last block**, not the count;
/// an off-by-one here would make the probe walk one sector past the disc and
/// report a spurious refusal, so it is converted explicitly.
pub fn read_capacity(drive: &mut ReadyDrive<'_>) -> Result<Capacity, DiscError> {
    let d = run(
        drive.as_drive(),
        &[OP_READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        8,
        "READ CAPACITY(10)",
    )?;
    if d.len() < 8 {
        return Err(DiscError::short("READ CAPACITY(10)", d.len(), 8));
    }
    let last_lba = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
    let block_size = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
    let blocks = u64::from(last_lba) + 1;
    Ok(Capacity {
        last_lba,
        blocks,
        block_size,
        bytes: blocks * u64::from(block_size),
    })
}

/// Sectors per `READ(12)`. 32 x 2048 = 64 KiB.
///
/// The largest transfer measured to work on this project's drives; above it the
/// ioctl fails **with no sense data at all**. A conservative ceiling costs one
/// extra command per 64 KiB and removes a failure mode that reads as content
/// protection.
pub const MAX_READ_BLOCKS: usize = 32;

/// `READ(12)` — the plain read.
///
/// # Why this takes a [`ReadyDrive`] and not a backend
///
/// **Every sector this project reads comes through here** — `DriveSectors::read`
/// calls it too — so gating this one function gates the whole disc side. The
/// readiness check is a token rather than a call every reader must remember,
/// because prose cannot fail and a type can.
///
/// # Why it is chunked
///
/// The transport has a ceiling and hitting it looks exactly like the disc
/// refusing (session-021). MEASURED on the LG BU40N behind its USB bridge,
/// reading the AACS 2.0 MKB at LBA 2445: `count=32` (64 KiB) returns 65536 B;
/// `count=64` and above fail with **no sense data** — no sense key, no ASC,
/// nothing to interpret. That is a TRANSPORT limit, not the drive declining, and
/// it is almost certainly what was once recorded as "on AACS 2.0 the plaintext
/// /AACS shortcut is gone": the AACS-2 `MKB_RO.inf` is 128 MiB where the AACS-1
/// one is 1 MiB, so it is the first file big enough for a whole-file read to
/// cross the ceiling.
///
/// **A senseless failure is never evidence about content protection.** Chunking
/// removes the confound entirely, and costs nothing on a read that already fits.
pub fn read12(
    drive: &mut ReadyDrive<'_>,
    lba: u64,
    blocks: usize,
    block_size: usize,
) -> Result<Vec<u8>, DiscError> {
    let mut out = Vec::with_capacity(blocks * block_size);
    let mut done = 0usize;
    while done < blocks {
        let take = MAX_READ_BLOCKS.min(blocks - done);
        let at = lba + done as u64;
        // READ(12) addresses 32 bits; a larger LBA must not wrap to a different
        // sector that reads fine.
        let at32 = u32::try_from(at).map_err(|_| {
            DiscError::without_sense(
                format!("READ(12) lba={at}"),
                "LBA exceeds READ(12)'s 32-bit address",
            )
        })?;
        let mut cdb = vec![OP_READ_12, 0];
        cdb.extend_from_slice(&at32.to_be_bytes());
        cdb.extend_from_slice(&(take as u32).to_be_bytes());
        cdb.push(0);
        cdb.push(0);
        let got = run(
            drive.as_drive(),
            &cdb,
            take * block_size,
            &format!("READ(12) lba={at}"),
        )?;
        // MEASURED on the LG BU40N reading a CSS-scrambled DVD without having
        // authenticated: the drive answers a 32-sector read with **GOOD status
        // and one sector**, reporting the rest as SCSI residual. No sense data,
        // no CHECK CONDITION -- nothing that any error path would notice. The
        // caller then gets a file that is 2 KiB long instead of 1 GiB and no
        // indication that anything went wrong.
        //
        // A short read is therefore an ERROR here, named for what it is. It is
        // the same lesson as the transport ceiling above, one layer down: a
        // truncation that reports success is worse than a failure.
        if got.len() != take * block_size {
            // The CSS explanation is offered only on a DVD.
            //
            // It used to be unconditional, and on a Blu-ray it is not merely
            // unhelpful but misleading: it names an authentication step that
            // disc has no concept of, and sends whoever reads it to look at CSS
            // when the real cause is the medium or the drive. MEASURED: a
            // segmented UHD rip failed 3.7 GB into a clip and blamed CSS.
            //
            // The profile is asked HERE, on the error path, because that is the
            // only place it is worth a command -- and because a wrong guess in
            // an error message is how someone spends an hour in the wrong file.
            let why = match current_profile(drive.as_drive())
                .map(|p| DiscFamily::from_profile(p.profile))
            {
                Ok(DiscFamily::Dvd) => {
                    " On a CSS disc this is what refusing an unauthenticated read looks like \
                     when the drive declines to raise 0x6F/0x03."
                }
                // Everything else, including a Blu-ray: say what is actually
                // known rather than reaching for the one story we have.
                _ => {
                    " The drive reported success and sent nothing, so this is a read that \
                     failed without saying so -- damaged or dirty media, a drive that has \
                     dropped out, or a vendor mode that has lapsed."
                }
            };
            return Err(DiscError::without_sense(
                format!("READ(12) lba={at}"),
                format!(
                    "the drive returned {} B of the {} B asked for, with GOOD status and no \
                     sense data.{why}",
                    got.len(),
                    take * block_size
                ),
            ));
        }
        out.extend(got);
        done += take;
    }
    Ok(out)
}

/// One sampled LBA and what came back.
#[derive(Clone, Debug, Serialize)]
pub struct ProbeRow {
    /// The sampled block address.
    pub lba: u64,
    /// Did READ(12) succeed?
    pub ok: bool,
    /// Bytes returned, when it succeeded.
    pub bytes: Option<usize>,
    /// A sector of zeros reads fine but carries nothing; distinguishing it from
    /// real content stops an empty region being mistaken for a successful raw
    /// read.
    pub all_zero: Option<bool>,
    /// First 16 bytes, space-separated hex — the evidence for the row.
    pub head: Option<String>,
    /// Decoded sense when the read failed.
    pub sense: Option<String>,
    /// Whether the failure is a copy-protection refusal.
    pub protection: Option<bool>,
}

/// Read one sector at points spread across the disc; tabulate the outcome.
///
/// Deliberately **shape-based** rather than a hardcoded map of where BDMV lives.
/// We do not know this disc's layout and do not need to: sampling a spread of
/// LBAs and recording which succeed, which fail, and *why* each failed maps the
/// enforcement boundary empirically, and works the same on a disc nobody has
/// catalogued.
///
/// LBA 0 is always included because it is the UDF anchor area, is never
/// protected, and therefore acts as the **control** — if LBA 0 fails, the
/// problem is the drive or the disc, not the protection.
pub fn probe_layout(
    drive: &mut ReadyDrive<'_>,
    blocks: u64,
    block_size: usize,
    samples: u64,
) -> Vec<ProbeRow> {
    if blocks == 0 {
        return Vec::new();
    }
    let mut points: std::collections::BTreeSet<u64> = [0, 1, 32, 256].into_iter().collect();
    for i in 1..=samples {
        points.insert((blocks - 1).min(blocks * i / (samples + 1)));
    }
    let mut out = Vec::new();
    for lba in points.into_iter().filter(|p| *p < blocks) {
        match read12(drive, lba, 1, block_size) {
            Ok(data) => out.push(ProbeRow {
                lba,
                ok: true,
                bytes: Some(data.len()),
                all_zero: Some(data.iter().all(|&b| b == 0)),
                head: Some(ldb_scsi::hex_spaced(&data[..16.min(data.len())])),
                sense: None,
                protection: None,
            }),
            Err(e) => out.push(ProbeRow {
                lba,
                ok: false,
                bytes: None,
                all_zero: None,
                head: None,
                sense: Some(e.sense_text.clone()),
                protection: Some(e.is_protection()),
            }),
        }
    }
    out
}

/// The conclusion a probe supports. **Never a bare boolean.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Sectors were refused with a copy-protection sense code.
    Enforced,
    /// Plain reads succeeded on a medium where that is genuine evidence.
    Unenforced,
    /// Plain reads succeeded on a **Blu-ray**, where that is the baseline for
    /// all hardware and says nothing about the enforcer.
    ReadsUnrestrictedExpectedOnBd,
    /// The control failed, or nothing carried data.
    Inconclusive,
}

impl Verdict {
    /// The short upper-case label used in reports.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Enforced => "ENFORCED",
            Verdict::Unenforced => "UNENFORCED",
            Verdict::ReadsUnrestrictedExpectedOnBd => "READS UNRESTRICTED (expected on BD)",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// Turn the probe table into a stated conclusion, **with its reasoning**.
///
/// Returning the *why* alongside the verdict is not decoration: a bare
/// "LibreDrive active" that happened to be computed from a disc with no
/// protection at all would be a false positive nobody could audit later.
pub fn verdict(rows: &[ProbeRow], profile: Option<u16>) -> (Verdict, String) {
    let control = rows.iter().find(|r| r.lba == 0);
    match control {
        None => {
            return (
                Verdict::Inconclusive,
                "LBA 0 was not sampled, so nothing downstream is meaningful.".into(),
            )
        }
        Some(c) if !c.ok => {
            return (
                Verdict::Inconclusive,
                "LBA 0 could not be read, so nothing downstream is meaningful -- check that \
                 a disc is loaded and the drive is ready."
                    .into(),
            )
        }
        _ => {}
    }
    let refused = rows
        .iter()
        .filter(|r| !r.ok && r.protection == Some(true))
        .count();
    let readable = rows
        .iter()
        .filter(|r| r.ok && r.all_zero != Some(true))
        .count();
    if refused > 0 {
        return (
            Verdict::Enforced,
            format!(
                "{refused} of {} sampled sectors were refused with a copy-protection sense \
                 code (ASC 0x6F). The drive is still acting as the AACS enforcer at those \
                 LBAs.",
                rows.len()
            ),
        );
    }
    if readable <= 1 {
        return (
            Verdict::Inconclusive,
            "Only the control sector carried data; the disc may be blank or the sampled \
             points may all lie outside the recorded area."
                .into(),
        );
    }
    if profile.is_some_and(|p| BD_PROFILES.contains(&p)) {
        return (
            Verdict::ReadsUnrestrictedExpectedOnBd,
            format!(
                "All {} sampled sectors -- {readable} of them carrying data -- were returned \
                 by a plain READ(12). On a Blu-ray this is the BASELINE, not a finding: AACS \
                 encrypts the content rather than making the drive withhold sectors, so stock \
                 firmware reads these too. This says the drive is healthy and the disc is \
                 readable; it says nothing about whether the enforcer is present. The AACS \
                 key class is where enforcement is actually visible.",
                rows.len()
            ),
        );
    }
    (
        Verdict::Unenforced,
        format!(
            "All {} sampled sectors -- {readable} of them carrying data -- were returned by a \
             plain READ(12) with no authentication and no copy-protection refusal anywhere. \
             On a CSS-protected disc a compliant drive refuses scrambled sectors with \
             0x6F/0x03, so reads succeeding here is genuine evidence that the drive is not \
             enforcing.",
            rows.len()
        ),
    )
}

/// A [`ldb_udf::SectorSource`] backed by a real (or replayed) drive.
///
/// This is the ONE bridge between the filesystem reader and the hardware, and it
/// holds a [`ReadyDrive`] — so "anything that reads the disc is gated" needs no
/// discipline from `ldb-udf`, which cannot even name a drive.
pub struct DriveSectors<'a, 'd> {
    drive: &'a mut ReadyDrive<'d>,
    block_size: usize,
}

impl<'a, 'd> DriveSectors<'a, 'd> {
    /// Two lifetimes, not one: `'d` is how long the gated drive lives and `'a`
    /// is how long this source borrows it. Tying them together (`&'d mut
    /// ReadyDrive<'d>`) makes the borrow invariant and the type unusable at
    /// every real call site.
    pub fn new(drive: &'a mut ReadyDrive<'d>, block_size: usize) -> Self {
        Self { drive, block_size }
    }

    /// The gated drive underneath, for commands that are not reads.
    ///
    /// CSS needs this: descrambling a sector requires a `REPORT KEY` for the
    /// title covering it, and that has to be issued **while** the filesystem
    /// reader holds the drive. Handing out the `ReadyDrive` rather than a raw
    /// backend keeps the readiness gate intact.
    pub fn drive_mut(&mut self) -> &mut ReadyDrive<'d> {
        self.drive
    }
}

impl ldb_udf::SectorSource for DriveSectors<'_, '_> {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, ldb_udf::UdfError> {
        read12(self.drive, lba, count, self.block_size)
            // A drive failure must never read as "this is not UDF": the UDF
            // error type keeps them apart and this is the one place the two
            // meet.
            //
            // It is also the ONLY place that can classify one. This crate
            // decodes SCSI sense; nothing above it can. Carrying the verdict up
            // as a `ReadFailure` is what lets a rip five layers away say
            // "the drive refused this on copy-protection grounds" instead of
            // "read failed" -- and what stops a message having to GUESS, which
            // it did, and guessed CSS at a Blu-ray.
            .map_err(|e| ldb_udf::UdfError::Read {
                kind: read_failure(&e),
                message: e.to_string(),
            })
    }
}
