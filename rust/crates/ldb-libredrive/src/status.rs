//! "Is LibreDrive on?" — asked the only generic way there is.

use ldb_evm1::{CodegenContext, MemoryItemStore};
use ldb_openldb::Sdf;
use ldb_scsi::Drive;

use crate::cache::IdentityCache;
use crate::entries::{record_entry_points, ENTRY_STATUS, LIBREDRIVE_MARKER};
use crate::identify::{identify_cached, run_record_entry, Candidate, IdentitySource};
use crate::LibreDriveError;

fn hex_code<S: serde::Serializer>(v: &Option<u32>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(c) => s.serialize_str(&format!("0x{c:08X}")),
        None => s.serialize_none(),
    }
}

/// Is LibreDrive on? Three answers, and UNKNOWN is not "off".
///
/// This was two booleans (`active`, `supported`), which could also say "active
/// but no record answered" -- a state that cannot occur and that every reader
/// had to remember not to produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LibreDrive {
    /// A record's status entry completed: it is satisfied the drive is in
    /// LibreDrive mode.
    Active,
    /// A record's status entry ran and refused.
    Inactive,
    /// No record declaring entry `0x000` was found and run at all.
    Unknown,
}

impl LibreDrive {
    pub fn name(self) -> &'static str {
        match self {
            LibreDrive::Active => "active",
            LibreDrive::Inactive => "inactive",
            LibreDrive::Unknown => "unknown",
        }
    }
}

/// `mode` plus the two booleans older readers of the JSON look at.
impl serde::Serialize for LibreDrive {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = ser.serialize_struct("LibreDrive", 3)?;
        out.serialize_field("mode", self.name())?;
        out.serialize_field("active", &(*self == LibreDrive::Active))?;
        out.serialize_field("supported", &(*self != LibreDrive::Unknown))?;
        out.end()
    }
}

/// What a record said about the drive, and the evidence for it.
#[derive(Clone, Debug, serde::Serialize)]
pub struct LibreDriveState {
    #[serde(flatten)]
    pub mode: LibreDrive,
    /// The `MMkv` marker was seen in a buffer the record read. **Corroboration
    /// only** — its absence is not a negative on its own, because a family whose
    /// status entry reads the microcode window rather than a signature buffer
    /// would never show one.
    pub marker: bool,
    /// The status CDB THIS drive family uses, **as the record emitted it** —
    /// discovered, never hardcoded.
    pub cdb: Option<String>,
    pub raw: String,
    pub record_index: Option<i32>,
    /// The record's own failure code, as `"0xFF014002"`.
    ///
    /// Serialised as HEX rather than a decimal number: every code in this
    /// project's notes, captures and decompilation is written in hex, and
    /// `4278272002` is not greppable against any of them.
    #[serde(serialize_with = "hex_code")]
    pub code: Option<u32>,
    pub explanation: String,
}

impl LibreDriveState {
    pub fn active(&self) -> bool {
        self.mode == LibreDrive::Active
    }
    /// A record answered at all, so the state is KNOWN.
    pub fn supported(&self) -> bool {
        self.mode != LibreDrive::Unknown
    }
}

/// Codes we have actually seen. **Not a lookup table the logic depends on** —
/// `active` comes from whether the entry COMPLETED. These exist so the report can
/// say something better than a bare hex number.
fn explain_code(code: u32) -> Option<&'static str> {
    match code {
        0xFF02_F007 => Some(
            "the record's status entry reports the drive is not in LibreDrive mode \
             (measured on a locked Pioneer BDR-UD04)",
        ),
        _ => None,
    }
}

/// Run entry `0x000` on one drive-specific record: does IT say LibreDrive is on?
pub fn status_from_record(
    payload: &[u8],
    ident_ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    index: i32,
) -> LibreDriveState {
    if !record_entry_points(payload).contains(&ENTRY_STATUS) {
        return LibreDriveState {
            mode: LibreDrive::Unknown,
            marker: false,
            cdb: None,
            raw: String::new(),
            record_index: Some(index),
            code: None,
            explanation: "this record does not declare the status entry (0x000); \
                          LibreDrive state is UNKNOWN from it"
                .into(),
        };
    }
    let mut services = MemoryItemStore::new();
    let run = run_record_entry(
        payload,
        ident_ctx,
        drive,
        ENTRY_STATUS,
        0x200,
        &mut services,
        None,
    );
    let active = run.code == 0;

    // Whatever the entry read on the way -- the LAST successful READ BUFFER
    // response is the status buffer on every family we have seen.
    let last = run
        .commands
        .iter()
        .rfind(|c| c.opcode == 0x3C && c.status == 0 && !c.data_in.is_empty());
    let raw = last.map(|c| ldb_scsi::hex(&c.data_in)).unwrap_or_default();
    let cdb = last.map(|c| c.cdb.clone());
    let marker = last.is_some_and(|c| {
        c.data_in
            .windows(LIBREDRIVE_MARKER.len())
            .any(|w| w == LIBREDRIVE_MARKER)
    });

    let explanation = if active {
        if marker {
            "the record's own status entry (0x000) completed and the buffer it read \
             carries the LibreDrive marker"
                .to_string()
        } else {
            "the record's own status entry (0x000) completed (no marker in the buffer \
             it read -- the entry completing is the signal on this family)"
                .to_string()
        }
    } else {
        explain_code(run.code)
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "the record's status entry (0x000) failed 0x{:08X}",
                    run.code
                )
            })
    };

    LibreDriveState {
        mode: if active {
            LibreDrive::Active
        } else {
            LibreDrive::Inactive
        },
        marker,
        cdb,
        raw,
        record_index: Some(index),
        code: if active { None } else { Some(run.code) },
        explanation,
    }
}

/// Is LibreDrive on? **Ask the record. There is no other route.**
///
/// # One question, asked the only generic way (session-021)
///
/// This used to fall back to `READ BUFFER 02 77` — the Renesas/Pioneer signature
/// probe — when no record served entry `0x000`. That fallback is **removed**. It
/// was a drive-family CDB issued by generic host code, which is exactly what
/// makemkvcon does not do: makemkvcon asks the record, and the record's program
/// chooses its family's own question (`3c 01 44` on the MediaTek BU40N, a
/// microcode-window read on the Renesas Pioneer).
///
/// A hardcoded probe cannot be a fallback for an UNKNOWN drive, because the one
/// thing we know about an unknown drive is that we do not know which family's
/// question it answers. Issuing the Pioneer's question at it and reading the
/// refusal as "LibreDrive is off" is a wrong answer dressed as a negative one —
/// and this project has already paid for that mistake twice.
///
/// So when no record serves entry `0x000` the honest answer is UNKNOWN, and it
/// says so.
///
/// # Why it takes the identification cache
///
/// Because asking "is LibreDrive on?" must not be the thing that turns it off.
/// The identification VM issues vendor `3c 06` READ BUFFERs on the MediaTek
/// family which take the channel down (see [`crate::cache`]), so the cache is
/// not a speed knob to be defaulted behind the caller's back — it is part of
/// what this function does, and it says which way it went in
/// [`DriveStatus::identity`]. Pass [`IdentityCache::disabled()`] to measure a
/// cold identification deliberately.
pub fn libredrive_state(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    cache: &IdentityCache,
) -> Result<DriveStatus, LibreDriveError> {
    let (mut id, identity) = match identify_cached(sdf, drive, cache, None) {
        Ok(pair) => pair,
        Err(e) => {
            return Ok(DriveStatus {
                identity: IdentitySource::Measured { why: e.to_string() },
                state: LibreDriveState {
                    mode: LibreDrive::Unknown,
                    marker: false,
                    cdb: None,
                    raw: String::new(),
                    record_index: None,
                    code: None,
                    explanation: format!("no record addresses this drive ({e}); state is UNKNOWN"),
                },
            })
        }
    };
    let candidates: Vec<Candidate> = id.candidates.clone();
    let mut last_unsupported: Option<LibreDriveState> = None;
    for c in candidates {
        let st = status_from_record(&c.payload, &mut id.ident_ctx, drive, c.index);
        if st.supported() {
            return Ok(DriveStatus {
                state: st,
                identity,
            });
        }
        last_unsupported = Some(st);
    }
    let state = last_unsupported.unwrap_or(LibreDriveState {
        mode: LibreDrive::Unknown,
        marker: false,
        cdb: None,
        raw: String::new(),
        record_index: None,
        code: None,
        explanation: "no record serving entry 0x000 was found for this drive; \
                      LibreDrive state is UNKNOWN"
            .into(),
    });
    Ok(DriveStatus { state, identity })
}

/// A LibreDrive verdict together with **how the drive was identified to reach
/// it**.
///
/// # Why the two travel together
///
/// This crate's standing rule is that evidence travels with the value — the peek
/// CDB with the Volume ID, the medium state with the readiness. Identification
/// belongs to the same class and for the same reason: a `not active` measured
/// after our own identification VM has run on a MediaTek drive is a *different
/// claim* from one measured after replaying a stored transcript, because the
/// first may have been caused by the asking (see [`crate::cache`]). Two
/// sessions were spent withdrawing readings that did not record how they were
/// taken.
pub struct DriveStatus {
    pub state: LibreDriveState,
    pub identity: IdentitySource,
}

#[cfg(test)]
mod json_shape_tests {
    use super::*;

    fn state(mode: LibreDrive) -> serde_json::Value {
        serde_json::to_value(LibreDriveState {
            mode,
            marker: false,
            cdb: None,
            raw: String::new(),
            record_index: None,
            code: Some(0xFF02_F007),
            explanation: String::new(),
        })
        .unwrap()
    }

    /// The enum replaced two booleans; a reader of the JSON must not notice.
    #[test]
    fn the_json_keeps_active_and_supported_beside_the_new_mode() {
        for (mode, name, active, supported) in [
            (LibreDrive::Active, "active", true, true),
            (LibreDrive::Inactive, "inactive", false, true),
            (LibreDrive::Unknown, "unknown", false, false),
        ] {
            let v = state(mode);
            assert_eq!(v["mode"], name);
            assert_eq!(v["active"], active, "{name}");
            assert_eq!(v["supported"], supported, "{name}");
            assert_eq!(v["code"], "0xFF02F007");
        }
    }
}
