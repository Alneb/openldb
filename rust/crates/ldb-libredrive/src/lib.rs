//! LibreDrive: identify a drive, ask its record for status, unlock it, read the
//! Volume ID.
//!
//! # The one rule this crate exists to enforce
//!
//! **Never send a family-specific CDB from host code.** The entry number is the
//! portable name of a capability; the record's program is the family-specific
//! implementation. Twice — sessions 011–013 on the VID, 013–014 on the status
//! probe — a byte sequence was pulled out of one family's record, replayed from
//! the host, and its failure elsewhere read as "this family does not support
//! it".
//!
//! The only host-originated bytes in this entire crate are the 21 read-only MMC
//! commands of [`prologue::ENUMERATION_PROLOGUE`], and even those are marked
//! unconfirmed — see [`FamilyAssumption`].

pub mod addressing;
pub mod cache;
pub mod decrypt;
pub mod entries;
pub mod hostsvc;
pub mod identify;
pub mod prologue;
pub mod sdfio;
pub mod sdftool;
pub mod status;
pub mod unlock;
pub mod vid;

pub use addressing::{
    present_record_types, salt_prefixes, seed_to_tag, unseal_for_salt, unseal_for_seed, NamedHit,
    DRIVE_WRITING_TYPES, READ_ONLY_TYPES, SDF_USER_NAMES,
};
pub use cache::{inquiry_key, IdentityCache};
pub use decrypt::{
    decrypt_route, decrypt_route_with, route_from, BusEncryptionFlags, DecryptPreference,
    DecryptRoute, DriveDecrypt,
};
pub use entries::{
    microcode_verdict, probe_order, record_entry_points, ENTRY_AUTODETECT, ENTRY_DRIVE_INFO,
    ENTRY_ENABLE, ENTRY_HOST_SERVICES, ENTRY_INFO_STRINGS, ENTRY_SDFTOOL_COMMAND, ENTRY_SDF_OBJECT,
    ENTRY_SECOND_VALUE, ENTRY_STATUS, ENTRY_STATUS_MESSAGE, ENTRY_VOLUME_ID,
};
pub use identify::{
    identify, identify_cached, run_record_entry, Candidate, Identified, IdentitySource, RecordRun,
    ScsiExchange,
};
pub use prologue::{arm_vendor_channel, ArmedChannel, CountingDrive, ENUMERATION_PROLOGUE};
pub use status::{libredrive_state, status_from_record, DriveStatus, LibreDrive, LibreDriveState};
pub use unlock::{
    find_microcode_write, perform_unlock, plan_unlock, unlock_drive, MicrocodeWrite, UnlockOutcome,
    UnlockPlan, UnlockReport,
};
pub use vid::{read_volume_id, volume_id, DriveInfo, EnableSummary, VidRead, VidRefusal, VolumeId};

/// A constant this crate assumes about a drive family, with its provenance.
///
/// Ported from `libredrive.py:120`, where `test_evm1.py` fails if an entry lacks
/// provenance. The fields are **mandatory** so a new assumption cannot be added
/// without saying where it came from and whether it has been confirmed — which
/// is the difference between an observation and a guess that reads like one.
#[derive(Clone, Debug)]
pub struct FamilyAssumption {
    pub name: &'static str,
    pub source: &'static str,
    pub measured_on: &'static str,
    /// `false` means: this is a replay of one capture, not generated code.
    pub confirmed: bool,
    pub runtime_route: &'static str,
}

/// Every hardcoded family constant this crate still carries.
pub const FAMILY_ASSUMPTIONS: &[FamilyAssumption] = &[
    FamilyAssumption {
        name: "ENUMERATION_PROLOGUE",
        source: "a replay of what sgio-trace saw makemkvcon send; NOT generated code",
        measured_on: "LG BU40N (MediaTek MT1959), diffed same-state against makemkvcon",
        // UNSOLVED, and named as the single most likely reason an unseen drive
        // family fails. The 22nd command was read off a PIONEER capture and made
        // the BU40N enable inert -- a command incidental on one family is
        // load-bearing on another, and nothing in the list says which.
        confirmed: false,
        runtime_route: "none -- there is no way to derive it yet",
    },
    FamilyAssumption {
        name: "DRIVE_WRITING_TYPES",
        source: "which record key types may issue a vendor write",
        measured_on: "Pioneer BDR-UD04 (type-5), LG BU40N (type-1)",
        confirmed: false,
        runtime_route: "addressing::present_record_types() -- ask the container",
    },
];

#[derive(Debug, thiserror::Error)]
pub enum LibreDriveError {
    #[error("dataset: {0}")]
    Dataset(String),
    #[error("{0}")]
    Identify(String),
    #[error("{0}")]
    Seed(String),
    #[error(
        "no record in the container addresses this drive (salt {salt:?}; every key type tried: {skipped})"
    )]
    NoRecord { salt: String, skipped: String },
    #[error("evm1: {0}")]
    Evm1(#[from] ldb_evm1::Evm1Error),
    #[error(
        "none of the {records} record(s) addressing this drive declares an entry point that \
         uploads microcode ({inspected} entry point(s) inspected); nothing to run"
    )]
    NoUnlockEntry { records: usize, inspected: usize },
}
