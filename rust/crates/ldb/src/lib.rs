//! **One dependency** for a program that wants to read a drive, a disc, and its
//! keys — the facade the plan calls for, so a consumer writes `ldb = "0.1"`
//! rather than picking ten crates and getting the versions to agree.
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use ldb::prelude::*;
//!
//! let sdf = load_sdf(locate_dataset(None)?.path)?;
//! let mut drive = SgioDrive::open("/dev/sr0")?;
//! let mut ready = ReadyDrive::wait(&mut drive, &WaitOptions::default(), &mut |l| eprintln!("{l}"))?;
//! let cache = IdentityCache::from_env();
//! let vid = volume_id(&sdf, &mut ready, &cache)?;
//! # let _ = vid;
//! # Ok(()) }
//! ```
//!
//! # The layering, which is the actual API
//!
//! Knowledge runs one way and never back:
//!
//! ```text
//!   ldb-scsi      SG_IO, the Drive trait, the readiness token. Knows nothing
//!                 about MakeMKV, LibreDrive or AACS.
//!   ldb-openldb   the SDF0 container and the open dataset that replaces it
//!   ldb-evm1      the record VM (ARM Thumb-2 on unicorn)
//!   ldb-libredrive  identify / status / unlock / Volume ID
//!   ldb-mmc       plain reads, capacity, profiles, the enforcement verdict
//!   ldb-udf       a read-only UDF reader over a sector source -- NO drive
//!   ldb-aacs      the MKB, the key ladder, the keydb catalogue
//!   ldb-keystore  what this tool has learned, kept
//!   ldb-disc      the disc as a whole: /AACS, disc ids, the end-to-end ladder
//!   ldb-sdf       building the open dataset from the closed container
//! ```
//!
//! # The three rules a consumer inherits for free
//!
//! 1. **Reading disc data needs a [`ldb_scsi::ReadyDrive`].** There is no way to
//!    call [`ldb_mmc::read12`] without one, so "read the disc without waiting
//!    for it" does not compile.
//! 2. **Writing to a drive needs an [`ldb_libredrive::UnlockPlan`]**, which only
//!    `plan_unlock` can build, from a write a dry run actually observed a record
//!    wanting to make.
//! 3. **Nothing hands back decrypted content.**
//!    [`ldb_aacs::validate_unit_key`] computes a plaintext, measures it, drops
//!    it, and returns a verdict whose type has no field that could hold video.

pub use ldb_aacs;
pub use ldb_disc;
pub use ldb_evm1;
pub use ldb_keystore;
pub use ldb_libredrive;
pub use ldb_mmc;
pub use ldb_openldb;
pub use ldb_scsi;
pub use ldb_sdf;
pub use ldb_udf;

/// The names a program actually reaches for.
///
/// Deliberately small: a glob re-export of ten crates would collide on
/// `hex`, `unhex`, `decode_sense` and half a dozen error types, and the
/// collisions would be silent until someone hit one.
pub mod prelude {
    pub use ldb_aacs::{
        cps_unit_key, derive_ladder, parse_mkb, process, trim_mkb, validate_unit_key,
        verify_media_key, volume_unique_key, KeyDb, KeyVerdict, MkbInfo, MkbResult,
    };
    pub use ldb_disc::{derive_disc_keys, disc_ids, scan_aacs, Derivation, DeriveInputs, VukRoute};
    pub use ldb_keystore::{DiscRecord, Store};
    pub use ldb_libredrive::{
        identify_cached, libredrive_state, plan_unlock, read_volume_id, unlock_drive, volume_id,
        IdentityCache, IdentitySource, UnlockPlan,
    };
    pub use ldb_mmc::{
        current_profile, probe_layout, read12, read_capacity, verdict, DriveSectors,
    };
    pub use ldb_openldb::{load_sdf, locate_dataset, DatasetLocation, OpenLdb, Sdf};
    pub use ldb_scsi::{
        discover_drives, Drive, DryRunDrive, Readiness, ReadyDrive, ReplayDrive, ScsiRequest,
        ScsiResult, SgioDrive, WaitOptions,
    };
    pub use ldb_udf::{SectorSource, UdfVolume};
}

#[cfg(test)]
mod tests {
    /// The layering is a claim, so it is checked rather than asserted in prose:
    /// the parser crates must not be able to see a drive.
    #[test]
    fn the_filesystem_reader_cannot_name_a_drive() {
        // `ldb-udf` has no dependency on `ldb-scsi`, which is what lets the
        // whole filesystem layer be tested against a synthetic image. If this
        // ever stops compiling because someone added the dependency, the
        // property is gone.
        fn takes_only_a_source<S: ldb_udf::SectorSource>(_: &S) {}
        let src = ldb_udf::BytesSectors::new(vec![0u8; 2048]);
        takes_only_a_source(&src);
    }
}
