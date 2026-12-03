//! AACS: MKB processing, the key ladder, and the keydb catalogue.
//!
//! Ports `python/disc/aacs.py`, `aacs_crypto.py`, `aacs_mkb.py` and
//! `aacs_keydb.py`.
//!
//! # What is implemented, and what is not
//!
//! Not implemented: the MKB signature check, the AACS 2.0 *device-key*
//! processing (MakeMKV's eleven embedded generations live only in its
//! whitebox engine), Sequence Keys. Implemented in full: the MKB processing,
//! the AACS 1.x key ladder, the **AACS 2.0 candidate/addition ladder**
//! ([`crypto::derive_ladder_aacs2`]), the drive-host AKE ([`ake`]), and the
//! content layer — [`crypto::validate_unit_key`] to judge a key without
//! materialising a stream, [`crypto::decrypt_stream`] to extract one.
//!
//! What remains licensed is **possession of a Device Key**. The algorithm that
//! uses one is implemented in full, because describing a key ladder is not the
//! same as holding a key — and a partial implementation would make the boundary
//! harder to see, not easier. No key of any kind ships in this repository.

pub mod ake;
pub mod content_cert;
pub mod crypto;
pub mod di;
pub mod directory;
pub mod drive;
pub mod keydb;
pub mod metaxml;
pub mod mkb;
pub mod process;
pub mod report;
pub mod testunit;
pub mod ts;

pub use content_cert::ContentCert;
pub use crypto::{
    aacs2_unit_key_addition, aacs2_vuk_candidates, aes_d, aes_e, aes_g, cps_unit_key,
    cps_unit_key_with_addition, decrypt_aligned_unit, decrypt_stream, decrypt_unit, derive_ladder,
    derive_ladder_aacs2, find_key_blocks, format_keydb_entry, format_keydb_entry_full,
    parse_unit_key_file, unit_is_encrypted, validate_unit_key, verify_media_key, volume_unique_key,
    KeyVerdict, LadderResult, Rung, UnitKeyFile, UnitKeyLayout, AACS2_ADDITION_KEY,
    AACS_CONTENT_IV, ALIGNED_UNIT, BDAV_TIMECODE, CLEAR_PREFIX, CPI_MASK, KEY_ENTROPY_MIN,
    SOURCE_PACKET, TS_SYNC, VERIFICATION_PREFIX,
};
pub use di::{Di, DiClass, DI_LEN, DI_TAG};
pub use directory::{
    mkb_version, parse_stream, scan, scan_stream, DirRecord, DirectoryFlags, DirectoryScan,
};
pub use drive::{
    interrogate_key_class, key_format_name, probe_key_class, probe_key_class_in, read_volume_id,
    read_volume_id_in, report_key, AgidSession, KeyClassAnswer, KeyClassInterrogation,
    VolumeIdReport, KEY_CLASS_AACS, KF_AGID, KF_DATA_KEYS, KF_INVALIDATE_AGID, KF_MEDIA_IDENTIFIER,
    KF_MEDIA_KEY_BLOCK, KF_MEDIA_SERIAL, KF_VOLUME_ID, OP_REPORT_KEY,
};
pub use keydb::{
    media_class_in, mkb_versions_in, volume_size_in, DeviceKey, DiscEntry, HostCert, KeyDb,
    NoteFacts, ProcessingKey, UnitKeyEntry, VukEntry, MIN_COVERAGE, MIN_SUBSTRING,
};
pub use mkb::{
    parse_mkb, record_name, trim_mkb, Generation, MkbInfo, MkbRecord, MKB_EXPLICIT_SUBSET_DIFF,
    MKB_MEDIA_KEY_DATA, MKB_TYPE_AND_VERSION, MKB_TYPE_END, MKB_VERIFY_MEDIA_KEY,
    MKB_VERIFY_MEDIA_KEY_AACS2,
};
pub use process::{
    aes_g3, applies_to_device, derive_device_key, media_key_from, parse_media_key_data,
    parse_subset_differences, process, seed, u_mask, v_mask, MkbResult, SubsetDifference, G3, S0,
};
pub use ts::{analyse_stream, TsReport};

/// Every way parsing or key derivation can fail. A *wrong key* is not an error:
/// it is reported as a [`crypto::KeyVerdict`] or a [`crypto::LadderResult`] note.
#[derive(Debug, thiserror::Error)]
pub enum AacsError {
    /// A fixed-size field had the wrong length. `what` names the field.
    #[error("{what}: expected {want} bytes, got {got}")]
    Size {
        /// The field being read.
        what: &'static str,
        /// Required length.
        want: usize,
        /// Observed length.
        got: usize,
    },
    /// The bytes parsed but do not obey the structure's own rules (framing,
    /// lengths, declared counts).
    #[error("{0}")]
    Structure(String),
    /// A drive command refused the request; carries the decoded sense text.
    #[error("scsi: {0}")]
    Scsi(String),
    /// An I/O failure reading an MKB, key file or capture.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}
