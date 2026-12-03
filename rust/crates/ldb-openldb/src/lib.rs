//! The SDF0 container and the open `openldb/1` dataset that replaces it.
//!
//! Two halves that meet in one place:
//!
//! * [`container`] — the closed `sdf.bin` format: AES-128-CBC with a fixed IV, a
//!   SHA-1 checksum that doubles as the wrong-key detector, and a zlib /
//!   raw-deflate-with-preset-dictionary unpacker.
//! * [`dataset`] — the open JSON dataset, which carries the same records as
//!   verbatim ciphertext and rebuilds the container byte for byte to run them.
//!
//! [`load_sdf`] takes either, so no consumer has to care which it was given.

mod container;
mod dataset;
mod locate;
pub mod schema;
mod verify;

pub use container::{aes_cbc_decrypt, Record, Sdf, Unpacked, IV, MAGIC, REC_SIZE, ROOT_KEY, UNIT};
pub use dataset::{
    decode_blob, embedded_sdf_candidates, format_header, load_sdf, load_sdf_explicit,
    load_sdf_with, OpenLdb, CORE_FILE, FORMAT_ID, SEALED_FILE, UNSEALED_FILE, UNSEALED_FILE_LEGACY,
};
pub use locate::{
    cache_dir, config_dir, keydb_path, locate_container, locate_dataset, makemkv_dir,
    makemkv_private_data, makemkv_sdf, store_dir, DatasetKind, DatasetLocation, DatasetNotFound,
    DatasetOrigin, NotFoundKind, APP_DIR,
};
pub use schema::{
    probe_dataset, write_atomically, Blob, Container, ContainerHeader, CoreDoc, Dataset,
    Dictionary, Drive, DriveIdentity, DriveRecord, FormatMeta, HkdView, OpenedKey, Provenance,
    RecordClass, RootDescriptor, RootIndex, SealedDoc, SealedRecord, Seed, Trailer, UnsealedDoc,
};
pub use verify::{verify_dataset, verify_dir, Invariant, Outcome, VerifyReport};

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum OpenLdbError {
    #[error("cannot open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{file}: format {got}, expected {expected}", expected = FORMAT_ID)]
    Format { file: String, got: String },
    #[error("container: {0}")]
    Container(String),
    #[error("dataset: {0}")]
    Dataset(String),
    #[error("crypto: {0}")]
    Crypto(String),
    /// The checksum gate — makemkvcon's own `0x8A100182`.
    #[error("record #{index}: checksum mismatch, got {got}, want {want} (wrong key?)")]
    WrongKey {
        index: i32,
        got: String,
        want: String,
    },
    #[error("no sealed record #{0}")]
    NoRecord(i64),
    #[error("no drive `{0}` in the dataset")]
    NoDrive(String),
    #[error("no type-4 dictionary with id 0x{0:04x}")]
    NoDictionary(u16),
    #[error("not valid hex: {0}")]
    BadHex(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub use ldb_hex::encode as hex;

/// Parse hex, ignoring ASCII whitespace (the dataset wraps long blobs in lines).
pub fn unhex(s: &str) -> Result<Vec<u8>, OpenLdbError> {
    ldb_hex::decode(s).map_err(|_| OpenLdbError::BadHex(s.chars().take(64).collect()))
}
