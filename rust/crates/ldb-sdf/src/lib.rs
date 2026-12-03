//! Build and verify the open `openldb/1` dataset from the closed SDF0 container.
//!
//! # What this crate is, and what the Milestone-2 gate actually proves
//!
//! `openldb.py` is two things bolted together: a **builder** that decrypts a
//! container and computes a dataset out of it, and roughly eight hundred lines
//! of **transcribed analysis** -- `HOST_BEHAVIOUR_*`, `CONTAINER_SPEC`,
//! `RECORD_CLASSES`, `EVM1_SPEC` and the prose explaining each. The first is
//! code and is re-implemented here. The second is knowledge, and copying it into
//! Rust string literals would put thousands of lines of prose in a second place
//! to drift silently from the first.
//!
//! So the knowledge is **exported**, mechanically, by
//! `python/libredrive/export_knowledge.py`, into the templates under `knowledge/`: the
//! real Python output with every container-derived value replaced by the
//! sentinel `@@COMPUTED@@`. This crate fills those in and asserts that **no
//! sentinel survives** -- so a path Python starts or stops emitting fails loudly
//! here instead of shipping a dataset with the literal text `@@COMPUTED@@` in
//! it.
//!
//! That split is also the honest reading of the gate. `sha256(ldb-sdf build) ==
//! sha256(openldb.py build)` proves the **container-derived half** is
//! independently re-derived correctly -- the decryption, the TLV walk, the six
//! preset dictionaries, the record table, the byte-exact framing. The knowledge
//! half is shared data by construction and is **not** a second derivation.
//! Saying so is better than a gate that reads stronger than it is.

pub mod blob;
pub mod build;
pub mod despecify;
pub mod pyjson;
pub mod verify;

pub use build::{
    build_core, build_drives, build_keys, build_salts, build_sealed, write_files,
    BuildOutput,
};
pub use despecify::{despecify as strip_sessions, technical_only};
pub use pyjson::dumps;
pub use verify::{verify_dataset, Invariant, VerifyReport};

/// The sentinel a knowledge template carries where the builder must fill in a
/// value computed from the container.
pub const COMPUTED: &str = "@@COMPUTED@@";

#[derive(Debug, thiserror::Error)]
pub enum SdfError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("container: {0}")]
    OpenLdb(#[from] ldb_openldb::OpenLdbError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// The knowledge template and this builder disagree about the shape of the
    /// document. Loud on purpose: the alternative is a dataset containing the
    /// literal string `@@COMPUTED@@`.
    #[error(
        "knowledge template {file}: {problem}. Re-run \
         `python3 python/libredrive/export_knowledge.py -o rust/crates/ldb-sdf/knowledge` \
         after changing openldb.py"
    )]
    Template { file: &'static str, problem: String },
    #[error("{0}")]
    Build(String),
}
