//! Repository fixtures shared by `ldb-openldb`'s tests.
//!
//! # Missing fixtures
//!
//! An **absent** fixture prints `SKIPPED: <path>` and the test returns; under
//! `LDB_STRICT_FIXTURES=1` the same path is a hard failure. Only
//! `ErrorKind::NotFound` skips — a file that is present but unreadable, or a
//! dataset that parses badly, still fails, because a skip must not hide a
//! defect in the bytes we do have.

#![allow(dead_code)] // each test binary uses its own subset

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ldb_openldb::{Dataset, OpenLdb, OpenLdbError, Sdf};

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits at <repo>/rust/crates/ldb-openldb")
        .to_path_buf()
}

pub fn dataset_dir() -> PathBuf {
    repo_root().join("data/libredrive/openldb")
}

pub fn container_path() -> PathBuf {
    repo_root().join("data/libredrive/container/sdf.bin")
}

pub fn strict_fixtures() -> bool {
    std::env::var_os("LDB_STRICT_FIXTURES").is_some()
}

/// The one place an absent path becomes the documented skip. The caller must
/// return; every loader below returns `Option` for that reason.
pub fn missing(path: &Path) {
    if strict_fixtures() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- regenerate with: python3 python/libredrive/openldb.py build \
         --sdf data/libredrive/container/sdf.bin -o data/libredrive/openldb; \
         set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
        path.display()
    );
}

/// A file that exists and can be opened, else the documented skip.
pub fn readable(path: &Path) -> Option<PathBuf> {
    match std::fs::File::open(path) {
        Ok(_) => Some(path.to_path_buf()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            missing(path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

pub fn read(path: &Path) -> Option<Vec<u8>> {
    match std::fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            missing(path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

pub fn read_to_string(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            missing(path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// Copy a fixture, skipping only when the source is absent.
pub fn copy(src: &Path, dst: &Path) -> Option<()> {
    readable(src)?;
    std::fs::copy(src, dst).unwrap_or_else(|e| panic!("{} -> {}: {e}", src.display(), dst.display()));
    Some(())
}

/// The committed open dataset.
pub fn dataset() -> Option<OpenLdb> {
    let path = dataset_dir();
    match OpenLdb::open(&path) {
        Ok(db) => Some(db),
        Err(OpenLdbError::Open { source, .. }) if source.kind() == ErrorKind::NotFound => {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The committed open dataset, through the typed reader.
pub fn typed_dataset() -> Option<Dataset> {
    let path = dataset_dir();
    match Dataset::load(&path) {
        Ok(db) => Some(db),
        Err(OpenLdbError::Open { source, .. }) if source.kind() == ErrorKind::NotFound => {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// `load_sdf` over the dataset directory.
pub fn sdf() -> Option<Sdf> {
    let path = dataset_dir();
    match ldb_openldb::load_sdf(&path) {
        Ok(sdf) => Some(sdf),
        Err(OpenLdbError::Open { source, .. }) if source.kind() == ErrorKind::NotFound => {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}
