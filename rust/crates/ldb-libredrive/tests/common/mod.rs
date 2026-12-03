//! Repository fixtures shared by `ldb-libredrive`'s tests.
//!
//! # Missing fixtures
//!
//! A fixture that is **absent** prints `SKIPPED: <path>` and the test returns;
//! under `LDB_STRICT_FIXTURES=1` the same path is a hard failure. Only
//! `ErrorKind::NotFound` skips: a fixture that is present but unreadable, or a
//! dataset that parses badly, still fails — a skip must never hide a defect in
//! the bytes we do have.

#![allow(dead_code)] // each test binary uses its own subset

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use ldb_openldb::{OpenLdbError, Sdf};
use ldb_scsi::ReplayDrive;

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits at <repo>/rust/crates/ldb-libredrive")
        .to_path_buf()
}

pub fn strict_fixtures() -> bool {
    std::env::var_os("LDB_STRICT_FIXTURES").is_some()
}

/// The one place that turns an absent path into the documented skip.
///
/// The caller must return: a Rust helper cannot unwind another function, so
/// every fixture loader returns `Option` and the test uses `let Some(..) = ..
/// else { return };`.
pub fn missing(path: &Path) {
    if strict_fixtures() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- regenerate it with python/libredrive/libredrive.py; \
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

/// Read a fixture file. Missing is a skip; any other IO error is a failure.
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

/// The committed open dataset.
pub fn dataset() -> Option<Sdf> {
    let path = repo_root().join("data/libredrive/openldb");
    match ldb_openldb::load_sdf(&path) {
        Ok(sdf) => Some(sdf),
        Err(OpenLdbError::Open { source, .. }) if source.kind() == ErrorKind::NotFound => {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The same load under the name the libredrive tests use.
pub fn sdf() -> Option<Sdf> {
    dataset()
}

/// One drive's recorded `libredrive-status.json`.
pub fn capture(slug: &str) -> Option<PathBuf> {
    readable(
        &repo_root()
            .join("data/libredrive/drives")
            .join(slug)
            .join("capture/libredrive-status.json"),
    )
}

/// The replay for one drive's recorded transcript.
pub fn replay(slug: &str) -> Option<ReplayDrive> {
    let p = capture(slug)?;
    Some(ReplayDrive::from_file(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
}
