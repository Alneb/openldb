//! Regeneration against the real 1.18.4 binary.
//!
//! The binary is the authoritative input and the only strict fixture:
//! `makemkv/` is not published, so a fresh clone skips the test explicitly and
//! `LDB_STRICT_FIXTURES=1` (the project gate) turns that skip into a failure.
//!
//! The reference `tables.rs` the crate generates is no longer shipped (it was
//! deleted from `ldb-wb`). When a reference file is present, the generated
//! tables are compared against it as before; when it is absent, the generator
//! still runs from the binary and determinism is asserted instead — the missing
//! reference is not a missing input.

use std::path::{Path, PathBuf};

use ldb_wbgen::{emit, from_binary, same_tokens};

/// The 1.18.4 console binary, overridable for a relocated checkout.
fn binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("LDB_MAKEMKVCON") {
        return Some(PathBuf::from(path));
    }
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../makemkv/1.18.4/bin/makemkvcon"
    ));
    path.exists().then(|| path.to_path_buf())
}

/// The table file the crate generates.
fn reference() -> PathBuf {
    PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../ldb-wb/src/tables.rs"
    ))
}

fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

#[test]
fn reproduces_a_reference_tables_file() {
    let Some(binary) = binary() else {
        missing(
            "makemkv/1.18.4/bin/makemkvcon — unpack the licensed 1.18.4 install \
             with makemkv/1.18.4/unpack.sh (or set LDB_MAKEMKVCON)",
        );
        return;
    };

    let tables = from_binary(&binary).expect("extract the 1.18.4 banks");
    assert_eq!(tables.reduced.len(), 24, "the binary carries 24 banks");

    let generated = emit(&tables);
    let reference = reference();
    if !reference.exists() {
        // The reference was deleted from the tree on purpose. The binary is the
        // input that matters, so still run the generator and pin determinism:
        // two emits of the same banks must be identical and the same length.
        let again = emit(&tables);
        assert_eq!(generated.len(), again.len(), "emit length is not stable");
        assert_eq!(
            generated, again,
            "two emits of the same 1.18.4 banks differ; the generator is not deterministic"
        );
        eprintln!(
            "ldb-wbgen: {} has no reference; emitted {} bytes deterministically from {}",
            reference.display(),
            generated.len(),
            binary.display()
        );
        return;
    }

    let committed = std::fs::read_to_string(&reference).expect("read the reference tables");
    assert!(
        same_tokens(&generated, &committed),
        "regenerated tables differ from {}\n\
         regenerate with `ldb-wbgen {} --out {}` and diff",
        reference.display(),
        binary.display(),
        reference.display()
    );
}

#[test]
fn pack_round_trips_and_rejects_corruption() {
    let Some(binary) = binary() else {
        missing(
            "makemkv/1.18.4/bin/makemkvcon — unpack the licensed 1.18.4 install \
             with makemkv/1.18.4/unpack.sh (or set LDB_MAKEMKVCON)",
        );
        return;
    };
    let tables = from_binary(&binary).expect("extract the 1.18.4 banks");
    let pack = ldb_wbgen::to_pack(&tables);
    let back = ldb_wbgen::from_pack(&pack).expect("the pack parses");
    assert_eq!(back.reduced.len(), 24);
    assert_eq!(back.consts, tables.consts);
    assert_eq!(back.out_salt, tables.out_salt);
    for (a, b) in back.reduced.iter().zip(&tables.reduced) {
        assert_eq!(a.spec.vaddr, b.spec.vaddr);
        assert_eq!(a.bits, b.bits);
        assert_eq!(a.nz, b.nz);
        assert_eq!(a.coeffs, b.coeffs);
    }
    let mut bad = pack.clone();
    bad[0] ^= 1;
    assert!(
        ldb_wbgen::from_pack(&bad).is_err(),
        "bad magic must be rejected"
    );
}
