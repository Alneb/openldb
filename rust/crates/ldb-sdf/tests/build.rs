//! The Milestone-2 gate: **byte-identical to the Python builder**.
//!
//! # Why this is the strongest check in the port, and what it does NOT prove
//!
//! `sha256(ldb-sdf build) == sha256(openldb.py build)` leaves no room for "close
//! enough". Key order, `ensure_ascii`, the 48-byte inline/block blob boundary,
//! the first-seen ordering of the record histogram, Python's `repr()` quoting
//! inside a provenance string, the trailing newline -- every one of them is a
//! whole-file diff if it is wrong.
//!
//! What it proves is that the **container-derived half** is independently
//! re-derived correctly: the AES-CBC ladder, the TLV walk of the root index, the
//! six preset dictionaries through the raw-deflate-with-preset-dictionary path,
//! all 1032 record rows, the trailer, and -- in `wire_sequences` -- the evm1 VM
//! actually running the Pioneer's own record against a synthetic drive to
//! recover the microcode upload it wants to make.
//!
//! What it does **not** prove is the knowledge half. That is exported from the
//! Python that owns it (`python/libredrive/export_knowledge.py`) and is shared data by
//! construction, not a second derivation. Saying so plainly is better than a
//! gate that reads stronger than it is.

use ldb_openldb::{OpenLdb, Sdf};
use ldb_sdf::{build_core, build_drives, build_keys, build_salts, build_sealed, dumps};

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("crate sits at <repo>/rust/crates/ldb-sdf")
        .to_path_buf()
}

/// The documented skip for an absent fixture. Only `NotFound` skips; a file
/// that is present but unreadable still fails.
fn missing(path: &std::path::Path) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- regenerate with: python3 python/libredrive/openldb.py build          --sdf data/libredrive/container/sdf.bin -o data/libredrive/openldb;          set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
        path.display()
    );
}

/// The `data` root, when the untracked private corpus is beside it.
///
/// The tracked `openldb-core.json` is the PUBLIC build (`ldb-sdf build
/// --public`), so the byte-identity test below does not need this. The
/// injection test does, and an absent corpus is the documented SKIP rather
/// than a failure: a fresh clone has no private vectors by design.
fn private_data_root() -> Option<std::path::PathBuf> {
    let vectors = repo_root().join("data/private/disc-keys/vectors.txt");
    match std::fs::metadata(&vectors) {
        Ok(_) => Some(repo_root().join("data")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // The private corpus is untracked BY DESIGN, so its absence is the
            // fresh-clone state, not a broken checkout. The generic fixture
            // skip would suggest running the Python builder, which cannot
            // create this file.
            if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
                panic!(
                    "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
                    vectors.display()
                );
            }
            eprintln!(
                "SKIPPED: {} -- the private measured vectors are untracked by design and are \
                 not in this checkout; the public byte-identity tests do not need them. \
                 Set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
                vectors.display()
            );
            None
        }
        Err(e) => panic!("{}: {e}", vectors.display()),
    }
}

fn dataset() -> Option<OpenLdb> {
    let path = repo_root().join("data/libredrive/openldb");
    match OpenLdb::open(&path) {
        Ok(db) => Some(db),
        Err(ldb_openldb::OpenLdbError::Open { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

fn drives_dir() -> Option<std::path::PathBuf> {
    let path = repo_root().join("data/libredrive/drives");
    match std::fs::metadata(&path) {
        Ok(_) => Some(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&path);
            None
        }
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// The container to build from.
///
/// Prefers the real `data/libredrive/container/sdf.bin`. Falls back to **rebuilding it from the
/// dataset**, which is the dataset's own central claim -- and says which route
/// it took rather than skipping silently.
fn container() -> Option<(Sdf, Vec<u8>)> {
    let path = repo_root().join("data/libredrive/container/sdf.bin");
    match std::fs::read(&path) {
        Ok(raw) => {
            println!("[fixture] the real container {}", path.display());
            let sdf = Sdf::parse(raw.clone()).expect("parse sdf.bin");
            return Some((sdf, raw));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("{}: {e}", path.display()),
    }
    println!(
        "[fixture] no data/libredrive/container/sdf.bin -- rebuilding it from data/libredrive/openldb, which is \
         exactly what the dataset claims to make possible"
    );
    let db = dataset()?;
    let raw = db.rebuild_container().expect("rebuild");
    let sdf = Sdf::parse(raw.clone()).expect("parse the rebuilt container");
    Some((sdf, raw))
}

fn committed(name: &str) -> Option<String> {
    let p = repo_root().join("data/libredrive/openldb").join(name);
    match std::fs::read_to_string(&p) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&p);
            None
        }
        Err(e) => panic!("{}: {e}", p.display()),
    }
}

/// Report a difference in a way somebody can act on: the byte offset, and the
/// two lines around it. A bare "the files differ" over a 6.8 MB file is useless.
fn assert_identical(name: &str, ours: &str, theirs: &str) {
    if ours == theirs {
        return;
    }
    let at = ours
        .as_bytes()
        .iter()
        .zip(theirs.as_bytes())
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    let line = ours[..at].matches('\n').count() + 1;
    let window = |s: &str| {
        let start = at.saturating_sub(120);
        let end = (at + 120).min(s.len());
        s.get(start..end)
            .unwrap_or("<not a char boundary>")
            .to_string()
    };
    panic!(
        "{name}: differs at byte {at} (line {line})\n\
         ours   {} B\ntheirs {} B\n\n--- ours ---\n{}\n\n--- theirs ---\n{}",
        ours.len(),
        theirs.len(),
        window(ours),
        window(theirs)
    );
}

#[test]
fn core_is_byte_identical_to_the_python_builder() {
    let Some((sdf, raw)) = container() else { return };
    // The tracked artifact is the PUBLIC build: public inputs only, never the
    // private corpus that may sit beside the container in a maintainer's tree.
    let doc = build_core(&sdf, &raw, "sdf.bin", None).expect("build core");
    let Some(reference) = committed("openldb-core.json") else { return };
    assert_identical("openldb-core.json", &dumps(&doc).unwrap(), &reference);
}

#[test]
fn sealed_is_byte_identical_to_the_python_builder() {
    let Some((sdf, raw)) = container() else { return };
    let doc = build_sealed(&sdf, &raw, "sdf.bin").expect("build sealed");
    let Some(reference) = committed("openldb-sealed.json") else { return };
    assert_identical("openldb-sealed.json", &dumps(&doc).unwrap(), &reference);
}

/// The one that needs the ARM emulator.
///
/// `wire_sequences` runs the Pioneer's record #1012 offline against a
/// `SyntheticDrive` -- a drive made of nothing but its published identity -- and
/// recovers the 1248-byte microcode upload it wants to make, plus a result code
/// for every one of its ten entry points. Matching Python byte for byte means
/// the VM, the host ABI, the dry-run interceptor and the synthetic drive all
/// agree with the reference implementation at once.
#[test]
fn drives_is_byte_identical_including_the_emulated_wire_sequences() {
    let Some((sdf, _raw)) = container() else { return };
    let Some(drives) = drives_dir() else { return };
    let doc = build_drives(&sdf, &drives).expect("build drives");
    // Including `wire_sequences.unlock_write`: the Rust builder now runs entry
    // 0x001 a SECOND time against the drive's committed sg capture, with the
    // microcode upload refused exactly as the real drive refused it, and records
    // the follow-up WRITE BUFFER. The cdb, the 16 bytes and the
    // `matches_record_literal` verdict are all in this diff -- no field is
    // stripped, so a regression here fails `cargo test`, not only
    // `--check-against`.
    let Some(reference) = committed("openldb-drives.json") else { return };
    assert_identical("openldb-drives.json", &dumps(&doc).unwrap(), &reference);
}

#[test]
fn the_two_plain_text_companions_are_byte_identical() {
    let Some((sdf, raw)) = container() else { return };
    let core = build_core(&sdf, &raw, "sdf.bin", None).expect("build core");
    let Some(drives_path) = drives_dir() else { return };
    let drives = build_drives(&sdf, &drives_path).expect("build drives");
    let Some(reference) = committed("openldb-keys.txt") else { return };
    assert_identical("openldb-keys.txt", &build_keys(&core), &reference);
    let Some(reference) = committed("openldb-salts.txt") else { return };
    assert_identical("openldb-salts.txt", &build_salts(&core, &drives), &reference);
}

#[test]
fn the_dataset_rebuilds_the_container_and_the_build_agrees_either_way() {
    // The dataset's central claim, and the reason the fixture above can fall
    // back to it: sdf.bin is recoverable from the open files alone. If that
    // holds, building FROM the rebuild must give the same dataset back.
    let Some(db) = dataset() else { return };
    let raw = db.rebuild_container().expect("rebuild");
    let sdf = Sdf::parse(raw.clone()).expect("parse");
    let doc = build_core(&sdf, &raw, "sdf.bin", None).expect("build core");
    let Some(reference) = committed("openldb-core.json") else { return };
    assert_identical("openldb-core.json", &dumps(&doc).unwrap(), &reference);
}

#[test]
fn the_dataset_verifies() {
    let Some(db) = dataset() else { return };
    let report = ldb_sdf::verify_dataset(&db).expect("verify");
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| !c.ok())
        .map(|c| c.what.as_str())
        .collect();
    assert!(failed.is_empty(), "failed invariants: {failed:?}");
    assert!(
        report.passed() >= 8,
        "expected at least 8 checks, got {}",
        report.passed()
    );
}

#[test]
fn a_dataset_directory_is_accepted_wherever_a_container_is() {
    // Every `container` view must work for somebody who has never had the
    // closed file -- otherwise the open dataset is not actually a replacement.
    let Some(db) = dataset() else { return };
    let from_dataset = db.as_sdf().expect("dataset as container");
    assert_eq!(from_dataset.count, 1032);
    assert_eq!(from_dataset.records.len(), 1032);
}

#[test]
fn a_record_pointing_past_the_container_is_an_error_not_a_panic() {
    // Header (count = 1) + root descriptor + one row whose blob is at unit 0x100
    // -- far past the 0x50-byte file.
    let mut raw = b"SDF0".to_vec();
    raw.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x80, 0, 0, 0]);
    raw.extend_from_slice(&[0u8; 16]);
    let mut row = vec![0u8; 48];
    row[1] = 0x05;
    row[2..5].copy_from_slice(&[0x00, 0x01, 0x00]);
    row[5..8].copy_from_slice(&[0x00, 0x00, 0x01]);
    raw.extend_from_slice(&row);
    let sdf = ldb_openldb::Sdf::parse(raw.clone()).expect("the table itself parses");
    let err = ldb_sdf::build_sealed(&sdf, &raw, "sdf.bin").expect_err("must refuse, not panic");
    assert!(err.to_string().contains("runs past"), "{err}");
}

/// With the private corpus beside the container, the builder still injects the
/// measured vectors. Five of the six are public record/capture data and the
/// public build already carries the same bytes, so the ONLY difference is the
/// genuinely private disc Volume ID. The tracked artifact is the public build,
/// so this compares the two builds structurally instead of requiring a private
/// reference file. It SKIPS when the untracked corpus is absent (and hard-fails
/// under `LDB_STRICT_FIXTURES=1`).
#[test]
fn the_private_corpus_changes_only_the_genuinely_private_fields() {
    let Some(root) = private_data_root() else { return };
    let Some((sdf, raw)) = container() else { return };
    let clean = build_core(&sdf, &raw, "sdf.bin", None).expect("public build");
    let private = build_core(&sdf, &raw, "sdf.bin", Some(&root)).expect("private build");

    fn diff(a: &serde_json::Value, b: &serde_json::Value, at: &str, out: &mut Vec<String>) {
        match (a, b) {
            (serde_json::Value::Object(am), serde_json::Value::Object(bm)) => {
                for (k, av) in am {
                    let path = if at.is_empty() {
                        k.clone()
                    } else {
                        format!("{at}.{k}")
                    };
                    match bm.get(k) {
                        Some(bv) => diff(av, bv, &path, out),
                        None => out.push(format!("{path} (missing)")),
                    }
                }
            }
            (serde_json::Value::Array(av), serde_json::Value::Array(bv)) => {
                for (i, (x, y)) in av.iter().zip(bv).enumerate() {
                    diff(x, y, &format!("{at}[{i}]"), out);
                }
            }
            _ if a != b => out.push(at.to_string()),
            _ => {}
        }
    }

    let mut paths = Vec::new();
    diff(&clean, &private, "", &mut paths);
    // The five public record fields are identical in both builds: the private
    // corpus cannot move them, because the public build derives them from the
    // same record/capture data.
    for unchanged in [
        "host_behaviour.mask_splice.fallback_key",
        "host_behaviour.mask_splice.reproduced.blob_1248_at_512",
        "host_behaviour.mask_splice.reproduced.blob_1904_at_512",
        "host_behaviour.mask_splice.request.input",
        "host_behaviour.libredrive_status_entry.measured.pioneer-bdr-ud04.response",
    ] {
        assert!(
            !paths.iter().any(|p| p == unchanged),
            "public record data must not depend on the corpus: {unchanged} changed"
        );
    }
    assert_eq!(
        paths,
        vec!["host_behaviour.entry_map.entries.0x002.measured".to_string()],
        "only the genuinely private Volume ID may change"
    );
}

/// The five outputs are secret-bearing (the unsealed half can hold clear CPS
/// unit keys), so they must be created 0600 by the `open(2)` that creates them,
/// not written at the process umask and chmodded afterwards. Under `umask 000`
/// a `fs::write` would leave 0666; the atomic writer's explicit `mode(0o600)`
/// must still leave 0600.
#[test]
fn the_five_outputs_are_created_0600_under_umask_000() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("ldb-sdf-modes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let files: Vec<(&'static str, String)> = vec![
            (ldb_openldb::CORE_FILE, "{}".into()),
            (ldb_openldb::SEALED_FILE, "{}".into()),
            (ldb_openldb::UNSEALED_FILE, "{}".into()),
            ("openldb-keys.txt", "iv = 00\n".into()),
            ("openldb-salts.txt", "# salts\n".into()),
        ];
        let previous = unsafe { libc::umask(0) };
        let written = ldb_sdf::write_files(&dir, &files);
        unsafe { libc::umask(previous) };
        written.expect("write the five files");

        for (name, _) in &files {
            let path = dir.join(name);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} is {mode:o}, not 600", path.display());
        }
        for entry in std::fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".tmp"), "temp left behind: {name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The tracked `openldb-core.json` must not carry any GENUINELY PRIVATE value
/// from the untracked corpus. Five of the six original constants are public
/// record/capture data (the record's fallback K, its key request, the two wire
/// fragments and the locked-window reply) and are REQUIRED to be there; the
/// guard is the disc Volume ID and everything else in the corpus. Values are
/// never printed — only the NAME of a leaked vector is reported.
///
/// SKIPS when the corpus is absent (a fresh clone); hard-fails under
/// `LDB_STRICT_FIXTURES=1`.
#[test]
fn the_tracked_core_carries_no_private_vector_value() {
    let Some(root) = private_data_root() else { return };
    let Some(core) = committed("openldb-core.json") else { return };
    // These are public record/capture data: the public build is REQUIRED to
    // carry them, and the tracked capture holds the same bytes. Everything
    // else in the corpus (the disc Volume ID included) must be absent.
    const PUBLIC_RECORD_VALUES: [&str; 5] = [
        "mask.fallback_key",
        "mask.request",
        "mask.wire_1248",
        "mask.wire_1904",
        "window.locked",
    ];
    let mut checked = 0usize;
    for line in std::fs::read_to_string(root.join("private/disc-keys/vectors.txt"))
        .expect("the corpus is readable")
        .lines()
    {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if value.len() < 8 || PUBLIC_RECORD_VALUES.contains(&name) {
            continue;
        }
        checked += 1;
        assert!(
            !core.contains(value),
            "tracked openldb-core.json contains the private vector {name:?}; \
             regenerate it with `--public`"
        );
    }
    assert!(checked >= 1, "the genuinely private values were checked");
}
