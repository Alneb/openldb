//! The dataset verifier: the repo's real `openldb/1` must pass, and each half
//! of the join must be able to fail loudly.
//!
//! These read the tracked fixture in place. A missing fixture is a failure, not
//! a skip: the dataset is the product, so its absence is not a machine
//! limitation.

use ldb_openldb::{verify_dataset, Dataset, UnsealedDoc};
use serde_json::{json, Value};

mod common;

use common::dataset_dir;

fn load() -> Option<Dataset> {
    common::typed_dataset()
}

#[test]
fn the_real_dataset_verifies_every_blob_index_and_drive() {
    let Some(db) = load() else { return };
    let report = verify_dataset(&db).expect("verify runs");
    for c in &report.checks {
        if c.outcome == ldb_openldb::Outcome::Fail {
            eprintln!("FAIL: {}", c.what);
        }
    }
    assert_eq!(report.failed(), 0, "the tracked dataset must verify");
    assert!(
        report.passed() > 1_000,
        "the record-level checks ran: {}",
        report.passed()
    );
    // The typed rebuild must agree with the compatibility reader's.
    let typed = db.rebuild_container().unwrap();
    let compat = ldb_openldb::OpenLdb::open(dataset_dir())
        .unwrap()
        .rebuild_container()
        .unwrap();
    assert_eq!(
        typed, compat,
        "typed and Value-based rebuilds must be the same bytes"
    );
}

#[test]
fn a_broken_table_index_is_caught() {
    let Some(mut db) = load() else { return };
    db.sealed.records[10].index = 553;
    let report = verify_dataset(&db).unwrap();
    assert!(!report.ok());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what.contains("table position")),
        "the duplicate/renumbered index must be reported"
    );

    let Some(mut db) = load() else { return };
    db.sealed.records[0].ciphertext = ldb_openldb::Blob(json!({
        "length": 64,
        "sha1": "00".repeat(20),
        "hex": ["00".repeat(64)],
    }));
    let report = verify_dataset(&db).unwrap();
    assert!(!report.ok(), "a blob with a wrong sha1 must fail");
}

#[test]
fn a_drive_record_that_points_at_the_wrong_row_or_payload_is_caught() {
    // The old verifier walked `drives` only to decrypt what had a key; it never
    // checked that the row it named existed or that its payload matched. A
    // dataset could lose the entire drive half and still say "ok".
    let Some(mut db) = load() else { return };
    assert!(
        !db.unsealed.drives.is_empty(),
        "the fixture has opened drives"
    );
    db.unsealed.drives[0].records[0].index = 10_000;
    let report = verify_dataset(&db).unwrap();
    assert!(!report.ok());
    assert!(report
        .checks
        .iter()
        .any(|c| c.what.contains("no such sealed record")));

    let Some(mut db) = load() else { return };
    let rec = &mut db.unsealed.drives[0].records[0];
    rec.payload = ldb_openldb::Blob(json!("00ff00ff"));
    let report = verify_dataset(&db).unwrap();
    assert!(
        !report.ok(),
        "a payload that is not what the row decrypts to must fail"
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what.contains("differ from the recorded payload")),
        "{:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_drive_class_that_disagrees_with_its_sealed_row_is_caught() {
    let Some(mut db) = load() else { return };
    db.unsealed.drives[0].records[0].class = "0x00f".into();
    let report = verify_dataset(&db).unwrap();
    assert!(!report.ok());
    assert!(report
        .checks
        .iter()
        .any(|c| c.what.contains("does not match sealed")));
}

#[test]
fn a_missing_or_stale_keys_txt_is_caught() {
    let dir = std::env::temp_dir().join(format!("ldb-openldb-verify-keys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        ldb_openldb::CORE_FILE,
        ldb_openldb::SEALED_FILE,
        ldb_openldb::UNSEALED_FILE_LEGACY,
        "openldb-keys.txt",
        "openldb-salts.txt",
    ] {
        let Some(()) = common::copy(&dataset_dir().join(name), &dir.join(name)) else {
            return;
        };
    }
    let db = Dataset::load(&dir).unwrap();
    assert!(
        verify_dataset(&db).unwrap().ok(),
        "a copied dataset verifies"
    );

    // A missing companion is not "nothing to check": both are written by every
    // build, so absence is a damaged or partially copied store.
    let keys = dir.join("openldb-keys.txt");
    let good_keys = std::fs::read_to_string(&keys).unwrap();
    std::fs::remove_file(&keys).unwrap();
    let report = verify_dataset(&Dataset::load(&dir).unwrap()).unwrap();
    assert!(!report.ok(), "a missing keys.txt must fail");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what == "openldb-keys.txt: missing"),
        "the missing keys file is named: {:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
    std::fs::write(&keys, &good_keys).unwrap();

    let iv = ldb_openldb::hex(&ldb_openldb::IV);
    std::fs::write(&keys, good_keys.replace(&iv, &"0".repeat(32))).unwrap();
    let db = Dataset::load(&dir).unwrap();
    let report = verify_dataset(&db).unwrap();
    assert!(
        !report.ok(),
        "keys.txt disagreeing with the dataset must fail"
    );
    std::fs::write(&keys, &good_keys).unwrap();

    let salts = dir.join("openldb-salts.txt");
    std::fs::remove_file(&salts).unwrap();
    let report = verify_dataset(&Dataset::load(&dir).unwrap()).unwrap();
    assert!(!report.ok(), "a missing salts.txt must fail");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what == "openldb-salts.txt: missing"),
        "the missing salts file is named: {:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The root index is a core blob like the six dictionaries, and its declared
/// length has to be checked too. A hand-edited `length` left the typed verifier
/// reporting ok because only `decode()` ran.
#[test]
fn a_root_index_length_that_disagrees_is_caught() {
    let Some(mut db) = load() else { return };
    let real = db.core.root_index.image.decode().unwrap().len() as u64;
    db.core.root_index.length = real + 1;
    let report = verify_dataset(&db).unwrap();
    assert!(!report.ok(), "a wrong root_index.length must fail");
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what.contains("root_index") && c.what.contains("declared")),
        "{:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
}

#[test]
fn the_unsealed_document_round_trips_through_the_typed_writer() {
    let dir = std::env::temp_dir().join(format!("ldb-openldb-unsealed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(ldb_openldb::UNSEALED_FILE_LEGACY),
        r#"{"drives": [], "how_to_add_one": {"text": "kept"}}"#,
    )
    .unwrap();
    let (mut doc, created) = UnsealedDoc::load_or_new(&dir).unwrap();
    assert!(!created, "the legacy file is read");
    assert_eq!(
        doc.format.id,
        ldb_openldb::FORMAT_ID,
        "a headerless file is healed"
    );
    assert_eq!(doc.how_to_add_one["text"], Value::String("kept".into()));
    doc.hkd = Some(ldb_openldb::HkdView {
        what_this_is: "test".into(),
        opened: vec![ldb_openldb::OpenedKey {
            unit_key: "00112233445566778899aabbccddeeff".into(),
            novel: true,
        }],
        still_sealed: 3,
        extra: Default::default(),
    });
    let path = doc.save(&dir).unwrap();
    assert_eq!(path.file_name().unwrap(), ldb_openldb::UNSEALED_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the unsealed half can hold content keys");
    }
    let back = UnsealedDoc::load(&dir).unwrap();
    assert_eq!(back.hkd.unwrap().opened.len(), 1);
    assert_eq!(back.how_to_add_one["text"], Value::String("kept".into()));
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// damage the verifier must RECORD: a hand-edited dataset, not a panic
// ---------------------------------------------------------------------------

/// `&rd_raw[..16]` panicked on a short descriptor before `parse_raw` could
/// report the length. A corrupt dataset is exactly what `verify` is run on.
#[test]
fn a_short_root_descriptor_is_a_fail_not_a_panic() {
    let Some(mut db) = load() else { return };
    db.sealed.root_descriptor.raw = "00".repeat(14);
    let report = verify_dataset(&db).expect("verify must record the damage, not abort");
    assert!(!report.ok());
    assert!(
        report.checks.iter().any(|c| {
            c.outcome == ldb_openldb::Outcome::Fail
                && c.what.contains("root descriptor")
                && c.what.contains("expected 16")
        }),
        "{:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
}

/// The header count can be tampered with independently of the JSON table, and
/// `Sdf::parse` counts by the header. A drive record past its end used to index
/// `sdf.records[idx]` and panic; the header FAIL is the fact to report.
#[test]
fn a_tampered_header_count_is_a_fail_not_a_panic() {
    let Some(mut db) = load() else { return };
    let raw = db.sealed.container_header.raw.clone();
    assert_eq!(raw.len(), 32, "the header is 16 bytes of hex");
    // bytes 8..12 = the record count, in hex characters 16..24.
    db.sealed.container_header.raw = format!("{}{:08x}{}", &raw[..16], 1000, &raw[24..]);
    let report = verify_dataset(&db).expect("verify must record the damage, not abort");
    assert!(!report.ok());
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what.contains("container header")),
        "the header count is reported"
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.what.contains("table has 1000 rows")),
        "{:?}",
        report
            .checks
            .iter()
            .filter(|c| c.outcome == ldb_openldb::Outcome::Fail)
            .map(|c| &c.what)
            .collect::<Vec<_>>()
    );
}
