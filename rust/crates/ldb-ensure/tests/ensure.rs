//! The ensure step, against a sandbox home.
//!
//! One test function on purpose: the pipeline resolves paths from process
//! environment (`XDG_*`, `MAKEMKV_HOME`), and env is process-global — parallel
//! tests would race each other's home. Everything runs inside one function,
//! each scenario resetting its sandbox first.

use std::fs;
use std::path::PathBuf;

use ldb_ensure::{ensure, Inputs, Outcome};

/// An absent fixture prints `SKIPPED: <path>` and the test returns; under
/// `LDB_STRICT_FIXTURES=1` the same path is a hard failure. Only `NotFound`
/// skips — a present but unreadable file still fails.
fn missing(path: &std::path::Path) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!(
            "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
            path.display()
        );
    }
    eprintln!(
        "SKIPPED: {} -- set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
        path.display()
    );
}

fn copy_fixture(src: &std::path::Path, dst: &std::path::Path) -> Option<()> {
    match fs::copy(src, dst) {
        Ok(_) => Some(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(src);
            None
        }
        Err(e) => panic!("{} -> {}: {e}", src.display(), dst.display()),
    }
}

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    /// A home with nothing in it: empty config, cache and MakeMKV dirs, and
    /// the env pointed at them.
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ldb-ensure-test-{tag}"));
        let _ = fs::remove_dir_all(&root);
        for d in ["cfg/openldb", "cache", "mkv"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        std::env::set_var("XDG_CONFIG_HOME", root.join("cfg"));
        std::env::set_var("XDG_CACHE_HOME", root.join("cache"));
        std::env::set_var("MAKEMKV_HOME", root.join("mkv"));
        std::env::remove_var("LDB_HOME");
        std::env::remove_var("LDB_DATASET");
        std::env::remove_var("LDB_SDF");
        Sandbox { root }
    }

    fn cfg(&self) -> PathBuf {
        self.root.join("cfg/openldb")
    }

    /// A container in the normal config spot, plus MakeMKV's spot left empty:
    /// the sdf leg of the pipeline runs for real; the hkd leg has nothing to
    /// read and narrates that, which is exactly what this sandbox asserts.
    fn with_sources(&self) -> Option<()> {
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/libredrive/container/sdf.bin");
        copy_fixture(&repo, &self.cfg().join("sdf.bin"))
    }
}

fn inputs(store: Option<&std::path::Path>) -> Inputs<'_> {
    Inputs {
        store,
        dataset: None,
        yes: false,
        json: false,
        engine: false,
        offline: false,
    }
}

/// A store the drive layer can work on: both halves plus the catalogue.
/// File-existence is what `store_complete` checks; the contents matter to the
/// verbs, not to the pipeline.
fn mark_complete(cfg: &std::path::Path) {
    // The completeness probes parse the two small dataset files with the typed
    // reader, so the fixture has to carry the required fields -- a bare
    // `{"format":"openldb/1"}` is exactly the "present but unusable" state the
    // old file-existence rule accepted.
    fs::write(cfg.join("keystore.json"), r#"{"schema":"ldb-keystore/4"}"#).unwrap();
    fs::write(
        cfg.join("openldb-core.json"),
        r#"{"format":{"id":"openldb/1"},"provenance":{},
            "container":{"iv":"00000000000000000000000000000000",
                         "root_key":"00000000000000000000000000000000"},
            "root_index":{"length":0,"image":null},"dictionaries":[]}"#,
    )
    .unwrap();
    fs::write(
        cfg.join("openldb-sealed.json"),
        r#"{"format":{"id":"openldb/1"},"provenance":{},
            "container_header":{"raw":"53444630000000000000000000000000"},
            "root_descriptor":{"raw":"","ciphertext":null,"offset_units":0,"length_units":0},
            "trailer":{"data":null},"records":[]}"#,
    )
    .unwrap();
    fs::write(
        cfg.join("openldb-unsealed.json"),
        r#"{"format":{"id":"openldb/1"},"drives":[]}"#,
    )
    .unwrap();
    fs::write(
        cfg.join("keydb.cfg"),
        "0xB90B36427038A3E9461BAF4FC8534057B0B51587 = Test Disc | D | 2019-01-31 \
         | V | 0x32784A4A000000000000000000000000 ; complete-store fixture\n",
    )
    .unwrap();
}

/// A minimal but PARSEABLE catalogue row, in the single-line dialect the
/// community file uses: one disc carrying a VUK.
fn write_keydb(path: &std::path::Path) {
    fs::write(
        path,
        "0xB90B36427038A3E9461BAF4FC8534057B0B51587 = Test Disc | D | 2019-01-31 \
         | V | 0x32784A4A000000000000000000000000 ; written by the ensure test\n",
    )
    .unwrap();
}

#[test]
fn the_pipeline_reports_its_sources_and_never_downloads_unasked() {
    // 1. A COMPLETE store short-circuits: no sources, no downloads, no build.
    //    (A bare keystore.json no longer counts -- the drive verbs need the
    //    dataset half too, and the old rule let them run without it.)
    let sb = Sandbox::new("existing");
    mark_complete(&sb.cfg());
    match ensure(&inputs(Some(&sb.cfg()))).unwrap() {
        Outcome::Existing { root } => assert_eq!(root, sb.cfg()),
        other => panic!("expected Existing, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(sb.root.join("mkv")).unwrap().count(),
        0,
        "no download attempted"
    );

    // 2. No store, no sources, prompts declined (stdin closed here, so `ask`
    //    reads silence and says NO): the outcome is Incomplete with a note, the
    //    sandbox is untouched, and nothing crashed.
    let sb = Sandbox::new("empty");
    match ensure(&inputs(None)).unwrap() {
        Outcome::Incomplete { notes, .. } => {
            assert!(
                notes.iter().any(|n| n.contains("download")),
                "notes say why: {notes:?}"
            );
        }
        other => panic!("expected Incomplete, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(sb.root.join("mkv")).unwrap().count(),
        0,
        "silence is no"
    );

    // 3. Local container present, no hkd source: the sdf stage runs for real
    //    against the repo container, the hkd stage narrates its missing input
    //    WITHOUT downloading (stdin is closed here, so `ask` reads silence and
    //    says NO), and the outcome says exactly what built.
    let sb = Sandbox::new("local");
    let Some(()) = sb.with_sources() else { return };
    match ensure(&inputs(None)) {
        Ok(Outcome::Incomplete { root, notes }) => {
            assert!(
                notes
                    .iter()
                    .any(|n| n.starts_with("built ") && n.contains("sdf.bin")),
                "sdf is reported: {notes:?}"
            );
            assert!(
                notes.iter().any(|n| n.contains("download not confirmed")),
                "hkd's missing input is narrated: {notes:?}"
            );
            assert_eq!(
                fs::read_dir(sb.root.join("mkv")).unwrap().count(),
                0,
                "silence is no"
            );
            assert_eq!(root, sb.cfg());
        }
        Err(e) => panic!("no home cannot happen under a sandbox: {e}"),
        other => panic!("sdf-only sandbox is not fully built: {other:?}"),
    }

    // 4. The regression measured on emserv 2026-11-08: a run with --dataset
    //    naming an OPEN dataset (a JSON directory) made the sdf stage look
    //    ONLY there for a container, refuse to search MakeMKV's own
    //    fw/sdf.bin, and end "not fully built" while a usable container sat on
    //    the machine. The container search must follow its own rule, not the
    //    caller's dataset.
    let sb = Sandbox::new("dataset-override");
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/libredrive/container/sdf.bin");
    fs::create_dir_all(sb.root.join("mkv/fw")).unwrap();
    let Some(()) = copy_fixture(&repo, &sb.root.join("mkv/fw/sdf.bin")) else {
        return;
    };
    // The caller's --dataset: an OPEN dataset directory, which is NOT a
    // container and must not be probed for one.
    let dataset = sb.cfg();
    let ds_inputs = Inputs {
        dataset: Some(&dataset),
        ..inputs(None)
    };
    match ensure(&ds_inputs) {
        Ok(Outcome::Incomplete { notes, .. }) => {
            assert!(
                notes
                    .iter()
                    .any(|n| n.starts_with("built ") && n.contains("mkv")),
                "the container was found through the default rule: {notes:?}"
            );
            assert!(
                !notes
                    .iter()
                    .any(|n| n.contains("no container on the machine")),
                "the dataset override must not shadow the container: {notes:?}"
            );
        }
        other => panic!("sdf should have built from MakeMKV's container: {other:?}"),
    }

    // 5. MakeMKV's KEYDB.cfg is on the machine: the keydb stage copies it into
    //    the store root and converts it into the store's JSON (the import), so
    //    both views exist and agree. No download, no ask.
    let sb = Sandbox::new("keydb-local");
    write_keydb(&sb.root.join("mkv/KEYDB.cfg"));
    match ensure(&inputs(None)) {
        Ok(outcome) => {
            let cfg = sb.cfg().join("keydb.cfg");
            assert!(
                cfg.is_file(),
                "the catalogue was copied into the store: {outcome:?}"
            );
            let store = fs::read_to_string(sb.cfg().join("keystore.json")).unwrap();
            assert!(
                store.contains("b90b36427038a3e9461baf4fc8534057b0b51587"),
                "the disc row was mirrored into the JSON: {store}"
            );
        }
        Err(e) => panic!("no home cannot happen under a sandbox: {e}"),
    }

    // 6. No catalogue anywhere, stdin closed (silence is NO): the stage says
    //    so and the machine is left untouched.
    let sb = Sandbox::new("keydb-empty");
    match ensure(&inputs(None)) {
        Ok(Outcome::Incomplete { notes, .. }) => {
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("no catalogue on the machine")),
                "the keydb skip is narrated: {notes:?}"
            );
        }
        other => panic!("expected Incomplete, got {other:?}"),
    }
    assert!(!sb.cfg().join("keydb.cfg").exists(), "silence is no");

    // 7. An EMPTY catalogue is a gap, not a finished stage. `store_gaps` has
    //    always reported it, but `ensure` scheduled the stage on `is_file()`
    //    and the stage returned "already present" for the same file -- so an
    //    interrupted run wedged every verb behind a file no `--yes` run would
    //    ever repair. With MakeMKV's catalogue on the machine, ensure must
    //    replace it.
    let sb = Sandbox::new("keydb-zero");
    mark_complete(&sb.cfg());
    fs::write(sb.cfg().join("keydb.cfg"), b"").unwrap();
    write_keydb(&sb.root.join("mkv/KEYDB.cfg"));
    assert!(
        !ldb_ensure::store_complete(&sb.cfg()),
        "an empty catalogue is not complete"
    );
    match ensure(&inputs(None)) {
        Ok(Outcome::Built { sources, .. }) => {
            assert!(
                sources.iter().any(|s| s.contains("KEYDB.cfg")),
                "the *existing* empty file must be replaced from the machine: {sources:?}"
            );
        }
        other => panic!("an empty catalogue must be repaired, got {other:?}"),
    }
    assert!(
        fs::metadata(sb.cfg().join("keydb.cfg")).unwrap().len() > 0,
        "the zero-byte catalogue was actually replaced"
    );
    assert!(ldb_ensure::store_complete(&sb.cfg()));

    // 8. `--offline` is a promise about the whole pipeline, the catalogue
    //    included. With no local catalogue and `--yes` supplied (so nothing
    //    would have prompted), the keydb stage must refuse the FindVUK fetch
    //    rather than reach the network.
    let sb = Sandbox::new("offline");
    let offline = Inputs {
        store: None,
        dataset: None,
        yes: true,
        json: false,
        engine: false,
        offline: true,
    };
    match ensure(&offline) {
        Ok(Outcome::Incomplete { notes, .. }) => {
            assert!(
                notes
                    .iter()
                    .any(|n| n.contains("no catalogue on the machine") && n.contains("--offline")),
                "the keydb stage refuses the download: {notes:?}"
            );
        }
        other => panic!("an offline run must not download, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(sb.root.join("mkv")).unwrap().count(),
        0,
        "offline wrote nothing"
    );
    assert!(!sb.cfg().join("keydb.cfg").exists());

    // 9. A FRESH machine has no `cfg/openldb` directory at all. The keydb
    //    stage copied the catalogue before `Store::open`/`save` created the
    //    root, so the copy failed ENOENT and the local catalogue could never
    //    complete the store. `Sandbox::new` creates the root, which masked it;
    //    remove it and require the stage to create it.
    let sb = Sandbox::new("fresh-root");
    fs::remove_dir_all(sb.cfg()).unwrap();
    write_keydb(&sb.root.join("mkv/KEYDB.cfg"));
    let offline = Inputs {
        offline: true,
        ..inputs(None)
    };
    match ensure(&offline) {
        Ok(Outcome::Incomplete { notes, .. }) => {
            assert!(
                notes.iter().any(|n| n.contains("KEYDB.cfg")),
                "the catalogue stage built: {notes:?}"
            );
        }
        other => panic!("a fresh root with a local catalogue should build it, got {other:?}"),
    }
    assert!(
        sb.cfg().join("keydb.cfg").is_file(),
        "the store root was created and the catalogue copied"
    );
    assert!(
        fs::metadata(sb.cfg().join("keydb.cfg")).unwrap().len() > 0,
        "the copied catalogue is not empty"
    );
    assert!(
        sb.cfg().join("keystore.json").is_file(),
        "the import created the keystore beside it"
    );
}

/// The completeness rule is about contents now, not path existence. A
/// zero-byte or truncated half used to short-circuit `ensure` into `Existing`
/// and fail later somewhere unrelated.
#[test]
fn the_completeness_rule_rejects_empty_and_unreadable_halves() {
    let sb = Sandbox::new("completeness");
    mark_complete(&sb.cfg());
    assert!(
        ldb_ensure::store_complete(&sb.cfg()),
        "{:?}",
        ldb_ensure::store_gaps(&sb.cfg())
    );

    // A zero-byte sealed table: present, parseable prefix gone.
    let sealed = sb.cfg().join("openldb-sealed.json");
    let good = fs::read(&sealed).unwrap();
    fs::write(&sealed, b"").unwrap();
    assert!(!ldb_ensure::store_complete(&sb.cfg()));
    assert!(ldb_ensure::store_gaps(&sb.cfg())
        .iter()
        .any(|g| g.contains("sealed")));
    fs::write(&sealed, &good).unwrap();

    // A truncated keystore: the cheap schema probe must not call it complete.
    let ks = sb.cfg().join("keystore.json");
    fs::write(&ks, br#"{"schema":"ldb-keystore/4""#).unwrap();
    assert!(!ldb_ensure::store_complete(&sb.cfg()));
    fs::write(&ks, r#"{"schema":"ldb-keystore/4"}"#).unwrap();

    // An empty catalogue is not a catalogue.
    fs::write(sb.cfg().join("keydb.cfg"), b"").unwrap();
    assert!(!ldb_ensure::store_complete(&sb.cfg()));
    assert!(ldb_ensure::store_gaps(&sb.cfg())
        .iter()
        .any(|g| g.contains("keydb.cfg")));

    // An unknown schema is refused by the probe, not silently accepted.
    fs::write(&ks, r#"{"schema":"ldb-keystore/99"}"#).unwrap();
    assert!(!ldb_ensure::store_complete(&sb.cfg()));
}

/// The deep verifier runs the real dataset through the same loader the store
/// commands use, and a corrupted drive payload is caught even though every
/// JSON file still parses.
#[test]
fn verify_store_cross_checks_the_keystore_and_the_dataset() {
    let sb = Sandbox::new("verify-store");
    mark_complete(&sb.cfg());
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../data/libredrive/openldb");
    for name in [
        "openldb-core.json",
        "openldb-sealed.json",
        "openldb-unsealed.json",
        "openldb-keys.txt",
        "openldb-salts.txt",
    ] {
        let from = repo.join(name);
        // The tracked dataset still uses the legacy drives filename.
        let from = if from.exists() {
            from
        } else {
            repo.join("openldb-drives.json")
        };
        let Some(()) = copy_fixture(&from, &sb.cfg().join(name)) else {
            return;
        };
    }
    // The sandbox has only the copied unsealed file; remove the legacy name if
    // the copy used it.
    let _ = fs::remove_file(sb.cfg().join("openldb-drives.json"));
    fs::write(
        sb.cfg().join("keystore.json"),
        r#"{"schema":"ldb-keystore/4"}"#,
    )
    .unwrap();
    write_keydb(&sb.cfg().join("keydb.cfg"));
    let report = ldb_ensure::verify_store(&sb.cfg());
    assert!(
        report.ok(),
        "gaps {:?}, keystore {:?}",
        report.gaps,
        report.keystore.map(|k| k.findings)
    );

    // Corrupt one drive payload in place: still valid JSON, wrong bytes.
    let unsealed = sb.cfg().join("openldb-unsealed.json");
    let text = fs::read_to_string(&unsealed).unwrap();
    let mut doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    doc["drives"][0]["records"][0]["payload"] = serde_json::json!("00ff");
    fs::write(&unsealed, serde_json::to_string(&doc).unwrap()).unwrap();
    let report = ldb_ensure::verify_store(&sb.cfg());
    assert!(
        !report.ok(),
        "a payload that no longer matches its sealed row must fail"
    );
}
