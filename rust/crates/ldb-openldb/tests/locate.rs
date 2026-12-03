//! Where the dataset comes from, and the precedence between the places.
//!
//! Every assertion here is about *which* file a tool would load. Two datasets
//! answer the same question differently, so getting the order wrong is not a
//! cosmetic bug — it silently changes the answer.
//!
//! All of it lives in ONE test function on purpose: environment variables are
//! process-global, and Rust runs the tests in a binary on parallel threads. Two
//! tests each setting `$LDB_DATASET` would race and fail intermittently, which
//! is the worst kind of test to own.

use std::fs;
use std::path::{Path, PathBuf};

use ldb_openldb::{
    cache_dir, config_dir, keydb_path, locate_container, locate_dataset, makemkv_private_data,
    makemkv_sdf, store_dir, DatasetKind, DatasetNotFound, DatasetOrigin, NotFoundKind, APP_DIR,
};

/// A unique scratch directory, without pulling in a tempfile dependency.
fn scratch(tag: &str) -> PathBuf {
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("ldb-locate-{tag}-{pid}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// Make `dir` look like an open dataset (the marker file is all `locate` reads).
fn fake_dataset(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("openldb-core.json"), b"{}").unwrap();
    dir.to_path_buf()
}

fn fake_container(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("sdf.bin"), b"SDF0").unwrap();
    dir.join("sdf.bin")
}

#[test]
fn the_search_order_is_obeyed_and_every_hit_says_which_rule_found_it() {
    let root = scratch("order");

    // ---- 3. XDG config: the installed default -----------------------------
    let cfg_home = root.join("config");
    let cfg_dataset = fake_dataset(&cfg_home.join(APP_DIR));
    std::env::set_var("XDG_CONFIG_HOME", &cfg_home);

    // ---- 5. XDG cache: a fetched or derived copy --------------------------
    let cache_home = root.join("cache");
    fake_dataset(&cache_home.join(APP_DIR));
    std::env::set_var("XDG_CACHE_HOME", &cache_home);

    // The helpers must agree with the env, or the error message would name a
    // directory the search never actually looked in.
    assert_eq!(config_dir().unwrap(), cfg_home.join(APP_DIR));
    assert_eq!(cache_dir().unwrap(), cache_home.join(APP_DIR));

    // With no override, XDG config wins: it is THE default.
    std::env::remove_var("LDB_DATASET");
    let hit = locate_dataset(None).expect("the XDG config dataset must be found");
    assert_eq!(hit.path, cfg_dataset);
    assert_eq!(hit.origin, DatasetOrigin::XdgConfig);
    assert_eq!(hit.kind, DatasetKind::OpenDataset);
    // The report has to be usable as-is. Two forms, and both are checked:
    // the SHORT one (on every command) names the path and says the rule was the
    // expected one; the LONG one (-v, --json) names the rule itself.
    let short = hit.describe();
    assert!(short.contains("(default)"), "{short}");
    let long = hit.describe_long();
    assert!(long.contains(&cfg_dataset.display().to_string()), "{long}");
    assert!(long.contains("XDG_CONFIG_HOME"), "{long}");

    // ---- 2. $LDB_DATASET beats the XDG default ----------------------------
    let env_dataset = fake_dataset(&root.join("from-env"));
    std::env::set_var("LDB_DATASET", &env_dataset);
    let hit = locate_dataset(None).expect("$LDB_DATASET must be honoured");
    assert_eq!(hit.path, env_dataset);
    assert_eq!(hit.origin, DatasetOrigin::Environment);

    // A pointed-at directory holding an sdf.bin resolves to the FILE, and is
    // reported as a container -- the kind is discovered, not assumed.
    let container_dir = root.join("from-env-bin");
    let container = fake_container(&container_dir);
    std::env::set_var("LDB_DATASET", &container_dir);
    let hit = locate_dataset(None).expect("a container directory is a valid dataset source");
    assert_eq!(hit.path, container);
    assert_eq!(hit.kind, DatasetKind::Container);
    // The kind survives into the SHORT form: an open dataset is the ordinary
    // case and goes unsaid, a container is not and must not.
    assert!(
        hit.describe().contains("sdf.bin container"),
        "{}",
        hit.describe()
    );

    // A directory holding NEITHER marker is not a dataset, so the search moves
    // on to the XDG default rather than returning a path that cannot load.
    std::env::set_var("LDB_DATASET", root.join("empty"));
    fs::create_dir_all(root.join("empty")).unwrap();
    let hit = locate_dataset(None).expect("an unusable $LDB_DATASET falls through");
    assert_eq!(hit.origin, DatasetOrigin::XdgConfig);

    // ---- 1. An explicit path is never second-guessed ----------------------
    //
    // Even one that does not exist: the caller must get an error naming the path
    // THEY typed, not a silent substitution of some other dataset.
    let missing = root.join("definitely/not/here");
    let hit = locate_dataset(Some(&missing)).expect("an explicit path is returned as given");
    assert_eq!(hit.path, missing);
    assert_eq!(hit.origin, DatasetOrigin::Explicit);

    // ---- a relative XDG_* is invalid per the spec and must be ignored -----
    //
    // Honouring one would make the tool load a different dataset depending on
    // the directory it was started from -- exactly the class of bug the printed
    // provenance exists to catch.
    std::env::set_var("XDG_CONFIG_HOME", "relative/path");
    let fallback = config_dir().expect("$HOME is set in any sane test environment");
    assert!(fallback.is_absolute(), "config_dir returned {fallback:?}");
    assert!(
        fallback.ends_with(Path::new(".config").join(APP_DIR)),
        "a relative XDG_CONFIG_HOME must fall back to ~/.config, got {fallback:?}"
    );

    // ---- the container, and MakeMKV's own directory -----------------------
    //
    // Same file kept in two places by two different programs, so the ORDER is
    // the whole content of the rule. `$MAKEMKV_HOME` is set to a scratch dir so
    // this never depends on whether the machine running the tests has MakeMKV
    // installed.
    std::env::set_var("XDG_CONFIG_HOME", &cfg_home);
    std::env::remove_var("LDB_SDF");
    let mk_home = root.join("MakeMKV");
    let mk_sdf = fake_container(&mk_home.join("fw"));
    std::env::set_var("MAKEMKV_HOME", &mk_home);
    assert_eq!(makemkv_sdf().unwrap(), mk_sdf);
    assert_eq!(
        makemkv_private_data().unwrap(),
        mk_home.join("_private_data.tar")
    );

    // MakeMKV's copy is found with nothing configured -- the point of the whole
    // change: `sdf.bin` lives at `~/.MakeMKV/fw/sdf.bin` on any machine with
    // MakeMKV installed, and NOT inside `_private_data.tar`.
    assert_eq!(
        locate_container(None).expect("MakeMKV's own sdf.bin"),
        mk_sdf
    );

    // A copy the user placed in their own config dir wins, because they put it
    // there on purpose -- the same precedence the dataset uses.
    let cfg_sdf = fake_container(&cfg_home.join(APP_DIR));
    assert_eq!(
        locate_container(None).expect("the configured container"),
        cfg_sdf
    );

    // `$LDB_SDF` beats both, and an explicit path beats everything and is
    // returned even when it does not exist (an error about the path the user
    // typed, never a silent substitution).
    std::env::set_var("LDB_SDF", &mk_sdf);
    assert_eq!(locate_container(None).unwrap(), mk_sdf);
    let typed = root.join("nope/sdf.bin");
    assert_eq!(locate_container(Some(&typed)).unwrap(), typed);
    // A directory is completed to the file inside it.
    assert_eq!(locate_container(Some(&mk_home.join("fw"))).unwrap(), mk_sdf);

    // ---- the store folder: one rule, shared by every binary ---------------
    std::env::remove_var("LDB_HOME");
    assert_eq!(store_dir(None).unwrap(), cfg_home.join(APP_DIR));
    assert_eq!(
        keydb_path(None).unwrap(),
        cfg_home.join(APP_DIR).join("keydb.cfg")
    );
    std::env::set_var("LDB_HOME", root.join("elsewhere"));
    assert_eq!(store_dir(None).unwrap(), root.join("elsewhere"));
    // ...but a flag still beats the environment.
    let typed_store = root.join("typed-store");
    assert_eq!(store_dir(Some(&typed_store)).unwrap(), typed_store);

    // ---- an explicit dataset FILE names its directory, not a container ----
    //
    // `--dataset openldb-core.json` used to come back as `DatasetKind::Container`
    // and be handed to `Sdf::parse`, so the command failed with "not an SDF0
    // container" instead of opening the dataset beside the file.
    let core_dataset = fake_dataset(&root.join("explicit-core"));
    let core_file = core_dataset.join("openldb-core.json");
    let hit = locate_dataset(Some(&core_file)).expect("an explicit core file locates its dataset");
    assert_eq!(hit.path, core_dataset);
    assert_eq!(hit.kind, DatasetKind::OpenDataset);
    assert_eq!(hit.origin, DatasetOrigin::Explicit);

    // ---- the not-found message names the flags for WHAT was sought --------
    //
    // Advising `--dataset` to a caller looking for `sdf.bin` sends them to a
    // flag that cannot satisfy the request.
    let dataset_err = DatasetNotFound {
        kind: NotFoundKind::Dataset,
        tried: vec![PathBuf::from("/looked/here")],
    };
    let msg = dataset_err.to_string();
    assert!(msg.contains("--dataset") && msg.contains("$LDB_DATASET"), "{msg}");
    assert!(!msg.contains("--sdf"), "{msg}");

    let container_err = DatasetNotFound {
        kind: NotFoundKind::Container,
        tried: vec![PathBuf::from("/looked/here")],
    };
    let msg = container_err.to_string();
    assert!(msg.contains("sdf.bin"), "{msg}");
    assert!(msg.contains("--sdf") && msg.contains("$LDB_SDF"), "{msg}");
    assert!(!msg.contains("--dataset"), "{msg}");
    assert!(msg.contains("/looked/here"), "the search path is listed: {msg}");

    std::env::remove_var("LDB_DATASET");
    std::env::remove_var("LDB_SDF");
    std::env::remove_var("LDB_HOME");
    std::env::remove_var("MAKEMKV_HOME");
    std::env::remove_var("XDG_CONFIG_HOME");
    std::env::remove_var("XDG_CACHE_HOME");
    let _ = fs::remove_dir_all(&root);
}
