//! Class serving, on its own: the name the JVM sends is attacker-controlled,
//! and the lookup must never leave the class root.

use ldb_blues::{ClassDir, Host};
use std::path::{Path, PathBuf};

#[test]
fn every_dot_separated_part_must_be_a_java_identifier() {
    let dir = ClassDir::new("/srv/classes");
    for name in [
        "//etc/hosts",
        "/tmp/x",
        "../x",
        "..",
        ".",
        "",
        "a..b",
        "a/b",
        "a./b",
        "a.1b",
        "a.-b",
        "a.b-c",
        "a.b c",
        "a.b\\c",
        "a.b\0c",
    ] {
        assert_eq!(dir.path_of(name), None, "{name:?} must not resolve");
    }
}

#[test]
fn valid_binary_names_still_resolve_under_the_root() {
    let dir = ClassDir::new("/srv/classes");
    assert_eq!(
        dir.path_of("ldb.Boot$Hello"),
        Some(PathBuf::from("/srv/classes/ldb/Boot$Hello.class"))
    );
    assert_eq!(
        dir.path_of("_$A1.b2"),
        Some(PathBuf::from("/srv/classes/_$A1/b2.class"))
    );
    assert_eq!(
        dir.path_of("Top"),
        Some(PathBuf::from("/srv/classes/Top.class"))
    );
}

#[test]
fn find_class_refuses_an_absolute_name_that_would_escape_the_root() {
    let scratch = std::env::temp_dir().join(format!("ldb-blues-classes-{}", std::process::id()));
    let root = scratch.join("root");
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    std::fs::write(root.join("pkg/Inside.class"), b"inside").unwrap();

    // A class file just outside the root, at an absolute path with no dots in
    // it. Before the component check, `push` replaced the root with this path.
    let escape_name = scratch.join("Outside").display().to_string();
    let outside = scratch.join("Outside.class");
    std::fs::write(&outside, b"outside").unwrap();
    assert!(Path::new(&escape_name).is_absolute());
    assert_eq!(Path::new(&escape_name).extension(), None);

    let mut dir = ClassDir::new(&root);
    assert_eq!(dir.path_of(&escape_name), None);
    assert_eq!(
        dir.find_class(&escape_name),
        None,
        "must not read {outside:?}"
    );
    assert_eq!(dir.find_class("//etc/hosts"), None);
    assert_eq!(dir.find_class("/tmp/x"), None);

    // The same backend still serves a legitimate name.
    assert_eq!(dir.find_class("pkg.Inside"), Some(b"inside".to_vec()));
    assert_eq!(
        dir.missing(),
        vec![escape_name.as_str(), "//etc/hosts", "/tmp/x"]
    );

    std::fs::remove_dir_all(&scratch).unwrap();
}
