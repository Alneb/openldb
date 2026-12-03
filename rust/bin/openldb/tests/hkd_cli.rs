//! Black-box checks of the `store hkd` command surface.
//!
//! These spawn the real `openldb` binary so the contract under test is what a
//! script sees: stdout, stderr, exit code. The reference-store test uses
//! `data/keystore/_private_data.tar` (untracked after the key-material audit)
//! and skips explicitly when it is absent.

use std::path::PathBuf;
use std::process::{Command, Output};

fn hex(key: &[u8; 16]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

fn temp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ldb-hkd-cli-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn openldb(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openldb"))
        .args(args)
        .output()
        .expect("run openldb")
}

/// A member holding `keys` as clear type-0x02 records.
fn member(keys: &[[u8; 16]]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"HKD");
    b.push(0x02);
    b.extend_from_slice(&[0, 0]); // 1 block per record
    b.extend_from_slice(&(keys.len() as u16 - 1).to_be_bytes());
    for k in keys {
        b.extend_from_slice(&[0, 0, 0, 0]); // clear header
        b.extend_from_slice(k);
    }
    b
}

/// A member whose block claims `claimed` records but carries one: a truncation
/// the Python summary calls one block error.
fn broken_member(claimed: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(b"HKD");
    b.push(0x02);
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&(claimed - 1).to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 0]);
    b.extend_from_slice(&[0x11u8; 16]);
    b
}

fn count_hex_tokens(text: &str, len: usize) -> usize {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|run| run.len() == len)
        .count()
}

#[test]
fn default_keys_output_has_fingerprints_and_no_key_bytes() {
    let tar = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/keystore/_private_data.tar");
    if !tar.is_file() {
        if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
            panic!("MISSING FIXTURE: {}", tar.display());
        }
        eprintln!("SKIPPED: {} (the HKD reference store)", tar.display());
        return;
    }
    let store = temp("ref-store");
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--tar",
        tar.to_str().unwrap(),
        "keys",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1_594, "one fingerprint per key");
    for line in &lines {
        let tok = line.split_whitespace().next().unwrap();
        assert_eq!(tok.len(), 16, "a fingerprint, not a key: {line:?}");
        assert!(
            tok.chars().all(|c| c.is_ascii_hexdigit()),
            "hex fingerprint: {line:?}"
        );
    }
    // Nothing anywhere in the default output is a 32-hex key.
    assert_eq!(count_hex_tokens(&stdout, 32), 0, "stdout carries no keys");
    assert_eq!(count_hex_tokens(&stderr, 32), 0, "stderr carries no keys");
    assert!(
        stderr.contains("1594 clear unit keys"),
        "the count is reported: {stderr}"
    );
    std::fs::remove_dir_all(&store).ok();
}

#[test]
fn novel_only_and_store_adjacent_keydb_apply_to_json() {
    let store = temp("novel-store");
    let members = temp("novel-members");
    let known = [0x11u8; 16];
    let novel = [0x22u8; 16];
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[known, novel])).unwrap();
    // The catalogue beside --store: one of the two keys, as a 32-hex token.
    std::fs::write(
        store.join("keydb.cfg"),
        format!(
            "0x{} = TEST | U | 0x{} ; test\n",
            "ab".repeat(20),
            hex(&known)
        ),
    )
    .unwrap();

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("2 clear unit keys, 1 novel"),
        "the store-adjacent catalogue was read: {stderr}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema"], "ldb-hkd/keys/2");
    let keys = doc["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "default JSON lists every key's fingerprint");
    for k in keys {
        assert_eq!(k["fingerprint"].as_str().unwrap().len(), 16);
        assert!(k.get("unit_key").is_none(), "no key bytes without --reveal");
    }
    assert_eq!(
        keys.iter().filter(|k| k["novel"] == true).count(),
        1,
        "one key is absent from the catalogue"
    );

    // The filter reaches the JSON document, not only the human loop.
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
        "--novel-only",
        "--json",
    ]);
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["count"], 1, "novel-only filters the JSON list");
    assert_eq!(doc["keys"].as_array().unwrap().len(), 1);
    assert_eq!(doc["keys"][0]["novel"], true);
    assert!(doc["keys"][0].get("unit_key").is_none());

    // --reveal is the explicit opt-in for key bytes.
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
        "--reveal",
        "--json",
    ]);
    assert!(out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(doc["revealed"].as_bool().unwrap());
    let got: Vec<&str> = doc["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["unit_key"].as_str().unwrap())
        .collect();
    assert!(got.contains(&hex(&known).as_str()));
    assert!(got.contains(&hex(&novel).as_str()));

    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn a_missing_explicit_keydb_is_an_error_not_an_empty_catalogue() {
    let store = temp("missing-keydb-store");
    let members = temp("missing-keydb-members");
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[[0x33u8; 16]])).unwrap();
    let missing = store.join("does-not-exist.cfg");

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
        "--keydb",
        missing.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "a named catalogue that is absent fails"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not exist"),
        "the failure names the path: {stderr}"
    );
    assert!(
        out.stdout.is_empty(),
        "no result document is emitted for a failed command"
    );
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn summary_surfaces_framing_errors_and_exits_nonzero() {
    let store = temp("summary-store");
    let members = temp("summary-members");
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[[0x44u8; 16]])).unwrap();
    std::fs::write(members.join("hkd_bad.bin"), broken_member(3)).unwrap();

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "summary",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "a framing error fails the summary"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("framing errors  : 1"),
        "the human summary counts the error: {stderr}"
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["errors"]["count"], 1, "the JSON summary counts it too");
    assert_eq!(doc["errors"]["members"][0]["member"], "hkd_bad.bin");
    assert_eq!(doc["members"], 2);
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn a_bad_magic_hkd_member_fails_instead_of_being_skipped() {
    let store = temp("badmagic-store");
    let members = temp("badmagic-members");
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[[0x44u8; 16]])).unwrap();
    // Named as an HKD member, but the magic is not there: corruption, not a
    // non-HKD member the tar walk may skip.
    std::fs::write(members.join("hkd_bad.bin"), b"BAD not an HKD member").unwrap();

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "summary",
    ]);
    assert_eq!(out.status.code(), Some(3), "a bad magic is a failed decode");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("magic") && stderr.contains("hkd_bad.bin"),
        "the failure names the member and the reason: {stderr}"
    );
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn novel_only_without_a_keydb_is_an_error() {
    let store = temp("novel-nokeydb-store");
    let members = temp("novel-nokeydb-members");
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[[0x45u8; 16]])).unwrap();

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
        "--novel-only",
    ]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "novel-only has no meaning without a catalogue"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--novel-only needs a keydb"),
        "the error says what is missing: {stderr}"
    );
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn a_missing_default_corpus_is_announced() {
    let store = temp("nocorpus-store");
    let members = temp("nocorpus-members");
    std::fs::write(members.join("hkd_0000005b.bin"), member(&[[0x46u8; 16]])).unwrap();

    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "summary",
    ]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no lookup corpus at") && stderr.contains("openldb-hkd-decoded.jsonl"),
        "the absent default is said out loud: {stderr}"
    );
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn a_stale_unsealed_view_is_repaired_by_the_next_harvest() {
    let store = temp("stale-store");
    let members = temp("stale-members");
    std::fs::write(
        members.join("hkd_0000005b.bin"),
        member(&[[0x47u8; 16], [0x48u8; 16]]),
    )
    .unwrap();

    // One run files both keys and writes the view.
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "keys",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let path = store.join("openldb-unsealed.json");
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    // Simulate the measured drift: the store holds both, the view says one.
    doc["hkd"]["opened"].as_array_mut().unwrap().pop();
    std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();

    // The next ordinary command notices the SET mismatch and regenerates.
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        members.to_str().unwrap(),
        "summary",
    ]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is stale"),
        "the repair is announced: {stderr}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        doc["hkd"]["opened"].as_array().unwrap().len(),
        2,
        "the projection now matches the union"
    );
    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&members).ok();
}

#[test]
fn a_store_only_key_is_not_novel_when_the_keydb_lists_it() {
    let store = temp("store-only-store");
    let first = temp("store-only-first");
    let second = temp("store-only-second");
    let kept = [0x55u8; 16];
    let current = [0x66u8; 16];
    std::fs::write(first.join("hkd_0000005b.bin"), member(&[kept])).unwrap();
    std::fs::write(second.join("hkd_0000005c.bin"), member(&[current])).unwrap();

    // Run once so the store files `kept`; the view it writes is not inspected.
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        first.to_str().unwrap(),
        "json",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    // Now the catalogue names the store-only key, and the cache carries a
    // different one.
    std::fs::write(
        store.join("keydb.cfg"),
        format!("0x{} = TEST | U | 0x{} ; test\n", "ab".repeat(20), hex(&kept)),
    )
    .unwrap();
    let out = openldb(&[
        "--store",
        store.to_str().unwrap(),
        "store",
        "hkd",
        "--dir",
        second.to_str().unwrap(),
        "json",
    ]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(store.join("openldb-unsealed.json")).unwrap())
            .unwrap();
    let rows = doc["hkd"]["opened"].as_array().unwrap();
    let row = |key: &str| {
        rows.iter()
            .find(|r| r["unit_key"] == key)
            .unwrap_or_else(|| panic!("{key} is in the union"))
    };
    assert_eq!(row(&hex(&kept))["novel"], false, "the catalogue lists it");
    assert_eq!(row(&hex(&current))["novel"], true, "absent from the catalogue");
    assert_eq!(rows.len(), 2, "the store-only key stays in the view");

    std::fs::remove_dir_all(&store).ok();
    std::fs::remove_dir_all(&first).ok();
    std::fs::remove_dir_all(&second).ok();
}
