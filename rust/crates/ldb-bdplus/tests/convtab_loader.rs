//! The conversion-table discovery and loader, against the reference's own
//! conventions.
//!
//! The search order and the keying are transcriptions of
//! `bdplus_disc_findcachefile`; these tests pin the SEARCH (env override,
//! config-before-cache, the 32-hex media-key prefix, the `.bin` suffix, the
//! no-match answer), the SEGK dispatch, and the drop-on-invalid rule that
//! `segment_load` applies to a cached table. Everything about the PARSED
//! bytes is pinned by `segments_against_libbdplus.rs` against the reference
//! itself; this file only has to show the loader calls it in the right
//! order.
//!
//! One test function on purpose: the search reads process-global
//! environment variables, and parallel test threads would race on them.

use std::path::{Path, PathBuf};

use ldb_bdplus::convtab;

/// A minimal VALID table for m2ts 800: one subtable, one segment, two
/// always-active entries. Layout exactly as the format specifies, including
/// the 3-byte adjustment word whose fourth byte is buffer_offset0.
fn minimal_table() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u16.to_be_bytes()); // one subtable
    b.extend_from_slice(&800u32.to_be_bytes()); // tableID: 00800.m2ts
    b.extend_from_slice(&1u16.to_be_bytes()); // one segment
    b.extend_from_slice(&12u32.to_be_bytes()); // segment block: right after the header
    b.extend_from_slice(&2u32.to_be_bytes()); // two entries
    for index in [5u32, 9u32] {
        b.extend_from_slice(&index.to_be_bytes());
    }
    for _ in 0..2 {
        b.push(0x45); // flags: type 1 (always applied), low bits arbitrary
                      // The adjustment word, all four bytes: adj0 = 0, adj1 = 1, and its
                      // fourth byte — which the parser re-reads as buffer_offset0 — is
                      // 100. Then buffer_offset1, then the two five-byte patches.
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x64]);
        b.push(50); // buffer_offset1
        b.extend_from_slice(&[1, 2, 3, 4, 5]); // patch0
        b.extend_from_slice(&[6, 7, 8, 9, 10]); // patch1
    }
    b
}

const MK: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
];

/// The prefix a cache file for `MK` must carry.
fn mk_prefix() -> String {
    MK.iter().map(|b| format!("{b:02x}")).collect()
}

struct EnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}
impl EnvGuard {
    fn set(vars: &[&'static str]) -> EnvGuard {
        let saved = vars.iter().map(|v| (*v, std::env::var_os(v))).collect();
        EnvGuard { saved }
    }
    fn put(&self, var: &'static str, value: Option<&std::ffi::OsStr>) {
        match value {
            Some(v) => std::env::set_var(var, v),
            None => std::env::remove_var(var),
        }
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (var, value) in &self.saved {
            self.put(var, value.as_deref());
        }
    }
}

#[test]
fn the_whole_search_order_and_the_loader_rules() {
    let guard = EnvGuard::set(&[
        "BDPLUS_CONVTAB",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_DIRS",
        "HOME",
    ]);

    let tmp = std::env::temp_dir().join(format!("ldb-bdplus-convtab-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let config = tmp.join("config");
    let cache = tmp.join("cache");
    for root in [&config, &cache] {
        std::fs::create_dir_all(root.join("bdplus/convtab")).expect("mkdir");
    }

    guard.put("BDPLUS_CONVTAB", None);
    guard.put("HOME", None);
    guard.put("XDG_CONFIG_DIRS", None);
    guard.put("XDG_CONFIG_HOME", Some(config.as_os_str()));
    guard.put("XDG_CACHE_HOME", Some(cache.as_os_str()));

    // --- nothing anywhere: the honest no --------------------------------
    assert_eq!(
        convtab::cache_file_for(&MK),
        None,
        "empty dirs must find nothing"
    );
    assert!(convtab::load_cached(&MK).is_err());

    // --- a file with the right prefix but no .bin suffix: skipped --------
    let wrong_suffix = config
        .join("bdplus/convtab")
        .join(format!("{0}_nope.txt", mk_prefix()));
    std::fs::write(&wrong_suffix, minimal_table()).expect("write");
    assert_eq!(
        convtab::cache_file_for(&MK),
        None,
        "a non-.bin file is not a table"
    );
    std::fs::remove_file(&wrong_suffix).expect("rm");

    // --- a file for a DIFFERENT disc: skipped ----------------------------
    let other = config
        .join("bdplus/convtab")
        .join(format!("{}deadbeef_Title.bin", "0".repeat(32)));
    std::fs::write(&other, minimal_table()).expect("write");
    assert_eq!(
        convtab::cache_file_for(&MK),
        None,
        "another disc's table is not ours"
    );
    std::fs::remove_file(&other).expect("rm");

    // --- the real thing, in the cache home -------------------------------
    let mine = cache
        .join("bdplus/convtab")
        .join(format!("{}_Some_Title.bin", mk_prefix().to_uppercase()));
    std::fs::write(&mine, minimal_table()).expect("write");
    // The prefix comparison is over the LOWERCASED name, so the uppercase
    // distribution-style filename matches.
    assert_eq!(
        convtab::cache_file_for(&MK),
        Some(mine.clone()),
        "the media key names the table, in either case"
    );

    // --- config home shadows cache home ----------------------------------
    let shadow = config
        .join("bdplus/convtab")
        .join(format!("{}_Earlier.bin", mk_prefix()));
    std::fs::write(&shadow, minimal_table()).expect("write");
    assert_eq!(
        convtab::cache_file_for(&MK),
        Some(shadow.clone()),
        "the config home is scanned before the cache home"
    );
    std::fs::remove_file(&shadow).expect("rm");
    std::fs::remove_file(&mine).expect("rm");

    // --- the env override wins and is used AS GIVEN ----------------------
    let anywhere = tmp.join("tables/anything.at.all");
    std::fs::create_dir_all(anywhere.parent().expect("parent")).expect("mkdir");
    std::fs::write(&anywhere, minimal_table()).expect("write");
    guard.put("BDPLUS_CONVTAB", Some(anywhere.as_os_str()));
    assert_eq!(
        convtab::cache_file_for(&MK),
        Some(anywhere),
        "BDPLUS_CONVTAB is used before and instead of the scan"
    );
    guard.put("BDPLUS_CONVTAB", None);

    // --- the loader: parse, validate, activate ---------------------------
    let mine = mine_path_fixture(&tmp);
    let table = convtab::load_file(&mine).expect("loads");
    assert_eq!(table.tables.len(), 1);
    assert_eq!(table.tables[0].table_id, 800);
    // activate: every entry live, no segment left encrypted
    assert!(!table.tables[0].segments[0].encrypted);
    assert!(table.tables[0].segments[0].entries.iter().all(|e| e.active));

    // --- the loader drops a table with an invalid entry ------------------
    let mut broken = minimal_table();
    // Entry 0's buffer_offset0 sits INSIDE the word at position 3; make it
    // 7 — below the legal 8 — and the reference's own sanity check rejects
    // the table whole. Entry data starts at 12 + 4 + 8 = 24.
    broken[24 + 3] = 7;
    let bad = tmp.join("broken.bin");
    std::fs::write(&bad, &broken).expect("write");
    let err = convtab::load_file(&bad).expect_err("a broken table must be dropped");
    assert!(
        err.contains("invalid entries"),
        "the drop names its reason: {err}"
    );

    // --- a SEGK mask file routes to the mask parser ----------------------
    let mut segk = Vec::new();
    segk.extend_from_slice(b"SEGK0200");
    segk.extend_from_slice(&800u32.to_be_bytes());
    segk.extend_from_slice(&0u16.to_be_bytes());
    segk.extend_from_slice(&[7u8; 16]); // key
    segk.extend_from_slice(&[0u8; 8]); // mask
    let segk_path = tmp.join("masks.bin");
    std::fs::write(&segk_path, &segk).expect("write");
    let mask_table = convtab::load_file(&segk_path).expect("mask file loads");
    assert_eq!(mask_table.tables.len(), 1);
    assert_eq!(mask_table.tables[0].table_id, 800);
    assert_eq!(mask_table.tables[0].segments[0].key, [7u8; 16]);

    // --- patch_file applies the entries where they belong ----------------
    // Entry offsets: (5+0)*192+100 = 1060 and (5+0+1)*192+50 = 1202; then
    // (9+0)*192+100 = 1828 and (9+1)*192+50 = 1970.
    let stream_path = tmp.join("00800.m2ts");
    std::fs::write(&stream_path, vec![0xEEu8; 2100]).expect("write");
    let written = table.patch_file(&stream_path, 800).expect("patches");
    assert_eq!(written, 4, "two entries, two patches each");
    let bytes = std::fs::read(&stream_path).expect("read");
    assert_eq!(&bytes[1060..1065], &[1, 2, 3, 4, 5]);
    assert_eq!(&bytes[1202..1207], &[6, 7, 8, 9, 10]);
    assert_eq!(&bytes[1828..1833], &[1, 2, 3, 4, 5]);
    assert_eq!(&bytes[1970..1975], &[6, 7, 8, 9, 10]);
    // Untouched surroundings stay as they were.
    assert!(bytes[..1060].iter().all(|&b| b == 0xEE));
    assert!(bytes[1975..].iter().all(|&b| b == 0xEE));

    // --- a patch past the file's end is a REPORT, not an extension -------
    let short = tmp.join("short.m2ts");
    std::fs::write(&short, vec![0xEEu8; 1000]).expect("write");
    let err = table.patch_file(&short, 800).expect_err("past EOF");
    assert!(
        err.contains("table and clip disagree"),
        "the mismatch is named: {err}"
    );

    // --- an m2ts the table does not know: no patches, not an error -------
    // (This is the reference's own behaviour for a clip with no entries.)
    let other_clip = tmp.join("00801.m2ts");
    std::fs::write(&other_clip, vec![0xEEu8; 2100]).expect("write");
    let err = table.patch_file(&other_clip, 801).expect_err("no subtable");
    assert!(err.contains("no conversion table for 00801"));

    let _ = std::fs::remove_dir_all(&tmp);
}

/// The cache-home fixture path, rewritten fresh (the search test removed its
/// copy), so the loader test owns its input.
fn mine_path_fixture(tmp: &Path) -> PathBuf {
    let path = tmp
        .join("cache/bdplus/convtab")
        .join(format!("{}_Some_Title.bin", mk_prefix().to_uppercase()));
    std::fs::write(&path, minimal_table()).expect("write");
    path
}
