//! Full offline pipeline, Rust end to end (session-030): a disc's encrypted unit
//! key -> selector -> the cached hkd record -> unwrap -> the clear CPS unit key.
//! Uses the REAL store (`~/.MakeMKV/_private_data.tar`) + the shrunk warm core.
//! Skips with a named message when either isn't present, so it never fails on a
//! bare machine; `LDB_STRICT_FIXTURES=1` makes a missing fixture a failure.
//!
//! The disc vectors (AKIRA's encrypted and clear unit keys) live in the
//! untracked `data/private/disc-keys/vectors.txt`, never in this source.

use ldb_hkd::{selector24, Store};
use ldb_unwrap::{default_core_dir, Unwrapper};

fn hex16(s: &str) -> [u8; 16] {
    let mut a = [0u8; 16];
    for i in 0..16 {
        a[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    a
}

fn vector(name: &str) -> Option<String> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/private/disc-keys/vectors.txt");
    let text = std::fs::read_to_string(p).ok()?;
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_ascii_lowercase()))
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

#[test]
fn akira_inf_to_clear_key() {
    // AKIRA's encrypted unit key (from its /AACS/Unit_Key_RO.inf, field0+0x30) and
    // the AACS type byte. Everything else is derived.
    let (Some(enc_uk_hex), Some(key_hex)) = (vector("akira.enc_uk"), vector("akira.unit_key"))
    else {
        missing("data/private/disc-keys/vectors.txt akira.enc_uk/unit_key");
        return;
    };
    let enc_uk = hex16(&enc_uk_hex);
    let type_byte = 0x01u8;

    // 1. selector = SHA1 of the disc's encrypted unit keys.
    let sel = selector24(type_byte, &[enc_uk]);
    assert_eq!(sel, 0x071764, "selector");

    // 2. find the cached record under that selector in the real store.
    let tar = match std::env::var_os("HOME") {
        Some(h) => std::path::PathBuf::from(h).join(".MakeMKV/_private_data.tar"),
        None => {
            missing("$HOME (the MakeMKV store lives at ~/.MakeMKV/_private_data.tar)");
            return;
        }
    };
    if !tar.exists() {
        missing(&format!("the MakeMKV store at {}", tar.display()));
        return;
    }
    let store = Store::from_tar(&tar).expect("load store");
    let Some((_m, _b, rec)) = store.find_by_selector(sel) else {
        missing("AKIRA's record in this store");
        return;
    };
    let mut record = [0u8; 16];
    record.copy_from_slice(&rec.payload);

    // 3. unwrap it in the shrunk warm core -> the clear CPS unit key.
    let Some(dir) = default_core_dir() else {
        missing("a warm-core directory (set $MKV_WARMCORE_DIR or $HOME)");
        return;
    };
    if !dir.join("minimal_core.bin").exists() {
        missing(&format!("the shrunk core at {}", dir.display()));
        return;
    }
    let mut u = Unwrapper::open_dir(&dir).expect("load core");
    let key = u
        .unwrap_unit_key(&record, &enc_uk, &[0u8; 16])
        .expect("unwrap");
    assert_eq!(key, hex16(&key_hex), "AKIRA clear unit key");
}
