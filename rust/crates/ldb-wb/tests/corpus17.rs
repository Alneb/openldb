#![cfg(feature = "walk17-blobs")]
//! Byte-exact decode of protected HKD rows through the static 1.17.6
//! driver model (`walk17`): no Unicorn, no warm core.
//!
//! The corpus is the warm-core oracle output (gitignored, not committed);
//! the test decodes the first 20 rows and requires every 16-byte result to
//! match, so it also pins the driver IR to the shipped 1.17.6 build.
//!
//! **Retired as the 1.18.4 acceptance target.** The 1.17.6 corpus is no longer
//! what the project reproduces: native 1.18.4 row 1 decodes to 16 zero bytes
//! and the corpus `dec` is context-dependent. The test is kept as the 1.17.6
//! oracle and is `#[ignore]`d; run it explicitly with `--ignored` when working
//! on `walk17`. The live 1.18.4 capture is the authoritative reference.

use ldb_wb::walk17::{Engine17, ABSORB, DECODE_MID, MID, MID_TAIL, SQUEEZE_WORD};
use std::path::PathBuf;

fn corpus() -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../whitebox/hkd_decoded.jsonl");
    let text = std::fs::read_to_string(p).ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let hex = |key: &str| -> Option<Vec<u8>> {
            let i = line.find(key)? + key.len();
            let rest = &line[i..];
            let q = rest.find('"')? + 1;
            let end = rest[q..].find('"')? + q;
            let s = &rest[q..end];
            (0..s.len() / 2)
                .map(|k| u8::from_str_radix(&s[2 * k..2 * k + 2], 16).ok())
                .collect()
        };
        if let (Some(payload), Some(dec)) = (hex("\"payload\""), hex("\"dec\"")) {
            out.push((payload, dec));
        }
    }
    Some(out)
}

/// Test-only oracle fixture: the licensed warm capture's runtime pages.
/// Never committed or published; loaded from the user's warm-core cache.
fn warm_pages() -> Option<Vec<(u64, Vec<u8>)>> {
    let path = std::env::var("WB17_WARM_CORE")
        .map(PathBuf::from)
        .ok()
        .or_else(|| {
            let home = std::env::var("HOME").ok()?;
            Some(PathBuf::from(home).join(".cache/mkv-warm-cores/warm/minimal_core.bin"))
        })?;
    let dir = path.parent().map(PathBuf::from);
    let img = std::fs::read(&path).ok()?;
    if img.get(..8)? != b"MKVMIN01" {
        return None;
    }
    let n = u32::from_le_bytes(img.get(8..12)?.try_into().ok()?) as usize;
    let rec = 8 + 0x1000;
    let mut out = Vec::new();
    for i in 0..n {
        let o = 12 + i * rec;
        let va = u64::from_le_bytes(img.get(o..o + 8)?.try_into().ok()?);
        let data = img.get(o + 8..o + 8 + 0x1000)?.to_vec();
        // Only pages the walk maps as process state.
        // Selector table + the engine object/BSS window (0x86fd5c digest state).
        // Full oracle snapshot: every page the warm capture holds.
        let mapped = true;
        if mapped {
            out.push((va, data));
        }
    }
    // Optional oracle stack page (not part of MKVMIN01): a pre-row Unicorn
    // dump of 0x1000ff000. All-zero at capture time; overlaid when present.
    if let Some(dir) = dir {
        if let Ok(stack) = std::fs::read(dir.join("stack_page.bin")) {
            if stack.len() == 0x1000 {
                out.push((0x1000_ff000, stack));
            }
        }
    }
    Some(out)
}

fn decode_static(payload: &[u8], pages: &[(u64, Vec<u8>)]) -> [u8; 16] {
    let mut e = Engine17::new();
    for (va, d) in pages {
        e.seed_warm_page(*va, d);
    }
    for i in 0..4 {
        let w = u32::from_le_bytes(payload[4 * i..4 * i + 4].try_into().unwrap());
        e.prime_out(w);
        let _ = e.call(ABSORB, i as u32, w);
    }
    let _ = e.call(MID, DECODE_MID, MID_TAIL);
    let mut out = [0u8; 16];
    for i in 0..4 {
        let v = e.call(ABSORB, 4 + i as u32, SQUEEZE_WORD);
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

#[test]
#[ignore = "1.17.6 corpus retired as the 1.18.4 target; run with --ignored for the 1.17.6 oracle"]
fn decodes_20_corpus_rows_byte_exact() {
    let Some(rows) = corpus() else {
        eprintln!("whitebox/hkd_decoded.jsonl absent; oracle corpus not available");
        return;
    };
    let pages = warm_pages().unwrap_or_default();
    eprintln!("walk17 oracle fixture: {} warm pages", pages.len());
    let n = std::env::var("WB17_CORPUS_ROWS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        .min(rows.len());
    assert!(rows.len() >= 20, "corpus has only {} rows", rows.len());
    assert!(n >= 1);
    let t = std::time::Instant::now();
    for (i, (payload, want)) in rows[..n].iter().enumerate() {
        eprintln!(
            "row {i} {}",
            payload
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let got = decode_static(payload, &pages);
        assert_eq!(
            got.as_slice(),
            want.as_slice(),
            "row {i} payload {}",
            payload
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
    }
    eprintln!(
        "walk17: {n} rows in {:?} ({:?}/row)",
        t.elapsed(),
        t.elapsed() / n as u32
    );
}
