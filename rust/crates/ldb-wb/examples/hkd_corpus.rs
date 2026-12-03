//! Replay the protected-HKD decode corpus through the pure engine.
//!
//! The corpus (`whitebox/hkd_decoded*.jsonl`, gitignored; merged to
//! `$XDG_CONFIG_HOME/openldb/openldb-hkd-decoded.jsonl`) holds one row per
//! protected HKD record: the 16-byte ciphertext `payload` and the `dec` the
//! 1.17.6 engine produced. It is the acceptance target for the protected
//! half: the 1.18.4 gate must reproduce every `dec` byte for byte.
//!
//! Key bytes are never printed; a mismatch reports the selector and which
//! byte offsets differ.
//!
//! ```text
//! cargo run -p ldb-wb --release --features walk184gate-blobs \
//!     --example hkd_corpus -- [FILE] [--limit N]
//! ```

use ldb_wb::{decode, Engine, Obj};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

static FIRST_PANIC: Mutex<Option<String>> = Mutex::new(None);

fn hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn default_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("openldb").join("openldb-hkd-decoded.jsonl"))
}

fn warm_obj() -> Option<Box<[u8; 0x310]>> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../whitebox/wb_vectors_184.json");
    let s = std::fs::read_to_string(p).ok()?;
    let v: serde_json::Value = serde_json::from_str(&s).ok()?;
    let b = hex(v["meta"]["warm_obj_hex"].as_str()?)?;
    <[u8; 0x310]>::try_from(b).ok().map(Box::new)
}

fn main() {
    let mut path = None;
    let mut limit = usize::MAX;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--limit" {
            limit = args.next().and_then(|v| v.parse().ok()).unwrap_or(limit);
        } else {
            path = Some(std::path::PathBuf::from(a));
        }
    }
    let path = path.or_else(default_path).expect("corpus path");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));

    #[cfg(not(feature = "walk184gate-blobs"))]
    let eng = Engine::new();
    #[cfg(feature = "walk184gate-blobs")]
    let eng = Engine::new().with_walk184gate();
    // The 1.18.4 gate runs from the 1.18.4 ctor object, not the 1.17.6
    // `Obj::default()`; the fixture also carries it (static_184 uses the
    // same field).
    let Some(warm) = warm_obj() else {
        eprintln!("SKIPPED: 1.18.4 warm object (whitebox/wb_vectors_184.json missing)");
        return;
    };
    // The VM is still under construction; an unmapped access panics. Record
    // the first one instead of flooding, and keep measuring the rest.
    std::panic::set_hook(Box::new(|info| {
        if let Ok(mut first) = FIRST_PANIC.lock() {
            if first.is_none() {
                *first = Some(info.to_string());
            }
        }
    }));

    let (mut rows, mut some, mut matches, mut shown, mut panics) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for line in text.lines().take(limit) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let payload = v["payload"]
            .as_str()
            .and_then(hex)
            .and_then(|b| <[u8; 16]>::try_from(b).ok());
        let want = v["dec"]
            .as_str()
            .and_then(hex)
            .and_then(|b| <[u8; 16]>::try_from(b).ok());
        let (Some(payload), Some(want)) = (payload, want) else {
            continue;
        };
        rows += 1;
        match catch_unwind(AssertUnwindSafe(|| {
            let mut obj = Obj(warm.clone());
            decode(&eng, &mut obj, &payload)
        })) {
            Ok(Some(got)) => {
                some += 1;
                if got == want {
                    matches += 1;
                } else if shown < 3 {
                    shown += 1;
                    let diff: Vec<usize> = (0..16).filter(|&i| got[i] != want[i]).collect();
                    eprintln!(
                        "[row {rows}] sel {} type {}: differs at {:?}",
                        v["sel"], v["type"], diff
                    );
                }
            }
            Ok(None) if shown < 3 => {
                shown += 1;
                eprintln!(
                    "[row {rows}] sel {} type {}: decode returned None",
                    v["sel"], v["type"]
                );
            }
            Ok(None) => {}
            Err(_) => panics += 1,
        }
    }
    println!(
        "rows {rows}, decoded {some}, matched {matches}, panicked {panics}, \
         {:.2}% of decoded",
        100.0 * matches as f64 / some.max(1) as f64
    );
    if let Some(p) = FIRST_PANIC.lock().ok().and_then(|g| g.clone()) {
        println!("first panic: {p}");
    }
}
