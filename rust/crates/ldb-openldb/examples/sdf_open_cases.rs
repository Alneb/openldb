//! The Rust half of the SDF differential oracle (`python/dynamic/oracle_sdf_open.py`).
//!
//! Reads one JSON case per line on stdin, answers one JSON line each. The other
//! half runs makemkvcon's own code for the same routine; the driver compares.
//!
//! Cases: `{"sdf": PATH, "row_off": N, "key": HEX32}` opens the row at byte
//! offset `N` (`0x10` is the root descriptor) through [`Sdf::get`];
//! `{"sdf": PATH, "dict": ID}` runs [`Sdf::dictionary`].

use std::io::{BufRead, Write};

use ldb_openldb::{OpenLdbError, Sdf, REC_SIZE};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};

/// The variant name only: the driver maps kinds to makemkvcon's status codes.
fn kind(e: &OpenLdbError) -> &'static str {
    match e {
        OpenLdbError::Container(_) => "Container",
        OpenLdbError::Crypto(_) => "Crypto",
        OpenLdbError::WrongKey { .. } => "WrongKey",
        OpenLdbError::NoDictionary(_) => "NoDictionary",
        _ => "Other",
    }
}

fn answer(case: &Value) -> Result<Vec<u8>, (String, String)> {
    let fail = |k: &str, m: String| (k.to_string(), m);
    let path = case["sdf"]
        .as_str()
        .ok_or_else(|| fail("Case", "no sdf path".into()))?;
    let data = std::fs::read(path).map_err(|e| fail("Case", format!("{path}: {e}")))?;
    let sdf = Sdf::parse(data).map_err(|e| fail("Parse", e.to_string()))?;
    let lib = |e: OpenLdbError| (kind(&e).to_string(), e.to_string());

    if let Some(id) = case["dict"].as_u64() {
        return sdf.dictionary(id as u16).map_err(lib);
    }
    let off = case["row_off"]
        .as_u64()
        .ok_or_else(|| fail("Case", "no row_off".into()))? as usize;
    let rec = if off == 0x10 {
        &sdf.root
    } else {
        // A row offset the table does not hold is a broken case, not a result.
        off.checked_sub(0x20)
            .filter(|o| o % REC_SIZE == 0)
            .and_then(|o| sdf.records.get(o / REC_SIZE))
            .ok_or_else(|| fail("Case", format!("row_off {off:#x} is not a table row")))?
    };
    let key: [u8; 16] = ldb_hex::decode(case["key"].as_str().unwrap_or_default())
        .ok()
        .and_then(|k| k.try_into().ok())
        .ok_or_else(|| fail("Case", "key is not 16 bytes of hex".into()))?;
    sdf.get(rec, &key).map(|(out, _)| out).map_err(lib)
}

fn main() {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        if line.trim().is_empty() {
            continue;
        }
        let case: Value = serde_json::from_str(&line).expect("each line is one JSON case");
        let reply = match answer(&case) {
            Ok(bytes) => {
                json!({"ok": true, "len": bytes.len(), "sha1": ldb_hex::encode(&Sha1::digest(&bytes))})
            }
            Err((kind, msg)) => json!({"ok": false, "kind": kind, "msg": msg}),
        };
        writeln!(out, "{reply}").expect("stdout");
    }
}
