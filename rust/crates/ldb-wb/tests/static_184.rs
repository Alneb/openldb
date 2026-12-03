//! Static-port acceptance against the 1.18.4 native capture.
//!
//! `whitebox/wb_vectors_184.json` holds 501 dispatcher decode recipes and 7
//! unwrap recipes captured from the keyed 1.18.4 binary, each with the
//! per-op trace (`rows`) and the final `out`/`uk`. This test drives the pure
//! Rust model over the same recipes. Unlike `vectors.rs` it spawns nothing:
//! it is the test the static port never had.
//!
//! The vector file lives in the untracked `whitebox/` scratchpad, so the
//! test skips when it is absent.

use ldb_wb::{decode, unwrap_unit_key, Engine, Obj};

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn vectors() -> Option<serde_json::Value> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../whitebox/wb_vectors_184.json");
    let s = std::fs::read_to_string(p).ok()?;
    Some(serde_json::from_str(&s).unwrap())
}

fn engine() -> Engine {
    let p = match std::env::var("WB17_KEYED_BANKS") {
        Ok(p) => std::path::PathBuf::from(p),
        Err(_) => std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".cache/mkv-warm-cores/warm184/banks_keyed.bin"),
    };
    let eng = match std::fs::read(p)
        .ok()
        .and_then(|d| ldb_wb::Banks::from_keyed(&d))
    {
        Some(b) => Engine::with_banks(b),
        None => Engine::new(),
    };
    #[cfg(feature = "walk184gate-blobs")]
    let eng = eng.with_walk184gate();
    eng
}

fn warm_obj(v: &serde_json::Value) -> Obj {
    let hex = v["meta"]["warm_obj_hex"].as_str().unwrap();
    let b = hex_dec(hex);
    assert_eq!(b.len(), 0x310, "warm obj length");
    let mut o = Box::new([0u8; 0x310]);
    o.copy_from_slice(&b);
    Obj(o)
}

#[test]
#[ignore = "analysis-only static port; run explicitly with --ignored"]
fn static_decode_matches_184_capture() {
    let Some(v) = vectors() else {
        eprintln!("skip: whitebox/wb_vectors_184.json absent");
        return;
    };
    let eng = engine();
    let mut tried = 0usize;
    for (i, rec) in v["decode_synth"].as_array().unwrap().iter().enumerate() {
        let payload: [u8; 16] = hex_dec(rec["payload"].as_str().unwrap())
            .try_into()
            .unwrap();
        let mut obj = warm_obj(&v);
        let got = decode(&eng, &mut obj, &payload);
        match rec["out"].as_str() {
            Some(want) => {
                tried += 1;
                let got = got.unwrap_or_else(|| panic!("decode[{i}] must pass"));
                assert_eq!(
                    hex_enc(&got),
                    want,
                    "decode[{i}] payload {}",
                    rec["payload"]
                );
            }
            None => assert!(got.is_none(), "decode[{i}] must fail"),
        }
    }
    assert!(tried >= 400, "expected the full capture, got {tried}");
}

#[test]
#[ignore = "analysis-only static port; run explicitly with --ignored"]
fn static_unwrap_matches_184_capture() {
    let Some(v) = vectors() else {
        eprintln!("skip: whitebox/wb_vectors_184.json absent");
        return;
    };
    let eng = engine();
    for (i, rec) in v["unwrap"].as_array().unwrap().iter().enumerate() {
        let h = |k: &str| -> [u8; 16] { hex_dec(rec[k].as_str().unwrap()).try_into().unwrap() };
        let mut obj = warm_obj(&v);
        let got = unwrap_unit_key(&eng, &mut obj, &h("rec"), &h("ctx_a"), &h("ctx_b"));
        let got = got.unwrap_or_else(|| panic!("unwrap[{i}] must pass"));
        assert_eq!(hex_enc(&got), rec["uk"].as_str().unwrap(), "unwrap[{i}]");
    }
}
