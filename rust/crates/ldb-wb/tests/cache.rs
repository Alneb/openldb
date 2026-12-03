//! Full-cache acceptance: every protected row of MakeMKV's HKD key cache
//! must decode to the value the real emulated engine produced
//! (`whitebox/hkd_decoded.jsonl`, mass-decoded with a fresh `Eng()` per
//! row). Skips cleanly when the corpus is absent (it lives in the
//! untracked `whitebox/` scratchpad and carries real key material - only
//! the runner is committed).
//!
//! ~20,794 rows x 9 engine calls: run in release
//! (`cargo test -p ldb-wb --release --test cache -- --ignored`),
//! hence `#[ignore]` to keep the default gate fast.

use ldb_wb::{decode, Engine, Obj};

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "full HKD cache replay; needs whitebox/hkd_decoded.jsonl; run with --release --ignored"]
fn full_cache_matches_mass_decode() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../whitebox/hkd_decoded.jsonl"
    );
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(_) => {
            eprintln!("skip: {} absent", path);
            return;
        }
    };
    let eng = Engine::new();
    let mut rows = 0usize;
    let mut matched = 0usize;
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        rows += 1;
        let payload: [u8; 16] = hex_dec(rec["payload"].as_str().unwrap())
            .try_into()
            .unwrap();
        let got = decode(&eng, &mut Obj::default(), &payload);
        match rec["dec"].as_str() {
            Some(want) => {
                let g = got.unwrap_or_else(|| panic!("row {} must decode", rec["payload"]));
                assert_eq!(
                    hex_enc(&g),
                    want,
                    "row rid={} sec={} row={} type={}",
                    rec["rid"],
                    rec["sec"],
                    rec["row"],
                    rec["type"]
                );
                matched += 1;
            }
            None => assert!(got.is_none(), "row {} must fail", rec["payload"]),
        }
    }
    assert!(rows >= 20000, "corpus unexpectedly small: {rows}");
    assert_eq!(matched, rows, "every row must match");
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}
