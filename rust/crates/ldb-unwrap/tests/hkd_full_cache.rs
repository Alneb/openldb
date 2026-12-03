//! Full HKD cache acceptance for the Rust warm-core unwrapper.
//!
//! `whitebox/hkd_decoded.jsonl` is the mass decode produced by the Python
//! 1.17.6 warm-core runner: 20,794 protected rows, each with the record
//! payload and the decoded value. This test replays every row through the
//! Rust `Unwrapper` (same warm core, in-process Unicorn) and requires
//! byte-equality. That is the "HKD tables working on Rust" check.
//!
//! The corpus carries real key material and lives in the untracked
//! `whitebox/` scratchpad, so the test skips when it is absent. It is
//! `#[ignore]` because the full 20,794-row sweep belongs to release runs:
//!
//!   cargo test -p ldb-unwrap --release --test hkd_full_cache -- --ignored
//!
//! Set `HKD_LIMIT=N` for a quick prefix run.

use ldb_unwrap::{default_core_dir, Unwrapper};

fn hex_dec(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_enc(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[test]
#[ignore = "20,794-row warm-core sweep; needs whitebox/hkd_decoded.jsonl; run with --release --ignored"]
fn every_hkd_row_decodes_like_the_mass_decode() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../whitebox/hkd_decoded.jsonl"
    );
    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(_) => {
            if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
                panic!("MISSING FIXTURE: {path} (LDB_STRICT_FIXTURES is set)");
            }
            eprintln!("SKIPPED: {path} absent; the whitebox mass-decode is private data");
            return;
        }
    };
    let limit: Option<usize> = std::env::var("HKD_LIMIT").ok().and_then(|s| s.parse().ok());
    let core = default_core_dir().expect("warm core dir");
    let mut uw = Unwrapper::open_dir(&core).expect("load warm core");

    let mut rows = 0usize;
    for line in data.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(n) = limit {
            if rows >= n {
                break;
            }
        }
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        let payload: [u8; 16] = hex_dec(rec["payload"].as_str().unwrap())
            .try_into()
            .unwrap();
        uw.reset();
        let got = uw
            .decode_record(&payload)
            .unwrap_or_else(|e| panic!("row {} decode failed: {e}", rec["payload"]));
        assert_eq!(
            hex_enc(&got),
            rec["dec"].as_str().unwrap(),
            "rid={} sec={} row={} type={} payload={}",
            rec["rid"],
            rec["sec"],
            rec["row"],
            rec["type"],
            rec["payload"]
        );
        rows += 1;
    }
    if limit.is_none() {
        assert!(rows >= 20_000, "corpus unexpectedly small: {rows}");
    }
    eprintln!("matched {rows} rows through the Rust warm-core decoder");
}
