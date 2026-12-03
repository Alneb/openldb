//! Sweep every sealed HKD record through the warm core against ONE disc's
//! encUK. `unwrap_unit_key(record, encUK, 0)` returns the disc's clear content
//! key whenever the record is that disc's VUK record -- regardless of which
//! selector the cache filed it under, and without knowing the VUK. This is the
//! only search that can find a record the static decoder sees but cannot
//! attribute: the selector header can be wrong, stale, or absent.
//!
//! Also emits `decode_record` + `lane_unmask` for every record: the raw media
//! key / VUK candidates, for the `VUK = G(Km, VID)` test done offline.
//!
//! ```text
//! alien_sweep <openldb-hkd.json> <encUK-hex> <out-keys.bin> <out-km.bin> <out-index.txt>
//! ```

use ldb_unwrap::Unwrapper;
use std::fs::File;
use std::io::{BufWriter, Write};

fn hex16(s: &str) -> Result<[u8; 16], String> {
    let b = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    b.try_into().map_err(|_| "not 16 bytes".to_string())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!("usage: alien_sweep <hkd.json> <encUK-hex> <keys.bin> <km.bin> <index.txt>");
        std::process::exit(2);
    }
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&args[1]).expect("read hkd.json"))
            .expect("parse hkd.json");
    let enc_uk = hex16(&args[2]).expect("encUK");
    let mut keys = BufWriter::new(File::create(&args[3]).expect("keys out"));
    let mut kms = BufWriter::new(File::create(&args[4]).expect("km out"));
    let mut index = BufWriter::new(File::create(&args[5]).expect("index out"));

    let mut uw = Unwrapper::open_dir(ldb_unwrap::default_core_dir().expect("MKV_WARMCORE_DIR"))
        .expect("load warm core");
    let zero = [0u8; 16];

    let sealed = doc["sealed"].as_array().expect("sealed array");
    let mut ok = 0usize;
    let mut fail = 0usize;
    let mut seen_err = 0usize;
    // Shard support: ALIEN_SWEEP_MOD/REM process records where i % mod == rem,
    // so one sweep can run as N independent workers over disjoint slices.
    let (smod, srem) = match (
        std::env::var("ALIEN_SWEEP_MOD"),
        std::env::var("ALIEN_SWEEP_REM"),
    ) {
        (Ok(m), Ok(r)) => (
            m.parse::<usize>().unwrap_or(1),
            r.parse::<usize>().unwrap_or(0),
        ),
        _ => (1, 0),
    };
    // Optional kind filter: sweep only vuk or only media_key records.
    let skind = std::env::var("ALIEN_SWEEP_KIND").ok();
    for (i, r) in sealed.iter().enumerate() {
        if smod > 1 && i % smod != srem {
            continue;
        }
        if let Some(k) = &skind {
            if r["kind"].as_str() != Some(k.as_str()) {
                continue;
            }
        }
        let sel = r["selector"].as_str().unwrap_or("?");
        let kind = r["kind"].as_str().unwrap_or("?");
        let ct = r["ciphertext"].as_str().unwrap_or("");
        let rec = match hex16(ct) {
            Ok(r) => r,
            Err(_) => {
                // not a 16-byte payload (aacs2 tables and other blobs): record it
                writeln!(index, "{i}\t{kind}\t{sel}\tSKIP").ok();
                continue;
            }
        };
        // The machine is consumed by one op chain; reset between records.
        uw.reset();
        // One chain: the record's plain decode AND the disc-keyed unwrap.
        match uw.decode_and_unwrap(&rec, &enc_uk, &zero) {
            Ok((plain, key)) => {
                // The values ride in the index line: verification then needs no
                // binary alignment across sharded workers.
                writeln!(
                    index,
                    "{i}\t{kind}\t{sel}\tKEY\t{}\t{}",
                    hex(&key),
                    hex(&plain)
                )
                .ok();
                keys.write_all(&key).ok();
                kms.write_all(&plain).ok();
                ok += 1;
            }
            Err(e) => {
                if seen_err < 3 {
                    eprintln!("rec {i} ({kind} {sel}): {e:?}");
                    seen_err += 1;
                }
                writeln!(index, "{i}\t{kind}\t{sel}\tERR").ok();
                fail += 1;
            }
        }
        if let Ok(n) = std::env::var("ALIEN_SWEEP_LIMIT") {
            if (i + 1) as u64 >= n.parse().unwrap_or(u64::MAX) {
                break;
            }
        }
    }
    keys.flush().ok();
    kms.flush().ok();
    index.flush().ok();
    eprintln!(
        "swept {} records: {ok} keys, {fail} engine errors",
        sealed.len()
    );
}
