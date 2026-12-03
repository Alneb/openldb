//! `ldb-openldb` against the real `data/libredrive/openldb/` dataset and the real `sdf.bin`.
//!
//! Every fixture is read in place. A test that cannot find its fixture SKIPS
//! LOUDLY with the command that regenerates it — it never passes silently.

use ldb_openldb::{decode_blob, hex, load_sdf, OpenLdb, Sdf, Unpacked, IV, ROOT_KEY};
use sha2::{Digest, Sha256};

mod common;

use common::{dataset as open_dataset, dataset_dir};

// ---------------------------------------------------------------------------
// the constants that were once transcribed wrong
// ---------------------------------------------------------------------------

/// The IV was once written down as sixteen zero bytes and `openldb verify`
/// caught it. Pin our constant against the dataset's own copy, so the two can
/// never drift apart silently.
#[test]
fn iv_and_root_key_match_the_dataset() {
    let Some(db) = open_dataset() else { return };
    let c = &db.core["container"];
    assert_eq!(c["iv"].as_str().unwrap(), hex(&IV), "container IV drifted");
    assert_eq!(
        c["root_key"].as_str().unwrap(),
        hex(&ROOT_KEY),
        "root key drifted"
    );
    assert_eq!(hex(&IV), "0ba0f8ddfea61fb3d8df9f566a050f78");
}

// ---------------------------------------------------------------------------
// the format gate
// ---------------------------------------------------------------------------

#[test]
fn a_reader_refuses_an_unknown_format_id() {
    let tmp = std::env::temp_dir().join("ldb-openldb-badformat");
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("openldb-core.json"),
        r#"{"format":{"id":"openldb/99"}}"#,
    )
    .unwrap();
    std::fs::write(
        tmp.join("openldb-drives.json"),
        r#"{"format":{"id":"openldb/99"}}"#,
    )
    .unwrap();
    let err = OpenLdb::open(&tmp).expect_err("must refuse a format it was not written for");
    assert!(err.to_string().contains("openldb/99"), "{err}");
    std::fs::remove_dir_all(&tmp).ok();
}

// ---------------------------------------------------------------------------
// blob decoding -- length AND sha1 are reader obligations
// ---------------------------------------------------------------------------

#[test]
fn block_blob_rejects_a_tampered_body() {
    // 49 bytes -> block encoding. Corrupt one byte; the sha1 must catch it.
    let body = vec![0xAAu8; 49];
    let good = serde_json::json!({
        "length": 49,
        "sha1": hex(&sha1::Sha1::digest(&body)),
        "hex": [hex(&body)],
    });
    assert_eq!(decode_blob(&good).unwrap(), body);

    let mut bad_body = body.clone();
    bad_body[7] ^= 0xFF;
    let bad = serde_json::json!({
        "length": 49,
        "sha1": hex(&sha1::Sha1::digest(&body)),   // the ORIGINAL hash
        "hex": [hex(&bad_body)],
    });
    let err = decode_blob(&bad).expect_err("a tampered blob must not decode");
    assert!(err.to_string().contains("sha1 mismatch"), "{err}");
}

#[test]
fn block_blob_rejects_a_wrong_declared_length() {
    let body = vec![0x11u8; 49];
    let bad = serde_json::json!({
        "length": 48,
        "sha1": hex(&sha1::Sha1::digest(&body)),
        "hex": [hex(&body)],
    });
    let err = decode_blob(&bad).expect_err("a length mismatch must not decode");
    assert!(err.to_string().contains("length mismatch"), "{err}");
}

#[test]
fn short_blobs_are_a_plain_hex_string() {
    assert_eq!(
        decode_blob(&serde_json::json!("00ff10")).unwrap(),
        vec![0x00, 0xff, 0x10]
    );
}

/// A block is `{length, sha1, hex[]}`; both self-check fields are reader
/// obligations, so an object that omits either must not decode. They used to
/// be `if let Some(...)`, which silently skipped the check a hand edit can
/// remove.
#[test]
fn a_block_missing_length_or_sha1_is_refused() {
    let body = vec![0x5Au8; 49];
    let sha = hex(&sha1::Sha1::digest(&body));
    for (missing, field) in [("length", "length"), ("sha1", "sha1")] {
        let mut block = serde_json::json!({
            "length": 49,
            "sha1": sha,
            "hex": [hex(&body)],
        });
        block.as_object_mut().unwrap().remove(missing);
        let err = decode_blob(&block)
            .expect_err("a block without its self-check fields must not decode");
        assert!(err.to_string().contains(field), "{err}");
    }
}

// ---------------------------------------------------------------------------
// THE gate: rebuild sdf.bin byte for byte from the dataset
// ---------------------------------------------------------------------------

/// "Nothing was lost" as a computation with a sha256 at the end, rather than a
/// sentence in a README.
#[test]
fn rebuilds_the_container_byte_for_byte() {
    let Some(db) = open_dataset() else { return };
    let want = db
        .source_sha256()
        .expect("core.provenance.source_sha256")
        .to_string();
    let rebuilt = db.rebuild_container().expect("rebuild");
    let got = hex(&Sha256::digest(&rebuilt));
    assert_eq!(
        got, want,
        "rebuilt container does not match the declared source sha256"
    );

    let declared_bytes = db.core["provenance"]["source_bytes"].as_u64().unwrap() as usize;
    assert_eq!(rebuilt.len(), declared_bytes);
}

/// And it must equal the actual file, when the file is present.
#[test]
fn rebuilt_container_equals_the_real_sdf_bin() {
    let Some(real) = common::read(&common::container_path()) else {
        return;
    };
    let Some(db) = open_dataset() else { return };
    let rebuilt = db.rebuild_container().expect("rebuild");
    assert_eq!(
        rebuilt.len(),
        real.len(),
        "length differs from the real container"
    );
    assert!(
        rebuilt == real,
        "rebuilt container differs from data/libredrive/container/sdf.bin"
    );
}

// ---------------------------------------------------------------------------
// the container parses, and the checksum really is a wrong-key detector
// ---------------------------------------------------------------------------

#[test]
fn container_header_matches_the_datasets_provenance() {
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    assert_eq!(
        sdf.count as u64,
        db.core["provenance"]["record_count"].as_u64().unwrap()
    );
    assert_eq!(sdf.records.len(), 1032);
    // Observed on every container seen: flags is always 0x80.
    assert_eq!(sdf.flags, 0x80);
    // The version the dataset says it built from, e.g. "0x00a6".
    let declared = db.core["provenance"]["sdf_version"].as_str().unwrap();
    assert_eq!(format!("0x{:04x}", sdf.version), declared);
}

#[test]
fn the_record_key_histogram_matches_the_dataset() {
    // Shape check on the whole table: if addressing or the 10-bit key
    // computation were wrong, this distribution would move.
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    let mut hist = std::collections::BTreeMap::new();
    // The declared histogram covers the ROOT DESCRIPTOR as well as the 1032
    // table rows: the rows sum to 1032 and the whole map sums to 1033, the extra
    // one being the root, whose key is 0x00f. Counting only the rows makes this
    // test disagree with the dataset by exactly that one entry.
    for r in std::iter::once(&sdf.root).chain(sdf.records.iter()) {
        *hist.entry(r.key()).or_insert(0u32) += 1;
    }
    let declared = db.core["provenance"]["record_key_histogram"]
        .as_object()
        .expect("record_key_histogram");
    for (k, v) in declared {
        let key = u16::from_str_radix(k.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(
            hist.get(&key).copied().unwrap_or(0) as u64,
            v.as_u64().unwrap(),
            "count for key {k} differs"
        );
    }
    let total: u32 = hist.values().sum();
    assert_eq!(
        total as usize,
        sdf.records.len() + 1,
        "root + every row is accounted for"
    );
    assert_eq!(sdf.root.key(), 0x00f, "the root descriptor's key");
}

#[test]
fn a_wrong_key_is_caught_by_the_checksum_not_by_garbage_output() {
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    // Any sealed record, opened with a key that is certainly wrong.
    let rec = sdf
        .records
        .iter()
        .find(|r| r.byte_len() > 0)
        .expect("a record with a body");
    let err = sdf
        .decrypt(rec, &[0x42u8; 16])
        .expect_err("a wrong key must be detected at the checksum");
    let msg = err.to_string();
    assert!(msg.contains("checksum mismatch"), "{msg}");
    assert!(msg.contains("wrong key"), "{msg}");
}

// ---------------------------------------------------------------------------
// the root index and the SIX preset dictionaries
// ---------------------------------------------------------------------------

/// The root descriptor opens with the all-zero key and inflates as plain zlib.
#[test]
fn root_index_decrypts_and_inflates() {
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    let (payload, how) = sdf.get(&sdf.root, &ROOT_KEY).expect("root index");
    assert_eq!(how, Unpacked::Zlib, "the root index is a plain zlib blob");
    let declared_len = db.core["root_index"]["length"].as_u64().unwrap() as usize;
    assert_eq!(
        payload.len(),
        declared_len,
        "root index length differs from the dataset"
    );
    // And it must equal the image the dataset carries.
    let stored = decode_blob(&db.core["root_index"]["image"]).expect("root image blob");
    assert!(
        payload == stored,
        "decrypted root index differs from the dataset's copy"
    );
}

/// The `0xFE` raw-deflate-with-preset-dictionary path — the one step with a
/// plausible API mismatch in Rust, and the reason this crate uses `zlib-rs`
/// rather than the default `miniz_oxide` backend (which has neither
/// `new_with_window_bits` nor `set_dictionary`).
#[test]
fn all_six_preset_dictionaries_resolve_and_match_the_dataset() {
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    let dicts = db.core["dictionaries"].as_array().expect("dictionaries");
    assert_eq!(dicts.len(), 6, "the container has six type-4 dictionaries");
    for d in dicts {
        let id = d["dict_id"].as_u64().unwrap() as u16;
        let got = sdf
            .dictionary(id)
            .unwrap_or_else(|e| panic!("preset dictionary 0x{id:04x}: {e}"));
        let want = decode_blob(&d["data"]).expect("dictionary data blob");
        assert_eq!(
            got.len(),
            d["length"].as_u64().unwrap() as usize,
            "dict 0x{id:04x} length"
        );
        assert!(
            got == want,
            "dict 0x{id:04x} content differs from the dataset"
        );
    }
}

/// A blob that actually uses a preset dictionary must round-trip through the
/// full pipeline. Proves `set_dictionary` + `windowBits = -15` are wired right.
#[test]
fn at_least_one_real_blob_unpacks_via_a_preset_dictionary() {
    let Some(db) = open_dataset() else { return };
    let sdf = db.as_sdf().expect("as_sdf");
    // The drives file names records we hold keys for; use one and check how its
    // payload was packed. At least one 0xFE blob must exist in the container.
    let mut saw_dict_blob = false;
    for entry in db.drive_entries().expect("drives") {
        for rec in entry["records"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let (Some(idx), Some(key_hex)) = (rec["index"].as_i64(), rec["aes_key"].as_str())
            else {
                continue;
            };
            let key: [u8; 16] = ldb_openldb::unhex(key_hex).unwrap().try_into().unwrap();
            let r = &sdf.records[idx as usize];
            let (payload, how) = sdf
                .get(r, &key)
                .unwrap_or_else(|e| panic!("record #{idx}: {e}"));
            // The dataset records what this payload should look like.
            let want_len = rec["payload_length"].as_u64().unwrap() as usize;
            assert_eq!(payload.len(), want_len, "record #{idx} payload length");
            let want_sha1 = rec["payload"]["sha1"].as_str().unwrap();
            assert_eq!(
                hex(&sha1::Sha1::digest(&payload)),
                want_sha1,
                "record #{idx} payload sha1"
            );
            if matches!(how, Unpacked::DeflateWithDict(_)) {
                saw_dict_blob = true;
            }
        }
    }
    assert!(
        saw_dict_blob,
        "no record unpacked via a preset dictionary -- the 0xFE path went untested"
    );
}

// ---------------------------------------------------------------------------
// load_sdf takes either kind
// ---------------------------------------------------------------------------

#[test]
fn load_sdf_accepts_the_dataset_directory_and_the_container_file() {
    let Some(from_dir) = common::sdf() else { return };
    assert_eq!(from_dir.records.len(), 1032);

    let Some(bin) = common::readable(&common::container_path()) else {
        return;
    };
    let from_file = load_sdf(&bin).expect("container file");
    assert_eq!(from_file.records.len(), from_dir.records.len());
    assert_eq!(from_file.version, from_dir.version);
}

#[test]
fn not_a_container_is_refused_by_name() {
    let err = Sdf::parse(b"NOTSDF0-and-then-some-padding....".to_vec())
        .expect_err("must refuse a non-container");
    assert!(err.to_string().contains("not an SDF0 container"), "{err}");
}

#[test]
fn the_header_splits_the_table_where_the_row_types_change() {
    let Some(sdf) = common::sdf() else { return };
    assert_eq!(sdf.named_rows(), 15);
    let split = sdf.named_split().expect("the named count fits the table");
    assert_eq!(split, 1017);
    // Seeded rows (1/2/5) before the split, named rows (3/4) after: the two
    // regions makemkvcon scans separately.
    assert!(sdf.records[..split]
        .iter()
        .all(|r| matches!(r.key(), 1 | 2 | 5)));
    assert!(sdf.records[split..]
        .iter()
        .all(|r| matches!(r.key(), 3 | 4)));
}

#[test]
fn a_compressed_blob_shorter_than_its_header_is_an_error_not_a_panic() {
    // The smallest container the parser accepts: header + root descriptor, no rows.
    let mut raw = b"SDF0".to_vec();
    raw.resize(0x20, 0);
    let sdf = Sdf::parse(raw).expect("an empty container parses");
    for blob in [&[0xFFu8, 0, 0][..], &[0xFE, 0, 0, 0, 0x12][..]] {
        let err = sdf
            .unpack(blob, &mut |_| unreachable!("no dictionary is reachable"))
            .expect_err("a truncated header must be refused");
        assert!(err.to_string().contains("shorter than its"), "{err}");
    }
}

#[test]
fn a_compressed_blob_may_not_inflate_past_the_growth_it_declares() {
    use std::io::Write;
    let mut raw = b"SDF0".to_vec();
    raw.resize(0x20, 0);
    let sdf = Sdf::parse(raw).expect("an empty container parses");
    let plain = vec![0x41u8; 5000];
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&plain).unwrap();
    let stream = z.finish().unwrap();
    // [1..4] is output length minus blob length, as in every real record.
    let blob = |growth: usize| {
        let mut b = vec![0xFF];
        b.extend_from_slice(&(growth as u32).to_be_bytes()[1..]);
        b.extend_from_slice(&stream);
        b
    };
    let exact = plain.len() - (4 + stream.len());
    let (out, _) = sdf
        .unpack(&blob(exact), &mut |_| unreachable!())
        .expect("exact growth opens");
    assert_eq!(out, plain);
    let err = sdf
        .unpack(&blob(exact - 1), &mut |_| unreachable!())
        .expect_err("one byte past the declared size must be refused, as makemkvcon does");
    assert!(err.to_string().contains("past the"), "{err}");
}

#[test]
fn a_broken_unsealed_file_reports_itself_not_the_legacy_name() {
    let tmp = std::env::temp_dir().join(format!("ldb-openldb-broken-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    std::fs::write(
        tmp.join("openldb-core.json"),
        r#"{"format":{"id":"openldb/1"}}"#,
    )
    .unwrap();
    std::fs::write(tmp.join("openldb-unsealed.json"), "{ not json").unwrap();
    let err = OpenLdb::open(&tmp).expect_err("malformed JSON must fail");
    std::fs::remove_dir_all(&tmp).ok();
    assert!(
        !err.to_string().contains("openldb-drives.json"),
        "fell back to the legacy name: {err}"
    );
    assert!(err.to_string().starts_with("json"), "{err}");
}

/// makemkvcon's loader gate, as ours: a closed container with a broken trailer
/// signature is REFUSED before parse (`FUN_00831340` → `FUN_008308e0`
/// parity). Without this gate our loader accepted what makemkvcon's refuses.
#[test]
fn a_tampered_container_is_refused_before_parse() {
    let Some(mut data) = common::read(&common::container_path()) else {
        return;
    };
    let path = common::container_path();
    // Flip a byte inside the signed region (before the trailer): the SHA-1
    // the trailer signs no longer matches, so the signature checks fail.
    let signed_len = data.len() - 560;
    assert!(
        signed_len > 0x100,
        "the container has a signed region: {}",
        data.len()
    );
    data[signed_len / 2] ^= 0xFF;
    let tmp = std::env::temp_dir().join(format!(
        "ldb-openldb-tampered-{}.sdf.bin",
        std::process::id()
    ));
    std::fs::write(&tmp, &data).expect("write the tampered copy");
    assert!(
        ldb_openldb::load_sdf(&tmp).is_err(),
        "a tampered container must be refused"
    );
    std::fs::remove_file(&tmp).ok();
    // And the real one still loads -- the gate is not a blanket refusal.
    assert!(
        ldb_openldb::load_sdf(&path).is_ok(),
        "the real container must still load"
    );
}

// -- the 1.18.4 loader's embedded-container scan (0x730bb0) ---------------

fn real_container() -> Option<Vec<u8>> {
    common::read(&common::container_path())
}

/// The scan admits the real container's own header at offset 0, and `take`
/// covers the whole file there.
#[test]
fn the_scan_admits_the_real_container_at_offset_zero() {
    let Some(data) = real_container() else { return };
    let candidates = ldb_openldb::embedded_sdf_candidates(&data);
    assert_eq!(
        candidates.first().map(|&(p, _)| p),
        Some(0),
        "offset 0 is scanned first"
    );
    let (_, take) = candidates[0];
    assert_eq!(
        take,
        data.len(),
        "at pos 0 the take is min(expected, len) = len for the real file"
    );
}

/// The appdata.tar packing: junk before a 0x200-aligned embedded container.
/// `load_sdf` must find, gate, and parse it — the 1.18.4 `0x730bb0` scan mode
/// used by the three appdata.tar callers.
#[test]
fn an_embedded_container_is_loaded_out_of_a_larger_file() {
    let Some(container) = real_container() else { return };
    let direct = Sdf::parse(container.clone()).expect("the bare container parses");
    // 0x400 of tar-ish junk (0x200-aligned), the container, 0x600 more junk.
    let mut blob = vec![0x41u8; 0x400];
    blob.extend_from_slice(&container);
    blob.extend(std::iter::repeat_n(0x42, 0x600));
    let candidates = ldb_openldb::embedded_sdf_candidates(&blob);
    assert_eq!(
        candidates.first().map(|&(p, _)| p),
        Some(0x400),
        "the embedded header is found at the 0x200-aligned offset"
    );
    let tmp = std::env::temp_dir().join(format!("ldb-openldb-embedded-{}.bin", std::process::id()));
    std::fs::write(&tmp, &blob).unwrap();
    let loaded = load_sdf(&tmp).expect("the embedded container loads");
    std::fs::remove_file(&tmp).ok();
    assert_eq!(loaded.version, direct.version);
    assert_eq!(loaded.count, direct.count);
}

/// The 1.18.4 loader keeps the low 16 bits of the last **accepted** version in
/// a floor (`movzwl %cx,%edi` at `0x730d8c`, compared at `0x730d9b`, updated at
/// `0x730fe0`). In appdata mode (4th argument `1`; callers
/// `0x72ecad`/`0x72ecd0`/`0x72ecf3`) it keeps scanning, so the **newest**
/// embedded container wins. This is the regression test for that selection.
#[test]
fn the_scan_keeps_the_newest_embedded_container_like_makemkvcon() {
    let Some(old) = common::read(
        &common::repo_root().join("data/libredrive/container/sdf-embedded.bin"),
    ) else {
        return;
    };
    let Some(new) = real_container() else { return };
    let old_sdf = Sdf::parse(old.clone()).expect("the embedded container parses");
    let new_sdf = Sdf::parse(new.clone()).expect("the real container parses");
    assert!(
        old_sdf.version < new_sdf.version,
        "the fixture order is the one the loader must override"
    );

    // Old at 0x200 so it is accepted first (floor 0x97); the newer container
    // sits at the next step boundary and replaces it because 0xa6 > 0x97.
    let mut blob = vec![0x41u8; 0x200];
    blob.extend_from_slice(&old);
    let pad = (0x200 - blob.len() % 0x200) % 0x200;
    blob.extend(std::iter::repeat_n(0x42, pad));
    assert_eq!(blob.len() % 0x200, 0);
    blob.extend_from_slice(&new);

    let tmp = std::env::temp_dir().join(format!("ldb-openldb-newest-{}.bin", std::process::id()));
    std::fs::write(&tmp, &blob).unwrap();
    let loaded = load_sdf(&tmp).expect("one of the embedded containers loads");
    std::fs::remove_file(&tmp).ok();
    assert_eq!(
        loaded.version, new_sdf.version,
        "makemkvcon keeps the highest accepted version (0x{:x}); load_sdf returned 0x{:x}",
        new_sdf.version, loaded.version
    );
}

/// The `-f`/`--sdf-file` fourth argument is `0`: the loader examines offset 0
/// and stops (`0x730d5f`–`0x730d78`). The same blob that `load_sdf` finds
/// embedded must fail in `load_sdf_explicit`.
#[test]
fn the_explicit_file_mode_stops_after_offset_zero() {
    let Some(embedded) = common::read(
        &common::repo_root().join("data/libredrive/container/sdf-embedded.bin"),
    ) else {
        return;
    };
    let mut blob = vec![0x41u8; 0x200];
    blob.extend_from_slice(&embedded);
    let tmp = std::env::temp_dir().join(format!("ldb-openldb-explicit-{}.bin", std::process::id()));
    std::fs::write(&tmp, &blob).unwrap();
    assert!(
        load_sdf(&tmp).is_ok(),
        "appdata mode scans to the 0x200 candidate"
    );
    assert!(
        ldb_openldb::load_sdf_explicit(&tmp).is_err(),
        "the single-file path stops after offset 0"
    );
    std::fs::remove_file(&tmp).ok();
}

/// `--sdf-version`: a nonzero value must equal the candidate's low 16 version
/// bits exactly (`0x730d8f`). The binary zero-extends the 16 bits and compares
/// the full 32-bit argument, so `0x10000` matches nothing.
#[test]
fn a_required_version_matches_the_low_16_bits_exactly() {
    let Some(embedded) = common::read(
        &common::repo_root().join("data/libredrive/container/sdf-embedded.bin"),
    ) else {
        return;
    };
    let version = Sdf::parse(embedded.clone()).unwrap().version;
    let v16 = version & 0xffff;
    let mut blob = vec![0x41u8; 0x200];
    blob.extend_from_slice(&embedded);
    let tmp = std::env::temp_dir().join(format!("ldb-openldb-required-{}.bin", std::process::id()));
    std::fs::write(&tmp, &blob).unwrap();

    let exact = ldb_openldb::load_sdf_with(&tmp, v16, true).expect("the exact low 16 bits");
    assert_eq!(exact.version, version);
    assert!(
        ldb_openldb::load_sdf_with(&tmp, v16 + 1, true).is_err(),
        "a different low 16 bits must not match"
    );
    assert!(
        ldb_openldb::load_sdf_with(&tmp, 0x1_0000, true).is_err(),
        "the comparison is 32-bit, not a masked 16-bit equality"
    );
    std::fs::remove_file(&tmp).ok();
}

/// A container at a NON-0x200-aligned offset is invisible to the scan — the
/// step invariant at `0x730d58`, not a byte search.
#[test]
fn a_misaligned_embedded_container_is_not_found() {
    let Some(container) = real_container() else { return };
    let mut blob = vec![0x41u8; 0x201];
    blob.extend_from_slice(&container);
    blob.extend(std::iter::repeat_n(0x42, 0x600));
    let tmp =
        std::env::temp_dir().join(format!("ldb-openldb-misaligned-{}.bin", std::process::id()));
    std::fs::write(&tmp, &blob).unwrap();
    assert!(
        load_sdf(&tmp).is_err(),
        "an off-step container must not load"
    );
    std::fs::remove_file(&tmp).ok();
}

/// The header checks at `0x730d26`–`0x730d4a`: magic, version in range and the
/// `+0xc` top bit. A candidate failing any one is stepped over, not fatal.
/// A zero low 16 is header-admissible and is rejected later by the loader's
/// floor/equality gate (`0x730d83`–`0x730d9f`).
#[test]
fn bad_headers_are_stepped_over() {
    let Some(container) = real_container() else { return };
    let mut blob = vec![0x41u8; 0x400];
    blob.extend_from_slice(&container);
    let clean = ldb_openldb::embedded_sdf_candidates(&blob);
    assert_eq!(clean.len(), 1, "one admitted candidate in the clean blob");
    let header: Vec<u8> = blob[0x400..0x420].to_vec();

    // Bad magic alone hides the candidate.
    let mut bad = blob.clone();
    bad[0x400..0x420].copy_from_slice(&header);
    bad[0x400..0x404].copy_from_slice(b"XXXX");
    assert!(
        ldb_openldb::embedded_sdf_candidates(&bad).is_empty(),
        "bad magic"
    );

    // Version 0 is out of range at the header; version 0x1_0000 passes the
    // header but its low 16 bits are 0, so the floor rejects it.
    for (version, header_admits) in [(0u32, false), (0x1_0000, true)] {
        let mut bad = blob.clone();
        bad[0x400..0x420].copy_from_slice(&header);
        bad[0x404..0x408].copy_from_slice(&version.to_be_bytes());
        assert_eq!(
            !ldb_openldb::embedded_sdf_candidates(&bad).is_empty(),
            header_admits,
            "version {version:#x} header admission"
        );
        let tmp = std::env::temp_dir().join(format!(
            "ldb-openldb-badver-{}-{version:x}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp, &bad).unwrap();
        assert!(
            load_sdf(&tmp).is_err(),
            "version {version:#x} is gated out by the loader"
        );
        std::fs::remove_file(&tmp).ok();
    }

    // The +0xc word without its top bit.
    let mut bad = blob.clone();
    bad[0x400..0x420].copy_from_slice(&header);
    let mut flags = [0u8; 4];
    flags.copy_from_slice(&bad[0x40c..0x410]);
    let cleared = u32::from_be_bytes(flags) & 0x7fff_ffff;
    bad[0x40c..0x410].copy_from_slice(&cleared.to_be_bytes());
    assert!(
        ldb_openldb::embedded_sdf_candidates(&bad).is_empty(),
        "flags top bit is required"
    );
}

/// `take = min(expected, len - pos)`: a truncated embedding reads only what
/// is there — the loader caps the read at the available bytes (`0x730dc7`).
#[test]
fn the_take_is_capped_at_the_available_bytes() {
    let Some(mut container) = real_container() else { return };
    let full = ldb_openldb::embedded_sdf_candidates(&container).remove(0);
    // Truncate so the file ends before the container does, yet `pos + 0x200`
    // still fits the loop guard.
    let cut = (container.len() / 2) | 0x2f;
    let tail = container.split_off(cut);
    assert!(!tail.is_empty(), "the cut is real");
    let mut blob = vec![0x41u8; 0x200];
    blob.extend_from_slice(&container);
    let (pos, take) = ldb_openldb::embedded_sdf_candidates(&blob).remove(0);
    assert_eq!(pos, 0x200);
    assert_eq!(pos + take, blob.len(), "the take is capped at the file end");
    assert!(take < full.1, "the truncation is visible in the take");
}

// ---------------------------------------------------------------------------
// the cheap completeness gate, against damage the prefix test cannot see
// ---------------------------------------------------------------------------

fn copy_dataset(tag: &str) -> Option<std::path::PathBuf> {
    let dir =
        std::env::temp_dir().join(format!("ldb-openldb-dataset-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        "openldb-core.json",
        "openldb-sealed.json",
        "openldb-drives.json",
    ] {
        common::copy(&dataset_dir().join(name), &dir.join(name))?;
    }
    Some(dir)
}

/// `probe_dataset` used to look only at the first 4 KB, and `"records"` occurs
/// at byte 893 inside `provenance`: a 1 KB truncation of the 6.8 MB table still
/// probed clean, so `ensure` said Existing and the first command to parse the
/// table failed. The document ends with the table `]` then the object `}`, so
/// the last TWO non-whitespace bytes are checked: a 1,442-byte cut lands on a
/// nested `}` and would pass a one-byte tail test.
#[test]
fn probe_dataset_rejects_a_truncated_sealed_table() {
    let Some(dir) = copy_dataset("truncated") else { return };
    let sealed = dir.join("openldb-sealed.json");
    assert!(
        ldb_openldb::probe_dataset(&dir).is_ok(),
        "the copied dataset probes clean"
    );

    let full = std::fs::read(&sealed).unwrap();
    for cut in [1024usize, 1442] {
        let head = full[..cut].to_vec();
        let text = String::from_utf8_lossy(&head);
        assert!(
            text.contains(ldb_openldb::FORMAT_ID) && text.contains("\"records\""),
            "the {cut}-byte truncation survives the prefix test -- that is the bug being pinned"
        );
        let last = head
            .iter()
            .rev()
            .find(|b| !b.is_ascii_whitespace())
            .copied();
        if cut == 1442 {
            assert_eq!(
                last,
                Some(b'}'),
                "the 1,442-byte cut ends on a nested `}}` -- a one-byte tail test accepts it"
            );
        }
        std::fs::write(&sealed, &head).unwrap();
        let err = ldb_openldb::probe_dataset(&dir)
            .expect_err("a truncated sealed table must not probe as complete");
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    // The whole file is still accepted, with no prefix/tail disagreement.
    std::fs::write(&sealed, &full).unwrap();
    assert!(ldb_openldb::probe_dataset(&dir).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A dataset with neither unsealed file must name BOTH: the canonical name is
/// the one `save` writes and the one the user has to create.
#[test]
fn a_missing_unsealed_half_names_both_files() {
    let Some(dir) = copy_dataset("no-unsealed") else { return };
    std::fs::remove_file(dir.join(ldb_openldb::UNSEALED_FILE_LEGACY)).unwrap();
    let err = ldb_openldb::UnsealedDoc::load(&dir).expect_err("no unsealed document is an error");
    let msg = err.to_string();
    assert!(msg.contains(ldb_openldb::UNSEALED_FILE), "{msg}");
    assert!(msg.contains(ldb_openldb::UNSEALED_FILE_LEGACY), "{msg}");
    assert!(
        msg.contains(&dir.display().to_string()),
        "the directory is named too: {msg}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A headerless unsealed document is the shape `UnsealedDoc::load_or_new`
/// creates/heals and `ldb-sdf` carries forward. The read paths must heal it
/// too: refusing it made `probe_dataset` reject a store whose records were
/// perfectly readable, so `ensure` tried to rebuild a dataset and could never
/// complete it.
#[test]
fn a_headerless_unsealed_document_is_healed_not_refused() {
    for name in [
        ldb_openldb::UNSEALED_FILE,
        ldb_openldb::UNSEALED_FILE_LEGACY,
    ] {
        let Some(dir) = copy_dataset("headerless") else { return };
        std::fs::write(dir.join(name), r#"{"drives": []}"#).unwrap();
        ldb_openldb::probe_dataset(&dir)
            .expect("a headerless unsealed document must still complete the store");
        let db =
            ldb_openldb::Dataset::load(&dir).expect("the reader heals the missing format block");
        assert_eq!(db.unsealed.format.id, ldb_openldb::FORMAT_ID);
        assert!(db.unsealed.drives.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A present-but-unknown format id is not the same as a headerless document:
/// healing it would destroy a future document and let `verify` claim all three
/// files declare `openldb/1` by construction.
#[test]
fn a_typed_reader_refuses_an_unknown_unsealed_format() {
    let Some(dir) = copy_dataset("unknown-unsealed") else { return };
    std::fs::write(
        dir.join(ldb_openldb::UNSEALED_FILE),
        r#"{"format":{"id":"openldb/99"},"drives":[]}"#,
    )
    .unwrap();
    let err = match ldb_openldb::Dataset::load(&dir) {
        Ok(_) => panic!("must refuse openldb/99"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("openldb/99"), "{err}");
    let err = ldb_openldb::probe_dataset(&dir).expect_err("probe must refuse it too");
    assert!(err.to_string().contains("openldb/99"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The unsealed half can hold clear content keys, so a temp left behind by a
/// failed write is a leak. A rename that cannot land (the destination is a
/// directory) must remove the temp it created.
#[test]
fn a_failed_write_leaves_no_temp_file_behind() {
    let dir = std::env::temp_dir().join(format!("ldb-openldb-write-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dest = dir.join(ldb_openldb::UNSEALED_FILE);
    std::fs::create_dir_all(&dest).unwrap(); // rename(file -> dir) fails
    let err = ldb_openldb::write_atomically(&dest, b"{\"secret\": 1}")
        .expect_err("renaming onto a directory must fail");
    assert!(
        err.to_string().contains(&dest.display().to_string()),
        "{err}"
    );
    let tmp = dest.with_extension("json.tmp");
    assert!(
        !tmp.exists(),
        "the plaintext temp {} was left behind",
        tmp.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
