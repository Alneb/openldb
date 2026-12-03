//! `openldb-sealed.json` -- the complete record table, verbatim.
//!
//! Ported from `openldb.py:1744-1843` (`build_sealed`).
//!
//! Frozen by design: unsealing a drive ADDS to `openldb-drives.json` and never
//! removes anything from here. That is what keeps this file byte-stable and
//! every unsealing independently checkable -- a record opened in
//! `openldb-drives.json` stays here as ciphertext, so any reader can redo the
//! decryption and check it against the sealed SHA-1.

use ldb_openldb::Sdf;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::{assert_filled, fill, parse_template};
use crate::blob::{encode_blob, hex};
use crate::despecify::technical_only;
use crate::SdfError;

const FILE: &str = "sealed-template.json";
const TEMPLATE: &str = include_str!("../../knowledge/sealed-template.json");
/// `record_classes` lives in the core template; sealed rows quote its `name`
/// and `sealed` fields. Read from there rather than duplicated, so the two
/// files cannot disagree about what a class is.
const CORE_TEMPLATE: &str = include_str!("../../knowledge/core-template.json");

pub fn build_sealed(sdf: &Sdf, raw: &[u8], source_name: &str) -> Result<Value, SdfError> {
    let mut doc = parse_template(FILE, TEMPLATE)?;
    let core: Value = parse_template("core-template.json", CORE_TEMPLATE)?;
    let classes = core.get("record_classes").cloned().unwrap_or(Value::Null);

    let mut records = Vec::with_capacity(sdf.records.len());
    let mut sealed_count = 0usize;
    for rec in &sdf.records {
        let class = format!("0x{:03x}", rec.key());
        let cls = classes.get(&class);
        let class_name = cls
            .and_then(|c| c.get("name"))
            .cloned()
            .unwrap_or(Value::String("unknown".into()));
        // "Is this class sealed?" is a property of the CLASS, and a class we do
        // not know about is treated as sealed -- the safe direction, since the
        // alternative is claiming a payload can be read without a drive when
        // nobody has shown that it can.
        let is_sealed = cls
            .and_then(|c| c.get("sealed"))
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let ct = blob_bytes(raw, rec)?;
        let mut row = Map::new();
        row.insert("index".into(), json!(rec.index));
        row.insert("class".into(), json!(class));
        row.insert("class_name".into(), class_name);
        row.insert("offset_units".into(), json!(rec.off));
        row.insert("length_units".into(), json!(rec.len));
        row.insert("length_bytes".into(), json!(rec.byte_len()));
        row.insert("checksum".into(), json!(hex(&rec.checksum)));
        row.insert(
            "tag".into(),
            json!(rec.tag.map(|t| hex(&t)).unwrap_or_default()),
        );
        row.insert(
            "wrapped_key".into(),
            json!(rec.wrapped.map(|w| hex(&w)).unwrap_or_default()),
        );
        row.insert("raw".into(), json!(hex(&rec.raw)));
        row.insert("ciphertext".into(), encode_blob(ct));
        row.insert("sealed".into(), json!(is_sealed));
        if is_sealed {
            sealed_count += 1;
        } else {
            // Its ciphertext is here because THIS file is the complete
            // byte-level transcription -- but it needs no drive to open, so the
            // readable plaintext lives in core and the row says where.
            row.insert(
                "plaintext_in".into(),
                json!("openldb-core.json :: dictionaries"),
            );
        }
        records.push(Value::Object(row));
    }

    let last_blob_end = sdf
        .records
        .iter()
        .map(|r| r.byte_off() + r.byte_len())
        .max()
        .ok_or_else(|| SdfError::Build("the container has no records".into()))?;
    let trailer = raw.get(last_blob_end..).ok_or_else(|| {
        SdfError::Build(format!(
            "records end at byte {last_blob_end}, past the {}-byte container",
            raw.len()
        ))
    })?;

    fill(&mut doc, FILE, "provenance.source", json!(source_name))?;
    fill(
        &mut doc,
        FILE,
        "provenance.source_sha256",
        json!(hex(&Sha256::digest(raw))),
    )?;
    fill(
        &mut doc,
        FILE,
        "provenance.sdf_version",
        json!(format!("0x{:04x}", sdf.version)),
    )?;
    fill(&mut doc, FILE, "provenance.records", json!(records.len()))?;
    fill(
        &mut doc,
        FILE,
        "provenance.sealed_records",
        json!(sealed_count),
    )?;
    fill(
        &mut doc,
        FILE,
        "provenance.open_records",
        json!(records.len() - sealed_count),
    )?;
    fill(
        &mut doc,
        FILE,
        "provenance.byte_complete_note",
        json!(format!(
            "every byte of the source container is recoverable from this file: the \
             16-byte header, the 48-byte table rows, all {} blob ciphertexts and the \
             trailer. `openldb.py rebuild` reproduces the original file and its sha256.",
            records.len()
        )),
    )?;

    fill(
        &mut doc,
        FILE,
        "container_header.raw",
        json!(hex(&raw[..0x10])),
    )?;

    let root = &sdf.root;
    let root_ct = blob_bytes(raw, root)?;
    fill(&mut doc, FILE, "root_descriptor.raw", json!(hex(&root.raw)))?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.ciphertext",
        encode_blob(root_ct),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.class",
        json!(format!("0x{:03x}", root.key())),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.offset_units",
        json!(root.off),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.length_units",
        json!(root.len),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.length_bytes",
        json!(root.byte_len()),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_descriptor.checksum",
        json!(hex(&root.checksum)),
    )?;

    fill(&mut doc, FILE, "trailer.data", encode_blob(trailer))?;
    fill(&mut doc, FILE, "records", Value::Array(records))?;

    assert_filled(&doc, FILE)?;
    Ok(technical_only(&doc))
}

/// A record's ciphertext, or an error if the table points past the file: the
/// parser does not check extents, and a truncated container must not panic.
fn blob_bytes<'a>(raw: &'a [u8], rec: &ldb_openldb::Record) -> Result<&'a [u8], SdfError> {
    raw.get(rec.byte_off()..rec.byte_off() + rec.byte_len())
        .ok_or_else(|| {
            SdfError::Build(format!(
                "record #{}: blob at {}+{} runs past the {}-byte container",
                rec.index,
                rec.byte_off(),
                rec.byte_len(),
                raw.len()
            ))
        })
}
