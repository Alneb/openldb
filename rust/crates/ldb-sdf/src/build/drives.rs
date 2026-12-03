//! `openldb-drives.json` -- the drives we have actually opened.
//!
//! Ported from `openldb.py:1856-2110` (`build_drives`, `_wire_sequences`).
//!
//! **The one file that grows.** It is an overlay, not a replacement: a record
//! unsealed here stays in `openldb-sealed.json` as ciphertext, so any reader can
//! redo the decryption and check it against the sealed SHA-1.

use std::collections::HashMap;
use std::path::Path;

use ldb_evm1::{
    CodegenContext, CodegenError, MemoryItemStore, NullHostServices, SubContext, SubContextAdapter,
    VmHost,
};
use ldb_libredrive::{find_microcode_write, record_entry_points, seed_to_tag, unseal_for_salt};
use ldb_openldb::{Sdf, ROOT_KEY};
use ldb_scsi::{
    unhex, Drive, DriveIdentity, DryRunDrive, Exchange, RecordingDrive, ScsiRequest, ScsiResult,
    SyntheticDrive, Transferred,
};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};

use super::{assert_filled, fill, parse_template};
use crate::blob::{encode_blob, hex, latin1, to_latin1};
use crate::despecify::technical_only;
use crate::SdfError;

const FILE: &str = "drives-template.json";
const TEMPLATE: &str = include_str!("../../knowledge/drives-template.json");
const PROSE: &str = include_str!("../../knowledge/drives-prose.json");
const CORE_TEMPLATE: &str = include_str!("../../knowledge/core-template.json");

/// The microcode-window read (READ BUFFER `0xB0` at `0xE20`). Read-only.
///
/// # This lives in the BUILDER, deliberately, and not in `ldb-libredrive`
///
/// It is a Renesas-family CDB. The runtime crate's one rule is that host code
/// never sends a family-specific command -- the record emits its own family's
/// question. This constant is not a command this project sends: it is a value
/// **written into the dataset** as documentation of what the capture shows
/// makemkvcon doing between vendor transactions. Keeping it here makes it
/// impossible to reach from the runtime path by accident.
const WINDOW_READ_CDB: &str = "3c02b0000e2000001000";

pub fn build_drives(sdf: &Sdf, drives_dir: &Path) -> Result<Value, SdfError> {
    let mut doc = parse_template(FILE, TEMPLATE)?;
    let prose: Map<String, Value> =
        serde_json::from_str(PROSE).map_err(|e| SdfError::Template {
            file: "drives-prose.json",
            problem: format!("is not valid JSON: {e}"),
        })?;
    let p = |k: &str| -> Value {
        prose
            .get(k)
            .cloned()
            .unwrap_or(Value::String(String::new()))
    };
    let core: Value = parse_template("core-template.json", CORE_TEMPLATE)?;
    let classes = core.get("record_classes").cloned().unwrap_or(Value::Null);

    let mut folders: Vec<String> = std::fs::read_dir(drives_dir)
        .map_err(|source| SdfError::Io {
            path: drives_dir.to_path_buf(),
            source,
        })?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // Sorted, because the file must be byte-stable across machines and
    // `read_dir` order is the filesystem's business, not ours.
    folders.sort();

    let mut drives = Vec::new();
    for slug in folders {
        let folder = drives_dir.join(&slug);
        if !folder.is_dir() || !folder.join("identity.json").exists() {
            continue;
        }
        drives.push(one_drive(sdf, &slug, &folder, &classes, &p)?);
    }

    fill(&mut doc, FILE, "provenance.drives", json!(drives.len()))?;
    fill(&mut doc, FILE, "drives", Value::Array(drives))?;
    assert_filled(&doc, FILE)?;
    Ok(technical_only(&doc))
}

fn read_json(path: &Path) -> Result<Value, SdfError> {
    let text = std::fs::read_to_string(path).map_err(|source| SdfError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&text)?)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, SdfError> {
    std::fs::read(path).map_err(|source| SdfError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn sorted_names(dir: &Path) -> Result<Vec<String>, SdfError> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|source| SdfError::Io {
            path: dir.to_path_buf(),
            source,
        })?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Ok(names)
}

fn one_drive(
    sdf: &Sdf,
    slug: &str,
    folder: &Path,
    classes: &Value,
    p: &dyn Fn(&str) -> Value,
) -> Result<Value, SdfError> {
    let identity = read_json(&folder.join("identity.json"))?;
    let mut entry = Map::new();
    entry.insert("slug".into(), json!(slug));
    entry.insert("identity".into(), identity.clone());

    // -- the name salt -------------------------------------------------------
    let auto_path = folder.join("autodetect.txt");
    let salt: Option<Vec<u8>> = if auto_path.exists() {
        let text = std::fs::read_to_string(&auto_path).map_err(|source| SdfError::Io {
            path: auto_path.clone(),
            source,
        })?;
        let trimmed = text.trim().to_string();
        entry.insert("autodetect_string".into(), json!(trimmed));
        entry.insert("autodetect_note".into(), p("autodetect_note"));
        Some(to_latin1(&trimmed))
    } else {
        None
    };

    // -- seeds: let a reader re-derive the tag and the key instead of trusting
    //    ours, so the whole chain becomes reproducible ------------------------
    let mut seeds = Map::new();
    let mut keymask_by_type: std::collections::BTreeMap<u16, [u8; 16]> = Default::default();
    for name in sorted_names(folder)? {
        let Some(k) = parse_seed_name(&name) else {
            continue;
        };
        let seed = read_bytes(&folder.join(&name))?;
        let (tag, keymask) =
            seed_to_tag(&seed).map_err(|e| SdfError::Build(format!("{name}: {e}")))?;
        keymask_by_type.insert(k, keymask);
        seeds.insert(
            format!("0x{k:03x}"),
            json!({ "seed": encode_blob(&seed), "tag": hex(&tag), "keymask": hex(&keymask) }),
        );
    }
    if !seeds.is_empty() {
        entry.insert("seeds".into(), Value::Object(seeds));
    }

    // -- the SECOND way in: straight from the name salt, with no seed at all --
    //
    // That is how the type-3 drive tool is reached, and it is why "the type-3
    // seed is empty" was never the obstacle it looked like.
    let hits = salt
        .as_ref()
        .map(|s| unseal_for_salt(sdf, s))
        .unwrap_or_default();
    let mut by_salt: std::collections::BTreeMap<i32, usize> = Default::default();
    for (i, h) in hits.iter().enumerate() {
        by_salt.insert(h.index, i);
    }
    if !by_salt.is_empty() {
        let mut recs = Map::new();
        for (index, &i) in &by_salt {
            let h = &hits[i];
            recs.insert(
                index.to_string(),
                json!({ "user_name": h.user_name, "salt_prefix": latin1(&h.salt_prefix) }),
            );
        }
        entry.insert(
            "name_addressed".into(),
            json!({ "rule": p("name_addressed_rule"), "records": Value::Object(recs) }),
        );
    }

    // -- the records themselves ----------------------------------------------
    let recdir = folder.join("records");
    let recnames = if recdir.is_dir() {
        sorted_names(&recdir)?
    } else {
        Vec::new()
    };

    let mut records = Vec::new();
    for name in &recnames {
        let Some((index, klass)) = parse_record_name(name) else {
            continue;
        };
        let payload = read_bytes(&recdir.join(name))?;
        let rec = sdf.records.iter().find(|r| r.index == index);

        let mut item = Map::new();
        item.insert("index".into(), json!(index));
        item.insert("class".into(), json!(format!("0x{klass:03x}")));
        item.insert(
            "class_name".into(),
            classes
                .get(format!("0x{klass:03x}"))
                .and_then(|c| c.get("name"))
                .cloned()
                .unwrap_or(Value::String(String::new())),
        );
        item.insert("payload_length".into(), json!(payload.len()));
        item.insert(
            "entry_points".into(),
            json!(record_entry_points(&payload)
                .iter()
                .map(|i| format!("0x{i:03x}"))
                .collect::<Vec<_>>()),
        );
        item.insert("payload".into(), encode_blob(&payload));

        // Re-derive the AES key whenever the matching seed was captured; then
        // the plaintext below is a CONSEQUENCE of the sealed file, not an
        // assertion we make about it.
        let mut aes: Option<[u8; 16]> = None;
        let mut how = String::new();
        if let (Some(keymask), Some(rec)) = (keymask_by_type.get(&klass), rec) {
            if let Some(wrapped) = rec.wrapped {
                if let Ok(k) = Sdf::unwrap_key(&wrapped, keymask) {
                    aes = Some(k);
                    how = format!("the captured type-{klass} seed");
                }
            }
        }
        if aes.is_none() {
            if let Some(&i) = by_salt.get(&index) {
                let h = &hits[i];
                aes = Some(h.aes_key);
                how = format!(
                    "the name salt directly (user_name={}, prefix={})",
                    py_repr(&h.user_name),
                    py_repr(&latin1(&h.salt_prefix))
                );
            }
        }

        match (aes, rec) {
            (Some(key), Some(rec)) => {
                item.insert("aes_key".into(), json!(hex(&key)));
                item.insert("addressed_by".into(), json!(how));
                let pt = sdf.decrypt(rec, &key)?;
                let digest = Sha1::digest(&pt);
                item.insert(
                    "plaintext_sha1_8".into(),
                    json!(hex(&digest)[..16].to_string()),
                );
                item.insert(
                    "matches_sealed_checksum".into(),
                    json!(digest[..8] == rec.checksum),
                );
                item.insert(
                    "provenance".into(),
                    json!(format!(
                        "re-derived here from the sealed ciphertext and {how}: this payload \
                         is a consequence of openldb-sealed.json, not a claim about it"
                    )),
                );
            }
            _ => {
                // Be loud about it rather than letting an unchecked payload sit
                // in the dataset looking exactly like a checked one.
                item.insert("matches_sealed_checksum".into(), Value::Null);
                item.insert(
                    "provenance".into(),
                    json!(
                        "recovered from the live drive; the name that addresses this record \
                         is not known yet, so its AES key could not be re-derived and this \
                         payload is TAKEN ON TRUST -- see docs/libredrive/OPENLDB-PROVENANCE.md"
                    ),
                );
            }
        }
        records.push(Value::Object(item));
    }
    entry.insert("records".into(), Value::Array(records.clone()));

    if let Some(seq) = wire_sequences(sdf, &identity, &records, p, folder)? {
        entry.insert("wire_sequences".into(), seq);
    }
    Ok(Value::Object(entry))
}

/// `seed_key005.bin` -> `5`.
fn parse_seed_name(name: &str) -> Option<u16> {
    let digits = name.strip_prefix("seed_key")?.strip_suffix(".bin")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `rec1012_key5.bin` -> `(1012, 5)`.
fn parse_record_name(name: &str) -> Option<(i32, u16)> {
    let body = name.strip_prefix("rec")?.strip_suffix(".bin")?;
    let (index, klass) = body.split_once("_key")?;
    if index.is_empty() || klass.is_empty() {
        return None;
    }
    if !index.bytes().all(|b| b.is_ascii_digit()) || !klass.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((index.parse().ok()?, klass.parse().ok()?))
}

/// Python's `repr()` of a string, which is what the `!r` in the provenance
/// f-string produces: single quotes, unless the value contains one and no
/// double quote.
fn py_repr(s: &str) -> String {
    if s.contains('\'') && !s.contains('"') {
        format!("\"{s}\"")
    } else {
        format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

/// The bytes that actually cross the bus, recovered **offline**.
///
/// A record is a *program*, and a program is only useful to a reader who can run
/// it. Storing the program alone would mean every consumer needs an ARM
/// interpreter before it can send a single command -- so the dataset also
/// carries what the program EMITS, run out here under a synthetic drive with
/// every write intercepted.
///
/// The programs stay in `records[].payload`, because the emitted sequence is a
/// snapshot of one path and the program is the general case. Both belong in the
/// file, and each says which it is.
fn wire_sequences(
    sdf: &Sdf,
    identity: &Value,
    records: &[Value],
    p: &dyn Fn(&str) -> Value,
    folder: &Path,
) -> Result<Option<Value>, SdfError> {
    // Only a drive whose records include the unlock class has one.
    let Some(unlock_rec) = records.iter().find(|r| r["class"] == "0x005") else {
        return Ok(None);
    };
    // The one blob decoder (length + SHA-1 verified), shared with every reader.
    let payload = ldb_openldb::decode_blob(&unlock_rec["payload"])?;
    let record_index = unlock_rec["index"].clone();

    let ident = DriveIdentity::from_json(identity);
    let (root, _) = sdf.get(&sdf.root, &ROOT_KEY)?;
    let mut ident_ctx = CodegenContext::new(root);

    let mut out = Map::new();
    out.insert("source_kind".into(), p("wire_source_kind"));
    out.insert("produced_by".into(), p("wire_produced_by"));
    out.insert("note".into(), p("wire_note"));
    out.insert("safety".into(), p("wire_safety"));
    out.insert(
        "settle".into(),
        json!({ "cdb": WINDOW_READ_CDB, "data_in_len": 4096, "why": p("wire_settle_why") }),
    );

    // -- the unlock upload ---------------------------------------------------
    let mut drive = SyntheticDrive::new(ident.clone());
    let mut inspected = 0usize;
    match find_microcode_write(&payload, &mut ident_ctx, &mut drive, &mut inspected) {
        Some(w) => out.insert(
            "unlock".into(),
            json!({
                "record": record_index,
                "entry": format!("0x{:03x}", w.entry),
                "cdb": hex(&w.cdb),
                "recognised_by": w.why,
                "data_out": encode_blob(&w.data_out),
            }),
        ),
        None => out.insert(
            "unlock".into(),
            json!({ "unavailable": "no entry point uploads enable microcode" }),
        ),
    };

    // -- the follow-up write when the upload is refused ----------------------
    //
    // On every real drive the MODE SELECT(10) microcode upload comes back
    // non-GOOD, and only THEN does entry 0x001 emit its 16-byte WRITE BUFFER.
    // The synthetic drive above answers GOOD, so it never reaches that branch.
    // Run the record against the drive's own committed capture instead: the
    // capture answers the reads and refuses the upload exactly as the drive
    // did, and the emitted write is recorded, never sent.
    //
    // Ported from `explain_unlock_write.py` and `openldb.py`'s second pass.
    match unlock_follow_up_write(&payload, folder) {
        Ok((cdb, data)) => {
            let literal = data.len() == 16
                && payload.get(RECORD_LITERAL_OFFSET..RECORD_LITERAL_OFFSET + 16)
                    == Some(data.as_slice());
            out.insert(
                "unlock_write".into(),
                json!({
                    "cdb": hex(&cdb),
                    "data_out": encode_blob(&data),
                    "why": if literal { WRITE_MATCHES_WHY } else { WRITE_DIFFERS_WHY },
                    "matches_record_literal": literal,
                }),
            );
        }
        Err(why) => {
            out.insert("unlock_write".into(), json!({ "unavailable": why }));
        }
    };

    // -- every entry point, run offline once ---------------------------------
    //
    // So codes like 0xFF06C005 are DATA with a measurement behind them, instead
    // of a constant in somebody's comment.
    let mut probe = Vec::new();
    for eid in record_entry_points(&payload) {
        let mut synth = SyntheticDrive::new(ident.clone());
        let mut rec_drive = DryRunDrive::new(&mut synth).silent();
        let mut ctx = CodegenContext::new(payload.clone());
        let mut ident_services = NullHostServices;
        let mut services = MemoryItemStore::new();
        let mut sub = SubContextAdapter::new(&mut ident_ctx, &mut ident_services);
        let result = {
            let mut host = VmHost {
                drive: &mut rec_drive,
                services: &mut services,
                sub_context: Some(&mut sub),
                trace: None,
            };
            match ctx.get(eid, &[], 0x4000, &mut host) {
                Ok(n) => format!("produced {} bytes", n.len()),
                Err(e) => format!("declined 0x{:08X}", e.code),
            }
        };
        let wrote = !rec_drive.intercepted.is_empty();
        probe.push(json!({ "entry": format!("0x{eid:03x}"), "result": result, "wrote": wrote }));
    }
    if !probe.is_empty() {
        out.insert(
            "entry_probe".into(),
            json!({ "note": p("wire_entry_probe_note"), "entries": Value::Array(probe) }),
        );
    }

    // No `read_vid` CDB dump here (removed, session-021). The Volume ID sequence
    // is whatever the record's entry 0x002 emits when it is RUN, and recording
    // one drive's emission as data invites a reader to replay it at a drive it
    // was never measured on. `entry_probe` stays because it is a property of the
    // RECORD -- which entries exist and which would write -- rather than a
    // command sequence to send.
    Ok(Some(Value::Object(out)))
}

// ---------------------------------------------------------------------------
// The second pass: run entry 0x001 with its microcode upload REFUSED
// ---------------------------------------------------------------------------

/// The upload CDB the record sends first. Every real drive refused it.
const MODE_SELECT_10: [u8; 2] = [0x55, 0x10];
/// The entry that uploads enable microcode.
const UNLOCK_ENTRY: u32 = 0x001;
/// WRITE BUFFER (`0x3B`) at window `0xE20`, 16 bytes: the record's follow-up
/// write when the upload is refused.
///
/// Matched in full, never by opcode. The record emits other vendor `0x3B`s and
/// the first one in the transcript is not necessarily this write;
/// `explain_unlock_write.run_enable` selects window writes with
/// `c == WINDOW_WRITE`, and `openldb.py` derives `unlock_write` from that.
const WINDOW_WRITE_CDB: &str = "3b02b0000e2000001000";
/// The 16 bytes the record carries, big-endian (docs/libredrive/UNLOCK.md).
const RECORD_LITERAL_OFFSET: usize = 0x224a;
/// Where `makemkvcon-sgio-nonread.log` lives under a drive's directory.
const CAPTURE_LOG: &str = "capture/makemkvcon-sgio-nonread.log";
/// The refusal makemkvcon itself got: 5/26/00, parameter list byte 9.
const SENSE_CAPTURED_HEX: &str = "700005000000000e0000000026000080000900000000";

const WRITE_MATCHES_WHY: &str = "the record's follow-up write, emitted only when the microcode \
upload is refused -- derived offline against the drive's committed capture, byte-identical to \
the literal the record carries at offset 0x224a";

const WRITE_DIFFERS_WHY: &str = "derived offline against the drive's committed capture; NOT the \
16-byte literal at 0x224a -- inspect before trusting";

/// Python's `f"{type(exc).__name__}: {exc}"` for a failed `open(path)`.
///
/// [`captured_replies`] feeds this straight into `unlock_write.unavailable`, and
/// the reference builder records
/// `FileNotFoundError: [Errno 2] No such file or directory: '<path>'` there.
/// Without the errno text and the path, `--check-against` would stop being
/// byte-identical on a drive whose capture is absent -- a case the current
/// dataset does not contain, so only an exact port keeps it correct later.
fn python_open_error(err: &std::io::Error, path: &Path) -> String {
    let Some(errno) = err.raw_os_error() else {
        // Not UTF-8 is the one non-OS failure `read_to_string` produces; Python
        // raises `UnicodeDecodeError` for it when the text is iterated.
        return format!("UnicodeDecodeError: {err}");
    };
    let class = match errno {
        1 | 13 => "PermissionError",
        2 => "FileNotFoundError",
        17 => "FileExistsError",
        20 => "NotADirectoryError",
        21 => "IsADirectoryError",
        _ => "OSError",
    };
    let rendered = err.to_string();
    let suffix = format!(" (os error {errno})");
    let detail = rendered.strip_suffix(&suffix).unwrap_or(&rendered);
    format!(
        "{class}: [Errno {errno}] {detail}: {}",
        py_repr(&path.display().to_string())
    )
}

/// `bytes.fromhex()`, including the two `ValueError` messages Python raises.
///
/// `captured_replies()` in `explain_unlock_write.py:34` parses every reply with
/// `bytes.fromhex`, and a malformed trace reaches `unlock_write.unavailable` as
/// `ValueError: {exc}` -- no path in the message.
fn python_fromhex(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = Vec::with_capacity(text.len());
    for (at, byte) in text.bytes().enumerate() {
        if byte.is_ascii_whitespace() || byte == 0x0b {
            continue;
        }
        if !byte.is_ascii_hexdigit() {
            return Err(format!(
                "non-hexadecimal number found in fromhex() arg at position {at}"
            ));
        }
        digits.push(byte);
    }
    if digits.len() % 2 != 0 {
        return Err("fromhex() arg must contain an even number of hexadecimal digits".into());
    }
    Ok(digits
        .chunks_exact(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("vetted hex digit");
            let lo = (pair[1] as char).to_digit(16).expect("vetted hex digit");
            ((hi << 4) | lo) as u8
        })
        .collect())
}

/// First `data_in` the real drive gave for each CDB in the sg trace.
///
/// `captured_replies()` in `explain_unlock_write.py:34`: the trace prints one
/// `cdb[N]: hex` line followed by its `data_in[N]: hex`; first reply wins.
fn captured_replies(path: &Path) -> Result<HashMap<String, Vec<u8>>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| python_open_error(&e, path))?;
    let mut out: HashMap<String, Vec<u8>> = HashMap::new();
    let mut cdb: Option<String> = None;
    for line in text.lines() {
        let line = line.trim_start();
        if let Some(rest) = line.strip_prefix("cdb[") {
            if let Some((_, hex)) = rest.split_once("]: ") {
                cdb = Some(hex.trim().to_ascii_lowercase());
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("data_in[") {
            if let (Some((_, hex)), Some(key)) = (rest.split_once("]: "), cdb.as_ref()) {
                // Python checks `cdb not in out` BEFORE parsing, so a malformed
                // duplicate reply is ignored rather than raised.
                if !out.contains_key(key) {
                    let bytes =
                        python_fromhex(hex.trim()).map_err(|e| format!("ValueError: {e}"))?;
                    out.insert(key.clone(), bytes);
                }
            }
        }
    }
    Ok(out)
}

/// Answers reads from a committed capture; refuses the microcode upload.
///
/// `FakePioneer` in `explain_unlock_write.py:55`: reads are served from the
/// capture (zero-padded or truncated to the requested length), every data-OUT
/// command is accepted synthetically, and MODE SELECT(10) returns the captured
/// CHECK CONDITION. It is **not real** — the WRITE BUFFER it accepts is dropped
/// on the floor; the point is to record what the record emitted.
struct CaptureDrive {
    replies: HashMap<String, Vec<u8>>,
}

impl Drive for CaptureDrive {
    fn name(&self) -> String {
        "capture".into()
    }
    fn is_real(&self) -> bool {
        false
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        if req.cdb.starts_with(&MODE_SELECT_10) {
            return ScsiResult::new(
                0,
                2,
                Vec::new(),
                unhex(SENSE_CAPTURED_HEX).unwrap_or_default(),
                Transferred::None,
                "synthetic upload verdict",
            );
        }
        if !req.data_out.is_empty() || req.data_in_len == 0 {
            return ScsiResult::new(
                0,
                0,
                Vec::new(),
                Vec::new(),
                Transferred::None,
                "synthetic: accepted",
            );
        }
        let mut data = self
            .replies
            .get(&hex(&req.cdb))
            .cloned()
            .unwrap_or_default();
        data.resize(req.data_in_len, 0);
        let len = data.len();
        ScsiResult::new(
            0,
            0,
            data,
            Vec::new(),
            Transferred::In(len),
            "captured reply (or override)",
        )
    }
}

/// The record's sub-context with no licence: every question is declined.
///
/// `KeyService(None)` in `explain_unlock_write.py:74`. Non-silent on purpose:
/// the record takes its refusal path, and the write under measurement is sent
/// for *any* non-GOOD upload regardless of what the key service would answer.
struct DecliningKeyService;

impl SubContext for DecliningKeyService {
    fn get(
        &mut self,
        _ident: u32,
        _in_buf: &[u8],
        _out_cap: usize,
        _drive: &mut dyn Drive,
    ) -> Result<Vec<u8>, CodegenError> {
        Err(CodegenError::new(0x8FBABABA, "key service declined"))
    }
}

/// The record's follow-up window write in a completed run, if it made one.
///
/// Exact CDB, not the `3b` opcode prefix: the record emits several vendor
/// `0x3B`s and an earlier one may not even carry data out. Python's
/// `run_enable` collects `words` by `c == WINDOW_WRITE`, so this is the same
/// selection -- and the reason a first-`3b` match is wrong.
fn window_write(exchanges: &[Exchange]) -> Option<&Exchange> {
    exchanges.iter().find(|x| x.cdb == WINDOW_WRITE_CDB)
}

/// Run entry 0x001 against the drive's own capture and return the first
/// WRITE BUFFER it emitted: `(cdb, data_out)`.
///
/// The upload is refused and reads are answered from the capture, exactly as
/// `run_enable(payload, None, drive_dir=folder)` does in Python. Nothing here
/// touches hardware: the backend is a fake built from committed bytes.
fn unlock_follow_up_write(payload: &[u8], folder: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let replies = captured_replies(&folder.join(CAPTURE_LOG))?;
    let mut recorder = RecordingDrive::new(CaptureDrive { replies });
    let mut ctx = CodegenContext::new(payload.to_vec());
    let mut services = NullHostServices;
    let mut sub = DecliningKeyService;
    let end = {
        let mut host = VmHost {
            drive: &mut recorder,
            services: &mut services,
            sub_context: Some(&mut sub),
            trace: None,
        };
        match ctx.get(UNLOCK_ENTRY, &[], 0x4000, &mut host) {
            Ok(_) => "completed".to_string(),
            Err(e) => e.to_string(),
        }
    };
    let Some(write) = window_write(&recorder.exchanges) else {
        return Err(format!(
            "RuntimeError: no WRITE BUFFER emitted (entry ended: {end})"
        ));
    };
    let cdb = unhex(&write.cdb).map_err(|e| format!("ValueError: {e}"))?;
    let data = unhex(&write.data_out).map_err(|e| format!("ValueError: {e}"))?;
    Ok((cdb, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(cdb: &str, data_out: &str) -> Exchange {
        Exchange {
            cdb: cdb.to_string(),
            timeout_s: 0,
            data_out: data_out.to_string(),
            data_in_len: 0,
            ret: 0,
            status: 0,
            data_in: String::new(),
            sense: String::new(),
            explanation: String::new(),
        }
    }

    #[test]
    fn an_earlier_3b_is_not_taken_for_the_window_write() {
        // A vendor WRITE BUFFER 0x3B that is not the 0xE20 window write comes
        // first and carries no payload. Selecting by opcode would report it --
        // and `unlock_write` would claim a write that was never made.
        let exchanges = [
            exchange("3b0a0000000000001000", ""),
            exchange(WINDOW_WRITE_CDB, "00a103ce005b76da005b7702005b768a"),
        ];
        let picked = window_write(&exchanges).expect("the window write is present");
        assert_eq!(picked.cdb, WINDOW_WRITE_CDB);
        assert_eq!(picked.data_out, "00a103ce005b76da005b7702005b768a");

        // Only the decoy: the caller reports `unavailable`, never this write.
        assert!(window_write(&exchanges[..1]).is_none());
    }
}
