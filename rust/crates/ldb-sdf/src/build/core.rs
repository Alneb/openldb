//! `openldb-core.json` -- everything decrypted, understood, and
//! drive-independent.
//!
//! Ported from `openldb.py:1506-1710` (`build_core`).

use ldb_evm1::iter_tlv;
use ldb_libredrive::{ENUMERATION_PROLOGUE, SDF_USER_NAMES};
use ldb_openldb::{OpenLdbError, Sdf, ROOT_KEY};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

use super::{assert_filled, fill, parse_template};
use crate::blob::{encode_blob, hex, parse_drive_report, text_preview};
use crate::despecify::technical_only;
use crate::SdfError;

const FILE: &str = "core-template.json";
const TEMPLATE: &str = include_str!("../../knowledge/core-template.json");
const PROSE: &str = include_str!("../../knowledge/core-prose.json");

/// File 1: everything decrypted, understood, and drive-independent.
///
/// `source_name` is what goes in `provenance.source` -- the container's file
/// name, exactly as `os.path.basename` gives it.
///
/// `data_root` is the caller's `data` directory -- Python's `paths.DATA` --
/// under which the untracked private corpus lives at
/// `private/disc-keys/vectors.txt`. The caller names it explicitly (the
/// container's checkout, or a configuration root); this builder never guesses
/// one from the process working directory. `None`, or a root with no corpus,
/// emits the public zero placeholders.
pub fn build_core(
    sdf: &Sdf,
    raw: &[u8],
    source_name: &str,
    data_root: Option<&Path>,
) -> Result<Value, SdfError> {
    let mut doc = parse_template(FILE, TEMPLATE)?;
    apply_private_constants(&mut doc, data_root)?;
    let prose: Map<String, Value> =
        serde_json::from_str(PROSE).map_err(|e| SdfError::Template {
            file: "core-prose.json",
            problem: format!("is not valid JSON: {e}"),
        })?;
    let prose_str = |k: &str| -> Value {
        prose
            .get(k)
            .cloned()
            .unwrap_or(Value::String(String::new()))
    };

    // -- provenance ---------------------------------------------------------
    fill(&mut doc, FILE, "provenance.source", json!(source_name))?;
    fill(
        &mut doc,
        FILE,
        "provenance.source_sha256",
        json!(hex(&Sha256::digest(raw))),
    )?;
    fill(&mut doc, FILE, "provenance.source_bytes", json!(raw.len()))?;
    fill(
        &mut doc,
        FILE,
        "provenance.sdf_version",
        json!(format!("0x{:04x}", sdf.version)),
    )?;
    fill(&mut doc, FILE, "provenance.record_count", json!(sdf.count))?;
    fill(
        &mut doc,
        FILE,
        "provenance.record_key_histogram",
        histogram(sdf),
    )?;

    // -- the container constants, from the PARSER, never a hand copy ---------
    fill(&mut doc, FILE, "container.iv", json!(hex(&ldb_openldb::IV)))?;
    fill(&mut doc, FILE, "container.root_key", json!(hex(&ROOT_KEY)))?;
    fill(
        &mut doc,
        FILE,
        "container.addressing.user_names",
        json!(SDF_USER_NAMES.iter().collect::<Vec<_>>()),
    )?;

    // -- the root index, decrypted ------------------------------------------
    let (root_pt, root_how) = sdf.get(&sdf.root, &ROOT_KEY)?;
    let (directory, code_sections) = walk_root(&root_pt, &prose_str("code_section_meaning"));
    fill(
        &mut doc,
        FILE,
        "root_index.encoding_in_container",
        json!(root_how.describe()),
    )?;
    fill(&mut doc, FILE, "root_index.length", json!(root_pt.len()))?;
    fill(
        &mut doc,
        FILE,
        "root_index.directory",
        Value::Array(directory),
    )?;
    fill(
        &mut doc,
        FILE,
        "root_index.code_sections",
        Value::Array(code_sections),
    )?;
    fill(&mut doc, FILE, "root_index.image", encode_blob(&root_pt))?;

    // -- the six preset dictionaries, decrypted ------------------------------
    fill(
        &mut doc,
        FILE,
        "dictionaries",
        dictionaries(sdf, &prose_str("dictionary_note"))?,
    )?;

    // -- the enumeration prologue, as data -----------------------------------
    let commands: Vec<Value> = ENUMERATION_PROLOGUE
        .iter()
        .map(|(cdb, want)| json!({ "cdb": cdb, "allocation_length": want, "name": cdb_name(cdb) }))
        .collect();
    fill(
        &mut doc,
        FILE,
        "host_behaviour.enumeration_prologue.commands",
        Value::Array(commands),
    )?;

    fill(
        &mut doc,
        FILE,
        "safety_partition.read_only_types",
        json!(ldb_libredrive::READ_ONLY_TYPES),
    )?;
    fill(
        &mut doc,
        FILE,
        "safety_partition.drive_writing_types",
        json!(ldb_libredrive::DRIVE_WRITING_TYPES),
    )?;

    assert_filled(&doc, FILE)?;
    // ONE gate, at emit time: no section can carry project metadata into the
    // dataset, whatever its literal happens to say. Idempotent, so running it
    // over an already-stripped template is a no-op.
    Ok(technical_only(&doc))
}

/// The record constants the tracked template leaves at zero.
///
/// A microcode XOR fallback key, two fragments of captured MODE SELECT
/// payloads and one disc Volume ID are real measured constants, not public
/// documentation. They live in the **untracked**
/// `data/private/disc-keys/vectors.txt` (`openldb.py` reads the same file, so
/// the two builders stay byte-identical). The file is addressed relative to
/// the caller's `data` root, never by walking up from the process working
/// directory. Absent it, the builder emits the public zero placeholder;
/// present but with a missing or malformed value is an error, never a silent
/// fallback to zeros.
fn private_constants(
    data_root: Option<&Path>,
) -> Result<Option<HashMap<String, String>>, SdfError> {
    const REL: &str = "private/disc-keys/vectors.txt";
    let Some(root) = data_root else {
        return Ok(None);
    };
    let path = root.join(REL);
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|source| SdfError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(Some(parse_private_vectors(&text)))
}

/// The `name = value` grammar of `_capture_constants` in `openldb.py`.
///
/// `#` starts a comment **anywhere** on the line (`line.split("#", 1)[0]`), so
/// trailing comments must be stripped before the value is validated -- a
/// value with a comment glued to it would otherwise read as malformed hex. A
/// later assignment of the same name wins, as Python's `seen[name] = value`
/// does.
fn parse_private_vectors(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        map.insert(name.trim().to_string(), value.trim().to_string());
    }
    map
}

fn set_slot(doc: &mut Value, path: &str, value: Value) -> Result<(), SdfError> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut node = doc;
    for p in &parts[..parts.len() - 1] {
        node = node.get_mut(*p).ok_or_else(|| SdfError::Template {
            file: FILE,
            problem: format!("path {path:?} does not exist (stopped at {p:?})"),
        })?;
    }
    let last = parts[parts.len() - 1];
    *node.get_mut(last).ok_or_else(|| SdfError::Template {
        file: FILE,
        problem: format!("path {path:?} does not exist"),
    })? = value;
    Ok(())
}

fn apply_private_constants(doc: &mut Value, data_root: Option<&Path>) -> Result<(), SdfError> {
    let Some(c) = private_constants(data_root)? else {
        return Ok(());
    };
    let field = |name: &str, n: usize| -> Result<String, SdfError> {
        c.get(name)
            .filter(|s| {
                s.len() == n
                    && s.bytes().all(|b| b.is_ascii_hexdigit())
                    && !s.bytes().any(|b| b.is_ascii_uppercase())
            })
            .cloned()
            .ok_or_else(|| SdfError::Template {
                file: FILE,
                problem: format!(
                    "private vector {name:?} is missing or is not {n} lowercase hexadecimal \
                     digits; fix data/private/disc-keys/vectors.txt"
                ),
            })
    };
    let fallback = field("mask.fallback_key", 32)?;
    let blob_1248 = field("mask.wire_1248", 32)?;
    let blob_1904 = field("mask.wire_1904", 32)?;
    let vid = field("resurrection.vid", 32)?;
    let request = field("mask.request", 40)?;
    let locked = field("window.locked", 32)?;
    set_slot(
        doc,
        "host_behaviour.mask_splice.fallback_key",
        json!(fallback),
    )?;
    set_slot(
        doc,
        "host_behaviour.mask_splice.reproduced.blob_1248_at_512",
        json!(blob_1248),
    )?;
    set_slot(
        doc,
        "host_behaviour.mask_splice.reproduced.blob_1904_at_512",
        json!(blob_1904),
    )?;
    // The VID is embedded in one sentence, not a slot of its own.
    let path = "host_behaviour.entry_map.entries.0x002.measured";
    let slot = doc
        .get_mut("host_behaviour")
        .and_then(|v| v.get_mut("entry_map"))
        .and_then(|v| v.get_mut("entries"))
        .and_then(|v| v.get_mut("0x002"))
        .and_then(|v| v.get_mut("measured"))
        .ok_or_else(|| SdfError::Template {
            file: FILE,
            problem: format!("path {path:?} does not exist"),
        })?;
    let text = slot.as_str().unwrap_or_default();
    *slot = json!(text.replacen(&"0".repeat(32), &vid, 1));
    // The request tag is spliced with a u32le index and the locked-window text
    // carries a suffix, so both are rebuilt as whole fields (the same shape
    // openldb.py emits) rather than substituted in place.
    set_slot(
        doc,
        "host_behaviour.mask_splice.request.input",
        json!(format!("{request}02000000")),
    )?;
    set_slot(
        doc,
        "host_behaviour.libredrive_status_entry.measured.pioneer-bdr-ud04.response",
        json!(format!("{locked}  (the locked window)")),
    )?;
    Ok(())
}

/// How many records of each class, in FIRST-SEEN order.
///
/// Order matters: Python writes dict insertion order, so a histogram built by
/// sorting the keys would differ from the committed file on every line.
fn histogram(sdf: &Sdf) -> Value {
    let mut map = Map::new();
    for rec in &sdf.records {
        let k = format!("0x{:03x}", rec.key());
        let slot = map.entry(k).or_insert(json!(0));
        let n = slot.as_u64().unwrap_or(0) + 1;
        *slot = json!(n);
    }
    // The root descriptor is not a table row -- it lives in the header at +0x10
    // -- but leaving it out makes the root class read as "0 records", which is
    // worse than the footnote that explains it.
    map.insert(format!("0x{:03x}", sdf.root.key()), json!(1));
    Value::Object(map)
}

/// Split the decrypted root index into its directory rows and its code.
///
/// A 16-byte section whose first big-endian word is 1 is a directory entry
/// (`kind`, `selector`, `arg_a`, `arg_b`); anything else is the ARM Thumb-2 the
/// entries dispatch into.
fn walk_root(root_pt: &[u8], code_meaning: &Value) -> (Vec<Value>, Vec<Value>) {
    let (mut directory, mut code) = (Vec::new(), Vec::new());
    for (ident, section, _) in iter_tlv(root_pt) {
        let is_directory = section.len() == 16
            && u32::from_be_bytes([section[0], section[1], section[2], section[3]]) == 1;
        if is_directory {
            let word = |i: usize| {
                u32::from_be_bytes([
                    section[i * 4],
                    section[i * 4 + 1],
                    section[i * 4 + 2],
                    section[i * 4 + 3],
                ])
            };
            directory.push(json!({
                "ident": format!("0x{ident:08x}"),
                "call_as": format!("0x{:03x}", ident & 0xFFFF),
                "kind": word(0),
                "selector": word(1),
                "arg_a": word(2),
                "arg_b": word(3),
                "meaning": root_ident_meaning(ident & 0xFFFF),
            }));
        } else {
            code.push(json!({
                "ident": format!("0x{ident:08x}"),
                "meaning": code_meaning,
                "image": encode_blob(section),
            }));
        }
    }
    (directory, code)
}

/// The six preset dictionaries, decrypted and read as the drive reports they
/// are.
fn dictionaries(sdf: &Sdf, note: &Value) -> Result<Value, SdfError> {
    let mut out = Vec::new();
    for dict_id in 0u16..0x10 {
        let data = match sdf.dictionary(dict_id) {
            Ok(d) => d,
            // "there is no dictionary with this id" is the loop's exit
            // condition, not a failure. Any OTHER error still propagates.
            Err(OpenLdbError::NoDictionary(_)) => continue,
            Err(e) => return Err(e.into()),
        };
        let mut vrec = vec![0u8, 0xDA, 0, 0, 0, 0];
        vrec.extend_from_slice(&dict_id.to_be_bytes());
        let (tag, _) = Sdf::name_tag_and_keymask(&vrec);
        let source = sdf
            .records
            .iter()
            .find(|r| r.key() == 0x004 && r.tag.as_ref() == Some(&tag))
            .map(|r| json!(r.index))
            .unwrap_or(Value::Null);
        out.push(json!({
            "dict_id": dict_id,
            "source_record": source,
            "synthetic_name": hex(&vrec),
            "length": data.len(),
            "note": note,
            "report": parse_drive_report(&data),
            "text": text_preview(&data, 4096),
            "data": encode_blob(&data),
        }));
    }
    Ok(Value::Array(out))
}

/// Root-index entries worth naming: these render the human-readable report that
/// `makemkvcon f --info` prints under "[Identification SDF]".
///
/// `openldb.py:1712` (`ROOT_IDENT_MEANING`). Kept in code rather than exported
/// because it is a lookup table, not prose -- and the byte-identical gate reads
/// every one of these strings back out of the committed dataset.
fn root_ident_meaning(call_as: u32) -> &'static str {
    match call_as {
        0x006 => "info-strings: the labels makemkvcon prints under [Identification SDF]",
        0x014 => "key service, arg_a=0: always succeeds with zero bytes (a stub)",
        0x015 => "key service, arg_a=1: always declines with 0x8FBABABA (a stub)",
        0x100 => "type-1 record seed",
        0x101 => "type-2 record seed",
        0x102 => "type-3 record seed",
        0x103 => "section 0x103",
        0x104 => "section 0x104",
        0x105 => "type-5 record seed",
        0x400 => "the NAME SALT: the drive's autodetect string, read from the drive",
        0x41F => "section 0x41f",
        _ => "",
    }
}

/// Name a CDB by its opcode, so the file reads as commands and not as hex.
fn cdb_name(cdb_hex: &str) -> String {
    let op = u8::from_str_radix(&cdb_hex[..2], 16).unwrap_or(0);
    let name = match op {
        0x00 => "TEST UNIT READY".to_string(),
        0x12 => "INQUIRY".to_string(),
        0x25 => "READ CAPACITY".to_string(),
        0x28 => "READ(10)".to_string(),
        0x3B => "WRITE BUFFER".to_string(),
        0x3C => "READ BUFFER".to_string(),
        0x46 => "GET CONFIGURATION".to_string(),
        0x51 => "READ DISC INFORMATION".to_string(),
        0x55 => "MODE SELECT(10)".to_string(),
        0x5A => "MODE SENSE(10)".to_string(),
        0xA8 => "READ(12)".to_string(),
        0xBB => "SET CD SPEED".to_string(),
        _ => format!("opcode 0x{op:02x}"),
    };
    if op == 0x46 && cdb_hex.len() >= 8 {
        return format!("{name} feature 0x{}", &cdb_hex[4..8]);
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway `data` root, with the corpus directory already made.
    ///
    /// Named per test so the parallel test harness cannot have two of them
    /// writing the same file.
    fn temp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ldb-sdf-data-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("private/disc-keys")).unwrap();
        dir
    }

    fn write_vectors(root: &Path, body: &str) {
        std::fs::write(root.join("private/disc-keys/vectors.txt"), body).unwrap();
    }

    /// The six fields `apply_private_constants` needs, with distinct values so
    /// a test can tell the temp corpus from the checkout's real one.
    struct Vectors {
        fallback: String,
        wire_1248: String,
        wire_1904: String,
        vid: String,
        request: String,
        locked: String,
    }

    impl Vectors {
        fn sample() -> Self {
            Self {
                fallback: "a1".repeat(16),
                wire_1248: "b2".repeat(16),
                wire_1904: "c3".repeat(16),
                vid: "d4".repeat(16),
                request: "e5".repeat(20),
                locked: "f6".repeat(16),
            }
        }

        fn text(&self) -> String {
            format!(
                "# Real disc/record vectors, kept untracked.\n\
                 \n\
                 mask.fallback_key = {}   # the baked-in fallback K\n\
                 mask.wire_1248 = {}\n\
                 mask.wire_1904 = {}   # trailing comment after a value\n\
                 resurrection.vid = {}\n\
                 mask.request = {}\n\
                 window.locked = {}\n",
                self.fallback, self.wire_1248, self.wire_1904, self.vid, self.request, self.locked
            )
        }
    }

    #[test]
    fn private_vectors_come_from_the_given_data_root_with_inline_comments() {
        let root = temp_root("present");
        let v = Vectors::sample();
        write_vectors(&root, &v.text());

        let parsed = private_constants(Some(&root))
            .unwrap()
            .expect("file is present");
        assert_eq!(parsed["mask.fallback_key"], v.fallback);
        assert_eq!(parsed["mask.wire_1904"], v.wire_1904);
        assert_eq!(parsed["window.locked"], v.locked);

        let mut doc = parse_template(FILE, TEMPLATE).unwrap();
        apply_private_constants(&mut doc, Some(&root)).unwrap();
        assert_eq!(
            doc["host_behaviour"]["mask_splice"]["fallback_key"],
            json!(v.fallback)
        );
        assert_eq!(
            doc["host_behaviour"]["mask_splice"]["reproduced"]["blob_1248_at_512"],
            json!(v.wire_1248)
        );
        assert_eq!(
            doc["host_behaviour"]["mask_splice"]["request"]["input"],
            json!(format!("{}02000000", v.request))
        );
        assert_eq!(
            doc["host_behaviour"]["libredrive_status_entry"]["measured"]["pioneer-bdr-ud04"]
                ["response"],
            json!(format!("{}  (the locked window)", v.locked))
        );
        assert!(
            doc["host_behaviour"]["entry_map"]["entries"]["0x002"]["measured"]
                .as_str()
                .unwrap()
                .contains(&v.vid),
            "the measured VID sentence must carry the value from the given root"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn no_private_corpus_under_the_given_root_leaves_the_public_record_values() {
        // The checkout's real vectors sit above this crate in the CWD tree
        // (`cargo test` runs here), so finding None proves the builder used
        // the root it was given and did not walk up from the process CWD.
        let root = temp_root("absent");
        assert_eq!(private_constants(Some(&root)).unwrap(), None);
        assert_eq!(private_constants(None).unwrap(), None);

        let mut doc = parse_template(FILE, TEMPLATE).unwrap();
        let public = doc.clone();
        apply_private_constants(&mut doc, Some(&root)).unwrap();
        // No corpus is a no-op: the template already carries the PUBLIC record
        // and capture values (the five fields `test_evm1.py` cross-checks),
        // while the genuinely private Volume ID stays at its zero placeholder.
        assert_eq!(doc, public);
        assert!(
            doc["host_behaviour"]["entry_map"]["entries"]["0x002"]["measured"]
                .as_str()
                .unwrap()
                .contains(&"0".repeat(32)),
            "the genuinely private Volume ID stays at its zero placeholder"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_malformed_private_value_is_an_error_not_a_zero() {
        let v = Vectors::sample();

        // Uppercase hex is a plausible hand edit and Python's `[0-9a-f]{n}`
        // rejects it; the build must fail rather than emit a zero placeholder.
        let root = temp_root("uppercase");
        write_vectors(
            &root,
            &v.text().replace(&v.locked, &v.locked.to_uppercase()),
        );
        let mut doc = parse_template(FILE, TEMPLATE).unwrap();
        let err = apply_private_constants(&mut doc, Some(&root)).unwrap_err();
        assert!(err.to_string().contains("window.locked"), "{err}");
        let _ = std::fs::remove_dir_all(root);

        // A present file with a field missing is the same class of failure.
        let root = temp_root("missing");
        write_vectors(
            &root,
            &v.text()
                .replace(&format!("resurrection.vid = {}\n", v.vid), ""),
        );
        let mut doc = parse_template(FILE, TEMPLATE).unwrap();
        let err = apply_private_constants(&mut doc, Some(&root)).unwrap_err();
        assert!(err.to_string().contains("resurrection.vid"), "{err}");
        let _ = std::fs::remove_dir_all(root);
    }
}
