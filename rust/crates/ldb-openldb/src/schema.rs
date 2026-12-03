//! Typed models for the `openldb/1` dataset.
//!
//! # Why this exists next to `OpenLdb`'s `serde_json::Value` fields
//!
//! `OpenLdb` is a public reader used by crates that predate this module, and
//! they index it (`db.core["root_index"]["image"]`). Those fields stay, as the
//! JSON view. What did **not** belong there was the loader and the verifier
//! reading known shapes out of `Value`: a missing `index`, a drive record
//! pointing past the sealed table, or a payload whose declared length disagrees
//! with its bytes all became `unwrap_or_default()` and a report that said "ok".
//!
//! These are the shapes the format spec names. Extra prose fields are kept
//! verbatim in `extra` maps, so typing the machine fields did not shrink the
//! human-readable half of the dataset.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::dataset::{decode_blob, UNSEALED_FILE, UNSEALED_FILE_LEGACY};
use crate::OpenLdbError;

/// Any byte string in the dataset: an inline lowercase hex string, a
/// `{length, sha1, hex[]}` block, or `null` for "absent by design".
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Blob(pub Value);

impl Blob {
    /// Decode and self-check (length + SHA-1), as the spec requires of every
    /// reader.
    pub fn decode(&self) -> Result<Vec<u8>, OpenLdbError> {
        decode_blob(&self.0)
    }

    pub fn is_absent(&self) -> bool {
        self.0.is_null()
    }

    /// The inline hex form, for short values.
    pub fn inline_hex(&self) -> Option<&str> {
        self.0.as_str()
    }
}

/// The `format` block. `id` is the only field readers demand; the rest is
/// self-description and is preserved.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FormatMeta {
    pub id: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl FormatMeta {
    pub fn check(&self, file: &str) -> Result<(), OpenLdbError> {
        if self.id != crate::FORMAT_ID {
            return Err(OpenLdbError::Format {
                file: file.into(),
                got: self.id.clone(),
            });
        }
        Ok(())
    }

    /// The header a writer puts on a file it creates.
    pub fn new(file: &str, mutability: &str) -> Self {
        let mut extra = Map::new();
        extra.insert("file".into(), Value::String(file.into()));
        extra.insert("source_kind".into(), Value::String("derived".into()));
        extra.insert("mutability".into(), Value::String(mutability.into()));
        Self {
            id: crate::FORMAT_ID.into(),
            extra,
        }
    }
}

/// What the dataset was built from. Fields absent from a given file stay
/// `None`; no default is invented.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Provenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdf_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub records: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_records: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_records: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drives: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub record_key_histogram: BTreeMap<String, u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The container constants an open reader needs to re-open a closed one.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Container {
    /// `0ba0f8ddfea61fb3d8df9f566a050f78`; fixed for every blob.
    pub iv: String,
    /// Sixteen zero bytes.
    pub root_key: String,
    #[serde(default)]
    pub unit_bytes: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The decrypted root index and its length.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootIndex {
    pub length: u64,
    pub image: Blob,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One preset dictionary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dictionary {
    pub dict_id: u16,
    pub length: u64,
    pub data: Blob,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A record class's meaning, keyed by the container's lookup key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordClass {
    pub name: String,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how_to_open: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `openldb-core.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoreDoc {
    pub format: FormatMeta,
    pub provenance: Provenance,
    pub container: Container,
    pub root_index: RootIndex,
    pub dictionaries: Vec<Dictionary>,
    #[serde(default)]
    pub record_classes: BTreeMap<String, RecordClass>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The first 16 bytes of the container, verbatim.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContainerHeader {
    pub raw: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The root descriptor: a record without `tag`/`wrapped_key`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RootDescriptor {
    pub raw: String,
    pub ciphertext: Blob,
    pub offset_units: u64,
    pub length_units: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The 560-byte trailer past the last blob.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trailer {
    pub data: Blob,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One row of the complete record table.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedRecord {
    pub index: i64,
    pub class: String,
    pub class_name: String,
    /// 16-byte units from the start of the file, as in the container.
    pub offset_units: u64,
    pub length_units: u64,
    pub length_bytes: u64,
    pub checksum: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub wrapped_key: Option<String>,
    /// The 48 table bytes verbatim.
    pub raw: String,
    pub ciphertext: Blob,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_in: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `openldb-sealed.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedDoc {
    pub format: FormatMeta,
    pub provenance: Provenance,
    pub container_header: ContainerHeader,
    pub root_descriptor: RootDescriptor,
    pub trailer: Trailer,
    pub records: Vec<SealedRecord>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One seed an opened drive addressed a record with.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Seed {
    pub seed: Blob,
    pub tag: String,
    pub keymask: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The INQUIRY-shaped identity of a drive. Known machine fields are typed;
/// the rest of the transcript is preserved.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DriveIdentity {
    #[serde(default)]
    pub vendor: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_inquiry: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One record an opened drive addressed, with both sides of the join.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriveRecord {
    pub index: i64,
    pub class: String,
    pub class_name: String,
    pub payload_length: u64,
    #[serde(default)]
    pub entry_points: Vec<String>,
    /// The unpacked payload (what `Sdf::get` returns).
    pub payload: Blob,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aes_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addressed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext_sha1_8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches_sealed_checksum: Option<bool>,
    #[serde(default)]
    pub provenance: Value,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One opened drive.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Drive {
    pub slug: String,
    #[serde(default)]
    pub identity: DriveIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autodetect_string: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autodetect_note: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub seeds: BTreeMap<String, Seed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_addressed: Option<Value>,
    pub records: Vec<DriveRecord>,
    /// The wire sequence of the unlock marker, when captured. Prose + bytes;
    /// preserved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_sequences: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One clear unit key folded in from MakeMKV's HKD cache.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OpenedKey {
    pub unit_key: String,
    #[serde(default)]
    pub novel: bool,
}

/// The `hkd` section `ldb-hkd` merges into the unsealed file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HkdView {
    #[serde(default)]
    pub what_this_is: String,
    #[serde(default)]
    pub opened: Vec<OpenedKey>,
    #[serde(default)]
    pub still_sealed: u64,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// `openldb-unsealed.json` (formerly `openldb-drives.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnsealedDoc {
    pub format: FormatMeta,
    #[serde(default)]
    pub provenance: Provenance,
    #[serde(default)]
    pub how_to_add_one: Value,
    #[serde(default)]
    pub drives: Vec<Drive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hkd: Option<HkdView>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl UnsealedDoc {
    /// Read the file, or start a new one when neither name exists.
    ///
    /// A document written before `format` existed (or by the bare
    /// `{"drives": []}` fallback) is **healed** rather than refused: its
    /// records are real, and the reader's format gate is the only thing wrong
    /// with it. Returns `(document, created)`.
    pub fn load_or_new(dir: &Path) -> Result<(Self, bool), OpenLdbError> {
        let modern = dir.join(UNSEALED_FILE);
        let legacy = dir.join(UNSEALED_FILE_LEGACY);
        let source = if modern.is_file() {
            modern
        } else if legacy.is_file() {
            legacy
        } else {
            return Ok((
                Self {
                    format: FormatMeta::new("drives", "grows"),
                    provenance: Provenance::default(),
                    how_to_add_one: Value::Null,
                    drives: Vec::new(),
                    hkd: None,
                    extra: Map::new(),
                },
                true,
            ));
        };
        let text = std::fs::read_to_string(&source).map_err(|source_err| OpenLdbError::Open {
            path: source.clone(),
            source: source_err,
        })?;
        Ok((Self::parse_or_heal(&text)?, false))
    }

    /// Parse one document, healing a MISSING `format` block only.
    ///
    /// A document written before `format` existed (or by the bare
    /// `{"drives": []}` fallback) is real data with one absent header, and
    /// `ldb-sdf` carries that shape forward. Refusing it here would leave
    /// `ensure` unable to complete a store whose records are perfectly
    /// readable, so both the creating loader and the plain reader accept it.
    ///
    /// A header that IS present and names a different format is a different
    /// case: the spec makes it a MUST to refuse a value this reader was not
    /// written for, rather than heal it to `openldb/1` and destroy a future
    /// document.
    fn parse_or_heal(text: &str) -> Result<Self, OpenLdbError> {
        let mut raw: Value = serde_json::from_str(text)?;
        let got = raw
            .get("format")
            .and_then(|f| f.get("id"))
            .and_then(Value::as_str);
        match got {
            Some(crate::FORMAT_ID) => {}
            Some(other) => {
                return Err(OpenLdbError::Format {
                    file: "unsealed".into(),
                    got: other.into(),
                });
            }
            None => {
                let Some(obj) = raw.as_object_mut() else {
                    return Err(OpenLdbError::Dataset(
                        "unsealed document is not an object".into(),
                    ));
                };
                obj.insert("format".into(), crate::dataset::format_header("drives"));
            }
        }
        Ok(serde_json::from_value(raw)?)
    }

    /// Read the file a dataset actually has: the canonical name first, the
    /// legacy `openldb-drives.json` second, and only on "not found".
    pub fn load(dir: &Path) -> Result<Self, OpenLdbError> {
        let modern = dir.join(UNSEALED_FILE);
        match std::fs::read_to_string(&modern) {
            Ok(text) => return Self::parse_or_heal(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(OpenLdbError::Open {
                    path: modern,
                    source,
                });
            }
        }
        let legacy = dir.join(UNSEALED_FILE_LEGACY);
        match std::fs::read_to_string(&legacy) {
            Ok(text) => Self::parse_or_heal(&text),
            // A fresh dataset used to be told only that the LEGACY name was
            // missing -- the one `save` never writes. Name both files.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(OpenLdbError::Dataset(format!(
                    "neither {} nor {} exists in {}",
                    UNSEALED_FILE,
                    UNSEALED_FILE_LEGACY,
                    dir.display()
                )))
            }
            Err(source) => Err(OpenLdbError::Open {
                path: legacy,
                source,
            }),
        }
    }

    /// Write the canonical file atomically. The document may hold clear CPS
    /// unit keys, so it is mode 0600.
    pub fn save(&self, dir: &Path) -> Result<PathBuf, OpenLdbError> {
        let path = dir.join(UNSEALED_FILE);
        let text = serde_json::to_string_pretty(self)?;
        write_atomically(&path, text.as_bytes())?;
        Ok(path)
    }
}

/// The whole dataset, loaded and typed.
pub struct Dataset {
    pub core: CoreDoc,
    pub unsealed: UnsealedDoc,
    pub sealed: SealedDoc,
    pub dir: PathBuf,
}

impl Dataset {
    pub fn load(dir: impl AsRef<Path>) -> Result<Self, OpenLdbError> {
        let dir = dir.as_ref().to_path_buf();
        let core: CoreDoc = load(&dir.join(crate::CORE_FILE))?;
        core.format.check("core")?;
        let sealed: SealedDoc = load(&dir.join(crate::SEALED_FILE))?;
        sealed.format.check("sealed")?;
        let unsealed = UnsealedDoc::load(&dir)?;
        unsealed.format.check("unsealed")?;
        Ok(Self {
            core,
            unsealed,
            sealed,
            dir,
        })
    }

    /// Reassemble the container from the typed views.
    pub fn rebuild_container(&self) -> Result<Vec<u8>, OpenLdbError> {
        let raw = |s: &str, what: &str| -> Result<Vec<u8>, OpenLdbError> {
            crate::unhex(s).map_err(|_| OpenLdbError::Dataset(format!("{what} is not hex")))
        };
        let mut out = raw(&self.sealed.container_header.raw, "container_header.raw")?;
        out.extend_from_slice(&raw(
            &self.sealed.root_descriptor.raw,
            "root_descriptor.raw",
        )?);
        for r in &self.sealed.records {
            out.extend_from_slice(&raw(&r.raw, "record.raw")?);
        }
        let mut end = self
            .sealed
            .records
            .iter()
            .map(|r| r.offset_units + r.length_units)
            .max()
            .unwrap_or(0);
        let rd = &self.sealed.root_descriptor;
        end = end.max(rd.offset_units + rd.length_units);
        if out.len() < end as usize * 16 {
            out.resize(end as usize * 16, 0);
        }
        let mut place = |offset_units: u64, blob: &Blob| -> Result<(), OpenLdbError> {
            if blob.is_absent() {
                return Ok(());
            }
            let data = blob.decode()?;
            let at = offset_units as usize * 16;
            if at + data.len() > out.len() {
                out.resize(at + data.len(), 0);
            }
            out[at..at + data.len()].copy_from_slice(&data);
            Ok(())
        };
        place(rd.offset_units, &rd.ciphertext)?;
        for r in &self.sealed.records {
            place(r.offset_units, &r.ciphertext)?;
        }
        out.extend_from_slice(&self.sealed.trailer.data.decode()?);
        Ok(out)
    }
}

/// A cheap completeness gate for a dataset directory.
///
/// Parses the two small files with the typed reader (a missing required field is
/// an error, not a default) and checks the 6.8 MB sealed file's header prefix
/// for the format id. It does **not** decode every blob; [`crate::verify_dir`]
/// does that at the cost of a full read.
pub fn probe_dataset(dir: &Path) -> Result<(), OpenLdbError> {
    let core: CoreDoc = load(&dir.join(crate::CORE_FILE))?;
    core.format.check("core")?;
    let unsealed = UnsealedDoc::load(dir)?;
    unsealed.format.check("unsealed")?;
    let sealed = dir.join(crate::SEALED_FILE);
    let mut f = std::fs::File::open(&sealed).map_err(|source| OpenLdbError::Open {
        path: sealed.clone(),
        source,
    })?;
    use std::io::{Read, Seek, SeekFrom};
    let mut prefix = [0u8; 4096];
    let n = f.read(&mut prefix).map_err(|source| OpenLdbError::Open {
        path: sealed.clone(),
        source,
    })?;
    let text = String::from_utf8_lossy(&prefix[..n]);
    if !text.contains(crate::FORMAT_ID) || !text.contains("\"records\"") {
        return Err(OpenLdbError::Dataset(format!(
            "{} does not carry an {} header with a record table",
            sealed.display(),
            crate::FORMAT_ID
        )));
    }
    // The header sits in the first 4 KB, so a truncation anywhere after it
    // still passes the prefix test ("records" occurs in the provenance section
    // at byte 893). The document ends with the record table `]` and then the
    // object's `}`; a cut INSIDE the provenance section can end on a nested
    // `}`, so the last TWO non-whitespace bytes are checked. Cheap, not a
    // parse -- that is `verify_dir`'s job.
    let len = f
        .metadata()
        .map_err(|source| OpenLdbError::Open {
            path: sealed.clone(),
            source,
        })?
        .len();
    let take = len.min(64);
    f.seek(SeekFrom::End(-(take as i64)))
        .and_then(|_| {
            let mut tail = vec![0u8; take as usize];
            f.read_exact(&mut tail).map(|_| tail)
        })
        .map_err(|source| OpenLdbError::Open { path: sealed.clone(), source })
        .and_then(|tail| {
            let mut significant = tail.iter().rev().copied().filter(|b| !b.is_ascii_whitespace());
            if significant.next() == Some(b'}') && significant.next() == Some(b']') {
                Ok(())
            } else {
                Err(OpenLdbError::Dataset(format!(
                    "{} does not end with the record table's `]` then the object's `}}` (truncated?)",
                    sealed.display()
                )))
            }
        })
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, OpenLdbError> {
    let text = std::fs::read_to_string(path).map_err(|source| OpenLdbError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&text)?)
}

/// Temp file, mode 0600, rename. A reader sees the old bytes or the new ones,
/// never a truncated document.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), OpenLdbError> {
    let tmp = path.with_extension("json.tmp");
    // The unsealed document can carry clear CPS unit keys, so the temp is
    // created 0600 -- `std::fs::write` would create it at the umask (0644
    // here) and only chmod after the whole document was on disk. A stale temp
    // from an interrupted run would keep its old mode through `create`, so it
    // is removed first and created with `create_new`.
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)
    })();
    if let Err(source) = written {
        // Never leave the plaintext half behind as a temp file.
        let _ = std::fs::remove_file(&tmp);
        return Err(OpenLdbError::Open { path: tmp, source });
    }
    if let Err(source) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(OpenLdbError::Open {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}
