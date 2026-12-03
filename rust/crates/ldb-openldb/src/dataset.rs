//! The open `openldb/1` dataset — the readable replacement for `sdf.bin`.
//!
//! Ported from `python/libredrive/openldb.py`'s **read** side. This crate never builds
//! the dataset from a closed container (that is `ldb-sdf`'s job); it consumes
//! what is already there, which is the claim `docs/GOAL.md` actually cares about.
//!
//! Split by lifetime, which is what keeps two of the three files frozen:
//!
//! | file | what | mutability |
//! |---|---|---|
//! | `openldb-core.json` | container format, root index, dictionaries, the evm1 contract, and `host_behaviour` — the part `sdf.bin` does NOT contain | frozen |
//! | `openldb-sealed.json` | the complete 1032-row record table, verbatim ciphertext | frozen |
//! | `openldb-unsealed.json` | every record we have opened, and what opened it | grows |

use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::{OpenLdbError, Sdf};

pub const FORMAT_ID: &str = "openldb/1";
pub const CORE_FILE: &str = "openldb-core.json";
/// Everything we have successfully UNSEALED, from either source.
///
/// # Why this is not called `openldb-drives.json` any more
///
/// It was, and the name described its first contents rather than its job. The
/// dataset's real axis is **sealed vs unsealed**, not one file per source:
/// `openldb-sealed.json` holds what is still closed, and this holds what is
/// open — the SDF records a drive's salt unseals, together with the records
/// opened out of MakeMKV's own key cache. The drives are still in it, because a
/// drive's salt is *how* its records were unsealed, but they are the means and
/// not the subject.
pub const UNSEALED_FILE: &str = "openldb-unsealed.json";
/// The name this file had before. Read, never written: a dataset installed by
/// an older build must keep working, and a rename that orphans a user's
/// `openldb-drives.json` is data loss dressed up as tidying.
pub const UNSEALED_FILE_LEGACY: &str = "openldb-drives.json";
pub const SEALED_FILE: &str = "openldb-sealed.json";

/// Decode either blob encoding.
///
/// Values of 48 bytes or fewer are a plain hex string; longer ones are a
/// `{length, sha1, hex[]}` block. **Both** the length and the SHA-1 are
/// re-verified here — the spec makes that a reader obligation, and it is what
/// turns a corrupted dataset into an error instead of a mystery.
pub fn decode_blob(value: &Value) -> Result<Vec<u8>, OpenLdbError> {
    match value {
        Value::String(s) => crate::unhex(s),
        Value::Object(map) => {
            let joined: String = map
                .get("hex")
                .and_then(Value::as_array)
                .ok_or_else(|| OpenLdbError::Dataset("blob object has no `hex` array".into()))?
                .iter()
                .map(|v| {
                    v.as_str().ok_or_else(|| {
                        OpenLdbError::Dataset("blob `hex` line is not a string".into())
                    })
                })
                .collect::<Result<_, _>>()?;
            let bytes = crate::unhex(&joined)?;
            // Both fields are required for a block, not optional: the spec
            // makes re-verification a reader obligation, and an object that
            // omits them (a hand edit or a partial transcription) would
            // otherwise decode with neither check.
            let len = map.get("length").and_then(Value::as_u64).ok_or_else(|| {
                OpenLdbError::Dataset("blob block has no `length`".into())
            })?;
            let want = map.get("sha1").and_then(Value::as_str).ok_or_else(|| {
                OpenLdbError::Dataset("blob block has no `sha1`".into())
            })?;
            if bytes.len() as u64 != len {
                return Err(OpenLdbError::Dataset(format!(
                    "blob length mismatch: declared {len}, decoded {}",
                    bytes.len()
                )));
            }
            let got = crate::hex(&Sha1::digest(&bytes));
            if got != want {
                return Err(OpenLdbError::Dataset(format!(
                    "blob sha1 mismatch: declared {want}, computed {got}"
                )));
            }
            Ok(bytes)
        }
        Value::Null => Ok(Vec::new()),
        _ => Err(OpenLdbError::Dataset(
            "blob is neither hex string nor block".into(),
        )),
    }
}

/// The `format` block every dataset file carries, for writers.
///
/// Readers only demand `format.id` (see `check_format`), but the four fields
/// match the knowledge templates so a machine-written file is not visibly
/// poorer than a build-written one. Every writer of a dataset file goes
/// through this: the HKD merge used to fold records into a headerless
/// fallback document, and every drive verb then refused the whole dataset.
pub fn format_header(file: &str) -> Value {
    serde_json::json!({
        "id": FORMAT_ID,
        "file": file,
        "source_kind": "derived",
        "mutability": "grows",
    })
}

/// The dataset, opened for reading.
pub struct OpenLdb {
    pub dir: PathBuf,
    pub core: Value,
    pub drives: Value,
    /// MEASURED: `sealed` is 6.8 MB against 197 KB and 113 KB for the other two.
    /// Most consumers — anything reading host behaviour, anything using an
    /// already-opened drive — never touch a ciphertext, so they should not pay
    /// for it. Loading it lazily removes 97 % of the dataset's read cost from
    /// the common path.
    sealed: OnceCell<Value>,
}

impl OpenLdb {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, OpenLdbError> {
        let dir = dir.as_ref().to_path_buf();
        let core = load_json(&dir.join(CORE_FILE))?;
        // New name first, old name as the fallback, so an existing install is
        // read rather than reported missing.
        // Only a MISSING new file falls back: a present-but-broken one must
        // report its own error, not a misleading "legacy file not found".
        let drives = match load_json(&dir.join(UNSEALED_FILE)) {
            Err(OpenLdbError::Open { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                load_json(&dir.join(UNSEALED_FILE_LEGACY))?
            }
            other => other?,
        };
        for (name, doc) in [("core", &core), ("drives", &drives)] {
            check_format(name, doc)?;
        }
        Ok(Self {
            dir,
            core,
            drives,
            sealed: OnceCell::new(),
        })
    }

    /// The record table, loaded on first use.
    pub fn sealed(&self) -> Result<&Value, OpenLdbError> {
        if let Some(v) = self.sealed.get() {
            return Ok(v);
        }
        let doc = load_json(&self.dir.join(SEALED_FILE))?;
        check_format("sealed", &doc)?;
        Ok(self.sealed.get_or_init(|| doc))
    }

    pub fn sealed_records(&self) -> Result<&Vec<Value>, OpenLdbError> {
        self.sealed()?
            .get("records")
            .and_then(Value::as_array)
            .ok_or_else(|| OpenLdbError::Dataset("sealed has no `records` array".into()))
    }

    pub fn sealed_record(&self, index: i64) -> Result<&Value, OpenLdbError> {
        self.sealed_records()?
            .iter()
            .find(|r| r.get("index").and_then(Value::as_i64) == Some(index))
            .ok_or(OpenLdbError::NoRecord(index))
    }

    pub fn ciphertext(&self, index: i64) -> Result<Vec<u8>, OpenLdbError> {
        decode_blob(
            self.sealed_record(index)?
                .get("ciphertext")
                .ok_or(OpenLdbError::NoRecord(index))?,
        )
    }

    pub fn drive_entries(&self) -> Result<&Vec<Value>, OpenLdbError> {
        self.drives
            .get("drives")
            .and_then(Value::as_array)
            .ok_or_else(|| OpenLdbError::Dataset("drives has no `drives` array".into()))
    }

    pub fn drive(&self, slug: &str) -> Result<&Value, OpenLdbError> {
        self.drive_entries()?
            .iter()
            .find(|d| d.get("slug").and_then(Value::as_str) == Some(slug))
            .ok_or_else(|| OpenLdbError::NoDrive(slug.to_string()))
    }

    /// Reassemble the original `sdf.bin`, byte for byte, from the dataset.
    ///
    /// This is the strongest statement the format can make about itself: not
    /// "we understood the container" but "nothing was lost" — a computation with
    /// a sha256 at the end rather than a sentence in a README.
    ///
    /// Note what it deliberately does NOT do: re-encrypt or re-compress
    /// anything. The blobs go back exactly as they were transcribed. Re-deriving
    /// a ciphertext from the decrypted view would depend on zlib producing
    /// bit-identical output, which is not a guarantee anyone should build on.
    pub fn rebuild_container(&self) -> Result<Vec<u8>, OpenLdbError> {
        let sealed = self.sealed()?;
        let raw_of = |v: &Value, what: &str| -> Result<Vec<u8>, OpenLdbError> {
            crate::unhex(
                v.get("raw")
                    .and_then(Value::as_str)
                    .ok_or_else(|| OpenLdbError::Dataset(format!("{what} has no `raw`")))?,
            )
        };
        let header = sealed
            .get("container_header")
            .ok_or_else(|| OpenLdbError::Dataset("sealed has no container_header".into()))?;
        let rd = sealed
            .get("root_descriptor")
            .ok_or_else(|| OpenLdbError::Dataset("sealed has no root_descriptor".into()))?;
        let rows = self.sealed_records()?;

        let mut out = raw_of(header, "container_header")?;
        out.extend_from_slice(&raw_of(rd, "root_descriptor")?);
        for row in rows {
            out.extend_from_slice(&raw_of(row, "record row")?);
        }

        let units = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0) as usize;
        let mut end = rows
            .iter()
            .map(|r| units(r, "offset_units") + units(r, "length_units"))
            .max()
            .unwrap_or(0);
        end = end.max(units(rd, "offset_units") + units(rd, "length_units"));
        if out.len() < end * 16 {
            out.resize(end * 16, 0);
        }

        let mut place = |v: &Value| -> Result<(), OpenLdbError> {
            let Some(ct) = v.get("ciphertext") else {
                return Ok(());
            };
            if ct.is_null() {
                return Ok(());
            }
            let data = decode_blob(ct)?;
            let at = units(v, "offset_units") * 16;
            if at + data.len() > out.len() {
                out.resize(at + data.len(), 0);
            }
            out[at..at + data.len()].copy_from_slice(&data);
            Ok(())
        };
        place(rd)?;
        for row in rows {
            place(row)?;
        }
        if let Some(t) = sealed.get("trailer").and_then(|t| t.get("data")) {
            out.extend_from_slice(&decode_blob(t)?);
        }
        Ok(out)
    }

    /// An [`Sdf`] whose bytes came from the open dataset, not from a file.
    ///
    /// Rebuild the container and hand it to the real parser: **one code path**,
    /// so the open dataset cannot behave subtly differently from the closed one.
    /// (An earlier Python version served the root index and dictionaries from
    /// `core` as plaintext. That worked, but it meant two code paths and a
    /// `get()` full of exceptions — the fix was to stop having a gap rather than
    /// to keep special-casing it.)
    pub fn as_sdf(&self) -> Result<Sdf, OpenLdbError> {
        Sdf::parse(self.rebuild_container()?)
    }

    /// The declared sha256 of the container this dataset was built from.
    pub fn source_sha256(&self) -> Option<&str> {
        self.core.get("provenance")?.get("source_sha256")?.as_str()
    }
}

impl std::fmt::Debug for OpenLdb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately terse: the sealed table is 6.8 MB and nobody wants it in
        // a panic message.
        write!(
            f,
            "<OpenLdb {FORMAT_ID} from {} (sealed {})>",
            self.dir.display(),
            if self.sealed.get().is_some() {
                "loaded"
            } else {
                "not loaded"
            }
        )
    }
}

fn check_format(name: &str, doc: &Value) -> Result<(), OpenLdbError> {
    let got = doc
        .get("format")
        .and_then(|f| f.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("<missing>");
    if got != FORMAT_ID {
        // The spec makes this a MUST: a reader refuses an unknown format rather
        // than guessing at a layout it was not written for.
        return Err(OpenLdbError::Format {
            file: name.into(),
            got: got.into(),
        });
    }
    Ok(())
}

fn load_json(path: &Path) -> Result<Value, OpenLdbError> {
    let text = std::fs::read_to_string(path).map_err(|source| OpenLdbError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&text)?)
}

/// Gate + parse one candidate buffer — the loader's acceptance gate
/// (1.18.4 `0x726cd0` SHA-1, `0x727000` ECDSA, `0x726d50` RSA; 1.17.6
/// `FUN_00831340`) before the record table is touched.
fn verify_and_parse(data: &[u8]) -> Result<Sdf, OpenLdbError> {
    ldb_net::signature::verify(data)
        .map_err(|e| OpenLdbError::Container(format!("trailer signature: {e}")))?;
    Sdf::parse(data.to_vec())
}

/// Header admission for the embedded-container scan — the appdata.tar packing
/// path of `makemkvcon` 1.18.4 `0x730bb0` (Ghidra `FUN_00830bb0`).
///
/// When the buffer is not itself the container, the file loader walks it
/// `0x200` bytes at a time hunting an embedded `SDF0` (`0x730cdf`, `0x730d58`).
/// A candidate at `pos` is admitted when:
///
/// * `pos + 0x200 <= len` — the loop's own step invariant, stricter than the
///   `0x20` bytes it actually reads,
/// * magic [`crate::container::MAGIC`], version BE `!= 0` and
///   `< 0x10000000` (`0x730d26`–`0x730d3a`), and the `+0xc` word's top bit set
///   — the signed `< 0` test at `0x730d4a`,
/// * `take = min(span*16 + count*48 + 0x1024, len - pos)`, wrapping u32 as at
///   `0x730da1`–`0x730dca` — the loader reads that many bytes and hands them to
///   the acceptance gate.
///
/// The version gate (`(low16 == min_version || min_version == 0) && low16 >
/// floor`, `0x730d83`–`0x730d9f`) is **not** a header property: it depends on
/// which earlier candidates were accepted, so [`load_sdf_with`] applies it.
///
/// Admitted candidates in scan order; the gate and floor live in
/// [`load_sdf_with`].
pub fn embedded_sdf_candidates(data: &[u8]) -> Vec<(usize, usize)> {
    use crate::container::MAGIC;
    let mut out = Vec::new();
    for pos in (0..data.len()).step_by(0x200) {
        if pos + 0x200 > data.len() {
            break; // the loop guard at 0x730d58: no room for the next step
        }
        let h = &data[pos..pos + 0x20];
        if &h[..4] != MAGIC {
            continue;
        }
        let be = |o: usize| u32::from_be_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
        let (version, count, field3) = (be(4), be(8), be(12));
        if version == 0 || version > 0x0fff_ffff {
            continue;
        }
        if field3 < 0x8000_0000 {
            continue; // signed `< 0`: the flags word's top byte is 0x80
        }
        let span = field3 & 0x00ff_ffff;
        let expected = span
            .wrapping_mul(16)
            .wrapping_add(count.wrapping_mul(48))
            .wrapping_add(0x1024);
        let take = (expected as usize).min(data.len() - pos);
        out.push((pos, take));
    }
    out
}

/// Open EITHER a closed `sdf.bin` OR an open `openldb` dataset directory.
///
/// One helper, so every consumer gains the open format at once and none of them
/// grows its own copy of the "which kind is this?" question. This mirrors
/// `openldb.load_sdf`, which all four Python `--sdf` sites already use.
///
/// A closed container is **signature-verified before it is parsed** — the same
/// gate makemkvcon's own loader has (`0x726cd0` SHA-1, `0x727000` ECDSA,
/// `0x726d50` RSA-4096: header sanity, trailer descriptor, then the
/// ECDSA/AACS-curve or RSA trailer signature; an unsigned or tampered container
/// is refused before any record is touched). The verifier is
/// `ldb_net::signature` (ported from 1.18.4's `0x825f40` twin, session-044).
/// Before this, our loader accepted what makemkvcon's refuses — a parity gap,
/// now closed.
///
/// When the whole file is not a container, the 1.18.4 loader (`0x730bb0`,
/// Ghidra `FUN_00830bb0`) scans for an embedded one and gates each candidate in
/// turn. This entry point is the appdata.tar mode: it walks every `0x200` step
/// and the **newest accepted container** (highest low-16 version) wins.
pub fn load_sdf(path: impl AsRef<Path>) -> Result<Sdf, OpenLdbError> {
    load_sdf_with(path, 0, true)
}

/// The `-f`/`--sdf-file` mode of the same loader: only offset 0 is examined
/// (`0x730d5f`–`0x730d78`). A whole container loads; an embedded one past the
/// first `0x200`-byte step does not.
pub fn load_sdf_explicit(path: impl AsRef<Path>) -> Result<Sdf, OpenLdbError> {
    load_sdf_with(path, 0, false)
}

/// [`load_sdf`] with the 1.18.4 loader's two selection parameters.
///
/// `min_version` is `--sdf-version` (`0` = any); a nonzero value must match the
/// candidate's low 16 version bits exactly (the binary zero-extends those 16
/// bits and compares them with the full 32-bit argument at `0x730d8f`).
/// `scan_all` is the loader's fourth argument: `true` keeps scanning and
/// replaces an accepted container only with a strictly higher low-16 version
/// (`0x730d9f`, `0x730fe0`); `false` stops after offset 0.
///
/// The floor starts at 0 and moves only when a candidate passes the signature
/// gate, so a rejected candidate never raises it. The gate itself is
/// [`verify_and_parse`] (signature then parse); the version test is applied
/// before it, exactly as at `0x730d83`.
pub fn load_sdf_with(
    path: impl AsRef<Path>,
    min_version: u32,
    scan_all: bool,
) -> Result<Sdf, OpenLdbError> {
    let path = path.as_ref();
    if path.is_dir() && path.join(CORE_FILE).exists() {
        return OpenLdb::open(path)?.as_sdf();
    }
    let data = std::fs::read(path).map_err(|source| OpenLdbError::Open {
        path: path.to_path_buf(),
        source,
    })?;
    let mut floor = 0u32;
    let mut best: Option<Sdf> = None;
    let mut last_error: Option<OpenLdbError> = None;
    for (pos, take) in embedded_sdf_candidates(&data) {
        if !scan_all && pos != 0 {
            break; // `-f`: the binary stops after the offset-0 step
        }
        let version =
            u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let v16 = version & 0xffff;
        if (min_version == 0 || v16 == min_version) && v16 > floor {
            match verify_and_parse(&data[pos..pos + take]) {
                Ok(sdf) => {
                    floor = v16;
                    best = Some(sdf);
                }
                Err(error) => {
                    if last_error.is_none() {
                        last_error = Some(error);
                    }
                }
            }
        }
        if !scan_all {
            break;
        }
    }
    best.ok_or_else(|| {
        last_error.unwrap_or_else(|| OpenLdbError::Container("not an SDF0 container".to_string()))
    })
}
