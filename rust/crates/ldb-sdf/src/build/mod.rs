//! The five files of the open dataset, built from the closed container.
//!
//! One module per builder, mirroring `openldb.py`'s `build_core` /
//! `build_sealed` / `build_drives` / `build_keys` / `build_salts`; `text`
//! holds the two plain-text companions.

mod core;
mod drives;
mod sealed;
mod text;

pub use core::build_core;
pub use drives::build_drives;
pub use sealed::build_sealed;
pub use text::{build_keys, build_salts};

use serde_json::Value;
use std::path::Path;

use crate::{SdfError, COMPUTED};

/// The five files, in the order `openldb.py build` writes them.
pub struct BuildOutput {
    pub core: Value,
    pub sealed: Value,
    pub drives: Value,
    pub keys: String,
    pub salts: String,
}

/// Write the five files into `out` (creating it), each created **0600 from
/// birth** by `ldb_openldb::write_atomically`.
///
/// The unsealed half can carry clear CPS unit keys and the core carries the
/// container-derived record material, so a `fs::write` at the process umask is
/// not acceptable even for the instant before a `chmod`. `write_atomically`
/// opens the temp with `OpenOptions::mode(0o600)` and renames it, so the final
/// inode never had another mode.
pub fn write_files(out: &Path, files: &[(&'static str, String)]) -> Result<(), SdfError> {
    std::fs::create_dir_all(out).map_err(|source| SdfError::Io {
        path: out.to_path_buf(),
        source,
    })?;
    for (name, text) in files {
        let path = out.join(name);
        ldb_openldb::write_atomically(&path, text.as_bytes())?;
    }
    Ok(())
}

impl BuildOutput {
    /// `(filename, bytes)` for each file, ready to write.
    pub fn files(&self) -> Result<Vec<(&'static str, String)>, SdfError> {
        Ok(vec![
            (ldb_openldb::CORE_FILE, crate::pyjson::dumps(&self.core)?),
            (
                ldb_openldb::SEALED_FILE,
                crate::pyjson::dumps(&self.sealed)?,
            ),
            (
                ldb_openldb::UNSEALED_FILE,
                crate::pyjson::dumps(&self.drives)?,
            ),
            (text::SALTS_FILE, self.salts.clone()),
            (text::KEYS_FILE, self.keys.clone()),
        ])
    }
}

// ---------------------------------------------------------------------------
// Filling a knowledge template
// ---------------------------------------------------------------------------

/// Replace one dotted path's value in a knowledge template.
///
/// # Why this refuses instead of inserting
///
/// The template is generated from the Python that owns the prose
/// (`python/libredrive/export_knowledge.py`). If Python renames a key, drops a section
/// or adds one, this builder must **stop**, not quietly write a document with a
/// missing field or a stray `@@COMPUTED@@` string in it. So the path must exist
/// AND currently hold the sentinel: anything else means the two sides have
/// drifted, and the error names the path and how to regenerate.
pub(crate) fn fill(
    doc: &mut Value,
    file: &'static str,
    path: &str,
    value: Value,
) -> Result<(), SdfError> {
    let parts: Vec<&str> = path.split('.').collect();
    let mut node = doc;
    for p in &parts[..parts.len() - 1] {
        node = node.get_mut(*p).ok_or_else(|| SdfError::Template {
            file,
            problem: format!("path {path:?} does not exist (stopped at {p:?})"),
        })?;
    }
    let last = parts[parts.len() - 1];
    let slot = node.get_mut(last).ok_or_else(|| SdfError::Template {
        file,
        problem: format!("path {path:?} does not exist"),
    })?;
    if slot.as_str() != Some(COMPUTED) {
        return Err(SdfError::Template {
            file,
            problem: format!(
                "path {path:?} holds {slot} rather than the {COMPUTED} sentinel, so either \
                 the template was not regenerated or this builder is filling in a value \
                 the exporter no longer blanks"
            ),
        });
    }
    // Assigning through the existing slot keeps the key's POSITION, which is
    // what makes the output match Python's dict insertion order.
    *slot = value;
    Ok(())
}

/// Fail if any sentinel survived. The check that makes `fill` worth having.
pub(crate) fn assert_filled(doc: &Value, file: &'static str) -> Result<(), SdfError> {
    fn walk(node: &Value, at: &str, found: &mut Vec<String>) {
        match node {
            Value::String(s) if s == COMPUTED => found.push(at.to_string()),
            Value::Object(map) => {
                for (k, v) in map {
                    walk(v, &format!("{at}.{k}"), found);
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    walk(v, &format!("{at}[{i}]"), found);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(doc, "", &mut found);
    if found.is_empty() {
        return Ok(());
    }
    Err(SdfError::Template {
        file,
        problem: format!(
            "{} path(s) still hold the sentinel and would ship as the literal text \
             {COMPUTED}: {}",
            found.len(),
            found.join(", ")
        ),
    })
}

pub(crate) fn parse_template(file: &'static str, text: &str) -> Result<Value, SdfError> {
    serde_json::from_str(text).map_err(|e| SdfError::Template {
        file,
        problem: format!("is not valid JSON: {e}"),
    })
}
