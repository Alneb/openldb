//! Finding a disc's **conversion table on disk**, and loading it.
//!
//! Transcribed from libbdplus (`src/libbdplus/bdplus.c` `bdplus_start` and
//! `src/libbdplus/internal.c` `bdplus_disc_findcachefile`,
//! LGPL-2.1-or-later) — the same reference as the rest of this crate.
//!
//! # The key fact that makes the whole loader work
//!
//! A cached conversion table is named after the disc it belongs to: the
//! filename must begin with the **32 hex digits of the first 16 bytes of the
//! disc's AACS media key** and end in `.bin` (case-insensitive on the
//! prefix; the comparison is over the lowercased name). The media key comes
//! out of the AACS ladder — which this project's rip already computes — so
//! "is there a table for this disc?" is one directory scan, and a table
//! found this way is *for this disc* by construction, not by metadata.
//!
//! The distributed tables (the `bdplus_tables` archives) follow exactly this
//! convention: `<mk-hex>_<title>.bin`.
//!
//! # The search, in the reference's order
//!
//! 1. `$BDPLUS_CONVTAB` — a whole FILE path, used directly and unchecked
//!    against the media key (the reference reads the env var before any
//!    scanning and opens whatever it names);
//! 2. `<config home>/bdplus/convtab/` — `$XDG_CONFIG_HOME` else
//!    `$HOME/.config`;
//! 3. `<cache home>/bdplus/convtab/` — `$XDG_CACHE_HOME` else
//!    `$HOME/.cache`;
//! 4. each entry of `$XDG_CONFIG_DIRS` (else `/etc/xdg`) + `/bdplus/convtab/`.
//!
//! First match wins. A directory that merely exists does not count — only a
//! matching filename does.
//!
//! # What loading means
//!
//! `segment_load` + `segment_activateTable`, as `bdplus_start` does them:
//! parse (a `SEGK0…` prefix routes to the mask-file parser instead), drop
//! the table entirely if the reference's own entry sanity check rejects
//! ANY entry, then mark every segment decrypted and every entry active.
//! What comes back is ready to patch with.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use crate::segment::ConvTable;

/// The cache subdirectory libbdplus scans, under each config/cache root.
const CONVTAB_DIR: &str = "bdplus/convtab";
/// The env override `bdplus_start` honours before any scanning.
const CONVTAB_ENV: &str = "BDPLUS_CONVTAB";

/// Lowercased first-32-hex-digit prefix of the media key.
fn mk_prefix(media_key: &[u8; 16]) -> String {
    media_key.iter().map(|b| format!("{b:02x}")).collect()
}

/// `bdplus_disc_findcachefile` — the file a table for THIS media key would
/// be cached as, found by the reference's whole search.
pub fn cache_file_for(media_key: &[u8; 16]) -> Option<PathBuf> {
    // The env override comes first and is used AS GIVEN — the reference
    // neither checks it against the key nor requires the .bin suffix.
    if let Ok(path) = std::env::var(CONVTAB_ENV) {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }

    let prefix = mk_prefix(media_key);
    let mut roots: Vec<PathBuf> = Vec::new();

    // config home: $XDG_CONFIG_HOME else $HOME/.config
    if let Some(x) = nonempty("XDG_CONFIG_HOME") {
        roots.push(PathBuf::from(x));
    } else if let Some(home) = nonempty("HOME") {
        roots.push(PathBuf::from(home).join(".config"));
    }
    // cache home: $XDG_CACHE_HOME else $HOME/.cache
    if let Some(x) = nonempty("XDG_CACHE_HOME") {
        roots.push(PathBuf::from(x));
    } else if let Some(home) = nonempty("HOME") {
        roots.push(PathBuf::from(home).join(".cache"));
    }
    // system config dirs: $XDG_CONFIG_DIRS (colon-separated) else /etc/xdg
    let system = match nonempty("XDG_CONFIG_DIRS") {
        Some(dirs) => dirs
            .split(':')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect::<Vec<_>>(),
        None => vec!["/etc/xdg".to_string()],
    };
    for d in system {
        roots.push(PathBuf::from(d));
    }

    for root in roots {
        let dir = root.join(CONVTAB_DIR);
        if let Some(found) = scan(&dir, &prefix) {
            return Some(found);
        }
    }
    None
}

fn nonempty(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => None,
    }
}

/// `_cache_scanpath`: the first entry whose lowercased name starts with the
/// media-key prefix and ends `.bin`.
fn scan(dir: &Path, prefix: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut names: Vec<_> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // Deterministic order: the reference takes whichever readdir yields
    // first; a scan should not depend on directory order, so sort.
    names.sort();
    for name in names {
        let lower = name.to_lowercase();
        if lower.len() >= 36 && lower.starts_with(prefix) && lower.ends_with(".bin") {
            return Some(dir.join(&name));
        }
    }
    None
}

/// `segment_load` + `segment_validateTable` + `segment_activateTable`, as
/// `bdplus_start` loads a cached table. A table whose entries the reference
/// would reject is dropped whole — an error, not a partial patch.
pub fn load_cached(media_key: &[u8; 16]) -> Result<ConvTable, String> {
    let path = cache_file_for(media_key)
        .ok_or_else(|| "no cached conversion table found for this disc's media key".to_string())?;
    load_file(&path)
}

/// The same load for an explicit path (what `$BDPLUS_CONVTAB` points at).
pub fn load_file(path: &Path) -> Result<ConvTable, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() < 2 || bytes.len() > crate::segment::MAX_TABLE_LEN {
        return Err(format!(
            "{}: {} bytes is not a conversion table size (2..=4 MiB)",
            path.display(),
            bytes.len()
        ));
    }

    // `segment_load`'s dispatch: a SEGK file is a mask table, anything else
    // a plain one.
    let is_segk = bytes.len() > 8 && bytes.starts_with(b"SEGK0");
    let mut ct = if is_segk {
        let mut ct = ConvTable::default();
        ct.set_masks(&bytes)
            .map_err(|e| format!("{}: mask file rejected: {e:?}", path.display()))?;
        ct
    } else {
        ConvTable::parse(&bytes)
            .map_err(|e| format!("{}: conversion table rejected: {e:?}", path.display()))?
    };

    // "dropping broken cached conversion table (%d invalid entries)" — a
    // cached table with ANY invalid entry is refused, not patched with.
    let errors = ct.validate();
    if errors != 0 {
        return Err(format!(
            "{}: dropping broken conversion table ({errors} invalid entries)",
            path.display()
        ));
    }
    ct.activate();
    Ok(ct)
}
