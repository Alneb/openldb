//! **Which Xlet a disc starts, from the disc's own files.**
//!
//! A BD-J title names no playlist, but it does name an application: `index.bdmv`
//! points at a `.bdjo`, and the BDJO's management table names the JAR and the
//! initial class. That is the half of "what plays" that is static, and a player
//! should be able to say it before it runs anything — a run that loads the wrong
//! class looks exactly like a disc with no menu.
//!
//! # The JAR rule is MakeMKV's, not a guess
//!
//! The decompiled `FUN_006e2600` takes the application's base directory, skips
//! a leading `/`, takes the leading path component, and parses it as a decimal
//! JAR id when it is under seven characters. So `"00001"` is `00001.jar` and
//! `"00001/base"` still is. The classpath extension is the fallback, and this
//! crate does not have it in [`ldb_disc::bdjo::Application`]; when the base
//! directory does not name a JAR, the BDJO's own cache table is consulted.
//!
//! This module READS; it does not run. The answer here is what libbluray will
//! load, which is why it belongs in the player's log and not in the scan.

use std::fmt;
use std::path::{Path, PathBuf};

use ldb_disc::bdjo;
use ldb_disc::index::{self, ObjectRef};

/// One Xlet the BDJO declares, translated from its base directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XletApp {
    /// The `.bdjo` file's stem, e.g. `00000`.
    pub bdjo: String,
    /// The application name as the disc writes it (`StandardMenuXlet`), which
    /// is informational and not the class name.
    pub name: String,
    /// The raw base directory (`00001`, `/00001/base`).
    pub base_directory: String,
    /// The initial class (`TestXlet`, `com.example.Menu`).
    pub class_name: String,
    /// `BDMV/JAR/<id>.jar`, relative to the disc root, when one was named.
    pub jar: Option<String>,
    /// Whether that JAR is on this tree. A missing JAR is a fact a run should
    /// report before blaming the disc's Java.
    pub jar_exists: bool,
}

impl fmt::Display for XletApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let jar = match &self.jar {
            Some(jar) if self.jar_exists => jar.clone(),
            Some(jar) => format!("{jar} (MISSING)"),
            None => "no named JAR".to_string(),
        };
        let class = if self.class_name.is_empty() {
            "(no initial class)"
        } else {
            self.class_name.as_str()
        };
        write!(
            f,
            "{class} from {jar} [BDJO {}, base {:?}]",
            self.bdjo, self.base_directory
        )
    }
}

/// The decimal JAR id a base directory names, by the rule in the module note.
fn jar_id(base_directory: &str) -> Option<String> {
    let base = base_directory.trim_start_matches('/');
    let first = base.split('/').next()?;
    if first.is_empty() || first.len() >= 7 || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(first.to_string())
}

/// Parse `<tree>/BDMV/BDJO/<id>.bdjo` and translate every application.
///
/// Falls back to `/BDMV/BACKUP/BDJO` like libbluray does: a disc with a damaged
/// primary object still has a player-readable one.
pub fn resolve(tree: impl AsRef<Path>, bdjo_id: &str) -> Result<Vec<XletApp>, String> {
    let tree = tree.as_ref();
    let mut candidates = vec![
        tree.join("BDMV")
            .join("BDJO")
            .join(format!("{bdjo_id}.bdjo")),
        tree.join("BDMV")
            .join("BACKUP")
            .join("BDJO")
            .join(format!("{bdjo_id}.bdjo")),
    ];
    let path: PathBuf = loop {
        match candidates.first() {
            Some(p) if p.is_file() => break p.clone(),
            Some(_) => {
                candidates.remove(0);
            }
            None => {
                return Err(format!(
                    "{}: no /BDMV/BDJO/{bdjo_id}.bdjo (or its BACKUP copy)",
                    tree.display()
                ))
            }
        }
    };
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let parsed = bdjo::parse(&bytes)
        .ok_or_else(|| format!("{}: not a BDJO file (no BDJO magic)", path.display()))?;

    let mut out = Vec::new();
    for app in &parsed.applications {
        let jar_id = jar_id(&app.base_directory).or_else(|| {
            // Last resort: a single cache entry is the only unambiguous JAR
            // the object names. (`ldb_disc` keeps the wire-accurate class
            // separately, so there is no classpath string to try here.)
            let mut numeric = parsed
                .cache
                .iter()
                .filter_map(|c| jar_id(&c.name))
                .collect::<Vec<_>>();
            numeric.sort();
            numeric.dedup();
            if numeric.len() == 1 {
                numeric.pop()
            } else {
                None
            }
        });
        let jar = jar_id.as_ref().map(|id| format!("BDMV/JAR/{id}.jar"));
        let jar_exists = jar.as_ref().is_some_and(|j| tree.join(j).is_file());
        out.push(XletApp {
            bdjo: bdjo_id.to_string(),
            name: app.name.clone(),
            base_directory: app.base_directory.clone(),
            class_name: app.class_name.clone(),
            jar,
            jar_exists,
        });
    }
    if out.is_empty() {
        return Err(format!("{}: BDJO declares no applications", path.display()));
    }
    Ok(out)
}

/// The application `index.bdmv`'s FirstPlayback names, when it is BD-J.
///
/// This is the one the player will actually start on `bd_play`. `None` means
/// the disc's first playback is HDMV (or the index has no BD-J entry), which is
/// not an error: there is simply no Xlet to name.
pub fn first_playback(tree: impl AsRef<Path>) -> Result<Option<XletApp>, String> {
    let tree = tree.as_ref();
    let path = tree.join("BDMV").join("index.bdmv");
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let index = index::parse(&bytes)
        .ok_or_else(|| format!("{}: not an index.bdmv (no INDX magic)", path.display()))?;
    let Some(slot) = index.first_playback.as_ref() else {
        return Ok(None);
    };
    let ObjectRef::Bdjo(id) = &slot.object else {
        return Ok(None);
    };
    Ok(resolve(tree, id)?.into_iter().next())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jar_rule_takes_the_leading_decimal_component() {
        assert_eq!(jar_id("00001").as_deref(), Some("00001"));
        assert_eq!(jar_id("/00001").as_deref(), Some("00001"));
        assert_eq!(jar_id("00001/base").as_deref(), Some("00001"));
        // 7 characters or more is a classpath string, not a JAR id.
        assert_eq!(jar_id("0000001"), None);
        assert_eq!(jar_id("base"), None);
        assert_eq!(jar_id(""), None);
    }

    /// The committed ALIEN skeleton is the only real BDJO this project has, and
    /// its app table is what MakeMKV's own walk reads. Skipped explicitly when
    /// the data tree is absent, exactly as the other fixture tests are.
    #[test]
    fn alien_first_playback_is_the_standard_menu_xlet() {
        let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/ALIEN");
        if !tree.join("BDMV/index.bdmv").is_file() {
            eprintln!("SKIPPED: ALIEN skeleton at {}", tree.display());
            return;
        }
        let app = first_playback(&tree)
            .expect("ALIEN index should parse")
            .expect("ALIEN first playback is BD-J");
        assert_eq!(app.base_directory, "04001");
        assert_eq!(app.class_name, "com.foxbd.sdac.alien.ww.StandardMenuXlet");
        assert_eq!(app.jar.as_deref(), Some("BDMV/JAR/04001.jar"));
        assert!(app.jar_exists);
    }
}
