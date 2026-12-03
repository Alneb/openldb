//! The committed disc skeletons, `data/disc/discs/<TITLE>/BDMV/…`.
//!
//! A skeleton is everything on a disc except `STREAM/`: playlists, clip info,
//! the navigation programs and the BD-J jars. It is what title selection and
//! track derivation read, so it is what the comparisons against `makemkvcon`
//! need.
//!
//! # Missing fixtures
//!
//! By default a missing skeleton or capture fixture prints an explicit
//! `SKIPPED: …` line naming the path and the dump command, and the test
//! returns — a fresh clone with no disc must still build and test cleanly.
//! `LDB_STRICT_FIXTURES=1` restores the maintainer gate's deliberate failure:
//! the test panics with `MISSING FIXTURE` instead. `docs/scripts/gate.sh`
//! exports it, so the gate is exactly as strict as it has always been.
//!
//! How to produce a skeleton: `data/disc/discs/README.md`.

#![allow(dead_code)] // each test binary uses its own subset

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Whether a missing fixture is a failure instead of a documented skip.
pub fn strict_fixtures() -> bool {
    std::env::var_os("LDB_STRICT_FIXTURES").is_some()
}

/// Report a missing fixture, and either panic (strict) or return so the caller
/// can skip. Never silent: the skip names the path and how to obtain it.
fn missing(what: &str) {
    if strict_fixtures() {
        panic!(
            "MISSING FIXTURE: {what} -- see data/disc/discs/README.md for the dump command \
             (LDB_STRICT_FIXTURES is set, so this is a failure)"
        );
    }
    eprintln!(
        "SKIPPED: {what} -- see data/disc/discs/README.md for the dump command; \
         set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure"
    );
}

/// A disc whose skeleton the suite expects to find.
#[derive(Clone, Copy, Debug)]
pub enum Disc {
    Alien,
    Idaho,
}

impl Disc {
    fn dir(self) -> &'static str {
        match self {
            Disc::Alien => "ALIEN",
            Disc::Idaho => "MY_OWN_PRIVATE_IDAHO",
        }
    }
    /// Names another dump of the SAME disc (the directory holding `BDMV/`).
    fn override_var(self) -> &'static str {
        match self {
            Disc::Alien => "LDB_ALIEN_TREE",
            Disc::Idaho => "LDB_IDAHO_TREE",
        }
    }
}

fn repo_data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc")
}

/// A file under `data/disc/fixtures/`, or `None` with the documented skip.
pub fn fixture(name: &str) -> Option<PathBuf> {
    let p = repo_data().join("fixtures").join(name);
    if p.is_file() {
        return Some(p);
    }
    missing(&format!("fixture {} is not a file", p.display()));
    None
}

/// A skeleton on disk. Every accessor panics on a missing member, naming it.
pub struct Tree {
    bdmv: PathBuf,
    how: String,
}

impl Tree {
    pub fn of(disc: Disc) -> Option<Tree> {
        let var = disc.override_var();
        match std::env::var(var) {
            Ok(root) => Tree::at(PathBuf::from(root), format!("${var}")),
            Err(_) => Tree::at(
                repo_data().join("discs").join(disc.dir()),
                format!("the committed {disc:?} fixture"),
            ),
        }
    }

    /// The tree the diagnostic dumps read: `$LDB_TREE` for a disc under
    /// investigation, the committed ALIEN skeleton otherwise.
    pub fn investigated() -> Option<Tree> {
        match std::env::var("LDB_TREE") {
            Ok(root) => Tree::at(PathBuf::from(root), "$LDB_TREE".into()),
            Err(_) => Tree::of(Disc::Alien),
        }
    }

    fn at(root: PathBuf, how: String) -> Option<Tree> {
        let bdmv = root.join("BDMV");
        if !bdmv.is_dir() {
            missing(&format!("{how} has no {}", bdmv.display()));
            return None;
        }
        Some(Tree { bdmv, how })
    }

    fn member(&self, name: &str) -> PathBuf {
        let p = self.bdmv.join(name);
        assert!(
            p.exists(),
            "MISSING FIXTURE: {} lacks {}",
            self.how,
            p.display()
        );
        p
    }

    pub fn describe(&self) -> String {
        format!("{} ({})", self.bdmv.display(), self.how)
    }
    pub fn playlist_dir(&self) -> PathBuf {
        self.member("PLAYLIST")
    }
    pub fn clipinf_dir(&self) -> PathBuf {
        self.member("CLIPINF")
    }
    pub fn jar_dir(&self) -> PathBuf {
        self.member("JAR")
    }
    pub fn movie_object(&self) -> PathBuf {
        self.member("MovieObject.bdmv")
    }

    /// Every `.mpls`, parsed, keyed by file name. One reader for every test: a
    /// selection compared against MakeMKV is only evidence if the input set was
    /// the one MakeMKV saw.
    pub fn playlists(&self) -> BTreeMap<String, ldb_disc::mpls::Mpls> {
        let out: BTreeMap<_, _> = files_with_ext(&self.playlist_dir(), "mpls")
            .into_iter()
            .filter_map(|(name, bytes)| Some((name, ldb_disc::mpls::parse(&bytes)?)))
            .collect();
        assert!(
            !out.is_empty(),
            "no playlist parsed out of {}",
            self.describe()
        );
        out
    }

    /// Every `.clpi`, parsed, keyed by STEM (`"00274"`) -- how a PlayItem names
    /// its clip, and therefore how `titles::select` looks one up.
    pub fn clips(&self) -> BTreeMap<String, ldb_disc::clpi::Clpi> {
        let out: BTreeMap<_, _> = files_with_ext(&self.clipinf_dir(), "clpi")
            .into_iter()
            .filter_map(|(name, bytes)| {
                let stem = name
                    .rsplit_once('.')
                    .map_or(name.as_str(), |(s, _)| s)
                    .to_string();
                Some((stem, ldb_disc::clpi::parse(&bytes)?))
            })
            .collect();
        assert!(!out.is_empty(), "no clip parsed out of {}", self.describe());
        out
    }
}

/// `(file name, bytes)` for every file in `dir` with this extension, sorted.
pub fn files_with_ext(dir: &Path, ext: &str) -> Vec<(String, Vec<u8>)> {
    let rd = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut out: Vec<(String, Vec<u8>)> = rd
        .map(|e| e.expect("directory entry").path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)))
        .map(|p| {
            let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (
                p.file_name()
                    .expect("file name")
                    .to_string_lossy()
                    .to_string(),
                bytes,
            )
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}
