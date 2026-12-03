//! Where the dataset lives, and — just as importantly — **saying which one was
//! used**.
//!
//! # Why a tool must print the path it loaded
//!
//! This project's answers are only as good as the bytes behind them. A drive
//! record that addresses the BU40N comes out of one specific container; a stale
//! copy in `~/.config` and a fresh one in the repository produce *different
//! answers to the same question*, and nothing in the answer says which was
//! asked. So every load reports its path **and how that path was chosen** —
//! `--dataset`, `$LDB_DATASET`, XDG config, the repository, the cache, beside
//! the executable, or a system share. Provenance travelling with the value is
//! the same rule the VID peek CDBs follow.
//!
//! # The default layout, modelled on libaacs
//!
//! libaacs reads `$XDG_CONFIG_HOME/aacs/keydb.cfg` and caches derived keys under
//! `$XDG_CACHE_HOME/aacs/`. The same split applies here and for the same reason
//! — one directory is *yours* and hand-editable, the other is *derived* and
//! throwaway:
//!
//! | | default | holds |
//! |---|---|---|
//! | config | `~/.config/openldb/` | the dataset you chose to install |
//! | cache | `~/.cache/openldb/` | fetched/derived copies, identify transcripts |
//!
//! Both honour `$XDG_CONFIG_HOME` / `$XDG_CACHE_HOME`, and `$LDB_DATASET`
//! overrides the search entirely — so the whole thing is redirectable without
//! recompiling or standing in a particular directory.

use std::path::{Path, PathBuf};

use crate::dataset::{CORE_FILE, SEALED_FILE, UNSEALED_FILE, UNSEALED_FILE_LEGACY};

/// The XDG-ish application directory name. One constant so config, cache and
/// data cannot drift apart into `openldb` / `ldb` / `open-ldb`.
pub const APP_DIR: &str = "openldb";

/// The name a container file is expected to have inside a dataset directory.
const CONTAINER_FILE: &str = "sdf.bin";

/// `$XDG_CONFIG_HOME/openldb`, else `~/.config/openldb`.
///
/// This is the **default home** for an installed dataset: the file a person put
/// there deliberately, and the one they can edit.
pub fn config_dir() -> Option<PathBuf> {
    xdg_dir("XDG_CONFIG_HOME", ".config")
}

/// `$XDG_CACHE_HOME/openldb`, else `~/.cache/openldb`.
///
/// Derived and discardable: a fetched dataset copy, and the drive-identification
/// transcripts (which are a *correctness* cache, since re-identifying a MediaTek
/// drive perturbs its vendor channel).
pub fn cache_dir() -> Option<PathBuf> {
    xdg_dir("XDG_CACHE_HOME", ".cache")
}

/// The XDG rule in one place: the env var if it is set **and absolute**, else
/// `$HOME/<fallback>`. An empty or relative `XDG_*` is invalid per the spec and
/// is ignored rather than producing a path relative to the working directory,
/// which would make the tool behave differently depending on where it was run.
fn xdg_dir(var: &str, fallback: &str) -> Option<PathBuf> {
    if let Some(v) = std::env::var_os(var) {
        let p = PathBuf::from(v);
        if p.is_absolute() {
            return Some(p.join(APP_DIR));
        }
    }
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(fallback).join(APP_DIR))
}

/// Which of the two things we were given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetKind {
    /// The open `openldb/1` JSON dataset — a directory holding `openldb-core.json`.
    OpenDataset,
    /// A closed `sdf.bin` container.
    Container,
}

impl DatasetKind {
    pub fn describe(self) -> &'static str {
        match self {
            DatasetKind::OpenDataset => "open JSON dataset",
            DatasetKind::Container => "sdf.bin container",
        }
    }
}

/// **Which rule picked this path.** The reason the report is worth printing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetOrigin {
    /// `--dataset` (or whatever the caller passed explicitly).
    Explicit,
    /// `$LDB_DATASET`.
    Environment,
    /// `$XDG_CONFIG_HOME/openldb` — the installed default.
    XdgConfig,
    /// `$XDG_CACHE_HOME/openldb` — a fetched or derived copy.
    XdgCache,
    /// Beside the executable, or one of its parents.
    BesideExecutable,
    /// `/usr/local/share/openldb` or `/usr/share/openldb`.
    SystemShare,
}

impl DatasetOrigin {
    /// The phrase a person can act on: it names the knob that produced this.
    pub fn describe(self) -> &'static str {
        match self {
            DatasetOrigin::Explicit => "given explicitly",
            DatasetOrigin::Environment => "$LDB_DATASET",
            DatasetOrigin::XdgConfig => "$XDG_CONFIG_HOME/openldb (the default)",
            DatasetOrigin::XdgCache => "$XDG_CACHE_HOME/openldb",
            DatasetOrigin::BesideExecutable => "beside the executable",
            DatasetOrigin::SystemShare => "a system share directory",
        }
    }
}

/// A located dataset: what it is, where it is, and why that one.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DatasetLocation {
    pub path: PathBuf,
    pub kind: DatasetKind,
    pub origin: DatasetOrigin,
}

impl DatasetLocation {
    /// The one line every tool prints before it loads anything.
    ///
    /// Two forms, because this line is on EVERY command and the interesting
    /// part is only interesting when it is unusual:
    ///
    /// ```text
    /// short  ~/.config/openldb (default)
    /// long   ~/.config/openldb  (open JSON dataset, $XDG_CONFIG_HOME/openldb (the default))
    /// ```
    ///
    /// The short form abbreviates `$HOME` and says `(default)` when the rule
    /// that fired is the expected one — a path you did not choose, found where
    /// it was supposed to be, is not news. Anything else NAMES the rule, so a
    /// dataset coming from somewhere surprising still says so without `-v`.
    pub fn describe(&self) -> String {
        let path = match std::env::var_os("HOME").map(PathBuf::from) {
            Some(home) => match self.path.strip_prefix(&home) {
                Ok(rest) => format!("~/{}", rest.display()),
                Err(_) => self.path.display().to_string(),
            },
            None => self.path.display().to_string(),
        };
        // The KIND is only worth saying when it is not the ordinary case: an
        // open dataset is what every command expects, a container is not, and
        // the two behave differently.
        let kind = match self.kind {
            DatasetKind::OpenDataset => String::new(),
            other => format!("{}, ", other.describe()),
        };
        match self.origin {
            DatasetOrigin::XdgConfig => format!("{path} ({kind}default)"),
            other => format!("{path} ({kind}{})", other.describe()),
        }
    }

    /// The full line, with the kind and the exact rule. `-v`, and `--json`.
    pub fn describe_long(&self) -> String {
        format!(
            "{}  ({}, {})",
            self.path.display(),
            self.kind.describe(),
            self.origin.describe()
        )
    }
}

/// Which of the two things the search was looking for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotFoundKind {
    /// An open `openldb/1` directory.
    Dataset,
    /// A closed `sdf.bin` container.
    Container,
}

/// Nothing was found, and here is everywhere that was looked.
///
/// "not found" without a search path is the least actionable message a tool can
/// produce, so the list is part of the error rather than a debug aid. The KIND
/// decides which flags the message names: advising `--dataset` to a caller who
/// needs `sdf.bin` sends them to the wrong knob and leaves them stuck.
#[derive(Clone, Debug)]
pub struct DatasetNotFound {
    pub kind: NotFoundKind,
    pub tried: Vec<PathBuf>,
}

impl std::fmt::Display for DatasetNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let looked = self
            .tried
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\n    ");
        match self.kind {
            NotFoundKind::Dataset => write!(
                f,
                "cannot find the open dataset. Pass --dataset <path>, set $LDB_DATASET, \
                 or install one at {}.\nLooked in:\n    {looked}",
                config_dir()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "~/.config/openldb".into()),
            ),
            NotFoundKind::Container => write!(
                f,
                "cannot find sdf.bin. Pass --sdf <path>, set $LDB_SDF, \
                 or install one at {}.\nLooked in:\n    {looked}",
                config_dir()
                    .map(|p| p.join(CONTAINER_FILE).display().to_string())
                    .unwrap_or_else(|| "~/.config/openldb/sdf.bin".into()),
            ),
        }
    }
}

impl std::error::Error for DatasetNotFound {}

/// Find the dataset, in the order a person would expect to be obeyed.
///
/// 1. **`explicit`** — taken as given and never second-guessed, so a wrong path
///    produces an error about the path *they* named rather than about our search.
/// 2. **`$LDB_DATASET`** — the scriptable override.
/// 3. **`$XDG_CONFIG_HOME/openldb`** — the installed default (libaacs's shape).
/// 4. **`$XDG_CACHE_HOME/openldb`** — a fetched or derived copy.
/// 5. **beside the executable** — an unpacked release directory.
/// 6. **`/usr/local/share/openldb`, `/usr/share/openldb`** — a packaged install.
///
/// **No step looks inside a checkout of this repository.** An earlier version
/// walked up from the working directory looking for `data/libredrive/openldb`, which meant
/// the tools behaved differently depending on where you were standing — and an
/// installed copy had a default that could never fire. The dataset now lives
/// where every other program's data lives, and `openldb store build` puts it
/// there.
///
/// Each directory is accepted if it holds `openldb-core.json` (the open dataset)
/// or `sdf.bin` (the container); an explicit path may also be either of those
/// files directly.
pub fn locate_dataset(explicit: Option<&Path>) -> Result<DatasetLocation, DatasetNotFound> {
    let mut tried: Vec<PathBuf> = Vec::new();

    if let Some(p) = explicit {
        // A path to one of the dataset's own files names the DATASET, not a
        // container: an explicit `openldb-core.json` used to be classified as a
        // container and then read as an SDF0 binary, which failed with "not an
        // SDF0 container" instead of opening the dataset beside it.
        if let Some(dir) = dataset_file_dir(p) {
            return Ok(DatasetLocation {
                path: dir,
                kind: DatasetKind::OpenDataset,
                origin: DatasetOrigin::Explicit,
            });
        }
        // Any other explicit path is honoured as-is. If it is a directory we
        // still work out which of the two kinds it holds, so the report stays
        // accurate.
        let kind = if p.is_dir() {
            if p.join(CONTAINER_FILE).is_file() && !p.join(CORE_FILE).is_file() {
                DatasetKind::Container
            } else {
                DatasetKind::OpenDataset
            }
        } else {
            DatasetKind::Container
        };
        let path = if kind == DatasetKind::Container && p.is_dir() {
            p.join(CONTAINER_FILE)
        } else {
            p.to_path_buf()
        };
        return Ok(DatasetLocation {
            path,
            kind,
            origin: DatasetOrigin::Explicit,
        });
    }

    if let Some(env) = std::env::var_os("LDB_DATASET") {
        let p = PathBuf::from(env);
        if let Some(hit) = accept(&p, DatasetOrigin::Environment, &mut tried) {
            return Ok(hit);
        }
    }
    if let Some(dir) = config_dir() {
        if let Some(hit) = accept(&dir, DatasetOrigin::XdgConfig, &mut tried) {
            return Ok(hit);
        }
    }
    if let Some(dir) = cache_dir() {
        if let Some(hit) = accept(&dir, DatasetOrigin::XdgCache, &mut tried) {
            return Ok(hit);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        // `skip(1)` drops the executable itself; four levels covers
        // `target/debug/ldb-disc` run from anywhere as well as an installed
        // `prefix/bin/ldb-disc` with the data one level up.
        for base in exe.ancestors().skip(1).take(4) {
            if let Some(hit) = accept(base, DatasetOrigin::BesideExecutable, &mut tried) {
                return Ok(hit);
            }
        }
    }
    for base in ["/usr/local/share", "/usr/share"] {
        let dir = Path::new(base).join(APP_DIR);
        if let Some(hit) = accept(&dir, DatasetOrigin::SystemShare, &mut tried) {
            return Ok(hit);
        }
    }
    Err(DatasetNotFound {
        kind: NotFoundKind::Dataset,
        tried,
    })
}

/// The directory a dataset-owned file belongs to, when `p` names one.
///
/// A dataset is a directory, but `--dataset` may name any of its files directly
/// (`INSTALL.md` promises this). The parent is the dataset.
fn dataset_file_dir(p: &Path) -> Option<PathBuf> {
    if !p.is_file() {
        return None;
    }
    let name = p.file_name()?.to_str()?;
    if !matches!(
        name,
        CORE_FILE | SEALED_FILE | UNSEALED_FILE | UNSEALED_FILE_LEGACY
    ) {
        return None;
    }
    Some(match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    })
}

/// Does `dir` hold something we can load? Records the attempt either way, so the
/// failure message can list every place that was looked at.
fn accept(dir: &Path, origin: DatasetOrigin, tried: &mut Vec<PathBuf>) -> Option<DatasetLocation> {
    tried.push(dir.to_path_buf());
    if dir.join(CORE_FILE).is_file() {
        return Some(DatasetLocation {
            path: dir.to_path_buf(),
            kind: DatasetKind::OpenDataset,
            origin,
        });
    }
    let container = dir.join(CONTAINER_FILE);
    if container.is_file() {
        return Some(DatasetLocation {
            path: container,
            kind: DatasetKind::Container,
            origin,
        });
    }
    None
}

// ---------------------------------------------------------------------------
// The container, and MakeMKV's own directory
// ---------------------------------------------------------------------------

/// Find `sdf.bin` the same way [`locate_dataset`] finds a dataset: **XDG first,
/// the repository only as a fallback.**
///
/// # Why this exists at all
///
/// `ldb-sdf` used to default its `--sdf` to the literal string
/// `"data/libredrive/container/sdf.bin"` — a path relative to the *working directory*, so the tool
/// worked at the top of a checkout and nowhere else, and an installed copy had
/// no default at all. A default that depends on where you stood when you typed
/// the command is not a default; it is a hidden argument.
///
/// Order — `explicit`, `$LDB_SDF`, `$XDG_CONFIG_HOME/openldb/sdf.bin`,
/// **`~/.MakeMKV/fw/sdf.bin`** (MakeMKV's own copy, see [`makemkv_sdf`]),
/// `$XDG_CACHE_HOME/openldb/sdf.bin`, then beside the executable, then the
/// system share dirs. **Nothing here looks inside a repository checkout** — see
/// [`locate_dataset`] for why that rule was removed.
pub fn locate_container(explicit: Option<&Path>) -> Result<PathBuf, DatasetNotFound> {
    let mut tried: Vec<PathBuf> = Vec::new();

    // Honoured as given, and never second-guessed: a wrong `--sdf` must produce
    // an error about the path the user named, not about our search.
    if let Some(p) = explicit {
        let p = if p.is_dir() {
            p.join(CONTAINER_FILE)
        } else {
            p.to_path_buf()
        };
        return Ok(p);
    }
    if let Some(env) = std::env::var_os("LDB_SDF") {
        let p = PathBuf::from(env);
        let p = if p.is_dir() {
            p.join(CONTAINER_FILE)
        } else {
            p
        };
        if accept_file(&p, &mut tried) {
            return Ok(p);
        }
    }
    // A copy the user placed in their own config dir wins: it is the one they
    // chose deliberately, exactly as for the dataset.
    if let Some(p) = config_dir().map(|d| d.join(CONTAINER_FILE)) {
        if accept_file(&p, &mut tried) {
            return Ok(p);
        }
    }
    // Then MakeMKV's OWN copy. MEASURED, not assumed: MakeMKV keeps the
    // container at `~/.MakeMKV/fw/sdf.bin`, beside the firmware images it
    // downloads -- it is NOT inside `_private_data.tar` (that archive holds the
    // 609 `hkd_*.bin`, some individual `sdf_000000xx.bin` RECORDS, and the MKB
    // saves). On any machine with MakeMKV installed this is the real file, and
    // it is the one nobody has to copy anywhere first.
    if let Some(p) = makemkv_sdf() {
        if accept_file(&p, &mut tried) {
            return Ok(p);
        }
    }
    if let Some(p) = cache_dir().map(|d| d.join(CONTAINER_FILE)) {
        if accept_file(&p, &mut tried) {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for base in exe.ancestors().skip(1).take(4) {
            let p = base.join(CONTAINER_FILE);
            if accept_file(&p, &mut tried) {
                return Ok(p);
            }
        }
    }
    for base in ["/usr/local/share", "/usr/share"] {
        let p = Path::new(base).join(APP_DIR).join(CONTAINER_FILE);
        if accept_file(&p, &mut tried) {
            return Ok(p);
        }
    }
    Err(DatasetNotFound {
        kind: NotFoundKind::Container,
        tried,
    })
}

/// Is this an existing file? Records the attempt either way, so a failure can
/// list every path that was looked at -- the same contract as [`accept`].
fn accept_file(p: &Path, tried: &mut Vec<PathBuf>) -> bool {
    tried.push(p.to_path_buf());
    p.is_file()
}

/// **Where the store folder is**: `explicit` > `$LDB_HOME` > `$XDG_CONFIG_HOME/openldb`.
///
/// The store holds `keystore.json`, `learned.keydb.cfg` and `keydb.cfg` -- the
/// things a person installs or edits by hand, which is why it is config and not
/// data. This rule lived in `ldb-keystore::locate`, and then a second copy of it
/// grew in the CLI layer; both now call this, because two implementations of
/// "where does the store live" is precisely the drift this refactor is about.
pub fn store_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(h) = std::env::var_os("LDB_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(h));
    }
    config_dir()
}

/// The community catalogue inside the store: `<store>/keydb.cfg`.
pub fn keydb_path(explicit: Option<&Path>) -> Option<PathBuf> {
    Some(store_dir(explicit)?.join("keydb.cfg"))
}

/// MakeMKV's own settings directory: `$MAKEMKV_HOME`, else `~/.MakeMKV`.
///
/// Not XDG, and deliberately so -- this is **another program's** directory and
/// we do not get to choose where it puts things. It is resolved here rather
/// than written as the literal `"~/.MakeMKV/..."`, because a tilde is expanded
/// by the *shell*, and a default value never passes through one: the string
/// reached `open()` verbatim and every default-path run failed on a directory
/// called `~`.
pub fn makemkv_dir() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("MAKEMKV_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(v));
    }
    Some(PathBuf::from(std::env::var_os("HOME")?).join(".MakeMKV"))
}

/// `~/.MakeMKV/_private_data.tar` — the archive `ldb-hkd` reads.
///
/// MEASURED on a real install: 617 entries, of which 609 are `hkd_*.bin`. The
/// rest are `sdf_000000xx.bin` (individual sdf RECORDS, not the container),
/// `MKB_v*_save.tgz` and `--index-*.bin`.
pub fn makemkv_private_data() -> Option<PathBuf> {
    Some(makemkv_dir()?.join("_private_data.tar"))
}

/// `~/.MakeMKV/fw/sdf.bin` — MakeMKV's own copy of the container.
///
/// **Not** in `_private_data.tar`, which is the natural guess: it sits in the
/// `fw` subdirectory beside the drive firmware images MakeMKV downloads
/// (`DE_LG_BU40N_1.03_MK.bin` and friends). Checked on a live install before
/// this was written down.
pub fn makemkv_sdf() -> Option<PathBuf> {
    Some(makemkv_dir()?.join("fw").join(CONTAINER_FILE))
}
