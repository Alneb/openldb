//! The three path flags, defined ONCE for every `ldb` binary.
//!
//! # Why this is a crate and not five copies
//!
//! Before this existed each binary invented its own convention, and the result
//! was a tool set that disagreed with itself about where anything lived:
//!
//! | binary | dataset default | store default |
//! |---|---|---|
//! | `ldb-aacs` | `~/.config/openldb` | `~/.config/openldb` |
//! | `ldb-disc` | located, XDG first | `~/.config/openldb` |
//! | `ldb-sdf` | **`data/libredrive/openldb`**, relative to the working directory | — |
//! | `ldb-hkd` | — | the literal string `"~/.MakeMKV/..."` |
//! | `ldb-keydump` | — | **`makemkv/makemkvcon/makemkvcon"`**, relative to the cwd |
//!
//! Two of those defaults only resolve at the top of a checkout of this
//! repository, and one of them could not resolve at all (a tilde is expanded by
//! the shell, and a `default_value` never passes through one). **A default that
//! depends on where you were standing when you typed the command is not a
//! default, it is a hidden argument** — and an installed copy of these tools had
//! no working default at all.
//!
//! So: **XDG everywhere, by rule, and a flag to override every one of them.**
//! The flags are `global = true`, so they may be given before or after the
//! subcommand, and they mean the same thing in every binary because they are
//! literally the same struct.

use std::path::PathBuf;

/// `--dataset`, `--store`, `--cache`: flatten this into a binary's `Cli` and it
/// inherits the whole convention.
///
/// Every field is an `Option`, and **that is the point**: `None` means "resolve
/// it by the rule", which is a decision a library makes (and can explain), not
/// a string baked into an argument parser. `Some` means the user named a path,
/// which is honoured exactly as given.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct PathArgs {
    /// The open dataset directory, or an sdf.bin.
    ///
    /// Default: $LDB_DATASET, then $XDG_CONFIG_HOME/openldb (i.e.
    /// ~/.config/openldb), then ~/.cache/openldb, then beside the executable,
    /// then /usr/share/openldb. The path AND the rule that chose it are
    /// printed. No step looks inside a source checkout.
    // The `--dir` alias is GONE. It was kept for `ldb-sdf`, whose flag was
    // spelled that way back when its default was the repo-relative
    // `data/libredrive/openldb`; that default no longer exists, and a GLOBAL alias called
    // `--dir` collides with `openldb store hkd --dir` (the directory of
    // extracted hkd members). One name, one meaning.
    #[arg(long, global = true, value_name = "DIR")]
    pub dataset: Option<PathBuf>,

    /// The folder holding keystore.json, learned.keydb.cfg and keydb.cfg.
    /// Default: $LDB_HOME, else ~/.config/openldb (honours $XDG_CONFIG_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    pub store: Option<PathBuf>,

    /// The folder for derived, discardable files: cached MKB dumps and drive
    /// identification transcripts. Default: ~/.cache/openldb (honours
    /// $XDG_CACHE_HOME).
    #[arg(long, global = true, value_name = "DIR")]
    pub cache: Option<PathBuf>,
}

impl PathArgs {
    /// Where the store lives. `--store` > `$LDB_HOME` > XDG config.
    ///
    /// The resolution rule itself lives in `ldb-keystore`; this is the flag
    /// bound to it, so no binary can bind it differently.
    pub fn store_dir(&self) -> Result<PathBuf, String> {
        // Explicit beats environment beats default, and the order is decided
        // ONCE, in the library: this is a flag bound to a rule, not a second
        // copy of it.
        resolve(
            ldb_openldb::store_dir(self.store.as_deref()),
            "$LDB_HOME or $XDG_CONFIG_HOME/openldb",
        )
    }

    /// Where discardable derived files go. `--cache` > XDG cache.
    pub fn cache_dir(&self) -> Result<PathBuf, String> {
        resolve(
            self.cache.clone().or_else(ldb_openldb::cache_dir),
            "$XDG_CACHE_HOME/openldb",
        )
    }

    /// The dataset, located and **explained**: the returned value carries which
    /// rule found it, because two datasets give different answers to the same
    /// question and nothing in an answer says which one produced it.
    pub fn dataset(&self) -> Result<ldb_openldb::DatasetLocation, ldb_openldb::DatasetNotFound> {
        ldb_openldb::locate_dataset(self.dataset.as_deref())
    }

    /// The closed container, located XDG-first (see
    /// [`ldb_openldb::locate_container`]). Only `ldb-sdf` needs this.
    pub fn container(&self) -> Result<PathBuf, ldb_openldb::DatasetNotFound> {
        ldb_openldb::locate_container(self.dataset.as_deref())
    }
}

/// A flag, else the XDG rule, else an error that NAMES the variable that would
/// have fixed it. Failing with "no home directory" and nothing else was the
/// other half of the old confusion.
fn resolve(resolved: Option<PathBuf>, what: &str) -> Result<PathBuf, String> {
    resolved.ok_or_else(|| {
        format!("cannot work out {what}: $HOME is unset -- pass the path explicitly")
    })
}
