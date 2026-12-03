//! The **player image** — BD+'s licensed input.
//!
//! Transcribed from libbdplus (`src/libbdplus/bdplus_config.c`,
//! LGPL-2.1-or-later).
//!
//! # What this is, and why it is not in this repository
//!
//! BD+ content code interrogates the player it is running on, and it expects a
//! real one: a memory image of a licensed player, with its executable, its
//! name, its version and its keys. It is the one input that cannot be derived
//! from the disc — BD+'s equivalent of AACS device keys — and it belongs to
//! whoever licensed the player, not to this project. So it is READ from
//! `~/.config/bdplus/vm0`, which is where libbdplus reads it from, and no part
//! of it is vendored here.
//!
//! Using libbdplus's own directory rather than inventing a second convention
//! is deliberate: anyone who has BD+ working already has this, and a tool that
//! demanded its own copy would be asking them to duplicate a licensed artefact
//! for no reason.
//!
//! And it is the WHOLE search, not just the obvious half — see
//! [`search_path`]. Reading only `~/.config` would report "no player image" on
//! a machine where BD+ works perfectly from `/etc/xdg`, and that is a wrong
//! answer indistinguishable from a right one. `$BDPLUS_VM_ID` is honoured too,
//! so someone with several images selects between them the way they already
//! do.
//!
//! # The layout
//!
//! ```text
//!   memory.map                 "<hex address> <filename>", one region per line
//!   mem_player_name.bin        UTF-16LE, e.g. "PowerDVD 8"
//!   mem_player_version.bin     UTF-16LE, e.g. "8.0.1730.50"
//!   mem_player_executable.bin  the player's code
//!   mem_area_02..07.bin        the rest of its memory
//!   mem_free.bin               fill, mapped at 0 so unmapped gaps read plausibly
//!   aes_keys.bin               a flat array of 16-byte keys
//!   ecdsa_keys.txt             "d Qx Qy" triples, 40 hex digits each
//!   device_discovery_1..5.bin  what TRAP_DeviceDiscovery answers with
//! ```
//!
//! **`memory.map` is order-dependent and deliberately contains duplicates.**
//! The shipped one maps `mem_free.bin` at address 0 *after* every real region,
//! with a comment explaining it is abusing the way libbdplus scans the map to
//! fill every gap. So regions must be kept in file order and a later one must
//! be able to shadow an earlier one — sorting or de-duplicating this list
//! quietly changes what the player looks like.

use std::path::{Path, PathBuf};

/// The AES key file is a flat array of these.
pub const AES_KEY_LEN: usize = 16;
/// libbdplus's own cap.
pub const MAX_AES_KEYS: usize = 10;
/// Below this, libbdplus treats the key file as unusable (`num_keys > 6`).
pub const MIN_AES_KEYS: usize = 7;
/// How many device-discovery blobs a complete image has.
pub const DEVICE_DISCOVERY_FILES: usize = 5;

/// Why a player image could not be read. Transcribed from libbdplus's own
/// checks in `bdplus_config.c`, including the "more than six keys" threshold.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// No `memory.map` at the expected path (or it could not be read).
    #[error("no player image at {0}: {1}")]
    Missing(
        /// The path that was probed.
        PathBuf,
        /// The OS error.
        String,
    ),
    /// `aes_keys.bin` is not a whole number of 16-byte keys.
    #[error("{0} holds {1} bytes, which is not a whole number of 16-byte keys")]
    RaggedKeyFile(
        /// The key file.
        PathBuf,
        /// Its size in bytes.
        usize,
    ),
    /// Fewer keys than libbdplus will accept (`num_keys > 6`).
    #[error("{0} holds only {1} AES key(s); libbdplus wants more than {MIN_AES_KEYS_MINUS_ONE}")]
    TooFewKeys(
        /// The key file.
        PathBuf,
        /// How many whole keys it holds.
        usize,
    ),
}
// Named so the message reads as libbdplus's own condition (`num_keys > 6`)
// rather than as a threshold invented here.
const MIN_AES_KEYS_MINUS_ONE: usize = MIN_AES_KEYS - 1;

/// One mapped region of the player's memory.
#[derive(Clone, Debug)]
pub struct Region {
    /// Guest address the region is mapped at.
    pub start: u32,
    /// The file it came from, for reporting. `PSR`/`GPR` are not files: they
    /// name the player's *register* banks, which are live rather than loaded.
    pub source: String,
    /// The region's bytes, as loaded. Empty for a register bank.
    pub bytes: Vec<u8>,
    /// True for `PSR`/`GPR`, where the content is the player's registers and
    /// there is nothing on disk to load.
    pub live_registers: bool,
}

/// A licensed player, as far as BD+ is concerned.
#[derive(Clone, Debug)]
pub struct PlayerImage {
    /// The `vm0` directory this was loaded from.
    pub root: PathBuf,
    /// In `memory.map` order, duplicates kept. See this module's header.
    pub regions: Vec<Region>,
    /// The 16-byte keys `aes_keys.bin` held, capped at [`MAX_AES_KEYS`].
    pub aes_keys: Vec<[u8; AES_KEY_LEN]>,
    /// `(d, Qx, Qy)`, 40 hex digits each, as text — they are used as bignums
    /// and never as bytes, so converting them here would only lose fidelity.
    pub ecdsa_keys: Vec<(String, String, String)>,
    /// What `device_discovery_1..5.bin` answered, in order, stopping at the
    /// first missing file (libbdplus breaks rather than skipping).
    pub device_discovery: Vec<Vec<u8>>,
}

/// The directory name under each config root. libbdplus's `BDPLUS_DIR`.
pub const CONFIG_DIR: &str = "bdplus";
/// The file whose presence marks a directory as a player image, and the one
/// libbdplus probes for. A directory that merely EXISTS is not an image.
pub const PROBE_FILE: &str = "memory.map";
/// The system config root when `$XDG_CONFIG_DIRS` says nothing. libbdplus's
/// `SYSTEM_CFG_DIR`.
pub const SYSTEM_CONFIG_DIR: &str = "/etc/xdg";
/// The image name when `$BDPLUS_VM_ID` says nothing.
pub const DEFAULT_VM_ID: &str = "vm0";

/// Which player image to look for: `$BDPLUS_VM_ID`, else `vm0`.
///
/// The variable is libbdplus's, and honouring it is the point of this module:
/// someone with several images selects between them the way they already do.
pub fn vm_id() -> String {
    match std::env::var("BDPLUS_VM_ID") {
        Ok(v) if !v.is_empty() => v,
        _ => DEFAULT_VM_ID.to_string(),
    }
}

/// Every directory libbdplus would look in, in its order.
///
/// # Why the whole search and not just `~/.config`
///
/// Because a partial match is worse than none. Reading only the home directory
/// would report "no player image" on a machine where BD+ works perfectly from
/// `/etc/xdg/bdplus/vm0` — a wrong answer that looks exactly like the right
/// one, and the user would have no reason to doubt it.
///
/// libbdplus's `file_get_config_dir`, transcribed:
///
/// 1. `$XDG_CONFIG_HOME`, else `$HOME/.config`
/// 2. each entry of `$XDG_CONFIG_DIRS` (colon-separated), else `/etc/xdg`
///
/// then `<root>/bdplus/<vm-id>/`, and a root counts only if [`PROBE_FILE`] is
/// actually in it.
pub fn search_path() -> Vec<PathBuf> {
    let vm = vm_id();
    let mut roots: Vec<PathBuf> = Vec::new();
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(h) => roots.push(PathBuf::from(h)),
        None => {
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                roots.push(PathBuf::from(home).join(".config"));
            }
        }
    }
    match std::env::var("XDG_CONFIG_DIRS") {
        Ok(dirs) if !dirs.is_empty() => {
            roots.extend(dirs.split(':').filter(|d| !d.is_empty()).map(PathBuf::from));
        }
        _ => roots.push(PathBuf::from(SYSTEM_CONFIG_DIR)),
    }
    roots
        .into_iter()
        .map(|r| r.join(CONFIG_DIR).join(&vm))
        .collect()
}

/// The first directory on the search path that actually holds an image.
///
/// `None` is a normal answer -- most machines have no licensed player image --
/// and the caller reports it rather than treating it as a failure.
pub fn find_dir() -> Option<PathBuf> {
    search_path()
        .into_iter()
        .find(|d| d.join(PROBE_FILE).is_file())
}

/// Where an image would be looked for first. Kept for reporting: a message
/// that says which directory was expected is worth more than one that says
/// none was found.
pub fn default_dir() -> Option<PathBuf> {
    search_path().into_iter().next()
}

/// UTF-16LE, as the player image stores its strings.
///
/// Trailing NULs are dropped and anything unpaired is ignored rather than
/// substituted: these strings are reported to a person, and a replacement
/// character would look like a finding.
fn utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

impl PlayerImage {
    /// The player's own name, e.g. `PowerDVD 8`.
    pub fn name(&self) -> Option<String> {
        self.region_named("mem_player_name.bin")
            .map(|r| utf16le(&r.bytes))
    }
    /// Its version, e.g. `8.0.1730.50`.
    pub fn version(&self) -> Option<String> {
        self.region_named("mem_player_version.bin")
            .map(|r| utf16le(&r.bytes))
    }
    fn region_named(&self, name: &str) -> Option<&Region> {
        self.regions.iter().find(|r| r.source == name)
    }

    /// One line, for a report.
    pub fn describe(&self) -> String {
        format!(
            "{} {} -- {} region(s), {} AES key(s), {} ECDSA key(s), {} device-discovery blob(s)",
            self.name().unwrap_or_else(|| "an unnamed player".into()),
            self.version().unwrap_or_default(),
            self.regions.len(),
            self.aes_keys.len(),
            self.ecdsa_keys.len(),
            self.device_discovery.len(),
        )
    }

    /// True when this image has everything libbdplus insists on.
    ///
    /// Reported rather than enforced at load time: an incomplete image still
    /// answers some traps, and refusing to load it would turn "this player
    /// image lacks device discovery" into "there is no player image".
    pub fn complete(&self) -> bool {
        self.aes_keys.len() >= MIN_AES_KEYS
            && self.device_discovery.len() >= DEVICE_DISCOVERY_FILES
            && !self.regions.is_empty()
    }
}

/// Load a player image from a `vm0` directory.
pub fn load(dir: &Path) -> Result<PlayerImage, ConfigError> {
    let map_path = dir.join("memory.map");
    let map = std::fs::read_to_string(&map_path)
        .map_err(|e| ConfigError::Missing(map_path.clone(), e.to_string()))?;

    let mut regions = Vec::new();
    for line in map.lines() {
        let line = line.trim();
        // `#` is a comment, and the shipped map uses one to explain that its
        // duplicate entry is deliberate.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(addr), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(start) = u32::from_str_radix(addr, 16) else {
            continue;
        };
        // PSR and GPR name the player's register banks, not files.
        if name == "PSR" || name == "GPR" {
            regions.push(Region {
                start,
                source: name.to_string(),
                bytes: Vec::new(),
                live_registers: true,
            });
            continue;
        }
        // A region whose file is absent is SKIPPED, matching `_load_ram`'s
        // "return 0 if the file did not load" -- an incomplete image is a
        // degraded player, not a broken one.
        if let Ok(bytes) = std::fs::read(dir.join(name)) {
            regions.push(Region {
                start,
                source: name.to_string(),
                bytes,
                live_registers: false,
            });
        }
    }

    let aes_path = dir.join("aes_keys.bin");
    let mut aes_keys = Vec::new();
    if let Ok(raw) = std::fs::read(&aes_path) {
        if raw.len() % AES_KEY_LEN != 0 {
            return Err(ConfigError::RaggedKeyFile(aes_path, raw.len()));
        }
        for c in raw.chunks_exact(AES_KEY_LEN).take(MAX_AES_KEYS) {
            aes_keys.push(c.try_into().expect("16 bytes"));
        }
    }

    let mut ecdsa_keys = Vec::new();
    if let Ok(text) = std::fs::read_to_string(dir.join("ecdsa_keys.txt")) {
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() == 3
                && f.iter()
                    .all(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()))
            {
                ecdsa_keys.push((f[0].into(), f[1].into(), f[2].into()));
            }
        }
    }

    // Numbered from 1, and the run STOPS at the first gap -- libbdplus's own
    // loop breaks rather than skipping, so a missing #3 hides #4 and #5.
    let mut device_discovery = Vec::new();
    for n in 1..=DEVICE_DISCOVERY_FILES {
        match std::fs::read(dir.join(format!("device_discovery_{n}.bin"))) {
            Ok(b) => device_discovery.push(b),
            Err(_) => break,
        }
    }

    Ok(PlayerImage {
        root: dir.to_path_buf(),
        regions,
        aes_keys,
        ecdsa_keys,
        device_discovery,
    })
}
