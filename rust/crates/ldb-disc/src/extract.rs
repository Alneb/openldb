//! Getting files OFF the disc — one file, a directory tree, or the whole thing.
//!
//! # Why this is a library module and not a loop in the CLI
//!
//! Extraction is where three things that must not be decided separately meet:
//! *which bytes*, *which key*, and *what to do when the key is missing*. Written
//! inline in a command, each new command grows its own slightly different answer
//! — and the differences are exactly the ones that produce a file of noise.
//! Here there is one answer, and every caller gets it.
//!
//! # The rule that governs the whole module
//!
//! **A file is never written with a key that was not proved against that file's
//! own bytes.** [`crate::resolve_unit_key`] validates a candidate against a real
//! Aligned Unit of the very file being extracted, because a disc with several
//! CPS units has a different key per unit. If no candidate decrypts, the payload
//! is written as CIPHERTEXT and said so — never silently, and never as a
//! plausible-looking file of garbage.
//!
//! # Streaming, because a stream is 30 GB
//!
//! `.m2ts` files are far larger than memory. Everything here reads in
//! [`CHUNK`]-sized pieces, an exact multiple of the 6144-byte Aligned Unit, so a
//! chunk boundary can never fall inside a unit and split a block cipher's input.
//! The one place a partial unit is legitimate is the very end of a file, and
//! that tail is reported rather than quietly dropped.

use std::path::{Path, PathBuf};

use ldb_udf::{SectorSource, UdfVolume};
use serde::Serialize;

/// Read and decrypt this many bytes at a time: 512 Aligned Units, 3 MiB. Large
/// enough that the drive is not asked for tiny reads, small enough to hold in
/// memory beside its plaintext.
pub const CHUNK: u64 = ldb_aacs::ALIGNED_UNIT as u64 * 512;

/// What happened to the payload of one file.
///
/// # Why this is an enum and not a `bool` plus a comment
///
/// "Was it decrypted?" has four genuinely different answers, and three of them
/// need a sentence. A caller cannot forget to distinguish them because there is
/// no variant that carries no explanation: [`Payload::explain`] is exhaustive.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "payload")]
pub enum Payload {
    /// Not AACS content — metadata, a playlist, a jar. Copied verbatim.
    Plain,
    /// AACS content, and a key that was PROVED against this file decrypted it.
    Decrypted {
        /// How that key was found, e.g. `the keystore`.
        source: String,
        /// Bytes at the end that were not a whole Aligned Unit, left as-is.
        tail: usize,
    },
    /// AACS content in which no unit is flagged encrypted. Copied verbatim.
    Clear,
    /// AACS content and no key that works. Written as ciphertext, deliberately.
    Encrypted { why: String },
    /// AACS content, decryption not requested.
    NotAttempted,
}

impl Payload {
    /// One sentence a person can act on. Never a bare flag.
    pub fn explain(&self) -> String {
        match self {
            Payload::Plain => "not AACS content -- copied byte for byte".into(),
            Payload::Decrypted { source, tail: 0 } => {
                format!("DECRYPTED with the key from {source}, proved against this file")
            }
            Payload::Decrypted { source, tail } => format!(
                "DECRYPTED with the key from {source}; the last {tail} byte(s) are not a whole \
                 Aligned Unit and stayed ciphertext"
            ),
            Payload::Clear => "AACS content with no encrypted unit in it -- copied byte for byte \
                               (the disc ships this file in the clear)"
                .into(),
            Payload::Encrypted { why } => {
                format!("STILL ENCRYPTED -- {why}. These bytes are not playable")
            }
            Payload::NotAttempted => {
                "AACS content, written as ciphertext because no decryption was asked for".into()
            }
        }
    }
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Payload::Encrypted { .. } | Payload::NotAttempted)
    }
}

/// One file that was written.
#[derive(Clone, Debug, Serialize)]
pub struct Extracted {
    /// The path on the disc.
    pub source: String,
    /// Where it was written.
    pub target: String,
    pub bytes: u64,
    /// What the disc said the length was — beside `bytes`, so a short read is
    /// visible instead of being trusted.
    pub declared: u64,
    pub payload: Payload,
}

/// The result of an extraction, whether or not every file succeeded.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Extraction {
    pub files: Vec<Extracted>,
    /// Directories created, so an empty tree is still a visible result.
    pub directories: usize,
    /// Files that could not be read at all, with the reason.
    pub failures: Vec<String>,
    pub bytes: u64,
}

impl Extraction {
    /// Files whose payload is still ciphertext. The number a person most wants
    /// after a `dump`, because it is the one that says "this is not playable".
    pub fn encrypted(&self) -> usize {
        self.files
            .iter()
            .filter(|f| f.payload.is_encrypted())
            .count()
    }
    /// Files that were MEANT to be decrypted and were not. What an exit code
    /// should answer for: a `--raw` copy is ciphertext by request, not by failure.
    pub fn undecrypted(&self) -> usize {
        self.files
            .iter()
            .filter(|f| matches!(f.payload, Payload::Encrypted { .. }))
            .count()
    }
    pub fn summary(&self) -> String {
        let enc = self.encrypted();
        format!(
            "{} file(s), {} director{}, {}{}{}",
            self.files.len(),
            self.directories,
            if self.directories == 1 { "y" } else { "ies" },
            ldb_mmc::human(self.bytes),
            if enc > 0 {
                format!(", {enc} STILL ENCRYPTED")
            } else {
                String::new()
            },
            if self.failures.is_empty() {
                String::new()
            } else {
                format!(", {} unreadable", self.failures.len())
            }
        )
    }
}

/// How a caller wants the key found. Built by the CLI, obeyed here.
///
/// Every field is optional and the order below is the order they are tried,
/// which is the order of decreasing directness: something you typed beats
/// something that was looked up.
#[derive(Clone, Debug, Default)]
pub struct Keys {
    /// A CPS unit key, already unhexed.
    pub unit_key: Option<Vec<u8>>,
    /// A Volume Unique Key, unwrapped against this disc's `Unit_Key_RO.inf`.
    pub vuk: Option<Vec<u8>>,
    /// A record from the keystore, when this disc has been derived before.
    pub stored: Option<ldb_keystore::DiscRecord>,
    /// Read data keys from an AACS bus-encryption handshake, empty when the
    /// AKE was not run. On a BEE disc the reads are wrapped by the drive, and
    /// the unit decryption strips that layer first — the variant is chosen by
    /// measurement per unit, so an empty list changes nothing.
    pub bus_rdks: Vec<[u8; 16]>,
    /// Clear type-0x02 CPS unit keys from MakeMKV's HKD cache, tried after every
    /// other source. Populated only once the store and the Volume-ID routes
    /// have failed; `--no-hkd` keeps it empty.
    pub hkd: Vec<[u8; 16]>,
    /// Set by `--no-hkd`: do not consult the HKD cache at all.
    pub no_hkd: bool,
    /// When false, content is written as ciphertext without trying anything.
    pub decrypt: bool,
}

impl Keys {
    /// Is ANY key source present?
    ///
    /// Named rather than spelled out at each call site: the list of sources has
    /// grown twice, and a caller that checks three of the four silently stops
    /// trying one of them.
    pub fn has_any(&self) -> bool {
        self.unit_key.is_some() || self.vuk.is_some() || self.stored.is_some() || !self.hkd.is_empty()
    }

    /// The sources that exist, named — for the message when none of them worked.
    fn named(&self) -> String {
        let names: Vec<&str> = [
            self.unit_key.as_ref().map(|_| "--unit-key"),
            self.vuk.as_ref().map(|_| "--vuk"),
            self.stored.as_ref().map(|_| "the keystore"),
            (!self.hkd.is_empty()).then_some("MakeMKV's HKD cache"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if names.is_empty() {
            return "no key was available at all: the store, the catalogue, the disc's own MKB, \
                    its Volume ID and MakeMKV's HKD cache were all tried"
                .into();
        }
        // A stored record that says `verified` and then does not decrypt is not
        // an ordinary miss -- something that WAS proved against this disc's own
        // bytes has stopped working, and the likeliest reason by far is that
        // the bytes are no longer the disc's. A Blu-ray drive outside LibreDrive
        // mode returns different content on every read of the same protected
        // sectors, which fails exactly like a wrong key and is not one. Pointing
        // at that first saves the investigation that this message used to send
        // people on.
        let was_proved = matches!(self.stored.as_ref().and_then(|r| r.verified), Some(true));
        format!(
            "none of {} decrypts it{}",
            names.join(", "),
            if was_proved {
                " -- although the stored key was previously PROVED against this very disc. A key \
                 does not stop working; check that the drive is still returning the disc's \
                 content (`openldb status`) before suspecting the key"
            } else {
                ""
            }
        )
    }
}

/// Is this path AACS content — the kind whose payload is encrypted?
///
/// Shape, not a hardcoded list: AACS protects the streams, and on every BD the
/// streams are `/BDMV/STREAM/*.m2ts` (and the `.ssif` interleaves under
/// `/BDMV/STREAM/SSIF`). Everything else on the disc — playlists, clip info,
/// jars, the index — is plaintext. A file that is not content is copied without
/// a key even being looked for, which is why a `dump` of a disc with no keys
/// still produces a completely usable BDMV tree.
pub fn is_content(path: &str) -> bool {
    let upper = path.to_uppercase();
    upper.ends_with(".M2TS") || upper.ends_with(".SSIF")
}

/// Extract one file to `target`, streaming and decrypting as it goes.
///
/// The key is resolved ONCE, from the file's own first Aligned Unit, and then
/// used for every chunk — resolving per chunk would be both slow and a way for
/// one file to end up written with two different keys.
/// How much of a file to read when a caller asked for at most `limit` bytes.
///
/// # Why the rounding is not a detail
///
/// AACS content is decrypted a whole **Aligned Unit** at a time. A span that
/// ends mid-unit cannot be decrypted at all, so the last partial unit would
/// arrive as ciphertext — and the one caller that passes a limit is the
/// streaming rip taking a sample to PROBE. A probe of ciphertext finds no
/// streams and reports it as if the prober were at fault, which is a failure
/// mode this project has already paid for once.
///
/// So a limit rounds UP to a whole unit, and is capped at the file: asking for
/// more than exists yields the file, not an error.
///
/// `None` means the whole file, which is what every caller but one wants.
pub fn bounded_span(full: u64, limit: Option<u64>) -> u64 {
    match limit {
        Some(n) => {
            let unit = ldb_aacs::ALIGNED_UNIT as u64;
            full.min(n.div_ceil(unit) * unit)
        }
        None => full,
    }
}

/// Where one file's key stands while it is being copied.
enum KeyState {
    /// No key will be looked for; this is the file's verdict already.
    Settled(Payload),
    /// Decryption is wanted and no encrypted unit has been seen yet.
    Pending,
    /// Proved against an encrypted unit of this file. `bus_rdk` is the read
    /// data key that stripped the drive's bus layer from the proving unit,
    /// when the raw bytes would not validate.
    Found {
        unit_key: Vec<u8>,
        source: String,
        bus_rdk: Option<usize>,
    },
}

/// Decrypt one file of the disc into ANY sink.
///
/// # Why this is not just [`file`]
///
/// It was: this body opened its own `std::fs::File`, so the only place a
/// decrypted stream could go was a path. That is what forced a rip to write
/// every `.m2ts` to disk before muxing it, and therefore to need **twice the
/// size of the title** — 114 GiB for a 57 GiB film — while MakeMKV needs
/// nothing of the sort.
///
/// Taking a `Write` instead means the same bytes can go straight into a muxer's
/// stdin. `file` is now a four-line wrapper, so there is still exactly one
/// implementation of the decrypt-and-copy loop.
///
/// `label` is what appears in error messages, since a sink has no name.
pub fn to_writer<S: SectorSource, W: std::io::Write>(
    vol: &mut UdfVolume<S>,
    path: &str,
    out: &mut W,
    label: &str,
    keys: &Keys,
    limit: Option<u64>,
    mut progress: impl FnMut(u64, u64),
) -> Result<Extracted, String> {
    let entry = vol.resolve(path).map_err(|e| format!("{path}: {e}"))?;
    if entry.is_directory() {
        return Err(format!("{path} is a directory -- use the recursive form"));
    }
    // Never trust `information_length` on its own: the bytes this loop can
    // possibly write are bounded by what the entry's allocation descriptors
    // actually address. `parse_file_entry` already refuses a length larger
    // than the extent list; this is the second, independent ceiling (and the
    // only one available for an entry whose AD list continues in another
    // descriptor, whose extents the parser could not see).
    let span = entry.data_span();
    let full = if entry.has_continuations() {
        entry.information_length
    } else {
        entry.information_length.min(span)
    };
    // `limit` exists for ONE caller and one reason: a streaming rip has no file
    // to probe, so it takes a few MB of the first clip, probes THAT for the
    // stream list, and then streams the title for real. Rounded up to a whole
    // Aligned Unit, because a partial unit cannot be decrypted and a probe of
    // ciphertext would report nothing.
    let declared = bounded_span(full, limit);

    // The key is resolved against the first ENCRYPTED unit the file contains,
    // which is almost always its first unit -- so a file that cannot be
    // decrypted is still known before any of its ciphertext is written. Unit 0
    // is not assumed encrypted: a stream may open with clear units, or be clear
    // throughout, and a clear unit proves no key.
    let mut key = if !is_content(path) {
        KeyState::Settled(Payload::Plain)
    } else if !keys.decrypt {
        KeyState::Settled(Payload::NotAttempted)
    } else if declared < ldb_aacs::ALIGNED_UNIT as u64 {
        KeyState::Settled(Payload::Encrypted {
            why: format!(
                "the file is {declared} byte(s), shorter than one {}-byte Aligned Unit",
                ldb_aacs::ALIGNED_UNIT
            ),
        })
    } else {
        KeyState::Pending
    };

    let mut written = 0u64;
    let mut tail = 0usize;
    while written < declared {
        let want = CHUNK.min(declared - written);
        let mut buf = vol
            .read_entry_data(&entry, written, Some(want))
            .map_err(|e| format!("{path} at {written}: {e}{}", e.explain()))?;
        if buf.is_empty() {
            break; // a short read is not an error, but it must not spin
        }
        if matches!(key, KeyState::Pending) {
            let sample = buf
                .chunks_exact(ldb_aacs::ALIGNED_UNIT)
                .find(|unit| ldb_aacs::unit_is_encrypted(unit));
            if let Some(sample) = sample {
                key = match crate::resolve_unit_key(
                    vol,
                    keys.unit_key.as_deref(),
                    keys.vuk.as_deref(),
                    keys.stored.as_ref(),
                    &keys.hkd,
                    sample,
                    &keys.bus_rdks,
                ) {
                    Err(e) => KeyState::Settled(Payload::Encrypted { why: e.to_string() }),
                    Ok(None) => KeyState::Settled(Payload::Encrypted { why: keys.named() }),
                    Ok(Some(k)) => KeyState::Found {
                        unit_key: k.unit_key,
                        source: k.source.describe().to_string(),
                        bus_rdk: k.bus_rdk,
                    },
                };
            }
        }
        if let KeyState::Found {
            unit_key, bus_rdk, ..
        } = &key
        {
            // The bus layer, when the sample said it was there, comes off with
            // the read data key that proved itself; the per-unit measurement in
            // `decrypt_stream_bus` keeps a clear unit clear and a plain unit
            // plain, so a wrong guess cannot corrupt what follows.
            let (plain, t) = if let Some(i) = bus_rdk {
                let rdk = keys.bus_rdks.get(*i).ok_or_else(|| {
                    format!("{path} at {written}: read data key {i} vanished from the key set")
                })?;
                ldb_aacs::ake::decrypt_stream_bus(unit_key, std::slice::from_ref(rdk), &buf)
                    .map(|(p, t, _)| (p, t))
            } else {
                ldb_aacs::decrypt_stream(unit_key, &buf)
            }
            .map_err(|e| format!("{path} at {written}: {e}"))?;
            // A tail can only legitimately appear in the LAST chunk; anywhere
            // else it means the chunk size stopped being a multiple of the unit.
            tail = t;
            buf = plain;
        }
        out.write_all(&buf).map_err(|e| format!("{label}: {e}"))?;
        written += buf.len() as u64;
        progress(written, declared);
    }
    out.flush().map_err(|e| format!("{label}: {e}"))?;
    // A streamed rip must never report success for bytes that never arrived:
    // the extent list is the real ceiling, and a read that fell short of it is
    // exactly the shape a truncated image or a dying drive produces.
    if written < declared {
        return Err(format!(
            "{path}: short extraction -- {written} of the {declared} byte(s) the entry's \
             extents span, so the file was not written whole"
        ));
    }

    let payload = match key {
        KeyState::Settled(p) => p,
        // Every unit read was flagged clear, so there was nothing to decrypt.
        KeyState::Pending => Payload::Clear,
        KeyState::Found { source, .. } => Payload::Decrypted { source, tail },
    };
    Ok(Extracted {
        source: path.to_string(),
        target: label.to_string(),
        bytes: written,
        declared: full,
        payload,
    })
}

/// Decrypt one file of the disc to a path.
///
/// A wrapper over [`to_writer`], which is where the work is. It exists because
/// most callers want a file and should not have to open one; the split is what
/// lets a rip stream into a muxer instead.
pub fn file<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    path: &str,
    target: &Path,
    keys: &Keys,
    progress: impl FnMut(u64, u64),
) -> Result<Extracted, String> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let (tmp, mut out) = create_temp(parent)
        .map_err(|e| format!("{}: {e}", target.display()))?;
    let label = target.display().to_string();
    let result = to_writer(vol, path, &mut out, &label, keys, None, progress);
    drop(out);
    let got = match result {
        Ok(got) => got,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };
    // The write went to a NEW file opened O_EXCL|O_NOFOLLOW, so a symlink
    // planted at `target` was never followed. Renaming over `target` replaces
    // the link itself rather than writing through it, and is atomic: a reader
    // sees the old file or the whole new one.
    if let Err(e) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", target.display()));
    }
    Ok(got)
}

/// Create a uniquely-named temporary file in the destination directory.
///
/// `O_EXCL` means an existing path -- including a symlink, which `O_EXCL`
/// refuses to follow -- is not reused, and the random suffix means it cannot be
/// predicted and planted. Sixteen attempts are far more than a collision can
/// take; every failure other than "already there" is real.
fn create_temp(parent: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    for _ in 0..16 {
        let name = format!(
            ".ldb-extract-{}-{:016x}.tmp",
            std::process::id(),
            temp_random()
        );
        let path = parent.join(name);
        let mut opts = std::fs::OpenOptions::new();
        // create_new() is O_CREAT|O_EXCL: a symlink or existing file at the
        // name is an error, never something to open through.
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&path) {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not create a unique temporary file after 16 attempts",
    ))
}

/// A random-ish 64-bit suffix, without adding a dependency.
///
/// `RandomState` is seeded from the OS; the pid, clock and a per-process
/// counter make a collision across processes too unlikely to matter, and
/// `O_EXCL` catches the rest.
fn temp_random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(u64::from(std::process::id()));
    h.write_u64(CALLS.fetch_add(1, Ordering::Relaxed));
    if let Ok(since) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(since.as_nanos());
    }
    h.finish()
}

/// Extract a whole directory tree.
///
/// `into` is the directory the tree is written UNDER, so extracting `/BDMV`
/// into `out` produces `out/BDMV/...` — the disc's own shape, which is what any
/// player or remuxer downstream expects to be handed.
pub fn tree<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    path: &str,
    into: &Path,
    keys: &Keys,
    max_depth: usize,
    mut note: impl FnMut(&str),
) -> Result<Extraction, String> {
    let root = vol.resolve(path).map_err(|e| format!("{path}: {e}"))?;
    let mut got = Extraction::default();
    if !root.is_directory() {
        let target = into.join(basename(path));
        let e = file(vol, path, &target, keys, |_, _| {})?;
        got.bytes += e.bytes;
        got.files.push(e);
        return Ok(got);
    }

    let base = path.trim_end_matches('/');
    let walked = vol
        .walk(Some(&root), base, max_depth)
        .map_err(|e| format!("{path}: {e}"))?;
    // The tree's own top directory is created even when it is empty: "there was
    // nothing there" and "it was not extracted" must not look the same.
    let top = into.join(basename(base));
    std::fs::create_dir_all(&top).map_err(|e| format!("{}: {e}", top.display()))?;
    got.directories += 1;

    for (disc_path, _, entry) in walked {
        let relative = disc_path
            .strip_prefix(base)
            .unwrap_or(&disc_path)
            .trim_start_matches('/');
        // Refused, never rewritten -- see `stays_inside`. Reported as a failure
        // so a disc doing this is visible rather than silently short a file.
        if !stays_inside(relative) {
            got.failures.push(format!(
                "{disc_path}: the disc names this entry {relative:?}, which is not a path \
                 component this tool will write -- refused rather than rewritten, because the \
                 disc's own code opens these files by name"
            ));
            continue;
        }
        let target = top.join(relative);
        if entry.is_directory() {
            match std::fs::create_dir_all(&target) {
                Ok(()) => got.directories += 1,
                Err(e) => got.failures.push(format!("{}: {e}", target.display())),
            }
            continue;
        }
        note(&disc_path);
        match file(vol, &disc_path, &target, keys, |_, _| {}) {
            Ok(e) => {
                got.bytes += e.bytes;
                got.files.push(e);
            }
            // One unreadable file must not abandon the other 149.
            Err(why) => got.failures.push(why),
        }
    }
    Ok(got)
}

/// Is this a relative path that cannot leave the directory it is joined to?
///
/// # Why REJECT and not sanitise
///
/// Every component of a disc path is disc-controlled: UDF stores an identifier
/// and this reader decodes it into a `String` without checking. `top.join(rel)`
/// with a `..` in `rel` writes outside the directory the caller named — and
/// `Path::join` does not normalise, so the escape happens at `write` time.
///
/// The volume label gets `disc_slug`, which REWRITES it into something safe.
/// That is exactly the wrong answer here: the BD-J JVM opens these files **by
/// their real names**, so a rewritten `00001.mpls` is a file the disc's own code
/// cannot find. This session already has one bug of that shape on record — a
/// navigation subtree copied one directory too deep, after which "all 91 BD-J
/// titles reported nothing". Rewriting to be safe would reproduce it
/// deliberately.
///
/// So a name that is not expressible as ordinary components is REFUSED, and the
/// refusal is reported as a failure rather than swallowed. A disc that needs a
/// `..` in a filename is not one this tool should quietly accommodate.
///
/// Structural, not textual: asking `Components` rather than searching for `/`
/// or `..` in a string is what makes it right for absolute paths, `.`, empty
/// components and platform separators at the same time.
pub fn stays_inside(relative: &str) -> bool {
    use std::path::Component;
    if relative.is_empty() || relative.contains('\0') {
        return false;
    }
    Path::new(relative)
        .components()
        .all(|c| matches!(c, Component::Normal(part) if !part.is_empty()))
}

/// `/BDMV/STREAM/00274.m2ts` -> `00274.m2ts`. Empty for `/`.
pub fn basename(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

/// Where a single file should land when the caller named a directory, or
/// nothing at all: `out/<basename>`, or `./<basename>`.
pub fn target_for(path: &str, out: Option<&Path>) -> PathBuf {
    match out {
        Some(p) if p.is_dir() => p.join(basename(path)),
        Some(p) => p.to_path_buf(),
        None => PathBuf::from(basename(path)),
    }
}
