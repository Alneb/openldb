//! The JSON key/artifact store — what this tool has learned, kept.
//!
//! # Why this exists
//!
//! The user's request, from the plan: *"besides keydb.cfg, I would like it to
//! parse into a json and actually use that one … automatically save all the keys
//! it can get … the json should also handle aacs2 PK DK Host etc separately …
//! same thing with the MKB dumps"*.
//!
//! So: **lookup order is the store first**, falling back to a `keydb.cfg` only
//! on a miss; every derived value is written back; and a disc seen once needs
//! neither the drive nor the ladder again.
//!
//! # Layout
//!
//! ```text
//! <store>/
//!   keystore.json          # mode 0600
//!   learned.keydb.cfg      # ONLY keys we derived -- paste-able upstream
//!   mkb/<sha1>.mkb         # every MKB seen, keyed by content
//!   drives/<slug>.json     # identification transcripts + VID reads
//! ```
//!
//! # Secrets
//!
//! This store holds real key material. `keystore.json` is written **mode 0600**,
//! and the repo's `.gitignore` carries `disc/keystore/` and `*.keydb.cfg` so a
//! `--store ./disc/keystore` cannot be committed by accident. The user's own
//! `keydb.cfg` is **read-only** unless `--write-keydb PATH` is passed explicitly.

pub mod fetch;
mod hkd;
mod verify;

pub use fetch::{extract_first, fetch_keydb, Fetched, FINDVUK_URL};
pub use hkd::{HkdKey, HkdKeyKind, HkdSource};
pub use verify::{Finding, Severity, StoreVerify};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha1::Digest;

pub const SCHEMA: &str = "ldb-keystore/4";

/// One-string self-description written under `schema`, matching the
/// `what_this_is` field the other `openldb-*.json` files carry. Old files read
/// back without it and gain it on their next save.
pub const WHAT_THIS_IS: &str =
    "The open key store (ldb-keystore/4). `sources`: what was imported, with the sha256 and \
parser generation that gate re-import. `aacs1`/`aacs2`: device and processing \
key generations. `discs`: one compact JSON line per disc seen, keyed by disc id \
(SHA1 of Unit_Key_RO.inf) - MKB, VUK when known, CPS unit keys. `drives`: one \
entry per physical drive opened. `hkd`: typed records recovered from MakeMKV's \
HKD cache, each carrying its record kind, its source (clear/engine/lookup) and, \
for a protected record, the selector and ciphertext that address it. \
Store-first rule: a disc seen once needs neither drive nor ladder.";
/// Schemas this build can READ. Anything here is loaded and migrated in place;
/// anything else is refused, because guessing at an unknown layout is how a
/// store gets silently rewritten into something lossy.
///
/// `/1` -> `/2` added the fields the community catalogue always had and this
/// crate was dropping on the floor: the CPS **unit keys** (`U`), the release
/// **date** (`D`), and the trailing note that is the only place the MKB version,
/// the volume size and the BD/UHD class are written down. It also moved
/// `first_seen`/`last_seen` from raw epoch seconds to ISO-8601 UTC.
pub const READABLE_SCHEMAS: &[&str] = &[
    "ldb-keystore/1",
    "ldb-keystore/2",
    "ldb-keystore/3",
    "ldb-keystore/4",
];
pub const STORE_FILE: &str = "keystore.json";
/// The catalogue, kept as `keydb.cfg` in the store root — the one file the
/// wider ecosystem (libaacs, MakeMKV) reads directly, so it stays in ITS
/// format and the store's JSON view of it is derived, not primary.
pub const KEYDB_FILE: &str = "keydb.cfg";
pub const LEARNED_FILE: &str = "learned.keydb.cfg";

/// Where the store's **editable** half lives: `keystore.json`,
/// `learned.keydb.cfg`, and the `keydb.cfg` it imports.
///
/// `--store PATH` > `$LDB_HOME` > `$XDG_CONFIG_HOME/openldb` >
/// `~/.config/openldb` — **the same folder the dataset comes from**, so one
/// directory holds everything a user installs or edits by hand, and one flag
/// moves all of it. A repo-local store (`--store ./disc/keystore`) is a
/// first-class supported option, not a workaround.
///
/// This is deliberately NOT `~/.local/share`: the plan's original default. The
/// user's instruction was that the dataset, the keydb and the keystore live
/// together under `.config` and are redirected together, and one folder a person
/// can point at beats three they have to remember.
pub fn locate(explicit: Option<&Path>) -> Result<PathBuf, KeystoreError> {
    // The rule itself lives in `ldb_openldb::locate` so that the CLI layer and
    // the tools that do not link this crate (`ldb-hkd`) resolve the store the
    // same way, instead of each growing its own copy.
    ldb_openldb::store_dir(explicit).ok_or(KeystoreError::NoHome)
}

/// Where the store's **derived** half lives: cached MKB dumps.
///
/// `--cache PATH` > `$XDG_CACHE_HOME/openldb` > `~/.cache/openldb` — beside the
/// identification transcripts, for the same reason: everything here can be
/// thrown away and re-measured from the disc, so it does not belong in a
/// directory a user backs up or edits.
pub fn locate_cache(explicit: Option<&Path>) -> Result<PathBuf, KeystoreError> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    ldb_openldb::cache_dir().ok_or(KeystoreError::NoHome)
}

/// One `keydb.cfg` this store has imported, and what it was when imported.
///
/// # Why the parser generation is recorded next to the file's hash
///
/// The hash answers "did the catalogue change?". It does **not** answer "can
/// this build see more in it than the build that imported it?", and that is the
/// question that actually went wrong: a `ldb-keystore/1` store recorded
/// `sha256 = ef13dee3…`, the file on disk still hashed to `ef13dee3…`, so the
/// "unchanged -> do nothing" rule fired and preserved rows that were missing
/// every CPS unit key, every `PK` note and the whole host certificate -- **not**
/// because the catalogue lacked them, but because the v1 parser could not read
/// them. Absence of a field in an old row is evidence about the *reader*, never
/// about the file.
///
/// So the reader is written down too, and [`Store::import_need`] re-imports when
/// EITHER moved. A field, not a rule in a comment: a build that imports without
/// stamping itself would have to leave `parsed_by` empty, which reads as
/// "older than this build" and re-imports -- the safe direction.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Source {
    pub path: String,
    pub sha256: String,
    pub imported: String,
    pub entries: usize,
    /// [`SCHEMA`] of the build that imported these rows. Absent in a v1
    /// document (and in [`Source::default`]), which is exactly the case that
    /// must re-import, so the default is the empty string rather than a lie
    /// about which parser ran.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parsed_by: String,
}

/// Why a catalogue does (or does not) need importing.
///
/// An enum carrying its own explanation, rather than a `bool`: every branch here
/// has to be *said* to the user (the project's rule that no stage runs silent),
/// and a `bool` cannot carry the reason. `ImportNeed::UpToDate` is the only
/// variant that means "do nothing", so a caller cannot accidentally treat
/// "never imported" and "imported by an older parser" as the same non-event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportNeed {
    /// This store has never seen this path.
    NeverImported,
    /// The file's bytes moved since the import.
    BytesChanged { was: String, now: String },
    /// Same bytes, but read by an older parser generation -- so this build can
    /// extract fields the stored rows do not have.
    OlderParser { parsed_by: String },
    /// Same bytes, same parser generation: importing again would change nothing.
    UpToDate,
}

impl ImportNeed {
    /// Should the caller import?
    pub fn needed(&self) -> bool {
        !matches!(self, ImportNeed::UpToDate)
    }

    /// One line saying WHY, in the user's terms. Mandatory by construction:
    /// there is no variant without one.
    pub fn explain(&self) -> String {
        match self {
            ImportNeed::NeverImported => {
                "this catalogue has never been imported into the keystore".into()
            }
            ImportNeed::BytesChanged { was, now } => format!(
                "this catalogue has changed since the last import (sha256 {} -> {})",
                &was[..was.len().min(12)],
                &now[..now.len().min(12)]
            ),
            ImportNeed::OlderParser { parsed_by } => {
                let who = if parsed_by.is_empty() {
                    "an older build"
                } else {
                    parsed_by
                };
                format!(
                    "the catalogue is unchanged, but its rows were imported by {who} -- \
this build ({SCHEMA}) reads fields that one could not (CPS unit keys, the PK/DK note ranges, \
the host certificate), so it is re-read now"
                )
            }
            ImportNeed::UpToDate => "the catalogue is unchanged and was read by this build".into(),
        }
    }
}

/// A stored device key. Kept per generation, because AACS 1.x and AACS 2.0 keys
/// are **disjoint key sets** and mixing them wastes every candidate.
///
/// # The tree coordinates are written in hex, like their source
///
/// A `DK` line says `DEVICE_NODE 0x0C00 | KEY_UV 0x00000A00 |
/// KEY_U_MASK_SHIFT 0x0B`, and v1 stored those as `3072`, `2560`, `11`. Both
/// are the same number, but only one of them can be compared against the file
/// it came from without a calculator -- and these are **bit masks walked as a
/// tree**, where the hex digits are the structure. They round-trip through
/// [`hexnum`], which still accepts a plain integer so a v1 store (or a
/// hand-edited one) loads unchanged.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredDeviceKey {
    pub key: String,
    /// `DEVICE_NODE`, written `0x0C00` as the source does.
    #[serde(
        default,
        with = "hexnum::node",
        skip_serializing_if = "Option::is_none"
    )]
    pub node: Option<u32>,
    /// `KEY_UV`, written `0x00000A00` — eight digits, as the source does. The
    /// widths differ because the source's do, and a value that matches its
    /// source character for character can be compared by eye.
    #[serde(default, with = "hexnum::uv", skip_serializing_if = "Option::is_none")]
    pub uv: Option<u32>,
    #[serde(default, with = "hexnum::u8", skip_serializing_if = "Option::is_none")]
    pub u_mask_shift: Option<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// MKB versions named in the note (`MKBv49-MKBv71` -> `[49, 71]`).
    ///
    /// Stored so "which of my four device keys covers this disc?" is answerable
    /// from the store, instead of by re-reading English at every call site.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mkb_versions: Vec<u32>,
}

/// Serialise an integer the way `keydb.cfg` writes it: `"0x0C00"`.
///
/// Deserialisation accepts **either** form -- a JSON number (what v1 wrote) or
/// a `0x` string -- so the change is readable without being a breaking one. A
/// migration that could not read its own predecessor's files would be a worse
/// trade than an ugly field.
pub mod hexnum {
    macro_rules! hex_option {
        ($name:ident, $t:ty, $width:expr) => {
            pub mod $name {
                use serde::{Deserialize, Deserializer, Serializer};
                pub fn serialize<S: Serializer>(v: &Option<$t>, s: S) -> Result<S::Ok, S::Error> {
                    match v {
                        Some(v) => s.serialize_str(&format!("0x{:0width$X}", v, width = $width)),
                        None => s.serialize_none(),
                    }
                }
                pub fn deserialize<'de, D: Deserializer<'de>>(
                    d: D,
                ) -> Result<Option<$t>, D::Error> {
                    use serde::de::Error;
                    let v = Option::<serde_json::Value>::deserialize(d)?;
                    match v {
                        None | Some(serde_json::Value::Null) => Ok(None),
                        Some(serde_json::Value::Number(n)) => Ok(Some(
                            n.as_u64()
                                .and_then(|x| <$t>::try_from(x).ok())
                                .ok_or_else(|| D::Error::custom("out of range"))?,
                        )),
                        Some(serde_json::Value::String(s)) => {
                            let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
                            <$t>::from_str_radix(t, 16)
                                .map(Some)
                                .map_err(|_| D::Error::custom(format!("not hex: {s}")))
                        }
                        Some(other) => Err(D::Error::custom(format!("not a number: {other}"))),
                    }
                }
            }
        };
    }
    hex_option!(node, u32, 4);
    hex_option!(uv, u32, 8);
    hex_option!(u8, u8, 2);
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredProcessingKey {
    pub key: String,
    /// The source line's `; ...` text — for a `PK` line this is where the MKB
    /// range is written, and it was being dropped.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mkb_versions: Vec<u32>,
}

/// A licensed Host Certificate and its private key.
///
/// The credential the drive-host AKE needs. v1 had a place for this and it was
/// **always empty**, because the `HC` parser rejected the line
/// (see [`ldb_aacs::keydb::HostCert`]); a store could therefore look complete
/// while holding nothing the legitimate Volume ID route could use.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredHostCert {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    /// Verbatim source note. Carries the revocation status.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Whether the note says this certificate is revoked, and from which MKB.
    ///
    /// Derived from the note by shape (`revoked` + any `MKBv<n>`), stored
    /// explicitly so a caller does not have to re-read English to find out that
    /// the credential it is about to present is dead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_from_mkb: Option<u32>,
}

/// One AACS generation's key material.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Generation {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_keys: Vec<StoredDeviceKey>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processing_keys: Vec<StoredProcessingKey>,
    /// Every host credential seen. A `Vec` because a catalogue may carry more
    /// than one and, once one is revoked, the next is the only way through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<StoredHostCert>,
    /// v1's single-slot host field, read only so a hand-filled v1 store is not
    /// silently emptied by the migration. Never written back.
    #[serde(default, skip_serializing)]
    pub host: Option<serde_json::Value>,
}

/// One MKB dump sitting in the cache.
#[derive(Clone, Debug, Serialize)]
pub struct CachedMkb {
    pub sha1: String,
    pub bytes: u64,
    /// The MKB version, taken from a disc row that names this dump. Absent when
    /// no disc in the store points at it — the dump is still a valid backup,
    /// and inventing a version by re-parsing it here would make a listing
    /// function read the file it is listing.
    pub version: Option<u32>,
    /// Every disc title in the store carrying this MKB.
    pub discs: Vec<String>,
    pub path: PathBuf,
}

/// Everything known about one disc.
///
/// # One row = one disc, and it holds every key that disc needs
///
/// The v1 shape carried `vid`, `media_key` and `vuk` but **not** the CPS unit
/// keys -- while the `keydb.cfg` it was imported from carries them in the clear
/// on every row (`| U | 1-0x...`). The parser dropped the `U` field, so a store
/// built from a 186k-entry catalogue reported `unit_keys: []` 186,245 times and
/// nothing said anything was missing. The unit key is the key that actually
/// decrypts content; the VUK exists only to unwrap it. So it belongs here, and
/// so does everything else the source line states.
///
/// Empty fields are skipped on the way out. That is not cosmetic: on a mirrored
/// catalogue it is tens of megabytes of `"": ""` and `[]`, in a file every
/// command has to parse before it can do anything.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DiscRecord {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub volume_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mkb_sha1: Option<String>,
    /// The 24-bit address MakeMKV's own key cache (`_private_data.tar`) files
    /// this disc under, written `"0af3c1"`.
    ///
    /// Kept because it is the ONE link between a disc we opened and a record in
    /// MakeMKV's cache, and it cannot be recomputed later: the preimage is the
    /// disc's ENCRYPTED unit keys, and this store holds only the decrypted ones.
    /// So it is taken while `/AACS/Unit_Key_RO.inf` is in hand and never again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hkd_selector: Option<String>,
    /// The disc's ENCRYPTED unit keys (`encUK`) from `/AACS/Unit_Key_RO.inf`,
    /// and the AACS type byte that goes with them.
    ///
    /// The one value in this record with **no second source**. MakeMKV's own
    /// cache files a disc under `SHA1(encUK...)` and stores the WRAPPED key, so
    /// encUK cannot be recovered from it — SHA-1 does not run backwards — and no
    /// catalogue publishes it. The disc is the only place it exists.
    ///
    /// Recording it means the disc is needed **once**: with encUK and the type
    /// byte the selector recomputes, the cached record is addressable, and the
    /// entry re-opens offline forever. Exactly the argument behind
    /// `openldb-salts.txt` for drives, applied to discs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enc_unit_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_key_type: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mkb_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mkb_type: Option<u32>,
    /// 1 or 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuk: Option<String>,
    /// The CPS unit keys, in catalogue order — **the keys that decrypt content**.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unit_keys: Vec<String>,
    /// The catalogue's `D` field, `YYYY-MM-DD`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// Total bytes of the volume, when the source says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_size: Option<u64>,
    /// `BD` or `UHD` as the source classed it. A free string, not an enum: this
    /// is a transcription of what somebody else wrote, and a class we have never
    /// seen must survive the round trip rather than fail to parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
    /// Which playlist the catalogue calls the feature (`00001.mpls`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_playlist: Option<String>,
    /// Extra content protections the source names: `BD+`, `BEE`, ...
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protections: Vec<String>,
    /// `Some(false)` when the source marks the row `NOTVALIDATED`.
    ///
    /// **Never `Some(true)` from a catalogue**: the catalogue flags its doubtful
    /// rows and says nothing about the rest. A row measured against real content
    /// by this tool sets [`DiscRecord::verified`] instead, which is a different
    /// and stronger claim. Session-028 found a `NOTVALIDATED` row whose `I` and
    /// `V` are self-consistent and wrong for the disc it names -- that is what
    /// this flag is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated: Option<bool>,
    /// The source row's trailing `; ...` note, verbatim.
    ///
    /// Kept whole even though `mkb_version`, `volume_size` and `media` are
    /// parsed out of it, because it also carries things we do not model (which
    /// FindVUK release wrote the row, the main playlist) and a note in a shape
    /// nobody has seen yet must not be the one thing this store loses.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// How each value got here — a keydb row, a live derivation, a cache hit.
    ///
    /// **Short, and never a path.** It used to read
    /// `keydb.cfg V line (~/.config/openldb/keydb.cfg)` on every
    /// imported row: 13 MB of a 103 MB store, all of it the same absolute path
    /// 181,223 times -- and wrong the moment the file moves. The path belongs to
    /// [`Keystore::sources`], which is where it already was; [`DiscRecord::source`]
    /// points at the entry.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub derived_by: String,
    /// Index into [`Keystore::sources`] for a row that came from a catalogue.
    ///
    /// `None` for anything derived here, which is exactly the distinction
    /// `learn` needs when deciding whether a key is worth publishing upstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<usize>,
    /// Whether a unit key was **proved** to decrypt content, not merely derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    /// ISO-8601 UTC, `YYYY-MM-DDTHH:MM:SSZ`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_seen: String,
    /// Omitted while it equals `first_seen`: a bulk import writes one instant to
    /// both fields on every row, and storing it twice is 6 MB of a real store
    /// saying nothing. [`DiscRecord::last_seen_at`] reads it back correctly.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_seen: String,
}

impl DiscRecord {
    /// Every field this record actually holds, as `(label, value)` pairs, in a
    /// fixed reading order.
    ///
    /// # Why the library builds this and not the binary
    ///
    /// The workspace rule is that behaviour lives in a library and a binary only
    /// formats. Deciding **which fields exist and what they are called** is
    /// behaviour: it is the difference between a report that shows everything
    /// learned and one that shows the four fields somebody remembered to add a
    /// `println!` for -- which is exactly how the CPS unit keys stayed invisible
    /// while sitting in the store. Adding a field to [`DiscRecord`] and not to
    /// this list is the one mistake left, and it is in one place.
    ///
    /// Empty fields are omitted, so the caller can print the whole thing without
    /// a screenful of `--`.
    pub fn summary(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::new();
        // A free function rather than a closure: the unit-key loop pushes to
        // `out` too, and a capturing closure would hold the only borrow.
        fn push(out: &mut Vec<(&'static str, String)>, k: &'static str, v: String) {
            if !v.is_empty() {
                out.push((k, v));
            }
        }
        macro_rules! push {
            ($k:expr, $v:expr) => {
                push(&mut out, $k, $v)
            };
        }
        push!("title", self.title.clone());
        push!("volume label", self.volume_label.clone());
        push!(
            "generation",
            self.generation
                .map(|g| format!("AACS {g}.x"))
                .unwrap_or_default()
        );
        push!(
            "MKB version",
            self.mkb_version.map(|v| v.to_string()).unwrap_or_default()
        );
        push!(
            "MKB type",
            self.mkb_type
                .map(|v| format!("0x{v:08X}"))
                .unwrap_or_default()
        );
        push!("MKB sha1", self.mkb_sha1.clone().unwrap_or_default());
        push!(
            "hkd selector",
            self.hkd_selector.clone().unwrap_or_default()
        );
        // The VALUE, not a count of them. A summary that says "1 encUK" tells
        // the reader a backup exists somewhere else; the whole point of this
        // field is that there IS nowhere else, so it prints.
        for (i, k) in self.enc_unit_keys.iter().enumerate() {
            out.push(("encUK", format!("{}-{k}", i + 1)));
        }
        push!("volume id", self.vid.clone().unwrap_or_default());
        push!("media key", self.media_key.clone().unwrap_or_default());
        push!("VUK", self.vuk.clone().unwrap_or_default());
        for (i, k) in self.unit_keys.iter().enumerate() {
            out.push(("CPS unit key", format!("{}-{k}", i + 1)));
        }
        push!("date", self.date.clone().unwrap_or_default());
        push!("media", self.media.clone().unwrap_or_default());
        push!(
            "main playlist",
            self.main_playlist.clone().unwrap_or_default()
        );
        push!("protections", self.protections.join(", "));
        push!(
            "catalogue",
            match self.validated {
                Some(false) => "row is NOTVALIDATED -- its keys have not been checked \
                                against the disc"
                    .to_string(),
                _ => String::new(),
            }
        );
        push!(
            "volume size",
            self.volume_size
                .map(|b| format!("{b} bytes ({:.2} GB)", b as f64 / 1e9))
                .unwrap_or_default()
        );
        push!("derived by", self.derived_by.clone());
        push!(
            "verified",
            match self.verified {
                Some(true) => "yes -- these keys decrypt this disc".into(),
                Some(false) => "NO -- the key did not decrypt the sample".into(),
                None => String::new(),
            }
        );
        push!("note", self.note.clone());
        push!("first seen", self.first_seen.clone());
        push!("last seen", self.last_seen_at().to_string());
        out
    }

    /// When this disc was last touched, filling in the elided common case.
    pub fn last_seen_at(&self) -> &str {
        if self.last_seen.is_empty() {
            &self.first_seen
        } else {
            &self.last_seen
        }
    }

    /// Which keys are present, as a compact flag string for a listing:
    /// `I` volume id, `M` media key, `V` VUK, `U<n>` unit keys.
    ///
    /// A listing that only showed `VUK`/`---` could not tell a row holding the
    /// content keys from one holding a VUK and nothing else.
    pub fn key_flags(&self) -> String {
        let mut s = String::new();
        s.push(if self.vid.is_some() { 'I' } else { '-' });
        s.push(if self.media_key.is_some() { 'M' } else { '-' });
        s.push(if self.vuk.is_some() { 'V' } else { '-' });
        if self.unit_keys.is_empty() {
            s.push('-');
        } else {
            s.push_str(&format!("U{}", self.unit_keys.len()));
        }
        s
    }
}

/// The confidence a disc row carries, as one enum instead of two optional
/// booleans a caller has to combine correctly.
///
/// `validated` and `verified` are genuinely different claims and both stay on
/// the wire: the catalogue's `NOTVALIDATED` marks its own doubt, while
/// `verified` is a measurement this tool made against content. Reading them as
/// one three-state value is what stops a caller treating "the catalogue never
/// said" as "we proved it".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// Nothing measured this row's keys.
    Untested,
    /// The key was proved against real content.
    Proved,
    /// The key was tried and failed.
    Failed,
}

impl DiscRecord {
    /// This row's measurement state.
    pub fn verification(&self) -> Verification {
        match self.verified {
            Some(true) => Verification::Proved,
            Some(false) => Verification::Failed,
            None => Verification::Untested,
        }
    }
}

/// Key material PRESENT, never key material itself. See
/// [`Store::export_metadata`].
#[derive(Clone, Debug, Serialize)]
pub struct KeyPresence {
    pub volume_id: bool,
    pub media_key: bool,
    pub vuk: bool,
    pub unit_keys: usize,
    pub enc_unit_keys: usize,
}

/// One disc in the metadata export.
#[derive(Clone, Debug, Serialize)]
pub struct DiscMetadata {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub volume_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mkb_sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mkb_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validated: Option<bool>,
    pub verification: Verification,
    pub derived_by: String,
    pub first_seen: String,
    pub last_seen: String,
    pub has: KeyPresence,
}

/// One drive in the metadata export — locations and history, not the Volume
/// IDs it read.
#[derive(Clone, Debug, Serialize)]
pub struct DriveMetadata {
    pub key: String,
    pub inquiry: String,
    pub seen_at: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub libredrive: Option<bool>,
    pub vid_reads: usize,
    pub first_seen: String,
    pub last_seen: String,
}

/// Counts of HKD records by kind and source, with no key values.
#[derive(Clone, Debug, Serialize)]
pub struct HkdSummary {
    pub total: usize,
    pub by_source: BTreeMap<String, usize>,
    pub by_kind: BTreeMap<String, usize>,
}

/// The shareable half of the store: schema, provenance, disc/drive metadata,
/// and which keys are present. Never a key value.
#[derive(Clone, Debug, Serialize)]
pub struct MetadataExport {
    pub schema: &'static str,
    pub generated: String,
    pub sources: Vec<Source>,
    pub discs: Vec<DiscMetadata>,
    pub drives: Vec<DriveMetadata>,
    pub hkd: HkdSummary,
}

/// One drive this store has met.
///
/// Keyed by the drive's INQUIRY string, not by `/dev/srN`: the device node is
/// assigned by the kernel in whatever order the buses enumerated, and it has
/// already swapped between two runs in this project's history. The identity is
/// the drive; the path is where it happened to be plugged in.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DriveRecord {
    /// Vendor / product / revision, as the drive answered.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub inquiry: String,
    /// Whatever the identification produced, verbatim.
    #[serde(default, skip_serializing_if = "is_null")]
    pub identity: serde_json::Value,
    /// The device nodes this drive has been seen at, newest last. A list, for
    /// the reason above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen_at: Vec<String>,
    /// Whether LibreDrive has ever been reported active on this drive, and
    /// when. `None` = never asked, which is not the same as "no".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libredrive: Option<bool>,
    /// Every Volume ID this drive has read, with the disc it came from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vid_reads: Vec<VidRead>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_seen: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_seen: String,
}

fn is_null(v: &serde_json::Value) -> bool {
    v.is_null()
}

/// One Volume ID this drive handed over, and how.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VidRead {
    pub vid: String,
    /// `libredrive` or `report_key` — **which** route produced it. A VID from
    /// the legitimate AACS route and one from a vendor peek are the same 16
    /// bytes and very different claims about the drive.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub volume_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub at: String,
}

/// The store document.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Keystore {
    pub schema: String,
    /// Self-description, like `openldb-hkd.json`'s: what each section is, in
    /// one string. Old files read back with it empty and gain it on next save.
    #[serde(default)]
    pub what_this_is: String,
    #[serde(default)]
    pub sources: Vec<Source>,
    #[serde(default)]
    pub aacs1: Generation,
    #[serde(default)]
    pub aacs2: Generation,
    #[serde(default)]
    pub discs: BTreeMap<String, DiscRecord>,
    #[serde(default)]
    pub drives: BTreeMap<String, DriveRecord>,
    /// Records recovered from MakeMKV's own HKD cache, typed by record kind,
    /// source (clear / engine / lookup) and — for a protected record — the
    /// selector and ciphertext that address it. Additive and optional: a store
    /// written before this field existed reads back as an empty list, which is
    /// the truth about it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hkd: Vec<HkdKey>,
}

impl Default for Keystore {
    fn default() -> Self {
        Self {
            schema: SCHEMA.into(),
            what_this_is: WHAT_THIS_IS.into(),
            sources: Vec::new(),
            aacs1: Generation::default(),
            aacs2: Generation::default(),
            discs: BTreeMap::new(),
            drives: BTreeMap::new(),
            hkd: Vec::new(),
        }
    }
}

/// An open store: an editable root, and a discardable cache beside it.
pub struct Store {
    /// `keystore.json` and `learned.keydb.cfg` — hand-editable, backed up.
    pub root: PathBuf,
    /// `mkb/<sha1>.mkb` — derived, re-fetchable from the disc, discardable.
    pub cache: PathBuf,
    pub doc: Keystore,
    /// `Some(old schema)` when the file on disk was an older format and this
    /// store is the upgraded version of it.
    ///
    /// Carried as state rather than done silently, because an automatic
    /// conversion the user is not told about is indistinguishable from data
    /// loss until they open the file. The caller reports it and writes it back;
    /// [`Store::finish_migration`] does both.
    pub migrated_from: Option<String>,
    /// What the upgrade changed, and what it could not convert. Empty for a
    /// document that was already current. Reported by the caller because a
    /// conversion that silently keeps a field it does not understand is
    /// indistinguishable from one that dropped it.
    pub migration_notes: Vec<String>,
}

use ldb_hex::encode as hex;

/// Serialise one value indented, then push it one level right so it sits
/// correctly inside the hand-written outer object.
///
/// Only whitespace at the START of a line is touched, so a string containing a
/// newline cannot be corrupted -- serde escapes those as `\n` inside the quoted
/// value, and they never reach this as a real line break.
fn block<T: Serialize>(v: &T) -> Result<String, serde_json::Error> {
    let text = serde_json::to_string_pretty(v)?;
    let mut out = String::with_capacity(text.len() + text.len() / 16);
    for (i, line) in text.lines().enumerate() {
        if i > 0 {
            out.push('\n');
            out.push_str("  ");
        }
        out.push_str(line);
    }
    Ok(out)
}

/// How a value got into a record. **Tokens, not sentences.**
///
/// `derived_by` is written on every row, so its length is multiplied by the size
/// of the catalogue: `"keydb.cfg V line"` cost 5.8 MB of an 88.6 MB store to say
/// one thing 181,221 times. These are the vocabulary; anything else is a
/// free-form description of a one-off derivation, which is rare and worth its
/// bytes.
pub const FROM_KEYDB_V: &str = "keydb-v";
/// The same row's `M` field plus a Volume ID, through AES-G.
pub const FROM_KEYDB_M: &str = "keydb-m";

fn now() -> String {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => iso8601_utc(d.as_secs()),
        Err(_) => iso8601_utc(0),
    }
}

/// Normalise a title for comparison: lowercased, nothing left but ASCII
/// alphanumerics -- so `MY_OWN_PRIVATE_IDAHO`, `my own private idaho` and
/// `My-Own-Private-Idaho` are one title. The empty result is meaningful, not
/// an error: a title that normalises to nothing (keystore.md's `:/` row)
/// matches nothing, which is the point.
fn norm_title(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// Epoch seconds -> `YYYY-MM-DDTHH:MM:SSZ`.
///
/// # Why this is written out rather than pulled in
///
/// v1 stored the raw epoch integer, with the reasoning that this crate carries
/// no time-zone database and a wrong local time is worse than an honest number.
/// The first half is true and the conclusion did not follow: **UTC needs no
/// time-zone database**. It is pure arithmetic on the day count, which is what
/// this does -- so the field is both unambiguous and readable, instead of
/// trading one for the other. (`1787868454` told a human nothing.)
///
/// The civil-from-days conversion is Howard Hinnant's `civil_from_days`, exact
/// for the whole proleptic Gregorian range and with no leap-second fudge: POSIX
/// time has no leap seconds, so a day is 86,400 seconds by definition.
pub fn iso8601_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    // Shift the era so that March 1st starts the year: that puts the leap day
    // last and makes the month/day arithmetic branch-free.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March = 0
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

/// Migrate a v1 timestamp (raw epoch seconds as a string) to ISO-8601.
///
/// Anything that is not a bare integer is already migrated, or was written by
/// hand, and is returned untouched -- a migration that mangles what it does not
/// recognise is worse than one that skips it.
fn migrate_stamp(s: &str) -> String {
    match s.parse::<u64>() {
        Ok(secs) => iso8601_utc(secs),
        Err(_) => s.to_string(),
    }
}

/// Bring a document read off disk up to [`SCHEMA`].
///
/// Idempotent by construction: every step is a no-op on data that is already in
/// the new shape, so re-running it (a v2 file, a partially hand-edited file)
/// cannot corrupt anything.
fn migrate(mut doc: Keystore) -> (Keystore, Vec<String>) {
    let mut notes: Vec<String> = Vec::new();
    for s in &mut doc.sources {
        s.imported = migrate_stamp(&s.imported);
    }
    // v1 wrote `keydb.cfg V line (/abs/path/keydb.cfg)` into every imported
    // row. Re-point those at the `sources` entry they were always describing --
    // the path is stored once, and stops being a stale copy the day the file
    // moves.
    let source_of = |text: &str| -> Option<usize> {
        let open = text.find('(')?;
        let close = text.rfind(')')?;
        let path = text.get(open + 1..close)?;
        doc.sources.iter().position(|s| s.path == path)
    };
    let fixups: Vec<(String, Option<usize>)> = doc
        .discs
        .iter()
        .filter(|(_, d)| d.derived_by.starts_with("keydb.cfg") && d.derived_by.contains('('))
        .map(|(k, d)| (k.clone(), source_of(&d.derived_by)))
        .collect();
    for (k, idx) in fixups {
        if let Some(d) = doc.discs.get_mut(&k) {
            d.derived_by = FROM_KEYDB_V.into();
            // A path that matches no known source keeps `source: None` rather
            // than pointing at the wrong row -- and `derived_by` still says it
            // came from a keydb, so nothing is claimed that is not known.
            d.source = idx;
        }
    }
    for d in doc.discs.values_mut() {
        // v2 wrote the sentence `keydb.cfg V line` on every imported row: one
        // fact, 181,221 times, 5.8 MB. v3 writes a token.
        if d.derived_by == "keydb.cfg V line" {
            d.derived_by = FROM_KEYDB_V.into();
        } else if d.derived_by == "keydb.cfg M field + Volume ID" {
            d.derived_by = FROM_KEYDB_M.into();
        }
        d.first_seen = migrate_stamp(&d.first_seen);
        d.last_seen = migrate_stamp(&d.last_seen);
        if d.last_seen == d.first_seen {
            d.last_seen.clear();
        }
        // v1 kept the whole note; keep only what no field captured.
        if !d.note.is_empty() {
            d.note = ldb_aacs::NoteFacts::parse(&d.note).residual(&d.note);
        }
    }
    migrate_hkd(&mut doc, &mut notes);
    doc.schema = SCHEMA.to_string();
    if doc.what_this_is.is_empty() {
        doc.what_this_is = WHAT_THIS_IS.to_string();
    }
    (doc, notes)
}

/// Bring schema-3 HKD rows into the typed shape.
///
/// Schema 3 packed the record type, the opener and the record address into two
/// strings (`kind: "vuk@lookup"`, `member: "lookup:c2a820/<ct>"`). Splitting
/// them is lossless: the base name is a kind, the suffix a source, and the
/// address parses into `selector` + `ciphertext`. A token that does not yield
/// BOTH halves is kept verbatim in `member` -- it is the row's only address,
/// and a migration that dropped it would make the row unverifiable. An unknown
/// kind is preserved as [`HkdKeyKind::Other`] and reported, never dropped.
///
/// Deduplication moves from "the key value" to [`HkdKey::dedup_key`]:
/// clear rows still collapse by value (one key, many pressings), while decoded
/// records collapse by `(selector, ciphertext)`, so the same record is one row
/// however many engines opened it -- and two different records that happen to
/// hold the same value stay two.
fn migrate_hkd(doc: &mut Keystore, notes: &mut Vec<String>) {
    let mut unknown: BTreeMap<String, usize> = BTreeMap::new();
    let mut out: Vec<HkdKey> = Vec::with_capacity(doc.hkd.len());
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    let mut merged = 0usize;
    for mut k in std::mem::take(&mut doc.hkd) {
        k.key = k.key.to_ascii_lowercase();
        // `kind@source`
        if let HkdKeyKind::Other(raw) = k.kind.clone() {
            let (base, suffix) = HkdKey::split_legacy(&raw);
            if let Some(source) = suffix {
                k.kind = HkdKeyKind::parse(base);
                k.source = source;
            }
        }
        // `source:<selector>/<ciphertext>`
        if k.selector.is_none() && k.ciphertext.is_none() {
            let (source, selector, ct) = HkdKey::split_member(&k.member);
            if !source.is_clear() {
                if k.source.is_clear() {
                    k.source = source;
                }
                // Only a token that yielded BOTH halves is fully typed. A
                // `lookup:c2a820` with no ciphertext (or a selector that is
                // not hex) is the row's only address; clearing it because the
                // kind token matched would be data loss, and `verify` could
                // only report what the migration threw away.
                if selector.is_some() && ct.is_some() {
                    k.selector = selector;
                    k.ciphertext = ct;
                    k.member.clear();
                }
            }
        }
        if let HkdKeyKind::Other(name) = &k.kind {
            *unknown.entry(name.clone()).or_default() += 1;
        }
        k.first_seen = migrate_stamp(&k.first_seen);
        let key = k.dedup_key();
        match at.get(&key) {
            Some(&i) => {
                if out[i].fill_from(&k) {
                    merged += 1;
                }
            }
            None => {
                at.insert(key, out.len());
                out.push(k);
            }
        }
    }
    out.sort_by_key(HkdKey::dedup_key);
    if !out.is_empty() {
        notes.push(format!(
            "hkd: {} record(s), typed by kind + source + record address{}",
            out.len(),
            if merged > 0 {
                format!("; {merged} duplicate sighting(s) merged")
            } else {
                String::new()
            }
        ));
        for (name, n) in unknown {
            notes.push(format!(
                "hkd: {n} record(s) carry kind `{name}`, which this build does not name -- preserved"
            ));
        }
    }
    doc.hkd = out;
}

/// Read the schema out of a store file without parsing the whole document,
/// when the header is where this writer puts it.
///
/// `store_complete` runs before every command, and fully parsing the author's
/// 91 MB catalogue on every invocation is not acceptable. The schema is the
/// first field of every file this crate writes, so a 64 KiB prefix answers it.
/// A file that keeps the field elsewhere (hand-edited, or written by a future
/// tool) falls through to a real parse rather than being called broken.
pub fn probe_schema(path: &Path) -> Result<String, KeystoreError> {
    let mut prefix = vec![0u8; 64 * 1024];
    let mut file = std::fs::File::open(path).map_err(|source| KeystoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    use std::io::Read;
    let n = file.read(&mut prefix).map_err(|source| KeystoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    prefix.truncate(n);
    let text = String::from_utf8_lossy(&prefix);
    if let Some(at) = text.find("\"schema\"") {
        let rest = &text[at + 8..];
        if let Some(open) = rest.find('"') {
            if let Some(close) = rest[open + 1..].find('"') {
                return Ok(rest[open + 1..open + 1 + close].to_string());
            }
        }
    }
    let text = std::fs::read_to_string(path).map_err(|source| KeystoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let doc: Keystore = serde_json::from_str(&text).map_err(|source| KeystoreError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(doc.schema)
}

/// Cheap completeness gate for a key store file: it exists, is not empty, and
/// declares a schema this build can read. It does **not** validate the records;
/// [`Store::verify`] does that, at the cost of a parse.
pub fn probe_store(path: &Path) -> Result<(), KeystoreError> {
    let schema = probe_schema(path)?;
    if !READABLE_SCHEMAS.contains(&schema.as_str()) {
        return Err(KeystoreError::Schema {
            got: schema,
            want: SCHEMA,
        });
    }
    // A truncated document still has its `schema` in the prefix. The writer
    // ends the object with `}`, so the last non-whitespace byte is a cheap
    // truncation gate -- not a parse, which is `Store::verify`'s job.
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).map_err(|source| KeystoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let len = f
        .metadata()
        .map_err(|source| KeystoreError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if len == 0 {
        return Err(KeystoreError::Parse {
            path: path.to_path_buf(),
            source: serde_json::Error::io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "empty store",
            )),
        });
    }
    let take = len.min(64);
    f.seek(SeekFrom::End(-(take as i64)))
        .and_then(|_| {
            let mut tail = vec![0u8; take as usize];
            f.read_exact(&mut tail).map(|_| tail)
        })
        .map(|tail| {
            if tail
                .iter()
                .rev()
                .find(|b| !b.is_ascii_whitespace())
                .copied()
                != Some(b'}')
            {
                Err(KeystoreError::Parse {
                    path: path.to_path_buf(),
                    source: serde_json::Error::io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "store does not end with a complete JSON object",
                    )),
                })
            } else {
                Ok(())
            }
        })
        .map_err(|source| KeystoreError::Io {
            path: path.to_path_buf(),
            source,
        })?
}

impl Store {
    /// Open (or start) a store. A missing store is **not** an error: the first
    /// run of the tool is supposed to create one.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, KeystoreError> {
        let root = root.into();
        // Default the cache beside the identification transcripts. A caller that
        // wants it elsewhere uses `with_cache`.
        let cache = locate_cache(None).unwrap_or_else(|_| root.join("cache"));
        Self::open_at(root, cache)
    }

    /// Open with both roots given explicitly.
    pub fn open_at(root: PathBuf, cache: PathBuf) -> Result<Self, KeystoreError> {
        let path = root.join(STORE_FILE);
        let mut was: Option<String> = None;
        let doc = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let mut doc: Keystore =
                    serde_json::from_str(&text).map_err(|e| KeystoreError::Parse {
                        path: path.clone(),
                        source: e,
                    })?;
                if !READABLE_SCHEMAS.contains(&doc.schema.as_str()) {
                    return Err(KeystoreError::Schema {
                        got: doc.schema,
                        want: SCHEMA,
                    });
                }
                // An older store is UPGRADED, never refused: the alternative is
                // telling a user their 180k-row store is unreadable by the tool
                // that wrote it. Nothing is dropped -- v1 fields are a subset of
                // v2's, and the only value that changes representation is the
                // timestamp.
                was = Some(doc.schema.clone());
                // A current document is loaded as-is. Re-running the migration
                // over 185k rows would re-parse every note and re-write every
                // timestamp for no change.
                if doc.schema == SCHEMA {
                    if doc.what_this_is.is_empty() {
                        doc.what_this_is = WHAT_THIS_IS.to_string();
                    }
                    (doc, Vec::new())
                } else {
                    migrate(doc)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Keystore::default(), Vec::new()),
            Err(source) => return Err(KeystoreError::Io { path, source }),
        };
        let (doc, migration_notes) = doc;
        let migrated_from = was.filter(|w| w != SCHEMA);
        Ok(Self {
            root,
            cache,
            doc,
            migrated_from,
            migration_notes,
        })
    }

    /// If this store was upgraded on load, write it back in the new format.
    ///
    /// Returns `Some((from, path, published))` when it converted, so the caller
    /// can SAY so — the conversion is automatic, but it is never silent.
    /// `published` is the number of derived rows written to
    /// `learned.keydb.cfg`; zero means the projection was left alone, so a
    /// sentence claiming it was republished would be a lie.
    pub fn finish_migration(&mut self) -> Result<Option<(String, PathBuf, usize)>, KeystoreError> {
        let Some(from) = self.migrated_from.clone() else {
            return Ok(None);
        };
        let path = self.save()?;
        // `learned.keydb.cfg` is a PROJECTION of the store, so it is stale the
        // moment the store's shape improves. A v1 store published the block
        // dialect -- one disc, two hex values, no Media Key and no Volume ID --
        // and without this it would keep saying that until every disc happened
        // to be re-derived. Republishing costs nothing (the values are already
        // in hand) and makes the conversion complete rather than half-done.
        let published = self.republish_learned()?;
        self.migrated_from = None;
        Ok(Some((from, path, published)))
    }

    /// Rewrite `learned.keydb.cfg` from the store, one line per derived disc.
    ///
    /// Returns how many lines were written. Only rows this tool derived are
    /// published -- a row that came from a catalogue is already upstream, and
    /// republishing it would be noise there.
    ///
    /// Idempotent, and safe to run at any time: the store is the source of truth
    /// and this file is its paste-able view.
    pub fn republish_learned(&self) -> Result<usize, KeystoreError> {
        let mut lines = vec![LEARNED_HEADER.to_string()];
        for (id, rec) in &self.doc.discs {
            if rec.source.is_some() || (rec.vuk.is_none() && rec.unit_keys.is_empty()) {
                continue;
            }
            let Ok(bytes) = unhex(id) else { continue };
            lines.push(learned_line(&bytes, rec).trim_end().to_string());
        }
        let written = lines.len() - 1;
        if written == 0 {
            // Nothing derived yet: leave whatever is there alone rather than
            // replacing a file a person may have written by hand with a header.
            return Ok(0);
        }
        std::fs::create_dir_all(&self.root).map_err(|source| KeystoreError::Io {
            path: self.root.clone(),
            source,
        })?;
        let path = self.learned_path();
        write_atomically(&path, (lines.join("\n") + "\n").as_bytes())?;
        Ok(written)
    }

    /// Point the derived half somewhere else.
    pub fn with_cache(mut self, cache: PathBuf) -> Self {
        self.cache = cache;
        self
    }

    pub fn store_path(&self) -> PathBuf {
        self.root.join(STORE_FILE)
    }
    pub fn learned_path(&self) -> PathBuf {
        self.root.join(LEARNED_FILE)
    }
    pub fn mkb_path(&self, sha1: &str) -> PathBuf {
        self.cache.join("mkb").join(format!("{sha1}.mkb"))
    }

    /// Write the store back. **Mode 0600**, through a temp file and a rename.
    ///
    /// # Why this is not one `to_string_pretty`
    ///
    /// It used to be, and on the author's real store that produced an **83 MB**
    /// `keystore.json` -- 181,223 disc rows at ~460 bytes each, because a fully
    /// indented record spends most of its bytes on newlines, indentation and
    /// empty fields. Every command pays that cost twice: once building an 83 MB
    /// `String` in memory to write it, and once parsing it back on the next run.
    ///
    /// So the document is written **streaming**, and the two halves get the
    /// formatting each is actually read with:
    ///
    /// * the small, hand-edited parts (`schema`, `sources`, `aacs1`, `aacs2`,
    ///   `drives`) stay indented -- a person opens those;
    /// * `discs` gets **one compact line per disc**, which is smaller and is
    ///   also the form a person can actually work with: `grep '"<disc id>"'`
    ///   returns the whole record on one line instead of the first of twenty.
    ///
    /// The output is ordinary JSON either way -- `serde_json::from_str` reads it
    /// without knowing any of this, which is what keeps the choice cosmetic.
    pub fn save(&self) -> Result<PathBuf, KeystoreError> {
        use std::io::Write;
        std::fs::create_dir_all(&self.root).map_err(|source| KeystoreError::Io {
            path: self.root.clone(),
            source,
        })?;
        let path = self.store_path();
        let tmp = path.with_extension("json.tmp");
        {
            // A stale temp from an interrupted run must not survive with its
            // old mode, and `File::create` would follow a symlink planted at
            // this predictable name. `create_new_file` is O_EXCL|O_NOFOLLOW and
            // opens 0600, so the key-bearing document is never world-readable,
            // not even for the duration of the write.
            let _ = std::fs::remove_file(&tmp);
            let file = create_new_file(&tmp).map_err(|source| KeystoreError::Io {
                path: tmp.clone(),
                source,
            })?;
            let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
            let io = |source| KeystoreError::Io {
                path: tmp.clone(),
                source,
            };
            let enc = |e| KeystoreError::Parse {
                path: tmp.clone(),
                source: e,
            };

            writeln!(w, "{{").map_err(io)?;
            writeln!(
                w,
                "  \"schema\": {},",
                block(&self.doc.schema).map_err(enc)?
            )
            .map_err(io)?;
            writeln!(
                w,
                "  \"what_this_is\": {},",
                block(&self.doc.what_this_is).map_err(enc)?
            )
            .map_err(io)?;
            writeln!(
                w,
                "  \"sources\": {},",
                block(&self.doc.sources).map_err(enc)?
            )
            .map_err(io)?;
            writeln!(w, "  \"aacs1\": {},", block(&self.doc.aacs1).map_err(enc)?).map_err(io)?;
            writeln!(w, "  \"aacs2\": {},", block(&self.doc.aacs2).map_err(enc)?).map_err(io)?;
            // One line per disc. BTreeMap iterates sorted, so the file is
            // stable across runs and a diff shows only what actually changed.
            writeln!(w, "  \"discs\": {{").map_err(io)?;
            let last = self.doc.discs.len().saturating_sub(1);
            for (i, (id, rec)) in self.doc.discs.iter().enumerate() {
                let comma = if i == last { "" } else { "," };
                let body = serde_json::to_string(rec).map_err(|e| KeystoreError::Parse {
                    path: tmp.clone(),
                    source: e,
                })?;
                let key = serde_json::to_string(id).map_err(|e| KeystoreError::Parse {
                    path: tmp.clone(),
                    source: e,
                })?;
                writeln!(w, "    {key}: {body}{comma}").map_err(io)?;
            }
            writeln!(w, "  }},").map_err(io)?;
            // `hkd` is omitted entirely when empty, matching the struct's
            // `skip_serializing_if`: the writer is hand-rolled, so a field that
            // is optional in the type has to be optional here too, or a
            // round-trip would grow an empty list the reader never wrote. The
            // comma therefore belongs to `drives`, not to `hkd`.
            let more = if self.doc.hkd.is_empty() { "" } else { "," };
            writeln!(
                w,
                "  \"drives\": {}{more}",
                block(&self.doc.drives).map_err(enc)?
            )
            .map_err(io)?;
            if !self.doc.hkd.is_empty() {
                writeln!(w, "  \"hkd\": {}", block(&self.doc.hkd).map_err(enc)?).map_err(io)?;
            }
            writeln!(w, "}}").map_err(io)?;
            w.flush().map_err(io)?;
        }
        restrict(&tmp)?;
        std::fs::rename(&tmp, &path).map_err(|source| KeystoreError::Io {
            path: path.clone(),
            source,
        })?;
        // Set the mode again after the rename: on some filesystems the rename
        // preserves the target's old permissions rather than the source's.
        restrict(&path)?;
        Ok(path)
    }

    // -- import ----------------------------------------------------------

    /// Import a `keydb.cfg`, **merging** rather than replacing.
    ///
    /// Returns `(device keys added, processing keys added, discs added)`.
    ///
    /// # Why merging is the only safe direction
    ///
    /// The store also holds keys **we derived ourselves**, which are in no
    /// upstream database. A re-import that replaced would throw those away, and
    /// the loss would be silent — the file would still look full.
    pub fn import_keydb(
        &mut self,
        path: &Path,
        db: &ldb_aacs::KeyDb,
    ) -> Result<(usize, usize, usize), KeystoreError> {
        self.import_keydb_with(path, db, true)
    }

    /// As [`Store::import_keydb`], but `with_discs = false` takes only the
    /// device and processing keys.
    ///
    /// # Why that is worth offering
    ///
    /// MEASURED on the community catalogue (186,245 entries, 65 MB): mirroring
    /// every disc row produces a 99 MB `keystore.json` that every later command
    /// has to parse. The **keys** are 7 rows and are what make the ladder work;
    /// the disc rows are a lookup table that `keydb.cfg` -- sitting in the same
    /// folder, with its sha256 recorded here -- already is. Which trade a user
    /// wants depends on whether they would rather spend the disk or the
    /// startup, so it is a choice rather than a default nobody can change.
    pub fn import_keydb_with(
        &mut self,
        path: &Path,
        db: &ldb_aacs::KeyDb,
        with_discs: bool,
    ) -> Result<(usize, usize, usize), KeystoreError> {
        let bytes = std::fs::read(path).map_err(|source| KeystoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let sha256 = hex(&sha2::Sha256::digest(&bytes));

        let dk_added = self.import_device_keys(&db.device_keys);
        let pk_added = self.import_processing_keys(&db.processing_keys);
        self.import_host_certs(&db.host_certs);

        // The row's provenance is an INDEX into `sources`, so resolve (or
        // reserve) this file's slot before the rows are written.
        let source_index = match self
            .doc
            .sources
            .iter()
            .position(|s| s.path == path.display().to_string())
        {
            Some(i) => i,
            None => self.doc.sources.len(),
        };
        let disc_added = self.import_disc_rows(
            source_index,
            if with_discs { db.discs.as_slice() } else { &[] },
        );

        let src = Source {
            path: path.display().to_string(),
            sha256,
            imported: now(),
            entries: db.discs.len(),
            // Stamp WHICH parser produced these rows, so a later build that can
            // read more knows to re-read rather than trusting the hash alone.
            parsed_by: SCHEMA.to_string(),
        };
        match self.doc.sources.iter_mut().find(|s| s.path == src.path) {
            Some(existing) => *existing = src,
            None => self.doc.sources.push(src),
        }
        Ok((dk_added, pk_added, disc_added))
    }

    /// Merge a catalogue's device keys into the store. Returns how many were
    /// new.
    ///
    /// # A keydb.cfg carries AACS 1.x keys
    ///
    /// Nothing in the file says so, and guessing generation from the key bytes
    /// is impossible -- so imports land in aacs1 and an AACS 2.0 key has to be
    /// placed deliberately. Mixing them wastes every candidate on the wrong
    /// disc and reports "no key" for a reason nobody could see.
    ///
    /// # Deduplicate on the KEY, not on the whole record
    ///
    /// Matching whole records means that the day a field is ADDED to
    /// `StoredDeviceKey`, the next import stops recognising every key already
    /// stored and appends a second copy of all of them -- measured, on the
    /// real store, the moment `mkb_versions` was introduced.
    fn import_device_keys(&mut self, keys: &[ldb_aacs::keydb::DeviceKey]) -> usize {
        let mut added = 0usize;
        for k in keys {
            let stored = StoredDeviceKey {
                key: hex(&k.key),
                node: k.node,
                uv: k.uv,
                u_mask_shift: k.u_mask_shift,
                mkb_versions: ldb_aacs::keydb::mkb_versions_in(&k.note),
                note: k.note.clone(),
            };
            match self
                .doc
                .aacs1
                .device_keys
                .iter_mut()
                .find(|k| k.key == stored.key)
            {
                Some(existing) => {
                    // A re-import may know MORE than the stored copy (a note the
                    // older build discarded); fill gaps, never overwrite.
                    fill(&mut existing.note, stored.note);
                    fill(&mut existing.mkb_versions, stored.mkb_versions);
                    fill(&mut existing.node, stored.node);
                    fill(&mut existing.uv, stored.uv);
                    fill(&mut existing.u_mask_shift, stored.u_mask_shift);
                }
                None => {
                    self.doc.aacs1.device_keys.push(stored);
                    added += 1;
                }
            }
        }
        added
    }

    /// Merge a catalogue's processing keys into the store. Returns how many
    /// were new.
    fn import_processing_keys(&mut self, keys: &[ldb_aacs::keydb::ProcessingKey]) -> usize {
        let mut added = 0usize;
        for k in keys {
            let stored = StoredProcessingKey {
                key: hex(&k.key),
                note: k.note.clone(),
                mkb_versions: k.mkb_versions.clone(),
            };
            match self
                .doc
                .aacs1
                .processing_keys
                .iter_mut()
                .find(|p| p.key == stored.key)
            {
                // Re-importing an annotated catalogue must be able to ADD the
                // note to a key stored bare by an older build; matching on the
                // key alone and skipping would leave it permanently unlabelled.
                // The note and its annotations travel together: an annotated
                // row is the whole fact, not two.
                Some(existing) => {
                    if existing.note.is_empty() && !stored.note.is_empty() {
                        existing.note = stored.note;
                        existing.mkb_versions = stored.mkb_versions;
                    }
                }
                None => {
                    self.doc.aacs1.processing_keys.push(stored);
                    added += 1;
                }
            }
        }
        added
    }

    /// Append host certificates the store does not have yet. There is no update
    /// here: a cert is atomic and either known or not.
    fn import_host_certs(&mut self, certs: &[ldb_aacs::keydb::HostCert]) {
        for h in certs {
            let stored = StoredHostCert {
                cert: hex(&h.cert),
                private_key: hex(&h.private_key),
                note: h.note.clone(),
                revoked_from_mkb: revoked_from(&h.note),
            };
            if !self.doc.aacs1.hosts.iter().any(|e| e.cert == stored.cert) {
                self.doc.aacs1.hosts.push(stored);
            }
        }
    }

    /// Mirror the catalogue's disc rows into the store, gaps only.
    ///
    /// Returns how many disc ids were new. `source_index` is recorded on rows
    /// whose VUK this catalogue supplied -- see [`Store::import_keydb_with`].
    fn import_disc_rows(
        &mut self,
        source_index: usize,
        discs: &[ldb_aacs::keydb::DiscEntry],
    ) -> usize {
        let mut added = 0usize;
        // ONE instant for the whole import, not one per row. `last_seen` is
        // elided while it equals `first_seen` -- but `now()` was called again
        // inside the loop, so on a 181k-row import the two differed by a second
        // on nearly every record and the elision never fired: 6.2 MB of a
        // 88.6 MB store recording that a bulk import took two seconds.
        let stamp = now();
        for d in discs {
            for v in &d.vuks {
                let Some(id) = &v.disc_id else { continue };
                let key = hex(id);
                let entry = self.doc.discs.entry(key).or_insert_with(|| {
                    added += 1;
                    DiscRecord {
                        first_seen: stamp.clone(),
                        ..Default::default()
                    }
                });
                fill(&mut entry.title, d.title.clone());
                // NEVER overwrite a value we derived and verified with one read
                // out of a file: the derived one has evidence behind it.
                if entry.vuk.is_none() {
                    entry.vuk = Some(hex(&v.vuk));
                    entry.derived_by = FROM_KEYDB_V.into();
                    entry.source = Some(source_index);
                }
                fill(&mut entry.vid, d.volume_id.as_ref().map(|b| hex(b)));
                fill(&mut entry.media_key, d.any_media_key().map(hex));
                // The unit keys are the point of the row: they are what
                // decrypts content. v1 never read them (the `U` field went to
                // `DiscEntry::raw`), so every mirrored row said `unit_keys: []`
                // while the file it came from listed them in the clear.
                fill(
                    &mut entry.unit_keys,
                    d.unit_keys.iter().map(|u| hex(&u.key)).collect(),
                );
                fill(
                    &mut entry.date,
                    d.date.map(|(y, m, dd)| format!("{y:04}-{m:02}-{dd:02}")),
                );
                if entry.note.is_empty() && !d.note.is_empty() {
                    // Everything below is READ OUT of the note; it is the only
                    // place the catalogue states any of it. What is kept as
                    // `note` afterwards is the RESIDUAL -- the part no field
                    // captured, so nothing is stored twice and nothing is lost.
                    let f = ldb_aacs::NoteFacts::parse(&d.note);
                    fill(&mut entry.note, f.residual(&d.note));
                    fill(&mut entry.mkb_version, f.mkb_versions.first().copied());
                    fill(&mut entry.volume_size, f.volume_size);
                    fill(&mut entry.media, f.media);
                    fill(&mut entry.main_playlist, f.main_playlist);
                    fill(&mut entry.protections, f.protections);
                    // Only ever written as `Some(false)`: see `NoteFacts`.
                    fill(&mut entry.validated, f.validated);
                    // `(LEGACY)` is NOT stored: MEASURED across 181,224 rows of
                    // the real catalogue, `(LEGACY)` and `NOTVALIDATED` occur on
                    // exactly the same 118,573 rows and never apart, so a
                    // `legacy` boolean was 1.7 MB restating `validated:false`.
                    // `KeyDbEntry::legacy` still parses it, so a catalogue that
                    // ever separates them will be visible at the parse rather
                    // than silently folded here.
                }
                // Elided while it equals `first_seen` -- see the field.
                entry.last_seen = if entry.first_seen == stamp {
                    String::new()
                } else {
                    stamp.clone()
                };
            }
        }
        added
    }

    /// Does this source need importing, and **why**?
    ///
    /// Two independent reasons, either of which is sufficient: the file's bytes
    /// moved, or this build's parser is newer than the one that read it. See
    /// [`Source::parsed_by`] for the case that made the second one necessary.
    pub fn import_need(&self, path: &Path) -> Result<ImportNeed, KeystoreError> {
        let Some(known) = self
            .doc
            .sources
            .iter()
            .find(|s| s.path == path.display().to_string())
        else {
            return Ok(ImportNeed::NeverImported);
        };
        let bytes = std::fs::read(path).map_err(|source| KeystoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let now = hex(&sha2::Sha256::digest(&bytes));
        if now != known.sha256 {
            return Ok(ImportNeed::BytesChanged {
                was: known.sha256.clone(),
                now,
            });
        }
        // Unknown/empty `parsed_by` reads as "older than this build". That is
        // the safe direction: the cost of a needless re-import is seconds, the
        // cost of skipping a needed one is silently missing keys.
        if known.parsed_by != SCHEMA {
            return Ok(ImportNeed::OlderParser {
                parsed_by: known.parsed_by.clone(),
            });
        }
        Ok(ImportNeed::UpToDate)
    }

    /// Does this source need re-importing? The `bool` view of
    /// [`Store::import_need`], for callers with nothing to report.
    pub fn source_changed(&self, path: &Path) -> Result<bool, KeystoreError> {
        Ok(self.import_need(path)?.needed())
    }

    // -- lookup ----------------------------------------------------------

    /// **The store is asked first.** A hit means neither the drive nor the
    /// ladder is needed.
    pub fn disc(&self, disc_id: &str) -> Option<&DiscRecord> {
        self.doc.discs.get(disc_id)
    }

    /// Find a stored disc by its Volume ID rather than its disc id.
    ///
    /// **Deliberately left on the scan: this is a live candidate.** The
    /// keydb is already searched by VID (`ldb_disc::lib.rs`), but the store is
    /// only ever asked by `disc_id`. A disc whose VID is known while its
    /// disc id is not — or differs — would be missed, and this is the lookup
    /// that would find it.
    ///
    /// Not wired, because key resolution is the path where a wrong answer wrote
    /// 25 GB of ciphertext, and settling whether the extra route helps or just
    /// widens the blast radius needs a real disc. Left on the scan on purpose,
    /// so it is not forgotten.
    pub fn find_by_vid(&self, vid: &str) -> Option<(&String, &DiscRecord)> {
        self.doc
            .discs
            .iter()
            .find(|(_, d)| d.vid.as_deref() == Some(vid))
    }

    // -- the cross-pressing fallback -------------------------------------

    /// Find every stored disc whose CPS unit-key list contains `key`.
    ///
    /// keystore.md, THE FINDING: the CPS unit key is pressing-INDEPENDENT --
    /// the content is authored and encrypted once, and each pressing wraps
    /// that same key under its own VUK. Two rows that share a unit key are
    /// therefore the same content beyond doubt, which makes this the one
    /// lookup that survives a pressing change: a disc no row names by disc id
    /// can still be recognised by a key another pressing recorded for it.
    ///
    /// Compared case-insensitively, because a row is data to be read, not a
    /// canonical form to enforce: the catalogue writes lowercase hex and this
    /// tool has no business failing a lookup over letter case.
    pub fn find_by_unit_key(&self, key: &[u8; 16]) -> Vec<(&String, &DiscRecord)> {
        let want = hex(key);
        self.doc
            .discs
            .iter()
            .filter(|(_, d)| {
                d.unit_keys
                    .iter()
                    .any(|u| u.len() == want.len() && u.eq_ignore_ascii_case(&want))
            })
            .collect()
    }

    /// Find stored discs that could be other pressings of `title`: the same
    /// normalised title AND the same MKB version.
    ///
    /// Both halves are required. A title alone is not an identity -- releases
    /// share names across formats, editions and years -- and an MKB version
    /// alone is not one either. When either side is unknown, the lookup returns
    /// nothing rather than a pool of guesses: `title` that normalises to
    /// nothing (the `:/` row trap keystore.md records), or no MKB version for
    /// the disc (or for the row -- a row whose note never stated one cannot be
    /// matched on the half of the pair that made the search safe).
    pub fn find_by_title_mkb(
        &self,
        title: &str,
        mkb_version: Option<u32>,
    ) -> Vec<(&String, &DiscRecord)> {
        let want = norm_title(title);
        let Some(version) = mkb_version else {
            return Vec::new();
        };
        if want.is_empty() {
            return Vec::new();
        }
        self.doc
            .discs
            .iter()
            .filter(|(_, d)| norm_title(&d.title) == want && d.mkb_version == Some(version))
            .collect()
    }

    /// The cross-pressing fallback: an **ephemeral** record for a disc whose
    /// own row is missing or holds no usable key, carrying the CPS unit keys
    /// other pressings of the same title recorded.
    ///
    /// keystore.md, THE FINDING: `U` transfers across pressings, `I`/`V` do
    /// not. So this copies UNIT KEYS ONLY. A donor row's VUK, VID or media key
    /// belongs to another pressing and is never taken -- at best it fails the
    /// measurement, at worst it looks plausible while being another disc's
    /// secret. Merge-only in the same breath: nothing built here is written
    /// back, an `own` row's fields are kept, and the caller's
    /// `resolve_unit_key` gate stays the ONLY path that turns one of these
    /// claims into an accepted key.
    ///
    /// The donor pool is the title+MKB rows ([`Store::find_by_title_mkb`]),
    /// then -- one expansion, not a closure -- every row that already carries
    /// one of those keys ([`Store::find_by_unit_key`]): rows sharing a unit
    /// key are the same content however their titles were spelled, and one
    /// pressing's row may carry a unit key a sibling's row omits.
    ///
    /// Returns `None` when there is nothing to fall back to: `own` already
    /// holds usable key material (this disc's own row is never second-guessed,
    /// least of all replaced by strangers), or no donor contributes a unit key
    /// this disc does not already hold. Seeing `None`, the caller keeps its
    /// previous behaviour exactly -- which is why a known-but-keyless row
    /// changes nothing here.
    pub fn cross_pressing_record(
        &self,
        own: Option<&DiscRecord>,
        title: &str,
        mkb_version: Option<u32>,
    ) -> Option<DiscRecord> {
        if own.is_some_and(|r| r.vuk.is_some() || !r.unit_keys.is_empty()) {
            return None;
        }
        let mut donors: Vec<(&String, &DiscRecord)> = self.find_by_title_mkb(title, mkb_version);
        // A row is data, not a promise: a hand-edited store can hold a
        // `unit_keys` entry that is not 16 bytes, and such an entry is skipped,
        // never unwrapped into a panic.
        let seeds: Vec<[u8; 16]> = donors
            .iter()
            .flat_map(|(_, d)| d.unit_keys.iter())
            .filter_map(|k| unhex(k).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()))
            .collect();
        for key in &seeds {
            for (id, rec) in self.find_by_unit_key(key) {
                if !donors.iter().any(|(seen, _)| *seen == id) {
                    donors.push((id, rec));
                }
            }
        }
        let mut out = own.cloned().unwrap_or_default();
        if out.title.is_empty() {
            out.title = title.to_string();
        }
        let mut contributed: Vec<&str> = Vec::new();
        for (id, d) in &donors {
            for k in &d.unit_keys {
                if !out.unit_keys.iter().any(|u| u.eq_ignore_ascii_case(k)) {
                    out.unit_keys.push(k.clone());
                    if !contributed.contains(&id.as_str()) {
                        contributed.push(id);
                    }
                }
            }
        }
        if contributed.is_empty() {
            return None;
        }
        // Say where the merged view came from. This record is never saved, but
        // it IS printed (`describe_keys` shows `derived_by` as the key route),
        // so the provenance must survive the trip to the user's eyes.
        out.derived_by = match out.derived_by.as_str() {
            "" => "cross-pressing fallback (title+MKB)".to_string(),
            prev => format!("{prev} + cross-pressing fallback (title+MKB)"),
        };
        let who = contributed.join(", ");
        out.note = if out.note.is_empty() {
            format!("unit keys also carried by row(s) {who}")
        } else {
            format!("{} | unit keys also carried by row(s) {who}", out.note)
        };
        Some(out)
    }

    // -- drives ----------------------------------------------------------

    /// Record that we met this drive. Returns whether anything changed.
    ///
    /// # Why the store keeps drives at all
    ///
    /// The identification **transcript** lives in the cache, because it can be
    /// re-measured. What cannot be re-measured for free is the history: which
    /// drive this is, where it has been seen, whether LibreDrive has ever come
    /// up on it, and which Volume IDs it has handed over. On the MediaTek family
    /// re-identifying perturbs the vendor channel, so "ask the drive again" is
    /// not a neutral act -- which is exactly why the answer is worth keeping.
    pub fn note_drive(
        &mut self,
        inquiry: &str,
        node: Option<&str>,
        identity: Option<serde_json::Value>,
        libredrive: Option<bool>,
    ) -> bool {
        let key = drive_key(inquiry);
        let stamp = now();
        let e = self.doc.drives.entry(key).or_insert_with(|| DriveRecord {
            first_seen: stamp.clone(),
            ..Default::default()
        });
        let before = serde_json::to_string(&e).unwrap_or_default();
        if e.inquiry.is_empty() {
            e.inquiry = inquiry.to_string();
        }
        if let Some(n) = node {
            // Newest last, and each node listed once: this is a set with an
            // order, not a log of every invocation.
            e.seen_at.retain(|s| s != n);
            e.seen_at.push(n.to_string());
        }
        if let Some(id) = identity {
            e.identity = id;
        }
        // A `false` never erases a `true`: LibreDrive is a VOLATILE state that
        // is off at power-on, so "not active right now" is not evidence that it
        // never was. This field answers "has this drive ever done it".
        if libredrive == Some(true) {
            e.libredrive = Some(true);
        } else if libredrive.is_some() && e.libredrive.is_none() {
            e.libredrive = libredrive;
        }
        e.last_seen = stamp;
        serde_json::to_string(&e).unwrap_or_default() != before
    }

    /// Record a Volume ID this drive read. Returns whether it was new.
    pub fn note_vid_read(
        &mut self,
        inquiry: &str,
        vid: &str,
        route: &str,
        volume_label: &str,
    ) -> bool {
        let key = drive_key(inquiry);
        let stamp = now();
        let e = self.doc.drives.entry(key).or_insert_with(|| DriveRecord {
            inquiry: inquiry.to_string(),
            first_seen: stamp.clone(),
            ..Default::default()
        });
        e.last_seen = stamp.clone();
        // Same disc, same route, read twice, is not two facts. Keep the first
        // sighting rather than growing the file every time a disc is re-read.
        if e.vid_reads.iter().any(|r| r.vid == vid && r.route == route) {
            return false;
        }
        e.vid_reads.push(VidRead {
            vid: vid.to_string(),
            route: route.to_string(),
            volume_label: volume_label.to_string(),
            at: stamp,
        });
        true
    }

    // -- write-back ------------------------------------------------------

    /// Record everything learned about one disc, and append its VUK to
    /// `learned.keydb.cfg`.
    ///
    /// `disc_id` is `SHA1(Unit_Key_RO.inf)` — the convention keydb is keyed by.
    /// The **other** convention, `SHA1(MKB_RO.inf)`, names fixture directories;
    /// both are kept (see [`Store::note_mkb`]) because a lookup that knows only
    /// one of them misses half the time.
    /// Returns **whether the VUK was also appended** to `learned.keydb.cfg`.
    ///
    /// Returned rather than left for the caller to infer, because a caller that
    /// guesses gets it wrong: the first version of `ldb-aacs vuk` printed
    /// "appended to learned.keydb.cfg" for a key that came out of an imported
    /// keydb and was therefore -- correctly -- not appended. The library was
    /// right and the report was a lie, which is the worse of the two failures.
    pub fn learn(&mut self, disc_id: &str, update: DiscRecord) -> Result<bool, KeystoreError> {
        let entry = self
            .doc
            .discs
            .entry(disc_id.to_string())
            .or_insert_with(|| DiscRecord {
                first_seen: now(),
                ..Default::default()
            });
        merge(entry, update);
        entry.last_seen = now();

        // Only keys WE derived go in learned.keydb.cfg -- that is what makes it
        // paste-able upstream. A VUK that came out of an imported keydb is
        // already upstream and would be noise.
        //
        // Asked of `source`, which is a catalogue index and cannot mean anything
        // else, rather than of a prefix of `derived_by`, which is prose.
        if entry.source.is_some() {
            return Ok(false);
        }
        let Ok(id) = unhex(disc_id) else {
            return Ok(false);
        };
        if entry.vuk.is_none() && entry.unit_keys.is_empty() {
            return Ok(false);
        }
        let line = learned_line(&id, entry);
        self.upsert_learned(disc_id, &line)
    }

    /// Render one disc's `learned.keydb.cfg` line from the store, without
    /// touching the file. Exposed so a caller can show what WOULD be published.
    pub fn learned_line_for(&self, disc_id: &str) -> Option<String> {
        let id = unhex(disc_id).ok()?;
        Some(learned_line(&id, self.doc.discs.get(disc_id)?))
    }

    /// Put this disc's line in `learned.keydb.cfg`, replacing any earlier line
    /// for the same disc. Returns whether the file changed.
    ///
    /// The same line is mirrored into the store's `keydb.cfg` when that file
    /// exists: the store LEARNED something, and the catalogue the ecosystem
    /// reads should know it too — that is what "kept up to date with our
    /// store" means. The mirror never CREATES `keydb.cfg` (the keydb stage of
    /// `ldb-ensure` owns where a catalogue comes from — a copy or the
    /// community download); it only updates one that is already there.
    ///
    /// # Why this replaces instead of appending
    ///
    /// The old version appended, and skipped the append only when the exact
    /// same text was already present. That is the right guard for a line that
    /// can never grow -- and the line has just stopped being one. A disc first
    /// seen with only a VUK and later re-derived with its Volume ID, Media Key
    /// and unit keys produces a DIFFERENT, strictly better line, so appending
    /// would leave both in the file: two rows for one disc, the poorer one
    /// first, and `find_by_disc_id` returns whichever it meets first. Keyed
    /// replacement makes the file a **set**, which is what a key database is.
    fn upsert_learned(&self, disc_id: &str, line: &str) -> Result<bool, KeystoreError> {
        std::fs::create_dir_all(&self.root).map_err(|source| KeystoreError::Io {
            path: self.root.clone(),
            source,
        })?;
        let changed = upsert_cfg_line(&self.learned_path(), disc_id, line, Some(LEARNED_HEADER))?;
        let keydb = self.root.join(KEYDB_FILE);
        if keydb.is_file() {
            upsert_cfg_line(&keydb, disc_id, line, None)?;
        }
        Ok(changed)
    }

    /// Cache an MKB under its content hash. Returns `(sha1, path, whether it
    /// was new)`.
    ///
    /// # The bytes handed in must be the file AS IT SITS ON THE DISC
    ///
    /// Not the trimmed block. An MKB file carries zero padding past its stated
    /// payload length, and hashing the trimmed block gives a *different* name
    /// from `SHA1(MKB_RO.inf)` — which is the value `DiscRecord::mkb_sha1`
    /// carries and the convention that names fixture directories. When the two
    /// disagreed, `ldb-aacs mkb --sha1 <the hash a disc row printed>` reported
    /// "no cached MKB" for a dump that was sitting right there.
    ///
    /// So there is ONE name: the hash of the whole file. A backup should also
    /// be a copy of the artefact, not of a derivative of it — the trimming is
    /// reproducible from the bytes, the padding is not reproducible from the
    /// block.
    pub fn note_mkb(&self, data: &[u8]) -> Result<(String, PathBuf, bool), KeystoreError> {
        let sha1 = hex(&sha1::Sha1::digest(data));
        let path = self.mkb_path(&sha1);
        if path.exists() {
            return Ok((sha1, path, false));
        }
        let dir = path.parent().expect("mkb_path always has a parent");
        std::fs::create_dir_all(dir).map_err(|source| KeystoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        std::fs::write(&path, data).map_err(|source| KeystoreError::Io {
            path: path.clone(),
            source,
        })?;
        Ok((sha1, path, true))
    }

    pub fn read_mkb(&self, sha1: &str) -> Option<Vec<u8>> {
        std::fs::read(self.mkb_path(sha1)).ok()
    }

    /// Every MKB dump in the cache, with what the store knows about it.
    ///
    /// The cache is the source of truth for *which* dumps exist — a file can be
    /// deleted by hand, and the store must not claim a backup it no longer has
    /// — while `discs` supplies the titles, since an MKB is shared by every
    /// pressing that carries it. Sorted by hash so the listing is stable.
    pub fn mkb_index(&self) -> Vec<CachedMkb> {
        let dir = self.cache.join("mkb");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        let mut out: Vec<CachedMkb> = entries
            .flatten()
            .filter_map(|e| {
                let path = e.path();
                if path.extension().and_then(|x| x.to_str()) != Some("mkb") {
                    return None;
                }
                let sha1 = path.file_stem()?.to_str()?.to_string();
                let bytes = e.metadata().ok()?.len();
                // Which discs carry this MKB. `mkb_sha1` is the hash of the
                // file exactly as it sits on the disc, which is what
                // `note_mkb` names the dump by, so the two sides match.
                let discs: Vec<String> = self
                    .doc
                    .discs
                    .values()
                    .filter(|r| r.mkb_sha1.as_deref() == Some(sha1.as_str()))
                    .map(|r| r.title.clone())
                    .collect();
                let version = self
                    .doc
                    .discs
                    .values()
                    .find(|r| r.mkb_sha1.as_deref() == Some(sha1.as_str()))
                    .and_then(|r| r.mkb_version);
                Some(CachedMkb {
                    sha1,
                    bytes,
                    version,
                    discs,
                    path,
                })
            })
            .collect();
        out.sort_by(|a, b| a.sha1.cmp(&b.sha1));
        out
    }

    /// File records recovered from MakeMKV's HKD cache. Returns
    /// `(newly filed, existing rows completed)`.
    ///
    /// Both halves are returned because both are writes. Reporting only the new
    /// rows made the caller skip `save()` on a run that had filled in 1,604
    /// missing `member` values -- the work happened in memory and was thrown
    /// away, and nothing said so.
    ///
    /// Deduplicated by [`HkdKey::dedup_key`]: a clear key that appears in
    /// several members (one per pressing) is one fact, while a protected record
    /// is identified by `(selector, ciphertext)` so the same record opened by
    /// two engines is one fact too -- and two different records holding the same
    /// value stay two. A row already held but missing its `member`/address is
    /// filled in rather than skipped.
    pub fn note_hkd_keys<I>(&mut self, keys: I) -> (usize, usize)
    where
        I: IntoIterator<Item = HkdKey>,
    {
        // One instant for the whole harvest -- the same fix as the import loop,
        // where calling now() per row wrote a different timestamp on every one.
        let stamp = now();
        let mut at: BTreeMap<String, usize> = self
            .doc
            .hkd
            .iter()
            .enumerate()
            .map(|(i, k)| (k.dedup_key(), i))
            .collect();
        let (mut added, mut filled) = (0, 0);
        for mut k in keys {
            k.key = k.key.to_ascii_lowercase();
            if k.first_seen.is_empty() {
                k.first_seen = stamp.clone();
            }
            let id = k.dedup_key();
            if let Some(&i) = at.get(&id) {
                if self.doc.hkd[i].fill_from(&k) {
                    filled += 1;
                }
                continue;
            }
            at.insert(id, self.doc.hkd.len());
            self.doc.hkd.push(k);
            added += 1;
        }
        if added > 0 {
            self.doc.hkd.sort_by_key(HkdKey::dedup_key);
        }
        (added, filled)
    }

    /// The clear type-0x02 CPS unit keys — **the only HKD rows that decrypt
    /// content by themselves**.
    ///
    /// This is the API the mislabel defect existed to prevent: an engine-decoded
    /// VUK or media key is a real key, but filing it under this name would make
    /// a caller try it as a content key. Callers that want every key use
    /// [`Keystore::hkd`]; callers that want content keys use this.
    pub fn clear_unit_keys(&self) -> impl Iterator<Item = &HkdKey> {
        self.doc
            .hkd
            .iter()
            .filter(|k| k.source.is_clear() && k.kind.is_unit_key())
    }

    /// Protected records that were genuinely decoded to a plaintext key (as
    /// opposed to [`HkdSource::EngineEncoded`] / [`HkdSource::LookupEncoded`]).
    pub fn decoded_keys(&self) -> impl Iterator<Item = &HkdKey> {
        self.doc.hkd.iter().filter(|k| {
            matches!(k.source, HkdSource::Engine | HkdSource::Lookup) && k.kind.is_key()
        })
    }

    /// Engine-internal values preserved as evidence, never offered as keys.
    pub fn encoded_values(&self) -> impl Iterator<Item = &HkdKey> {
        self.doc.hkd.iter().filter(|k| k.source.is_encoded())
    }

    /// Structural verification of everything this build knows how to read.
    pub fn verify(&self) -> StoreVerify {
        self.doc.verify()
    }

    /// A metadata-only view: which keys exist, never their values.
    ///
    /// The store holds key material; its diagnostics have to be shareable, and
    /// "the store is 91 MB" does not say whether it has the unit keys. This is
    /// the export that answers that without leaking a byte.
    pub fn export_metadata(&self) -> MetadataExport {
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for k in &self.doc.hkd {
            *by_source.entry(k.source.as_str().to_string()).or_default() += 1;
            *by_kind.entry(k.kind.as_str().to_string()).or_default() += 1;
        }
        MetadataExport {
            schema: SCHEMA,
            generated: now(),
            sources: self.doc.sources.clone(),
            discs: self
                .doc
                .discs
                .iter()
                .map(|(id, r)| DiscMetadata {
                    id: id.clone(),
                    title: r.title.clone(),
                    volume_label: r.volume_label.clone(),
                    mkb_sha1: r.mkb_sha1.clone(),
                    mkb_version: r.mkb_version,
                    generation: r.generation,
                    date: r.date.clone(),
                    volume_size: r.volume_size,
                    media: r.media.clone(),
                    validated: r.validated,
                    verification: r.verification(),
                    derived_by: r.derived_by.clone(),
                    first_seen: r.first_seen.clone(),
                    last_seen: r.last_seen_at().to_string(),
                    has: KeyPresence {
                        volume_id: r.vid.is_some(),
                        media_key: r.media_key.is_some(),
                        vuk: r.vuk.is_some(),
                        unit_keys: r.unit_keys.len(),
                        enc_unit_keys: r.enc_unit_keys.len(),
                    },
                })
                .collect(),
            drives: self
                .doc
                .drives
                .iter()
                .map(|(key, d)| DriveMetadata {
                    key: key.clone(),
                    inquiry: d.inquiry.clone(),
                    seen_at: d.seen_at.clone(),
                    libredrive: d.libredrive,
                    vid_reads: d.vid_reads.len(),
                    first_seen: d.first_seen.clone(),
                    last_seen: d.last_seen.clone(),
                })
                .collect(),
            hkd: HkdSummary {
                total: self.doc.hkd.len(),
                by_source,
                by_kind,
            },
        }
    }

    /// Every device key of one generation, in the shape [`ldb_aacs::process`]
    /// wants.
    pub fn device_keys(&self, generation: u8) -> Vec<ldb_aacs::DeviceKey> {
        let g = if generation == 2 {
            &self.doc.aacs2
        } else {
            &self.doc.aacs1
        };
        g.device_keys
            .iter()
            .filter_map(|k| {
                Some(ldb_aacs::DeviceKey {
                    key: unhex(&k.key).ok()?,
                    node: k.node,
                    uv: k.uv,
                    u_mask_shift: k.u_mask_shift,
                    note: k.note.clone(),
                })
            })
            .collect()
    }

    pub fn processing_keys(&self, generation: u8) -> Vec<Vec<u8>> {
        let g = if generation == 2 {
            &self.doc.aacs2
        } else {
            &self.doc.aacs1
        };
        g.processing_keys
            .iter()
            .filter_map(|k| unhex(&k.key).ok())
            .collect()
    }
}

/// The key a drive is filed under: its INQUIRY string, whitespace-normalised.
///
/// INQUIRY pads its fields with significant spaces, and a key that keeps them
/// files the same drive twice when one caller trims and another does not.
/// Normalising here means every caller cannot help but agree.
pub fn drive_key(inquiry: &str) -> String {
    inquiry.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The comment block `learned.keydb.cfg` opens with.
///
/// Written as separate literals rather than one wrapped string: a `\`
/// continuation inside a long literal is easy to get wrong, and the first
/// attempt shipped a header with a run of stray spaces in the middle of a
/// sentence.
pub const LEARNED_HEADER: &str = concat!(
    "; learned.keydb.cfg -- keys this tool derived itself, in the FindVUK ",
    "single-line dialect.\n",
    "; One line per disc, replaced in place when a disc is re-derived with ",
    "more of its keys."
);

/// Upsert one disc's line into a keydb-dialect file, keyed on the
/// `0x<disc id> =` head (case-insensitive — the catalogue writes hex
/// uppercase and this store keeps it lowercase, and a case mismatch here
/// would silently duplicate every entry).
///
/// `header` is written into an EMPTY or absent file before the line:
/// `Some(LEARNED_HEADER)` for the learned file, `None` for `keydb.cfg` (a
/// catalogue that exists already has its own shape; the mirror must not
/// invent one). Same temp-file-and-rename discipline as the store: these
/// files can hold keys that exist nowhere upstream, and a truncated write
/// would lose them.
fn upsert_cfg_line(
    path: &Path,
    disc_id: &str,
    line: &str,
    header: Option<&str>,
) -> Result<bool, KeystoreError> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let head = format!("0x{}", disc_id.to_lowercase());
    let mut out: Vec<String> = Vec::new();
    let mut replaced = false;
    for l in existing.lines() {
        let is_this_disc = l
            .split_once('=')
            .map(|(left, _)| left.trim().to_lowercase() == head)
            .unwrap_or(false);
        if is_this_disc {
            if !replaced {
                out.push(line.trim_end().to_string());
                replaced = true;
            }
            continue; // drop this line and any later duplicate of it
        }
        out.push(l.to_string());
    }
    if !replaced {
        if out.is_empty() {
            if let Some(h) = header {
                out.push(h.to_string());
            }
        }
        out.push(line.trim_end().to_string());
    }
    let text = out.join("\n") + "\n";
    if text == existing {
        return Ok(false);
    }
    write_atomically(path, text.as_bytes())?;
    Ok(true)
}

/// Everything the store knows about one disc, as a keydb line.
///
/// # Why the full dialect and not the block form
///
/// This used to emit the block form -- `| "TITLE"` then `<id> | V | <vuk>` --
/// which can carry a VUK and **nothing else**. The store routinely holds the
/// Volume ID, the Media Key and the CPS unit keys as well, all of them derived
/// in the same run, and every one of them was dropped on the way out: the
/// author's real `learned.keydb.cfg` held one disc, two hex values, no `M` and
/// no `I`, while `keystore.json` had all four for that same disc. What is
/// published should be what was learned.
fn learned_line(id: &[u8], entry: &DiscRecord) -> String {
    let by = |s: &Option<String>| s.as_deref().and_then(|v| unhex(v).ok());
    let date = entry.date.as_deref().and_then(parse_ymd);
    let label = if entry.title.is_empty() {
        entry.volume_label.clone()
    } else {
        entry.title.clone()
    };
    ldb_aacs::format_keydb_entry_full(
        id,
        &label,
        date,
        by(&entry.media_key).as_deref(),
        by(&entry.vid).as_deref(),
        by(&entry.vuk).as_deref(),
        &entry
            .unit_keys
            .iter()
            .filter_map(|k| unhex(k).ok())
            .collect::<Vec<_>>(),
        &learned_note(entry),
    )
}

/// The trailing `; ...` note for a learned line: how the keys were obtained,
/// whether they were proved against content, and anything the source said.
fn learned_note(entry: &DiscRecord) -> String {
    let mut bits = vec![format!("derived by ldb-aacs ({})", entry.derived_by)];
    match entry.verified {
        Some(true) => bits.push("decrypt-verified".into()),
        // A key that was tested and FAILED is still published, but never
        // silently: a row that does not decrypt is worth more to the next
        // reader labelled than absent.
        Some(false) => bits.push("DID NOT DECRYPT".into()),
        None => bits.push("not tested against content".into()),
    }
    if let Some(v) = entry.mkb_version {
        bits.push(format!("MKBv{v}"));
    }
    if let Some(g) = entry.generation {
        bits.push(format!("AACS {g}.x"));
    }
    if !entry.note.is_empty() {
        bits.push(entry.note.clone());
    }
    // -- the part that makes the published line REGENERABLE ------------------
    //
    // Everything above describes keys that can be looked up again. `encUK`
    // cannot: it is the disc's own ciphertext, MakeMKV files its cache under a
    // HASH of it, and no catalogue publishes it — so without this the line
    // records what a disc unlocked with but not what ADDRESSES it, and the
    // selector could never be recomputed from the file alone.
    //
    // It goes in the trailing note rather than on a comment line of its own for
    // a mechanical reason: `upsert_learned` keys the file on `0x<id> =` and
    // treats it as a SET, one line per disc. A separate comment line would be an
    // orphan the moment a disc is re-derived — pointing at the previous entry,
    // with nothing tying the two together. Inside the note it cannot desync,
    // and every keydb reader already ignores everything after the `;`.
    if let Some(t) = entry.unit_key_type {
        bits.push(format!("aacs_type 0x{t:02x}"));
    }
    if let Some(sel) = &entry.hkd_selector {
        bits.push(format!("hkd_selector 0x{sel}"));
    }
    if !entry.enc_unit_keys.is_empty() {
        bits.push(format!(
            "encUK {}",
            entry
                .enc_unit_keys
                .iter()
                .enumerate()
                .map(|(i, k)| format!("{}-0x{}", i + 1, k.to_uppercase()))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    bits.join(" - ")
}

/// `YYYY-MM-DD` -> `(y, m, d)`. Anything else is `None` rather than a guess.
fn parse_ymd(s: &str) -> Option<(u32, u32, u32)> {
    let b = s.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    Some((
        s.get(0..4)?.parse().ok()?,
        s.get(5..7)?.parse().ok()?,
        s.get(8..10)?.parse().ok()?,
    ))
}

/// The MKB version a note says this credential was revoked from.
///
/// `; Revoked in MKBv72` -> `Some(72)`. Requires BOTH the word and a version,
/// so a note that merely mentions an MKB range is not read as a revocation.
fn revoked_from(note: &str) -> Option<u32> {
    if !note.to_uppercase().contains("REVOKED") {
        return None;
    }
    ldb_aacs::keydb::mkb_versions_in(note).first().copied()
}

/// Whether a value carries information at all: `""`, `[]` and `None` do not.
///
/// Every merge rule in this module turns on exactly this one distinction, so
/// it is defined once instead of being re-decided per field.
trait CarriesValue {
    fn carries_value(&self) -> bool;
}
impl CarriesValue for String {
    fn carries_value(&self) -> bool {
        !self.is_empty()
    }
}
impl<T> CarriesValue for Vec<T> {
    fn carries_value(&self) -> bool {
        !self.is_empty()
    }
}
impl<T> CarriesValue for Option<T> {
    fn carries_value(&self) -> bool {
        self.is_some()
    }
}

/// `merge`'s rule for one field: an update that carries a value replaces the
/// stored one; an update that carries nothing never blanks what is there.
fn put<T: CarriesValue>(slot: &mut T, val: T) {
    if val.carries_value() {
        *slot = val;
    }
}

/// The import's rule for one field: the store is cumulative and what it holds
/// was verified, so the catalogue only ever writes into an empty slot.
fn fill<T: CarriesValue>(slot: &mut T, val: T) {
    if !slot.carries_value() {
        *slot = val;
    }
}

/// Fill in what the update knows and leave alone what it does not.
///
/// A partial result must never blank a field an earlier, more complete run
/// filled in — the store is cumulative, and the commonest update (a VID read
/// with no ladder) knows almost nothing.
///
/// The destructuring is deliberate: it makes field coverage a COMPILE error,
/// so a field added to [`DiscRecord`] and not handled here fails to build
/// instead of being silently not merged.
fn merge(into: &mut DiscRecord, from: DiscRecord) {
    // -- `verified` is a claim ABOUT A KEY, not about a disc ----------------
    //
    // It means "this key was proved against real Aligned Units of this disc".
    // So the moment an update replaces the key material, the old verdict is
    // about a key that is no longer in the record, and carrying it over would
    // turn a measurement into an unearned claim -- a `true` that was established
    // for one key sitting beside a different one, with nothing in the record to
    // say the two were never the same.
    //
    // An update that carries its own verdict overrides below; one that does not
    // leaves the field EMPTY, which reads as "not established" and is the
    // honest state for a key nobody has tried yet.
    let keys_replaced = (!from.unit_keys.is_empty() && from.unit_keys != into.unit_keys)
        || (from.vuk.is_some() && from.vuk != into.vuk);
    if keys_replaced && from.verified.is_none() {
        into.verified = None;
    }
    let DiscRecord {
        title,
        volume_label,
        mkb_sha1,
        hkd_selector,
        enc_unit_keys,
        unit_key_type,
        mkb_version,
        mkb_type,
        generation,
        vid,
        media_key,
        vuk,
        unit_keys,
        date,
        volume_size,
        media,
        main_playlist,
        protections,
        validated,
        note,
        derived_by,
        source,
        verified,
        // Timestamps are bookkeeping about THIS store, never merged from an
        // update.
        first_seen: _,
        last_seen: _,
    } = from;
    put(&mut into.title, title);
    put(&mut into.volume_label, volume_label);
    put(&mut into.mkb_sha1, mkb_sha1);
    put(&mut into.hkd_selector, hkd_selector);
    put(&mut into.enc_unit_keys, enc_unit_keys);
    put(&mut into.unit_key_type, unit_key_type);
    put(&mut into.mkb_version, mkb_version);
    put(&mut into.mkb_type, mkb_type);
    put(&mut into.generation, generation);
    put(&mut into.vid, vid);
    put(&mut into.media_key, media_key);
    put(&mut into.vuk, vuk);
    put(&mut into.unit_keys, unit_keys);
    put(&mut into.date, date);
    put(&mut into.volume_size, volume_size);
    put(&mut into.media, media);
    put(&mut into.note, note);
    put(&mut into.main_playlist, main_playlist);
    put(&mut into.protections, protections);
    put(&mut into.validated, validated);
    put(&mut into.derived_by, derived_by);
    // The two travel together: a value that came from somewhere new is no
    // longer attributable to the old source.
    put(&mut into.source, source);
    // `verified: Some(false)` is a real finding and must be able to overwrite an
    // earlier `Some(true)` -- a key that stopped working is exactly what a user
    // needs told. `put` already overwrites whenever the update carries a
    // verdict, which is exactly this.
    put(&mut into.verified, verified);
}

/// Decode hex, delegating to `ldb_openldb::unhex` and mapping the error.
///
/// # This was a THIRD implementation, and it had already diverged
///
/// It decoded each pair with `u8::from_str_radix(.., 16)`, which **accepts a
/// leading `+`**: `u8::from_str_radix("+f", 16) == Ok(15)`. So `"+f+f"` decoded
/// to `[0x0f, 0x0f]` here while the other two implementations in this workspace
/// rejected it -- in a function that parses KEY MATERIAL out of a catalogue.
/// Three copies of one function is clutter right up until one of them answers a
/// different question, which is what "no duplicates" is actually protecting
/// against.
pub fn unhex(s: &str) -> Result<Vec<u8>, KeystoreError> {
    ldb_openldb::unhex(s).map_err(|_| KeystoreError::Hex(s.chars().take(32).collect()))
}

/// Write a file so that a reader never sees a half-written one, and never sees
/// it with loose permissions.
///
/// Temp file, restrict, rename: `rename` within a filesystem is atomic, so the
/// destination either has the old contents or the new ones and never a
/// truncated mixture. The temp is CREATED 0600 (`create_new_file`), so it is
/// never on disk under the umask; `restrict` still runs on the final path, for
/// a filesystem whose rename keeps the target's old, wider mode.
///
/// # Why this is one function
///
/// Both writers here handle **key material that exists nowhere upstream** — the
/// learned catalogue and the republished one — and both wrote the same eleven
/// lines out. The second even said so in prose: *"Same temp-file-and-rename
/// discipline as the store"*. A comment noting that two pieces of code agree is
/// the moment to make them one piece; found by `rust/tests/codebase_scan.py`.
fn write_atomically(path: &std::path::Path, bytes: &[u8]) -> Result<(), KeystoreError> {
    // Local, because `Write` is only needed here now that both callers delegate.
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("keystore.json");
    let mut last = None;
    for _ in 0..32 {
        // A fresh name per attempt: a predictable `keystore.json.cfg.tmp` is
        // something another local process can pre-create as a symlink into the
        // user's home, and `File::create` would follow it.
        let tmp = parent.join(format!(".{name}.cfg.{:016x}.tmp", random_suffix()));
        let mut fh = match create_new_file(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some((tmp, e));
                continue;
            }
            Err(source) => {
                return Err(KeystoreError::Io { path: tmp, source });
            }
        };
        if let Err(source) = fh.write_all(bytes) {
            drop(fh);
            let _ = std::fs::remove_file(&tmp);
            return Err(KeystoreError::Io { path: tmp, source });
        }
        drop(fh);
        if let Err(source) = restrict(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(source);
        }
        if let Err(source) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(KeystoreError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        return restrict(path);
    }
    let (tmp, source) = last.unwrap_or_else(|| {
        (
            path.to_path_buf(),
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "no unused temp name beside the destination",
            ),
        )
    });
    Err(KeystoreError::Io { path: tmp, source })
}

/// A 64-bit suffix from the OS, so a temp name cannot be predicted.
fn random_suffix() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u64::from_le_bytes(b);
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    t ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(std::process::id()).rotate_left(32)
}

/// Create a brand-new file that can be neither an existing path nor a symlink.
///
/// `create_new` is `O_CREAT|O_EXCL`, which refuses a symlink at the name;
/// `O_NOFOLLOW` states the same intent in the open itself.
fn create_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    opts.open(path)
}

/// Mode 0600. On a platform without Unix permissions this is a no-op, and the
/// caller is told rather than left believing the file is protected.
fn restrict(path: &Path) -> Result<(), KeystoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
            |source| KeystoreError::Io {
                path: path.to_path_buf(),
                source,
            },
        )?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("cannot reach {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("keystore schema is {got}, this build understands {want}")]
    Schema { got: String, want: &'static str },
    #[error("no home directory: pass --store, or set $LDB_HOME")]
    NoHome,
    #[error("not valid hex: {0}")]
    Hex(String),
    #[error("{0}")]
    Fetch(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-keystore-temp-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_cannot_receive_the_temp_write() {
        use std::os::unix::fs::symlink;
        let dir = tree("symlink");
        let victim = dir.join("victim");
        let trap = dir.join("keystore.json.cfg.tmp");
        symlink(&victim, &trap).unwrap();

        let err = create_new_file(&trap).expect_err("an existing symlink name must not open");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!victim.exists(), "nothing was written through the link");

        // The real writer must also replace a symlink at the FINAL name rather
        // than write through it: `rename` swaps the directory entry itself.
        let dest = dir.join("keystore.json");
        symlink(&victim, &dest).unwrap();
        write_atomically(&dest, b"{\"x\":1}").unwrap();
        assert!(!victim.exists(), "the destination link was not followed");
        assert_eq!(std::fs::read(&dest).unwrap(), b"{\"x\":1}");
        assert!(
            !std::fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the destination is now a regular file"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writes_land_atomically_and_leave_no_temp() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tree("atomic");
        let dest = dir.join("keystore.json");
        write_atomically(&dest, b"one").unwrap();
        write_atomically(&dest, b"two").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "keystore.json")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
