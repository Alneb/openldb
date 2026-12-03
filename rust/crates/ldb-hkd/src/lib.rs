//! The static HKD decryptor.
//!
//! MakeMKV keeps its accumulated AACS key material in `~/.MakeMKV/_private_data.tar`.
//! Most of that store is `hkd_*.bin` members ("HKD" is the block magic; the name
//! reads as *hashed key data* -- every record is addressed by a 24-bit hash of a
//! disc, so you must already know the disc to find its record).
//!
//! This crate recovers **everything that is statically recoverable from the file
//! itself**, with no drive, no disc, and no running `makemkvcon`:
//!
//! * **type 0x02 (`single_unit`)** records are stored *in the clear* -- they are
//!   CPS unit keys for single-CPS-unit discs. In the reference store 1 594 are
//!   distinct and **195 appear nowhere in the public `keydb.cfg`**: genuine novel
//!   key material, free.
//! * **type 0x80 / 0x83** blobs are likewise clear (not key material).
//! * **type 0x00 (`vuk`) / 0x01 (`media_key`) / 0x03 (`aacs2_indexed`)** are
//!   PROTECTED: the payload is ciphertext that only MakeMKV's obfuscated key
//!   engine can unwrap. The 1.17.6 warm core decodes FOREIGN records with no
//!   per-disc state — `eng.py` is validated end-to-end by a known-answer test,
//!   and 8/8 sampled VUK rows decode with every mid gate passing. So the
//!   plaintext is never guessed here; it is **paired in from the AACS ladder**
//!   for any disc you can identify, via [`Store::pair_protected`] —
//!   `VUK = AES-G(Km, VID)` on AACS 1.x (mass-verified on 180,643 keydb rows),
//!   `VUK = AES-G(Km, candidate_i)` on 2.0 (`ldb_aacs::crypto`).
//!
//! # Provenance
//!
//! Ports the format authority `python/keystore/hkd_json.py` (parser `FUN_0069b890`,
//! record handler `FUN_0069c880`), and adds the static key harvest that the
//! Python summary only counted. `tests/framing.rs` opens the reference store
//! (untracked after the key-material audit) and asserts its exact counts
//! (607 hkd members; 24,205 records; 19,781 protected; 1,594 distinct clear
//! unit keys; 0 framing errors), so a framing regression fails loudly.
//!
//! Cross-checked session-048 against the *runtime* HKD file driver
//! `FUN_006b4c80` and its record handler `FUN_006b5af0` (makemkvcon 1.18.4): the
//! framing is byte-for-byte the same there -- magic, `u16be` counts stored
//! minus one, `4 + blocks_per_record*16` stride, `u32be` header, and the same
//! type set {0,1,2,3,4,0x80,0x81,0x83,0x84} (0x82 is gated but unhandled --
//! `Unknown` here is the original's own behaviour).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Serialize;

pub const MAGIC: &[u8; 3] = b"HKD";

/// Is this store member NAME one that must be HKD?
///
/// The tar also carries `sdf_*.bin`, `MKB_*.tgz` and `--index-*.bin`; those are
/// skipped by design. A member named `hkd_*.bin` is not in that class: it is
/// this cache's own file, so a bad magic there is corruption, not a non-HKD
/// member, and the loaders turn it into [`HkdError::BadMagic`].
fn is_hkd_member_name(name: &str) -> bool {
    Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("hkd_") && n.ends_with(".bin"))
}

#[derive(Debug, thiserror::Error)]
pub enum HkdError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{path}: {source}")]
    Read {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("tar: {0}")]
    Tar(String),
    #[error("bad HKD magic in {member} (the member is named as an HKD file but does not start with {magic:?})")]
    BadMagic { member: String, magic: String },
    #[error("content: {0}")]
    Content(#[from] ldb_aacs::AacsError),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// The record type byte, modelled so an unhandled value cannot be silently
/// treated as a key. Every variant that the decompiled handler `FUN_0069c880`
/// distinguishes is named; anything else is [`HkdType::Unknown`] and is reported
/// raw rather than assumed clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdType {
    /// 0x00 -- Volume Unique Key cache. Always PROTECTED. Recovered bytes land in
    /// `ctx+0x88` and become the key that unwraps CPS unit keys.
    Vuk,
    /// 0x01 -- media key `Km`. Always PROTECTED. The runtime handler verifies it
    /// against the MKB's own Dv and then runs the shared VUK step: **AACS 1.x**
    /// `VUK = AES-G(Km, VID)` -- NOT `AES-D(Km, Dv) XOR Dv`; that claim was a
    /// misreading of the verify call and is falsified by the 180,643-row keydb
    /// check (session-048). **AACS 2.0** (`low24 = 0x141003`) runs no VUK step;
    /// the verified `Km` is stored for the candidate route
    /// (`VUK = AES-G(Km, candidate_i)`, `docs/disc/AACS2.md`).
    MediaKey,
    /// 0x02 -- CPS unit key for a single-CPS-unit disc. Stored IN THE CLEAR.
    SingleUnit,
    /// 0x03 -- AACS 2.0 / UHD indexed table. PROTECTED.
    Aacs2Indexed,
    /// 0x04 -- bookkeeping container; selector carries a vector index, not a key.
    Container,
    /// 0x80 -- 32-byte blob, not protected.
    Blob32,
    /// 0x81 -- as 0x00 but the context tag slot is chosen by header bit 30.
    VukAltSlot,
    /// 0x83 -- 544-byte blob with substructure, not protected.
    Blob544,
    /// 0x84 -- VUK alias; same selector handling as 0x00.
    VukAlias,
    /// Any type byte not seen in the decompiled handler.
    Unknown(u8),
}

impl HkdType {
    pub fn from_u8(t: u8) -> Self {
        match t {
            0x00 => Self::Vuk,
            0x01 => Self::MediaKey,
            0x02 => Self::SingleUnit,
            0x03 => Self::Aacs2Indexed,
            0x04 => Self::Container,
            0x80 => Self::Blob32,
            0x81 => Self::VukAltSlot,
            0x83 => Self::Blob544,
            0x84 => Self::VukAlias,
            other => Self::Unknown(other),
        }
    }

    pub fn byte(self) -> u8 {
        match self {
            Self::Vuk => 0x00,
            Self::MediaKey => 0x01,
            Self::SingleUnit => 0x02,
            Self::Aacs2Indexed => 0x03,
            Self::Container => 0x04,
            Self::Blob32 => 0x80,
            Self::VukAltSlot => 0x81,
            Self::Blob544 => 0x83,
            Self::VukAlias => 0x84,
            Self::Unknown(b) => b,
        }
    }

    /// The short kind name, matching `hkd_json.py`'s `TYPES` table.
    pub fn kind(self) -> &'static str {
        match self {
            Self::Vuk => "vuk",
            Self::MediaKey => "media_key",
            Self::SingleUnit => "single_unit",
            Self::Aacs2Indexed => "aacs2_indexed",
            Self::Container => "container",
            Self::Blob32 => "blob32",
            Self::VukAltSlot => "vuk_alt_slot",
            Self::Blob544 => "blob544",
            Self::VukAlias => "vuk_alias",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Is a *clear* (non-protected) payload of this type a CPS unit key? Only
    /// type 0x02 is: the store caches it unencrypted because the protection is
    /// applied one level up. This is what makes the 195 novel keys usable.
    pub fn is_unit_key(self) -> bool {
        matches!(self, Self::SingleUnit)
    }
}

/// The four fields the record handler splits the 4-byte big-endian header into.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RecordHeader {
    /// bit 31: the payload is ciphertext, unwrappable only inside the key engine.
    pub protected: bool,
    /// bit 30: which of the two context tag slots the selector is matched against.
    pub alt_tag_slot: bool,
    /// bits 24..29: unused by any decompiled path; reported raw.
    pub reserved: u8,
    /// bits 0..23: the 24-bit disc selector.
    pub selector: u32,
    /// the raw 32-bit header, for round-tripping.
    pub raw: u32,
}

impl RecordHeader {
    pub fn decode(raw: u32) -> Self {
        Self {
            protected: raw & 0x8000_0000 != 0,
            alt_tag_slot: raw & 0x4000_0000 != 0,
            reserved: ((raw >> 24) & 0x3F) as u8,
            selector: raw & 0x00FF_FFFF,
            raw,
        }
    }
}

/// One typed record: header + fixed-size payload (16 B for keys, 32/544 for blobs).
#[derive(Debug, Clone)]
pub struct Record {
    pub header: RecordHeader,
    pub payload: Vec<u8>,
}

/// One block within a member: a run of records that all share a type.
#[derive(Debug, Clone)]
pub struct Block {
    pub offset: usize,
    pub htype: HkdType,
    pub blocks_per_record: usize,
    pub record_size: usize,
    pub records: Vec<Record>,
}

/// One `hkd_*.bin` member: a concatenation of blocks (no member header).
#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub size: usize,
    pub blocks: Vec<Block>,
    /// A framing error, if the walk hit one (mirrors hkd_json.py's error record).
    pub error: Option<String>,
}

/// Decode one `hkd_*.bin` image. Returns `None` if it is not an HKD file (the
/// store also carries a few MKB `.tgz` and index members, which are skipped).
pub fn decode_member(name: &str, data: &[u8]) -> Option<Member> {
    if data.len() < 3 || &data[..3] != MAGIC {
        return None;
    }
    let mut blocks = Vec::new();
    let mut off = 0usize;
    let mut error = None;
    while off + 8 <= data.len() {
        if &data[off..off + 3] != MAGIC {
            // trailing non-HKD bytes: record and stop, like the Python parser.
            error = Some(format!("no HKD magic at offset {off}"));
            break;
        }
        let btype = data[off + 3];
        let per_rec = u16::from_be_bytes([data[off + 4], data[off + 5]]) as usize + 1;
        let n_rec = u16::from_be_bytes([data[off + 6], data[off + 7]]) as usize + 1;
        let rec_size = 4 + per_rec * 16;
        let body = off + 8;
        let end = body + n_rec * rec_size;
        if end > data.len() {
            error = Some(format!(
                "block at {off} claims {n_rec} records of {rec_size} B, past EOF"
            ));
            break;
        }
        let mut records = Vec::with_capacity(n_rec);
        for i in 0..n_rec {
            let r = body + i * rec_size;
            let raw = u32::from_be_bytes([data[r], data[r + 1], data[r + 2], data[r + 3]]);
            records.push(Record {
                header: RecordHeader::decode(raw),
                payload: data[r + 4..r + rec_size].to_vec(),
            });
        }
        blocks.push(Block {
            offset: off,
            htype: HkdType::from_u8(btype),
            blocks_per_record: per_rec,
            record_size: rec_size,
            records,
        });
        off = end;
    }
    Some(Member {
        name: name.to_string(),
        size: data.len(),
        blocks,
        error,
    })
}

/// The whole decoded store.
#[derive(Debug, Default)]
pub struct Store {
    pub members: Vec<Member>,
    /// members present in the tar that were not HKD files (skipped by name).
    pub skipped: Vec<String>,
}

impl Store {
    /// Load the store from MakeMKV's `_private_data.tar`.
    pub fn from_tar(path: impl AsRef<Path>) -> Result<Self, HkdError> {
        let path = path.as_ref();
        let data = std::fs::read(path).map_err(|source| HkdError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut store = Store::default();
        for (name, body) in read_old_tar(&data)? {
            match decode_member(&name, &body) {
                Some(m) => store.members.push(m),
                None if is_hkd_member_name(&name) => {
                    return Err(HkdError::BadMagic {
                        member: name,
                        magic: String::from_utf8_lossy(&body[..body.len().min(3)]).into_owned(),
                    })
                }
                None => store.skipped.push(name),
            }
        }
        Ok(store)
    }

    /// Load from a directory of already-extracted `hkd_*.bin` members.
    pub fn from_dir(dir: impl AsRef<Path>) -> Result<Self, HkdError> {
        let mut names: Vec<_> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        names.sort();
        let mut store = Store::default();
        for name in names {
            let body = std::fs::read(dir.as_ref().join(&name))?;
            match decode_member(&name, &body) {
                Some(m) => store.members.push(m),
                None if is_hkd_member_name(&name) => {
                    return Err(HkdError::BadMagic {
                        member: name,
                        magic: String::from_utf8_lossy(&body[..body.len().min(3)]).into_owned(),
                    })
                }
                None => store.skipped.push(name),
            }
        }
        Ok(store)
    }

    /// Iterate every (member, block, record) triple.
    pub fn records(&self) -> impl Iterator<Item = (&Member, &Block, &Record)> {
        self.members
            .iter()
            .flat_map(|m| m.blocks.iter().map(move |b| (m, b)))
            .flat_map(|(m, b)| b.records.iter().map(move |r| (m, b, r)))
    }

    /// Record counts per (type, kind), and how many of each are protected --
    /// the baseline the Python summary prints, so a framing regression is caught.
    pub fn type_counts(&self) -> BTreeMap<u8, (usize, usize)> {
        let mut out: BTreeMap<u8, (usize, usize)> = BTreeMap::new();
        for (_, b, r) in self.records() {
            let e = out.entry(b.htype.byte()).or_default();
            e.0 += 1;
            if r.header.protected {
                e.1 += 1;
            }
        }
        out
    }

    /// Every CLEAR type-0x02 payload: a CPS unit key recoverable with no engine.
    /// Deterministic order (sorted, deduplicated) so callers get a stable list.
    pub fn clear_unit_keys(&self) -> Vec<[u8; 16]> {
        let mut set = std::collections::BTreeSet::<[u8; 16]>::new();
        for (_, b, r) in self.records() {
            if b.htype.is_unit_key() && !r.header.protected && r.payload.len() == 16 {
                let mut k = [0u8; 16];
                k.copy_from_slice(&r.payload);
                set.insert(k);
            }
        }
        set.into_iter().collect()
    }

    /// Every clear key with the tar member it came out of.
    ///
    /// [`Self::clear_unit_keys`] deduplicates to bare key values, which is what
    /// a comparison against a catalogue wants. A BACKUP wants to know where each
    /// key sat, because that is the only handle back to a disc: MakeMKV
    /// addresses this cache by a hash of the disc, and the hash is the member
    /// FILENAME (`hkd_000000b5.bin`), not anything inside the record.
    ///
    /// # Why the member and not the record's selector
    ///
    /// MEASURED on the author's real `_private_data.tar` (609 members, 4,459
    /// clear type-0x02 records): **every one of them carries selector `1`**,
    /// while the keys are spread over **364 distinct members**. The selector
    /// bits are real for the protected records that a context tag is matched
    /// against; on a clear unit key they are a constant, and storing a constant
    /// once per row is exactly the padding the store's schema pass removed.
    ///
    /// First sighting wins when a key appears in several members; `records()`
    /// walks them in file order, so that is the earliest member carrying it.
    pub fn clear_keys_located(&self) -> Vec<(String, HkdType, String)> {
        let mut seen = std::collections::BTreeSet::<[u8; 16]>::new();
        let mut out = Vec::new();
        for (m, b, r) in self.records() {
            if !(b.htype.is_unit_key() && !r.header.protected && r.payload.len() == 16) {
                continue;
            }
            let mut k = [0u8; 16];
            k.copy_from_slice(&r.payload);
            if seen.insert(k) {
                out.push((hex(&k), b.htype, m.name.clone()));
            }
        }
        out
    }

    /// Every PROTECTED record (types 0x00/0x01/0x03/0x81/0x84): the ciphertext we
    /// archive but cannot decode from the file alone. Yields (selector, type, ct).
    pub fn protected_records(&self) -> Vec<(u32, HkdType, Vec<u8>)> {
        self.records()
            .filter(|(_, _, r)| r.header.protected)
            .map(|(_, b, r)| (r.header.selector, b.htype, r.payload.clone()))
            .collect()
    }

    /// Pair a ladder-derived plaintext into every protected record whose 24-bit
    /// selector matches `selector`. The plaintext is supplied by the caller
    /// (from `VUK = AES-G(Km, VID)` on 1.x, `AES-G(Km, candidate_i)` on 2.0),
    /// never recovered from the ciphertext -- so a held disc's cache entry gets
    /// both an encrypted and a decrypted side, one [`PairedRecord`] per match.
    pub fn pair_protected(&self, selector: u32, plaintext: &[u8; 16]) -> Vec<PairedRecord> {
        self.records()
            .filter(|(_, _, r)| {
                r.header.protected && (r.header.selector ^ selector) & 0x00FF_FFFF == 0
            })
            .map(|(m, b, r)| PairedRecord {
                member: m.name.clone(),
                kind: b.htype.kind(),
                selector: r.header.selector,
                ciphertext: r.payload.clone(),
                plaintext: *plaintext,
            })
            .collect()
    }
}

/// One protected record paired with the ladder-derived plaintext that
/// belongs to it: the encrypted side and the decrypted side in one row,
/// which is what "pairing" has to mean -- a count that drops the plaintext
/// would be a match count wearing a pairing's name.
#[derive(Debug, Clone, PartialEq)]
pub struct PairedRecord {
    /// The `hkd_*.bin` member the record sat in -- the handle back into the
    /// cache, for the same reason [`Store::clear_keys_located`] carries it.
    pub member: String,
    pub kind: &'static str,
    pub selector: u32,
    pub ciphertext: Vec<u8>,
    /// The caller's ladder-derived plaintext. NEVER recovered from the
    /// ciphertext -- only joined to it.
    pub plaintext: [u8; 16],
}

/// A minimal reader for the old-style (pre-ustar, "v7") tar that MakeMKV writes:
/// 512-byte headers, NUL-terminated name at 0, octal size at 124, type flag at
/// 156, data padded up to the next 512 boundary, two zero blocks at the end.
/// Only regular files (type '0' or NUL) are returned.
fn read_old_tar(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, HkdError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let hdr = &data[off..off + 512];
        // two consecutive zero blocks terminate the archive.
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = String::from_utf8_lossy(&hdr[..name_end]).into_owned();
        let size_field = std::str::from_utf8(&hdr[124..136])
            .map_err(|_| HkdError::Tar("size field not ASCII".into()))?;
        let size = usize::from_str_radix(size_field.trim().trim_matches('\0'), 8)
            .map_err(|_| HkdError::Tar(format!("bad octal size {size_field:?}")))?;
        let typeflag = hdr[156];
        let body_start = off + 512;
        let body_end = body_start + size;
        if body_end > data.len() {
            return Err(HkdError::Tar(format!("member {name} runs past EOF")));
        }
        if typeflag == b'0' || typeflag == 0 {
            out.push((name, data[body_start..body_end].to_vec()));
        }
        // advance past the data, rounded up to the 512-byte block.
        off = body_start + size.div_ceil(512) * 512;
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// openldb emit
//
// The store holds the USER's own key material, so it is split by sensitivity,
// exactly the discipline `data/keystore/extracted/` already follows (gitignored):
//
//   * the ARCHIVE (encrypted side) -- protected records as ciphertext + selector
//     + type. No usable key, safe to keep alongside the dataset: it only
//     describes what MakeMKV cached.
//   * the KEYS (decrypted side) -- the clear type-0x02 unit keys, and any
//     ladder-paired plaintexts. REAL keys: the caller must write these only to a
//     secret store, never to the committed openldb dataset.
// ---------------------------------------------------------------------------

use ldb_hex::encode as hex;

/// One archived protected record (the encrypted side).
#[derive(Debug, Serialize)]
pub struct ProtectedEntry {
    pub selector: String,
    pub kind: &'static str,
    pub ciphertext: String,
}

/// One recovered clear key (the decrypted side).
#[derive(Debug, Serialize)]
pub struct ClearKey {
    pub unit_key: String,
    /// true when this key is absent from the supplied known-set (novel material).
    pub novel: bool,
}

/// The openldb-shaped view of MakeMKV's key cache: ONE document, both halves.
///
/// # Why one file and not two
///
/// It was briefly split into a sealed archive and a keys file. That was wrong:
/// the two halves describe the SAME cache and are only useful together — a
/// sealed record without the clear keys beside it cannot be checked against
/// anything, and the file is already mode 0600 because it is a key cache. The
/// split that matters in this dataset is a different one: **sealed vs
/// unsealed**, and it is `openldb-sealed.json` vs `openldb-unsealed.json`,
/// across BOTH sources, not one file per source.
#[derive(Debug, Serialize)]
pub struct OpenLdbHkd {
    pub source: &'static str,
    pub what_this_is: &'static str,
    pub record_totals: BTreeMap<String, usize>,
    pub protected_totals: BTreeMap<String, usize>,
    /// Still sealed: every protected record's ciphertext, addressed by its
    /// 24-bit selector. Unwrappable only inside MakeMKV's obfuscated key
    /// engine (the warm core decodes foreign rows too).
    pub sealed: Vec<ProtectedEntry>,
    /// Opened: the clear type-0x02 CPS unit keys, novel-flagged.
    pub opened: Vec<ClearKey>,
}

impl Store {
    /// Build the openldb-shaped view. `known` is the set of unit keys already
    /// public (e.g. parsed from `keydb.cfg`) so novel keys are flagged.
    pub fn to_openldb(&self, known: &std::collections::HashSet<[u8; 16]>) -> OpenLdbHkd {
        let counts = self.type_counts();
        let mut record_totals = BTreeMap::new();
        let mut protected_totals = BTreeMap::new();
        for (t, (n, p)) in &counts {
            let label = format!("0x{:02x} ({})", t, HkdType::from_u8(*t).kind());
            record_totals.insert(label.clone(), *n);
            protected_totals.insert(label, *p);
        }
        let sealed = self
            .protected_records()
            .into_iter()
            .map(|(sel, ty, ct)| ProtectedEntry {
                selector: format!("{sel:06x}"),
                kind: ty.kind(),
                ciphertext: hex(&ct),
            })
            .collect();
        let opened = self
            .clear_unit_keys()
            .into_iter()
            .map(|k| ClearKey {
                unit_key: hex(&k),
                novel: !known.contains(&k),
            })
            .collect();
        OpenLdbHkd {
            source: "~/.MakeMKV/_private_data.tar",
            what_this_is: "MakeMKV's persistent AACS key cache, statically decoded. `sealed` is \
                 every protected record's ciphertext, addressed by its 24-bit selector \
                 -- unwrappable only inside MakeMKV's obfuscated key engine, which also \
                 decodes foreign records with a warm core. \
                 `opened` is the clear type-0x02 CPS unit keys, which sit unencrypted \
                 in the file because the protection is applied one level up.",
            record_totals,
            protected_totals,
            sealed,
            opened,
        }
    }
}

// ---------------------------------------------------------------------------
// Disc selector (session-030): the 24-bit selector under which MakeMKV files a
// disc's VUK record is SHA-1 of the disc's OWN encrypted unit keys -- NOT a hash
// of the VID. Reverse-engineered from makemkvcon 1.17.6 (FUN_006aa6c0 builds the
// preimage; FUN_00496100 = SHA-1 compress; FUN_006667c0 = SHA-1 finalize) and
// confirmed by live capture (cap_sha.py) + offline replay on AKIRA and ALIEN:
//
//   preimage  = type(1B) || count(2B, big-endian) || concat(16B encUK per CPS unit)
//   selector  = u24_le( SHA1(preimage)[0..3] )        // low 24 bits, the store key
//
// The 16-byte entries are exactly the encrypted unit keys from the disc's
// /AACS/Unit_Key_RO.inf -- so the selector, and thus offline record lookup, needs
// only that file: no drive, no VID, no server. `type` is the AACS format byte
// (0x01 for the AACS 2.0 discs verified). Full 32-bit stored value is
// u32_le(SHA1[0..4]); only the low 24 bits are the store/dump key.
use sha1::{Digest, Sha1};

/// The parts of `/AACS/Unit_Key_RO.inf` the selector (and the decode's ctxA) need.
#[derive(Debug, Clone)]
pub struct UnitKeyRo {
    /// AACS format/type byte (inf[0x10]); 0x01 on the verified AACS 2.0 discs.
    pub type_byte: u8,
    /// One encrypted unit key (encUK) per CPS unit, in file order. Entry i is the
    /// `ctxA` for CPS unit i in the engine decode.
    pub enc_unit_keys: Vec<[u8; 16]>,
}

impl UnitKeyRo {
    /// Parse a raw `Unit_Key_RO.inf`. The encUK region begins at
    /// `(big-endian u32 @ 0) + 0x30`, entries are 16 B on a 0x30 stride, and the
    /// list ends at the first all-zero block (or EOF). Returns None if too short.
    pub fn parse(inf: &[u8]) -> Option<UnitKeyRo> {
        // One parser for this file, in ldb-aacs. Only its STRUCTURAL reading
        // feeds the cache address: a key list guessed by entropy would hash to
        // a selector MakeMKV never computed.
        let f = ldb_aacs::parse_unit_key_file(inf).ok()?;
        if f.layout != ldb_aacs::UnitKeyLayout::Structural {
            return None;
        }
        Some(UnitKeyRo {
            type_byte: f.type_byte?,
            enc_unit_keys: f.encrypted_keys,
        })
    }

    /// The 24-bit hkd store selector for this disc.
    pub fn selector(&self) -> u32 {
        selector24(self.type_byte, &self.enc_unit_keys)
    }
}

/// Compute the 24-bit selector from the AACS type byte and the disc's encrypted
/// unit keys. Preimage = `type || count_be16 || encUKs`, selector = SHA1[0..3] LE.
pub fn selector24(type_byte: u8, enc_unit_keys: &[[u8; 16]]) -> u32 {
    let mut h = Sha1::new();
    h.update([type_byte]);
    h.update((enc_unit_keys.len() as u16).to_be_bytes());
    for k in enc_unit_keys {
        h.update(k);
    }
    let d = h.finalize();
    u32::from_le_bytes([d[0], d[1], d[2], 0]) // low 24 bits, the store key
}

impl Store {
    /// Find the (first) record filed under a 24-bit selector. Prefers a protected
    /// VUK record (type-0), which is what a disc's cached key is stored as.
    pub fn find_by_selector(&self, selector: u32) -> Option<(&Member, &Block, &Record)> {
        let sel = selector & 0x00FF_FFFF;
        // protected first, then any, so a VUK record wins over an incidental match
        self.records()
            .find(|(_, _, r)| r.header.selector == sel && r.header.protected)
            .or_else(|| self.records().find(|(_, _, r)| r.header.selector == sel))
    }
}

/// Undo the engine's lane mask on a 16-byte key: `[w0^w1, w1, w2^w3, w3]` over
/// big-endian words. One definition for the static unwrapper and the tracer,
/// which both see keys only in this masked form.
pub fn lane_unmask(m: &[u8; 16]) -> [u8; 16] {
    let w = |i: usize| u32::from_be_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]]);
    let u = [w(0) ^ w(4), w(4), w(8) ^ w(12), w(12)];
    let mut o = [0u8; 16];
    for (i, x) in u.iter().enumerate() {
        o[i * 4..i * 4 + 4].copy_from_slice(&x.to_be_bytes());
    }
    o
}

// ---------------------------------------------------------------------------
// The clear-key trial (the route, not just the archive)
// ---------------------------------------------------------------------------
//
// A clear type-0x02 record IS a CPS unit key, so the question "does this cached
// key open this disc?" needs no VUK, no VID and no AKE: decrypt one Aligned
// Unit with it and count the TS sync bytes. A wrong key produces noise, and a
// right one produces 32/32 sync words -- the same 4+192k positions
// `validate_unit_key` counts, at a stricter threshold.

/// How many of a unit's 32 source packets must carry the sync byte for a
/// candidate to be accepted. All of them: "29 of 32" is the shape of a wrong
/// key that happened to land on a few 0x47s, and a route that accepts it would
/// call a disc open without opening it.
pub const TRIAL_MIN_SYNC: usize = 32;

/// Hard ceiling on candidates tried for ONE unit. The live durable store holds
/// 1,686 clear keys today; the cap leaves headroom while keeping the worst case
/// bounded if a cache grows unexpectedly. Early exit on the first hit, so the
/// common case is one decryption.
pub const TRIAL_MAX_KEYS: usize = 4096;

/// Which candidate decrypted the sample, and how strongly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrialHit {
    /// Index into the candidate slice -- the only identifier a log may carry.
    pub index: usize,
    /// Sync bytes counted after decryption (see [`TRIAL_MIN_SYNC`]).
    pub sync: usize,
    /// Source packets in the unit (32 for a full Aligned Unit).
    pub total: usize,
}

/// The measured result of one trial: how many candidates were tried (never more
/// than the slice and never more than [`TRIAL_MAX_KEYS`]), whether one hit, and
/// how long it took.
#[derive(Debug, Clone)]
pub struct TrialReport {
    pub tried: usize,
    pub candidates: usize,
    pub hit: Option<TrialHit>,
    pub elapsed: Duration,
}

impl TrialReport {
    pub fn hit(&self) -> bool {
        self.hit.is_some()
    }
}

/// Try `keys` against one encrypted 6144-byte Aligned Unit, stopping at the
/// first candidate that decrypts it to a whole TS frame.
///
/// Decryption is the AACS content cipher: the first 16 bytes are the seed, the
/// block key is `AES-128E(Ku, seed) XOR seed`, and the remaining 6128 bytes are
/// AES-CBC-decrypted under [`ldb_aacs::AACS_CONTENT_IV`] (all inside
/// [`ldb_aacs::decrypt_aligned_unit`]). Nothing decrypted leaves this function:
/// only the sync count and the index do.
pub fn trial_unit_key(
    keys: &[[u8; 16]],
    unit: &[u8],
    min_sync: usize,
) -> Result<TrialReport, HkdError> {
    if unit.len() != ldb_aacs::ALIGNED_UNIT {
        return Err(HkdError::Content(ldb_aacs::AacsError::Size {
            what: "aligned unit",
            want: ldb_aacs::ALIGNED_UNIT,
            got: unit.len(),
        }));
    }
    // A clear unit reads as valid TS under any key; it can prove nothing.
    if !ldb_aacs::unit_is_encrypted(unit) {
        return Err(HkdError::Content(ldb_aacs::AacsError::Structure(
            "the sampled Aligned Unit is not encrypted (copy-permission bits clear), so it \
             cannot prove a clear HKD key"
                .into(),
        )));
    }
    let total = ldb_aacs::ALIGNED_UNIT / ldb_aacs::SOURCE_PACKET;
    let want = min_sync.min(total);
    let candidates = keys.len().min(TRIAL_MAX_KEYS);
    let started = Instant::now();
    let mut tried = 0usize;
    for (index, key) in keys.iter().take(candidates).enumerate() {
        tried += 1;
        let plain = ldb_aacs::decrypt_aligned_unit(key, unit)?;
        let sync = (0..total)
            .filter(|k| plain[k * ldb_aacs::SOURCE_PACKET + ldb_aacs::BDAV_TIMECODE] == ldb_aacs::TS_SYNC)
            .count();
        if sync >= want {
            return Ok(TrialReport {
                tried,
                candidates,
                hit: Some(TrialHit {
                    index,
                    sync,
                    total,
                }),
                elapsed: started.elapsed(),
            });
        }
    }
    Ok(TrialReport {
        tried,
        candidates,
        hit: None,
        elapsed: started.elapsed(),
    })
}

