//! `keydb.cfg` -- the community key catalogue, in both dialects.
//!
//! Ported from `python/disc/aacs_keydb.py`.
//!
//! This crate never ships a key. It reads a file the user already has.

use serde::Serialize;

/// A token as bytes if it is clean hex of even length, else `None`.
fn parse_hex(token: &str) -> Option<Vec<u8>> {
    let t = token.trim().replace("0x", "").replace("0X", "");
    if t.is_empty() || t.len() % 2 != 0 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&t[i..i + 2], 16).ok())
        .collect()
}

fn parse_hex_int(token: &str) -> Option<u32> {
    let t = token
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    u32::from_str_radix(t, 16).ok()
}

/// One Volume Unique Key from the database, with whatever id keyed it.
#[derive(Clone, Debug, Serialize)]
pub struct VukEntry {
    /// The 16-byte Volume Unique Key.
    pub vuk: Vec<u8>,
    /// The 20-byte id the `V` line was keyed by.
    pub disc_id: Option<Vec<u8>>,
}

/// One **CPS Unit Key** from a `U` field.
///
/// The FindVUK dialect writes them as `| U | 1-0x<32 hex> | U | 2-0x<32 hex>`:
/// a 1-based CPS unit number, a hyphen, then the key. These are the keys that
/// actually decrypt content -- the VUK only unwraps them -- and until this
/// existed the parser dropped every one of them into [`DiscEntry::raw`], so a
/// store built from a real 186k-entry `keydb.cfg` carried `unit_keys: []` for
/// every single disc while the file it was built from held them in the clear.
///
/// The index is `Option` because a bare `0x<hex>` with no unit number also
/// occurs; "the database did not say which unit" is a different fact from
/// "unit 0", and inventing a zero would make an unknown look measured.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct UnitKeyEntry {
    /// The 1-based CPS unit number, when the database stated one.
    pub index: Option<u32>,
    /// The 16-byte CPS unit key.
    pub key: Vec<u8>,
}

/// Parse one `U` value: `<n>-0x<hex>`, or a bare `0x<hex>`.
///
/// Shape-based, not positional: the hyphen is only read as a unit number when
/// everything before it is decimal digits, so a hex value that happens to
/// contain a hyphen-like separator is not silently truncated.
fn parse_unit_key(val: &str) -> Option<UnitKeyEntry> {
    let v = val.trim();
    if let Some((n, rest)) = v.split_once('-') {
        let n = n.trim();
        if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
            return Some(UnitKeyEntry {
                index: n.parse().ok(),
                key: parse_hex(rest)?,
            });
        }
    }
    Some(UnitKeyEntry {
        index: None,
        key: parse_hex(v)?,
    })
}

/// One AACS Device Key and the subset-difference node it sits at.
///
/// A Device Key is **not usable on its own**: processing an MKB means finding
/// the subset-difference the disc revoked *around* us and walking the tree down
/// from this node to it. That walk needs all four fields, so they are one object
/// -- carrying the key without its node is the kind of half-state that silently
/// produces a wrong Media Key rather than an error.
#[derive(Clone, Debug, Default)]
pub struct DeviceKey {
    /// 16-byte AES key (`DEVICE_KEY`).
    pub key: Vec<u8>,
    /// The device's node number (`DEVICE_NODE`).
    pub node: Option<u32>,
    /// The u/v value this key covers (`KEY_UV`).
    pub uv: Option<u32>,
    /// How far up the tree this key sits (`KEY_U_MASK_SHIFT`).
    pub u_mask_shift: Option<u8>,
    /// The `DK` line's trailing text, verbatim (often names the MKB version).
    pub note: String,
}

/// A disc block: its title and every key the database holds for it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DiscEntry {
    /// The disc's title, as the catalogue spells it.
    pub title: String,
    /// Every `V` line keyed to this disc block.
    pub vuks: Vec<VukEntry>,
    /// Every `D` value: disc keys.
    pub disc_keys: Vec<Vec<u8>>,
    /// Every `M` value: Media Keys.
    pub media_keys: Vec<Vec<u8>>,
    /// The `I` field, when present.
    pub volume_id: Option<Vec<u8>>,
    /// The `U` fields: the CPS unit keys that decrypt this disc's content.
    pub unit_keys: Vec<UnitKeyEntry>,
    /// The `D` date triple `(year, month, day)`, when stated.
    pub date: Option<(u32, u32, u32)>,
    /// The trailing `; ...` comment of the single-line dialect, verbatim.
    ///
    /// Not decoration: in the community catalogue it is where the MKB version,
    /// the volume size and the BD/UHD media class are recorded
    /// (`; MKBv68/FindVUK 1.24 - VolumeSize: 37672976384 (BD)`), and those are
    /// the only statement of them in the file. Kept raw here; readers that want
    /// the numbers parse it themselves, so a note in a shape we have never seen
    /// is preserved rather than discarded.
    pub note: String,
    /// Unmodelled lines, verbatim -- never dropped.
    pub raw: Vec<String>,
}

impl DiscEntry {
    /// The first VUK this disc block lists, if any.
    pub fn any_vuk(&self) -> Option<&[u8]> {
        self.vuks.first().map(|v| v.vuk.as_slice())
    }
    /// The first Media Key this disc block lists, if any.
    pub fn any_media_key(&self) -> Option<&[u8]> {
        self.media_keys.first().map(Vec::as_slice)
    }
    /// The unit keys in the order the database wrote them, as plain bytes.
    pub fn unit_key_bytes(&self) -> Vec<Vec<u8>> {
        self.unit_keys.iter().map(|u| u.key.clone()).collect()
    }
}

/// A substring match is only evidence if the shared part is a substantial
/// fraction of BOTH strings.
///
/// Without a floor, a title of `:/` normalises to `""`, which is a substring of
/// every query and matches the whole database (measured: 926 of 186,164 titles
/// normalise to <= 3 characters, and one to `""`), so the first such row wins
/// every lookup and returns a **confidently wrong key**. Shape-based rather than
/// a blocklist of junk titles: a short title is not invalid, it is just weak
/// evidence, and this says how weak.
pub const MIN_SUBSTRING: usize = 4;
/// The shorter side must cover half the longer.
pub const MIN_COVERAGE: f64 = 0.5;

/// One global Processing Key, with the note that says what it is for.
///
/// The note is not decoration: a `PK` line reads `| PK | 0x... ; MKBv63`, and
/// that trailing text is the **only** statement of which MKB versions the key
/// covers. Parsing the key and throwing the range away leaves a bag of
/// interchangeable-looking 16-byte values, which is how a caller ends up trying
/// all of them against every disc.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessingKey {
    /// The 16-byte Processing Key.
    pub key: Vec<u8>,
    /// The trailing `; ...` text, verbatim.
    pub note: String,
    /// MKB versions read out of the note, when it names any.
    pub mkb_versions: Vec<u32>,
}

/// A licensed **Host Certificate** and its private key, from an `HC` line.
///
/// This is the credential a compliant drive demands before it will answer
/// `REPORT KEY` on the AACS key class — the drive-host AKE. Without it the
/// "legitimate" Volume ID route can only ever be refused, which is why the
/// certificate has to survive the trip from `keydb.cfg` into the store.
///
/// # The bug this type replaces
///
/// `HC` used to be read as `parts[1..]` filtered through `parse_hex`. But the
/// fields are `HOST_PRIV_KEY 0x9092...` and `HOST_CERT 0x0203...` — **named**,
/// exactly like `DK`'s. `parse_hex` rejects the name, every field came back
/// `None`, the `if !fields.is_empty()` guard then skipped the push, and the line
/// vanished without a parse note. Measured on the user's real catalogue: 1 `HC`
/// line present, 0 parsed. Read by name now, like `DK` already was.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostCert {
    /// `HOST_CERT` — the 92-byte certificate the drive is shown.
    pub cert: Vec<u8>,
    /// `HOST_PRIV_KEY` — the 20-byte ECDSA private key that signs the AKE.
    pub private_key: Vec<u8>,
    /// The trailing `; ...` text. Carries the revocation status
    /// (`; Revoked in MKBv72`), which changes what this credential is worth.
    pub note: String,
}

/// A parsed `keydb.cfg`.
#[derive(Clone, Debug, Default)]
pub struct KeyDb {
    /// Global `PK` lines.
    pub processing_keys: Vec<ProcessingKey>,
    /// Global `DK` lines.
    pub device_keys: Vec<DeviceKey>,
    /// Global `HC` lines (the AKE credentials).
    pub host_certs: Vec<HostCert>,
    /// Disc blocks, in file order.
    pub discs: Vec<DiscEntry>,
    /// Anything the parser could not model, verbatim; never silently dropped.
    pub parse_notes: Vec<String>,
}

/// Everything a catalogue's trailing `; ...` note actually states.
///
/// # Why this is parsed at all
///
/// The note is the only place the community catalogue records the MKB version,
/// the volume size, the media class, which playlist is the main title, which
/// extra protections the disc carries -- and, crucially, whether the row has
/// ever been **validated**. Session-028 measured a row for MY_OWN_PRIVATE_IDAHO
/// whose `I` and `V` fields are self-consistent and simply wrong for that disc;
/// its note says `(NOTVALIDATED)`. A tool that ignores the note presents that
/// row with exactly the same confidence as a verified one.
///
/// Every field is read by SHAPE, and anything unrecognised leaves the note
/// itself untouched for a reader to look at -- measured on a real 186,245-row
/// catalogue, roughly half the rows state no MKB version at all, and that is the
/// file being honest rather than the parser failing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct NoteFacts {
    /// MKB versions named, in the order written.
    pub mkb_versions: Vec<u32>,
    /// `VolumeSize: 37672976384`.
    pub volume_size: Option<u64>,
    /// The parenthesised media class: `BD`, `UHD`, ...
    pub media: Option<String>,
    /// `MainPlaylist: 00001.mpls` — which playlist is the feature.
    pub main_playlist: Option<String>,
    /// Extra content protections the row names: `BD+`, `BEE`, ...
    pub protections: Vec<String>,
    /// `Some(false)` when the note says `(NOTVALIDATED)`. **Never `Some(true)`**:
    /// the catalogue marks the doubtful rows, it does not certify the rest, and
    /// inventing a `true` from silence is exactly the overconfidence this field
    /// exists to prevent.
    pub validated: Option<bool>,
    /// `(LEGACY)` — the row was carried over from an older database.
    pub legacy: bool,
}

/// Protection tags worth recognising when they appear as their own token.
///
/// A starting point, not the rule: [`NoteFacts::parse`] also keeps any short
/// all-caps token that is not one of the structural words, so a protection that
/// appears next year is recorded rather than dropped for not being on a list.
const KNOWN_PROTECTIONS: [&str; 3] = ["BD+", "BEE", "AACS2"];

impl NoteFacts {
    /// Read every fact the note states. Unrecognised text is left in the note
    /// for a human; it is never summarised away.
    pub fn parse(note: &str) -> Self {
        let up = note.to_uppercase();
        let mut f = NoteFacts {
            mkb_versions: mkb_versions_in(note),
            volume_size: volume_size_in(note),
            media: media_class_in(note),
            main_playlist: after_label(note, "MainPlaylist:")
                .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
                .filter(|s| !s.is_empty()),
            validated: up.contains("NOTVALIDATED").then_some(false),
            legacy: up.contains("(LEGACY)"),
            protections: Vec::new(),
        };
        // Protections sit in the head of the note, before the ` - ` that
        // introduces MainPlaylist/VolumeSize, as `/`-joined tags:
        //   `MKBv76/BEE/FindVUK 1.74 - VolumeSize: ...`
        //   `BD+/BEE - MainPlaylist: 00001.mpls ...`
        let head = note.split(" - ").next().unwrap_or("");
        for tok in head.split(['/', ' ']) {
            let t = tok.trim().trim_matches(|c: char| c == '(' || c == ')');
            if t.is_empty() {
                continue;
            }
            let known = KNOWN_PROTECTIONS.iter().any(|k| k.eq_ignore_ascii_case(t));
            // Shape rule for the unknown case: a short token that is all
            // uppercase/digits/`+`, is not a structural word, and does not look
            // like `MKBv<n>` or a version number.
            let shaped = t.len() <= 8
                && t.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '+')
                && !matches!(t, "BD" | "UHD" | "LEGACY" | "NOTVALIDATED")
                && !t.starts_with("MKB");
            if (known || shaped) && !f.protections.iter().any(|p| p == t) {
                f.protections.push(t.to_string());
            }
        }
        f
    }

    /// Nothing was read out of it — so keeping the note verbatim is the only
    /// way not to lose what it said.
    pub fn is_empty(&self) -> bool {
        *self == NoteFacts::default()
    }

    /// What the note says that this type did **not** capture.
    ///
    /// # Why a residual rather than keeping the whole note
    ///
    /// Storing both the parsed fields and the note verbatim stores everything
    /// twice. Measured on the real catalogue that is 11.5 MB of a 103 MB store,
    /// nearly all of it re-stating a `MainPlaylist`/`VolumeSize`/`(BD)` that now
    /// has its own field. Dropping the note entirely would be the other mistake
    /// -- the rows also carry things nobody has modelled (`FindVUK 1.24`, which
    /// release wrote the row) and those must survive.
    ///
    /// So: remove exactly what was modelled and keep the rest. What remains is
    /// by construction the part that would otherwise be lost, and a note in a
    /// shape never seen before survives whole because nothing matched it.
    pub fn residual(&self, note: &str) -> String {
        let mut s = note.to_string();
        let mut cut = |needle: &str| {
            if needle.is_empty() {
                return;
            }
            // Case-insensitive removal of every occurrence. Only ASCII needles
            // are searched byte-wise; a non-ASCII one (an unrecognised
            // protection token cannot be, but stay safe) is matched exactly.
            if needle.is_ascii() {
                while let Some(at) = find_ascii_ci(&s, needle) {
                    s.replace_range(at..at + needle.len(), "");
                }
            } else {
                s = s.replace(needle, "");
            }
        };
        for v in &self.mkb_versions {
            cut(&format!("MKBv{v}"));
        }
        if let Some(n) = self.volume_size {
            cut(&format!("VolumeSize: {n}"));
        }
        if let Some(p) = &self.main_playlist {
            cut(&format!("MainPlaylist: {p}"));
        }
        if let Some(m) = &self.media {
            cut(&format!("({m})"));
        }
        for p in &self.protections {
            cut(p);
        }
        if self.legacy {
            cut("(LEGACY)");
        }
        if self.validated == Some(false) {
            cut("(NOTVALIDATED)");
        }
        // Whatever is left is real text; the punctuation that JOINED the parts
        // is not, so a residual of `" - / "` is nothing, not a value.
        //
        // Split on whitespace ONLY, and trim joiners from each token's ends. An
        // earlier version split on `-` as well, which quietly rewrote a token
        // like `ZZ-99` into `ZZ 99` -- corrupting the very text this function
        // exists to preserve.
        s.split_whitespace()
            .map(|t| t.trim_matches(|c| c == '-' || c == '/'))
            .filter(|t| t.chars().any(char::is_alphanumeric))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The text following a `Label:` marker, to the end of the note.
fn after_label<'a>(note: &'a str, label: &str) -> Option<&'a str> {
    let at = find_ascii_ci(note, label)? + label.len();
    Some(note[at..].trim_start())
}

/// Case-insensitive search for an ASCII `needle`, returning a byte offset INTO
/// `hay` itself.
///
/// Searching `hay.to_uppercase()` and indexing `hay` with the result is wrong
/// on non-ASCII text: uppercasing can change byte lengths (`ß` -> `SS`), so the
/// offset lands elsewhere or mid-character and the slice panics. The community
/// catalogue is full of non-ASCII titles and notes. An ASCII needle can only
/// match at ASCII bytes, which are always character boundaries.
fn find_ascii_ci(hay: &str, needle: &str) -> Option<usize> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}

/// `VolumeSize: 37672976384` -> `37672976384`.
///
/// Located by its label rather than by position, so a note that puts it
/// elsewhere, or omits it, degrades to `None` instead of to a wrong number.
pub fn volume_size_in(note: &str) -> Option<u64> {
    let rest = after_label(note, "VolumeSize:")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// `(BD)` / `(UHD)` — the parenthesised media class at the end of a note.
///
/// Deliberately NOT a fixed list of the two spellings seen so far: it takes
/// whatever short uppercase token the note parenthesises last, so a catalogue
/// that starts writing `(BD3D)` records that instead of reporting nothing. The
/// length bound is what stops it swallowing a parenthesised sentence, and the
/// structural words are excluded because they are status flags, not media.
pub fn media_class_in(note: &str) -> Option<String> {
    let mut best: Option<String> = None;
    let bytes = note.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'(' {
            if let Some(rel) = note[i..].find(')') {
                let tok = note[i + 1..i + rel].trim();
                let ok = !tok.is_empty()
                    && tok.len() <= 8
                    && tok
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                    && !matches!(tok, "LEGACY" | "NOTVALIDATED");
                if ok {
                    best = Some(tok.to_string());
                }
                i += rel;
            }
        }
        i += 1;
    }
    best
}

/// Every MKB version named in a note like `MKBv49-MKBv71` or `MKBv82-...`.
///
/// Shape-based: it collects every `MKBv<digits>` occurrence rather than matching
/// a fixed set of range spellings, so `MKBv63`, `MKBv64-MKBv65` and
/// `MKBv76/BEE/FindVUK 1.74` all yield what they state and an unseen spelling
/// degrades to "the versions it managed to name" instead of to nothing.
///
/// The result is the versions **written down**, not an expansion of the range:
/// `MKBv49-MKBv71` gives `[49, 71]`. Expanding would invent 21 values the file
/// never said, and an open range (`MKBv82-...`) cannot be expanded at all.
pub fn mkb_versions_in(note: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let b = note.as_bytes();
    let mut i = 0usize;
    // Byte-wise: `note[i..]` at an arbitrary byte panics inside a multi-byte
    // character, and uppercasing the rest of the note per byte was quadratic.
    while i + 4 <= b.len() {
        if b[i..i + 4].eq_ignore_ascii_case(b"MKBV") {
            let mut j = i + 4;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 4 {
                if let Ok(v) = note[i + 4..j].parse::<u32>() {
                    if !out.contains(&v) {
                        out.push(v);
                    }
                }
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
    out
}

fn norm(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

impl KeyDb {
    /// Every entry whose title plausibly names `title`, **best first**.
    ///
    /// Returns a LIST because the database genuinely holds several pressings
    /// under one label (e.g. two `MY_OWN_PRIVATE_IDAHO` rows with different
    /// Media Keys). Collapsing them to one silently picks a pressing, which is a
    /// coin flip the caller should be making with the Volume ID instead.
    pub fn find_all_discs(&self, title: &str) -> Vec<&DiscEntry> {
        let want = norm(title);
        if want.is_empty() {
            return Vec::new();
        }
        let mut exact: Vec<&DiscEntry> = Vec::new();
        let mut loose: Vec<(f64, &DiscEntry)> = Vec::new();
        for d in &self.discs {
            let have = norm(&d.title);
            if have == want {
                exact.push(d);
                continue;
            }
            if have.is_empty() {
                continue;
            }
            let (short, long) = if have.len() <= want.len() {
                (&have, &want)
            } else {
                (&want, &have)
            };
            if !long.contains(short.as_str()) {
                continue;
            }
            if short.len() < MIN_SUBSTRING {
                continue;
            }
            let coverage = short.len() as f64 / long.len() as f64;
            if coverage < MIN_COVERAGE {
                continue;
            }
            loose.push((coverage, d));
        }
        // Strongest evidence first: exact titles, then by how much of the longer
        // string the match actually covered.
        loose.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        exact.extend(loose.into_iter().map(|(_, d)| d));
        exact
    }

    /// The single best title match, or `None`.
    ///
    /// Kept for callers that only want a candidate; anything **deriving a key**
    /// should prefer [`KeyDb::find_by_volume_id`] or
    /// [`KeyDb::find_by_disc_id`], which cannot be ambiguous.
    pub fn find_disc(&self, title: &str) -> Option<&DiscEntry> {
        self.find_all_discs(title).into_iter().next()
    }

    /// The entry keyed by this disc id -- **the unambiguous lookup**.
    ///
    /// MEASURED (session-013): the keydb's leading 20-byte id is
    /// `SHA-1(/AACS/Unit_Key_RO.inf)`. Confirmed by an exact match on
    /// RESURRECTION, whose entry also agrees on MKB version (82) and volume size
    /// (46,768,586,752 B = 22,836,224 x 2048).
    ///
    /// This exists because the label is NOT unambiguous and quietly produced a
    /// wrong answer: six entries in a real keydb are titled RESURRECTION, and
    /// `find_disc` returned a different pressing's VUK, which then failed to
    /// decrypt. **A failed decryption is the good case** -- the bad case is a
    /// collision whose key happens to be for the right disc family and is wrong
    /// in a subtler way.
    pub fn find_by_disc_id(&self, disc_id: &[u8]) -> Option<&DiscEntry> {
        self.discs
            .iter()
            .find(|d| d.vuks.iter().any(|v| v.disc_id.as_deref() == Some(disc_id)))
    }

    /// The VUK keyed by `disc_id` (SHA-1 of Unit_Key_RO.inf), if any.
    pub fn find_vuk_by_disc_id(&self, disc_id: &[u8]) -> Option<&[u8]> {
        for d in &self.discs {
            for v in &d.vuks {
                if v.disc_id.as_deref() == Some(disc_id) {
                    return Some(&v.vuk);
                }
            }
        }
        None
    }

    /// Match a disc by its 16-byte Volume ID -- **the unambiguous key**.
    ///
    /// A UDF volume label collides (many discs are labelled the same, or
    /// differently from the keydb title); the Volume ID does not. When the VID
    /// has been read from the drive, this is the right way to find its entry.
    pub fn find_by_volume_id(&self, volume_id: &[u8]) -> Option<&DiscEntry> {
        self.discs
            .iter()
            .find(|d| d.volume_id.as_deref() == Some(volume_id))
    }
}

/// Split one `|`-delimited keydb field into its words and its trailing note.
///
/// A field may carry a `; note` after its value — the catalogue uses it for
/// provenance ("MKBv68/FindVUK 1.24") — and every field type has to strip it
/// the same way before looking at the words.
///
/// # Why it is a function
///
/// The `DK` and `HC` branches each wrote these six lines out, differing only in
/// where they put the note. Found by `rust/tests/codebase_scan.py`. In a key
/// CATALOGUE parser that is worth more than tidiness: the two copies could
/// drift on where a note ends and a value begins, and the result would not be a
/// crash but a silently mis-read key.
fn split_field(field: &str) -> (Vec<&str>, &str) {
    let (body, trailing) = match field.split_once(';') {
        Some((b, t)) => (b, t.trim()),
        None => (field, ""),
    };
    (body.split_whitespace().collect(), trailing)
}

/// Parse `keydb.cfg` text.
///
/// # Both dialects, and why
///
/// Two shapes appear in the wild and a parser that knows one silently drops the
/// other:
///
/// * the **block** form -- `| "Title"` followed by `<discid> | V | <vuk>` lines;
/// * the **single-line** form (FindVUK / aacskeys) --
///   `0x<discid> = <title> | D | <date> | M | 0x<mk> | V | 0x<vuk>`.
pub fn parse(text: &str) -> KeyDb {
    let mut db = KeyDb::default();
    let mut current: Option<usize> = None;

    for (lineno, raw) in text.lines().enumerate() {
        let lineno = lineno + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        // Split on '|' and trim; every entry type is pipe-delimited.
        let mut parts: Vec<String> = line.split('|').map(|p| p.trim().to_string()).collect();

        // Real databases write the GLOBAL key lines with a LEADING pipe --
        // `| PK | 0x...`, `| DK | DEVICE_KEY 0x... | ...` -- which makes
        // parts[0] empty and pushes the keyword to parts[1]. The grammar in
        // libaacs' own yacc file shows them unprefixed, so a parser written to
        // the grammar drops every global key in the file silently. Measured on a
        // real 186k-line keydb.cfg: 0 of 4 device keys and 0 of 3 processing
        // keys were parsed before this.
        //
        // Detected by SHAPE, not by tolerating a stray pipe everywhere: only
        // when the keyword slot holds a known global keyword do we shift, so a
        // disc block header (`| "Title"`) is untouched.
        if parts[0].is_empty()
            && parts.len() >= 3
            && matches!(parts[1].to_uppercase().as_str(), "PK" | "DK" | "HC")
        {
            parts.remove(0);
        }
        let head = parts[0].clone();

        // -- single-line disc entry (FindVUK / aacskeys dialect) -------------
        if head.contains('=') {
            let (left, title) = head.split_once('=').expect("checked");
            if let Some(disc_id) = parse_hex(left) {
                let mut entry = DiscEntry {
                    title: title.trim().to_string(),
                    ..Default::default()
                };
                let fields = &parts[1..];
                // The `; ...` note trails the LAST field it appears in. Capture
                // it as we go instead of re-scanning the line: a title may also
                // contain a semicolon, and a whole-line `rsplit` would mistake
                // that for the note.
                for f in fields {
                    if let Some((_, tail)) = f.split_once(';') {
                        entry.note = tail.trim().to_string();
                    }
                }
                let mut i = 0usize;
                while i + 1 < fields.len() {
                    let key = fields[i].trim().to_uppercase();
                    // Drop a trailing note before the value is tested.
                    let val = fields[i + 1]
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    match key.as_str() {
                        "M" => {
                            if let Some(k) = parse_hex(&val) {
                                entry.media_keys.push(k);
                            }
                        }
                        "V" => {
                            if let Some(k) = parse_hex(&val) {
                                entry.vuks.push(VukEntry {
                                    vuk: k,
                                    disc_id: Some(disc_id.clone()),
                                });
                            }
                        }
                        "I" => entry.volume_id = parse_hex(&val),
                        "D" => entry.date = parse_date(&val),
                        "U" => {
                            if let Some(u) = parse_unit_key(&val) {
                                entry.unit_keys.push(u);
                            } else {
                                entry.raw.push(format!("{key} {val}"));
                            }
                        }
                        // Anything we do not model yet.
                        _ => entry.raw.push(format!("{key} {val}")),
                    }
                    i += 2;
                }
                db.discs.push(entry);
                current = Some(db.discs.len() - 1);
                continue;
            }
        }

        // -- a disc block header: `| "Title"` --------------------------------
        if head.is_empty() && parts.len() >= 2 && parts[1].starts_with('"') {
            let title = parts[1].trim().trim_matches('"').to_string();
            db.discs.push(DiscEntry {
                title,
                ..Default::default()
            });
            current = Some(db.discs.len() - 1);
            continue;
        }

        // -- global processing key: `PK | <hex>` -----------------------------
        //
        // A trailing `; note` is common and must be dropped BEFORE the hex
        // test, or every annotated PK line is reported as "not hex" and
        // silently lost.
        if head == "PK" && parts.len() >= 2 {
            let (value, note) = match parts[1].split_once(';') {
                Some((v, n)) => (v, n.trim().to_string()),
                None => (parts[1].as_str(), String::new()),
            };
            match parse_hex(value) {
                Some(key) => {
                    let mkb_versions = mkb_versions_in(&note);
                    db.processing_keys.push(ProcessingKey {
                        key,
                        note,
                        mkb_versions,
                    });
                }
                None => db
                    .parse_notes
                    .push(format!("line {lineno}: PK value is not hex")),
            }
            continue;
        }

        // -- global device key ------------------------------------------------
        //
        //   DK | DEVICE_KEY 0x<hex> | DEVICE_NODE 0x<hex>
        //      | KEY_UV 0x<hex> | KEY_U_MASK_SHIFT 0x<hex>   ; note
        //
        // Each field is `NAME 0xVALUE`, so it is read BY NAME rather than by
        // position: databases in the wild order and omit these differently, and
        // a positional read would mis-assign uv and the mask shift to each other
        // -- which yields a plausible-looking but wrong Media Key.
        //
        // The fields are gathered FIRST and the branch is taken on whether one
        // of them is named DEVICE_KEY -- not on the first field being it. The
        // reordering this test exercises is real: `| DK | KEY_U_MASK_SHIFT ... |
        // DEVICE_KEY ...` is the same line. (Python checks only `head == "DK"`
        // and `continue`s with a note when DEVICE_KEY is absent, which makes its
        // own per-disc `DK | DiscKey | <hex>` branch unreachable. Distinguishing
        // the two here costs nothing and loses no line.)
        if head == "DK" && parts.len() >= 2 {
            let mut named: std::collections::HashMap<String, String> = Default::default();
            let mut note = String::new();
            for field_text in &parts[1..] {
                let (bits, trailing) = split_field(field_text);
                if !trailing.is_empty() {
                    note = trailing.to_string();
                }
                if bits.len() >= 2 {
                    named.insert(bits[0].trim().to_uppercase(), bits[1].trim().to_string());
                }
            }
            let device_key = named.get("DEVICE_KEY").and_then(|s| parse_hex(s));
            let Some(key) = device_key else {
                // Not a global device key. Fall through to the per-disc
                // `DK | DiscKey | <hex>` form rather than dropping the line.
                if let Some(i) = current {
                    let mut found = false;
                    for p in &parts[1..] {
                        if let Some(k) = parse_hex(p) {
                            if k.len() == 16 {
                                db.discs[i].disc_keys.push(k);
                                found = true;
                            }
                        }
                    }
                    if !found {
                        db.discs[i].raw.push(line.to_string());
                    }
                } else {
                    db.parse_notes.push(format!(
                        "line {lineno}: DK line without a usable DEVICE_KEY"
                    ));
                }
                continue;
            };
            let mut int_of = |name: &str| -> Option<u32> {
                let tok = named.get(name)?;
                match parse_hex_int(tok) {
                    Some(v) => Some(v),
                    None => {
                        db.parse_notes
                            .push(format!("line {lineno}: {name} is not hex: {tok:?}"));
                        None
                    }
                }
            };
            let node = int_of("DEVICE_NODE");
            let uv = int_of("KEY_UV");
            let shift = int_of("KEY_U_MASK_SHIFT").map(|v| v as u8);
            db.device_keys.push(DeviceKey {
                key,
                node,
                uv,
                u_mask_shift: shift,
                note,
            });
            continue;
        }

        // -- host certificate ------------------------------------------------
        //
        //   HC | HOST_PRIV_KEY 0x<40 hex> | HOST_CERT 0x<184 hex> ; note
        //
        // Read BY NAME, for the same reason `DK` is: the fields are
        // `NAME 0xVALUE`, they are not always in this order, and a positional
        // read would hand the drive a private key where it expected a
        // certificate. An unnamed bare-hex field is still accepted and assigned
        // by LENGTH (20 = private key, anything longer = certificate), so a
        // database that writes the older unnamed form is not dropped.
        if head == "HC" && parts.len() >= 2 {
            let mut hc = HostCert::default();
            for field_text in &parts[1..] {
                let (bits, trailing) = split_field(field_text);
                if !trailing.is_empty() {
                    hc.note = trailing.to_string();
                }
                match bits.as_slice() {
                    [name, value] => match name.to_uppercase().as_str() {
                        "HOST_PRIV_KEY" => hc.private_key = parse_hex(value).unwrap_or_default(),
                        "HOST_CERT" => hc.cert = parse_hex(value).unwrap_or_default(),
                        other => db
                            .parse_notes
                            .push(format!("line {lineno}: unknown HC field {other}")),
                    },
                    [value] => match parse_hex(value) {
                        Some(v) if v.len() == 20 => hc.private_key = v,
                        Some(v) if !v.is_empty() => hc.cert = v,
                        _ => {}
                    },
                    _ => {}
                }
            }
            if hc.cert.is_empty() && hc.private_key.is_empty() {
                db.parse_notes.push(format!(
                    "line {lineno}: HC line carried neither a cert nor a key"
                ));
            } else {
                db.host_certs.push(hc);
            }
            continue;
        }

        // -- a VUK keyed by disc id: `<hex id> | V | <hex vuk>` ---------------
        if parts.len() >= 3 && parts[1] == "V" {
            let vuk = parse_hex(&parts[2]);
            let disc_id = if head.is_empty() {
                None
            } else {
                parse_hex(&head)
            };
            if let Some(vuk) = vuk {
                match current {
                    Some(i) => db.discs[i].vuks.push(VukEntry { vuk, disc_id }),
                    None => {
                        // A V line before any disc header: keep it on a
                        // synthetic block rather than lose it.
                        db.discs.push(DiscEntry {
                            title: "(no title)".into(),
                            vuks: vec![VukEntry { vuk, disc_id }],
                            ..Default::default()
                        });
                        current = Some(db.discs.len() - 1);
                    }
                }
            }
            continue;
        }

        // -- a unit key in the BLOCK dialect: `[<hex id>] | U | n-0x<hex>` -----
        //
        // The block dialect is normally VUK-only, but nothing stops a database
        // from writing unit keys the same way, and dropping them here while the
        // single-line branch keeps them would make the parser's answer depend on
        // which dialect a file happened to use.
        if parts.len() >= 3 && parts[1] == "U" {
            if let Some(u) = parse_unit_key(&parts[2]) {
                match current {
                    Some(i) => db.discs[i].unit_keys.push(u),
                    None => db.parse_notes.push(format!(
                        "line {lineno}: unit key before any disc block, dropped"
                    )),
                }
                continue;
            }
        }

        // -- media key, when present: `MK | <hex>` ----------------------------
        if (head == "MK" || head == "MEK") && parts.len() >= 2 {
            if let Some(i) = current {
                if let Some(k) = parse_hex(&parts[1]) {
                    db.discs[i].media_keys.push(k);
                }
                continue;
            }
        }

        // -- date: `DATE | yyyy | mm | dd` ------------------------------------
        if head == "DATE" && parts.len() >= 4 {
            if let Some(i) = current {
                if let (Ok(y), Ok(m), Ok(d)) = (
                    parts[1].parse::<u32>(),
                    parts[2].parse::<u32>(),
                    parts[3].parse::<u32>(),
                ) {
                    db.discs[i].date = Some((y, m, d));
                }
                continue;
            }
        }

        // Anything else: keep it verbatim on the current disc, NEVER drop it.
        match current {
            Some(i) => db.discs[i].raw.push(line.to_string()),
            None => db.parse_notes.push(format!(
                "line {lineno}: unmodelled line before any disc block: {}",
                line.chars().take(60).collect::<String>()
            )),
        }
    }
    db
}

fn parse_date(val: &str) -> Option<(u32, u32, u32)> {
    let b = val.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    Some((
        val.get(0..4)?.parse().ok()?,
        val.get(5..7)?.parse().ok()?,
        val.get(8..10)?.parse().ok()?,
    ))
}

/// Read and parse a `keydb.cfg` from disk. Bytes that are not UTF-8 are
/// replaced, not refused: the catalogue is hand-edited text.
pub fn load(path: impl AsRef<std::path::Path>) -> Result<KeyDb, std::io::Error> {
    let bytes = std::fs::read(path)?;
    Ok(parse(&String::from_utf8_lossy(&bytes)))
}
