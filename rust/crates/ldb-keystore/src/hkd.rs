//! Typed HKD records in the key store — the schema-4 replacement for the
//! schema-3 pair `(kind: String, member: String)`.
//!
//! # What was wrong with two strings
//!
//! A schema-3 row said `kind: "vuk@lookup"` and `member:
//! "lookup:c2a820/9ab4..."`. Three facts were packed into two prose tokens:
//! the HKD record's **type**, **how it was opened**, and **which record** it
//! was. None of them was checked, so a harvest that filed an engine-decoded
//! VUK was indistinguishable from a clear CPS unit key once the string was
//! read, and the store API offered no way to ask for "just the clear keys"
//! without parsing the string again at every call site.
//!
//! Here the three facts are three fields:
//!
//! * [`HkdKeyKind`] — the record type (`single_unit`, `vuk`, ...). An unknown
//!   type is preserved as its source string rather than dropped.
//! * [`HkdSource`] — `clear` (the payload sat in the tar), `engine` (opened
//!   by MakeMKV's own key engine), or `lookup` (opened from the whitebox
//!   lookup table). The source is provenance, not type: a VUK opened by the
//!   engine and a VUK sitting in the clear are the same KIND and different
//!   CLAIMS.
//! * `selector` + `ciphertext` — the record address, for anything that was
//!   protected. It is the stable identity a second decode deduplicates on.
//!
//! # The defect this type exists to make impossible
//!
//! `engine_keys` used to hand every decoded engine payload to
//! `note_hkd_keys` as if it were a clear type-0x02 CPS unit key. It is not:
//! the engine's `W` for a protected record is the encoded VUK (or media key)
//! of that record. Filing it beside the clear unit keys made a VUK look like
//! a content key. Now an engine row has `source: Engine` and the kind its
//! record actually carries, and [`crate::Store::clear_unit_keys`] can only
//! return `source: Clear` + `kind: SingleUnit` rows.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The HKD record type, as `ldb_hkd::HkdType::kind()` spells it.
///
/// Unknown strings are preserved verbatim in [`HkdKeyKind::Other`]: a store
/// must survive a type a future MakeMKV writes, and reporting it is better
/// than either dropping the row or pretending it is a key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HkdKeyKind {
    /// 0x00 — cached Volume Unique Key.
    Vuk,
    /// 0x01 — media key.
    MediaKey,
    /// 0x02 — clear CPS unit key (the only kind that decrypts content on its
    /// own).
    SingleUnit,
    /// 0x03 — AACS 2.0 / UHD indexed table.
    Aacs2Indexed,
    /// 0x04 — bookkeeping container, not a key.
    Container,
    /// 0x80 — 32-byte blob, not a key.
    Blob32,
    /// 0x81 — VUK in the alternate context slot.
    VukAltSlot,
    /// 0x83 — 544-byte blob, not a key.
    Blob544,
    /// 0x84 — VUK alias.
    VukAlias,
    /// A type this build does not name, preserved exactly as read.
    Other(String),
}

impl HkdKeyKind {
    pub const ALL: &'static [HkdKeyKind] = &[
        HkdKeyKind::Vuk,
        HkdKeyKind::MediaKey,
        HkdKeyKind::SingleUnit,
        HkdKeyKind::Aacs2Indexed,
        HkdKeyKind::Container,
        HkdKeyKind::Blob32,
        HkdKeyKind::VukAltSlot,
        HkdKeyKind::Blob544,
        HkdKeyKind::VukAlias,
    ];

    pub fn as_str(&self) -> &str {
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
            Self::Other(s) => s,
        }
    }

    /// Parse the name `ldb_hkd` writes. Never fails: an unrecognised name is
    /// [`HkdKeyKind::Other`], which is the only lossless answer.
    pub fn parse(s: &str) -> Self {
        match s {
            "vuk" => Self::Vuk,
            "media_key" => Self::MediaKey,
            "single_unit" => Self::SingleUnit,
            "aacs2_indexed" => Self::Aacs2Indexed,
            "container" => Self::Container,
            "blob32" => Self::Blob32,
            "vuk_alt_slot" => Self::VukAltSlot,
            "blob544" => Self::Blob544,
            "vuk_alias" => Self::VukAlias,
            other => Self::Other(other.to_string()),
        }
    }

    /// Only a clear type-0x02 payload is a CPS unit key.
    pub fn is_unit_key(&self) -> bool {
        matches!(self, Self::SingleUnit)
    }

    /// Does this kind carry a usable key value at all? Blobs and containers
    /// are cached payloads, not secrets. Used by the metadata export so a
    /// count of "keys" does not include them.
    pub fn is_key(&self) -> bool {
        matches!(
            self,
            Self::Vuk
                | Self::MediaKey
                | Self::SingleUnit
                | Self::Aacs2Indexed
                | Self::VukAltSlot
                | Self::VukAlias
        )
    }
}

impl fmt::Display for HkdKeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for HkdKeyKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HkdKeyKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(d)?))
    }
}

/// How an HKD row was recovered.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub enum HkdSource {
    /// The record's payload sat in the tar unencrypted (type 0x02).
    #[default]
    Clear,
    /// Opened by MakeMKV's own key engine from a warm core, to a plaintext
    /// key. (The engine's bare `decode_record` output is `EngineEncoded`.)
    Engine,
    /// Opened by the offline whitebox lookup table, to a plaintext key.
    Lookup,
    /// The engine's internal `W` for a protected record, after the lane mask
    /// was undone. **Not a plaintext key**: `W` still carries the engine's
    /// per-process encoding, which only cancels when the CPS-unit-key step is
    /// run in the same warm machine. Measured on the author's store: 20,207
    /// schema-3 `@lookup` rows, zero of them present in a 185k-disc keydb.
    EngineEncoded,
    /// The lookup table's `unmask` column. The same caveat as
    /// [`HkdSource::EngineEncoded`]: preserved as evidence, never offered as a
    /// key.
    LookupEncoded,
    /// A source token this build does not name, preserved verbatim.
    Other(String),
}

impl HkdSource {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Clear => "clear",
            Self::Engine => "engine",
            Self::Lookup => "lookup",
            Self::EngineEncoded => "engine-encoded",
            Self::LookupEncoded => "lookup-encoded",
            Self::Other(s) => s,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "clear" => Self::Clear,
            "engine" => Self::Engine,
            "lookup" => Self::Lookup,
            "engine-encoded" => Self::EngineEncoded,
            "lookup-encoded" => Self::LookupEncoded,
            other => Self::Other(other.to_string()),
        }
    }

    pub fn is_clear(&self) -> bool {
        matches!(self, Self::Clear)
    }

    /// A value the engine encoded for its own process, not a key.
    pub fn is_encoded(&self) -> bool {
        matches!(self, Self::EngineEncoded | Self::LookupEncoded)
    }
}

impl fmt::Display for HkdSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for HkdSource {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HkdSource {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(d)?))
    }
}

fn default_kind() -> HkdKeyKind {
    HkdKeyKind::Other("unknown".into())
}

/// One key (or cached payload) recovered from MakeMKV's HKD cache.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HkdKey {
    /// Lowercase hex. 16 bytes for a key, 32/544 for a blob record.
    pub key: String,
    #[serde(default = "default_kind")]
    pub kind: HkdKeyKind,
    /// How it was opened. Defaults to `clear` because that is what a schema-3
    /// row without a suffix meant, and because it is the only source that
    /// needs no external engine.
    #[serde(default, skip_serializing_if = "HkdSource::is_clear")]
    pub source: HkdSource,
    /// The tar member the record sat in (`hkd_000000b5.bin`). Empty for a
    /// record that was addressed by selector rather than by member.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub member: String,
    /// The 24-bit record address. Present for engine/lookup rows: it is how a
    /// second decode recognises the same record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<u32>,
    /// The preserved ciphertext the row was decoded from, lowercase hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_seen: String,
}

impl HkdKey {
    /// A clear type-0x02 CPS unit key, located in a tar member.
    pub fn clear_unit(
        key: impl Into<String>,
        member: impl Into<String>,
        at: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into().to_ascii_lowercase(),
            kind: HkdKeyKind::SingleUnit,
            source: HkdSource::Clear,
            member: member.into(),
            selector: None,
            ciphertext: None,
            first_seen: at.into(),
        }
    }

    /// A protected record that an engine or lookup table opened. `key` is the
    /// decoded value, whose meaning is `kind`; it is NOT a clear unit key
    /// unless `kind` says so.
    pub fn decoded(
        key: impl Into<String>,
        kind: HkdKeyKind,
        source: HkdSource,
        selector: u32,
        ciphertext: impl Into<String>,
        at: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into().to_ascii_lowercase(),
            kind,
            source,
            member: String::new(),
            selector: Some(selector & 0x00FF_FFFF),
            ciphertext: Some(ciphertext.into().to_ascii_lowercase()),
            first_seen: at.into(),
        }
    }

    /// The stable identity a second harvest deduplicates on.
    ///
    /// * A clear record is identified by its **key value** — the same key in
    ///   three pressings' members is one fact, and the first member that
    ///   carried it is the handle.
    /// * A decoded protected record is identified by its **address** —
    ///   `(selector, ciphertext)` — because two different records may legitimately
    ///   decode to the same value, and re-filing the same record under a
    ///   different opener would be storing one fact twice.
    pub fn dedup_key(&self) -> String {
        if self.source.is_clear() {
            return format!("key:{}", self.key.to_ascii_lowercase());
        }
        match (self.selector, self.ciphertext.as_deref()) {
            (Some(sel), Some(ct)) => format!(
                "record:{:06x}:{}",
                sel & 0x00FF_FFFF,
                ct.to_ascii_lowercase()
            ),
            // A row written by a schema-3 build always carried one of the two
            // provenance forms, so this branch is for a hand-edited row. It
            // still must not collide with a different record, so the key and
            // kind are included.
            _ => format!(
                "{}:{}:{}",
                self.source.as_str(),
                self.kind,
                self.key.to_ascii_lowercase()
            ),
        }
    }

    /// Fill in what a later sighting knows and this row does not.
    ///
    /// Returns whether anything changed. A value already held is never
    /// replaced: the first sighting is the one that was measured.
    pub fn fill_from(&mut self, other: &HkdKey) -> bool {
        let mut changed = false;
        if self.member.is_empty() && !other.member.is_empty() {
            self.member = other.member.clone();
            changed = true;
        }
        if self.selector.is_none() && other.selector.is_some() {
            self.selector = other.selector;
            changed = true;
        }
        if self.ciphertext.is_none() && other.ciphertext.is_some() {
            self.ciphertext = other.ciphertext.clone();
            changed = true;
        }
        if self.first_seen.is_empty() && !other.first_seen.is_empty() {
            self.first_seen = other.first_seen.clone();
            changed = true;
        }
        changed
    }

    /// A value that can be offered to a caller as a key: clear or genuinely
    /// decoded, of a key-bearing kind, and not an engine-internal encoding.
    pub fn is_usable_key(&self) -> bool {
        !self.source.is_encoded()
            && !matches!(self.source, HkdSource::Other(_))
            && self.kind.is_key()
    }

    /// Every field-level problem in this row. Used by the store's `verify`.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        let hex_ok = |s: &str, bytes: usize| {
            s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
        };
        let expected = match self.kind {
            HkdKeyKind::Blob32 => Some(32usize),
            HkdKeyKind::Blob544 => Some(544),
            _ if self.kind.is_key() => Some(16),
            // `container` and an unknown kind carry a payload this build does
            // not interpret; any of the three shapes is preserved.
            _ => None,
        };
        let len_ok = match expected {
            Some(n) => hex_ok(&self.key, n),
            None => hex_ok(&self.key, 16) || hex_ok(&self.key, 32) || hex_ok(&self.key, 544),
        };
        if !len_ok {
            out.push(match expected {
                Some(n) => format!(
                    "key `{}` is not {n} bytes of hex for kind `{}`",
                    self.key.chars().take(16).collect::<String>(),
                    self.kind
                ),
                None => format!(
                    "key `{}` is neither 16, 32 nor 544 bytes of hex",
                    self.key.chars().take(16).collect::<String>()
                ),
            });
        }
        if let Some(ct) = &self.ciphertext {
            if ct.len() != 32 || !ct.bytes().all(|b| b.is_ascii_hexdigit()) {
                out.push(format!(
                    "ciphertext `{}` is not 16 bytes of hex",
                    ct.chars().take(16).collect::<String>()
                ));
            }
        }
        if let Some(sel) = self.selector {
            if sel > 0x00FF_FFFF {
                out.push(format!("selector {sel:#x} is wider than 24 bits"));
            }
        }
        match (&self.source, &self.kind) {
            (HkdSource::Clear, HkdKeyKind::SingleUnit) => {}
            // An unknown type is preserved verbatim; `verify` reports it as a
            // warning, not as a mislabel.
            (HkdSource::Clear, HkdKeyKind::Other(_)) => {}
            (HkdSource::Clear, other) => out.push(format!(
                "source `clear` filed under kind `{other}`: a payload that sat unencrypted is a type-0x02 unit key, not a decoded record"
            )),
            (HkdSource::Engine | HkdSource::Lookup, HkdKeyKind::SingleUnit) => out.push(
                "kind `single_unit` from a decoded source: that value is a decoded record, not a clear unit key".into(),
            ),
            (HkdSource::EngineEncoded | HkdSource::LookupEncoded, HkdKeyKind::SingleUnit) => out.push(
                "kind `single_unit` from an encoded source: an engine-internal value is not a clear unit key".into(),
            ),
            _ => {}
        }
        if !self.source.is_clear() && (self.selector.is_none() || self.ciphertext.is_none()) {
            out.push("a decoded record must carry its selector and ciphertext".into());
        }
        out
    }

    /// Split the schema-3 spelling `kind@source` and the member token
    /// `source:<selector>/<ciphertext>` into the typed fields.
    ///
    /// Returns the base kind and the source, if a suffix was present.
    pub(crate) fn split_legacy(kind: &str) -> (&str, Option<HkdSource>) {
        match kind.rsplit_once('@') {
            // Schema 3 called these "engine" and "lookup", implying a decoded
            // key. They are the engine's encoded `W`: measured against the
            // author's 185k-row catalogue, not one of the 20,207 values is a
            // key. The migration renames them rather than silently keeping a
            // claim the data does not support.
            Some((base, "engine")) => (base, Some(HkdSource::EngineEncoded)),
            Some((base, "lookup")) => (base, Some(HkdSource::LookupEncoded)),
            _ => (kind, None),
        }
    }

    /// Parse `engine:0af3c1/<ciphertext>` / `lookup:0af3c1/<ciphertext>`.
    pub(crate) fn split_member(member: &str) -> (HkdSource, Option<u32>, Option<String>) {
        for (token, source) in [
            ("engine:", HkdSource::EngineEncoded),
            ("lookup:", HkdSource::LookupEncoded),
        ] {
            let Some(rest) = member.strip_prefix(token) else {
                continue;
            };
            let Some((sel, ct)) = rest.split_once('/') else {
                return (source, None, None);
            };
            let selector = u32::from_str_radix(sel.trim_start_matches("0x"), 16).ok();
            return (source, selector, Some(ct.to_ascii_lowercase()));
        }
        (HkdSource::Clear, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_kind_and_member_split_into_typed_fields() {
        let (base, source) = HkdKey::split_legacy("vuk@lookup");
        assert_eq!(base, "vuk");
        assert_eq!(source, Some(HkdSource::LookupEncoded));
        assert_eq!(HkdKey::split_legacy("single_unit"), ("single_unit", None));

        let (source, sel, ct) = HkdKey::split_member("lookup:c2a820/9ab4");
        assert_eq!(source, HkdSource::LookupEncoded);
        assert_eq!(sel, Some(0xc2a820));
        assert_eq!(ct.as_deref(), Some("9ab4"));
        assert_eq!(
            HkdKey::split_member("hkd_000000b5.bin"),
            (HkdSource::Clear, None, None)
        );
    }

    #[test]
    fn a_clear_key_and_a_decoded_record_are_different_claims() {
        let clear = HkdKey::clear_unit(
            "00112233445566778899aabbccddeeff",
            "hkd_1.bin",
            "2026-01-01T00:00:00Z",
        );
        let vuk = HkdKey::decoded(
            "00112233445566778899aabbccddeeff",
            HkdKeyKind::Vuk,
            HkdSource::Engine,
            0xc2a820,
            "00".repeat(16),
            "2026-01-01T00:00:00Z",
        );
        assert_ne!(
            clear.dedup_key(),
            vuk.dedup_key(),
            "same value, different record"
        );
        assert!(clear.problems().is_empty());
        assert!(vuk.problems().is_empty());

        // The schema-3 mislabel, now expressible and caught.
        let mut mislabelled = clear.clone();
        mislabelled.source = HkdSource::Engine;
        assert!(mislabelled
            .problems()
            .iter()
            .any(|p| p.contains("decoded record")));
    }
}
