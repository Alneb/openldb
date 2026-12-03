//! Structural verification of the key store.
//!
//! `store_complete` answers "are the files there?" cheaply enough to run before
//! every command. This answers the different question "does what is in them
//! make sense?", which costs a full parse and therefore belongs to an explicit
//! `verify` verb and to tests.
//!
//! Every check names the record and the field it looked at, because a report
//! that says "invalid store" cannot be acted on and is indistinguishable from a
//! tool that guessed.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::{DiscRecord, Keystore, Source, SCHEMA};

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// The store is internally inconsistent; a reader may still salvage data,
    /// but something is wrong with the file.
    Error,
    /// Suspicious, preserved rather than repaired: an unknown kind, a
    /// non-canonical timestamp, a row that carries no key.
    Warning,
}

/// One thing the verifier looked at and did not like.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// Where, in the document: a disc id, a drive key, an HKD dedup key.
    pub at: String,
    pub what: String,
}

impl Finding {
    pub fn error(at: impl Into<String>, what: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            at: at.into(),
            what: what.into(),
        }
    }
    pub fn warning(at: impl Into<String>, what: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            at: at.into(),
            what: what.into(),
        }
    }
}

/// What a verification looked at, so a pass cannot be mistaken for "checked
/// nothing".
#[derive(Clone, Debug, Default, Serialize)]
pub struct StoreVerify {
    pub schema: String,
    pub discs: usize,
    pub drives: usize,
    pub hkd: usize,
    pub sources: usize,
    pub findings: Vec<Finding>,
}

impl StoreVerify {
    pub fn ok(&self) -> bool {
        !self.findings.iter().any(|f| f.severity == Severity::Error)
    }
    pub fn errors(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }
    pub fn warnings(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
            .count()
    }
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// An ISO-8601 UTC stamp of the shape this crate writes. Anything else is a
/// warning, not an error: a v1 epoch value that the migration did not
/// recognise is preserved on purpose.
fn is_stamp(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && s[..4].bytes().all(|c| c.is_ascii_digit())
}

fn disc_problems(id: &str, rec: &DiscRecord) -> Vec<String> {
    let mut out = Vec::new();
    if !is_hex(id, 20) {
        out.push(format!("disc id `{id}` is not 20 bytes of hex"));
    }
    for (name, val, bytes) in [
        ("volume id", rec.vid.as_deref(), 16),
        ("media key", rec.media_key.as_deref(), 16),
        ("VUK", rec.vuk.as_deref(), 16),
    ] {
        if let Some(v) = val {
            if !is_hex(v, bytes) {
                out.push(format!(
                    "{name} `{}` is not {bytes} bytes of hex",
                    v.chars().take(16).collect::<String>()
                ));
            }
        }
    }
    for (i, k) in rec.unit_keys.iter().enumerate() {
        if !is_hex(k, 16) {
            out.push(format!(
                "unit key {i} `{}` is not 16 bytes of hex",
                k.chars().take(16).collect::<String>()
            ));
        }
    }
    for (i, k) in rec.enc_unit_keys.iter().enumerate() {
        if !is_hex(k, 16) {
            out.push(format!(
                "encUK {i} `{}` is not 16 bytes of hex",
                k.chars().take(16).collect::<String>()
            ));
        }
    }
    if let Some(h) = &rec.mkb_sha1 {
        if !is_hex(h, 20) {
            out.push(format!("mkb_sha1 `{h}` is not 20 bytes of hex"));
        }
    }
    if let Some(h) = &rec.hkd_selector {
        if !is_hex(h, 3) {
            out.push(format!("hkd_selector `{h}` is not 3 bytes of hex"));
        }
    }
    if let Some(g) = rec.generation {
        if g != 1 && g != 2 {
            out.push(format!("generation {g} is neither 1 nor 2"));
        }
    }
    if rec.validated == Some(true) {
        out.push(
            "validated is true: a catalogue only ever says a row is doubtful, and a measurement belongs in `verified`"
                .into(),
        );
    }
    if rec.verified.is_some() && rec.vuk.is_none() && rec.unit_keys.is_empty() {
        out.push("verified is set but the row holds no key it could have measured".into());
    }
    for (name, ts) in [
        ("first_seen", &rec.first_seen),
        ("last_seen", &rec.last_seen),
    ] {
        if !is_stamp(ts) {
            out.push(format!("{name} `{ts}` is neither ISO-8601 UTC nor empty"));
        }
    }
    if !rec.last_seen.is_empty() && rec.last_seen == rec.first_seen {
        out.push("last_seen repeats first_seen instead of being elided".into());
    }
    out
}

fn source_problems(pos: usize, s: &Source, known: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    if s.path.is_empty() {
        out.push(format!("source {pos} has no path"));
    }
    if !is_hex(&s.sha256, 32) {
        out.push(format!("source {pos} sha256 is not 32 bytes of hex"));
    }
    if !is_stamp(&s.imported) {
        out.push(format!(
            "source {pos} imported `{}` is neither ISO-8601 UTC nor empty",
            s.imported
        ));
    }
    if !s.parsed_by.is_empty() && !known.contains(&s.parsed_by) {
        out.push(format!(
            "source {pos} was parsed by `{}`, which is not a schema this build knows; re-import it",
            s.parsed_by
        ));
    }
    out
}

impl Keystore {
    /// Check every record this build knows how to read.
    ///
    /// Unknown kinds and legacy timestamps are **warnings**: the migration
    /// keeps them, and a verification that refused them would turn preserved
    /// data into an error. Structural impossibilities (a disc id that is not a
    /// disc id, two HKD rows for one record, a `source` index past the end of
    /// the list) are errors.
    pub fn verify(&self) -> StoreVerify {
        let mut report = StoreVerify {
            schema: self.schema.clone(),
            discs: self.discs.len(),
            drives: self.drives.len(),
            hkd: self.hkd.len(),
            sources: self.sources.len(),
            findings: Vec::new(),
        };
        if self.schema != SCHEMA {
            report.findings.push(Finding::error(
                "schema",
                format!(
                    "document says `{}`, this build writes `{SCHEMA}`",
                    self.schema
                ),
            ));
        }
        if self.what_this_is.is_empty() {
            report
                .findings
                .push(Finding::warning("what_this_is", "empty self-description"));
        }

        let known: BTreeSet<String> = crate::READABLE_SCHEMAS
            .iter()
            .map(|s| s.to_string())
            .collect();
        for (pos, s) in self.sources.iter().enumerate() {
            for what in source_problems(pos, s, &known) {
                report
                    .findings
                    .push(Finding::error(format!("sources[{pos}]"), what));
            }
        }

        for (id, rec) in &self.discs {
            for what in disc_problems(id, rec) {
                // Timestamp fallbacks are warnings; hex/length problems are
                // errors. They arrive as prose, so classify by phrase.
                let warn = what.contains("ISO-8601") || what.contains("elided");
                let f = if warn {
                    Finding::warning(id, what)
                } else {
                    Finding::error(id, what)
                };
                report.findings.push(f);
            }
            if let Some(idx) = rec.source {
                if idx >= self.sources.len() {
                    report.findings.push(Finding::error(
                        id,
                        format!(
                            "source index {idx} is past the {} known source(s)",
                            self.sources.len()
                        ),
                    ));
                }
            }
            if rec.vuk.is_none() && rec.unit_keys.is_empty() && rec.mkb_sha1.is_none() {
                report.findings.push(Finding::warning(
                    id,
                    "row holds no key and names no MKB: it can be matched but cannot be used",
                ));
            }
        }

        for (key, drive) in &self.drives {
            if drive.inquiry.is_empty() {
                report
                    .findings
                    .push(Finding::error(key, "drive has no INQUIRY identity"));
            }
            if !is_stamp(&drive.first_seen) || !is_stamp(&drive.last_seen) {
                report
                    .findings
                    .push(Finding::warning(key, "drive timestamp is not ISO-8601 UTC"));
            }
            for (i, r) in drive.vid_reads.iter().enumerate() {
                if !is_hex(&r.vid, 16) {
                    report.findings.push(Finding::error(
                        format!("{key}/vid_reads[{i}]"),
                        "video id is not 16 bytes of hex",
                    ));
                }
                if !is_stamp(&r.at) {
                    report.findings.push(Finding::warning(
                        format!("{key}/vid_reads[{i}]"),
                        "timestamp is not ISO-8601 UTC",
                    ));
                }
            }
        }

        let encoded = self.hkd.iter().filter(|k| k.source.is_encoded()).count();
        if encoded > 0 {
            report.findings.push(Finding::warning(
                "hkd",
                format!(
                    "{encoded} value(s) are engine-internal encodings preserved as evidence, not keys; they are excluded from clear_unit_keys() and never offered as keys"
                ),
            ));
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut sorted = true;
        let mut previous: Option<String> = None;
        for (i, k) in self.hkd.iter().enumerate() {
            for what in k.problems() {
                report
                    .findings
                    .push(Finding::error(format!("hkd[{i}] {}", k.dedup_key()), what));
            }
            if let crate::HkdKeyKind::Other(name) = &k.kind {
                report.findings.push(Finding::warning(
                    format!("hkd[{i}]"),
                    format!("kind `{name}` is not named by this build; preserved verbatim"),
                ));
            }
            if !is_stamp(&k.first_seen) {
                report.findings.push(Finding::warning(
                    format!("hkd[{i}] {}", k.dedup_key()),
                    "first_seen is not ISO-8601 UTC",
                ));
            }
            let key = k.dedup_key();
            if !seen.insert(key.clone()) {
                report.findings.push(Finding::error(
                    format!("hkd[{i}]"),
                    format!("duplicate record `{key}`: one fact filed twice"),
                ));
            }
            if let Some(prev) = &previous {
                if prev > &key {
                    sorted = false;
                }
            }
            previous = Some(key);
        }
        if !sorted {
            report.findings.push(Finding::warning(
                "hkd",
                "rows are not sorted by dedup key; a rewrite will reorder them",
            ));
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hkd::{HkdKey, HkdKeyKind, HkdSource};

    fn store() -> Keystore {
        Keystore::default()
    }

    #[test]
    fn a_clean_store_passes_and_a_bad_disc_id_fails() {
        let mut s = store();
        s.discs.insert(
            "aabbccddeeff00112233445566778899aabbccdd".into(),
            DiscRecord {
                title: "OK".into(),
                vuk: Some("00112233445566778899aabbccddeeff".into()),
                first_seen: "2026-01-01T00:00:00Z".into(),
                ..Default::default()
            },
        );
        let report = s.verify();
        assert!(report.ok(), "{:?}", report.findings);

        s.discs.insert("not-a-disc".into(), DiscRecord::default());
        let report = s.verify();
        assert!(!report.ok());
        assert!(report
            .findings
            .iter()
            .any(|f| f.what.contains("20 bytes of hex")));
    }

    #[test]
    fn a_repeated_hkd_record_is_an_error_not_a_second_fact() {
        let mut s = store();
        let k = HkdKey::decoded(
            "00112233445566778899aabbccddeeff",
            HkdKeyKind::Vuk,
            HkdSource::Lookup,
            0xc2a820,
            "11223344556677889900112233445566",
            "2026-01-01T00:00:00Z",
        );
        s.hkd.push(k.clone());
        s.hkd.push(k.clone());
        let report = s.verify();
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.what.contains("duplicate record")),
            "{:?}",
            report.findings
        );

        // The same VALUE from two different records is not a duplicate.
        s.hkd.pop();
        let mut other = k.clone();
        other.selector = Some(0xcc63e9);
        other.ciphertext = Some("aabbccddeeff00112233445566778899".into());
        s.hkd.push(other);
        assert!(s.verify().ok(), "{:?}", s.verify().findings);
    }

    #[test]
    fn the_schema3_engine_mislabel_is_a_finding() {
        let mut s = store();
        s.hkd.push(HkdKey {
            key: "00112233445566778899aabbccddeeff".into(),
            kind: HkdKeyKind::SingleUnit,
            source: HkdSource::Engine,
            member: String::new(),
            selector: Some(1),
            ciphertext: Some("ffeeddccbbaa99887766554433221100".into()),
            first_seen: "2026-01-01T00:00:00Z".into(),
        });
        let report = s.verify();
        assert!(report
            .findings
            .iter()
            .any(|f| f.what.contains("not a clear unit key")));
    }
}
