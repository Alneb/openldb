//! The `BlurayMetaXML` document the FindVUK community database accepts.
//!
//! Reverse-engineered from FindVUK.exe 1.83 (2026-02-01 build) and the
//! database's own design thread (Doom9 t=175194, nalor's sample):
//!
//! - The upload is a **raw-body POST** of the XML to `fv_upload.php`
//!   (the tool's INI `UploadUrl` default). Probed live: the test endpoint
//!   `fv_upload_null.php` echoes `php://input` after its success line, so the
//!   body *is* the document; multipart forms are accepted by neither side's
//!   tooling shape. An empty POST to the real endpoint is a silent 400.
//! - The element set below is the exact list of element/attribute names
//!   present as strings in FindVUK.exe (`FileType`, `DiscId`, `Date`,
//!   `VolumeId`, `MediaKey`, `VolumeUniqueKey`, `VolumeLabel`, `BDplus`,
//!   `BusEncryptionEnabled`, `MKBrev`, `MainPlaylist`, `UnitKeys`,
//!   `UnitKey`, `MetaTitles`, `MetaTitle`, `Language`).
//! - The database validates a submitted VUK by decrypting the *encrypted*
//!   unit keys with it (changelog 1.30+: "also include encrypted unit-keys in
//!   MetaXML uploaded to OnlineDB to check if an already existing VUK is
//!   correct"), so a contribution without VUK and unit keys is meta-only.
//!   This builder emits whichever of the two the record actually holds.

use std::fmt::Write as _;

/// One disc's contribution, in the tool's element order.
pub struct MetaXml {
    /// SHA1(/AACS/Unit_Key_RO.inf), 40 hex chars.
    pub disc_id: String,
    /// `Date` attribute of `DiscId`: the disc's release date when known.
    pub date: Option<String>,
    /// `I` value: the 128-bit Volume ID, hex.
    pub volume_id: Option<String>,
    /// `M` value: the 128-bit Media Key, hex.
    pub media_key: Option<String>,
    /// `V` value: the Volume Unique Key, hex.
    pub volume_unique_key: Option<String>,
    /// The disc label, XML-escaped on output.
    pub volume_label: Option<String>,
    /// Omitted unless known -- the tool carries it, guessing would lie.
    pub bus_encryption_enabled: Option<bool>,
    /// The MKB revision number, when the MKB stated one.
    pub mkb_rev: Option<u32>,
    /// The `MPLS` filename the main feature lives in, e.g. `00800.mpls`.
    pub main_playlist: Option<String>,
    /// Decrypted CPS unit keys, if the derivation proved them.
    pub unit_keys: Vec<String>,
    /// `(language, title)` pairs; the store's title is the volume label in
    /// its own language, which is what we actually know.
    pub meta_titles: Vec<(String, String)>,
}

impl MetaXml {
    /// Render the document exactly as the tool writes it: tab-indented,
    /// element order fixed, absent fields omitted rather than emitted empty.
    pub fn render(&self) -> String {
        let mut x = String::new();
        x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Bluray>\n");
        x.push_str("\t<FileType>BlurayMetaXML</FileType>\n");
        match &self.date {
            Some(d) => {
                let _ = writeln!(x, "\t<DiscId Date=\"{d}\">{}</DiscId>", self.disc_id);
            }
            None => {
                let _ = writeln!(x, "\t<DiscId>{}</DiscId>", self.disc_id);
            }
        }
        if let Some(v) = &self.volume_id {
            let _ = writeln!(x, "\t<VolumeId>{v}</VolumeId>");
        }
        if let Some(v) = &self.media_key {
            let _ = writeln!(x, "\t<MediaKey>{v}</MediaKey>");
        }
        if let Some(v) = &self.volume_unique_key {
            let _ = writeln!(x, "\t<VolumeUniqueKey>{v}</VolumeUniqueKey>");
        }
        if let Some(v) = &self.volume_label {
            let _ = writeln!(x, "\t<VolumeLabel>{}</VolumeLabel>", xml_text(v));
        }
        // `BDplus` is emitted by the tool only when it measured BD+ state;
        // we have no measurement, so the element stays absent.
        if let Some(b) = self.bus_encryption_enabled {
            let _ = writeln!(
                x,
                "\t<BusEncryptionEnabled>{}</BusEncryptionEnabled>",
                b as u8
            );
        }
        if let Some(r) = self.mkb_rev {
            let _ = writeln!(x, "\t<MKBrev>{r}</MKBrev>");
        }
        if let Some(p) = &self.main_playlist {
            let _ = writeln!(x, "\t<MainPlaylist>{}</MainPlaylist>", xml_text(p));
        }
        if !self.unit_keys.is_empty() {
            x.push_str("\t<UnitKeys>\n");
            for (i, k) in self.unit_keys.iter().enumerate() {
                let _ = writeln!(x, "\t\t<UnitKey Nr=\"{}\">{k}</UnitKey>", i + 1);
            }
            x.push_str("\t</UnitKeys>\n");
        }
        if !self.meta_titles.is_empty() {
            x.push_str("\t<MetaTitles>\n");
            for (lang, title) in &self.meta_titles {
                let _ = writeln!(
                    x,
                    "\t\t<MetaTitle Language=\"{lang}\">{}</MetaTitle>",
                    xml_text(title)
                );
            }
            x.push_str("\t</MetaTitles>\n");
        }
        x.push_str("</Bluray>\n");
        x
    }
}

/// The only characters XML forbids in text content; escape those, leave
/// everything else byte-for-byte (the tool does no more).
fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tool's own shape, in the element/attribute shape of the retail-BD
    /// sample discussed on the design thread. The identifiers and keys here are
    /// synthetic; the real ones are in the untracked vector fixture.
    #[test]
    fn renders_the_sample_shape() {
        let m = MetaXml {
            disc_id: "00112233445566778899aabbccddeeff00112233".into(),
            date: Some("2017-08-22".into()),
            volume_id: Some("a0b1c2d3e4f5061728394a5b6c7d8e9f".into()),
            media_key: Some("0112233445566778899aabbccddeeff0".into()),
            volume_unique_key: Some("1234567890abcdef1234567890abcdef".into()),
            volume_label: Some("War & the <Apes>".into()),
            bus_encryption_enabled: Some(true),
            mkb_rev: Some(50),
            main_playlist: Some("00800.mpls".into()),
            unit_keys: vec!["fedcba0987654321fedcba0987654321".into()],
            meta_titles: vec![("eng".into(), "War & the <Apes>".into())],
        };
        let x = m.render();
        assert!(x.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Bluray>\n"));
        assert!(x.contains(
            "<DiscId Date=\"2017-08-22\">00112233445566778899aabbccddeeff00112233</DiscId>"
        ));
        assert!(x.contains("<BusEncryptionEnabled>1</BusEncryptionEnabled>"));
        assert!(x.contains("<UnitKey Nr=\"1\">fedcba0987654321fedcba0987654321</UnitKey>"));
        assert!(x.contains("<MetaTitle Language=\"eng\">War &amp; the &lt;Apes&gt;</MetaTitle>"));
        assert!(x.ends_with("</Bluray>\n"));
        // Element order: FileType directly after Bluray, UnitKeys before
        // MetaTitles, as in the sample.
        let ft = x.find("<FileType>").unwrap();
        let di = x.find("<DiscId").unwrap();
        let uk = x.find("<UnitKeys>").unwrap();
        let mt = x.find("<MetaTitles>").unwrap();
        assert!(ft < di && di < uk && uk < mt);
    }

    #[test]
    fn omits_absent_fields() {
        let m = MetaXml {
            disc_id: "A".repeat(40),
            date: None,
            volume_id: None,
            media_key: None,
            volume_unique_key: None,
            volume_label: None,
            bus_encryption_enabled: None,
            mkb_rev: None,
            main_playlist: None,
            unit_keys: Vec::new(),
            meta_titles: Vec::new(),
        };
        let x = m.render();
        assert!(x.contains("<DiscId>AAAAAAAA"));
        assert!(!x.contains("<UnitKeys>"));
        assert!(!x.contains("Date="));
    }
}
