//! A drive made of nothing but its published identity.
//!
//! Ported from `evm1.py:1373-1487` (`DriveIdentity`, `SyntheticDrive`).
//!
//! # Why a drive can be simulated at all
//!
//! Everything the identification VM asks a drive for is **public**: the SCSI
//! INQUIRY any host issues at enumeration, one vendor READ BUFFER (mode 2, id
//! `0xF1`), and the MMC "Firmware Information" feature `0x010C`. None of it is a
//! secret held by the drive — which is the whole reason the per-drive records
//! can be reached without the hardware once the identity is known.
//!
//! # Why it refuses loudly
//!
//! `SyntheticDrive` answers exactly those three commands and refuses everything
//! else with `ret = -2` — the same answer a missing drive gives. A fabricated
//! answer to a command nobody has reverse-engineered would produce a
//! plausible-looking but **wrong** name salt, and a wrong salt addresses the
//! wrong records without ever looking like a failure.

use crate::{hex_spaced, Drive, ScsiRequest, ScsiResult, Transferred};

/// Everything the identification VM asks a drive for.
///
/// Field sizes are the ones the VM's own bounds imply; the `to_*` methods pad or
/// truncate rather than trusting the caller.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DriveIdentity {
    /// `INQUIRY[8:16]`
    pub vendor: Vec<u8>,
    /// `INQUIRY[16:32]`
    pub product: Vec<u8>,
    /// `INQUIRY[32:36]`
    pub revision: Vec<u8>,
    /// `INQUIRY[36:47]`. The VM requires `/` at `[39]` and `[42]` and eight
    /// spaces (or the literal `"PIONEER "`) at `[47:55]` — checked at image
    /// `0x89F0`.
    pub inquiry_date: Vec<u8>,
    /// `INQUIRY[47:55]`
    pub inquiry_tail: Vec<u8>,
    /// SCSI peripheral device type (`INQUIRY[0]`); `0x05` = CD/DVD.
    pub device_type: u8,
    /// Removable-medium bit (`INQUIRY[1]`, bit 7).
    pub removable: u8,
    /// ANSI version (`INQUIRY[2]`).
    pub ansi_version: u8,
    /// Response data format (`INQUIRY[3]`); `0x32` is SPC-3/SPC-4 style.
    pub response_format: u8,
    /// READ BUFFER mode 2, id `0xF1`, 48 B. `[16:32]` is the platform banner the
    /// salt quotes as four 4-char fields.
    pub readbuf_f1_banner: Vec<u8>,
    /// `[44:48]` must be four spaces or the VM emits `!badid` (image `0x8B30`).
    pub readbuf_f1_ok: Vec<u8>,
    /// GET CONFIGURATION feature `0x010C` payload: ASCII `CCYYMMDDhhmmss` + pad.
    ///
    /// **Only ever set when the drive actually returned feature `0x010C`.** A
    /// drive that does not implement it answers GET CONFIGURATION with whatever
    /// feature comes next, and folding *that* into the name would silently
    /// produce a wrong tag — observed on the real Pioneer BDR-UD04.
    pub firmware_info: Option<Vec<u8>>,

    // Verbatim responses, when we have them: a reconstructed response is a
    // *model* of a drive, a recorded one **is** the drive. When both exist the
    // raw bytes win, so a captured drive replays exactly -- including fields the
    // identification VM ignores today but might not tomorrow.
    /// Verbatim INQUIRY response from a capture, when one exists.
    pub raw_inquiry: Option<Vec<u8>>,
    /// Verbatim READ BUFFER mode 2 / id `0xF1` response.
    pub raw_readbuf_f1: Option<Vec<u8>>,
    /// Verbatim GET CONFIGURATION feature `0x010C` response.
    pub raw_getconf_010c: Option<Vec<u8>>,
}

impl Default for DriveIdentity {
    fn default() -> Self {
        Self {
            vendor: b"PIONEER ".to_vec(),
            product: b"BD-RW   BDR-UD04".to_vec(),
            revision: b"1.14".to_vec(),
            inquiry_date: b" 20/06/15  ".to_vec(),
            inquiry_tail: b"        ".to_vec(),
            device_type: 0x05,
            removable: 0x80,
            ansi_version: 0x00,
            response_format: 0x32,
            readbuf_f1_banner: b"SAT 8A10GENERAL ".to_vec(),
            readbuf_f1_ok: b"    ".to_vec(),
            firmware_info: None,
            raw_inquiry: None,
            raw_readbuf_f1: None,
            raw_getconf_010c: None,
        }
    }
}

impl DriveIdentity {
    /// Read an `identity.json` the way `libredrive.identity_from_json` does.
    ///
    /// # Why this is hand-written rather than a `Deserialize` derive
    ///
    /// The file mixes two encodings on purpose. The *text* fields are Latin-1
    /// -- every byte is one code point, which is Python's way of moving raw
    /// INQUIRY bytes through a `str` without loss, and it matters because those
    /// bytes include trailing spaces that are significant. The `raw_*` fields
    /// are **hex**, because they are verbatim captures. A derive would have to
    /// pick one, and picking either silently corrupts the other.
    ///
    /// Unknown keys are ignored and missing ones keep the default, so an
    /// identity written by a newer tool still loads.
    pub fn from_json(v: &serde_json::Value) -> Self {
        let mut id = Self::default();
        let text = |name: &str| -> Option<Vec<u8>> {
            v.get(name)?
                .as_str()
                .map(|s| s.chars().map(|c| c as u8).collect())
        };
        let hexed = |name: &str| -> Option<Vec<u8>> {
            let s = v.get(name)?.as_str()?;
            if s.is_empty() {
                return None;
            }
            crate::unhex(s).ok()
        };
        let num = |name: &str| -> Option<u8> { Some(v.get(name)?.as_u64()? as u8) };

        if let Some(x) = text("vendor") {
            id.vendor = x
        }
        if let Some(x) = text("product") {
            id.product = x
        }
        if let Some(x) = text("revision") {
            id.revision = x
        }
        if let Some(x) = text("inquiry_date") {
            id.inquiry_date = x
        }
        if let Some(x) = text("inquiry_tail") {
            id.inquiry_tail = x
        }
        if let Some(x) = text("readbuf_f1_banner") {
            id.readbuf_f1_banner = x
        }
        if let Some(x) = text("readbuf_f1_ok") {
            id.readbuf_f1_ok = x
        }
        id.firmware_info = text("firmware_info");
        // Verbatim captures, stored as hex, always WIN over the reconstructed
        // form: a reconstructed response is a model of a drive, a recorded one
        // is the drive -- including the fields the identification VM ignores
        // today but might not tomorrow.
        id.raw_inquiry = hexed("raw_inquiry");
        id.raw_readbuf_f1 = hexed("raw_readbuf_f1");
        id.raw_getconf_010c = hexed("raw_getconf_010c");
        if let Some(x) = num("device_type") {
            id.device_type = x
        }
        if let Some(x) = num("removable") {
            id.removable = x
        }
        if let Some(x) = num("ansi_version") {
            id.ansi_version = x
        }
        if let Some(x) = num("response_format") {
            id.response_format = x
        }
        id
    }
}

/// Pad with `fill` (or truncate) to exactly `n` bytes.
fn fit(src: &[u8], n: usize, fill: u8) -> Vec<u8> {
    let mut v = src.to_vec();
    v.resize(n, fill);
    v
}

impl DriveIdentity {
    /// Render an INQUIRY response of `n` bytes: the raw capture when present,
    /// otherwise the fields laid out at their standard offsets and space-padded.
    pub fn to_inquiry(&self, n: usize) -> Vec<u8> {
        if let Some(raw) = &self.raw_inquiry {
            return fit(&raw[..raw.len().min(n)], n, 0);
        }
        // Spaces, not zeros: the VM's field checks read ASCII, and a zero where
        // a space belongs fails them.
        let mut b = vec![b' '; n.max(96)];
        b[0] = self.device_type;
        b[1] = self.removable;
        b[2] = self.ansi_version;
        b[3] = self.response_format;
        b[4] = n.saturating_sub(5).min(255) as u8;
        b[5] = 0;
        b[6] = 0;
        b[7] = 0;
        b[8..16].copy_from_slice(&fit(&self.vendor, 8, b' '));
        b[16..32].copy_from_slice(&fit(&self.product, 16, b' '));
        b[32..36].copy_from_slice(&fit(&self.revision, 4, b' '));
        b[36..47].copy_from_slice(&fit(&self.inquiry_date, 11, b' '));
        b[47..55].copy_from_slice(&fit(&self.inquiry_tail, 8, b' '));
        b.truncate(n);
        b
    }

    /// Render the 48-byte READ BUFFER mode 2 / id `0xF1` answer: banner at
    /// `[16:32]`, the four-space tail at `[44:48]`. Raw capture wins.
    pub fn to_readbuf_f1(&self, n: usize) -> Vec<u8> {
        if let Some(raw) = &self.raw_readbuf_f1 {
            return fit(&raw[..raw.len().min(n)], n, 0);
        }
        let mut b = vec![0u8; n.max(48)];
        b[16..32].copy_from_slice(&fit(&self.readbuf_f1_banner, 16, b' '));
        b[44..48].copy_from_slice(&fit(&self.readbuf_f1_ok, 4, b' '));
        b.truncate(n);
        b
    }

    /// MMC-6 GET CONFIGURATION, RT=0, starting feature `0x010C`.
    ///
    /// `None` when this drive does not implement the feature — which is a fact
    /// about the drive, not a gap to fill in.
    pub fn to_getconf_010c(&self, n: usize) -> Option<Vec<u8>> {
        if let Some(raw) = &self.raw_getconf_010c {
            return Some(fit(&raw[..raw.len().min(n)], n, 0));
        }
        let info = self.firmware_info.as_ref()?;
        let mut b = Vec::with_capacity(n.max(28));
        b.extend_from_slice(&24u32.to_be_bytes()); // feature header: data length
        b.extend_from_slice(&0u16.to_be_bytes()); // reserved
        b.extend_from_slice(&0x0012u16.to_be_bytes()); // current profile
        b.extend_from_slice(&0x010Cu16.to_be_bytes()); // feature code
        b.push(0x03); // version|persistent|current
        b.push(0x10); // additional length
        b.extend_from_slice(&fit(info, 16, b' '));
        Some(fit(&b, n, 0))
    }
}

/// A drive that exists only as its identity. Answers three commands; refuses
/// everything else the way a missing drive does.
pub struct SyntheticDrive {
    /// The identity every answer is derived from.
    pub identity: DriveIdentity,
}

impl SyntheticDrive {
    /// Wrap an identity as a backend. Nothing else is needed: the three
    /// commands the identification VM asks are all functions of these fields.
    pub fn new(identity: DriveIdentity) -> Self {
        Self { identity }
    }
}

impl Drive for SyntheticDrive {
    fn name(&self) -> String {
        "synthetic".into()
    }
    /// **Not real**, and that answer is load-bearing: every confirmation prompt
    /// and every "did this touch hardware?" decision keys off it.
    fn is_real(&self) -> bool {
        false
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        let cdb = &req.cdb;
        let op = cdb.first().copied().unwrap_or(0xFF);
        let n = req.data_in_len;
        if op == 0x12 {
            let data = self.identity.to_inquiry(n);
            let len = data.len();
            return ScsiResult::new(
                0,
                0,
                data,
                Vec::new(),
                Transferred::In(len),
                "synthetic INQUIRY from the drive identity",
            );
        }
        if op == 0x3C && cdb.len() >= 3 && cdb[2] == 0xF1 {
            let data = self.identity.to_readbuf_f1(n);
            let len = data.len();
            return ScsiResult::new(
                0,
                0,
                data,
                Vec::new(),
                Transferred::In(len),
                "synthetic READ BUFFER mode 2, buffer id 0xF1",
            );
        }
        if op == 0x46 && cdb.len() >= 4 && cdb[2] == 0x01 && cdb[3] == 0x0C {
            return match self.identity.to_getconf_010c(n) {
                Some(data) => {
                    let len = data.len();
                    ScsiResult::new(
                        0,
                        0,
                        data,
                        Vec::new(),
                        Transferred::In(len),
                        "synthetic GET CONFIGURATION feature 0x010C",
                    )
                }
                None => ScsiResult::refused(
                    "firmware_info unknown for this identity, so feature 0x010C is \
                     not answered -- a drive that does not implement it returns the \
                     NEXT feature, and folding that into the name yields a wrong tag",
                ),
            };
        }
        ScsiResult::refused(format!(
            "no synthetic answer for CDB {} (needs the physical drive)",
            hex_spaced(cdb)
        ))
    }
}
