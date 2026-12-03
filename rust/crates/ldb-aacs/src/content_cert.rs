//! The AACS Content Certificate (`/AACS/Content000.cer`) header.
//!
//! The whole certificate is a signature chain; the port only needs the
//! header's decision bits, and reads them the way makemkvcon 1.18.4 does
//! (`sub_5afb90`, kuna 233496-233560) — byte-identical to libaacs
//! `content_cert.c::cc_parse`:
//!
//! - byte 0: record type — `0x00` = AACS 1.x format (40-byte signature),
//!   `0x10` = AACS 2.0 format (64-byte signature); anything else is a
//!   mis-parse, not a certificate.
//! - byte 1, bit 7: **`bus_encryption_enabled_flag`** — the disc-side trigger
//!   for bus decryption. When set, the drive encrypts read sectors with the
//!   read data key (per 6144-byte unit, `ake::decrypt_bus_unit`), and a
//!   correct key looks exactly like a wrong key until the layer is peeled.
//! - byte 1, bits 6-5: a version nibble, read only for type `0x10`.
//! - bytes 12-13: `num_digests` (BE16).
//! - bytes 24-25: `length_format_specific` (BE16).
//!
//! The layout is verified against three real certificates: the data length
//! `26 + length_format_specific + 8*num_digests` plus the format's signature
//! size reproduces the file size exactly — IDAHO (224 B, 12 digests),
//! RESURRECTION (152 B, 3), ALIEN (544 B, 40, AACS 2.0 envelope). The size
//! check is kept: a certificate that fails it is a mis-parse.

use crate::AacsError;

/// Signature size per format: 40 B for AACS 1.x, 64 B for AACS 2.0.
fn signature_len(record_type: u8) -> usize {
    if record_type == 0x10 {
        64
    } else {
        40
    }
}

/// The header fields the ladder decisions need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentCert {
    /// Byte 0: `0x00` (AACS 1.x) or `0x10` (AACS 2.0).
    pub record_type: u8,
    /// Byte 1, bit 7 — the bus-encryption trigger.
    pub bus_encryption_enabled: bool,
    /// Byte 1, bits 6-5; only meaningful for the AACS 2.0 format.
    pub version_nibble: Option<u8>,
    /// Bytes 12-13 (BE16): the number of 8-byte digest entries.
    pub num_digests: u16,
    /// Bytes 24-25 (BE16): the format-specific block's length.
    pub length_format_specific: u16,
}

impl ContentCert {
    /// Parse the header and check it against the file's own size. The size
    /// check is not defensive: a wrong layout reproduces a wrong signature
    /// length, and all three measured certificates pin it exactly.
    pub fn parse(bytes: &[u8]) -> Result<Self, AacsError> {
        if bytes.len() < 0x44 {
            return Err(AacsError::Structure(format!(
                "content certificate shorter than its header: {} B",
                bytes.len()
            )));
        }
        let record_type = bytes[0];
        if record_type != 0x00 && record_type != 0x10 {
            return Err(AacsError::Structure(format!(
                "content certificate record type 0x{record_type:02X} is neither \
                 0x00 (AACS 1.x) nor 0x10 (AACS 2.0)"
            )));
        }
        let cc = Self {
            record_type,
            bus_encryption_enabled: bytes[1] & 0x80 != 0,
            version_nibble: (record_type == 0x10).then_some((bytes[1] >> 5) & 3),
            num_digests: u16::from_be_bytes([bytes[12], bytes[13]]),
            length_format_specific: u16::from_be_bytes([bytes[24], bytes[25]]),
        };
        let data_len = 26 + cc.length_format_specific as usize + 8 * cc.num_digests as usize;
        let want = data_len + signature_len(record_type);
        if bytes.len() != want {
            return Err(AacsError::Structure(format!(
                "content certificate size {} B does not match its own header \
                 (26 + {lfs} + 8*{nd} + {sig} signature = {want} B)",
                bytes.len(),
                lfs = cc.length_format_specific,
                nd = cc.num_digests,
                sig = signature_len(record_type),
            )));
        }
        Ok(cc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full certificate body with the given header, zeros elsewhere, sized
    /// so the parser's own arithmetic accepts it.
    fn cert(record_type: u8, byte1: u8, digests: u16, lfs: u16) -> Vec<u8> {
        let data_len = 26 + lfs as usize + 8 * digests as usize;
        let mut bytes = vec![0u8; data_len + signature_len(record_type)];
        bytes[0] = record_type;
        bytes[1] = byte1;
        bytes[12..14].copy_from_slice(&digests.to_be_bytes());
        bytes[24..26].copy_from_slice(&lfs.to_be_bytes());
        bytes
    }

    /// ALIEN's committed cert header (type 0x10 = AACS 2.0), read from the
    /// dump during the 2026-11-04 audit; the flag bit is the whole point.
    const ALIEN_HEAD: [u8; 16] = [
        0x10, 0x80, 0x00, 0x06, 0xf7, 0x27, 0x03, 0x00, 0x00, 0x02, 0x6b, 0x33, 0x00, 0x28, 0x07,
        0x28,
    ];

    #[test]
    fn an_aacs2_certificate_with_the_flag_set_parses() {
        let mut bytes = cert(0x10, 0x80, 40, 134);
        bytes[..16].copy_from_slice(&ALIEN_HEAD);
        let cc = ContentCert::parse(&bytes).unwrap();
        assert_eq!(cc.record_type, 0x10);
        assert!(cc.bus_encryption_enabled, "ALIEN is a bus-encrypted disc");
        assert_eq!(cc.version_nibble, Some(0));
        assert_eq!(cc.num_digests, 40);
        assert_eq!(cc.length_format_specific, 134);
    }

    #[test]
    fn the_header_arithmetic_reproduces_the_real_file_sizes() {
        // IDAHO 224 B / RESURRECTION 152 B (AACS 1.x, 40-B signature) and
        // ALIEN 544 B (AACS 2.0, 64-B signature) — the layout above was solved
        // from exactly these three, so the sizes must come back out.
        assert_eq!(cert(0x00, 0x00, 12, 62).len(), 224);
        assert_eq!(cert(0x00, 0x00, 3, 62).len(), 152);
        assert_eq!(cert(0x10, 0x80, 40, 134).len(), 544);
    }

    #[test]
    fn an_aacs1_shaped_certificate_reads_the_same_flag_bit() {
        let cc = ContentCert::parse(&cert(0x00, 0x7f, 3, 62)).unwrap();
        assert_eq!(cc.record_type, 0x00);
        assert!(!cc.bus_encryption_enabled);
        assert_eq!(cc.version_nibble, None, "the nibble is 0x10-only");
    }

    #[test]
    fn an_unknown_record_type_is_a_mis_parse_not_a_certificate() {
        assert!(ContentCert::parse(&cert(0x11, 0x00, 3, 62)).is_err());
    }

    #[test]
    fn a_truncated_certificate_is_refused() {
        assert!(ContentCert::parse(&[0x10, 0x80]).is_err());
    }

    #[test]
    fn a_size_that_contradicts_the_header_is_refused() {
        let mut bytes = cert(0x00, 0x00, 3, 62);
        bytes.pop(); // one byte short of what the header demands
        assert!(ContentCert::parse(&bytes).is_err());
    }
}
