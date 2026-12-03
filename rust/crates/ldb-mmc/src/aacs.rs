//! **`REPORT KEY` / `SEND KEY` in the AACS key class** — the drive-host
//! authentication wire.
//!
//! Transport only, exactly like [`crate::key`] beside it: this puts bytes on the
//! bus and hands back what came off. Not one line of elliptic-curve arithmetic
//! lives here — that is `ldb-ec`, and the protocol that drives it is
//! `ldb_aacs::ake`. Splitting them is what lets the maths be tested with no
//! hardware and the commands be tested against a real drive.
//!
//! # The one byte that separates this from CSS
//!
//! `REPORT KEY`/`SEND KEY` carry a **key class** in CDB byte 7. CSS is class
//! `0x00`; **AACS is class `0x02`**. Everything else — the AGID in the top two
//! bits of byte 10, the 6-bit format below it, the big-endian allocation length
//! in bytes 8-9 — is shared. A CDB copied from the CSS path with byte 7 left at
//! zero asks a CSS question with an AACS format number, and the drive answers
//! `INVALID FIELD IN CDB`, which reads exactly like a drive that does not
//! support AACS at all. That is why the class is set in one place here rather
//! than by each caller.
//!
//! # Why the format carries its own length
//!
//! Each format has a fixed structure size the drive will reject if wrong, and
//! the sizes are not guessable from the format number: 116 for a certificate
//! exchange, 84 for a key point and signature, 36 for a Volume ID and its MAC.
//! [`AacsFormat`] pairs the code with the length so a copied CDB cannot drift.

use crate::{run, DiscError};
use ldb_scsi::Drive;

/// The AACS key class, CDB byte 7.
pub const KEY_CLASS_AACS: u8 = 0x02;

/// Which step of the AACS exchange a command is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AacsFormat {
    /// Ask for an authentication slot (report).
    Agid,
    /// The certificate exchange: our nonce + host certificate (send), or the
    /// drive's nonce + drive certificate (report).
    Challenge,
    /// The key exchange: our key point + signature (send), or the drive's
    /// (report).
    Key,
    /// The Volume ID and its MAC (READ DISC STRUCTURE format 0x80).
    VolumeId,
    /// The pre-recorded media serial number and its MAC (READ DISC STRUCTURE
    /// format 0x81).
    Pmsn,
    /// The read and write data keys, for bus encryption (READ DISC STRUCTURE
    /// format 0x84).
    DataKeys,
    /// Drop a slot so it can be reused (report, no data).
    InvalidateAgid,
}

impl AacsFormat {
    /// The format code.
    ///
    /// Six bits for the `REPORT KEY` exchange formats (CDB byte 10 bits 5-0);
    /// the **full 8-bit value** in CDB byte 7 for [`Self::is_disc_structure`]
    /// formats. The same enum carries both because they are steps of one
    /// protocol, but they are not the same field.
    pub fn code(self) -> u8 {
        match self {
            AacsFormat::Agid => 0x00,
            AacsFormat::Challenge => 0x01,
            AacsFormat::Key => 0x02,
            AacsFormat::VolumeId => 0x80,
            AacsFormat::Pmsn => 0x81,
            AacsFormat::DataKeys => 0x84,
            AacsFormat::InvalidateAgid => 0x3F,
        }
    }

    /// The structure size, header included.
    ///
    /// Every structure is a 4-byte header followed by the payload: 4 + 20 + 92
    /// for a certificate exchange, 4 + 40 + 40 for a key exchange, 4 + 16 + 16
    /// for an identifier and its MAC.
    pub fn length(self) -> usize {
        match self {
            AacsFormat::Agid => 8,
            AacsFormat::Challenge => 116,
            AacsFormat::Key => 84,
            AacsFormat::VolumeId | AacsFormat::Pmsn | AacsFormat::DataKeys => 36,
            AacsFormat::InvalidateAgid => 0,
        }
    }

    /// Does this format belong to a `READ DISC STRUCTURE` CDB?
    ///
    /// The split is not stylistic: `REPORT KEY` byte 10 gives the format six
    /// bits below the AGID, while these three AACS structures have an **8-bit**
    /// format in byte 7 and a different CDB layout. Sending 0x80 through the
    /// REPORT KEY builder sets the AGID bit and asks for format 0x00.
    pub fn is_disc_structure(self) -> bool {
        matches!(
            self,
            AacsFormat::VolumeId | AacsFormat::Pmsn | AacsFormat::DataKeys
        )
    }

    /// The format's short name, for logs and reports.
    pub fn name(self) -> &'static str {
        match self {
            AacsFormat::Agid => "AACS AGID",
            AacsFormat::Challenge => "AACS challenge",
            AacsFormat::Key => "AACS key",
            AacsFormat::VolumeId => "AACS volume id",
            AacsFormat::Pmsn => "AACS PMSN",
            AacsFormat::DataKeys => "AACS data keys",
            AacsFormat::InvalidateAgid => "AACS invalidate AGID",
        }
    }
}

/// The payload of a structure, without the 4-byte header.
///
/// A caller that sliced from 0 instead of 4 gets a nonce shifted by four bytes,
/// which fails as a signature mismatch several steps later — so the header is
/// stripped here, once.
fn payload(buf: &[u8]) -> &[u8] {
    if buf.len() > 4 {
        &buf[4..]
    } else {
        &[]
    }
}

/// `REPORT KEY` / `READ DISC STRUCTURE`, AACS key class. Returns the payload
/// with the header stripped.
///
/// The four exchange formats use `REPORT KEY` (0xA4); Volume ID, PMSN and the
/// data keys are 8-bit `READ DISC STRUCTURE` (0xAD) formats. Choosing here, from
/// the format itself, is what keeps a caller from having to know which opcode a
/// value belongs to.
pub fn report(drive: &mut dyn Drive, format: AacsFormat, agid: u8) -> Result<Vec<u8>, DiscError> {
    let cdb = if format.is_disc_structure() {
        crate::key::disc_structure_cdb(format.code(), agid, 0, 0, format.length() as u16)
    } else {
        crate::key::report_cdb(
            KEY_CLASS_AACS,
            format.code(),
            agid,
            format.length() as u16,
            0,
        )
    };
    let got = run(
        drive,
        &cdb,
        format.length(),
        &format!(
            "{} {}",
            if format.is_disc_structure() {
                "READ DISC STRUCTURE"
            } else {
                "REPORT KEY"
            },
            format.name()
        ),
    )?;
    Ok(payload(&got).to_vec())
}

/// `SEND KEY`, AACS key class. `body` goes after the 4-byte header.
///
/// Byte 1 of the header carries the length **minus two**, the same MMC quirk the
/// CSS path documents; getting it wrong invalidates the command in a way that
/// looks like a refusal. The structure and the failure reporting live in
/// `key::send_structure`, shared with the CSS path -- only the key
/// class differs.
pub fn send(
    drive: &mut dyn Drive,
    format: AacsFormat,
    agid: u8,
    body: &[u8],
) -> Result<(), DiscError> {
    crate::key::send_structure(
        drive,
        &format!("SEND KEY {}", format.name()),
        KEY_CLASS_AACS,
        format.code(),
        agid << 6,
        format.length(),
        body,
    )
}

/// Ask for an authentication slot.
///
/// The slot arrives in the top two bits of response byte 7, which is payload
/// byte 3 once [`report`] has stripped the 4-byte header (spec Table 4-7). A
/// short answer is an error, not "AGID 0": treating emptiness as slot zero
/// turns a refused AGID into a granted one.
pub fn agid(drive: &mut dyn Drive) -> Result<u8, DiscError> {
    let got = report(drive, AacsFormat::Agid, 0)?;
    let byte = *got.get(3).ok_or_else(|| {
        DiscError::short("REPORT KEY AGID", got.len() + 4, AacsFormat::Agid.length())
    })?;
    Ok(byte >> 6)
}

/// Release a slot. Failures are swallowed: this runs while cleaning up, and a
/// drive refusing to drop a slot it never granted must not replace a useful
/// error with a useless one.
pub fn invalidate_agid(drive: &mut dyn Drive, slot: u8) {
    let _ = report(drive, AacsFormat::InvalidateAgid, slot);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldb_scsi::{ScsiRequest, ScsiResult, Transferred};

    struct Recording {
        cdbs: Vec<Vec<u8>>,
    }

    impl Drive for Recording {
        fn name(&self) -> String {
            "recording".into()
        }
        fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
            self.cdbs.push(req.cdb.clone());
            ScsiResult::new(
                0,
                0,
                vec![0u8; req.data_in_len],
                Vec::new(),
                Transferred::In(req.data_in_len),
                "canned answer",
            )
        }
    }

    fn cdb_for(format: AacsFormat, agid: u8) -> Vec<u8> {
        let mut drive = Recording { cdbs: Vec::new() };
        let _ = report(&mut drive, format, agid);
        drive.cdbs.pop().expect("one command per report")
    }

    /// AGID is response byte 7 (payload byte 3). A short answer must be an
    /// error: the old code took the last byte of whatever arrived and returned
    /// 0, which reads as "the drive granted slot 0".
    #[test]
    fn a_short_agid_answer_is_an_error_not_slot_zero() {
        struct ShortAnswer;
        impl Drive for ShortAnswer {
            fn name(&self) -> String {
                "short".into()
            }
            fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
                let data = vec![0u8; req.data_in_len.min(6)];
                ScsiResult::new(0, 0, data, Vec::new(), Transferred::In(6), "short")
            }
        }
        let mut drive = ShortAnswer;
        assert!(agid(&mut drive).is_err());
    }

    /// Byte 3 of the payload (response byte 7) is the AGID field; the other
    /// bytes, including the last, must not be consulted.
    #[test]
    fn the_agid_comes_from_response_byte_seven() {
        struct SlotTwo;
        impl Drive for SlotTwo {
            fn name(&self) -> String {
                "slot-2".into()
            }
            fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
                ScsiResult::new(
                    0,
                    0,
                    vec![0, 6, 0, 0, 0, 0, 0, 2 << 6],
                    Vec::new(),
                    Transferred::In(8),
                    "agid 2",
                )
            }
        }
        let mut drive = SlotTwo;
        assert_eq!(agid(&mut drive).unwrap(), 2);
    }

    /// The three AACS structures above 0x7F are READ DISC STRUCTURE formats:
    /// the opcode is 0xAD and the full 8-bit format sits in **byte 7**. Sending
    /// them through REPORT KEY puts them in byte 10's six-bit field instead,
    /// where 0x80 sets the AGID bit and 0x04 changes the AGID -- a command that
    /// looks accepted and answers nothing. This pins opcode and width, not just
    /// the allocation length the old test checked.
    #[test]
    fn the_identifier_structures_are_read_disc_structure_commands() {
        for (format, code) in [
            (AacsFormat::VolumeId, 0x80),
            (AacsFormat::Pmsn, 0x81),
            (AacsFormat::DataKeys, 0x84),
        ] {
            let cdb = cdb_for(format, 2);
            assert_eq!(cdb[0], 0xAD, "{format:?} must be READ DISC STRUCTURE");
            assert_eq!(cdb[1], 0x01, "{format:?} must ask for Blu-ray media");
            assert_eq!(cdb[7], code, "{format:?} format byte");
            assert_eq!(
                u16::from_be_bytes([cdb[8], cdb[9]]),
                36,
                "{format:?} allocation length"
            );
            assert_eq!(cdb[10], 2 << 6, "{format:?} AGID stays in byte 10");
        }
    }

    /// AGID and the invalidation remain REPORT KEY formats: their keys are
    /// class 0x02 in byte 7 and their 6-bit format in byte 10. A routing change
    /// that sent every AACS command to 0xAD would break the handshake itself.
    #[test]
    fn the_agid_exchange_stays_report_key() {
        for (format, code) in [(AacsFormat::Agid, 0x00), (AacsFormat::InvalidateAgid, 0x3F)] {
            let cdb = cdb_for(format, 1);
            assert_eq!(cdb[0], 0xA4, "{format:?} must be REPORT KEY");
            assert_eq!(cdb[7], KEY_CLASS_AACS, "{format:?} key class");
            assert_eq!(cdb[10], (1 << 6) | code, "{format:?} AGID + 6-bit format");
        }
    }

    /// The lengths are what the drive validates, and they are not derivable
    /// from the format number -- so they are pinned here rather than trusted to
    /// stay right through an edit.
    #[test]
    fn every_format_carries_the_structure_size_the_drive_expects() {
        assert_eq!(
            (AacsFormat::Agid.code(), AacsFormat::Agid.length()),
            (0x00, 8)
        );
        assert_eq!(
            (AacsFormat::Challenge.code(), AacsFormat::Challenge.length()),
            (0x01, 116)
        );
        assert_eq!(
            (AacsFormat::Key.code(), AacsFormat::Key.length()),
            (0x02, 84)
        );
        assert_eq!(
            (AacsFormat::VolumeId.code(), AacsFormat::VolumeId.length()),
            (0x80, 36)
        );
        assert_eq!(
            (AacsFormat::Pmsn.code(), AacsFormat::Pmsn.length()),
            (0x81, 36)
        );
        assert_eq!(
            (AacsFormat::DataKeys.code(), AacsFormat::DataKeys.length()),
            (0x84, 36)
        );
        assert_eq!(AacsFormat::InvalidateAgid.code(), 0x3F);
    }

    /// 116 = 4 + 20 + 92 and 84 = 4 + 40 + 40. Stating the arithmetic is what
    /// catches a length edited without its layout.
    #[test]
    fn the_lengths_are_their_own_layouts() {
        assert_eq!(AacsFormat::Challenge.length(), 4 + 20 + 92);
        assert_eq!(AacsFormat::Key.length(), 4 + 40 + 40);
        assert_eq!(AacsFormat::VolumeId.length(), 4 + 16 + 16);
    }
}
