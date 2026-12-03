//! The drive **mechanism's** own identity: its serial number and firmware date.
//!
//! # Why INQUIRY is not enough
//!
//! Over a USB bridge the standard INQUIRY is often answered by the **enclosure**, not by the
//! drive inside it, and cheap bridges hand out the same invented "serial" (`00000000009C`) for
//! every unit of a model. Two different drives in identical enclosures are then byte-identical to
//! the host. bd-archive keys its drive history on the mechanism serial for exactly that reason
//! (its §135/§153), and until 2026-10 the only thing that supplied it was MakeMKV's `DRV:` line.
//!
//! # Where the serial actually lives — measured, not assumed
//!
//! From the identification transcripts of three real drives (`~/.cache/openldb/identify/`):
//!
//! | drive | serial | answered by |
//! |---|---|---|
//! | LG BU40N (two units) | `MO3P63I3223`, `MOBP9QJ3536` | GET CONFIGURATION feature **0x0108** (Drive Serial Number) |
//! | Pioneer BDR-UD04 | `CFDL108791WL` | READ BUFFER mode 2, buffer **0xF1**, bytes 0..16 |
//!
//! Feature 0x0108 is plain MMC, so it is asked of every drive. The Pioneer buffer is a vendor
//! read and is asked **only of a drive whose INQUIRY vendor is `PIONEER`** — it is the same read
//! the SDF identify program already performs on that drive, so it adds nothing new to the vendor
//! channel. (Identifying a MediaTek drive perturbs its vendor channel — see
//! `ldb_libredrive::cache` — which is why nothing MediaTek-specific is sent from here.)
//!
//! # The firmware date stays a string
//!
//! These drives report a firmware date a century in the future (`211810241934` = 2118-10-24 on the
//! LG). It is returned verbatim: turned into a timestamp, that drive would sort to the end of time.

use crate::{run, DiscError, OP_GET_CONFIGURATION};
use ldb_scsi::Drive;
use serde::Serialize;

const FEATURE_DRIVE_SERIAL: u16 = 0x0108;
const FEATURE_FIRMWARE_INFO: u16 = 0x010C;
const OP_READ_BUFFER: u8 = 0x3C;

/// Which command produced the serial — a caller weighing two answers needs to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialSource {
    /// MMC GET CONFIGURATION, feature 0x0108.
    MmcFeature0108,
    /// Pioneer's READ BUFFER mode 2 buffer 0xF1.
    PioneerBufferF1,
}

/// The mechanism's own identity, as far as any command will state it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Mechanism {
    /// The mechanism's serial, trimmed. `None` when no command we know answered with one.
    pub serial: Option<String>,
    /// Which command supplied [`Self::serial`].
    pub serial_source: Option<SerialSource>,
    /// Feature 0x010C's `YYYYMMDDHHMI`, verbatim (see the module note on the century).
    pub firmware_date: Option<String>,
}

/// Ask the drive for its mechanism identity. Never fails: each question that goes unanswered
/// leaves its field `None`, because "this drive does not report a serial" is an answer, and an
/// enumeration must not lose a drive over it.
pub fn mechanism(drive: &mut dyn Drive, inquiry_vendor: &str) -> Mechanism {
    let mut m = Mechanism::default();
    if let Ok(Some(s)) =
        feature_data(drive, FEATURE_DRIVE_SERIAL).map(|d| d.as_deref().and_then(ascii_field))
    {
        m.serial = Some(s);
        m.serial_source = Some(SerialSource::MmcFeature0108);
    } else if inquiry_vendor.trim().eq_ignore_ascii_case("PIONEER") {
        if let Ok(d) = run(
            drive,
            &[OP_READ_BUFFER, 0x02, 0xF1, 0, 0, 0, 0, 0, 0x30, 0],
            0x30,
            "READ BUFFER F1",
        ) {
            if let Some(s) = pioneer_serial(&d) {
                m.serial = Some(s);
                m.serial_source = Some(SerialSource::PioneerBufferF1);
            }
        }
    }
    m.firmware_date = feature_data(drive, FEATURE_FIRMWARE_INFO)
        .ok()
        .flatten()
        .and_then(|d| firmware_date(&d));
    m
}

/// GET CONFIGURATION (RT=0, starting at `code`) and return that feature's descriptor DATA, or
/// `None` when the drive answered with some other feature first (it does not have this one).
fn feature_data(drive: &mut dyn Drive, code: u16) -> Result<Option<Vec<u8>>, DiscError> {
    let [hi, lo] = code.to_be_bytes();
    let d = run(
        drive,
        &[OP_GET_CONFIGURATION, 0x00, hi, lo, 0, 0, 0, 0, 0x1c, 0],
        0x1c,
        "GET CONFIGURATION",
    )?;
    Ok(parse_feature(&d, code).map(<[u8]>::to_vec))
}

/// The data of the first feature descriptor in a GET CONFIGURATION reply, if it is `code`.
/// Layout: 8-byte header, then `code (2) · version/flags (1) · additional length (1) · data`.
pub fn parse_feature(reply: &[u8], code: u16) -> Option<&[u8]> {
    let desc = reply.get(8..)?;
    if desc.len() < 4 || u16::from_be_bytes([desc[0], desc[1]]) != code {
        return None;
    }
    let len = desc[3] as usize;
    desc.get(4..4 + len)
}

/// Printable ASCII, trimmed; `None` when empty or not text (all zeros is "no serial", not one).
fn ascii_field(b: &[u8]) -> Option<String> {
    let s: String = b
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as char)
        .collect();
    let s = s.trim();
    (!s.is_empty() && s.chars().all(|c| c.is_ascii_graphic() || c == ' ')).then(|| s.to_string())
}

fn pioneer_serial(buf: &[u8]) -> Option<String> {
    ascii_field(buf.get(..16)?)
}

fn firmware_date(data: &[u8]) -> Option<String> {
    ascii_field(data.get(..12)?).filter(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // Verbatim replies from the identification transcripts of the owner's drives.
    const LG_A_0108: &str = "0000004c000000400108030c4d4f425039514a333533362001090000";
    const LG_B_0108: &str = "0000004c000000400108030c4d4f3350363349333232332001090000";
    const LG_010C: &str = "0000002800000040010c031032313138313032343139333420200000";
    const PIONEER_F1: &str = "4346444c313038373931574c20202020534154203841313047454e4552414c2047454e4552414c203030303020202020";

    #[test]
    fn the_lg_serials_come_from_feature_0108() {
        for (reply, want) in [(LG_A_0108, "MOBP9QJ3536"), (LG_B_0108, "MO3P63I3223")] {
            let d = hex(reply);
            let data = parse_feature(&d, FEATURE_DRIVE_SERIAL).expect("feature 0x0108 present");
            assert_eq!(ascii_field(data).as_deref(), Some(want));
        }
    }

    #[test]
    fn the_rolled_over_firmware_date_is_kept_verbatim() {
        let d = hex(LG_010C);
        let data = parse_feature(&d, FEATURE_FIRMWARE_INFO).unwrap();
        assert_eq!(firmware_date(data).as_deref(), Some("211810241934"));
    }

    #[test]
    fn the_pioneer_serial_comes_from_buffer_f1() {
        assert_eq!(
            pioneer_serial(&hex(PIONEER_F1)).as_deref(),
            Some("CFDL108791WL")
        );
    }

    /// A drive that answers with a DIFFERENT feature first does not have the one asked for — that
    /// must read as "no serial", never as the next feature's bytes.
    #[test]
    fn another_feature_is_not_this_one() {
        let d = hex(LG_A_0108);
        assert!(parse_feature(&d, FEATURE_FIRMWARE_INFO).is_none());
        assert!(
            ascii_field(&[0, 0, 0, 0]).is_none(),
            "all zeros is no serial"
        );
    }
}
