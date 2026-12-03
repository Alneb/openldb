//! SPC sense decoding — the one decoder, for both sense formats.
//!
//! There were two: a small one here (fixed format, a five-entry table, the
//! field pointer) and a fuller one in `ldb-mmc` (both formats, the disc-side
//! table, no field pointer). The same refusal printed two different ways
//! depending on which crate caught it. This is their union; `ldb-mmc`
//! re-exports it.

fn sense_key_name(k: u8) -> String {
    match k {
        0x0 => "NO SENSE".into(),
        0x1 => "RECOVERED ERROR".into(),
        0x2 => "NOT READY".into(),
        0x3 => "MEDIUM ERROR".into(),
        0x4 => "HARDWARE ERROR".into(),
        0x5 => "ILLEGAL REQUEST".into(),
        0x6 => "UNIT ATTENTION".into(),
        0x7 => "DATA PROTECT".into(),
        0xB => "ABORTED COMMAND".into(),
        other => format!("key 0x{other:X}"),
    }
}

/// ASC/ASCQ pairs that matter for THIS question.
fn asc_meaning(asc: u8, ascq: u8) -> &'static str {
    match (asc, ascq) {
        (0x3A, 0x00) => "MEDIUM NOT PRESENT",
        (0x3A, 0x01) => "MEDIUM NOT PRESENT - TRAY CLOSED",
        (0x3A, 0x02) => "MEDIUM NOT PRESENT - TRAY OPEN",
        (0x04, 0x01) => "LOGICAL UNIT IS IN PROCESS OF BECOMING READY",
        (0x21, 0x00) => "LOGICAL BLOCK ADDRESS OUT OF RANGE",
        (0x24, 0x00) => "INVALID FIELD IN CDB",
        (0x20, 0x00) => "INVALID COMMAND OPERATION CODE",
        (0x30, 0x00) => "INCOMPATIBLE MEDIUM INSTALLED",
        // MEASURED on a Pioneer BDR-UD04 with an AACS 2.0 (UHD) title loaded:
        // the drive refuses the ENTIRE AACS 1.x key class with this, including
        // the AGID request. Consistent with UHD using a different, DH-based
        // authentication (the disc carries DH_Pairing_Server.cer).
        (0x30, 0x05) => {
            "CANNOT WRITE MEDIUM - INCOMPATIBLE FORMAT \
                         -- seen when an AACS 2.0 title refuses the AACS 1.x key class"
        }
        (0x11, 0x00) => "UNRECOVERED READ ERROR",
        (0x64, 0x00) => "ILLEGAL MODE FOR THIS TRACK",
        (0x6F, 0x00) => "COPY PROTECTION KEY EXCHANGE FAILURE - AUTHENTICATION FAILURE",
        (0x6F, 0x01) => "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT PRESENT",
        (0x6F, 0x02) => "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT ESTABLISHED",
        (0x6F, 0x03) => "READ OF SCRAMBLED SECTOR WITHOUT AUTHENTICATION",
        (0x6F, 0x04) => "MEDIA REGION CODE IS MISMATCHED TO LOGICAL UNIT REGION",
        (0x6F, 0x05) => "DRIVE REGION MUST BE PERMANENT / REGION RESET COUNT ERROR",
        (0x6F, 0x08) => "INSUFFICIENT PERMISSION",
        // Observed from a real Pioneer BDR-UD04 answering REPORT KEY
        // (session-006). Neither is in the 0x6F family, yet both ARE the
        // enforcer speaking -- which is why key-class refusals get their own
        // classifier below.
        (0x55, 0x00) => "SYSTEM RESOURCE FAILURE -- typically no AGID available",
        (0x55, 0x06) => "INSUFFICIENT ACCESS CONTROL RESOURCES",
        (0x2C, 0x00) => "COMMAND SEQUENCE ERROR -- authentication has not happened",
        (0x26, 0x00) => "INVALID FIELD IN PARAMETER LIST",
        _ => "",
    }
}

/// `(ASC, ASCQ)` from either sense format, or `None` if unparsable.
///
/// Fixed-format sense (response code `0x70`/`0x71`) puts the key in byte 2 and
/// ASC/ASCQ in 12/13; descriptor format (`0x72`/`0x73`) puts them in 1/2/3. Both
/// appear in the wild, so both are handled.
pub fn asc_ascq(sense: &[u8]) -> Option<(u8, u8)> {
    if sense.is_empty() {
        return None;
    }
    let code = sense[0] & 0x7F;
    if (code == 0x70 || code == 0x71) && sense.len() >= 14 {
        return Some((sense[12], sense[13]));
    }
    if (code == 0x72 || code == 0x73) && sense.len() >= 4 {
        return Some((sense[2], sense[3]));
    }
    None
}

/// Render sense bytes as words, **without ever hiding the raw values**.
pub fn decode_sense(sense: &[u8]) -> String {
    if sense.is_empty() {
        return "no sense data".into();
    }
    let code = sense[0] & 0x7F;
    let (key, asc, ascq) = if (code == 0x70 || code == 0x71) && sense.len() >= 14 {
        (sense[2] & 0x0F, sense[12], sense[13])
    } else if (code == 0x72 || code == 0x73) && sense.len() >= 4 {
        (sense[1] & 0x0F, sense[2], sense[3])
    } else {
        return format!("unparsed sense: {}", crate::hex_spaced(sense));
    };
    let mut text = format!(
        "{} (SK={key:X} ASC={asc:02X} ASCQ={ascq:02X})",
        sense_key_name(key)
    );
    let meaning = asc_meaning(asc, ascq);
    if !meaning.is_empty() {
        text.push_str(&format!(" -- {meaning}"));
    }
    // Fixed format only. Sense-key-specific: byte 15 bit 7 = valid, bit 6 = C/D
    // (1 = the CDB, 0 = the parameter list), bytes 16-17 = the offending offset.
    if code & 0x7E == 0x70 && sense.len() >= 18 && sense[15] & 0x80 != 0 {
        let where_ = if sense[15] & 0x40 != 0 {
            "CDB"
        } else {
            "parameter list"
        };
        let ptr = (u16::from(sense[16]) << 8) | u16::from(sense[17]);
        text.push_str(&format!(" -- offending byte: {where_}[{ptr}]"));
        if sense[15] & 0x08 != 0 {
            // BPV: bit pointer valid.
            text.push_str(&format!(" bit {}", sense[15] & 0x07));
        }
    }
    text
}
