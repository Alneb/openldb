//! `REPORT KEY` / `SEND KEY` / `READ DVD STRUCTURE` — the CSS wire commands.
//!
//! This module is **transport only**: it puts bytes on the bus and hands back
//! what came off it. Not one line of CSS arithmetic lives here — that is all in
//! `ldb-css`, which never names a drive. The two meet in `ldb-disc::css`.
//!
//! Splitting them is not tidiness. The cipher is verified against a C oracle
//! with no hardware attached, and the commands are verified against a real
//! drive; a module that mixed them could be tested by neither.
//!
//! # The AGID, and why it is a resource and not a number
//!
//! A drive has **four** authentication slots (`AGID`s) and hands one out per
//! `REPORT KEY` format 0. It does *not* reclaim them when a process dies, so a
//! machine that has run a few crashed players can have all four wedged and will
//! refuse to grant a fifth — which surfaces as a plain failure with nothing to
//! suggest the cause. The recovery is to invalidate them by number and ask
//! again ([`agid`] does exactly that), and it is why [`Agid`] carries the
//! drive-visible slot rather than being a bare `u8` passed around by hand.

use crate::{run, DiscError, DEFAULT_TIMEOUT_S};
use ldb_scsi::{Drive, ReadyDrive, ScsiRequest};

/// SEND KEY opcode.
pub const OP_SEND_KEY: u8 = 0xA3;
/// REPORT KEY opcode.
pub const OP_REPORT_KEY: u8 = 0xA4;
/// READ DVD STRUCTURE opcode.
///
/// The same opcode is READ DISC STRUCTURE for Blu-ray, where CDB byte 1 selects
/// the media type and byte 7 is an 8-bit format; see
/// [`OP_READ_DISC_STRUCTURE`].
pub const OP_READ_DVD_STRUCTURE: u8 = 0xAD;
/// READ DISC STRUCTURE — the Blu-ray pronunciation of `0xAD`.
pub const OP_READ_DISC_STRUCTURE: u8 = 0xAD;

/// How many authentication slots a drive has. Fixed by MMC.
pub const AGID_SLOTS: u8 = 4;

/// `READ DVD STRUCTURE` format 0x00: the physical format information.
/// SCAN-KEEP: an MMC READ DISC STRUCTURE format code, transcribed from the spec beside
/// the ones in use.
pub const DVD_STRUCT_PHYSICAL: u8 = 0x00;
/// `READ DVD STRUCTURE` format 0x01: copyright information (CSS flag, region).
///
/// **0x01 is copyright and 0x02 is the disc key**, not the other way round.
/// Getting them backwards is a silent bug in both directions and cost a real
/// session: asking for "copyright" got the AGID-gated disc key and came back
/// `5/6F/01 KEY NOT PRESENT`, which reads exactly like a drive that will not
/// discuss CSS; and asking for "the disc key" got the six-byte copyright
/// structure, which reads exactly like a disc with no key block. Two wrong
/// conclusions, neither of them looking like a wrong constant.
pub const DVD_STRUCT_COPYRIGHT: u8 = 0x01;
/// `READ DVD STRUCTURE` format 0x02: the 2048-byte encrypted disc-key block.
pub const DVD_STRUCT_DISC_KEY: u8 = 0x02;

/// The size of a disc-key block, without the 4-byte structure header.
pub const DISC_KEY_BYTES: usize = 2048;

/// Which key a `REPORT KEY` / `SEND KEY` is about.
///
/// The numeric format codes are shared between the two opcodes but mean
/// different things per direction, and each has its **own** allocation length
/// that the drive will reject if wrong. Pairing the code with its length in one
/// type is what stops a copied CDB drifting a byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFormat {
    /// Ask for an AGID (report).
    Agid,
    /// The drive's challenge (report) or ours (send).
    Challenge,
    /// `key1`, the drive's response to our challenge (report only).
    Key1,
    /// `key2`, our response to the drive's challenge (send only).
    Key2,
    /// The wrapped title key for one LBA (report only).
    TitleKey,
    /// The authentication success flag (report only).
    Asf,
    /// The drive's region-playback-control state (report only).
    RpcState,
    /// Drop an AGID so the slot can be reused (report only, no data).
    InvalidateAgid,
}

impl KeyFormat {
    /// The 6-bit format code that goes in CDB byte 10.
    pub fn code(self) -> u8 {
        match self {
            KeyFormat::Agid => 0x00,
            KeyFormat::Challenge => 0x01,
            KeyFormat::Key1 => 0x02,
            KeyFormat::Key2 => 0x03,
            KeyFormat::TitleKey => 0x04,
            KeyFormat::Asf => 0x05,
            KeyFormat::RpcState => 0x08,
            KeyFormat::InvalidateAgid => 0x3F,
        }
    }

    /// The allocation length the drive expects for this format.
    ///
    /// Every one of these is a 4-byte structure header followed by the payload:
    /// 8 for a flag, 12 for a 5-byte key, 16 for a 10-byte challenge.
    pub fn length(self) -> usize {
        match self {
            KeyFormat::Agid | KeyFormat::Asf | KeyFormat::RpcState => 8,
            KeyFormat::Challenge => 16,
            KeyFormat::Key1 | KeyFormat::Key2 | KeyFormat::TitleKey => 12,
            KeyFormat::InvalidateAgid => 0,
        }
    }

    /// The format's short name, for logs and reports.
    pub fn name(self) -> &'static str {
        match self {
            KeyFormat::Agid => "AGID",
            KeyFormat::Challenge => "challenge",
            KeyFormat::Key1 => "key1",
            KeyFormat::Key2 => "key2",
            KeyFormat::TitleKey => "title key",
            KeyFormat::Asf => "ASF",
            KeyFormat::RpcState => "RPC state",
            KeyFormat::InvalidateAgid => "invalidate AGID",
        }
    }
}

/// One of the drive's four authentication slots.
///
/// Constructed only by [`agid`], so a slot number can never be invented; the
/// drive rejects a format-0x3F on a slot it never granted, and a hand-rolled
/// `u8` is exactly how that happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agid(u8);

impl Agid {
    /// The slot number, 0..4. Occupies bits 7-6 of CDB byte 10.
    pub fn slot(self) -> u8 {
        self.0
    }
    fn bits(self) -> u8 {
        self.0 << 6
    }
}

impl std::fmt::Display for Agid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AGID {}", self.0)
    }
}

/// The `REPORT KEY` CDB, shared by the CSS (key class 0) and AACS
/// ([`crate::aacs::KEY_CLASS_AACS`]) paths.
///
/// One byte layout, two parameter sets: the CSS path carries an LBA (only
/// meaningful for a title key; zero and harmless elsewhere) and the AACS path
/// carries its key class in byte 7 -- differences as arguments, not as two
/// copies of the CDB that can drift apart.
pub(crate) fn report_cdb(key_class: u8, format_code: u8, agid: u8, len: u16, lba: u32) -> [u8; 12] {
    // REPORT KEY's format field is six bits wide; the AACS structures with an
    // 8-bit format (0x80..) are READ DISC STRUCTURE formats and must take
    // [`disc_structure_cdb`] instead. Masking both halves keeps a full-width
    // format from corrupting the AGID bits instead of silently changing the
    // question the drive is asked.
    debug_assert!(agid <= 0x03, "AGID {agid} does not fit two bits");
    let l = lba.to_be_bytes();
    [
        OP_REPORT_KEY,
        0,
        // The LBA matters only for a title key; it is zero everywhere else and
        // harmless to carry, which keeps one CDB builder instead of two.
        l[0],
        l[1],
        l[2],
        l[3],
        0,
        key_class,
        (len >> 8) as u8,
        (len & 0xff) as u8,
        (format_code & 0x3F) | ((agid & 0x03) << 6),
        0,
    ]
}

/// The `READ DISC STRUCTURE` CDB for an AACS Blu-ray structure.
///
/// This is the other half of the AACS transport, and the two are **not**
/// interchangeable: the Volume ID (`0x80`), PMSN (`0x81`), MKB (`0x83`) and
/// data keys (`0x84`) are 8-bit READ DISC STRUCTURE formats, while AGID and the
/// certificate/key exchange are `REPORT KEY`'s 6-bit formats. The format lives
/// in byte 7 here, not in the low bits of byte 10, and bytes 2-5 carry the MKB
/// pack address. AGID is still the top two bits of byte 10.
///
/// Layout transcribed from libaacs `_mmc_read_disc_structure`, which builds the
/// same CDB for every one of the four structures.
pub fn disc_structure_cdb(format: u8, agid: u8, address: u32, layer: u8, len: u16) -> [u8; 12] {
    debug_assert!(agid <= 0x03, "AGID {agid} does not fit two bits");
    let a = address.to_be_bytes();
    [
        OP_READ_DISC_STRUCTURE,
        // Media type Blu-ray, low nibble. This is what makes the drive read the
        // AACS format table rather than a DVD one.
        0x01,
        a[0],
        a[1],
        a[2],
        a[3],
        layer,
        format,
        (len >> 8) as u8,
        (len & 0xff) as u8,
        (agid & 0x03) << 6,
        0,
    ]
}

/// Build and issue one `SEND KEY` structure, for either key class.
///
/// The CSS and AACS send paths differ in CDB byte 7 (the key class) and in how
/// their AGID arrives; the structure itself -- byte 1 carrying the length
/// **minus two**, the MMC quirk that silently invalidates the whole command
/// when copied wrong -- is built here, once, and both paths take their failure
/// from [`DiscError::from`] rather than hand-rolling the literal.
pub(crate) fn send_structure(
    drive: &mut dyn Drive,
    what: &str,
    key_class: u8,
    format_code: u8,
    agid_bits: u8,
    len: usize,
    payload: &[u8],
) -> Result<(), DiscError> {
    if payload.len() + 4 > len {
        return Err(DiscError::without_sense(
            what,
            format!("{} bytes into a {len}-byte structure", payload.len()),
        ));
    }
    let mut data = vec![0u8; len];
    data[1] = (len - 2) as u8;
    data[4..4 + payload.len()].copy_from_slice(payload);
    let cdb = [
        OP_SEND_KEY,
        0,
        0,
        0,
        0,
        0,
        0,
        key_class,
        (len >> 8) as u8,
        (len & 0xff) as u8,
        format_code | agid_bits,
        0,
    ];
    let res = drive.execute(&ScsiRequest::write(cdb.to_vec(), DEFAULT_TIMEOUT_S, data));
    if res.ret != 0 || res.status != 0 {
        return Err(DiscError::from(what, &res));
    }
    Ok(())
}

/// `REPORT KEY` — read one key structure from the drive.
pub fn report_key(
    drive: &mut dyn Drive,
    format: KeyFormat,
    agid: u8,
    lba: u32,
) -> Result<Vec<u8>, DiscError> {
    let cdb = report_cdb(0, format.code(), agid, format.length() as u16, lba);
    run(
        drive,
        &cdb,
        format.length(),
        &format!("REPORT KEY {}", format.name()),
    )
}

/// `SEND KEY` — hand one key structure to the drive.
///
/// `payload` is the part after the 4-byte structure header; the header is built
/// here so no caller has to remember that byte 1 carries the length **minus
/// two** (a quirk of the MMC structure format, and a byte that silently
/// invalidates the whole command when copied wrong).
pub fn send_key(
    drive: &mut dyn Drive,
    format: KeyFormat,
    agid: Agid,
    payload: &[u8],
) -> Result<(), DiscError> {
    send_structure(
        drive,
        &format!("SEND KEY {}", format.name()),
        // Key class 0: the CSS/DVD class. The AACS path passes its own.
        0,
        format.code(),
        agid.bits(),
        format.length(),
        payload,
    )
}

/// Release an authentication slot.
///
/// Failures are **deliberately swallowed**: this runs on the error path and
/// while cleaning up, and a drive that refuses to invalidate a slot it never
/// granted must not turn a useful error message into a different, less useful
/// one.
pub fn invalidate_agid(drive: &mut dyn Drive, slot: u8) {
    let _ = report_key(drive, KeyFormat::InvalidateAgid, slot, 0);
}

/// Obtain an authentication slot, clearing wedged ones if the drive has none.
///
/// # Why it clears slots it did not create
///
/// This is genuinely antisocial and libdvdcss says so in its own comment:
/// invalidating an AGID can break another process mid-authentication. It is
/// done anyway because there is no other route — the drive exposes no way to
/// ask *which* slots are stale, and four leaked slots make the drive
/// permanently unable to play a CSS disc until it is power-cycled. The order is
/// what makes it defensible: **ask first**, and only start clearing when the
/// drive has already said no.
pub fn agid(drive: &mut dyn Drive) -> Result<Agid, DiscError> {
    let read = |drive: &mut dyn Drive| -> Result<Agid, DiscError> {
        let d = report_key(drive, KeyFormat::Agid, 0, 0)?;
        if d.len() < 8 {
            return Err(DiscError::short("REPORT KEY AGID", d.len(), 8));
        }
        Ok(Agid(d[7] >> 6))
    };
    match read(drive) {
        Ok(a) => Ok(a),
        Err(first) => {
            for slot in 0..AGID_SLOTS {
                invalidate_agid(drive, slot);
                if let Ok(a) = read(drive) {
                    return Ok(a);
                }
            }
            Err(first)
        }
    }
}

/// The authentication success flag: has this drive accepted us?
pub fn asf(drive: &mut dyn Drive, agid: Agid) -> Result<bool, DiscError> {
    let d = report_key(drive, KeyFormat::Asf, agid.slot(), 0)?;
    if d.len() < 8 {
        return Err(DiscError::short("REPORT KEY ASF", d.len(), 8));
    }
    Ok(d[7] & 1 != 0)
}

/// What the drive says about one LBA's title key, before any decryption.
///
/// `cpm` ("copyright protection mode") is the field that actually decides
/// whether a sector needs a key at all — a disc can be CSS-stamped and still
/// have whole regions in the clear, and a reader that assumes otherwise
/// scrambles them.
#[derive(Clone, Copy, Debug)]
pub struct ReportedTitleKey {
    /// Copyright protection mode: this sector is CSS-scrambled.
    pub cpm: bool,
    /// The sector carries a copyright-protection sector header.
    pub cp_sec: bool,
    /// Copy-generation management bits (2 bits).
    pub cgms: u8,
    /// Still XORed with the bus key; `ldb-css::auth::unobfuscate` undoes that.
    pub wrapped: [u8; 5],
}

/// `REPORT KEY` format 4 — the wrapped title key covering one LBA.
pub fn title_key(
    drive: &mut dyn Drive,
    agid: Agid,
    lba: u32,
) -> Result<ReportedTitleKey, DiscError> {
    let d = report_key(drive, KeyFormat::TitleKey, agid.slot(), lba)?;
    if d.len() < 10 {
        return Err(DiscError::short(
            format!("REPORT KEY title key lba={lba}"),
            d.len(),
            10,
        ));
    }
    Ok(ReportedTitleKey {
        cpm: (d[4] >> 7) & 1 != 0,
        cp_sec: (d[4] >> 6) & 1 != 0,
        cgms: (d[4] >> 4) & 3,
        wrapped: [d[5], d[6], d[7], d[8], d[9]],
    })
}

/// `READ DVD STRUCTURE` — one structure, by format code.
///
/// Takes a [`ReadyDrive`] for the same reason [`crate::read12`] does: this
/// reads the *disc*, and "read the disc without waiting for it to spin up"
/// should not be expressible.
pub fn read_dvd_structure(
    drive: &mut ReadyDrive<'_>,
    format: u8,
    agid: u8,
    want: usize,
) -> Result<Vec<u8>, DiscError> {
    let len = (want + 4) as u16;
    let cdb = [
        OP_READ_DVD_STRUCTURE,
        0,
        0,
        0,
        0,
        0,
        0,
        format,
        (len >> 8) as u8,
        (len & 0xff) as u8,
        agid << 6,
        0,
    ];
    let d = run(
        drive.as_drive(),
        &cdb,
        len as usize,
        &format!("READ DVD STRUCTURE format 0x{format:02x}"),
    )?;
    if std::env::var_os("LDB_TRACE_DVD_STRUCTURE").is_some() {
        eprintln!(
            "[trace]  READ DVD STRUCTURE 0x{format:02x} -> {} B: {}",
            d.len(),
            ldb_scsi::hex_spaced(&d[..64.min(d.len())])
        );
    }
    // Drop the 4-byte structure header: two bytes of length, two reserved.
    Ok(d.get(4..).map(<[u8]>::to_vec).unwrap_or_default())
}

/// The 2048-byte encrypted disc-key block, still XORed with the bus key.
pub fn disc_key_block(drive: &mut ReadyDrive<'_>, agid: Agid) -> Result<Vec<u8>, DiscError> {
    let d = read_dvd_structure(drive, DVD_STRUCT_DISC_KEY, agid.slot(), DISC_KEY_BYTES)?;
    if d.len() < DISC_KEY_BYTES {
        return Err(DiscError::short(
            "READ DVD STRUCTURE disc key",
            d.len(),
            DISC_KEY_BYTES,
        ));
    }
    Ok(d)
}

/// What the copyright structure says: is this disc CSS-stamped, and for where?
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Copyright {
    /// 0 = none, 1 = CSS/CPPM, 2 = CPRM.
    pub protection: u8,
    /// Bitmask of the 8 regions that may NOT play the disc.
    pub region_mask: u8,
}

impl Copyright {
    /// The scheme, the forbidden regions and the allowed region, in words.
    pub fn describe(&self) -> String {
        let scheme = match self.protection {
            0 => "no copy protection".to_string(),
            1 => "CSS / CPPM".to_string(),
            2 => "CPRM".to_string(),
            other => format!("unknown protection type 0x{other:02x}"),
        };
        // The field is a mask of FORBIDDEN regions, which reads backwards; say
        // which regions may play rather than making the reader invert it.
        let allowed: Vec<String> = (0..8)
            .filter(|r| self.region_mask & (1 << r) == 0)
            .map(|r| (r + 1).to_string())
            .collect();
        let where_ = if allowed.len() == 8 {
            "region free".to_string()
        } else if allowed.is_empty() {
            "playable in no region".to_string()
        } else {
            format!("region {}", allowed.join("/"))
        };
        format!("{scheme}, {where_}")
    }
}

/// `READ DVD STRUCTURE` format 0x02. Needs no authentication.
///
/// This is the cheapest possible "is this a CSS disc?" and it costs one command
/// with no AGID, so it runs *before* anything grabs a scarce slot.
pub fn copyright(drive: &mut ReadyDrive<'_>) -> Result<Copyright, DiscError> {
    let d = read_dvd_structure(drive, DVD_STRUCT_COPYRIGHT, 0, 4)?;
    if d.len() < 2 {
        return Err(DiscError::short("READ DVD STRUCTURE copyright", d.len(), 2));
    }
    Ok(Copyright {
        protection: d[0],
        region_mask: d[1],
    })
}

/// The drive's region-playback-control state.
///
/// # Why this is reported and never changed
///
/// A drive's region can be set with `SEND KEY` format 6, and the counter that
/// allows it is **decremented in the drive's own flash**: five changes, then
/// the region is frozen for the life of the unit. That is not a setting, it is
/// a consumable, and this project does not spend a user's consumables. So the
/// state is read, explained, and left alone — a region mismatch is reported as
/// what it is, with the number of changes remaining, and the decision is the
/// owner's.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct RpcState {
    /// 0 = no region set yet, 1 = set, 2 = last change, 3 = frozen.
    pub type_code: u8,
    /// Vendor resets remaining.
    pub vendor_resets: u8,
    /// User-controlled changes remaining.
    pub user_changes: u8,
    /// Bitmask of regions the DRIVE will NOT play.
    pub region_mask: u8,
    /// 0 = the drive does not enforce regions (RPC-1), 1 = RPC-2.
    pub scheme: u8,
}

impl RpcState {
    /// Which region the drive is set to, if exactly one is allowed.
    ///
    /// Returns `None` for "no region set" and for the nonsensical states a
    /// drive can be left in, rather than inventing a number for them.
    pub fn region(&self) -> Option<u8> {
        let allowed: Vec<u8> = (0..8)
            .filter(|r| self.region_mask & (1 << r) == 0)
            .collect();
        match allowed.as_slice() {
            [r] => Some(r + 1),
            _ => None,
        }
    }

    /// The RPC scheme, the region and how many changes remain, in words.
    pub fn describe(&self) -> String {
        let scheme = match self.scheme {
            0 => "RPC-1 (the drive does not enforce regions)",
            1 => "RPC-2 (the drive enforces regions)",
            _ => "an unknown RPC scheme",
        };
        let state = match self.type_code {
            0 => "no region has been set".to_string(),
            1 => match self.region() {
                Some(r) => format!("set to region {r}"),
                None => format!("set, mask 0x{:02x}", self.region_mask),
            },
            2 => match self.region() {
                Some(r) => format!("set to region {r}, ONE change left"),
                None => "set, ONE change left".to_string(),
            },
            3 => match self.region() {
                Some(r) => format!("PERMANENTLY set to region {r}"),
                None => "PERMANENTLY set".to_string(),
            },
            _ => format!("in unknown state {}", self.type_code),
        };
        format!(
            "{scheme}; {state}; {} user change(s) and {} vendor reset(s) remaining",
            self.user_changes, self.vendor_resets
        )
    }
}

/// `REPORT KEY` format 8. Needs no AGID and changes nothing.
pub fn rpc_state(drive: &mut dyn Drive) -> Result<RpcState, DiscError> {
    let d = report_key(drive, KeyFormat::RpcState, 0, 0)?;
    if d.len() < 7 {
        return Err(DiscError::short("REPORT KEY RPC state", d.len(), 7));
    }
    Ok(RpcState {
        type_code: (d[4] >> 6) & 3,
        vendor_resets: (d[4] >> 3) & 7,
        user_changes: d[4] & 7,
        region_mask: d[5],
        scheme: d[6],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REPORT KEY's format field is six bits. An 8-bit value must never reach
    /// it: before the mask, `0x80 | (agid << 6)` set the AGID bit and asked a
    /// different question. The CDB still puts the AGID in the top two bits.
    #[test]
    fn report_key_cdb_cannot_or_an_8_bit_format_into_the_agid_bits() {
        let cdb = report_cdb(0x02, 0x80, 0x03, 36, 0);
        assert_eq!(cdb[0], OP_REPORT_KEY);
        assert_eq!(cdb[7], 0x02);
        assert_eq!(cdb[10], 0xC0, "agid 3 over format 0, not format 0x80");
    }

    /// READ DISC STRUCTURE is the other opcode: the 8-bit format belongs in
    /// byte 7, the address in 2-5 and the AGID alone in byte 10.
    #[test]
    fn disc_structure_cdb_carries_the_full_format_byte() {
        let cdb = disc_structure_cdb(0x84, 0x02, 0x0000_1234, 0, 36);
        assert_eq!(cdb[0], OP_READ_DISC_STRUCTURE);
        assert_eq!(cdb[1], 0x01);
        assert_eq!(&cdb[2..6], &[0x00, 0x00, 0x12, 0x34]);
        assert_eq!(cdb[6], 0);
        assert_eq!(cdb[7], 0x84);
        assert_eq!(u16::from_be_bytes([cdb[8], cdb[9]]), 36);
        assert_eq!(cdb[10], 0x80);
    }
}
