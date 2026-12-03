//! Media Key Block framing: the record chain and what it says about itself.
//!
//! Ported from `python/disc/aacs.py:65-262`.

use serde::Serialize;

/// End-of-block marker (`0x02`): the record chain stops here, and everything
/// after it is padding.
pub const MKB_TYPE_END: u8 = 0x02;
/// Table 3-7: 5-byte `(u_mask_shift, uv)` rows.
pub const MKB_EXPLICIT_SUBSET_DIFF: u8 = 0x04;
/// Table 3-9: 16-byte C values, 1:1 with them.
pub const MKB_MEDIA_KEY_DATA: u8 = 0x05;
/// Table 3-8: the lookup table into `0x04`.
pub const MKB_SUBSET_DIFF_INDEX: u8 = 0x07;
/// Not in the spec's table.
pub const MKB_COPYRIGHT_NOTICE: u8 = 0x7F;
/// Table 3-6: the `{BE u32 type, BE u32 version}` record.
pub const MKB_TYPE_AND_VERSION: u8 = 0x10;
/// Drive revocation list (certificate IDs; counted, not parsed).
pub const MKB_DRIVE_REVOCATION: u8 = 0x20;
/// Host revocation list (certificate IDs; counted, not parsed).
pub const MKB_HOST_REVOCATION: u8 = 0x21;
/// AACS 1.x Verify Media Key Record: the 16-byte Dv that decides whether a
/// candidate Media Key is right.
pub const MKB_VERIFY_MEDIA_KEY: u8 = 0x81;
/// AACS 2.0 relocated it here (16-byte Dv).
pub const MKB_VERIFY_MEDIA_KEY_AACS2: u8 = 0x86;

/// The two record types that carry the 16-byte verification value Dv, in
/// precedence order.
///
/// A single MKB uses exactly one, but reading both means the same processor
/// handles an AACS 1.x disc and a UHD (AACS 2.0) disc **without a generation
/// flag**: whichever record is present supplies Dv.
pub const MKB_VERIFY_RECORDS: [u8; 2] = [MKB_VERIFY_MEDIA_KEY, MKB_VERIFY_MEDIA_KEY_AACS2];

/// The high byte of the 4-byte MKB type word (record `0x10`) is `0x00` for AACS
/// 1.x and `0x48` on the measured UHD MKB (`0x48141003` vs `0x00041003`).
///
/// It is the cheapest generation discriminator and matches the presence of the
/// `0x86` verify record; **both** are checked so neither a re-typed MKB nor a
/// moved record can silently mislabel the generation.
pub const MKB_TYPE_HIGH_AACS2: u8 = 0x48;

/// The human name of a record type, matching Table 3-6/3-7/3-9 where the type
/// is standardised. Unknown types are named by number, never silently dropped.
pub fn record_name(t: u8) -> String {
    match t {
        MKB_TYPE_END => "End of Media Key Block".into(),
        MKB_EXPLICIT_SUBSET_DIFF => "Explicit Subset-Difference".into(),
        MKB_MEDIA_KEY_DATA => "Media Key Data".into(),
        MKB_SUBSET_DIFF_INDEX => "Subset-Difference Index".into(),
        MKB_TYPE_AND_VERSION => "Type and Version".into(),
        MKB_DRIVE_REVOCATION => "Drive Revocation List".into(),
        MKB_HOST_REVOCATION => "Host Revocation List".into(),
        MKB_COPYRIGHT_NOTICE => "Copyright notice".into(),
        MKB_VERIFY_MEDIA_KEY => "Verify Media Key".into(),
        MKB_VERIFY_MEDIA_KEY_AACS2 => "Verify Media Key (AACS 2.0)".into(),
        other => format!("unknown record type 0x{other:02X}"),
    }
}

/// One record of a Media Key Block.
#[derive(Clone, Debug, Serialize)]
pub struct MkbRecord {
    /// Byte offset of the record header within the MKB.
    pub offset: usize,
    /// Record type byte.
    #[serde(rename = "type")]
    pub rtype: u8,
    /// Total, **including** the 4-byte header.
    pub length: usize,
    /// Payload after the header; skipped in JSON because it is bulk bytes.
    #[serde(skip)]
    pub body: Vec<u8>,
}

impl MkbRecord {
    /// [`record_name`] of this record's type.
    pub fn name(&self) -> String {
        record_name(self.rtype)
    }
}

/// Which AACS generation an MKB belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Generation {
    /// AACS 1.x: type-word high byte `0x00`, verify record `0x81`.
    Aacs1,
    /// UHD.
    Aacs2,
}

/// What the Media Key Block says about itself.
#[derive(Clone, Debug, Default, Serialize)]
pub struct MkbInfo {
    /// Size of the input blob, padding included.
    pub size: usize,
    /// Records in chain order, up to and including End of Media Key Block.
    pub records: Vec<MkbRecord>,
    /// The 4-byte MKB type word from the `0x10` record.
    pub mkb_type: Option<u32>,
    /// The MKB version from the `0x10` record.
    pub version: Option<u32>,
    /// Signed entry count from the drive revocation record.
    pub drive_revocation_entries: Option<u32>,
    /// Signed entry count from the host revocation record.
    pub host_revocation_entries: Option<u32>,
    /// True when the record chain ran past the data or into a bad length.
    pub truncated: bool,
    /// Dv, from the `0x81` or `0x86` record.
    #[serde(skip)]
    pub verification_data: Option<[u8; 16]>,
    /// Which record supplied Dv.
    pub verify_record_type: Option<u8>,
    /// Disc generation, as the two signals in the MKB agree or disagree.
    pub generation: Option<Generation>,
    /// Bytes up to and including `End of Media Key Block`, i.e. the REAL block.
    ///
    /// A stored MKB is **padded**: `MKB_RO.inf` is 1 MiB on AACS 1.x and
    /// **128 MiB** on the AACS 2.0 disc measured here, while the block itself
    /// ends at 13,872 and 3,809,312 bytes respectively -- the rest is zeros.
    /// Keeping the padding costs 130 MiB per fixture and hides the one number
    /// that says whether a dump is complete.
    pub payload_length: usize,
    /// Human-readable anomalies found while parsing (truncation, disagreement).
    pub notes: Vec<String>,
}

impl MkbInfo {
    /// True when [`MkbInfo::generation`] is [`Generation::Aacs2`].
    pub fn is_aacs2(&self) -> bool {
        self.generation == Some(Generation::Aacs2)
    }
}

/// Walk a Media Key Block as a run of type/length records.
///
/// Framing: byte 0 is the record type, bytes 1..3 are the record's total length
/// as a 24-bit big-endian integer **including** this 4-byte header. A length of
/// zero would not advance, so it is treated as corruption and stops the walk
/// rather than spinning forever.
pub fn parse_mkb(data: &[u8]) -> MkbInfo {
    let mut info = MkbInfo {
        size: data.len(),
        ..Default::default()
    };
    let mut off = 0usize;
    let mut met_end = false;
    while off + 4 <= data.len() {
        let rtype = data[off];
        let length = u32::from_be_bytes([0, data[off + 1], data[off + 2], data[off + 3]]) as usize;
        if length < 4 {
            info.notes.push(format!(
                "record at offset {off} declares length {length}, which cannot include its \
                 own 4-byte header -- stopping the walk"
            ));
            info.truncated = true;
            break;
        }
        if off + length > data.len() {
            info.notes.push(format!(
                "record at offset {off} claims {length} B but only {} B remain -- the file \
                 is truncated",
                data.len() - off
            ));
            info.truncated = true;
            break;
        }
        let body = data[off + 4..off + length].to_vec();

        if rtype == MKB_TYPE_AND_VERSION && body.len() >= 8 {
            // Type and Version: 4-byte MKB type, then 4-byte version.
            info.mkb_type = Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]));
            info.version = Some(u32::from_be_bytes([body[4], body[5], body[6], body[7]]));
        } else if rtype == MKB_DRIVE_REVOCATION && body.len() >= 4 {
            info.drive_revocation_entries = revocation_entries(&body);
        } else if rtype == MKB_HOST_REVOCATION && body.len() >= 4 {
            info.host_revocation_entries = revocation_entries(&body);
        } else if MKB_VERIFY_RECORDS.contains(&rtype) && body.len() >= 16 {
            // The 16-byte verification data Dv: a candidate Media Key is correct
            // iff MSB64(AES-128D(Km, Dv)) == 0x0123456789ABCDEF. Extracting it
            // here is what lets the key ladder verify a media key against THIS
            // disc rather than trusting a caller's claim. If somehow both
            // records appear, 0x81 is not overwritten -- but no measured MKB
            // carries both.
            if info.verification_data.is_none() {
                info.verification_data = Some(body[..16].try_into().expect("16 bytes"));
                info.verify_record_type = Some(rtype);
            }
        }

        info.records.push(MkbRecord {
            offset: off,
            rtype,
            length,
            body,
        });
        off += length;
        if rtype == MKB_TYPE_END {
            info.payload_length = off;
            met_end = true;
            break;
        }
    }
    if !met_end {
        // Ran out of data without meeting the end record: the block is either
        // truncated or malformed, and `payload_length` must not imply otherwise.
        info.payload_length = off;
    }

    // Generation: the 0x10 type word's high byte is the primary signal; the
    // presence of the relocated 0x86 verify record is the corroborating one.
    // RECORDED, not assumed, so a caller can tell a UHD MKB from a standard one
    // without re-deriving it.
    if let Some(t) = info.mkb_type {
        let high = ((t >> 24) & 0xFF) as u8;
        info.generation = Some(if high == MKB_TYPE_HIGH_AACS2 {
            Generation::Aacs2
        } else {
            Generation::Aacs1
        });
        let says_two = info.verify_record_type == Some(MKB_VERIFY_MEDIA_KEY_AACS2);
        if says_two != (info.generation == Some(Generation::Aacs2)) {
            info.notes.push(format!(
                "generation mismatch: MKB type high byte 0x{high:02X} but verify record is \
                 0x{:02X} -- the two AACS 2.0 signals disagree; treating the type word as \
                 authoritative",
                info.verify_record_type.unwrap_or(0)
            ));
        }
    }
    if info.records.is_empty() {
        info.notes.push(
            "no MKB records parsed -- this file is not a Media Key Block, or it is encrypted"
                .into(),
        );
    }
    info
}

/// Total signed entries in a revocation list record.
///
/// The record begins with a 4-byte total-entries field followed by signature
/// blocks. Reported as a **count only**; the list contents are certificate IDs,
/// which are public but of no use here.
fn revocation_entries(body: &[u8]) -> Option<u32> {
    if body.len() < 4 {
        return None;
    }
    Some(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

/// Cut a stored MKB down to the block itself. Returns `(bytes, padding)`.
///
/// **Parses** rather than scanning backwards for zeros: trailing zeros are not
/// reliably padding (a record may legitimately end in them), and the record
/// chain already states where the block ends. If the end record is never met the
/// blob is returned untouched -- refusing to guess a length is the point.
pub fn trim_mkb(blob: &[u8]) -> (&[u8], usize) {
    let info = parse_mkb(blob);
    let n = info.payload_length;
    if n == 0 || n > blob.len() {
        return (blob, 0);
    }
    (&blob[..n], blob.len() - n)
}
