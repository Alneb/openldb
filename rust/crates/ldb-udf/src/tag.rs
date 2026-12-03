//! Descriptor tags, the checksum, the CRC, and OSTA CS0 strings.
//!
//! Ported from `python/disc/udf.py:52-229`.
//!
//! # Why every descriptor is validated twice
//!
//! Every structure is checked by tag **checksum** AND tag **CRC** before it is
//! believed. That is not ceremony. If a region turns out to be encrypted or
//! mis-addressed, the CRC is what distinguishes "this is not UDF" from "this is
//! UDF that says something surprising" -- exactly the confusion this project
//! cannot afford to ship.

use crate::UdfError;

// ECMA-167 4/7.2.1 descriptor tag identifiers. Named rather than numbered at the
// call sites so a mis-read structure fails with a sentence, not a number.
/// Primary Volume Descriptor.
pub const TAG_PRIMARY_VOLUME: u16 = 1;
/// Anchor Volume Descriptor Pointer.
pub const TAG_ANCHOR: u16 = 2;
/// Volume Descriptor Pointer.
pub const TAG_VOLUME_POINTER: u16 = 3;
/// Implementation Use Volume Descriptor.
pub const TAG_IMPL_USE_VOLUME: u16 = 4;
/// Partition Descriptor.
pub const TAG_PARTITION: u16 = 5;
/// Logical Volume Descriptor.
pub const TAG_LOGICAL_VOLUME: u16 = 6;
/// Unallocated Space Descriptor.
pub const TAG_UNALLOCATED_SPACE: u16 = 7;
/// Terminating Descriptor.
pub const TAG_TERMINATING: u16 = 8;
/// Logical Volume Integrity Descriptor.
pub const TAG_LOGICAL_VOLUME_INTEGRITY: u16 = 9;
/// File Set Descriptor.
pub const TAG_FILE_SET: u16 = 256;
/// File Identifier Descriptor.
pub const TAG_FILE_IDENTIFIER: u16 = 257;
/// Allocation Extent Descriptor.
pub const TAG_ALLOCATION_EXTENT: u16 = 258;
/// Indirect Entry.
pub const TAG_INDIRECT_ENTRY: u16 = 259;
/// Terminal Entry.
pub const TAG_TERMINAL_ENTRY: u16 = 260;
/// File Entry.
pub const TAG_FILE_ENTRY: u16 = 261;
/// Extended Attribute Header Descriptor.
pub const TAG_EXTENDED_ATTR_HEADER: u16 = 262;
/// Unallocated Space Entry.
pub const TAG_UNALLOCATED_SPACE_ENTRY: u16 = 263;
/// Space Bitmap Descriptor.
pub const TAG_SPACE_BITMAP: u16 = 264;
/// Partition Integrity Entry.
pub const TAG_PARTITION_INTEGRITY: u16 = 265;
/// Extended File Entry.
pub const TAG_EXTENDED_FILE_ENTRY: u16 = 266;

/// The ECMA-167 name of a tag identifier, or `tag N` for an unmodelled one.
pub fn tag_name(identifier: u16) -> String {
    match identifier {
        TAG_PRIMARY_VOLUME => "PrimaryVolumeDescriptor".into(),
        TAG_ANCHOR => "AnchorVolumeDescriptorPointer".into(),
        TAG_VOLUME_POINTER => "VolumeDescriptorPointer".into(),
        TAG_IMPL_USE_VOLUME => "ImplementationUseVolumeDescriptor".into(),
        TAG_PARTITION => "PartitionDescriptor".into(),
        TAG_LOGICAL_VOLUME => "LogicalVolumeDescriptor".into(),
        TAG_UNALLOCATED_SPACE => "UnallocatedSpaceDescriptor".into(),
        TAG_TERMINATING => "TerminatingDescriptor".into(),
        TAG_LOGICAL_VOLUME_INTEGRITY => "LogicalVolumeIntegrityDescriptor".into(),
        TAG_FILE_SET => "FileSetDescriptor".into(),
        TAG_FILE_IDENTIFIER => "FileIdentifierDescriptor".into(),
        TAG_ALLOCATION_EXTENT => "AllocationExtentDescriptor".into(),
        TAG_INDIRECT_ENTRY => "IndirectEntry".into(),
        TAG_TERMINAL_ENTRY => "TerminalEntry".into(),
        TAG_FILE_ENTRY => "FileEntry".into(),
        TAG_EXTENDED_ATTR_HEADER => "ExtendedAttributeHeaderDescriptor".into(),
        TAG_UNALLOCATED_SPACE_ENTRY => "UnallocatedSpaceEntry".into(),
        TAG_SPACE_BITMAP => "SpaceBitmapDescriptor".into(),
        TAG_PARTITION_INTEGRITY => "PartitionIntegrityEntry".into(),
        TAG_EXTENDED_FILE_ENTRY => "ExtendedFileEntry".into(),
        other => format!("tag {other}"),
    }
}

// ECMA-167 file types (ICB tag field 11). Only the ones a read-only optical disc
// can present are interpreted; anything else is reported by number.
/// Directory (ICB file type 4).
pub const FILE_TYPE_DIRECTORY: u8 = 4;
/// Regular file (5).
pub const FILE_TYPE_REGULAR: u8 = 5;
/// Symbolic link (12).
pub const FILE_TYPE_SYMLINK: u8 = 12;
/// Stream directory (13) — a data-stream directory.
pub const FILE_TYPE_STREAM_DIRECTORY: u8 = 13;

/// CRC-16 as ECMA-167 4/7.2.6 defines it: poly `0x1021`, init 0, unreflected.
///
/// Computed the plain bit-at-a-time way. Descriptors are small and this runs a
/// few thousand times per disc, so a table would buy nothing worth the extra
/// surface to get wrong.
pub fn crc_itu_t(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// The 16-byte descriptor tag every UDF structure starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    /// ECMA-167 descriptor identifier.
    pub identifier: u16,
    /// Descriptor version (2 or 3).
    pub version: u16,
    /// Tag serial number; must match the volume's.
    pub serial: u16,
    /// CRC-16 over the `crc_length` bytes after the tag.
    pub crc: u16,
    /// How many bytes the CRC covers.
    pub crc_length: u16,
    /// Logical block address this descriptor claims to occupy.
    pub location: u32,
}

impl Tag {
    /// [`tag_name`] of this descriptor's identifier.
    pub fn name(&self) -> String {
        tag_name(self.identifier)
    }
}

/// The little-endian integer readers, shared by every descriptor parser.
///
/// One set, not four: the whole crate reads the same on-disc integers, and
/// four private copies of `u16le` is four chances to disagree.
pub(crate) fn u16le(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}
pub(crate) fn u32le(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// Read and checksum-verify the 16-byte tag at `offset`. The CRC is checked
/// separately by [`verify_crc`], because a File Entry accepts two tag ids.
pub fn parse_tag(buf: &[u8], offset: usize) -> Result<Tag, UdfError> {
    if buf.len() < offset + 16 {
        return Err(UdfError::Structure(format!(
            "only {} byte(s) at offset {offset}, a descriptor tag needs 16",
            buf.len().saturating_sub(offset)
        )));
    }
    let raw = &buf[offset..offset + 16];
    let identifier = u16le(raw, 0);
    let version = u16le(raw, 2);
    let checksum = raw[4];
    let serial = u16le(raw, 6);
    let crc = u16le(raw, 8);
    let crc_length = u16le(raw, 10);
    let location = u32le(raw, 12);
    // The tag checksum is the sum of the tag's own 16 bytes with byte 4 (the
    // checksum itself) excluded. A structure that fails this was never a tag.
    let want = raw[..4].iter().map(|&b| u32::from(b)).sum::<u32>()
        + raw[5..16].iter().map(|&b| u32::from(b)).sum::<u32>();
    let want = (want & 0xFF) as u8;
    if want != checksum {
        return Err(UdfError::NotADescriptor {
            offset,
            stored: checksum,
            computed: want,
        });
    }
    Ok(Tag {
        identifier,
        version,
        serial,
        crc,
        crc_length,
        location,
    })
}

/// Parse a tag, require it to be the one we came for, and verify its CRC.
///
/// `where_` is a human phrase like "root directory ICB" -- the whole value of
/// this function is that a failure names which *structure* went wrong, not just
/// which byte.
pub fn check_tag(buf: &[u8], expect: u16, where_: &str, want_crc: bool) -> Result<Tag, UdfError> {
    let tag = parse_tag(buf, 0)?;
    if tag.identifier != expect {
        return Err(UdfError::Structure(format!(
            "{where_}: expected {} but found {}",
            tag_name(expect),
            tag.name()
        )));
    }
    if want_crc {
        verify_crc(buf, &tag, where_)?;
    }
    Ok(tag)
}

/// Verify a parsed tag's CRC over the bytes that follow it.
///
/// Split out of [`check_tag`] because a File Entry checks the same thing but
/// cannot use `check_tag` itself: an entry accepts TWO tag ids (261 and 266),
/// and `check_tag` hard-codes one. `where_` is a human phrase like "root
/// directory ICB" -- a failure names which *structure* went wrong, not just
/// which byte.
pub fn verify_crc(buf: &[u8], tag: &Tag, where_: &str) -> Result<(), UdfError> {
    if tag.crc_length == 0 {
        return Ok(());
    }
    let available = buf.len().checked_sub(16).ok_or_else(|| {
        UdfError::Structure(format!(
            "{where_}: a descriptor tag needs 16 bytes, only {} were read (truncated image?)",
            buf.len()
        ))
    })?;
    let n = usize::from(tag.crc_length);
    if n > available {
        return Err(UdfError::Structure(format!(
            "{where_}: tag claims {n} CRC bytes but only {available} follow the tag"
        )));
    }
    let got = crc_itu_t(&buf[16..16 + n]);
    if got != tag.crc {
        return Err(UdfError::Structure(format!(
            "{where_}: descriptor CRC mismatch (stored 0x{:04X}, computed 0x{got:04X}) \
             -- the tag is well-formed but its contents are not what was written",
            tag.crc
        )));
    }
    Ok(())
}

/// OSTA CS0 compressed unicode (UDF 2.1.1) into a `String`.
///
/// Byte 0 is the compression id: 8 means one byte per character, 16 means
/// UTF-16BE. A **dstring** additionally stores its used length in the LAST byte
/// of the field; a plain d-string (as in a File Identifier) does not, and is
/// simply as long as it is -- so the length is a parameter of the caller, not
/// something guessed here.
pub fn decode_dstring(raw: &[u8]) -> Result<String, UdfError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let comp = raw[0];
    let body = &raw[1..];
    match comp {
        8 => Ok(body
            .iter()
            .map(|&b| b as char)
            .collect::<String>()
            .trim_end_matches('\0')
            .to_string()),
        16 => {
            let even = if body.len() % 2 == 1 {
                &body[..body.len() - 1]
            } else {
                body
            };
            let units: Vec<u16> = even
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            Ok(String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_string())
        }
        // 254/255 are the "compressed" variants of 8/16 (UDF 2.60): same payload
        // as 8 and 16 respectively. (Mapping by `comp - 246` made 255 into 9 and
        // refused every 16-bit name written that way.)
        254 => decode_dstring(&[&[8u8][..], body].concat()),
        255 => decode_dstring(&[&[16u8][..], body].concat()),
        // Anything else is REPORTED rather than mangled into plausible-looking
        // text -- a filename that is quietly wrong is worse than an error.
        other => Err(UdfError::Structure(format!(
            "unknown OSTA compression id {other}"
        ))),
    }
}

/// A fixed-width dstring field, whose final byte is the used length.
pub fn decode_dstring_field(raw: &[u8]) -> Result<String, UdfError> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let used = usize::from(raw[raw.len() - 1]);
    if used == 0 {
        return Ok(String::new());
    }
    if used > raw.len() - 1 {
        return Err(UdfError::Structure(format!(
            "dstring length {used} exceeds its {}-byte field",
            raw.len()
        )));
    }
    decode_dstring(&raw[..used])
}
