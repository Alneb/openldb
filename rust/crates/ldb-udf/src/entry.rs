//! File entries and directories.
//!
//! Ported from `python/disc/udf.py:503-624`.

use crate::ad::{parse_ads, parse_long_ad, Ad, AdType, ExtentKind};
use crate::tag::{
    parse_tag, tag_name, u16le, u32le, verify_crc, FILE_TYPE_DIRECTORY, FILE_TYPE_STREAM_DIRECTORY,
    TAG_EXTENDED_FILE_ENTRY, TAG_FILE_ENTRY, TAG_FILE_IDENTIFIER,
};
use crate::UdfError;

/// A parsed File Entry (tag 261) or Extended File Entry (tag 266).
///
/// The two differ only by a few inserted fields, so they are normalised into one
/// shape here. Keeping two near-identical structs would guarantee that a future
/// fix lands in one of them and not the other.
#[derive(Clone, Debug)]
pub struct FileEntry {
    /// ICB file type (4 directory, 5 regular, ...).
    pub file_type: u8,
    /// How the body addresses the data (short/long/extended/inline).
    pub ad_type: AdType,
    /// The file's size in bytes.
    pub information_length: u64,
    /// The partition this entry lives in.
    pub partition: u16,
    /// The allocation descriptors, empty for an inline entry.
    pub ads: Vec<Ad>,
    /// Content stored inside the entry itself.
    pub inline: Vec<u8>,
    /// The volume's unique id for this entry.
    pub unique_id: u64,
    /// True when this was tag 266 (Extended File Entry).
    pub is_extended: bool,
}

impl FileEntry {
    /// True for a directory or a stream directory.
    pub fn is_directory(&self) -> bool {
        self.file_type == FILE_TYPE_DIRECTORY || self.file_type == FILE_TYPE_STREAM_DIRECTORY
    }

    /// Bytes actually addressed by the part of this entry's body we can see.
    ///
    /// For an inline entry that is its content; otherwise the recorded and
    /// hole extents in the entry itself. A [`ExtentKind::NextExtent`] pointer
    /// carries no file bytes (its length is the size of another descriptor),
    /// so the extents behind it are NOT included -- see
    /// [`Self::has_continuations`] and the deferred check in
    /// [`crate::UdfVolume::read_entry_data`].
    pub fn data_span(&self) -> u64 {
        if self.ad_type == AdType::Inline {
            return self.inline.len() as u64;
        }
        self.ads
            .iter()
            .filter(|ad| ad.kind != ExtentKind::NextExtent)
            .map(|ad| u64::from(ad.length))
            .sum()
    }

    /// True when the AD list continues in an Allocation Extent Descriptor.
    ///
    /// Such an entry's full span cannot be known without reading the disc, so
    /// [`parse_file_entry`] can only validate what the entry itself holds.
    pub fn has_continuations(&self) -> bool {
        self.ads.iter().any(|ad| ad.kind == ExtentKind::NextExtent)
    }
}

fn u64le(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[at..at + 8]);
    u64::from_le_bytes(b)
}

/// Parse an (Extended) File Entry from the start of `buf`.
pub fn parse_file_entry(buf: &[u8], partition: u16) -> Result<FileEntry, UdfError> {
    let tag = parse_tag(buf, 0)?;
    // The two layouts differ only in where the variable part begins: the EFE
    // inserts ObjectSize and CreationTime, which pushes L_EA/L_AD from 168/172
    // to 208/212 and the body from 176 to 216.
    let (extended, unique_at, lengths_at, var) = match tag.identifier {
        TAG_FILE_ENTRY => (false, 160usize, 168usize, 176usize),
        TAG_EXTENDED_FILE_ENTRY => (true, 200usize, 208usize, 216usize),
        other => {
            return Err(UdfError::Structure(format!(
                "expected a File Entry, found {}",
                tag_name(other)
            )))
        }
    };
    if buf.len() < var {
        return Err(UdfError::Structure(format!(
            "{} needs at least {var} bytes, got {}",
            tag.name(),
            buf.len()
        )));
    }
    let info_len = u64le(buf, 56);
    let unique_id = u64le(buf, unique_at);
    let l_ea = u32le(buf, lengths_at) as usize;
    let l_ad = u32le(buf, lengths_at + 4) as usize;

    verify_crc(
        buf,
        &tag,
        &format!("{} at block {}", tag.name(), tag.location),
    )?;

    // The ICB tag sits at offset 16 in both; file type is byte 11 of it, and the
    // low three bits of its flags word select the allocation descriptor form.
    let file_type = buf[16 + 11];
    let ad_type = AdType::from_icb_flags(u16le(buf, 16 + 18))?;

    if var + l_ea + l_ad > buf.len() {
        return Err(UdfError::Structure(format!(
            "{} at block {}: L_EA({l_ea}) + L_AD({l_ad}) overruns the {}-byte entry",
            tag.name(),
            tag.location,
            buf.len()
        )));
    }
    let body = &buf[var + l_ea..var + l_ea + l_ad];
    if ad_type == AdType::Inline {
        // Small files (and many empty directories) keep their whole content
        // inside the entry. ECMA-167 4/14.9: information_length is the number
        // of bytes the file holds, so it cannot exceed what the entry's body
        // (the only place inline content can live) actually contains. Believing
        // a larger number is what let one 2 KiB structure drive a huge read.
        if info_len > body.len() as u64 {
            return Err(UdfError::Structure(format!(
                "{} at block {}: information length {info_len} exceeds its {}-byte inline \
                 body -- a file cannot be longer than the extents that hold it",
                tag.name(),
                tag.location,
                body.len()
            )));
        }
        let n = (info_len as usize).min(body.len());
        return Ok(FileEntry {
            file_type,
            ad_type,
            information_length: info_len,
            partition,
            ads: Vec::new(),
            inline: body[..n].to_vec(),
            unique_id,
            is_extended: extended,
        });
    }
    let ads = parse_ads(body, ad_type, partition)?;
    // Same invariant for extent-addressed files: information_length must fit
    // inside the sum of the extent lengths. A `NextExtent` pointer contributes
    // no bytes of its own -- the extents behind it live in another descriptor,
    // which parse_file_entry has no volume to read -- so the full check is
    // completed by `UdfVolume::read_entry_data` once the list is spliced.
    if !ads.iter().any(|ad| ad.kind == ExtentKind::NextExtent) {
        let span: u64 = ads.iter().map(|ad| u64::from(ad.length)).sum();
        if info_len > span {
            return Err(UdfError::Structure(format!(
                "{} at block {}: information length {info_len} exceeds the {span} byte(s) \
                 its extent list allocates -- a file cannot be longer than the extents that \
                 hold it",
                tag.name(),
                tag.location
            )));
        }
    }
    Ok(FileEntry {
        file_type,
        ad_type,
        information_length: info_len,
        partition,
        ads,
        inline: Vec::new(),
        unique_id,
        is_extended: extended,
    })
}

/// One File Identifier Descriptor: a name plus a pointer to its ICB.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DirEntry {
    /// The decoded name (empty for the parent entry).
    pub name: String,
    /// The ICB's logical block.
    pub block: u32,
    /// The ICB's partition reference.
    pub partition: u16,
    /// True for a child directory.
    pub is_directory: bool,
    /// True for the `..` entry.
    pub is_parent: bool,
    /// True when the hidden flag is set.
    pub is_hidden: bool,
    /// True when the descriptor is marked deleted.
    pub is_deleted: bool,
}

/// Walk a directory's contents as a run of File Identifier Descriptors.
///
/// The parent entry (`..`, characteristics bit 3) is **kept** rather than
/// dropped, so a caller can tell a real empty directory from a truncated read: a
/// valid UDF directory always has one.
pub fn parse_directory(data: &[u8]) -> Result<Vec<DirEntry>, UdfError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 38 <= data.len() {
        let tag = match parse_tag(data, off) {
            Ok(t) => t,
            // Trailing padding, not a descriptor.
            Err(_) => break,
        };
        if tag.identifier != TAG_FILE_IDENTIFIER {
            break;
        }
        let chars = data[off + 18];
        let l_fi = usize::from(data[off + 19]);
        // The ICB field at +20 is a long_ad: its location is at +24, not +20.
        let (_len, _kind, block, part) = parse_long_ad(data, off + 20)?;
        let l_iu = usize::from(u16le(data, off + 36));
        let name_at = off + 38 + l_iu;
        let is_parent = chars & 0x08 != 0;
        let name = if is_parent {
            String::new()
        } else {
            let end = (name_at + l_fi).min(data.len());
            if name_at >= data.len() {
                String::new()
            } else {
                crate::tag::decode_dstring(&data[name_at..end])?
            }
        };
        out.push(DirEntry {
            name,
            block,
            partition: part,
            is_directory: chars & 0x02 != 0,
            is_parent,
            is_hidden: chars & 0x01 != 0,
            is_deleted: chars & 0x04 != 0,
        });
        // 4/14.4.9: the whole descriptor is padded to a 4-byte boundary.
        let total = 38 + l_iu + l_fi;
        off += total + ((4 - (total % 4)) % 4);
    }
    Ok(out)
}
