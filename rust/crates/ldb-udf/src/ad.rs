//! Allocation descriptors -- how a file's bytes are addressed.
//!
//! Ported from `python/disc/udf.py:312-396`.

use crate::tag::{u16le, u32le};
use crate::UdfError;

/// ECMA-167 4/14.14.1.1: the top two bits of an extent length are its **type**
/// and the low 30 bits are the byte count.
///
/// Conflating the two is the classic UDF bug: an unrecorded extent would be read
/// as a gigantic recorded one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtentKind {
    /// Allocated and recorded -- real bytes on the disc.
    Recorded,
    /// Allocated, never written. Reads as zeros.
    AllocatedNotRecorded,
    /// Not allocated at all. Reads as zeros.
    NotRecorded,
    /// A continuation of the AD list itself.
    NextExtent,
}

impl ExtentKind {
    /// Decode the two type bits of an extent length.
    pub fn from_bits(bits: u32) -> Self {
        match bits {
            0 => ExtentKind::Recorded,
            1 => ExtentKind::AllocatedNotRecorded,
            2 => ExtentKind::NotRecorded,
            _ => ExtentKind::NextExtent,
        }
    }
    /// True only for [`ExtentKind::Recorded`].
    pub fn recorded(self) -> bool {
        self == ExtentKind::Recorded
    }
}

/// The three encodings of an allocation descriptor, plus "there are none".
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdType {
    /// 8-byte `short_ad`.
    Short,
    /// 16-byte `long_ad`.
    Long,
    /// 20-byte `ext_ad`.
    Extended,
    /// No ADs at all: the data IS the descriptor body.
    Inline,
}

impl AdType {
    /// The low three bits of the ICB flags word select the form.
    pub fn from_icb_flags(flags: u16) -> Result<Self, UdfError> {
        match flags & 0x07 {
            0 => Ok(AdType::Short),
            1 => Ok(AdType::Long),
            2 => Ok(AdType::Extended),
            3 => Ok(AdType::Inline),
            other => Err(UdfError::Structure(format!(
                "cannot parse allocation descriptors of type {other}"
            ))),
        }
    }
    /// Bytes per descriptor in this encoding; `None` for inline entries, which
    /// have no descriptors at all.
    pub fn size(self) -> Option<usize> {
        match self {
            AdType::Short => Some(8),
            AdType::Long => Some(16),
            AdType::Extended => Some(20),
            AdType::Inline => None,
        }
    }
}

/// One allocation descriptor, normalised across the three encodings.
///
/// `partition` is carried explicitly **even for `short_ad`**, where the encoding
/// leaves it implicit, so every extent downstream resolves through the same code
/// path. Leaving it implicit is how a metadata-partition file ends up being read
/// from the physical partition by accident.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Ad {
    /// Bytes.
    pub length: u32,
    /// Whether the extent is recorded, allocated-not-recorded, or not allocated.
    pub kind: ExtentKind,
    /// Logical block within `partition`.
    pub block: u32,
    /// Partition **reference** number.
    pub partition: u16,
}

impl Ad {
    /// True when these bytes are actually on the disc.
    pub fn recorded(&self) -> bool {
        self.kind.recorded()
    }
    /// A bare pointer at a descriptor, used when following an ICB.
    pub fn at(block: u32, partition: u16) -> Self {
        Self {
            length: 0,
            kind: ExtentKind::Recorded,
            block,
            partition,
        }
    }
}

/// One 16-byte `long_ad` -> `(length, kind, block, partition)`.
///
/// # Why this is a named helper and not three lines inline
///
/// The location does NOT start at the descriptor's offset: a `long_ad` is a
/// 4-byte ExtentLength followed by the `lb_addr`, so the block number is at `+4`
/// and the partition reference at `+8`. Reading the pair at `+0` instead yields
/// the extent length as a block number and **the low half of the block number as
/// a partition reference** -- which is a plausible small integer, so it fails far
/// away from the mistake with a confusing message. That bug was real (a File
/// Identifier's ICB, session-006, caught by a pressed Blu-ray), and it happened
/// because this parse was hand-rolled in two places. One helper, both callers.
pub fn parse_long_ad(buf: &[u8], off: usize) -> Result<(u32, ExtentKind, u32, u16), UdfError> {
    if buf.len() < off + 16 {
        return Err(UdfError::Structure(format!(
            "a long_ad needs 16 bytes, only {} are left at offset {off}",
            buf.len().saturating_sub(off)
        )));
    }
    let raw_len = u32le(buf, off);
    let block = u32le(buf, off + 4);
    let partition = u16le(buf, off + 8);
    Ok((
        raw_len & 0x3FFF_FFFF,
        ExtentKind::from_bits(raw_len >> 30),
        block,
        partition,
    ))
}

/// Parse a packed run of allocation descriptors.
pub fn parse_ads(buf: &[u8], ad_type: AdType, home_partition: u16) -> Result<Vec<Ad>, UdfError> {
    let size = ad_type.size().ok_or_else(|| {
        UdfError::Structure("cannot parse allocation descriptors of an inline entry".into())
    })?;
    let mut ads = Vec::new();
    if buf.len() < size {
        return Ok(ads);
    }
    let mut off = 0usize;
    while off + size <= buf.len() {
        let raw_len = u32le(buf, off);
        let (length, kind) = (raw_len & 0x3FFF_FFFF, ExtentKind::from_bits(raw_len >> 30));
        if length == 0 && kind == ExtentKind::Recorded {
            // A zero-length recorded extent ends the list.
            break;
        }
        let (block, part) = match ad_type {
            AdType::Short => (u32le(buf, off + 4), home_partition),
            AdType::Long => {
                let (_l, _k, b, p) = parse_long_ad(buf, off)?;
                (b, p)
            }
            // `ext_ad` is a long_ad with two extra length fields in front of the
            // lb_addr, so its location sits 8 bytes further along.
            AdType::Extended => (u32le(buf, off + 12), u16le(buf, off + 16)),
            AdType::Inline => unreachable!("size() returned None for Inline"),
        };
        ads.push(Ad {
            length,
            kind,
            block,
            partition: part,
        });
        off += size;
    }
    Ok(ads)
}
