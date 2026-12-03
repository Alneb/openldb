//! Partitions -- turning a `(partition, logical block)` pair into an LBA.
//!
//! Ported from `python/disc/udf.py:399-492`.
//!
//! This is the layer that makes real Blu-rays work. A UDF 2.50 BD-ROM keeps its
//! file entries inside a **metadata file**, so "logical block 12 of partition 0"
//! is not a fixed offset from the start of the disc at all -- it is an offset
//! into a file whose own extents must be resolved first. Modelling that here
//! keeps every caller identical and confines the difference to one place.

use crate::ad::Ad;
use crate::source::SectorSource;
use crate::UdfError;

/// Largest number of blocks a single metadata-partition read allocates.
/// 2048 sectors is 4 MiB at the standard 2048-byte block size (and the same
/// 1 MiB ceiling the file reader uses at a 512-byte block size).
const MAX_READ_BLOCKS: usize = 2048;

/// A logical block address space that can be read.
///
/// # Why an enum and not a trait object
///
/// The set is closed -- ECMA-167 has exactly these two shapes that a read-only
/// optical disc can present -- so `match` is exhaustive and a third kind cannot
/// be added without every site being made to handle it. A `Box<dyn Partition>`
/// would also force each partition to hold its own borrow of the sector source,
/// which is the one thing that cannot be shared.
pub enum Partition {
    /// Type 1: a fixed offset into the disc.
    Physical(PhysicalPartition),
    /// Type 2: the address space is a file.
    Metadata(MetadataPartition),
}

/// A type-1 map: logical block N is simply `start + N`.
pub struct PhysicalPartition {
    /// The UDF partition NUMBER this map refers to.
    pub number: u16,
    /// First physical LBA of the partition.
    pub start: u32,
    /// Length in blocks.
    pub length: u32,
    /// Read as physical with the sparing table **not** applied. Announced,
    /// never silent.
    pub sparable: bool,
}

impl PhysicalPartition {
    /// The physical LBA of a logical block.
    pub fn to_lba(&self, block: u32) -> u64 {
        u64::from(self.start) + u64::from(block)
    }
    /// Read blocks, refusing a run that leaves the partition.
    pub fn read(
        &self,
        src: &mut dyn SectorSource,
        block: u32,
        count: usize,
    ) -> Result<Vec<u8>, UdfError> {
        if u64::from(block) + count as u64 > u64::from(self.length) {
            return Err(UdfError::Structure(format!(
                "read of {count} block(s) at {block} runs past the end of partition {} \
                 ({} blocks)",
                self.number, self.length
            )));
        }
        src.read(self.to_lba(block), count)
    }
}

/// A type-2 **metadata** map (UDF 2.50): the address space IS a file.
///
/// The metadata file's own File Entry lives in the underlying physical
/// partition; its extents, concatenated, form this partition's blocks. Most
/// BD-ROMs are laid out this way, which is why a reader that only handles type-1
/// maps opens a DVD fine and then fails on a Blu-ray.
pub struct MetadataPartition {
    /// The UDF partition NUMBER this map refers to.
    pub number: u16,
    /// Where the metadata file's extents live.
    pub physical: PhysicalPartition,
    /// Only recorded extents carry bytes; unrecorded ones still **consume
    /// address space** and must read as zeros rather than being skipped, or
    /// every block after them would be off by the gap's size.
    pub extents: Vec<Ad>,
    /// Sector size used to divide extent lengths into blocks.
    pub block_size: usize,
}

impl MetadataPartition {
    /// The extent holding `block`, the byte block offset inside it, and how
    /// many of its blocks remain from there.
    fn extent_at(&self, block: u32) -> Result<(&Ad, u64, u64), UdfError> {
        let bs = self.block_size as u64;
        let mut cursor: u64 = 0;
        for ad in &self.extents {
            let span = u64::from(ad.length).div_ceil(bs);
            if u64::from(block) < cursor + span {
                let offset = u64::from(block) - cursor;
                return Ok((ad, offset, span - offset));
            }
            cursor += span;
        }
        Err(UdfError::Structure(format!(
            "metadata partition block {block} is past the end of the metadata file \
             ({cursor} blocks)"
        )))
    }

    /// How many blocks the metadata file has from `block` to its end.
    ///
    /// This counts across extent boundaries: a caller may legitimately read a
    /// run that starts in one extent and continues into the next, and clamping
    /// to the current extent alone would silently return fewer blocks than
    /// asked for.
    fn remaining_blocks(&self, block: u32) -> Result<u64, UdfError> {
        let bs = self.block_size as u64;
        let want = u64::from(block);
        let mut cursor: u64 = 0;
        let mut total: u64 = 0;
        let mut found = false;
        for ad in &self.extents {
            let span = u64::from(ad.length).div_ceil(bs);
            let start = cursor;
            cursor += span;
            if want < start {
                total += span;
                found = true;
            } else if want < cursor {
                total += cursor - want;
                found = true;
            }
        }
        if !found {
            return Err(UdfError::Structure(format!(
                "metadata partition block {block} is past the end of the metadata file \
                 ({cursor} blocks)"
            )));
        }
        Ok(total)
    }

    /// `(physical block, or None for a hole; blocks remaining in this extent)`.
    fn map(&self, block: u32) -> Result<(Option<u32>, u32), UdfError> {
        let (ad, offset, left) = self.extent_at(block)?;
        if !ad.recorded() {
            return Ok((None, left as u32));
        }
        // A disc-controlled block near u32::MAX plus an in-extent offset would
        // wrap to a small block under a release build and silently read the
        // wrong bytes. That is a malformed address, not a read.
        let phys = ad.block.checked_add(offset as u32).ok_or_else(|| {
            UdfError::Structure(format!(
                "metadata extent at block {} plus offset {offset} runs past the block \
                 address space (would wrap)",
                ad.block
            ))
        })?;
        Ok((Some(phys), left as u32))
    }

    /// The physical LBA of a metadata block, or `None` for a hole.
    pub fn to_lba(&self, block: u32) -> Option<u64> {
        self.map(block)
            .ok()
            .and_then(|(p, _)| p)
            .map(|p| self.physical.to_lba(p))
    }

    /// Read blocks across extent boundaries, zero-filling holes.
    ///
    /// `count` is clamped to what the metadata file actually has left and to a
    /// fixed sector maximum, so neither the resident allocation below nor the
    /// read loop is driven by an unchecked caller length.
    pub fn read(
        &self,
        src: &mut dyn SectorSource,
        mut block: u32,
        mut count: usize,
    ) -> Result<Vec<u8>, UdfError> {
        let remaining = self.remaining_blocks(block)?;
        let remaining = usize::try_from(remaining).unwrap_or(usize::MAX);
        count = count.min(remaining).min(MAX_READ_BLOCKS);
        let mut out = Vec::with_capacity(count * self.block_size);
        while count > 0 {
            let (phys, run) = self.map(block)?;
            let take = count.min(run as usize).max(1);
            match phys {
                None => out.extend(std::iter::repeat_n(0u8, take * self.block_size)),
                Some(p) => out.extend(self.physical.read(src, p, take)?),
            }
            block += take as u32;
            count -= take;
        }
        Ok(out)
    }
}

impl Partition {
    /// The UDF partition number either shape refers to.
    pub fn number(&self) -> u16 {
        match self {
            Partition::Physical(p) => p.number,
            Partition::Metadata(m) => m.number,
        }
    }

    /// A human label, for reports.
    pub fn kind(&self) -> &'static str {
        match self {
            Partition::Physical(p) if p.sparable => "sparable (sparing table NOT applied)",
            Partition::Physical(_) => "physical",
            Partition::Metadata(_) => "metadata",
        }
    }

    /// The physical LBA of `block`, or `None` when there is no fixed one.
    ///
    /// Reported by `ls --lba` so a file's location on the physical disc can be
    /// checked by hand against a raw read. Metadata-partition blocks
    /// legitimately answer `None` only if unmapped.
    pub fn to_lba(&self, block: u32) -> Option<u64> {
        match self {
            Partition::Physical(p) => Some(p.to_lba(block)),
            Partition::Metadata(m) => m.to_lba(block),
        }
    }

    /// Read blocks through whichever map this partition uses.
    pub fn read(
        &self,
        src: &mut dyn SectorSource,
        block: u32,
        count: usize,
    ) -> Result<Vec<u8>, UdfError> {
        match self {
            Partition::Physical(p) => p.read(src, block, count),
            Partition::Metadata(m) => m.read(src, block, count),
        }
    }
}
