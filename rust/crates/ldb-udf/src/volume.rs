//! The volume: open it, resolve paths, list directories, read files.
//!
//! Ported from `python/disc/udf.py:627-949`.

use crate::ad::{parse_ads, Ad, AdType, ExtentKind};
use crate::entry::{parse_directory, parse_file_entry, DirEntry, FileEntry};
use crate::partition::{MetadataPartition, Partition, PhysicalPartition};
use crate::source::{CachedSectors, SectorSource};
use crate::tag::{
    check_tag, decode_dstring_field, parse_tag, u16le, u32le, TAG_ALLOCATION_EXTENT, TAG_ANCHOR,
    TAG_FILE_SET, TAG_INDIRECT_ENTRY, TAG_LOGICAL_VOLUME, TAG_PARTITION, TAG_PRIMARY_VOLUME,
    TAG_TERMINATING,
};
use crate::UdfError;

use std::collections::BTreeMap;

/// What the volume descriptors say about themselves -- for the report.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct VolumeInfo {
    /// Primary Volume Descriptor's volume identifier.
    pub volume_identifier: String,
    /// Volume Set Identifier.
    pub volume_set_identifier: String,
    /// Logical Volume Identifier.
    pub logical_volume_identifier: String,
    /// File Set Identifier.
    pub file_set_identifier: String,
    /// Logical block size, from the source (or the LVD's agreement with it).
    pub block_size: usize,
    /// UDF revision, e.g. `2.50`.
    pub udf_revision: String,
    /// One label per partition, as built.
    pub partition_kinds: Vec<String>,
    /// LBA the anchor was found at.
    pub anchor_lba: u64,
    /// Everything the reader wants a human to know but that is not an error --
    /// an unapplied sparing table, a block-size disagreement. **Never silent.**
    pub notes: Vec<String>,
}

/// One run of a file on the disc: see [`UdfVolume::extents`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscExtent {
    /// Where in the file it starts, in bytes.
    pub offset: u64,
    pub bytes: u64,
    pub first_sector: u64,
    pub sector_size: u64,
}

/// The disc sectors holding bytes `from..to` of a file, as `(first, count)`.
pub fn sectors_between(extents: &[DiscExtent], from: u64, to: u64) -> Vec<(u64, u64)> {
    extents
        .iter()
        .filter_map(|e| {
            let start = from.max(e.offset);
            let end = to.min(e.offset.saturating_add(e.bytes));
            if start >= end || e.sector_size == 0 {
                return None;
            }
            let first = (start - e.offset) / e.sector_size;
            let stop = (end - e.offset).div_ceil(e.sector_size);
            Some((e.first_sector + first, stop - first))
        })
        .collect()
}

/// An opened UDF volume.
pub struct UdfVolume<S: SectorSource> {
    source: CachedSectors<S>,
    /// What the descriptors said.
    pub info: VolumeInfo,
    /// The partition maps, indexed by partition reference number.
    pub partitions: Vec<Partition>,
    root_ad: Ad,
}

impl<S: SectorSource> UdfVolume<S> {
    /// Open a UDF volume, caching sectors -- the normal entry point.
    pub fn open(source: S) -> Result<Self, UdfError> {
        let block_size = source.block_size();
        let mut me = Self {
            source: CachedSectors::new(source),
            info: VolumeInfo {
                block_size,
                ..Default::default()
            },
            partitions: Vec::new(),
            root_ad: Ad::at(0, 0),
        };
        me.load()?;
        Ok(me)
    }

    /// `(cache hits, cache misses)` so far.
    pub fn cache_stats(&self) -> (u64, u64) {
        (self.source.hits, self.source.misses)
    }

    /// Mutable access to the sector source under the cache.
    ///
    /// The bus-encryption flow needs the DRIVE while the volume owns it; the
    /// cache stays above, so anything done through this accessor is seen by
    /// the cache as ordinary reads.
    pub fn source_mut(&mut self) -> &mut S {
        self.source.inner_mut()
    }

    fn descriptor(&mut self, lba: u64) -> Result<Vec<u8>, UdfError> {
        self.source.read(lba, 1)
    }

    /// The AVDP is **required** at LBA 256; 512 is tried as the alternate.
    ///
    /// Trying 256 first is not a guess -- ECMA-167 3/8.4 mandates it -- but a
    /// scratched disc can lose it. The other documented copies (N-256 and the
    /// last sector) are NOT tried: a `SectorSource` does not know its length.
    fn find_anchor(&mut self) -> Result<Vec<u8>, UdfError> {
        let mut tried = Vec::new();
        for lba in [256u64, 512] {
            match self.descriptor(lba).and_then(|buf| {
                check_tag(&buf, TAG_ANCHOR, &format!("anchor at LBA {lba}"), true).map(|_| buf)
            }) {
                Ok(buf) => {
                    self.info.anchor_lba = lba;
                    return Ok(buf);
                }
                Err(e) => tried.push(format!("LBA {lba}: {e}")),
            }
        }
        Err(UdfError::NotUdf {
            tried: tried.join("; "),
        })
    }

    fn load(&mut self) -> Result<(), UdfError> {
        let anchor = self.find_anchor()?;
        // extent_ad: length in bytes, then location, at offset 16. The tag
        // alone is 16 bytes, so a truncated read (16-23 bytes) that passed the
        // tag check must be refused BEFORE the fields are sliced out of it.
        need(&anchor, 24, "anchor")?;
        let vds_len = u32le(&anchor, 16);
        let vds_loc = u32le(&anchor, 20);
        let mut lvd: Option<Vec<u8>> = None;
        let mut partition_descs: BTreeMap<u16, (u32, u32)> = BTreeMap::new();
        // A crafted anchor can claim ~2 M descriptors. UDF needs a handful; 64
        // is already generous, and the loop also stops at the first descriptor
        // that is not valid -- a bad sector in the sequence ends it rather than
        // provoking a sector read for every block the disc claimed.
        let count = (vds_len as usize / self.info.block_size)
            .max(1)
            .min(MAX_VDS_DESCRIPTORS);
        for i in 0..count {
            let buf = match self.descriptor(u64::from(vds_loc) + i as u64) {
                Ok(b) => b,
                Err(_) => break,
            };
            let tag = match parse_tag(&buf, 0) {
                Ok(t) => t,
                Err(_) => break,
            };
            if tag.identifier == TAG_TERMINATING {
                break;
            }
            // Every descriptor below is read at fixed offsets; a short sector (the
            // tail of a truncated image) must be an error, not a slice panic.
            need(&buf, 512, &tag.name())?;
            match tag.identifier {
                TAG_PRIMARY_VOLUME => {
                    self.info.volume_identifier = decode_dstring_field(&buf[24..56])?;
                    self.info.volume_set_identifier = decode_dstring_field(&buf[72..200])?;
                }
                TAG_PARTITION => {
                    let number = u16le(&buf, 22);
                    let start = u32le(&buf, 188);
                    let length = u32le(&buf, 192);
                    partition_descs.insert(number, (start, length));
                }
                TAG_LOGICAL_VOLUME => lvd = Some(buf),
                _ => {}
            }
        }
        let lvd = lvd.ok_or_else(|| {
            UdfError::Structure(
                "no Logical Volume Descriptor in the volume descriptor sequence".into(),
            )
        })?;

        self.info.logical_volume_identifier = decode_dstring_field(&lvd[84..212])?;
        let lv_block = u32le(&lvd, 212) as usize;
        if lv_block != 0 && lv_block != self.info.block_size {
            self.info.notes.push(format!(
                "logical block size is {lv_block} B but the drive reports {} B; using the \
                 drive's",
                self.info.block_size
            ));
        }
        // The Domain Identifier's suffix carries the UDF revision as BCD.
        let domain = &lvd[216..248];
        if domain[1..24].starts_with(b"*OSTA UDF Compliant") {
            // The UDF domain regid's 8-byte suffix is UDFRevision (Uint16) at
            // +24, DomainFlags at +26. Reading the revision at +25 picks up its
            // high byte together with the flags and reports impossible versions
            // like "3.02" -- UDF stops at 2.60.
            let rev = u16le(domain, 24);
            self.info.udf_revision = format!("{:X}.{:02X}", rev >> 8, rev & 0xFF);
        }

        self.build_partitions(&lvd, &partition_descs)?;

        // LogicalVolumeContentsUse (offset 248) is a long_ad pointing at the
        // File Set Descriptor, in logical-volume address space.
        let fsd_ads = parse_ads(&lvd[248..264], AdType::Long, 0)?;
        let fsd_ad = *fsd_ads.first().ok_or_else(|| {
            UdfError::Structure("the Logical Volume Descriptor names no File Set".into())
        })?;
        let fsd = self.read_partition(fsd_ad.partition, fsd_ad.block, 1)?;
        need(&fsd, 416, "File Set Descriptor")?;
        check_tag(&fsd, TAG_FILE_SET, "File Set Descriptor", true)?;
        self.info.file_set_identifier = decode_dstring_field(&fsd[304..336])?;
        let root_ads = parse_ads(&fsd[400..416], AdType::Long, fsd_ad.partition)?;
        self.root_ad = *root_ads.first().ok_or_else(|| {
            UdfError::Structure("the File Set Descriptor names no root directory".into())
        })?;
        Ok(())
    }

    /// Turn the partition map table into an **indexable list**.
    ///
    /// Order matters and is the whole point: a `long_ad`'s partition reference
    /// number is an index into THIS list, not a UDF partition number, and the
    /// two are equal only by coincidence on simple discs.
    fn build_partitions(
        &mut self,
        lvd: &[u8],
        descs: &BTreeMap<u16, (u32, u32)>,
    ) -> Result<(), UdfError> {
        let n_maps = u32le(lvd, 268);
        let mut off = 440usize;
        for _ in 0..n_maps {
            if off + 2 > lvd.len() {
                return Err(UdfError::Structure(
                    "partition map table runs past the LVD".into(),
                ));
            }
            let map_type = lvd[off];
            let map_len = usize::from(lvd[off + 1]);
            // Type 1 is 6 bytes, type 2 is 64; anything shorter, or running past
            // the descriptor, would be read out of bounds below.
            let min_len = if map_type == 2 { 64 } else { 6 };
            if map_len < min_len || off + map_len > lvd.len() {
                return Err(UdfError::Structure(format!(
                    "partition map type {map_type} at LVD+{off} declares {map_len} bytes \
                     (needs {min_len}, {} remain)",
                    lvd.len() - off
                )));
            }
            match map_type {
                1 => {
                    let number = u16le(lvd, off + 4);
                    let p = physical(number, descs, false)?;
                    self.partitions.push(Partition::Physical(p));
                }
                2 => {
                    let p = self.type2_partition(lvd, off, descs)?;
                    self.partitions.push(p);
                }
                other => {
                    return Err(UdfError::Structure(format!(
                        "unsupported partition map type {other}"
                    )))
                }
            }
            off += map_len;
        }
        self.info.partition_kinds = self
            .partitions
            .iter()
            .map(|p| p.kind().to_string())
            .collect();
        Ok(())
    }

    /// Virtual / sparable / metadata maps all share type 2; the regid says
    /// which, and each gets a **different honest answer**.
    fn type2_partition(
        &mut self,
        lvd: &[u8],
        off: usize,
        descs: &BTreeMap<u16, (u32, u32)>,
    ) -> Result<Partition, UdfError> {
        let ident = &lvd[off + 4..off + 36];
        let name: &[u8] = {
            let raw = &ident[1..24];
            let end = raw
                .iter()
                .rposition(|&b| b != 0 && b != b' ')
                .map_or(0, |i| i + 1);
            &raw[..end]
        };
        let number = u16le(lvd, off + 38);

        if name.starts_with(b"*UDF Metadata Partition") {
            let phys = physical(number, descs, false)?;
            let file_loc = u32le(lvd, off + 40);
            let buf = phys.read(&mut self.source, file_loc, 1)?;
            // The metadata FILE lives in the underlying physical partition, so
            // its own short_ads resolve against THAT map's reference number --
            // not against the metadata partition they are about to define.
            let home = self
                .partitions
                .iter()
                .position(|p| matches!(p, Partition::Physical(pp) if pp.number == number))
                .unwrap_or(self.partitions.len()) as u16;
            let meta_fe = parse_file_entry(&buf, home)?;
            if meta_fe.ad_type == AdType::Inline {
                return Err(UdfError::Structure(
                    "metadata file is stored inline, which UDF 2.50 does not permit".into(),
                ));
            }
            self.info.notes.push(format!(
                "metadata partition: file entry at partition block {file_loc} (LBA {}), \
                 {} extent(s)",
                phys.to_lba(file_loc),
                meta_fe.ads.len()
            ));
            let block_size = self.info.block_size;
            return Ok(Partition::Metadata(MetadataPartition {
                number,
                physical: phys,
                extents: meta_fe.ads,
                block_size,
            }));
        }
        if name.starts_with(b"*UDF Sparable Partition") {
            self.info.notes.push(
                "sparable partition: the sparing table is NOT applied, so a remapped \
                 defective block would read as its original content"
                    .into(),
            );
            return Ok(Partition::Physical(physical(number, descs, true)?));
        }
        if name.starts_with(b"*UDF Virtual Partition") {
            // Refused BY NAME, not guessed at.
            return Err(UdfError::Unsupported(
                "virtual partitions (BD-R sequential / VAT) are not supported; the Virtual \
                 Allocation Table would have to be read first"
                    .into(),
            ));
        }
        Err(UdfError::Unsupported(format!(
            "unknown type-2 partition map {:?}",
            String::from_utf8_lossy(name)
        )))
    }

    fn read_partition(&mut self, ref_: u16, block: u32, count: usize) -> Result<Vec<u8>, UdfError> {
        let idx = usize::from(ref_);
        if idx >= self.partitions.len() {
            return Err(UdfError::Structure(format!(
                "partition reference {ref_} but the volume declares only {} partition map(s)",
                self.partitions.len()
            )));
        }
        // Split the borrow: the partition table and the sector source are
        // separate fields, so reading through one while indexing the other is
        // fine -- but only if the compiler can SEE they are separate.
        let Self {
            partitions, source, ..
        } = self;
        partitions[idx].read(source, block, count)
    }

    /// The physical LBA of `(partition, block)`, when the map has one.
    pub fn to_lba(&self, ref_: u16, block: u32) -> Option<u64> {
        self.partitions
            .get(usize::from(ref_))
            .and_then(|p| p.to_lba(block))
    }

    /// Where a file's bytes lie on the disc, for showing it; reading goes
    /// through [`Self::read_entry_data`], which is the authority.
    ///
    /// Best effort by design: holes, extents behind a continuation descriptor
    /// and extents the partition map does not lay out in one run are left out
    /// rather than guessed.
    pub fn extents(&self, entry: &FileEntry) -> Vec<DiscExtent> {
        let bs = self.info.block_size as u64;
        let mut at = 0u64;
        let mut out = Vec::new();
        if entry.ad_type == AdType::Inline || bs == 0 {
            return out;
        }
        for ad in &entry.ads {
            if ad.kind == ExtentKind::NextExtent {
                break;
            }
            let bytes = u64::from(ad.length);
            let sectors = bytes.div_ceil(bs);
            if ad.recorded() && sectors > 0 {
                let last = u32::try_from(sectors - 1)
                    .ok()
                    .and_then(|n| ad.block.checked_add(n));
                let ends = (
                    self.to_lba(ad.partition, ad.block),
                    last.and_then(|b| self.to_lba(ad.partition, b)),
                );
                if let (Some(first), Some(last)) = ends {
                    if last.checked_sub(first) == Some(sectors - 1) {
                        out.push(DiscExtent {
                            offset: at,
                            bytes,
                            first_sector: first,
                            sector_size: bs,
                        });
                    }
                }
            }
            at = at.saturating_add(bytes);
        }
        out
    }

    /// Read the File Entry an allocation descriptor points at.
    ///
    /// Follows Indirect Entries, which some writers use for strategy 4096. The
    /// hop count is **bounded** because a corrupt disc can point one at itself,
    /// and an unbounded follow would simply hang.
    fn entry_at(&mut self, ad: Ad) -> Result<FileEntry, UdfError> {
        let (mut block, mut part) = (ad.block, ad.partition);
        for _hop in 0..8 {
            let buf = self.read_partition(part, block, 1)?;
            let tag = parse_tag(&buf, 0)?;
            if tag.identifier == TAG_INDIRECT_ENTRY {
                need(&buf, 52, "Indirect Entry")?;
                let nxt = parse_ads(&buf[36..52], AdType::Long, part)?;
                let n = nxt
                    .first()
                    .ok_or_else(|| UdfError::Structure("indirect entry points nowhere".into()))?;
                block = n.block;
                part = n.partition;
                continue;
            }
            return parse_file_entry(&buf, part);
        }
        Err(UdfError::Structure(
            "indirect entry chain too long (loop?)".into(),
        ))
    }

    /// The File Entry an allocation descriptor points at.
    ///
    /// Public because a caller outside the parser legitimately needs to turn a
    /// [`DirEntry`] into its entry -- inventorying `/AACS`, for instance -- and
    /// the alternative is every such caller re-implementing the Indirect Entry
    /// walk.
    pub fn entry_at_public(&mut self, ad: Ad) -> Result<FileEntry, UdfError> {
        self.entry_at(ad)
    }

    /// The root directory's File Entry.
    pub fn root(&mut self) -> Result<FileEntry, UdfError> {
        let ad = self.root_ad;
        self.entry_at(ad)
    }

    /// Tell the sector source that a new logical region of the disc starts here.
    ///
    /// Called before reading each file, so a CSS source re-derives the title
    /// key instead of carrying the previous file's. Harmless everywhere else.
    pub fn begin_region(&mut self) {
        self.source.begin_region();
    }

    /// Read a file's bytes by walking its allocation descriptors.
    ///
    /// `limit`/`offset` exist so a 30 GB stream can be **sampled** without being
    /// pulled through memory -- reading a whole `.m2ts` to look at its first
    /// sector is the kind of thing that works fine on a test image and then
    /// takes twenty minutes on real hardware.
    pub fn read_entry_data(
        &mut self,
        entry: &FileEntry,
        offset: u64,
        limit: Option<u64>,
    ) -> Result<Vec<u8>, UdfError> {
        if entry.ad_type == AdType::Inline {
            let start = (offset as usize).min(entry.inline.len());
            let end = match limit {
                None => entry.inline.len(),
                Some(l) => start.saturating_add(l as usize).min(entry.inline.len()),
            };
            return Ok(entry.inline[start..end].to_vec());
        }

        let want = match limit {
            None => entry.information_length,
            Some(l) => l.min(entry.information_length.saturating_sub(offset)),
        } as usize;

        let bs = self.info.block_size;
        let mut out: Vec<u8> = Vec::with_capacity(want.min(MAX_READ_BYTES));
        let mut pos: u64 = 0; // byte position within the file
        let mut ads = entry.ads.clone();
        let mut i = 0usize;
        let mut continuations = 0usize;
        let mut saw_continuation = false;
        while i < ads.len() && out.len() < want {
            let ad = ads[i];
            i += 1;
            if ad.kind == ExtentKind::NextExtent {
                // Bounded: a corrupt AED that points at itself would otherwise
                // splice itself in forever.
                saw_continuation = true;
                continuations += 1;
                if continuations > MAX_AD_CONTINUATIONS {
                    return Err(UdfError::Structure(format!(
                        "more than {MAX_AD_CONTINUATIONS} allocation extent continuations (loop?)"
                    )));
                }
                // The AD list continues in an Allocation Extent Descriptor.
                let nblocks = ((ad.length as usize).div_ceil(bs)).max(1);
                let buf = self.read_partition(ad.partition, ad.block, nblocks)?;
                check_tag(&buf, TAG_ALLOCATION_EXTENT, "allocation extent", false)?;
                need(&buf, 24, "allocation extent")?;
                let l_ad = u32le(&buf, 20) as usize;
                let more = parse_ads(
                    &buf[24..(24 + l_ad).min(buf.len())],
                    entry.ad_type,
                    ad.partition,
                )?;
                let mut rebuilt = ads[..i].to_vec();
                rebuilt.extend(more);
                rebuilt.extend_from_slice(&ads[i..]);
                ads = rebuilt;
                continue;
            }
            let span = u64::from(ad.length);
            let extent_start = pos;
            pos = pos.saturating_add(span);
            if extent_start.saturating_add(span) <= offset {
                continue;
            }
            // Consume this extent in bounded pieces. One allocation descriptor
            // can claim nearly 1 GiB and a crafted entry can hold hundreds of
            // them; `take` is what keeps a single iteration from reserving or
            // filling an unbounded buffer.
            let mut within = offset.saturating_sub(extent_start);
            while within < span && out.len() < want {
                let take = ((span - within) as usize)
                    .min(want - out.len())
                    .min(MAX_READ_BYTES);
                let before = out.len();
                if !ad.recorded() {
                    // A hole reads as zeros.
                    out.extend(std::iter::repeat_n(0u8, take));
                } else {
                    let first = ad
                        .block
                        .checked_add((within / bs as u64) as u32)
                        .ok_or_else(|| {
                            UdfError::Structure(format!(
                                "extent at block {} plus byte offset {within} runs past the \
                                 block address space (would wrap)",
                                ad.block
                            ))
                        })?;
                    let inner = (within % bs as u64) as usize;
                    let nblocks = (inner + take).div_ceil(bs);
                    let chunk = self.read_partition(ad.partition, first, nblocks)?;
                    let end = (inner + take).min(chunk.len());
                    out.extend_from_slice(&chunk[inner.min(chunk.len())..end]);
                }
                // Advance by what was actually appended, not by what was asked
                // for: a read capped by the partition layer (or cut short by
                // the media) must be continued from the right place, never
                // skipped over.
                let got = out.len() - before;
                if got == 0 {
                    return Err(UdfError::Structure(format!(
                        "extent at block {} delivered no bytes at offset {within}",
                        ad.block
                    )));
                }
                within += got as u64;
            }
        }
        // A continuation's extents were not available at parse time, so the
        // `information_length <= span` invariant could not be settled there.
        // It is settled here: a file that declares more bytes than its whole
        // (spliced) extent list delivers is malformed, not merely short.
        if saw_continuation && out.len() < want {
            return Err(UdfError::Structure(format!(
                "the file entry declares {want} byte(s) but its extent list (with \
                 continuations) delivered only {}",
                out.len()
            )));
        }
        Ok(out)
    }

    /// List a directory, dropping the `..` and deleted entries.
    pub fn listdir(&mut self, entry: &FileEntry) -> Result<Vec<DirEntry>, UdfError> {
        if !entry.is_directory() {
            return Err(UdfError::Structure("not a directory".into()));
        }
        // A directory is metadata, not content. Bounding the whole read keeps a
        // crafted (or merely absurd) directory entry from materialising
        // gigabytes before `parse_directory` rejects it.
        let data = self.read_entry_data(entry, 0, Some(MAX_DIRECTORY_BYTES))?;
        Ok(parse_directory(&data)?
            .into_iter()
            .filter(|e| !e.is_parent && !e.is_deleted)
            .collect())
    }

    /// Resolve an absolute path to its File Entry.
    ///
    /// Name matching is **case-insensitive**: BD and DVD volumes are written in
    /// upper case, and a user typing `/bdmv/index.bdmv` should not silently get
    /// "no such file" on a disc that plainly has it.
    pub fn resolve(&mut self, path: &str) -> Result<FileEntry, UdfError> {
        let mut entry = self.root()?;
        let mut walked: Vec<String> = Vec::new();
        for part in path.replace('\\', "/").split('/').filter(|p| !p.is_empty()) {
            if !entry.is_directory() {
                return Err(UdfError::Structure(format!(
                    "/{} is not a directory",
                    walked.join("/")
                )));
            }
            let children = self.listdir(&entry)?;
            let hit = children
                .iter()
                .find(|c| c.name.to_lowercase() == part.to_lowercase());
            match hit {
                Some(c) => {
                    let ad = Ad::at(c.block, c.partition);
                    walked.push(c.name.clone());
                    entry = self.entry_at(ad)?;
                }
                None => {
                    let have: Vec<&str> =
                        children.iter().take(12).map(|c| c.name.as_str()).collect();
                    return Err(UdfError::NoEntry {
                        name: part.to_string(),
                        at: format!("/{}", walked.join("/")),
                        present: if have.is_empty() {
                            "(empty)".into()
                        } else {
                            have.join(", ")
                        },
                    });
                }
            }
        }
        Ok(entry)
    }

    /// Depth-first walk yielding `(path, dir entry, file entry)`.
    ///
    /// Depth-**bounded** because a malformed disc can contain a directory cycle,
    /// and an unbounded walk would recurse until the process died rather than
    /// reporting the disc as malformed.
    ///
    /// Collected rather than lazily iterated: the walk needs `&mut self` for
    /// every read, and a borrowing iterator would forbid the caller from reading
    /// a file while walking -- which is exactly what `ls -R` does.
    pub fn walk(
        &mut self,
        entry: Option<&FileEntry>,
        prefix: &str,
        max_depth: usize,
    ) -> Result<Vec<(String, DirEntry, FileEntry)>, UdfError> {
        let entry = match entry {
            Some(e) => e.clone(),
            None => self.root()?,
        };
        let mut out = Vec::new();
        if max_depth == 0 {
            return Ok(out);
        }
        for child in self.listdir(&entry)? {
            let path = format!("{prefix}/{}", child.name);
            let sub = match self.entry_at(Ad::at(child.block, child.partition)) {
                Ok(s) => s,
                // A child whose ICB will not parse is skipped, not fatal: one
                // damaged entry must not hide the rest of the tree -- but it is
                // noted, never silent.
                Err(e) => {
                    self.info.notes.push(format!("{path}: entry skipped ({e})"));
                    continue;
                }
            };
            let is_dir = sub.is_directory();
            out.push((path.clone(), child, sub.clone()));
            if is_dir {
                out.extend(self.walk(Some(&sub), &path, max_depth - 1)?);
            }
        }
        Ok(out)
    }
}

/// How many Allocation Extent Descriptors one file may chain through.
const MAX_AD_CONTINUATIONS: usize = 4096;

/// How many volume descriptors one anchor may name. UDF needs a handful; the
/// cap is what turns a crafted `vds_len` from two million sector reads into a
/// quick failure.
const MAX_VDS_DESCRIPTORS: usize = 64;

/// Largest piece read from one allocation descriptor per iteration. A single
/// AD can claim almost 1 GiB, so this is the bound that keeps a crafted entry
/// from materialising an unbounded resident buffer; a legitimate large file is
/// read in these pieces.
const MAX_READ_BYTES: usize = 1 << 20;

/// A directory listing is metadata. Reading more than this and then handing it
/// to `parse_directory` cannot produce a tree anyone can use, so the whole
/// read is capped.
const MAX_DIRECTORY_BYTES: u64 = 64 << 20;

/// Refuse a descriptor shorter than the fixed offsets about to be read from it.
fn need(buf: &[u8], len: usize, what: &str) -> Result<(), UdfError> {
    if buf.len() < len {
        return Err(UdfError::Structure(format!(
            "{what}: {} byte(s) read, the descriptor needs {len} (truncated image?)",
            buf.len()
        )));
    }
    Ok(())
}

/// Build a physical partition from the descriptor sequence.
fn physical(
    number: u16,
    descs: &BTreeMap<u16, (u32, u32)>,
    sparable: bool,
) -> Result<PhysicalPartition, UdfError> {
    let (start, length) = *descs.get(&number).ok_or_else(|| {
        UdfError::Structure(format!(
            "partition map names partition {number}, but no Partition Descriptor for it \
             appeared in the volume descriptor sequence"
        ))
    })?;
    Ok(PhysicalPartition {
        number,
        start,
        length,
        sparable,
    })
}

#[cfg(test)]
mod extent_tests {
    use super::*;

    #[test]
    fn a_files_bytes_are_found_where_the_disc_keeps_them() {
        let data = vec![7u8; 5000];
        let image = crate::testimage::build(&[("A.BIN", &data)]);
        let mut vol = UdfVolume::open(crate::BytesSectors::new(image.clone())).unwrap();
        let entry = vol.resolve("/A.BIN").unwrap();
        let ext = vol.extents(&entry);
        let runs = sectors_between(&ext, 0, 5000);
        assert_eq!(runs.iter().map(|r| r.1).sum::<u64>(), 3);
        let first = runs[0].0 as usize * 2048;
        assert_eq!(image[first..first + 2048], data[..2048]);
    }

    #[test]
    fn a_read_across_two_extents_gives_both_runs() {
        let e = |offset, first_sector| DiscExtent {
            offset,
            bytes: 4096,
            first_sector,
            sector_size: 2048,
        };
        let ext = [e(0, 100), e(4096, 900)];
        assert_eq!(sectors_between(&ext, 2048, 6144), [(101, 1), (900, 1)]);
        assert_eq!(sectors_between(&ext, 4096, 4096), []);
    }
}
