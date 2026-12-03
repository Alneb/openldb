//! Where sectors come from.
//!
//! Ported from `python/disc/udf.py:232-309`.
//!
//! The walker never talks to a drive directly. That is what lets the entire
//! filesystem layer be tested against a synthetic image with no hardware, and
//! lets a recorded capture be replayed offline -- the same property the SDF work
//! already relies on.
//!
//! The **drive-backed** source deliberately lives elsewhere (the disc layer),
//! because reading a disc requires the readiness token and this crate is a pure
//! parser with no idea what a drive is.

use crate::UdfError;

/// Anything that can hand back `count` sectors starting at `lba`.
pub trait SectorSource {
    /// Bytes per logical sector (2048 for every optical disc here).
    fn block_size(&self) -> usize;
    /// Read `count` sectors from `lba`. Short reads are allowed at end of media;
    /// a read starting past it is an error.
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError>;

    /// "What follows belongs to a different logical region of the disc."
    ///
    /// A no-op for every plain source, and the whole of DVD correctness for the
    /// CSS one: a **title key covers a title**, and nothing in a sector says
    /// where one title ends and the next begins. The filesystem layer is the
    /// only part that knows — it is opening a new file — so it says so here,
    /// and a source that does not care ignores it.
    ///
    /// It is a defaulted method rather than a separate trait because forgetting
    /// to call it must degrade to "re-derive the key", never to "silently use
    /// the previous title's".
    fn begin_region(&mut self) {}
}

/// A whole image in memory -- the synthetic test fixture. A real ISO goes
/// through [`FileSectors`], which does not load it.
pub struct BytesSectors {
    /// The whole image.
    pub data: Vec<u8>,
    /// Sector size to divide `data` by.
    block_size: usize,
}

impl BytesSectors {
    /// An image in memory at the standard 2048-byte sector size.
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            block_size: 2048,
        }
    }
    /// SCAN-KEEP: companion to `new`, which hardcodes 2048. It is what lets a
    /// synthetic image be tested at a block size the drive would never report.
    pub fn with_block_size(data: Vec<u8>, block_size: usize) -> Self {
        Self { data, block_size }
    }
}

impl SectorSource for BytesSectors {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        let start = (lba as usize).saturating_mul(self.block_size);
        // Saturating: a wild lba saturates `start`, and without this the add
        // below overflows (debug panic) BEFORE the past-the-end check runs.
        let end = start.saturating_add(count.saturating_mul(self.block_size));
        if start >= self.data.len() {
            return Err(UdfError::Structure(format!(
                "read past end of image: lba {lba}"
            )));
        }
        Ok(self.data[start..end.min(self.data.len())].to_vec())
    }
}

/// An image FILE read in place: one `pread` per request, so a 50 GB ISO costs
/// only the sectors asked for.
///
/// Edge behaviour matches [`BytesSectors`] exactly -- a read starting past the
/// end is an error, one straddling the end comes back short -- so the two are
/// interchangeable under a test.
pub struct FileSectors {
    file: std::fs::File,
    len: u64,
    block_size: usize,
}

impl FileSectors {
    /// Open an image file at the standard 2048-byte sector size.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, UdfError> {
        Self::with_block_size(path, 2048)
    }

    /// Open an image file with an explicit sector size.
    pub fn with_block_size(
        path: impl AsRef<std::path::Path>,
        block_size: usize,
    ) -> Result<Self, UdfError> {
        let path = path.as_ref();
        let io = |e: std::io::Error| read_error(format!("{}: {e}", path.display()));
        let file = std::fs::File::open(path).map_err(io)?;
        let meta = file.metadata().map_err(io)?;
        // Regular files only. A device node here would read a disc without the
        // readiness token, which is the invariant `ldb-mmc`'s source exists for.
        if !meta.is_file() {
            return Err(read_error(format!(
                "{}: not a regular file -- FileSectors reads disc IMAGES; a drive is read \
                 through ldb-mmc",
                path.display()
            )));
        }
        Ok(Self {
            file,
            len: meta.len(),
            block_size,
        })
    }

    /// The image's size in bytes, as it was when opened.
    // `is_empty` had no caller anywhere in the workspace and was deleted: a
    // zero-byte image is a failed open, not a state callers plan around.
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.len
    }
}

fn read_error(message: String) -> UdfError {
    UdfError::Read {
        message,
        kind: crate::ReadFailure::Other,
    }
}

impl SectorSource for FileSectors {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        use std::os::unix::fs::FileExt;
        let bs = self.block_size as u64;
        let start = lba
            .checked_mul(bs)
            .filter(|s| *s < self.len)
            .ok_or_else(|| UdfError::Structure(format!("read past end of image: lba {lba}")))?;
        let want = (count as u64).saturating_mul(bs).min(self.len - start);
        let mut buf = vec![0u8; want as usize];
        self.file
            .read_exact_at(&mut buf, start)
            .map_err(|e| read_error(format!("image read at lba {lba}: {e}")))?;
        Ok(buf)
    }
}

/// A small read cache.
///
/// Walking a directory tree re-reads the same metadata sectors constantly, and
/// on a real optical drive every miss is a seek measured in tens of
/// milliseconds. The cache is keyed **per sector** so a large file read (which
/// streams past once) cannot evict the metadata being used repeatedly.
pub struct CachedSectors<S: SectorSource> {
    inner: S,
    limit: usize,
    cache: std::collections::HashMap<u64, Vec<u8>>,
    /// Single-sector reads served from the cache.
    pub hits: u64,
    /// Reads that went to the inner source.
    pub misses: u64,
}

impl<S: SectorSource> CachedSectors<S> {
    /// Wrap a source with the default 4096-sector cache.
    pub fn new(inner: S) -> Self {
        Self::with_limit(inner, 4096)
    }
    /// Wrap a source with an explicit cache size, in sectors.
    pub fn with_limit(inner: S, limit: usize) -> Self {
        Self {
            inner,
            limit,
            cache: std::collections::HashMap::new(),
            hits: 0,
            misses: 0,
        }
    }
    /// Mutable access to the wrapped source.
    ///
    /// Needed by the bus-encryption flow: the AKE talks to the DRIVE while
    /// the filesystem reader owns it, and the drive sits under this cache.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: SectorSource> SectorSource for CachedSectors<S> {
    fn block_size(&self) -> usize {
        self.inner.block_size()
    }
    fn begin_region(&mut self) {
        // The cache holds sectors as the inner source produced them -- already
        // descrambled -- so entries stay valid across a region change and are
        // deliberately kept.
        self.inner.begin_region();
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        if count == 1 {
            if let Some(hit) = self.cache.get(&lba) {
                self.hits += 1;
                return Ok(hit.clone());
            }
            self.misses += 1;
            let data = self.inner.read(lba, 1)?;
            if self.cache.len() < self.limit {
                self.cache.insert(lba, data.clone());
            }
            return Ok(data);
        }
        self.misses += 1;
        self.inner.read(lba, count)
    }
}

impl SectorSource for Box<dyn SectorSource> {
    fn block_size(&self) -> usize {
        (**self).block_size()
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        (**self).read(lba, count)
    }
}
