//! Rebuild `ldb-wb`'s ANF-reduced whitebox tables from a shipped `makemkvcon`.
//!
//! `ldb-wb` consumes 24 u32 lookup tables plus the consts blob and output
//! salt. Those are MakeMKV-derived `.rodata`, so they are **not shipped in the
//! repository**: this crate extracts them from the user's own `makemkvcon`,
//! reduces them to the *ANF* form (the nonzero monomials of the Möbius
//! transform over each table's live index cube), and emits either the
//! historical `tables.rs` text (with `--out`, for development and diffing) or
//! the binary cache pack the runtime loads at first use
//! (`$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin`). It is the Rust
//! replacement for `whitebox/wb_anf.py`, with no Python and no captured
//! process image.
//!
//! # Pipeline
//!
//! 1. **Locate.** The 1.18.4 banks live in `.rodata` at pinned virtual
//!    addresses ([`TABLES`]). Each bank is a u32 lookup over an index composed
//!    of round-state bit fields, so only its low `mask + 1` entries are
//!    reachable; the rest of the allocation is dead padding. The vaddrs and
//!    masks were measured from the round equations in the whitebox model, and
//!    the addresses were validated by matching the expanded tables against the
//!    live `0xe0110` warm buffer (`examples/findtables.rs`). This crate reuses
//!    those pinned offsets rather than re-deriving them.
//! 2. **Check the address model.** For these banks the vaddr is also the file
//!    offset. That is not assumed: the covering `PT_LOAD` program header is
//!    read and `p_offset == p_vaddr` is asserted, so a differently linked
//!    binary is rejected rather than silently mis-read.
//! 3. **Extract.** The raw u32 banks are read straight out of the image at
//!    those offsets, allocation length included ([`TableSpec::alloc`]).
//! 4. **Reduce.** The live cube is Möbius-transformed in place. The result is
//!    almost entirely zeros (the fold/core/squeeze networks are sparse over
//!    GF(2)); only the nonzero monomials are kept, as a `u64` bitmap plus the
//!    coefficients in ascending monomial order.
//! 5. **Round-trip.** The reduced form is expanded back through the same
//!    inverse-Möbius path `ldb-wb` uses and compared word for word with the
//!    live slice of the binary. A mismatch is an error, never a warning.
//! 6. **Emit.** [`emit`] produces the `tables.rs` text byte-for-byte as the
//!    historical generator did, including its header and layout. `--check`
//!    compares that text with an existing `tables.rs` ignoring whitespace and
//!    optional trailing commas, so both the generator's own layout and
//!    `cargo fmt`'s reflow of it pass.
//!
//! # Usage
//!
//! ```no_run
//! use std::path::Path;
//!
//! let tables = ldb_wbgen::from_binary(Path::new("makemkv/1.18.4/bin/makemkvcon"))?;
//! std::fs::write("/tmp/tables.rs", ldb_wbgen::emit(&tables))?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The companion binary (`rust/bin/ldb-wbgen`) wraps this with argument
//! parsing: `ldb-wbgen <makemkvcon> --out tables.rs` writes the file, and
//! `ldb-wbgen <makemkvcon> --check` verifies an existing one.
//!
//! # Provenance
//!
//! The bank addresses, live masks and allocation lengths are program facts
//! measured from makemkvcon 1.18.4. Nothing here is key material: a lookup
//! table is code. The generated tables are user-local artifacts; no table file
//! is tracked.
//!
//! The addresses are build-specific. 1.17.6 uses a different table base
//! (`0x335800` and neighbours) and is served by the `walk17` driver model, not
//! by these banks. A different binary is not detected by the address model
//! alone — every table reduces and round-trips by construction, whatever bytes
//! it holds — so generation is always paired with a content check: run
//! `--check` to prove the emitted file matches the committed `tables.rs`, or
//! inspect the `git diff` of a written file. That check is the acceptance for
//! "this is the 1.18.4 build", not an assumption about the path.
#![forbid(unsafe_code)]

use std::fmt;
use std::path::{Path, PathBuf};

/// The three whitebox table variants (one per round function).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `func_393d30`
    Fold,
    /// `func_3941f0`
    Core,
    /// `func_393f90`
    Squeeze,
}

impl Variant {
    /// Lowercase name, as it appears in the generated doc comment.
    pub const fn label(self) -> &'static str {
        match self {
            Variant::Fold => "fold",
            Variant::Core => "core",
            Variant::Squeeze => "squeeze",
        }
    }

    const fn upper(self) -> &'static str {
        match self {
            Variant::Fold => "FOLD",
            Variant::Core => "CORE",
            Variant::Squeeze => "SQUEEZE",
        }
    }
}

/// One lookup table in the shipped binary.
#[derive(Clone, Copy, Debug)]
pub struct TableSpec {
    pub variant: Variant,
    /// Virtual address of the bank. For this build it is also the file offset;
    /// [`extract`] asserts that through the ELF program headers.
    pub vaddr: u32,
    /// Live index mask: the reachable cube is `[0, mask]`. Must be contiguous
    /// low (`2^bits - 1`).
    pub mask: u32,
    /// Allocation length in u32 words. Only the first `mask + 1` words are
    /// reachable; the rest are dead bytes in the binary.
    pub alloc: u32,
}

impl TableSpec {
    /// Number of live entries (`mask + 1`).
    pub const fn live(&self) -> usize {
        self.mask as usize + 1
    }

    /// Width of the live cube in bits.
    pub const fn bits(&self) -> u32 {
        u32::BITS - self.mask.leading_zeros()
    }

    /// Generated constant name, e.g. `T_FOLD_203A80`.
    pub fn name(&self) -> String {
        format!("T_{}_{:X}", self.variant.upper(), self.vaddr)
    }
}

/// The 24 banks, in generation order.
///
/// Masks come from the index compositions in the round equations; each live
/// cube is contiguous-low. The comment on every row records the slot order the
/// round function reads (fold's `F1,B1,G1,H1` then `F2,E1,G2,H2`, core and
/// squeeze's `A,B,C,D` then `F,E,G,H`).
pub const TABLES: &[TableSpec] = &[
    // fold variant (func_393d30)
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x203a80,
        mask: 0x1f,
        alloc: 32,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x202a80,
        mask: 0x3ff,
        alloc: 8192,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x203b00,
        mask: 0x3f,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x203c00,
        mask: 0x3f,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x20bd00,
        mask: 0x1f,
        alloc: 32,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x203d00,
        mask: 0x1fff,
        alloc: 8192,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x20bd80,
        mask: 0x3f,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Fold,
        vaddr: 0x20be80,
        mask: 0x3f,
        alloc: 256,
    },
    // core variant (func_3941f0)
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x21ea00,
        mask: 0x7f,
        alloc: 128,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x216a00,
        mask: 0x1fff,
        alloc: 8192,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x21ec00,
        mask: 0xff,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x21f000,
        mask: 0xff,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x227400,
        mask: 0x1f,
        alloc: 32,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x21f400,
        mask: 0x1fff,
        alloc: 8192,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x227480,
        mask: 0x3f,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Core,
        vaddr: 0x227580,
        mask: 0x3f,
        alloc: 256,
    },
    // squeeze variant (func_393f90)
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x213f80,
        mask: 0x7f,
        alloc: 128,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x20bf80,
        mask: 0x1fff,
        alloc: 8192,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x214180,
        mask: 0xff,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x214580,
        mask: 0xff,
        alloc: 256,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x227f20,
        mask: 0x7,
        alloc: 8,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x214980,
        mask: 0x7ff,
        alloc: 2048,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x216980,
        mask: 0xf,
        alloc: 16,
    },
    TableSpec {
        variant: Variant::Squeeze,
        vaddr: 0x2169c0,
        mask: 0xf,
        alloc: 16,
    },
];

/// Start of the per-site salts + 64-byte round-key tables blob.
pub const CONSTS_LO: u32 = 0x1f5efc;
/// End (exclusive) of the consts blob.
pub const CONSTS_HI: u32 = 0x1f6790;
/// Virtual address of the dispatcher output-squeeze salt (16 bytes).
pub const OUT_SALT_VA: u32 = 0x1e5d44;

/// One table after the Möbius transform over its live cube.
#[derive(Clone, Debug)]
pub struct ReducedTable {
    pub spec: TableSpec,
    /// `spec.bits()`, restated so the emitted record is self-contained.
    pub bits: u32,
    /// Nonzero-monomial bitmap over the live cube.
    pub nz: Vec<u64>,
    /// Coefficients in ascending monomial order.
    pub coeffs: Vec<u32>,
}

/// Everything `tables.rs` carries, reduced.
#[derive(Clone, Debug)]
pub struct Tables {
    pub reduced: Vec<ReducedTable>,
    pub consts: Vec<u8>,
    pub out_salt: [u8; 16],
}

impl Tables {
    /// Total coefficients across all tables.
    pub fn total_coefficients(&self) -> usize {
        self.reduced.iter().map(|t| t.coeffs.len()).sum()
    }

    /// Total live lookup entries across all tables.
    pub fn total_live(&self) -> usize {
        self.reduced.iter().map(|t| t.spec.live()).sum()
    }
}

/// Why extraction, reduction or verification failed.
#[derive(Debug)]
pub enum Error {
    /// The binary could not be read.
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The image is not the ELF the address model expects.
    Malformed(&'static str),
    /// No readable `PT_LOAD` covers the needed span.
    NoLoadSegment { lo: u32, hi: u32 },
    /// The covering segment's file offset is not its virtual address.
    VaddrNotOffset { vaddr: u64, offset: u64 },
    /// A table's live slice lies outside the image.
    Table { vaddr: u32 },
    /// A table's live mask is not a contiguous-low `2^bits - 1`.
    Mask { vaddr: u32, mask: u32 },
    /// The Möbius-reduced form does not expand back to the binary's words.
    RoundTrip { vaddr: u32 },
    /// The reference `tables.rs` could not be read.
    Reference {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A table pack is malformed or from an unsupported version.
    Pack(&'static str),
    /// The generated pack could not be cached.
    Cache {
        path: PathBuf,
        source: std::io::Error,
    },
    /// No `makemkvcon` was found to extract the tables from.
    NoMakemkvcon,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Read { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            Error::Malformed(what) => write!(f, "malformed makemkvcon image: {what}"),
            Error::NoLoadSegment { lo, hi } => write!(
                f,
                "no readable PT_LOAD covers the whitebox span {lo:#x}..{hi:#x}"
            ),
            Error::VaddrNotOffset { vaddr, offset } => write!(
                f,
                "covering PT_LOAD maps filesz from {offset:#x} but vaddr is {vaddr:#x}; \
                 the vaddr==file-offset model does not hold for this binary"
            ),
            Error::Table { vaddr } => {
                write!(f, "table at {vaddr:#x} extends past the end of the image")
            }
            Error::Mask { vaddr, mask } => write!(
                f,
                "table at {vaddr:#x} has live mask {mask:#x}, not a contiguous-low mask"
            ),
            Error::RoundTrip { vaddr } => write!(
                f,
                "table at {vaddr:#x} does not round-trip: reduced form expands to different words"
            ),
            Error::Reference { path, source } => {
                write!(f, "cannot read {}: {source}", path.display())
            }
            Error::Pack(what) => write!(f, "malformed table pack: {what}"),
            Error::Cache { path, source } => {
                write!(f, "cannot cache tables at {}: {source}", path.display())
            }
            Error::NoMakemkvcon => write!(
                f,
                "no makemkvcon found: install MakeMKV 1.18.4, set LDB_MAKEMKVCON, \
                 or run `ldb-wbgen <path-to-makemkvcon> --pack <file>`"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// Result alias: extraction failures are always this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Read `path` and extract every table from it.
pub fn from_binary(path: &Path) -> Result<Tables> {
    let image = std::fs::read(path).map_err(|source| Error::Read {
        path: path.to_path_buf(),
        source,
    })?;
    extract(&image)
}

/// Extract, reduce and round-trip-check every table in an in-memory ELF image.
pub fn extract(image: &[u8]) -> Result<Tables> {
    let (lo, hi) = needed_span();
    check_load_segment(image, lo, hi)?;

    let mut reduced = Vec::with_capacity(TABLES.len());
    for spec in TABLES {
        let raw = read_words(image, *spec)?;
        reduced.push(reduce_words(&raw, *spec)?);
    }

    let consts = image
        .get(CONSTS_LO as usize..CONSTS_HI as usize)
        .ok_or(Error::Malformed(
            "consts blob extends past the end of the image",
        ))?
        .to_vec();
    let salt = image
        .get(OUT_SALT_VA as usize..OUT_SALT_VA as usize + 16)
        .ok_or(Error::Malformed(
            "output salt extends past the end of the image",
        ))?;
    let mut out_salt = [0u8; 16];
    out_salt.copy_from_slice(salt);

    Ok(Tables {
        reduced,
        consts,
        out_salt,
    })
}

/// The Möbius transform in place: `v[x] ^= v[x ^ bit]` for every set bit of
/// `x`, over one bit at a time. This is its own inverse, which is what makes
/// the reduced form expand back into the lookup table.
pub fn mobius(values: &mut [u32]) {
    let n = values.len();
    assert!(
        n.is_power_of_two(),
        "Möbius transform needs a power-of-two cube"
    );
    let mut bit = 1usize;
    while bit < n {
        let mut base = 0usize;
        while base < n {
            for x in base + bit..base + 2 * bit {
                values[x] ^= values[x - bit];
            }
            base += 2 * bit;
        }
        bit <<= 1;
    }
}

/// Rebuild the flat live lookup table from its reduced form. This is the same
/// inverse-Möbius path `ldb-wb` runs at init, and the round-trip check below
/// compares its output with the binary's own words.
pub fn expand(bits: u32, nz: &[u64], coeffs: &[u32]) -> Vec<u32> {
    let n = 1usize << bits;
    let mut live = vec![0u32; n];
    let mut k = 0usize;
    for (word_index, &word) in nz.iter().enumerate() {
        let mut rest = word;
        while rest != 0 {
            let bit = rest.trailing_zeros() as usize;
            let x = word_index * 64 + bit;
            if x < n {
                live[x] = coeffs[k];
            }
            k += 1;
            rest &= rest - 1;
        }
    }
    mobius(&mut live);
    live
}

/// Binary table-pack magic: `LDBWBP01` (the trailing `01` is the version).
pub const PACK_MAGIC: [u8; 8] = *b"LDBWBP01";

/// Serialize the extracted tables to the cache pack format.
///
/// The pack carries the same facts as `tables.rs`: the 24 ANF-reduced banks,
/// the consts blob and the output salt. It exists so the runtime can load the
/// vendor-derived data at first use instead of shipping it in the repository.
pub fn to_pack(tables: &Tables) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 * 1024);
    out.extend_from_slice(&PACK_MAGIC);
    out.extend_from_slice(&(tables.reduced.len() as u32).to_le_bytes());
    for t in &tables.reduced {
        out.push(match t.spec.variant {
            Variant::Fold => 0,
            Variant::Core => 1,
            Variant::Squeeze => 2,
        });
        out.extend_from_slice(&t.spec.vaddr.to_le_bytes());
        out.extend_from_slice(&t.spec.mask.to_le_bytes());
        out.extend_from_slice(&t.spec.alloc.to_le_bytes());
        out.extend_from_slice(&t.bits.to_le_bytes());
        out.extend_from_slice(&(t.nz.len() as u32).to_le_bytes());
        out.extend_from_slice(&(t.coeffs.len() as u32).to_le_bytes());
        for w in &t.nz {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for c in &t.coeffs {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    out.extend_from_slice(&(tables.consts.len() as u32).to_le_bytes());
    out.extend_from_slice(&tables.consts);
    out.extend_from_slice(&tables.out_salt);
    out
}

struct Cursor<'a> {
    b: &'a [u8],
    o: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.o + n;
        let s = self.b.get(self.o..end).ok_or(Error::Pack("truncated"))?;
        self.o = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes(b.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
}

/// Parse a cache pack produced by [`to_pack`], validating it against the
/// pinned 1.18.4 table specs.
pub fn from_pack(bytes: &[u8]) -> Result<Tables> {
    let mut c = Cursor { b: bytes, o: 0 };
    if c.take(8)? != PACK_MAGIC {
        return Err(Error::Pack("bad magic"));
    }
    let count = c.u32()? as usize;
    if count != TABLES.len() {
        return Err(Error::Pack("wrong table count"));
    }
    let mut reduced = Vec::with_capacity(count);
    for spec in TABLES {
        let variant = match c.u8()? {
            0 => Variant::Fold,
            1 => Variant::Core,
            2 => Variant::Squeeze,
            _ => return Err(Error::Pack("unknown variant")),
        };
        let vaddr = c.u32()?;
        let mask = c.u32()?;
        let alloc = c.u32()?;
        let bits = c.u32()?;
        if variant != spec.variant
            || vaddr != spec.vaddr
            || mask != spec.mask
            || alloc != spec.alloc
        {
            return Err(Error::Pack("table spec does not match the 1.18.4 build"));
        }
        let nz_len = c.u32()? as usize;
        let coeff_len = c.u32()? as usize;
        if bits != spec.bits() || nz_len * 64 < (1usize << bits) {
            return Err(Error::Pack("inconsistent live cube"));
        }
        let mut nz = Vec::with_capacity(nz_len);
        for _ in 0..nz_len {
            nz.push(c.u64()?);
        }
        let mut coeffs = Vec::with_capacity(coeff_len);
        for _ in 0..coeff_len {
            coeffs.push(c.u32()?);
        }
        reduced.push(ReducedTable {
            spec: *spec,
            bits,
            nz,
            coeffs,
        });
    }
    let consts_len = c.u32()? as usize;
    if consts_len != (CONSTS_HI - CONSTS_LO) as usize {
        return Err(Error::Pack("wrong consts length"));
    }
    let consts = c.take(consts_len)?.to_vec();
    let out_salt: [u8; 16] = c.take(16)?.try_into().unwrap();
    if c.o != bytes.len() {
        return Err(Error::Pack("trailing bytes"));
    }
    Ok(Tables {
        reduced,
        consts,
        out_salt,
    })
}

/// Where the runtime looks for the generated pack: `LDB_WB_TABLES` wins,
/// then `$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin`
/// (or `$HOME/.cache/...`).
pub fn cache_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LDB_WB_TABLES") {
        return Some(PathBuf::from(p));
    }
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    Some(base.join("openldb").join("whitebox-tables-v1.bin"))
}

/// Locate a `makemkvcon`: `LDB_MAKEMKVCON`, then `PATH`, then the usual
/// installation directories.
pub fn find_makemkvcon() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("LDB_MAKEMKVCON") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join("makemkvcon");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    const COMMON: &[&str] = &[
        "/usr/bin/makemkvcon",
        "/usr/local/bin/makemkvcon",
        "/opt/makemkv/bin/makemkvcon",
        "/opt/makemkv/makemkvcon",
        "/Applications/MakeMKV.app/Contents/MacOS/makemkvcon",
    ];
    COMMON.iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Load the pack from the cache, or generate it once from a discovered
/// `makemkvcon` and cache it. The generated bytes are verified by the same
/// exhaustive round-trip `extract` performs.
pub fn load_or_generate() -> Result<Tables> {
    let path = cache_path().ok_or(Error::Pack(
        "no cache directory: set XDG_CACHE_HOME or HOME",
    ))?;
    match std::fs::read(&path) {
        Ok(bytes) => return from_pack(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(Error::Cache { path, source }),
    }
    let con = find_makemkvcon().ok_or(Error::NoMakemkvcon)?;
    let tables = from_binary(&con)?;
    let pack = to_pack(&tables);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|source| Error::Cache {
            path: path.clone(),
            source,
        })?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &pack).map_err(|source| Error::Cache {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, &path).map_err(|source| Error::Cache {
        path: path.clone(),
        source,
    })?;
    Ok(tables)
}

/// Emit the `tables.rs` source for `tables`.
///
/// The layout is the historical generator's, byte for byte: the header, the
/// doc comments, `nz` one word per line, `coeffs` six per line, and the byte
/// arrays sixteen per line.
///
/// The header still names `whitebox/wb_anf.py` on purpose: the committed
/// `tables.rs` is the contract this tool reproduces, and rewriting the header
/// would make the regenerated file differ from it. `wb_anf.py` was the
/// generator that produced the first committed copy; this crate is the
/// Python-free replacement for re-running it.
pub fn emit(tables: &Tables) -> String {
    let mut out = String::new();
    out.push_str(
        "//! Whitebox lookup tables, ANF-reduced over the live index cube.\n\
         //!\n\
         //! Generated by `whitebox/wb_anf.py` from the makemkvcon 1.18.4\n\
         //! .rodata banks - DO NOT EDIT. Every table round-trips\n\
         //! bit-exactly (exhaustive inverse-Mobius check at generation\n\
         //! time). `Tables::expand` rebuilds the flat live table once at\n\
         //! init; lookups then run at raw-table speed. The committed store\n\
         //! is the reduced form (~75 KB vs 154 KB raw).\n\
         \n\
         /// Reduced table: `bits` = live-cube width, `nz` = nonzero-monomial\n\
         /// bitmap over the live cube, `coeffs` = u32 coefficients in\n\
         /// ascending monomial order.\n\
         pub struct AnfTable {\n\
         \x20   pub bits: u32,\n\
         \x20   pub nz: &'static [u64],\n\
         \x20   pub coeffs: &'static [u32],\n\
         }\n\
         \n",
    );

    for table in &tables.reduced {
        let spec = table.spec;
        out.push_str(&format!(
            "/// {} variant, vaddr {:#x}, live mask {:#x} ({} bits), {} coefficients.\n",
            spec.variant.label(),
            spec.vaddr,
            spec.mask,
            table.bits,
            table.coeffs.len()
        ));
        out.push_str(&format!(
            "pub const {}: AnfTable = AnfTable {{\n",
            spec.name()
        ));
        out.push_str(&format!("    bits: {},\n", table.bits));
        out.push_str("    nz: &[\n");
        for word in &table.nz {
            out.push_str(&format!("        0x{word:016x},\n"));
        }
        out.push_str("    ],\n");
        out.push_str("    coeffs: &[\n");
        for chunk in table.coeffs.chunks(6) {
            out.push_str("        ");
            for (i, coeff) in chunk.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(&format!("0x{coeff:08x},"));
            }
            out.push('\n');
        }
        out.push_str("    ],\n");
        out.push_str("};\n\n");
    }

    out.push_str(&format!(
        "/// Per-site salts + 64-byte round-key tables, vaddr {CONSTS_LO:#x}..{CONSTS_HI:#x}.\n"
    ));
    out.push_str(&format!(
        "pub const CONSTS: [u8; {}] = [\n",
        tables.consts.len()
    ));
    for chunk in tables.consts.chunks(16) {
        out.push_str("    ");
        for (i, byte) in chunk.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&format!("{byte:#04x},"));
        }
        out.push('\n');
    }
    out.push_str("];\n\n");

    out.push_str(&format!(
        "/// Dispatcher output-squeeze salt, vaddr {OUT_SALT_VA:#x}.\n"
    ));
    out.push_str("pub const OUT_SALT: [u8; 16] = [\n    ");
    for (i, byte) in tables.out_salt.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{byte:#04x},"));
    }
    out.push_str("\n];\n\n");
    out
}

/// Whether two generated sources carry the same tokens.
///
/// `tables.rs` is checked into the tree once, but `cargo fmt` reflows it: it
/// removes the trailing comma from a list that then fits on one line. So the
/// comparison ignores whitespace and optional trailing commas before `]`/`}`;
/// everything else must match exactly. That is still content-exact — the file
/// has no string literals, only doc comments, whose text is compared too.
pub fn same_tokens(a: &str, b: &str) -> bool {
    fn tokens(src: &str) -> Vec<char> {
        let chars: Vec<char> = src.chars().filter(|c| !c.is_whitespace()).collect();
        let mut out = Vec::with_capacity(chars.len());
        for (i, &c) in chars.iter().enumerate() {
            // The comma before a closing bracket is optional in Rust.
            if c == ',' && matches!(chars.get(i + 1), Some(&']') | Some(&'}')) {
                continue;
            }
            out.push(c);
        }
        out
    }
    tokens(a) == tokens(b)
}

// ---------------------------------------------------------------- internals

fn needed_span() -> (u32, u32) {
    let mut lo = OUT_SALT_VA;
    let mut hi = CONSTS_HI;
    for spec in TABLES {
        lo = lo.min(spec.vaddr);
        hi = hi.max(spec.vaddr + 4 * spec.alloc);
    }
    (lo, hi)
}

fn u16_at(image: &[u8], offset: usize) -> Option<u16> {
    let bytes = image.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(image: &[u8], offset: usize) -> Option<u32> {
    let bytes = image.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_at(image: &[u8], offset: usize) -> Option<u64> {
    let bytes = image.get(offset..offset + 8)?;
    let mut raw = [0u8; 8];
    raw.copy_from_slice(bytes);
    Some(u64::from_le_bytes(raw))
}

fn check_load_segment(image: &[u8], lo: u32, hi: u32) -> Result<()> {
    if image.len() < 64 {
        return Err(Error::Malformed("shorter than an ELF64 header"));
    }
    if !image.starts_with(b"\x7fELF") {
        return Err(Error::Malformed("not an ELF file"));
    }
    // EI_CLASS = ELFCLASS64, EI_DATA = ELFDATA2LSB.
    if image[4] != 2 || image[5] != 1 {
        return Err(Error::Malformed("not a 64-bit little-endian ELF"));
    }

    let phoff = u64_at(image, 0x20).ok_or(Error::Malformed("missing e_phoff"))?;
    let phentsize = u16_at(image, 0x36).ok_or(Error::Malformed("missing e_phentsize"))?;
    let phnum = u16_at(image, 0x38).ok_or(Error::Malformed("missing e_phnum"))?;
    if phentsize < 56 {
        return Err(Error::Malformed(
            "program header entry is smaller than Elf64_Phdr",
        ));
    }

    for i in 0..u64::from(phnum) {
        let header_off = phoff
            .checked_add(i * u64::from(phentsize))
            .ok_or(Error::Malformed("program header table overflows"))?;
        let header_off = usize::try_from(header_off)
            .map_err(|_| Error::Malformed("program header table is out of range"))?;
        let header = image
            .get(header_off..header_off + 56)
            .ok_or(Error::Malformed("truncated program header table"))?;
        let p_type = u32_at(header, 0).unwrap();
        let p_flags = u32_at(header, 4).unwrap();
        let p_offset = u64_at(header, 8).unwrap();
        let p_vaddr = u64_at(header, 16).unwrap();
        let p_filesz = u64_at(header, 32).unwrap();

        const PT_LOAD: u32 = 1;
        const PF_R: u32 = 4;
        let covers = p_type == PT_LOAD
            && p_flags & PF_R != 0
            && p_vaddr <= u64::from(lo)
            && u64::from(hi) <= p_vaddr.saturating_add(p_filesz);
        if !covers {
            continue;
        }
        if p_vaddr.saturating_add(p_filesz) > image.len() as u64 {
            return Err(Error::Malformed(
                "covering PT_LOAD extends past end of file",
            ));
        }
        if p_offset != p_vaddr {
            return Err(Error::VaddrNotOffset {
                vaddr: p_vaddr,
                offset: p_offset,
            });
        }
        return Ok(());
    }
    Err(Error::NoLoadSegment { lo, hi })
}

fn read_words(image: &[u8], spec: TableSpec) -> Result<Vec<u32>> {
    let start = spec.vaddr as usize;
    let end = start + 4 * spec.alloc as usize;
    let bytes = image
        .get(start..end)
        .ok_or(Error::Table { vaddr: spec.vaddr })?;
    Ok(bytes
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect())
}

fn reduce_words(raw: &[u32], spec: TableSpec) -> Result<ReducedTable> {
    let bits = spec.bits();
    if bits == 0 || bits > 20 || spec.mask != (1u32 << bits) - 1 {
        return Err(Error::Mask {
            vaddr: spec.vaddr,
            mask: spec.mask,
        });
    }
    let live = spec.live();
    if live > raw.len() {
        return Err(Error::Table { vaddr: spec.vaddr });
    }

    let mut values = raw[..live].to_vec();
    mobius(&mut values);

    let mut nz = vec![0u64; live.div_ceil(64)];
    let mut coeffs = Vec::new();
    for (x, &coeff) in values.iter().enumerate() {
        if coeff != 0 {
            nz[x >> 6] |= 1u64 << (x & 63);
            coeffs.push(coeff);
        }
    }

    // Exhaustive round-trip: rebuild the lookup table from exactly the bytes
    // that will be emitted, then compare every live entry with the binary.
    let back = expand(bits, &nz, &coeffs);
    if back != raw[..live] {
        return Err(Error::RoundTrip { vaddr: spec.vaddr });
    }

    Ok(ReducedTable {
        spec,
        bits,
        nz,
        coeffs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobius_is_its_own_inverse() {
        let mut values: Vec<u32> = (0..64u32).map(|x| x.wrapping_mul(0x9e37_79b9)).collect();
        let original = values.clone();
        mobius(&mut values);
        assert_ne!(values, original, "the transform must do something");
        mobius(&mut values);
        assert_eq!(values, original);
    }

    #[test]
    fn reduce_expands_back_to_every_live_word() {
        // A synthetic 3-bit cube with a lopsided distribution.
        let spec = TableSpec {
            variant: Variant::Fold,
            vaddr: 0x1000,
            mask: 0x7,
            alloc: 8,
        };
        let raw = [7u32, 0, 0x11, 0, 3, 0x99, 0, 0x42];
        let reduced = reduce_words(&raw, spec).unwrap();
        assert_eq!(reduced.bits, 3);
        let back = expand(reduced.bits, &reduced.nz, &reduced.coeffs);
        assert_eq!(back, raw);
        // Every emitted coefficient is nonzero by construction.
        assert!(reduced.coeffs.iter().all(|&c| c != 0));
        assert_eq!(
            reduced
                .nz
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum::<usize>(),
            reduced.coeffs.len()
        );
    }

    #[test]
    fn emission_is_the_committed_layout() {
        let tables = Tables {
            reduced: vec![ReducedTable {
                spec: TableSpec {
                    variant: Variant::Fold,
                    vaddr: 0x1000,
                    mask: 0x1,
                    alloc: 2,
                },
                bits: 1,
                nz: vec![0x0000_0000_0000_0001],
                coeffs: vec![0x2a],
            }],
            consts: vec![0, 0xff],
            out_salt: [0; 16],
        };
        // Pin the serializer, not the data: this is the file consumers diff
        // against and regenerate from.
        let expected = "\
//! Whitebox lookup tables, ANF-reduced over the live index cube.
//!
//! Generated by `whitebox/wb_anf.py` from the makemkvcon 1.18.4
//! .rodata banks - DO NOT EDIT. Every table round-trips
//! bit-exactly (exhaustive inverse-Mobius check at generation
//! time). `Tables::expand` rebuilds the flat live table once at
//! init; lookups then run at raw-table speed. The committed store
//! is the reduced form (~75 KB vs 154 KB raw).

/// Reduced table: `bits` = live-cube width, `nz` = nonzero-monomial
/// bitmap over the live cube, `coeffs` = u32 coefficients in
/// ascending monomial order.
pub struct AnfTable {
    pub bits: u32,
    pub nz: &'static [u64],
    pub coeffs: &'static [u32],
}

/// fold variant, vaddr 0x1000, live mask 0x1 (1 bits), 1 coefficients.
pub const T_FOLD_1000: AnfTable = AnfTable {
    bits: 1,
    nz: &[
        0x0000000000000001,
    ],
    coeffs: &[
        0x0000002a,
    ],
};

/// Per-site salts + 64-byte round-key tables, vaddr 0x1f5efc..0x1f6790.
pub const CONSTS: [u8; 2] = [
    0x00, 0xff,
];

/// Dispatcher output-squeeze salt, vaddr 0x1e5d44.
pub const OUT_SALT: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

";
        assert_eq!(emit(&tables), expected);
    }

    #[test]
    fn non_elf_is_rejected() {
        assert!(matches!(extract(b"not an elf"), Err(Error::Malformed(_))));
    }
}
