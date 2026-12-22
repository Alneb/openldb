//! A read-only UDF (ECMA-167 / OSTA UDF) reader over a sector source.
//!
//! Ported from `python/disc/udf.py`.
//!
//! `ldb-disc` proves a sector comes back. This turns those sectors into a *file
//! tree*, which is the next honest question: if LibreDrive really hands over a
//! protected disc through a plain READ(12), then an ordinary filesystem reader --
//! no drive authentication, no vendor commands -- should be able to walk it.
//!
//! # Scope, and why it is drawn here
//!
//! * **READ-ONLY.** Nothing in this crate writes to a disc, and no code path
//!   produces a CDB at all -- it never sees a drive.
//! * It reads *metadata and file extents*. On an AACS-protected Blu-ray the UDF
//!   structures are **plaintext** -- that is why a compliant player can find the
//!   playlist before any key exchange -- while the `.m2ts` payload is encrypted.
//!   So `ls` yields the true tree and `cat` of a stream yields **ciphertext**.
//!   This crate reports that fact rather than hiding it.
//!
//! # Layout support, stated plainly
//!
//! A partial UDF reader that guesses is worse than one that refuses.
//!
//! * Type 1 (physical) partition maps -- DVD-Video, UDF 1.02, plain BD.
//! * Type 2 **metadata** maps (UDF 2.50), which is what most BD-ROMs actually
//!   use: the file entries live inside a metadata *file*, so this is not
//!   optional for real Blu-rays.
//! * Type 2 **sparable** -- read as physical, with the sparing table NOT
//!   applied; that is announced in [`VolumeInfo::notes`], never silent.
//! * Type 2 **virtual** (BD-R sequential) -- refused by name, not guessed at.

pub mod ad;
pub mod entry;
pub mod partition;
pub mod source;
pub mod tag;
pub mod testimage;
pub mod volume;

pub use ad::{parse_ads, parse_long_ad, Ad, AdType, ExtentKind};
pub use entry::{parse_directory, parse_file_entry, DirEntry, FileEntry};
pub use partition::{MetadataPartition, Partition, PhysicalPartition};
pub use source::{BytesSectors, CachedSectors, FileSectors, SectorSource};
pub use tag::{
    check_tag, crc_itu_t, decode_dstring, decode_dstring_field, parse_tag, tag_name, Tag,
    FILE_TYPE_DIRECTORY, FILE_TYPE_REGULAR, FILE_TYPE_STREAM_DIRECTORY, FILE_TYPE_SYMLINK,
};
pub use volume::{sectors_between, DiscExtent, UdfVolume, VolumeInfo};
/// What kind of failure a sector source hit, as far as it could tell.
///
/// # Why `ldb-udf` owns this and not `ldb-mmc`
///
/// `ldb-udf` sits BELOW `ldb-mmc` and cannot name `DiscError`, so it cannot
/// simply carry one. Owning a small vocabulary instead inverts the dependency
/// the right way: the crate that decodes SCSI sense fills this in, and every
/// crate above can act on it without knowing anything about SCSI.
///
/// Deliberately coarse. It answers the questions a caller actually acts on —
/// *should I tell them about authentication?* — and refuses to become a mirror
/// of the sense-key table, which would put the decoding in two places.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ReadFailure {
    /// The drive refused because of copy protection: the `0x6F` family, or a
    /// silent short read that means the same thing.
    Protection,
    /// The drive wants an authentication step first (CSS, AACS AKE).
    AuthenticationRequired,
    /// Anything else, including "we could not tell" — a scratch, a timeout, a
    /// drive that has dropped off the bus.
    #[default]
    Other,
}

impl UdfError {
    /// One extra sentence when the failure kind is known, and nothing when it
    /// is not.
    ///
    /// # Why it lives on the error and not at each call site
    ///
    /// Three places report a read failure to a person -- the extraction loop,
    /// the DVD rip, and `open_volume` -- and each would otherwise write out the
    /// same `match`. `open_volume`'s own comment describes precisely the case
    /// this exists for: without a CSS session, `ls` works and a content read
    /// "fails with `5/6F/03` three layers down, which reads like a broken
    /// disc". It no longer has to.
    ///
    /// Empty for [`ReadFailure::Other`], deliberately: a sentence appended to
    /// every failure stops being read, while one that appears only when
    /// something specific is known keeps its meaning.
    pub fn explain(&self) -> &'static str {
        match self {
            UdfError::Read {
                kind: ReadFailure::AuthenticationRequired,
                ..
            } => {
                " -- the drive wants authentication for these sectors, so the session was lost \
                 or never established"
            }
            UdfError::Read {
                kind: ReadFailure::Protection,
                ..
            } => {
                " -- the drive refused on copy-protection grounds, which is a different thing \
                 from a damaged disc"
            }
            _ => "",
        }
    }
}

/// The bytes are not the UDF structure they were supposed to be.
///
/// # Why the variants are split this finely
///
/// The most likely real-world cause of landing here is reading a region that is
/// **encrypted or mis-addressed**, and that needs telling apart from "this is
/// UDF and it says something surprising" by a human reading a log. So a failed
/// tag checksum -- which means *these bytes were never a descriptor* -- is its
/// own variant carrying both numbers, rather than a string.
#[derive(Debug, thiserror::Error)]
pub enum UdfError {
    #[error(
        "tag checksum mismatch at offset {offset}: stored 0x{stored:02X}, computed \
         0x{computed:02X} -- these bytes are not a UDF descriptor (encrypted region, or a \
         read that landed off-partition?)"
    )]
    /// The 16-byte tag at this offset is not a descriptor tag at all.
    NotADescriptor {
        /// Byte offset of the supposed tag.
        offset: usize,
        /// Checksum byte stored in the tag.
        stored: u8,
        /// Checksum computed over the tag's other 15 bytes.
        computed: u8,
    },
    #[error(
        "no Anchor Volume Descriptor Pointer found -- this is not a UDF volume, or the \
         metadata is unreadable. Tried: {tried}"
    )]
    /// No Anchor Volume Descriptor Pointer at either documented LBA.
    NotUdf {
        /// The sector addresses that were tried, as a human list.
        tried: String,
    },
    #[error("no such entry {name:?} in {at} -- present: {present}")]
    /// A path component was not in the directory.
    NoEntry {
        /// The name looked up.
        name: String,
        /// The directory searched, as a human path.
        at: String,
        /// The names that were present, so the reader can see a near miss.
        present: String,
    },
    /// A layout this reader will not guess at. Refusing by name is the point.
    #[error("{0}")]
    Unsupported(String),
    /// A descriptor is well-formed but contradicts itself.
    #[error("{0}")]
    Structure(String),
    /// The sector source could not deliver. Kept separate from a structural
    /// failure so "the drive stopped answering" never reads as "this is not
    /// UDF".
    ///
    /// Carries a [`ReadFailure`] as well as the text. The text alone was not
    /// enough: `ldb-mmc` decodes SCSI sense and can tell a copy-protection
    /// refusal from a scratch, and both `DiscError::is_protection` and
    /// `is_authentication_required` exist to say so — but the answer was
    /// flattened to a String here, at the crate boundary, so nothing above
    /// could ask. The cost showed up three times in one session: a short-read
    /// message that had to HARDCODE a CSS guess (and told a Blu-ray owner about
    /// CSS), a DVD rip that could only say "read failed" where the sense bytes
    /// had said why, and two predicates with nowhere to be used.
    #[error("read failed: {message}")]
    Read {
        /// The source's own message.
        message: String,
        /// What kind of failure, so callers can act on it without SCSI.
        kind: ReadFailure,
    },
}
