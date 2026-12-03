//! The `.svm` container — a disc's content code, and how it lands in the VM.
//!
//! Transcribed from libbdplus (`src/libbdplus/bdsvm/loader.c`,
//! LGPL-2.1-or-later). See [`crate::dlx`] for why these are transcriptions.
//!
//! # The file
//!
//! `/BDMV/AUXDATA/00000.svm` and friends. A 0x18-byte header, then the image:
//!
//! ```text
//!   0x00  8   "BDSVM_CC"
//!   0x0D  2   year   (big-endian)
//!   0x0F  1   month
//!   0x10  1   day
//!   0x14  4   length of the image that follows
//!   0x18      the image itself
//! ```
//!
//! The image is loaded at address **0** — over the header, which is read and
//! then thrown away — and the first 0x1000 bytes are then **zeroed**, because
//! execution starts at [`crate::dlx::START_ADDR`] and everything below it is
//! scratch. So the header never exists in the VM's memory, which is worth
//! knowing before looking for it there.
//!
//! # The date is a version number
//!
//! There is no version field. The **creation date** is the version, and
//! libbdplus keeps a table mapping date ranges to BD+ "generations" — sixteen
//! of them, from *The Day After Tomorrow* in June 2007 to *Stoker* in April
//! 2013. Each generation added a defence: `TRAP_MediaCheck` in gen 2,
//! encrypted Java in gen 4, native code in gen 8, StreetLock in gen 16.
//!
//! **libbdplus itself only claims generations 1–3.** Its loader warns "BD+
//! generation %d not tested / supported" for anything above 3 and returns −1,
//! and that has been true since 2010. So the reference implementation covers
//! *Jumper* and older, and everything from *Futurama: Bender's Game* onward is
//! unsupported there too. Recorded here because it sets the honest ceiling for
//! anything built on it: matching libbdplus is not the same as playing a
//! modern BD+ disc.

use crate::dlx::{Vm, MEMORY_SIZE, START_ADDR};

/// The signature every content-code file carries.
pub const MAGIC: &[u8; 8] = b"BDSVM_CC";
/// The header, which is read and then overwritten by the image.
pub const HEADER_LEN: usize = 0x18;
/// Bytes cleared below the entry point after loading.
pub const SCRATCH_LEN: usize = START_ADDR as usize;

/// Why a `.svm` file could not be parsed. Every variant reports the numbers
/// that failed, and the order of checks is libbdplus's.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SvmError {
    /// Shorter than the 0x18-byte header.
    #[error("a content-code file is at least {HEADER_LEN} bytes; this one is {0}")]
    TooShort(
        /// The file's size.
        usize,
    ),
    /// The header's declared image length runs past the file.
    #[error("the image declares {declared} bytes and only {actual} follow the header")]
    Truncated {
        /// Bytes the header declared.
        declared: usize,
        /// Bytes actually present after the header.
        actual: usize,
    },
    /// The declared image does not fit the VM's 4 MiB.
    #[error("the image declares {0} bytes, which does not fit the VM's {MEMORY_SIZE}-byte memory")]
    TooLong(
        /// Bytes the header declared.
        usize,
    ),
}

/// When the content code was built, which is the only version it carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CodeDate {
    /// Full year, big-endian at header `0x0D`.
    pub year: u16,
    /// Month, header `0x0F`.
    pub month: u8,
    /// Day, header `0x10`.
    pub day: u8,
}

impl CodeDate {
    /// `YYYY-MM-DD`, zero-padded as stored.
    pub fn describe(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// The dates each BD+ generation begins at, and the title that introduced it.
///
/// libbdplus's own table, kept with its notes because the notes ARE the
/// content: each row is a defence that was added, and a row above generation 3
/// is a defence the reference implementation does not handle.
pub const GENERATIONS: [(u16, u8, u8, &str, &str); 16] = [
    (
        2007,
        6,
        8,
        "The Day After Tomorrow",
        "the first BD+; content watermarking",
    ),
    (
        2007,
        12,
        20,
        "Mrs Doubtfire",
        "TRAP_MediaCheck -- is the content AACS-encrypted?",
    ),
    (
        2008,
        4,
        14,
        "Jumper",
        "useless FUEs, TRAP_DebugLog, a BD-J <-> BD+ handshake",
    ),
    (
        2008,
        8,
        22,
        "Futurama: Bender's Game",
        "MK.enc -- encrypted Java code",
    ),
    (
        2009,
        2,
        2,
        "Slumdog Millionaire",
        "variable handshake return codes",
    ),
    (2009, 3, 31, "Valkyrie", "MK.enc becomes 77773.jar"),
    (2009, 8, 18, "Ice Age 3", "00003.svm"),
    (
        2010,
        3,
        6,
        "Avatar",
        "native code; a permanent handshake during playback",
    ),
    (
        2010,
        9,
        3,
        "Knight and Day",
        "00004.svm and 00005.svm; new native code",
    ),
    (2011, 2, 28, "Rabbit Hole", ""),
    (2011, 6, 1, "Star Wars", ""),
    // Twice on purpose: libbdplus 0.2.0 lists this date as "gen 12/13", so a
    // disc from it is generation 13. Dropping a row renumbers 14..16.
    (2011, 11, 16, "Contagion", "Irdeto"),
    (2011, 11, 16, "Contagion", "Irdeto"),
    (2012, 8, 7, "Prometheus", ""),
    (2013, 1, 25, "Parental Guidance", ""),
    (2013, 4, 30, "Stoker", "StreetLock"),
];

/// The highest generation libbdplus claims to handle.
///
/// Its loader warns and returns −1 above this, and has since 2010. Matching
/// the reference is therefore NOT the same as playing a modern BD+ disc, and
/// a caller that treats "libbdplus-compatible" as "works" will be wrong on
/// every disc since *Futurama: Bender's Game*.
pub const SUPPORTED_GENERATION: usize = 3;

/// A parsed content-code file, before it is loaded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentCode {
    /// True when the signature matched. libbdplus complains and CARRIES ON
    /// when it does not, so this is recorded rather than enforced -- a file
    /// that plays without the magic is a finding, not a parse error.
    pub signed: bool,
    /// The build date, which is the only version the format carries.
    pub date: CodeDate,
    /// 1..=16, or 0 for code older than the first known generation.
    pub generation: usize,
    /// The image, exactly as it will sit in memory at address 0.
    pub image: Vec<u8>,
}

impl ContentCode {
    /// True when libbdplus would refuse this generation.
    pub fn beyond_reference(&self) -> bool {
        self.generation > SUPPORTED_GENERATION
    }

    /// The generation, the title that introduced it and what it added.
    pub fn describe(&self) -> String {
        let when = self.date.describe();
        match self
            .generation
            .checked_sub(1)
            .and_then(|i| GENERATIONS.get(i))
        {
            Some((_, _, _, title, note)) => format!(
                "BD+ generation {} ({when}, from the era of \"{title}\"{}){}",
                self.generation,
                if note.is_empty() {
                    String::new()
                } else {
                    format!(": {note}")
                },
                if self.beyond_reference() {
                    " -- BEYOND what libbdplus supports"
                } else {
                    ""
                }
            ),
            None => format!("content code from {when}, older than any known BD+ generation"),
        }
    }
}

/// Which generation a build date falls in.
///
/// The table is a list of START dates, so the generation is the count of
/// entries at or before this date -- 0 for anything older than the first.
pub fn generation_of(date: CodeDate) -> usize {
    GENERATIONS
        .iter()
        .take_while(|(y, m, d, _, _)| {
            !(date.year < *y
                || (date.year == *y && date.month < *m)
                || (date.year == *y && date.month == *m && date.day < *d))
        })
        .count()
}

/// Parse a `.svm` file.
pub fn parse(data: &[u8]) -> Result<ContentCode, SvmError> {
    if data.len() < HEADER_LEN {
        return Err(SvmError::TooShort(data.len()));
    }
    let date = CodeDate {
        year: u16::from_be_bytes([data[0x0D], data[0x0E]]),
        month: data[0x0F],
        day: data[0x10],
    };
    let declared = u32::from_be_bytes([data[0x14], data[0x15], data[0x16], data[0x17]]) as usize;
    if declared >= MEMORY_SIZE {
        return Err(SvmError::TooLong(declared));
    }
    let body = &data[HEADER_LEN..];
    if body.len() < declared {
        return Err(SvmError::Truncated {
            declared,
            actual: body.len(),
        });
    }
    Ok(ContentCode {
        signed: &data[..8] == MAGIC,
        date,
        generation: generation_of(date),
        image: body[..declared].to_vec(),
    })
}

/// Put content code into a machine, ready to run.
///
/// The image goes to address **0** and the first [`SCRATCH_LEN`] bytes are then
/// cleared, so whatever the image had below the entry point does not survive.
/// The PC is left at [`START_ADDR`], which is where execution begins.
pub fn load(vm: &mut Vm, code: &ContentCode) {
    vm.write(0, &code.image);
    // Cleared AFTER the write, not before: the image legitimately covers this
    // range and the zeroing is what makes the low memory scratch.
    for b in vm.memory[..SCRATCH_LEN].iter_mut() {
        *b = 0;
    }
    vm.set_pc(START_ADDR);
}
