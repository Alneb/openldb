//! The 12-byte AACS DI record, and the dispatch makemkvcon derives from it.
//!
//! Ground truth (`FUN_006e0400`, session-052): makemkvcon reads **12 bytes at
//! disc offset 0** through the drive IO object, requires byte 0 to be
//! `0x10`, and dispatches on the **DI type** — a big-endian word at `+4`,
//! compared as `& 0xffffff` (`FUN_00698a20` @ `0x699614`). Everything the
//! host decides about an AACS disc hangs off that one word:
//!
//! * the disc-class code (`FUN_006e0400` @ `0x6e0ca1` region),
//! * the AACS mode — `mode = (uhd as u32) ^ 3`: 3 = AACS 1.x, 2 = AACS
//!   2.0/UHD — measured as `(*(int *)(disc + 0x1f8) == 1) ^ 3` at the
//!   `FUN_00698a20` call site; the `0x1f8` flag being set exactly for the
//!   `0x151003` type is **inferred** (set by the DI-store path
//!   `FUN_006aa6c0`/`FUN_006a2250`),
//! * the mask of AACS-directory flags the disc must carry before the host
//!   ladder may run (`FUN_00698a20` @ `0x69970c`:
//!   `(mask & flags) == mask`), see [`crate::directory`].
//!
//! An unknown DI type is a **hard error** in makemkvcon (`LAB_006996f2`,
//! message code `0x73a5b8f`) — not a "decrypt anyway" — so
//! [`Di::required_flags`] returns `None` for it and the caller is
//! expected to refuse.

use crate::AacsError;

/// The DI record is exactly 12 bytes (`FUN_00698a20` case `0x10`).
pub const DI_LEN: usize = 12;
/// Byte 0 of a DI record — the type tag.
pub const DI_TAG: u8 = 0x10;

/// The known DI types, as the two dispatchers classify them.
///
/// Variants are named by their measured constant, because only two of them
/// have an identified meaning (`0x141003` = BD AACS 1.x, `0x151003` =
/// UHD/AACS 2.0 — the marker `DECRYPT-ROUTES.md` §5 builds on). The rest get
/// no invented names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiClass {
    /// `0x031003` — DVD AACS (dispatch `0x65`).
    T31003,
    /// `0x041003` — DVD AACS, other data (dispatch `0x65`).
    T41003,
    /// `0x0A1003` (dispatch `0x66`).
    TA1003,
    /// `0x131003` (dispatch `0xBE`, BD flags mask).
    T131003,
    /// `0x141003` — Blu-ray AACS 1.x (dispatch 200).
    T141003Bd,
    /// `0x151003` — UHD / AACS 2.0 (dispatch 0xD2).
    T151003Uhd,
    /// Anything else; makemkvcon treats this as a hard error.
    Unknown,
}

impl DiClass {
    /// From the type word as makemkvcon compares it (`& 0xffffff`).
    pub fn classify(type_word: u32) -> DiClass {
        match type_word & 0xffffff {
            0x31003 => DiClass::T31003,
            0x41003 => DiClass::T41003,
            0xA1003 => DiClass::TA1003,
            0x131003 => DiClass::T131003,
            0x141003 => DiClass::T141003Bd,
            0x151003 => DiClass::T151003Uhd,
            _ => DiClass::Unknown,
        }
    }

    /// The disc-class code `FUN_006e0400` dispatches to.
    pub fn dispatch_code(self) -> u32 {
        match self {
            DiClass::T31003 | DiClass::T41003 => 0x65,
            DiClass::TA1003 => 0x66,
            DiClass::T131003 => 0xBE,
            DiClass::T141003Bd => 200,
            DiClass::T151003Uhd => 0xD2,
            DiClass::Unknown => 1,
        }
    }

    /// Is this the UHD / AACS 2.0 marker?
    pub fn is_uhd(self) -> bool {
        matches!(self, DiClass::T151003Uhd)
    }

    /// The flags the AACS directory must carry for this disc type
    /// (`FUN_00698a20` @ `0x6996f2`–`0x69970c`). `None` for an unknown
    /// type — makemkvcon errors out there.
    pub fn required_flags(self) -> Option<u32> {
        match self {
            DiClass::T31003 | DiClass::T41003 => Some(0x3F),
            DiClass::TA1003 => Some(0x21),
            // NB: 0x131003 shares BD's mask, NOT the DVD 0x3f — the
            // decompiler puts it in the 0x203d branch (0x6996d0 is only
            // reached from 0x31003/0x41003).
            DiClass::T131003 | DiClass::T141003Bd => Some(0x203D),
            DiClass::T151003Uhd => Some(0x1E035),
            DiClass::Unknown => None,
        }
    }
}

/// A parsed DI record.
#[derive(Clone, Debug)]
pub struct Di {
    /// The 12 bytes exactly as read from disc offset 0.
    pub bytes: [u8; DI_LEN],
    /// The type word's class.
    pub class: DiClass,
}

impl Di {
    /// Parse the 12-byte record. `buf[0]` must be [`DI_TAG`].
    pub fn parse(buf: &[u8]) -> Result<Di, AacsError> {
        if buf.len() != DI_LEN {
            return Err(AacsError::Size {
                what: "the DI record",
                want: DI_LEN,
                got: buf.len(),
            });
        }
        if buf[0] != DI_TAG {
            return Err(AacsError::Structure(format!(
                "not a DI record: byte 0 is 0x{:02x}, want 0x10 (FUN_006e0400)",
                buf[0]
            )));
        }
        let type_word = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Ok(Di {
            bytes: buf.try_into().expect("len checked"),
            class: DiClass::classify(type_word),
        })
    }

    /// The DI type word, as the big-endian u32 at `+4`.
    pub fn type_word(&self) -> u32 {
        u32::from_be_bytes(self.bytes[4..8].try_into().expect("fixed size"))
    }

    /// The **disc-open** AACS mode makemkvcon computes for this disc:
    /// `(uhd)^3`, i.e. 2 = AACS 2.0/UHD and 3 = AACS 1.x. This is the value
    /// `FUN_00698a20` dispatches on.
    ///
    /// It is **not** the three-valued "generation" that bites elsewhere:
    /// the VUK step's `param_3` uses **3** for the UHD candidate path, and
    /// the unit-key generation is `(ctx+0x1f8==1)^3` (2 = plain unwrap,
    /// 3 = `.cci` addition). Those are separate parameters; only the second
    /// shares this bit with `is_uhd()`.
    pub fn mode(&self) -> u32 {
        u32::from(self.class.is_uhd()) ^ 3
    }

    /// The flags the AACS directory must carry. `None` = unknown type.
    pub fn required_flags(&self) -> Option<u32> {
        self.class.required_flags()
    }
}
