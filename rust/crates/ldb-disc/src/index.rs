//! `index.bdmv` — **the disc's own list of titles**.
//!
//! # Why this is the authority and the playlist list is not
//!
//! `/BDMV/PLAYLIST` is a bag of files. Which of them are *titles*, and in what
//! order a player offers them, is stated here and nowhere else. A disc that
//! wants to be hard to rip adds decoy playlists — it cannot add decoy titles
//! without a player showing them.
//!
//! Each index entry binds a title to an **object**, and there are two kinds:
//!
//! * an **HDMV MovieObject**, named by a `u16` index into `MovieObject.bdmv`.
//!   Its navigation commands are statically readable, so the playlists such a
//!   title plays can be named without running anything ([`crate::mobj`]).
//! * a **BD-J object**, named by a 5-character `/BDMV/BDJO/<name>.bdjo`. What it
//!   plays is decided by Java at run time; the BDJO's accessible-playlist table
//!   is the only static statement, and on a disc that sets `access_to_all` it
//!   says nothing at all.
//!
//! # Where this layout comes from
//!
//! Derived from `/BDMV/index.bdmv` on MY_OWN_PRIVATE_IDAHO (240 bytes) and
//! **cross-checked against a real reader**: MakeMKV ships the GPLv2 source of
//! its BD-J stack inside `blues.jar` (`docs/BDJ-SANDBOX.md`), which contains the
//! HD Cookbook `net.java.bd.tools.index` reader. This is an independent Rust
//! implementation of the same *format*; no code was copied.
//!
//! ```text
//! 0000  49 4e 44 58  "INDX"     0004  30 32 30 30  "0200"
//! 0008  u32 -> Indexes           000c  u32 -> ExtensionData (0 when absent)
//! Indexes: u32 len, FirstPlayback(12), TopMenu(12), u16 n_titles, n x 12
//! entry:   u8 flags (bits 7..6 object type, bits 5..4 title access type)
//!          u8 x3 reserved
//!          u8 playback (bits 7..6), u8 reserved
//!          HDMV: u16 movie object id, u8 x4 reserved
//!          BD-J: 5-byte BDJO name, u8 pad
//! ```
//!
//! On the measured disc the walk ends at `0xf0` — exactly the file's 240 bytes —
//! and that arithmetic closing is asserted by a test rather than assumed.
//!
//! # The bug this replaced, because it is the interesting part
//!
//! The first version read a 5-byte name at `+6` for **every** entry. Both kinds
//! are 12 bytes, so nothing overran and nothing looked wrong; it simply reported
//! the HDMV entries' `u16 id_ref` and reserved bytes as if they were a BDJO
//! name. Session-031 concluded from that output that this disc's 11 titles were
//! "every one BD-J". They are not: **4 are BD-J and 7 are HDMV**. A parser that
//! cannot fail loudly reports the wrong answer confidently, which is why the
//! object type is now what selects the shape being read.

use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"INDX";
/// Every index entry is 12 bytes: 4 of flags, then an 8-byte object reference
/// whose *shape* depends on the object type.
pub const ENTRY: usize = 12;

/// What kind of object a title runs.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    /// An HDMV MovieObject — navigation commands, statically readable.
    Hdmv,
    /// A BD-J application — the playlist is chosen by Java at run time.
    Bdj,
    /// A value not seen before; reported rather than forced into the others.
    Other(u8),
}

impl ObjectKind {
    fn from_bits(b: u8) -> Self {
        match b {
            1 => ObjectKind::Hdmv,
            2 => ObjectKind::Bdj,
            other => ObjectKind::Other(other),
        }
    }
    pub fn describe(self) -> String {
        match self {
            ObjectKind::Hdmv => "HDMV movie object".into(),
            ObjectKind::Bdj => "BD-J application".into(),
            ObjectKind::Other(b) => format!("object type {b} (not recognised)"),
        }
    }
}

/// Which object an entry names — and the two forms are genuinely different
/// things, so they are different variants rather than one stringly-typed field.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind", content = "ref")]
pub enum ObjectRef {
    /// Index into `MovieObject.bdmv`'s object array.
    MovieObject(u16),
    /// `/BDMV/BDJO/<name>.bdjo`.
    Bdjo(String),
    /// The object type was not one this parser recognises, so the 8 reference
    /// bytes are kept verbatim instead of being read as either shape.
    Unknown(String),
}

impl ObjectRef {
    pub fn describe(&self) -> String {
        match self {
            ObjectRef::MovieObject(id) => format!("MovieObject #{id}"),
            ObjectRef::Bdjo(n) => format!("{n}.bdjo"),
            ObjectRef::Unknown(hex) => format!("unrecognised object reference {hex}"),
        }
    }
}

/// One entry in the index.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct IndexEntry {
    /// `first_playback`, `top_menu`, or `title 1`..`title N`.
    pub slot: String,
    pub kind: ObjectKind,
    pub object: ObjectRef,
    /// Title access type (bits 5..4). `0` for the two fixed slots, which do not
    /// carry one; on titles it says whether the title may be selected directly.
    pub access_type: u8,
    /// Playback type (bits 7..6 of the object's first byte). For BD-J:
    /// `2` = interactive, `3` = movie. Reported as the number the disc wrote,
    /// because one disc is not enough to name every value.
    pub playback_type: u8,
}

impl IndexEntry {
    /// SCAN-KEEP: companion to the ObjectRef variants: one definition of the
    /// /BDMV/BDJO path. FUN_006e2600's own walk builds the same path, so the next
    /// reader of that code needs this to compare against.
    pub fn bdjo_path(&self) -> Option<String> {
        match &self.object {
            ObjectRef::Bdjo(n) => Some(format!("/BDMV/BDJO/{n}.bdjo")),
            _ => None,
        }
    }
    pub fn movie_object(&self) -> Option<u16> {
        match &self.object {
            ObjectRef::MovieObject(id) => Some(*id),
            _ => None,
        }
    }
}

/// A parsed `index.bdmv`.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Index {
    pub version: String,
    pub first_playback: Option<IndexEntry>,
    pub top_menu: Option<IndexEntry>,
    /// The real titles, in the order the disc lists them.
    pub titles: Vec<IndexEntry>,
    /// The offset the entry walk finished at, and the file's length. Equal on a
    /// well-formed index; kept as data so a test can assert it rather than
    /// trusting a comment.
    pub walked_to: usize,
    pub file_len: usize,
    pub notes: Vec<String>,
}

impl Index {
    /// True when every title runs Java — the case where a playlist cannot be
    /// named without executing the disc's own code.
    ///
    /// Unused today, and kept deliberately: it answers a STRICTER question than
    /// the BD-J resolve offer needs -- "does EVERY title run Java" rather than
    /// "does anything here need the disc's code run", which
    /// `TitleRoute::is_static` is the one to consult -- but the strict question
    /// is the right one for a report about the disc.
    ///
    /// SCAN-KEEP: stricter than the BD-J offer needs ("does EVERY title run
    /// Java", not "does anything need the disc's code run"); the right question
    /// for a report about the disc, so kept rather than deleted.
    pub fn all_bdj(&self) -> bool {
        !self.titles.is_empty() && self.titles.iter().all(|t| t.kind == ObjectKind::Bdj)
    }
    /// Every slot the disc declares, fixed ones first. What a player would
    /// offer, in the order it would offer it.
    pub fn entries(&self) -> Vec<&IndexEntry> {
        self.first_playback
            .iter()
            .chain(self.top_menu.iter())
            .chain(self.titles.iter())
            .collect()
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// One 12-byte entry. The object type in the leading flags byte selects how the
/// 8 reference bytes are read — that choice is the whole point of this function.
fn entry(b: &[u8], at: usize, slot: String) -> Option<IndexEntry> {
    let flags = *b.get(at)?;
    let kind = ObjectKind::from_bits(flags >> 6);
    let obj = at + 4;
    let playback_type = b.get(obj)? >> 6;
    let object = match kind {
        ObjectKind::Hdmv => ObjectRef::MovieObject(u16_at(b, obj + 2)?),
        ObjectKind::Bdj => ObjectRef::Bdjo(
            String::from_utf8_lossy(b.get(obj + 2..obj + 7)?)
                .trim_end_matches('\0')
                .to_string(),
        ),
        ObjectKind::Other(_) => ObjectRef::Unknown(crate::hex(b.get(obj..obj + 8)?)),
    };
    Some(IndexEntry {
        slot,
        kind,
        object,
        access_type: (flags >> 4) & 3,
        playback_type,
    })
}

/// Parse `index.bdmv`. `None` only when the magic is absent.
pub fn parse(data: &[u8]) -> Option<Index> {
    if data.len() < 0x30 || &data[..4] != MAGIC {
        return None;
    }
    let mut ix = Index {
        version: String::from_utf8_lossy(&data[4..8]).to_string(),
        file_len: data.len(),
        ..Default::default()
    };
    let start = u32_at(data, 8)? as usize;
    let Some(len) = u32_at(data, start) else {
        ix.notes
            .push("the Indexes address is past the end of the file".into());
        return Some(ix);
    };
    let body = start + 4;
    let end = body + len as usize;
    if end > data.len() {
        ix.notes.push(format!(
            "Indexes declares {len} bytes at {start:#x}, which runs past the {} the file has",
            data.len()
        ));
        return Some(ix);
    }
    // The two fixed slots, then the count, then the titles.
    ix.first_playback = entry(data, body, "first_playback".into());
    ix.top_menu = entry(data, body + ENTRY, "top_menu".into());
    let n_at = body + ENTRY * 2;
    let Some(n) = u16_at(data, n_at).map(usize::from) else {
        ix.notes.push("the file ends before the title count".into());
        return Some(ix);
    };
    let mut at = n_at + 2;
    for i in 0..n {
        if at + ENTRY > end {
            ix.notes
                .push(format!("index declares {n} titles, {i} fit in the section"));
            break;
        }
        if let Some(e) = entry(data, at, format!("title {}", i + 1)) {
            ix.titles.push(e);
        }
        at += ENTRY;
    }
    ix.walked_to = at;
    // A short walk means the count and the section disagree; a long one is
    // impossible (the loop is bounded by `end`). Either way it is stated, not
    // silently tolerated, because "11 titles" read out of the wrong bytes still
    // prints as a confident list.
    if at != end {
        ix.notes.push(format!(
            "the entry walk ended at {at:#x} but the Indexes section ends at {end:#x}"
        ));
    }
    Some(ix)
}
