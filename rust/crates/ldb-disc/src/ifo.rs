//! **DVD-Video navigation**: `VIDEO_TS.IFO` and `VTS_nn_0.IFO`.
//!
//! This is the DVD counterpart of [`crate::mpls`] and [`crate::mobj`]. A DVD
//! keeps its whole structure in two kinds of file:
//!
//! * **VMG** — `VIDEO_TS.IFO`, the video manager. Its `TT_SRPT` is the disc's
//!   list of titles: for each one, which **title set** holds it and which title
//!   *within* that set it is.
//! * **VTS** — `VTS_nn_0.IFO`, one per title set. Its `VTS_PTT_SRPT` maps a
//!   title to a **program chain** (PGC), and its `VTS_PGCIT` holds the chains
//!   themselves: the cells, in playback order, with the sector range of each.
//!
//! ```text
//!   VIDEO_TS.IFO      TT_SRPT       title 1 -> VTS 1, title-within-set 1
//!   VTS_01_0.IFO      VTS_PTT_SRPT  title-within-set 1 -> PGC 1
//!                     VTS_PGCIT     PGC 1 -> cells [(first,last), ...]
//!   VTS_01_1.VOB ..   the sectors those cells name
//! ```
//!
//! # Everything here is big-endian and byte-offset addressed
//!
//! DVD-Video was specified in 1995 and its tables are raw structures at fixed
//! offsets, with lengths that are *last byte* rather than count and sector
//! numbers relative to four different origins depending on the field. Each
//! offset below is named and the origin is stated, because "relative to what"
//! is the only hard part and getting it wrong yields a plausible-looking table.
//!
//! # What it deliberately does not do
//!
//! No VM. A DVD's navigation commands can compute which title to play, exactly
//! as HDMV can, and this parser does not execute them — it reports the static
//! structure. That is the same line [`crate::mobj`] draws for Blu-ray, and for
//! the same reason: the static answer is right on essentially every disc and is
//! auditable when it is not.

use ldb_udf::{SectorSource, UdfVolume};

/// A DVD sector.
///
/// **Re-exported from [`ldb_css::SECTOR`], not defined again.** Both crates had
/// their own `pub const SECTOR: usize = 2048`, which is one number and two
/// places to correct it. `ldb-disc` already depends on `ldb-css`, and the CSS
/// crate is the lower of the two, so it owns it.
pub use ldb_css::SECTOR;

fn be16(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .unwrap_or(0)
}

fn be32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .unwrap_or(0)
}

/// A DVD "playback time": BCD `hh mm ss ff`, with the frame rate in the top
/// two bits of the frame byte.
///
/// Returned as milliseconds so it can be compared with Blu-ray durations
/// without every caller re-learning BCD. `0` for the two reserved rate codes,
/// which some discs do use for still cells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PlaybackTime {
    pub hours: u8,
    pub minutes: u8,
    pub seconds: u8,
    pub frames: u8,
    /// 25 or 30 (meaning 29.97), or 0 when the disc did not say.
    pub fps: u8,
}

impl PlaybackTime {
    fn parse(b: &[u8], at: usize) -> Self {
        let bcd = |v: u8| (v >> 4) * 10 + (v & 0x0f);
        let raw = b.get(at..at + 4).unwrap_or(&[0, 0, 0, 0]);
        let fps = match raw[3] >> 6 {
            1 => 25,
            3 => 30,
            _ => 0,
        };
        PlaybackTime {
            hours: bcd(raw[0]),
            minutes: bcd(raw[1]),
            seconds: bcd(raw[2]),
            frames: bcd(raw[3] & 0x3f),
            fps,
        }
    }

    pub fn millis(&self) -> u64 {
        let base =
            (u64::from(self.hours) * 3600 + u64::from(self.minutes) * 60 + u64::from(self.seconds))
                * 1000;
        // 30 in the frame-rate field means 30000/1001, and on a two-hour title
        // pretending otherwise is a 7-second error.
        let frame_ms = match self.fps {
            25 => 40.0,
            30 => 1001.0 / 30.0,
            _ => 0.0,
        };
        base + (f64::from(self.frames) * frame_ms) as u64
    }

    pub fn hms(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hours, self.minutes, self.seconds)
    }
}

/// One cell: a contiguous run of sectors inside the title set's VOBs.
///
/// `first_sector` and `last_sector` are **relative to the start of the title
/// set's concatenated `VTS_nn_1.VOB` … `VTS_nn_9.VOB`**, which is exactly what
/// [`crate::dvd::TitleVobs`] indexes — so no absolute LBA is ever needed and
/// the same numbers work on a disc and on a directory copied off one.
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Cell {
    pub first_sector: u32,
    pub last_sector: u32,
    pub duration: PlaybackTime,
    pub vob_id: u16,
    pub cell_id: u8,
    /// Angle cells: `0` = not part of an angle block, `1` = the first angle's
    /// cell, `2`/`3` = a continuation, so a single-angle rip keeps only 0 and 1.
    pub block_mode: u8,
    /// `1` when this cell belongs to an angle block at all.
    pub block_type: u8,
}

impl Cell {
    pub fn sectors(&self) -> u32 {
        self.last_sector.saturating_sub(self.first_sector) + 1
    }

    /// Should a plain, single-angle rip include this cell?
    ///
    /// An angle block stores every angle's cells consecutively; playing them
    /// all back to back would repeat the same scene from each camera. Keeping
    /// only `block_mode <= 1` keeps the first angle, which is what a player
    /// shows by default.
    pub fn in_default_angle(&self) -> bool {
        self.block_mode <= 1
    }
}

/// A program chain: the cells of one title, in playback order.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Pgc {
    pub programs: u8,
    pub duration: PlaybackTime,
    pub cells: Vec<Cell>,
    /// Which cell each program (chapter) starts at, 1-based into `cells`.
    pub program_map: Vec<u8>,
    pub audio_streams: u8,
    pub subpicture_streams: u8,
    /// For each audio slot this chain plays: `(slot, substream number)`.
    ///
    /// The slot indexes the title set's attribute table (language, coding); the
    /// substream number is what the VOB carries it under. They are usually
    /// equal and they are NOT required to be, which is exactly why both are
    /// kept -- collapsing them would work on every disc until it did not.
    pub audio_slots: Vec<(u8, u8)>,
    /// The same for sub-pictures, taking the 4:3 stream number.
    pub subpicture_slots: Vec<(u8, u8)>,
}

impl Pgc {
    /// Total sectors, counting only the default angle.
    pub fn sectors(&self) -> u64 {
        self.cells
            .iter()
            .filter(|c| c.in_default_angle())
            .map(|c| u64::from(c.sectors()))
            .sum()
    }

    fn parse(b: &[u8]) -> Option<Self> {
        // 0xEA is the last offset field, so anything shorter is not a PGC.
        if b.len() < 0xEC {
            return None;
        }
        let nr_programs = b[0x02];
        let nr_cells = b[0x03];
        let duration = PlaybackTime::parse(b, 0x04);
        // Audio and sub-picture control words: 8 x 2 bytes at 0x0C and 32 x 4
        // at 0x1C. The top bit of each says the stream is present, which is how
        // a disc declares "five audio slots, two of them real".
        // Bit 7 of the first byte is "this slot is played"; the low bits of the
        // same byte are the number the VOB carries it under.
        let audio_slots: Vec<(u8, u8)> = (0..8u8)
            .filter_map(|i| {
                let v = *b.get(0x0C + usize::from(i) * 2)?;
                (v & 0x80 != 0).then_some((i, v & 0x07))
            })
            .collect();
        // Four stream numbers per sub-picture slot, one per display aspect;
        // the 4:3 one is taken because it is the one every disc fills in.
        let subpicture_slots: Vec<(u8, u8)> = (0..32u8)
            .filter_map(|i| {
                let v = *b.get(0x1C + usize::from(i) * 4)?;
                (v & 0x80 != 0).then_some((i, v & 0x1F))
            })
            .collect();
        let audio_streams = audio_slots.len() as u8;
        let subpicture_streams = subpicture_slots.len() as u8;

        let program_map_off = be16(b, 0xE6) as usize;
        let cell_playback_off = be16(b, 0xE8) as usize;
        let cell_position_off = be16(b, 0xEA) as usize;

        let program_map = (0..nr_programs as usize)
            .filter_map(|i| b.get(program_map_off + i).copied())
            .collect();

        let mut cells = Vec::with_capacity(nr_cells as usize);
        for i in 0..nr_cells as usize {
            let p = cell_playback_off + i * 24;
            let q = cell_position_off + i * 4;
            let Some(cp) = b.get(p..p + 24) else { break };
            cells.push(Cell {
                // Byte 0 is the cell category, and the fields are at the TOP of
                // it, not the bottom:
                //
                //   bits 7-6  cell block mode   0 = not in a block,
                //                               1 = first cell of a block,
                //                               2 = a cell in a block,
                //                               3 = last cell of a block
                //   bits 5-4  cell block type   0 = normal, 1 = angle block
                //   bit  3    seamless playback
                //   bit  2    interleaved
                //   bit  1    STC discontinuity
                //   bit  0    seamless angle
                //
                // These were read as `& 0x03` and `>> 2` — the low flags rather
                // than the fields. On TWELVE_ANGRY_MEN the first cell's category
                // byte is 0x02, which is nothing but the STC-discontinuity flag
                // that a first cell normally carries; read from the bottom it
                // came out as block_mode 2, "a cell in an angle block", and
                // `in_default_angle` therefore DROPPED it. The rip began at cell
                // 2 and the film started four minutes and fourteen seconds in.
                //
                // Nothing failed. The output decrypted, muxed and played — it
                // was simply missing its opening, which is why this survived: a
                // rip is not obviously wrong when the only evidence is that it
                // starts in the wrong place.
                block_mode: (cp[0] >> 6) & 0x03,
                block_type: (cp[0] >> 4) & 0x03,
                duration: PlaybackTime::parse(cp, 0x04),
                first_sector: be32(cp, 0x08),
                last_sector: be32(cp, 0x14),
                vob_id: be16(b, q),
                cell_id: b.get(q + 3).copied().unwrap_or(0),
            });
        }
        Some(Pgc {
            programs: nr_programs,
            duration,
            cells,
            program_map,
            audio_streams,
            subpicture_streams,
            audio_slots,
            subpicture_slots,
        })
    }
}

/// How a DVD audio stream is coded, and what it is called.
///
/// # Where the three numbers come from, and why they are three
///
/// A DVD says a stream's *language and coding* in one place and its *stream
/// number* in another, and they are joined by position:
///
/// * `VTSI_MAT.vts_audio_attr[8]` at file offset `0x204`, eight fixed 8-byte
///   entries, holds the format and the ISO-639 code. This is the TITLE SET's
///   table -- every title in the set shares it.
/// * the PGC's `audio_control[8]` at PGC offset `0x0C`, eight 2-byte words,
///   says which of those eight slots this particular chain actually plays and
///   which *substream number* it is carried under in the VOB.
///
/// The substream number is the part that matters for extraction, because the
/// program stream identifies a track by nothing else: an AC-3 track is
/// `0x80 + n` inside private stream 1, and nothing in the VOB says which
/// language that is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DvdAudioFormat {
    Ac3,
    Mpeg1,
    Mpeg2Ext,
    Lpcm,
    Dts,
    /// A value the specification does not assign. Kept rather than dropped, so
    /// a disc using a code we do not know is visible instead of missing.
    Other(u8),
}

impl DvdAudioFormat {
    /// The three high bits of the attribute's first byte.
    pub fn from_code(code: u8) -> DvdAudioFormat {
        match code {
            0 => DvdAudioFormat::Ac3,
            2 => DvdAudioFormat::Mpeg1,
            3 => DvdAudioFormat::Mpeg2Ext,
            4 => DvdAudioFormat::Lpcm,
            6 => DvdAudioFormat::Dts,
            other => DvdAudioFormat::Other(other),
        }
    }

    /// MakeMKV's short name for it, so a DVD track reads like a BD track.
    pub fn short(&self) -> &'static str {
        match self {
            DvdAudioFormat::Ac3 => "DD",
            DvdAudioFormat::Mpeg1 => "MP2",
            DvdAudioFormat::Mpeg2Ext => "MP2 ext",
            DvdAudioFormat::Lpcm => "LPCM",
            DvdAudioFormat::Dts => "DTS",
            DvdAudioFormat::Other(_) => "audio",
        }
    }

    /// How this format's streams are carried in the program stream, and under
    /// which first id.
    ///
    /// `None` for a format whose carriage we cannot name, because guessing a
    /// base would map a real track onto the wrong id.
    pub fn carriage(&self) -> Option<PsCarriage> {
        match self {
            DvdAudioFormat::Ac3 => Some(PsCarriage::PrivateSubstream(0x80)),
            DvdAudioFormat::Dts => Some(PsCarriage::PrivateSubstream(0x88)),
            DvdAudioFormat::Lpcm => Some(PsCarriage::PrivateSubstream(0xA0)),
            DvdAudioFormat::Mpeg1 | DvdAudioFormat::Mpeg2Ext => Some(PsCarriage::Elementary(0xC0)),
            DvdAudioFormat::Other(_) => None,
        }
    }
}

/// How a DVD stream rides in the program stream — and, because the two answers
/// are numbered in DIFFERENT namespaces, the only safe way to name one.
///
/// Every PES packet opens with a start code `00 00 01 <stream_id>`. An ordinary
/// elementary stream — video at `0xE0`, MPEG audio at `0xC0` — *is* that stream
/// id, and a prober reports it by the **full start code**: `0x1E0`, `0x1C0`.
/// Everything else on a DVD (AC-3, DTS, LPCM, and every subpicture) rides
/// inside **private stream 1** (`0xBD`) and is told apart by a substream byte
/// sitting after the PES header, which a prober reports **bare**: `0x80`,
/// `0x20`.
///
/// So half of a DVD's ids carry the `0x100` and half must not, and a bare `u16`
/// cannot say which kind it is holding. That ambiguity is not hypothetical: it
/// silently cost this project its video track — `0xE0` was matched against the
/// `0x1E0` ffprobe reports, missed, and the video was re-added as an anonymous
/// "unexpected" stream on every DVD rip. Hence a type: the namespace is now
/// part of the value, and [`Self::prober_id`] is the one place that flattens
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsCarriage {
    /// Inside private stream 1, told apart by a substream byte starting here.
    PrivateSubstream(u16),
    /// An ordinary PES elementary stream whose first stream id is this.
    Elementary(u16),
}

impl PsCarriage {
    /// The id a prober reports for the `n`-th stream of this carriage.
    ///
    /// This is the namespace `rip::OutTrack::pid` lives in, and the one
    /// `ffmpeg -map 0:i:<id>` selects by — the join between the disc's tables
    /// and the file's real contents happens on this number and nothing else.
    pub fn prober_id(self, n: u16) -> u32 {
        match self {
            PsCarriage::PrivateSubstream(base) => u32::from(base + n),
            // The `0x100` is the start-code prefix the prober keeps.
            PsCarriage::Elementary(base) => 0x100 | u32::from(base + n),
        }
    }
}

/// One audio slot of a title set's attribute table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DvdAudioAttr {
    pub format: DvdAudioFormat,
    /// Channel count as the disc states it (the field is `channels - 1`).
    pub channels: u8,
    /// ISO-639-1 as two ASCII letters, e.g. `en`. Empty when the disc left it
    /// blank, which is legal and common on single-language releases.
    pub language: String,
}

/// One sub-picture slot of a title set's attribute table.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DvdSubpAttr {
    pub language: String,
}

/// A two-letter ISO-639-1 code, read as the DVD stores it: raw ASCII.
///
/// Returns empty for `\0\0` and for anything that is not two letters, rather
/// than passing disc-controlled bytes through into a Matroska tag.
fn lang2(b: &[u8], at: usize) -> String {
    let (Some(&a), Some(&z)) = (b.get(at), b.get(at + 1)) else {
        return String::new();
    };
    if a.is_ascii_alphabetic() && z.is_ascii_alphabetic() {
        format!(
            "{}{}",
            (a as char).to_ascii_lowercase(),
            (z as char).to_ascii_lowercase()
        )
    } else {
        String::new()
    }
}

/// The title set's audio attribute table: `nr_of_vts_audio_streams` at `0x203`,
/// then eight 8-byte entries at `0x204`.
///
/// Capped at 8 by the format itself; a count above that is a damaged header and
/// is clamped rather than trusted.
pub fn vts_audio_attrs(b: &[u8]) -> Vec<DvdAudioAttr> {
    let n = usize::from(b.get(0x203).copied().unwrap_or(0)).min(8);
    (0..n)
        .filter_map(|i| {
            let e = b.get(0x204 + i * 8..0x204 + i * 8 + 8)?;
            Some(DvdAudioAttr {
                format: DvdAudioFormat::from_code(e[0] >> 5),
                // The field holds channels-1, so a 6-channel track stores 5.
                channels: (e[1] & 0x07) + 1,
                language: lang2(e, 2),
            })
        })
        .collect()
}

/// The title set's sub-picture attribute table: count at `0x255`, then
/// thirty-two 6-byte entries at `0x256`.
pub fn vts_subp_attrs(b: &[u8]) -> Vec<DvdSubpAttr> {
    let n = usize::from(b.get(0x255).copied().unwrap_or(0)).min(32);
    (0..n)
        .filter_map(|i| {
            let e = b.get(0x256 + i * 6..0x256 + i * 6 + 6)?;
            Some(DvdSubpAttr {
                language: lang2(e, 2),
            })
        })
        .collect()
}

/// One row of the video manager's title table (`TT_SRPT`).
#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct TitleEntry {
    /// 1-based title number, as a player would show it.
    pub title: u16,
    pub angles: u8,
    pub chapters: u16,
    /// Which `VTS_nn_0.IFO` holds it.
    pub title_set: u8,
    /// Which title *within* that set — the index into its `VTS_PTT_SRPT`.
    pub title_in_set: u8,
    pub parental_id: u16,
}

/// `VIDEO_TS.IFO` — the video manager.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Vmg {
    pub title_sets: u16,
    pub specification_version: u8,
    pub provider: String,
    pub titles: Vec<TitleEntry>,
}

impl Vmg {
    pub const SIGNATURE: &'static [u8] = b"DVDVIDEO-VMG";

    /// Parse the whole of `VIDEO_TS.IFO`.
    ///
    /// Returns `None` only when the signature is absent — a truncated or odd
    /// table yields a *shorter* title list rather than nothing, because a disc
    /// with one unreadable table is still worth listing.
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 0xC8 || !b.starts_with(Self::SIGNATURE) {
            return None;
        }
        let specification_version = b[0x21];
        let title_sets = be16(b, 0x3E);
        let provider = String::from_utf8_lossy(&b[0x40..0x60.min(b.len())])
            .trim_end_matches(['\0', ' '])
            .to_string();

        // TT_SRPT's location is a SECTOR number relative to the start of the
        // VMGI -- i.e. relative to this file.
        let tt_srpt_at = be32(b, 0xC4) as usize * SECTOR;
        let mut titles = Vec::new();
        if let Some(t) = b.get(tt_srpt_at..) {
            let n = be16(t, 0x00) as usize;
            for i in 0..n {
                let at = 8 + i * 12;
                let Some(e) = t.get(at..at + 12) else { break };
                titles.push(TitleEntry {
                    title: (i + 1) as u16,
                    angles: e[1],
                    chapters: be16(e, 0x02),
                    parental_id: be16(e, 0x04),
                    title_set: e[6],
                    title_in_set: e[7],
                });
            }
        }
        Some(Vmg {
            title_sets,
            specification_version,
            provider,
            titles,
        })
    }
}

/// `VTS_nn_0.IFO` — one title set.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Vts {
    /// The sector, within the title set, where the title VOBs begin. Present
    /// for completeness: cell sectors are already relative to it.
    pub title_vobs_sector: u32,
    /// For each title in this set, the PGC its first chapter lives in (1-based).
    pub title_to_pgc: Vec<u16>,
    /// Indexed by program-chain number - 1; `None` keeps an unparseable chain's
    /// slot so the chains after it still resolve to the right number.
    pub pgcs: Vec<Option<Pgc>>,
    /// The title set's audio table -- language and coding per slot. Shared by
    /// every title in the set, which is why it lives here and not on a PGC.
    pub audio_attrs: Vec<DvdAudioAttr>,
    pub subp_attrs: Vec<DvdSubpAttr>,
}

impl Vts {
    pub const SIGNATURE: &'static [u8] = b"DVDVIDEO-VTS";

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 0xD0 || !b.starts_with(Self::SIGNATURE) {
            return None;
        }
        let title_vobs_sector = be32(b, 0xC4);

        // VTS_PTT_SRPT: per title, a list of (pgcn, pgn) part-of-title entries.
        // Only the first matters for "which chain is this title", and its
        // offsets are relative to the TABLE, not to the file.
        let ptt_at = be32(b, 0xC8) as usize * SECTOR;
        let mut title_to_pgc = Vec::new();
        if let Some(t) = b.get(ptt_at..) {
            let n = be16(t, 0x00) as usize;
            for i in 0..n {
                let off = be32(t, 8 + i * 4) as usize;
                title_to_pgc.push(be16(t, off));
            }
        }

        // VTS_PGCIT: the chains themselves.
        let pgcit_at = be32(b, 0xCC) as usize * SECTOR;
        let mut pgcs = Vec::new();
        if let Some(t) = b.get(pgcit_at..) {
            let n = be16(t, 0x00) as usize;
            for i in 0..n {
                let start = be32(t, 8 + i * 8 + 4) as usize;
                let Some(chain) = t.get(start..) else { break };
                pgcs.push(Pgc::parse(chain));
            }
        }
        Some(Vts {
            title_vobs_sector,
            title_to_pgc,
            pgcs,
            audio_attrs: vts_audio_attrs(b),
            subp_attrs: vts_subp_attrs(b),
        })
    }

    /// The chain a title-within-set plays, resolved through `VTS_PTT_SRPT`.
    pub fn pgc_for_title(&self, title_in_set: u8) -> Option<&Pgc> {
        let idx = usize::from(title_in_set).checked_sub(1)?;
        // Both indirections are 1-based and either can be absent on a damaged
        // disc; a title that resolves to nothing is reported as such upstream
        // rather than silently becoming title 1.
        let pgcn = *self.title_to_pgc.get(idx)?;
        self.pgcs.get(usize::from(pgcn).checked_sub(1)?)?.as_ref()
    }
}

/// Read and parse `VIDEO_TS.IFO` from an open volume.
pub fn read_vmg<S: SectorSource>(vol: &mut UdfVolume<S>) -> Option<Vmg> {
    Vmg::parse(&crate::read_file(vol, "/VIDEO_TS/VIDEO_TS.IFO").ok()?)
}

/// Read and parse one `VTS_nn_0.IFO`.
pub fn read_vts<S: SectorSource>(vol: &mut UdfVolume<S>, n: u8) -> Option<Vts> {
    Vts::parse(&crate::read_file(vol, &format!("/VIDEO_TS/VTS_{n:02}_0.IFO")).ok()?)
}

#[cfg(test)]
mod pgc_index_tests {
    use super::*;

    /// A VTS whose first PGC is truncated: the second must still be chain 2.
    #[test]
    fn an_unparseable_chain_keeps_its_slot() {
        let mut b = vec![0u8; 3 * SECTOR];
        b[..12].copy_from_slice(Vts::SIGNATURE);
        b[0xCC..0xD0].copy_from_slice(&1u32.to_be_bytes()); // PGCIT at sector 1
        let t = SECTOR;
        b[t..t + 2].copy_from_slice(&2u16.to_be_bytes());
        // chain 1 starts 8 bytes before the end: too short to parse
        let bad = (SECTOR - 8) as u32;
        b[t + 12..t + 16].copy_from_slice(&bad.to_be_bytes());
        b[t + 20..t + 24].copy_from_slice(&0x100u32.to_be_bytes());
        b[t + 0x100 + 0x02] = 7; // chain 2: 7 programs
        b.truncate(2 * SECTOR);
        let vts = Vts::parse(&b).expect("parses");
        assert!(vts.pgcs[0].is_none());
        assert_eq!(vts.pgcs[1].as_ref().map(|p| p.programs), Some(7));
    }
}
