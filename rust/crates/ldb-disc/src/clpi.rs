//! `.clpi` — CLIPINF, what a stream actually *contains*.
//!
//! # Why this file had to be read
//!
//! A playlist's STN table is a **selection**: it says which of the clip's
//! elementary streams this title presents, in which order. The clip's own
//! program map is the **inventory**. They are not the same list, and MakeMKV
//! reports the inventory.
//!
//! MEASURED on MY_OWN_PRIVATE_IDAHO: `00001.mpls` declares 1 video / 2 audio /
//! 1 PG in its STN table — our MPLS parser reads exactly that, verified against
//! the raw bytes — while `makemkvcon` reports **1 / 4 / 2** for the same title.
//! The extra tracks are in `00274.clpi`. That mismatch is what this module
//! closes.
//!
//! # Transcribed from `makemkvcon`, not from a recited specification
//!
//! Every offset below was read out of the binary's own parser rather than
//! guessed, so the failure modes match MakeMKV's:
//!
//! ```text
//! FUN_006a7420  dispatch: magic "HDMV" -> the parser below, "M2TS" -> BDAV
//! FUN_006a7620  the HDMV clip: header, then the four sections, then extensions
//! FUN_006a7c30  ClipInfo      (fixed offset 0x28)
//! FUN_006a7ff0  SequenceInfo  (header word at 0x08)
//! FUN_006a8b10  ProgramInfo   (header word at 0x0c)  <- the stream inventory
//! FUN_006a8e60  ClipMark      (header word at 0x14)
//! ```
//!
//! The header is 40 bytes:
//!
//! ```text
//! 0000  "HDMV"                     0004  "0200" / "0100"   version
//! 0008  u32 -> SequenceInfo        000c  u32 -> ProgramInfo
//! 0010  u32 -> CPI                 0014  u32 -> ClipMark
//! 0018  u32 -> ExtensionData       001c  12 reserved bytes
//! 0028        ClipInfo starts here, always
//! ```
//!
//! # Two behaviours copied deliberately, because parity is the point
//!
//! * **Only the first program sequence feeds the track list.** ProgramInfo
//!   declares `number_of_program_sequences` at offset 5 and MakeMKV *reads the
//!   byte and then ignores it*, parsing exactly one sequence. We parse them all
//!   (they are cheap and a second one is real information) but [`Clpi::streams`]
//!   — the list a title reports — returns the first, which is the list MakeMKV
//!   prints.
//! * **A version below `0200` has no clip/application type.** MakeMKV forces
//!   both to 1 rather than reading the bytes, so a 1.0 disc cannot accidentally
//!   be classified by fields that did not exist yet.

use serde::Serialize;

use crate::mpls::{kind_of_coding, stream_from_attributes, u16_at, u32_at, Stream};

pub const MAGIC: &[u8; 4] = b"HDMV";
/// A source packet is 192 bytes: a 188-byte TS packet plus its 4-byte arrival
/// timestamp.
///
/// **Derived from [`ldb_aacs::SOURCE_PACKET`], not stated again.** The same 192
/// was written out independently in `ldb-aacs` (where the content cipher is
/// applied over 32 of them) and here (where a clip's length is counted in
/// them) -- two constants, same name, same meaning, different crates and
/// different types, either of which could be corrected without the other.
/// `ldb-disc` already depends on `ldb-aacs`, so there is no reason for a
/// second one; the cast is the only thing this needs to add.
///
/// (The original wording continues below.)
///
/// A source packet is 192 bytes: a 188-byte TS packet plus its 4-byte arrival
/// timestamp. `number_of_source_packets * 192` is the exact size the `.m2ts`
/// must have, and MakeMKV logs a complaint when it does not — so this is the
/// one number that cross-checks a clip against its stream file.
pub const SOURCE_PACKET: u64 = ldb_aacs::SOURCE_PACKET as u64;

/// One entry of the clip's program map: an elementary stream the file carries.
pub type ClipStream = Stream;

/// One program sequence — a span of the clip with a single PMT.
///
/// Almost every clip has exactly one. More than one means the mux changed
/// part-way through (seamless branching), and the streams can differ between
/// them.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ProgramSequence {
    /// Source-packet number where this sequence starts.
    pub spn_start: u32,
    /// PID of the PMT that describes it.
    pub pmt_pid: u16,
    pub streams: Vec<ClipStream>,
}

/// One STC sequence: a span with a continuous clock.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StcSequence {
    pub pcr_pid: u16,
    pub spn_start: u32,
    /// 45 kHz presentation timestamps — the same clock the playlist's IN/OUT
    /// times are on, which is what makes a playlist span locatable in the file.
    pub presentation_start: u32,
    pub presentation_end: u32,
}

/// One ATC sequence: a span with a continuous arrival clock.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AtcSequence {
    pub spn_start: u32,
    pub offset_stc_id: u8,
    pub stc: Vec<StcSequence>,
}

/// A discontinuity in the arrival-time clock, naming the source file it came
/// from. Present only when `is_atc_delta` is set.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AtcDelta {
    pub delta: u32,
    pub file_id: String,
    pub file_code: String,
}

/// A parsed `.clpi`.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Clpi {
    pub version: String,
    /// 1 = a plain TS clip, 2 = one MakeMKV opens as `.fmts` rather than
    /// `.m2ts` (see `FUN_006aa390`). Forced to 1 below version `0200`.
    pub clip_stream_type: u8,
    /// 1 = main path, 2/3 = a sub path (picture-in-picture, secondary audio).
    pub application_type: u8,
    pub is_atc_delta: bool,
    /// Bits per second the mux was authored for.
    pub ts_recording_rate: u32,
    /// The file's length in 192-byte source packets. See [`SOURCE_PACKET`].
    pub source_packets: u32,
    /// `HDMV` on a Blu-ray; reported rather than assumed.
    pub format_id: String,
    pub atc_deltas: Vec<AtcDelta>,
    pub atc_sequences: Vec<AtcSequence>,
    pub program_sequences: Vec<ProgramSequence>,
    /// Characteristic-point-information type: 1 = EP map (every real disc).
    pub cpi_type: u8,
    /// Extension 2/4 — where each 3D extent starts, for `.ssif` playback.
    pub extent_start_points: Vec<u32>,
    /// Everything that did not parse, in words. Never silent.
    pub notes: Vec<String>,
}

impl Clpi {
    /// The clip's track list — what MakeMKV reports for a title.
    ///
    /// The first program sequence, because that is the one MakeMKV reads (see
    /// the module note). Empty for a clip whose ProgramInfo did not parse,
    /// which the caller can tell apart from "no streams" via [`Clpi::notes`].
    pub fn streams(&self) -> &[ClipStream] {
        self.program_sequences
            .first()
            .map(|p| p.streams.as_slice())
            .unwrap_or(&[])
    }
    /// Exact byte length of the `.m2ts` this clip describes.
    pub fn stream_bytes(&self) -> u64 {
        u64::from(self.source_packets) * SOURCE_PACKET
    }
    /// How long the clip runs, in seconds, from its STC sequences.
    pub fn seconds(&self) -> f64 {
        let ticks: u64 = self
            .atc_sequences
            .iter()
            .flat_map(|a| a.stc.iter())
            .map(|s| u64::from(s.presentation_end.saturating_sub(s.presentation_start)))
            .sum();
        ticks as f64 / crate::mpls::TIME_HZ as f64
    }
    pub fn counts(&self) -> (usize, usize, usize) {
        use crate::mpls::StreamKind::*;
        let n = |k: crate::mpls::StreamKind| self.streams().iter().filter(|s| s.kind == k).count();
        (
            n(Video) + n(SecondaryVideo),
            n(Audio) + n(SecondaryAudio),
            n(Subtitle) + n(Menu),
        )
    }
}

/// ProgramInfo: the stream inventory. Returns the position just past the
/// sequences it read, which is what the 2/5 extension needs.
///
/// Layout, straight from `FUN_006a8b10`:
///
/// ```text
/// +0  u32 length            +4  u8 reserved      +5  u8 number_of_sequences
///   per sequence:
///   +0  u32 SPN_start       +4  u16 PMT PID      +6  u8 n_streams  +7 reserved
///     per stream:
///     +0  u16 PID           +2  u8 length        +3  u8 coding_type, then
///                                                   `length - 1` attribute bytes
/// ```
///
/// The per-stream advance is `3 + length`, so an entry shape this code does not
/// model is stepped over by its own declared size rather than desynchronising
/// the walk — the same property that makes the MPLS STN walk safe.
fn program_info(data: &[u8], at: usize, out: &mut Vec<ProgramSequence>, notes: &mut Vec<String>) {
    let Some(count) = data.get(at + 5).copied() else {
        notes.push(format!(
            "ProgramInfo at {at:#x} is past the end of the file"
        ));
        return;
    };
    let mut p = at + 6;
    for seq in 0..usize::from(count) {
        let (Some(spn_start), Some(pmt_pid), Some(n_streams)) = (
            u32_at(data, p),
            u16_at(data, p + 4),
            data.get(p + 6).copied(),
        ) else {
            notes.push(format!(
                "ProgramInfo declares {count} sequence(s), {seq} fit in the file"
            ));
            return;
        };
        let mut streams = Vec::new();
        let mut s = p + 8;
        for i in 0..usize::from(n_streams) {
            let (Some(pid), Some(len)) = (u16_at(data, s), data.get(s + 2).copied()) else {
                notes.push(format!(
                    "program sequence {seq} declares {n_streams} stream(s), {i} fit in the file"
                ));
                return;
            };
            if len == 0 {
                // MakeMKV treats a zero-length stream entry as fatal for the
                // whole file, because the walk cannot advance past it.
                notes.push(format!(
                    "stream {i} of sequence {seq} declares a zero length"
                ));
                return;
            }
            let attr = s + 3;
            let coding = data.get(attr).copied().unwrap_or(0);
            streams.push(stream_from_attributes(
                kind_of_coding(coding),
                pid,
                data.get(attr..).unwrap_or(&[]),
            ));
            s = attr + usize::from(len);
        }
        out.push(ProgramSequence {
            spn_start,
            pmt_pid,
            streams,
        });
        p = s;
    }
}

/// SequenceInfo: where the clip's clocks restart.
fn sequence_info(data: &[u8], at: usize, c: &mut Clpi) {
    let Some(n_atc) = data.get(at + 5).copied() else {
        c.notes.push(format!(
            "SequenceInfo at {at:#x} is past the end of the file"
        ));
        return;
    };
    let mut p = at + 6;
    for i in 0..usize::from(n_atc) {
        let (Some(spn_start), Some(n_stc), Some(offset_stc_id)) = (
            u32_at(data, p),
            data.get(p + 4).copied(),
            data.get(p + 5).copied(),
        ) else {
            c.notes.push(format!(
                "SequenceInfo declares {n_atc} ATC sequence(s), {i} fit"
            ));
            return;
        };
        let mut stc = Vec::new();
        for j in 0..usize::from(n_stc) {
            let e = p + 6 + j * 14;
            let (Some(pcr_pid), Some(spn), Some(start), Some(end)) = (
                u16_at(data, e),
                u32_at(data, e + 2),
                u32_at(data, e + 6),
                u32_at(data, e + 10),
            ) else {
                c.notes.push(format!(
                    "ATC sequence {i} declares {n_stc} STC sequence(s), {j} fit"
                ));
                break;
            };
            stc.push(StcSequence {
                pcr_pid,
                spn_start: spn,
                presentation_start: start,
                presentation_end: end,
            });
        }
        p += 6 + usize::from(n_stc) * 14;
        c.atc_sequences.push(AtcSequence {
            spn_start,
            offset_stc_id,
            stc,
        });
    }
}

/// ClipInfo, at the fixed offset 0x28. 180 bytes in one read, in the binary.
fn clip_info(data: &[u8], c: &mut Clpi) {
    const AT: usize = 0x28;
    // The version gate is MakeMKV's, verbatim: below "0200" these two fields do
    // not exist and it substitutes 1 rather than reading whatever is there.
    let modern = c.version.as_str() >= "0200";
    c.clip_stream_type = if modern {
        data.get(AT + 6).copied().unwrap_or(1)
    } else {
        1
    };
    c.application_type = if modern {
        data.get(AT + 7).copied().unwrap_or(1)
    } else {
        1
    };
    c.is_atc_delta = data.get(AT + 11).copied().unwrap_or(0) != 0;
    c.ts_recording_rate = u32_at(data, AT + 12).unwrap_or(0);
    c.source_packets = u32_at(data, AT + 16).unwrap_or(0);

    // TS_type_info_block: a u16 length, then a validity byte and a 4-char
    // format id. MakeMKV rejects the whole file when the block is shorter than
    // 5, so a truncated one is a note here rather than a silent empty string.
    let Some(block) = u16_at(data, AT + 148) else {
        c.notes.push("ClipInfo is past the end of the file".into());
        return;
    };
    if block < 5 {
        c.notes.push(format!(
            "TS type info block is {block} bytes, too short to be valid"
        ));
        return;
    }
    c.format_id = data
        .get(AT + 151..AT + 155)
        .map(|f| {
            String::from_utf8_lossy(f)
                .trim_end_matches('\0')
                .to_string()
        })
        .unwrap_or_default();

    if !c.is_atc_delta {
        return;
    }
    // The ATC delta table sits immediately after the TS type info block:
    // 0x28 + 150 + block == block + 0xbe, which is the expression in the binary.
    let at = usize::from(block) + 0xbe;
    let Some(count) = data.get(at + 1).copied() else {
        c.notes
            .push("the ATC delta table is past the end of the file".into());
        return;
    };
    let text = |b: Option<&[u8]>| {
        b.map(|s| {
            String::from_utf8_lossy(s)
                .trim_end_matches('\0')
                .to_string()
        })
        .unwrap_or_default()
    };
    for i in 0..usize::from(count) {
        let e = at + 2 + i * 14;
        let Some(delta) = u32_at(data, e) else {
            c.notes.push(format!(
                "ATC delta table declares {count} entries, {i} fit in the file"
            ));
            break;
        };
        c.atc_deltas.push(AtcDelta {
            delta,
            file_id: text(data.get(e + 4..e + 9)),
            file_code: text(data.get(e + 9..e + 13)),
        });
    }
}

/// ExtensionData — the 3D and late-addition sections, addressed from 0x18.
///
/// ```text
/// +0  u32 length   +4  u32 data_block_start   +8  u24 reserved   +11 u8 count
///   per entry, 12 bytes:  u16 ID1, u16 ID2, u32 start_address, u32 length
/// ```
///
/// MakeMKV acts on exactly three of them, and only under `ID1 == 2`
/// (`FUN_006a7620`'s tail loop):
///
/// * **2/4 extent start points** — the `.ssif` interleaving map. It checks the
///   block's own length is `4 + 4 * count` and gives up on the file if not.
/// * **2/5 ProgramInfo_SS** — the stereoscopic program map. It **clears the
///   stream list and re-parses at this address**, so on a 3D disc the tracks
///   MakeMKV reports are the SS ones, not the base ones. Reproduced here for
///   the same reason: the point is to print what it prints.
/// * **2/6 CPI_SS** — re-reads the CPI type nibble from the SS map.
fn extension_data(data: &[u8], at: usize, c: &mut Clpi) {
    let Some(count) = data.get(at + 11).copied() else {
        c.notes
            .push("the ExtensionData address is past the end of the file".into());
        return;
    };
    for i in 0..usize::from(count) {
        let e = at + 12 + i * 12;
        let (Some(id1), Some(id2), Some(start), Some(len)) = (
            u16_at(data, e),
            u16_at(data, e + 2),
            u32_at(data, e + 4),
            u32_at(data, e + 8),
        ) else {
            c.notes.push(format!(
                "ExtensionData declares {count} entries, {i} fit in the file"
            ));
            return;
        };
        let (start, len) = (start as usize, len as usize);
        if id1 != 2 || start >= data.len() {
            continue;
        }
        match id2 {
            4 => {
                let (Some(block), Some(n)) = (u32_at(data, start), u32_at(data, start + 4)) else {
                    c.notes
                        .push("extension 2/4 is past the end of the file".into());
                    continue;
                };
                if block != n * 4 + 4 {
                    c.notes.push(format!(
                        "extension 2/4 declares {n} extent(s) but a {block}-byte block"
                    ));
                    continue;
                }
                for k in 0..n as usize {
                    match u32_at(data, start + 8 + k * 4) {
                        Some(v) => c.extent_start_points.push(v),
                        None => break,
                    }
                }
            }
            5 => {
                // Replace, do not append: this is the same field re-read from
                // the stereoscopic map.
                let mut ss = Vec::new();
                program_info(data, start, &mut ss, &mut c.notes);
                if !ss.is_empty() {
                    c.program_sequences = ss;
                    c.notes.push(
                        "streams come from extension 2/5 (ProgramInfo_SS), replacing the base map"
                            .into(),
                    );
                }
            }
            6 => c.cpi_type = data.get(start + 5).copied().unwrap_or(c.cpi_type) & 0x0f,
            _ => {}
        }
        let _ = len;
    }
}

/// Parse a `.clpi`. `None` only when the magic is absent — every other problem
/// is a note on an otherwise usable [`Clpi`], because a clip that answers half
/// the questions is worth more to a ripper than nothing.
pub fn parse(data: &[u8]) -> Option<Clpi> {
    if data.len() < 0x28 || &data[..4] != MAGIC {
        return None;
    }
    let mut c = Clpi {
        version: String::from_utf8_lossy(&data[4..8]).to_string(),
        ..Default::default()
    };
    clip_info(data, &mut c);
    match u32_at(data, 8) {
        Some(a) if (a as usize) < data.len() => sequence_info(data, a as usize, &mut c),
        _ => c
            .notes
            .push("the SequenceInfo address is past the end of the file".into()),
    }
    match u32_at(data, 0x0c) {
        Some(a) if (a as usize) < data.len() => {
            program_info(data, a as usize, &mut c.program_sequences, &mut c.notes)
        }
        _ => c
            .notes
            .push("the ProgramInfo address is past the end of the file".into()),
    }
    // CPI: a u32 length, twelve reserved bits, then a 4-bit CPI_type. MakeMKV
    // reads six bytes and keeps only the low nibble of the sixth, and only when
    // the length is non-zero -- so an absent CPI leaves the field at 0 rather
    // than reading the next section's bytes as a type.
    if let Some(at) = u32_at(data, 0x10).map(|a| a as usize).filter(|a| *a != 0) {
        if u32_at(data, at).is_some_and(|len| len != 0) {
            c.cpi_type = data.get(at + 5).copied().unwrap_or(0) & 0x0f;
        } else {
            c.notes
                .push("the CPI address is past the end of the file".into());
        }
    }
    if let Some(at) = u32_at(data, 0x18).map(|a| a as usize).filter(|a| *a != 0) {
        extension_data(data, at, &mut c);
    }
    Some(c)
}
