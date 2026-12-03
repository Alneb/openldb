//! `.mpls` — the PlayList, and therefore **what a title actually is**.
//!
//! # Why a ripper cannot skip this
//!
//! A `.m2ts` file is not a title. A title is a PlayList: an ordered list of
//! PlayItems, each naming a clip and an IN/OUT time on the 45 kHz clock. The
//! same clip can appear in many playlists, and a playlist can stitch hundreds of
//! fragments together.
//!
//! That is also where **playlist obfuscation** lives. Measured on
//! MY_OWN_PRIVATE_IDAHO (session-031), the disc carries 22 playlists:
//!
//! ```text
//! 00001.mpls    440 B     1 PlayItem    clip 00274   ~104 min   <- the feature
//! 00021.mpls  38570 B   401 PlayItems                            <- segmented
//! 00810..814  184-394 B  a handful                               <- decoys
//! ```
//!
//! A "biggest file wins" heuristic picks `00021.mpls`, which is 401 shuffled
//! fragments. The duration is what distinguishes them, and the duration is only
//! knowable by parsing this.
//!
//! # Derived from the disc's bytes, not from a recited specification
//!
//! ```text
//! 0000  4d 50 4c 53   "MPLS"      0004  30 32 30 30  "0200"
//! 0008  u32 -> PlayList           000c  u32 -> PlayListMark
//! 0010  u32 -> ExtensionData (0 when absent)
//! 0028  u32 len + AppInfoPlayList
//! 003a  u32 len, u16 reserved, u16 n_playitems, u16 n_subpaths, then PlayItems
//! ```
//!
//! A PlayItem is `u16 length` then, at its start: 5-byte clip name, 4-byte codec
//! id (`M2TS`), 2 bytes of flags, 1 byte STC id, `u32 IN_time`, `u32 OUT_time`.
//! Verified on both shapes above: `00001` gives IN `0x0007fff8`, OUT
//! `0x10cbb3ac` -> 6240 s, and the clip it names, `00274`, is the stream earlier
//! sessions decrypted by hand.

use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"MPLS";
/// PlayItem times are on the 45 kHz clock.
pub const TIME_HZ: u64 = 45_000;

/// Shorter than this and it is a terminal marker, not a chapter.
///
/// MEASURED: the tails MakeMKV drops are all exactly 11 261 ticks (0.25 s), and
/// the shortest chapter it KEEPS on the reference disc is minutes long. Anything
/// between those two would reproduce its answer; one second is the round number
/// in the middle of an enormous margin.
pub const MIN_CHAPTER_SECONDS: f64 = 1.0;

/// What kind of elementary stream this is.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Video,
    Audio,
    /// Presentation Graphics — the bitmap subtitles a Blu-ray actually uses.
    Subtitle,
    /// Interactive Graphics — menu overlays, not a track a ripper offers.
    Menu,
    SecondaryAudio,
    SecondaryVideo,
}

/// One elementary stream a title carries.
///
/// # Where this comes from
///
/// The playlist's own **STN table** (Stream Number table), one per PlayItem.
/// Each entry is a stream_entry naming the PID, followed by stream_attributes
/// carrying the coding type, the video format or audio layout, and the ISO-639
/// language. That is enough for the track list a ripper shows, without opening
/// a single CLIPINF file.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Stream {
    pub kind: StreamKind,
    /// The transport-stream PID, e.g. `0x1011` for the primary video.
    pub pid: u16,
    /// The coding type byte the disc wrote, e.g. `0x1b`.
    pub coding: u8,
    /// `V_MPEG4/ISO/AVC`, `A_DTS`, … the name the codec is known by.
    pub codec: String,
    /// `1920x1080` for video, empty otherwise.
    pub resolution: String,
    /// `23.976 (24000/1001)` for video, empty otherwise.
    pub frame_rate: String,
    /// `16:9` for video, empty otherwise.
    pub aspect: String,
    /// ISO-639-2 code, e.g. `eng`. Empty for video, which carries none.
    pub language: String,
}

/// One fragment of a title.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct PlayItem {
    /// `00274` -> `/BDMV/STREAM/00274.m2ts`.
    pub clip: String,
    /// `M2TS` on every disc seen; reported rather than assumed.
    pub codec: String,
    pub in_time: u32,
    pub out_time: u32,
    /// The elementary streams this fragment carries, from its STN table.
    pub streams: Vec<Stream>,
}

impl PlayItem {
    /// Duration in seconds. Saturating: an OUT before IN is a malformed item,
    /// and 0 is the honest answer rather than a huge number from a wrap.
    pub fn seconds(&self) -> f64 {
        u64::from(self.out_time.saturating_sub(self.in_time)) as f64 / TIME_HZ as f64
    }
    /// SCAN-KEEP: companion to `seconds` on PlayItem: the two things a play item is
    /// asked for. One definition of the /BDMV/STREAM path beats each caller formatting
    /// it.
    pub fn stream_path(&self) -> String {
        format!("/BDMV/STREAM/{}.m2ts", self.clip)
    }
}

/// One PlayListMark — a chapter, or a link point.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Mark {
    /// `1` = entry mark (a CHAPTER, what a player's skip button uses),
    /// `2` = link point. Reported as the number the disc wrote.
    pub kind: u8,
    /// Which PlayItem the mark sits in.
    pub play_item: u16,
    /// 45 kHz timestamp.
    pub at: u32,
}

/// A parsed PlayList.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Mpls {
    pub version: String,
    pub items: Vec<PlayItem>,
    /// The chapter table. **This is what separates a real title from a wrapper**:
    /// a title authored for viewing carries chapter marks, a playlist that
    /// merely wraps one clip usually carries a single mark at its start.
    pub marks: Vec<Mark>,
    /// Declared count, kept beside `items.len()` so a short read is visible.
    pub declared_items: u16,
    pub subpaths: u16,
    pub notes: Vec<String>,
}

impl Mpls {
    /// How many CHAPTERS this playlist has, counted the way MakeMKV counts them.
    ///
    /// # Not simply "how many entry marks"
    ///
    /// MEASURED against `makemkvcon`'s own output for the reference disc, which
    /// disagrees with a raw mark count on every single title:
    ///
    /// ```text
    /// playlist   marks   MakeMKV says
    /// 00001        18        17
    /// 00800         6         5
    /// 00814        17        16
    /// 00021       401         2
    /// ```
    ///
    /// Two separate effects, and both have to be modelled:
    ///
    /// * **A sub-second tail is not a chapter.** On every one of those playlists
    ///   the final mark sits 11 261 ticks — a quarter of a second — before the
    ///   PlayItem's OUT time. A chapter you could not perceive is not one, and
    ///   MakeMKV drops it. Every chapter it KEEPS on this disc is minutes long,
    ///   so the threshold has an enormous margin either side of it.
    /// * **Repetition does not multiply chapters.** `00021` marks the start of
    ///   each of its 401 PlayItems, but those 401 items replay just two clips —
    ///   so there are two distinct chapter POSITIONS, and MakeMKV reports 2.
    ///   This is the same de-duplication that makes its duration 02:11 rather
    ///   than 07:19:35, applied to the chapter list.
    ///
    /// So: take the distinct `(clip, timestamp)` positions of the entry marks,
    /// measure each chapter to the next position in that clip (or to the clip's
    /// furthest OUT time), and count the ones that last.
    pub fn chapters(&self) -> usize {
        use std::collections::BTreeMap;
        // Distinct positions per clip, and how far that clip is played to.
        let mut positions: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
        let mut ends: BTreeMap<&str, u32> = BTreeMap::new();
        for (i, item) in self.items.iter().enumerate() {
            let end = ends.entry(item.clip.as_str()).or_insert(item.out_time);
            *end = (*end).max(item.out_time);
            for m in self.marks.iter().filter(|m| m.kind == 1) {
                if usize::from(m.play_item) == i {
                    positions.entry(item.clip.as_str()).or_default().push(m.at);
                }
            }
        }
        let mut chapters = 0;
        for (clip, mut at) in positions {
            at.sort_unstable();
            at.dedup();
            let end = ends.get(clip).copied().unwrap_or(0);
            for (i, start) in at.iter().enumerate() {
                let stop = at.get(i + 1).copied().unwrap_or(end);
                if f64::from(stop.saturating_sub(*start)) / TIME_HZ as f64 >= MIN_CHAPTER_SECONDS {
                    chapters += 1;
                }
            }
        }
        chapters
    }

    /// Every entry mark, undeduplicated — what the disc literally wrote.
    /// Kept beside [`Mpls::chapters`] so the two are never confused again.
    pub fn entry_marks(&self) -> usize {
        self.marks.iter().filter(|m| m.kind == 1).count()
    }

    /// Total playing time of the title, in seconds -- what it would take to
    /// watch, including anything played more than once.
    pub fn seconds(&self) -> f64 {
        self.items.iter().map(PlayItem::seconds).sum()
    }

    /// Seconds of **distinct content**: the union of the time ranges this title
    /// covers, counted once per clip.
    ///
    /// # This is the measurement that defeats playlist obfuscation
    ///
    /// MEASURED on MY_OWN_PRIVATE_IDAHO (session-031): `00021.mpls` has **401
    /// PlayItems over 2 clips** and sums to 07:19:35 -- longer than any film,
    /// because it replays the same two clips about two hundred times. Sorting
    /// playlists by `seconds()` therefore hands you the decoy and skips
    /// `00001.mpls`, the real 01:44:10 feature. That is not a hypothetical: it
    /// is what the first version of this code did on the first disc it saw.
    ///
    /// Repetition cannot inflate a union. A decoy has to actually contain the
    /// content to claim it.
    pub fn unique_seconds(&self) -> f64 {
        use std::collections::BTreeMap;
        let mut by_clip: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
        for i in &self.items {
            if i.out_time > i.in_time {
                by_clip
                    .entry(&i.clip)
                    .or_default()
                    .push((i.in_time, i.out_time));
            }
        }
        let mut ticks: u64 = 0;
        for (_, mut spans) in by_clip {
            spans.sort_unstable();
            // Merge overlapping and touching spans, then sum what is left.
            let mut merged: Vec<(u32, u32)> = Vec::new();
            for (a, b) in spans {
                match merged.last_mut() {
                    Some(last) if a <= last.1 => last.1 = last.1.max(b),
                    _ => merged.push((a, b)),
                }
            }
            ticks += merged.iter().map(|(a, b)| u64::from(*b - *a)).sum::<u64>();
        }
        ticks as f64 / TIME_HZ as f64
    }
    /// The clips this title needs, in play order, **without duplicates**.
    ///
    /// A segmented playlist names the same clip many times; a ripper wants each
    /// file once, in the order it is first needed.
    pub fn clips(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for i in &self.items {
            if !out.contains(&i.clip) {
                out.push(i.clip.clone());
            }
        }
        out
    }
    pub fn duration_hms(&self) -> String {
        let s = self.seconds() as u64;
        format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    }
}

/// The codec name for a coding type byte, in the vocabulary MakeMKV prints.
///
/// MEASURED against `makemkvcon`'s own `SINFO … ,5,` field on two discs, which
/// corrected two guesses: `0x02` prints `V_MPEG2` (no hyphen), and **every DTS
/// family prints `A_DTS`** — `0x86` is not `A_DTS-HD`. MakeMKV keeps the
/// distinction in a separate, shorter field (`SINFO … ,6,` = `DTS-HD MA` vs
/// `DTS`), which is [`codec_short`].
///
/// Anything unrecognised is reported AS ITS NUMBER rather than guessed at,
/// because a wrong codec name is worse than an honest `coding 0x??`.
pub fn codec_name(coding: u8) -> String {
    match coding {
        0x01 => "V_MPEG1",
        0x02 => "V_MPEG2",
        0x1b => "V_MPEG4/ISO/AVC",
        0x20 => "V_MPEG4/ISO/AVC (MVC)",
        0x24 => "V_MPEGH/ISO/HEVC",
        0xea => "V_MS/VFW/WVC1",
        0x03 => "A_MPEG/L2",
        0x04 => "A_MPEG/L2",
        0x80 => "A_LPCM",
        0x81 => "A_AC3",
        0x82 => "A_DTS",
        0x83 => "A_TRUEHD",
        0x84 => "A_EAC3",
        0x85 => "A_DTS",
        0x86 => "A_DTS",
        0xa1 => "A_EAC3",
        0xa2 => "A_DTS",
        0x90 => "S_HDMV/PGS",
        0x91 => "S_HDMV/IGS",
        0x92 => "S_HDMV/TEXTST",
        other => return format!("coding 0x{other:02x}"),
    }
    .to_string()
}

/// MakeMKV's SHORT codec name — its `SINFO … ,6,` field.
///
/// This is where the DTS family separates: `A_DTS` covers plain DTS, DTS-HD
/// HRA and DTS-HD MA, and only this field says which. A ripper needs both,
/// because the long name is what a user recognises and the `A_` name is what
/// goes in the Matroska track header.
///
/// MEASURED entries (seen verbatim in a real `makemkvcon` capture):
/// `Mpeg2`, `Mpeg4`, `MpegH`, `DD`, `DTS`, `DTS-HD MA`, `TrueHD`, `PGS`.
/// The rest are transcribed from the binary's own string table
/// (`DTS-HD High resolution audio`, `Dolby Digital plus`, `DTS Express`,
/// `Core audio`) and are marked as such rather than presented as observed.
pub fn codec_short(coding: u8) -> &'static str {
    match coding {
        0x01 => "Mpeg1",
        0x02 => "Mpeg2",
        0x1b => "Mpeg4",
        0x20 => "Mpeg4 MVC",
        0x24 => "MpegH",
        0xea => "VC-1",
        0x03 | 0x04 => "Mpeg Audio",
        0x80 => "LPCM",
        0x81 => "DD",
        0x82 => "DTS",
        0x83 => "TrueHD",
        // Inferred from the binary's strings, not yet seen in a capture:
        0x84 | 0xa1 => "DD+",
        0x85 => "DTS-HD HRA",
        0x86 => "DTS-HD MA",
        0xa2 => "DTS Express",
        0x90 => "PGS",
        0x91 => "IGS",
        0x92 => "TextST",
        _ => "",
    }
}

/// Video format nibble -> the resolution and scan a player reports.
pub(crate) fn video_format(format: u8) -> (&'static str, &'static str) {
    match format {
        1 => ("720x480", "16:9"),
        2 => ("720x576", "16:9"),
        3 => ("720x480", "16:9"),
        4 => ("1920x1080", "16:9"),
        5 => ("1280x720", "16:9"),
        6 => ("1920x1080", "16:9"),
        7 => ("720x576", "16:9"),
        8 => ("3840x2160", "16:9"),
        _ => ("", ""),
    }
}

/// Frame-rate nibble -> the exact rate, printed the way MakeMKV prints it.
pub(crate) fn frame_rate(rate: u8) -> &'static str {
    match rate {
        1 => "23.976 (24000/1001)",
        2 => "24",
        3 => "25",
        4 => "29.970 (30000/1001)",
        6 => "50",
        7 => "59.940 (60000/1001)",
        _ => "",
    }
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Which kind of stream a coding-type byte denotes.
///
/// A playlist's STN table groups its streams by kind and so never has to be
/// asked; a CLIPINF program map does NOT — it is one flat list, and the coding
/// type is the only thing that says what each entry is. Same table either way,
/// so the two readers cannot drift.
pub fn kind_of_coding(coding: u8) -> StreamKind {
    match coding {
        0x01 | 0x02 | 0x1b | 0x24 | 0xea => StreamKind::Video,
        // MVC: the second eye of a 3D disc, carried beside the primary video.
        0x20 => StreamKind::SecondaryVideo,
        0x03 | 0x04 | 0x80 | 0x81 | 0x82 | 0x83 | 0x84 | 0x85 | 0x86 | 0xa1 | 0xa2 => {
            StreamKind::Audio
        }
        0x91 => StreamKind::Menu,
        // 0x90 PGS, 0x92 TextST, and anything unknown: reported, not guessed at.
        _ => StreamKind::Subtitle,
    }
}

/// Decode one `stream_attributes` block into a [`Stream`].
///
/// `attr` starts AT the coding-type byte, which is where both containers put
/// it: an MPLS STN entry is `length, coding_type, …` and a CLIPINF stream entry
/// is `PID, length, coding_type, …`. Everything after the coding type has the
/// same layout in both, so this is the single decoder for both files rather
/// than two copies that can disagree — which is exactly how the playlist and
/// the clip came to report different track lists in the first place.
pub(crate) fn stream_from_attributes(kind: StreamKind, pid: u16, attr: &[u8]) -> Stream {
    let coding = attr.first().copied().unwrap_or(0);
    let mut stream = Stream {
        kind,
        pid,
        coding,
        codec: codec_name(coding),
        resolution: String::new(),
        frame_rate: String::new(),
        aspect: String::new(),
        language: String::new(),
    };
    let lang = |at: usize| {
        attr.get(at..at + 3)
            .map(|l| {
                String::from_utf8_lossy(l)
                    .trim_end_matches('\0')
                    .to_string()
            })
            .unwrap_or_default()
    };
    match kind {
        StreamKind::Video | StreamKind::SecondaryVideo => {
            if let Some(fr) = attr.get(1) {
                let (res, aspect) = video_format(fr >> 4);
                stream.resolution = res.to_string();
                stream.aspect = aspect.to_string();
                stream.frame_rate = frame_rate(fr & 0x0f).to_string();
            }
        }
        // Audio spends a byte on the channel layout and sample rate first.
        StreamKind::Audio | StreamKind::SecondaryAudio => stream.language = lang(2),
        StreamKind::Subtitle | StreamKind::Menu => stream.language = lang(1),
    }
    stream
}

/// The STN table of one PlayItem, decoded.
///
/// # Finding it
///
/// The PlayItem's fixed part is 32 bytes — clip name (5), codec id (4), a flags
/// word (2), STC id (1), IN and OUT (4+4), the UO mask (8), a flags byte, the
/// still mode and its time (1+2). A multi-angle item then carries an angle
/// count, a flags byte and 10 bytes per extra angle. The STN table follows.
///
/// Each stream is a `stream_entry` (length-prefixed: a type byte, then the PID
/// for the ordinary in-mux case) followed by `stream_attributes`
/// (length-prefixed: the coding type, then format/rate or a language).
/// Both are length-prefixed, which is what makes this walkable without knowing
/// every stream type — an entry shape this code does not model is SKIPPED by its
/// own declared length rather than desynchronising the walk.
///
/// The table carries EIGHT counted groups, and the walk reads them all in
/// format order: video, audio, PG (then the seventh count's picture-in-picture
/// PG, same layout), interactive graphics, secondary audio and secondary video
/// — each of those two followed by its reference block, a count plus that many
/// one-byte stream numbers — and finally the eighth count's **Dolby Vision
/// enhancement layer**, a second HEVC video track. An STN that stops short
/// (no streams after the last non-zero count) ends the walk; `table_end` is
/// the ceiling, not a promise every group is present.
fn stn_table(data: &[u8], body: usize, item_len: usize) -> Vec<Stream> {
    let end = body + item_len;
    let mut at = body + 32;
    // Multi-angle items put the angle list before the STN table.
    let multi_angle = data.get(body + 9).is_some_and(|f| f & 0x10 != 0);
    if multi_angle {
        let angles = usize::from(*data.get(at).unwrap_or(&1));
        at += 2 + angles.saturating_sub(1) * 10;
    }
    let Some(len) = u16_at(data, at) else {
        return Vec::new();
    };
    let table_end = (at + 2 + usize::from(len)).min(end).min(data.len());
    // u16 length, u16 reserved, then the eight per-kind counts.
    let counts = at + 4;
    let Some(header) = data.get(counts..counts + 8) else {
        return Vec::new();
    };
    let kinds = [
        (StreamKind::Video, header[0]),
        (StreamKind::Audio, header[1]),
        (StreamKind::Subtitle, header[2]),
        (StreamKind::Menu, header[3]),
        (StreamKind::SecondaryAudio, header[4]),
        (StreamKind::SecondaryVideo, header[5]),
    ];
    let mut out = Vec::new();
    let mut p = counts + 12; // eight counts plus four reserved bytes
    for (kind, count) in kinds {
        for _ in 0..count {
            let Some(stream) = stream_entry(kind, data, &mut p) else {
                return out;
            };
            out.push(stream);
            // A SECONDARY stream is followed by a reference block: how many
            // streams of the other kind it may be mixed with, then that many
            // one-byte numbers. A secondary VIDEO carries two blocks (audio
            // references, then PiP-PG references). Walking them is what puts
            // the group AFTER the secondaries -- the Dolby Vision enhancement
            // layer's -- entries where the format says they are, instead of
            // desynchronising on the first disc that mixes the two.
            if kind == StreamKind::SecondaryAudio {
                skip_reference_block(data, &mut p, table_end);
            }
            if kind == StreamKind::SecondaryVideo {
                skip_reference_block(data, &mut p, table_end);
                skip_reference_block(data, &mut p, table_end);
            }
            if p >= table_end {
                return out;
            }
        }
        // The SEVENTH count is the picture-in-picture PG group, and it is
        // parsed together with the subtitles because that is what its entries
        // are: a PG stream whose selection is the PiP overlay. It shares the
        // subtitle group's position in the walk, which is why it is read here
        // and not as a kind of its own.
        if kind == StreamKind::Subtitle {
            for _ in 0..header[6] {
                let Some(stream) = stream_entry(StreamKind::Subtitle, data, &mut p) else {
                    return out;
                };
                out.push(stream);
                if p >= table_end {
                    return out;
                }
            }
        }
    }
    // The EIGHTH count is the Dolby Vision enhancement layer: a second HEVC
    // video track, which is exactly the stream the dual-layer DV detection
    // (see `rip::dolby_vision_dual_layer`) needs in the declared list to have
    // something to look at. Modelled as a secondary video because that is what
    // it is to the output: a second video track the mux would otherwise emit.
    for _ in 0..header[7] {
        let Some(stream) = stream_entry(StreamKind::SecondaryVideo, data, &mut p) else {
            return out;
        };
        out.push(stream);
        if p >= table_end {
            break;
        }
    }
    out
}

/// One stream entry plus its attributes, walked from `p`.
///
/// Returns `None` when the bytes run out -- the walk then ends with what it
/// has, exactly as the count-driven loop above did before the later groups
/// existed. The entry is skipped by its own declared length, so a shape this
/// code does not model cannot desynchronise the walk.
fn stream_entry(kind: StreamKind, data: &[u8], p: &mut usize) -> Option<Stream> {
    let entry_len = usize::from(*data.get(*p)?);
    let entry = *p + 1;
    // stream_entry: a type byte, then the PID -- directly for the ordinary
    // in-mux case (type 1), after a subpath id for the subpath cases (types 3
    // and 4), which is how an enhancement layer that plays through a subpath
    // names its stream.
    let pid = match data.get(entry).copied() {
        Some(1) => u16_at(data, entry + 1).unwrap_or(0),
        Some(3 | 4) => u16_at(data, entry + 2).unwrap_or(0),
        _ => 0,
    };
    *p = entry + entry_len;
    let attr_len = usize::from(*data.get(*p)?);
    let attr = *p + 1;
    let stream = stream_from_attributes(kind, pid, data.get(attr..).unwrap_or(&[]));
    *p = attr + attr_len;
    Some(stream)
}

/// Skip one secondary stream's reference block.
///
/// A count byte, a reserved byte, that many one-byte references, and a pad
/// byte when the count is odd -- the alignment the format keeps between
/// blocks. Clamped to the table so a corrupt count cannot walk the parser off
/// the file; the next group's own bounds check does the rest.
fn skip_reference_block(data: &[u8], p: &mut usize, table_end: usize) {
    let refs = usize::from(data.get(*p).copied().unwrap_or(0));
    *p = (*p + 2 + refs + (refs % 2)).min(table_end);
}

/// Parse a `.mpls`. `None` only when the magic is absent.
pub fn parse(data: &[u8]) -> Option<Mpls> {
    if data.len() < 0x3e || &data[..4] != MAGIC {
        return None;
    }
    let mut m = Mpls {
        version: String::from_utf8_lossy(&data[4..8]).to_string(),
        ..Default::default()
    };
    let start = u32_at(data, 8)? as usize;
    if start + 8 > data.len() {
        m.notes
            .push("the PlayList address is past the end of the file".into());
        return Some(m);
    }
    // u32 length, u16 reserved, u16 n_playitems, u16 n_subpaths, then the items.
    let len = u32_at(data, start)? as usize;
    m.declared_items = u16_at(data, start + 6)?;
    m.subpaths = u16_at(data, start + 8)?;
    let end = (start + 4 + len).min(data.len());

    let mut at = start + 10;
    while m.items.len() < usize::from(m.declared_items) {
        // Each PlayItem is `u16 length` then that many bytes. Walking by the
        // declared length rather than a fixed stride is what makes this work on
        // both shapes: 112 bytes for the single-item playlist, 80 for the
        // segmented one.
        let Some(ilen) = u16_at(data, at) else { break };
        let body = at + 2;
        if ilen < 16 || body + usize::from(ilen) > end {
            m.notes.push(format!(
                "PlayItem {} at {at:#x} declares {ilen} bytes, which does not fit -- stopped",
                m.items.len()
            ));
            break;
        }
        m.items.push(PlayItem {
            clip: String::from_utf8_lossy(&data[body..body + 5]).to_string(),
            codec: String::from_utf8_lossy(&data[body + 5..body + 9]).to_string(),
            in_time: u32_at(data, body + 12)?,
            out_time: u32_at(data, body + 16)?,
            streams: stn_table(data, body, usize::from(ilen)),
        });
        at = body + usize::from(ilen);
    }
    if m.items.len() != usize::from(m.declared_items) {
        m.notes.push(format!(
            "declared {} PlayItem(s), read {}",
            m.declared_items,
            m.items.len()
        ));
    }

    // -- PlayListMark, addressed by the header at 0x0c ----------------------
    //
    // `u32 length`, `u16 number_of_marks`, then 14 bytes each: a reserved byte,
    // the mark type, the PlayItem it belongs to, a 45 kHz timestamp, an ES PID
    // and a duration.
    if let Some(mark_at) = u32_at(data, 0x0c).map(|a| a as usize) {
        match u16_at(data, mark_at + 4) {
            None => m
                .notes
                .push("the PlayListMark address is past the end of the file".into()),
            Some(count) => {
                for i in 0..usize::from(count) {
                    let at = mark_at + 6 + i * 14;
                    if at + 14 > data.len() {
                        m.notes.push(format!(
                            "PlayListMark declares {count} mark(s), {i} fit in the file"
                        ));
                        break;
                    }
                    m.marks.push(Mark {
                        kind: data[at + 1],
                        play_item: u16_at(data, at + 2).unwrap_or(0),
                        at: u32_at(data, at + 4).unwrap_or(0),
                    });
                }
            }
        }
    }
    Some(m)
}

/// One title on the disc: a playlist, summarised.
#[derive(Clone, Debug, Serialize)]
pub struct Title {
    /// `00001.mpls`.
    pub playlist: String,
    /// Total play time, repeats included.
    pub seconds: f64,
    /// Seconds of DISTINCT content -- the number to rank titles by.
    pub unique_seconds: f64,
    pub duration: String,
    /// `unique_seconds` as `HH:MM:SS`.
    pub unique_duration: String,
    pub play_items: usize,
    pub distinct_clips: usize,
    /// The streams to read, in play order, each once.
    pub clips: Vec<String>,
    /// Chapter marks — the strongest signal that a playlist is an authored
    /// title rather than a wrapper around one clip.
    pub chapters: usize,
    /// Why this playlist looks like what it looks like.
    pub shape: TitleShape,
}

/// What KIND of playlist this is — the judgement that defeats obfuscation.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TitleShape {
    /// One or a few PlayItems covering a feature-length run. The usual real title.
    Feature,
    /// Feature-length, but stitched from many fragments. Still a real title, and
    /// the shape a disc uses to punish "pick the biggest file".
    Segmented,
    /// Long only because it REPLAYS the same content -- its total time is far
    /// more than the distinct content it covers. A decoy.
    Padded,
    /// Too short to be a feature: a trailer, a logo, a menu loop.
    Short,
    /// No PlayItems, or none that parsed.
    Empty,
}

impl TitleShape {
    pub fn describe(self) -> &'static str {
        match self {
            TitleShape::Feature => "feature-length, few fragments",
            TitleShape::Segmented => "feature-length but SEGMENTED into many fragments",
            TitleShape::Padded => "PADDED -- replays the same content, not a real title",
            TitleShape::Short => "too short to be the feature",
            TitleShape::Empty => "no playable items",
        }
    }
}

/// A playlist below this is not a feature. 20 minutes is comfortably longer than
/// a trailer or a menu loop and comfortably shorter than any feature.
pub const FEATURE_SECONDS: f64 = 20.0 * 60.0;
/// More PlayItems than this and the title is stitched rather than continuous.
pub const SEGMENTED_ITEMS: usize = 8;
/// Total time this many times the distinct content means the playlist is
/// padded by repetition. Measured: `00021.mpls` repeats about 200x, and a real
/// seamless-branching title repeats nothing, so anything at or above 2x is
/// comfortably on the far side of both.
pub const PADDING_RATIO: f64 = 2.0;

/// Summarise a parsed playlist as a title.
pub fn summarise(name: &str, m: &Mpls) -> Title {
    let seconds = m.seconds();
    let unique = m.unique_seconds();
    let clips = m.clips();
    // Order matters: padding is tested BEFORE length, because a padded playlist
    // is long precisely so that a length test will pick it.
    let shape = if m.items.is_empty() {
        TitleShape::Empty
    } else if unique > 0.0 && seconds >= unique * PADDING_RATIO {
        TitleShape::Padded
    } else if unique < FEATURE_SECONDS {
        TitleShape::Short
    } else if m.items.len() > SEGMENTED_ITEMS {
        TitleShape::Segmented
    } else {
        TitleShape::Feature
    };
    let hms = |s: f64| {
        let s = s as u64;
        format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    };
    Title {
        playlist: name.to_string(),
        seconds,
        unique_seconds: unique,
        duration: m.duration_hms(),
        unique_duration: hms(unique),
        play_items: m.items.len(),
        distinct_clips: clips.len(),
        clips,
        chapters: m.chapters(),
        shape,
    }
}
