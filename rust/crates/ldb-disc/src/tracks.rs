//! The tracks a ripper OFFERS — which is not the list of streams on the disc.
//!
//! # The measurement that corrected a wrong conclusion
//!
//! Session-034 recorded that `00001.mpls` declares 1 video / 2 audio / 1 PG
//! while `makemkvcon` reports 1 / 4 / 2 for the same title, and concluded that
//! MakeMKV must be reading the CLIP's program map instead of the playlist's STN
//! selection. **That was wrong.** The clip was read (see [`crate::clpi`]) and it
//! declares exactly the same 1 / 2 / 1.
//!
//! The extra tracks are not in either file. They are DERIVED, and MakeMKV's own
//! output says so in words:
//!
//! ```text
//! SINFO:0,1,6,"DTS-HD MA"      SINFO:0,1,30,"DTS-HD MA Stereo English"
//! SINFO:0,2,6,"DTS"            SINFO:0,2,30,"DTS Stereo English"
//! SINFO:0,3,6,"DTS-HD MA"      SINFO:0,3,30,"DTS-HD MA Surround 5.1 English"
//! SINFO:0,4,6,"DTS"            SINFO:0,4,30,"DTS Surround 5.1 English"
//! SINFO:0,5,30,"PGS English"
//! SINFO:0,6,30,"PGS English  (forced only)"
//! ```
//!
//! Two streams became four audio tracks because **a DTS-HD stream carries a
//! plain-DTS core** and MakeMKV offers both; one PGS stream became two subtitle
//! tracks because it also offers a **forced-subtitles-only** variant of every
//! PGS track.
//!
//! # Confirmed on a second disc, and by the binary's own settings keys
//!
//! * ALIEN, title 2: `A_TRUEHD "TrueHD Surround 7.1 English"` followed by
//!   `A_AC3 "DD Surround 5.1 English"` — TrueHD's core is AC-3, same shape.
//! * ALIEN carries **3030 subtitle tracks of which exactly 1515 are
//!   `(forced only)`** — a perfect half, so the forced twin is unconditional at
//!   info time and not a property of any particular disc.
//! * `makemkvcon`'s string table holds the profile keys `DTSHD-core-stereo`,
//!   `TRUEHD-core-stereo`, `EAC3-core-stereo` and their `-multi` counterparts,
//!   plus `havecore`. Exactly three families have a core, and they are the three
//!   modelled below.
//!
//! # Why this lives in its own module
//!
//! Because it is a different KIND of fact from a file layout. [`crate::mpls`]
//! and [`crate::clpi`] say what the disc wrote; this says what a ripper does
//! with it. Mixing the two is how the wrong conclusion above survived a session.

use serde::Serialize;

use crate::mpls::{codec_short, StreamKind};

/// Where a track came from. Every track has one, and it is not optional.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Origin {
    /// The elementary stream exactly as the disc muxed it.
    AsMuxed,
    /// The backward-compatible substream carried INSIDE a lossless stream, so a
    /// legacy decoder can play it. Same PID, different decoder.
    Core {
        /// The coding type of the stream it was extracted from.
        of: u8,
    },
    /// The same PGS stream with everything but the forced captions dropped —
    /// the subtitles a player shows even with subtitles switched off.
    ForcedOnly,
}

/// One track a ripper can offer.
///
/// There is no `Default` and no public builder: `why` is a plain required field,
/// so a construction site that forgets to explain itself does not compile. That
/// is the point — every one of these rows is a decision, and a decision without
/// a reason is how the derived tracks went unexplained for a whole session.
#[derive(Clone, Debug, Serialize)]
pub struct Track {
    pub kind: StreamKind,
    /// The transport-stream PID it is decoded from. A core track and its parent
    /// SHARE a PID, which is the clearest sign they are one stream.
    pub pid: u16,
    pub coding: u8,
    /// MakeMKV's `A_DTS` / `V_MPEG4/ISO/AVC` — the Matroska codec id.
    pub codec: String,
    /// MakeMKV's short name: `DTS-HD MA`, `DTS`, `DD`, `PGS`.
    pub codec_short: String,
    pub language: String,
    pub resolution: String,
    pub frame_rate: String,
    pub aspect: String,
    pub origin: Origin,
    /// True for the `(forced only)` twin of a PGS stream: the variant whose
    /// whole content is the captions a player shows even with subtitles off.
    /// It is a property of the VARIANT, not of the stream it was derived from —
    /// the stream as muxed carries both normal and forced display sets, which
    /// is exactly why MakeMKV's own listing (SINFO field 38, measured across
    /// all 143 ALIEN and 19 IDAHO titles) never marks a full PGS track `f`.
    pub forced: bool,
    /// Why this track is in the list, in a sentence.
    pub why: String,
}

/// The coding type a lossless stream's core decodes as, and what it is called.
///
/// Three families, named by `makemkvcon`'s own settings keys (`DTSHD-core-*`,
/// `TRUEHD-core-*`, `EAC3-core-*`). Everything else has no core and is offered
/// once.
pub fn core_of(coding: u8) -> Option<u8> {
    match coding {
        // DTS-HD High Resolution / Master Audio -> the plain DTS core.
        0x85 | 0x86 => Some(0x82),
        // TrueHD -> the AC-3 core. MEASURED on ALIEN title 2.
        0x83 => Some(0x81),
        // Dolby Digital Plus -> the AC-3 core. From the `EAC3-core-*` keys;
        // not yet seen in a capture, so it is marked as inferred here too.
        0x84 | 0xa1 => Some(0x81),
        _ => None,
    }
}

impl Track {
    fn from(stream: &crate::mpls::Stream, coding: u8, origin: Origin, why: String) -> Track {
        Track {
            kind: stream.kind,
            pid: stream.pid,
            coding,
            codec: crate::mpls::codec_name(coding),
            codec_short: codec_short(coding).to_string(),
            language: stream.language.clone(),
            resolution: stream.resolution.clone(),
            frame_rate: stream.frame_rate.clone(),
            aspect: stream.aspect.clone(),
            origin,
            // The forced-only twin is the only forced track there is: the
            // stream it came from carries BOTH kinds of display set.
            forced: matches!(origin, Origin::ForcedOnly),
            why,
        }
    }
    /// The name MakeMKV builds for its `SINFO … ,30,` field: the short codec,
    /// then the language. The channel layout it puts in the middle needs the
    /// stream itself, so it is left out rather than invented.
    pub fn title(&self) -> String {
        let mut s = self.codec_short.to_string();
        if !self.language.is_empty() {
            s.push(' ');
            s.push_str(&self.language);
        }
        if self.origin == Origin::ForcedOnly {
            s.push_str("  (forced only)");
        }
        s
    }
}

/// Expand a container's stream list into the tracks a ripper offers.
///
/// Grouped by kind — video, then audio, then subtitles, then menus — because
/// that is the order MakeMKV numbers them in, and a flat CLIPINF program map is
/// NOT in that order (clip `00274` lists video, audio, PG, audio). Within a
/// kind the disc's own order is kept.
pub fn offer(streams: &[crate::mpls::Stream]) -> Vec<Track> {
    use StreamKind::*;
    let mut out = Vec::new();
    for kind in [Video, SecondaryVideo, Audio, SecondaryAudio, Subtitle, Menu] {
        for s in streams.iter().filter(|s| s.kind == kind) {
            out.push(Track::from(
                s,
                s.coding,
                Origin::AsMuxed,
                "the stream as the disc muxed it".into(),
            ));
            if let Some(core) = core_of(s.coding) {
                out.push(Track::from(
                    s,
                    core,
                    Origin::Core { of: s.coding },
                    format!(
                        "{} carries a {} core for legacy decoders, offered separately",
                        codec_short(s.coding),
                        codec_short(core)
                    ),
                ));
            }
            if s.coding == 0x90 {
                out.push(Track::from(
                    s,
                    s.coding,
                    Origin::ForcedOnly,
                    "the same PGS stream with only its forced captions kept".into(),
                ));
            }
        }
    }
    out
}

/// `(video, audio, subtitle)` counts — the shape to compare against MakeMKV.
pub fn counts(tracks: &[Track]) -> (usize, usize, usize) {
    use StreamKind::*;
    let n = |ks: &[StreamKind]| tracks.iter().filter(|t| ks.contains(&t.kind)).count();
    (
        n(&[Video, SecondaryVideo]),
        n(&[Audio, SecondaryAudio]),
        n(&[Subtitle, Menu]),
    )
}
