//! Turn a title into a playable file — the thing all the rest was for.
//!
//! # What a rip actually is
//!
//! Three separate problems, and conflating them is why "just copy the m2ts"
//! produces something that is not the title:
//!
//! 1. **Decryption.** Content is AACS-encrypted in 6144-byte Aligned Units.
//!    [`crate::extract`] already does this, and says so honestly when it cannot.
//! 2. **Assembly.** A title is a PlayList: an ordered list of PlayItems, each
//!    naming a clip and an IN/OUT on the 45 kHz clock. A segmented title plays
//!    several clips, and the same clip more than once.
//! 3. **Muxing.** The result has to be a container a player opens, with the
//!    chapter marks the disc authored.
//!
//! This module does 1 and 2 itself and hands 3 to **ffmpeg**, which is the right
//! division: demuxing MPEG-2 TS and writing Matroska is a solved problem with a
//! mature implementation, and reimplementing it would add a large surface with
//! nothing to prove. The streams are **copied**, never re-encoded — a rip that
//! transcodes is not a rip.
//!
//! # The mux refusal, and what it actually was  (SOLVED -- session-037)
//!
//! Some clips would not mux to Matroska by stream copy. First measured on
//! `00021.mpls`, where the concat demuxer stopped with `Error submitting a
//! packet to the muxer: Invalid argument`; muxing each clip alone failed the
//! same way, and narrowing by stream showed the audio was fine and the VIDEO
//! was not.
//!
//! ## The cause, read out of the disc's own bytes
//!
//! `00304.m2ts` carries **24 video packets whose DTS field is nonsense**. Read
//! with no library in the way -- a hand-written BDAV walker over the 192-byte
//! packets, decoding each PES header's raw 33-bit counter -- the file itself
//! says:
//!
//! ```text
//!   PES 178   dts 4546583212  ( 50517.591 s)      <-- the whole clip is 65.8 s
//!   PES 179   dts    1716727  (    19.075 s)
//!   PES 180   dts    1727856  (    19.198 s)
//! ```
//!
//! The clip's entire PTS range is 11.6 s .. 77.3 s, so a DTS of fifty thousand
//! seconds is not a wrap and not a clock domain -- it is a damaged field, in
//! the pressing, on a menu-loop clip. ffmpeg reports it as `-44926 s` because
//! its demuxer decides a value that far ahead must have wrapped and subtracts
//! 2^33; both readings are the same bytes.
//!
//! The PTS beside each one is CORRECT. Matroska requires monotonic DTS, a
//! stream copy cannot drop a packet, and so a whole title died for two dozen
//! bad integers. (The muxer tolerates the early ones and gives up partway
//! through -- measured at about 51 s of the 65.8 s clip -- so "it fails on the
//! first bad packet" is not what happens and was not what was fixed.)
//!
//! ## What the standard answers do
//!
//! All of these were tried against the real clip and all of them REFUSED:
//! `-fflags +igndts`, `+genpts+igndts`, `+nofillin`, `+discardcorrupt`,
//! `-avoid_negative_ts make_zero`, `-max_interleave_delta 0`, `-copyts`,
//! `-muxpreload 0 -muxdelay 0`, the `concat:` protocol and the concat demuxer.
//! `igndts` is the one that ought to work and does not: it changes how the
//! demuxer *parses*, and the bad value still reaches the muxer.
//!
//! ## Why not mkvmerge, which is the obvious wheel
//!
//! **mkvmerge muxes this clip in one second with no help at all** -- it has its
//! own transport-stream demuxer and simply rebuilds the timestamps. That is a
//! real answer and it was measured rather than dismissed. It is not the default
//! here because of what the comparison shows:
//!
//! ```text
//!                        video slices   AUDs   AC-3 syncframes   inter-frame pad
//!   the .m2ts                    6300   1521              1998         44,544 B
//!   ffmpeg + TS_REPAIR           6300   1521              1998         44,544 B
//!   mkvmerge                     6297      0              1998                0
//! ```
//!
//! mkvmerge drops every access unit delimiter (harmless -- they are markers)
//! and the 44 KB of padding between AC-3 frames (also harmless -- the 1998
//! syncframes are byte-identical in all three). But it also drops **three
//! coded picture slices**, and they are not a partial leading access unit that
//! could be argued away: the two streams agree for 2650 slices, diverge, and
//! agree again for the last 1009. Three pictures out of 6300 is a small loss
//! and it is still a loss.
//!
//! [`TS_REPAIR`] loses nothing. It is a **bitstream filter**: it rewrites
//! packet timestamps and passes coded payload through untouched, so the result
//! is a copy and not a re-encode. VERIFIED by taking both elementary streams
//! apart NAL by NAL:
//!
//! ```text
//!   9663 NAL units in, 9663 out, identical type histogram
//!   262,967,763 payload bytes, md5 095cf4d9.. on BOTH sides, 0 payloads differ
//!   the AC-3 track: 1,579,008 bytes, md5 c72db462.. on both sides
//! ```
//!
//! The 53-byte difference between the two raw files is start-code length
//! (`00 00 01` against `00 00 00 01`), which is the same stream in Annex B.
//!
//! So: mkvmerge is the better-behaved tool and this is the more faithful
//! output, and a ripper's job is the second one. `mkvmerge` remains the right
//! thing to reach for if this ever meets a file ffmpeg cannot copy at all.
//!
//! It also fixed the **container duration header**, recorded until now as a
//! separate unexplained defect: `00231.m2ts` declared `45015.06` seconds for a
//! 20-second clip. Same root cause -- ffmpeg derives the header from the
//! timestamps it is handed. With the repair it reads `65.034` for a
//! 65.79-second clip.
//!
//! # The disc's own stream table decides the output
//!
//! A `.m2ts` carries no track languages: MPEG-TS has nowhere to put them. They
//! live in the playlist's STN table, so a straight `-map 0 -c copy` produces a
//! file whose audio tracks are unnamed and unlabelled -- correct samples,
//! anonymous tracks. [`plan_tracks`] joins the disc's table to the container's
//! actual PIDs and emits one `-map 0:i:<pid>` per track, in the disc's order,
//! with its language, its name and its default flag.
//!
//! The join is on PID and it is checked BOTH ways: a stream the disc declares
//! and the clip does not carry is reported, and a stream the clip carries that
//! the disc's table does not mention is still mapped, at the end, so nothing is
//! ever dropped for being unexpected.
//!
//! # What it deliberately does NOT do yet
//!
//! * **No IN/OUT trimming.** Every PlayItem on both reference discs plays its
//!   clip whole (measured: `00274` 6250.2 s of a 6250.2 s clip, and the same
//!   for all 22 playlists on MY_OWN_PRIVATE_IDAHO), so trimming would be
//!   untested code on this evidence. The span is REPORTED per segment, so a
//!   disc that needs it is visible rather than silently wrong.
//! * **No derived tracks.** MakeMKV offers the DTS core carried inside a DTS-HD
//!   stream, and a forced-only twin of every PGS track; [`crate::tracks`]
//!   models both. Neither can be produced by a stream COPY -- extracting a core
//!   is a transcode -- so neither is offered here. A ripper that quietly
//!   re-encoded to produce them would not be a ripper.
//!
//! # Why ffmpeg is found and not assumed
//!
//! An absent ffmpeg is a normal state, not a crash: the decrypted `.m2ts` is
//! still written and still playable, and the report says the mux was skipped and
//! why -- there the streams ARE the product, and they stay. A rip whose mux was
//! attempted and did not produce a container removes its intermediates
//! (`discard_intermediates`); the one-time rule that a failed ripper keeps its
//! intermediate lost to what it does to the user's disk: gigabytes left beside
//! an error is a cleanup problem handed over, not a service.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::mpls::{Mpls, TIME_HZ};
use crate::titles::{Source, Title};

/// The muxer this module drives. Looked up on `$PATH`; absence is reported.
pub const MUXER: &str = "ffmpeg";

/// The prober, for reading a container's actual stream ids before mapping them.
///
/// Ships with ffmpeg, but its absence is survivable: without it the disc's
/// stream table cannot be joined to the container and the mux falls back to
/// taking every stream unlabelled. Reported, never fatal.
pub const PROBER: &str = "ffprobe";

/// The bitstream filter that repairs a non-monotonic decode timestamp.
///
/// It is a *bitstream* filter and not a filtergraph, which is the whole reason
/// it is acceptable in a ripper: a bsf rewrites packet metadata and passes the
/// coded payload through untouched, so applying it leaves a stream COPY a copy.
/// See this module's header for the NAL-by-NAL proof on a clip that needed it.
///
/// * **DTS**: kept where it is legal (not after its own PTS) and increasing, else
///   one tick past its predecessor.
/// * **PTS**: kept. It has to be spelled out: given only `dts=`, the filter
///   writes the new DTS into the PTS too, so every B-frame is displayed at its
///   decode time. Every ffmpeg mux before 2026-12-22 has that fault. It moves
///   only when it would fall behind a DTS already written.
///
/// Both are no-ops on healthy input. For timestamps on ONE clock, together with
/// `-copyts`: without it ffmpeg "corrects" a jump before this filter runs, by
/// moving the packet's good PTS along with its bad DTS.
///
/// The commas are escaped because ffmpeg parses `,` as its own filter-chain
/// separator inside a bsf specification.
pub const TS_REPAIR: &str = concat!(
    r"setts=pts=if(eq(PTS\,NOPTS)\,PTS\,max(PTS\,PREV_OUTDTS+1))",
    r":dts=if(eq(PTS\,NOPTS)+lte(DTS\,PTS)\,max(DTS\,PREV_OUTDTS+1)\,PREV_OUTDTS+1)"
);

/// [`TS_REPAIR`] for an input whose clock restarts (a DVD's cells, a clip with
/// several STC sequences), where ffmpeg's own correction has to stay on. That
/// correction carries a damaged packet's PTS far away with its DTS, so there the
/// DTS is the better of the two.
pub const TS_REPAIR_RESTARTS: &str = concat!(
    r"setts=pts=if(eq(PTS\,NOPTS)\,PTS\,max(if(lte(PTS-DTS\,10/TB)\,PTS\,DTS)\,PREV_OUTDTS+1))",
    r":dts=if(eq(PTS\,NOPTS)+lte(DTS\,PTS)\,max(DTS\,PREV_OUTDTS+1)\,PREV_OUTDTS+1)"
);

/// One piece of a title: a clip, and the span of it that is played.
#[derive(Clone, Debug, Serialize)]
pub struct Segment {
    /// `00274` — the stem, not a path.
    pub clip: String,
    /// Where the decrypted stream was written.
    pub file: PathBuf,
    pub in_time: u32,
    pub out_time: u32,
    /// True when the span covers the whole clip, so no trimming is needed.
    ///
    /// Both reference discs are `true` everywhere. A `false` here is the signal
    /// that this module's simplification has met a disc it does not fit.
    pub whole: bool,
    /// The file runs on one clock from start to end, so its timestamps are
    /// believed as they stand. False for a DVD and for a clip whose clock
    /// restarts: see [`TS_REPAIR_RESTARTS`].
    #[serde(skip)]
    pub one_clock: bool,
    /// The payload's honest state — decrypted, plain, or still ciphertext.
    pub payload: crate::extract::Payload,
}

impl Segment {
    pub fn seconds(&self) -> f64 {
        f64::from(self.out_time.saturating_sub(self.in_time)) / TIME_HZ as f64
    }
}

/// What a rip produced, whether or not it finished.
#[derive(Clone, Debug, Serialize)]
pub struct Ripped {
    /// The number `titles` printed for it. Kept so the record refers to the
    /// same title the person asked for, not to its position in this run.
    pub index: usize,
    /// `00001.mpls` or `00231.m2ts` — the title as the selection named it.
    pub source: String,
    /// The file a player should open. The muxed container when there is one,
    /// otherwise the single decrypted stream.
    pub output: PathBuf,
    pub segments: Vec<Segment>,
    pub chapters: usize,
    pub seconds: f64,
    pub bytes: u64,
    /// True only when the muxer ran and returned success.
    pub muxed: bool,
    /// Mandatory: a rip that did not mux has to say why, and one that did has
    /// to say what it did.
    pub why: String,
    /// What the written bytes say, per checked segment — the decryption
    /// detector's verdict on the OUTPUT, independent of the decrypt path's
    /// own bookkeeping (see [`crate::verify`]). Empty only for streamed
    /// titles, which write no intermediate files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<SegmentCheck>,
}

impl Ripped {
    /// True when a segment could not be decrypted, i.e. the output is not
    /// playable however well the mux went.
    pub fn has_ciphertext(&self) -> bool {
        any_ciphertext(&self.segments)
    }
}

/// True when any of these segments could not be decrypted.
///
/// # Why it is a free function and not only a method
///
/// It was only a method on [`Ripped`] — and `Ripped` is built at the END of a
/// title, so the two places that actually need this question, both of them
/// BEFORE the mux, could not ask it. They each wrote the fold out by hand
/// instead, once as `plaintext` and once as its negation `cipher`, in the same
/// function about the same slice. The codebase scan found the method with no
/// callers at all, which is what a well-placed owner looks like when it is out
/// of reach of the people who need it.
pub fn any_ciphertext(segments: &[Segment]) -> bool {
    segments.iter().any(|s| s.payload.is_encrypted())
}

/// The decryption detector's verdict for one written clip.
#[derive(Clone, Debug, Serialize)]
pub struct SegmentCheck {
    pub clip: String,
    pub file: String,
    #[serde(flatten)]
    pub check: crate::verify::VideoCheck,
}

/// A safe file name for a title: `<disc>_t<NN>.mkv`, MakeMKV's own convention.
///
/// Anything that is not alphanumeric, space, `-` or `_` is dropped rather than
/// substituted: a volume label is disc-controlled input, and it ends up as a
/// path.
pub fn output_name(disc: &str, index: usize, extension: &str) -> String {
    format!("{}_t{index:02}.{extension}", disc_slug(disc))
}

/// A volume label reduced to something safe to put in a path.
///
/// Extracted from [`output_name`] rather than copied when a second caller
/// needed it: two sanitisers drift, and the day they disagree one command
/// cannot find the directory the other wrote.
///
/// Never empty — an unnamed disc becomes `disc`, because a path component that
/// vanishes silently reparents everything written under it.
pub fn disc_slug(disc: &str) -> String {
    let clean: String = disc
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .collect();
    let clean = clean.trim().trim_matches('.');
    if clean.is_empty() {
        "disc".into()
    } else {
        clean.into()
    }
}

/// The chapter list in ffmpeg's own metadata format.
///
/// Written from the playlist's marks, de-duplicated the way
/// [`Mpls::chapters`] counts them, so the file carries exactly the chapters the
/// title list promised. Timestamps are in the 45 kHz units the disc wrote, with
/// `TIMEBASE=1/45000`, so nothing is rounded on the way out.
pub fn ffmetadata(m: &Mpls) -> String {
    let mut out = String::from(";FFMETADATA1\n");
    // A mark's timestamp is in its PlayItem's CLIP timebase, so its place in the
    // output is where that clip starts there plus `at - in_time` -- libbluray's
    // `title_time + mark.time - clip.in_time`. Writing `at` raw shifted every
    // chapter by the clip's IN time and interleaved marks from different items.
    //
    // The output holds each clip file ONCE, in first-appearance order (the
    // muxers skip repeats), so a repeated item maps onto its first occurrence --
    // which also makes the count agree with `Mpls::chapters`.
    let mut first: std::collections::BTreeMap<&str, (u64, u32)> = Default::default();
    let mut end: u64 = 0;
    for item in &m.items {
        if !first.contains_key(item.clip.as_str()) {
            first.insert(&item.clip, (end, item.in_time));
            end += u64::from(item.out_time.saturating_sub(item.in_time));
        }
    }
    let mut positions: Vec<u64> = m
        .marks
        .iter()
        .filter(|k| k.kind == 1)
        .filter_map(|k| {
            let item = m.items.get(usize::from(k.play_item))?;
            let (start, in_time) = first.get(item.clip.as_str())?;
            Some(start + u64::from(k.at.saturating_sub(*in_time)))
        })
        .collect();
    positions.sort_unstable();
    positions.dedup();
    for (i, start) in positions.iter().enumerate() {
        let stop = positions.get(i + 1).copied().unwrap_or(end);
        if stop <= *start {
            continue;
        }
        out.push_str("[CHAPTER]\nTIMEBASE=1/45000\n");
        out.push_str(&format!(
            "START={start}\nEND={stop}\ntitle=Chapter {}\n",
            i + 1
        ));
    }
    out
}

/// One progress report, for a program reading `--json` (see `docs/CLI-CONTRACT.md`).
#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    /// Always `"progress"`, so a line reader can tell it from the result.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub label: String,
    /// What `done`/`total` count: `bytes`, or `microseconds` for the mux.
    pub unit: &'static str,
    /// Across the whole title when the bar knows it, else this read.
    pub done: u64,
    pub total: u64,
    pub fraction: f64,
    /// `(index, count)` of the clip being read, on a multi-clip title.
    pub segment: Option<(usize, usize)>,
    pub bytes_per_second: Option<f64>,
    pub eta_seconds: Option<u64>,
    /// `(first sector, count)` on the DISC of what was read since the last
    /// report, so a program can draw where on the disc the rip has been. Empty
    /// when the bar does not know (a DVD, the mux).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read: Vec<(u64, u64)>,
}

type ProgressSink = Box<dyn Fn(&Progress) + Send + Sync>;
static PROGRESS_SINK: std::sync::OnceLock<ProgressSink> = std::sync::OnceLock::new();

/// Route every [`Bar`] to `sink` instead of drawing on the terminal. Set once,
/// by a front end in machine mode; later calls are ignored.
pub fn set_progress_sink(sink: impl Fn(&Progress) + Send + Sync + 'static) {
    let _ = PROGRESS_SINK.set(Box::new(sink));
}

/// A one-line progress bar on stderr, redrawn in place.
///
/// Stderr, not stdout, because `--json` must stay a clean document on stdout;
/// and only when stderr is a terminal, because a bar redrawn with `\r` into a
/// log file is thousands of unreadable lines.
pub struct Bar {
    label: String,
    total: u64,
    width: usize,
    tty: bool,
    last: std::time::Instant,
    /// When the first byte was asked for, so the rate is over the whole read
    /// rather than over the last redraw. A per-redraw rate on optical media
    /// swings between 0 and the burst speed of the drive's cache and tells a
    /// person nothing; the running average is the number that predicts when the
    /// rip will finish.
    started: std::time::Instant,
    /// What the disc is, so the rate can also be given as the multiple written
    /// on the drive. `Other` prints MB/s alone rather than inventing an X.
    ///
    /// `None` for a bar whose `total` is not a byte count -- the mux bar counts
    /// microseconds of output, and "4.5 MB/s" over those would be a number with
    /// no meaning. Making it an `Option` is what stops that from being possible.
    family: Option<ldb_mmc::DiscFamily>,
    /// Where this read sits in the whole title, when it is one of several.
    ///
    /// # Why a per-clip bar was not enough
    ///
    /// Reported by the user mid-rip of ALIEN title 0: `00702.m2ts [#---] 4%`.
    /// That title is 31 segments, so the bar filled and restarted 31 times and
    /// 4% never meant 4% of anything the person cared about. A segmented title
    /// is the normal shape on a BD-J disc, so the bar has to be able to say
    /// where it is in the WHOLE thing -- and `None` keeps it honest for the
    /// single-file reads (`extract`, `cat`) where there is no whole.
    whole: Option<Whole>,
    /// What `done`/`total` count, for a structured consumer: `bytes`, or
    /// `microseconds` for the mux.
    unit: &'static str,
    /// Where the file being read lies on the disc, and how much of it the sink
    /// has been told about.
    extents: Vec<ldb_udf::DiscExtent>,
    reported: u64,
}

/// One read's place in a multi-segment title.
#[derive(Clone, Copy, Debug)]
pub struct Whole {
    /// Bytes of the title already finished BEFORE this segment started.
    pub done_before: u64,
    /// Bytes in every distinct segment of the title.
    pub total: u64,
    /// 1-based segment number and how many there are.
    pub index: usize,
    pub count: usize,
}

impl Bar {
    /// A bar over something that is not a read: no rate is shown.
    pub fn new(label: impl Into<String>, total: u64) -> Bar {
        Bar::make(label, total, None)
    }

    /// A bar over bytes coming OFF the disc, which reports throughput.
    pub fn reading(label: impl Into<String>, total: u64, family: ldb_mmc::DiscFamily) -> Bar {
        Bar::make(label, total, Some(family))
    }

    fn make(label: impl Into<String>, total: u64, family: Option<ldb_mmc::DiscFamily>) -> Bar {
        let now = std::time::Instant::now();
        Bar {
            label: label.into(),
            total,
            // Narrower than before: the rate takes about eighteen columns and a
            // bar that wraps is worse than a shorter bar.
            width: 20,
            tty: std::io::IsTerminal::is_terminal(&std::io::stderr()),
            // Far enough in the past that the first update always draws.
            last: now - std::time::Duration::from_secs(1),
            started: now,
            family,
            whole: None,
            unit: "bytes",
            extents: Vec::new(),
            reported: 0,
        }
    }

    /// What this read achieved, for the line printed after the bar is cleared.
    ///
    /// Separate from [`Bar::set`] because it must work when stderr is NOT a
    /// terminal: a bar is for a human watching, but the throughput of a rip is
    /// exactly the kind of thing someone reads out of a log afterwards.
    pub fn rate(&self, done: u64) -> String {
        match self.family {
            Some(f) => ldb_mmc::describe_rate(done, self.started.elapsed(), f),
            None => String::new(),
        }
    }
    /// Redraw at most ten times a second: a bar is for a human, and a syscall
    /// per 512 KiB chunk costs more than the read it is reporting.
    /// Tell the bar it is segment `index` of `count` in a larger title.
    #[must_use]
    pub fn within(mut self, whole: Whole) -> Bar {
        self.whole = Some(whole);
        self
    }

    /// Say where on the disc the file being read lies, from
    /// [`ldb_udf::UdfVolume::extents`].
    #[must_use]
    pub fn over(mut self, extents: Vec<ldb_udf::DiscExtent>) -> Bar {
        self.extents = extents;
        self
    }

    /// Say what `done`/`total` count, when it is not bytes.
    #[must_use]
    pub fn unit(mut self, unit: &'static str) -> Bar {
        self.unit = unit;
        self
    }

    pub fn set(&mut self, done: u64) {
        if let Some(sink) = PROGRESS_SINK.get() {
            // A program is listening: one structured line a second (and the
            // last), never the terminal drawing.
            if self.last.elapsed() < std::time::Duration::from_secs(1) && done < self.total {
                return;
            }
            self.last = std::time::Instant::now();
            let mut p = self.progress(done);
            p.read = ldb_udf::sectors_between(&self.extents, self.reported, done);
            self.reported = done;
            sink(&p);
            return;
        }
        if !self.tty || self.total == 0 {
            return;
        }
        if self.last.elapsed() < std::time::Duration::from_millis(100) && done < self.total {
            return;
        }
        self.last = std::time::Instant::now();
        // The bar itself tracks the TITLE when there is one, because that is
        // the number a person watches to know when the rip ends. The segment's
        // own percentage stays, but as a small annotation rather than the
        // headline it used to be.
        let seg = (done as f64 / self.total as f64).clamp(0.0, 1.0);
        let (frac, note) = match self.whole {
            Some(w) if w.total > 0 => (
                ((w.done_before + done) as f64 / w.total as f64).clamp(0.0, 1.0),
                format!(" seg {}/{} {:>3.0}%", w.index, w.count, seg * 100.0),
            ),
            _ => (seg, String::new()),
        };
        let filled = (frac * self.width as f64).round() as usize;
        eprint!(
            "\r  {:<20} [{}{}] {:>3.0}%{}  {:<20} {}",
            self.label,
            "#".repeat(filled),
            "-".repeat(self.width - filled),
            frac * 100.0,
            note,
            self.rate(done),
            self.eta(done),
        );
        let _ = std::io::Write::flush(&mut std::io::stderr());
    }
    /// How long the rest will take, at the rate achieved so far.
    ///
    /// # Why it extrapolates the TITLE and not the segment
    ///
    /// A per-segment ETA on a 31-segment title counts down to the end of a
    /// fragment thirty-one times and never answers the question anyone is
    /// asking. So when the bar knows its `Whole`, the remaining bytes are the
    /// title's; otherwise they are this read's, which is right for `extract`.
    ///
    /// The rate is the running average since the first byte, for the reason
    /// given on [`Bar::started`]: a per-redraw rate on optical media swings
    /// between zero and the drive's cache burst, and an ETA built on it would
    /// jump about far too much to be read.
    ///
    /// Empty until there is something to extrapolate from -- an ETA computed
    /// from a fraction of a second of samples is a guess wearing a number.
    fn eta(&self, done: u64) -> String {
        match self.eta_secs(done) {
            None => String::new(),
            Some(secs @ 0..=59) => format!("ETA {secs}s"),
            Some(secs @ 60..=3599) => format!("ETA {}m{:02}s", secs / 60, secs % 60),
            Some(secs) => format!("ETA {}h{:02}m", secs / 3600, (secs % 3600) / 60),
        }
    }

    fn eta_secs(&self, done: u64) -> Option<u64> {
        let elapsed = self.started.elapsed().as_secs_f64();
        if elapsed < 2.0 || done == 0 {
            return None;
        }
        let (moved, left) = match self.whole {
            Some(w) if w.total > 0 => (
                w.done_before + done,
                w.total.saturating_sub(w.done_before + done),
            ),
            _ => (done, self.total.saturating_sub(done)),
        };
        // `moved` counts the whole title, but `elapsed` is only this segment's.
        // Using the two together would over-estimate the rate on every segment
        // after the first, so the rate is taken from THIS read and applied to
        // the bytes still outstanding.
        let rate = done as f64 / elapsed;
        if rate <= 0.0 || moved == 0 {
            return None;
        }
        Some((left as f64 / rate) as u64)
    }

    /// This bar's state as data, for [`set_progress_sink`].
    pub fn progress(&self, done: u64) -> Progress {
        let (title_done, title_total, segment) = match self.whole {
            Some(w) if w.total > 0 => (w.done_before + done, w.total, Some((w.index, w.count))),
            _ => (done, self.total, None),
        };
        let elapsed = self.started.elapsed().as_secs_f64();
        Progress {
            kind: "progress",
            label: self.label.clone(),
            unit: self.unit,
            done: title_done,
            total: title_total,
            fraction: if title_total == 0 {
                0.0
            } else {
                (title_done as f64 / title_total as f64).min(1.0)
            },
            segment,
            bytes_per_second: (self.unit == "bytes" && elapsed > 0.0)
                .then(|| done as f64 / elapsed),
            eta_seconds: self.eta_secs(done),
            read: Vec::new(),
        }
    }

    /// Clear the line so the next print starts clean.
    pub fn finish(&mut self) {
        if self.tty {
            eprint!("\r{:<120}\r", "");
            let _ = std::io::Write::flush(&mut std::io::stderr());
        }
    }
}

/// What ffmpeg's noise actually MEANT.
///
/// ffmpeg writes decoder complaints to stderr at `error` level for perfectly
/// normal input — a BD clip starts mid-GOP, so `left block unavailable for
/// requested intra4x4 mode` appears on every healthy rip. Showing that to a
/// person as "ffmpeg refused" is wrong twice: it is not a refusal, and it is not
/// in a vocabulary anyone can act on. So the exit status decides, and the text
/// is CLASSIFIED rather than echoed.
pub fn interpret(status: std::process::ExitStatus, stderr: &str) -> Result<String, String> {
    // A DECODER complaint is `[h264 @ 0x55...] ...` -- ffmpeg prefixes every
    // line from a codec context that way. Matching the prefix rather than a list
    // of phrases is what stops this classifier from being wrong the first time a
    // new codec complains: `top block unavailable` slipped through a
    // phrase list and was reported to the user as "ffmpeg refused".
    // ... but NOT every bracketed line: ffmpeg reports real muxing failures the
    // same way (`[out#0/matroska @ 0x...] Error ...`). Swallowing those left
    // "exited 234 without saying why", which is worse than the raw noise it was
    // meant to replace. So a bracketed line is noise only when it carries no
    // failure word.
    let fatal_word = |l: &str| {
        let l = l.to_ascii_lowercase();
        [
            "error muxing",
            "invalid",
            "failed",
            "could not open",
            "no such file",
            "conversion failed",
        ]
        .iter()
        .any(|w| l.contains(w))
    };
    let noise = |l: &str| {
        let l = l.trim();
        if fatal_word(l) {
            return false;
        }
        l.is_empty()
            || (l.starts_with('[') && l.contains(" @ 0x") && l.contains(']'))
            || l.contains("Could not find codec parameters")
            // ffmpeg's own log de-duplication line, which follows a repeated
            // decoder complaint and is therefore noise about noise.
            || l.starts_with("Last message repeated")
    };
    let real: Vec<&str> = stderr.lines().filter(|l| !noise(l)).collect();
    let decode_complaints = stderr
        .lines()
        .filter(|l| noise(l) && !l.trim().is_empty())
        .count();
    if status.success() {
        return Ok(if decode_complaints > 0 {
            format!(
                "streams copied ({decode_complaints} decoder complaint(s), normal mid-GOP start)"
            )
        } else {
            "streams copied".into()
        });
    }
    // A real failure: the first line that is not decoder noise is the cause,
    // and one line of it is enough.
    Err(match real.first() {
        Some(line) => line.trim().to_string(),
        None => format!("{} exited {status} without saying why", muxer().display()),
    })
}

/// The muxer this run drives: `$OPENLDB_FFMPEG` when set, else `ffmpeg` on
/// `$PATH`. The override exists because this tool runs where its author does
/// not control the PATH (a container, a runner with ffmpeg outside the
/// default image) and a rip should not lose its mux to someone else's PATH
/// policy. Absence is reported, never guessed around.
pub fn muxer() -> std::path::PathBuf {
    std::env::var_os("OPENLDB_FFMPEG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(MUXER))
}

/// The prober, resolved the same way ([`muxer`]).
pub fn prober() -> std::path::PathBuf {
    std::env::var_os("OPENLDB_FFPROBE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(PROBER))
}

/// Is the muxer on `$PATH` (or named by `$OPENLDB_FFMPEG`)?
pub fn muxer_available() -> bool {
    std::process::Command::new(muxer())
        .arg("-version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// One stream a container actually carries, as the prober reports it.
///
/// `id` is the transport-stream **PID** for MPEG-TS, which is what makes the
/// join to the disc's own table possible: the STN table names streams by PID
/// and nothing else, and a PID survives every step between the disc and here.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ProbedStream {
    /// The container's own index, which is what `-map 0:<n>` would take.
    pub index: usize,
    /// The transport PID.
    pub id: u32,
    /// `video`, `audio`, `subtitle`, `data`.
    pub codec_type: String,
    pub codec_name: String,
}

/// Make ffmpeg and ffprobe look at the WHOLE file before deciding which
/// streams it has.
///
/// Both tools stop discovering streams once `probesize` bytes (default 5 MB)
/// or `analyzeduration` microseconds (default 5 s) are used up, and a stream
/// that has no packet in that window simply does not exist as far as they are
/// concerned. On a DVD that is not an edge case: subpicture packets are sparse,
/// and on TWELVE_ANGRY_MEN's title 2 **all twelve** subtitle streams have their
/// single packet at byte 146.9 M of a 147.2 M file. The default window saw
/// none of them, `keep_present` read "the prober did not mention it" as "the
/// VOB does not carry it", and twelve declared subtitle tracks were dropped
/// with a confident note saying so.
///
/// So the window is the file. The cost is one extra sequential read of a file
/// that was just written — measured in seconds against a rip measured in
/// minutes — and it buys the only thing that makes an absence trustworthy:
/// having actually looked. A file whose size cannot be read gets no override,
/// which is the old behaviour and no worse than it was.
fn whole_file_window(file: &Path) -> Vec<String> {
    let Ok(meta) = std::fs::metadata(file) else {
        return Vec::new();
    };
    let bytes = meta.len().max(1);
    vec![
        "-probesize".into(),
        bytes.to_string(),
        // Microseconds. There is no "read to the end" spelling, so this is a
        // duration no optical title can reach: 10^10 us is about 2.8 hours per
        // unit and this is a thousand of those.
        "-analyzeduration".into(),
        "10000000000".into(),
    ]
}

/// Ask the prober what streams a file really contains.
///
/// `Err` for every failure -- absent prober, unreadable file, JSON that does
/// not parse -- because the caller's response to all of them is the same: fall
/// back to taking every stream, and say why the labels are missing.
pub fn probe_streams(file: &Path) -> Result<Vec<ProbedStream>, String> {
    let out = std::process::Command::new(prober())
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=index,id,codec_type,codec_name",
            "-of",
            "json",
        ])
        // Before the file, because these are input options.
        .args(whole_file_window(file))
        .arg(file)
        .output()
        .map_err(|e| format!("{}: {e}", prober().display()))?;
    if !out.status.success() {
        return Err(format!("{} exited {}", prober().display(), out.status));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("{}: {e}", prober().display()))?;
    let list = doc
        .get("streams")
        .and_then(|v| v.as_array())
        .ok_or("no streams array")?;
    Ok(list
        .iter()
        .filter_map(|v| {
            Some(ProbedStream {
                index: v.get("index")?.as_u64()? as usize,
                // `id` is a hex STRING in ffprobe's JSON ("0x1011"), which is
                // why this is not `as_u64`. A stream without one -- some
                // containers have no such notion -- cannot be joined by PID and
                // is skipped here, then picked up as an extra below.
                id: v
                    .get("id")
                    .and_then(|x| x.as_str())
                    .and_then(|x| u32::from_str_radix(x.trim_start_matches("0x"), 16).ok())?,
                codec_type: v.get("codec_type")?.as_str()?.to_string(),
                codec_name: v
                    .get("codec_name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect())
}

/// One track of the output: where it comes from, and what the disc calls it.
///
/// Every field except `pid` comes from the disc's own tables and none of it can
/// be recovered from the `.m2ts`, which is the reason this struct exists.
#[derive(Clone, Debug, Serialize)]
pub struct OutTrack {
    /// The source PID -- what `-map 0:i:<pid>` selects.
    pub pid: u32,
    /// `video` / `audio` / `subtitle`, in the prober's vocabulary, so the
    /// per-kind stream specifiers (`-disposition:a:0`) can be built.
    pub codec_type: String,
    /// ISO-639-2 as the disc wrote it. Empty for video, which carries none.
    pub language: String,
    /// The human name: `DD Surround 5.1 English`, MakeMKV's own shape.
    pub title: String,
    /// The track a player should start on -- the FIRST of its kind in the
    /// disc's own order, which is the order the disc's authors chose. VIDEO
    /// tracks are never it: measured against makemkvcon's own listing
    /// (SINFO field 38, all 143 ALIEN and 19 IDAHO titles), the reference
    /// marks a track `d` on the first audio and on a subtitle's forced-only
    /// twin and never on a video track, so the fallback is per kind.
    pub default: bool,
    /// True when the track's content is forced-only captions. No declared
    /// Blu-ray stream is: the MPLS STN carries no per-stream forced bit (every
    /// ALIEN stream entry's reserved bytes are zero, and neither libbluray nor
    /// the decompile-derived libfreemkv parse one), so this is false for every
    /// track a disc declares today and the field is here so the disposition
    /// mapping below is total -- the day a forced-only stream is plan-able
    /// (forced display sets filtered out of a PGS stream, which is a transcode
    /// of sorts and so not a copy), the muxers already say it.
    pub forced: bool,
    /// True when the disc's table did not mention this stream and it is being
    /// carried anyway, so nothing is dropped for being unexpected.
    pub unexpected: bool,
}

/// Append a stream the disc's table did not mention, unlabelled.
///
/// # Why this is a function and not two copies
///
/// `plan_tracks` (Blu-ray) and `keep_present` (DVD) both end with the same
/// rule — *nothing is dropped for being unexpected* — and both wrote out the
/// same eight lines to obey it. The codebase scan
/// (`rust/tests/codebase_scan.py`) found them as an identical block in one file,
/// which is the mildest possible version of the disease that produced the
/// ten-times-repeated disc preamble: a rule stated twice can be corrected once.
///
/// `default: first of its kind` is the part worth owning: a second copy could
/// easily be "fixed" to mark every unexpected track default, and only one of
/// the two output paths would change.
fn carry_unexpected(out: &mut Vec<OutTrack>, p: &ProbedStream) {
    let first_of_kind = !out.iter().any(|o| o.codec_type == p.codec_type);
    out.push(OutTrack {
        pid: p.id,
        codec_type: p.codec_type.clone(),
        language: String::new(),
        title: String::new(),
        // Same rule as `plan_tracks`: a video track is never the default.
        default: first_of_kind && p.codec_type != "video",
        forced: false,
        unexpected: true,
    });
}

/// Whether the output container can carry a stream of this kind at all.
///
/// # Why an undeclared stream is not automatically content
///
/// The rule everywhere else in this module is that a stream the disc's table
/// does not mention is carried anyway, unlabelled — losing content to tidy a
/// track list is the one outcome a ripper must never produce. That rule has
/// exactly one exception, and it is not about content.
///
/// A DVD VOB interleaves a **navigation** stream, `0x1BF`, which ffprobe
/// reports as `data / dvd_nav_packet`. It is not a track; it is the seek and
/// angle tables the player uses, already spent by the time the cells have been
/// concatenated. Matroska cannot represent it, and asking it to is not a
/// warning — the whole mux dies at the header with `Could not write header
/// (incorrect codec parameters ?)`, the `.mkv` is never created, and the rip
/// falls back to leaving a raw `.vob` behind. MEASURED on TWELVE_ANGRY_MEN:
/// this one stream is the entire reason no DVD had ever produced an `.mkv`.
///
/// So the test is by KIND, not by a list of codec names: a container carries
/// the kinds it carries, and a `dvd_nav_packet` is excluded for the same reason
/// any future undeclared `data` stream would be, without anyone having to have
/// heard of it first. Dropping one is always NOTED, never silent.
fn container_carries(codec_type: &str) -> bool {
    matches!(codec_type, "video" | "audio" | "subtitle")
}

/// Join the disc's stream table to the streams a clip really carries.
///
/// Returns the output track list in the DISC's order, plus notes about every
/// disagreement between the two sides. Both directions are checked:
///
/// * a stream the disc declares that the clip does not carry is NOTED and
///   dropped -- mapping it would abort the mux with "matches no streams";
/// * a stream the clip carries that the disc's table does not mention is NOTED
///   and appended, unlabelled, because losing content to tidy a track list is
///   the one outcome a ripper must never produce.
///
/// The join is on PID because that is the only identifier the two sides share.
pub fn plan_tracks(
    declared: &[crate::tracks::Track],
    probed: &[ProbedStream],
) -> (Vec<OutTrack>, Vec<String>) {
    let mut out: Vec<OutTrack> = Vec::new();
    let mut notes = Vec::new();
    let mut taken: Vec<u32> = Vec::new();

    for t in declared {
        // Only what the disc actually muxed: a derived track (a DTS core, a
        // forced-only PGS twin) has no PID of its own to map and cannot be made
        // by a stream copy. See this module's header.
        if t.origin != crate::tracks::Origin::AsMuxed {
            continue;
        }
        let pid = u32::from(t.pid);
        if taken.contains(&pid) {
            continue;
        }
        match probed.iter().find(|p| p.id == pid) {
            Some(p) => {
                // The first track of each kind, in the disc's order, is the one
                // a player should open with -- except video, which the
                // reference implementation never flags (see `OutTrack::default`
                // for the measurement). The disc's tables carry no default bit
                // of their own -- the MPLS STN has no is_default/is_forced --
                // so first_of_kind IS the fallback and the rule, per kind.
                let first_of_kind = !out.iter().any(|o| o.codec_type == p.codec_type);
                out.push(OutTrack {
                    pid,
                    codec_type: p.codec_type.clone(),
                    language: t.language.clone(),
                    title: t.title(),
                    default: first_of_kind && p.codec_type != "video",
                    // Only a stream that is actually muxed carries a
                    // disposition, and the only forced track `offer` models is
                    // the forced-only PGS twin, which has no PID of its own --
                    // so a mapped track is forced exactly never, by the format
                    // rather than by a constant.
                    forced: t.forced && t.origin == crate::tracks::Origin::AsMuxed,
                    unexpected: false,
                });
                taken.push(pid);
            }
            None => notes.push(format!(
                "the disc's table declares {} on PID {pid:#x} and the clip does not carry it",
                t.title()
            )),
        }
    }

    for p in probed {
        if taken.contains(&p.id) {
            continue;
        }
        if !container_carries(&p.codec_type) {
            notes.push(format!(
                "PID {:#x} ({} {}) is not a track the output can hold -- left out",
                p.id, p.codec_type, p.codec_name
            ));
            continue;
        }
        notes.push(format!(
            "PID {:#x} ({} {}) is in the clip and not in the disc's table -- carried, unlabelled",
            p.id, p.codec_type, p.codec_name
        ));
        carry_unexpected(&mut out, p);
    }
    (out, notes)
}

// -- Dolby Vision, the dual-track kind ------------------------------------
//
// MakeMKV (1.18.4) detects the case inside its Matroska track writer: a second
// HEVC video track whose packets carry the RPU NAL signature or a DV
// configuration box is an ENHANCEMENT LAYER, and it merges that layer into the
// first video track and drops the second -- see docs/MUXING.md §3. This port
// copies streams and cannot merge an HEVC layer into another, so the case is
// DETECTED and the title refused: emitting two HEVC video tracks is the bug
// the detection exists to prevent.

/// The head of a Dolby Vision RPU NAL unit as it stands in an HEVC elementary
/// stream: the NAL header (type 62 — the RPU type —, layer 0, temporal id +1)
/// followed by the first four payload bytes of the RPU itself, `7f fe 80 01`,
/// the signature MakeMKV's own hack keys on. Start-code prefixed in the stream
/// (`00 00 01` before the header), and never emulation-prevention-escaped in
/// its first bytes because none of them is a `00`.
pub const DOLBY_VISION_RPU_NAL: [u8; 6] = [0x7c, 0x01, 0x7f, 0xfe, 0x80, 0x01];

/// The Dolby Vision configuration boxes' 4CCs — `dvcC` and `dvvC` — as they
/// appear in an SEI or a private block inside the enhancement stream. The
/// decompile garbles them (`'d','X',' ','%'`); the 4CCs are the DV spec's.
pub const DOLBY_VISION_CONFIG_FOURCCS: [&[u8; 4]; 2] = [b"dvcC", b"dvvC"];

/// How much of a clip's head is read for the detection.
///
/// The enhancement layer is interleaved with the base layer from the first
/// GOP, so its first packets are inside the first megabytes. 8 MiB is ~9
/// seconds of a 9 MB/s UHD stream — a bounded read, the same reasoning as the
/// prober's window and far cheaper than the rip it may save.
pub const DV_SCAN_BYTES: u64 = 8 * 1024 * 1024;

/// The per-PID payload heads of a BDAV clip's first `limit` bytes.
///
/// The scan is by PID because that is what makes the verdict attributable:
/// RPU bytes under the BASE layer's PID are a single-layer Dolby Vision stream
/// (profile 5/8, copies through fine), and only RPU bytes under a SECOND
/// video track's PID are the dual-layer case. A BDAV clip is 192-byte units —
/// a 4-byte TP extra header, then a 188-byte TS packet — and the walk
/// re-syncs byte by byte when a unit does not line up, so damaged or
/// non-BDAV heads cost time, not correctness.
///
/// `Err` for an unreadable file. A file too small to hold one packet yields a
/// map with no PIDs, which the verdict treats as "no evidence".
pub fn clip_pid_payloads(
    file: &Path,
    limit: u64,
) -> Result<std::collections::BTreeMap<u16, Vec<u8>>, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let size = f
        .metadata()
        .map_err(|e| format!("{}: {e}", file.display()))?
        .len();
    let mut buf = vec![0u8; limit.min(size) as usize];
    f.read_exact(&mut buf)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    let mut out: std::collections::BTreeMap<u16, Vec<u8>> = std::collections::BTreeMap::new();
    let mut at = 0usize;
    // The TS sync byte sits 4 bytes into every BDAV unit; scan from there.
    // The packet size is ldb-aacs's own named constant -- the same 188-byte
    // MPEG-TS packet, one definition for the repo.
    const BDAV_UNIT: usize = ldb_aacs::ts::TS_PACKET + 4;
    while at + 4 + ldb_aacs::ts::TS_PACKET <= buf.len() {
        if buf[at + 4] != 0x47 {
            at += 1;
            continue;
        }
        let pkt = &buf[at + 4..at + 4 + ldb_aacs::ts::TS_PACKET];
        at += BDAV_UNIT;
        // adaptation_field_control: 1 = payload only, 3 = adaptation + payload.
        let (off, has_payload) = match (pkt[3] >> 4) & 0b11 {
            1 => (4usize, true),
            3 => {
                let len = usize::from(pkt[4]);
                (5 + len, true)
            }
            _ => (4, false),
        };
        if !has_payload || off >= ldb_aacs::ts::TS_PACKET {
            continue;
        }
        let pid = u16::from_be_bytes([pkt[1], pkt[2]]) & 0x1fff;
        out.entry(pid)
            .or_default()
            .extend_from_slice(&pkt[off..ldb_aacs::ts::TS_PACKET]);
    }
    Ok(out)
}

/// True when a stream's payload head carries Dolby Vision evidence: the RPU
/// NAL signature or a configuration box 4CC.
pub fn payload_carries_dolby_vision(bytes: &[u8]) -> bool {
    bytes
        .windows(DOLBY_VISION_RPU_NAL.len())
        .any(|w| w == DOLBY_VISION_RPU_NAL)
        || DOLBY_VISION_CONFIG_FOURCCS
            .iter()
            .any(|f| bytes.windows(4).any(|w| w == *f))
}

/// The dual-layer Dolby Vision verdict for a title.
///
/// `Some(reason)` when the declared tracks carry TWO video tracks and a video
/// track AFTER THE FIRST has the DV evidence in its clip bytes — that second
/// stream is the enhancement layer, and muxing both HEVC tracks is the
/// behaviour this exists to prevent. RPU bytes under the FIRST video PID are
/// a single-layer profile-5/8 stream and copy through fine, so they are not a
/// verdict. `Ok(None)` when the tracks say single-layer or the bytes say
/// nothing; `Err(e)` when the clip head could not be read, which is a skipped
/// check and not a refusal.
pub fn dolby_vision_dual_layer(
    declared: &[crate::tracks::Track],
    payload_by_pid: &std::collections::BTreeMap<u16, Vec<u8>>,
) -> Option<String> {
    use crate::mpls::StreamKind;
    use crate::tracks::Origin;
    let video: Vec<&crate::tracks::Track> = declared
        .iter()
        .filter(|t| {
            matches!(t.kind, StreamKind::Video | StreamKind::SecondaryVideo)
                && t.origin == Origin::AsMuxed
        })
        .collect();
    if video.len() < 2 {
        return None;
    }
    for t in &video[1..] {
        let Some(bytes) = payload_by_pid.get(&t.pid) else {
            continue;
        };
        if payload_carries_dolby_vision(bytes) {
            let first = video[0].pid;
            return Some(format!(
                "the title carries two video tracks and the second (PID {:#06x}, after the \
                 base track {first:#06x}) carries Dolby Vision in its first bytes (an RPU \
                 NAL or a dvcC box): a DUAL-LAYER DV title. MakeMKV merges the enhancement \
                 layer into the base track and drops the second; this port copies streams \
                 and cannot merge them, so the title is refused rather than ripped into a \
                 file with a stray second video track",
                t.pid
            ));
        }
    }
    None
}

/// Read a clip's head and return the dual-layer verdict for its declared
/// tracks. `Err` only for the read itself.
pub fn dolby_vision_verdict(
    clip: &Path,
    declared: &[crate::tracks::Track],
) -> Result<Option<String>, String> {
    let payloads = clip_pid_payloads(clip, DV_SCAN_BYTES)?;
    Ok(dolby_vision_dual_layer(declared, &payloads))
}

/// Remove the `.m2ts` intermediates a rip wrote, and the concat list.
///
/// # When this runs, and what it used to do
///
/// It used to run only after a SUCCESSFUL mux, on the reasoning that "a
/// ripper that deletes its own intermediate and then fails has destroyed the
/// only useful thing it produced". The failure it leaves behind is measured
/// worse: a blocked mux leaves gigabytes of `.m2ts` beside an error the user
/// must then clean up by hand, and the report points at one of the files it
/// just decided to keep. So now: a rip whose mux was WANTED (`--no-mux` and
/// an absent muxer are a different request — there the streams ARE the
/// product) removes its intermediates whether the mux succeeded or not, and
/// `--keep-streams` keeps them in every case.
pub fn discard_intermediates(segments: &[Segment], output: &Path) {
    for s in segments {
        let _ = std::fs::remove_file(&s.file);
    }
    let _ = std::fs::remove_file(output.with_extension("concat.txt"));
}

/// How much room is left where these files are being written.
///
/// # Why a ripper has to ask
///
/// MEASURED, and it cost a session: a rip aimed at a 6.7 GB tmpfs filled it,
/// and every later command in that shell failed with an empty message because
/// the harness could no longer write its own output. The rip itself reported
/// `Disk quota exceeded (os error 122)` honestly -- but only after reading 1.4
/// GB off the disc, and only about the one file it happened to be writing.
///
/// A title's size is known BEFORE any of it is read, so the question can be
/// asked when the answer is still useful.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `statvfs` is handed a valid NUL-terminated path and a pointer to
    // a stack struct it fully initialises on success. The struct is zeroed
    // first so that a partial write cannot be read as uninitialised memory, and
    // it is only read after a 0 return.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(st.f_bavail as u64 * st.f_frsize as u64)
}

/// Human bytes: `5.1 GiB`.
///
/// Re-exported rather than defined here. It used to live in this module, which
/// put it out of reach of `ldb-mmc` and everything below it — so eight sites
/// that could not depend on `ldb-disc` hand-rolled their own worse version and
/// printed `0.0 MiB` for small reads. It now lives at the bottom of the stack
/// where every one of them can see it.
pub use ldb_mmc::human;

/// The distinct clips a title plays, in play order. A menu playlist can name
/// two clips four hundred times, and feeding or sizing the same bytes four
/// hundred times is not the title -- but the streaming path feeds in play
/// order, so this is order-preserving dedupe, not a set. The sites that only
/// count or sum are indifferent to the order.
pub fn distinct_clips(plan: &[(String, u32, u32)]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for (c, _, _) in plan {
        if !seen.contains(c) {
            seen.push(c.clone());
        }
    }
    seen
}

/// The whole-title byte total over a title's distinct clips: each clip's
/// `information_length` from the volume's own directory, an unreadable entry
/// counting zero. This is the progress bar's denominator, not an
/// authoritative size.
pub fn title_bytes<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    clips: &[String],
) -> u64 {
    clips
        .iter()
        .map(|c| {
            vol.resolve(&format!("/BDMV/STREAM/{c}.m2ts"))
                .map(|e| e.information_length)
                .unwrap_or(0)
        })
        .sum()
}

/// Which clips a title needs, in play order with their spans.
///
/// A segmented playlist names the same clip repeatedly; each PlayItem is one
/// segment here, because the OUTPUT is a concatenation in play order and a clip
/// played twice is written twice.
pub fn plan(
    title: &Title,
    playlists: &std::collections::BTreeMap<String, Mpls>,
) -> Vec<(String, u32, u32)> {
    match &title.source {
        Source::Playlist(name) => match playlists.get(name) {
            Some(m) => m
                .items
                .iter()
                .map(|i| (i.clip.clone(), i.in_time, i.out_time))
                .collect(),
            None => Vec::new(),
        },
        // A clip title is one segment covering the whole file; the span is not
        // known from a playlist, and 0..0 is honest rather than invented.
        Source::Clip(name) => vec![(name.trim_end_matches(".m2ts").to_string(), 0, 0)],
    }
}

/// The elementary streams a title's OWN tables declare.
///
/// A playlist states its selection in each PlayItem's STN table, and a clip
/// title has no playlist at all -- so both sources are tried, playlist first,
/// and the CLIPINF program map is the fallback rather than the alternative.
/// Returns an empty slice when neither is available, which is a legitimate
/// state: the mux then takes every stream unlabelled.
///
/// The FIRST PlayItem that declares anything wins. A segmented title repeats
/// the same selection in every item -- measured on both reference discs -- and
/// an item that declares nothing is a parse gap, not a title with no audio.
pub fn declared_streams<'a>(
    title: &Title,
    playlists: &'a std::collections::BTreeMap<String, Mpls>,
    clips: &'a std::collections::BTreeMap<String, crate::clpi::Clpi>,
) -> &'a [crate::mpls::Stream] {
    let from_clip = |name: &str| -> &'a [crate::mpls::Stream] {
        clips
            .get(name.trim_end_matches(".m2ts"))
            .map(|c| c.streams())
            .unwrap_or(&[])
    };
    match &title.source {
        Source::Playlist(name) => {
            let Some(m) = playlists.get(name) else {
                return &[];
            };
            if let Some(item) = m.items.iter().find(|i| !i.streams.is_empty()) {
                return &item.streams;
            }
            m.items.first().map(|i| from_clip(&i.clip)).unwrap_or(&[])
        }
        Source::Clip(name) => from_clip(name),
    }
}

/// The output track plan for one DVD title.
///
/// The DVD counterpart of [`plan_tracks`]'s input: it turns the title set's
/// attribute table and the chain's control words into the same `OutTrack`
/// shape, so from the muxer's point of view a DVD title and a Blu-ray title
/// are one thing. The join to the container is still [`plan_tracks`] -- this
/// only produces the "declared" side.
///
/// # The video track is synthesised
///
/// A DVD has exactly one video stream and the IFO does not give it a stream
/// number, because there is nothing to choose: it is MPEG-2 on stream id
/// `0xE0`. That is stated here rather than probed, and if a disc ever
/// disagreed, [`plan_tracks`] would report the PID as declared-but-absent
/// rather than silently dropping the picture.
///
/// # Why languages come out as two letters
///
/// A DVD stores ISO-639-**1** (`en`), where a Blu-ray stores ISO-639-**2**
/// (`eng`). They are passed through as the disc wrote them: Matroska accepts
/// both, and translating between them needs a table that would be wrong for
/// exactly the languages nobody checks.
pub fn dvd_tracks(
    audio_attrs: &[crate::ifo::DvdAudioAttr],
    subp_attrs: &[crate::ifo::DvdSubpAttr],
    audio_slots: &[(u8, u8)],
    subp_slots: &[(u8, u8)],
) -> Vec<OutTrack> {
    use crate::ifo::PsCarriage;
    /// MPEG-2 video, the only video a DVD-Video carries. An ordinary
    /// elementary stream, so the prober reports it as `0x1E0` — see
    /// [`PsCarriage`] for why that `0x100` must not be dropped.
    const VIDEO: PsCarriage = PsCarriage::Elementary(0xE0);
    /// Sub-pictures ride in private stream 1 at `0x20 + n`, reported bare.
    const SUBPICTURE: PsCarriage = PsCarriage::PrivateSubstream(0x20);

    let mut out = vec![OutTrack {
        pid: VIDEO.prober_id(0),
        codec_type: "video".into(),
        language: String::new(),
        title: "MPEG-2".into(),
        default: true,
        forced: false,
        unexpected: false,
    }];

    for (n, (slot, stream)) in audio_slots.iter().enumerate() {
        let Some(attr) = audio_attrs.get(usize::from(*slot)) else {
            continue;
        };
        let Some(carriage) = attr.format.carriage() else {
            continue;
        };
        let mut title = attr.format.short().to_string();
        title.push_str(&format!(" {}ch", attr.channels));
        if !attr.language.is_empty() {
            title.push(' ');
            title.push_str(&attr.language);
        }
        out.push(OutTrack {
            pid: carriage.prober_id(u16::from(*stream)),
            codec_type: "audio".into(),
            language: attr.language.clone(),
            title,
            default: n == 0,
            forced: false,
            unexpected: false,
        });
    }

    for (n, (slot, stream)) in subp_slots.iter().enumerate() {
        let Some(attr) = subp_attrs.get(usize::from(*slot)) else {
            continue;
        };
        let mut title = "Subpicture".to_string();
        if !attr.language.is_empty() {
            title.push(' ');
            title.push_str(&attr.language);
        }
        out.push(OutTrack {
            pid: SUBPICTURE.prober_id(u16::from(*stream)),
            codec_type: "subtitle".into(),
            language: attr.language.clone(),
            title,
            default: n == 0,
            forced: false,
            unexpected: false,
        });
    }
    out
}

/// Keep only the tracks a container really carries, and say what was missing.
///
/// [`plan_tracks`] does this for a Blu-ray by joining against the disc's own
/// `tracks::Track` rows; a DVD's declared side is already `OutTrack`, so it
/// needs the intersection and not the whole join. Same guarantee either way:
/// nothing is dropped for being unexpected, and every disagreement is a note.
pub fn keep_present(
    declared: &[OutTrack],
    probed: &[ProbedStream],
) -> (Vec<OutTrack>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    for t in declared {
        if probed.iter().any(|p| p.id == t.pid) {
            out.push(t.clone());
        } else {
            notes.push(format!(
                "the IFO declares {} on stream {:#04x} and the VOB does not carry it",
                if t.title.is_empty() {
                    "a track"
                } else {
                    &t.title
                },
                t.pid
            ));
        }
    }
    for p in probed {
        if declared.iter().any(|t| t.pid == p.id) {
            continue;
        }
        if !container_carries(&p.codec_type) {
            notes.push(format!(
                "stream {:#04x} ({} {}) is not a track the output can hold -- left out",
                p.id, p.codec_type, p.codec_name
            ));
            continue;
        }
        notes.push(format!(
            "stream {:#04x} ({} {}) is in the VOB and not in the IFO -- carried, unlabelled",
            p.id, p.codec_type, p.codec_name
        ));
        carry_unexpected(&mut out, p);
    }
    (out, notes)
}

/// Put the disc's names, languages and defaults on a muxer's command line.
///
/// Shared by the file-based and streaming muxers: the labels are the whole
/// reason a track plan exists, and two copies of this would be two places for
/// a disposition to go wrong.
///
/// Counted per kind AS WELL AS overall, because ffmpeg's disposition specifier
/// is per kind (`a:0` is the first AUDIO stream) while `-metadata:s:N` is
/// absolute.
fn label_tracks(cmd: &mut std::process::Command, tracks: &[OutTrack]) {
    let mut per_kind: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for (n, t) in tracks.iter().enumerate() {
        let k = per_kind.entry(t.codec_type.as_str()).or_insert(0);
        let kind_index = *k;
        *k += 1;
        if !t.language.is_empty() {
            cmd.arg(format!("-metadata:s:{n}"))
                .arg(format!("language={}", t.language));
        }
        if !t.title.is_empty() {
            cmd.arg(format!("-metadata:s:{n}"))
                .arg(format!("title={}", t.title));
        }
        let letter = match t.codec_type.as_str() {
            "video" => "v",
            "audio" => "a",
            "subtitle" => "s",
            // Anything else has no per-kind specifier worth guessing at, and a
            // disposition is not worth a wrong guess.
            _ => continue,
        };
        let d = disposition(t);
        cmd.arg(format!("-disposition:{letter}:{kind_index}"))
            .arg(d);
    }
}

/// The ffmpeg disposition string for one output track.
///
/// ffmpeg's `-disposition` takes a `+`-joined list, and `0` for none. The
/// flags themselves follow the measured rule on [`OutTrack::default`]:
/// `default` per kind (never video), `forced` on a forced-only track.
pub fn disposition(t: &OutTrack) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if t.default {
        parts.push("default");
    }
    if t.forced {
        parts.push("forced");
    }
    if parts.is_empty() {
        "0".into()
    } else {
        parts.join("+")
    }
}

/// Start a muxer that reads the whole title from **stdin**, and hand back the
/// child so the caller can feed it.
///
/// # Why this exists: a rip must not need twice the film
///
/// The file-based path writes every decrypted `.m2ts`, then muxes them, and the
/// two coexist until the mux ends — so ripping a 57 GiB title needs about
/// 114 GiB. MakeMKV needs nothing of the sort, and neither should this. Asked
/// directly: *"we cannot requiere twice the space the film actually takes"*.
///
/// ffmpeg reads `pipe:0`, so the decrypted bytes can go straight in and the
/// intermediate files never exist. Peak usage becomes the `.mkv` alone.
///
/// # Why this is ONE input and not a concat list
///
/// MPEG-TS concatenates at the byte level — that is what makes a segmented
/// title legal to feed as a single stream -- once every clip is on the title's
/// own clock, which is the caller's job: see [`crate::retime`]. And it has a second benefit that
/// pays back a bug fixed earlier today: the concat DEMUXER discards stream ids,
/// which is why the file path has to map by index. A single piped input keeps
/// them, so `-map 0:i:<pid>` works here and the disc's own order is expressed
/// directly.
///
/// # What the caller gives up, stated plainly
///
/// There is **no resume**: nothing is on disk, so a failure at 90 % loses the
/// lot, where the file path leaves the written clips behind. And there is no
/// second muxer to fall back on — `mkvmerge` requires seekable input and cannot
/// read a pipe at all. A caller that needs either must use [`mux`].
pub fn spawn_streaming_mux(
    output: &Path,
    chapters: Option<&Path>,
    seconds: f64,
    tracks: &[OutTrack],
) -> Result<std::process::Child, String> {
    // Argument-for-argument as `mux` builds it, minus the input selection.
    let mut cmd = std::process::Command::new(muxer());
    cmd.arg("-nostdin")
        .arg("-y")
        .arg("-loglevel")
        .arg("error")
        .arg("-nostats");
    cmd.arg("-fflags").arg("+genpts");
    // A pipe is not seekable, so ffmpeg cannot probe backwards: give it a
    // generous window up front instead, the same reasoning as
    // `whole_file_window` but expressed in time because the size is unknown.
    cmd.arg("-probesize").arg("100000000");
    cmd.arg("-analyzeduration").arg("10000000000");
    cmd.arg("-copyts");
    cmd.arg("-f").arg("mpegts");
    cmd.arg("-i").arg("pipe:0");
    // The chapter marks, as a SECOND input -- input 1, exactly as the file
    // path does it. `-map_metadata 1` then takes them from there rather than
    // from the stream, which carries none.
    if let Some(meta) = chapters {
        cmd.arg("-i").arg(meta).arg("-map_metadata").arg("1");
    }
    if tracks.is_empty() {
        cmd.arg("-map").arg("0");
        // `-map 0` on a PIPE is not the same bet as `-map 0` on a file. A pipe
        // cannot be probed backwards, so ffmpeg sometimes mis-identifies a
        // stream from its first packets -- MEASURED on ALIEN's 00707.m2ts,
        // where several came out as `mp3float` with "Header missing" and one
        // was then refused outright:
        //
        //     Cannot map stream #0:1 - unsupported type.
        //     If you want unsupported types ignored instead of failing,
        //     please use the -ignore_unknown option
        //
        // and the whole title died on it. Taking ffmpeg's own advice: a stream
        // Matroska cannot hold is skipped rather than fatal, which is the same
        // rule `container_carries` applies on the planned path. Only on THIS
        // branch -- where there is a track plan, every mapped stream was chosen
        // deliberately and failing to map one is worth hearing about.
        cmd.arg("-ignore_unknown");
    } else {
        for t in tracks {
            // Ids survive a direct input, unlike the concat demuxer.
            cmd.arg("-map").arg(format!("0:i:{}", t.pid));
        }
    }
    cmd.arg("-c").arg("copy");
    cmd.arg("-bsf").arg(TS_REPAIR);
    cmd.arg("-avoid_negative_ts").arg("make_zero");
    label_tracks(&mut cmd, tracks);
    if seconds > 0.0 {
        cmd.arg("-metadata").arg(format!("DURATION={seconds}"));
    }
    cmd.arg(output);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::piped());
    cmd.spawn()
        .map_err(|e| format!("{}: {e}", muxer().display()))
}

/// A 64-bit suffix from the OS, so a temp name cannot be predicted.
fn random_suffix() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u64::from_le_bytes(b);
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    t ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(std::process::id()).rotate_left(32)
}

/// Create a brand-new file that can be neither an existing path nor a symlink.
///
/// `create_new` is `O_CREAT|O_EXCL`, which refuses a symlink at the name;
/// `O_NOFOLLOW` states the same intent in the open itself.
fn create_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    opts.open(path)
}

/// Write the concat list to a fresh, unpredictable sibling of `output`.
///
/// The name used to be `output.concat.txt` — predictable, and in a directory
/// the user controls. A symlink planted there would have been followed by
/// `fs::write`, sending the list (and, more importantly, proving a writable
/// path of the attacker's choosing) elsewhere. A random suffix plus
/// `O_EXCL|O_NOFOLLOW` makes the write land only in a file this call created.
fn write_concat_list(output: &Path, body: &str) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let mut last = None;
    for _ in 0..32 {
        let list = parent.join(format!(".{name}.concat-{:016x}.txt", random_suffix()));
        let mut f = match create_new_file(&list) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some((list, e));
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", list.display())),
        };
        if let Err(e) = f.write_all(body.as_bytes()) {
            drop(f);
            let _ = std::fs::remove_file(&list);
            return Err(format!("{}: {e}", list.display()));
        }
        return Ok(list);
    }
    let (list, e) = last.unwrap_or_else(|| {
        (
            output.to_path_buf(),
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "no unused temp name beside the output",
            ),
        )
    });
    Err(format!("{}: {e}", list.display()))
}

/// Mux the assembled segments into `output`.
///
/// Returns the muxer's own complaint on failure, never a summary of it: when a
/// tool this one drives refuses, the useful thing is what IT said.
pub fn mux(
    segments: &[Segment],
    chapters: Option<&Path>,
    output: &Path,
    seconds: f64,
    tracks: &[OutTrack],
) -> Result<String, String> {
    if segments.is_empty() {
        return Err("nothing to mux".into());
    }
    let mut cmd = std::process::Command::new(muxer());
    cmd.arg("-nostdin")
        .arg("-y")
        .arg("-loglevel")
        .arg("error")
        .arg("-nostats");
    // Ordinary hygiene for a BD clip, which starts mid-programme with a
    // non-zero PTS: generate presentation timestamps where they are missing.
    cmd.arg("-fflags").arg("+genpts");
    // Set when the concat branch below creates its list, so every return path
    // after that point can remove it. The name is random; the caller cannot
    // reconstruct it from `output`.
    let mut concat_list: Option<PathBuf> = None;
    // The concat demuxer puts its parts on one clock itself.
    let one_clock = segments.len() > 1 || segments[0].one_clock;
    if one_clock {
        cmd.arg("-copyts");
    }
    if segments.len() == 1 {
        // The same whole-file window the prober used. It has to be BOTH: the
        // prober only decides what we ask for, and if ffmpeg's own demuxer
        // stops looking after 5 MB then `-map 0:i:0x20` names a stream ffmpeg
        // never discovered and the mux aborts with "matches no streams".
        //
        // Only on this branch. The concat demuxer opens each part in its own
        // context and does not forward these, and it does not need to: concat
        // is the Blu-ray path, whose `.m2ts` are transport streams that declare
        // every stream up front in the PMT. The sparse-packet problem is a
        // program-stream problem, and a program stream is always one segment.
        cmd.args(whole_file_window(&segments[0].file));
        cmd.arg("-i").arg(&segments[0].file);
    } else {
        // A concat list, not `-i a -i b`: the segments are one continuous
        // programme, and separate inputs would become separate track sets.
        // DE-DUPLICATED: a menu playlist names two clips four hundred times,
        // and concatenating the same file four hundred times is not the title.
        let mut seen: Vec<&Path> = Vec::new();
        let mut body = String::new();
        for s in segments {
            if !seen.contains(&s.file.as_path()) {
                seen.push(&s.file);
                // concat-demuxer quoting: inside '...' a quote is written '\''.
                let path = s.file.display().to_string().replace('\'', "'\\''");
                body.push_str(&format!("file '{path}'\n"));
            }
        }
        let list = write_concat_list(output, &body)?;
        concat_list = Some(list.clone());
        cmd.arg("-f")
            .arg("concat")
            .arg("-safe")
            .arg("0")
            .arg("-i")
            .arg(&list);
    }
    if let Some(meta) = chapters {
        cmd.arg("-i").arg(meta).arg("-map_metadata").arg("1");
    }

    // -- which streams, in which order, called what ------------------------
    //
    // With a track plan every stream is named on the command line by its PID,
    // so the output order is the DISC's order and each output index is known
    // here -- which is what makes `-metadata:s:<n>` land on the right track.
    // Without one (no prober, or a clip with no playlist behind it) the honest
    // fallback is to take everything unlabelled: a rip with anonymous tracks is
    // a great deal better than a rip missing a track.
    if tracks.is_empty() {
        cmd.arg("-map").arg("0");
    } else if segments.len() == 1 {
        // A direct input keeps its stream ids, so the PID names the stream.
        for t in tracks {
            cmd.arg("-map").arg(format!("0:i:{}", t.pid));
        }
    } else {
        // THE CONCAT DEMUXER DOES NOT PRESERVE STREAM IDS.
        //
        // MEASURED, on a two-file concat of an MPEG-TS whose PIDs are 0x100 and
        // 0x101: probed directly, ffprobe reports `id=0x100`; probed through
        // `-f concat`, it reports `id=N/A` for every stream. So `-map 0:i:<pid>`
        // matches nothing and ffmpeg refuses the whole title with
        // `Stream map '' matches no streams.`
        //
        // This was live on EVERY multi-segment Blu-ray title, and it was
        // invisible because the mkvmerge fallback caught it and produced a file
        // anyway -- so the symptom was "ffmpeg refused, trying mkvmerge" on a
        // rip that then succeeded. The comment above promised that a track plan
        // puts the output in the DISC's order; on concat inputs that promise was
        // never kept, because the plan never reached ffmpeg at all.
        //
        // The fix is to name streams by INDEX instead. Concat requires every
        // part to have the same stream layout and exposes them in the FIRST
        // part's order, so an index resolved against the first segment is the
        // index the concatenated input will have. If the first segment cannot be
        // probed there is no honest mapping to emit, and taking everything
        // unlabelled beats dropping tracks.
        match probe_streams(&segments[0].file) {
            Ok(probed) => {
                for t in tracks {
                    match probed.iter().find(|p| p.id == t.pid) {
                        Some(p) => {
                            cmd.arg("-map").arg(format!("0:{}", p.index));
                        }
                        None => {
                            // Cannot happen for a plan built from this same
                            // probe, but a plan from elsewhere might disagree;
                            // skipping is right, since mapping a PID the input
                            // lacks aborts the mux.
                            eprintln!(
                                "[mux]    stream {:#x} is in the plan and not in {} -- not mapped",
                                t.pid,
                                segments[0].file.display()
                            );
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("[mux]    {e} -- mapping every stream, unlabelled");
                cmd.arg("-map").arg("0");
            }
        }
    }
    cmd.arg("-c").arg("copy");
    // The timestamp repair, on every stream: the damage was found in video but
    // nothing about it is particular to video, and a filter that is a no-op on
    // healthy input costs nothing to apply where it is not needed. Shape, not a
    // list of known-bad clips.
    cmd.arg("-bsf").arg(if one_clock {
        TS_REPAIR
    } else {
        TS_REPAIR_RESTARTS
    });
    cmd.arg("-avoid_negative_ts").arg("make_zero");

    label_tracks(&mut cmd, tracks);
    // Machine-readable progress on stdout, so the bar is driven by ffmpeg's own
    // position rather than by guessing from the output file's size.
    cmd.arg("-progress").arg("pipe:1").arg(output);
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(list) = concat_list.as_deref() {
                let _ = std::fs::remove_file(list);
            }
            return Err(format!("{}: {e}", muxer().display()));
        }
    };
    // Drain stderr WHILE the mux runs. `wait_with_output()` drains stdout to
    // EOF and only then reads stderr, so a damaged stream that makes ffmpeg
    // emit more than a pipe buffer of `-loglevel error` output blocks ffmpeg
    // writing there, stops its stdout, and this function waits forever. The
    // streaming path already documents this hang (`ripping.rs`); the file path
    // had it too. A thread is the fix, and it means stderr is collected
    // explicitly rather than by `wait_with_output`.
    let stderr = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = std::io::Read::read_to_end(&mut e, &mut bytes);
            bytes
        })
    });
    if let Some(out) = child.stdout.take() {
        use std::io::BufRead;
        let total_us = (seconds * 1_000_000.0) as u64;
        let mut bar = Bar::new("mux", total_us.max(1)).unit("microseconds");
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(v) = line.strip_prefix("out_time_us=") {
                if let Ok(us) = v.trim().parse::<u64>() {
                    bar.set(us);
                }
            }
        }
        bar.finish();
    }
    let status = child
        .wait()
        .map_err(|e| format!("{}: {e}", muxer().display()));
    let complained = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    // The concat list is scaffolding for this one command; never leave it.
    if let Some(list) = concat_list.as_deref() {
        let _ = std::fs::remove_file(list);
    }
    interpret(status?, &String::from_utf8_lossy(&complained))
}

/// The other MKV writer, and the fallback when ffmpeg will not copy a file.
///
/// MKVToolNix's `mkvmerge` is *the* Matroska muxer -- it has its own transport
/// stream demuxer and rebuilds timestamps, so a clip whose DTS fields are
/// damaged costs it nothing. See this module's header for why it is the
/// fallback and not the default: measured against the same clip it drops three
/// coded picture slices out of 6300, and a ripper's product is the one that
/// loses nothing.
///
/// It earns its place anyway. A file ffmpeg cannot copy at all is a file this
/// still writes, and "we could not produce anything" is the worst outcome
/// available.
pub const ALT_MUXER: &str = "mkvmerge";

/// Is `mkvmerge` on `$PATH`?
pub fn alt_muxer_available() -> bool {
    std::process::Command::new(ALT_MUXER)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Ask `mkvmerge` what tracks a file has, and under what ids.
///
/// # Why this is not `probe_streams` with a different program name
///
/// mkvmerge numbers tracks **0, 1, 2 in the order it finds them**, and every
/// one of its per-track options is keyed by that number -- not by the PID.
/// MEASURED: passing PIDs got `Fue requerida una pista con ID 4113, pero no se
/// encontró` and a file with no labels on it, which is a warning and an exit
/// code of 1, which is the same exit code a healthy BD clip produces. So the
/// mistake was survivable and silent, which is the kind this project pays for
/// twice.
///
/// The PID is in `properties.stream_id`, so the join to the disc's own table
/// is still on the PID and both backends end up labelling the same track the
/// same way. `ProbedStream::index` carries mkvmerge's id and `id` the PID,
/// which is exactly the pairing the caller needs.
pub fn identify_alt(file: &Path) -> Result<Vec<ProbedStream>, String> {
    let out = std::process::Command::new(ALT_MUXER)
        .args(["--identify", "--identification-format", "json"])
        .arg(file)
        .output()
        .map_err(|e| format!("{ALT_MUXER}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{ALT_MUXER} --identify exited {}", out.status));
    }
    let doc: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("{ALT_MUXER}: {e}"))?;
    let list = doc
        .get("tracks")
        .and_then(|v| v.as_array())
        .ok_or("no tracks array")?;
    Ok(list
        .iter()
        .filter_map(|t| {
            Some(ProbedStream {
                index: t.get("id")?.as_u64()? as usize,
                id: t.get("properties")?.get("stream_id")?.as_u64()? as u32,
                codec_type: t.get("type")?.as_str()?.to_string(),
                codec_name: t
                    .get("codec")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .to_string(),
            })
        })
        .collect())
}

/// Mux with `mkvmerge`, including the track labels and the chapters.
///
/// Multi-clip titles are appended with a bare `+`, which is mkvmerge's own
/// concatenation: no list file, no concat demuxer, and no separate failure mode
/// for the join.
///
/// `--no-global-tags --disable-track-statistics-tags` keep the output
/// reproducible: mkvmerge otherwise writes a muxing date and per-track byte
/// counts, which makes two rips of one disc differ.
pub fn mux_alt(
    segments: &[Segment],
    chapters: Option<&Path>,
    output: &Path,
    tracks: &[OutTrack],
) -> Result<String, String> {
    if segments.is_empty() {
        return Err("nothing to mux".into());
    }
    let mut cmd = std::process::Command::new(ALT_MUXER);
    cmd.arg("--output").arg(output);
    cmd.arg("--no-global-tags")
        .arg("--disable-track-statistics-tags");
    if let Some(meta) = chapters {
        cmd.arg("--chapters").arg(meta);
    }
    // The labels, before the first input -- mkvmerge applies per-file options to
    // the file that FOLLOWS them.
    //
    // Keyed by mkvmerge's own track number, looked up from the PID. A track the
    // identification does not report is SKIPPED rather than named by a guessed
    // number: naming the wrong track is worse than leaving one unlabelled, and
    // both are better than the silent mislabelling that a PID-as-id assumption
    // produced.
    let first = segments.first().map(|s| s.file.as_path());
    let known = first.map(identify_alt).transpose()?.unwrap_or_default();
    let track_no = |pid: u32| known.iter().find(|k| k.id == pid).map(|k| k.index);
    if !tracks.is_empty() {
        for (kind, flag, none) in [
            ("video", "--video-tracks", "--no-video"),
            ("audio", "--audio-tracks", "--no-audio"),
            ("subtitle", "--subtitle-tracks", "--no-subtitles"),
        ] {
            let list: Vec<String> = tracks
                .iter()
                .filter(|t| t.codec_type == kind)
                .filter_map(|t| track_no(t.pid).map(|n| n.to_string()))
                .collect();
            // An empty list means "none of this kind", which mkvmerge spells as
            // its own flag; an empty `--audio-tracks` is a parse error, not an
            // exclusion.
            if list.is_empty() {
                cmd.arg(none);
            } else {
                cmd.arg(flag).arg(list.join(","));
            }
        }
        for t in tracks {
            let Some(n) = track_no(t.pid) else { continue };
            if !t.language.is_empty() {
                cmd.arg("--language").arg(format!("{n}:{}", t.language));
            }
            if !t.title.is_empty() {
                cmd.arg("--track-name").arg(format!("{n}:{}", t.title));
            }
            cmd.arg("--default-track-flag")
                .arg(format!("{n}:{}", if t.default { "yes" } else { "no" }));
            cmd.arg("--forced-display-flag")
                .arg(format!("{n}:{}", if t.forced { "yes" } else { "no" }));
        }
    }
    // De-duplicated and appended with `+`: a menu playlist names two clips four
    // hundred times, and appending the same file four hundred times is not the
    // title.
    let mut seen: Vec<&Path> = Vec::new();
    for seg in segments {
        if seen.contains(&seg.file.as_path()) {
            continue;
        }
        if !seen.is_empty() {
            cmd.arg("+");
        }
        seen.push(&seg.file);
        cmd.arg(&seg.file);
    }

    let done = cmd.output().map_err(|e| format!("{ALT_MUXER}: {e}"))?;
    let said = String::from_utf8_lossy(&done.stdout);
    let warnings = said.lines().filter(|l| l.contains("arning")).count();
    // mkvmerge's exit code is a three-value verdict and not a boolean: 0 clean,
    // 1 WARNINGS AND A COMPLETE FILE, 2 a real failure. Treating 1 as failure
    // would reject every BD clip, because "skipped bytes before timecode" is
    // what it says about the inter-frame padding on all of them.
    match done.status.code() {
        Some(0) => Ok(format!(
            "{ALT_MUXER} rebuilt the timestamps and copied the streams"
        )),
        Some(1) => Ok(format!(
            "{ALT_MUXER} rebuilt the timestamps and copied the streams ({warnings} warning(s); \
             it normalises access unit delimiters and inter-frame padding, and keeps every \
             coded frame)"
        )),
        _ => Err(said
            .lines()
            .find(|l| l.contains("rror"))
            .map(|l| l.trim().to_string())
            .unwrap_or_else(|| format!("{ALT_MUXER} exited {}", done.status))),
    }
}

/// Mux each distinct clip on its own, when the concatenation refuses.
///
/// # Why a fallback and not an error
///
/// A multi-clip title that will not concatenate is not a title that cannot be
/// ripped — every clip in it muxes perfectly well alone. Refusing to produce
/// anything because the join fails leaves the user with raw `.m2ts` and a
/// complaint, when the same work could have produced playable parts. The parts
/// are NAMED as parts, so nobody mistakes them for the whole.
///
/// Returns the files written, in play order, and the first failure if one part
/// also refused.
pub fn mux_parts(
    segments: &[Segment],
    output: &Path,
    seconds: f64,
    tracks: &[OutTrack],
) -> (Vec<PathBuf>, Option<String>) {
    let stem = output
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let dir = output.parent().unwrap_or(Path::new("."));
    let mut done = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    let mut first_error = None;
    for seg in segments {
        if seen.contains(&seg.clip.as_str()) {
            continue;
        }
        seen.push(&seg.clip);
        let part = dir.join(format!("{stem}.part{}.mkv", seen.len()));
        // Each part carries its own share of the running time, so the bar is
        // proportionate rather than restarting at 100 % on every clip.
        let share = seconds / segments.len().max(1) as f64;
        match mux(std::slice::from_ref(seg), None, &part, share, tracks) {
            Ok(_) => done.push(part),
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(format!("{}: {e}", seg.clip));
                }
            }
        }
    }
    (done, first_error)
}

/// The plain-text record written beside every rip.
///
/// # Why a text file and not just `--json`
///
/// A rip outlives the terminal it ran in. Six months later the question is
/// "what disc was this, and how was it opened?" — and the answer has to be
/// readable without a JSON tool, sitting in the same folder as the files it
/// describes. It carries the disc's identity, its AACS state and the key ROUTE
/// (never the key material), and one line per title.
pub struct Report {
    pub disc: String,
    /// `(label, value)` for the disc's identity, its AACS generation and the
    /// KEYS that opened it.
    ///
    /// **This file contains key material.** That is deliberate and it is the
    /// point: a rip is worthless six months later if the disc cannot be opened
    /// again, and the keys are the only part that cannot be recomputed from the
    /// files beside it. Treat the folder accordingly.
    pub facts: Vec<(String, String)>,
    pub titles: Vec<Ripped>,
}

impl Report {
    pub fn render(&self) -> String {
        let mut s = format!("openldb rip -- {}\n{}\n\n", self.disc, "=".repeat(60));
        s.push_str(&format!(
            "written  {}\n\n",
            ldb_keystore::iso8601_utc(now_secs())
        ));
        s.push_str("DISC\n");
        for (k, v) in &self.facts {
            s.push_str(&format!("  {k:<22} {v}\n"));
        }
        s.push_str(&format!("\nTITLES ({})\n", self.titles.len()));
        for t in &self.titles {
            let hms = |x: f64| {
                let n = x as u64;
                format!("{}:{:02}:{:02}", n / 3600, (n % 3600) / 60, n % 60)
            };
            s.push_str(&format!(
                "  {:>3}  {:<14} {:>9}  {:>3} chapter(s)  {:>10}  {}\n",
                t.index,
                t.source,
                hms(t.seconds),
                t.chapters,
                human(t.bytes),
                t.output
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_default()
            ));
            s.push_str(&format!("       {}\n", t.why));
            // One line per distinct clip, with how many times the title plays
            // it: 00021.mpls has 401 PlayItems over two clips, and 401 identical
            // lines is not a record of anything.
            let mut seen: Vec<&str> = Vec::new();
            for seg in &t.segments {
                if seen.contains(&seg.clip.as_str()) {
                    continue;
                }
                seen.push(&seg.clip);
                let plays = t.segments.iter().filter(|o| o.clip == seg.clip).count();
                s.push_str(&format!(
                    "       segment {:<8} {:>8}  {}{}{}\n",
                    seg.clip,
                    // A clip title has no playlist span, so 0..0 is what the
                    // disc gave us; printing "0.0s" for a 20-second file would
                    // be a lie dressed as a measurement.
                    if seg.out_time > seg.in_time {
                        format!("{:.1}s", seg.seconds())
                    } else {
                        "whole clip".to_string()
                    },
                    seg.payload.explain(),
                    if seg.whole {
                        ""
                    } else {
                        "  [PARTIAL SPAN -- not trimmed]"
                    },
                    if plays > 1 {
                        format!("  [played {plays}x]")
                    } else {
                        String::new()
                    }
                ));
            }
        }
        s
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A bounded read-ahead between the disc and the muxer — and the measurement
/// that says which of the two is actually the slow one.
///
/// # The problem it solves
///
/// The streaming rip used to read a chunk off the disc and write it straight
/// into the muxer's stdin, in one thread. A pipe holds 64 KB, so whenever the
/// muxer was busy the write blocked and **the drive stopped reading**. Optical
/// media punishes that: a drive that is not streaming continuously has to keep
/// re-acquiring, and the loss is far larger than the pause that caused it.
///
/// So the disc read and the pipe write are separated by a bounded queue. The
/// reader stays on the calling thread — a `UdfVolume` owns the drive and is not
/// `Send` — and the *writer* moves to a thread, because `ChildStdin` is. The
/// drive now reads continuously until the queue is full.
///
/// # Why it also measures
///
/// Asked directly: *"is it really ffmpeg the bottleneck?"* The honest answer was
/// that nobody had measured it, and the guess was probably wrong: both muxers
/// run `-c copy`, and a stream copy moves hundreds of MB/s against a 4x BD's
/// ~18 MB/s. A buffer that reports only its own existence would leave the
/// question exactly where it was, so this one counts both stalls:
///
/// * [`Self::stalled_on_muxer`] — the disc side waited because the queue was
///   FULL. Time here means the muxer really is the bottleneck.
/// * [`Self::starved`] — the muxer side waited because the queue was EMPTY.
///   Time here means the drive is, and the buffer is doing its job.
///
/// One of the two is always large; which one is the answer.
pub struct ReadAhead {
    tx: Option<std::sync::mpsc::SyncSender<Vec<u8>>>,
    thread: Option<std::thread::JoinHandle<std::io::Result<()>>>,
    stalled_ns: u64,
    starved_ns: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// How many chunks may be in flight. `to_writer` hands over ~1 MiB at a time, so
/// this is roughly the read-ahead in MiB — enough to cover a muxer hiccup and
/// small enough that a stalled muxer cannot grow the process without bound.
pub const READ_AHEAD_CHUNKS: usize = 64;

impl ReadAhead {
    /// Start the writer thread. `sink` is drained until [`Self::finish`].
    pub fn new<W: std::io::Write + Send + 'static>(mut sink: W) -> ReadAhead {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(READ_AHEAD_CHUNKS);
        let starved = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mine = starved.clone();
        let thread = std::thread::spawn(move || {
            loop {
                let waited = std::time::Instant::now();
                let Ok(chunk) = rx.recv() else { break };
                mine.fetch_add(
                    waited.elapsed().as_nanos() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                sink.write_all(&chunk)?;
            }
            sink.flush()
        });
        ReadAhead {
            tx: Some(tx),
            thread: Some(thread),
            stalled_ns: 0,
            starved_ns: starved,
        }
    }

    /// Seconds the DISC side spent waiting for the muxer to catch up.
    pub fn stalled_on_muxer(&self) -> f64 {
        self.stalled_ns as f64 / 1e9
    }
    /// Seconds the MUXER side spent waiting for the disc.
    pub fn starved(&self) -> f64 {
        self.starved_ns.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9
    }

    /// One short line naming which side was slow. The whole point of the class.
    pub fn verdict(&self) -> String {
        let (m, d) = (self.stalled_on_muxer(), self.starved());
        format!(
            "buffer: drive waited {m:.0}s, muxer waited {d:.0}s -- {} is the limit",
            if m > d { "the muxer" } else { "the drive" }
        )
    }

    /// Close the queue and wait for the muxer's stdin to be fully written.
    ///
    /// MUST be called before the child is waited on: dropping the sender is what
    /// lets the thread finish and close the pipe, and a muxer whose stdin never
    /// closes waits for input that is not coming.
    pub fn finish(&mut self) -> std::io::Result<()> {
        drop(self.tx.take());
        match self.thread.take() {
            Some(t) => t.join().unwrap_or_else(|_| {
                Err(std::io::Error::other(
                    "the read-ahead writer thread panicked",
                ))
            }),
            None => Ok(()),
        }
    }
}

impl std::io::Write for ReadAhead {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let Some(tx) = &self.tx else {
            return Err(std::io::Error::other("read-ahead already finished"));
        };
        let waited = std::time::Instant::now();
        // A full queue blocks here, and that block is exactly the measurement:
        // it means the muxer has not kept up.
        tx.send(buf.to_vec())
            .map_err(|_| std::io::Error::other("the muxer stopped reading"))?;
        self.stalled_ns += waited.elapsed().as_nanos() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod temp_tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-rip-temp-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_planted_symlink_cannot_receive_the_concat_list() {
        let dir = tree("symlink");
        let output = dir.join("disc_t00.mkv");
        let victim = dir.join("victim");
        let trap = dir.join("disc_t00.concat.txt");
        symlink(&victim, &trap).unwrap();

        // The retired predictable name is never opened at all.
        let list = write_concat_list(&output, "file 'a.m2ts'\n").unwrap();
        assert_ne!(list, trap);
        assert_eq!(std::fs::read_to_string(&list).unwrap(), "file 'a.m2ts'\n");
        assert!(!victim.exists(), "nothing was written through the link");
        assert_eq!(std::fs::read_link(&trap).unwrap(), victim);

        // A candidate that is already a symlink is refused by the open itself.
        let err = create_new_file(&trap).expect_err("an existing symlink name must not open");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!victim.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concat_lists_are_fresh_and_leave_the_output_alone() {
        let dir = tree("fresh");
        let output = dir.join("disc_t00.mkv");
        std::fs::write(&output, b"not a container").unwrap();

        let a = write_concat_list(&output, "file 'a.m2ts'\n").unwrap();
        let b = write_concat_list(&output, "file 'b.m2ts'\n").unwrap();
        assert_ne!(a, b, "each call takes a fresh name");
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "file 'a.m2ts'\n");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "file 'b.m2ts'\n");
        assert_eq!(std::fs::read(&output).unwrap(), b"not a container");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
