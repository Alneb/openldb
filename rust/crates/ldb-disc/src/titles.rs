//! Choosing the titles a ripper should offer — **transcribed from MakeMKV**.
//!
//! # Where this rule comes from now
//!
//! Not from a duration threshold, not from taste, and no longer from fitting a
//! capture: from `makemkvcon`'s own decision, read out of `FUN_006dec40` at
//! `0x6def0a`. It demotes a playlist to its clip when FOUR things hold at once,
//! and offers the playlist otherwise:
//!
//! ```text
//! if (segments_end - segments_begin == 0x28   // exactly ONE segment
//!     && (marks_end - marks_begin) >> 3 < 2   // fewer than TWO chapter marks
//!     && param_5 == 0                         // not in the disc's segment map
//!     && segment[0].field_0x10 == 0)          // the segment starts at the top
//!     record_clip_id(...);                    // -> the CLIP becomes the title
//! else
//!     add_title(..., "%05u.mpls", ...);       // -> the PLAYLIST becomes the title
//! ```
//!
//! And in `FUN_006dbc00` at `0x6dcf8d`, a clip is only ever offered when
//!
//! ```text
//! if (*(int *)(clip + 0x64) == 1)             // application_type == 1
//! ```
//!
//! # What that replaced, and why it is better
//!
//! The previous version of this file had two hand-fitted rules that happened to
//! reproduce one disc:
//!
//! * "≥ 2 chapters means authored" — which is the SECOND condition above, so it
//!   was right, but only by luck of the disc it was fitted to;
//! * "the first-playback playlist is not a title" — a special case, justified by
//!   `00630.mpls` being omitted from the capture. It is not a special case at
//!   all: `00630` wraps clip `00235`, and `00235.clpi` declares
//!   **application_type 2**. MakeMKV never offers a clip that is not on the main
//!   path. One line from the binary, general, and it needs no knowledge of what
//!   the disc plays first.
//!
//! # The one condition this code cannot yet evaluate — now IDENTIFIED
//!
//! `param_5` is a per-playlist lookup in an object at `disc + 0x708`. **A
//! playlist it answers for is never demoted.** Session-035 traced what builds
//! it, and it is not a mystery any more:
//!
//! ```text
//! FUN_006d5cf0 : builds the object (vtable PTR_FUN_003e9330) and fills it from
//!                index.bdmv's BD-J entries -- first_playback, then top_menu,
//!                then every title whose object_type is 2 (BD-J)
//! FUN_006e2600 : for one BDJO id, walks the BDJO's application table, reads
//!                each application's base directory / classpath, takes the
//!                leading path component (< 7 chars) as a decimal JAR id
//! FUN_007c8390 : opens that JAR and walks its `.class` entries (8 KB of code,
//!                and it looks for "com.makemkv.Runtime.r" among other things)
//! ```
//!
//! So `disc + 0x708` is **the set of playlists the disc's BD-J code names**.
//! That is why ALIEN reports 143 titles, every one a playlist and not one raw
//! clip: 89 of its 91 index titles are BD-J, so nearly every playlist is named
//! by Java and nothing is demoted.
//!
//! # HOW it is recovered is NOT settled — and this comment used to claim it was
//!
//! It said "recovered by statically analysing the Java in `/BDMV/JAR`", which
//! contradicts this project's own `docs/BDJ-SANDBOX.md` (session-001):
//! makemkvcon embeds a 66 KB BD-J sandbox (`blues`) that **runs** the disc's
//! Java, rewriting every class through `com.makemkv.Jail.transform` as the
//! classloader defines it. A tool that ships an instrumenting JVM is not
//! reading the bytecode from the outside.
//!
//! What IS established:
//!
//! * `FUN_006e2600` walks the BDJO application table and resolves JAR ids —
//!   base directory first, then the classpath entries — which is static.
//! * `FUN_007c8390` opens each JAR and walks its `.class` entries, and
//!   references `com.makemkv.Runtime.r` — a name that reads like an
//!   instrumentation hook the rewritten classes CALL, not something a reader
//!   would look for. It contains no class-file magic and no opcode switch; if
//!   it parses classes at all, that happens in its callees.
//! * `blues` demonstrably runs disc code in a jail.
//!
//! The open question was the division of labour: which part of `disc + 0x708` is
//! filled by the static JAR walk and which by running the code. **Half of it is
//! now measured** (2026-09-07): `blues`' own sources gate exactly
//! `LB.selectPlaylistN` and `LB.selectTitleN`, and a host trace of ALIEN's menu
//! reads the same two `.mpls` it selects — while the map has to answer for 166
//! of ALIEN's playlists. Running the code cannot produce that set, so the JAR
//! walk must; whether it reads bytecode or the BDJO tables is what is left.
//!
//! So the map is no longer hardcoded [`SegmentMap::Absent`] at the call sites.
//! [`SegmentMap::from_sources`] merges the sources available offline: a
//! remembered run, the playlists the disc's own HDMV programs name in
//! `MovieObject.bdmv`, and — only when the navigation names nothing — the
//! blind JAR harvest. The map is **not** a strict subset of MakeMKV's: it names
//! every playlist the disc references, including `00601` on ALIEN, which
//! MakeMKV does not list.
//!
//! MEASURED on ALIEN, against `makemkvcon`'s own 143-title capture:
//! **75** with no map, **114** with the current JAR harvest, and **143** --
//! all of them, no extras -- with the HDMV navigation (166 of the disc's 167
//! playlists). The harvest adds no matched title beside the navigation, and a
//! random map of the same size matches more, so it is the fallback rather than
//! the answer. (The harvest number moves with `bdj_jar`'s own work; it was 115
//! when the walk returned 122 candidates instead of 121.)
//!
//! # The two duplicate rules beside the demotion
//!
//! The same capture pinned down why `titles` used to list 5 playlists MakeMKV
//! omits and miss 5 it lists. `FUN_006df860` logs
//! `"Title X is equal to title Y and was skipped"`, and the log is in
//! `data/disc/fixtures/makemkv-info-alien.txt`:
//!
//! * **Content equality includes the STN table.** `00800` and `00802` play the
//!   same 31 clips over the same spans and differ only in streams (42 per
//!   segment vs 14); MakeMKV lists both. Their byte-identical twins `00850`
//!   and `00852` are skipped. Among equals, the one the disc's own navigation
//!   names first survives (`00102` over `00002`, `00103` over `00600`/`00601`,
//!   `00800`–`00803` over `0085x`).
//! * **A multi-segment playlist is added one segment at a time.** The log says
//!   `00854.mpls` equals `00734.mpls` and `00854.mpls(1)` equals
//!   `00876.mpls`, so the whole playlist is skipped; `00855`–`00869` follow.
//!   `FUN_006dbc00` only splits where consecutive PlayItems stop sharing an
//!   STN table, which is why `00800`–`00803` (one table throughout) stay one
//!   title while those assemblies do not.
//!
//! One thing was ruled out along the way, by measurement:
//!
//! * **Not plain string constants in the JARs.** Scanning every `.class`
//!   constant pool on both discs (65 585 and 51 517 UTF-8 constants) finds one
//!   playlist id on MY_OWN_PRIVATE_IDAHO and two on ALIEN. The ids are integers
//!   in the bytecode, not strings, which is why MakeMKV needs 8 KB of analyser
//!   rather than a `grep`.
//!
//! `ldb-blues` RUNS the disc's own BD-J in a JVM and reads real playlist
//! selections out of it, and that set is now fed in — but a 91-title sweep of
//! ALIEN yields 2 playlists, both already authored, so it adds no matched
//! title. The map stays an INPUT rather than a guess baked into the rule, and
//! [`SegmentMap::Absent`] is still what reproduces MY_OWN_PRIVATE_IDAHO
//! exactly.
//!
//! # Where the numbers came from
//!
//! `data/disc/fixtures/makemkv-titles-my-own-private-idaho.json` and
//! `…-alien.json` are `makemkvcon 1.18.4`'s own answers, captured with
//! `makemkvcon -r --cache=1 --minlength=0 info disc:N`, and asserted against in
//! `tests/against_makemkv.rs` rather than described in a document.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use serde::Serialize;

use crate::clpi::Clpi;
use crate::mpls::{Mpls, PlayItem, StreamKind};

/// Two RAW mark records is the line between an authored title and a wrapper.
///
/// TRANSCRIBED, not fitted: `FUN_006dec40` tests `(end - begin) >> 3 < 2` on the
/// mark list before demoting a playlist to its clip. That is the byte length of
/// the table divided by the size of one record -- the number of records the disc
/// wrote, NOT the chapter count [`crate::mpls::Mpls::chapters`] displays.
///
/// The difference is not cosmetic. `chapters()` deliberately drops sub-second
/// tails and de-duplicates positions, which is what reproduces MakeMKV's
/// CHAPTER column; reading it here demoted 63 of ALIEN's playlists that carry
/// two raw entry marks but display one chapter. Measured against MakeMKV, all
/// 63 are titles it lists.
///
/// The reference disc still splits with nothing in between:
///
/// ```text
/// kept      every authored playlist: 2 or more raw marks
/// replaced  every wrapper: 1 raw mark
/// ```
pub const AUTHORED_MARKS: usize = 2;

/// What a title is actually read from.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "kind", content = "name")]
pub enum Source {
    /// `00001.mpls` — an authored playlist, played as the disc intends.
    Playlist(String),
    /// `00308.m2ts` — a stream whose only playlist was a wrapper.
    Clip(String),
}

impl Source {
    pub fn name(&self) -> &str {
        match self {
            Source::Playlist(n) | Source::Clip(n) => n,
        }
    }
    /// Where the bytes live on the disc.
    pub fn path(&self) -> String {
        match self {
            Source::Playlist(n) => format!("/BDMV/PLAYLIST/{n}"),
            Source::Clip(n) => format!("/BDMV/STREAM/{n}"),
        }
    }
}

/// One title, as a ripper should offer it.
#[derive(Clone, Debug, Serialize)]
pub struct Title {
    pub source: Source,
    /// Seconds of DISTINCT content — the union of the spans covered, so a
    /// playlist that replays a clip 200 times is reported at its real length.
    pub seconds: f64,
    pub duration: String,
    pub chapters: usize,
    /// The streams this title needs, in play order, each once.
    pub clips: Vec<String>,
    /// Why this title is in the list, in a sentence. For the record and the
    /// JSON; the terminal gets [`Title::tag`] instead, because nineteen copies
    /// of one sentence is scrolling, not information.
    pub why: String,
    /// The streams this title carries, when the caller could read them. Absent
    /// for a clip title (its `.clpi` supplies no playlist) and for a newer
    /// caller that did not ask; `titles --min-length` fills it for every
    /// playlist title, which is what lets a chooser show video/audio/subtitle
    /// detail without a second command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<crate::disc_titles::TitleStreams>,
}

impl Title {
    /// The short column: `17ch` for an authored playlist, `clip` for a stream
    /// offered because only a wrapper referenced it.
    /// What KIND of thing this row is, in words rather than jargon.
    ///
    /// `clip` was the whole explanation before, and the user asked outright
    /// *"what does clip mean?"* -- fairly, because it is this project's word
    /// for the outcome of MakeMKV's demote rule (`FUN_006dec40`), not anything
    /// a person would infer. Both cases now say what they are.
    pub fn tag(&self) -> String {
        match self.source {
            Source::Playlist(_) => format!("{} ch", self.chapters),
            // A playlist that wrapped a single unchaptered stream, so the
            // stream itself is offered instead of the wrapper around it.
            //
            // Named for what it IS, not for how it got here. "clip" and then
            // "raw stream" were both this project's words for the outcome of
            // MakeMKV's demote rule, and the user asked what each meant. The
            // `name` column already shows `.m2ts` against `.mpls`, so the only
            // thing left to say is the difference that matters when choosing:
            // it has no chapters.
            Source::Clip(_) => "no chapters".into(),
        }
    }
}

impl Selection {
    /// `2 duplicate, 14 wrapper, 1 not main-path` — the default view of what
    /// was thrown away. Counts, not sentences.
    pub fn dropped_summary(&self) -> String {
        use std::collections::BTreeMap;
        let mut by: BTreeMap<DropReason, usize> = BTreeMap::new();
        for d in &self.dropped {
            *by.entry(d.reason).or_default() += 1;
        }
        by.into_iter()
            .map(|(r, n)| format!("{n} {}", r.short()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Everything the selection decided, including what it threw away and why.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Selection {
    pub titles: Vec<Title>,
    /// Playlists dropped, each with a reason. Never silent.
    pub dropped: Vec<Dropped>,
    /// How the segment map was supplied, in a few words.
    pub decided_with: String,
    /// WHICH sources built the segment map, how many playlists it covers, and
    /// how many the disc has. `decided_with` says the count; a caller that
    /// wants to say "navigation, 166 of 167 playlists" needs the provenance,
    /// and it must not re-derive it from prose.
    #[serde(default)]
    pub segment_map: SegmentMapReport,
    /// Titles the caller's `min-length` hid. Zero when the caller applied none;
    /// stated so a short list is not mistaken for the whole disc.
    #[serde(default)]
    pub hidden_under_min_length: usize,
}

/// What built a [`SegmentMap`], and how much of the disc it answers for.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct SegmentMapReport {
    /// `none`, or the contributing sources joined with `+` in precedence order:
    /// `run`, `navigation`, `harvest`.
    pub source: String,
    /// The same provenance as typed values, for a caller that branches.
    pub sources: Vec<MapSource>,
    /// Playlists the map answers for.
    pub covers: usize,
    /// Playlists the disc carries that the selection was made from.
    pub playlists: usize,
}

/// One place a [`SegmentMap`] got its playlist names from.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum MapSource {
    /// A remembered BD-J run: the playlists the disc's code was seen to play.
    Run,
    /// `MovieObject.bdmv`, decoded: the playlists the disc's own programs start.
    Navigation,
    /// A blind scan of the JAR bytecode for playlist ids.
    Harvest,
}

impl MapSource {
    pub fn as_str(self) -> &'static str {
        match self {
            MapSource::Run => "run",
            MapSource::Navigation => "navigation",
            MapSource::Harvest => "harvest",
        }
    }
}

/// Why something is NOT in the list.
///
/// An enum rather than a sentence because the CLI has to GROUP these — sixteen
/// identical sentences is not information, it is scrolling — while the JSON
/// still wants the specifics. `short()` is the column, `detail` is the record.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Another playlist rips to exactly the same thing.
    Duplicate,
    /// One segment, fewer than two RAW mark records, at the clip's start,
    /// unmapped: the stream itself is offered instead.
    Wrapper,
    /// `application_type != 1` — not on the disc's main path.
    NotMainPath,
    /// The playlist names nothing playable.
    Empty,
}

impl DropReason {
    /// The word the human column uses.
    pub fn short(self) -> &'static str {
        match self {
            DropReason::Duplicate => "duplicate",
            DropReason::Wrapper => "wrapper",
            DropReason::NotMainPath => "not main-path",
            DropReason::Empty => "empty",
        }
    }
}

/// One thing that did not become a title, and why.
#[derive(Clone, Debug, Serialize)]
pub struct Dropped {
    pub name: String,
    pub reason: DropReason,
    /// The specifics, for the record. Never printed in the default view.
    pub detail: String,
}

fn hms(seconds: f64) -> String {
    let s = seconds as u64;
    format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// The one input to [`select`] that cannot be read off the disc yet.
///
/// `makemkvcon` consults an object at `disc + 0x708` for every playlist, and a
/// playlist it answers for is **never** demoted to its clip. What builds that
/// object is not yet pinned down (see the module note), so it is modelled as
/// data the caller supplies rather than a rule this file invents.
#[derive(Clone, Debug, Default)]
pub enum SegmentMap {
    /// No such map, or none that could be read: the other three conditions
    /// decide on their own. This reproduces MY_OWN_PRIVATE_IDAHO exactly.
    #[default]
    Absent,
    /// The playlists the map answers for, by file name. Each is kept as a
    /// playlist title whatever its chapter count.
    ///
    /// `order` is the order the sources named them in. It decides between two
    /// playlists that decode to the same title: the map's own scan order is
    /// what MakeMKV walks, so the first one named survives.
    Covers {
        names: BTreeSet<String>,
        order: Vec<String>,
        /// Which sources named a playlist. Kept so the selection can report its
        /// provenance instead of only a count.
        sources: Vec<MapSource>,
    },
}

impl SegmentMap {
    /// The map implied by a **BD-J run**: the playlists the disc's own code was
    /// seen to play.
    ///
    /// # Why this is a constructor and not a `Covers(set)` at each call site
    ///
    /// Two rules have to hold everywhere, and a call site that builds the enum
    /// by hand is a call site that can forget one:
    ///
    /// * **An empty run is [`SegmentMap::Absent`], not `Covers({})`.** The two
    ///   behave identically in [`Self::covers`] — so the difference is entirely
    ///   in what they SAY. "a segment map covering 0 playlist(s)" reads as a map
    ///   that was consulted and answered for nothing, which is a claim about the
    ///   disc; "no segment map" is a claim about us, and is the true one when a
    ///   scan found nothing or no scan was ever run.
    /// * **The set is a SUBSET of MakeMKV's**, never a superset. A run reports
    ///   the playlists it saw selected; MakeMKV's `disc + 0x708` is filled from
    ///   the BDJO/JAR walk as well, so it can only answer for more. Since
    ///   `covers` exists solely to *prevent* a demotion, a subset can only fail
    ///   to promote something MakeMKV promotes — the same failure as
    ///   [`SegmentMap::Absent`], never a title MakeMKV does not list.
    ///
    /// Names arrive as they are recorded, `00123.mpls`, which is the same form
    /// [`select`] keys playlists by.
    pub fn from_bdj_run(playlists: impl IntoIterator<Item = String>) -> SegmentMap {
        let mut names = BTreeSet::new();
        let order: Vec<String> = playlists
            .into_iter()
            .filter(|name| names.insert(name.clone()))
            .collect();
        if order.is_empty() {
            SegmentMap::Absent
        } else {
            SegmentMap::Covers { names, order, sources: vec![MapSource::Run] }
        }
    }

    /// The map implied by every source available offline, with the blind JAR
    /// harvest subordinate to what the disc's own navigation says.
    ///
    /// * `run` — the playlists a remembered BD-J run was seen to select;
    /// * `hdmv` — the playlists `MovieObject.bdmv` names
    ///   ([`crate::mobj::MovieObjects::playlist_names`]);
    /// * `harvested` — the integer constants a blind scan of the class files
    ///   happened to find ([`crate::bdj_jar::playlist_names`]).
    ///
    /// # Precedence
    ///
    /// The run and the HDMV navigation are merged: both are statements by the
    /// disc, one observed and one decoded. The harvest is a heuristic — on
    /// ALIEN 750 of the integers 0–999 occur somewhere in the classes, so its
    /// hits are partly coincidence — and is therefore consulted only when the
    /// HDMV navigation names nothing. A playlist named only by that scan must
    /// not replace the answer the disc's own program gives (or, when the
    /// program names none, its demotion).
    pub fn from_sources(
        run: impl IntoIterator<Item = String>,
        hdmv: impl IntoIterator<Item = String>,
        harvested: impl IntoIterator<Item = String>,
    ) -> SegmentMap {
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut order: Vec<String> = Vec::new();
        let mut sources: Vec<MapSource> = Vec::new();
        let mut add = |name: String| {
            if names.insert(name.clone()) {
                order.push(name);
            }
        };
        let run: Vec<String> = run.into_iter().collect();
        if !run.is_empty() {
            sources.push(MapSource::Run);
        }
        for name in run {
            add(name);
        }
        let hdmv: Vec<String> = hdmv.into_iter().collect();
        let fall_back_to_harvest = hdmv.is_empty();
        if !hdmv.is_empty() {
            sources.push(MapSource::Navigation);
        }
        for name in hdmv {
            add(name);
        }
        if fall_back_to_harvest {
            let harvested: Vec<String> = harvested.into_iter().collect();
            if !harvested.is_empty() {
                sources.push(MapSource::Harvest);
            }
            for name in harvested {
                // Covered, but NOT ranked: a blind byte scan has no order of
                // its own, and inventing one (the set is sorted, so it would
                // read as "lowest id first") picks `00002` over the `00102`
                // MakeMKV keeps. Unranked names fall back to the highest-name
                // rule, which is also what reproduces MY_OWN_PRIVATE_IDAHO.
                names.insert(name);
            }
        }
        if names.is_empty() {
            SegmentMap::Absent
        } else {
            SegmentMap::Covers { names, order, sources }
        }
    }

    /// The sources that contributed names, in precedence order.
    pub fn sources(&self) -> Vec<MapSource> {
        match self {
            SegmentMap::Absent => Vec::new(),
            SegmentMap::Covers { sources, .. } => sources.clone(),
        }
    }

    /// How many playlists the map answers for.
    pub fn covered(&self) -> usize {
        match self {
            SegmentMap::Absent => 0,
            SegmentMap::Covers { names, .. } => names.len(),
        }
    }

    /// The provenance as the machine-readable token the JSON uses.
    pub fn source_label(&self) -> String {
        let sources = self.sources();
        if sources.is_empty() {
            "none".into()
        } else {
            sources.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("+")
        }
    }

    fn covers(&self, playlist: &str) -> bool {
        match self {
            SegmentMap::Absent => false,
            SegmentMap::Covers { names, .. } => names.contains(playlist),
        }
    }

    /// Position of `playlist` in the order the map's sources named it, if the
    /// map names it at all. Lower is earlier; [`None`] means "not in the map".
    fn rank(&self, playlist: &str) -> Option<usize> {
        match self {
            SegmentMap::Absent => None,
            SegmentMap::Covers { order, .. } => order.iter().position(|n| n == playlist),
        }
    }

    /// What this map is, in one clause, for the line a command prints about the
    /// evidence it used. Public because the caller that chose the map is the one
    /// that has to account for it.
    pub fn explain(&self) -> String {
        match self {
            SegmentMap::Absent => "no segment map".into(),
            SegmentMap::Covers { names, .. } => {
                format!("a segment map covering {} playlist(s)", names.len())
            }
        }
    }
}

/// A stable-in-process digest of one PlayItem's **STN table**.
///
/// MakeMKV compares two titles segment by segment, and ALIEN's capture proves
/// the stream table is part of that comparison: `00800.mpls` and `00802.mpls`
/// have the same 31 clips over the same spans and differ only in their streams
/// (42 per segment vs 14), and both are listed. Their byte-identical twins
/// `00850`/`00852` are skipped. A 64-bit digest keeps the dedup key compact;
/// equality of real STN tables is what matters, and a collision would require
/// two different stream tables to hash alike.
fn stn_digest(item: &PlayItem) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    item.streams.len().hash(&mut hasher);
    for stream in &item.streams {
        stream_kind_rank(stream.kind).hash(&mut hasher);
        stream.pid.hash(&mut hasher);
        stream.coding.hash(&mut hasher);
        stream.codec.hash(&mut hasher);
        stream.resolution.hash(&mut hasher);
        stream.frame_rate.hash(&mut hasher);
        stream.aspect.hash(&mut hasher);
        stream.language.hash(&mut hasher);
    }
    hasher.finish()
}

fn stream_kind_rank(kind: StreamKind) -> u8 {
    match kind {
        StreamKind::Video => 0,
        StreamKind::Audio => 1,
        StreamKind::Subtitle => 2,
        StreamKind::Menu => 3,
        StreamKind::SecondaryAudio => 4,
        StreamKind::SecondaryVideo => 5,
    }
}

/// True when every PlayItem carries the same STN table.
///
/// MakeMKV splits a playlist into title candidates exactly where this stops
/// being true (`FUN_006dbc00`, which compares each PlayItem's stream vector and
/// marks the boundary). A feature whose segments all carry the same table is
/// one continuous title, not an assembly of smaller ones.
fn same_streams(m: &Mpls) -> bool {
    let Some(first) = m.items.first() else {
        return true;
    };
    m.items[1..]
        .iter()
        .all(|item| item.streams == first.streams)
}

/// Choose the titles.
///
/// `playlists` is every `.mpls` on the disc by file name, `clips` every `.clpi`
/// by stem (`"00274"`), and `map` the segment map when one is known. Pass
/// [`SegmentMap::Absent`] when there is none — that is the honest answer, and it
/// is what reproduces the reference disc.
///
/// Missing CLIPINF is not fatal: a clip whose `.clpi` was not supplied is
/// treated as main-path, because refusing to offer a stream the disc plainly
/// carries is a worse failure than offering one extra.
pub fn select(
    playlists: &BTreeMap<String, Mpls>,
    clips: &BTreeMap<String, Clpi>,
    map: &SegmentMap,
) -> Selection {
    let mut out = Selection {
        decided_with: map.explain(),
        segment_map: SegmentMapReport {
            source: map.source_label(),
            sources: map.sources(),
            covers: map.covered(),
            playlists: playlists.len(),
        },
        ..Default::default()
    };

    // -- 1. Identical playlists collapse to one -----------------------------
    //
    // Keyed on the CONTENT: the clip and span of every PlayItem **and its STN
    // table**. The stream table had to join the key because ALIEN proves it is
    // part of MakeMKV's comparison: `00800.mpls` and `00802.mpls` play the same
    // 31 clips over the same spans, differ only in their stream tables (42 vs
    // 14 per segment), and MakeMKV lists BOTH. Their byte-identical twins
    // `00850`/`00852` are skipped, and `00103` (which differs from `00600`/
    // `00601` only in a user-operation mask, not in content) still collapses
    // with them, so the key is content, not file bytes.
    //
    // Which one survives is not "highest numbered". ALIEN's capture keeps
    // `00102` over `00002`, `00103` over `00600`/`00601`, and `00800`–`00803`
    // over their `0085x` twins. `FUN_006df860` logs "Title X is equal to title
    // Y and was skipped": the first title added wins, and MakeMKV walks
    // playlists in its scan order. That order is the order the disc's own
    // navigation names them (see `mobj::MovieObjects::playlist_order`), which
    // the segment map carries. With no map, fall back to the highest name --
    // the choice that reproduces MY_OWN_PRIVATE_IDAHO.
    let mut by_content: BTreeMap<Vec<(String, u32, u32, u64)>, Vec<String>> = BTreeMap::new();
    for (name, m) in playlists {
        if m.items.is_empty() {
            out.dropped.push(Dropped {
                name: name.clone(),
                reason: DropReason::Empty,
                detail: "no playable items".into(),
            });
            continue;
        }
        let key: Vec<(String, u32, u32, u64)> = m
            .items
            .iter()
            .map(|i| (i.clip.clone(), i.in_time, i.out_time, stn_digest(i)))
            .collect();
        by_content.entry(key).or_default().push(name.clone());
    }

    let mut survivors: BTreeSet<String> = BTreeSet::new();
    for members in by_content.values() {
        let kept = members
            .iter()
            .filter_map(|name| map.rank(name).map(|rank| (rank, name)))
            .min()
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| {
                members
                    .iter()
                    .max()
                    .cloned()
                    .expect("a content group is never empty")
            });
        for name in members {
            if *name != kept {
                out.dropped.push(Dropped {
                    name: name.clone(),
                    reason: DropReason::Duplicate,
                    detail: format!("same segments and streams as {kept}"),
                });
            }
        }
        survivors.insert(kept);
    }

    // -- 2. The four-condition demotion, straight from FUN_006dec40 ---------
    let mut authored: Vec<(String, &Mpls)> = Vec::new();
    let mut wrapped: BTreeSet<String> = BTreeSet::new();

    for name in &survivors {
        let m = &playlists[name];
        // Condition 1: one segment. A playlist that stitches fragments is a
        // title in its own right, and there is no single clip to demote it to.
        let one_segment = m.items.len() == 1;
        // Condition 2: fewer than two RAW mark records. `m.chapters()` is a
        // DISPLAY count -- it drops sub-second tails and de-duplicates
        // positions -- and using it here demoted 63 ALIEN playlists that the
        // disc marks twice and MakeMKV lists. The binary's `(marks_end -
        // marks_begin) >> 3` counts the 8-byte records themselves.
        let marks = m.marks.len();
        // Condition 3: the segment map does not answer for it.
        let mapped = map.covers(name);
        // Condition 4: the segment starts at the top of the clip. Checked
        // against the clip's own STC presentation start when the CLIPINF is at
        // hand; a clip we were not given cannot contradict it.
        let at_start = m.items.first().is_none_or(|item| {
            clips.get(&item.clip).is_none_or(|c| {
                c.atc_sequences
                    .iter()
                    .flat_map(|a| a.stc.iter())
                    .all(|stc| item.in_time <= stc.presentation_start)
            })
        });

        if one_segment && marks < AUTHORED_MARKS && !mapped && at_start {
            out.dropped.push(Dropped {
                name: name.clone(),
                reason: DropReason::Wrapper,
                detail: format!(
                    "one segment, {marks} mark record(s), at the clip's start, not in the \
                     segment map -- its stream is offered instead"
                ),
            });
            wrapped.extend(m.clips());
        } else {
            authored.push((name.clone(), m));
        }
    }

    // -- 3. Segment assemblies collapse into the titles they replay ---------
    //
    // MakeMKV adds a multi-segment playlist ONE SEGMENT AT A TIME: the
    // `FUN_006dec40` loop formats `%05u.mpls`, then `%05u.mpls(%u)` for every
    // entry of the playlist's PlayItem vector, and `FUN_006df860` compares each
    // candidate against the titles already added. ALIEN's own log is explicit:
    // `00854.mpls` is equal to `00734.mpls`, `00854.mpls(1)` is equal to
    // `00876.mpls`, so the playlist is skipped; `00855`..`00869` go the same
    // way. `FUN_006dbc00` only splits where consecutive PlayItems STOP sharing
    // an STN table; a feature whose 31 segments all carry the same stream
    // table is one title (`00800`..`00803`), while an assembly of different
    // extras is a sequence of one-segment titles.
    //
    // So a multi-segment playlist whose STN changes between segments, and every
    // segment of which is already a title of its own, is a duplicate. Measured
    // on ALIEN this drops exactly `00854`..`00869` and nothing MakeMKV lists:
    // the fully covered `00000`, `00001` and `00099` keep one STN throughout.
    let mut coverers: Vec<(String, u32, u32)> = authored
        .iter()
        .filter(|(_, m)| m.items.len() == 1)
        .map(|(_, m)| {
            let item = &m.items[0];
            (item.clip.clone(), item.in_time, item.out_time)
        })
        .collect();
    // A wrapper demoted in step 2 becomes a CLIP title, which is also a
    // one-segment title these assemblies can replay. A clip covers its stream
    // whole; a non-main-path clip is never offered, so it cannot cover.
    for clip in &wrapped {
        if clips.get(clip).is_none_or(|c| c.application_type == 1) {
            coverers.push((clip.clone(), 0, u32::MAX));
        }
    }
    authored.retain(|(name, m)| {
        if m.items.len() < 2 || same_streams(m) {
            return true;
        }
        let covered = m.items.iter().all(|item| {
            coverers.iter().any(|(clip, in_time, out_time)| {
                *clip == item.clip && item.in_time >= *in_time && item.out_time <= *out_time
            })
        });
        if !covered {
            return true;
        }
        out.dropped.push(Dropped {
            name: name.clone(),
            reason: DropReason::Duplicate,
            detail: "every segment is already a title of its own".into(),
        });
        false
    });

    // -- 4. Order: authored playlists, simplest first, then the loose clips --
    //
    // Inferred from the capture: MakeMKV lists the single-clip playlists in name
    // order, then the multi-clip one, then every clip in name order. Recorded as
    // an observation from ONE disc rather than a law.
    authored.sort_by(|a, b| {
        let clips = a.1.clips().len().cmp(&b.1.clips().len());
        clips.then_with(|| a.0.cmp(&b.0))
    });
    for (name, m) in authored {
        let seconds = m.unique_seconds();
        let chapters = m.chapters();
        out.titles.push(Title {
            source: Source::Playlist(name),
            seconds,
            duration: hms(seconds),
            chapters,
            clips: m.clips(),
            why: format!("{chapters} chapter mark(s): authored to be watched"),
            detail: None,
        });
    }
    // NOTE: a clip is offered whenever a WRAPPER references it, even if an
    // authored playlist uses it too. Clips `00295` and `00304` are played by
    // `00021.mpls` (the menu loop, kept as a title) AND wrapped by `00023` and
    // `00022`; MakeMKV reports the playlist and both clips. Suppressing a clip
    // because some playlist already covers it produced 17 titles instead of 19,
    // which is how this was found.
    for clip in &wrapped {
        // `if (*(int *)(clip + 0x64) == 1)` -- only a main-path clip is ever
        // offered. This is what omits `00235` (application_type 2), the disc's
        // first-playback stream, without any special case for first playback.
        if let Some(c) = clips.get(clip) {
            if c.application_type != 1 {
                out.dropped.push(Dropped {
                    name: format!("{clip}.m2ts"),
                    reason: DropReason::NotMainPath,
                    detail: format!("application_type {}", c.application_type),
                });
                continue;
            }
        }
        // A wrapper's own length IS the clip's length here: it wraps one clip
        // whole, which is what made it a wrapper.
        let seconds = playlists
            .values()
            .filter(|m| m.clips() == vec![clip.clone()])
            .map(Mpls::unique_seconds)
            .fold(0.0, f64::max);
        out.titles.push(Title {
            source: Source::Clip(format!("{clip}.m2ts")),
            seconds,
            duration: hms(seconds),
            chapters: 0,
            clips: vec![clip.clone()],
            why: "only a wrapper playlist referenced it, so the stream is the title".into(),
            detail: None,
        });
    }
    // -- 4. Longest first, across playlists AND clips alike ----------------
    //
    // Step 3 above orders the authored playlists the way MakeMKV was observed
    // to (simplest first, then by name) and then appends the loose clips by
    // name. Its own comment calls that "an observation from ONE disc rather
    // than a law", and as a LISTING it reads badly: on ALIEN the 2:30 intro
    // came first and the 1:56 feature was third, with thirty clips after it in
    // filename order. Someone scanning for the film has to read the whole list.
    //
    // Asked directly: *"can yo order them by legth"*. So the final order is by
    // duration, descending, with the disc's own name as the tie-break so it is
    // stable between runs.
    //
    // This is safe to change precisely because both `titles` and `rip` number
    // from THIS list: the numbering stays consistent between the two commands,
    // which is the property that matters. A number written down before this
    // change no longer means the same title, which is why it is a change worth
    // stating rather than slipping in.
    out.titles.sort_by(|a, b| {
        b.seconds
            .partial_cmp(&a.seconds)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.source.name().cmp(b.source.name()))
    });
    out
}
