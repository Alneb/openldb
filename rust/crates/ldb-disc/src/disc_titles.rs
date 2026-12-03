//! The disc's own title table joined to what each title plays, the feature
//! choice, and per-title detail.

use ldb_udf::{SectorSource, UdfVolume};
use serde::Serialize;

use crate::*;

/// Every playlist on the disc, summarised as a title, **longest first**.
///
/// # How this defeats playlist obfuscation
///
/// Not by a filename rule and not by file size -- both are what the obfuscation
/// attacks. By reading each playlist's PlayItems and summing their IN/OUT times,
/// which is the only statement of what a title actually plays. A disc can add a
/// hundred decoy playlists and stitch the feature out of 401 fragments; it
/// cannot make a 66-second decoy claim 104 minutes without actually containing
/// them.
///
/// Playlists that reference the SAME clips in the same order are grouped: that
/// is the other half of the trick, where a dozen playlists are near-duplicates
/// of one another so no single one looks special.
pub fn survey_titles<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    notes: &mut Vec<String>,
) -> Vec<crate::mpls::Title> {
    let mut out = Vec::new();
    for name in list_names(vol, "/BDMV/PLAYLIST", notes) {
        if !name.to_uppercase().ends_with(".MPLS") {
            continue;
        }
        let Ok(data) = read_file(vol, &format!("/BDMV/PLAYLIST/{name}")) else {
            continue;
        };
        let Some(m) = crate::mpls::parse(&data) else {
            continue;
        };
        out.push(crate::mpls::summarise(&name, &m));
    }
    // Longest first: the feature is the thing that plays longest, and that is
    // true whether or not the disc wants it to be findable.
    // By DISTINCT content, not by total play time: a padded decoy sorts to the
    // top on total time, which is the whole point of padding it.
    out.sort_by(|a, b| {
        b.unique_seconds
            .partial_cmp(&a.unique_seconds)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

/// The playlist most likely to BE the film, and why.
///
/// Prefers a `Feature` (few fragments) over a `Segmented` one of similar length:
/// when a disc offers both a clean playlist and a 401-fragment version of the
/// same runtime, the clean one is the one to rip. Among equals, longest wins.
pub fn pick_feature(titles: &[crate::mpls::Title]) -> Option<&crate::mpls::Title> {
    pick_feature_among(titles, None)
}

/// The feature, preferring playlists the disc's own code actually reaches.
///
/// # Why a BD-J scan outranks every heuristic here
///
/// Everything below this line is guesswork about a disc that is actively trying
/// to mislead it. Decoy playlists exist for exactly one purpose: to be longer,
/// or to look cleaner, than the film, so that "pick the longest" picks wrong.
/// `pick_feature`'s padding and shape rules are counter-measures, and they are
/// still guesses — a disc author who knows them can beat them.
///
/// **The disc's own code cannot lie about this**, because it has to really play
/// the film. `titles --resolve` runs that code in a JVM and records which
/// playlists it selects; `reachable` is that set. Restricted to it, the whole
/// class of decoys disappears: an obfuscating playlist the navigation never
/// selects is simply not a candidate.
///
/// The scan is **not** used as "the first thing BD-J played is the feature".
/// A disc's code selects menu backgrounds and warning clips too, and on ALIEN
/// the top menu Xlet selects `00003.mpls` — a menu, not the film. So the rule
/// is: *among the titles the disc really reaches, pick the feature the usual
/// way.* Reachability removes the decoys; length and shape still choose the
/// film from what is left.
///
/// Falls back to the unrestricted set when the scan reaches nothing that looks
/// like a title — a scan that answered poorly must not leave a disc with no
/// feature at all. That includes a scan that reaches ONLY short menus: on
/// ALIEN the remembered run reaches `00001.mpls` (padded) and `00003.mpls`
/// (7.4 s, the top menu), and treating that as the answer named a 7-second menu
/// as the feature while the disc's 1:56:37 film (`00800.mpls`) sat unlisted.
/// Reachability narrows the candidates; it does not get to outvote a
/// feature-length title with a menu loop.
pub fn pick_feature_among<'a>(
    titles: &'a [crate::mpls::Title],
    reachable: Option<&std::collections::BTreeSet<String>>,
) -> Option<&'a crate::mpls::Title> {
    use crate::mpls::TitleShape;
    // Padded playlists are excluded outright: they are long by construction and
    // would win any length comparison, which is what they exist to do.
    let real =
        |t: &&crate::mpls::Title| t.shape != TitleShape::Padded && t.shape != TitleShape::Empty;

    // The disc's own answer first, when there is one and it is not empty.
    if let Some(played) = reachable {
        let reached: Vec<&crate::mpls::Title> = titles
            .iter()
            .filter(|t| played.contains(&t.playlist))
            .filter(real)
            .collect();
        if let Some(best) = best_of(&reached) {
            // A reachable set of ONLY menus is not an answer to "which
            // playlist is the film": the disc's code has to select menus to
            // show one, and on ALIEN that is all a scan ever sees. The
            // unrestricted set is then the better authority, and it contains
            // the feature the menu is a menu OF.
            if best.shape != TitleShape::Short {
                return Some(best);
            }
        }
    }
    let all: Vec<&crate::mpls::Title> = titles.iter().filter(real).collect();
    best_of(&all)
}

/// Longest by DISTINCT content, preferring a clean playlist to a fragmented one
/// of similar length.
fn best_of<'a>(titles: &[&'a crate::mpls::Title]) -> Option<&'a crate::mpls::Title> {
    use crate::mpls::TitleShape;
    let longest = longest_by_seconds(titles.iter().copied())?.unique_seconds;
    if longest <= 0.0 {
        return None;
    }
    // "Similar length" = within 5% of the longest, so a clean playlist is not
    // passed over for a segmented one that happens to be a few seconds longer.
    let near = |t: &&&crate::mpls::Title| t.unique_seconds >= longest * 0.95;
    titles
        .iter()
        .filter(|t| near(t) && t.shape == TitleShape::Feature)
        .chain(titles.iter().filter(near))
        .next()
        .copied()
}

/// The longest of some playlists by DISTINCT content -- the one measurement
/// every "which playlist is the feature" question is answered with, written
/// once so the call sites cannot drift on the comparison.
fn longest_by_seconds<'a, I>(candidates: I) -> Option<&'a crate::mpls::Title>
where
    I: Iterator<Item = &'a crate::mpls::Title>,
{
    candidates.max_by(|a, b| {
        a.unique_seconds
            .partial_cmp(&b.unique_seconds)
            .unwrap_or(std::cmp::Ordering::Equal)
    })
}

/// The longest of the playlists a title NAMES, looked up in the survey.
///
/// A title's length is its LONGEST named playlist, measured by distinct
/// content -- the same measurement that defeats a padded decoy. `None` when
/// the title names none, or when none of them parsed.
fn main_playlist_of<'n, 'p, I>(
    names: I,
    playlists: &'p [crate::mpls::Title],
) -> Option<&'p crate::mpls::Title>
where
    I: IntoIterator<Item = &'n String>,
{
    longest_by_seconds(
        names
            .into_iter()
            .filter_map(|n| playlists.iter().find(|t| &t.playlist == n)),
    )
}

// ---------------------------------------------------------------------------
// The disc's OWN title table, joined to what each title plays
// ---------------------------------------------------------------------------

/// How a title's playlist was established — and every variant carries the
/// evidence for it.
///
/// # Why an enum and not an `Option<Vec<String>>`
///
/// "This title plays nothing", "this title plays something I cannot name
/// without running Java", and "this title's own program names these playlists"
/// are three different facts that an empty list collapses into one. A ripper
/// that treats the second as the first silently drops the feature. Making them
/// separate variants means a caller has to decide what to do about each, and
/// `explain()` is not optional, so no route can reach a report unexplained.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "route")]
pub enum TitleRoute {
    /// HDMV: the navigation program names its playlists as literal operands.
    /// `via` is every movie object visited, the entry object first.
    HdmvStatic { via: Vec<u32> },
    /// HDMV: the program plays a playlist whose id comes from a register.
    /// Only executing the program can say which.
    HdmvRuntime { via: Vec<u32> },
    /// HDMV: the program plays nothing itself and hands control to these titles.
    /// `chain` says where following them ends up, which is usually the answer a
    /// person wanted.
    HdmvHandsOver {
        titles: Vec<u32>,
        via: Vec<u32>,
        chain: Vec<String>,
    },
    /// HDMV: it hands over to a title, and the playlists below were taken from
    /// where that chain ends.
    HdmvViaTitle { chain: Vec<String> },
    /// HDMV: it jumps to a title whose number is computed at run time.
    HdmvRuntimeTitle { via: Vec<u32> },
    /// HDMV: the program neither plays nor transfers control anywhere this
    /// reader can follow. On a disc with decoy titles this is what a decoy
    /// looks like, and calling it "plays nothing" is the accurate reading.
    HdmvInert { object: u32, commands: usize },
    /// HDMV: the object named by the index is not in `MovieObject.bdmv`.
    HdmvMissing { object: u32 },
    /// BD-J: the object names the playlists its application may play.
    BdjAccessible { object: String },
    /// BD-J: the object sets `access_to_all`, which names nothing. This is the
    /// case MakeMKV runs a JVM for.
    BdjAccessToAll { object: String },
    /// BD-J: the `.bdjo` could not be read or parsed.
    BdjMissing { object: String, why: String },
    /// The index entry's object type is one this project does not model.
    UnknownObject { reference: String },
}

impl TitleRoute {
    /// A sentence stating what is known and how — mandatory, because a route
    /// printed without its justification is indistinguishable from a guess.
    /// The terminal column: a few words, not a sentence.
    ///
    /// Thirteen titles on a BD-J disc produced thirteen copies of one 120-column
    /// sentence, which is scrolling rather than information. The sentence is
    /// still there -- [`TitleRoute::explain`], printed under `-v` and always in
    /// `--json` -- but the default view is a tag you can scan down.
    pub fn short(&self) -> String {
        match self {
            TitleRoute::HdmvStatic { .. } => "hdmv".into(),
            TitleRoute::HdmvRuntime { .. } => "hdmv, runtime playlist".into(),
            TitleRoute::HdmvHandsOver { titles, .. } => format!(
                "hdmv -> title {}",
                titles
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            TitleRoute::HdmvViaTitle { .. } => "hdmv, via title jump".into(),
            TitleRoute::HdmvRuntimeTitle { .. } => "hdmv, runtime title".into(),
            TitleRoute::HdmvInert { .. } => "hdmv, dead end".into(),
            TitleRoute::HdmvMissing { .. } => "hdmv, object missing".into(),
            TitleRoute::BdjAccessible { .. } => "bd-j".into(),
            TitleRoute::BdjAccessToAll { .. } => "bd-j, access_to_all".into(),
            TitleRoute::BdjMissing { .. } => "bd-j, object missing".into(),
            TitleRoute::UnknownObject { .. } => "unknown object".into(),
        }
    }

    pub fn explain(&self) -> String {
        match self {
            TitleRoute::HdmvStatic { via } => format!(
                "HDMV navigation commands name the playlist(s) outright (object{} {})",
                if via.len() == 1 { "" } else { "s" },
                via.iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" -> ")
            ),
            TitleRoute::HdmvRuntime { via } => format!(
                "HDMV object {} plays a playlist whose id is held in a register -- \
                 not knowable without executing the program",
                via.first().copied().unwrap_or_default()
            ),
            TitleRoute::HdmvHandsOver { titles, via, chain } => format!(
                "HDMV object {} plays nothing itself; it hands over to title(s) {}{}",
                via.first().copied().unwrap_or_default(),
                titles
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                if chain.is_empty() {
                    String::new()
                } else {
                    format!(" -- following that: {}", chain.join(" -> "))
                }
            ),
            TitleRoute::HdmvViaTitle { chain } => {
                format!(
                    "resolved by following the disc's own title jumps: {}",
                    chain.join(" -> ")
                )
            }
            TitleRoute::HdmvRuntimeTitle { via } => format!(
                "HDMV object {} jumps to a title whose number is computed at run time, so the \
                 chain continues somewhere no static reading can follow",
                via.first().copied().unwrap_or_default()
            ),
            TitleRoute::HdmvInert { object, commands } => format!(
                "HDMV object {object} runs {commands} command(s) and neither plays a playlist \
                 nor transfers control anywhere -- nothing is reachable from this title"
            ),
            TitleRoute::HdmvMissing { object } => {
                format!("the index names MovieObject #{object}, which the file does not contain")
            }
            TitleRoute::BdjAccessible { object } => {
                format!("{object}.bdjo lists the playlists its application may play")
            }
            TitleRoute::BdjAccessToAll { object } => format!(
                "{object}.bdjo sets access_to_all: the disc grants its Java application every \
                 playlist, so no static reading can name what this title plays"
            ),
            TitleRoute::BdjMissing { object, why } => {
                format!("{object}.bdjo could not be read: {why}")
            }
            TitleRoute::UnknownObject { reference } => {
                format!(
                    "the index entry names {reference}, an object kind this parser does not model"
                )
            }
        }
    }
    /// True when the answer is complete without running any of the disc's code.
    pub fn is_static(&self) -> bool {
        matches!(
            self,
            TitleRoute::HdmvStatic { .. }
                | TitleRoute::BdjAccessible { .. }
                | TitleRoute::HdmvViaTitle { .. }
        )
    }
}

/// One title as the DISC declares it, joined to what it plays.
#[derive(Clone, Debug, Serialize)]
pub struct DiscTitle {
    /// `title 3`, `top_menu`, `first_playback`.
    pub slot: String,
    /// The object the index binds, rendered: `MovieObject #0`, `00001.bdjo`.
    pub object: String,
    pub kind: crate::index::ObjectKind,
    pub playback_type: u8,
    pub access_type: u8,
    /// The playlist files this title plays, as far as the disc states them.
    pub playlists: Vec<String>,
    /// What the disc's own CODE selected for this title when it was run.
    ///
    /// Kept SEPARATE from `playlists` rather than folded into it, because the
    /// two are different kinds of evidence: one is what the disc *states* in
    /// its filesystem, the other is what it *did* when a JVM executed it. A
    /// report that blends them cannot say which kind a row rests on, and on an
    /// obfuscated disc that distinction is the whole finding.
    ///
    /// Empty when the disc was never run, and empty when running it selected
    /// nothing -- which are different facts, distinguished by whether a scan
    /// was applied at all rather than by this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ran: Vec<String>,
    pub route: TitleRoute,
    /// The longest playlist among `playlists`, and its distinct-content length.
    /// `None` when the title names none, or when none of them parsed.
    pub main_playlist: Option<String>,
    pub seconds: f64,
    pub duration: String,
}

/// The disc's title table, its playlists, and the join between them.
#[derive(Clone, Debug, Serialize)]
pub struct DiscTitles {
    /// `index.bdmv`, as the disc wrote it.
    pub index: crate::index::Index,
    /// One row per index slot, in the disc's own order.
    pub titles: Vec<DiscTitle>,
    /// Every playlist on the disc, longest distinct content first.
    pub playlists: Vec<crate::mpls::Title>,
    /// The playlist a ripper should take as the feature, and why.
    pub feature: Option<String>,
    pub feature_reason: String,
    /// Playlists no title reaches. On an obfuscated disc this is where the
    /// decoys are, and naming them is more useful than hiding them.
    pub unreferenced: Vec<String>,
    /// HDMV objects that PLAY something but that no index entry names.
    ///
    /// MEASURED on MY_OWN_PRIVATE_IDAHO: object 3 plays all 22 of the disc's
    /// playlists and no title points at it, while the six titles that do point
    /// somewhere point at an object that plays nothing. That inversion IS the
    /// obfuscation, and a report that omits it hides the disc's real player.
    pub orphan_objects: Vec<OrphanObject>,
    pub notes: Vec<String>,
}

impl DiscTitles {
    /// How many titles the disc declares (its own count, not our playlist count).
    pub fn declared(&self) -> usize {
        self.index.titles.len()
    }
    /// Titles whose playlists could NOT be named statically. On a disc where
    /// this is non-empty, a complete answer needs the disc's own code run —
    /// which is precisely what MakeMKV's BD-J sandbox does.
    pub fn unresolved(&self) -> Vec<&DiscTitle> {
        self.titles
            .iter()
            .filter(|t| !t.route.is_static())
            .collect()
    }

    /// Fold in what the disc's own code chose when it was RUN.
    ///
    /// `plays` is `(title number, playlists)` in the numbering the BD-J
    /// runtime uses, which is the numbering `index.bdmv` uses: `0` is the top
    /// menu, `65535` first playback, and `1..n` the ordinary titles. Returns
    /// how many rows it filled in.
    ///
    /// # Why this only ever ADDS
    ///
    /// A statically resolved title already has the answer from the disc's own
    /// tables, and those tables are not a guess. If a run disagrees with them
    /// the interesting thing is the disagreement, not a silent overwrite -- so
    /// the run's answer lands in [`DiscTitle::ran`] either way, and
    /// `playlists` is never touched.
    pub fn apply_bdj(&mut self, plays: &[(i32, Vec<String>)]) -> usize {
        let mut filled = 0;
        for (number, chose) in plays {
            if chose.is_empty() {
                continue;
            }
            let want = slot_name(*number);
            if let Some(row) = self.titles.iter_mut().find(|t| t.slot == want) {
                row.ran = chose.clone();
                filled += 1;
            }
        }
        filled
    }
}

/// The index slot a BD-J title number names.
///
/// The two magic numbers are the BD specification's own: title 0 is the top
/// menu and 65535 is first playback. They are written here once so the CLI and
/// the merge cannot drift on what `0` means.
pub fn slot_name(number: i32) -> String {
    match number {
        0 => "top_menu".into(),
        65535 => "first_playback".into(),
        n => format!("title {n}"),
    }
}

/// An HDMV program that plays playlists but that no title reaches.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OrphanObject {
    pub object: u32,
    pub commands: usize,
    pub playlists: Vec<String>,
}

/// Read the disc's title table and resolve what each title plays.
///
/// Filesystem-only and key-free: `index.bdmv`, `MovieObject.bdmv`, the `.bdjo`
/// objects and the `.mpls` playlists are all plaintext even on an AACS disc, so
/// this runs before any key work.
/// The same survey, told which playlists the disc's own code actually reaches.
///
/// `reachable` is the set a `titles --resolve` run recorded. It matters for
/// exactly one decision — WHICH PLAYLIST IS THE FEATURE — and it matters most
/// on the discs where the static answer is weakest.
///
/// # The hole this closes
///
/// The feature is normally the longest playlist that a title in `index.bdmv`
/// **statically** names. On a BD-J disc there are no such names: the titles are
/// Java programs and they choose their playlists at runtime. So the survey fell
/// through to "the longest playlist on the disc", and said so in its own reason
/// string — *"a measurement, not the disc's own answer"*.
///
/// That is precisely the measurement a decoy playlist is authored to beat. The
/// disc's own code cannot be fooled the same way, because it has to really play
/// the film; when a scan exists, its reachable set is therefore a better
/// authority than any length heuristic, and it is consulted FIRST here.
///
/// It does **not** reorder anything: the numbering every command prints stays
/// the static one, so a number read in `titles` still rips the same title.
pub fn survey_disc_titles_with<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    reachable: Option<&std::collections::BTreeSet<String>>,
) -> DiscTitles {
    let mut notes = Vec::new();
    let playlists = survey_titles(vol, &mut notes);

    let index = match read_file(vol, "/BDMV/index.bdmv") {
        Ok(b) => crate::index::parse(&b).unwrap_or_else(|| {
            notes.push("/BDMV/index.bdmv does not carry the INDX magic".into());
            crate::index::Index::default()
        }),
        Err(e) => {
            notes.push(format!("/BDMV/index.bdmv could not be read: {e}"));
            crate::index::Index::default()
        }
    };
    // The movie objects are read once, not per title: seven titles on the
    // measured disc name the same two objects.
    let mobj = match read_file(vol, "/BDMV/MovieObject.bdmv") {
        Ok(b) => crate::mobj::parse(&b).or_else(|| {
            notes.push("/BDMV/MovieObject.bdmv does not carry the MOBJ magic".into());
            None
        }),
        Err(e) => {
            // Only worth saying when the index actually names an HDMV object.
            notes.push(format!("/BDMV/MovieObject.bdmv could not be read: {e}"));
            None
        }
    };

    let mut titles = Vec::new();
    for e in index.entries() {
        let (playlists_named, route) = match &e.object {
            crate::index::ObjectRef::MovieObject(id) => match &mobj {
                None => (
                    Vec::new(),
                    TitleRoute::HdmvMissing {
                        object: u32::from(*id),
                    },
                ),
                Some(m) => {
                    let r = m.resolve(*id);
                    let files = r.playlist_files();
                    if m.get(*id).is_none() {
                        (
                            files,
                            TitleRoute::HdmvMissing {
                                object: u32::from(*id),
                            },
                        )
                    } else if !files.is_empty() {
                        (files, TitleRoute::HdmvStatic { via: r.via.clone() })
                    } else if r.runtime_chosen {
                        (files, TitleRoute::HdmvRuntime { via: r.via.clone() })
                    } else if !r.titles.is_empty() {
                        (
                            files,
                            TitleRoute::HdmvHandsOver {
                                titles: r.titles.clone(),
                                via: r.via.clone(),
                                chain: Vec::new(),
                            },
                        )
                    } else if r.runtime_chosen_title {
                        (files, TitleRoute::HdmvRuntimeTitle { via: r.via.clone() })
                    } else {
                        (
                            files,
                            TitleRoute::HdmvInert {
                                object: u32::from(*id),
                                commands: m.get(*id).map(|o| o.commands.len()).unwrap_or(0),
                            },
                        )
                    }
                }
            },
            crate::index::ObjectRef::Bdjo(name) => {
                // One definition of the /BDMV/BDJO path -- the index entry's
                // own ([`crate::index::IndexEntry::bdjo_path`]), the same
                // string the original's walk (FUN_006e2600) builds.
                let path = e.bdjo_path().expect("matched a Bdjo object reference");
                match read_file(vol, &path) {
                    Err(e2) => (
                        Vec::new(),
                        TitleRoute::BdjMissing {
                            object: name.clone(),
                            why: e2.to_string(),
                        },
                    ),
                    Ok(b) => match crate::bdjo::parse(&b) {
                        None => (
                            Vec::new(),
                            TitleRoute::BdjMissing {
                                object: name.clone(),
                                why: "no BDJO magic".into(),
                            },
                        ),
                        Some(o) => {
                            let files: Vec<String> = o
                                .accessible
                                .playlists
                                .iter()
                                .map(|p| format!("{p}.mpls"))
                                .collect();
                            if !files.is_empty() {
                                (
                                    files,
                                    TitleRoute::BdjAccessible {
                                        object: name.clone(),
                                    },
                                )
                            } else if o.accessible.all {
                                (
                                    files,
                                    TitleRoute::BdjAccessToAll {
                                        object: name.clone(),
                                    },
                                )
                            } else {
                                (
                                    files,
                                    TitleRoute::BdjMissing {
                                        object: name.clone(),
                                        why: "it names no playlists and does not set access_to_all"
                                            .into(),
                                    },
                                )
                            }
                        }
                    },
                }
            }
            crate::index::ObjectRef::Unknown(hex) => (
                Vec::new(),
                TitleRoute::UnknownObject {
                    reference: hex.clone(),
                },
            ),
        };

        let main = main_playlist_of(&playlists_named, &playlists);
        titles.push(DiscTitle {
            slot: e.slot.clone(),
            object: e.object.describe(),
            kind: e.kind,
            playback_type: e.playback_type,
            access_type: e.access_type,
            playlists: playlists_named,
            ran: Vec::new(),
            route,
            main_playlist: main.map(|t| t.playlist.clone()),
            seconds: main.map(|t| t.unique_seconds).unwrap_or(0.0),
            duration: main
                .map(|t| t.unique_duration.clone())
                .unwrap_or_else(|| "--:--:--".into()),
        });
    }

    follow_title_jumps(&mut titles, index.titles.len(), &playlists);

    let referenced: std::collections::BTreeSet<&String> =
        titles.iter().flat_map(|t| t.playlists.iter()).collect();
    let (feature, feature_reason) = choose_feature(&referenced, &playlists, reachable);
    let unreferenced = playlists
        .iter()
        .filter(|p| !referenced.contains(&p.playlist))
        .map(|p| p.playlist.clone())
        .collect();

    let orphans = orphan_objects_of(mobj.as_ref(), &index);

    DiscTitles {
        index,
        titles,
        playlists,
        feature,
        feature_reason,
        unreferenced,
        orphan_objects: orphans,
        notes,
    }
}

/// Follow the disc's own title jumps.
///
/// A title whose object only says "go to title 4" is answered by title 4.
/// MEASURED: title 11 of MY_OWN_PRIVATE_IDAHO is exactly this, and its target
/// is a BD-J title -- so the chain ends in Java rather than in a playlist,
/// which is a finding and not a failure. Bounded by a visited set, because a
/// pair of titles that jump to each other is legal.
///
/// `declared` is how many titles `index.bdmv` declares; the fixed slots come
/// first in `titles`, so declared title `n` lives at row `fixed + n - 1`.
fn follow_title_jumps(titles: &mut [DiscTitle], declared: usize, playlists: &[crate::mpls::Title]) {
    let fixed = titles.len().saturating_sub(declared);
    let row_of = |title_no: u32| -> Option<usize> {
        let n = title_no as usize;
        (n >= 1 && n <= declared).then(|| fixed + n - 1)
    };
    for i in 0..titles.len() {
        let TitleRoute::HdmvHandsOver {
            titles: targets, ..
        } = &titles[i].route
        else {
            continue;
        };
        let mut chain: Vec<String> = Vec::new();
        let mut adopted: Vec<String> = Vec::new();
        let mut seen = std::collections::BTreeSet::from([i]);
        let mut queue: Vec<u32> = targets.clone();
        while let Some(t) = queue.pop() {
            let Some(j) = row_of(t) else {
                chain.push(format!("title {t} (which the index does not declare)"));
                continue;
            };
            if !seen.insert(j) {
                continue;
            }
            let dest = &titles[j];
            chain.push(format!("{} ({})", dest.slot, dest.object));
            if !dest.playlists.is_empty() {
                for p in &dest.playlists {
                    if !adopted.contains(p) {
                        adopted.push(p.clone());
                    }
                }
            } else if let TitleRoute::HdmvHandsOver { titles: more, .. } = &dest.route {
                queue.extend(more.iter().copied());
            }
        }
        // Adopting the destination's playlists is only honest when the
        // destination itself resolved statically; otherwise the chain is
        // reported and the row keeps saying it does not know.
        if !adopted.is_empty() {
            let main = main_playlist_of(&adopted, playlists);
            titles[i].playlists = adopted;
            titles[i].route = TitleRoute::HdmvViaTitle {
                chain: std::iter::once(titles[i].slot.clone())
                    .chain(chain)
                    .collect(),
            };
            titles[i].main_playlist = main.map(|t| t.playlist.clone());
            titles[i].seconds = main.map(|t| t.unique_seconds).unwrap_or(0.0);
            titles[i].duration = main
                .map(|t| t.unique_duration.clone())
                .unwrap_or_else(|| "--:--:--".into());
        } else if let TitleRoute::HdmvHandsOver { chain: slot, .. } = &mut titles[i].route {
            *slot = chain;
        }
    }
}

/// The feature playlist, and the sentence that says why it is the feature.
///
/// The longest playlist that a TITLE actually reaches is strictly better
/// evidence than the longest playlist on the disc. When no title names one --
/// an all-BD-J disc with access_to_all -- fall back to the playlist survey and
/// SAY that is what happened. `reachable` is the set a `titles --resolve` run
/// recorded; the disc's own recorded choices outrank the length heuristic
/// exactly when no title names a playlist statically, the normal state of a
/// BD-J disc and the case a decoy is authored for.
fn choose_feature(
    referenced: &std::collections::BTreeSet<&String>,
    playlists: &[crate::mpls::Title],
    reachable: Option<&std::collections::BTreeSet<String>>,
) -> (Option<String>, String) {
    let by_title = longest_by_seconds(
        playlists
            .iter()
            .filter(|p| referenced.contains(&p.playlist))
            .filter(|p| p.shape != crate::mpls::TitleShape::Padded),
    );
    match by_title {
        Some(t) => (
            Some(t.playlist.clone()),
            format!(
                "the longest playlist ({}) that a title in index.bdmv actually reaches",
                t.unique_duration
            ),
        ),
        None => match pick_feature_among(playlists, reachable) {
            Some(t) => {
                let by_code = reachable.is_some_and(|r| r.contains(&t.playlist));
                (
                    Some(t.playlist.clone()),
                    if by_code {
                        format!(
                            "no title names a playlist statically, so this is the longest \
                             playlist ({}) THE DISC'S OWN CODE ACTUALLY PLAYS -- a decoy it \
                             never selects cannot win this",
                            t.unique_duration
                        )
                    } else if reachable.is_some() {
                        // A run EXISTS but only reached short menus and/or
                        // padded decoys, and `pick_feature_among` deliberately
                        // fell back past it. Telling the reader to
                        // `titles --resolve` would be wrong advice: `--resolve`
                        // reuses the remembered run and says so instead of
                        // running again, so the answer could never change.
                        // Deleting that run is the only remedy.
                        format!(
                            "no title names a playlist statically, so this is the longest \
                             playlist on the disc ({}) by distinct content -- a measurement, \
                             not the disc's own answer. The remembered run did not reach a \
                             feature-length playlist (it reached only short menus and/or \
                             padded decoys, or nothing this disc still has), and later runs \
                             reuse it: delete the cached run (`titles --resolve` prints its \
                             path), then run it again to settle this",
                            t.unique_duration
                        )
                    } else {
                        format!(
                            "no title names a playlist statically, so this is the longest \
                             playlist on the disc ({}) by distinct content -- a measurement, \
                             not the disc's own answer. `titles --resolve` runs the disc's own \
                             code and settles it",
                            t.unique_duration
                        )
                    },
                )
            }
            None => (None, "no playlist on the disc has any playable time".into()),
        },
    }
}

/// HDMV objects that PLAY something but that no index entry names, directly or
/// through a resolved jump chain.
///
/// MEASURED on MY_OWN_PRIVATE_IDAHO: object 3 plays all 22 of the disc's
/// playlists and no title points at it, while the six titles that do point
/// somewhere point at an object that plays nothing. That inversion IS the
/// obfuscation, and a report that omits it hides the disc's real player.
fn orphan_objects_of(
    mobj: Option<&crate::mobj::MovieObjects>,
    index: &crate::index::Index,
) -> Vec<OrphanObject> {
    let named: std::collections::BTreeSet<u32> = index
        .entries()
        .iter()
        .filter_map(|e| e.movie_object())
        .flat_map(|id| mobj.map(|m| m.resolve(id).via).unwrap_or_default())
        .collect();
    mobj.map(|m| {
        m.objects
            .iter()
            .filter(|o| !named.contains(&u32::from(o.id)))
            .filter_map(|o| {
                let pl: Vec<String> = o
                    .playlists()
                    .iter()
                    .map(|p| format!("{p:05}.mpls"))
                    .collect();
                (!pl.is_empty()).then(|| OrphanObject {
                    object: u32::from(o.id),
                    commands: o.commands.len(),
                    playlists: pl,
                })
            })
            .collect()
    })
    .unwrap_or_default()
}

/// The two BDMV layers a title decision needs, read from the disc itself.
pub type Bdmv = (
    std::collections::BTreeMap<String, crate::mpls::Mpls>,
    std::collections::BTreeMap<String, crate::clpi::Clpi>,
);

/// Read `/BDMV/PLAYLIST` and `/BDMV/CLIPINF` in one pass.
///
/// # Why this lives here and not in the CLI
///
/// `titles` and `rip` MUST see the same playlists and the same clips: a number
/// printed by one and used by the other has to mean the same title, and two
/// readers agree only by accident. It was a private helper in the `ldb-disc`
/// binary, which meant `titles` could not offer stream or size detail without
/// growing a second copy of it — so it moved to the crate that owns the parsers.
///
/// A directory that will not list is reported in `notes`, not swallowed: an
/// unreadable PLAYLIST dir otherwise yields an empty survey with no reason
/// (the same [`list_names`] contract `survey_protections` already uses).
pub fn read_bdmv<S: SectorSource>(vol: &mut UdfVolume<S>, notes: &mut Vec<String>) -> Bdmv {
    let mut playlists = std::collections::BTreeMap::new();
    for name in list_names(vol, "/BDMV/PLAYLIST", notes) {
        if !name.to_ascii_lowercase().ends_with(".mpls") {
            continue;
        }
        if let Ok(b) = read_file(vol, &format!("/BDMV/PLAYLIST/{name}")) {
            if let Some(m) = crate::mpls::parse(&b) {
                playlists.insert(name, m);
            }
        }
    }
    let mut clips = std::collections::BTreeMap::new();
    for name in list_names(vol, "/BDMV/CLIPINF", notes) {
        if !name.to_ascii_lowercase().ends_with(".clpi") {
            continue;
        }
        if let Ok(b) = read_file(vol, &format!("/BDMV/CLIPINF/{name}")) {
            if let Some(c) = crate::clpi::parse(&b) {
                clips.insert(name.trim_end_matches(".clpi").to_string(), c);
            }
        }
    }
    (playlists, clips)
}

/// What a title is made of, beyond its duration — for a person choosing one.
///
/// Every field is read from the disc's own tables, never guessed: the size is
/// the sum of the DISTINCT clips' `information_length` (a clip played four
/// hundred times is stored once, and counting it four hundred times is how a
/// 2-minute title came to be reported as 105 GB), and the stream summary comes
/// from the same `tracks::offer` the ripper uses to build its track plan — so
/// what the listing promises and what the rip delivers cannot drift.
#[derive(Clone, Debug, Default, Serialize)]
pub struct TitleDetail {
    /// Bytes on disc, distinct clips only.
    pub bytes: u64,
    /// `H.265 3840x2160`, or empty when the clip declares no video.
    pub video: String,
    /// Distinct audio languages, in play order: `eng,spa,fra`.
    pub audio: String,
    /// Distinct subtitle languages, same order.
    pub subs: String,
    /// How many audio and subtitle tracks there are, for the count columns.
    pub audio_tracks: usize,
    pub sub_tracks: usize,
}

/// The streams one title declares, from the disc's own CLIPINF — no disc
/// reads beyond the clip tables the caller already holds.
///
/// Separate from [`TitleDetail`] because the two answer different questions: a
/// chooser needs *what* is in a title (cheap, every title), while a size report
/// needs *how big* it is (one UDF lookup per distinct clip). Mixing them made
/// `title_detail` the only way to learn a codec, and that cost a filesystem
/// walk for every row.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct TitleStreams {
    /// `H.265 3840x2160`, or empty when the clip declares no video.
    pub video: String,
    /// Distinct audio languages, in play order: `eng,spa,fra`.
    pub audio: String,
    /// Distinct subtitle languages, same order.
    pub subs: String,
    pub audio_tracks: usize,
    pub sub_tracks: usize,
}

/// Measure one title: its size on disc and the streams it declares.
pub fn title_detail<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    title: &crate::mpls::Title,
    clips: &std::collections::BTreeMap<String, crate::clpi::Clpi>,
) -> TitleDetail {
    let mut d = TitleDetail::default();
    for c in &title.clips {
        let name = c.trim_end_matches(".m2ts");
        d.bytes += vol
            .resolve(&format!("/BDMV/STREAM/{name}.m2ts"))
            .map(|e| e.information_length)
            .unwrap_or(0);
    }
    let streams = title_streams(&title.clips, clips);
    d.video = streams.video;
    d.audio = streams.audio;
    d.subs = streams.subs;
    d.audio_tracks = streams.audio_tracks;
    d.sub_tracks = streams.sub_tracks;
    d
}

/// The streams a title declares, read from the FIRST clip's STN table.
///
/// The FIRST clip decides it: every clip of one title carries the same
/// selection (that is what makes it one title), and reading each of 31 to
/// learn the same answer is pure cost. Same rule the ripper applies when it
/// probes only the first segment.
pub fn title_streams(
    title_clips: &[String],
    clips: &std::collections::BTreeMap<String, crate::clpi::Clpi>,
) -> TitleStreams {
    let mut d = TitleStreams::default();
    let Some(first) = title_clips.first() else {
        return d;
    };
    let Some(clip) = clips.get(first.trim_end_matches(".m2ts")) else {
        return d;
    };
    let offered = crate::tracks::offer(clip.streams());
    let mut audio: Vec<&str> = Vec::new();
    let mut subs: Vec<&str> = Vec::new();
    for t in &offered {
        match t.kind {
            crate::mpls::StreamKind::Video if d.video.is_empty() => {
                d.video = format!("{} {}", t.codec_short, t.resolution)
                    .trim()
                    .to_string();
            }
            crate::mpls::StreamKind::Audio => {
                d.audio_tracks += 1;
                if !t.language.is_empty() && !audio.contains(&t.language.as_str()) {
                    audio.push(&t.language);
                }
            }
            crate::mpls::StreamKind::Subtitle => {
                d.sub_tracks += 1;
                if !t.language.is_empty() && !subs.contains(&t.language.as_str()) {
                    subs.push(&t.language);
                }
            }
            _ => {}
        }
    }
    d.audio = audio.join(",");
    d.subs = subs.join(",");
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpls::{Title, TitleShape};
    use std::collections::BTreeSet;

    fn title(name: &str, seconds: f64, shape: TitleShape) -> Title {
        Title {
            playlist: name.into(),
            seconds,
            unique_seconds: seconds,
            duration: String::new(),
            unique_duration: format!("{seconds:.0}s"),
            play_items: 1,
            distinct_clips: 1,
            clips: vec!["00001".into()],
            chapters: 12,
            shape,
        }
    }

    /// A 7-second menu the disc's code plays, and the film it is a menu for.
    fn menu_and_film() -> Vec<Title> {
        vec![
            title("00003.mpls", 7.424, TitleShape::Short),
            title("00800.mpls", 6996.989, TitleShape::Segmented),
        ]
    }

    /// No run at all: running `titles --resolve` is the remedy, and it will.
    #[test]
    fn no_remembered_run_points_at_running_titles_resolve() {
        let titles = menu_and_film();
        let referenced: BTreeSet<&String> = BTreeSet::new();
        let (feature, reason) = choose_feature(&referenced, &titles, None);
        assert_eq!(feature.as_deref(), Some("00800.mpls"));
        assert!(
            reason.contains("`titles --resolve` runs the disc's own code"),
            "no run: tell the reader to make one: {reason}"
        );
    }

    /// A run that reached only short menus is REUSED by `titles --resolve`, so
    /// the old "run it and it settles this" advice could never change the
    /// answer. The only remedy is deleting the cached run. ALIEN's run reaches
    /// `00003.mpls` (7 s menu) and `00001.mpls` (padded decoy), both excluded,
    /// which is the case the text must describe.
    #[test]
    fn a_run_that_reached_only_menus_points_at_deleting_the_cache() {
        let mut titles = menu_and_film();
        titles.push(title("00001.mpls", 120.0, TitleShape::Padded));
        let referenced: BTreeSet<&String> = BTreeSet::new();
        let menu_run: BTreeSet<String> = ["00003.mpls", "00001.mpls"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (feature, reason) = choose_feature(&referenced, &titles, Some(&menu_run));
        assert_eq!(
            feature.as_deref(),
            Some("00800.mpls"),
            "the film, not the menu or the padded decoy the run reached"
        );
        assert!(
            reason.contains("did not reach a feature-length playlist"),
            "say what the remembered run actually did: {reason}"
        );
        assert!(
            reason.contains("padded decoys"),
            "ALIEN's run reaches 00001.mpls (padded), so the text must allow for it: {reason}"
        );
        assert!(
            reason.contains("delete the cached run"),
            "point at the only remedy: {reason}"
        );
        assert!(
            !reason.contains("runs the disc's own code and settles it"),
            "`--resolve` reuses this run, so that advice is false here: {reason}"
        );
    }
}
