//! **Does our track list match MakeMKV's, track for track?**
//!
//! The fixture is `makemkvcon`'s own `SINFO` output for a real disc. For every
//! title it reports, this test finds the same title's source on the disc, reads
//! the streams the container declares, expands them the way
//! [`ldb_disc::tracks::offer`] says a ripper should, and compares:
//!
//! * the number of video / audio / subtitle tracks;
//! * each track's `A_…` codec id and its short name, in order.
//!
//! Runs on ALIEN: the committed skeleton against `makemkv-info-alien.txt`. A
//! missing fixture fails, and so does a title whose source is not on the disc.

mod common;

use std::collections::BTreeMap;

use common::{Disc, Tree};
use ldb_disc::tracks;

/// One title as MakeMKV reported it.
#[derive(Default, Debug)]
struct Reported {
    source: String,
    /// `(codec, short)` per track, in MakeMKV's order.
    tracks: Vec<(String, String)>,
    kinds: Vec<String>,
    /// SINFO field 38, the track flags: `d` default, `f` forced, joined.
    /// Empty for an unflagged track.
    flags: Vec<String>,
}

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

/// Parse the `-r` capture. `TINFO:<t>,16,…` names the source; `SINFO:<t>,<s>,…`
/// carries per-track fields 1 (kind), 5 (codec id) and 6 (short name).
fn parse_capture(text: &str) -> BTreeMap<u32, Reported> {
    let mut out: BTreeMap<u32, Reported> = BTreeMap::new();
    for line in text.lines() {
        let Some((head, rest)) = line.split_once(':') else {
            continue;
        };
        let f: Vec<&str> = rest.splitn(4, ',').collect();
        match head {
            "TINFO" if f.len() == 4 && f[1] == "16" => {
                if let Ok(t) = f[0].parse::<u32>() {
                    out.entry(t).or_default().source = unquote(f[3]);
                }
            }
            "SINFO" if f.len() == 4 => {
                let (Ok(t), Ok(s)) = (f[0].parse::<u32>(), f[1].parse::<usize>()) else {
                    continue;
                };
                let r = out.entry(t).or_default();
                while r.tracks.len() <= s {
                    r.tracks.push((String::new(), String::new()));
                    r.kinds.push(String::new());
                    r.flags.push(String::new());
                }
                let value = unquote(f[3].split_once(',').map(|(_, v)| v).unwrap_or(""));
                match f[2] {
                    "1" => r.kinds[s] = value,
                    "5" => r.tracks[s].0 = value,
                    "6" => r.tracks[s].1 = value,
                    "38" => r.flags[s] = value,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    out
}

#[test]
fn our_track_list_matches_makemkv() {
    let Some(info) = common::fixture("makemkv-info-alien.txt") else {
        return;
    };
    let info = std::fs::read_to_string(info).expect("the makemkvcon -r capture is readable");
    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let clips = tree.clips();
    let lists = tree.playlists();

    let reported = parse_capture(&info);
    assert_eq!(reported.len(), 143, "the capture reports 143 titles");
    let (mut agree, mut differ) = (0, 0);
    for (t, r) in &reported {
        if r.source.is_empty() {
            continue;
        }
        // WHICH list of streams describes this title?
        //
        // A playlist's STN table is a SELECTION and a clip's program map is the
        // INVENTORY, and on ALIEN they differ: 00800/00801/00802.mpls all play
        // clip 00702 and each selects a different subset (17, 12 and 11 audio
        // tracks out of the clip's 19). MakeMKV follows the SELECTION. So a
        // playlist title is described by its first PlayItem's STN table, and
        // only a bare clip title falls back to the program map.
        let (source, streams) = match lists.get(&r.source).and_then(|m| m.items.first()) {
            Some(item) => (format!("{} STN", r.source), item.streams.clone()),
            None => {
                let stem = r
                    .source
                    .strip_suffix(".m2ts")
                    .unwrap_or(&r.source)
                    .to_string();
                let clip = clips.get(&stem).unwrap_or_else(|| {
                    panic!(
                        "title {t} ({}): MakeMKV names a source with no CLIPINF here",
                        r.source
                    )
                });
                (format!("{stem}.clpi"), clip.streams().to_vec())
            }
        };
        let ours = tracks::offer(&streams);
        let (v, a, s) = tracks::counts(&ours);
        let theirs: Vec<(String, String)> = r
            .tracks
            .iter()
            .zip(&r.kinds)
            .filter(|(_, k)| !k.is_empty())
            .map(|(t, _)| t.clone())
            .collect();
        let (tv, ta, ts) = (
            r.kinds.iter().filter(|k| *k == "Video").count(),
            r.kinds.iter().filter(|k| *k == "Audio").count(),
            r.kinds.iter().filter(|k| *k == "Subtitles").count(),
        );
        let mine: Vec<(String, String)> = ours
            .iter()
            .map(|t| (t.codec.clone(), t.codec_short.clone()))
            .collect();
        let same = (v, a, s) == (tv, ta, ts) && mine == theirs;
        if same {
            agree += 1;
        } else {
            differ += 1;
        }
        eprintln!(
            "[trk] title {t:>3} {:<14} from {:<16} makemkv {tv}v {ta}a {ts}s | ours {v}v {a}a {s}s  {}",
            r.source,
            source,
            if same { "MATCH" } else { "DIFFER" }
        );
        if !same {
            for (i, (m, o)) in theirs.iter().zip(mine.iter()).enumerate() {
                let flag = if m == o { ' ' } else { '<' };
                eprintln!("[trk]     {i:>2} {flag} makemkv {m:?}  ours {o:?}");
            }
            for (i, extra) in theirs.iter().enumerate().skip(mine.len()) {
                eprintln!("[trk]     {i:>2} < makemkv {extra:?}  ours (nothing)");
            }
            for (i, extra) in mine.iter().enumerate().skip(theirs.len()) {
                eprintln!("[trk]     {i:>2} > ours {extra:?}  makemkv (nothing)");
            }
        }
    }
    eprintln!("[trk] {agree} title(s) identical, {differ} different");
    assert_eq!(
        agree + differ,
        reported.len(),
        "every reported title was compared"
    );
    assert_eq!(
        differ, 0,
        "{differ} title(s) do not match MakeMKV's track list"
    );
}

/// The default-flag rule, read off the reference binary's own listing.
///
/// makemkvcon's SINFO field 38 carries a track's flags: `d` for default, `f`
/// for forced. Measured across all 143 ALIEN and 19 IDAHO titles: the flag
/// NEVER lands on a video track; on audio it is the title's FIRST audio
/// track; on subtitles it is the forced-only twin of the title's FIRST
/// subtitle; and no track is ever marked `f`. That measurement is what
/// `rip::OutTrack::default`'s rule (first of kind per kind, never video)
/// and `tracks::Track::forced` encode — and it is also the refutation of
/// the idea that the flags come from the disc's MPLS: the STN carries no
/// per-stream default/forced bits at all (every ALIEN stream entry's
/// trailing bytes are zero, and neither libbluray nor the decompile-derived
/// libfreemkv parses one), so these flags are the reference's own
/// language-preference choice, with first-of-kind as its fallback.
#[test]
fn makemkv_flags_follow_the_measured_rule() {
    for name in [
        "makemkv-info-alien.txt",
        "makemkv-info-my-own-private-idaho.txt",
    ] {
        let Some(path) = common::fixture(name) else {
            continue;
        };
        let info = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("the capture {name} is readable: {e}"));
        let reported = parse_capture(&info);
        assert!(!reported.is_empty(), "{name} reported titles");
        let mut flagged = 0usize;
        for (t, r) in &reported {
            let first_audio = r.kinds.iter().position(|k| k == "Audio");
            let first_sub = r.kinds.iter().position(|k| k == "Subtitles");
            for (s, kind) in r.kinds.iter().enumerate() {
                let f = r.flags.get(s).map(String::as_str).unwrap_or("");
                if f.is_empty() {
                    continue;
                }
                flagged += 1;
                assert!(!f.contains('f'), "title {t} track {s}: makemkv marks a track forced ({f:?}); the listing never does");
                match kind.as_str() {
                    "Video" => {
                        panic!("title {t} track {s}: makemkv flags a VIDEO track {f:?}")
                    }
                    "Audio" if f.contains('d') => assert_eq!(
                        Some(s),
                        first_audio,
                        "title {t}: the flagged audio is track {s}, not the first"
                    ),
                    "Subtitles" if f.contains('d') => {
                        assert_eq!(
                            first_sub.map(|x| x + 1),
                            Some(s),
                            "title {t}: the flagged subtitle is track {s}, not the \
                             forced-only twin of the first"
                        );
                    }
                    _ => panic!("title {t} track {s} ({kind}): unexpected flag {f:?}"),
                }
            }
        }
        assert!(
            flagged > 0,
            "{name}: the capture flagged nothing, so this proves nothing"
        );
        eprintln!("[trk] {name}: {flagged} flagged track(s), all following the rule");
    }
}
