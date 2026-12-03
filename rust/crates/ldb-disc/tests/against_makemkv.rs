//! **The differential test that matters: what MakeMKV itself reports.**
//!
//! `data/disc/fixtures/makemkv-titles-my-own-private-idaho.json` is not our output.
//! It is `makemkvcon 1.18.4`'s own answer for this disc, captured with
//! `makemkvcon -r --cache=1 --minlength=0 info disc:0`. Reproducing it is the
//! whole point of this project, so it is checked in and asserted against rather
//! than described in a document.
//!
//! # What this test is for
//!
//! Two different things, kept apart on purpose:
//!
//! * the parts we already reproduce become **assertions** — they must not
//!   regress;
//! * the parts we do not yet reproduce are **printed as a named gap**, so the
//!   distance to MakeMKV is a number this suite reports on every run instead of
//!   a claim in a commit message that ages badly.
//!
//! Reads the committed skeletons (`common::Tree`); a missing one FAILS, because
//! the fixture alone cannot be compared to anything.
//!
//! # Ignored: the private IDAHO dump
//!
//! `our_reading_agrees_with_makemkv_where_it_should` needs
//! `data/disc/discs/MY_OWN_PRIVATE_IDAHO/BDMV`, a private disc dump that cannot
//! be shipped. It is `#[ignore]`d so the gate stays strict on the fixtures that
//! do ship; run it with `--ignored` where the dump exists. The ALIEN tests below
//! carry the same selection and demotion coverage on a shippable fixture.

mod common;

use std::collections::BTreeMap;

use common::{Disc, Tree};

fn hms(seconds: f64) -> String {
    let s = seconds as u64;
    format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// MakeMKV writes `1:44:10`; our formatter writes `01:44:10`. Compare as seconds.
fn seconds_of(hms: &str) -> u64 {
    let parts: Vec<u64> = hms.split(':').filter_map(|p| p.parse().ok()).collect();
    match parts.len() {
        3 => parts[0] * 3600 + parts[1] * 60 + parts[2],
        2 => parts[0] * 60 + parts[1],
        _ => 0,
    }
}

#[test]
#[ignore = "requires the private IDAHO disc dump (not shippable); run with --ignored where data/disc/discs/MY_OWN_PRIVATE_IDAHO exists"]
fn our_reading_agrees_with_makemkv_where_it_should() {
    let Some(fixture) = common::fixture("makemkv-titles-my-own-private-idaho.json") else {
        return;
    };
    let raw = std::fs::read_to_string(&fixture).unwrap_or_else(|e| {
        panic!(
            "the ground-truth fixture must be readable: {} -- {e}",
            fixture.display()
        )
    });
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    let theirs = doc["titles"].as_array().expect("titles array");
    assert_eq!(theirs.len(), 19, "the captured fixture has 19 titles");

    let Some(tree) = Tree::of(Disc::Idaho) else {
        return;
    };
    // The parsed playlists themselves, for the selection rule; `ours` holds the
    // summaries, which is what the duration comparisons above want.
    let parsed = tree.playlists();
    let ours: BTreeMap<String, ldb_disc::mpls::Title> = parsed
        .iter()
        .map(|(name, m)| (name.clone(), ldb_disc::mpls::summarise(name, m)))
        .collect();

    // ---- 1. Every playlist MakeMKV reports, we must parse to the SAME length.
    //
    // This is the assertion with teeth. `00021.mpls` is the one that proves the
    // algorithm rather than the parser: its PlayItems sum to 7:19:35 because it
    // replays two clips ~200 times, and MakeMKV reports it as 0:02:11 -- the
    // UNION of the spans it covers. `Mpls::unique_seconds` computes that union
    // independently, and the two agreeing to the second is what says the
    // de-duplication rule is right.
    let mut checked = 0;
    for t in theirs {
        let source = t["source"].as_str().unwrap_or_default();
        if !source.ends_with(".mpls") {
            continue;
        }
        let want = seconds_of(t["duration"].as_str().unwrap_or_default());
        let got = ours
            .get(source)
            .unwrap_or_else(|| panic!("MakeMKV reports {source}, which we did not even parse"));
        let mine = got.unique_seconds as u64;
        assert!(
            mine.abs_diff(want) <= 1,
            "{source}: MakeMKV says {}s of unique content, we say {mine}s",
            want
        );
        checked += 1;
    }
    assert!(
        checked >= 6,
        "every playlist-backed title was compared, got {checked}"
    );
    eprintln!("[diff]   {checked} playlist-backed title(s) match MakeMKV's duration exactly");

    // ---- 2. The feature. The single most important answer on the disc.
    let feature = ours
        .values()
        .max_by(|a, b| a.unique_seconds.partial_cmp(&b.unique_seconds).unwrap())
        .expect("a longest playlist");
    let their_feature = theirs[0]["source"].as_str().unwrap_or_default();
    assert_eq!(
        feature.playlist, their_feature,
        "we and MakeMKV must pick the same feature"
    );
    eprintln!(
        "[diff]   feature: both pick {} ({})",
        feature.playlist,
        hms(feature.unique_seconds)
    );

    // ---- 3. THE WHOLE LIST, title for title. -----------------------------
    //
    // Not "close enough": the same sources in the same order with the same
    // durations. This is the assertion the project is actually for, and it is
    // the one that will catch any future change to the selection rule.
    // The CLIPINF layer is what makes the selection rule the one MakeMKV runs:
    // a clip is offered only when its application_type is 1, which is what omits
    // 00235 (the first-playback stream) without any special case for it.
    let clips = tree.clips();
    let selection =
        ldb_disc::titles::select(&parsed, &clips, &ldb_disc::titles::SegmentMap::Absent);
    let mine: Vec<(String, u64)> = selection
        .titles
        .iter()
        .map(|t| (t.source.name().to_string(), t.seconds as u64))
        .collect();
    let want: Vec<(String, u64)> = theirs
        .iter()
        .map(|t| {
            (
                t["source"].as_str().unwrap_or_default().to_string(),
                seconds_of(t["duration"].as_str().unwrap_or_default()),
            )
        })
        .collect();

    eprintln!(
        "[diff]   {:>3}  {:<14} {:>9}   {:<14} {:>9}",
        "#", "MakeMKV", "", "ours", ""
    );
    for i in 0..want.len().max(mine.len()) {
        let t = want.get(i);
        let m = mine.get(i);
        let same = t == m;
        eprintln!(
            "[diff]   {i:>3}  {:<14} {:>9}   {:<14} {:>9}  {}",
            t.map(|x| x.0.as_str()).unwrap_or("-"),
            t.map(|x| hms(x.1 as f64)).unwrap_or_default(),
            m.map(|x| x.0.as_str()).unwrap_or("-"),
            m.map(|x| hms(x.1 as f64)).unwrap_or_default(),
            if same { "ok" } else { "MISMATCH" }
        );
    }
    for note in &selection.dropped {
        eprintln!(
            "[diff]   dropped: {:<14} {:<14} {}",
            note.name,
            note.reason.short(),
            note.detail
        );
    }

    assert_eq!(
        mine.len(),
        want.len(),
        "MakeMKV reports {} titles, we report {}",
        want.len(),
        mine.len()
    );
    for (i, (got, expected)) in mine.iter().zip(want.iter()).enumerate() {
        assert_eq!(got.0, expected.0, "title {i}: source differs");
        assert!(
            got.1.abs_diff(expected.1) <= 1,
            "title {i} ({}): MakeMKV says {}s, we say {}s",
            expected.0,
            expected.1,
            got.1
        );
    }
    // ---- 4. And the CHAPTER COUNTS, which nothing checked before. --------
    //
    // A raw entry-mark count disagrees with MakeMKV on every title on this disc
    // (18 vs 17, 401 vs 2). `Mpls::chapters` reproduces its rule -- distinct
    // positions, sub-second tails dropped -- and this is what proves it, rather
    // than the selection accidentally surviving either definition.
    let their_chapters: BTreeMap<String, usize> = theirs
        .iter()
        .filter_map(|t| {
            let source = t["source"].as_str()?.to_string();
            let n = t["chapters"].as_str()?.parse().ok()?;
            Some((source, n))
        })
        .collect();
    let mut compared = 0;
    for (source, want) in &their_chapters {
        let Some(m) = parsed.get(source) else {
            continue;
        };
        assert_eq!(
            m.chapters(),
            *want,
            "{source}: MakeMKV reports {want} chapter(s), we count {} (raw entry marks: {})",
            m.chapters(),
            m.entry_marks()
        );
        compared += 1;
    }
    assert!(
        compared >= 6,
        "every playlist title's chapter count was compared, got {compared}"
    );
    eprintln!("[diff]   chapter counts match on all {compared} playlist title(s)");

    eprintln!(
        "[diff]   IDENTICAL: all {} titles match MakeMKV exactly",
        want.len()
    );
}

/// **ALIEN: the selection rule measured against MakeMKV, and the gap named.**
///
/// # What this found, and why the file now carries a second disc
///
/// `MY_OWN_PRIVATE_IDAHO` (above) reproduces MakeMKV exactly, and that was taken
/// to mean the selection rule was settled. It is not. Run against ALIEN the same
/// rule produces **149 titles where MakeMKV reports 143**, and the two lists are
/// not even the same kind of thing: MakeMKV lists 143 `.mpls` playlists, we
/// demote 63 one-mark wrappers to their `.m2ts` clips and list 11 playlists it
/// does not.
///
/// That is the four-condition demotion (`titles::select`, condition 3) doing
/// what it is told with the map it was given. `SegmentMap::Absent` says "no
/// playlist is protected from demotion", so every single-segment, one-raw-mark
/// playlist that starts at the top of its clip is replaced by the stream. On
/// IDAHO that is 0 playlists and the answer is right; on ALIEN it is 63 of the
/// 143. The 63 TWO-mark wrappers that used to be caught here too are now kept,
/// because condition 2 reads the raw table length; see
/// `two_raw_marks_make_a_playlist_a_title` below.
///
/// So the segment map is **not** a refinement this disc happens not to need — on
/// ALIEN it is the entire difference between our answer and MakeMKV's for those
/// 63, and this test is what says so in numbers instead of prose. The `143/143`
/// claim that was in `STATUS.md` came from `tracks_against_makemkv.rs`, which is
/// a different measurement: it takes MakeMKV's own source list as its INPUT and
/// compares the tracks inside each one. Nothing asserted the selection until
/// now.
///
/// # What it asserts, versus what it prints
///
/// Following this file's rule — assert what we reproduce, print what we do not:
///
/// * **Asserted:** every title MakeMKV reports, we can parse and account for;
///   and feeding in the segment map a real BD-J run produced does not change our
///   answer (that map covers 2 playlists on this disc, so it must not).
/// * **Printed:** the size of the gap, and the reason each missing playlist was
///   demoted — which is the list the next piece of work has to close.
///
/// Reads the committed ALIEN skeleton and `alien-bdj-scan.json`, the `Scan`
/// JSON `titles --resolve` cached for this disc (`$LDB_ALIEN_BDJ_SCAN` names
/// another run). Both are required: a missing one fails.
#[test]
fn alien_measures_the_selection_gap_and_the_bdj_map_does_not_move_it() {
    let Some(fixture) = common::fixture("makemkv-titles-alien.json") else {
        return;
    };
    let raw = std::fs::read_to_string(&fixture).unwrap_or_else(|e| {
        panic!(
            "the ground-truth fixture must be readable: {} -- {e}",
            fixture.display()
        )
    });
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    let theirs = doc["titles"].as_array().expect("titles array");
    assert_eq!(theirs.len(), 143, "the captured fixture has 143 titles");

    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let parsed = tree.playlists();
    let clips = tree.clips();
    eprintln!(
        "[alien]  {} playlist(s), {} clip(s) on the disc",
        parsed.len(),
        clips.len()
    );

    let want: Vec<String> = theirs
        .iter()
        .map(|t| t["source"].as_str().unwrap_or_default().to_string())
        .collect();

    // ---- Asserted: we can parse everything MakeMKV named. ----------------
    //
    // This separates "our rule chose differently" from "we could not read the
    // file at all", which are different faults with the same symptom.
    for source in &want {
        if source.ends_with(".mpls") {
            assert!(
                parsed.contains_key(source),
                "MakeMKV reports {source}, which we did not parse"
            );
        }
    }
    eprintln!("[alien]  every playlist MakeMKV named parses here");

    // ---- Printed: the gap, with the reason for each missing playlist. ----
    let blind = ldb_disc::titles::select(&parsed, &clips, &ldb_disc::titles::SegmentMap::Absent);
    let ours: Vec<String> = blind
        .titles
        .iter()
        .map(|t| t.source.name().to_string())
        .collect();
    let ours_set: std::collections::BTreeSet<&String> = ours.iter().collect();
    let want_set: std::collections::BTreeSet<&String> = want.iter().collect();
    let missing: Vec<&&String> = want_set.difference(&ours_set).collect();
    let extra: Vec<&&String> = ours_set.difference(&want_set).collect();
    eprintln!(
        "[alien]  GAP: MakeMKV {} title(s), ours {} -- {} of theirs missing here, {} of ours \
         they do not list",
        want.len(),
        ours.len(),
        missing.len(),
        extra.len()
    );
    let drops: std::collections::BTreeMap<&str, &ldb_disc::titles::Dropped> =
        blind.dropped.iter().map(|d| (d.name.as_str(), d)).collect();
    let mut by_reason: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for m in &missing {
        let reason = drops
            .get(m.as_str())
            .map(|d| d.reason.short())
            .unwrap_or("not dropped");
        *by_reason.entry(reason).or_default() += 1;
    }
    for (reason, n) in &by_reason {
        eprintln!("[alien]  {n:>4} playlist(s) MakeMKV lists and we do not: {reason}");
    }
    if let Some(first) = missing.first().and_then(|m| drops.get(m.as_str())) {
        eprintln!("[alien]  e.g. {}: {}", first.name, first.detail);
    }

    // ---- The measurement that says the map is the WHOLE gap. -------------
    //
    // `docs/memory/titles-and-rip.md` says it in prose: *"ALIEN has 89 BD-J
    // titles of 91, so nearly every playlist is named by Java and nothing
    // demotes"*. Nothing measured it, and the map was never built, so the rule
    // was described correctly and run with an empty map.
    //
    // This is the upper bound: give condition 3 a map that answers for EVERY
    // playlist on the disc and see how much of the gap closes. It is not what
    // the tool does -- `SegmentMap` is data the caller supplies, and inventing
    // "cover everything" as a rule would be exactly the guess the type exists to
    // avoid -- it is the experiment that says where the remaining work is.
    //
    // Measured 2026-12-01: 68 of MakeMKV's titles missing with no map, **5**
    // with a full one. (It was 131 before condition 2 started counting RAW mark
    // records; the fix returned the 63 two-mark wrappers by itself.) So the
    // segment map accounts for 63 of ALIEN's 143 -- the one-mark wrappers its
    // BD-J names -- and the residue is two much smaller rules: 5 playlists we
    // call duplicates and MakeMKV lists anyway (00103, and 00800..00803 -- the
    // feature's own variants), and 11 we list that it does not.
    let bound = {
        let all = ldb_disc::titles::SegmentMap::from_bdj_run(parsed.keys().cloned());
        let sel = ldb_disc::titles::select(&parsed, &clips, &all);
        let names: std::collections::BTreeSet<String> = sel
            .titles
            .iter()
            .map(|t| t.source.name().to_string())
            .collect();
        let short: Vec<&String> = want_set
            .iter()
            .filter(|w| !names.contains(**w))
            .copied()
            .collect();
        let over: Vec<&String> = names.iter().filter(|n| !want_set.contains(n)).collect();
        eprintln!(
            "[alien]  UPPER BOUND, a map covering all {} playlists: {} title(s), {} of \
             MakeMKV's missing, {} extra",
            parsed.len(),
            names.len(),
            short.len(),
            over.len()
        );
        eprintln!("[alien]  still missing: {short:?}");
        eprintln!("[alien]  still extra:   {over:?}");
        short.len()
    };
    assert!(
        bound < missing.len(),
        "the segment map must account for most of the gap: {bound} missing with a full map, \
         {} with none",
        missing.len()
    );

    // ---- Asserted: the BD-J map only ever moves us TOWARDS MakeMKV. ------
    //
    // A map can only PREVENT a demotion, so feeding one in can only turn clips
    // back into the playlists that wrap them. The question that matters is
    // whether those playlists are ones MakeMKV lists -- and on this disc they
    // are, which is the evidence that `disc + 0x708` is what condition 3 is
    // for. This asserts the direction rather than a count: every title the map
    // adds must appear in MakeMKV's list, and no title MakeMKV lists may be
    // lost. A map that promoted something MakeMKV does not report would mean
    // the run is observing more than MakeMKV's map answers for, and that is a
    // fault worth failing on.
    let scan_path = match std::env::var("LDB_ALIEN_BDJ_SCAN") {
        Ok(p) => std::path::PathBuf::from(p),
        Err(_) => {
            let Some(p) = common::fixture("alien-bdj-scan.json") else {
                return;
            };
            p
        }
    };
    let scan: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&scan_path).unwrap_or_else(|e| panic!("{}: {e}", scan_path.display())),
    )
    .expect("the BD-J scan is valid JSON");
    let played: Vec<String> = scan["titles"]
        .as_array()
        .expect("the BD-J scan has a titles array")
        .iter()
        .filter_map(|t| t["playlists"].as_array())
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_string))
        .collect();
    assert!(
        !played.is_empty(),
        "{} records no played playlist",
        scan_path.display()
    );
    let map = ldb_disc::titles::SegmentMap::from_bdj_run(played.clone());
    eprintln!(
        "[alien]  the disc's own code played {played:?} -- {}",
        map.explain()
    );
    let informed = ldb_disc::titles::select(&parsed, &clips, &map);
    let informed_sources: Vec<String> = informed
        .titles
        .iter()
        .map(|t| t.source.name().to_string())
        .collect();
    let informed_set: std::collections::BTreeSet<&String> = informed_sources.iter().collect();
    let added: Vec<&&String> = informed_set.difference(&ours_set).collect();
    let lost: Vec<&&String> = ours_set.difference(&informed_set).collect();
    eprintln!(
        "[alien]  with the map: {} title(s) -- {} added, {} replaced",
        informed_sources.len(),
        added.len(),
        lost.len()
    );
    for a in &added {
        let known = want_set.contains(**a);
        eprintln!(
            "[alien]  + {a}{}",
            if known {
                "  (MakeMKV lists it)"
            } else {
                "  (MAKEMKV DOES NOT LIST IT)"
            }
        );
        assert!(known, "the map promoted {a}, which MakeMKV does not report");
    }
    let still_missing = want_set.difference(&informed_set).count();
    eprintln!(
        "[alien]  gap after the map: {} of MakeMKV's {} title(s) still missing (was {})",
        still_missing,
        want.len(),
        missing.len()
    );
    assert!(
        still_missing <= missing.len(),
        "consulting the disc's own code must not lose a title MakeMKV reports"
    );
}

/// **The demotion rule counts RAW mark records, not the displayed chapters.**
///
/// MEASURED on ALIEN: 63 playlists are one segment, start at the top of their
/// clip, and carry **two** 8-byte mark records while `Mpls::chapters()` shows
/// **one** — its de-duplication and sub-second-tail rules are for the CHAPTER
/// column, not for the binary's `(marks_end - marks_begin) >> 3 < 2` test.
/// Reading the display count demoted all 63 to their `.m2ts` clips; MakeMKV
/// lists every one of them as a `.mpls`.
///
/// `SegmentMap::Absent` is deliberate. The JAR harvest protects most of these
/// playlists, so a test that feeds a map would pass even with the wrong count —
/// which is exactly how this survived the reference-disc suite.
#[test]
fn two_raw_marks_make_a_playlist_a_title() {
    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let parsed = tree.playlists();
    let clips = tree.clips();
    let selection =
        ldb_disc::titles::select(&parsed, &clips, &ldb_disc::titles::SegmentMap::Absent);
    let kept: std::collections::BTreeSet<&str> = selection
        .titles
        .iter()
        .filter(|t| matches!(t.source, ldb_disc::titles::Source::Playlist(_)))
        .map(|t| t.source.name())
        .collect();

    // The same at-start test `select` uses, against the same CLIPINF layer.
    let at_start = |m: &ldb_disc::mpls::Mpls| {
        m.items.first().is_none_or(|item| {
            clips.get(&item.clip).is_none_or(|c| {
                c.atc_sequences
                    .iter()
                    .flat_map(|a| a.stc.iter())
                    .all(|stc| item.in_time <= stc.presentation_start)
            })
        })
    };
    let two_mark: Vec<&String> = parsed
        .iter()
        .filter(|(_, m)| {
            m.items.len() == 1
                && m.marks.len() >= ldb_disc::titles::AUTHORED_MARKS
                && m.chapters() < ldb_disc::titles::AUTHORED_MARKS
                && at_start(m)
        })
        .map(|(name, _)| name)
        .collect();
    eprintln!(
        "[demote] {} one-segment playlist(s) with >=2 raw marks but <2 displayed \
         chapter(s); {} kept as playlists",
        two_mark.len(),
        two_mark
            .iter()
            .filter(|n| kept.contains(n.as_str()))
            .count()
    );
    assert_eq!(two_mark.len(), 63, "the ALIEN fixture's measured count");
    for name in &two_mark {
        assert!(
            kept.contains(name.as_str()),
            "{name}: two raw mark records but fewer than two displayed chapters \
             -- demoted to its clip, which is the display count deciding a raw \
             byte count"
        );
    }

    // And the demotion list itself never names a playlist with two marks.
    let wrong: Vec<&str> = selection
        .dropped
        .iter()
        .filter(|d| d.reason == ldb_disc::titles::DropReason::Wrapper)
        .filter(|d| parsed.get(&d.name).is_some_and(|m| m.marks.len() >= 2))
        .map(|d| d.name.as_str())
        .collect();
    assert!(
        wrong.is_empty(),
        "wrapper-demoted with >=2 raw marks: {wrong:?}"
    );
}
