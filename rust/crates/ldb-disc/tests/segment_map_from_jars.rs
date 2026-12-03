//! **The offline segment map, measured against MakeMKV on ALIEN.**
//!
//! Two feeds stand behind `bdj_segment_map`: HDMV navigation names the
//! playlists the disc's own programs start (`ldb_disc::mobj`), and the JAR
//! harvest walks the BD-J class bytecode (`ldb_disc::bdj_jar`). This test
//! measures both against `makemkvcon`'s own 143-title answer and pins the
//! precedence between them: the harvest may not promote a playlist the
//! navigation does not name.
//!
//! Reads the committed ALIEN skeleton, whose `JAR/` holds the two `.jar`
//! archives; `$LDB_ALIEN_TREE` names another dump. A missing tree fails (or
//! prints the documented `SKIPPED:` line in a default `cargo test`).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{Disc, Tree};
use ldb_disc::mpls::{Mark, Mpls, PlayItem};
use ldb_disc::titles::{select, MapSource, SegmentMap};

fn makemkv_sources() -> Option<Vec<String>> {
    let fixture = common::fixture("makemkv-titles-alien.json")?;
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture).unwrap()).unwrap();
    Some(
        doc["titles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["source"].as_str().unwrap_or_default().to_string())
            .collect(),
    )
}

/// The playlists the remembered BD-J run saw, from the committed `Scan` JSON.
fn remembered_run() -> BTreeSet<String> {
    let Some(path) = common::fixture("alien-bdj-scan.json") else {
        return BTreeSet::new();
    };
    let scan: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    scan["titles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["playlists"].as_array())
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_string))
        .collect()
}

fn selected_names(selection: &ldb_disc::titles::Selection) -> BTreeSet<String> {
    selection
        .titles
        .iter()
        .map(|t| t.source.name().to_string())
        .collect()
}

#[test]
fn mobj_and_harvest_measure_the_aliens_selection_count() {
    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let Some(want) = makemkv_sources() else {
        return;
    };
    let want_set: BTreeSet<&String> = want.iter().collect();
    assert_eq!(want.len(), 143, "the captured fixture has 143 titles");

    let parsed = tree.playlists();
    let clips = tree.clips();
    let on_disc = ldb_disc::bdj_jar::playlist_numbers(&tree.playlist_dir());
    let harvested = ldb_disc::bdj_jar::playlist_names(&tree.jar_dir(), &on_disc);
    let mobj_bytes = std::fs::read(tree.movie_object()).expect("MovieObject.bdmv");
    let mobj = ldb_disc::mobj::parse(&mobj_bytes).expect("MOBJ magic");
    let hdmv = mobj.playlist_names();
    let hdmv_order = mobj.playlist_order();
    let run = remembered_run();

    eprintln!(
        "[map]    {} playlist(s) on disc, {} clip(s); HDMV navigation names {}, JAR harvest {}",
        parsed.len(),
        clips.len(),
        hdmv.len(),
        harvested.len()
    );

    let blind = select(&parsed, &clips, &SegmentMap::Absent);
    let harvest_map =
        SegmentMap::from_sources(BTreeSet::new(), BTreeSet::new(), harvested.iter().cloned());
    let harvest_sel = select(&parsed, &clips, &harvest_map);
    let composed = SegmentMap::from_sources(run.clone(), hdmv_order, harvested.clone());
    let composed_sel = select(&parsed, &clips, &composed);

    for (label, size, selection) in [
        ("blind", 0, &blind),
        ("JAR harvest", harvested.len(), &harvest_sel),
        (
            "navigation+harvest",
            composed_size(&composed),
            &composed_sel,
        ),
    ] {
        let got = selected_names(selection);
        let missing: Vec<&String> = want_set
            .iter()
            .filter(|w| !got.contains(**w))
            .copied()
            .collect();
        let extra: Vec<&String> = got.iter().filter(|n| !want_set.contains(n)).collect();
        eprintln!(
            "[map]    {label:<20} map={size:>3} matched={:>3} missing={:>2} extra={:>2}",
            want.len() - missing.len(),
            missing.len(),
            extra.len(),
        );
        if label != "blind" {
            eprintln!("[map]      missing: {missing:?}");
            eprintln!("[map]      extra:   {extra:?}");
        }
    }

    // The navigation statement, measured: 166 of the disc's 167 playlists.
    assert_eq!(parsed.len(), 167, "ALIEN skeleton playlist count");
    assert_eq!(hdmv.len(), 166, "HDMV navigation names all but 00067");
    assert!(!hdmv.contains("00067.mpls"));
    assert!(hdmv.contains("00601.mpls"), "navigation names 00601 too");

    // The harvest's own selection count, before it is subordinated.
    let harvest_missing = want_set
        .iter()
        .filter(|w| !selected_names(&harvest_sel).contains(**w))
        .count();
    eprintln!(
        "[map]    JAR harvest matched {} of MakeMKV's 143",
        want.len() - harvest_missing
    );

    // The composed default map: run ∪ navigation, harvest ignored because the
    // navigation speaks. This is the target the audit measured.
    let got = selected_names(&composed_sel);
    let missing: Vec<&String> = want_set
        .iter()
        .filter(|w| !got.contains(**w))
        .copied()
        .collect();
    assert_eq!(
        want.len() - missing.len(),
        143,
        "the offline default map matched {} of MakeMKV's 143, not 143",
        want.len() - missing.len()
    );
    assert!(missing.is_empty(), "still missing: {missing:?}");
}

/// **The walk's ids beat a random map of the same size at the id level.**
///
/// The audit's complaint about the old scan was that its 115/143 was below a
/// random 122-id map's 121 through the selection of the day. Selection is
/// `titles::select`'s job and has since been rewritten; what the JAR owns is
/// *which ids it says the disc's code references*. Measured there the walk's
/// 121 candidates contain 115 of MakeMKV's 143 ids, against 103.6 ± 2.0 for a
/// seeded random 121-of-167 draw (the test's 500 draws: mean 103.7, max 112),
/// with 6 spurious ids against the null's 17.4. That is the evidence this module has to stand on;
/// the missing 28 are in `bluray_project.bin`, not in any class.
#[test]
fn the_bytecode_walk_beats_a_random_map_at_the_id_level() {
    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let Some(want) = makemkv_sources() else {
        return;
    };
    let want_ids: BTreeSet<u16> = want
        .iter()
        .filter_map(|s| s.strip_suffix(".mpls")?.parse().ok())
        .collect();
    assert_eq!(want_ids.len(), 143, "the captured fixture has 143 titles");

    let on_disc = ldb_disc::bdj_jar::playlist_numbers(&tree.playlist_dir());
    let ids = ldb_disc::bdj_jar::playlist_ids(&tree.jar_dir(), &on_disc);
    let hits = ids.intersection(&want_ids).count();
    let spurious = ids.len() - hits;
    assert_eq!(ids.len(), 121, "the walk's candidate count on ALIEN");
    assert_eq!(hits, 115, "the walk's ids that are MakeMKV titles");

    // Deterministic null: draw as many ids as the walk found, 500 times, from
    // the disc's own playlist numbers. A 64-bit LCG seeded per draw is enough
    // here; no dependency and no wall-clock randomness.
    let mut pool: Vec<u16> = on_disc.iter().copied().collect();
    let n = ids.len();
    let mut sum_hits = 0usize;
    let mut sum_spurious = 0usize;
    let mut max_hits = 0usize;
    for seed in 0..500u64 {
        let mut state = seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0x1234_5678_9ABC_DEF0);
        for i in (1..pool.len()).rev() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let j = ((state >> 33) as usize) % (i + 1);
            pool.swap(i, j);
        }
        let draw: BTreeSet<u16> = pool[..n].iter().copied().collect();
        let h = draw.intersection(&want_ids).count();
        sum_hits += h;
        sum_spurious += n - h;
        max_hits = max_hits.max(h);
    }
    let mean_hits = sum_hits as f64 / 500.0;
    let mean_spurious = sum_spurious as f64 / 500.0;
    eprintln!(
        "[map]    id null            harvest hits={hits} spurious={spurious}; \
         random mean hits={mean_hits:.1} max={max_hits} mean spurious={mean_spurious:.1}"
    );
    assert!(
        hits > max_hits,
        "the walk's {hits} true ids must beat every random draw (max {max_hits})"
    );
    assert!(
        (spurious as f64) < mean_spurious,
        "the walk's {spurious} spurious ids must beat the null mean {mean_spurious:.1}"
    );
}

/// How many playlists a map covers, for the measurement line.
fn composed_size(map: &SegmentMap) -> usize {
    match map {
        SegmentMap::Covers { names, .. } => names.len(),
        SegmentMap::Absent => 0,
    }
}

/// **A harvested id does not override the navigation's answer.**
///
/// The walk collects every integer constant the bytecode really carries. On
/// ALIEN 750 of the integers 0–999 occur somewhere in the classes, so a hit is
/// not a playlist reference; `00601.mpls` is one (navigation names it too, and
/// MakeMKV lists neither its wrapper nor the clip), and `00067.mpls` is a hit
/// the navigation does **not** name.
///
/// Restoring the old rule — union the harvest in unconditionally — reintroduces
/// an over-promotion this test fails on: `00067` enters the map, and a
/// one-mark wrapper the navigation never named becomes a playlist instead of
/// its `.m2ts`.
#[test]
fn a_harvested_id_cannot_override_the_navigation() {
    let Some(tree) = Tree::of(Disc::Alien) else {
        return;
    };
    let on_disc = ldb_disc::bdj_jar::playlist_numbers(&tree.playlist_dir());
    let harvested = ldb_disc::bdj_jar::playlist_names(&tree.jar_dir(), &on_disc);
    let mobj_bytes = std::fs::read(tree.movie_object()).expect("MovieObject.bdmv");
    let mobj = ldb_disc::mobj::parse(&mobj_bytes).expect("MOBJ magic");
    let hdmv = mobj.playlist_names();
    let hdmv_order = mobj.playlist_order();

    // A real harvest-only id: the scan sees 00067 in the bytecode, the disc's
    // own programs never name it.
    assert!(harvested.contains("00067.mpls"));
    assert!(!hdmv.contains("00067.mpls"));

    let composed = SegmentMap::from_sources(BTreeSet::new(), hdmv_order, harvested.clone());
    assert_eq!(composed.source_label(), "navigation", "the map says where its names came from");
    let SegmentMap::Covers { names, .. } = &composed else {
        panic!("navigation names {} playlists", hdmv.len());
    };
    assert!(
        !names.contains("00067.mpls"),
        "a blind byte-scan hit must not enter a map the navigation can answer"
    );

    // The same shape as a standalone fixture: 00002 is named by navigation and
    // is a title; 00601 wraps a different span of 00061 with one raw mark and
    // is named ONLY by the harvest, so the stream stays the answer.
    let mut playlists: BTreeMap<String, Mpls> = BTreeMap::new();
    playlists.insert("00002.mpls".into(), playlist("00061", 0, 45_000 * 60, 2));
    playlists.insert(
        "00601.mpls".into(),
        playlist("00061", 45_000 * 90, 45_000 * 150, 1),
    );
    let clips = BTreeMap::new();
    let synthetic = SegmentMap::from_sources(
        ["00002.mpls".to_string()],
        ["00002.mpls".to_string()],
        ["00601.mpls".to_string()],
    );
    let selection = select(&playlists, &clips, &synthetic);
    let sources = selected_names(&selection);
    assert!(
        sources.contains("00002.mpls"),
        "the navigation-named title must survive, got {sources:?}"
    );
    assert!(
        sources.contains("00061.m2ts"),
        "the harvest-only wrapper must demote to its stream, got {sources:?}"
    );
    assert!(
        !sources.contains("00601.mpls"),
        "the harvest-only wrapper was promoted back, got {sources:?}"
    );

    // When the navigation names nothing (a BD-J-only disc), the harvest is the
    // fallback and is consulted — the precedence is not "drop the harvest".
    let fallback =
        SegmentMap::from_sources(BTreeSet::new(), BTreeSet::new(), ["00601.mpls".to_string()]);
    assert!(matches!(
        &fallback,
        SegmentMap::Covers { names, .. } if names.contains("00601.mpls")
    ));
}

/// **A selection states its own provenance**, so a caller never has to infer
/// it from the count in `decided_with`: which sources named playlists, how
/// many playlists the map covers, and how many the disc carries.
#[test]
fn a_selection_reports_its_segment_map_sources() {
    let none = SegmentMap::from_sources(BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    assert_eq!(none.source_label(), "none");
    assert!(none.sources().is_empty());

    let navigation = SegmentMap::from_sources(
        BTreeSet::new(),
        ["00002.mpls".to_string()],
        ["00601.mpls".to_string()],
    );
    assert_eq!(navigation.source_label(), "navigation");
    assert_eq!(navigation.sources(), vec![MapSource::Navigation]);

    // The run and the navigation are both statements by the disc, and both count.
    let both = SegmentMap::from_sources(
        ["00002.mpls".to_string()],
        ["00002.mpls".to_string()],
        BTreeSet::new(),
    );
    assert_eq!(both.source_label(), "run+navigation");

    let harvest = SegmentMap::from_sources(
        BTreeSet::new(),
        BTreeSet::new(),
        ["00601.mpls".to_string()],
    );
    assert_eq!(harvest.source_label(), "harvest");

    let mut playlists: BTreeMap<String, Mpls> = BTreeMap::new();
    playlists.insert("00002.mpls".into(), playlist("00061", 0, 45_000 * 60, 2));
    playlists.insert("00601.mpls".into(), playlist("00062", 0, 45_000 * 4, 1));
    let selection = select(&playlists, &BTreeMap::new(), &both);
    assert_eq!(selection.segment_map.source, "run+navigation");
    assert_eq!(selection.segment_map.sources, vec![MapSource::Run, MapSource::Navigation]);
    assert_eq!(selection.segment_map.covers, 1);
    assert_eq!(selection.segment_map.playlists, 2);
    assert!(selection.titles.iter().all(|t| t.detail.is_none()), "select() does not read streams");

    // The JSON contract coldstore parses. The CLI attaches `detail` after select(); the shape is
    // pinned here so a rename cannot silently empty the API's stream columns.
    let mut selection = selection;
    selection.titles[0].detail = Some(ldb_disc::TitleStreams {
        video: "H.265 3840x2160".into(),
        audio: "eng,spa".into(),
        subs: "eng".into(),
        audio_tracks: 2,
        sub_tracks: 1,
    });
    let v = serde_json::to_value(&selection).expect("a selection serializes");
    assert_eq!(v["segment_map"]["source"], "run+navigation");
    assert_eq!(v["segment_map"]["sources"][1], "navigation");
    assert_eq!(v["segment_map"]["covers"], 1);
    assert_eq!(v["segment_map"]["playlists"], 2);
    assert_eq!(v["hidden_under_min_length"], 0);
    assert_eq!(v["titles"][0]["detail"]["video"], "H.265 3840x2160");
    assert_eq!(v["titles"][0]["detail"]["audio_tracks"], 2);
    assert!(v["titles"][0]["why"].as_str().is_some_and(|w| !w.is_empty()));
}

fn playlist(clip: &str, in_time: u32, out_time: u32, marks: usize) -> Mpls {
    Mpls {
        version: "0200".into(),
        items: vec![PlayItem {
            clip: clip.into(),
            codec: "M2TS".into(),
            in_time,
            out_time,
            streams: Vec::new(),
        }],
        marks: (0..marks)
            .map(|i| Mark {
                kind: 1,
                play_item: 0,
                at: i as u32 * 45_000,
            })
            .collect(),
        declared_items: 1,
        subpaths: 0,
        notes: Vec::new(),
    }
}
