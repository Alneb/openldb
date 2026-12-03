//! Which playlist is the feature, when the disc is lying about it.
//!
//! # The hole this closes
//!
//! The feature is normally the longest playlist that a title in `index.bdmv`
//! **statically** names. A BD-J disc names none: its titles are Java programs
//! that pick their playlists at runtime. So the survey fell through to "the
//! longest playlist on the disc" — and said so itself, in its own reason
//! string: *"a measurement, not the disc's own answer"*.
//!
//! That measurement is exactly what a decoy playlist is authored to beat. The
//! disc's own code cannot be fooled the same way, because it has to really play
//! the film — so when a `titles --resolve` scan exists, its reachable set is a
//! better authority than any length heuristic.
//!
//! Asked directly, and it was the right question: *"what the fuck does bd-j do,
//! thats what you should use to get the playlists that actually have the movies
//! and avoid obfuscation"*. It was being run, printed, and then not used.

use ldb_disc::mpls::{Title, TitleShape};
use std::collections::BTreeSet;

fn title(name: &str, unique_seconds: f64, shape: TitleShape) -> Title {
    Title {
        playlist: name.into(),
        seconds: unique_seconds,
        unique_seconds,
        duration: String::new(),
        unique_duration: String::new(),
        play_items: 1,
        distinct_clips: 1,
        clips: vec!["00001".into()],
        chapters: 12,
        shape,
    }
}

/// A decoy that is LONGER than the film loses, if the disc never plays it.
#[test]
fn a_playlist_the_disc_never_plays_cannot_be_the_feature() {
    // The shape of a real obfuscated disc: the decoy is longer, and it is not
    // `Padded`, so the existing counter-measure does not catch it. Length alone
    // picks it every time.
    let titles = vec![
        title("00999.mpls", 7400.0, TitleShape::Feature), // the decoy: longest
        title("00800.mpls", 6996.0, TitleShape::Feature), // the film
        title("00003.mpls", 120.0, TitleShape::Short),    // a menu the disc DOES play
    ];

    // Without the disc's answer, length wins -- and picks the decoy. This is
    // the old behaviour, asserted so the fix is visibly a CHANGE and not a
    // no-op.
    let blind = ldb_disc::pick_feature(&titles).expect("something is the feature");
    assert_eq!(blind.playlist, "00999.mpls", "length alone picks the decoy");

    // The disc's own code plays the film and a menu, and never the decoy.
    let reachable: BTreeSet<String> = ["00800.mpls", "00003.mpls"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let informed =
        ldb_disc::pick_feature_among(&titles, Some(&reachable)).expect("a reachable feature");
    assert_eq!(
        informed.playlist, "00800.mpls",
        "among what the disc really plays, the film is the longest -- the decoy is not a \
         candidate at all"
    );
}

/// The scan narrows the field; it does not replace the ranking.
///
/// A disc's code selects menus and warning clips too, so "the first thing BD-J
/// played" is not the feature. On ALIEN the top-menu Xlet selects `00003.mpls`,
/// a menu. Reachability removes decoys; length and shape still choose the film.
#[test]
fn a_menu_the_disc_plays_is_still_not_the_feature() {
    let titles = vec![
        title("00003.mpls", 120.0, TitleShape::Short),
        title("00800.mpls", 6996.0, TitleShape::Segmented),
    ];
    let reachable: BTreeSet<String> = ["00003.mpls", "00800.mpls"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let got = ldb_disc::pick_feature_among(&titles, Some(&reachable)).unwrap();
    assert_eq!(
        got.playlist, "00800.mpls",
        "the long one, not the first one played"
    );
}

/// A scan that reaches nothing usable must not leave the disc featureless.
#[test]
fn an_unhelpful_scan_falls_back_instead_of_answering_nothing() {
    let titles = vec![title("00800.mpls", 6996.0, TitleShape::Feature)];
    // The scan named a playlist this disc does not have -- a stale cache, or a
    // run that went sideways.
    let reachable: BTreeSet<String> = ["09999.mpls".to_string()].into_iter().collect();
    let got = ldb_disc::pick_feature_among(&titles, Some(&reachable))
        .expect("a disc with a playable title always has a feature");
    assert_eq!(got.playlist, "00800.mpls");
}

/// A scan that reaches ONLY menus is not an answer either.
///
/// MEASURED on ALIEN: the remembered run reaches `00001.mpls` (padded, so not
/// even a candidate) and `00003.mpls` (7.42 s — the top menu). The old rule
/// saw a non-empty reached set and returned the menu as the feature, hiding
/// the disc's `00800.mpls` (1:56:37) behind a `--min-length 120` filter. A
/// reachable set with nothing feature-length in it must fall back to the full
/// set, exactly as a set that named no playlist at all does.
#[test]
fn a_scan_that_reaches_only_short_menus_falls_back_to_the_film() {
    let titles = vec![
        title("00001.mpls", 120.0, TitleShape::Padded),
        title("00003.mpls", 7.424, TitleShape::Short),
        title("00800.mpls", 6996.989, TitleShape::Segmented),
    ];
    let reachable: BTreeSet<String> = ["00001.mpls", "00003.mpls"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let blind = ldb_disc::pick_feature(&titles).expect("a longest playlist");
    let got = ldb_disc::pick_feature_among(&titles, Some(&reachable))
        .expect("a disc with a feature-length playlist has a feature");
    eprintln!(
        "[feature] ALIEN-shaped: blind={} ({:.3}s), informed={} ({:.3}s), \
         scan reached {:?}",
        blind.playlist, blind.unique_seconds, got.playlist, got.unique_seconds, reachable
    );
    assert_eq!(
        got.playlist, "00800.mpls",
        "the 7-second menu the disc plays is not the film just because the scan \
         reached nothing else"
    );
}

/// And a clean playlist still beats a fragmented one of similar length.
#[test]
fn reachability_does_not_undo_the_preference_for_a_clean_playlist() {
    let titles = vec![
        title("00852.mpls", 6996.0, TitleShape::Segmented),
        title("00800.mpls", 6990.0, TitleShape::Feature), // within 5%, cleaner
    ];
    let reachable: BTreeSet<String> = ["00852.mpls", "00800.mpls"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let got = ldb_disc::pick_feature_among(&titles, Some(&reachable)).unwrap();
    assert_eq!(
        got.playlist, "00800.mpls",
        "a clean playlist wins a near tie"
    );
}
