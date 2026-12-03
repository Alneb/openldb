//! Summarise every `.mpls` of a disc, for investigating a real one.
//!
//! Runs on the committed ALIEN skeleton; `$LDB_TREE` names another disc's dump.
//! It answers "what IS all this" without a drive, and asserts only that every
//! playlist file parses.

mod common;

#[test]
fn dump_playlists() {
    let Some(tree) = common::Tree::investigated() else {
        return;
    };
    let on_disk = common::files_with_ext(&tree.playlist_dir(), "mpls").len();
    let parsed = tree.playlists();
    assert_eq!(
        parsed.len(),
        on_disk,
        "every .mpls in {} parses",
        tree.describe()
    );
    let mut rows: Vec<_> = parsed
        .iter()
        .map(|(name, m)| ldb_disc::mpls::summarise(name, m))
        .collect();
    rows.sort_by(|a, b| b.unique_seconds.partial_cmp(&a.unique_seconds).unwrap());
    eprintln!(
        "[mpls]   {} playlist(s), longest DISTINCT content first",
        rows.len()
    );
    for t in &rows {
        eprintln!(
            "[mpls]   {:<12} {:>9} unique  {:>9} total  {:>4} item(s)  {:>2} clip(s) {:>3} chapter(s)  clips {}",
            t.playlist, t.unique_duration, t.duration, t.play_items, t.distinct_clips,
            t.chapters, t.clips.join(",")
        );
    }
}

/// The stream table of one playlist (`$LDB_ONE`, default `00001.mpls`).
#[test]
fn dump_streams() {
    let Some(tree) = common::Tree::investigated() else {
        return;
    };
    let which = std::env::var("LDB_ONE").unwrap_or_else(|_| "00001.mpls".into());
    let parsed = tree.playlists();
    let m = parsed
        .get(&which)
        .unwrap_or_else(|| panic!("no {which} in {}", tree.describe()));
    eprintln!("[stn]    {which}: {} PlayItem(s)", m.items.len());
    let first = m
        .items
        .first()
        .unwrap_or_else(|| panic!("{which} has no PlayItem"));
    for s in &first.streams {
        eprintln!(
            "[stn]    {:<15} pid {:#06x}  {:<22} {:<10} {:<20} {}",
            format!("{:?}", s.kind),
            s.pid,
            s.codec,
            s.resolution,
            s.frame_rate,
            s.language
        );
    }
}
