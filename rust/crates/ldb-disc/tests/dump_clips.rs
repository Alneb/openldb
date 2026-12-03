//! Read a real disc's CLIPINF and print what each clip actually contains.
//!
//! Runs on the committed ALIEN skeleton; `$LDB_TREE` names another disc's dump
//! (the directory holding `BDMV/`). A missing tree fails.
//!
//! This is the reader whose absence made MakeMKV's track list unreachable: a
//! playlist's STN table is a selection, the clip's program map is the
//! inventory, and MakeMKV prints the inventory.

mod common;

use ldb_disc::clpi;

#[test]
fn every_clip_parses_and_reports_its_inventory() {
    let Some(tree) = common::Tree::investigated() else {
        return;
    };
    let files = common::files_with_ext(&tree.clipinf_dir(), "clpi");
    assert!(!files.is_empty(), "no .clpi under {}", tree.describe());
    eprintln!("[clpi] {} clip(s) in {}", files.len(), tree.describe());
    for (name, data) in &files {
        let Some(c) = clpi::parse(data) else {
            panic!("{name}: not a CLIPINF file (magic is not HDMV)");
        };
        let (v, a, s) = c.counts();
        eprintln!(
            "[clpi] {name:14} v{}  type {}/{}  {:>10} packets = {:>12} B  {:>9.1}s  {v}v {a}a {s}s",
            c.version,
            c.clip_stream_type,
            c.application_type,
            c.source_packets,
            c.stream_bytes(),
            c.seconds(),
        );
        for st in c.streams() {
            eprintln!(
                "[clpi]     {:>4x} {:<22} {:<10} {:<20} {}",
                st.pid, st.codec, st.language, st.resolution, st.frame_rate
            );
        }
        for n in &c.notes {
            eprintln!("[clpi]     NOTE: {n}");
        }
        // Structural invariants that a wrong offset would break immediately.
        assert!(!c.version.is_empty(), "{name}: no version");
        assert!(c.source_packets > 0, "{name}: zero source packets");
        assert!(
            !c.streams().is_empty(),
            "{name}: no streams in the program map"
        );
        assert!(
            c.atc_sequences.iter().all(|a| !a.stc.is_empty()),
            "{name}: an ATC sequence with no STC sequence"
        );
    }
}
