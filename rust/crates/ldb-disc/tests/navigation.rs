//! The disc's own navigation structures: `index.bdmv` and `MovieObject.bdmv`.
//!
//! Every test here is pinned to bytes that were MEASURED, not imagined: the
//! index is the real 240-byte file from MY_OWN_PRIVATE_IDAHO, and the movie
//! objects are assembled from instruction words copied out of that disc's own
//! 35,658-byte `MovieObject.bdmv`. Neither carries key material, which is why
//! they can live in the repository when the stream fixtures cannot.

use ldb_disc::index::{self, ObjectKind, ObjectRef};
use ldb_disc::mobj::{self, Branch, Group};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// index.bdmv -- the real file
// ---------------------------------------------------------------------------

/// `/BDMV/index.bdmv`, verbatim, 240 bytes.
const INDEX_REAL: &str = concat!(
    "494e4458303230300000004e0000000000000000000000000000000000000000000000000000000000000022",
    "000050726f7669646572204e616d65000000000000000000000000000000000000000000009e800000008000",
    "36353533350080000000c000303030303000000ba00000008000303030303100a00000008000303030303200",
    "700000004000000000000000a00000008000303030303300a000000080003030303034007000000040000000",
    "0000000070000000400000000000000070000000400000000000000070000000400000000000000070000000",
    "4000000000000000600000000000000200000000",
);

fn real_index() -> Vec<u8> {
    let b = unhex(INDEX_REAL);
    assert_eq!(b.len(), 240, "the fixture must be the file's own length");
    b
}

#[test]
fn the_real_index_names_eleven_titles_and_the_walk_closes_on_the_file() {
    let ix = index::parse(&real_index()).expect("INDX magic");
    assert_eq!(ix.version, "0200");
    assert_eq!(ix.titles.len(), 11, "the disc declares eleven titles");
    // THE arithmetic check: the last entry must end exactly where the file does.
    // A stride that is wrong by two bytes still produces a plausible list, and
    // this is the assertion that would catch it.
    assert_eq!(ix.walked_to, ix.file_len);
    assert!(
        ix.notes.is_empty(),
        "a clean file must produce no notes: {:?}",
        ix.notes
    );
}

#[test]
fn hdmv_and_bdj_entries_are_read_as_the_different_things_they_are() {
    // The bug this replaced read a 5-byte BDJO name out of EVERY entry, which
    // silently turned seven HDMV titles into BD-J ones -- and session-031
    // published "11 titles, every one BD-J" on the strength of it.
    let ix = index::parse(&real_index()).unwrap();
    let kinds: Vec<ObjectKind> = ix.titles.iter().map(|t| t.kind).collect();
    assert_eq!(kinds.iter().filter(|k| **k == ObjectKind::Bdj).count(), 4);
    assert_eq!(kinds.iter().filter(|k| **k == ObjectKind::Hdmv).count(), 7);

    assert_eq!(ix.titles[0].object, ObjectRef::Bdjo("00001".into()));
    assert_eq!(ix.titles[2].object, ObjectRef::MovieObject(0));
    assert_eq!(ix.titles[10].object, ObjectRef::MovieObject(2));
    // And the two fixed slots, which are BD-J on this disc.
    assert_eq!(
        ix.first_playback.as_ref().unwrap().object,
        ObjectRef::Bdjo("65535".into())
    );
    assert_eq!(
        ix.top_menu.as_ref().unwrap().object,
        ObjectRef::Bdjo("00000".into())
    );
}

#[test]
fn an_index_whose_section_runs_past_the_file_is_reported_not_walked() {
    let mut b = real_index();
    // Enlarge the Indexes length so it claims more than the file holds.
    b[0x4e..0x52].copy_from_slice(&0xFFFF_0000u32.to_be_bytes());
    let ix = index::parse(&b).expect("the magic is still there");
    assert!(
        ix.titles.is_empty(),
        "nothing may be decoded from a section that does not fit"
    );
    assert!(
        ix.notes.iter().any(|n| n.contains("runs past")),
        "{:?}",
        ix.notes
    );
}

#[test]
fn something_that_is_not_an_index_is_refused_by_magic() {
    assert!(index::parse(&[0u8; 240]).is_none());
}

// ---------------------------------------------------------------------------
// MovieObject.bdmv -- assembled from the disc's own instruction words
// ---------------------------------------------------------------------------

/// `move r4075, <imm>` — opcode word taken from object 2, command 126.
const MOVE_IMM: u32 = 0x5040_0001;
/// `JUMP_TITLE <reg>` — from object 2, command 127.
const JUMP_TITLE_REG: u32 = 0x2101_0000;
/// `PLAY_PL <reg>` — from object 3, command 286.
const PLAY_PL_REG: u32 = 0x2200_0000;
/// `goto <imm>` — from object 2, command 4.
const GOTO_IMM: u32 = 0x2081_0000;
/// The general register this disc computes its playlist and title ids in.
const R: u32 = 0xfeb;

/// Build a `MovieObject.bdmv` around the given objects, each a list of
/// `(opcode, dst, src)` words. The 40-byte header and the section length are
/// what the parser navigates by, so building them here exercises the same
/// arithmetic the real file does.
fn build(objects: &[Vec<(u32, u32, u32)>]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_be_bytes()); // reserved
    body.extend_from_slice(&(objects.len() as u16).to_be_bytes());
    for cmds in objects {
        body.push(0x80); // resume_intention set, like the disc's own objects
        body.push(0);
        body.extend_from_slice(&(cmds.len() as u16).to_be_bytes());
        for (op, dst, src) in cmds {
            body.extend_from_slice(&op.to_be_bytes());
            body.extend_from_slice(&dst.to_be_bytes());
            body.extend_from_slice(&src.to_be_bytes());
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"MOBJ0200");
    out.extend_from_slice(&0u32.to_be_bytes()); // ExtensionData: none
    out.extend_from_slice(&[0u8; 28]);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn the_object_walk_lands_exactly_on_the_section_end() {
    let m = mobj::parse(&build(&[
        vec![(MOVE_IMM, R, 4), (JUMP_TITLE_REG, R, 0)],
        vec![(GOTO_IMM, 0, 0)],
    ]))
    .expect("MOBJ magic");
    assert_eq!(m.objects.len(), 2);
    assert_eq!(
        m.walked_to, m.section_end,
        "a stride error shows up here and nowhere else"
    );
    assert!(m.notes.is_empty(), "{:?}", m.notes);
}

#[test]
fn the_instruction_words_decode_to_what_the_disc_means_by_them() {
    let m = mobj::parse(&build(&[vec![
        (MOVE_IMM, R, 4),
        (JUMP_TITLE_REG, R, 0),
        (PLAY_PL_REG, R, 0),
        (GOTO_IMM, 7, 0),
    ]]))
    .unwrap();
    let c = &m.objects[0].commands;
    assert_eq!(c[0].group, Group::Set);
    assert!(c[0].imm_src, "the value being moved is an immediate");
    assert_eq!(c[1].branch, Some(Branch::JumpTitle));
    assert_eq!(c[2].branch, Some(Branch::PlayPl));
    assert_eq!(c[3].branch, Some(Branch::Goto));
    assert_eq!(c[0].disassemble(), "move r4075, 4");
    assert_eq!(c[1].disassemble(), "JUMP_TITLE r4075");
    assert_eq!(c[3].disassemble(), "goto 7");
}

#[test]
fn a_playlist_id_moved_into_a_register_is_resolved() {
    // This is the disc's actual idiom: no PLAY_PL on MY_OWN_PRIVATE_IDAHO names
    // a playlist directly. Refusing to look one instruction back would report
    // "not knowable" about something the program states outright.
    let m = mobj::parse(&build(&[vec![(MOVE_IMM, R, 750), (PLAY_PL_REG, R, 0)]])).unwrap();
    let r = m.resolve(0);
    assert_eq!(r.playlists, vec![750]);
    assert_eq!(r.playlist_files(), vec!["00750.mpls"]);
    assert!(
        !r.runtime_chosen,
        "the value was decided, so nothing is left to run-time"
    );
}

#[test]
fn a_title_number_moved_into_a_register_is_resolved() {
    let m = mobj::parse(&build(&[vec![(MOVE_IMM, R, 4), (JUMP_TITLE_REG, R, 0)]])).unwrap();
    assert_eq!(
        m.resolve(0).titles,
        vec![4],
        "object 2 of the real disc does exactly this"
    );
}

#[test]
fn a_value_is_not_carried_across_a_basic_block_boundary() {
    // The write and the use are one instruction apart, but control can arrive at
    // the use from the `goto` as well, and on that path the register holds
    // something else. Reporting 750 here would be inventing an answer.
    let m = mobj::parse(&build(&[vec![
        (GOTO_IMM, 2, 0),    // 0: jump over the move
        (MOVE_IMM, R, 750),  // 1
        (PLAY_PL_REG, R, 0), // 2: a block start, because 0 targets it
    ]]))
    .unwrap();
    let o = &m.objects[0];
    assert!(
        o.block_starts().contains(&2),
        "a goto target begins a block"
    );
    assert!(
        o.playlists().is_empty(),
        "nothing may be claimed across the boundary"
    );
    assert!(
        m.resolve(0).runtime_chosen,
        "and the reason must be reported, not swallowed"
    );
}

#[test]
fn a_move_guarded_by_a_compare_does_not_decide_the_register() {
    // A failed HDMV compare skips the next command, so `eq r, 1; move r, 751`
    // leaves the register at 750 OR 751. Reporting 751 would be a confident
    // wrong playlist; the honest answer is that running the program decides.
    const EQ_IMM: u32 = 0x4840_0200; // two operands, COMPARE group, imm src, eq
    let guarded = vec![
        (MOVE_IMM, R, 750),
        (EQ_IMM, R, 1),
        (MOVE_IMM, R, 751),
        (PLAY_PL_REG, R, 0),
    ];
    let m = mobj::parse(&build(&[guarded])).unwrap();
    assert_eq!(m.objects[0].commands[1].group, Group::Compare);
    assert!(m.objects[0].is_guarded(2));
    assert!(m.objects[0].playlists().is_empty());
    assert!(m.resolve(0).runtime_chosen);

    // A compare that guards something ELSE leaves the earlier move standing.
    const NOP: u32 = 0;
    let unrelated = vec![
        (MOVE_IMM, R, 750),
        (EQ_IMM, R, 1),
        (NOP, 0, 0),
        (PLAY_PL_REG, R, 0),
    ];
    let m = mobj::parse(&build(&[unrelated])).unwrap();
    // The nop is a BRANCH-group word, so it ends the block: still not carried.
    assert!(m.objects[0].playlists().is_empty());
    const AND_IMM: u32 = MOVE_IMM | 0x09; // a SET-group write to ANOTHER register
    let other = vec![
        (MOVE_IMM, R, 750),
        (EQ_IMM, R, 1),
        (AND_IMM, R + 1, 0),
        (PLAY_PL_REG, R, 0),
    ];
    let m = mobj::parse(&build(&[other])).unwrap();
    assert_eq!(m.objects[0].playlists(), [750]);
}

#[test]
fn a_file_that_ends_inside_its_header_is_reported_not_refused() {
    let whole = build(&[vec![(GOTO_IMM, 0, 0)]]);
    let m = mobj::parse(&whole[..0x30]).expect("the magic is there, so it parses");
    assert!(m.objects.is_empty());
    assert!(
        m.notes.iter().any(|n| n.contains("object count")),
        "{:?}",
        m.notes
    );
}

#[test]
fn a_register_written_by_arithmetic_is_unknown_rather_than_stale() {
    // `add r, 1` is a write this decoder deliberately does not model. The
    // register must become unknown; leaving the earlier constant in place would
    // make PLAY_PL report the pre-arithmetic value with full confidence.
    const ADD_IMM: u32 = MOVE_IMM | 0x03; // same word shape, set_opt 3 == add
    let m = mobj::parse(&build(&[vec![
        (MOVE_IMM, R, 750),
        (ADD_IMM, R, 1),
        (PLAY_PL_REG, R, 0),
    ]]))
    .unwrap();
    assert!(m.objects[0].playlists().is_empty());
    assert!(m.resolve(0).runtime_chosen);
}

#[test]
fn jumps_between_objects_are_followed_and_cycles_terminate() {
    const JUMP_OBJECT_IMM: u32 = 0x2180_0000; // BRANCH/JUMP/JUMP_OBJECT, imm dst
    let m = mobj::parse(&build(&[
        vec![(JUMP_OBJECT_IMM, 1, 0)],
        vec![
            (MOVE_IMM, R, 1),
            (PLAY_PL_REG, R, 0),
            (JUMP_OBJECT_IMM, 0, 0),
        ],
    ]))
    .unwrap();
    let r = m.resolve(0);
    assert_eq!(r.playlists, vec![1], "the playlist is one object away");
    assert_eq!(
        r.via,
        vec![0, 1],
        "and the path is reported, not just the answer"
    );
}

#[test]
fn an_object_the_index_names_but_the_file_lacks_is_not_invented() {
    let m = mobj::parse(&build(&[vec![(GOTO_IMM, 0, 0)]])).unwrap();
    assert!(m.get(7).is_none());
    let r = m.resolve(7);
    assert!(r.playlists.is_empty());
    assert_eq!(
        r.via,
        vec![7],
        "the missing object is still named in the path"
    );
}

#[test]
fn something_that_is_not_a_movie_object_file_is_refused_by_magic() {
    assert!(mobj::parse(&[0u8; 64]).is_none());
}
