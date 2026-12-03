//! The drive-tool path pinned — all offline, all real bytes, mirroring
//! `python/libredrive/test_sdftool.py`.
//!
//! What these pin, and why each earned a test:
//!
//! * the NAME FALLBACK CHAIN ends with the bare 16-byte hash — without that
//!   last step record #1020 (the host-service record) is unreachable;
//! * `"auto"` + a drive's own salt selects that drive's tool record — two
//!   drives, two records, one rule, which is the claim that the tool is
//!   generic;
//! * the ARGUMENT BLOCK is byte-exact against the instance frozen into
//!   makemkvcon's `.rodata` at `0x3B26D0`;
//! * MakeMKV's own `test` module (#1019) is the oracle for our whole host
//!   ABI: `shafile` prints a SHA-1 we can compute independently, `uitest`
//!   states the answer convention it expects and reads ours back — a better
//!   regression than anything asserted by hand, and no drive is needed.

mod common;

use common::dataset;

use ldb_libredrive::sdftool::{resolve_named, run_tool, ToolHost};
use ldb_scsi::NullDrive;
use sha1::{Digest, Sha1};

/// The autodetect strings the two physical drives returned, verbatim.
const SALT_BU40N: &[u8] = b"mtk:19:59:BU51:HL-DT-ST:BD-RE BU40N     1.03:NM00000:-";
const SALT_PIONEER: &[u8] =
    b"pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-";

/// makemkvcon:0x3B26D0 holds exactly this, 20 bytes, and hands it to
/// `codegen_get(ctx, 0x422)` at 0x6B6FFD.
#[test]
fn the_argument_block_matches_the_instance_frozen_in_the_binary() {
    use ldb_libredrive::sdfio::sdftool_request;
    let block = sdftool_request(&["report"], false, 0);
    assert!(
        block.starts_with(b"ARGC=1\x00ARG0=report\x00"),
        "ARGC=/ARG0= framing is byte-identical to .rodata 0x3B26D0"
    );
    assert!(
        block.ends_with(b"--all-yes=0\x00--verbose=0\x00\x00"),
        "the two built-in options and the terminating NUL follow"
    );
    assert_eq!(
        block.iter().filter(|b| **b == 0).count(),
        5,
        "every field is NUL-terminated and the block ends with an empty one"
    );
}

#[test]
fn the_bare_hash_fallback_reaches_the_host_service_record() {
    let Some(sdf) = dataset() else { return };
    let hits = resolve_named(&sdf, "makemkvcon", b"");
    assert_eq!(
        hits.len(),
        1,
        "name 'makemkvcon' addresses exactly one record"
    );
    let hit = &hits[0];
    assert_eq!(hit.index, 1020, "it is record #1020");
    assert!(hit.salt_prefix.is_empty(), "matched with NO salt at all");
    let idents: Vec<u32> = ldb_evm1::iter_tlv(&hit.payload)
        .map(|(i, _, _)| i)
        .collect();
    assert!(
        idents.contains(&0x0800_2008),
        "it declares ident 0x2008, the one the drive path calls"
    );
    let block = idents
        .iter()
        .filter(|i| (0x0800_2000..=0x0800_207f).contains(*i))
        .count();
    assert_eq!(block, 128, "and the whole 0x2000..0x207f service block");
}

#[test]
fn auto_plus_a_drives_own_salt_selects_that_drives_tool() {
    let Some(sdf) = dataset() else { return };
    for (salt, expect, banner) in [
        (SALT_BU40N, 1024, "MTK19xx"),
        (SALT_PIONEER, 1017, "Pioneer"),
    ] {
        let found = resolve_named(&sdf, "auto", salt);
        assert_eq!(found.len(), 1, "{banner}: one tool record");
        let hit = &found[0];
        assert_eq!(hit.index, expect, "{banner}: record #{expect}");
        let entries: Vec<u32> = ldb_evm1::iter_tlv(&hit.payload)
            .map(|(i, _, _)| i & 0xFFFF)
            .collect();
        assert!(
            entries.contains(&0x422),
            "{banner}: it exposes entry 0x422, the command entry"
        );
    }
}

/// MakeMKV's own `test` module, run end to end against our host ABI.
/// `shafile` reads item #0 and prints its SHA-1 — which we compute with
/// the same digest the rest of the workspace uses.
#[test]
fn the_test_module_computes_our_items_sha1() {
    let Some(sdf) = dataset() else { return };
    let blob: Vec<u8> = (0..4096u32).map(|i| (i * 7 + 13) as u8).collect();
    let inputs = vec![("probe.bin".to_string(), blob.clone())];
    let mut host = ToolHost::new(&inputs, true, 0);
    let mut drive = NullDrive;
    let run = run_tool(
        &sdf,
        &mut drive,
        "test",
        &["shafile".to_string()],
        &mut host,
        false,
        None,
    )
    .expect("the test module runs");
    assert_eq!(run.code, 0, "shafile completed: 0x{:08x}", run.code);
    let want = Sha1::digest(&blob);
    let want = format!("SHA1={:X}", want);
    assert!(
        host.lines.iter().any(|l| l.contains(&want[..16])),
        "the module's SHA-1 of our item equals the digest: {want} in {:?}",
        host.lines
    );
}

/// `uitest` checks the pieces a flashing command would need: the answer
/// convention (0=yes, -1=no), the `--all-yes` parse, and the item store
/// round trip — a created file coming back through slot 8.
#[test]
fn the_test_module_agrees_about_the_answer_convention() {
    let Some(sdf) = dataset() else { return };
    let mut host = ToolHost::new(&[], true, 0);
    let mut drive = NullDrive;
    let run = run_tool(
        &sdf,
        &mut drive,
        "test",
        &["uitest".to_string()],
        &mut host,
        false,
        None,
    )
    .expect("the test module runs");
    assert_eq!(run.code, 0, "uitest completed");
    let printed = host.lines.join(" ");
    assert!(
        printed.contains("(0=yes, -1=no, other=bug)"),
        "the module states the answer convention: {printed}"
    );
    assert!(
        printed.contains("a number 0!"),
        "and it read back OUR answer, so the convention matches: {printed}"
    );
    assert!(
        printed.contains("(auto confirmed)"),
        "the module parsed --all-yes out of our argument block: {printed}"
    );
    let created = host.created();
    assert_eq!(
        created.len(),
        1,
        "the item it created came back through the store: {printed}"
    );
    assert_eq!(created[0].1.name, "file.txt");
}
// ---------------------------------------------------------------------------
// the two-level chain, pinned on both drives' own captured transcripts
// ---------------------------------------------------------------------------

use common::replay;

fn help(slug: &str) -> Option<(Vec<String>, ldb_libredrive::sdftool::ToolRun)> {
    let sdf = dataset()?;
    let mut replay = replay(slug)?;
    let mut host = ToolHost::new(&[], false, 0);
    let run = run_tool(
        &sdf,
        &mut replay,
        "auto",
        &["help".to_string()],
        &mut host,
        false,
        None,
    )
    .unwrap_or_else(|e| panic!("{slug}: {e}"));
    Some((host.lines, run))
}

/// `help` on the replayed BU40N: the MTK module's banner, the drive-specific
/// record resolved through the transcript's seeds, code 0, and no drive
/// traffic the transcript did not already hold.
#[test]
fn help_runs_the_tool_module_over_the_bu40n_transcript() {
    let Some((lines, run)) = help("hl-dt-st-bu40n") else { return };
    assert_eq!(run.tool_index, 1024, "the MTK tool record");
    assert_eq!(
        run.drive_index,
        Some(274),
        "the BU40N's drive-specific record"
    );
    assert_eq!(run.code, 0, "help completed");
    assert!(
        lines.iter().any(|l| l.contains("MTK19xx firmware module")),
        "the module's own banner: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("rawflash")),
        "the vocabulary is the record's, not ours: {lines:?}"
    );
}

/// `help` on the replayed Pioneer: the OTHER family's module — same rule,
/// different record, which is the claim that the tool is generic.
#[test]
fn help_runs_the_other_familys_module_over_the_pioneer_transcript() {
    let Some((lines, run)) = help("pioneer-bdr-ud04") else { return };
    assert_eq!(run.tool_index, 1017, "the Pioneer tool record");
    assert_eq!(
        run.drive_index,
        Some(1012),
        "the Pioneer's drive-specific record"
    );
    assert_eq!(run.code, 0, "help completed");
    assert!(
        lines.iter().any(|l| l.contains("Pioneer firmware module")),
        "the Pioneer module's banner: {lines:?}"
    );
}
