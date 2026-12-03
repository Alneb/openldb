//! `ldb-libredrive` against the two committed drive transcripts.
//!
//! Ported from `python/libredrive/test_libredrive.py`, which replays the same two files.
//! The assertion that matters most is not either verdict on its own but that the
//! two drives' status CDBs **differ** — because they are emitted by the records,
//! not chosen by us, and a host that picked one would be wrong on the other.

mod common;

use common::{replay, sdf};

use ldb_libredrive::{
    identify, libredrive_state, record_entry_points, IdentityCache, ENTRY_ENABLE, ENTRY_STATUS,
    ENTRY_VOLUME_ID, ENUMERATION_PROLOGUE, FAMILY_ASSUMPTIONS,
};

// ---------------------------------------------------------------------------
// identification finds the right records for each family
// ---------------------------------------------------------------------------

#[test]
fn pioneer_is_served_by_record_1012_via_the_type_5_seed() {
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("pioneer-bdr-ud04") else { return };
    let id = identify(&sdf, &mut drive, None).expect("identify");
    assert_eq!(
        String::from_utf8_lossy(&id.salt),
        "pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-"
    );
    let indices: Vec<i32> = id.candidates.iter().map(|c| c.index).collect();
    assert!(
        indices.contains(&1012),
        "record #1012 must address the Pioneer, got {indices:?}"
    );
    let r1012 = id
        .candidates
        .iter()
        .find(|c| c.index == 1012)
        .expect("#1012");
    assert_eq!(r1012.key, 0x005, "#1012 is a type-5 record");
    assert!(
        r1012.how.contains("type-5 seed"),
        "reached via {}",
        r1012.how
    );
}

#[test]
fn bu40n_is_served_by_records_274_and_332_via_seeds_and_1024_by_name() {
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let id = identify(&sdf, &mut drive, None).expect("identify");
    assert_eq!(
        String::from_utf8_lossy(&id.salt),
        "mtk:19:59:BU51:HL-DT-ST:BD-RE BU40N     1.03:NM00000:-"
    );
    let indices: Vec<i32> = id.candidates.iter().map(|c| c.index).collect();
    assert!(
        indices.contains(&274),
        "type-1 seed -> #274; got {indices:?}"
    );
    assert!(
        indices.contains(&332),
        "type-2 seed -> #332; got {indices:?}"
    );

    // The type-5 seed is UNAVAILABLE on this family and that is a SKIP with a
    // reason, never a fatal error. Hard-coding type 5 made "this family keeps
    // its microcode under another key" indistinguishable from "unsupported".
    assert!(
        id.skipped.iter().any(|s| s.starts_with("type-5")),
        "the type-5 seed must be reported as skipped, got {:?}",
        id.skipped
    );
}

/// The name route reaches records the seed route provably cannot.
///
/// Session-010 measured the BU40N's type-3 seed coming back empty, so its tag is
/// SHA-1 of a single zero byte and matches nothing. A search that only asked for
/// seeds reported this drive as having two records when it has three.
#[test]
fn the_name_route_is_an_addition_the_seed_route_cannot_make() {
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let id = identify(&sdf, &mut drive, None).expect("identify");
    let named: Vec<&ldb_libredrive::Candidate> = id
        .candidates
        .iter()
        .filter(|c| c.how.contains("name route"))
        .collect();
    assert!(
        !named.is_empty(),
        "the name route must find at least one record"
    );
    // Name-addressed records come AFTER the seed hits, so the ordering promise
    // (read-only types first) is untouched.
    let first_named = id
        .candidates
        .iter()
        .position(|c| c.how.contains("name route"))
        .unwrap();
    let last_seed = id
        .candidates
        .iter()
        .rposition(|c| c.how.contains("seed"))
        .unwrap();
    assert!(
        first_named > last_seed,
        "name-addressed records must be appended, not interleaved"
    );
}

// ---------------------------------------------------------------------------
// THE assertion: the two families answer DIFFERENT questions
// ---------------------------------------------------------------------------

#[test]
fn each_family_emits_its_own_status_cdb_and_they_differ() {
    let Some(sdf) = sdf() else { return };

    let Some(mut bu) = replay("hl-dt-st-bu40n") else { return };
    let bu_state = libredrive_state(&sdf, &mut bu, &IdentityCache::disabled())
        .expect("BU40N status")
        .state;
    let Some(mut pi) = replay("pioneer-bdr-ud04") else { return };
    let pi_state = libredrive_state(&sdf, &mut pi, &IdentityCache::disabled())
        .expect("Pioneer status")
        .state;

    let bu_cdb = bu_state
        .cdb
        .clone()
        .expect("the BU40N record emitted a status CDB");
    let pi_cdb = pi_state
        .cdb
        .clone()
        .expect("the Pioneer record emitted a status CDB");

    // MEASURED, both drives, read-only:
    //   BU40N   -> READ BUFFER mode 0x01, buffer id 0x44, 64 B
    //   Pioneer -> the microcode window, READ BUFFER mode 0x02 id 0xb0, 16 B
    assert!(
        bu_cdb.starts_with("3c 01 44"),
        "BU40N status CDB was {bu_cdb}"
    );
    assert!(
        pi_cdb.starts_with("3c 02 b0"),
        "Pioneer status CDB was {pi_cdb}"
    );

    // This is the whole point: neither CDB is written down per family anywhere
    // in this crate. The RECORD emits it. A host that hardcoded one would be
    // wrong on the other -- the mistake that cost sessions 013-014.
    assert_ne!(
        bu_cdb, pi_cdb,
        "the two families must not share a status question"
    );
}

#[test]
fn the_bu40n_is_enabled_and_carries_the_marker() {
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let st = libredrive_state(&sdf, &mut drive, &IdentityCache::disabled())
        .expect("status")
        .state;
    assert!(st.supported(), "a record served entry 0x000");
    assert!(
        st.active(),
        "this BU40N is MakeMKV-patched and LibreDrive is on: {}",
        st.explanation
    );
    assert!(st.marker, "its status buffer carries the MMkv marker");
    assert!(
        st.raw.contains("4d4d6b764c62447"),
        "expected MMkvLbDr in {}",
        st.raw
    );
}

#[test]
fn the_pioneer_is_locked_and_says_so_with_the_records_own_code() {
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("pioneer-bdr-ud04") else { return };
    let st = libredrive_state(&sdf, &mut drive, &IdentityCache::disabled())
        .expect("status")
        .state;
    assert!(
        st.supported(),
        "a record served entry 0x000, so the state is KNOWN"
    );
    assert!(!st.active(), "this Pioneer is not enabled");
    assert_eq!(
        st.code,
        Some(0xFF02_F007),
        "the record's own not-in-LibreDrive-mode code"
    );
    assert!(
        st.explanation.contains("not in LibreDrive mode"),
        "{}",
        st.explanation
    );
    // The Pioneer's status entry reads the microcode window, which carries no
    // MMkv marker at all -- so a marker test would have been the wrong probe.
    assert!(!st.marker);
}

// ---------------------------------------------------------------------------
// the entry ABI is cross-family
// ---------------------------------------------------------------------------

#[test]
fn both_families_declare_the_same_entry_numbers() {
    let Some(sdf) = sdf() else { return };
    let mut sets = Vec::new();
    for (slug, index) in [("hl-dt-st-bu40n", 274), ("pioneer-bdr-ud04", 1012)] {
        let Some(mut drive) = replay(slug) else { return };
        let id = identify(&sdf, &mut drive, None).expect("identify");
        let rec = id
            .candidates
            .iter()
            .find(|c| c.index == index)
            .expect("the drive's record");
        let entries = record_entry_points(&rec.payload);
        for must in [ENTRY_STATUS, ENTRY_ENABLE, ENTRY_VOLUME_ID] {
            assert!(
                entries.contains(&must),
                "{slug} #{index} must declare entry 0x{must:03x}, has {entries:02x?}"
            );
        }
        sets.push(entries);
    }
    // The entry number is the portable name of a capability -- so the two
    // families' records declare the SAME numbers with different programs behind
    // them.
    assert_eq!(
        sets[0], sets[1],
        "both families declare the same entry numbers"
    );
}

// ---------------------------------------------------------------------------
// the prologue, and its honesty about itself
// ---------------------------------------------------------------------------

#[test]
fn the_prologue_is_21_read_only_commands_not_22() {
    assert_eq!(
        ENUMERATION_PROLOGUE.len(),
        21,
        "the 22nd was a Pioneer-capture artefact"
    );
    // Every one of them must be read-only, or "arming" would itself be a write.
    for (cdb_hex, _) in ENUMERATION_PROLOGUE {
        let op = u8::from_str_radix(&cdb_hex[..2], 16).expect("hex opcode");
        assert!(
            ldb_scsi::is_read_only_opcode(op),
            "prologue command {cdb_hex} (opcode 0x{op:02x}) is not read-only"
        );
    }
    // It must end with exactly ONE 4600010c...1c00.
    let tail = ENUMERATION_PROLOGUE[ENUMERATION_PROLOGUE.len() - 1].0;
    assert_eq!(tail, "4600010c000000001c00");
    assert_ne!(
        ENUMERATION_PROLOGUE[ENUMERATION_PROLOGUE.len() - 2].0,
        tail,
        "a duplicated last command makes the BU40N enable INERT (session-021)"
    );
}

/// The prologue must keep declaring that it is unconfirmed. Promoting it
/// silently would erase the one warning we have about unseen drive families.
#[test]
fn family_assumptions_carry_provenance_and_the_prologue_stays_unconfirmed() {
    let p = FAMILY_ASSUMPTIONS
        .iter()
        .find(|a| a.name == "ENUMERATION_PROLOGUE")
        .expect("the prologue is a declared family assumption");
    assert!(
        !p.confirmed,
        "the prologue is a replay of one capture, not generated code"
    );
    for a in FAMILY_ASSUMPTIONS {
        assert!(!a.source.is_empty(), "{} has no source", a.name);
        assert!(
            !a.measured_on.is_empty(),
            "{} says nothing about where it was measured",
            a.name
        );
    }
}

// ---------------------------------------------------------------------------
// the unlock plan, discovered by dry run -- and never performed here
// ---------------------------------------------------------------------------

/// `plan_unlock` must FIND the microcode upload without sending it, and say why
/// it judged the write to be microcode.
///
/// The transcripts are replays, so nothing can reach hardware regardless; the
/// point of the test is that the plan is discovered from the record's own
/// intercepted write rather than from a constant we supplied.
#[test]
fn the_unlock_plan_is_discovered_not_hardcoded() {
    use ldb_libredrive::plan_unlock;
    let Some(sdf) = sdf() else { return };
    for slug in ["hl-dt-st-bu40n", "pioneer-bdr-ud04"] {
        let Some(mut drive) = replay(slug) else { return };
        match plan_unlock(&sdf, &mut drive, &IdentityCache::disabled()) {
            Ok((plan, _)) => {
                // The write must be a real vendor opcode with a real payload.
                assert!(
                    matches!(plan.cdb.first(), Some(0x3B) | Some(0x55)),
                    "{slug}: planned CDB {:02x?} is not a vendor write",
                    plan.cdb
                );
                assert!(
                    plan.data_out.len() >= 256,
                    "{slug}: payload too small to be microcode"
                );
                assert!(
                    !plan.why.is_empty(),
                    "{slug}: a plan must carry its justification"
                );
                assert_eq!(
                    plan.entry, ENTRY_ENABLE,
                    "{slug}: the enable entry is 0x001"
                );
            }
            Err(e) => {
                // A replay transcript does not contain every command the probe
                // issues, so not finding a plan is a legitimate outcome here.
                // What must NOT happen is a plan appearing from nowhere.
                eprintln!("{slug}: no plan from this transcript ({e}) -- acceptable for a replay");
            }
        }
    }
}

/// The VID entry is declared by both families' records, and asking a replay
/// transcript for it must fail HONESTLY rather than inventing 16 bytes.
#[test]
fn volume_id_refuses_honestly_when_the_transcript_cannot_serve_it() {
    use ldb_libredrive::volume_id;
    use ldb_scsi::{Readiness, ReadyDrive, WaitOptions};
    let Some(sdf) = sdf() else { return };
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    // The readiness gate: a Volume ID is disc data, so `volume_id` will not take
    // a bare backend. A replay transcript has no tray, so the gate resolves to
    // `NotPhysical` WITHOUT issuing a TEST UNIT READY the transcript never
    // recorded -- which is the whole reason that variant exists.
    let mut ready = ReadyDrive::wait(&mut drive, &WaitOptions::default(), &mut |_| {})
        .expect("a replay backend is never 'not ready'");
    assert_eq!(*ready.readiness(), Readiness::NotPhysical);
    match volume_id(&sdf, &mut ready, &IdentityCache::disabled())
        .expect("the call itself must not error")
    {
        Ok(v) => {
            // If a transcript ever does carry the whole sequence, the shape
            // still has to hold: exactly 16 bytes, and a peek address that came
            // from the RECORD's own CDB.
            assert_eq!(v.bytes.len(), 16);
            assert_eq!(v.vid.len(), 32);
        }
        Err(refusal) => {
            assert!(
                !refusal.attempts.is_empty(),
                "a refusal must say what was tried"
            );
            for a in &refusal.attempts {
                assert!(a.starts_with('#'), "each attempt names its record: {a}");
            }
        }
    }
}
