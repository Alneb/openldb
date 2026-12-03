//! The keystore: import, lookup, write-back, and the promises it makes.

use ldb_keystore::*;

/// Open a store whose BOTH roots are under the temp dir.
///
/// `Store::open` defaults the cache to `~/.cache/openldb`, which is right for a
/// user and wrong for a test: a test that writes into the real home leaves
/// litter and can pass because of state another run left behind.
fn store(dir: &std::path::Path) -> Store {
    Store::open_at(dir.to_path_buf(), dir.join("cache")).unwrap()
}

fn temp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "ldb-keystore-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A `keydb.cfg` in the shape a real one has -- including the three things the
/// v1 importer dropped on the floor: the `U` (CPS unit key) fields, the `HC`
/// host-certificate line, and the trailing notes.
///
/// Every key VALUE here is fake. What is under test is the LINE SHAPE.
const KEYDB: &str = "\
| DK | DEVICE_KEY 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF | DEVICE_NODE 0x0C00 \
| KEY_UV 0x00000A00 | KEY_U_MASK_SHIFT 0x0B ; MKBv49-MKBv71
| PK | 0xFEEDFACEFEEDFACEFEEDFACEFEEDFACE ; MKBv63
| HC | HOST_PRIV_KEY 0xC0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00 \
| HOST_CERT 0x0203005CFFFF8000BAADF00DBAADF00DBAADF00D ; Revoked in MKBv72
0x0102030405060708090A0B0C0D0E0F1011121314 = SOME_MOVIE | D | 2009-05-19 \
| M | 0x11223344556677889900aabbccddeeff | V | 0x0f1e2d3c4b5a69788796a5b4c3d2e1f0 \
| U | 1-0xABADCAFEABADCAFEABADCAFEABADCAFE | U | 2-0xBADDC0DEBADDC0DEBADDC0DEBADDC0DE \
; MKBv68/FindVUK 1.24 - VolumeSize: 37672976384 (BD)
";

#[test]
fn the_import_keeps_every_key_the_catalogue_states() {
    // THE BUG THIS PINS: v1 modelled `M`, `I` and `V` and dropped `U`, so a
    // store mirrored from a 186,245-row catalogue reported `unit_keys: []` on
    // every single row while the file it was built from listed them in the
    // clear. The unit key is the key that DECRYPTS; the VUK only unwraps it.
    let dir = temp("import-full");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();

    let d = s
        .disc("0102030405060708090a0b0c0d0e0f1011121314")
        .expect("the disc");
    assert_eq!(
        d.unit_keys,
        vec![
            "abadcafeabadcafeabadcafeabadcafe",
            "baddc0debaddc0debaddc0debaddc0de"
        ],
        "both CPS unit keys, in catalogue order"
    );
    assert_eq!(d.date.as_deref(), Some("2009-05-19"));
    // Everything below is read OUT of the trailing note -- the only place the
    // catalogue states any of it.
    assert_eq!(d.mkb_version, Some(68));
    assert_eq!(d.volume_size, Some(37_672_976_384));
    assert_eq!(d.media.as_deref(), Some("BD"));
    assert!(
        d.note.contains("FindVUK 1.24"),
        "the unmodelled part is kept verbatim"
    );

    // The host certificate: present in the file, and formerly parsed to nothing
    // because its fields are `NAME 0xVALUE` and the reader demanded bare hex.
    assert_eq!(s.doc.aacs1.hosts.len(), 1, "the HC line must survive");
    let hc = &s.doc.aacs1.hosts[0];
    assert_eq!(hc.private_key, "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00");
    assert!(hc.cert.starts_with("0203005cffff8000"));
    assert_eq!(
        hc.revoked_from_mkb,
        Some(72),
        "a revoked credential must say so"
    );

    // The processing key's comment is its MKB range, and it used to be split
    // off and discarded.
    assert_eq!(s.doc.aacs1.processing_keys[0].mkb_versions, vec![63]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_v1_store_is_migrated_not_refused() {
    // Refusing would tell a user their 180k-row store is unreadable by the tool
    // that wrote it. Nothing is dropped: v1's fields are a subset of v2's, and
    // the only value that changes representation is the timestamp.
    let dir = temp("migrate");
    std::fs::write(
        dir.join("keystore.json"),
        r#"{"schema":"ldb-keystore/1","sources":[],"aacs1":{"device_keys":[],
           "processing_keys":[],"host":{}},"aacs2":{"device_keys":[],"processing_keys":[],
           "host":{}},"discs":{"aa":{"title":"OLD","vuk":"00112233445566778899aabbccddeeff",
           "first_seen":"1787868454","last_seen":"1787868454"}},"drives":{}}"#,
    )
    .unwrap();
    let s = store(&dir);
    assert_eq!(s.doc.schema, SCHEMA, "loaded and upgraded in place");
    let d = s.disc("aa").expect("the v1 row survives");
    assert_eq!(d.title, "OLD");
    assert_eq!(
        d.first_seen, "2026-08-27T22:07:34Z",
        "epoch seconds become ISO-8601 UTC -- `1787868454` told a human nothing"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_store_round_trips_through_its_own_writer() {
    // The writer is hand-rolled (one compact line per disc, indented elsewhere),
    // so the thing that must be proved is that it still emits JSON this crate
    // reads back identically.
    let dir = temp("roundtrip");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    s.learn(
        "aabbccddeeff00112233445566778899aabbccdd",
        DiscRecord {
            title: "OURS".into(),
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            unit_keys: vec!["abadcafeabadcafeabadcafeabadcafe".into()],
            derived_by: "the MKB ladder".into(),
            ..Default::default()
        },
    )
    .unwrap();
    s.save().unwrap();

    let text = std::fs::read_to_string(s.store_path()).unwrap();
    // One line per disc is the shape a person can grep; assert it, because it
    // is also what keeps a mirrored catalogue from tripling in size.
    for id in s.doc.discs.keys() {
        let hits = text
            .lines()
            .filter(|l| l.trim_start().starts_with(&format!("\"{id}\"")))
            .count();
        assert_eq!(hits, 1, "disc {id} must occupy exactly one line");
    }
    let back = store(&dir);
    assert_eq!(back.doc.discs.len(), s.doc.discs.len());
    assert_eq!(
        back.disc("aabbccddeeff00112233445566778899aabbccdd")
            .unwrap()
            .unit_keys
            .len(),
        1
    );
    assert_eq!(
        back.doc.aacs1.hosts.len(),
        1,
        "the host cert survives a save/load"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_absent_store_is_not_an_error_it_is_the_first_run() {
    let dir = temp("fresh");
    let s = store(&dir.join("does-not-exist-yet"));
    assert_eq!(s.doc.schema, SCHEMA);
    assert!(s.doc.discs.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn importing_a_keydb_fills_the_store_and_records_its_source() {
    let dir = temp("import");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();

    let mut s = store(&dir);
    let db = ldb_aacs::keydb::parse(KEYDB);
    let (dk, pk, discs) = s.import_keydb(&keydb, &db).unwrap();
    assert_eq!((dk, pk, discs), (1, 1, 1));
    assert_eq!(s.doc.sources.len(), 1);
    assert_eq!(
        s.doc.sources[0].sha256.len(),
        64,
        "the source is pinned by content, not by name"
    );

    // Imports land in aacs1: nothing in a keydb.cfg says which generation a key
    // belongs to, and guessing from the bytes is impossible.
    assert_eq!(s.doc.aacs1.device_keys.len(), 1);
    assert!(
        s.doc.aacs2.device_keys.is_empty(),
        "an AACS 2.0 key must be placed deliberately"
    );

    let rec = s
        .disc("0102030405060708090a0b0c0d0e0f1011121314")
        .expect("the disc landed");
    assert_eq!(rec.title, "SOME_MOVIE");
    assert_eq!(rec.vuk.as_deref(), Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_re_import_merges_and_never_drops_a_key_we_derived_ourselves() {
    // THE reason merging is the only safe direction: the store also holds keys
    // in no upstream database, and a replace would lose them silently -- the
    // file would still look full.
    let dir = temp("merge");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let db = ldb_aacs::keydb::parse(KEYDB);

    let mut s = store(&dir);
    s.import_keydb(&keydb, &db).unwrap();
    s.learn(
        "ffffffffffffffffffffffffffffffffffffffff",
        DiscRecord {
            title: "OURS".into(),
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            derived_by: "the MKB ladder".into(),
            ..Default::default()
        },
    )
    .unwrap();
    s.save().unwrap();

    let mut again = store(&dir);
    let (dk, pk, discs) = again.import_keydb(&keydb, &db).unwrap();
    assert_eq!(
        (dk, pk, discs),
        (0, 0, 0),
        "a second import of the same file adds nothing"
    );
    assert!(
        again
            .disc("ffffffffffffffffffffffffffffffffffffffff")
            .is_some(),
        "ours survived"
    );
    assert_eq!(
        again.doc.sources.len(),
        1,
        "the source is updated in place, not duplicated"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn only_keys_we_derived_reach_the_paste_able_file() {
    // learned.keydb.cfg is for contributing upstream. A VUK that came OUT of an
    // imported keydb is already upstream and would be noise.
    let dir = temp("learned");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    // Re-learning the imported disc must NOT append it -- and must SAY it did
    // not, because the caller reports what this returns.
    let published = s
        .learn(
            "0102030405060708090a0b0c0d0e0f1011121314",
            DiscRecord::default(),
        )
        .unwrap();
    assert!(!published, "learn() must report that it did not publish");
    assert!(
        !s.learned_path().exists(),
        "an imported key must not be re-published"
    );

    let published_ours = s
        .learn(
            "aabbccddeeff00112233445566778899aabbccdd",
            DiscRecord {
                title: "OURS".into(),
                vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
                derived_by: "the MKB ladder".into(),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(published_ours, "learn() must report that it DID publish");
    let text = std::fs::read_to_string(s.learned_path()).unwrap();
    assert!(
        text.contains("0xAABBCCDDEEFF00112233445566778899AABBCCDD = OURS"),
        "{text}"
    );
    assert!(
        text.contains("| V | 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0"),
        "{text}"
    );

    // Idempotent: re-deriving the same disc with the same facts must not grow
    // the file.
    let before = text.len();
    s.learn(
        "aabbccddeeff00112233445566778899aabbccdd",
        DiscRecord {
            title: "OURS".into(),
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            derived_by: "the MKB ladder".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(s.learned_path()).unwrap().len(),
        before
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_learned_line_carries_every_key_the_store_holds() {
    // THE BUG THIS PINS: the published line used to be the block dialect, which
    // can carry a VUK and nothing else. The author's real learned.keydb.cfg
    // held one disc, two hex values, no Media Key and no Volume ID -- while
    // keystore.json had all four for that same disc.
    let dir = temp("learned-full");
    let mut s = store(&dir);
    let id = "aabbccddeeff00112233445566778899aabbccdd";
    s.learn(
        id,
        DiscRecord {
            title: "AKIRA_DO_10361AR1".into(),
            vid: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90".into()),
            media_key: Some("fedcba98765432100123456789abcdef".into()),
            vuk: Some("0badf00ddeadbeefcafebabe12345678".into()),
            unit_keys: vec!["0a0b0c0d0e0f10111213141516171819".into()],
            date: Some("2026-08-28".into()),
            mkb_version: Some(76),
            generation: Some(2),
            derived_by: "the live engine".into(),
            verified: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let text = std::fs::read_to_string(s.learned_path()).unwrap();
    for want in [
        "| M | 0xFEDCBA98765432100123456789ABCDEF",
        "| I | 0xA1B2C3D4E5F60718293A4B5C6D7E8F90",
        "| V | 0x0BADF00DDEADBEEFCAFEBABE12345678",
        "| U | 1-0x0A0B0C0D0E0F10111213141516171819",
        "| D | 2026-08-28",
        "decrypt-verified",
        "MKBv76",
    ] {
        assert!(text.contains(want), "missing {want} in:\n{text}");
    }

    // And it must round-trip through our own parser: a file we publish that we
    // cannot read back is not a key database, it is a log.
    let db = ldb_aacs::keydb::parse(&text);
    let disc = db
        .find_by_disc_id(&ldb_keystore::unhex(id).unwrap())
        .expect("found by disc id");
    assert_eq!(
        disc.unit_keys.len(),
        1,
        "the unit key survives the round trip"
    );
    assert_eq!(
        disc.volume_id.as_deref(),
        ldb_keystore::unhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
            .ok()
            .as_deref()
    );
    assert!(disc.any_media_key().is_some());
    assert_eq!(disc.date, Some((2026, 8, 28)));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn re_deriving_a_disc_replaces_its_line_instead_of_appending_a_second() {
    // A disc first seen with only a VUK and later re-derived with its Volume ID,
    // Media Key and unit keys produces a strictly better line. Appending would
    // leave BOTH in the file -- two rows for one disc, the poorer one first,
    // and a disc-id lookup returns whichever it meets first.
    let dir = temp("learned-upsert");
    let mut s = store(&dir);
    let id = "aabbccddeeff00112233445566778899aabbccdd";
    let thin = DiscRecord {
        title: "OURS".into(),
        vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
        derived_by: "the MKB ladder".into(),
        ..Default::default()
    };
    assert!(s.learn(id, thin).unwrap());
    let fat = DiscRecord {
        vid: Some("a1b2c3d4e5f60718293a4b5c6d7e8f90".into()),
        unit_keys: vec!["0a0b0c0d0e0f10111213141516171819".into()],
        ..Default::default()
    };
    assert!(
        s.learn(id, fat).unwrap(),
        "a richer line is a change and must be written"
    );

    let text = std::fs::read_to_string(s.learned_path()).unwrap();
    let rows = text.lines().filter(|l| l.starts_with("0x")).count();
    assert_eq!(rows, 1, "one disc, one row:\n{text}");
    assert!(
        text.contains("| I | 0xA1B2C3D4E5F60718293A4B5C6D7E8F90"),
        "{text}"
    );
    assert!(
        text.contains("| V | 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0"),
        "the earlier VUK is kept -- merge fills in, it does not blank"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_partial_update_never_blanks_what_an_earlier_run_learned() {
    // The commonest update is a VID read that knows almost nothing. If it
    // cleared the VUK, every disc would lose its key on the next scan.
    let dir = temp("partial");
    let mut s = store(&dir);
    s.learn(
        "1111111111111111111111111111111111111111",
        DiscRecord {
            title: "FULL".into(),
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            media_key: Some("11223344556677889900aabbccddeeff".into()),
            verified: Some(true),
            derived_by: "the MKB ladder".into(),
            ..Default::default()
        },
    )
    .unwrap();
    s.learn(
        "1111111111111111111111111111111111111111",
        DiscRecord {
            vid: Some("cafe".into()),
            ..Default::default()
        },
    )
    .unwrap();
    let r = s.disc("1111111111111111111111111111111111111111").unwrap();
    assert_eq!(r.title, "FULL");
    assert_eq!(r.vuk.as_deref(), Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0"));
    assert_eq!(r.vid.as_deref(), Some("cafe"), "and the new fact did land");

    // But `verified: false` IS a finding and must be able to overwrite a true:
    // a key that stopped working is exactly what a user needs told.
    s.learn(
        "1111111111111111111111111111111111111111",
        DiscRecord {
            verified: Some(false),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        s.disc("1111111111111111111111111111111111111111")
            .unwrap()
            .verified,
        Some(false)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_store_file_is_written_mode_0600() {
    let dir = temp("perms");
    let mut s = store(&dir);
    s.learn(
        "2222222222222222222222222222222222222222",
        DiscRecord::default(),
    )
    .unwrap();
    let path = s.save().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the store holds real key material");
    }
    assert!(path.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_mkb_is_cached_in_the_cache_dir_not_beside_the_keys() {
    // MKB dumps are derived and re-fetchable from the disc, so they belong in
    // ~/.cache/openldb -- not in the .config folder a user backs up and edits.
    let dir = temp("mkb");
    let s = store(&dir);
    let data = b"not really an MKB, but it hashes".to_vec();
    let (sha1, path, fresh) = s.note_mkb(&data).unwrap();
    assert!(fresh);
    assert_eq!(sha1.len(), 40);
    assert!(path.exists());
    assert!(
        path.starts_with(&s.cache),
        "an MKB must land under the cache root, not {path:?}"
    );
    assert_eq!(s.read_mkb(&sha1).unwrap(), data);

    let (again, _, fresh) = s.note_mkb(&data).unwrap();
    assert_eq!(again, sha1);
    assert!(!fresh, "the same bytes must not be stored twice");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_changed_source_is_detected_by_content_not_by_name() {
    let dir = temp("changed");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    assert!(
        s.source_changed(&keydb).unwrap(),
        "an unknown source always needs importing"
    );
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    assert!(!s.source_changed(&keydb).unwrap());

    std::fs::write(&keydb, format!("{KEYDB}; one more line\n")).unwrap();
    assert!(
        s.source_changed(&keydb).unwrap(),
        "same path, different bytes"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// The regression that hid missing keys in a real 180k-row store.
///
/// `keystore.json` said `ldb-keystore/1` and recorded `sha256 ef13dee3...`; the
/// `keydb.cfg` on disk still hashed to `ef13dee3...`, so the "unchanged -> do
/// nothing" rule fired and the store kept rows with no CPS unit keys, no `PK`
/// note and no host certificate -- none of which were missing from the
/// catalogue. The bytes had not moved; the READER had. This pins the rule that
/// an older parser generation is itself a reason to re-import, and that the
/// reason is stated rather than inferred.
#[test]
fn a_source_read_by_an_older_parser_is_re_imported_even_when_the_bytes_are_identical() {
    use ldb_keystore::ImportNeed;
    let dir = temp("older-parser");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    assert_eq!(s.import_need(&keydb).unwrap(), ImportNeed::UpToDate);

    // Exactly what a v1 document looks like: the hash is right, the parser
    // generation is unrecorded.
    s.doc.sources[0].parsed_by.clear();
    let need = s.import_need(&keydb).unwrap();
    assert!(
        need.needed(),
        "identical bytes, older parser -> must re-import"
    );
    assert!(
        matches!(need, ImportNeed::OlderParser { .. }),
        "got {need:?}"
    );
    let why = need.explain();
    assert!(
        why.contains("unchanged"),
        "the reason must say the bytes did not move"
    );
    // This project has shipped a run of stray spaces twice, both times from a
    // `\` continuation inside an indented literal (LEARNED_HEADER, and
    // KeySource::describe). This message is built the same way, so it is pinned.
    assert!(
        !why.contains("  "),
        "stray run of spaces from a line continuation: {why:?}"
    );

    // And a re-import clears it, so this cannot loop forever.
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    assert_eq!(s.import_need(&keydb).unwrap(), ImportNeed::UpToDate);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stored_keys_come_back_in_the_shape_the_ladder_wants() {
    let dir = temp("shape");
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(&dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();

    let dks = s.device_keys(1);
    assert_eq!(dks.len(), 1);
    assert_eq!(dks[0].node, Some(0x0C00));
    assert_eq!(dks[0].uv, Some(0x0000_0A00));
    assert_eq!(dks[0].u_mask_shift, Some(0x0B));
    assert_eq!(s.processing_keys(1).len(), 1);
    // Generation 2 is a DISJOINT key set. Handing AACS 1.x keys to a UHD MKB
    // wastes every candidate and reports "no key" for a reason nobody can see.
    assert!(s.device_keys(2).is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_editable_root_and_the_cache_root_are_separately_redirectable() {
    // One flag moves the dataset, the keydb and the keystore together (the
    // user's requirement: everything under .config, redirectable); a second
    // moves the discardable half.
    let a = std::path::Path::new("/tmp/somewhere");
    let b = std::path::Path::new("/tmp/elsewhere");
    assert_eq!(locate(Some(a)).unwrap(), a);
    assert_eq!(locate_cache(Some(b)).unwrap(), b);
    // The env-var routes are process-global, so they are exercised only through
    // the explicit path here -- a test that set $LDB_HOME would race every other
    // test in this binary.
}

#[test]
fn a_store_written_by_a_future_schema_is_refused_not_misread() {
    let dir = temp("schema");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(STORE_FILE), r#"{"schema":"ldb-keystore/99"}"#).unwrap();
    match Store::open(&dir) {
        Err(KeystoreError::Schema { got, want }) => {
            assert_eq!(got, "ldb-keystore/99");
            assert_eq!(want, SCHEMA);
        }
        other => panic!(
            "expected a schema refusal, got {other:?}",
            other = other.err()
        ),
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn hkd_keys_survive_a_round_trip_and_are_completed_in_place() {
    // The user's rule: anything learned is written back automatically. The
    // keys land in keystore.json; there is no separate text copy of them,
    // because keydb.cfg already carries the AACS key material in the format
    // the ecosystem reads.
    let dir = temp("hkdbackup");
    let mut s = store(&dir);

    let at = "2026-01-01T00:00:00Z";
    let (added, _) = s.note_hkd_keys([
        HkdKey::clear_unit("00112233445566778899aabbccddeeff", "hkd_000000b5.bin", at),
        HkdKey::clear_unit("ffeeddccbbaa99887766554433221100", "", at),
        // The same key in a second member: MakeMKV caches one key per pressing,
        // and filing it twice would be storing the same fact twice.
        HkdKey::clear_unit("00112233445566778899aabbccddeeff", "hkd_00000059.bin", at),
    ]);
    assert_eq!(added, 2, "the duplicate key must not be filed twice");
    assert_eq!(
        s.note_hkd_keys([HkdKey::clear_unit(
            "00112233445566778899aabbccddeeff",
            "hkd_00000059.bin",
            at
        )]),
        (0, 0),
        "a second sighting adds nothing and completes nothing"
    );
    // A row filed without a member gets one when a later harvest supplies it,
    // rather than staying half-empty because the key was already seen.
    assert_eq!(
        s.note_hkd_keys([HkdKey::clear_unit(
            "ffeeddccbbaa99887766554433221100",
            "hkd_00000070.bin",
            at
        )]),
        (0, 1),
        "filling in a missing member is a WRITE, and the caller must be told"
    );
    // Only clear type-0x02 rows are offered as content keys.
    assert_eq!(s.clear_unit_keys().count(), 2);

    s.save().unwrap();
    let back = ldb_keystore::Store::open_at(s.root.clone(), s.cache.clone()).unwrap();
    assert_eq!(back.doc.hkd.len(), 2, "the hkd list must survive save/load");
    assert!(back.doc.hkd.iter().all(|k| !k.first_seen.is_empty()));
    // One instant for the whole harvest, not one per key.
    assert_eq!(back.doc.hkd[0].first_seen, back.doc.hkd[1].first_seen);

    let by_key: std::collections::BTreeMap<_, _> = back
        .doc
        .hkd
        .iter()
        .map(|k| (k.key.as_str(), k.member.as_str()))
        .collect();
    assert_eq!(
        by_key["00112233445566778899aabbccddeeff"], "hkd_000000b5.bin",
        "the member is the handle back to the disc"
    );
    assert_eq!(
        by_key["ffeeddccbbaa99887766554433221100"], "hkd_00000070.bin",
        "a member filled in later must be persisted, not just counted"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_mkb_is_named_by_the_hash_of_the_whole_file() {
    // The convention that has to hold: the cache filename equals the value a
    // disc row carries as `mkb_sha1`, which is SHA1 of /AACS/MKB_RO.inf as it
    // sits on the disc -- padding included. When the cache was keyed by the
    // TRIMMED block instead, `mkb --sha1 <what a row printed>` said "no cached
    // MKB" about a dump that was right there.
    let dir = temp("mkbname");
    let s = store(&dir);
    let file = b"an MKB, and then some zero padding\x00\x00\x00\x00".to_vec();
    let (sha1, path, _) = s.note_mkb(&file).unwrap();

    let expected = {
        use sha1::Digest;
        sha1::Sha1::digest(&file)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    assert_eq!(sha1, expected);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        file,
        "the backup is the artefact, not a derivative"
    );

    let index = s.mkb_index();
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].sha1, sha1);
    assert_eq!(index[0].bytes, file.len() as u64);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_store_describes_itself_and_backfills_old_files() {
    // The store file carries a one-string `what_this_is` under `schema`, like
    // every other `openldb-*.json`; a file written before the field existed
    // gains it on load (migrate) and keeps it on the next save.
    let dir = temp("selfdesc");
    let s = store(&dir);
    assert!(s
        .doc
        .what_this_is
        .contains("one compact JSON line per disc"));
    s.save().unwrap();
    let text = std::fs::read_to_string(dir.join("keystore.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema"], "ldb-keystore/4");
    assert!(v["what_this_is"]
        .as_str()
        .unwrap()
        .contains("Store-first rule"));
    // An old file without the field: strip it, reload, observe the backfill.
    let mut old = v.clone();
    old.as_object_mut().unwrap().remove("what_this_is");
    std::fs::write(dir.join("keystore.json"), serde_json::to_vec(&old).unwrap()).unwrap();
    let s2 = Store::open_at(dir.clone(), dir.join("cache")).unwrap();
    assert_eq!(
        s2.doc.what_this_is, WHAT_THIS_IS,
        "migrate backfills the description"
    );
}

/// A schema-3 document with the shapes the real 91 MB store actually held:
/// a clear type-0x02 row, and `kind@source` rows whose "member" carries the
/// record address. The migration must type the three facts, preserve every
/// row, and reclassify the engine/lookup values as encoded.
#[test]
fn a_schema3_hkd_section_migrates_to_typed_records_without_loss() {
    let dir = temp("schema3-hkd");
    std::fs::write(
        dir.join("keystore.json"),
        r#"{"schema":"ldb-keystore/3","sources":[],"aacs1":{},"aacs2":{},
            "discs":{},"drives":{},
            "hkd":[
              {"key":"00112233445566778899AABBCCDDEEFF","kind":"single_unit",
               "member":"hkd_000000b5.bin","first_seen":"1787868454"},
              {"key":"0000027FFE623C560C24E2E7F24740CD","kind":"vuk@lookup",
               "member":"lookup:c2a820/9AB4A9AE04B584F67AE581745BF1CDC5",
               "first_seen":"2026-11-08T11:03:59Z"},
              {"key":"ffeeddccbbaa99887766554433221100","kind":"vuk@engine",
               "member":"engine:0af3c1/11223344556677889900112233445566",
               "first_seen":"2026-11-08T11:03:59Z"},
              {"key":"aabbccddeeff00112233445566778899","kind":"future_type",
               "member":"hkd_00000099.bin","first_seen":"2026-11-08T11:03:59Z"}
            ]}"#,
    )
    .unwrap();
    let s = store(&dir);
    assert_eq!(s.doc.schema, SCHEMA);
    assert_eq!(s.doc.hkd.len(), 4, "every row is preserved");
    let by_key: std::collections::BTreeMap<_, _> =
        s.doc.hkd.iter().map(|k| (k.key.as_str(), k)).collect();

    let clear = by_key["00112233445566778899aabbccddeeff"];
    assert_eq!(clear.source, HkdSource::Clear);
    assert_eq!(clear.kind, HkdKeyKind::SingleUnit);
    assert_eq!(clear.member, "hkd_000000b5.bin");
    assert_eq!(
        clear.first_seen, "2026-08-27T22:07:34Z",
        "epoch -> ISO-8601"
    );

    let lookup = by_key["0000027ffe623c560c24e2e7f24740cd"];
    assert_eq!(
        lookup.source,
        HkdSource::LookupEncoded,
        "measured: not a plaintext key"
    );
    assert_eq!(lookup.kind, HkdKeyKind::Vuk);
    assert_eq!(lookup.selector, Some(0xc2a820));
    assert_eq!(
        lookup.ciphertext.as_deref(),
        Some("9ab4a9ae04b584f67ae581745bf1cdc5")
    );
    assert!(
        lookup.member.is_empty(),
        "the address is typed, not a member token"
    );

    let engine = by_key["ffeeddccbbaa99887766554433221100"];
    assert_eq!(engine.source, HkdSource::EngineEncoded);
    assert_eq!(engine.selector, Some(0x0af3c1));

    let future = by_key["aabbccddeeff00112233445566778899"];
    assert_eq!(
        future.kind,
        HkdKeyKind::Other("future_type".into()),
        "unknown kind preserved"
    );

    // Only the clear row is offered as a content key; the two decoded rows are
    // evidence, and the store says so.
    assert_eq!(s.clear_unit_keys().count(), 1);
    assert_eq!(s.encoded_values().count(), 2);
    let report = s.verify();
    assert!(
        report.ok(),
        "a migrated real-shape store must verify: {:?}",
        report.findings
    );
    assert!(
        report.warnings() >= 2,
        "encoded values and the unknown kind are reported"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_metadata_export_never_carries_a_key_value() {
    let dir = temp("export");
    let mut s = store(&dir);
    s.learn(
        "aabbccddeeff00112233445566778899aabbccdd",
        DiscRecord {
            title: "EXPORTED".into(),
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            media_key: Some("11223344556677889900aabbccddeeff".into()),
            unit_keys: vec!["abadcafeabadcafeabadcafeabadcafe".into()],
            verified: Some(true),
            derived_by: "the MKB ladder".into(),
            ..Default::default()
        },
    )
    .unwrap();
    s.note_hkd_keys([HkdKey::clear_unit(
        "00112233445566778899aabbccddeeff",
        "hkd_000000b5.bin",
        "2026-01-01T00:00:00Z",
    )]);
    let text = serde_json::to_string(&s.export_metadata()).unwrap();
    assert!(text.contains("EXPORTED"));
    assert!(text.contains("\"vuk\":true"));
    assert!(text.contains("\"unit_keys\":1"));
    for secret in [
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
        "11223344556677889900aabbccddeeff",
        "abadcafeabadcafeabadcafeabadcafe",
        "00112233445566778899aabbccddeeff",
    ] {
        assert!(!text.contains(secret), "metadata export leaked {secret}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_refuses_a_duplicate_record_and_a_bad_key_length() {
    let dir = temp("verify-bad");
    let mut s = store(&dir);
    let k = HkdKey::decoded(
        "00112233445566778899aabbccddeeff",
        HkdKeyKind::Vuk,
        HkdSource::Lookup,
        0xc2a820,
        "9ab4a9ae04b584f67ae581745bf1cdc5",
        "2026-01-01T00:00:00Z",
    );
    s.doc.hkd.push(k.clone());
    s.doc.hkd.push(k);
    let report = s.verify();
    assert!(!report.ok());
    assert!(report
        .findings
        .iter()
        .any(|f| f.what.contains("duplicate record")));

    s.doc.hkd.clear();
    s.doc.hkd.push(HkdKey::clear_unit(
        "not-a-key",
        "hkd_x.bin",
        "2026-01-01T00:00:00Z",
    ));
    assert!(s
        .verify()
        .findings
        .iter()
        .any(|f| f.what.contains("bytes of hex")));
    std::fs::remove_dir_all(&dir).ok();
}

// -- the cross-pressing fallback (keystore.md, THE FINDING) ------------------
//
// MEASURED on MY_OWN_PRIVATE_IDAHO against keydb row 110779, a different
// pressing of the same title: the row's `U` decrypted our disc and its `V` did
// not. The CPS unit key is pressing-INDEPENDENT, the VUK is pressing-SPECIFIC.

/// A fake CPS unit key, distinct from the KEYDB row's `ABADCAFE`/`BADDC0DE`
/// pair. Only the shape (32 hex chars) is real; no key material is under test.
const U1: &str = "11111111111111111111111111111111";
const U2: &str = "22222222222222222222222222222222";

/// A store holding the catalogue row from [`KEYDB`] (title `SOME_MOVIE`,
/// MKBv68, two `U` values) plus one hand-learned row.
fn store_with_donors(dir: &std::path::Path) -> Store {
    let keydb = dir.join("keydb.cfg");
    std::fs::write(&keydb, KEYDB).unwrap();
    let mut s = store(dir);
    s.import_keydb(&keydb, &ldb_aacs::keydb::parse(KEYDB))
        .unwrap();
    s.learn(
        "9999888877776666555544443333222211110000",
        DiscRecord {
            title: "OTHER NAME".into(),
            mkb_version: Some(99),
            unit_keys: vec![U1.into()],
            vuk: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
            derived_by: "keydb-v".into(),
            ..Default::default()
        },
    )
    .unwrap();
    s
}

#[test]
fn find_by_unit_key_recognises_a_pressing_by_its_unit_key() {
    // THE FINDING's lookup: the unit key is the one value that is the same on
    // every pressing, so it identifies the content where the disc id (a hash
    // of THAT pressing's Unit_Key_RO.inf) identifies only one pressing.
    let dir = temp("find-by-unit-key");
    let s = store_with_donors(&dir);

    let want = unhex(U1).unwrap();
    let hits = s.find_by_unit_key(want.as_slice().try_into().unwrap());
    assert_eq!(hits.len(), 1);
    assert_eq!(
        hits[0].0.as_str(),
        "9999888877776666555544443333222211110000"
    );

    // Case-insensitive on purpose: the catalogue writes lowercase, and a
    // lookup must not fail over letter case.
    let catalogue_key = s
        .disc("0102030405060708090a0b0c0d0e0f1011121314")
        .unwrap()
        .unit_keys[0]
        .clone();
    assert_eq!(catalogue_key, "abadcafeabadcafeabadcafeabadcafe");
    let up = unhex("ABADCAFEABADCAFEABADCAFEABADCAFE").unwrap();
    assert_eq!(
        s.find_by_unit_key(up.as_slice().try_into().unwrap()).len(),
        1,
        "uppercase input finds the lowercase row"
    );

    let none = unhex("00000000000000000000000000000000").unwrap();
    assert!(s
        .find_by_unit_key(none.as_slice().try_into().unwrap())
        .is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn find_by_title_mkb_needs_both_halves_of_the_pair() {
    let dir = temp("find-by-title-mkb");
    let s = store_with_donors(&dir);

    // Normalisation first: the disc's label and the catalogue's title spell
    // the same name differently, and both must land on one title.
    assert_eq!(s.find_by_title_mkb("SOME-MOVIE!", Some(68)).len(), 1);
    assert_eq!(s.find_by_title_mkb("some_movie", Some(68)).len(), 1);

    // Half a pair is no pair: the wrong MKB version, no MKB version, and a
    // title that normalises to nothing (the `:/` row trap) all match nothing.
    assert!(s.find_by_title_mkb("SOME_MOVIE", Some(67)).is_empty());
    assert!(s.find_by_title_mkb("SOME_MOVIE", None).is_empty());
    assert!(s.find_by_title_mkb(":/", Some(68)).is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_cross_pressing_fallback_supplies_unit_keys_and_never_a_foreign_vuk() {
    // THE FINDING, pinned: a donor row's `U` is taken, its `V` is NOT. The
    // content is authored once, so the unit key transfers; the VUK wraps it
    // per pressing, so a foreign VUK is not this disc's secret.
    let dir = temp("cross-pressing-vuk");
    let s = store_with_donors(&dir);
    let rec = s
        .cross_pressing_record(None, "SOME MOVIE", Some(68))
        .expect("a donor pool");
    assert_eq!(
        rec.unit_keys,
        vec![
            "abadcafeabadcafeabadcafeabadcafe".to_string(),
            "baddc0debaddc0debaddc0debaddc0de".to_string()
        ],
        "the donor's CPS unit keys, in its order"
    );
    assert_eq!(
        rec.vuk, None,
        "a VUK does not transfer across pressings -- never taken"
    );
    assert_eq!(rec.vid, None);
    assert_eq!(rec.media_key, None);
    assert!(
        rec.derived_by.contains("cross-pressing"),
        "the provenance reaches the user"
    );
    assert!(
        rec.note
            .contains("0102030405060708090a0b0c0d0e0f1011121314"),
        "the donor is named"
    );

    // ... and merge-only: nothing was written back, the store's rows are
    // exactly as they were.
    assert_eq!(
        s.disc("0102030405060708090a0b0c0d0e0f1011121314")
            .unwrap()
            .unit_keys
            .len(),
        2
    );
    assert!(s.disc("9999888877776666555544443333222211110000").is_some());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_cross_pressing_fallback_never_touches_a_row_that_has_keys() {
    let dir = temp("cross-pressing-own");
    let mut s = store_with_donors(&dir);

    // A row with keys is this disc's own evidence -- a catalogue row is never
    // allowed to overwrite or second-guess it.
    assert!(s
        .cross_pressing_record(
            Some(&DiscRecord {
                vuk: Some("aa".into()),
                ..Default::default()
            }),
            "SOME MOVIE",
            Some(68),
        )
        .is_none());
    assert!(s
        .cross_pressing_record(
            Some(&DiscRecord {
                unit_keys: vec![U1.into()],
                ..Default::default()
            }),
            "SOME MOVIE",
            Some(68),
        )
        .is_none());

    // A keyless row keeps its identity: the donor keys are ADDED to it, and
    // the provenance of what was there survives.
    let own = DiscRecord {
        title: "SOME_MOVIE".into(),
        note: "a catalogue note".into(),
        derived_by: "keydb-v".into(),
        verified: Some(false),
        ..Default::default()
    };
    let rec = s
        .cross_pressing_record(Some(&own), "SOME_MOVIE", Some(68))
        .expect("donors exist");
    assert!(
        rec.note.starts_with("a catalogue note | "),
        "the own note is kept whole"
    );
    assert!(rec.derived_by.starts_with("keydb-v + "));
    assert_eq!(
        rec.verified,
        Some(false),
        "a measured verdict is never overwritten"
    );
    assert_eq!(
        rec.unit_keys,
        vec![
            "abadcafeabadcafeabadcafeabadcafe".to_string(),
            "baddc0debaddc0debaddc0debaddc0de".to_string()
        ]
    );

    // A keyless row whose title matches nothing, and a title that matches rows
    // carrying no unit keys, both fall back to nothing.
    assert!(s
        .cross_pressing_record(None, "NO SUCH TITLE", Some(68))
        .is_none());
    s.learn(
        "1212121212121212121212121212121212121212",
        DiscRecord {
            title: "KEYLESS_SIBLING".into(),
            mkb_version: Some(5),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(s
        .cross_pressing_record(None, "KEYLESS SIBLING", Some(5))
        .is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_cross_pressing_fallback_expands_the_donor_pool_by_unit_key_identity() {
    // Rows sharing a unit key are the same content beyond doubt -- however
    // their titles were spelled, whatever MKB their pressing shipped with.
    // So a donor's OTHER keys join the pool through `find_by_unit_key`, one
    // expansion deep: this is where a pressing whose row carries a key a
    // sibling's row omits still gets that key tried.
    let dir = temp("cross-pressing-expand");
    let mut s = store_with_donors(&dir);
    s.learn(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        DiscRecord {
            // Deliberately no title/MKB kinship with OTHER NAME: only the
            // shared unit key links this row in.
            title: "A DIFFERENT SPELLING ALTOGETHER".into(),
            mkb_version: None,
            unit_keys: vec![U1.into(), U2.into()],
            ..Default::default()
        },
    )
    .unwrap();

    let rec = s
        .cross_pressing_record(None, "OTHER NAME", Some(99))
        .expect("a donor pool");
    assert_eq!(
        rec.unit_keys,
        vec![U1.to_string(), U2.to_string()],
        "U2 arrived only through the unit-key expansion, not the title+MKB match"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// A schema-3 `member` that did not yield BOTH halves is the row's only
/// address. The migration used to clear it whenever the kind token matched
/// (`lookup:c2a820` with no `/`, or a selector that is not hex), leaving a row
/// `verify` could only complain about -- the split was documented as lossless.
#[test]
fn a_malformed_legacy_member_token_is_preserved() {
    let dir = temp("schema3-member");
    std::fs::write(
        dir.join("keystore.json"),
        r#"{"schema":"ldb-keystore/3","sources":[],"aacs1":{},"aacs2":{},
            "discs":{},"drives":{},
            "hkd":[
              {"key":"0000027FFE623C560C24E2E7F24740CD","kind":"vuk@lookup",
               "member":"lookup:c2a820","first_seen":"2026-11-08T11:03:59Z"},
              {"key":"0000027FFE623C560C24E2E7F24740CE","kind":"vuk@lookup",
               "member":"lookup:nothex/9AB4","first_seen":"2026-11-08T11:03:59Z"}
            ]}"#,
    )
    .unwrap();
    let s = store(&dir);
    let by_key: std::collections::BTreeMap<_, _> =
        s.doc.hkd.iter().map(|k| (k.key.as_str(), k)).collect();

    // No `/`: the selector never parsed, so there is nothing to type.
    let no_addr = by_key["0000027ffe623c560c24e2e7f24740cd"];
    assert_eq!(
        no_addr.member, "lookup:c2a820",
        "the address token must survive"
    );
    assert_eq!(no_addr.selector, None);
    assert_eq!(no_addr.ciphertext, None);
    assert_eq!(
        no_addr.source,
        HkdSource::LookupEncoded,
        "the source still types"
    );

    // A ciphertext but a selector that is not hex: half a token is not typed.
    let bad_sel = by_key["0000027ffe623c560c24e2e7f24740ce"];
    assert_eq!(bad_sel.member, "lookup:nothex/9AB4", "kept verbatim");
    assert_eq!(bad_sel.selector, None);
    assert_eq!(bad_sel.ciphertext, None);

    // A complete token still types and clears, which is the normal path; that
    // split is covered by the unit test beside `split_member`.
    std::fs::remove_dir_all(&dir).ok();
}

/// `Keystore::save` creates its temp 0600 from birth, not at the umask and
/// then chmod: under `umask 000` a key-bearing store must never be readable by
/// another local user, not even while it is being written.
#[cfg(unix)]
#[test]
fn the_store_is_0600_from_birth_under_umask_000() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp("mode-birth");
    let mut s = store(&dir);
    s.note_hkd_keys([HkdKey::clear_unit(
        "00112233445566778899aabbccddeeff",
        "hkd_0000005b.bin",
        "",
    )]);

    let old = unsafe { libc::umask(0o000) };
    let saved = s.save();
    unsafe { libc::umask(old) };

    let path = saved.expect("the store is written");
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{}", path.display());
    std::fs::remove_dir_all(&dir).ok();
}
