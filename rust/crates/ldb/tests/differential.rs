//! The differential suite: **our answer, checked against somebody else's.**
//!
//! # Why this file exists, and why it lives here
//!
//! The Rust port's plan (session-022, carried unfinished through session-025)
//! called for `rust/tests/differential.rs` — Rust against Python over the same
//! capture, diffed mechanically. It was never written, and the workspace root
//! is not a package, so a bare `rust/tests/` would never have been compiled.
//! It lives in the facade crate instead, which is the one crate that depends on
//! everything and can therefore compare across layers.
//!
//! # The rule these tests exist to enforce
//!
//! This project's recurring failure is a value that is *plausible* — a key that
//! is 16 bytes of something, a record that parses, a report that reads well —
//! and wrong, with nothing in the output to say so. Every test here therefore
//! pits **two independent producers of the same value** against each other:
//!
//! * an algorithm against its own inverse,
//! * a parser against the formatter that is supposed to be its opposite,
//! * a rule stated in a doc comment against the code that implements it.
//!
//! A test that can only pass is not a test, so each one is written so that a
//! realistic mistake makes it fail.
//!
//! Live differentials against `makemkvcon` and against the Python tools need a
//! drive and a disc; those are run by hand and recorded in the session logs.
//! What is here is everything that can be settled offline.

use ldb::*;

fn unhex(s: &str) -> Vec<u8> {
    ldb_keystore::unhex(s).expect("test vector is hex")
}

// ---------------------------------------------------------------------------
// The AACS ladder, against its own inverse
// ---------------------------------------------------------------------------

#[test]
fn aes_g_is_its_own_documented_definition() {
    // AES-G(k, x) = AES-128D(k, x) XOR x  [CE 2.2]. Checked against the two
    // primitives composed by hand rather than against a stored answer: a stored
    // answer only proves the function has not changed, this proves it is right.
    let k = unhex("000102030405060708090a0b0c0d0e0f");
    let x = unhex("101112131415161718191a1b1c1d1e1f");
    let d = ldb_aacs::aes_d(&k, &x).unwrap();
    let want: Vec<u8> = d.iter().zip(&x).map(|(a, b)| a ^ b).collect();
    assert_eq!(ldb_aacs::aes_g(&k, &x).unwrap().to_vec(), want);
}

#[test]
fn a_cps_unit_key_unwrap_is_undone_by_re_wrapping_it() {
    // The unwrap is AES-128D(VUK, wrapped). Encrypting the answer must give the
    // wrapped form back -- if the direction were flipped (the bug session-008
    // actually hit: AES-G used where AES-D was meant) this fails.
    let vuk = unhex("fedcba9876543210fedcba9876543210");
    let wrapped = unhex("0123456789abcdef0123456789abcdef");
    let unit = ldb_aacs::cps_unit_key(&vuk, &wrapped).unwrap();
    assert_eq!(ldb_aacs::aes_e(&vuk, &unit).unwrap().to_vec(), wrapped);
}

#[test]
fn decrypting_an_aligned_unit_is_undone_by_the_content_layer_itself() {
    // A round trip cannot confirm a CONSTANT (both sides would use the same
    // wrong IV), so it is not claimed to. What it does confirm is the framing:
    // the 16-byte cleartext prefix passes through untouched and the remaining
    // 6128 bytes are a whole number of AES blocks. Getting that wrong is how a
    // decryption comes out shifted by 16 bytes and looks like a bad key.
    let key = unhex("0a0b0c0d0e0f10111213141516171819");
    let mut unit = vec![0u8; ldb_aacs::ALIGNED_UNIT];
    for (i, b) in unit.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let plain = ldb_aacs::decrypt_aligned_unit(&key, &unit).unwrap();
    assert_eq!(plain.len(), ldb_aacs::ALIGNED_UNIT);
    assert_eq!(
        &plain[..ldb_aacs::CLEAR_PREFIX],
        &unit[..ldb_aacs::CLEAR_PREFIX],
        "the seed prefix is cleartext and must pass through byte for byte"
    );
    assert_ne!(
        &plain[ldb_aacs::CLEAR_PREFIX..],
        &unit[ldb_aacs::CLEAR_PREFIX..]
    );
}

#[test]
fn decrypt_stream_equals_unit_by_unit_decryption() {
    // Two producers of the same bytes: the whole-file path and the per-unit
    // path. A chaining bug in the stream loop -- carrying CBC state between
    // units, which AACS does NOT do -- shows up here and nowhere else.
    let key = unhex("0a0b0c0d0e0f10111213141516171819");
    let mut data = vec![0u8; ldb_aacs::ALIGNED_UNIT * 3 + 100];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i % 253) as u8;
    }
    for unit in data.chunks_exact_mut(ldb_aacs::ALIGNED_UNIT) {
        unit[4] = ldb_aacs::TS_SYNC; // a BDAV unit, or it is passed through whole
    }
    let (whole, tail) = ldb_aacs::decrypt_stream(&key, &data).unwrap();
    assert_eq!(
        tail, 100,
        "the partial unit is reported, not silently padded"
    );
    assert_ne!(
        whole[ldb_aacs::ALIGNED_UNIT..],
        data[ldb_aacs::ALIGNED_UNIT..],
        "nothing was decrypted"
    );
    // The pattern makes unit 0 clear (first byte 0x00) and units 1-2 encrypted
    // (0x48, 0x90), so both branches of the per-unit rule are compared.
    let flagged: Vec<bool> = (0..3)
        .map(|i| ldb_aacs::unit_is_encrypted(&data[i * ldb_aacs::ALIGNED_UNIT..]))
        .collect();
    assert_eq!(flagged, [false, true, true]);
    for i in 0..3 {
        let unit = &data[i * ldb_aacs::ALIGNED_UNIT..(i + 1) * ldb_aacs::ALIGNED_UNIT];
        let one = ldb_aacs::decrypt_unit(&key, unit).unwrap();
        assert_eq!(
            &whole[i * ldb_aacs::ALIGNED_UNIT..(i + 1) * ldb_aacs::ALIGNED_UNIT],
            &one[..],
            "unit {i} differs between the stream path and the single-unit path"
        );
    }
    assert_eq!(
        &whole[3 * ldb_aacs::ALIGNED_UNIT..],
        &data[3 * ldb_aacs::ALIGNED_UNIT..],
        "an incomplete trailing unit is copied through as ciphertext, not mangled"
    );
}

// ---------------------------------------------------------------------------
// The catalogue: the parser against the formatter
// ---------------------------------------------------------------------------

#[test]
fn a_formatted_keydb_line_parses_back_to_the_same_values() {
    // `format_keydb_entry_full` and `keydb::parse` are supposed to be inverses.
    // Until this session they were not even the same SHAPE: the store published
    // the block dialect, which can carry a VUK and nothing else, so a disc whose
    // Media Key, Volume ID and unit keys had all been recovered lost three of
    // the four on the way out.
    let id = unhex("aabbccddeeff00112233445566778899aabbccdd");
    let mk = unhex("fedcba98765432100123456789abcdef");
    let vid = unhex("a1b2c3d4e5f60718293a4b5c6d7e8f90");
    let vuk = unhex("0badf00ddeadbeefcafebabe12345678");
    let uk = vec![
        unhex("0a0b0c0d0e0f10111213141516171819"),
        unhex("00112233445566778899aabbccddeeff"),
    ];
    let line = ldb_aacs::format_keydb_entry_full(
        &id,
        "AKIRA_DO_10361AR1",
        Some((2026, 8, 28)),
        Some(&mk),
        Some(&vid),
        Some(&vuk),
        &uk,
        "derived by ldb-aacs - decrypt-verified - MKBv76",
    );

    let db = ldb_aacs::keydb::parse(&line);
    let d = db
        .find_by_disc_id(&id)
        .expect("the line must be found by its own disc id");
    assert_eq!(d.title, "AKIRA_DO_10361AR1");
    assert_eq!(d.date, Some((2026, 8, 28)));
    assert_eq!(d.any_media_key(), Some(mk.as_slice()));
    assert_eq!(d.volume_id.as_deref(), Some(vid.as_slice()));
    assert_eq!(d.any_vuk(), Some(vuk.as_slice()));
    assert_eq!(d.unit_key_bytes(), uk, "both CPS unit keys, in order");
    assert!(
        d.raw.is_empty(),
        "nothing fell through to the unmodelled bucket"
    );
}

#[test]
fn every_field_the_store_holds_appears_in_its_own_report() {
    // `DiscRecord::summary` is what the CLI prints. The failure it guards
    // against is silent: a field added to the store and not to the report is
    // invisible, which is exactly how the CPS unit keys sat in the store unread.
    let rec = ldb_keystore::DiscRecord {
        title: "T".into(),
        volume_label: "L".into(),
        mkb_sha1: Some("aa".into()),
        mkb_version: Some(76),
        mkb_type: Some(0x0004_1003),
        generation: Some(2),
        // The disc's own, with no second source anywhere: if these stop
        // reaching `summary()` the report stops showing the ONE value that
        // cannot be looked up again.
        hkd_selector: Some("f39e23".into()),
        enc_unit_keys: vec!["e48a".into()],
        unit_key_type: Some(1),
        vid: Some("11".into()),
        media_key: Some("22".into()),
        vuk: Some("33".into()),
        unit_keys: vec!["44".into()],
        date: Some("2026-08-28".into()),
        volume_size: Some(81_309_007_872),
        media: Some("UHD".into()),
        main_playlist: Some("00001.mpls".into()),
        protections: vec!["BD+".into()],
        validated: Some(false),

        note: "FindVUK 1.74".into(),
        derived_by: "the MKB ladder".into(),
        source: None,
        verified: Some(true),
        first_seen: "2026-08-28T00:00:00Z".into(),
        last_seen: String::new(),
    };
    let text = rec
        .summary()
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "T",
        "L",
        "aa",
        "76",
        "0x00041003",
        "AACS 2.x",
        "11",
        "22",
        "33",
        "44",
        "2026-08-28",
        "81309007872",
        "UHD",
        "00001.mpls",
        "BD+",
        "NOTVALIDATED",
        "FindVUK 1.74",
        "the MKB ladder",
        "f39e23",
        "e48a",
    ] {
        assert!(
            text.contains(needle),
            "summary() never mentions {needle:?}:\n{text}"
        );
    }
    // The elided timestamp must READ BACK, not appear as blank.
    assert!(text.contains("2026-08-28T00:00:00Z"));
    assert_eq!(rec.last_seen_at(), rec.first_seen);
}

#[test]
fn key_flags_distinguish_a_row_with_content_keys_from_one_without() {
    let bare = ldb_keystore::DiscRecord::default();
    let vuk_only = ldb_keystore::DiscRecord {
        vuk: Some("33".into()),
        ..Default::default()
    };
    let full = ldb_keystore::DiscRecord {
        vid: Some("11".into()),
        media_key: Some("22".into()),
        vuk: Some("33".into()),
        unit_keys: vec!["44".into(), "55".into()],
        ..Default::default()
    };
    assert_eq!(bare.key_flags(), "----");
    assert_eq!(vuk_only.key_flags(), "--V-");
    assert_eq!(full.key_flags(), "IMVU2");
}

// ---------------------------------------------------------------------------
// The protections survey: the judgement, without a disc
// ---------------------------------------------------------------------------

#[test]
fn the_protection_verdict_says_what_bd_plus_means_for_a_decryption() {
    let mut s = ldb_disc::ProtectionSurvey::default();
    s.bdplus.present = true;
    s.bdplus.content_code.push(ldb_disc::AacsFile {
        name: "00000.svm".into(),
        size: 1234,
        sha1: "aa".into(),
        description: String::new(),
        lba: None,
    });
    s.verdict();
    let text = s.notes.join("\n");
    assert!(text.contains("BD+ IS PRESENT"), "{text}");
    // The whole point of the note: a correct AACS decryption of a BD+ disc is
    // still not playable, and the two failures are indistinguishable from the
    // output alone.
    assert!(text.contains("not playable"), "{text}");
    assert!(text.contains("does NOT run the SVM"), "{text}");

    let mut clean = ldb_disc::ProtectionSurvey::default();
    clean.verdict();
    assert!(clean.notes.join("\n").contains("no BD+ content code"));
}

// ---------------------------------------------------------------------------
// The store's own writer, against serde
// ---------------------------------------------------------------------------

#[test]
fn the_hand_written_store_layout_is_still_json_serde_agrees_with() {
    // `Store::save` writes the document by hand -- indented at the top level,
    // one compact line per disc -- to keep a mirrored catalogue from tripling in
    // size. That is only safe while the result is byte-for-byte a document serde
    // would accept, so compare against serde's own reading of it.
    let dir = std::env::temp_dir().join(format!("ldb-diff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut s = ldb_keystore::Store::open_at(dir.clone(), dir.join("cache")).unwrap();
    for i in 0..5u8 {
        s.doc.discs.insert(
            format!("{i:040x}"),
            ldb_keystore::DiscRecord {
                title: format!("DISC \"{i}\" \\ with escapes"),
                vuk: Some(format!("{i:032x}")),
                unit_keys: vec![format!("{i:032x}")],
                ..Default::default()
            },
        );
    }
    let path = s.save().unwrap();
    let text = std::fs::read_to_string(&path).unwrap();

    let mine: serde_json::Value = serde_json::from_str(&text).expect("must be valid JSON");
    let theirs: serde_json::Value = serde_json::to_value(&s.doc).unwrap();
    assert_eq!(
        mine, theirs,
        "the hand-written layout must carry serde's exact document"
    );
    // And the layout promise itself, since a person greps for it.
    for id in s.doc.discs.keys() {
        let n = text
            .lines()
            .filter(|l| l.contains(&format!("\"{id}\"")))
            .count();
        assert_eq!(n, 1, "disc {id} must be on exactly one line");
    }
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// BDJO -- parsed from the bytes of a real pressed disc
// ---------------------------------------------------------------------------

/// /BDMV/BDJO/00000.bdjo, verbatim, from MY_OWN_PRIVATE_IDAHO (LG BU40N,
/// session-031). 286 bytes of application metadata -- no key material of any
/// kind, which is why it can live in the repository when the disc fixtures
/// cannot.
const BDJO_REAL: &str = concat!(
    "42444a4f30323030000000300000003e0000005000000058000001160000011a00000000000000000000000000000000",
    "0000000a2a2a2a2a2a1c000000000000000e01000130303030312a2e2a0000000000000400100000000000ba02000210",
    "7fff0215405000000000005000000000300000010100000000010101000000020100000001500014656e67105374616e",
    "646172644d656e75586c6574000000000530303030310000105374616e646172644d656e75586c657400000001107fff",
    "0215405100000000004c00000000300000010100000000010101000000020100000001d00012656e670e5469746c6542",
    "6f756e64586c65740000000005303030303100000e5469746c65426f756e64586c65740000000000000000012e00"
);

fn bdjo_bytes() -> Vec<u8> {
    (0..BDJO_REAL.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&BDJO_REAL[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_real_bdjo_yields_the_applications_the_disc_declares() {
    let o = ldb_disc::bdjo::parse(&bdjo_bytes()).expect("real BDJO must parse");
    assert_eq!(o.version, "0200");
    assert_eq!(o.sections, vec![0x30, 0x3e, 0x50, 0x58, 0x116, 0x11a]);
    assert_eq!(
        o.default_font, "*****",
        "pressed discs state no preferred font"
    );

    // The cache names the JAR -- and /BDMV/JAR/00001.jar is what is on the disc.
    assert_eq!(o.cache.len(), 1);
    assert_eq!(o.cache[0].name, "00001");
    assert_eq!(o.cache[0].extension, "*.*");

    let names: Vec<&str> = o.applications.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, vec!["StandardMenuXlet", "TitleBoundXlet"]);
    for a in &o.applications {
        assert_eq!(a.language, "eng");
        assert_eq!(a.base_directory, "00001", "both Xlets load the same JAR");
    }
}

#[test]
fn the_bdjo_section_chain_closes_on_itself() {
    // THE evidence that the layout is read correctly rather than guessed: each
    // section is a u32 length plus that many bytes, and the end of one must be
    // the start of the next. On real bytes: 0x58 + 4 + 0xba == 0x116.
    let b = bdjo_bytes();
    let o = ldb_disc::bdjo::parse(&b).unwrap();
    for w in o.sections.windows(2) {
        let (at, next) = (w[0] as usize, w[1] as usize);
        let len = u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        assert_eq!(
            at + 4 + len,
            next,
            "section at {at:#x} does not end where {next:#x} begins"
        );
    }
}

#[test]
fn a_bdjo_with_impossible_section_addresses_is_reported_not_walked() {
    // Reading whatever happens to be at a bad offset and reporting it as
    // content is the failure this guard exists to prevent.
    let mut b = bdjo_bytes();
    b[8..12].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    let o = ldb_disc::bdjo::parse(&b).expect("magic is still valid, so it still parses");
    assert!(
        o.applications.is_empty(),
        "nothing may be decoded from a broken chain"
    );
    assert!(
        o.notes.iter().any(|n| n.contains("ascending")),
        "{:?}",
        o.notes
    );
}

#[test]
fn something_that_is_not_a_bdjo_is_refused_by_magic() {
    assert!(ldb_disc::bdjo::parse(b"not a bdjo at all, not even close....").is_none());
}

#[test]
fn the_bdjo_states_what_its_application_may_play_and_says_so_when_that_is_anything() {
    // The one field that could bind a BD-J title to a playlist without running
    // Java. On this disc it is set to access_to_all with zero named playlists,
    // which is the disc declining to answer -- and that is a DIFFERENT fact from
    // "this title plays nothing". Collapsing the two is how a ripper drops a
    // feature it could otherwise have found.
    let o = ldb_disc::bdjo::parse(&bdjo_bytes()).unwrap();
    assert!(
        o.accessible.all,
        "the measured object grants access to every playlist"
    );
    assert!(
        o.accessible.playlists.is_empty(),
        "and names none explicitly"
    );
    assert!(!o.accessible.autostart_first);
    assert!(
        o.accessible
            .describe()
            .contains("only running the application"),
        "the description must say why nothing was named: {}",
        o.accessible.describe()
    );
}
