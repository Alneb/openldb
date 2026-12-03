//! `ldb-aacs` against real disc ground truth and the spec's own constants.
//!
//! Ported from the AACS sections of `python/disc/test_disc.py:412-640`, so both
//! implementations are pinned to the same numbers.
//!
//! # Where the values come from
//!
//! Two kinds of value appear below and the difference matters:
//!
//! * **Real disc ground truth** -- the Volume ID read from the drive, the Media
//!   Key, the VUK and the CPS unit key for two discs the user owns. Those are
//!   per-disc values, and they live in the **untracked** fixture
//!   `data/private/disc-keys/vectors.txt`, never in this source. Without the
//!   fixture the affected tests print `SKIPPED:` (and fail under
//!   `LDB_STRICT_FIXTURES=1`).
//! * **Deliberately fake values** wherever the LINE SHAPE or a structural rule
//!   is what is under test. A test that needed a licensed secret to pass would
//!   also be a test nobody else could run.

use ldb_aacs::*;

fn unhex(s: &str) -> Vec<u8> {
    let c: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..c.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&c[i..i + 2], 16).unwrap())
        .collect()
}

fn hexup(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// Real disc ground truth, in the untracked `data/private/disc-keys/vectors.txt`
/// (`name = hex`, one per line). Never a source literal: the publisher must be
/// able to ship this test file.
fn vectors() -> Option<std::collections::HashMap<String, String>> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/private/disc-keys/vectors.txt");
    let text = std::fs::read_to_string(p).ok()?;
    Some(
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_ascii_lowercase()))
            .filter(|(k, _)| !k.is_empty() && !k.starts_with('#'))
            .collect(),
    )
}

/// An absent fixture prints `SKIPPED: <path>` and the test returns; under
/// `LDB_STRICT_FIXTURES=1` the same path is a hard failure.
fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

/// The fixture, or the documented skip (a strict failure under the gate).
fn vecmap() -> Option<std::collections::HashMap<String, String>> {
    let v = vectors();
    if v.is_none() {
        missing("data/private/disc-keys/vectors.txt has no real disc vectors");
    }
    v
}

// ---------------------------------------------------------------------------
// MKB framing
// ---------------------------------------------------------------------------

#[test]
fn an_mkb_is_a_run_of_type_and_24_bit_length_records() {
    let mut m = vec![0x10u8, 0, 0, 12];
    m.extend_from_slice(&4u32.to_be_bytes());
    m.extend_from_slice(&66u32.to_be_bytes());
    m.extend_from_slice(&[0x02, 0, 0, 4]);
    let mkb = parse_mkb(&m);
    assert_eq!((mkb.mkb_type, mkb.version), (Some(4), Some(66)));
    assert_eq!(mkb.records.len(), 2, "the walk stops at the end record");
    assert_eq!(
        mkb.payload_length,
        m.len(),
        "and reports where the block really ends"
    );
    assert_eq!(mkb.generation, Some(Generation::Aacs1));
}

#[test]
fn a_truncated_mkb_is_reported_not_guessed() {
    let bad = parse_mkb(&[0x10, 0xFF, 0xFF, 0xFF]);
    assert!(bad.truncated);
}

#[test]
fn a_zero_length_record_stops_the_walk_instead_of_spinning() {
    // A length of zero would not advance the cursor. Treating it as corruption
    // is the difference between an error and a hang.
    let bad = parse_mkb(&[0x10, 0x00, 0x00, 0x00, 0xFF]);
    assert!(bad.truncated);
    assert!(bad
        .notes
        .iter()
        .any(|n| n.contains("cannot include its own 4-byte header")));
}

#[test]
fn trim_cuts_the_padding_a_stored_mkb_carries() {
    // MKB_RO.inf is 1 MiB on AACS 1.x and 128 MiB on the measured UHD disc,
    // while the block itself ends far earlier. Keeping the padding costs
    // 130 MiB per fixture and hides the one number that says whether a dump is
    // complete.
    let mut m = vec![0x10u8, 0, 0, 12];
    m.extend_from_slice(&4u32.to_be_bytes());
    m.extend_from_slice(&66u32.to_be_bytes());
    m.extend_from_slice(&[0x02, 0, 0, 4]);
    let real = m.len();
    m.extend(std::iter::repeat_n(0u8, 4096));
    let (block, padding) = trim_mkb(&m);
    assert_eq!(block.len(), real);
    assert_eq!(padding, 4096);
}

#[test]
fn an_aacs2_mkb_is_recognised_by_its_type_word() {
    // 0x48141003 vs AACS 1.x's 0x00041003. Both signals are checked so neither
    // a re-typed MKB nor a moved verify record can silently mislabel it.
    let mut m = vec![0x10u8, 0, 0, 12];
    m.extend_from_slice(&0x4814_1003u32.to_be_bytes());
    m.extend_from_slice(&76u32.to_be_bytes());
    m.push(MKB_VERIFY_MEDIA_KEY_AACS2);
    m.extend_from_slice(&[0, 0, 20]);
    m.extend(std::iter::repeat_n(0xAAu8, 16));
    m.extend_from_slice(&[0x02, 0, 0, 4]);
    let mkb = parse_mkb(&m);
    assert_eq!(mkb.generation, Some(Generation::Aacs2));
    assert!(mkb.is_aacs2());
    assert_eq!(mkb.verify_record_type, Some(MKB_VERIFY_MEDIA_KEY_AACS2));
    assert!(
        mkb.notes.is_empty(),
        "both AACS-2 signals agree, so nothing to warn about"
    );
}

// ---------------------------------------------------------------------------
// The key ladder
// ---------------------------------------------------------------------------

#[test]
fn aes_128_matches_the_fips_197_known_answer_test() {
    // The only fully public, offline anchor for the whole ladder.
    let out = aes_e(
        &unhex("000102030405060708090a0b0c0d0e0f"),
        &unhex("00112233445566778899aabbccddeeff"),
    )
    .unwrap();
    assert_eq!(
        ldb_aacs::crypto::hex(&out),
        "69c4e0d86a7b0430d8cdb78070b4c55a"
    );
    let round = aes_d(
        b"KKKKKKKKKKKKKKKK",
        &aes_e(b"KKKKKKKKKKKKKKKK", b"PPPPPPPPPPPPPPPP").unwrap(),
    )
    .unwrap();
    assert_eq!(&round, b"PPPPPPPPPPPPPPPP");
}

#[test]
fn aes_g_is_decrypt_xor_input() {
    let (k, x) = ([0x11u8; 16], [0x22u8; 16]);
    let dec = aes_d(&k, &x).unwrap();
    let want: Vec<u8> = dec.iter().zip(x.iter()).map(|(a, b)| a ^ b).collect();
    assert_eq!(aes_g(&k, &x).unwrap().to_vec(), want);
}

#[test]
fn media_key_verification_implements_the_specs_condition() {
    // Tested with a CONSTRUCTED self-consistent pair, not a real AACS key:
    // choose any Km, then forge Dv = AES-128E(Km, prefix||tail) so that
    // AES-128D(Km, Dv) begins with the verification prefix. This proves the
    // check implements the condition using no secret material.
    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let mut dv_plain = VERIFICATION_PREFIX.to_vec();
    dv_plain.extend(std::iter::repeat_n(0xA5u8, 8));
    let dv = aes_e(&km, &dv_plain).unwrap();
    assert!(verify_media_key(&km, &dv).unwrap());
    assert!(
        !verify_media_key(&[0u8; 16], &dv).unwrap(),
        "a wrong Media Key must fail"
    );
}

/// AFRO SAMURAI RESURRECTION (session-009). The VID was read from the drive by
/// LibreDrive peek, the Media Key is the community keydb value, and the CPS unit
/// key decrypts the disc's streams to 100 % TS sync. The values are in the
/// untracked fixture, not in this file.
#[test]
fn resurrection_the_vuk_and_the_unit_key_reproduce() {
    let Some(v) = vecmap() else { return };
    let km = unhex(&v["resurrection.km"]);
    let vid = unhex(&v["resurrection.vid"]);
    let vuk = unhex(&v["resurrection.vuk"]);
    let enc_uk = unhex(&v["resurrection.enc_uk"]);
    let cps = unhex(&v["resurrection.cps"]);

    assert_eq!(hexup(&volume_unique_key(&km, &vid).unwrap()), hexup(&vuk));
    // NOT AES-G. This rung is a plain AES-128D of the wrapped key under the VUK;
    // AES-G here produced noise on real content.
    assert_eq!(hexup(&cps_unit_key(&vuk, &enc_uk).unwrap()), hexup(&cps));
}

/// MY_OWN_PRIVATE_IDAHO (session-012): the first disc opened **without** a keydb
/// entry. Its Volume ID appears nowhere in a 186,164-entry database, so the
/// Media Key had to be derived by processing the disc's own MKB with a Device
/// Key. Every value is from the real disc; they are loaded from the untracked
/// fixture.
#[test]
fn idaho_values_reproduce_from_the_stored_media_key() {
    let Some(v) = vecmap() else { return };
    let km = unhex(&v["idaho.km"]);
    let dv = unhex(&v["idaho.dv"]);
    let vid = unhex(&v["idaho.vid"]);
    let vuk = unhex(&v["idaho.vuk"]);
    let enc = unhex(&v["idaho.enc_uk"]);
    let ku = unhex(&v["idaho.ku"]);

    // The stored Media Key is not merely "the one that produced these values":
    // it must satisfy the disc's own Verify Media Key Record. That is the test
    // that was missing here, and it is independent of the ladder below.
    assert!(
        verify_media_key(&km, &dv).unwrap(),
        "the stored Km must satisfy the disc's Dv"
    );
    assert_eq!(hexup(&volume_unique_key(&km, &vid).unwrap()), hexup(&vuk));
    assert_eq!(hexup(&cps_unit_key(&vuk, &enc).unwrap()), hexup(&ku));
}

// ---------------------------------------------------------------------------
// Unit_Key_RO.inf
// ---------------------------------------------------------------------------

#[test]
fn unit_keys_are_found_by_shape_not_by_a_stride() {
    // The invariant that was always the point: every real key is found, and no
    // run of padding is mistaken for one. A fixed 48-byte stride returned 80
    // slices of zero padding on MY_OWN_PRIVATE_IDAHO and never tested the real
    // key -- reporting even a provably correct VUK as failing.
    let enc_uk = unhex("00112233445566778899aabbccddeeff");
    let mut blob = vec![0u8; 48 + 48];
    blob.extend_from_slice(&enc_uk);
    blob.extend(std::iter::repeat_n(0u8, 32));
    blob.extend(std::iter::repeat_n(0u8, 48 * 46));
    blob.resize(65536, 0);
    blob[..4].copy_from_slice(&48u32.to_be_bytes());

    // No key count at the section offset: the declared layout does not hold,
    // so the entropy scan finds the key -- and says it did.
    let parsed = parse_unit_key_file(&blob).unwrap();
    assert_eq!(
        parsed.key_section_offset, 48,
        "the u32 at 0 is the key section's OFFSET"
    );
    assert_eq!(parsed.layout, ldb_aacs::UnitKeyLayout::EntropyScan);
    assert_eq!(
        parsed
            .encrypted_keys
            .iter()
            .map(|k| hexup(k))
            .collect::<Vec<_>>(),
        vec![hexup(&enc_uk)],
        "only the one real key comes back"
    );
    assert!(
        !parsed.encrypted_keys.iter().any(|k| k == &[0u8; 16]),
        "zero padding is never mistaken for a key"
    );
}

// ---------------------------------------------------------------------------
// AES-G3, the masks, and the applicability rule
// ---------------------------------------------------------------------------

#[test]
fn the_aes_g3_seed_is_the_spec_constant() {
    // The whole MKB path hangs off this being right.
    assert_eq!(hexup(&S0), "7B103C5DCB08C4E51A27B01799053BD9");
}

#[test]
fn aes_g3_returns_three_distinct_outputs_and_its_middle_is_the_processing_key() {
    let g3 = aes_g3(&[0u8; 16]).unwrap();
    assert_ne!(g3.left, g3.processing_key);
    assert_ne!(g3.processing_key, g3.right);
    // The MIDDLE output is the Processing Key. Naming the field is what stops a
    // future caller taking the first.
    assert_eq!(
        g3.processing_key,
        aes_g(&[0u8; 16], &ldb_aacs::seed(1)).unwrap()
    );
}

/// The spec's own C fragment, for cross-checking `v_mask` over a range.
fn spec_v_mask(uv: u32) -> u32 {
    let mut mask: u32 = 0xFFFF_FFFF;
    while uv & !mask == 0 {
        let (shifted, _) = mask.overflowing_shl(1);
        mask = shifted;
        if mask == 0 {
            return 0;
        }
    }
    mask
}

#[test]
fn v_mask_zeroes_the_lowest_one_bit_of_uv_and_everything_under_it() {
    // The spec's words are "the mask for v is given by the first lower-order
    // 1-bit in the uv number. That bit, and all lower-order 0-bits, are zero
    // bits in the v mask" -- so the 1-bit itself is ZEROED, not kept: for
    // uv=0x880 (lowest 1-bit at position 7) the mask is 0xFFFFFF00, not
    // 0xFFFFFF80.
    //
    // Worth pinning precisely because a mask one level too deep still descends
    // the tree without complaint and produces a CONFIDENT WRONG Media Key. The
    // only thing that catches it is the disc's Verify Media Key Record -- which
    // is exactly what caught it: this disc's real derivation went through the
    // values below.
    assert_eq!(v_mask(0x0000_0880), 0xFFFF_FF00);
    for uv in [0x1u32, 0x2, 0x880, 0xA00, 0x1000] {
        assert_eq!(
            v_mask(uv),
            spec_v_mask(uv),
            "v_mask disagrees with the spec at {uv:#x}"
        );
    }
}

#[test]
fn u_mask_counts_low_order_zero_bits_per_table_3_7() {
    assert_eq!(u_mask(1), 0xFFFF_FFFE);
    assert_eq!(u_mask(0x0A), 0xFFFF_FC00);
}

#[test]
fn the_applicability_rule_selects_on_the_real_numbers() {
    // Node 0x0C00 is a position in the device tree, not key material: it is the
    // coordinate at which MY_OWN_PRIVATE_IDAHO's derivation started, and on that
    // disc's MKB v53 it selects EXACTLY ONE of the 558 subset-differences (#26)
    // -- the one the verified derivation used. Two independent rules landing on
    // the same row is the strongest evidence available that the selection is the
    // spec's and not a lucky match.
    assert!(applies_to_device(
        0x0C00,
        0xFFFF_F800,
        0xFFFF_FF00,
        0x0000_0880
    ));
    assert!(
        !applies_to_device(0x0800, 0xFFFF_F800, 0xFFFF_FF00, 0x0000_0880),
        "must NOT apply when our node is inside the excluded v subtree"
    );
    assert!(
        !applies_to_device(0x1000, 0xFFFF_F800, 0xFFFF_FF00, 0x0000_0880),
        "must NOT apply when our node is outside the u subtree"
    );
}

#[test]
fn the_subset_difference_list_ends_at_the_specs_marker_not_the_record_length() {
    // "If a device encounters a u mask value whose high-order two bits are
    // non-zero ... this marks the end of the list". The record is padded to a
    // multiple of 4, so reading to the end would append phantom entries and push
    // the one-for-one correspondence with the key data out of alignment.
    let mut body = vec![0x0Bu8];
    body.extend_from_slice(&0x0000_0880u32.to_be_bytes());
    body.push(0xC0); // the marker
    body.extend_from_slice(&0u32.to_be_bytes());
    body.push(0x0B);
    body.extend_from_slice(&0x0000_0A00u32.to_be_bytes());
    let sds = parse_subset_differences(&body);
    assert_eq!(sds.len(), 1, "everything after the 0xC0 marker is padding");
    assert_eq!(sds[0].uv, 0x0000_0880);
    assert_eq!(sds[0].mu(), 0xFFFF_F800);
    assert_eq!(sds[0].mv(), 0xFFFF_FF00);
}

#[test]
fn an_mkb_without_a_verify_record_yields_no_key_at_all() {
    // An unverified Media Key is WORSE than none: it propagates silently into
    // the VUK and only surfaces as "the video did not decrypt", miles from the
    // cause.
    let mut m = vec![0x10u8, 0, 0, 12];
    m.extend_from_slice(&4u32.to_be_bytes());
    m.extend_from_slice(&53u32.to_be_bytes());
    m.push(MKB_EXPLICIT_SUBSET_DIFF);
    m.extend_from_slice(&[0, 0, 9]);
    m.push(0x0B);
    m.extend_from_slice(&0x0000_0880u32.to_be_bytes());
    m.push(MKB_MEDIA_KEY_DATA);
    m.extend_from_slice(&[0, 0, 20]);
    m.extend(std::iter::repeat_n(0x11u8, 16));
    m.extend_from_slice(&[0x02, 0, 0, 4]);

    let res = process(&m, &[], &[vec![0u8; 16]]).unwrap();
    assert!(!res.ok(), "no key may be returned");
    assert!(res.media_key.is_none());
    assert!(res
        .notes
        .iter()
        .any(|n| n.contains("Verify Media Key Record")));
}

/// The smallest real MKB under `data/disc/discs/aacs`, trimmed of its padding.
///
/// The fixture is per-disc data and is deliberately not committed; without it
/// this returns `None` after the documented skip.
fn smallest_mkb() -> Option<Vec<u8>> {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/aacs");
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&format!(
                "{}/<disc>/MKB_RO.inf -- dump /AACS/MKB_RO.inf from an AACS disc (see \
                 data/disc/discs/README.md)",
                root.display()
            ));
            return None;
        }
        Err(e) => panic!("{}: {e}", root.display()),
    };
    let mut best: Option<Vec<u8>> = None;
    for entry in entries.flatten() {
        let path = entry.path().join("MKB_RO.inf");
        let Ok(raw) = std::fs::read(&path) else {
            continue;
        };
        let (block, _) = trim_mkb(&raw);
        if best.as_ref().is_none_or(|b| block.len() < b.len()) {
            best = Some(block.to_vec());
        }
    }
    if best.is_none() {
        missing(&format!(
            "{}/<disc>/MKB_RO.inf -- dump /AACS/MKB_RO.inf from an AACS disc (see \
             data/disc/discs/README.md)",
            root.display()
        ));
    }
    best
}

/// A real MKB whose C value and Dv are derived from a **chosen** Km/Kp: the
/// fixture supplies the real subset-difference list and record framing, while
/// the two values the test needs to know in advance are computed here. `process`
/// must walk the record, derive that Km and accept it against that Dv.
///
/// This is the positive path the suite lacked (A5): the only other `process()`
/// test asserts that a missing verify record returns nothing.
#[test]
fn a_valid_mkb_yields_the_media_key_it_verifies() {
    let Some(raw) = smallest_mkb() else { return };
    let info = parse_mkb(&raw);
    let sd_rec = info
        .records
        .iter()
        .find(|r| r.rtype == MKB_EXPLICIT_SUBSET_DIFF)
        .expect("the fixture has an Explicit Subset-Difference record");
    let kd_rec = info
        .records
        .iter()
        .find(|r| r.rtype == MKB_MEDIA_KEY_DATA)
        .expect("the fixture has a Media Key Data record");
    let verify = info
        .records
        .iter()
        .find(|r| r.rtype == MKB_VERIFY_MEDIA_KEY)
        .expect("the fixture has a Verify Media Key record");
    let sd = *parse_subset_differences(&sd_rec.body)
        .first()
        .expect("the fixture has at least one subset-difference");

    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let kp = unhex("1112131415161718191a1b1c1d1e1f20");

    // Dv satisfying MSB64(AES-D(Km, Dv)) == 0x0123456789ABCDEF.
    let mut dv_plain = VERIFICATION_PREFIX.to_vec();
    dv_plain.extend(std::iter::repeat_n(0xA5u8, 8));
    let dv = aes_e(&km, &dv_plain).unwrap();

    // C satisfying AES-D(Kp, C) == Km XOR (0^96 || uv).
    let mut km_xor = [0u8; 16];
    km_xor.copy_from_slice(&km);
    for (i, b) in sd.uv.to_be_bytes().iter().enumerate() {
        km_xor[12 + i] ^= b;
    }
    let c = aes_e(&kp, &km_xor).unwrap();

    let mut mkb = raw;
    mkb[verify.offset + 4..verify.offset + 20].copy_from_slice(&dv);
    mkb[kd_rec.offset + 4..kd_rec.offset + 20].copy_from_slice(&c);

    let res = process(&mkb, &[], &[kp]).unwrap();
    assert!(
        res.ok(),
        "the crafted MKB must admit its key: {:?}",
        res.notes
    );
    assert_eq!(
        res.media_key.as_deref(),
        Some(hexup(&km).to_ascii_lowercase().as_str())
    );
    assert_eq!(res.subset_difference, Some(sd));
    assert!(res.candidates_tried >= 1);
}

// ---------------------------------------------------------------------------
// keydb
// ---------------------------------------------------------------------------

#[test]
fn a_degenerate_title_never_wins_a_lookup() {
    // `norm(":/")` is the empty string, a substring of everything. Before the
    // floor, that row won EVERY lookup and returned a confidently wrong key --
    // 926 of 186,164 real titles normalise to <= 3 characters.
    let db = KeyDb {
        discs: vec![
            DiscEntry {
                title: ":/".into(),
                ..Default::default()
            },
            DiscEntry {
                title: "MY_OWN_PRIVATE_IDAHO".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_eq!(
        db.find_disc("MY_OWN_PRIVATE_IDAHO").unwrap().title,
        "MY_OWN_PRIVATE_IDAHO"
    );
    assert!(
        db.find_disc("SOME_OTHER_MOVIE").is_none(),
        "an unrelated label must match nothing rather than the junk row"
    );
}

#[test]
fn every_pressing_of_a_title_comes_back_not_just_one() {
    // The database genuinely holds several pressings under one label with
    // different Media Keys. Collapsing them silently picks a pressing, which is
    // a coin flip the caller should be making with the Volume ID instead.
    let db = KeyDb {
        discs: vec![
            DiscEntry {
                title: "MY_OWN_PRIVATE_IDAHO (a)".into(),
                ..Default::default()
            },
            DiscEntry {
                title: "MY_OWN_PRIVATE_IDAHO (b)".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    assert_eq!(db.find_all_discs("MY_OWN_PRIVATE_IDAHO").len(), 2);
}

#[test]
fn a_leading_pipe_global_key_line_is_parsed_with_all_four_fields() {
    // Real databases write `| DK | ...` and `| PK | ...`; a parser written to
    // libaacs' own grammar drops every global key silently. Measured on a real
    // 186k-line keydb.cfg: 0 of 4 device keys and 0 of 3 processing keys.
    //
    // The key VALUES here are deliberately fake. What is under test is the LINE
    // SHAPE.
    let db = keydb::parse(
        "| DK | DEVICE_KEY 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF \
         | DEVICE_NODE 0x0C00 | KEY_UV 0x00000A00 \
         | KEY_U_MASK_SHIFT 0x0B ; MKBv49-MKBv71\n\
         | PK | 0xFEEDFACEFEEDFACEFEEDFACEFEEDFACE ; MKBv63\n",
    );
    assert_eq!(db.device_keys.len(), 1);
    let dk = &db.device_keys[0];
    assert_eq!(hexup(&dk.key), "DEADBEEFDEADBEEFDEADBEEFDEADBEEF");
    assert_eq!(
        (dk.node, dk.uv, dk.u_mask_shift),
        (Some(0x0C00), Some(0x0000_0A00), Some(0x0B))
    );
    assert_eq!(dk.note, "MKBv49-MKBv71");
    assert_eq!(
        db.processing_keys
            .iter()
            .map(|k| hexup(&k.key))
            .collect::<Vec<_>>(),
        vec!["FEEDFACEFEEDFACEFEEDFACEFEEDFACE"],
        "a trailing comment must not make a PK line look like non-hex"
    );
    // The comment is not noise: for a PK line it is the ONLY statement of which
    // MKB versions the key covers, and it used to be split off and thrown away.
    assert_eq!(db.processing_keys[0].note, "MKBv63");
    assert_eq!(db.processing_keys[0].mkb_versions, vec![63]);
}

#[test]
fn device_key_fields_are_read_by_name_not_by_position() {
    // Databases in the wild order and omit these differently. A positional read
    // would swap uv and the mask shift and yield a plausible, WRONG tree node.
    let a = keydb::parse(
        "| DK | DEVICE_KEY 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF | DEVICE_NODE 0x0C00 \
         | KEY_UV 0x00000A00 | KEY_U_MASK_SHIFT 0x0B\n",
    );
    let b = keydb::parse(
        "| DK | KEY_U_MASK_SHIFT 0x0B | KEY_UV 0x00000A00 \
         | DEVICE_KEY 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF | DEVICE_NODE 0x0C00\n",
    );
    assert_eq!(
        (a.device_keys[0].uv, a.device_keys[0].u_mask_shift),
        (b.device_keys[0].uv, b.device_keys[0].u_mask_shift)
    );
    assert_eq!(hexup(&a.device_keys[0].key), hexup(&b.device_keys[0].key));
}

#[test]
fn the_single_line_dialect_parses_too() {
    // FindVUK / aacskeys writes a whole disc on one line. A parser that knows
    // only the block form drops these silently.
    let db = keydb::parse(
        "0x0102030405060708090A0B0C0D0E0F1011121314 = SOME_MOVIE | D | 2009-05-19 \
         | M | 0x11223344556677889900AABBCCDDEEFF | I | 0x102030405060708090A0B0C0D0E0F001 \
         | V | 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0\n",
    );
    assert_eq!(db.discs.len(), 1);
    let d = &db.discs[0];
    assert_eq!(d.title, "SOME_MOVIE");
    assert_eq!(d.date, Some((2009, 5, 19)));
    assert_eq!(
        hexup(d.any_vuk().unwrap()),
        "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
    );
    assert_eq!(
        hexup(d.any_media_key().unwrap()),
        "11223344556677889900AABBCCDDEEFF"
    );

    // The unambiguous lookups: a label collides, a Volume ID does not.
    let vid = unhex("102030405060708090A0B0C0D0E0F001");
    assert_eq!(db.find_by_volume_id(&vid).unwrap().title, "SOME_MOVIE");
    let disc_id = unhex("0102030405060708090A0B0C0D0E0F1011121314");
    assert_eq!(
        hexup(db.find_vuk_by_disc_id(&disc_id).unwrap()),
        "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
    );
}

// ---------------------------------------------------------------------------
// The ladder as a whole, and the boundary
// ---------------------------------------------------------------------------

#[test]
fn the_ladder_says_which_rung_it_could_not_climb() {
    // For a project whose whole point is the boundary, WHERE it stops is the
    // answer worth having -- and it is a value to match on, not prose to parse.
    let r = derive_ladder(None, None, None, None).unwrap();
    assert_eq!(r.stopped_at, Rung::MediaKey);
    assert!(r.notes[0].contains("Device Key"));

    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let r = derive_ladder(Some(&km), None, None, None).unwrap();
    assert_eq!(r.stopped_at, Rung::VolumeId);
    assert!(r.notes.iter().any(|n| n.contains("not secret")));

    let vid = unhex("cafebabedeadbeef0011223344556677");
    let r = derive_ladder(Some(&km), Some(&vid), None, None).unwrap();
    assert_eq!(r.stopped_at, Rung::Complete);
    assert_eq!(
        r.volume_unique_key.unwrap(),
        ldb_aacs::crypto::hex(&volume_unique_key(&km, &vid).unwrap())
    );
}

#[test]
fn a_media_key_that_fails_verification_stops_the_ladder_dead() {
    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let vid = unhex("cafebabedeadbeef0011223344556677");
    let r = derive_ladder(Some(&km), Some(&vid), Some(&[0u8; 16]), None).unwrap();
    assert_eq!(r.stopped_at, Rung::MediaKeyVerification);
    assert_eq!(r.media_key_verified, Some(false));
    assert!(
        r.volume_unique_key.is_none(),
        "nothing may be derived from an unverified key"
    );
}

#[test]
fn validate_unit_key_answers_yes_or_no_and_returns_no_content() {
    // A round trip through the content layer with a key we choose. The verdict
    // type has no field that could hold plaintext -- that is the boundary, in
    // the type system rather than in a comment.
    let unit_key = [0x5Au8; 16];
    // Build a plausible plaintext Aligned Unit: a TS sync byte at offset 4 of
    // every 192-byte source packet.
    let mut plain = vec![0u8; ALIGNED_UNIT];
    for k in 0..(ALIGNED_UNIT / SOURCE_PACKET) {
        plain[k * SOURCE_PACKET + 4] = TS_SYNC;
    }
    // Flag the unit encrypted, as a disc does: a clear unit proves no key.
    plain[0] = 0x40;
    // Encrypt it the way the content layer decrypts it.
    let seed = &plain[..CLEAR_PREFIX].to_vec();
    let enc_kb = aes_e(&unit_key, seed).unwrap();
    let mut kb = [0u8; 16];
    for i in 0..16 {
        kb[i] = enc_kb[i] ^ seed[i];
    }
    use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
    type Enc = cbc::Encryptor<aes::Aes128>;
    let mut body = plain[CLEAR_PREFIX..].to_vec();
    let n = body.len();
    Enc::new_from_slices(&kb, &AACS_CONTENT_IV)
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut body, n)
        .unwrap();
    let mut unit = seed.clone();
    unit.extend_from_slice(&body);

    let good = validate_unit_key(&unit_key, &unit).unwrap();
    assert!(good.correct, "{}", good.reason);
    assert!(good.decrypted_sync_ratio >= 0.9);
    assert!(good.reason.contains("MPEG-2 TS"));

    let bad = validate_unit_key(&[0u8; 16], &unit).unwrap();
    assert!(!bad.correct);
    assert!(bad.reason.contains("did not yield TS structure"));
}

#[test]
fn a_clear_unit_passes_through_and_proves_no_key() {
    // makemkvcon 1.18.4 `0x7b6130` and libaacs: copy-permission bits 00 on the
    // unit's first packet mean "not encrypted".
    let mut unit = vec![0u8; ALIGNED_UNIT];
    for k in 0..(ALIGNED_UNIT / SOURCE_PACKET) {
        unit[k * SOURCE_PACKET] = 0x3F; // every bit but the indicator
        unit[k * SOURCE_PACKET + 4] = TS_SYNC;
    }
    assert!(!ldb_aacs::unit_is_encrypted(&unit));
    assert_eq!(ldb_aacs::decrypt_unit(&[0x5A; 16], &unit).unwrap(), unit);
    let (stream, tail) = ldb_aacs::decrypt_stream(&[0x5A; 16], &unit).unwrap();
    assert_eq!((stream, tail), (unit.clone(), 0));
    // It reads as perfect TS under ANY key, so it must not be allowed to vouch for one.
    let err = validate_unit_key(&[0u8; 16], &unit).expect_err("a clear unit cannot prove a key");
    assert!(err.to_string().contains("not encrypted"), "{err}");
}

#[test]
fn a_flagged_unit_without_ts_sync_is_handed_back_untouched() {
    // Not a BDAV unit (a failed read, say): makemkvcon passes it through.
    let mut unit = vec![0xEEu8; ALIGNED_UNIT];
    unit[0] = 0x40;
    assert_eq!(ldb_aacs::decrypt_unit(&[0x5A; 16], &unit).unwrap(), unit);
}

#[test]
fn a_decrypted_unit_no_longer_claims_to_be_encrypted() {
    // Either indicator bit marks the unit; after decryption all 32 packets have
    // both bits cleared and nothing else in the unit differs from the cipher's output.
    for flag in [0x40u8, 0x80, 0xC0] {
        let mut unit: Vec<u8> = (0..ALIGNED_UNIT).map(|i| (i % 251) as u8).collect();
        unit[0] = flag | 0x11;
        unit[4] = TS_SYNC;
        assert!(ldb_aacs::unit_is_encrypted(&unit));
        let raw = ldb_aacs::decrypt_aligned_unit(&[0x5A; 16], &unit).unwrap();
        let out = ldb_aacs::decrypt_unit(&[0x5A; 16], &unit).unwrap();
        for (i, (a, b)) in raw.iter().zip(&out).enumerate() {
            if i % SOURCE_PACKET == 0 {
                assert_eq!(
                    *b,
                    a & 0x3F,
                    "packet {} keeps its indicator",
                    i / SOURCE_PACKET
                );
            } else {
                assert_eq!(a, b, "byte {i} changed beyond the indicator");
            }
        }
        assert_eq!(out[0], 0x11);
    }
}

#[test]
fn a_keydb_entry_is_formatted_the_way_libaacs_reads_it() {
    let vuk = unhex("0F1E2D3C4B5A69788796A5B4C3D2E1F0");
    let out = format_keydb_entry("SOME_MOVIE", &vuk, None, "derived by ldb-aacs");
    assert!(out.starts_with("; derived by ldb-aacs\n| \"SOME_MOVIE\"\n"));
    assert!(out.contains("| V | 0F1E2D3C4B5A69788796A5B4C3D2E1F0"));
    assert!(out.ends_with('\n'));
    // And it must round-trip through our own parser.
    let back = keydb::parse(&out);
    assert_eq!(back.discs.len(), 1);
    assert_eq!(
        hexup(back.discs[0].any_vuk().unwrap()),
        "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
    );
}

// ---------------------------------------------------------------------------
// The catalogue fields v1 dropped: `U`, `HC`, and everything in the note
// ---------------------------------------------------------------------------

#[test]
fn unit_keys_are_parsed_from_the_u_field() {
    // THE BUG: `U` fell through to `DiscEntry::raw`, so a store mirrored from a
    // 186,245-row catalogue carried `unit_keys: []` on every row while the file
    // listed them in the clear. The unit key is the key that DECRYPTS.
    let db = keydb::parse(
        "0x0102030405060708090A0B0C0D0E0F1011121314 = SOME_MOVIE | D | 2009-05-19 \
         | M | 0xDEADBEEFDEADBEEFDEADBEEFDEADBEEF | I | 0xFEEDFACEFEEDFACEFEEDFACEFEEDFACE \
         | V | 0xABADCAFEABADCAFEABADCAFEABADCAFE | U | 1-0xBADDC0DEBADDC0DEBADDC0DEBADDC0DE \
         | U | 2-0xC0FFEE00C0FFEE00C0FFEE00C0FFEE00 \
         ; MKBv68/FindVUK 1.24 - VolumeSize: 37672976384 (BD)\n",
    );
    assert_eq!(db.discs.len(), 1);
    let d = &db.discs[0];
    assert_eq!(d.unit_keys.len(), 2, "both U fields");
    assert_eq!(d.unit_keys[0].index, Some(1));
    assert_eq!(
        hexup(&d.unit_keys[1].key),
        "C0FFEE00C0FFEE00C0FFEE00C0FFEE00"
    );
    assert!(
        d.raw.is_empty(),
        "a modelled field must not also land in raw"
    );
    assert_eq!(d.note, "MKBv68/FindVUK 1.24 - VolumeSize: 37672976384 (BD)");
}

#[test]
fn a_unit_key_without_a_unit_number_is_not_reported_as_unit_zero() {
    // "the database did not say which unit" is a different fact from "unit 0",
    // and inventing the zero would make an unknown look measured.
    let db = keydb::parse(
        "0x0102030405060708090A0B0C0D0E0F1011121314 = X \
         | U | 0xBADDC0DEBADDC0DEBADDC0DEBADDC0DE\n",
    );
    assert_eq!(db.discs[0].unit_keys[0].index, None);
}

#[test]
fn the_host_certificate_line_is_read_by_name() {
    // THE BUG: `HC` was read as bare hex, but its fields are `NAME 0xVALUE` --
    // so `parse_hex` rejected both, the emptiness guard skipped the push, and
    // the line vanished with no parse note. Measured on the real catalogue:
    // 1 HC line present, 0 parsed. This is the credential the drive-host AKE
    // needs, so losing it silently means the legitimate VID route can never
    // even be attempted.
    let db = keydb::parse(
        "| HC | HOST_PRIV_KEY 0xC0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00 \
         | HOST_CERT 0x0203005CFFFF8000BAADF00D ; Revoked in MKBv72\n",
    );
    assert_eq!(db.host_certs.len(), 1, "the line must survive");
    let hc = &db.host_certs[0];
    assert_eq!(
        hexup(&hc.private_key),
        "C0FFEE00C0FFEE00C0FFEE00C0FFEE00C0FFEE00"
    );
    assert_eq!(hexup(&hc.cert), "0203005CFFFF8000BAADF00D");
    assert_eq!(hc.note, "Revoked in MKBv72");
}

#[test]
fn host_certificate_fields_are_read_by_name_not_by_position() {
    let a = keydb::parse("| HC | HOST_PRIV_KEY 0xAABB | HOST_CERT 0xCCDD\n");
    let b = keydb::parse("| HC | HOST_CERT 0xCCDD | HOST_PRIV_KEY 0xAABB\n");
    assert_eq!(
        a.host_certs, b.host_certs,
        "order must not swap key and cert"
    );
}

#[test]
fn note_facts_read_what_the_catalogue_actually_writes() {
    let f = keydb::NoteFacts::parse(
        "MKBv76/BD+/BEE/FindVUK 1.74 - MainPlaylist: 00001.mpls \
         - VolumeSize: 81309007872 (LEGACY) (NOTVALIDATED) (UHD)",
    );
    assert_eq!(f.mkb_versions, vec![76]);
    assert_eq!(f.volume_size, Some(81_309_007_872));
    assert_eq!(
        f.media.as_deref(),
        Some("UHD"),
        "the media class, not a status flag"
    );
    assert_eq!(f.main_playlist.as_deref(), Some("00001.mpls"));
    assert!(f.protections.contains(&"BD+".to_string()));
    assert!(f.protections.contains(&"BEE".to_string()));
    // Never Some(true): the catalogue marks its doubtful rows and certifies
    // nothing. Session-028 measured a NOTVALIDATED row whose I and V are
    // self-consistent and wrong for the disc it names.
    assert_eq!(f.validated, Some(false));
    assert!(f.legacy);
    // What no field captured, and nothing else.
    assert_eq!(
        f.residual(
            "MKBv76/BD+/BEE/FindVUK 1.74 - MainPlaylist: 00001.mpls \
         - VolumeSize: 81309007872 (LEGACY) (NOTVALIDATED) (UHD)"
        ),
        "FindVUK 1.74"
    );
}

#[test]
fn a_note_in_a_shape_we_have_never_seen_survives_whole() {
    // The residual exists so that modelling more never means losing more.
    let note = "pressed by SomeStudio, catalogue ref ZZ-99";
    let f = keydb::NoteFacts::parse(note);
    assert!(f.is_empty(), "nothing recognised");
    assert_eq!(
        f.residual(note),
        "pressed by SomeStudio, catalogue ref ZZ-99"
    );
}

#[test]
fn the_media_class_is_not_confused_with_a_status_flag() {
    // Real rows end `(LEGACY) (NOTVALIDATED) (BD)`, and some end
    // `(NOTVALIDATED) (BD) (LEGACY) (NOTVALIDATED) (BD)`. A naive "last
    // parenthesis" rule picks a flag on the first shape.
    for n in [
        "MKBv30 (LEGACY) (NOTVALIDATED) (BD)",
        "MKBv30 (NOTVALIDATED) (BD) (LEGACY) (NOTVALIDATED) (BD)",
        "MKBv76/BEE (UHD) (LEGACY) (NOTVALIDATED) (BD)",
    ] {
        let m = keydb::NoteFacts::parse(n).media;
        assert_eq!(m.as_deref(), Some("BD"), "in {n:?}");
    }
}

#[test]
fn a_processing_key_keeps_the_mkb_range_it_is_for() {
    let db = keydb::parse("| PK | 0xFEEDFACEFEEDFACEFEEDFACEFEEDFACE ; MKBv66-MKBv68\n");
    assert_eq!(db.processing_keys[0].note, "MKBv66-MKBv68");
    assert_eq!(
        db.processing_keys[0].mkb_versions,
        vec![66, 68],
        "the versions NAMED, not an expansion -- MKBv82-... cannot be expanded at all"
    );
}

#[test]
fn a_note_with_non_ascii_text_is_parsed_not_panicked_on() {
    // `ß` uppercases to two letters and `é` is two bytes: offsets computed on an
    // uppercased copy, or a byte-by-byte `&note[i..]`, used to panic here.
    let note =
        "Édition spéciale ß/MKBv68/BEE - MainPlaylist: 00800.mpls VolumeSize: 46768586752 (UHD)";
    let f = keydb::NoteFacts::parse(note);
    assert_eq!(f.mkb_versions, vec![68]);
    assert_eq!(f.volume_size, Some(46_768_586_752));
    assert_eq!(f.main_playlist.as_deref(), Some("00800.mpls"));
    assert_eq!(f.media.as_deref(), Some("UHD"));
    let rest = f.residual(note);
    assert!(
        rest.contains("Édition") && !rest.contains("MKBv68"),
        "{rest}"
    );
}

#[test]
fn the_unit_key_file_is_read_by_its_own_layout_on_both_real_discs() {
    // offset -> u16 count -> key i at offset + 48*(i+1): IDAHO 0x50/0x80,
    // RESURRECTION 0x30/0x60. The same keys the entropy scan finds, by rule.
    // The expected encrypted keys come from the untracked vector fixture.
    let Some(v) = vecmap() else { return };
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../data/disc/discs/aacs");
    for (dir, offset, key) in [
        (
            "MY_OWN_PRIVATE_IDAHO-mkbv53-60bc0c2d",
            0x50,
            v["idaho.enc_uk"].as_str(),
        ),
        (
            "RESURRECTION-mkbv82-c4427b6f",
            0x30,
            v["resurrection.enc_uk"].as_str(),
        ),
    ] {
        let path = root.join(dir).join("Unit_Key_RO.inf");
        let blob = match std::fs::read(&path) {
            Ok(blob) => blob,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing(&path.display().to_string());
                continue;
            }
            Err(e) => panic!("{}: {e}", path.display()),
        };
        let parsed = parse_unit_key_file(&blob).unwrap();
        assert_eq!(parsed.layout, ldb_aacs::UnitKeyLayout::Structural, "{dir}");
        assert_eq!(parsed.key_section_offset, offset, "{dir}");
        assert_eq!(
            parsed
                .encrypted_keys
                .iter()
                .map(|k| hexup(k))
                .collect::<Vec<_>>(),
            vec![key.to_uppercase()],
            "{dir}"
        );
    }
}

// ---------------------------------------------------------------------------
// The AACS 2.0 (UHD) route: candidates and the .cci addition
// ---------------------------------------------------------------------------
// Mirrors makemkvcon 1.18.4 FUN_006b4310 (mode 3), FUN_006b14a0 and
// FUN_006b7b00. No UHD fixture carries a captured (candidate, .cci, unit key)
// triple, so these are construction round-trips: a key wrapped the way the
// original unwraps must come back, and the AACS 1.x formula must visibly NOT.
// Stated plainly because every AACS 1.x test above has disc ground truth.

/// Inverse of the AACS 2.0 unwrap: `X = AES-128E(VUK, Ku XOR Y)`.
fn aacs2_wrap(vuk: &[u8], ku: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut t = *ku;
    for i in 0..16 {
        t[i] ^= y[i];
    }
    let out = aes_e(vuk, &t).unwrap();
    let mut x = [0u8; 16];
    x.copy_from_slice(&out);
    x
}

/// A structural `Unit_Key_RO.inf`: u32 section offset 48, count, key at 48+48.
fn unit_key_file_with(x: &[u8; 16]) -> Vec<u8> {
    let mut ukf = vec![0u8; 48];
    ukf[..4].copy_from_slice(&48u32.to_be_bytes());
    ukf.extend_from_slice(&1u16.to_be_bytes());
    ukf.extend(std::iter::repeat_n(0u8, 46));
    ukf.extend_from_slice(x);
    ukf.resize(0x2000, 0);
    ukf
}

#[test]
fn aacs2_addition_is_deterministic_and_covers_all_three_tail_paths() {
    // FUN_006b14a0's three padding paths: exact multiple of 16 (pad8 = 0x80),
    // tail 1..=7 (pad8 = tail||0x80, carried in the length block) and tail
    // 8..=15 (the padded tail is folded into the state, pad8 = 0).
    let base: Vec<u8> = (0..64u8).collect();
    let long: Vec<u8> = base.iter().cycle().take(2048).copied().collect();
    for (name, stream) in [
        ("empty", &base[..0]),
        ("exact", &base[..16]),
        ("tail5", &base[..37]),
        ("tail13", &base[..45]),
        ("2048", long.as_slice()),
    ] {
        let a = aacs2_unit_key_addition(stream).unwrap();
        let b = aacs2_unit_key_addition(stream).unwrap();
        assert_eq!(a, b, "deterministic: {name}");
        assert_ne!(a, AACS2_ADDITION_KEY, "the chain must move: {name}");
    }
    // The empty stream is exactly L = [0x80||0^7][0^8] folded once: a value we
    // can write out in full, so the length-block layout is pinned by hand.
    let y0 = aacs2_unit_key_addition(&[]).unwrap();
    let mut l = [0u8; 16];
    l[0] = 0x80;
    let out = aes_d(&l, &AACS2_ADDITION_KEY).unwrap();
    let want: [u8; 16] = {
        let mut w = AACS2_ADDITION_KEY;
        for i in 0..16 {
            w[i] ^= out[i];
        }
        w
    };
    assert_eq!(y0, want);
}

#[test]
fn aacs2_unit_keys_unwrap_only_with_the_cci_addition() {
    let vuk = unhex("2233AA55BC994477EEDD11008866FF44");
    let ku: [u8; 16] = unhex("77A0559933CCBB1177A0559933CCBB11")
        .try_into()
        .unwrap();
    let cci: Vec<u8> = (0..2048u32).map(|i| (i * 7 + 3) as u8).collect();
    let y = aacs2_unit_key_addition(&cci).unwrap();
    assert_ne!(y, [0u8; 16]);
    let x = aacs2_wrap(&vuk, &ku, &y);

    assert_eq!(
        hexup(&cps_unit_key_with_addition(&vuk, &x, &y).unwrap()),
        hexup(&ku),
        "wrap/unwrap must round-trip"
    );
    // The AACS 1.x formula on the same inputs is exactly Y away from correct:
    // ignoring the addition yields a wrong key, not an error.
    let plain = cps_unit_key(&vuk, &x).unwrap();
    let diff: Vec<u8> = std::iter::zip(plain, ku).map(|(a, b)| a ^ b).collect();
    assert_eq!(hexup(&diff), hexup(&y));
    // ...and a zero addition degenerates to the AACS 1.x unwrap, as the
    // original does for a unit with no stream (FUN_006b14a0 leaves Y = 0).
    assert_eq!(
        hexup(&cps_unit_key_with_addition(&vuk, &x, &[0u8; 16]).unwrap()),
        hexup(&plain)
    );
}

#[test]
fn aacs2_vuk_candidates_are_one_aes_g_per_drive_candidate() {
    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let cands: Vec<[u8; 16]> = vec![
        unhex("11111111111111111111111111111111")
            .try_into()
            .unwrap(),
        unhex("22222222222222222222222222222222")
            .try_into()
            .unwrap(),
    ];
    let vuks = aacs2_vuk_candidates(&km, &cands).unwrap();
    for (v, c) in vuks.iter().zip(cands.iter()) {
        assert_eq!(hexup(v), hexup(&aes_g(&km, c).unwrap()));
    }
}

#[test]
fn aacs2_ladder_walks_the_candidates_route_end_to_end() {
    // The mode-3 flow: candidate VUKs are tried in order; the winner is the
    // first candidate that unwraps a unit key decrypting REAL (testunit)
    // content. Candidate 1 wins, so the ladder must SELECT, not just accept.
    use ldb_aacs::testunit;

    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let ku: [u8; 16] = unhex("77A0559933CCBB1177A0559933CCBB11")
        .try_into()
        .unwrap();
    let wrong_vuk: [u8; 16] = unhex("DEADBEEFDEADBEEFDEADBEEFDEADBEEF")
        .try_into()
        .unwrap();
    let cci: Vec<u8> = (0..2048u32).map(|i| (i * 13 + 5) as u8).collect();
    let y = aacs2_unit_key_addition(&cci).unwrap();
    let cand: [u8; 16] = unhex("02020202020202020202020202020202")
        .try_into()
        .unwrap();
    let good_vuk = aes_g(&km, &cand).unwrap();

    let ukf = unit_key_file_with(&aacs2_wrap(&good_vuk, &ku, &y));
    let sample = testunit::encrypt_unit(&testunit::plain_unit(0x5A), &ku, 0xC0);

    let r = derive_ladder_aacs2(&km, &[wrong_vuk, cand], None, &ukf, &[&cci], &sample).unwrap();
    assert_eq!(r.stopped_at, Rung::Complete, "{:?}", r.notes);
    // hex() is lowercase; hexup() is uppercase: compare case-blind.
    assert_eq!(
        r.volume_unique_key.as_deref().map(str::to_lowercase),
        Some(hexup(&good_vuk).to_lowercase())
    );
    assert_eq!(
        r.cps_unit_keys
            .iter()
            .map(String::as_str)
            .map(str::to_lowercase)
            .collect::<Vec<_>>(),
        vec![hexup(&ku).to_lowercase()]
    );
    assert!(
        r.notes.iter().any(|n| n.contains("candidate 1")),
        "the winning candidate must be named: {:?}",
        r.notes
    );

    // No candidates -> the AACS 2.0 equivalent of the missing Volume ID.
    let r = derive_ladder_aacs2(&km, &[], None, &ukf, &[&cci], &sample).unwrap();
    assert_eq!(r.stopped_at, Rung::Candidates);
    assert!(r.volume_unique_key.is_none());

    // A media key that fails the 0x86 record stops the ladder before any
    // candidate is tried.
    let mut dv_plain = VERIFICATION_PREFIX.to_vec();
    dv_plain.extend(std::iter::repeat_n(0xA5u8, 8));
    let dv = aes_e(&[0u8; 16], &dv_plain).unwrap();
    let r = derive_ladder_aacs2(
        &[1u8; 16],
        &[wrong_vuk, cand],
        Some(&dv),
        &ukf,
        &[&cci],
        &sample,
    )
    .unwrap();
    assert_eq!(r.stopped_at, Rung::MediaKeyVerification);
}

#[test]
fn aacs2_ladder_without_a_cci_stream_unwraps_with_zero_addition_and_says_so() {
    use ldb_aacs::testunit;
    let km = unhex("0f0e0d0c0b0a09080706050403020100");
    let ku: [u8; 16] = unhex("77A0559933CCBB1177A0559933CCBB11")
        .try_into()
        .unwrap();
    let cand: [u8; 16] = unhex("02020202020202020202020202020202")
        .try_into()
        .unwrap();
    let good_vuk = aes_g(&km, &cand).unwrap();

    // Wrapped with Y = 0 -- the shape a unit with no .cci stream would have.
    let ukf = unit_key_file_with(&aacs2_wrap(&good_vuk, &ku, &[0u8; 16]));
    let sample = testunit::encrypt_unit(&testunit::plain_unit(0x5A), &ku, 0xC0);
    let r = derive_ladder_aacs2(&km, &[cand], None, &ukf, &[], &sample).unwrap();
    assert_eq!(r.stopped_at, Rung::Complete, "{:?}", r.notes);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("no CPSUnit stream supplied")),
        "{:?}",
        r.notes
    );
}
