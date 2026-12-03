//! The HKD framing, pinned to bytes that are already written down.
//!
//! # Why these tests exist
//!
//! The module doc promised "a framing regression fails loudly" while the crate
//! had no tests: the promise was a sentence, and a sentence cannot fail. These
//! pin the framing against three kinds of evidence --
//!
//! * the worked example in `docs/keystore/HKD-FORMAT.md` (a real member of the
//!   reference store, shown in full -- sealed ciphertext, no usable key);
//! * the runtime reader `FUN_006b4c80` (session-048): `u16be` counts stored
//!   minus one, `4 + blocks_per_record*16` stride, `u32be` header;
//! * the session-030 measured vectors (AKIRA/IDAHO), also asserted end-to-end
//!   in `ldb-unwrap` and `ldb-keydump`.

use ldb_hkd::{lane_unmask, selector24, HkdType, RecordHeader, Store};

fn h(s: &str) -> Vec<u8> {
    // Hex with spaces anywhere -- including 2-byte groups -- as the docs write it.
    let flat: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    flat.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn hex16(s: &str) -> [u8; 16] {
    let mut a = [0u8; 16];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    a
}

/// The real measured vectors (AKIRA's encrypted unit key) live in the
/// untracked fixture, not in this source.
fn vector(name: &str) -> Option<String> {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/private/disc-keys/vectors.txt");
    let text = std::fs::read_to_string(p).ok()?;
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_ascii_lowercase()))
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

/// `hkd_0000005b.bin` in full, exactly as `HKD-FORMAT.md` shows it: one HKD
/// block, type 0x00, one record, protected, selector `0x59645f`.
const EXAMPLE_MEMBER: &str =
    "484b 4400 0000 0000 8059 645f bd68 6b0e 549d b23a 9cf6 1f83 7b56 e832";

fn store_of(members: &[(&str, Vec<u8>)]) -> Store {
    let mut store = Store::default();
    for (name, body) in members {
        if let Some(m) = ldb_hkd::decode_member(name, body) {
            store.members.push(m);
        } else {
            store.skipped.push(name.to_string());
        }
    }
    store
}

#[test]
fn the_reference_store_counts_are_pinned() {
    // The tracked reference corpus. It is untracked after the key-material
    // audit, so a fresh clone says so explicitly instead of silently passing.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../data/keystore/_private_data.tar");
    if !path.is_file() {
        missing(&format!("{} (the HKD reference store)", path.display()));
        return;
    }
    let store = Store::from_tar(&path).expect("the reference store frames");
    assert_eq!(store.members.len(), 607, "hkd members");
    let counts = store.type_counts();
    let records: usize = counts.values().map(|(n, _)| n).sum();
    let protected: usize = counts.values().map(|(_, p)| p).sum();
    assert_eq!(records, 24_205, "records");
    assert_eq!(protected, 19_781, "protected records");
    assert_eq!(store.clear_unit_keys().len(), 1_594, "distinct clear keys");
    let errors: Vec<_> = store
        .members
        .iter()
        .filter_map(|m| m.error.as_ref().map(|e| (m.name.as_str(), e)))
        .collect();
    assert!(errors.is_empty(), "0 framing errors expected: {errors:?}");
}

#[test]
fn the_documented_example_member_decodes_field_by_field() {
    let body = h(EXAMPLE_MEMBER);
    let m =
        ldb_hkd::decode_member("hkd_0000005b.bin", &body).expect("the example IS an HKD member");
    assert_eq!(m.blocks.len(), 1);
    assert!(
        m.error.is_none(),
        "a whole, well-formed member: {:?}",
        m.error
    );
    let b = &m.blocks[0];
    assert_eq!(b.htype, HkdType::Vuk);
    // Counts are stored MINUS ONE: two zero u16be fields mean 1 block/record,
    // 1 record -- the runtime reader FUN_006b4c80 adds the same +1.
    assert_eq!(b.blocks_per_record, 1);
    assert_eq!(b.record_size, 4 + 16);
    assert_eq!(b.records.len(), 1);
    let r = &b.records[0];
    assert!(r.header.protected, "bit 31: this is a sealed VUK record");
    assert!(!r.header.alt_tag_slot);
    assert_eq!(
        r.header.selector, 0x59645f,
        "the low 24 bits, as the doc shows"
    );
    assert_eq!(r.payload, h("bd68 6b0e 549d b23a 9cf6 1f83 7b56 e832"));

    // And the doc's own claim -- this record is findable by its selector --
    // holds on the decoded store.
    let store = store_of(&[("hkd_0000005b.bin", body)]);
    assert!(store.find_by_selector(0x59645f).is_some());
}

#[test]
fn the_header_is_four_fields_not_a_tag() {
    let hd = RecordHeader::decode(0x8059_645f);
    assert!(hd.protected);
    assert!(!hd.alt_tag_slot);
    assert_eq!(hd.reserved, 0);
    assert_eq!(hd.selector, 0x0059_645f);
    assert_eq!(hd.raw, 0x8059_645f);

    // Bit 30 (the type-0x81 alt slot) and bits 24..29 both set: the split must
    // survive values the reference store never carries, because the runtime
    // reader does the same masking regardless of what the bits are.
    let hd = RecordHeader::decode(0xC123_4506);
    assert!(hd.protected);
    assert!(hd.alt_tag_slot);
    assert_eq!(hd.reserved, 0x01);
    assert_eq!(hd.selector, 0x23_4506);
}

#[test]
fn a_member_is_a_concatenation_of_blocks_and_counts_are_stored_minus_one() {
    // Block 1: type 0x02, 1 block/record (u16be 0000), 3 records (u16be 0002),
    // headers CLEAR (bit 31 = 0). Block 2: type 0x80 blob32 -- 2 blocks/record
    // (u16be 0001), 1 record (u16be 0000), so each record is 4 + 32 bytes.
    let mut body = Vec::new();
    body.extend(h("484b 4402 0000 0002"));
    for sel in [0x0000_0101u32, 0x0000_0102, 0x0000_0103] {
        body.extend(sel.to_be_bytes());
        body.extend([0x11u8; 16]);
    }
    body.extend(h("484b 4480 0001 0000"));
    body.extend(h("0000 0202"));
    body.extend([0x22u8; 32]);

    let m = ldb_hkd::decode_member("hkd_test.bin", &body).expect("HKD magic");
    assert!(m.error.is_none(), "{:?}", m.error);
    assert_eq!(m.blocks.len(), 2);

    let (b1, b2) = (&m.blocks[0], &m.blocks[1]);
    assert_eq!(b1.htype, HkdType::SingleUnit);
    assert_eq!((b1.blocks_per_record, b1.records.len()), (1, 3));
    assert!(b1.records.iter().all(|r| !r.header.protected));
    assert_eq!(b2.htype, HkdType::Blob32);
    // blob32: 2 blocks per record -> a 32-byte payload, stride 4 + 2*16.
    assert_eq!((b2.blocks_per_record, b2.record_size), (2, 36));
    assert_eq!(b2.records[0].payload, vec![0x22u8; 32]);

    // And the two things the crate exists for, on synthetic bytes:
    let store = store_of(&[("hkd_test.bin", body)]);
    assert_eq!(
        store.clear_unit_keys(),
        vec![[0x11u8; 16]],
        "clear type-0x02 keys are harvested"
    );
    assert_eq!(store.type_counts()[&0x02], (3, 0));
    assert_eq!(store.type_counts()[&0x80], (1, 0));
}

#[test]
fn framing_errors_are_recorded_not_swallowed() {
    // A record run past EOF: the header is there, the records are not.
    let truncated = h("484b 4400 0000 0002 8059 645f bd68 6b0e");
    let m = ldb_hkd::decode_member("truncated.bin", &truncated).expect("starts with the magic");
    assert!(m.error.is_some(), "3 records claimed, 1 present");
    assert!(m.blocks.is_empty());

    // A whole block header's worth of junk where the next block should be:
    // stop at it, say where, keep the good blocks -- like hkd_json.py.
    let mut junk = h(EXAMPLE_MEMBER);
    junk.extend(h("dead beef dead beef"));
    let m = ldb_hkd::decode_member("junk.bin", &junk).expect("HKD magic");
    assert_eq!(m.blocks.len(), 1, "the good block is kept");
    assert!(m.error.is_some(), "the junk is reported: {:?}", m.error);

    // Not an HKD file at all: None, so the tar walk skips it -- the store also
    // carries MKB .tgz and index members.
    assert!(ldb_hkd::decode_member("MKB20_v76.tgz", &[0x1fu8, 0x8b]).is_none());
}

#[test]
fn the_v7_tar_reader_pulls_one_member_out_of_a_handmade_archive() {
    // A minimal old-style tar: 512-byte header, octal size at 124, typeflag
    // '0', data padded to the block, then the zero blocks that end it.
    let member = h(EXAMPLE_MEMBER);
    let mut tar = vec![0u8; 512];
    tar[..5].copy_from_slice(b"hkd_x");
    let size_oct = format!("{:o}\0", member.len());
    tar[124..124 + size_oct.len()].copy_from_slice(size_oct.as_bytes());
    tar[156] = b'0';
    tar.extend(member);
    tar.resize(tar.len().div_ceil(512) * 512, 0);
    tar.extend([0u8; 1024]);

    let dir = std::env::temp_dir().join(format!("ldb-hkd-tar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("_private_data.tar");
    std::fs::write(&path, &tar).unwrap();
    let store = Store::from_tar(&path).expect("the handmade archive");
    std::fs::remove_dir_all(&dir).ok();

    assert_eq!(store.skipped, Vec::<String>::new());
    assert_eq!(store.members.len(), 1);
    assert_eq!(store.members[0].name, "hkd_x");
    assert_eq!(store.members[0].blocks.len(), 1);
    assert!(store.find_by_selector(0x59645f).is_some());
}

#[test]
fn pairing_a_ladder_plaintext_returns_both_sides_of_the_join() {
    // Two sealed records under one low-24 selector, one of them with the
    // alt-slot bit set: the runtime matches `(tag ^ header) & 0xffffff == 0`,
    // so bit 30 does not gate pairing, and neither must this.
    let mut a = Vec::new();
    a.extend(h("484b 4400 0000 0001")); // 2 records (stored count minus one)
    a.extend(h("8059 645f"));
    a.extend([0xaau8; 16]);
    a.extend(h("8159 645f"));
    a.extend([0xbbu8; 16]);

    let store = store_of(&[("hkd_a.bin", a)]);
    let vuk = hex16("0123456789abcdef0123456789abcdef");
    let pairs = store.pair_protected(0x59645f, &vuk);
    assert_eq!(pairs.len(), 2, "both low-24 matches pair");
    for p in &pairs {
        assert_eq!(p.selector & 0xFF_FFFF, 0x59645f);
        assert_eq!(p.plaintext, vuk, "the decrypted side travels with the row");
        assert_eq!(p.member, "hkd_a.bin");
        assert_eq!(p.kind, "vuk");
    }
    // The ciphertext really is each record's own payload, not a copy of one side.
    assert_eq!(pairs[0].ciphertext, vec![0xaau8; 16]);
    assert_eq!(pairs[1].ciphertext, vec![0xbbu8; 16]);

    // A selector nothing filed under: an empty join, not an error.
    assert!(store.pair_protected(0xdeadbe, &vuk).is_empty());
    // A CLEAR record under the same selector is not a pairing partner: only
    // PROTECTED records have an encrypted side to pair.
    let mut mixed = Vec::new();
    mixed.extend(h("484b 4402 0000 0000"));
    mixed.extend(h("0059 645f"));
    mixed.extend([0xccu8; 16]);
    let store = store_of(&[("hkd_mixed.bin", mixed)]);
    assert!(
        store.pair_protected(0x59645f, &vuk).is_empty(),
        "a clear record is not sealed and cannot be paired"
    );
}

#[test]
fn the_measured_selector_and_lane_vectors() {
    // Session-030, replayed end-to-end in ldb-unwrap: AKIRA's encrypted unit
    // key and AACS type byte hash to this 24-bit store selector. The encrypted
    // key is in the untracked fixture; the selector is a hash, not a key.
    let Some(akira_enc) = vector("akira.enc_uk") else {
        missing("data/private/disc-keys/vectors.txt akira.enc_uk");
        return;
    };
    let sel = selector24(0x01, &[hex16(&akira_enc)]);
    assert_eq!(sel, 0x071764);

    // The preimage is `type || count_be16 || encUKs`: the count is BIG-endian
    // and the selector is the low 24 bits. Change any input and the address
    // changes, or a wrong preimage would collide with the real one.
    let two = selector24(0x01, &[hex16(&akira_enc), [7u8; 16]]);
    assert_ne!(sel, two, "the CPS-unit count is hashed in");
    assert_ne!(sel, selector24(0x02, &[hex16(&akira_enc)]));
    assert!(sel <= 0x00FF_FFFF, "only the low 24 bits are the store key");

    // The engine lane mask [w0^w1, w1, w2^w3, w3] over BE words. Synthetic
    // vectors: the expected clear value is the formula, worked by hand.
    let masked = [
        0x11u8, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44,
        0x44,
    ];
    let clear = [
        0x33u8, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22, 0x77, 0x77, 0x77, 0x77, 0x44, 0x44, 0x44,
        0x44,
    ];
    assert_eq!(lane_unmask(&masked), clear);
}
