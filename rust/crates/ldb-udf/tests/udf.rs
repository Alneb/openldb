//! `ldb-udf` against real descriptor bytes and a synthetic volume.
//!
//! # Two kinds of fixture, and why both are here
//!
//! The 16-byte tags below were read off the user's Pioneer BDR-UD04 with a
//! BD-ROM loaded (session-006). They are the strongest fixture available:
//! synthetic structures only prove the parser agrees with the builder, while
//! these prove it agrees with a **pressed Blu-ray**.
//!
//! The synthetic image is still needed, because a real disc's *volume* cannot
//! be committed to a repository -- and the volume layer (partition maps, the
//! File Set Descriptor, directory walking, extent reads) is where the interesting
//! failures live.
//!
//! Ported from the UDF section of `python/disc/test_disc.py:348-412`, so both
//! implementations are pinned to the same bytes.

use ldb_udf::testimage::{dstring_field, fid, file_entry, long_ad, short_ad, stamp};
use ldb_udf::*;

const BS: usize = 2048;

// ---------------------------------------------------------------------------
// Real bytes, from a pressed BD-ROM
// ---------------------------------------------------------------------------

fn unhex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn real_descriptor_tags_from_a_pressed_blu_ray_parse() {
    let avdp = unhex("02000300b4000000c9f4f00100010000");
    let tag = parse_tag(&avdp, 0).expect("the real AVDP tag");
    assert_eq!(
        tag.identifier,
        tag::TAG_ANCHOR,
        "real AVDP is an AnchorVolumeDescriptorPointer"
    );
    // The tag stores the block it lives in; that it equals 256 is what proves
    // the sector was read from where UDF says the anchor must be.
    assert_eq!(tag.location, 256, "real AVDP tag location is its own LBA");
    assert_eq!(
        tag.crc_length, 496,
        "real AVDP declares a 496-byte descriptor body"
    );

    let pvd = unhex("0100030063000000 56f8f00120000000");
    let tag = parse_tag(&pvd, 0).expect("the real PVD tag");
    assert_eq!(tag.identifier, tag::TAG_PRIMARY_VOLUME);
    assert_eq!(tag.location, 32, "real PVD tag location is its own LBA");
}

#[test]
fn a_corrupted_tag_is_rejected_or_the_checksum_is_decoration() {
    let mut corrupt = unhex("02000300b4000000c9f4f00100010000");
    corrupt[8] ^= 0xFF;
    let err = parse_tag(&corrupt, 0).expect_err("a corrupted tag must be rejected");
    assert!(
        matches!(err, UdfError::NotADescriptor { .. }),
        "and it must be rejected AS not-a-descriptor, not as some other failure: {err}"
    );
}

#[test]
fn crc_uses_ecma_167s_zero_init_not_ccitt_falses_ffff() {
    // 0x31C3, NOT the 0x29B1 a search for "CRC-16 CCITT" returns: ECMA-167
    // 4/7.2.6 specifies an initial register value of 0, while CCITT-FALSE
    // initialises to 0xFFFF. Same polynomial, different answer -- and getting it
    // wrong would reject every genuine descriptor on a real disc.
    assert_eq!(crc_itu_t(b"123456789"), 0x31C3);
}

#[test]
fn osta_strings_decode_in_both_compressions() {
    assert_eq!(decode_dstring(b"\x08BDMV").unwrap(), "BDMV");
    let mut utf16 = vec![0x10u8];
    for c in "AACS".encode_utf16() {
        utf16.extend_from_slice(&c.to_be_bytes());
    }
    assert_eq!(decode_dstring(&utf16).unwrap(), "AACS");

    // A dstring FIELD uses its trailing byte as the used length.
    let mut field = b"\x08UDF".to_vec();
    field.extend(std::iter::repeat_n(0u8, 27));
    field.push(4);
    assert_eq!(decode_dstring_field(&field).unwrap(), "UDF");
}

#[test]
fn an_extents_length_and_its_type_do_not_get_conflated() {
    // The classic UDF bug: an unrecorded extent read as a gigantic recorded one.
    let mut buf = (0x4000_0000u32 | 4096).to_le_bytes().to_vec();
    buf.extend_from_slice(&7u32.to_le_bytes());
    let ads = parse_ads(&buf, AdType::Short, 3).unwrap();
    assert_eq!(
        ads[0].length, 4096,
        "an extent's length excludes its type bits"
    );
    assert!(
        !ads[0].recorded(),
        "an unrecorded extent is not treated as recorded"
    );
    assert_eq!(ads[0].kind, ExtentKind::AllocatedNotRecorded);
    assert_eq!(
        ads[0].partition, 3,
        "a short_ad inherits its file's partition"
    );
}

#[test]
fn a_long_ads_location_is_read_from_plus_four_not_plus_zero() {
    // A real bug (session-006): a pressed BD-ROM's root FID pointed at block 4
    // and the walk died with "partition reference 4 but only 2 partition maps",
    // because the extent length was being read as the block number and the low
    // half of the block number as the partition reference.
    let mut buf = 0x0000_0800u32.to_le_bytes().to_vec();
    buf.extend_from_slice(&0x0000_04D2u32.to_le_bytes());
    buf.extend_from_slice(&0x0001u16.to_le_bytes());
    buf.extend(std::iter::repeat_n(0u8, 6));
    let (length, _kind, block, part) = parse_long_ad(&buf, 0).unwrap();
    assert_eq!(block, 0x4D2, "long_ad block is read from +4, not +0");
    assert_eq!(part, 1, "long_ad partition is read from +8, not +6");
    assert_eq!(length, 0x800, "long_ad length is masked to 30 bits");
}

// ---------------------------------------------------------------------------
// A synthetic volume -- the only way to reach the partition and walk layers
// ---------------------------------------------------------------------------

/// A minimal but genuine UDF 1.02 volume with one physical partition,
/// a root directory, one directory and one file.
///
/// Layout: 256 anchor, 32.. volume descriptor sequence, partition starts at 300.
struct Image {
    data: Vec<u8>,
}

impl Image {
    fn new(sectors: usize) -> Self {
        Self {
            data: vec![0u8; sectors * BS],
        }
    }
    fn put(&mut self, lba: usize, bytes: &[u8]) {
        let at = lba * BS;
        self.data[at..at + bytes.len()].copy_from_slice(bytes);
    }
}

const PART_START: u32 = 300;
/// Partition-relative blocks.
const B_ROOT_FE: u32 = 0;
const B_ROOT_DIR: u32 = 1;
const B_SUB_FE: u32 = 2;
const B_SUB_DIR: u32 = 3;
const B_FILE_FE: u32 = 4;
const B_FILE_DATA: u32 = 5;

const FILE_BODY: &[u8] = b"INDEX.BDMV would live here; this stands in for it.";

fn build_image() -> Vec<u8> {
    let mut img = Image::new(400);

    // -- Anchor at 256, pointing at the VDS at 32 --------------------------
    let mut anchor = vec![0u8; 512];
    anchor[16..20].copy_from_slice(&(4u32 * BS as u32).to_le_bytes()); // extent length
    anchor[20..24].copy_from_slice(&32u32.to_le_bytes()); // extent location
    stamp(&mut anchor, tag::TAG_ANCHOR, 256);
    img.put(256, &anchor);

    // -- Primary Volume Descriptor at 32 -----------------------------------
    let mut pvd = vec![0u8; 512];
    pvd[24..56].copy_from_slice(&dstring_field("TESTVOL", 32));
    pvd[72..200].copy_from_slice(&dstring_field("TESTSET", 128));
    stamp(&mut pvd, tag::TAG_PRIMARY_VOLUME, 32);
    img.put(32, &pvd);

    // -- Partition Descriptor at 33 ----------------------------------------
    let mut pd = vec![0u8; 512];
    pd[22..24].copy_from_slice(&0u16.to_le_bytes()); // partition number 0
    pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
    pd[192..196].copy_from_slice(&64u32.to_le_bytes()); // 64 blocks long
    stamp(&mut pd, tag::TAG_PARTITION, 33);
    img.put(33, &pd);

    // -- Logical Volume Descriptor at 34 -----------------------------------
    let mut lvd = vec![0u8; 512];
    lvd[84..212].copy_from_slice(&dstring_field("TESTLV", 128));
    lvd[212..216].copy_from_slice(&(BS as u32).to_le_bytes());
    // Domain identifier: flags byte, then "*OSTA UDF Compliant", then the
    // 8-byte suffix whose first Uint16 is the revision (0x0102 = UDF 1.02).
    lvd[216] = 0;
    lvd[217..217 + 19].copy_from_slice(b"*OSTA UDF Compliant");
    lvd[216 + 24..216 + 26].copy_from_slice(&0x0102u16.to_le_bytes());
    // LogicalVolumeContentsUse: a long_ad at the File Set Descriptor, which
    // lives at partition-relative block 10.
    lvd[248..264].copy_from_slice(&long_ad(BS as u32, 10, 0));
    lvd[268..272].copy_from_slice(&1u32.to_le_bytes()); // one partition map
                                                        // The map table at 440: type 1, length 6, volume sequence number, number.
    lvd[440] = 1;
    lvd[441] = 6;
    lvd[442..444].copy_from_slice(&1u16.to_le_bytes());
    lvd[444..446].copy_from_slice(&0u16.to_le_bytes());
    stamp(&mut lvd, tag::TAG_LOGICAL_VOLUME, 34);
    img.put(34, &lvd);

    // -- Terminating descriptor at 35 --------------------------------------
    let mut term = vec![0u8; 512];
    stamp(&mut term, tag::TAG_TERMINATING, 35);
    img.put(35, &term);

    // -- File Set Descriptor at partition block 10 -------------------------
    let mut fsd = vec![0u8; 512];
    fsd[304..336].copy_from_slice(&dstring_field("TESTFS", 32));
    fsd[400..416].copy_from_slice(&long_ad(BS as u32, B_ROOT_FE, 0));
    stamp(&mut fsd, tag::TAG_FILE_SET, 10);
    img.put((PART_START + 10) as usize, &fsd);

    // -- the root directory ------------------------------------------------
    let root_fe = file_entry(
        B_ROOT_FE,
        FILE_TYPE_DIRECTORY,
        BS as u64,
        &short_ad(BS as u32, 0, B_ROOT_DIR),
    );
    img.put((PART_START + B_ROOT_FE) as usize, &root_fe);

    let mut rootdir = Vec::new();
    rootdir.extend(fid(B_ROOT_DIR, "", B_ROOT_FE, 0, true, true));
    rootdir.extend(fid(B_ROOT_DIR, "BDMV", B_SUB_FE, 0, true, false));
    img.put((PART_START + B_ROOT_DIR) as usize, &rootdir);

    // -- /BDMV, holding one file -------------------------------------------
    let sub_fe = file_entry(
        B_SUB_FE,
        FILE_TYPE_DIRECTORY,
        BS as u64,
        &short_ad(BS as u32, 0, B_SUB_DIR),
    );
    img.put((PART_START + B_SUB_FE) as usize, &sub_fe);

    let mut subdir = Vec::new();
    subdir.extend(fid(B_SUB_DIR, "", B_ROOT_FE, 0, true, true));
    subdir.extend(fid(B_SUB_DIR, "INDEX.BDMV", B_FILE_FE, 0, false, false));
    img.put((PART_START + B_SUB_DIR) as usize, &subdir);

    let file_fe = file_entry(
        B_FILE_FE,
        FILE_TYPE_REGULAR,
        FILE_BODY.len() as u64,
        &short_ad(FILE_BODY.len() as u32, 0, B_FILE_DATA),
    );
    img.put((PART_START + B_FILE_FE) as usize, &file_fe);
    img.put((PART_START + B_FILE_DATA) as usize, FILE_BODY);

    img.data
}

fn volume() -> UdfVolume<BytesSectors> {
    UdfVolume::open(BytesSectors::new(build_image())).expect("open the synthetic volume")
}

#[test]
fn a_synthetic_volume_opens_and_reports_what_it_is() {
    let v = volume();
    assert_eq!(v.info.anchor_lba, 256);
    assert_eq!(v.info.volume_identifier, "TESTVOL");
    assert_eq!(v.info.volume_set_identifier, "TESTSET");
    assert_eq!(v.info.logical_volume_identifier, "TESTLV");
    assert_eq!(v.info.file_set_identifier, "TESTFS");
    // The revision is read at +24 of the domain regid, not +25 -- reading it one
    // byte late picks up the flags too and reports impossible versions.
    assert_eq!(v.info.udf_revision, "1.02");
    assert_eq!(v.info.partition_kinds, vec!["physical".to_string()]);
}

#[test]
fn the_tree_walks_and_a_files_bytes_come_back() {
    let mut v = volume();
    let root = v.root().expect("root");
    assert!(root.is_directory());

    let top = v.listdir(&root).expect("listdir /");
    assert_eq!(
        top.len(),
        1,
        "the parent entry must be filtered out of a listing"
    );
    assert_eq!(top[0].name, "BDMV");
    assert!(top[0].is_directory);

    let entry = v.resolve("/BDMV/INDEX.BDMV").expect("resolve");
    assert!(!entry.is_directory());
    assert_eq!(entry.information_length, FILE_BODY.len() as u64);
    let data = v.read_entry_data(&entry, 0, None).expect("read");
    assert_eq!(data, FILE_BODY);
}

#[test]
fn resolution_is_case_insensitive_because_discs_are_written_in_upper_case() {
    // A user typing /bdmv/index.bdmv should not get "no such file" on a disc
    // that plainly has it.
    let mut v = volume();
    let a = v.resolve("/BDMV/INDEX.BDMV").expect("upper");
    let b = v.resolve("/bdmv/index.bdmv").expect("lower");
    assert_eq!(a.unique_id, b.unique_id);
}

#[test]
fn a_missing_name_says_what_is_actually_there() {
    let mut v = volume();
    let err = v.resolve("/BDMV/NOPE.BDMV").expect_err("must fail");
    match err {
        UdfError::NoEntry { name, at, present } => {
            assert_eq!(name, "NOPE.BDMV");
            assert_eq!(at, "/BDMV");
            // The listing is the actionable half: "no such file" alone tells a
            // user nothing about whether they are even in the right directory.
            assert!(present.contains("INDEX.BDMV"), "present was {present:?}");
        }
        other => panic!("wrong error: {other}"),
    }
}

#[test]
fn offset_and_limit_sample_a_file_without_reading_all_of_it() {
    let mut v = volume();
    let entry = v.resolve("/BDMV/INDEX.BDMV").unwrap();
    let head = v.read_entry_data(&entry, 0, Some(5)).unwrap();
    assert_eq!(head, &FILE_BODY[..5]);
    let mid = v.read_entry_data(&entry, 6, Some(5)).unwrap();
    assert_eq!(mid, &FILE_BODY[6..11]);
}

#[test]
fn walk_reaches_every_entry_and_is_depth_bounded() {
    let mut v = volume();
    let all = v.walk(None, "", 32).expect("walk");
    let paths: Vec<&str> = all.iter().map(|(p, _, _)| p.as_str()).collect();
    assert_eq!(paths, vec!["/BDMV", "/BDMV/INDEX.BDMV"]);

    // Depth 1 must stop after the top level rather than recursing -- a malformed
    // disc can contain a directory cycle, and the bound is what turns that into
    // a report instead of a crash.
    let shallow = v.walk(None, "", 1).expect("walk");
    assert_eq!(shallow.len(), 1);
}

#[test]
fn the_sector_cache_actually_serves_the_repeated_metadata_reads() {
    // Walking a tree re-reads the same metadata sectors constantly, and on real
    // hardware every miss is a seek. If this ever reports zero hits, the cache
    // has been bypassed and a real disc walk got slower by a large factor.
    //
    // It must RE-READ to prove anything. The first version of this test walked
    // the tree once and asserted `hits > 0` -- but this fixture's tree touches
    // each metadata sector exactly once, so zero hits was the CORRECT answer and
    // the test was measuring nothing. Resolving the same path twice re-reads the
    // root file entry, the root directory, /BDMV's entry and /BDMV's contents.
    let mut v = volume();
    v.resolve("/BDMV/INDEX.BDMV").unwrap();
    let (_, cold_misses) = v.cache_stats();
    v.resolve("/BDMV/INDEX.BDMV").unwrap();
    let (hits, misses) = v.cache_stats();
    assert!(
        hits > 0,
        "the cache served nothing on a repeat walk: {hits} hits, {misses} misses"
    );
    assert_eq!(
        misses,
        cold_misses,
        "the second resolve should reach the sector source zero times; it made \
         {} extra read(s)",
        misses - cold_misses
    );
}

#[test]
fn a_non_udf_image_is_refused_by_name() {
    let err = match UdfVolume::open(BytesSectors::new(vec![0u8; 300 * BS])) {
        Ok(_) => panic!("a blank image must not open as a UDF volume"),
        Err(e) => e,
    };
    match err {
        UdfError::NotUdf { tried } => {
            // Naming both LBAs it tried is what makes the failure diagnosable.
            assert!(tried.contains("LBA 256"), "{tried}");
            assert!(tried.contains("LBA 512"), "{tried}");
        }
        other => panic!("wrong error: {other}"),
    }
}

#[test]
fn the_compressed_id_255_is_sixteen_bit_and_254_is_eight_bit() {
    // UDF 2.60: 254/255 carry the same payload as 8/16. 255 used to be mapped
    // to "9" and refused.
    let mut utf16 = vec![0xFFu8];
    for c in "AACS".encode_utf16() {
        utf16.extend_from_slice(&c.to_be_bytes());
    }
    assert_eq!(decode_dstring(&utf16).unwrap(), "AACS");
    assert_eq!(decode_dstring(b"\xFEBDMV").unwrap(), "BDMV");
}

/// Hands back sector `short_lba` cut to `keep` bytes: a damaged read whose tag
/// still checks out, followed by fields at fixed offsets that are not there.
struct ShortSector {
    inner: BytesSectors,
    short_lba: u64,
    keep: usize,
}

impl SectorSource for ShortSector {
    fn block_size(&self) -> usize {
        self.inner.block_size()
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        let mut v = self.inner.read(lba, count)?;
        if lba == self.short_lba && count == 1 {
            v.truncate(self.keep);
        }
        Ok(v)
    }
}

#[test]
fn a_short_descriptor_read_is_an_error_not_a_panic() {
    // The Primary Volume Descriptor (LBA 32) cut to 100 bytes: its tag parses,
    // and the volume-set identifier at [72..200] used to be sliced regardless.
    let src = ShortSector {
        inner: BytesSectors::new(build_image()),
        short_lba: 32,
        keep: 100,
    };
    let err = UdfVolume::open(src)
        .map(|_| ())
        .expect_err("a short descriptor must be refused");
    assert!(err.to_string().contains("truncated"), "{err}");
}

/// A tag that checks out but covers zero CRC bytes, so `check_tag` accepts a
/// buffer whose fields may not exist yet. That is exactly the truncated-anchor
/// case: the anchor's `vds_len`/`vds_loc` live at offsets 16 and 20.
fn zero_crc_tag(identifier: u16, location: u32, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[0..2].copy_from_slice(&identifier.to_le_bytes());
    b[2..4].copy_from_slice(&2u16.to_le_bytes()); // descriptor version
    b[6..8].copy_from_slice(&1u16.to_le_bytes()); // tag serial
    // bytes 8..12 stay zero: CRC and CRC length.
    b[12..16].copy_from_slice(&location.to_le_bytes());
    let sum: u32 = b[..4].iter().map(|&x| u32::from(x)).sum::<u32>()
        + b[5..16].iter().map(|&x| u32::from(x)).sum::<u32>();
    b[4] = (sum & 0xFF) as u8;
    b
}

#[test]
fn a_truncated_anchor_is_an_error_before_its_extent_fields_are_read() {
    // The tag alone is 16 bytes. With a zero CRC length it parses even when the
    // read stopped there, and `vds_len`/`vds_loc` used to be sliced out of the
    // missing bytes -- a panic on a wounded image. Every length below 24 must
    // be a structure error naming the anchor instead.
    let mut image = build_image();
    let anchor = zero_crc_tag(tag::TAG_ANCHOR, 256, 512);
    let at = 256 * BS;
    image[at..at + 512].copy_from_slice(&anchor);
    for keep in 16..24 {
        let src = ShortSector {
            inner: BytesSectors::new(image.clone()),
            short_lba: 256,
            keep,
        };
        let err = UdfVolume::open(src)
            .map(|_| ())
            .expect_err("a truncated anchor must be refused");
        assert!(
            err.to_string().contains("anchor"),
            "keep {keep}: wrong error: {err}"
        );
        assert!(
            err.to_string().contains("24"),
            "keep {keep}: the message must name the missing bytes: {err}"
        );
    }
}

#[test]
fn a_file_entry_that_declares_more_than_its_extents_hold_is_refused() {
    // One 2 KiB structure used to be able to claim `information_length =
    // u64::MAX` and back it with a handful of not-recorded extents, after which
    // `listdir`/`resolve` would materialise hundreds of GiB of zeros. The UDF
    // invariant (ECMA-167 4/14.9) is checked where the entry is parsed.
    let mut image = testimage::build(&[("A.TXT", b"x")]);
    let crafted = file_entry(
        1,
        FILE_TYPE_DIRECTORY,
        u64::MAX,
        &short_ad(0x3FFF_FFFF, 2, 0), // just under 1 GiB, kind = not recorded
    );
    let at = testimage::PART_START as usize * BS + BS; // the synthetic root FE
    image[at..at + crafted.len()].copy_from_slice(&crafted);

    let mut vol = UdfVolume::open(BytesSectors::new(image)).expect("open the volume");
    let err = vol.root().expect_err("the root entry must be refused");
    match err {
        UdfError::Structure(why) => {
            assert!(why.contains("information length"), "{why}");
            assert!(why.contains("extent"), "{why}");
        }
        other => panic!("wrong error: {other}"),
    }
    // `resolve` reaches the same entry first, so it fails for the same reason
    // rather than allocating toward the declared length.
    assert!(vol.resolve("/A.TXT").is_err());
}

#[test]
fn a_metadata_read_continues_across_an_extent_boundary() {
    // The read-count cap must not clamp to the CURRENT extent: a run that
    // starts in one extent and continues into the next is ordinary, and
    // returning only the first extent would silently truncate the metadata.
    let part = MetadataPartition {
        number: 0,
        physical: PhysicalPartition {
            number: 0,
            start: 0,
            length: 4096,
            sparable: false,
        },
        extents: vec![
            Ad {
                length: (2 * BS) as u32,
                kind: ExtentKind::Recorded,
                block: 100,
                partition: 0,
            },
            Ad {
                length: (2 * BS) as u32,
                kind: ExtentKind::Recorded,
                block: 200,
                partition: 0,
            },
        ],
        block_size: BS,
    };
    let mut data = vec![0u8; 400 * BS];
    data[100 * BS..102 * BS].fill(0x11);
    data[200 * BS..202 * BS].fill(0x22);
    let got = part
        .read(&mut BytesSectors::new(data), 1, 3)
        .expect("a read across extents");
    assert_eq!(got.len(), 3 * BS);
    assert_eq!(&got[..BS], &[0x11u8; BS][..], "block 1");
    assert_eq!(
        &got[BS..],
        &[0x22u8; 2 * BS][..],
        "blocks 2 and 3 are the next extent"
    );
}

#[test]
fn a_metadata_extent_block_that_would_wrap_is_a_structure_error() {
    let part = MetadataPartition {
        number: 0,
        physical: PhysicalPartition {
            number: 0,
            start: 0,
            length: 4096,
            sparable: false,
        },
        extents: vec![Ad {
            length: (4 * BS) as u32,
            kind: ExtentKind::Recorded,
            block: u32::MAX,
            partition: 0,
        }],
        block_size: BS,
    };
    let mut src = BytesSectors::new(vec![0u8; 8 * BS]);
    let err = part
        .read(&mut src, 1, 1)
        .expect_err("a wrapping metadata block must be refused");
    match err {
        UdfError::Structure(why) => assert!(why.contains("wrap"), "{why}"),
        other => panic!("wrong error: {other}"),
    }
}

#[test]
fn a_recorded_extent_block_that_would_wrap_is_a_structure_error() {
    // The other unchecked add: an extent's block plus the caller's byte offset
    // once converted to blocks. Not recorded on a disc, but a caller can hand
    // `read_entry_data` any FileEntry, and release builds must not wrap.
    let mut vol = volume();
    let entry = FileEntry {
        file_type: FILE_TYPE_REGULAR,
        ad_type: AdType::Short,
        information_length: (2 * BS) as u64,
        partition: 0,
        ads: vec![Ad {
            length: (2 * BS) as u32,
            kind: ExtentKind::Recorded,
            block: u32::MAX,
            partition: 0,
        }],
        inline: Vec::new(),
        unique_id: 0,
        is_extended: false,
    };
    let err = vol
        .read_entry_data(&entry, BS as u64, Some(BS as u64))
        .expect_err("a wrapping extent block must be refused");
    match err {
        UdfError::Structure(why) => assert!(why.contains("wrap"), "{why}"),
        other => panic!("wrong error: {other}"),
    }
}

/// A source whose VDS is a wall of valid descriptors that never terminates.
struct VdsFlood {
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl SectorSource for VdsFlood {
    fn block_size(&self) -> usize {
        BS
    }
    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, UdfError> {
        use std::sync::atomic::Ordering;
        self.reads.fetch_add(1, Ordering::Relaxed);
        let mut sector = vec![0u8; BS * count];
        if lba == 256 {
            sector[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // vds_len
            sector[20..24].copy_from_slice(&32u32.to_le_bytes()); // vds_loc
            stamp(&mut sector, tag::TAG_ANCHOR, 256);
        } else {
            stamp(&mut sector, tag::TAG_PRIMARY_VOLUME, lba as u32);
        }
        Ok(sector)
    }
}

#[test]
fn a_vds_that_claims_two_million_descriptors_is_cut_off() {
    // `vds_len = 0xFFFF_FFFF` used to mean 2 097 151 sector reads on a drive.
    // The loop now caps at 64 descriptors and stops at the first invalid one,
    // so the whole open is a handful of reads.
    let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let src = VdsFlood {
        reads: std::sync::Arc::clone(&reads),
    };
    let err = UdfVolume::open(src)
        .map(|_| ())
        .expect_err("a volume with no Logical Volume Descriptor must fail");
    let n = reads.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        n <= 1 + 64,
        "{n} sector reads -- the descriptor count was not capped"
    );
    assert!(n > 1, "the test must actually exercise the VDS loop");
    assert!(
        err.to_string().contains("Logical Volume Descriptor"),
        "{err}"
    );
}

#[test]
fn a_built_image_gives_back_every_file_it_was_given() {
    // `testimage::build` is what the crates above this one test against, so it
    // is checked here: nested directories, an empty file, a multi-block file.
    let big: Vec<u8> = (0..5 * BS + 17).map(|i| (i % 251) as u8).collect();
    let files: [(&str, &[u8]); 4] = [
        ("BDMV/index.bdmv", b"index"),
        ("BDMV/STREAM/00001.m2ts", &big),
        ("BDMV/STREAM/00002.m2ts", b""),
        ("AACS/Unit_Key_RO.inf", b"keys"),
    ];
    let mut vol = UdfVolume::open(BytesSectors::new(testimage::build(&files))).expect("open");
    for (path, body) in files {
        let entry = vol.resolve(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(entry.information_length, body.len() as u64, "{path}");
        assert_eq!(
            vol.read_entry_data(&entry, 0, None).expect(path),
            body,
            "{path}"
        );
    }
}

// ---------------------------------------------------------------------------
// The file-backed source
// ---------------------------------------------------------------------------

/// A scratch file under cargo's own target tmpdir, removed on drop.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        Scratch(std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_file_backed_image_reads_exactly_what_the_in_memory_one_does() {
    let big: Vec<u8> = (0..5 * BS + 17).map(|i| (i % 251) as u8).collect();
    let files: [(&str, &[u8]); 3] = [
        ("BDMV/index.bdmv", b"index"),
        ("BDMV/STREAM/00001.m2ts", &big),
        ("AACS/Unit_Key_RO.inf", b"keys"),
    ];
    // Deliberately not a whole number of sectors, so the short tail is real.
    let mut image = testimage::build(&files);
    image.extend_from_slice(&[0xA5; 100]);
    let scratch = Scratch::new("file_sectors_parity.img");
    std::fs::write(&scratch.0, &image).expect("write the scratch image");

    let mut mem = BytesSectors::new(image.clone());
    let mut file = FileSectors::open(&scratch.0).expect("open the image file");
    assert_eq!(file.len(), image.len() as u64);
    let sectors = (image.len() / BS) as u64;
    for (lba, count) in [
        (0, 1),
        (256, 1),
        (3, 7),
        (sectors - 1, 1),
        (sectors, 1),
        (sectors - 2, 9),
    ] {
        assert_eq!(
            file.read(lba, count).expect("file read"),
            mem.read(lba, count).expect("memory read"),
            "lba {lba} x{count}"
        );
    }
    assert_eq!(
        file.read(sectors, 1).unwrap().len(),
        100,
        "the tail comes back short"
    );
    for lba in [sectors + 1, u64::MAX] {
        let err = file
            .read(lba, 1)
            .expect_err("a read past the end must fail");
        assert!(err.to_string().contains("past end"), "{err}");
        assert!(mem.read(lba, 1).is_err(), "and the in-memory source agrees");
    }

    let mut vol = UdfVolume::open(file).expect("open the volume from the file");
    for (path, body) in files {
        let entry = vol.resolve(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(
            vol.read_entry_data(&entry, 0, None).expect(path),
            body,
            "{path}"
        );
    }
}

#[test]
fn a_file_backed_image_reads_beyond_four_gigabytes_without_loading_it() {
    use std::os::unix::fs::FileExt;
    // A SPARSE 9 GiB file: the size of a real disc image, a few KB on disk.
    // One marked sector sits past both the 32-bit byte offset and the 32-bit
    // sector-times-2048 product, which is where a narrow offset would wrap.
    const LBA: u64 = 4_400_000; // byte offset 9 011 200 000
    let scratch = Scratch::new("file_sectors_sparse.img");
    let f = std::fs::File::create(&scratch.0).expect("create");
    f.set_len((LBA + 2) * BS as u64).expect("a sparse file");
    let marker: Vec<u8> = (0..BS).map(|i| (i % 253) as u8).collect();
    f.write_all_at(&marker, LBA * BS as u64)
        .expect("write the marker");
    drop(f);

    let mut src = FileSectors::open(&scratch.0).expect("open");
    assert!(
        src.len() > 9_000_000_000,
        "the image is {} bytes",
        src.len()
    );
    assert_eq!(src.read(LBA, 1).expect("read the marker"), marker);
    assert_eq!(src.read(LBA - 1, 3).expect("around it").len(), 3 * BS);
    assert!(
        src.read(LBA - 1, 1).unwrap().iter().all(|b| *b == 0),
        "the hole reads as zeros"
    );
}

#[test]
fn a_file_backed_source_refuses_what_is_not_an_image_file() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let err = FileSectors::open(dir)
        .map(|_| ())
        .expect_err("a directory is not an image");
    assert!(err.to_string().contains("not a regular file"), "{err}");
    let err = FileSectors::open(dir.join("no-such.iso"))
        .map(|_| ())
        .expect_err("absent");
    assert!(matches!(err, UdfError::Read { .. }), "{err}");
}
