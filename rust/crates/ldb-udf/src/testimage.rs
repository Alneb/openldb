//! Test support: write a small but genuine UDF 1.02 image from a file list.
//!
//! A real disc's volume cannot be committed, so anything above the filesystem —
//! extraction, the DVD read loop — needs an image it can open. This lives in
//! the crate rather than under `tests/` so the crates that sit on top of
//! `ldb-udf` can build one too, instead of each growing its own writer.
//!
//! One physical partition, short allocation descriptors, one block per
//! directory. Enough to be read back by [`crate::UdfVolume`]; not a mastering tool.

use std::collections::BTreeMap;

use crate::tag::{self, crc_itu_t};
use crate::{FILE_TYPE_DIRECTORY, FILE_TYPE_REGULAR};

/// Logical block size of every image written here.
pub const BLOCK: usize = 2048;
/// Sector the partition starts at; the anchor sits at 256 and the VDS at 32.
pub const PART_START: u32 = 300;

/// Stamp a descriptor tag over the first 16 bytes of `buf`, computing both the
/// CRC and the checksum the way a real writer does.
pub fn stamp(buf: &mut [u8], identifier: u16, location: u32) {
    let body_len = (buf.len() - 16) as u16;
    let crc = crc_itu_t(&buf[16..]);
    buf[0..2].copy_from_slice(&identifier.to_le_bytes());
    buf[2..4].copy_from_slice(&2u16.to_le_bytes()); // descriptor version
    buf[4] = 0; // checksum, filled below
    buf[5] = 0;
    buf[6..8].copy_from_slice(&1u16.to_le_bytes()); // tag serial
    buf[8..10].copy_from_slice(&crc.to_le_bytes());
    buf[10..12].copy_from_slice(&body_len.to_le_bytes());
    buf[12..16].copy_from_slice(&location.to_le_bytes());
    let sum: u32 = buf[..4].iter().map(|&b| u32::from(b)).sum::<u32>()
        + buf[5..16].iter().map(|&b| u32::from(b)).sum::<u32>();
    buf[4] = (sum & 0xFF) as u8;
}

/// A fixed-width dstring field: compression id 8, text, used length last.
pub fn dstring_field(s: &str, width: usize) -> Vec<u8> {
    let mut v = vec![0u8; width];
    v[0] = 8;
    v[1..1 + s.len()].copy_from_slice(s.as_bytes());
    v[width - 1] = (1 + s.len()) as u8;
    v
}

/// An 8-byte `short_ad`: `(kind << 30) | length`, then the block number.
pub fn short_ad(length: u32, kind: u32, block: u32) -> Vec<u8> {
    let mut v = ((kind << 30) | length).to_le_bytes().to_vec();
    v.extend_from_slice(&block.to_le_bytes());
    v
}

/// A 16-byte `long_ad`: length, block, partition reference, six pad bytes.
pub fn long_ad(length: u32, block: u32, partition: u16) -> Vec<u8> {
    let mut v = length.to_le_bytes().to_vec();
    v.extend_from_slice(&block.to_le_bytes());
    v.extend_from_slice(&partition.to_le_bytes());
    v.extend(std::iter::repeat_n(0u8, 6));
    v
}

/// A File Entry (tag 261) with short_ads.
pub fn file_entry(location: u32, file_type: u8, info_len: u64, ads: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 176 + ads.len()];
    // ICB tag at +16: file type at +11, flags (ad_type = short) at +18.
    b[16 + 11] = file_type;
    b[16 + 18..16 + 20].copy_from_slice(&0u16.to_le_bytes());
    b[56..64].copy_from_slice(&info_len.to_le_bytes()); // information length
    b[160..168].copy_from_slice(&1u64.to_le_bytes()); // unique id
    b[168..172].copy_from_slice(&0u32.to_le_bytes()); // L_EA
    b[172..176].copy_from_slice(&(ads.len() as u32).to_le_bytes()); // L_AD
    b[176..].copy_from_slice(ads);
    stamp(&mut b, tag::TAG_FILE_ENTRY, location);
    b
}

/// One File Identifier Descriptor.
pub fn fid(
    location: u32,
    name: &str,
    block: u32,
    partition: u16,
    is_dir: bool,
    parent: bool,
) -> Vec<u8> {
    let name_bytes: Vec<u8> = if parent {
        Vec::new()
    } else {
        let mut v = vec![8u8];
        v.extend_from_slice(name.as_bytes());
        v
    };
    let l_fi = name_bytes.len();
    let mut b = vec![0u8; 38 + l_fi];
    b[16..18].copy_from_slice(&1u16.to_le_bytes()); // file version number
    b[18] = (if is_dir { 0x02 } else { 0x00 }) | (if parent { 0x08 } else { 0x00 });
    b[19] = l_fi as u8;
    b[20..36].copy_from_slice(&long_ad(0, block, partition)); // the ICB
    b[36..38].copy_from_slice(&0u16.to_le_bytes()); // L_IU
    b[38..].copy_from_slice(&name_bytes);
    stamp(&mut b, tag::TAG_FILE_IDENTIFIER, location);
    // 4/14.4.9: padded to a 4-byte boundary.
    let total = 38 + l_fi;
    b.extend(std::iter::repeat_n(0u8, (4 - (total % 4)) % 4));
    b
}

#[derive(Default)]
struct Dir<'a> {
    dirs: BTreeMap<String, Dir<'a>>,
    files: BTreeMap<String, &'a [u8]>,
}

/// Partition blocks handed out in order, and what was written to each.
#[derive(Default)]
struct Blocks {
    next: u32,
    written: Vec<(u32, Vec<u8>)>,
}

impl Blocks {
    fn take(&mut self, count: u32) -> u32 {
        let at = self.next;
        self.next += count;
        at
    }
    fn put(&mut self, block: u32, bytes: Vec<u8>) {
        self.written.push((block, bytes));
    }
}

fn write_dir(dir: &Dir, own_fe: u32, parent_fe: u32, blocks: &mut Blocks) {
    let data_block = blocks.take(1);
    let mut data = fid(data_block, "", parent_fe, 0, true, true);
    for (name, child) in &dir.dirs {
        let child_fe = blocks.take(1);
        data.extend(fid(data_block, name, child_fe, 0, true, false));
        write_dir(child, child_fe, own_fe, blocks);
    }
    for (name, body) in &dir.files {
        let fe = blocks.take(1);
        let first = blocks.take(body.len().div_ceil(BLOCK) as u32);
        data.extend(fid(data_block, name, fe, 0, false, false));
        let ad = short_ad(body.len() as u32, 0, first);
        blocks.put(
            fe,
            file_entry(fe, FILE_TYPE_REGULAR, body.len() as u64, &ad),
        );
        blocks.put(first, body.to_vec());
    }
    assert!(
        data.len() <= BLOCK,
        "testimage: a directory must fit one block"
    );
    let ad = short_ad(data.len() as u32, 0, data_block);
    blocks.put(
        own_fe,
        file_entry(own_fe, FILE_TYPE_DIRECTORY, data.len() as u64, &ad),
    );
    blocks.put(data_block, data);
}

/// An image holding exactly `files` (`/`-separated paths, directories implied).
pub fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut root = Dir::default();
    for (path, body) in files {
        let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let name = parts.pop().expect("testimage: an empty path");
        let mut dir = &mut root;
        for part in parts {
            dir = dir.dirs.entry(part.to_string()).or_default();
        }
        dir.files.insert(name.to_string(), body);
    }

    let mut blocks = Blocks::default();
    let fsd_block = blocks.take(1);
    let root_fe = blocks.take(1);
    write_dir(&root, root_fe, root_fe, &mut blocks);
    let mut fsd = vec![0u8; 512];
    fsd[304..336].copy_from_slice(&dstring_field("TESTFS", 32));
    fsd[400..416].copy_from_slice(&long_ad(BLOCK as u32, root_fe, 0));
    stamp(&mut fsd, tag::TAG_FILE_SET, fsd_block);
    blocks.put(fsd_block, fsd);

    let mut image = vec![0u8; (PART_START + blocks.next + 1) as usize * BLOCK];
    let mut put = |lba: u32, bytes: &[u8]| {
        let at = lba as usize * BLOCK;
        image[at..at + bytes.len()].copy_from_slice(bytes);
    };
    for (block, bytes) in &blocks.written {
        put(PART_START + block, bytes);
    }

    let mut anchor = vec![0u8; 512];
    anchor[16..20].copy_from_slice(&(4 * BLOCK as u32).to_le_bytes()); // VDS extent length
    anchor[20..24].copy_from_slice(&32u32.to_le_bytes()); // VDS extent location
    stamp(&mut anchor, tag::TAG_ANCHOR, 256);
    put(256, &anchor);

    let mut pvd = vec![0u8; 512];
    pvd[24..56].copy_from_slice(&dstring_field("TESTVOL", 32));
    pvd[72..200].copy_from_slice(&dstring_field("TESTSET", 128));
    stamp(&mut pvd, tag::TAG_PRIMARY_VOLUME, 32);
    put(32, &pvd);

    let mut pd = vec![0u8; 512];
    pd[188..192].copy_from_slice(&PART_START.to_le_bytes());
    pd[192..196].copy_from_slice(&blocks.next.to_le_bytes());
    stamp(&mut pd, tag::TAG_PARTITION, 33);
    put(33, &pd);

    let mut lvd = vec![0u8; 512];
    lvd[84..212].copy_from_slice(&dstring_field("TESTLV", 128));
    lvd[212..216].copy_from_slice(&(BLOCK as u32).to_le_bytes());
    // Domain identifier; the suffix's first Uint16 is the revision (UDF 1.02).
    lvd[217..217 + 19].copy_from_slice(b"*OSTA UDF Compliant");
    lvd[216 + 24..216 + 26].copy_from_slice(&0x0102u16.to_le_bytes());
    lvd[248..264].copy_from_slice(&long_ad(BLOCK as u32, fsd_block, 0)); // -> File Set Descriptor
    lvd[268..272].copy_from_slice(&1u32.to_le_bytes()); // one partition map
    lvd[440] = 1; // map type 1,
    lvd[441] = 6; // six bytes long,
    lvd[442..444].copy_from_slice(&1u16.to_le_bytes()); // volume sequence 1, partition 0
    stamp(&mut lvd, tag::TAG_LOGICAL_VOLUME, 34);
    put(34, &lvd);

    let mut term = vec![0u8; 512];
    stamp(&mut term, tag::TAG_TERMINATING, 35);
    put(35, &term);

    image
}
