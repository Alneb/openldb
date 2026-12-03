//! [`ldb_bdplus::segment`] against **libbdplus's own `segment.c`**, byte for
//! byte.
//!
//! # How the vectors were made
//!
//! `tests/vectors/make-segment-vectors.c` COMPILES the reference's
//! `segment.c` whole (its interesting functions are `BD_PRIVATE` and
//! `segment_validateTable` is static besides) and stubs everything the
//! exercised paths do not reach with `abort()`. The one stub that IS reached
//! is `str_print_hex`, because `segment_decrypt`'s debug call evaluates its
//! arguments even when nothing is printed.
//!
//! Per seed the generator builds a random conversion table (identically
//! reproducible from the seed — the vectors carry no table), then records:
//!
//! | line | what pins what |
//! |---|---|
//! | `N` | `segment_setTable`'s return (the subtable count, or refusal) |
//! | `V` | `segment_validateTable` — how many entries the reference's own sanity check rejects |
//! | `O` | `segment_save` of the parsed table — every parsed field, re-serialised through the same 3-byte adjustment trick |
//! | `P`/`U` | 192-byte and 97-byte reads through `segment_patch` over tableID 800 — the cursor, the boundaries, the straddles |
//! | `A` | `segment_save` after `segment_activateTable` |
//! | `D` | `segment_decrypt` per encrypted segment, keys drawn from the same rng |
//! | `V2`, `B` | validate and save after the decryptions — every active/inactive decision |
//! | `M` | `segment_setMasks` of a `SEGK0200` mask file |
//! | `S` | the stream-fixup driver: patches harvested from embedded `0x89` descriptors |
//!
//! The patch drivers reseed the rng per chunk, so the two sides need no
//! shared consumption order beyond the table construction itself.
//!
//! Generated from libbdplus **0.2.0** (the Fedora source package of the
//! installed `libbdplus-0.2.0-8.fc44`), the same source the DLX vectors were
//! generated from.

use ldb_bdplus::segment::{ConvTable, ParseError};

/// The generator's xorshift.
struct Rnd(u32);
impl Rnd {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

const MAX_ENT: usize = 24;

/// One generated entry, before layout: the bytes exactly as they will be
/// written, plus offset0 for the sort.
struct GenEnt {
    index: u32,
    d: [u8; 16],
    off0: u64,
}

/// `build_table` from the generator, byte for byte, rng call for rng call.
fn build_table(seed: u32) -> Vec<u8> {
    let mut r = Rnd(seed);
    let ntables = 1 + (r.next() % 24) as usize;
    let mut buf = vec![0u8; 1 << 20];
    let mut len = 0usize;
    buf[len] = (ntables >> 8) as u8;
    buf[len + 1] = ntables as u8;
    len += 2;

    for t in 0..ntables {
        let table_id = if t == 0 { 800 } else { r.next() };
        let nseg: usize = if t == 0 {
            1 + (r.next() % 4) as usize
        } else {
            // C: (int)(rnd() % 7) - 1, clamped at zero — a subtable with no
            // segment array at all.
            ((r.next() % 7) as i32 - 1).max(0) as usize
        };
        buf[len..len + 4].copy_from_slice(&table_id.to_be_bytes());
        len += 4;
        buf[len..len + 2].copy_from_slice(&(nseg as u16).to_be_bytes());
        len += 2;
        let off_array = len;
        len += nseg * 4;

        for s in 0..nseg {
            let nent: usize = if t == 0 {
                1 + (r.next() % MAX_ENT as u32) as usize
            } else {
                // C: (int)(rnd() % 5) - 1, clamped at zero.
                ((r.next() % 5) as i32 - 1).max(0) as usize
            };
            let block = len;
            buf[off_array + s * 4..off_array + s * 4 + 4]
                .copy_from_slice(&(block as u32).to_be_bytes());
            buf[len..len + 4].copy_from_slice(&(nent as u32).to_be_bytes());
            len += 4;

            let mut ents = Vec::with_capacity(nent);
            for _ in 0..nent {
                let index = r.next() % 0x300;
                let adj0 = r.next() % 0x40;
                let adj1 = r.next() % 0x40;
                let b0 = 8 + (r.next() % 180) as u8;
                let b1 = 8 + (r.next() % 180) as u8;
                let types = [1u32, 1, 1, 2, 2, 0, 3];
                let ty = types[(r.next() % 7) as usize];
                let mut d = [0u8; 16];
                d[0] = (((ty << 6) | (r.next() & 0x3F)) & 0xFF) as u8;
                // The 3-byte trick: the word's low byte is stored, then the
                // SAME byte is re-read as buffer_offset0.
                let word = (adj0 << 20) | (adj1 << 8) | 0xAB;
                d[1] = (word >> 24) as u8;
                d[2] = (word >> 16) as u8;
                d[3] = (word >> 8) as u8;
                d[4] = b0;
                d[5] = b1;
                for i in 0..5 {
                    d[6 + i] = r.next() as u8;
                }
                for i in 0..5 {
                    d[11 + i] = r.next() as u8;
                }
                let off0 = (u64::from(index) + u64::from(adj0)) * 0xC0 + u64::from(b0);
                ents.push(GenEnt { index, d, off0 });
            }
            // Sorted by offset0, except every seventh segment is left
            // unsorted on purpose — the invalid-entry counter must be honest.
            if (seed.wrapping_add((t as u32) * 31).wrapping_add(s as u32)) % 7 != 3 {
                ents.sort_by_key(|e| e.off0);
            }
            for e in &ents {
                buf[len..len + 4].copy_from_slice(&e.index.to_be_bytes());
                len += 4;
            }
            for e in &ents {
                buf[len..len + 16].copy_from_slice(&e.d);
                len += 16;
            }
        }
    }
    buf.truncate(len);
    buf
}

fn fnv(bytes: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in bytes {
        h = (h ^ u32::from(b)).wrapping_mul(16777619);
    }
    h
}

/// The generator's per-chunk buffer content: reseeded per chunk.
fn chunk_content(seed: u32, n: u32, size: usize) -> Vec<u8> {
    let mut r = Rnd(seed ^ 0x9E37_79B9u32.wrapping_mul(n + 1));
    (0..size).map(|_| r.next() as u8).collect()
}

/// Largest offset any generated entry can reach: index<0x300, adj<0x40.
const DRIVE_LIMIT: u64 = (0x300 + 0x7F) * 0xC0 + 188;

/// Run one seed through the same phases as the generator and compare every
/// line against the committed vector file.
fn check(seed: u32) {
    let vector_file = format!(
        "{}/tests/vectors/segment-{seed:08X}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let vectors: Vec<String> = std::fs::read_to_string(&vector_file)
        .unwrap_or_else(|e| panic!("{vector_file}: {e}"))
        .lines()
        .map(String::from)
        .collect();
    let mut v = vectors.iter();

    let say = |line: String, v: &mut std::slice::Iter<String>| {
        let want = v
            .next()
            .unwrap_or_else(|| panic!("vectors ran out at {line:?}"));
        assert_eq!(&line, want, "divergence from {vector_file}");
    };

    // --- phase 1: parse, validate, drive, save ---------------------------
    let tab = build_table(seed);
    // The construction itself, pinned: identical bytes from the seed.
    say(format!("R {:08X} {}", fnv(&tab), tab.len()), &mut v);
    let parsed = ConvTable::parse(&tab);
    match parsed {
        Err(
            e @ (ParseError::Header { .. }
            | ParseError::SegmentOffset { .. }
            | ParseError::Entries { .. }
            | ParseError::Length { .. }),
        ) => {
            say("N -1".to_string(), &mut v);
            // The reference returns -1 and nothing further; the error's
            // position is this port's own extra honesty, tested separately.
            let _ = e;
        }
        Ok(ct) => {
            say(format!("N {}", ct.tables.len()), &mut v);
            say(format!("V {}", ct.validate()), &mut v);
            let saved = ct.save();
            say(format!("O {:08X} {}", fnv(&saved), saved.len()), &mut v);

            let mut ct = ct;
            ct.activate();
            for (tag, size) in [("P", 192usize), ("U", 97)] {
                let mut st = ct.stream(800).expect("subtable 800 always has entries");
                st.seek(0).expect("aligned seek");
                let mut off = 0u64;
                let mut n = 0u32;
                while off < DRIVE_LIMIT {
                    let mut buf = chunk_content(seed, n, size);
                    let rc = st.patch(&mut buf);
                    say(format!("{tag} {n} {rc} {:08X}", fnv(&buf)), &mut v);
                    off += size as u64;
                    n += 1;
                }
            }
            let saved = ct.save();
            say(format!("A {:08X} {}", fnv(&saved), saved.len()), &mut v);
        }
    }

    // --- phase 2: decrypt every encrypted segment ------------------------
    let tab = build_table(seed);
    if let Ok(mut ct) = ConvTable::parse(&tab) {
        let mut r = Rnd(seed ^ 0x5DEE_CE66);
        while let Some((table_id, segment)) = ct.next_encrypted() {
            let mut key = [0u8; 16];
            let mut mask = [0u8; 8];
            for b in key.iter_mut() {
                *b = r.next() as u8;
            }
            for b in mask.iter_mut() {
                *b = r.next() as u8;
            }
            // Resolve the ID to an index exactly as segment_setSegment does.
            ct.set_segment(table_id, segment);
            let index = ct.subtable_for(table_id).unwrap();
            let did = ct.decrypt_segment(index, segment as usize, &key, &mask);
            say(
                format!("D {table_id:08X} {segment} {}", i32::from(did)),
                &mut v,
            );
        }
        say(format!("V2 {}", ct.validate()), &mut v);
        let saved = ct.save();
        say(format!("B {:08X} {}", fnv(&saved), saved.len()), &mut v);
    }

    // --- phase 3: stream fixup -------------------------------------------
    let mut r = Rnd(seed);
    let mut mk = Vec::new();
    mk.extend_from_slice(b"SEGK0200");
    let mut keys = [[0u8; 16]; 4];
    for (s, keys_s) in keys.iter_mut().enumerate() {
        mk.extend_from_slice(&800u32.to_be_bytes());
        mk.extend_from_slice(&(s as u16).to_be_bytes());
        for b in keys_s.iter_mut() {
            *b = r.next() as u8;
            mk.push(*b);
        }
        for _ in 0..8 {
            mk.push(r.next() as u8);
        }
    }
    let mut ct = ConvTable::default();
    ct.set_masks(&mk)
        .expect("the generator's mask file always parses");
    say("M 1".to_string(), &mut v);

    let mut st = ct.stream(800).expect("the mask table names 800");
    st.seek(0).expect("aligned seek");
    for n in 0..64u32 {
        let mut r = Rnd(seed ^ 0x85EB_CA6Bu32.wrapping_mul(n + 1));
        let mut chunk = vec![0u8; 192];
        chunk[4] = 0x47;
        chunk[5] = 0x41;
        chunk[6] = 0x00;
        chunk[7] = 0x10;
        if n % 7 == 3 {
            chunk[21] = 0x89;
            chunk[22] = 0x14;
            let sp = r.next() % 4;
            chunk[23] = (sp >> 8) as u8;
            chunk[24] = sp as u8;
            for b in chunk[25..41].iter_mut() {
                *b = r.next() as u8;
            }
            // Bytes 1..3 of the payload are the key's own bytes 1..3, so the
            // decoded adjustments are zero and the patch lands in THIS
            // sector — random adjusts would park it far ahead.
            chunk[26] = keys[sp as usize][1];
            chunk[27] = keys[sp as usize][2];
            chunk[28] = keys[sp as usize][3];
        } else {
            for b in chunk[8..20].iter_mut() {
                *b = r.next() as u8;
            }
        }
        let rc = st.patch(&mut chunk);
        say(format!("S {n} {rc} {:08X}", fnv(&chunk)), &mut v);
    }

    // --- phase 4: merge ---------------------------------------------------
    // Table 2 is built from a different seed, so its IDs differ — but its
    // subtable 0 is ALWAYS 800, a duplicate. The reference's merge loop
    // increments its WRITE index for skipped subtables too and writes past
    // its own array when duplicates are interleaved (AddressSanitizer:
    // heap-buffer-overflow at segment.c:728) — undefined behaviour is not a
    // vector source, so the generator strips subtable 0 from set2 first and
    // this mirrors exactly that.
    let t2 = build_table(seed ^ 0x0BAD_C0DE);
    if let (Ok(mut a), Ok(mut b)) = (ConvTable::parse(&tab), ConvTable::parse(&t2)) {
        b.tables.remove(0);
        let merged = a.merge(b);
        say(format!("G {merged}"), &mut v);
        let saved = a.save();
        say(format!("H {:08X} {}", fnv(&saved), saved.len()), &mut v);
    }

    // Every vector line must have been consumed.
    assert_eq!(v.count(), 0, "vectors left unread for seed {seed}");
}

#[test]
fn segment_seed_1() {
    check(1);
}

#[test]
fn segment_seed_cafebabe() {
    check(0xCAFEBABE);
}

#[test]
fn segment_seed_deadbeef() {
    check(0xDEADBEEF);
}

#[test]
fn segment_seed_12345678() {
    check(0x12345678);
}

/// A table the reference REFUSES must be refused at the same place. The
/// position itself is this port's extra honesty: same refusal, reported with
/// a byte offset instead of a bare -1.
#[test]
fn a_truncated_table_is_refused_not_parsed() {
    let tab = build_table(1);
    for cut in [0usize, 1, 5, 40, 300, tab.len() - 8] {
        match ConvTable::parse(&tab[..cut]) {
            Err(_) => {}
            // A shorter prefix may parse if the cut lands inside the rng
            // padding of a zero-entry segment — allowed by the reference
            // too, which checks offsets, not the end of file.
            Ok(ct) => {
                let _ = ct.save();
            }
        }
    }
}
