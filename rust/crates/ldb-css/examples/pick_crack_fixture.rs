//! Pick a real scrambled sector that the pattern attack actually cracks, so
//! `tests/constants_bite.rs` can pin `AGREEMENTS_REQUIRED` against real bytes.
//!
//! # Why this exists rather than a synthetic sector
//!
//! The first attempt at that test built a plausible-looking sector by hand — a
//! pack start code, the scrambling bits set, a repeating tail for the attack to
//! extrapolate from. It looked right and it was useless: `attack_pattern`
//! returned `None`, because `recover_title_key` VERIFIES its answer and
//! invented ciphertext does not verify. The test's first assertion ("one sector
//! is not enough") passed anyway — for entirely the wrong reason, since nothing
//! had been counted at all.
//!
//! That is the same trap as everything else in `docs/CONSTANT-AUDIT.md`: an
//! assertion that holds because the machinery never ran. Only the second
//! assertion, demanding a POSITIVE outcome from two sectors, exposed it.
//!
//! So the fixture is a real sector off a real disc.
//!
//! # Regenerating
//!
//! ```text
//! openldb --device /dev/sr1 -y disc read --lba 400000 --count 1024 --out /tmp/css_raw.bin
//! cargo run -p ldb-css --example pick_crack_fixture -- /tmp/css_raw.bin
//! ```
//!
//! It prints the index of every sector whose attack yields a key, and writes the
//! first TWO that agree on one — agreement being the property under test.

use ldb_css::crack::{attack_pattern, is_attackable};
use ldb_css::SECTOR;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: pick_crack_fixture <raw.bin>");
    let data = std::fs::read(&path).expect("read");
    let sectors = data.len() / SECTOR;
    println!("{sectors} sectors in {path}");

    let mut hits: Vec<(usize, [u8; 5])> = Vec::new();
    let mut attackable = 0usize;
    for i in 0..sectors {
        let s = &data[i * SECTOR..(i + 1) * SECTOR];
        if !is_attackable(s) {
            continue;
        }
        attackable += 1;
        if let Some(k) = attack_pattern(s) {
            hits.push((i, k));
        }
    }
    println!("{attackable} attackable, {} yielded a key", hits.len());

    // The pair we want is two sectors that produce the SAME key -- that is what
    // `AGREEMENTS_REQUIRED` is about, and a pair that disagreed would prove
    // nothing.
    for a in 0..hits.len() {
        for b in (a + 1)..hits.len() {
            if hits[a].1 == hits[b].1 {
                let (ia, key) = hits[a];
                let ib = hits[b].0;
                println!(
                    "AGREEING PAIR: sectors {ia} and {ib}, key {}",
                    key.iter().map(|x| format!("{x:02x}")).collect::<String>()
                );
                std::fs::write("crack_a.bin", &data[ia * SECTOR..(ia + 1) * SECTOR]).unwrap();
                std::fs::write("crack_b.bin", &data[ib * SECTOR..(ib + 1) * SECTOR]).unwrap();
                println!("wrote crack_a.bin and crack_b.bin");
                return;
            }
        }
    }
    println!("no two sectors agreed -- read a different range");
}
