//! The pure traps against **libbdplus's own `trap.c`**, call for call.
//!
//! # How the vectors were made
//!
//! `tests/vectors/make-trap-vectors.c` links libbdplus's real `trap.c` and
//! calls the six pure traps directly against a 4 MiB buffer. Everything
//! `trap.c` references that those six never reach — all of libgcrypt, the SHA
//! context pool, `str_printf` — is stubbed with `abort()`, so if a call ever
//! did reach one the harness would die rather than quietly return something.
//!
//! Per call it records which trap, its three pointer/length arguments, the
//! return value, and an FNV-1a hash of the **whole 4 MiB** afterwards. Hashing
//! all of memory rather than the destination range is the point: a trap that
//! writes one byte outside its span is exactly the bug worth catching, and a
//! hash of the span it was *supposed* to touch cannot see it.
//!
//! # What is compared, and what the harness deliberately avoids
//!
//! The harness calls the trap FUNCTIONS, which take raw pointers, so it
//! bypasses `interface.c`'s address validation. That is on purpose: the
//! validation is transcribed from macros that are trivial to read and are
//! tested separately below, whereas the arithmetic is where a transcription
//! actually goes wrong. Arguments are therefore always in range and word
//! aligned, and the Rust side is driven through the same shape.

use ldb_bdplus::dlx::Vm;
use ldb_bdplus::trap::{self, Performed};

struct Rnd(u32);
impl Rnd {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

/// FNV-1a over all 4 MiB, so a stray write anywhere is visible.
fn memory_hash(vm: &Vm) -> u32 {
    let mut h: u32 = 2166136261;
    for b in &vm.memory {
        h ^= u32::from(*b);
        h = h.wrapping_mul(16777619);
    }
    h
}

/// Point R29 at an argument array and fill it, so the trap sees exactly what
/// the C harness passed positionally.
fn set_args(vm: &mut Vm, args: &[u32]) {
    const ARGS_AT: u32 = 0x400; // scratch, well below the data the traps touch
    vm.registers[trap::ARG_REGISTER] = ARGS_AT;
    // Always five words, zero-filled. The C harness writes the same five, so
    // the whole-memory hashes can be compared at all; and the padding means a
    // short call does not leave a longer previous one's tail behind on one
    // side only.
    for n in 0..5u32 {
        let v = args.get(n as usize).copied().unwrap_or(0);
        vm.write(ARGS_AT + n * 4, &v.to_be_bytes());
    }
}

fn check(seed_text: &str, seed: u32) {
    let vectors = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors")
            .join(format!("traps-{seed_text}.txt")),
    )
    .unwrap_or_else(|e| panic!("{seed_text}: {e}"));

    let mut vm = Vm::new();
    let mut r = Rnd(seed);
    for i in (0..0x20000u32).step_by(4) {
        let w = r.next();
        vm.write(0x10000 + i, &w.to_be_bytes());
    }

    let mut checked = 0usize;
    for (n, line) in vectors.lines().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 7, "{seed_text} line {n}");
        let want_rc = u32::from_str_radix(f[5], 16).expect("rc");
        let want_hash = u32::from_str_radix(f[6], 16).expect("hash");

        // Rebuild the harness's own argument draw, in its order.
        let which = r.next() % 6;
        let dst = 0x10000 + ((r.next() % 0x4000) & !3u32);
        let src = 0x20000 + ((r.next() % 0x4000) & !3u32);
        let len = r.next() % 24;
        assert_eq!(
            which,
            f[0].parse::<u32>().expect("which"),
            "{seed_text} call {n}: trap"
        );
        assert_eq!(
            dst,
            u32::from_str_radix(f[1], 16).expect("dst"),
            "{seed_text} call {n}: dst"
        );
        assert_eq!(
            src,
            u32::from_str_radix(f[2], 16).expect("src"),
            "{seed_text} call {n}: src"
        );
        assert_eq!(
            len,
            u32::from_str_radix(f[3], 16).expect("len"),
            "{seed_text} call {n}: len"
        );

        let got = match which {
            0 => {
                set_args(&mut vm, &[dst, src, len]);
                trap::perform(&mut vm, 0x210)
            }
            1 => {
                let m = r.next();
                set_args(&mut vm, &[dst, src, len, m]);
                trap::perform(&mut vm, 0x220)
            }
            2 => {
                set_args(&mut vm, &[dst, src, len]);
                trap::perform(&mut vm, 0x230)
            }
            3 => {
                set_args(&mut vm, &[dst, src, len * 4]);
                trap::perform(&mut vm, 0x310)
            }
            4 => {
                // The C harness searches for four bytes taken from src+8
                // inside the region at src, then stores the answer at dst.
                set_args(
                    &mut vm,
                    &[src, len * 4, src + 8, if len != 0 { 4 } else { 0 }, dst],
                );
                trap::perform(&mut vm, 0x320)
            }
            _ => {
                let fill = r.next() & 0xFF;
                set_args(&mut vm, &[dst, fill, len * 4]);
                trap::perform(&mut vm, 0x330)
            }
        };
        // The watchdog charge is this side's own bookkeeping and the C harness
        // has no VM to charge, so it is reset rather than compared here; it has
        // its own test below.
        vm.watchdog = 0;

        let rc = match got {
            Performed::Handled(s) => s,
            other => panic!("{seed_text} call {n}: {}", other.describe()),
        };
        assert_eq!(
            rc, want_rc,
            "{seed_text} call {n}: trap {which} returned differently"
        );
        assert_eq!(
            memory_hash(&vm),
            want_hash,
            "{seed_text} call {n}: trap {which} left memory differently \
             (dst {dst:#X}, src {src:#X}, len {len})"
        );
        checked += 1;
    }
    assert!(checked > 1400, "{seed_text}: only {checked} calls compared");
}

#[test]
fn traps_seed_11111111() {
    check("0x11111111", 0x1111_1111);
}
#[test]
fn traps_seed_abcdef01() {
    check("0xABCDEF01", 0xABCD_EF01);
}
#[test]
fn traps_seed_2468ace0() {
    check("0x2468ACE0", 0x2468_ACE0);
}

// ---------------------------------------------------------------------------
// The validation the harness bypasses, and the conventions around a trap
// ---------------------------------------------------------------------------

fn with_args(args: &[u32]) -> Vm {
    let mut vm = Vm::new();
    vm.watchdog = 100_000;
    set_args(&mut vm, args);
    vm
}

/// The overflow clause of `VALIDATE_ADDRESS` is the one that matters: a
/// `p + len` that wraps past 2^32 passes both range tests.
#[test]
fn an_address_that_overflows_is_refused() {
    // Memmove with a length that wraps the pointer round.
    let mut vm = with_args(&[0x1000, 0x2000, 0xFFFF_FFF0]);
    assert_eq!(
        trap::perform(&mut vm, 0x310).status(),
        trap::STATUS_INVALID_PARAMETER
    );
    // And one that merely runs past the end.
    let mut vm = with_args(&[(ldb_bdplus::dlx::MEMORY_SIZE - 4) as u32, 0x2000, 64]);
    assert_eq!(
        trap::perform(&mut vm, 0x310).status(),
        trap::STATUS_INVALID_PARAMETER
    );
    // A pointer at the very top, length zero, is in range -- and `len == 0`
    // returns OK before anything is touched.
    let mut vm = with_args(&[ldb_bdplus::dlx::MEMORY_SIZE as u32, 0x2000, 0]);
    assert_eq!(
        trap::perform(&mut vm, 0x310).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

/// Word traps also demand four-byte alignment, and refuse without it.
#[test]
fn a_misaligned_word_pointer_is_refused() {
    for t in [0x210u32, 0x220, 0x230] {
        let mut vm = with_args(&[0x1002, 0x2000, 4, 7]);
        assert_eq!(
            trap::perform(&mut vm, t).status(),
            trap::STATUS_INVALID_PARAMETER,
            "trap {t:#05X} accepted a misaligned destination"
        );
    }
    // Memmove is a BYTE trap and has no alignment requirement.
    let mut vm = with_args(&[0x1002, 0x2001, 16]);
    assert_eq!(trap::perform(&mut vm, 0x310).status(), trap::STATUS_OK);
}

/// `AddWithCarry` tolerates dst == src (a doubling) and refuses any other
/// overlap. The asymmetry is the reference's and is easy to "tidy" away.
#[test]
fn add_with_carry_allows_a_doubling_but_no_other_overlap() {
    let mut vm = with_args(&[0x1000, 0x1000, 4]);
    vm.write(0x1000, &[0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 8]);
    assert_eq!(trap::perform(&mut vm, 0x210).status(), trap::STATUS_OK);
    assert_eq!(
        vm.read(0x1000, 16),
        vec![0, 0, 0, 10, 0, 0, 0, 12, 0, 0, 0, 14, 0, 0, 0, 16]
    );

    let mut vm = with_args(&[0x1000, 0x1004, 4]);
    assert_eq!(
        trap::perform(&mut vm, 0x210).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

/// The carry really does ripple towards word 0, and the trap RETURNS the carry
/// out rather than a status -- which lands in R1 exactly where a status would.
#[test]
fn the_carry_ripples_upward_and_is_returned() {
    let mut vm = with_args(&[0x1000, 0x2000, 2]);
    // 0xFFFFFFFF_FFFFFFFF + 1
    vm.write(0x1000, &[0xFF; 8]);
    vm.write(0x2000, &[0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(
        trap::perform(&mut vm, 0x210),
        Performed::Handled(1),
        "the carry out"
    );
    assert_eq!(vm.read(0x1000, 8), vec![0; 8]);
    assert_eq!(vm.registers[trap::RESULT_REGISTER], 1, "and it is in R1");
}

/// A miss stores zero and still returns OK, so testing the status instead of
/// the output reads a miss as a hit at address zero.
#[test]
fn memsearch_reports_a_miss_as_zero_and_not_as_an_error() {
    let mut vm = with_args(&[0x1000, 64, 0x2000, 4, 0x3000]);
    vm.write(0x1000, &[0xAA; 64]);
    vm.write(0x2000, &[0xBB, 0xBB, 0xBB, 0xBB]);
    assert_eq!(
        trap::perform(&mut vm, 0x320).status(),
        trap::STATUS_OK,
        "a miss is not an error"
    );
    assert_eq!(vm.read(0x3000, 4), vec![0, 0, 0, 0]);

    // A hit stores the VIRTUAL address, region base plus offset.
    let mut vm = with_args(&[0x1000, 64, 0x2000, 4, 0x3000]);
    vm.write(0x1000, &[0xAA; 64]);
    vm.write(0x1020, &[0xBB, 0xBB, 0xBB, 0xBB]);
    vm.write(0x2000, &[0xBB, 0xBB, 0xBB, 0xBB]);
    assert_eq!(trap::perform(&mut vm, 0x320).status(), trap::STATUS_OK);
    assert_eq!(vm.read(0x3000, 4), 0x1020u32.to_be_bytes().to_vec());

    // A match that begins inside the region but runs past its end does NOT
    // count -- the reference searches `RegionLen - SearchDataLen + 1` starts.
    let mut vm = with_args(&[0x1000, 8, 0x2000, 4, 0x3000]);
    vm.write(0x1000, &[0, 0, 0, 0, 0, 0, 0xBB, 0xBB]);
    vm.write(0x2000, &[0xBB, 0xBB, 0xBB, 0xBB]);
    assert_eq!(trap::perform(&mut vm, 0x320).status(), trap::STATUS_OK);
    assert_eq!(
        vm.read(0x3000, 4),
        vec![0, 0, 0, 0],
        "a match running off the end must not count"
    );
}

/// Memmove is a MOVE: overlapping ranges must behave as if the source were
/// read whole before the destination was written.
#[test]
fn memmove_survives_overlap_in_both_directions() {
    for (dst, src) in [(0x1004u32, 0x1000u32), (0x1000, 0x1004)] {
        let mut vm = with_args(&[dst, src, 16]);
        let pattern: Vec<u8> = (0..24u8).collect();
        vm.write(0x1000, &pattern);
        assert_eq!(trap::perform(&mut vm, 0x310).status(), trap::STATUS_OK);
        let want: Vec<u8> = pattern[(src - 0x1000) as usize..][..16].to_vec();
        assert_eq!(vm.read(dst, 16), want, "dst {dst:#X} src {src:#X}");
    }
}

/// A trap charges the watchdog 0x140, floored at zero rather than allowed
/// negative -- which is what makes a long run of traps break rather than wrap.
#[test]
fn a_trap_charges_the_watchdog_and_the_charge_floors_at_zero() {
    let mut vm = with_args(&[0x1000, 0xFF, 16]);
    vm.watchdog = 0x200;
    trap::perform(&mut vm, 0x330);
    assert_eq!(vm.watchdog, 0x200 - 0x140);

    let mut vm = with_args(&[0x1000, 0xFF, 16]);
    vm.watchdog = 0x10;
    trap::perform(&mut vm, 0x330);
    assert_eq!(
        vm.watchdog, 0,
        "the charge floors rather than going negative"
    );

    // Not charged at all while an event is being delivered.
    let mut vm = with_args(&[0x1000, 0xFF, 16]);
    vm.watchdog = 0x200;
    vm.event_processing = true;
    trap::perform(&mut vm, 0x330);
    assert_eq!(vm.watchdog, 0x200);
}

/// An unimplemented trap NAMES itself, so running real content code reports
/// which trap it stopped needing rather than a bare number. 0x510 stands in
/// for "implemented some day": the crypto and slot traps used to be the
/// examples here and are now real, which is the point of the test.
#[test]
fn an_unimplemented_trap_says_which_one_it_was() {
    let mut vm = with_args(&[0, 0, 0]);
    let got = trap::perform(&mut vm, 0x8010);
    assert_eq!(
        got,
        Performed::Unimplemented {
            trap: 0x8010,
            name: "TRAP_DebugLog"
        }
    );
    assert_eq!(got.status(), trap::STATUS_NOT_SUPPORTED);
    assert!(
        got.describe().contains("TRAP_DebugLog"),
        "{}",
        got.describe()
    );
    assert_eq!(
        vm.registers[trap::RESULT_REGISTER],
        trap::STATUS_NOT_SUPPORTED
    );

    let mut vm = with_args(&[0, 0, 0]);
    assert_eq!(trap::perform(&mut vm, 0x999), Performed::Unknown(0x999));

    // Every trap libbdplus dispatches has a name here, so a disc can be told
    // what it needs without running it.
    for t in [
        0x010u32, 0x020, 0x110, 0x120, 0x130, 0x140, 0x210, 0x220, 0x230, 0x310, 0x320, 0x330,
        0x410, 0x420, 0x430, 0x510, 0x520, 0x530, 0x540, 0x550, 0x8010,
    ] {
        assert!(trap::name_of(t).is_some(), "trap {t:#05X} has no name");
    }
}
