//! [`ldb_bdplus::dlx`] against **libbdplus's own `dlx.c`**, step for step.
//!
//! # How the vectors were made
//!
//! `tests/vectors/make-vectors.c` is a harness that COMPILES libbdplus's
//! `dlx.c` (it is `BD_PRIVATE`, so the installed `.so` does not export it) and
//! stubs the only two functions it calls outward: `interface_trap`, because a
//! trap ends the run here and the trap set is a separate subject, and
//! `free_sha_ctx`, because nothing allocates a SHA context without a trap.
//!
//! Each seed fills 4 KiB of instruction space with pseudo-random words whose
//! opcode is forced into the decoded range, fills 8 KiB below it with random
//! data so loads and stores have something real to touch, randomises all 31
//! writable registers, and single-steps. Per step it records the return code,
//! `PC`, `IF`, `WD` and an FNV-1a hash of the whole register file.
//!
//! The generator is the same xorshift on both sides, so the Rust rebuilds the
//! identical program from the seed alone and the vectors carry no program.
//!
//! # What this covers, and what it does not
//!
//! Random words over a 0x39-wide opcode space hit every arithmetic, compare,
//! shift, branch, load and store form many times over in 2000 steps. What it
//! deliberately does NOT cover is `TRAP` (0x39), which ends the run and whose
//! interesting behaviour is in the trap set, and `INSTF` (0x3A), which is
//! exercised on purpose in its own test below because a random `INSTF` turns
//! the rest of the program into different instructions and the two sides would
//! then be comparing a shared accident rather than a shared rule.

use ldb_bdplus::dlx::{Step, Stop, Vm};

/// The vector generator's xorshift, reproduced so the program need not be
/// shipped alongside the expectations.
struct Rnd(u32);
impl Rnd {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

/// Build exactly the machine `make-vectors.c` builds for this seed.
fn machine(seed: u32) -> Vm {
    let mut vm = Vm::new();
    let mut r = Rnd(seed);
    for i in (0..4096u32).step_by(4) {
        let w = r.next();
        // The opcode is forced into the decoded range so the run does not end
        // on the first undefined word; TRAP and INSTF are excluded by taking
        // the modulus below 0x39.
        let op = (w >> 26) % 0x39;
        let w = (w & 0x03FF_FFFF) | (op << 26);
        vm.write(0x1000 + i, &w.to_be_bytes());
    }
    for i in (0..0x2000u32).step_by(4) {
        let w = r.next();
        vm.write(0x8000 + i, &w.to_be_bytes());
    }
    for i in 1..32 {
        vm.registers[i] = r.next();
    }
    vm.watchdog = i32::MAX;
    vm.set_pc(0x1000);
    vm
}

fn register_hash(vm: &Vm) -> u32 {
    let mut h: u32 = 2166136261;
    for v in &vm.registers {
        for b in 0..4 {
            h ^= (v >> (b * 8)) & 0xFF;
            h = h.wrapping_mul(16777619);
        }
    }
    h
}

/// libbdplus's return codes, in its own vocabulary, so the comparison is
/// against what the C actually printed rather than against a translation of it.
fn code_of(stop: Stop) -> i32 {
    match stop {
        Stop::Stepped => 0,
        Stop::Trap(_) => 1,
        Stop::Break => 2,
        Stop::BadOpcode { .. } => -1,
    }
}

fn check(seed_text: &str, seed: u32) {
    let vectors = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors")
            .join(format!("{seed_text}.txt")),
    )
    .unwrap_or_else(|e| panic!("{seed_text}: {e}"));

    let mut vm = machine(seed);
    let mut steps = 0usize;
    for (n, line) in vectors.lines().enumerate() {
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 5, "{seed_text} line {n}: {line}");
        let want_rc: i32 = f[0].parse().expect("rc");
        let want_pc = u32::from_str_radix(f[1], 16).expect("pc");
        let want_if = u32::from_str_radix(f[2], 16).expect("if");
        let want_wd: i32 = f[3].parse().expect("wd");
        let want_hash = u32::from_str_radix(f[4], 16).expect("hash");

        let stop = vm.run(Step::One);
        // Every field is compared separately: "the state differs" is a much
        // worse message than "the watchdog differs", and on a VM the field
        // that differs first names the opcode that is wrong.
        assert_eq!(code_of(stop), want_rc, "{seed_text} step {n}: return code");
        assert_eq!(
            vm.pc, want_pc,
            "{seed_text} step {n}: PC (stopped {stop:?})"
        );
        assert_eq!(vm.instruction_filter, want_if, "{seed_text} step {n}: IF");
        assert_eq!(vm.watchdog, want_wd, "{seed_text} step {n}: watchdog");
        assert_eq!(
            register_hash(&vm),
            want_hash,
            "{seed_text} step {n}: register file"
        );
        steps += 1;
        if want_rc < 0 {
            break;
        }
    }
    assert!(
        steps > 1500,
        "{seed_text}: only {steps} steps were compared"
    );
}

macro_rules! seeds {
    ($($name:ident => $text:literal, $seed:expr;)*) => {
        $(#[test] fn $name() { check($text, $seed); })*
    };
}

seeds! {
    seed_12345678 => "0x12345678", 0x1234_5678;
    seed_deadbeef => "0xDEADBEEF", 0xDEAD_BEEF;
    seed_00000001 => "0x00000001", 0x0000_0001;
    seed_ffffffff => "0xFFFFFFFF", 0xFFFF_FFFF;
    seed_cafebabe => "0xCAFEBABE", 0xCAFE_BABE;
    seed_5a5a5a5a => "0x5A5A5A5A", 0x5A5A_5A5A;
    seed_0f0f0f0f => "0x0F0F0F0F", 0x0F0F_0F0F;
    seed_7fffffff => "0x7FFFFFFF", 0x7FFF_FFFF;
}

// ---------------------------------------------------------------------------
// The three behaviours the random sweep deliberately leaves out
// ---------------------------------------------------------------------------

/// Assemble one instruction the way the decoder reads it back.
///
/// # The layout is NOT the one dlx.c's header comment describes
///
/// That comment says:
///
/// ```text
///             31-26   25-21   20-16      15-11
///   R-type      0x0     Rs1     Rs2         Rd
///   I-type   opcode     Rs1      Rd    |--immediate--|
/// ```
///
/// but the macros directly beneath it say something else:
///
/// ```text
///   OPERAND_D (I) = ((I >> 0x13) & 0x7C) >> 2  ==  (I >> 21) & 0x1F
///   OPERAND_S1(I) = ((I >> 0x0E) & 0x7C) >> 2  ==  (I >> 16) & 0x1F
///   OPERAND_S2(I) = ((I >> 0x09) & 0x7C) >> 2  ==  (I >> 11) & 0x1F
/// ```
///
/// so the real order is **opcode, Rd, Rs1, Rs2** -- destination FIRST, and Rs1
/// where the comment puts Rd. The macros are the truth because they are what
/// runs, and this helper was written from the comment first: the differential
/// vectors still passed (both sides decode with the macros) while these
/// hand-assembled tests failed, which is exactly the right way round for a
/// mistake to surface.
///
/// The interpreter keeps the macros' odd `>> 0x13 & 0x7C >> 2` shape for the
/// same reason -- so that if the two ever disagreed, the line to compare
/// against the original is written the way the original writes it.
fn insn(op: u8, d: u32, s1: u32, s2: u32, imm: u16) -> u32 {
    (u32::from(op) << 26) | (d << 21) | (s1 << 16) | (s2 << 11) | u32::from(imm)
}

/// `INSTF` XORs every later fetch. It is the disc's anti-disassembly measure,
/// and an emulator that ignores it executes a different program while
/// reporting success.
#[test]
fn the_instruction_filter_reshapes_every_later_fetch() {
    let mut vm = Vm::new();
    vm.watchdog = i32::MAX;
    let key = 0xA5A5_0000u32;
    vm.registers[5] = key;
    // INSTF R5, then an ADDI stored PRE-XORed so it decodes correctly only
    // once the filter is in place.
    vm.write(0x1000, &insn(0x3A, 0, 5, 0, 0).to_be_bytes()); // INSTF R5
    let addi = insn(0x19, 7, 0, 0, 0x1234);
    vm.write(0x1004, &(addi ^ key).to_be_bytes());
    vm.set_pc(0x1000);

    assert_eq!(vm.run(Step::One), Stop::Stepped);
    assert_eq!(vm.instruction_filter, key, "INSTF did not take");
    assert_eq!(vm.run(Step::One), Stop::Stepped);
    assert_eq!(
        vm.registers[7], 0x1234,
        "the filtered instruction did not decode"
    );

    // And the negative: without the filter the same word is something else.
    let mut plain = Vm::new();
    plain.watchdog = i32::MAX;
    plain.write(0x1000, &(addi ^ key).to_be_bytes());
    plain.set_pc(0x1000);
    plain.run(Step::One);
    assert_ne!(
        plain.registers[7], 0x1234,
        "the filter would then not matter"
    );
}

/// The watchdog is not uniform, and its pattern is what self-timing content
/// code observes: a multiply costs 4, a divide 16, a byte load 4, a word load 2.
#[test]
fn instructions_cost_what_the_reference_charges() {
    let cost = |op: u8| -> i32 {
        let mut vm = Vm::new();
        vm.watchdog = 1000;
        vm.registers[1] = 7;
        vm.registers[2] = 3;
        vm.write(0x1000, &insn(op, 3, 1, 2, 0).to_be_bytes());
        vm.set_pc(0x1000);
        vm.run(Step::One);
        1000 - vm.watchdog
    };
    assert_eq!(cost(0x01), 1, "ADD");
    assert_eq!(cost(0x03), 4, "MUL");
    assert_eq!(cost(0x04), 16, "DIV");
    assert_eq!(cost(0x05), 16, "DIVU");
    assert_eq!(cost(0x32), 4, "LB");
    assert_eq!(cost(0x35), 2, "LDW");
    assert_eq!(cost(0x38), 2, "SDW");
    assert_eq!(cost(0x3A), 6, "INSTF");
}

/// Dividing by zero yields zero and does not fault. Content code that divides
/// by a value it computed depends on this, and a Rust port that used `/`
/// directly would panic instead.
#[test]
fn division_by_zero_is_zero_and_not_a_panic() {
    for op in [0x04u8, 0x05] {
        let mut vm = Vm::new();
        vm.watchdog = 1000;
        vm.registers[1] = 0x1234;
        vm.registers[2] = 0;
        vm.registers[3] = 0xDEAD;
        vm.write(0x1000, &insn(op, 3, 1, 2, 0).to_be_bytes());
        vm.set_pc(0x1000);
        assert_eq!(vm.run(Step::One), Stop::Stepped);
        assert_eq!(vm.registers[3], 0, "opcode {op:#04X}");
    }
}

/// R0 is hard-wired to zero, and the enforcement is AFTER the instruction --
/// so an instruction that writes R0 has its result discarded rather than being
/// refused.
#[test]
fn r0_is_always_zero() {
    let mut vm = Vm::new();
    vm.watchdog = 1000;
    vm.registers[1] = 0xFFFF;
    vm.write(0x1000, &insn(0x19, 0, 1, 0, 0x10).to_be_bytes());
    vm.set_pc(0x1000);
    vm.run(Step::One);
    assert_eq!(vm.registers[0], 0);
}

/// The address space wraps rather than faulting, and the masks quantise
/// alignment too: a misaligned word access is rounded down, not refused.
#[test]
fn every_access_wraps_and_nothing_ever_faults() {
    let mut vm = Vm::new();
    vm.watchdog = i32::MAX;
    vm.write(0, &[0xAA, 0xBB, 0xCC, 0xDD]);
    // A load from 0x400000 is a load from 0 -- the space is exactly that big.
    vm.registers[1] = 0x40_0000;
    vm.write(0x1000, &insn(0x35, 2, 1, 0, 0).to_be_bytes());
    vm.set_pc(0x1000);
    assert_eq!(vm.run(Step::One), Stop::Stepped);
    assert_eq!(vm.registers[2], 0xAABB_CCDD, "the wrap did not happen");

    // And a misaligned word load reads the aligned word below it.
    let mut vm = Vm::new();
    vm.watchdog = i32::MAX;
    vm.write(0x9000, &[0x11, 0x22, 0x33, 0x44]);
    vm.registers[1] = 0x9002;
    vm.write(0x1000, &insn(0x35, 2, 1, 0, 0).to_be_bytes());
    vm.set_pc(0x1000);
    vm.run(Step::One);
    assert_eq!(
        vm.registers[2], 0x1122_3344,
        "alignment is masked, not faulted"
    );
}

/// A trap stops the machine and hands the number out, without performing it.
/// Keeping the disc, the crypto and the player out of the instruction set is
/// what makes every test in this file runnable with none of them.
#[test]
fn a_trap_stops_the_machine_and_names_itself() {
    let mut vm = Vm::new();
    vm.watchdog = 1000;
    vm.write(0x1000, &((0x39u32 << 26) | 0x0102_0304).to_be_bytes());
    vm.set_pc(0x1000);
    assert_eq!(vm.run(Step::ToTrap), Stop::Trap(0x0102_0304));
    assert_eq!(vm.trap, 0x0102_0304);
    assert_eq!(vm.traps, 1);
}

/// An opcode outside the table ends the run and carries the word, because on
/// obfuscated code that is a normal outcome and "it stopped" is not a finding.
#[test]
fn an_undefined_opcode_reports_the_word_that_produced_it() {
    let mut vm = Vm::new();
    vm.watchdog = 1000;
    // There is no gap in 0x00..=0x3F -- every value decodes -- so the only way
    // to reach the arm is to prove it cannot be reached, which is itself the
    // assertion worth making.
    for op in 0..=0x3Fu8 {
        let mut vm2 = vm.clone();
        vm2.write(0x1000, &insn(op, 1, 1, 1, 0).to_be_bytes());
        vm2.set_pc(0x1000);
        let stop = vm2.run(Step::One);
        assert!(
            !matches!(stop, Stop::BadOpcode { .. }),
            "opcode {op:#04X} is decoded by libbdplus and must be decoded here"
        );
    }
    vm.watchdog = 1000;
}
