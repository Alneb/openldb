//! The `.svm` container: the header, the date-as-version, and the load.
//!
//! Synthesised bytes, because no disc this project has had in hand carries
//! BD+. What is asserted is therefore the FORMAT and the boundaries — the
//! offsets, the endianness, the generation boundaries, and every way a
//! malformed file could walk off the end — rather than the behaviour of any
//! particular disc's code.
//!
//! The generation table is worth testing precisely because it is a table of
//! dates: an off-by-one at a boundary silently reclassifies a disc, and a
//! misclassification is the difference between "unsupported, and here is why"
//! and a run that quietly produces a wrong conversion table.

use ldb_bdplus::dlx::{Vm, START_ADDR};
use ldb_bdplus::svm::{self, CodeDate, SvmError};

fn header(year: u16, month: u8, day: u8, len: u32, magic: &[u8]) -> Vec<u8> {
    let mut h = vec![0u8; svm::HEADER_LEN];
    h[..magic.len().min(8)].copy_from_slice(&magic[..magic.len().min(8)]);
    h[0x0D..0x0F].copy_from_slice(&year.to_be_bytes());
    h[0x0F] = month;
    h[0x10] = day;
    h[0x14..0x18].copy_from_slice(&len.to_be_bytes());
    h
}

fn file(year: u16, month: u8, day: u8, image: &[u8]) -> Vec<u8> {
    let mut f = header(year, month, day, image.len() as u32, svm::MAGIC);
    f.extend_from_slice(image);
    f
}

#[test]
fn the_header_fields_are_where_the_reference_reads_them() {
    let image: Vec<u8> = (0..0x40u8).collect();
    let got = svm::parse(&file(2008, 4, 14, &image)).expect("parse");
    assert!(got.signed);
    assert_eq!(
        got.date,
        CodeDate {
            year: 2008,
            month: 4,
            day: 14
        }
    );
    assert_eq!(got.image, image);
    // Jumper's date is the START of generation 3, so it IS generation 3.
    assert_eq!(got.generation, 3);
    assert!(!got.beyond_reference());
}

/// libbdplus complains about a bad signature and carries on. Recording it
/// rather than refusing keeps a file that plays without the magic a FINDING
/// instead of a parse error.
#[test]
fn a_bad_signature_is_recorded_and_not_fatal() {
    let mut f = file(2008, 1, 1, &[1, 2, 3, 4]);
    f[..8].copy_from_slice(b"NOTSVM!!");
    let got = svm::parse(&f).expect("still parses");
    assert!(!got.signed);
    assert_eq!(got.image, vec![1, 2, 3, 4]);
}

/// Every boundary in the generation table, from both sides. A date one day
/// before a generation's start belongs to the previous one.
#[test]
fn every_generation_boundary_lands_on_the_right_side() {
    // Older than the first known BD+ is generation 0, not generation 1.
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2007,
            month: 6,
            day: 7
        }),
        0
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2007,
            month: 6,
            day: 8
        }),
        1
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2007,
            month: 12,
            day: 19
        }),
        1
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2007,
            month: 12,
            day: 20
        }),
        2
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2008,
            month: 4,
            day: 13
        }),
        2
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2008,
            month: 4,
            day: 14
        }),
        3
    );
    // The first generation libbdplus does NOT support.
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2008,
            month: 8,
            day: 22
        }),
        4
    );
    // Two rows share 2011-11-16, so that date is generation 13, not 12.
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2011,
            month: 11,
            day: 16
        }),
        13
    );
    // And the far end saturates rather than running off the table.
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2030,
            month: 1,
            day: 1
        }),
        16
    );

    // Month and day are compared independently of each other, which is the
    // easiest thing to get wrong with a packed comparison.
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2009,
            month: 1,
            day: 31
        }),
        4
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2009,
            month: 2,
            day: 1
        }),
        4
    );
    assert_eq!(
        svm::generation_of(CodeDate {
            year: 2009,
            month: 2,
            day: 2
        }),
        5
    );
}

/// The ceiling, asserted rather than left in a comment: matching the reference
/// is not the same as playing a modern disc.
#[test]
fn generations_above_three_are_flagged_as_beyond_the_reference() {
    let old = svm::parse(&file(2008, 4, 14, &[0; 16])).expect("parse");
    let new = svm::parse(&file(2011, 6, 1, &[0; 16])).expect("parse");
    assert!(!old.beyond_reference());
    assert!(
        new.beyond_reference(),
        "Star Wars-era code is generation 11"
    );
    assert!(
        new.describe().contains("BEYOND what libbdplus supports"),
        "{}",
        new.describe()
    );
    assert!(new.describe().contains("Star Wars"), "{}", new.describe());
}

/// Every malformed shape is an error with a number in it, not a panic and not
/// a silently truncated image.
#[test]
fn a_malformed_file_is_refused_by_name() {
    assert_eq!(svm::parse(&[0u8; 4]), Err(SvmError::TooShort(4)));
    // Declares more than follows.
    let mut f = header(2008, 1, 1, 1000, svm::MAGIC);
    f.extend_from_slice(&[0; 10]);
    assert_eq!(
        svm::parse(&f),
        Err(SvmError::Truncated {
            declared: 1000,
            actual: 10
        })
    );
    // Declares more than the VM has memory for -- checked BEFORE the length is
    // used to slice, so a hostile header cannot allocate.
    let f = header(2008, 1, 1, 0x1000_0000, svm::MAGIC);
    assert_eq!(svm::parse(&f), Err(SvmError::TooLong(0x1000_0000)));
    // Exactly the memory size is still too long: the image has to FIT.
    let f = header(2008, 1, 1, ldb_bdplus::dlx::MEMORY_SIZE as u32, svm::MAGIC);
    assert!(matches!(svm::parse(&f), Err(SvmError::TooLong(_))));
}

/// The image lands at address 0 and the scratch below the entry point is
/// cleared -- so the header is not in VM memory, whatever anyone looking for
/// it there expects.
#[test]
fn loading_puts_the_image_at_zero_and_clears_the_scratch() {
    let mut image = vec![0xAAu8; 0x2000];
    image[START_ADDR as usize..][..4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let code = svm::parse(&file(2008, 1, 1, &image)).expect("parse");

    let mut vm = Vm::new();
    svm::load(&mut vm, &code);
    assert!(
        vm.memory[..svm::SCRATCH_LEN].iter().all(|b| *b == 0),
        "the scratch was not cleared"
    );
    assert_eq!(
        &vm.memory[START_ADDR as usize..][..4],
        &[0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(vm.memory[START_ADDR as usize + 4], 0xAA);
    assert_eq!(vm.pc, START_ADDR);
    assert_eq!(vm.code_start, START_ADDR);
    // And the signature is nowhere in memory, because the header was consumed.
    assert!(
        !vm.memory[..0x4000].windows(8).any(|w| w == svm::MAGIC),
        "the header should not survive into VM memory"
    );
}

/// A loaded image runs. Not a deep test -- the instruction set has its own --
/// but it closes the loop from bytes on a disc to a machine that executes.
#[test]
fn loaded_content_code_executes() {
    // ADDI R7 = R0 + 0x1234, assembled the way the DECODER reads it back:
    // opcode | Rd | Rs1 | immediate.
    // `Rs1 = 0` is written out rather than dropped: the point of the line is the
    // field layout, and a reader checking it against the decoder needs to see
    // every field, including the one that happens to be zero here.
    #[allow(clippy::identity_op)]
    let insn: u32 = (0x19u32 << 26) | (7 << 21) | (0 << 16) | 0x1234;
    let mut image = vec![0u8; START_ADDR as usize + 8];
    image[START_ADDR as usize..][..4].copy_from_slice(&insn.to_be_bytes());
    let code = svm::parse(&file(2008, 1, 1, &image)).expect("parse");

    let mut vm = Vm::new();
    svm::load(&mut vm, &code);
    vm.watchdog = 1000;
    assert_eq!(
        vm.run(ldb_bdplus::dlx::Step::One),
        ldb_bdplus::dlx::Stop::Stepped
    );
    assert_eq!(vm.registers[7], 0x1234);
}
