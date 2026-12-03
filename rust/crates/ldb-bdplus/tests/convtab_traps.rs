//! `TRAP_Finished` (0x010) and `TRAP_ConversionTable` (0x020) — the two
//! traps whose other half is the conversion-table machinery.
//!
//! Transcribed from `interface.c`'s dispatch, and tested against the
//! behaviours that are observable there: the argument validation, the two
//! refusal statuses, the fact that a REJECTED table is still handed to the
//! caller whenever `len` is nonzero (the reference decodes it anyway), the
//! Finished side effects on PC/watchdog/event state, and — the point of the
//! whole shape — that a table delivered by the trap parses into a working
//! [`ldb_bdplus::segment::ConvTable`] straight out of VM memory.

use ldb_bdplus::dlx::{Step, Vm, ADDR_MASK4, START_ADDR};
use ldb_bdplus::segment::{ConvTable, MAX_TRAP_TABLE_LEN};
use ldb_bdplus::trap::{
    perform, perform_with, Performed, ARG_REGISTER, EVENT_COMPUTE_SP, STATUS_INVALID_PARAMETER,
    STATUS_NOT_SUPPORTED, STATUS_OK,
};

/// A VM with a `TRAP` instruction armed at the entry point: `TRAP 0x??`,
/// with R29 pointing at an argument array.
fn armed(trap: u32, args: &[u32]) -> Vm {
    let mut vm = Vm::new();
    vm.write(START_ADDR, &((0x39 << 26) | trap).to_be_bytes());
    let sp = 0x2000u32;
    vm.registers[ARG_REGISTER] = sp;
    for (i, a) in args.iter().enumerate() {
        vm.write(sp + 4 * i as u32, &a.to_be_bytes());
    }
    vm
}

/// A minimal valid conversion table (same shape as the loader test's), placed
/// word-aligned in VM memory.
fn table_bytes() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&800u32.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&12u32.to_be_bytes());
    b.extend_from_slice(&2u32.to_be_bytes());
    for index in [5u32, 9u32] {
        b.extend_from_slice(&index.to_be_bytes());
    }
    for _ in 0..2 {
        b.push(0x45);
        b.extend_from_slice(&[0x00, 0x00, 0x01, 0x64]);
        b.push(50);
        b.extend_from_slice(&[1, 2, 3, 4, 5]);
        b.extend_from_slice(&[6, 7, 8, 9, 10]);
    }
    b
}

#[test]
fn a_conversion_table_in_vm_memory_parses_after_the_trap() {
    let bytes = table_bytes();
    let mut vm = armed(0x020, &[bytes.len() as u32 / 4, 0x10000]);
    vm.write(0x10000, &bytes);

    let done = perform(&mut vm, 0x020);
    match &done {
        Performed::ConversionTable { status, src, len } => {
            assert_eq!(*status, STATUS_OK);
            assert_eq!(*src, 0x10000);
            assert_eq!(*len, bytes.len() as u32 / 4);
        }
        other => panic!("wanted ConversionTable, got {other:?}"),
    }
    // The common postlude ran: R1 carries the status, the watchdog paid.
    assert_eq!(vm.registers[1], STATUS_OK);

    // The caller's half: decode straight out of VM memory — the word count
    // becomes a byte count, and the address is mask-aligned exactly as the
    // reference reads it (`&vm->addr[src & ADDR_MASK4]`).
    let at = (0x10000 & ADDR_MASK4) as usize;
    let end = at + (bytes.len() as u32 / 4 * 4) as usize;
    let ct = ConvTable::parse(&vm.memory[at..end]).expect("the delivered table parses");
    assert_eq!(ct.tables.len(), 1);
    assert_eq!(ct.tables[0].table_id, 800);
    assert_eq!(ct.tables[0].segments[0].entries.len(), 2);
    // And it is usable: activate and patch.
    let mut ct = ct;
    ct.activate();
    assert_eq!(ct.validate(), 0);
}

#[test]
fn an_unaligned_source_is_refused_but_still_handed_over() {
    // src 0x10001 is not word-aligned: STATUS_INVALID_PARAMETER — and the
    // reference STILL decodes the table (`if (len)` guards only len), which
    // is why the variant carries src/len regardless of the status.
    let bytes = table_bytes();
    let mut vm = armed(0x020, &[bytes.len() as u32 / 4, 0x10001]);
    vm.write(0x10004, &bytes); // the MASKED address reads from 0x10004

    let done = perform(&mut vm, 0x020);
    match &done {
        Performed::ConversionTable { status, src, len } => {
            assert_eq!(*status, STATUS_INVALID_PARAMETER);
            assert_eq!(*src, 0x10001);
            assert_eq!(*len, bytes.len() as u32 / 4);
        }
        other => panic!("wanted ConversionTable, got {other:?}"),
    }
    assert_eq!(vm.registers[1], STATUS_INVALID_PARAMETER);
}

#[test]
fn an_oversized_table_is_not_supported() {
    let mut vm = armed(0x020, &[MAX_TRAP_TABLE_LEN + 1, 0x10000]);
    let done = perform(&mut vm, 0x020);
    match done {
        Performed::ConversionTable { status, len, .. } => {
            assert_eq!(status, STATUS_NOT_SUPPORTED);
            assert_eq!(len, MAX_TRAP_TABLE_LEN + 1);
        }
        other => panic!("wanted ConversionTable, got {other:?}"),
    }
}

#[test]
fn finished_enters_idle_without_paying_the_watchdog() {
    let mut vm = armed(0x010, &[]);
    vm.watchdog = 0x2000;
    vm.event_processing = false;
    let before_pc = vm.pc;

    let done = perform(&mut vm, 0x010);
    assert!(matches!(done, Performed::Finished { compute_sp: false }));
    // No R1 write, no watchdog charge — the reference returns early.
    assert_eq!(vm.registers[1], 0, "Finished does not set R1");
    assert_eq!(vm.watchdog, 0x2000, "Finished does not charge the watchdog");
    // The machine is idle, in the C's own marker value.
    assert!(!vm.event_processing);
    assert_eq!(vm.event_current, 0x8888_8888);
    // PC untouched: no event was being delivered.
    assert_eq!(vm.pc, before_pc);
}

#[test]
fn finished_during_an_event_returns_to_the_return_address() {
    let mut vm = armed(0x010, &[]);
    vm.watchdog = 0x2000;
    vm.event_processing = true;
    vm.event_current = 0x0010; // EVENT_Shutdown
    vm.registers[28] = 0x2000_1234; // R28, masked on return

    let done = perform_with(&mut vm, 0x010, ldb_bdplus::trap::Env::none());
    assert!(matches!(done, Performed::Finished { compute_sp: false }));
    // PC = R28 & ADDR_MASK4, watchdog reloaded to 4000 — "to sit in
    // idle-loop", as the reference's comment says.
    assert_eq!(vm.pc, 0x2000_1234 & 0x3F_FFFC);
    assert_eq!(vm.watchdog, 0xFA0);
    assert!(!vm.event_processing);
    assert_eq!(vm.event_current, 0x8888_8888);
}

#[test]
fn finished_after_compute_sp_tells_the_caller_to_decrypt() {
    let mut vm = armed(0x010, &[]);
    vm.event_processing = true;
    vm.event_current = EVENT_COMPUTE_SP;
    // The segment key at VM 0x10 and mask at 0x20: place something
    // recognisable and show the documented caller flow — decrypt a parsed
    // table with those bytes.
    let key = [0x5Au8; 16];
    let mask = [0xA5u8; 8];
    vm.write(0x10, &key);
    vm.write(0x20, &mask);

    let done = perform_with(&mut vm, 0x010, ldb_bdplus::trap::Env::none());
    let Performed::Finished { compute_sp: true } = done else {
        panic!("wanted Finished{{compute_sp:true}}, got {done:?}");
    };

    // The caller's half, on a table with one encrypted segment: the key
    // unmasks the entries and the mask (all bits set here) keeps the
    // forensic entries active.
    let mut b = Vec::new();
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&800u32.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&12u32.to_be_bytes());
    b.extend_from_slice(&1u32.to_be_bytes());
    b.extend_from_slice(&77u32.to_be_bytes()); // index
    b.push(0xFF); // encrypted: flags ^ key[0] later -> 0xA5>>6 == 2 (forensic)
    b.extend_from_slice(&[0, 0, 1, 0x64]); // adj0=0, adj1=1, b0=100
    b.push(50);
    b.extend_from_slice(&[1, 2, 3, 4, 5]);
    b.extend_from_slice(&[6, 7, 8, 9, 10]);
    let mut ct = ConvTable::parse(&b).expect("parses");
    assert!(ct.tables[0].segments[0].encrypted);
    let key_from_vm: [u8; 16] = vm.memory[0x10..0x20].try_into().expect("key");
    let mask_from_vm: [u8; 8] = vm.memory[0x20..0x28].try_into().expect("mask");
    assert!(ct.decrypt_segment(0, 0, &key_from_vm, &mask_from_vm));
    let e = &ct.tables[0].segments[0].entries[0];
    assert!(e.active, "mask bit set keeps the forensic entry");
    // The stored flags byte was 0xFF; the key's first byte 0x5A unmasks it
    // to 0xA5 — type 2 (forensic), bit 37 of the mask.
    assert_eq!(e.flags, 0xA5);
    // Offsets after the unmask: the key XORs EVERY field. With the all-0x5A
    // key the masked word is 0x5A5A5A00, so adj0 ^= 0x5A5 and adj1 ^= 0xA5A,
    // and buffer_offset0 = 100^0x5A = 62, buffer_offset1 = 50^0x5A = 104.
    assert_eq!(e.adjust0, 0x5A5);
    assert_eq!(e.adjust1, 0xA5B); // stored 1, unmasked by 0xA5A
    assert_eq!(e.offset0(), (77 + 1445) * 192 + 62);
    assert_eq!(e.offset1(), (77 + 1445 + 2651) * 192 + 104);
}

#[test]
fn a_conversion_table_trap_runs_when_executed_not_just_simulated() {
    // The dispatch is reached through the machine itself: Step::One fetches,
    // decodes the TRAP, and stops — the caller's perform() is the same one
    // the run loop uses.
    let mut vm = armed(0x020, &[2, 0x10000]);
    vm.write(0x10000, &table_bytes());
    let _stop = vm.run(Step::One);
    assert_eq!(vm.trap, 0x020);
    let which = vm.trap;
    let done = perform(&mut vm, which);
    match done {
        Performed::ConversionTable { status, .. } => assert_eq!(status, STATUS_OK),
        other => panic!("wanted ConversionTable, got {other:?}"),
    }
    vm.finish_trap();
}
