//! The slot traps: `TRAP_SlotAttach` (0x410), `TRAP_SlotRead` (0x420),
//! `TRAP_SlotWrite` (0x430) — the persistent per-disc state, and the
//! code-identity hash that decides WHO may touch it.

use ldb_bdplus::dlx::Vm;
use ldb_bdplus::sha1::sha1;
use ldb_bdplus::slot::{AUTH_HASH, SEQUENCE_COUNTER, SLOT_SIZE, SLOT_WILDCARD};
use ldb_bdplus::trap::{self, Performed, STATUS_OK};

const ENTRY: u32 = 0x0000_1000; // code_start
const TRAP_AT: u32 = 0x0001_1000; // the (pretend) trap instruction
                                  // The reference hashes codeLen*4 bytes starting AT PC-4 — the trap
                                  // instruction's own address — so the "code" the hash covers begins there,
                                  // not after it. (interface.c passes PCp = &vm->addr[PC] with PC = PC - 4.)
const CODE: u32 = TRAP_AT;
const SCRATCH: u32 = 0x0020_0000;

/// A VM shaped as if content code just executed `TRAP 0x410` at `TRAP_AT`:
/// PC has advanced past it, the entry is at `ENTRY`, and the filter is set.
fn slot_vm() -> Vm {
    let mut vm = Vm::new();
    vm.set_pc(ENTRY); // claims ENTRY as code_start
    let identity: Vec<u8> = (0..16u8).collect();
    vm.write(ENTRY, &identity);
    let code: Vec<u8> = (0..16u8).map(|i| 0x40 + i).collect();
    vm.write(CODE, &code);
    vm.instruction_filter = 0x0000_1234;
    vm.pc = TRAP_AT + 4; // the trap instruction "executed"
    vm
}

/// The digest SlotAttach must produce, rebuilt independently: PC, the
/// instruction filter, 16 bytes at the code entry, then the codeLen words
/// after the trap — hashed, then hashed again.
fn expected_digest(pc: u32, filter: u32, code_len: u32, vm: &Vm) -> [u8; 20] {
    let mut hashed = Vec::new();
    hashed.extend_from_slice(&pc.to_be_bytes());
    hashed.extend_from_slice(&filter.to_be_bytes());
    hashed.extend_from_slice(&vm.read(ENTRY, 16));
    hashed.extend_from_slice(&vm.read(CODE, code_len as usize * 4));
    sha1(&sha1(&hashed))
}

/// A slot whose authorisation hash is already `digest`: the store's `set`
/// writes whole slots, and `authenticate` only ever COMPARES.
fn stamped(slot_no: u32, digest: &[u8; 20]) -> [u8; SLOT_SIZE] {
    let mut slot = [0u8; SLOT_SIZE];
    slot[..4].copy_from_slice(&slot_no.to_be_bytes());
    slot[AUTH_HASH..AUTH_HASH + 20].copy_from_slice(digest);
    slot
}

/// Trap arguments go on the stack, the way `arg()` reads them: the
/// argument register points at a block of big-endian words.
fn set_args(vm: &mut Vm, args: &[u32]) {
    vm.registers[trap::ARG_REGISTER] = 0x400;
    for (n, v) in args.iter().enumerate() {
        vm.write(0x400 + n as u32 * 4, &v.to_be_bytes());
    }
}

/// `TRAP 0x410`: slot, codeLen.
fn attach(vm: &mut Vm, slot: u32, code_len: u32) -> Performed {
    set_args(vm, &[slot, code_len]);
    trap::perform(vm, 0x410)
}

/// `TRAP 0x420`: dst, slot.
fn read_slot(vm: &mut Vm, dst: u32, slot: u32) -> Performed {
    set_args(vm, &[dst, slot]);
    trap::perform(vm, 0x420)
}

/// `TRAP 0x430`: src.
fn write_slot(vm: &mut Vm, src: u32) -> Performed {
    set_args(vm, &[src]);
    trap::perform(vm, 0x430)
}

#[test]
fn allocate_hands_out_the_top_slot_and_stamps_the_media_id() {
    let volume_id = b"ALIEN.Volume.ID".to_vec();
    let mut vm = slot_vm();
    set_args(&mut vm, &[SLOT_WILDCARD, 4]);
    let done = trap::perform_with(
        &mut vm,
        0x410,
        trap::Env {
            player: None,
            media_key: None,
            volume_id: Some(&volume_id),
            files: None,
        },
    );
    // The wildcard's return value is the SLOT NUMBER, not a status: the
    // first allocation counts down from 499.
    assert_eq!(
        done,
        Performed::Handled(499),
        "first allocation is slot 499"
    );
    assert_eq!(
        vm.registers[trap::RESULT_REGISTER],
        499,
        "R1 carries the slot"
    );

    // The allocated slot is attached, its media IDs stamped with the volume
    // ID, everything else zero.
    let slot = vm.slots.get(499).expect("slot 499");
    assert_eq!(
        &slot[..15],
        &volume_id[..],
        "creator + last-update media IDs"
    );
    assert!(slot[15..].iter().all(|&b| b == 0), "the rest is zero");
    // The status words after one allocation: budget 7 decremented to 6,
    // and status[0] mirrors it — the reference's own arithmetic.
    let status = vm.slots.attach_status();
    assert_eq!(&status[0..4], &499u32.to_be_bytes(), "the attached slot");
    assert_eq!(
        &status[4..8],
        &6u32.to_be_bytes(),
        "budget 7, one allocation spent"
    );
    assert_eq!(
        &status[8..12],
        &6u32.to_be_bytes(),
        "status[0] mirrors the budget"
    );

    // The second allocation hands out 498 — from the SAME store: the
    // countdown is the store's, not the machine's.
    set_args(&mut vm, &[SLOT_WILDCARD, 4]);
    let done = trap::perform_with(
        &mut vm,
        0x410,
        trap::Env {
            player: None,
            media_key: None,
            volume_id: None,
            files: None,
        },
    );
    assert_eq!(done, Performed::Handled(498), "allocations count down");
}

#[test]
fn attach_with_the_right_hash_binds_the_slot() {
    let mut vm = slot_vm();
    // Allocate slot 499, then detach (a later attach resets the status).
    let _ = attach(&mut vm, SLOT_WILDCARD, 4);
    vm.slots.reset_status();

    // Stamp the slot's authorisation hash with the digest its code produces.
    let digest = expected_digest(TRAP_AT, 0x0000_1234, 4, &vm);
    vm.slots.set(499, &stamped(499, &digest));
    vm.slots.reset_status();

    assert_eq!(
        attach(&mut vm, 499, 4),
        Performed::Handled(STATUS_OK),
        "the right code attaches"
    );
    let status = vm.slots.attach_status();
    assert_eq!(&status[0..4], &499u32.to_be_bytes(), "slot 499 is attached");
}

#[test]
fn attach_with_the_wrong_hash_attaches_nothing() {
    let mut vm = slot_vm();
    let digest = expected_digest(TRAP_AT, 0x0000_1234, 4, &vm);
    vm.slots.set(499, &stamped(499, &digest));
    vm.slots.reset_status();

    // A different codeLen hashes different bytes.
    assert_eq!(
        attach(&mut vm, 499, 5).status(),
        trap::STATUS_INVALID_PARAMETER,
        "wrong codeLen refused"
    );
    let status = vm.slots.attach_status();
    assert_eq!(
        &status[0..4],
        &0u32.to_be_bytes(),
        "failure attached slot 0 — none"
    );

    // A different filter hashes different bytes too.
    vm.instruction_filter = 0x0000_4321;
    assert_eq!(
        attach(&mut vm, 499, 4).status(),
        trap::STATUS_INVALID_PARAMETER,
        "wrong filter refused"
    );
}

#[test]
fn attach_refuses_out_of_range_and_bad_addresses() {
    let mut vm = slot_vm();
    // Slot 500: past the 500 the store has.
    assert_eq!(
        attach(&mut vm, 500, 4).status(),
        trap::STATUS_INVALID_PARAMETER
    );

    // A codeLen whose bytes run past the end of memory.
    assert_eq!(
        attach(&mut vm, 499, u32::MAX / 4).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

#[test]
fn read_returns_the_slot_and_the_status() {
    let mut vm = slot_vm();
    let _ = attach(&mut vm, SLOT_WILDCARD, 4);

    // Wildcard read: the 12-byte attachment status.
    assert_eq!(
        read_slot(&mut vm, SCRATCH, SLOT_WILDCARD),
        Performed::Handled(STATUS_OK)
    );
    assert_eq!(&vm.read(SCRATCH, 12), &vm.slots.attach_status());

    // Slot read while attached: the slot comes through as it is — a freshly
    // allocated slot (no volume ID given, so the media IDs are zeros).
    assert_eq!(
        read_slot(&mut vm, SCRATCH, 499),
        Performed::Handled(STATUS_OK)
    );
    let contents = vm.read(SCRATCH, SLOT_SIZE as u32 as usize);
    assert!(
        contents.iter().all(|&b| b == 0),
        "a fresh allocation is a cleared slot"
    );

    // A slot whose authorisation hash is SET: attached, the hash comes
    // through; detached, it is zeroed on the way out — the hash belongs to
    // the code that created it, not to the machine reading it.
    let digest = expected_digest(TRAP_AT, 0x0000_1234, 4, &vm);
    vm.slots.set(100, &stamped(100, &digest));
    vm.slots.reset_status();
    assert_eq!(
        attach(&mut vm, 100, 4),
        Performed::Handled(STATUS_OK),
        "slot 100 attaches"
    );
    assert_eq!(
        read_slot(&mut vm, SCRATCH, 100),
        Performed::Handled(STATUS_OK)
    );
    let contents = vm.read(SCRATCH, SLOT_SIZE as u32 as usize);
    assert_eq!(
        &contents[AUTH_HASH..AUTH_HASH + 20],
        &digest[..],
        "attached: hash visible"
    );

    vm.slots.reset_status();
    assert_eq!(
        read_slot(&mut vm, SCRATCH, 100),
        Performed::Handled(STATUS_OK)
    );
    let contents = vm.read(SCRATCH, SLOT_SIZE as u32 as usize);
    assert!(
        contents[AUTH_HASH..AUTH_HASH + 20].iter().all(|&b| b == 0),
        "an unattached slot's hash is zeroed on the way out"
    );

    // Slot 500 reads nothing.
    assert_eq!(
        read_slot(&mut vm, SCRATCH, 500).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

#[test]
fn write_goes_to_the_attached_slot_and_counts() {
    let mut vm = slot_vm();
    let _ = attach(&mut vm, SLOT_WILDCARD, 4);

    // A fresh slot image with payload and sequence counter 0.
    let mut contents = [0u8; SLOT_SIZE];
    contents[0x5C..0x5C + 4].copy_from_slice(b"MARK");
    vm.write(SCRATCH, &contents);
    assert_eq!(write_slot(&mut vm, SCRATCH), Performed::Handled(STATUS_OK));

    // The attached slot is now EXACTLY the written image — the reference's
    // write is a plain memcpy; the sequence counter travels inside the
    // image and is not stepped by the store.
    let stored = vm.slots.get(499).expect("slot 499");
    assert_eq!(&stored[0x5C..0x60], b"MARK");
    assert_eq!(
        &stored[SEQUENCE_COUNTER..SEQUENCE_COUNTER + 4],
        &0u32.to_be_bytes()
    );

    // The counter moves when content code round-trips the slot: read the
    // stored image, step its own counter, write it back.
    let mut roundtrip = vm.slots.get(499).expect("slot 499");
    let counter = u32::from_be_bytes(
        roundtrip[SEQUENCE_COUNTER..SEQUENCE_COUNTER + 4]
            .try_into()
            .expect("4"),
    );
    roundtrip[SEQUENCE_COUNTER..SEQUENCE_COUNTER + 4].copy_from_slice(&(counter + 1).to_be_bytes());
    vm.write(SCRATCH, &roundtrip);
    let _ = write_slot(&mut vm, SCRATCH);
    let stored = vm.slots.get(499).expect("slot 499");
    assert_eq!(
        &stored[SEQUENCE_COUNTER..SEQUENCE_COUNTER + 4],
        &1u32.to_be_bytes()
    );

    // Bad source address refused.
    assert_eq!(
        write_slot(&mut vm, 0x003F_FFF0).status(),
        trap::STATUS_INVALID_PARAMETER
    );
}

#[test]
fn slots_survive_a_save_load_roundtrip() {
    let mut vm = slot_vm();
    let _ = attach(&mut vm, SLOT_WILDCARD, 4);
    let mut contents = [0u8; SLOT_SIZE];
    contents[0x5C..0x5C + 4].copy_from_slice(b"KEEP");
    vm.write(SCRATCH, &contents);
    let _ = write_slot(&mut vm, SCRATCH);

    let bytes = vm.slots.save();
    assert_eq!(
        bytes.len(),
        500 * SLOT_SIZE,
        "the file is exactly 500 slots"
    );

    let mut revived = ldb_bdplus::slot::SlotStore::new();
    revived.load(&bytes);
    assert_eq!(
        revived.get(499),
        vm.slots.get(499),
        "the written slot survived"
    );
    // A short file leaves the untouched slots zeroed rather than garbage.
    let mut short = ldb_bdplus::slot::SlotStore::new();
    short.load(&bytes[..100 * SLOT_SIZE]);
    assert_eq!(short.get(499).expect("zeroed"), [0u8; SLOT_SIZE]);
}
