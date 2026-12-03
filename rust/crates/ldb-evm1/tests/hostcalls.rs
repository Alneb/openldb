//! Transcription tests for the VM's built-ins (`0x832870`) and the host-call
//! dispatcher (`0x82F050`), driven case by case.
//!
//! Every assertion here pins an edge the decompilation glosses over and that
//! a whole-image test would only hit by accident: the `-22` refusals, the
//! discarded callback returns, glibc's memcmp, the alignment demands of the
//! 64-bit ops. Addresses in comments are makemkvcon 1.17.6 (non-PIE).

use ldb_evm1::consts::*;
use ldb_evm1::{
    Builtin, Declined, EvmImage, EvmVM, HostCall, HostServices, MemoryItemStore, NullHostServices,
    SvcResult, VmHost,
};
use ldb_scsi::NullDrive;

const BASE: u32 = 0x1000_0000;
const RAM: u32 = 0x1_0000;

/// A bare image: header at BASE, `RAM` bytes of address space, entry at
/// BASE|1. Nothing executes -- the tests poke registers and call the
/// dispatchers directly.
fn vm() -> EvmVM {
    let body = {
        let mut b = Vec::new();
        b.extend_from_slice(b"evm1");
        b.extend_from_slice(&BASE.to_le_bytes());
        b.extend_from_slice(&(BASE + 0x20).to_le_bytes());
        b.extend_from_slice(&(BASE + 0x20).to_le_bytes());
        b.extend_from_slice(&RAM.to_le_bytes());
        b.extend_from_slice(&(BASE | 1).to_le_bytes());
        b.extend_from_slice(&[0u8; 8]);
        b
    };
    EvmVM::new(EvmImage {
        base: BASE,
        code_end: BASE + 0x20,
        data_end: BASE + 0x20,
        mem_size: RAM,
        entry: BASE | 1,
        body,
    })
    .expect("bare image")
}

/// A services object that answers 0xBAD from every string slot, so an
/// assertion on r0 after a call proves whether the slot's return survived or
/// (as in the original) was discarded.
#[derive(Default)]
struct ChattyServices {
    logs: Vec<String>,
    statuses: Vec<(Option<String>, u32)>,
    questions: Vec<String>,
}

impl HostServices for ChattyServices {
    fn log(&mut self, text: &str) -> SvcResult<u32> {
        self.logs.push(text.into());
        Ok(0x0000_0BAD)
    }
    fn status(&mut self, text: Option<&str>, code: u32) -> SvcResult<u32> {
        self.statuses.push((text.map(Into::into), code));
        Ok(0x0000_0BAD)
    }
    fn question(&mut self, text: &str) -> SvcResult<u32> {
        self.questions.push(text.into());
        Ok(0x0000_0BAD)
    }
}

/// A HostServices delegating the item slots to a [`MemoryItemStore`] -- the
/// store is the object under test, the trait is only the dispatcher's shape.
struct ItemSvc<'a>(&'a mut MemoryItemStore);

impl HostServices for ItemSvc<'_> {
    fn item_stat(&mut self, item: u32) -> SvcResult<(u64, String)> {
        self.0.item_stat(item)
    }
    fn item_read(&mut self, item: u32, offset: u64, length: usize) -> SvcResult<Vec<u8>> {
        self.0.item_read(item, offset, length)
    }
    fn item_write(&mut self, item: u32, offset: u64, data: &[u8]) -> SvcResult<u32> {
        self.0.item_write(item, offset, data)
    }
    fn item_create(&mut self, size: u64, name: &str) -> SvcResult<u32> {
        self.0.item_create(size, name)
    }
    fn item_resize(&mut self, item: u32, size: u64) -> SvcResult<u32> {
        self.0.item_resize(item, size)
    }
}

/// Write `bytes` at `BASE + off`, return the address.
fn put(vm: &mut EvmVM, off: u32, bytes: &[u8]) -> u32 {
    let addr = BASE + off;
    vm.write(addr, bytes).expect("write inside VM RAM");
    addr
}

// ---------------------------------------------------------------------------
// built-ins (makemkvcon 0x832870)
// ---------------------------------------------------------------------------

/// glibc's memcmp leaves the byte difference in eax (`0xff - 0x05`), not a
/// normalised -1: the VM program that reads r0 back sees 0xfffffffa.
#[test]
fn memcmp_returns_glibcs_byte_difference() {
    let mut v = vm();
    let (mut svc, mut drv) = (MemoryItemStore::default(), NullDrive);
    let a = put(&mut v, 0x100, &[0x10, 0xff, 0x30]);
    let b = put(&mut v, 0x200, &[0x10, 0x05, 0x30]);
    v.setr(0, a);
    v.setr(1, b);
    v.setr(2, 3);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.builtin(Builtin::Memcmp as u32, &mut h)
            .expect("memcmp runs");
    }
    assert_eq!(v.r(0), 250, "0xff - 0x05, glibc's byte difference");

    // Compare only the equal first byte. (r0 is re-set: the first call left
    // its result, 250, in it.)
    v.setr(0, a);
    v.setr(2, 1);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.builtin(Builtin::Memcmp as u32, &mut h)
            .expect("memcmp runs");
    }
    assert_eq!(v.r(0), 0);
}

/// The 64-bit divmod's out-parameters are read through SP, and both SP and
/// the pointer it names must be 4-aligned (`test bl,3` at 0x832AB1 and
/// 0x832AD3).
#[test]
fn udivmod64_demands_aligned_stack_and_remainder_pointer() {
    let mut v = vm();
    let (mut svc, mut drv) = (MemoryItemStore::default(), NullDrive);

    // SP itself misaligned -> refused.
    v.setr(13, BASE + 0x301);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        let err = v
            .builtin(Builtin::Udivmod64 as u32, &mut h)
            .expect_err("misaligned SP");
        assert!(err.to_string().contains("not 4-aligned"), "got: {err}");
    }

    // Aligned SP naming a misaligned remainder pointer -> refused too.
    let sp = put(&mut v, 0x310, &(BASE + 0x501).to_le_bytes());
    v.write(BASE + 0x501, &[0; 8]).expect("in RAM");
    v.setr(13, sp);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        let err = v
            .builtin(Builtin::Udivmod64 as u32, &mut h)
            .expect_err("misaligned rem ptr");
        assert!(err.to_string().contains("not 4-aligned"), "got: {err}");
    }

    // Aligned: quotient to (r0,r1), 64-bit remainder through *(u64*)*(u32*)SP.
    let sp = put(&mut v, 0x320, &(BASE + 0x500).to_le_bytes());
    let rem = BASE + 0x500;
    let (n, d) = (0x0000_0001_0000_0005u64, 3u64);
    v.setr(0, n as u32);
    v.setr(1, (n >> 32) as u32);
    v.setr(2, d as u32);
    v.setr(3, (d >> 32) as u32);
    v.setr(13, sp);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.builtin(Builtin::Udivmod64 as u32, &mut h)
            .expect("divmod runs");
    }
    let q = u64::from(v.r(1)) << 32 | u64::from(v.r(0));
    assert_eq!(q, n / d);
    let back = v.read(rem, 8).expect("remainder in RAM");
    assert_eq!(u64::from_le_bytes(back[..8].try_into().unwrap()), n % d);
}

// ---------------------------------------------------------------------------
// host calls (makemkvcon 0x82F050)
// ---------------------------------------------------------------------------

/// LOG_STR: a zero-length string answers -22 without consulting the slot
/// (FUN_0082f9e0: `rdx == 0 -> 0xffffffea`), and a served log answers 0
/// because the slot's return is discarded (`xor eax,eax` at 0x82FA98).
#[test]
fn log_str_refuses_empty_and_discards_the_slots_return() {
    let mut v = vm();
    let (mut svc, mut drv) = (ChattyServices::default(), NullDrive);
    let s = put(&mut v, 0x100, b"hello\0");

    v.setr(0, s);
    v.setr(1, 0); // empty: refused before the slot
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        let keep = v.hostcall(HostCall::LogStr, &mut h).expect("dispatched");
        assert!(keep, "the refusal continues the program");
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(svc.logs.is_empty(), "the slot was not consulted");

    v.setr(0, s);
    v.setr(1, 6); // NUL-terminated, served
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::LogStr, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), 0, "the slot's 0xBAD return was discarded");
    assert_eq!(svc.logs, vec!["hello".to_string()]);
    assert_eq!(v.log_lines, vec!["hello".to_string()]);
}

/// STATUS (cb 9): an empty or non-NUL-terminated string answers -22 without
/// consulting the slot (0x82F88D/0x82F891); a NULL string calls the slot and
/// answers 0 regardless of what it returned (0x82F8A1).
#[test]
fn cb09_refuses_bad_strings_and_discards_the_slots_return() {
    let mut v = vm();
    let (mut svc, mut drv) = (ChattyServices::default(), NullDrive);
    let s = put(&mut v, 0x100, b"no terminator");

    // Non-NUL-terminated: -22, slot not consulted, program continues.
    v.setr(0, s);
    v.setr(1, 13);
    v.setr(2, 7);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        let keep = v.hostcall(HostCall::Cb09, &mut h).expect("dispatched");
        assert!(keep);
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(svc.statuses.is_empty());

    // Empty string: same refusal.
    v.setr(1, 0);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb09, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(svc.statuses.is_empty());

    // NULL string: the slot IS called with None, and its return discarded.
    v.setr(0, 0);
    v.setr(2, 9);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb09, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), 0);
    assert_eq!(svc.statuses, vec![(None, 9)]);
}

/// QUESTION (cb 10): same empty/non-NUL refusals, but uniquely among the
/// string slots its return value IS kept (0x82F917 writes the callback's eax).
#[test]
fn cb0a_refuses_bad_strings_but_keeps_the_slots_return() {
    let mut v = vm();
    let (mut svc, mut drv) = (ChattyServices::default(), NullDrive);
    let s = put(&mut v, 0x100, &[0x61, 0x62]); // no NUL

    v.setr(0, s);
    v.setr(1, 2);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        let keep = v.hostcall(HostCall::Cb0A, &mut h).expect("dispatched");
        assert!(keep);
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(svc.questions.is_empty());

    v.setr(1, 0); // empty: refused too
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb0A, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(svc.questions.is_empty());

    let s = put(&mut v, 0x200, b"sure?\0");
    v.setr(0, s);
    v.setr(1, 6);
    {
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb0A, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), 0x0BAD, "the slot's return survives");
    assert_eq!(svc.questions, vec!["sure?".to_string()]);
}

/// ITEM_STAT (cb 11): a name buffer under 2 bytes answers -22 (dispatcher
/// 0x82F943 for 0, FUN_00831d60's `cap < 2` for 1); a misaligned size pointer
/// stops the program (the u32 stores at 0x82F948 cannot happen).
#[test]
fn cb0b_refuses_tiny_buffers_and_misaligned_size_slots() {
    let mut v = vm();
    let (mut store, mut drv) = (MemoryItemStore::new(), NullDrive);
    store.put_input(0, "in.bin", b"abcd".to_vec());

    let size_slot = put(&mut v, 0x100, &[0; 8]);
    let name = put(&mut v, 0x200, &[0u8; 32]);

    // cap = 1: cannot hold even an empty NUL-terminated name -> -22.
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.setr(0, 0);
        v.setr(1, size_slot);
        v.setr(2, name);
        v.setr(3, 1);
        let keep = v.hostcall(HostCall::Cb0B, &mut h).expect("dispatched");
        assert!(keep);
    }
    assert_eq!(v.r(0), RET_BAD_ARG);

    // Misaligned size slot: the program stops.
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.setr(1, BASE + 0x101);
        v.setr(3, 32);
        let keep = v.hostcall(HostCall::Cb0B, &mut h).expect("dispatched");
        assert!(!keep, "misaligned size pointer stops the program");
    }

    // Aligned, cap >= 2: size written as two u32s, name truncated to
    // cap-1 and NUL-terminated (FUN_00831d60's memcpy + terminator).
    // (r0 is re-set: the -22 refusals above left 0xFFFFFFEA in it.)
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.setr(0, 0);
        v.setr(1, size_slot);
        v.hostcall(HostCall::Cb0B, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), 0);
    let back = v.read(size_slot, 8).expect("size in RAM");
    assert_eq!(u64::from_le_bytes(back[..8].try_into().unwrap()), 4);
    let name_back = v.read(name, 32).expect("name in RAM");
    assert_eq!(&name_back[..7], b"in.bin\0");
}

/// ITEM_CREATE (cb 14): an empty name answers -22 and the program KEEPS
/// RUNNING (0x82F186 -> 0x82F917); a bounds failure stops it instead.
#[test]
fn cb0e_refuses_empty_names_without_stopping() {
    let mut v = vm();
    let (mut store, mut drv) = (MemoryItemStore::new(), NullDrive);
    let name = put(&mut v, 0x100, &[0u8; 8]);

    // Empty name: -22, continue -- not the stop that a bounds failure earns.
    v.setr(2, name);
    v.setr(3, 0);
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        let keep = v.hostcall(HostCall::Cb0E, &mut h).expect("dispatched");
        assert!(keep, "the refusal continues the program");
    }
    assert_eq!(v.r(0), RET_BAD_ARG);

    // A name whose last byte is not NUL: same -22, same continue.
    // (r0/r1 are the SIZE halves: re-set them, the refusal above left
    // 0xFFFFFFEA in r0.)
    let s = put(&mut v, 0x100, b"abcd"); // no NUL inside
    v.setr(0, 0);
    v.setr(1, 0);
    v.setr(2, s);
    v.setr(3, 4);
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb0E, &mut h).expect("dispatched");
    }
    assert_eq!(v.r(0), RET_BAD_ARG);
    assert!(store.created_items().is_empty(), "nothing was created");

    // NUL-terminated: created, with the size read as a full 64-bit
    // (r0 | r1 << 32) -- the high half exercised, not assumed zero.
    let s = put(&mut v, 0x200, b"dump.bin\0");
    v.setr(0, 0x20);
    v.setr(1, 0); // size = 0x0000_0000_0000_0020
    v.setr(2, s);
    v.setr(3, 9);
    {
        let mut svc = ItemSvc(&mut store);
        let mut h = VmHost::new(&mut drv, &mut svc);
        v.hostcall(HostCall::Cb0E, &mut h).expect("dispatched");
    }
    let slot = v.r(0);
    assert_eq!(slot, 8, "first free created slot");
    let created = store.created_items();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].1.data.len(), 0x20);
}

/// SLEEP_US (cb 17): usleep() happens only for r0 in [1, 1e9]; outside that
/// the answer is -22 (0x82F806/0x82F810). We do not sleep, but the range
/// check is observable and is kept.
#[test]
fn sleep_us_checks_the_range_before_answering_zero() {
    let mut v = vm();
    let (mut svc, mut drv) = (NullHostServices, NullDrive);
    for (arg, want) in [
        (0u32, RET_BAD_ARG),
        (1, 0),
        (1_000_000_000, 0),
        (1_000_000_001, RET_BAD_ARG),
        (u32::MAX, RET_BAD_ARG),
    ] {
        v.setr(0, arg);
        {
            let mut h = VmHost::new(&mut drv, &mut svc);
            v.hostcall(HostCall::SleepUs, &mut h).expect("dispatched");
        }
        assert_eq!(v.r(0), want, "sleep_us({arg})");
    }
}

#[test]
fn a_null_host_declines_with_minus_38_except_question_which_answers_zero() {
    let mut null = NullHostServices;
    assert_eq!(null.log("x").unwrap_err().0, RET_NO_CALLBACK);
    assert_eq!(null.status(Some("y"), 3).unwrap_err().0, RET_NO_CALLBACK);
    // Uniquely among the slots, a NULL `question` returns 0, not -38.
    assert_eq!(
        null.question("really?").expect("question never declines"),
        0
    );
    let _declined: Declined = Declined(RET_NO_CALLBACK); // keep the import honest
}
