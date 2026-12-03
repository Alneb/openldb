//! Constants lifted from makemkvcon 1.17.6.
//!
//! Every value here is an observation with an address attached. The addresses
//! are runtime addresses because 1.17.6 is non-PIE, so `objdump` vaddrs are what
//! a debugger sees.

/// Start of the intercepted branch-target window.
pub const MAGIC_BASE: u64 = 0xFFFF_0000;
/// `<=` this (odd-compared) means a built-in op.
pub const MAGIC_BUILTIN_TOP: u64 = 0xFFFF_1000;
/// `idx >= this` means host call `idx - 0x4000` (`0x834316`).
pub const HOSTCALL_IDX_BASE: u64 = 0x4000;
/// Stamped into LR by HALT (`0x83290b`).
pub const LR_HALT_MARKER: u64 = 0xFFFF_1234;
/// LR at VM boot (`0x82EF60`).
pub const LR_INITIAL: u64 = 0xFFFF_FFFF;
/// `r10 = SP - this` (`0x82EF52`).
pub const STACK_HEADROOM: u32 = 0x1_0000;

/// Status of a run that has not finished yet (`0x8328A0` initialises it).
pub const STATUS_START: u32 = 0x4000_0000;
/// Halt-ok, ORed with the 16-bit halt code.
pub const STATUS_HALT: u32 = 0x4001_0000;
/// SCAN-KEEP: an evm1 status code; the set is transcribed whole so an unexpected
/// status is named rather than printed as a number.
pub const STATUS_UNDEF_INSN: u32 = 0xB100_0000;
/// A built-in number outside [`Builtin`] was branched to.
pub const STATUS_BAD_BUILTIN: u32 = 0xB200_0000;
/// Plus the host call number, when dispatch refuses.
pub const STATUS_HOSTCALL: u32 = 0xC000_0000;
/// A branch into the magic window that is neither a host call nor a built-in.
pub const STATUS_BAD_MAGIC: u32 = 0xC100_0000;

/// Magic at the head of an `evm1` section.
pub const EVM1_MAGIC: &[u8; 4] = b"evm1";

/// The root-index TLV id that carries the VM image.
///
/// makemkvcon compares the id *raw* (a little-endian load of the big-endian
/// field) against `0x1008`, i.e. stored bytes `08 10 00 00` == big-endian id
/// `0x08100000` (`0x82EEA0`).
pub const TLV_ID_IMAGE: u32 = 0x0810_0000;

// codegen_get error codes, kept as-is so our failures match makemkvcon's.
// They are stored as the unsigned reading, which is how they appear in the wild.
/// The requested section is not in the root index.
pub const ERR_NO_SECTION: u32 = 0x8D00_0001;
/// A section is shorter than its own header.
pub const ERR_SHORT_SECTION: u32 = 0x8A2000F7;
/// A host-call request block is shorter than the ABI requires.
pub const ERR_SHORT_CALL: u32 = 0x8A2001EB;
/// The root index carries no `evm1` image section.
pub const ERR_NO_IMAGE: u32 = 0x8E00022B;
/// The `evm1` image failed its header checks.
pub const ERR_BAD_IMAGE: u32 = 0x8E00022C;
/// The program's initial run did not end in HALT.
pub const ERR_RUN_FAILED: u32 = 0x8E00022F;
/// A follow-up run ended somewhere other than HALT.
pub const ERR_NOT_HALTED: u32 = 0x8E00020D;
/// The VM was asked to continue from an invalid state.
pub const ERR_BAD_STATE: u32 = 0x8E000211;
/// A host-call handler failed.
pub const ERR_CALL_FAILED: u32 = 0x8E000217;
/// The requested ident is not a kind this driver can serve.
pub const ERR_BAD_KIND: u32 = 0x8A200107;

// -- kind-0 message resources (FUN_0082e9c0's kind-0 branch, FUN_0082fad0) --
/// Kind-0 section shorter than the 8-byte header + first item slot.
pub const ERR_LIST_SHORT: u32 = 0x8A200114;
/// Kind-0 section length not a whole number of u32 items.
pub const ERR_LIST_ALIGN: u32 = 0x8A200115;
/// A kind-0 item whose low half is not 0x0108 (not a 0x0801xxxx list ident).
pub const ERR_LIST_ITEM_BAD: u32 = 0x8A200127;
/// A list TLV shorter than its own 8-byte header.
pub const ERR_LIST_PAYLOAD_SHORT: u32 = 0x8A200129;
/// A list that declares no items at all.
pub const ERR_LIST_EMPTY: u32 = 0x8A200130;
/// A resource ident whose family (0x0802/03/04) we cannot dispatch.
pub const ERR_NOT_RESOURCE: u32 = 0x8A200150;
/// An 0x0804 resource whose length is not data_len + 4.
pub const ERR_RESOURCE_LEN: u32 = 0x8A2001DD;
/// A probe resource whose section length contradicts its header fields.
pub const ERR_RESOURCE_LEN_2: u32 = 0x8A200178;

/// Return values the dispatcher hands back when the corresponding host callback
/// slot is NULL — which is exactly the case on the `sdftool` salt path.
/// A host call whose callback slot is NULL (`-38`).
pub const RET_NO_CALLBACK: u32 = 0xFFFF_FFDA; // -38
/// A host call whose argument is not acceptable (`-22`).
pub const RET_BAD_ARG: u32 = 0xFFFF_FFEA; // -22
/// The sub-context pointer was NULL, so a nested `codegen_get` is impossible.
pub const RET_NO_SUBCONTEXT: u32 = 0xFABA_BE13;

/// The 18 handlers of the dispatcher at makemkvcon `0x82F050`.
///
/// Reached by branching to `MAGIC_BASE + 0x8000 + 2*value`. Names are ours; the
/// case labels in `makemkv/makemkvcon/decomp/func_0082f050.c` are `-0x40000000 + value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum HostCall {
    /// `r0 <- 0xFA000002`
    Version = 0x00,
    /// `(r0=dst vaddr, r1=offset, r2=len) -> r0=copied`
    InputRead = 0x01,
    /// `(r0=len) -> r0=skipped`, advances the cursor
    InputSkip = 0x02,
    /// `(r0=src vaddr, r1=len) -> r0=written`
    OutputWrite = 0x03,
    /// `(r0=cdb len<=16, r1=src vaddr, r2=timeout)`
    CdbSet = 0x04,
    /// `(r0=0 -> to-drive else from-drive, r1=vaddr, r2=len)`
    DmaSet = 0x05,
    /// `(r0=vaddr of a 12-byte result block) -> r0=ret`
    ScsiExec = 0x06,
    /// `(r0=dst vaddr, r1=len) -> r0=copied`
    SenseRead = 0x07,
    /// `(r0=str vaddr, r1=len)` via ctx+0x198
    LogStr = 0x08,
    /// CB 9: status line (`text, code`), via ctx+0x1A0.
    Cb09 = 0x09,
    /// CB 10: question (`text`) via ctx+0x1A8.
    Cb0A = 0x0A,
    /// CB 11: item stat, via ctx+0x1B0.
    Cb0B = 0x0B,
    /// CB 12: item read, via ctx+0x1B8.
    Cb0C = 0x0C,
    /// CB 13: item write, via ctx+0x1C0.
    Cb0D = 0x0D,
    /// CB 14: item create, via ctx+0x1C8.
    Cb0E = 0x0E,
    /// CB 15: item resize, via ctx+0x1D0.
    Cb0F = 0x0F,
    /// Recursive `codegen_get` on the sub-context at ctx+0x1E0.
    CodegenSub = 0x10,
    /// `(r0=microseconds)`
    SleepUs = 0x11,
}

impl HostCall {
    /// Every host call, in order. `test`s assert this covers `0..=0x11`
    /// contiguously in **both** directions, so the enum and the dataset's
    /// `core.evm1.host_calls` cannot drift apart.
    pub const ALL: [HostCall; 18] = [
        HostCall::Version,
        HostCall::InputRead,
        HostCall::InputSkip,
        HostCall::OutputWrite,
        HostCall::CdbSet,
        HostCall::DmaSet,
        HostCall::ScsiExec,
        HostCall::SenseRead,
        HostCall::LogStr,
        HostCall::Cb09,
        HostCall::Cb0A,
        HostCall::Cb0B,
        HostCall::Cb0C,
        HostCall::Cb0D,
        HostCall::Cb0E,
        HostCall::Cb0F,
        HostCall::CodegenSub,
        HostCall::SleepUs,
    ];

    /// The call with this dispatcher number, if it is one we model.
    pub fn from_num(n: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| *c as u32 == n)
    }
}

/// Built-in ops of makemkvcon `0x832870`, reached via `MAGIC_BASE + 2*value`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Builtin {
    /// Abort the VM.
    Abort = 0x00,
    /// Finish the current run; status becomes [HALT](Self::Halt) plus the code.
    Halt = 0x01,
    /// Zero r0 and r1.
    ClearR0R1 = 0x02,
    /// Do nothing.
    Nop = 0x7F,
    /// Fill memory.
    Memset = 0x80,
    /// Copy memory (non-overlapping).
    Memcpy = 0x81,
    /// Copy memory (overlap-safe).
    Memmove = 0x82,
    /// Compare memory.
    Memcmp = 0x83,
    /// Signed divide.
    Sdiv = 0x100,
    /// Unsigned divide.
    Udiv = 0x101,
    /// 64-bit multiply.
    Umul64 = 0x102,
    /// 64-bit divide and remainder.
    Udivmod64 = 0x103,
}

impl Builtin {
    /// Every built-in, in order; a test asserts this covers the numbers the
    /// dataset's `core.evm1.builtins` lists.
    pub const ALL: [Builtin; 12] = [
        Builtin::Abort,
        Builtin::Halt,
        Builtin::ClearR0R1,
        Builtin::Nop,
        Builtin::Memset,
        Builtin::Memcpy,
        Builtin::Memmove,
        Builtin::Memcmp,
        Builtin::Sdiv,
        Builtin::Udiv,
        Builtin::Umul64,
        Builtin::Udivmod64,
    ];

    /// The built-in with this number, if it is one we model.
    pub fn from_num(n: u32) -> Option<Self> {
        Self::ALL.iter().copied().find(|b| *b as u32 == n)
    }
}

// -- the item store ---------------------------------------------------------
/// "the config file", not a slot (`0x831D60`).
/// SCAN-KEEP: part of the evm1 host ABI's own vocabulary, transcribed whole from the
/// VM; a partial constant set is how a host answers a call it does not recognise.
pub const ITEM_CONFIG: u32 = 0xFFFF_FF01;
/// 16 MiB, the cap `sdftool` gives the store.
pub const ITEM_BUDGET: u64 = 0x100_0000;
/// The item id does not exist (`-9`).
pub const RET_NO_SUCH_ITEM: u32 = 0xFFFF_FFF7; // -9
/// The 16 MiB store budget would be exceeded (`-27`).
pub const RET_OUT_OF_BUDGET: u32 = 0xFFFF_FFE5; // -27
/// The original's "no free slot".
pub const RET_STORE_FULL: u32 = 0x9820_00C0;
