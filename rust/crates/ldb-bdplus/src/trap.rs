//! The **traps** — where content code stops being arithmetic and asks for
//! something.
//!
//! Transcribed from libbdplus (`src/libbdplus/bdsvm/interface.c` and
//! `trap.c`, LGPL-2.1-or-later). See [`crate::dlx`] for why these are
//! transcriptions.
//!
//! # The calling convention
//!
//! A `TRAP` instruction carries a 26-bit number and nothing else. Everything
//! else is a convention:
//!
//! * **Arguments** are a word array in VM memory at **R29** — not a stack, and
//!   libbdplus's own comment says so ("not really a Stack Pointer, but all
//!   traps use R29"). Argument *n* is the big-endian word at `R29 + 4n`.
//! * **The result** goes in **R1**, as one of the [`STATUS_OK`] family.
//! * **The watchdog is charged `0x140`** afterwards, floored at zero, unless
//!   the result was [`STATUS_INTERNAL_ERROR`] or the machine is delivering an
//!   event. Content code can time itself, so this is not bookkeeping.
//!
//! # Address validation is a trap's real work
//!
//! Every pointer argument is checked before use, and the checks are the reason
//! a hostile `.svm` cannot walk out of the VM:
//!
//! ```text
//!   VALIDATE_ADDRESS(p, len)  =  p >= 4 MiB  ||  p+len > 4 MiB  ||  p+len < p
//! ```
//!
//! The third clause is an **overflow** test, and it is the one that matters:
//! `p + len` wrapping past 2^32 would otherwise pass the first two. It is
//! reproduced here with `checked_add` rather than by hoping Rust's release-mode
//! wrapping happens to agree.
//!
//! Several traps additionally reject **overlapping** source and destination,
//! because their loops are not overlap-safe. Those conditions are transcribed
//! exactly, including where they are asymmetric.
//!
//! # What is here
//!
//! The **pure** traps: the ones whose whole effect is on the VM's own memory,
//! and which therefore need no disc, no player image and no crypto library.
//! They are also the ones a bignum implementation is built from, so they are
//! what content code spends its time in.
//!
//! ```text
//!   0x210  AddWithCarry         0x310  Memmove
//!   0x220  MultiplyWithRipple   0x320  MemSearch
//!   0x230  XorBlock             0x330  Memset
//! ```
//!
//! Also here: `0x010 Finished` and `0x020 ConversionTable` -- the two traps
//! whose other half is the conversion-table machinery in [`crate::segment`]
//! and [`crate::convtab`]. The crypto traps (`0x110` AES, `0x120` PrivateKey,
//! `0x130` Random, `0x140` Sha) and the persistent slot store (`0x410..0x430`)
//! live here too. Still not here, each needing something this crate does not
//! have yet: `0x510..0x550` (the player image and the disc), `0x8010
//! DebugLog`. [`perform`] names the one it was asked for rather than
//! returning a bare "not supported", so a run against a real disc reports
//! exactly which trap it stopped needing.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};

use crate::config::PlayerImage;
use crate::dlx::{Vm, MEMORY_SIZE};

/// `EVENT_ComputeSP` from the reference's `event.h` -- the event whose
/// completion delivers a segment key at VM bytes 0x10 and mask at 0x20.
pub const EVENT_COMPUTE_SP: u32 = 0x0000_0220;

/// AES works a block at a time, and BD+ counts its lengths in blocks.
pub const AES_BLOCK: usize = 16;
/// `opOrKeyID` for "encrypt with the key at `key`".
pub const AES_ENCRYPT: u32 = 0xFFF1_0000;
/// `opOrKeyID` for "decrypt with the key at `key`".
pub const AES_DECRYPT: u32 = 0xFFF1_0001;
/// `opOrKeyID` for "decrypt with the AACS **media key**".
pub const AES_DECRYPT_MEDIA_KEY: u32 = 0xFFF1_0002;

/// The trap's success status.
pub const STATUS_OK: u32 = 0x0000_0000;
/// A trap was given an argument it cannot use.
pub const STATUS_INVALID_PARAMETER: u32 = 0x8000_0001;
/// libbdplus's answer for a trap it does not implement (and for over-long
/// conversion tables).
pub const STATUS_NOT_SUPPORTED: u32 = 0x8000_0002;
/// An internal failure inside a trap.
pub const STATUS_INTERNAL_ERROR: u32 = 0x80FF_FFFF;

/// What a trap costs the watchdog.
pub const TRAP_WATCHDOG_COST: i32 = 0x140;

/// The register holding the argument array. Not a stack pointer despite the
/// name libbdplus gives it.
pub const ARG_REGISTER: usize = 29;
/// The register a trap's status is returned in.
pub const RESULT_REGISTER: usize = 1;

/// What [`perform`] did.
///
/// `Unimplemented` carries the trap's NAME rather than only its number,
/// because the useful output of running real content code against a partial
/// trap set is "it needs TRAP_Sha", and a bare `0x140` is a lookup away from
/// being that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Performed {
    /// The trap ran; this is the status it returned.
    Handled(u32),
    /// `0x020 ConversionTable` ran. The status is [`Performed::status`]'s
    /// answer; the table bytes sit in VM memory at `src` (word-aligned,
    /// masked) for `len` WORDS. Decoding them —
    /// [`crate::segment::ConvTable::parse`] — and merging them into the
    /// running table is the CALLER's duty, exactly as the reference does it
    /// at the plus layer outside the trap: the table outlives the trap, and
    /// the reference even decodes it after a validation FAILURE whenever
    /// `len` is nonzero.
    ConversionTable {
        /// The status the trap returned.
        status: u32,
        /// VM address of the table bytes (word-aligned, masked).
        src: u32,
        /// Length in WORDS.
        len: u32,
    },
    /// `0x010 Finished` ran: the machine enters idle. The reference's
    /// handler RETURNS before the common postlude — R1 is NOT written and
    /// the watchdog is NOT charged — so this variant bypasses both.
    /// `compute_sp` records that the finished call was the reply to
    /// `EVENT_ComputeSP`, whose segment key and forensic mask wait at VM
    /// bytes 0x10 and 0x20: applying them with
    /// [`crate::segment::ConvTable::decrypt_segment`] is the caller's duty,
    /// because the table is not the VM's.
    Finished {
        /// True when the finished call answered `EVENT_ComputeSP`, leaving the
        /// segment key and mask at VM bytes 0x10/0x20.
        compute_sp: bool,
    },
    /// A trap this crate knows the name of and does not implement.
    Unimplemented {
        /// The trap number.
        trap: u32,
        /// Its libbdplus name, for the report.
        name: &'static str,
    },
    /// A trap number libbdplus has no case for either.
    Unknown(u32),
}

impl Performed {
    /// The value that goes in R1.
    pub fn status(&self) -> u32 {
        match self {
            Performed::Handled(s) => *s,
            Performed::ConversionTable { status, .. } => *status,
            // Unused by the reference ("Not used", it says) — carried so a
            // caller that does look still sees the honest value.
            Performed::Finished { .. } => STATUS_OK,
            // libbdplus's own `default:` answer, and the same one it gives for
            // a trap it recognises but cannot serve.
            Performed::Unimplemented { .. } | Performed::Unknown(_) => STATUS_NOT_SUPPORTED,
        }
    }
    /// One line for a trace: what happened, with the status or trap named.
    pub fn describe(&self) -> String {
        match self {
            Performed::Handled(STATUS_OK) => "ok".into(),
            Performed::Handled(s) => format!("status {s:#010X}"),
            Performed::ConversionTable {
                status: STATUS_OK,
                src,
                len,
            } => {
                format!("conversion table: {len} words at {src:#010X} await the caller")
            }
            Performed::ConversionTable { status, .. } => {
                format!("conversion table refused: status {status:#010X}")
            }
            Performed::Finished { compute_sp: true } => {
                "finished after ComputeSP -- a segment key waits at VM 0x10".into()
            }
            Performed::Finished { compute_sp: false } => "finished; the machine is idle".into(),
            Performed::Unimplemented { trap, name } => {
                format!("{name} ({trap:#05X}) is not implemented")
            }
            Performed::Unknown(t) => format!("trap {t:#05X} is not a trap libbdplus knows"),
        }
    }
}

/// The name of every trap libbdplus dispatches, whether or not it is
/// implemented here.
///
/// A table rather than a match arm per trap, so "what does this disc need?"
/// can be answered without running anything.
pub fn name_of(trap: u32) -> Option<&'static str> {
    Some(match trap {
        0x010 => "TRAP_Finished",
        0x020 => "TRAP_ConversionTable",
        0x110 => "TRAP_Aes",
        0x120 => "TRAP_PrivateKey",
        0x130 => "TRAP_Random",
        0x140 => "TRAP_Sha",
        0x210 => "TRAP_AddWithCarry",
        0x220 => "TRAP_MultiplyWithRipple",
        0x230 => "TRAP_XorBlock",
        0x310 => "TRAP_Memmove",
        0x320 => "TRAP_MemSearch",
        0x330 => "TRAP_Memset",
        0x410 => "TRAP_SlotAttach",
        0x420 => "TRAP_SlotRead",
        0x430 => "TRAP_SlotWrite",
        0x510 => "TRAP_ApplicationLayer",
        0x520 => "TRAP_DeviceDiscovery",
        0x530 => "TRAP_DiscoveryRAM",
        0x540 => "TRAP_LoadContentCode",
        0x550 => "TRAP_MediaCheck",
        0x8010 => "TRAP_DebugLog",
        _ => return None,
    })
}

/// `p >= 4 MiB || p + len > 4 MiB || p + len < p` — the third clause being the
/// overflow test, written with `checked_add` so it is a decision and not an
/// accident of the build profile.
fn bad_address(p: u32, len: u32) -> bool {
    let size = MEMORY_SIZE as u32;
    match p.checked_add(len) {
        None => true,
        Some(end) => p >= size || end > size,
    }
}

/// The same, plus a four-byte alignment requirement.
fn bad_word_address(p: u32, len: u32) -> bool {
    bad_address(p, len) || (p & 3) != 0
}

/// Argument `n` of the current trap: the big-endian word at `R29 + 4n`.
pub fn arg(vm: &Vm, n: u32) -> u32 {
    let sp = vm.registers[ARG_REGISTER] & crate::dlx::ADDR_MASK4;
    let b = vm.read(sp.wrapping_add(n * 4), 4);
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

// Word helpers. Every multi-word value BD+ manipulates is big-endian with the
// MOST significant word first, which is why every loop below counts down.
fn word(vm: &Vm, at: u32) -> u32 {
    let b = vm.read(at, 4);
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn set_word(vm: &mut Vm, at: u32, v: u32) {
    vm.write(at, &v.to_be_bytes());
}

/// What a trap needs from outside the VM.
///
/// A struct rather than a pile of arguments, and every field an `Option`,
/// because the honest states are "no player image", "no media key yet" and
/// "both" -- and a trap that needs a missing one must say which, not fail
/// vaguely. [`Env::none`] is the whole world for the pure traps.
#[derive(Clone, Copy, Default)]
pub struct Env<'a> {
    /// The licensed player image, for the traps that speak as a player.
    pub player: Option<&'a PlayerImage>,
    /// The AACS **media key**, which `AES_DECRYPT_MEDIA_KEY` uses in place of
    /// the key the caller pointed at. It comes from the AACS ladder, so on
    /// this project it arrives from `ldb-aacs` rather than from BD+.
    pub media_key: Option<&'a [u8; AES_BLOCK]>,
    /// The disc's volume ID, which a newly allocated slot is stamped with.
    /// The reference reads it off the disc; absent here, allocation stamps
    /// zeros — deterministic, and a slot allocated under a wrong media ID
    /// fails its own authentication elsewhere.
    pub volume_id: Option<&'a [u8]>,
    /// The disc's files, as a positional read: `(path, offset, buf) ->
    /// bytes read`. Paths are as the content code names them (`BDMV/...`,
    /// `BDSVM/...`); the reference resolves them through its own file layer
    /// against the mounted disc. Absent, `TRAP_LoadContentCode` and
    /// `TRAP_MediaCheck` behave exactly as they do for a missing file —
    /// which is the honest degradation: without a disc there is nothing
    /// to check.
    pub files: Option<FileReader<'a>>,
}

/// Positional read of a disc file: `(path, offset, buf) -> bytes read`.
pub type FileReader<'a> = &'a dyn Fn(&str, u64, &mut [u8]) -> std::io::Result<usize>;

impl std::fmt::Debug for Env<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Env")
            .field("player", &self.player.as_ref().map(|p| p.describe()))
            .field("media_key", &self.media_key.map(|_| "16 bytes"))
            .field("volume_id", &self.volume_id.map(|v| v.len()))
            .field("files", &self.files.is_some())
            .finish()
    }
}

impl Env<'_> {
    /// Nothing from outside. Enough for every pure trap.
    pub fn none() -> Env<'static> {
        Env {
            player: None,
            media_key: None,
            volume_id: None,
            files: None,
        }
    }
}

/// Perform one trap, all the way: run it, put the status in R1, charge the
/// watchdog.
///
/// This is the whole of what [`crate::dlx::Stop::Trap`] hands back, and the
/// caller's remaining duty is [`Vm::finish_trap`], which applies the post-trap
/// reload in the order the reference does.
pub fn perform(vm: &mut Vm, trap: u32) -> Performed {
    perform_with(vm, trap, Env::none())
}

/// The same, with whatever the traps may need from outside the VM.
pub fn perform_with(vm: &mut Vm, trap: u32, env: Env<'_>) -> Performed {
    let done = dispatch(vm, trap, env);
    if matches!(done, Performed::Finished { .. }) {
        // The reference's Finished handler returns from interface_trap
        // BEFORE the common postlude: no R1 write, no watchdog charge.
        return done;
    }
    vm.registers[RESULT_REGISTER] = done.status();
    // "Decrease WD if not in event_processing." Floored at zero rather than
    // allowed to go negative, which is what makes a long run of traps break
    // rather than wrap.
    if done.status() != STATUS_INTERNAL_ERROR && !vm.event_processing {
        vm.watchdog = if vm.watchdog >= TRAP_WATCHDOG_COST {
            vm.watchdog - TRAP_WATCHDOG_COST
        } else {
            0
        };
    }
    done
}

fn dispatch(vm: &mut Vm, trap: u32, env: Env<'_>) -> Performed {
    match trap {
        // 000010 = void TRAP_Finished();
        0x010 => {
            // "If Finished is in reply to ComputeSP, we received a new
            // decode-key."  The key is at VM bytes 0x10, the mask at 0x20.
            let compute_sp = vm.event_current == EVENT_COMPUTE_SP;
            if vm.event_processing {
                vm.pc = vm.registers[28] & crate::dlx::ADDR_MASK4;
                vm.watchdog = crate::dlx::WATCHDOG_RELOAD; // "4000 decimal"
            }
            // Enter IDLE mode -- the C's own marker value.
            vm.event_processing = false;
            vm.event_current = 0x8888_8888;
            Performed::Finished { compute_sp }
        }
        // 000020 = trap_ConversionTable(uint32_t len, uint32_t *src);
        0x020 => {
            let len = arg(vm, 0);
            let src = arg(vm, 1);
            let status = if bad_word_address(src, len) {
                STATUS_INVALID_PARAMETER
            } else if len > crate::segment::MAX_TRAP_TABLE_LEN {
                STATUS_NOT_SUPPORTED
            } else {
                // TRAP_FixUpTableSend: "return STATUS_OK" -- the whole of it.
                STATUS_OK
            };
            Performed::ConversionTable { status, src, len }
        }
        0x110 => aes(vm, env),
        0x120 => Performed::Handled(private_key(vm, env)),
        0x130 => Performed::Handled(random(vm)),
        0x140 => Performed::Handled(sha(vm)),
        0x210 => Performed::Handled(add_with_carry(vm)),
        0x220 => Performed::Handled(multiply_with_ripple(vm)),
        0x230 => Performed::Handled(xor_block(vm)),
        0x310 => Performed::Handled(memmove(vm)),
        0x320 => Performed::Handled(mem_search(vm)),
        0x330 => Performed::Handled(memset(vm)),
        0x410 => Performed::Handled(slot_attach(vm, env)),
        0x420 => Performed::Handled(slot_read(vm)),
        0x430 => Performed::Handled(slot_write(vm)),
        0x510 => Performed::Handled(application_layer(vm, &env)),
        0x520 => Performed::Handled(device_discovery(vm, &env)),
        0x530 => Performed::Handled(discovery_ram(vm, &env)),
        0x540 => Performed::Handled(load_content_code(vm, &env)),
        0x550 => Performed::Handled(media_check(vm, &env)),
        other => match name_of(other) {
            Some(name) => Performed::Unimplemented { trap: other, name },
            None => Performed::Unknown(other),
        },
    }
}

/// `UINT32 TRAP_AddWithCarry(UINT32 *dst, UINT32 *src, UINT32 len)`
///
/// A big-endian multi-word addition, most significant word first — so the loop
/// counts DOWN from `len-1`, and the carry propagates towards index 0.
///
/// Returns the final carry, not a status. That is not a slip in the
/// transcription: this trap's return value IS the carry out, and it lands in
/// R1 like any status would.
fn add_with_carry(vm: &mut Vm) -> u32 {
    let (dst, src, len) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    let Some(span) = len.checked_mul(4) else {
        return STATUS_INVALID_PARAMETER;
    };
    // The overlap test is the reference's, including its asymmetry: equal
    // pointers are allowed (adding a number to itself is a doubling and the
    // loop is safe for it), anything else that touches is not.
    if bad_word_address(dst, span)
        || bad_word_address(src, span)
        || (src < dst.wrapping_add(span) && src.wrapping_add(span) > dst && src != dst)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_OK;
    }
    let mut carry = 0u64;
    for i in (0..len).rev() {
        let a = u64::from(word(vm, src + i * 4));
        let b = u64::from(word(vm, dst + i * 4));
        let sum = a + b + carry;
        carry = u64::from(sum > 0xFFFF_FFFF);
        set_word(vm, dst + i * 4, (sum & 0xFFFF_FFFF) as u32);
    }
    carry as u32
}

/// `UINT32 TRAP_MultiplyWithRipple(UINT32 *dst, UINT32 *src, UINT32 len,
/// UINT32 multiplicand)`
///
/// `dst` is **len+1 words**: the product's most significant word lands at
/// `dst[0]` and the rest follows, so `src[i]` becomes `dst[i+1]`. That offset
/// is why `dst` and `src` may not overlap at all here, where addition tolerates
/// them being equal.
///
/// libbdplus marks this "untested function". Transcribed as written.
fn multiply_with_ripple(vm: &mut Vm) -> u32 {
    let (dst, src, len, mul) = (arg(vm, 0), arg(vm, 1), arg(vm, 2), arg(vm, 3));
    let Some(span) = len.checked_mul(4) else {
        return STATUS_INVALID_PARAMETER;
    };
    if span > u32::MAX - 4
        || bad_word_address(dst, span + 4)
        || bad_word_address(src, span)
        || (dst.wrapping_add(span).wrapping_add(4) > src && dst < src.wrapping_add(span))
    {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        set_word(vm, dst, 0);
        return STATUS_OK;
    }
    let mut carry: u64 = 0;
    for i in (0..len).rev() {
        let v = u64::from(word(vm, src + i * 4));
        let sum = v * u64::from(mul) + carry;
        carry = sum >> 32;
        set_word(vm, dst + (i + 1) * 4, (sum & 0xFFFF_FFFF) as u32);
    }
    set_word(vm, dst, (carry & 0xFFFF_FFFF) as u32);
    STATUS_OK
}

/// `UINT32 TRAP_XorBlock(UINT32 *dst, UINT32 *src, UINT32 len)`
fn xor_block(vm: &mut Vm) -> u32 {
    let (dst, src, len) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    let Some(span) = len.checked_mul(4) else {
        return STATUS_INVALID_PARAMETER;
    };
    if bad_word_address(dst, span)
        || bad_word_address(src, span)
        || (dst.wrapping_add(span) > src && dst < src.wrapping_add(span))
    {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_OK;
    }
    for i in 0..len {
        let v = word(vm, src + i * 4) ^ word(vm, dst + i * 4);
        set_word(vm, dst + i * 4, v);
    }
    STATUS_OK
}

/// `UINT32 TRAP_Memmove(UINT8 *dst, UINT8 *src, UINT32 len)`
///
/// `memmove`, so overlap is ALLOWED here and the copy must behave as if the
/// source were read entirely before the destination is written. Reading into a
/// buffer first is the plainest way to be sure of that, and content code moves
/// kilobytes rather than megabytes.
fn memmove(vm: &mut Vm) -> u32 {
    let (dst, src, len) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    if bad_address(dst, len) || bad_address(src, len) {
        return STATUS_INVALID_PARAMETER;
    }
    if src == dst || len == 0 {
        return STATUS_OK;
    }
    let bytes = vm.read(src, len as usize);
    vm.write(dst, &bytes);
    STATUS_OK
}

/// `UINT32 TRAP_MemSearch(UINT8 *Region, UINT32 RegionLen, UINT8 *SearchData,
/// UINT32 SearchDataLen, UINT32 *Dst)`
///
/// Finds the first occurrence lying ENTIRELY inside the region. On a hit it
/// stores the region's virtual address plus the offset; on a miss it stores
/// **zero** — and returns `STATUS_OK` either way, so "not found" is not an
/// error and a caller that tests the status instead of the output will read a
/// miss as a hit at address 0.
fn mem_search(vm: &mut Vm) -> u32 {
    let (region, region_len) = (arg(vm, 0), arg(vm, 1));
    let (needle, needle_len) = (arg(vm, 2), arg(vm, 3));
    let out = arg(vm, 4);
    if bad_address(region, region_len)
        || bad_address(needle, needle_len)
        || bad_word_address(out, 4)
    {
        return STATUS_INVALID_PARAMETER;
    }
    let mut found = 0u32;
    if region_len != 0 && needle_len != 0 && region_len >= needle_len {
        let hay = vm.read(region, region_len as usize);
        let pin = vm.read(needle, needle_len as usize);
        if let Some(i) = hay.windows(pin.len()).position(|w| w == pin.as_slice()) {
            found = region.wrapping_add(i as u32);
        }
    }
    set_word(vm, out, found);
    STATUS_OK
}

/// `UINT32 TRAP_Memset(UINT8 *dst, UINT8 fillvalue, UINT32 len)`
///
/// The fill byte is argument 1 and the length argument 2 — note the fill
/// occupies a whole word and only its low byte is used.
fn memset(vm: &mut Vm) -> u32 {
    let (dst, fill, len) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    if bad_address(dst, len) {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_OK;
    }
    let bytes = vec![(fill & 0xFF) as u8; len as usize];
    vm.write(dst, &bytes);
    STATUS_OK
}

/// `UINT32 TRAP_Aes(UINT8 *dst, UINT8 *src, UINT32 len, UINT8 *key,
/// UINT32 opOrKeyID)` — AES-128 in **ECB**, a block at a time.
///
/// # Three modes, and the third is the interesting one
///
/// * `0xFFF10000` encrypt with the 16 bytes at `key`.
/// * `0xFFF10001` decrypt with the 16 bytes at `key`.
/// * `0xFFF10002` decrypt with the AACS **media key**, ignoring `key`
///   entirely. This is the handshake between the two protections: BD+ content
///   code proves the player got through AACS by asking it to use a key BD+
///   never sees.
/// * anything `<= 6` selects one of the **player's own AES keys**, and then
///   the bytes at `key` are not a key but an *encrypted* key: they are
///   decrypted with the player key first, and the result decrypts the data.
///   Two AES operations, and the licensed input is what makes the first one
///   possible.
///
/// # The event gate
///
/// libbdplus refuses this trap outright unless the VM's current event is
/// `0x0000`, `0x0010` or `0x0110`, and it returns [`STATUS_INTERNAL_ERROR`] --
/// the one status that does NOT charge the watchdog. So a refusal here is
/// free, which is itself a signal content code can read.
fn aes(vm: &mut Vm, env: Env<'_>) -> Performed {
    let (dst, src, len, key, op) = (arg(vm, 0), arg(vm, 1), arg(vm, 2), arg(vm, 3), arg(vm, 4));

    if !matches!(vm.event_current, 0x0000 | 0x0010 | 0x0110) {
        return Performed::Handled(STATUS_INTERNAL_ERROR);
    }
    // Checked: a wrapped span would pass the bounds test and then loop `len`
    // times past it.
    let Some(span) = len.checked_mul(AES_BLOCK as u32) else {
        return Performed::Handled(STATUS_INVALID_PARAMETER);
    };
    if bad_address(dst, span)
        || bad_address(src, span)
        || bad_address(key, AES_BLOCK as u32)
        // Overlap is refused unless the ranges are IDENTICAL -- decrypting in
        // place is legitimate and common.
        || (dst.wrapping_add(span) > src && dst < src.wrapping_add(span) && dst != src)
    {
        return Performed::Handled(STATUS_INVALID_PARAMETER);
    }
    if op > AES_DECRYPT_MEDIA_KEY || (op < AES_ENCRYPT && op > 6) {
        return Performed::Handled(STATUS_INVALID_PARAMETER);
    }

    // Which key, and which direction.
    let given: [u8; AES_BLOCK] = vm.read(key, AES_BLOCK).try_into().expect("16 bytes");
    let (effective, encrypt) = match op {
        AES_ENCRYPT => (given, true),
        AES_DECRYPT => (given, false),
        AES_DECRYPT_MEDIA_KEY => match env.media_key {
            Some(mk) => (*mk, false),
            // Named, not silently wrong: decrypting with the wrong key would
            // produce a plausible pile of noise and no complaint.
            None => {
                return Performed::Unimplemented {
                    trap: 0x110,
                    name: "TRAP_Aes with the AACS media key (none was supplied)",
                }
            }
        },
        player_key => {
            let Some(image) = env.player else {
                return Performed::Unimplemented {
                    trap: 0x110,
                    name: "TRAP_Aes with a player key (no player image was supplied)",
                };
            };
            let Some(pk) = image.aes_keys.get(player_key as usize) else {
                return Performed::Handled(STATUS_INVALID_PARAMETER);
            };
            // The bytes at `key` are an ENCRYPTED key: unwrap it with the
            // player's key, and the result is what decrypts the data.
            let mut unwrapped = aes::cipher::generic_array::GenericArray::from(given);
            aes::Aes128::new_from_slice(pk)
                .expect("16 bytes")
                .decrypt_block(&mut unwrapped);
            (unwrapped.into(), false)
        }
    };

    let cipher = aes::Aes128::new_from_slice(&effective).expect("16 bytes");
    for i in 0..len {
        let at_src = src + i * AES_BLOCK as u32;
        let at_dst = dst + i * AES_BLOCK as u32;
        let block: [u8; AES_BLOCK] = vm.read(at_src, AES_BLOCK).try_into().expect("16 bytes");
        let mut block = aes::cipher::generic_array::GenericArray::from(block);
        if encrypt {
            cipher.encrypt_block(&mut block);
        } else {
            cipher.decrypt_block(&mut block);
        }
        vm.write(at_dst, &block);
    }
    Performed::Handled(STATUS_OK)
}

// ---------------------------------------------------------------------------
// The crypto traps (0x120, 0x130, 0x140)
// ---------------------------------------------------------------------------

/// `UINT32 TRAP_PrivateKey(UINT32 keyID, UINT8 *dst, UINT8 *src, UINT32
/// srcLen, UINT32 controlWord)`
///
/// ECDSA-signs SHA-1 over `"BDSVM_PK" || controlWord || srcLen || src` with
/// the licensed player's key `keyID`, and writes the 40-byte `r || s` to
/// `dst`. Transcribed from `trap.c`'s `TRAP_PrivateKey` — which, whatever the
/// SPEC paragraph above it says about control-word bits 28–31 (media ID, PC,
/// code hashing), does none of that: the reference's message is exactly these
/// three fields and the payload, and the bits ride along unread.
///
/// One deliberate deviation, documented where the reference is silent: the
/// per-message secret `k`. libgcrypt draws it randomly; a random `k` makes
/// every run differ, which is poison for verification, so the port derives
/// it deterministically from the message and the key (`SHA-1(message ||
/// d)`). Any valid `k` produces a signature that verifies against the
/// player's public key — that round-trip, not the `k`, is the contract.
fn private_key(vm: &mut Vm, env: Env<'_>) -> u32 {
    let (key_id, dst, src, src_len, control_word) =
        (arg(vm, 0), arg(vm, 1), arg(vm, 2), arg(vm, 3), arg(vm, 4));

    // The same event gate as TRAP_Aes: refused outside events 0x0000,
    // 0x0010, 0x0110, and the refusal is the free INTERNAL_ERROR.
    if !matches!(vm.event_current, 0x0000 | 0x0010 | 0x0110) {
        return STATUS_INTERNAL_ERROR;
    }
    // The address checks, in the reference's order — including its odd
    // asymmetry: `dst < src` is refused outright.
    if bad_address(dst, 40) || bad_address(src, src_len) || dst < src {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(image) = env.player else {
        // The reference's "ECDSA keys not loaded" — the player image is
        // where they live.
        return STATUS_INVALID_PARAMETER;
    };
    // `keyID > 1` is refused by the reference; an image without a key for
    // the requested id is refused by the same status here.
    let Some((d_hex, _, _)) = image
        .ecdsa_keys
        .get(key_id as usize)
        .filter(|_| key_id <= 1)
    else {
        return STATUS_INVALID_PARAMETER;
    };

    // The message: an 8-byte literal tag, then controlWord, then srcLen,
    // then the payload — all words big-endian (the reference's STORE4).
    let mut message = Vec::with_capacity(16 + src_len as usize);
    message.extend_from_slice(b"BDSVM_PK");
    message.extend_from_slice(&control_word.to_be_bytes());
    message.extend_from_slice(&src_len.to_be_bytes());
    message.extend_from_slice(&vm.read(src, src_len as usize));

    let d = num_bigint::BigInt::parse_bytes(d_hex.as_bytes(), 16).expect("40 hex digits");
    let curve = ldb_ec::Curve::bdplus();
    // Deterministic k, derived from what is being signed (see above).
    let mut k_seed = crate::sha1::sha1(&message).to_vec();
    k_seed.extend_from_slice(d_hex.as_bytes());
    let k = ldb_ec::be(&crate::sha1::sha1(&k_seed));
    let Some((r, s)) = curve.sign_sha1(&message, &d, &k) else {
        // Degenerate signature — the reference's sign failure path is also
        // INVALID_PARAMETER (its `result` initial value).
        return STATUS_INVALID_PARAMETER;
    };
    let Some(sig) = ldb_ec::sig_to_bytes(&r, &s) else {
        return STATUS_INTERNAL_ERROR;
    };
    vm.write(dst, &sig);
    STATUS_OK
}

/// `UINT32 TRAP_Random(UINT8 *dst, UINT32 len)` — fill `len` bytes from the
/// operating system's random source. The reference calls gcry's
/// STRONG_RANDOM; nothing in BD+ depends on the bytes being reproducible.
fn random(vm: &mut Vm) -> u32 {
    let (dst, len) = (arg(vm, 0), arg(vm, 1));
    if bad_address(dst, len) {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_OK;
    }
    let mut bytes = vec![0u8; len as usize];
    let fill = std::fs::File::open("/dev/urandom").and_then(|mut f| {
        use std::io::Read;
        f.read_exact(&mut bytes)
    });
    if fill.is_err() {
        // No random source is a broken machine, not a bad parameter.
        return STATUS_INTERNAL_ERROR;
    }
    vm.write(dst, &bytes);
    STATUS_OK
}

/// The `op` constants of `TRAP_Sha` (`bdsvm/trap.h`).
const SHA_UPDATE: u32 = 0x0000_0000;
const SHA_INIT: u32 = 0x0000_0001;
const SHA_FINAL: u32 = 0x0000_0002;
const SHA_BLOCK: u32 = 0x0000_0003;

/// `UINT32 TRAP_Sha(UINT8 *dst, UINT8 *src, UINT32 len, UINT32 op)`
///
/// A streaming SHA-1 whose *context lives at `dst`* — well, mostly: the
/// reference keeps the real context host-side, keyed by `dst`, and writes a
/// "reference view" of it into VM memory so a snapshot of the machine looks
/// like the context. The view is the 20-byte state, then the buffered input
/// bytes from offset 20, then the byte count at offset 340 and the bit count
/// at 348..350 (three bytes, big-endian, low three bytes only).
///
/// The context key is the `dst` ADDRESS, so INIT at one address, UPDATE at
/// another is two unrelated hashes that happen to share a buffer.
fn sha(vm: &mut Vm) -> u32 {
    let (dst, src, len, op) = (arg(vm, 0), arg(vm, 1), arg(vm, 2), arg(vm, 3));

    // The reference's check, with `dst + 0x200` compared the way C compares
    // it: wrapping. VALIDATE_ADDRESS_ALIGN(dst, 0x200) is "512 bytes fit and
    // dst is word-aligned".
    if bad_address(src, len)
        || bad_address(dst, 0x200)
        || (dst & 3) != 0
        || (dst.wrapping_add(0x200) > src && dst < src.wrapping_add(len))
    {
        return STATUS_INVALID_PARAMETER;
    }

    match op {
        SHA_INIT => {
            // "352, according to jumper snapshots" — the context area the
            // reference zeroes.
            let input = (len != 0).then(|| vm.read(src, len as usize));
            vm.write(dst, &[0u8; 352]);
            let mut ctx = crate::sha1::Sha1::new();
            let view = input.as_deref().map(|data| {
                ctx.update(data);
                sha_view_writes(&ctx)
            });
            if let Some(writes) = view {
                for (offset, bytes) in writes {
                    vm.write(dst + offset, &bytes);
                }
            }
            vm.sha_contexts.insert(dst, ctx);
        }
        SHA_UPDATE => {
            let input = (len != 0).then(|| vm.read(src, len as usize));
            let view = vm.sha_contexts.get_mut(&dst).map(|ctx| {
                if let Some(data) = &input {
                    ctx.update(data);
                }
                sha_view_writes(ctx)
            });
            if let Some(writes) = view {
                for (offset, bytes) in writes {
                    vm.write(dst + offset, &bytes);
                }
            }
        }
        SHA_FINAL => {
            let input = (len != 0).then(|| vm.read(src, len as usize));
            if let Some(mut ctx) = vm.sha_contexts.remove(&dst) {
                if let Some(data) = &input {
                    ctx.update(data);
                }
                vm.write(dst, &ctx.finalize());
            }
        }
        SHA_BLOCK => {
            let data = vm.read(src, len as usize);
            vm.write(dst, &crate::sha1::sha1(&data));
        }
        _ => return STATUS_INVALID_PARAMETER,
    }
    STATUS_OK
}

/// The "reference view" an UPDATE writes, as `(offset, bytes)` pairs: state,
/// buffered bytes, byte count at 340, low three bytes of the bit count at
/// 348. Computed BEFORE any VM write so the context borrow is gone.
fn sha_view_writes(ctx: &crate::sha1::Sha1) -> Vec<(u32, Vec<u8>)> {
    let total = ctx.total_len();
    let bits = total.wrapping_mul(8);
    vec![
        (0, ctx.state_be().to_vec()),
        (20, ctx.buffered_bytes().to_vec()),
        (340, vec![(total & 0xFF) as u8]),
        (348, vec![(bits & 0xFF) as u8, ((bits >> 8) & 0xFF) as u8]),
    ]
}

// ---------------------------------------------------------------------------
// The slot traps (0x410, 0x420, 0x430)
// ---------------------------------------------------------------------------

/// `UINT32 TRAP_SlotAttach(UINT32 slot, UINT32 codeLen)`
///
/// Content code proves it is the code the slot was created for: the machine
/// hashes WHERE it is (the trap's own PC, the instruction filter, the 16
/// bytes at the code entry, and `codeLen` words of code following the trap)
/// and the double-SHA-1 must equal the slot's authorisation hash. Success
/// attaches the slot; failure attaches slot 0 — which is why a mismatched
/// caller finds its own slot state unreadable.
///
/// The return value is the slot number, not a status.
fn slot_attach(vm: &mut Vm, env: Env<'_>) -> u32 {
    // The reference resets the attachment status BEFORE validating — a
    // rejected attach also unhooks whatever was attached.
    vm.slots.reset_status();

    let (slot, code_len) = (arg(vm, 0), arg(vm, 1));
    let pc = vm.pc.wrapping_sub(4);
    let filter = vm.instruction_filter;

    if bad_word_address(pc, code_len.saturating_mul(4)) {
        return STATUS_INVALID_PARAMETER;
    }
    if slot == crate::slot::SLOT_WILDCARD {
        let volume_id: &[u8] = env.volume_id.unwrap_or(&[]);
        return vm.slots.allocate(volume_id);
    }
    if slot as usize >= crate::slot::NUM_SLOTS {
        return STATUS_INVALID_PARAMETER;
    }

    // The identity hash: PC, the instruction filter, 16 bytes at the code
    // entry, and the codeLen words of code that follow this trap. SHA-1,
    // then SHA-1 again.
    let mut hashed = Vec::with_capacity(24 + code_len as usize * 4);
    hashed.extend_from_slice(&pc.to_be_bytes());
    hashed.extend_from_slice(&filter.to_be_bytes());
    hashed.extend_from_slice(&vm.read(vm.code_start, 16));
    hashed.extend_from_slice(&vm.read(pc, code_len as usize * 4));
    let digest = crate::sha1::sha1(&crate::sha1::sha1(&hashed));
    if vm.slots.authenticate(slot, &digest) {
        STATUS_OK
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// `UINT32 TRAP_SlotRead(UINT8 *dst, UINT32 slot)`
///
/// Slot `0xFFFFFFFF` reads the 12-byte attachment status instead of a slot;
/// an unattached slot is readable but arrives with its authorisation hash
/// zeroed — the hash belongs to the code that created it.
fn slot_read(vm: &mut Vm) -> u32 {
    let (dst, slot) = (arg(vm, 0), arg(vm, 1));
    let len = if slot == crate::slot::SLOT_WILDCARD {
        12
    } else {
        crate::slot::SLOT_SIZE as u32
    };
    if bad_address(dst, len) {
        return STATUS_INVALID_PARAMETER;
    }
    if slot == crate::slot::SLOT_WILDCARD {
        vm.write(dst, &vm.slots.attach_status());
        return STATUS_OK;
    }
    if slot as usize >= crate::slot::NUM_SLOTS {
        return STATUS_INVALID_PARAMETER;
    }
    vm.write(dst, &vm.slots.get(slot).expect("checked above"));
    STATUS_OK
}

/// `UINT32 TRAP_SlotWrite(UINT8 *newContents)`
///
/// A whole slot written to the ATTACHED slot, sequence counter incremented
/// by the store. Writing while nothing is attached lands in slot 0 — the
/// reference does exactly that, and the sequence counter is what tells the
/// difference later.
fn slot_write(vm: &mut Vm) -> u32 {
    let src = arg(vm, 0);
    if bad_address(src, crate::slot::SLOT_SIZE as u32) {
        return STATUS_INVALID_PARAMETER;
    }
    let contents: [u8; crate::slot::SLOT_SIZE] = vm
        .read(src, crate::slot::SLOT_SIZE as u32 as usize)
        .try_into()
        .expect("256 bytes");
    vm.slots.write(&contents);
    STATUS_OK
}

// ---------------------------------------------------------------------------
// The player-image and disc traps (0x510..0x550)
// ---------------------------------------------------------------------------

/// The events that GATE the disc traps, in both directions: `0x510`
/// ApplicationLayer is refused DURING them, `0x540` LoadContentCode is
/// refused OUTSIDE them, and `0x550` MediaCheck runs only in `0x0000`. The
/// reference's own list (`vm->event_current`), three values.
const LOADING_EVENTS: [u32; 3] = [0x0000, 0x0010, 0x0110];

/// `TRAP_DiscoveryRAM`'s cap (`len > this` is NOT_SUPPORTED).
const DISCOVERY_RAM_MAX: u32 = 0x10_0000;
/// The real (player) address space ends here; a DiscoveryRAM `src` past it
/// is refused, and only an unmapped address BELOW it is silently tolerated.
const REAL_SPACE: u32 = 0x40_0000;
/// Real addresses in this band read back XORed with
/// `(3·address² + 1) & 0xFF` — the image's own obfuscation, byte by byte.
const XOR_BAND: std::ops::RangeInclusive<u32> = 0x25_0000..=0x28_FFFF;
/// A MediaCheck name is at most 1 KiB, and at most 2 MiB is hashed per call.
const MEDIA_NAME_MAX: u32 = 0x400;
const MEDIA_HASH_MAX: u32 = 0x20_0000;
/// MediaCheck hashes 512-byte blocks; `TRAP_LoadContentCode` skips the SVM
/// header and seeks in 2 MiB sections.
const SHA_BLOCK_SIZE: u32 = 0x200;
const SVM_HEADER_SIZE: u64 = 0x18;
const SVM_SECTION: u64 = 0x20_0000;

/// The register bank a `memory.map` entry names, as a slice of words.
///
/// The reference maps the banks with `bdplus_mmap(MMAP_ID_PSR/GPR, mem)`;
/// its `_load_ram` tags BOTH entries `MEM_TYPE_PSR` (a typo that survives
/// upstream), so a GPR-mapped address read through DiscoveryRAM dereferences
/// the PSR-sized mapping. Here the bank follows the entry's NAME instead —
/// the only reading that makes both mappings behave.
fn bank_of(image: &PlayerImage, address: u32, vm: &Vm) -> Option<u8> {
    for r in &image.regions {
        if !r.live_registers {
            continue;
        }
        let (words, values): (u64, &[u32]) = if r.source == "GPR" {
            (crate::dlx::GPR_COUNT as u64, &vm.gpr)
        } else {
            (crate::dlx::PSR_COUNT as u64, &vm.psr)
        };
        let end = r.start as u64 + words * 4;
        if (address as u64) >= r.start as u64 && (address as u64) < end {
            let off = address as usize - r.start as usize;
            // Register files are read a BYTE at a time, big-endian within
            // the word — the reference's `val.u8[(a & 3) ^ 3]` on a BE load.
            let word = values[off / 4];
            return Some((word >> (8 * (3 - (off % 4)))) as u8);
        }
    }
    None
}

/// One byte of the player's REAL memory: the image's file regions first
/// (in `memory.map` order, first hit wins, so the fill region at 0 shadows
/// nothing that matters), then the register banks. `None` is unmapped —
/// which the reference answers with 0x00 past `REAL_SPACE` and silence
/// below it.
fn real_read_byte(image: &PlayerImage, vm: &Vm, address: u32) -> Option<u8> {
    for r in &image.regions {
        if r.live_registers {
            continue;
        }
        let end = r.start as u64 + r.bytes.len() as u64;
        if (address as u64) >= r.start as u64 && (address as u64) < end {
            return Some(r.bytes[address as usize - r.start as usize]);
        }
    }
    bank_of(image, address, vm)
}

/// The reference stores real addresses as `uint32_t` and overflows them in
/// `3 * address * address`: u32 wrapping, faithfully.
fn band_xor(address: u32, byte: u8) -> u8 {
    byte ^ ((3u32
        .wrapping_mul(address)
        .wrapping_mul(address)
        .wrapping_add(1)) as u8)
}

/// `UINT32 TRAP_ApplicationLayer(UINT32 dev, UINT32 opID, UINT8 *buf)`
///
/// The content code's only window onto the running application: PSRs
/// 102..104 (`PSR_BDPLUS_TO_APPL_DATA`, `PSR_APPL_TO_BDPLUS_DATA`,
/// `PSR_BDPLUS_SHARED_DATA`). `opID` 0 receives (PSR → buf), 1 sends
/// (buf → PSR). Without player registers the reference WARNS and returns
/// OK — its reads and writes become no-ops — which is transcribed here as
/// a no-op rather than an error: content code is not required to care.
fn application_layer(vm: &mut Vm, env: &Env) -> u32 {
    // The interface's gate comes FIRST: refused DURING the loading events,
    // the mirror image of `TRAP_LoadContentCode`'s.
    if LOADING_EVENTS.contains(&vm.event_current) {
        return STATUS_INTERNAL_ERROR;
    }
    let (dev, op_id, buf) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    // interface.c 0x510: the interface's own VALIDATE_ADDRESS_ALIGN(buf,4)
    // runs before TRAP_ApplicationLayer.
    if bad_word_address(buf, 4) {
        return STATUS_INVALID_PARAMETER;
    }
    if dev >= 3 || op_id > 1 || (dev == 1 && op_id == 1) {
        return STATUS_INVALID_PARAMETER;
    }
    if env.player.is_none() {
        // The reference's "player registers not available": a no-op that
        // still succeeds.
        return STATUS_OK;
    }
    let reg = (102 + dev) as usize;
    if op_id == 0 {
        let val = vm.psr[reg].to_be_bytes();
        vm.write(buf, &val);
    }
    if op_id == 1 {
        vm.psr[reg] = u32::from_be_bytes(vm.read(buf, 4).try_into().expect("4 bytes"));
    }
    STATUS_OK
}

/// Seconds-since-epoch as a UTC civil date — the reference's `localtime`
/// fields, zone discarded. Howard Hinnant's days-from-civil arithmetic.
#[allow(clippy::many_single_char_names)]
fn civil_utc(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // 1970-01-01 was a Thursday; March is month 0 of the day-count.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m - 1, d, hour, min, sec)
}

/// `UINT32 TRAP_DeviceDiscovery(UINT32 dev, UINT32 qID, UINT8 *buf, UINT32 *len)`
///
/// The device-discovery blobs the licensed player ships (`device_discovery_
/// 1..5.bin`), plus one answer the player builds live: device 1, question 3
/// returns the disc's volume ID at offset 24 and the current local time at
/// offsets 0..8 — the only BD+ answer that is knowingly non-deterministic,
/// which is why the reference's own test rig special-cases it as a separate
/// trap (0x521).
fn device_discovery(vm: &mut Vm, env: &Env) -> u32 {
    let Some(image) = env.player else {
        return STATUS_INVALID_PARAMETER;
    };
    // `*len` is read from memory and written back on success.
    let len_ptr = arg(vm, 3);
    let mut want = u32::from_be_bytes(vm.read(len_ptr, 4).try_into().expect("4 bytes"));
    let (dev, q_id) = (arg(vm, 0), arg(vm, 1));
    let dst = arg(vm, 2);
    // interface.c 0x520: both pointers are validated before TRAP_Discovery.
    if bad_word_address(len_ptr, 4) || bad_word_address(dst, want) {
        return STATUS_INVALID_PARAMETER;
    }
    // trap.c prologue: dev 2 with a qID outside 0..2 is NOT_SUPPORTED.
    if dev == 2 && !matches!(q_id, 0..=2) {
        return STATUS_NOT_SUPPORTED;
    }
    if want == 0 || !matches!(dev, 1 | 2) || (dev == 1 && !matches!(q_id, 1..=3)) {
        return STATUS_INVALID_PARAMETER;
    }
    // trap.c dev2 case 2 is the inner INVALID_PARAMETER (the NOT_SUPPORTED
    // line above it is commented out in the reference).
    if dev == 2 && q_id == 2 {
        return STATUS_INVALID_PARAMETER;
    }

    // dev 1 questions 1..3 answer with discovery blobs 1..3, dev 2 questions
    // 0..1 with blobs 4..5 (the reference's `config->dev[0..5]`).
    let blob_index = match (dev, q_id) {
        (1, q) => (q - 1) as usize,
        (2, q) => (q + 3) as usize,
        _ => unreachable!("dev and qID validated above"),
    };
    let Some(blob) = image.device_discovery.get(blob_index) else {
        // An image without that blob is the reference's "data not loaded".
        return STATUS_INVALID_PARAMETER;
    };
    if dev == 1 {
        if want < blob.len() as u32 {
            return STATUS_INVALID_PARAMETER;
        }
        vm.write(dst, blob);
        want = blob.len() as u32;
    } else {
        // Dev 2 copies WITHOUT checking *len and leaves it alone — the
        // reference's own code, comments included.
        vm.write(dst, blob);
    }

    if dev == 1 && q_id == 3 {
        // Blob 3 carries the volume ID at offset 24 and the current time in
        // its first eight bytes. `localtime` in the reference; the year is
        // stored big-endian, the milliseconds are `tv_usec / 10` truncated
        // into one byte.
        if let Some(vid) = env.volume_id {
            let mut v = [0u8; 16];
            for (i, b) in vid.iter().take(16).enumerate() {
                v[i] = *b;
            }
            vm.write(dst.wrapping_add(24), &v);
        }
        // The reference reads `localtime`/`gettimeofday`; this crate forbids
        // unsafe, and a content code that depended on the time ZONE could
        // only ever depend on it being plausible. UTC it is.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let (year, month, day, hour, min, sec) = civil_utc(now.as_secs());
        let ms = (now.subsec_micros() as u8) / 10;
        vm.write(
            dst,
            &[
                (year >> 8) as u8,
                (year & 0xFF) as u8,
                month as u8,
                day as u8,
                hour as u8,
                min as u8,
                sec as u8,
                ms,
            ],
        );
    }

    vm.write(len_ptr, &want.to_be_bytes());
    STATUS_OK
}

/// `UINT32 TRAP_DiscoveryRAM(UINT32 src, UINT32 dst, UINT32 len)`
///
/// Copies the PLAYER's real memory — the image's mapped regions and the
/// live register banks — into the VM's address space. `src` is real
/// (0..0x400000), `dst` is VM; bytes in the 0x250000-0x28FFFF band come
/// back XORed with `(3·address² + 1) & 0xFF`. An unmapped address past the
/// real space reads 0x00; below it the reference writes nothing, and so
/// shall we.
fn discovery_ram(vm: &mut Vm, env: &Env) -> u32 {
    let Some(image) = env.player else {
        return STATUS_INVALID_PARAMETER;
    };
    let (src, dst, len) = (arg(vm, 0), arg(vm, 1), arg(vm, 2));
    if len > DISCOVERY_RAM_MAX {
        return STATUS_NOT_SUPPORTED;
    }
    if bad_address(dst, len) {
        return STATUS_INVALID_PARAMETER;
    }
    if len == 0 {
        return STATUS_OK;
    }
    let src64 = src as u64;
    let len64 = len as u64;
    if src64 + len64 - 1 < src64
        || src64 + len64 > 0x1_0000_0000
        || src >= REAL_SPACE
        || src.wrapping_add(len) >= REAL_SPACE
    {
        return STATUS_INVALID_PARAMETER;
    }

    for i in 0..len {
        let address = src.wrapping_add(i);
        let mut byte = match real_read_byte(image, vm, address) {
            Some(b) => b,
            // Unmapped: past the real space the reference stores 0x00;
            // below it, it writes NOTHING at all — the destination byte is
            // left as it was.
            None if address > REAL_SPACE => 0x00,
            None => continue,
        };
        if XOR_BAND.contains(&address) {
            byte = band_xor(address, byte);
        }
        vm.write(dst.wrapping_add(i), &[byte]);
    }
    STATUS_OK
}

/// `UINT32 TRAP_LoadContentCode(UINT8 *ContentCode, UINT32 block, UINT32
/// offset, UINT32 *len, UINT8 *dst)`
///
/// Loads the named content-code section from the disc:
/// `BDSVM/<name>.svm`, SVM header (0x18 bytes) skipped, then `block ·
/// 2 MiB` further, `*len` bytes into the VM. The reference notes the load
/// may deliberately straddle the end of the VM's memory — `vm.write`
/// wraps, so it does.
fn load_content_code(vm: &mut Vm, env: &Env) -> u32 {
    let name_at = arg(vm, 0);
    let section = arg(vm, 1);
    let _unknown = arg(vm, 2);
    let len_ptr = arg(vm, 3);
    let dst = arg(vm, 4);
    let want = u32::from_be_bytes(vm.read(len_ptr, 4).try_into().expect("4 bytes"));

    if !LOADING_EVENTS.contains(&vm.event_current) {
        return STATUS_INTERNAL_ERROR;
    }
    if bad_word_address(len_ptr, 4) || bad_address(name_at, 5) {
        return STATUS_INVALID_PARAMETER;
    }
    // `*len` is disc-supplied and the VM's `write` wraps, so the reference
    // permits any 32-bit length. The buffer here is host memory, not VM
    // memory: reserve at most one VM's worth and report the over-large request
    // rather than let a forged u32 ask for 4 GiB.
    if want as usize > MEMORY_SIZE {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(open) = env.files else {
        // No file source is exactly "the file could not be opened".
        return STATUS_INVALID_PARAMETER;
    };
    let name = vm.read_string(name_at, MEDIA_NAME_MAX as usize);
    let path = format!("BDSVM/{name}.svm");
    let mut buf = vec![0u8; want as usize];
    let offset = SVM_HEADER_SIZE + section as u64 * SVM_SECTION;
    match open(&path, offset, &mut buf) {
        Ok(n) if n == want as usize => {
            vm.write(dst, &buf);
            vm.write(len_ptr, &(n as u32).to_be_bytes());
            STATUS_OK
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

/// `UINT32 TRAP_MediaCheck(UINT8 *fileName, UINT32 nameLen, UINT32
/// offsetHigh, UINT32 offsetLow, UINT32 *len, UINT8 *dst)`
///
/// The content code checking its own input for tampering: read
/// `*len / 512` blocks of the named disc file from the given 64-bit offset,
/// SHA-1 each block into `dst`, and report back the hashed byte count. The
/// disc answers nothing else — a short file stops the hashing where it ends.
fn media_check(vm: &mut Vm, env: &Env) -> u32 {
    let name_at = arg(vm, 0);
    let name_len = arg(vm, 1);
    let offset_high = arg(vm, 2);
    let offset_low = arg(vm, 3);
    let len_ptr = arg(vm, 4);
    let dst = arg(vm, 5);
    let want = u32::from_be_bytes(vm.read(len_ptr, 4).try_into().expect("4 bytes"));

    if vm.event_current != 0x0000 {
        return STATUS_INTERNAL_ERROR;
    }
    if bad_address(len_ptr, 4) || (len_ptr & 3) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if want > MEDIA_HASH_MAX {
        return STATUS_NOT_SUPPORTED;
    }
    if (want & 0x1FF) != 0
        || bad_address(
            dst,
            crate::sha1::DIGEST_LEN as u32 * (want / SHA_BLOCK_SIZE),
        )
        || bad_address(name_at, name_len)
        || name_len == 0
        || name_len > MEDIA_NAME_MAX
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(open) = env.files else {
        return STATUS_INVALID_PARAMETER;
    };
    let name = vm.read_string(name_at, name_len as usize);
    let mut blocks = 0u32;
    let mut block = vec![0u8; SHA_BLOCK_SIZE as usize];
    for j in 0..want / SHA_BLOCK_SIZE {
        let at = (offset_high as u64) << 32 | offset_low as u64;
        let at = at + (j as u64) * SHA_BLOCK_SIZE as u64;
        match open(&name, at, &mut block) {
            Ok(n) if n == SHA_BLOCK_SIZE as usize => {
                vm.write(
                    dst.wrapping_add(j * crate::sha1::DIGEST_LEN as u32),
                    &crate::sha1::sha1(&block),
                );
                blocks += 1;
            }
            // A short read ends the hashing where the file ends -- the partial
            // result is reported, STATUS_OK. But a read that FAILS (the file
            // cannot be opened at all) is the reference's "failed to open":
            // the check cannot run, so it is INVALID, not a zero-block OK.
            Ok(_) => break,
            Err(_) => return STATUS_INVALID_PARAMETER,
        }
    }
    vm.write(len_ptr, &(blocks * SHA_BLOCK_SIZE).to_be_bytes());
    STATUS_OK
}
