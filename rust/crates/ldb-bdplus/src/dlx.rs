//! The **DLX security VM** a BD+ disc ships its own protection code for.
//!
//! # Provenance, and why it is a transcription
//!
//! Transcribed from **libbdplus** (`src/libbdplus/bdsvm/dlx.c` and
//! `dlx_internal.h`, VideoLAN, **LGPL-2.1-or-later**), which is the reference
//! implementation. Relicensed into this GPL-3.0-or-later work, which LGPL-2.1
//! §3 permits; credited here and in `docs/LICENSING.md`.
//!
//! It is a transcription for the reason recorded in `ldb-css`'s header: an
//! earlier version of THAT module was written from memory of "how the cipher
//! works", compiled, and was structurally wrong. A VM is worse ground for that
//! mistake than a cipher, because a wrong opcode does not fail — it runs, and
//! produces a conversion table that corrupts the video it was supposed to
//! repair.
//!
//! # What this is
//!
//! BD+ hands the player a program, not a key. The disc carries content code in
//! `/BDMV/AUXDATA/*.svm`; the player runs it on a virtual machine; the program
//! computes a **conversion table** of byte patches, and the player applies them
//! to the AACS-decrypted stream. Get it wrong and the picture is corrupt in a
//! way no key can fix — which is why a BD+ title needs this even when the AACS
//! ladder is perfect.
//!
//! The machine itself is a **DLX**: the teaching RISC from Hennessy and
//! Patterson, 32 registers, fixed 32-bit instructions, three formats.
//!
//! ```text
//!            31-26   25-21   20-16     15-11    10-6     5-0
//!  R-type      0x0     Rs1     Rs2        Rd  unused  opcode
//!  I-type   opcode     Rs1      Rd    |------immediate-----|
//!  J-type   opcode   |------------------value--------------|
//! ```
//!
//! Four things make it not a plain DLX, and each of them is a defence:
//!
//! * **`IF`, the instruction filter.** Every fetched word is XORed with a
//!   register the program itself sets (opcode `0x3A`). A disassembler that does
//!   not track it sees noise, and the value can change part-way through a
//!   function.
//! * **`WD`, the watchdog.** Every instruction costs, and the count is not
//!   uniform: a multiply costs 4, a divide 16, a load 4, a `TRAP` resets it.
//!   Run too long between traps and the machine BREAKs. An emulator that runs
//!   "as fast as it likes" diverges from a disc that measures itself.
//! * **A 4 MiB address space that WRAPS.** Every access is masked, so a wild
//!   pointer lands somewhere legal instead of faulting. There is no such thing
//!   as a segmentation fault here, which means there is no such thing as an
//!   obviously wrong address.
//! * **Traps.** The interesting work — SHA-1, AES, reading the disc, asking
//!   the player what it is — happens in trap calls, not in this instruction
//!   set. See `docs/BDPLUS.md`.
//!
//! # Fidelity
//!
//! Every arithmetic operation here is `wrapping_*` and every shift is masked to
//! five bits, because that is what the C does on `uint32_t` and the程序 relies
//! on it. Signed comparisons cast to `i32` exactly where the original does.
//! The watchdog decrements are copied per opcode rather than grouped, since
//! their *pattern* is what a self-timing program observes.

#![forbid(unsafe_code)]

/// The VM's whole address space: 4 MiB, and it wraps.
pub const MEMORY_SIZE: usize = 0x40_0000;

/// The player's register banks, in words — the reference's
/// `128 * sizeof(uint32_t)` and `4096 * sizeof(uint32_t)`.
pub const PSR_COUNT: usize = 128;
/// Player general-purpose registers, 4096 words (`MMAP_ID_GPR`).
pub const GPR_COUNT: usize = 4096;
/// Byte, halfword and word address masks. Note they mask ALIGNMENT as well as
/// range: a misaligned word access is silently rounded down, not faulted.
pub const ADDR_MASK1: u32 = 0x3F_FFFF;
/// Halfword access mask (alignment included).
pub const ADDR_MASK2: u32 = 0x3F_FFFE;
/// Word access mask (alignment included).
pub const ADDR_MASK4: u32 = 0x3F_FFFC;
/// Where content code is entered.
pub const START_ADDR: u32 = 0x1000;
/// What the watchdog is reset to after a trap, and after a break: 4000.
pub const WATCHDOG_RELOAD: i32 = 0xFA0;

/// Why [`Vm::run`] stopped.
///
/// An enum and not an `i32` return code: the C returns 0/1/2/-1/-2 and every
/// caller has to remember which is which. Here a caller that forgets a case
/// does not compile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// One instruction executed, and the caller asked for exactly one.
    Stepped,
    /// A `TRAP` instruction. The trap number is in [`Vm::trap`], and the
    /// machine is stopped BEFORE the trap's effect: running it is the caller's
    /// job, which is what keeps the instruction set free of the disc, the
    /// crypto and the player.
    Trap(u32),
    /// The watchdog reached zero. Not an error -- content code uses it.
    Break,
    /// An opcode this machine has no case for. The C returns -1 here and so
    /// does every disassembler that meets obfuscated code, so it is a normal
    /// outcome and carries the word that produced it.
    BadOpcode {
        /// Program counter of the offending instruction.
        pc: u32,
        /// The 6-bit opcode.
        opcode: u8,
        /// The whole fetched word, for the disassembler.
        word: u32,
    },
}

/// How far to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Exactly one instruction.
    One,
    /// Until the next trap or break.
    ToTrap,
}

/// The machine.
///
/// `Clone` on purpose: content code is explored by running it, and being able
/// to snapshot a VM and try two continuations is the difference between
/// understanding a program and watching it.
#[derive(Clone)]
pub struct Vm {
    /// 4 MiB, flat. Code and data share it.
    pub memory: Vec<u8>,
    /// R0 is hard-wired to zero and rewritten after every instruction; R31 is
    /// the link register that `JAL`/`JALR` write.
    pub registers: [u32; 32],
    /// Program counter, masked to the address space on every use.
    pub pc: u32,
    /// The instruction filter, XORed into every fetch.
    pub instruction_filter: u32,
    /// The watchdog. Signed, because instructions drive it negative.
    pub watchdog: i32,
    /// Where the first `set_pc` pointed -- the content code's entry point.
    ///
    /// Zero until claimed, which is the C's own sentinel: `if (!vm->code_start)
    /// vm->code_start = PC`. A conversion table's addresses are relative to it,
    /// so a later jump must not redefine it.
    pub code_start: u32,
    /// Set while the player is delivering an event, which changes what the
    /// watchdog does at a trap.
    pub event_processing: bool,
    /// Which event is being delivered. Some traps are refused outright unless
    /// it is one of a short list -- `TRAP_Aes` is, and its refusal is the one
    /// status that does not charge the watchdog.
    pub event_current: u32,
    /// The trap number of the last `TRAP` executed.
    pub trap: u32,
    /// Instructions retired.
    pub instructions: u64,
    /// Traps executed.
    pub traps: u64,
    /// Times the watchdog fired.
    pub breaks: u64,
    /// TRAP_Sha's streaming contexts, keyed by the trap's `dst` address.
    pub sha_contexts: std::collections::HashMap<u32, crate::sha1::Sha1>,
    /// The player's PSR bank — 128 words, the reference's `MMAP_ID_PSR`
    /// contribution. `TRAP_ApplicationLayer` reads and writes PSRs 102+dev.
    pub psr: [u32; PSR_COUNT],
    /// The player's GPR bank — 4096 words, the reference's `MMAP_ID_GPR`.
    pub gpr: [u32; GPR_COUNT],
    /// The persistent slot store the slot traps operate on.
    pub slots: crate::slot::SlotStore,
}

impl Default for Vm {
    fn default() -> Self {
        Vm::new()
    }
}

// Big-endian accessors. BD+ is big-endian throughout, including on the little-
// endian machines it has always actually run on.
fn fetch4(m: &[u8], at: u32) -> u32 {
    let i = (at & ADDR_MASK4) as usize;
    u32::from_be_bytes([m[i], m[i + 1], m[i + 2], m[i + 3]])
}
fn fetch2(m: &[u8], at: u32) -> u16 {
    let i = (at & ADDR_MASK2) as usize;
    u16::from_be_bytes([m[i], m[i + 1]])
}
fn store4(m: &mut [u8], at: u32, v: u32) {
    let i = (at & ADDR_MASK4) as usize;
    m[i..i + 4].copy_from_slice(&v.to_be_bytes());
}
fn store2(m: &mut [u8], at: u32, v: u16) {
    let i = (at & ADDR_MASK2) as usize;
    m[i..i + 2].copy_from_slice(&v.to_be_bytes());
}

impl Vm {
    /// A powered-on machine: 4 MiB of zeroes, all registers zero, watchdog
    /// zero (it reloads at the first trap), nothing attached.
    pub fn new() -> Vm {
        let mut vm = Vm {
            memory: vec![0; MEMORY_SIZE],
            registers: [0; 32],
            pc: 0,
            instruction_filter: 0,
            watchdog: 0,
            code_start: 0,
            event_processing: false,
            event_current: 0,
            trap: 0,
            instructions: 0,
            traps: 0,
            breaks: 0,
            // TRAP_Sha's streaming contexts, keyed by the trap's `dst` (the
            // reference keeps a list in its `sha_ctx_head`; same lifetime).
            sha_contexts: Default::default(),
            // The persistent slot store (the reference keeps it in its `app`
            // object, which has the VM's lifetime).
            slots: crate::slot::SlotStore::new(),
            // The player's register banks, which the player contributes to
            // BD+ the way the reference's `bdplus_mmap(MMAP_ID_PSR/GPR, mem)`
            // does: the traps that speak for the player read and write these,
            // and DiscoveryRAM exposes them at the addresses the image's
            // `memory.map` gives them. Sizes are the reference's own
            // (`128 * sizeof(uint32_t)` / `4096 * sizeof(uint32_t)`).
            psr: [0; PSR_COUNT],
            gpr: [0; GPR_COUNT],
        };
        // Through `set_pc`, so the entry point is claimed by the same rule that
        // claims it for content code loaded anywhere else.
        vm.set_pc(START_ADDR);
        vm
    }

    /// Set the program counter, remembering the FIRST one as the entry point.
    ///
    /// The "first one wins" rule is the C's and it is load-bearing: the entry
    /// point is what a conversion table's addresses are relative to, and a
    /// later jump must not redefine it.
    pub fn set_pc(&mut self, pc: u32) -> u32 {
        let old = self.pc;
        self.pc = pc;
        if self.code_start == 0 {
            self.code_start = pc;
        }
        old
    }

    /// Copy bytes into the address space, wrapping at the 4 MiB boundary.
    ///
    /// Wrapping rather than refusing, because that is what the machine does to
    /// every other access and a loader that behaved differently would be a
    /// second set of rules.
    pub fn write(&mut self, at: u32, bytes: &[u8]) {
        for (n, b) in bytes.iter().enumerate() {
            let i = ((at as usize + n) & ADDR_MASK1 as usize) % MEMORY_SIZE;
            self.memory[i] = *b;
        }
    }

    /// Read bytes out of the address space, wrapping the same way.
    pub fn read(&self, at: u32, len: usize) -> Vec<u8> {
        (0..len)
            .map(|n| self.memory[((at as usize + n) & ADDR_MASK1 as usize) % MEMORY_SIZE])
            .collect()
    }

    /// A NUL-terminated string from the VM's memory, capped at `max` bytes —
    /// the C traps read file names as C strings, and a content code that
    /// forgot the terminator must not make that the Rust process's problem.
    pub fn read_string(&self, at: u32, max: usize) -> String {
        let bytes = self.read(at, max);
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..len]).into_owned()
    }

    /// Run one instruction, or run until a trap or a break.
    pub fn run(&mut self, how: Step) -> Stop {
        self.trap = 0;
        loop {
            match self.step_once() {
                Stop::Stepped => {}
                other => return other,
            }
            // Checked after EVERY instruction, not once per run: content code
            // counts on breaking mid-sequence.
            if self.watchdog <= 0 {
                self.breaks += 1;
                if self.event_processing {
                    self.registers[28] = self.pc;
                }
                self.watchdog = WATCHDOG_RELOAD;
                return Stop::Break;
            }
            if how == Step::One {
                return Stop::Stepped;
            }
        }
    }

    /// Close a trap out, AFTER the caller has performed it.
    ///
    /// # Why the caller has to call this
    ///
    /// In the C the watchdog rule runs *after* `interface_trap` has returned,
    /// and that ordering matters because a trap may set the watchdog itself
    /// (`trap_Finished` does). Since [`Stop::Trap`] hands control back before
    /// the trap runs, applying the rule at that moment would apply it to the
    /// wrong value. So it is a separate call, named for the thing it completes
    /// -- and a caller that forgets it gets a machine whose watchdog never
    /// reloads, which shows up as a break storm rather than as silence.
    pub fn finish_trap(&mut self) {
        if self.watchdog <= 0 && !self.event_processing {
            self.watchdog = WATCHDOG_RELOAD;
        }
    }

    /// Fetch, decode and execute exactly one instruction.
    ///
    /// Returns [`Stop::Stepped`] for anything that simply completed; the
    /// watchdog is decremented but NOT tested here, because the C tests it
    /// once per loop iteration and a second test would break early.
    fn step_once(&mut self) -> Stop {
        self.pc &= ADDR_MASK4;
        let word = fetch4(&self.memory, self.pc) ^ self.instruction_filter;
        let at = self.pc;
        self.pc = (self.pc + 4) & ADDR_MASK4;
        self.instructions += 1;

        let opcode = (word >> 0x1A) as u8;
        // The three operand extractions, exactly as the C's macros write them.
        // The odd `>> 0x13 & 0x7C >> 2` shape is preserved rather than
        // simplified to `>> 21 & 0x1F`: they agree, and the day they did not
        // this would be the line to compare against the original.
        let d = (((word >> 0x13) & 0x7C) >> 2) as usize;
        let s1 = (((word >> 0x0E) & 0x7C) >> 2) as usize;
        let s2 = (((word >> 0x09) & 0x7C) >> 2) as usize;
        let ui = (word & 0xFFFF) as u16;
        let si = ui as i16;
        let uj = word & 0x3FF_FFFF;
        let sj = if word & 0x200_0000 != 0 {
            (word & 0x3FF_FFFF) | 0xFC00_0000
        } else {
            word & 0x3FF_FFFF
        };

        let r = &mut self.registers;
        // `si` widened the way each instruction wants it: sign-extended to 32
        // bits and then reinterpreted, which is what `R[s1] + S_Iimm` does in C
        // where S_Iimm is an int16_t promoted to int.
        let sx = si as i32 as u32;

        macro_rules! wd {
            ($n:expr) => {
                self.watchdog -= $n
            };
        }

        match opcode {
            // NOP. Six encodings, because five of them are what the top of the
            // opcode space decodes to and content code uses them as padding.
            0x00 | 0x3B..=0x3F => wd!(1),

            0x01 => {
                r[d] = r[s1].wrapping_add(r[s2]);
                wd!(1)
            } // ADD
            0x02 => {
                r[d] = r[s1].wrapping_sub(r[s2]);
                wd!(1)
            } // SUB
            0x03 => {
                r[d] = r[s1].wrapping_mul(r[s2]);
                wd!(4)
            } // MUL
            // Division by zero yields 0 and does not fault -- the C's choice,
            // and content code that divides by a value it computed relies on it.
            0x04 => {
                r[d] = if r[s2] != 0 {
                    ((r[s1] as i32).wrapping_div(r[s2] as i32)) as u32
                } else {
                    0
                };
                wd!(16)
            } // DIV
            0x05 => {
                r[d] = r[s1].checked_div(r[s2]).unwrap_or(0);
                wd!(16)
            } // DIVU
            0x06 => {
                r[d] = r[s1] << (r[s2] & 0x1F);
                wd!(1)
            } // SLL
            0x07 => {
                r[d] = r[s1] >> (r[s2] & 0x1F);
                wd!(1)
            } // SRL
            0x08 => {
                r[d] = ((r[s1] as i32) >> (r[s2] & 0x1F)) as u32;
                wd!(1)
            } // SRA
            0x09 => {
                r[d] = r[s1] & r[s2];
                wd!(1)
            } // AND
            0x0A => {
                r[d] = r[s1] | r[s2];
                wd!(1)
            } // OR
            0x0B => {
                r[d] = r[s1] ^ r[s2];
                wd!(1)
            } // XOR
            0x0C => {
                r[d] = u32::from(r[s1] == r[s2]);
                wd!(1)
            } // SEQ
            0x0D => {
                r[d] = u32::from(r[s1] != r[s2]);
                wd!(1)
            } // SNE
            0x0E => {
                r[d] = u32::from((r[s1] as i32) < (r[s2] as i32));
                wd!(1)
            } // SLT
            0x0F => {
                r[d] = u32::from(r[s1] < r[s2]);
                wd!(1)
            } // SBT (unsigned SLT)
            0x10 => {
                r[d] = u32::from((r[s1] as i32) > (r[s2] as i32));
                wd!(1)
            } // SGT
            0x11 => {
                r[d] = u32::from(r[s1] > r[s2]);
                wd!(1)
            } // SAT
            0x12 => {
                r[d] = u32::from((r[s1] as i32) <= (r[s2] as i32));
                wd!(1)
            } // SLE
            0x13 => {
                r[d] = u32::from(r[s1] <= r[s2]);
                wd!(1)
            } // SBE
            0x14 => {
                r[d] = u32::from((r[s1] as i32) >= (r[s2] as i32));
                wd!(1)
            } // SGE
            0x15 => {
                r[d] = u32::from(r[s1] >= r[s2]);
                wd!(1)
            } // SAE

            0x16 => {
                self.pc = r[s1] & ADDR_MASK4;
                wd!(2)
            } // JR
            // R31 already holds the address of the NEXT instruction, because
            // the PC was advanced before decoding. Same as the C.
            0x17 => {
                r[31] = self.pc;
                self.pc = r[s1] & ADDR_MASK4;
                wd!(3)
            } // JALR

            0x18 => {
                r[d] = r[s1].wrapping_add(sx);
                wd!(1)
            } // ADDIE
            0x19 => {
                r[d] = r[s1].wrapping_add(u32::from(ui));
                wd!(1)
            } // ADDI
            0x1A => {
                r[d] = r[s1].wrapping_sub(sx);
                wd!(1)
            } // SUBIE
            0x1B => {
                r[d] = r[s1].wrapping_sub(u32::from(ui));
                wd!(1)
            } // SUBI
            0x1C => {
                r[d] = r[s1] << (ui & 0x1F);
                wd!(1)
            } // SLLI
            0x1D => {
                r[d] = r[s1] >> (ui & 0x1F);
                wd!(1)
            } // SRLI
            0x1E => {
                r[d] = ((r[s1] as i32) >> (ui & 0x1F)) as u32;
                wd!(1)
            } // SRAI
            0x1F => {
                r[d] = r[s1] & u32::from(ui);
                wd!(1)
            } // ANDI
            0x20 => {
                r[d] = r[s1] | u32::from(ui);
                wd!(1)
            } // ORI
            0x21 => {
                r[d] = r[s1] ^ u32::from(ui);
                wd!(1)
            } // XORI
            0x22 => {
                r[d] = u32::from(r[s1] == sx);
                wd!(1)
            } // SEQI
            0x23 => {
                r[d] = u32::from(r[s1] != sx);
                wd!(1)
            } // SNEI
            0x24 => {
                r[d] = u32::from((r[s1] as i32) < i32::from(si));
                wd!(1)
            } // SLI
            0x25 => {
                r[d] = u32::from(r[s1] < u32::from(ui));
                wd!(1)
            } // SBI
            0x26 => {
                r[d] = u32::from((r[s1] as i32) > i32::from(si));
                wd!(1)
            } // SGI
            0x27 => {
                r[d] = u32::from(r[s1] > u32::from(ui));
                wd!(1)
            } // SAI
            0x28 => {
                r[d] = u32::from((r[s1] as i32) <= i32::from(si));
                wd!(1)
            } // SLEI
            0x29 => {
                r[d] = u32::from(r[s1] <= u32::from(ui));
                wd!(1)
            } // SBEI
            0x2A => {
                r[d] = u32::from((r[s1] as i32) >= i32::from(si));
                wd!(1)
            } // SGEI
            0x2B => {
                r[d] = u32::from(r[s1] >= u32::from(ui));
                wd!(1)
            } // SAEI

            0x2C => {
                self.pc = self.pc.wrapping_add(sj) & ADDR_MASK4;
                wd!(2)
            } // J
            0x2D => {
                r[31] = self.pc;
                self.pc = self.pc.wrapping_add(sj) & ADDR_MASK4;
                wd!(3)
            } // JAL
            0x2E => {
                if r[s1] == 0 {
                    self.pc = self.pc.wrapping_add(sx) & ADDR_MASK4;
                }
                wd!(2)
            } // BEQZ
            0x2F => {
                if r[s1] != 0 {
                    self.pc = self.pc.wrapping_add(sx) & ADDR_MASK4;
                }
                wd!(2)
            } // BNEZ

            0x30 => {
                r[d] = u32::from(ui) << 16;
                wd!(1)
            } // LHI
            // Loads and stores. Every one of them masks, so a wild address
            // lands somewhere legal -- see this module's header.
            0x31 => {
                let a = r[s1].wrapping_add(sx) & ADDR_MASK1;
                r[d] = self.memory[a as usize] as i8 as i32 as u32;
                wd!(4)
            } // LBE
            0x32 => {
                let a = r[s1].wrapping_add(sx) & ADDR_MASK1;
                r[d] = u32::from(self.memory[a as usize]);
                wd!(4)
            } // LB
            0x33 => {
                let a = r[s1].wrapping_add(sx);
                r[d] = fetch2(&self.memory, a) as i16 as i32 as u32;
                wd!(4)
            } // LWE
            0x34 => {
                let a = r[s1].wrapping_add(sx);
                r[d] = u32::from(fetch2(&self.memory, a));
                wd!(4)
            } // LW
            0x35 => {
                let a = r[s1].wrapping_add(sx);
                r[d] = fetch4(&self.memory, a);
                wd!(2)
            } // LDW
            0x36 => {
                let a = r[s1].wrapping_add(sx) & ADDR_MASK1;
                let v = (r[d] & 0xFF) as u8;
                self.memory[a as usize] = v;
                wd!(4)
            } // SB
            0x37 => {
                let a = r[s1].wrapping_add(sx);
                let v = r[d] as u16;
                store2(&mut self.memory, a, v);
                wd!(4)
            } // SW
            0x38 => {
                let a = r[s1].wrapping_add(sx);
                let v = r[d];
                store4(&mut self.memory, a, v);
                wd!(2)
            } // SDW

            0x39 => {
                // TRAP. The machine stops here and the CALLER performs the
                // trap: keeping the instruction set free of the disc, the
                // crypto and the player is what makes this file testable
                // without any of them.
                self.trap = uj;
                if self.event_processing {
                    self.watchdog = i32::MAX;
                }
                self.traps += 1;
                // The post-trap watchdog rule belongs to `finish_trap`, which
                // runs after the caller has performed the trap. See there.
                return Stop::Trap(uj);
            }

            0x3A => {
                self.instruction_filter = r[s1];
                wd!(6)
            } // INSTF

            other => {
                return Stop::BadOpcode {
                    pc: at,
                    opcode: other,
                    word,
                }
            }
        }

        // "According to DLX specifications, R0 is always 0, and read-only."
        // Enforced AFTER the instruction, so an instruction that writes R0 has
        // its result discarded rather than being rejected.
        self.registers[0] = 0;
        Stop::Stepped
    }
}
