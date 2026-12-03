//! One running evm1 program: Unicorn's ARM core plus the magic-branch ABI.

use ldb_scsi::{Drive, ScsiRequest, ScsiResult};
use unicorn_engine::{Arch, HookType, MemType, Mode, Prot, RegisterARM, Unicorn};

use crate::consts::*;
use crate::image::EvmImage;
use crate::services::{Declined, HostServices};
use crate::{CodegenError, Evm1Error};

/// The sixteen VM registers, in the order the context stores them at ctx+0x80.
const REG: [RegisterARM; 16] = [
    RegisterARM::R0,
    RegisterARM::R1,
    RegisterARM::R2,
    RegisterARM::R3,
    RegisterARM::R4,
    RegisterARM::R5,
    RegisterARM::R6,
    RegisterARM::R7,
    RegisterARM::R8,
    RegisterARM::R9,
    RegisterARM::R10,
    RegisterARM::R11,
    RegisterARM::R12,
    RegisterARM::SP,
    RegisterARM::LR,
    RegisterARM::PC,
];

/// What the Unicorn hooks hand back to the run loop.
#[derive(Default)]
struct Trap {
    magic_hit: Option<u64>,
    fault: Option<String>,
}

/// The parts of the 0x1F0-byte evm context that the host owns.
///
/// Field names carry their makemkvcon offsets so the mapping to
/// `makemkv/makemkvcon/decomp/func_0082f050.c` stays checkable.
#[derive(Default)]
pub struct HostState {
    /// ctx+0x40 / +0x48
    pub in_buf: Vec<u8>,
    /// ctx+0x50
    pub in_cursor: usize,
    /// ctx+0x28
    pub out_buf: Vec<u8>,
    /// ctx+0x30 (+0x38 is `out_buf.len()`)
    pub out_cap: usize,
    /// ctx+0x108, length at +0x118
    pub cdb: Vec<u8>,
    /// ctx+0x11C
    pub timeout_s: u32,
    /// ctx+0x120 / +0x128 (host -> drive)
    pub dma_out: (u32, u32),
    /// ctx+0x130 / +0x138 (drive -> host)
    pub dma_in: (u32, u32),
    /// ctx+0x140
    pub rsp_transferred: usize,
    /// ctx+0x144
    pub rsp_status: u8,
    /// ctx+0x148 (len) / +0x14C (data)
    pub sense: Vec<u8>,
}

/// A callback a record's program may make into another codegen context.
///
/// This is what host call [`HostCall::CodegenSub`] reaches. Modelled as a trait
/// object rather than a concrete type so `ldb-libredrive` can wire a record's VM
/// to the identification VM without this crate knowing about records.
///
/// # Why the drive is a parameter and not a field
///
/// A record's VM and the identification VM it calls back into both talk to the
/// SAME drive. Python gets this for free; Rust would need two simultaneous
/// `&mut` to one backend. Passing the drive DOWN through the call keeps the two
/// borrows sequential instead of aliasing -- the record VM is not touching the
/// drive at the moment it delegates -- so no `RefCell` and no runtime
/// borrow-panic is needed to express what is already true.
pub trait SubContext {
    /// Run the nested `codegen_get(ident, in_buf, out_cap)` against `drive` and
    /// return what it produced.
    fn get(
        &mut self,
        ident: u32,
        in_buf: &[u8],
        out_cap: usize,
        drive: &mut dyn Drive,
    ) -> Result<Vec<u8>, CodegenError>;
}

/// One booted record program: Unicorn's ARM core plus the magic-branch ABI.
pub struct EvmVM {
    /// The loaded image.
    pub image: EvmImage,
    /// The host-owned part of the context (buffers, CDB, DMA windows).
    pub host: HostState,
    /// What LOG_STR *wanted* to print.
    pub log_lines: Vec<String>,
    /// Every SCSI exchange the program made, in order — the record's wire trace.
    pub scsi_log: Vec<(ScsiRequest, ScsiResult)>,
    /// The run status: [`STATUS_START`] before a run, a `STATUS_*` value after.
    pub status: u32,
    pc: u64,
    // 'static: the two hooks below capture nothing, so the engine's callback
    // lifetime is genuinely 'static. Carrying a lifetime parameter here would
    // propagate through CodegenContext into every caller for no benefit.
    uc: Unicorn<'static, Trap>,
    /// `sdftool` leaves every optional callback slot NULL; enabling them is a
    /// deliberate deviation, so it is opt-in and never the default.
    pub callbacks_enabled: bool,
}

/// Everything the VM needs from its host, gathered so `run` can borrow it
/// mutably without fighting the borrow checker over `self`.
///
/// # Why four lifetimes and not one
///
/// A trait object's lifetime is INVARIANT under `&mut`, so a single `'h` would
/// force every field to come from the same scope: the drive from the caller, the
/// services from a local, and a sub-context from a local one frame deeper cannot
/// all be shortened to meet. One lifetime per field lets each keep its own,
/// which is what is actually true -- they are independent borrows that merely
/// travel together.
pub struct VmHost<'d, 's, 'u, 't> {
    /// The backend every SCSI host call reaches.
    pub drive: &'d mut dyn Drive,
    /// Callback slots 8..15.
    pub services: &'s mut dyn HostServices,
    /// The nested context host call `0x10` reaches, if any.
    pub sub_context: Option<&'u mut dyn SubContext>,
    /// Where the VM narrates itself, when a caller asked.
    pub trace: Option<&'t mut dyn FnMut(&str)>,
}

impl<'d, 's> VmHost<'d, 's, '_, '_> {
    /// The LibreDrive paths run with every optional callback slot NULL, so the
    /// caller supplies the services explicitly. Pass a `&mut NullHostServices`
    /// for that case -- making it an argument rather than a default keeps
    /// "which host is this?" visible at every call site, which matters because
    /// the two hosts (LibreDrive vs sdftool) give records different answers.
    pub fn new(drive: &'d mut dyn Drive, services: &'s mut dyn HostServices) -> Self {
        Self {
            drive,
            services,
            sub_context: None,
            trace: None,
        }
    }
    fn say(&mut self, msg: impl AsRef<str>) {
        if let Some(t) = self.trace.as_deref_mut() {
            t(msg.as_ref());
        }
    }
}

impl EvmVM {
    /// Map the image and the magic window, install the two hooks, and set the
    /// boot registers the original sets (`0x82EF30..0x82EF6A`). Does not run.
    pub fn new(image: EvmImage) -> Result<Self, Evm1Error> {
        let mut uc = Unicorn::new_with_data(
            Arch::ARM,
            Mode::THUMB | Mode::LITTLE_ENDIAN,
            Trap::default(),
        )
        .map_err(|e| Evm1Error::Unicorn(format!("open: {e:?}")))?;

        uc.mem_map(image.base.into(), image.mem_size.into(), Prot::ALL)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_map image: {e:?}")))?;
        uc.mem_write(image.base.into(), &image.body)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_write image: {e:?}")))?;

        // The magic window must be mapped or Unicorn faults before our hook ever
        // sees the branch. Contents are irrelevant: the hook stops the machine on
        // the first instruction fetched there.
        uc.mem_map(MAGIC_BASE, 0x10000, Prot::ALL)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_map magic: {e:?}")))?;
        let filler: Vec<u8> = [0x70u8, 0x47].repeat(0x8000); // `bx lr` filler
        uc.mem_write(MAGIC_BASE, &filler)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_write magic: {e:?}")))?;

        uc.add_code_hook(MAGIC_BASE, 0xFFFF_FFFF, |uc, address, _size| {
            uc.get_data_mut().magic_hit = Some(address);
            let _ = uc.emu_stop();
        })
        .map_err(|e| Evm1Error::Unicorn(format!("code hook: {e:?}")))?;

        uc.add_mem_hook(
            HookType::MEM_INVALID,
            0,
            u64::MAX,
            |uc, mtype: MemType, address, size, _value| {
                uc.get_data_mut().fault = Some(format!(
                    "bad memory access type={mtype:?} at 0x{address:x}+{size}"
                ));
                let _ = uc.emu_stop();
                false
            },
        )
        .map_err(|e| Evm1Error::Unicorn(format!("mem hook: {e:?}")))?;

        // Boot state, verbatim from makemkvcon 0x82EF30..0x82EF6A.
        let top = u64::from(image.base) + u64::from(image.mem_size);
        for r in REG {
            uc.reg_write(r, 0).ok();
        }
        uc.reg_write(RegisterARM::SP, top).ok();
        uc.reg_write(RegisterARM::R10, top - u64::from(STACK_HEADROOM))
            .ok();
        uc.reg_write(RegisterARM::LR, LR_INITIAL).ok();
        let pc = u64::from(image.entry & !1);

        Ok(Self {
            image,
            host: HostState::default(),
            log_lines: Vec::new(),
            scsi_log: Vec::new(),
            status: STATUS_START,
            pc,
            uc,
            callbacks_enabled: false,
        })
    }

    // -- register / memory helpers -----------------------------------------

    /// Read VM register `n` (0..=15, the context's order).
    pub fn r(&self, n: usize) -> u32 {
        self.uc.reg_read(REG[n]).unwrap_or(0) as u32
    }
    /// Write VM register `n`.
    pub fn setr(&mut self, n: usize, v: u32) {
        self.uc.reg_write(REG[n], u64::from(v)).ok();
    }
    /// The link register.
    pub fn lr(&self) -> u32 {
        self.uc.reg_read(RegisterARM::LR).unwrap_or(0) as u32
    }
    fn set_lr(&mut self, v: u32) {
        self.uc.reg_write(RegisterARM::LR, u64::from(v)).ok();
    }

    /// The bounds test every handler in `0x82F050` performs before touching VM
    /// memory: address at or above the base, and the whole span inside.
    fn in_ram(&self, addr: u32, length: usize) -> bool {
        if addr < self.image.base {
            return false;
        }
        if length as u64 > u64::from(self.image.mem_size) {
            return false;
        }
        u64::from(addr) + length as u64
            <= u64::from(self.image.base) + u64::from(self.image.mem_size)
    }

    /// Read VM memory, refusing any span outside the image's RAM.
    pub fn read(&self, addr: u32, length: usize) -> Result<Vec<u8>, Evm1Error> {
        if !self.in_ram(addr, length) {
            return Err(Evm1Error::Fault(format!(
                "read 0x{addr:x}+{length} outside VM RAM"
            )));
        }
        self.uc
            .mem_read_as_vec(addr.into(), length)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_read: {e:?}")))
    }

    /// Write VM memory, refusing any span outside the image's RAM.
    pub fn write(&mut self, addr: u32, data: &[u8]) -> Result<(), Evm1Error> {
        if !self.in_ram(addr, data.len()) {
            return Err(Evm1Error::Fault(format!(
                "write 0x{addr:x}+{} outside VM RAM",
                data.len()
            )));
        }
        self.uc
            .mem_write(addr.into(), data)
            .map_err(|e| Evm1Error::Unicorn(format!("mem_write: {e:?}")))
    }

    fn u32_at(&self, addr: u32) -> Result<u32, Evm1Error> {
        let b = self.read(addr, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn put32(&mut self, addr: u32, v: u32) -> Result<(), Evm1Error> {
        self.write(addr, &v.to_le_bytes())
    }

    // -- the run loop -------------------------------------------------------

    /// Execute until the program yields or dies. Returns the status word
    /// `arm_step` would have returned (`STATUS_HALT | code` on a clean yield).
    pub fn run(&mut self, host: &mut VmHost<'_, '_, '_, '_>) -> Result<u32, Evm1Error> {
        const MAX_MAGIC: usize = 2_000_000;
        self.uc.get_data_mut().fault = None;
        for _ in 0..MAX_MAGIC {
            self.uc.get_data_mut().magic_hit = None;
            let start = self.pc | 1;
            self.uc.emu_start(start, 0, 0, 0).map_err(|e| {
                let pc = self.uc.reg_read(RegisterARM::PC).unwrap_or(0);
                Evm1Error::Fault(format!("unicorn: {e:?} at pc=0x{pc:x}"))
            })?;
            if let Some(f) = self.uc.get_data_mut().fault.take() {
                return Err(Evm1Error::Fault(f));
            }
            let Some(hit) = self.uc.get_data().magic_hit else {
                let pc = self.uc.reg_read(RegisterARM::PC).unwrap_or(0);
                return Err(Evm1Error::Fault(format!(
                    "emulation stopped without a magic branch at pc=0x{pc:x}"
                )));
            };
            if let Some(status) = self.dispatch_magic(hit, host)? {
                self.status = status;
                return Ok(status);
            }
        }
        Err(Evm1Error::Fault(
            "magic-branch budget exhausted (runaway program?)".into(),
        ))
    }

    /// Handle a branch into the magic window.
    ///
    /// Returns `None` to keep running, or the terminal status word. In every
    /// path `PC <- LR`, matching the interpreter (`0x83430D` / `0x8334AB`).
    fn dispatch_magic(
        &mut self,
        target: u64,
        host: &mut VmHost<'_, '_, '_, '_>,
    ) -> Result<Option<u32>, Evm1Error> {
        let odd = target | 1; // the interpreter's view
        let idx = ((odd >> 1) & 0x7FFF) as u32;
        let ret_pc = u64::from(self.lr() & !1);

        if odd <= MAGIC_BUILTIN_TOP {
            // HALT sets `pc` itself, from LR *before* it stamps the marker;
            // re-deriving it here would resume at 0xFFFF1234 instead.
            let status = self.builtin(idx, host)?;
            if idx != Builtin::Halt as u32 {
                self.pc = ret_pc;
            }
            return Ok(status);
        }

        if u64::from(idx) >= HOSTCALL_IDX_BASE {
            let num = idx - HOSTCALL_IDX_BASE as u32;
            self.pc = ret_pc;
            let Some(call) = HostCall::from_num(num) else {
                // The dispatcher's `default:` -> stop.
                return Ok(Some(STATUS_HOSTCALL + num));
            };
            let handled = self.hostcall(call, host)?;
            return Ok(if handled {
                None
            } else {
                Some(STATUS_HOSTCALL + num)
            });
        }

        self.pc = ret_pc;
        Ok(Some(STATUS_BAD_MAGIC | idx))
    }

    // -- built-in ops (makemkvcon:0x832870) --------------------------------

    /// One built-in op. Public so the transcription tests can drive each case
    /// directly instead of shipping a whole evm1 image per assertion.
    pub fn builtin(
        &mut self,
        idx: u32,
        host: &mut VmHost<'_, '_, '_, '_>,
    ) -> Result<Option<u32>, Evm1Error> {
        let Some(op) = Builtin::from_num(idx) else {
            return Ok(Some(STATUS_BAD_BUILTIN | idx));
        };
        match op {
            Builtin::Abort => return Ok(Some(STATUS_START)),
            Builtin::Halt => {
                // PC <- LR happens in the caller; here we only stamp the marker.
                let code = self.r(0) & 0xFFFF;
                self.setr(0, 0xFFFF_FFFF);
                let halt_pc = u64::from(self.lr() & !1);
                self.set_lr(LR_HALT_MARKER as u32);
                self.pc = halt_pc;
                host.say(format!("HALT code=0x{code:04x} resume=0x{halt_pc:x}"));
                return Ok(Some(STATUS_HALT | code));
            }
            Builtin::ClearR0R1 => {
                self.setr(0, 0);
                self.setr(1, 0);
                return Ok(None);
            }
            Builtin::Nop => return Ok(None),
            _ => {}
        }

        let (r0, r1, r2, r3) = (self.r(0), self.r(1), self.r(2), self.r(3));
        match op {
            Builtin::Memset => {
                // Bounds first: `r2` is the program's, and allocating it before
                // the check lets a bad record ask the host for 4 GiB.
                if !self.in_ram(r0, r2 as usize) {
                    return Err(Evm1Error::Fault(format!(
                        "memset 0x{r0:x}+{r2} outside VM RAM"
                    )));
                }
                let fill = vec![(r1 & 0xFF) as u8; r2 as usize];
                self.write(r0, &fill)?;
            }
            Builtin::Memcpy | Builtin::Memmove => {
                let src = self.read(r1, r2 as usize)?;
                self.write(r0, &src)?;
            }
            Builtin::Memcmp => {
                let a = self.read(r0, r2 as usize)?;
                let b = self.read(r1, r2 as usize)?;
                // glibc's memcmp, which is what the original calls through
                // to: the difference of the first mismatching bytes as an
                // int, not a normalised -1/0/+1.
                let v: i32 = a
                    .iter()
                    .zip(&b)
                    .find(|(x, y)| x != y)
                    .map_or(0, |(x, y)| i32::from(*x) - i32::from(*y));
                self.setr(0, v as u32);
            }
            Builtin::Sdiv => {
                let (n, d) = (r0 as i32, r1 as i32);
                if d == 0 || (d == -1 && r0 == 0x8000_0000) {
                    self.setr(0, 0);
                    self.setr(1, 0);
                } else {
                    // C truncates toward zero, which is Rust's `/` for integers.
                    let q = n.wrapping_div(d);
                    self.setr(0, q as u32);
                    self.setr(1, n.wrapping_sub(q.wrapping_mul(d)) as u32);
                }
            }
            Builtin::Udiv => {
                // Divide by zero yields (0, 0) rather than trapping -- the
                // original's behaviour, preserved exactly.
                let (q, rem) = match (r0.checked_div(r1), r0.checked_rem(r1)) {
                    (Some(q), Some(rem)) => (q, rem),
                    _ => (0, 0),
                };
                self.setr(0, q);
                self.setr(1, rem);
            }
            Builtin::Umul64 => {
                let a = (u64::from(r1) << 32) | u64::from(r0);
                let b = (u64::from(r3) << 32) | u64::from(r2);
                let prod = a.wrapping_mul(b);
                self.setr(0, prod as u32);
                self.setr(1, (prod >> 32) as u32);
            }
            Builtin::Udivmod64 => {
                // The remainder goes to *(u64*)*(u32*)SP -- an out-parameter
                // the compiler passed on the stack (0x832A77). Both SP and
                // the pointer it names must be 4-aligned and in RAM
                // (`test bl,3` at 0x832AB1, `test bl,3` at 0x832AD3); the
                // original turns a violation into a terminal
                // 0x80000000|addr status, which codegen_get maps to the same
                // ERR_RUN_FAILED/ERR_CALL_FAILED our Fault does.
                let sp = self.r(13);
                if sp & 3 != 0 {
                    return Err(Evm1Error::Fault(format!(
                        "udivmod64: SP 0x{sp:x} is not 4-aligned"
                    )));
                }
                let rem_ptr = self.u32_at(sp)?;
                if rem_ptr & 3 != 0 {
                    return Err(Evm1Error::Fault(format!(
                        "udivmod64: remainder pointer 0x{rem_ptr:x} is not 4-aligned"
                    )));
                }
                let a = (u64::from(r1) << 32) | u64::from(r0);
                let b = (u64::from(r3) << 32) | u64::from(r2);
                let (q, rem) = match (a.checked_div(b), a.checked_rem(b)) {
                    (Some(q), Some(rem)) => (q, rem),
                    _ => (0, 0), // b == 0: the original returns zeros
                };
                self.setr(0, q as u32);
                self.setr(1, (q >> 32) as u32);
                self.write(rem_ptr, &rem.to_le_bytes())?;
            }
            // Handled above; listed so the match stays exhaustive and a new
            // builtin cannot be added without deciding what it does.
            Builtin::Abort | Builtin::Halt | Builtin::ClearR0R1 | Builtin::Nop => unreachable!(),
        }
        Ok(None)
    }

    /// Map a declined service to its return code.
    ///
    /// makemkvcon's dispatcher stores whatever the C callback returned into r0,
    /// and a NULL slot stores -38 instead. Funnelling both through one helper is
    /// what keeps "not provided" from being spelled differently in eight places.
    fn svc(&mut self, res: Result<u32, Declined>) {
        let v = match res {
            Ok(v) => v,
            Err(Declined(code)) => code,
        };
        self.setr(0, v);
    }

    /// Read and validate one NUL-terminated string argument: the shared refusal
    /// ladder of the string-taking host calls (CB 9, CB A, CB E), transcribed
    /// once instead of three times.
    ///
    /// The order is the original's and is observable: the bounds check comes
    /// FIRST and its failure is the caller's stop outcome; only then do the
    /// empty-string and not-NUL-terminated checks answer -22 while the program
    /// keeps running. `bounds` is the length the bounds check sees, a parameter
    /// because CB 9/CB A check `.max(1)` (a zero length at the very edge of RAM
    /// still bounds-fails) while CB E checks the raw length (a zero length
    /// there answers -22 instead of stopping).
    fn read_nul_string(&mut self, ptr: u32, len: u32, bounds: usize) -> Result<NulArg, Evm1Error> {
        if !self.in_ram(ptr, bounds) {
            return Ok(NulArg::Stop);
        }
        if len == 0 {
            self.setr(0, RET_BAD_ARG);
            return Ok(NulArg::Refused);
        }
        let raw = self.read(ptr, len as usize)?;
        if raw[len as usize - 1] != 0 {
            self.setr(0, RET_BAD_ARG);
            return Ok(NulArg::Refused);
        }
        Ok(NulArg::Text(
            String::from_utf8_lossy(trim_nul(&raw)).into_owned(),
        ))
    }

    /// The bounded store the item slots share: copy at most `cap` bytes of
    /// `data` to `ptr`. CB B's name store reserves its trailing NUL before
    /// calling; CB C's data store passes the service's answer straight in.
    fn hostcall_store(&mut self, ptr: u32, cap: usize, data: &[u8]) -> Result<(), Evm1Error> {
        let n = data.len().min(cap);
        let slice = data[..n].to_vec();
        self.write(ptr, &slice)
    }

    /// The 64-bit `(lo, hi)` register pair the item slots carry sizes and
    /// offsets through. Spelled out at every item call until one site read the
    /// low register alone and silently broke sizes over 4 GiB -- see CB E's
    /// note for the measured case.
    fn u64_arg(lo: u32, hi: u32) -> u64 {
        u64::from(lo) | (u64::from(hi) << 32)
    }

    // -- host calls (makemkvcon:0x82F050) ----------------------------------

    /// Run one host call. `Ok(false)` is the dispatcher's "stop" outcome (a
    /// bounds check the original failed); `Ok(true)` keeps running.
    ///
    /// Public for the same reason [`Self::builtin`] is: the transcription
    /// tests drive single cases through it.
    pub fn hostcall(
        &mut self,
        call: HostCall,
        host: &mut VmHost<'_, '_, '_, '_>,
    ) -> Result<bool, Evm1Error> {
        let (r0, r1, r2) = (self.r(0), self.r(1), self.r(2));

        match call {
            HostCall::Version => {
                self.setr(0, 0xFA00_0002);
            }

            HostCall::InputRead => {
                if !self.in_ram(r0, r2 as usize) {
                    return Ok(false);
                }
                // The offset is the program's: one past the end reads nothing
                // rather than panicking the host.
                let start = (r1 as usize).min(self.host.in_buf.len());
                let n = (r2 as usize).min(self.host.in_buf.len() - start);
                let slice = self.host.in_buf[start..start + n].to_vec();
                self.write(r0, &slice)?;
                self.setr(0, n as u32);
            }

            HostCall::InputSkip => {
                let n = (r0 as usize).min(self.host.in_buf.len() - self.host.in_cursor);
                self.host.in_cursor += n;
                self.setr(0, n as u32);
            }

            HostCall::OutputWrite => {
                if !self.in_ram(r0, r1 as usize) {
                    return Ok(false);
                }
                let room = self.host.out_cap.saturating_sub(self.host.out_buf.len());
                let n = (r1 as usize).min(room);
                if n > 0 {
                    let data = self.read(r0, n)?;
                    self.host.out_buf.extend_from_slice(&data);
                }
                self.setr(0, n as u32);
            }

            HostCall::CdbSet => {
                if r0 > 0x10 || !self.in_ram(r1, r0 as usize) {
                    return Ok(false);
                }
                self.host.cdb = self.read(r1, r0 as usize)?;
                self.host.timeout_s = r2;
                self.host.dma_out = (0, 0);
                self.host.dma_in = (0, 0);
                host.say(format!(
                    "CDB {} timeout={r2}",
                    ldb_scsi::hex_spaced(&self.host.cdb)
                ));
            }

            HostCall::DmaSet => {
                if !self.in_ram(r1, r2 as usize) {
                    return Ok(false);
                }
                if r0 == 0 {
                    self.host.dma_out = (r1, r2);
                } else {
                    self.host.dma_in = (r1, r2);
                }
                host.say(format!(
                    "DMA {} @0x{r1:x} {r2} B",
                    if r0 == 0 { "out" } else { "in" }
                ));
            }

            HostCall::ScsiExec => {
                if r0 & 3 != 0 || !self.in_ram(r0, 12) {
                    return Ok(false);
                }
                let (out_addr, out_len) = self.host.dma_out;
                let (in_addr, in_len) = self.host.dma_in;
                let data_out = if out_len != 0 {
                    self.read(out_addr, out_len as usize)?
                } else {
                    Vec::new()
                };
                let req = ScsiRequest::new(
                    self.host.cdb.clone(),
                    self.host.timeout_s,
                    data_out,
                    in_len as usize,
                );
                let res = host.drive.execute(&req);
                host.say(format!(
                    "SCSI {req} -> ret={} status={} in={}B [{}]",
                    res.ret,
                    res.status,
                    res.data_in.len(),
                    res.explanation
                ));
                if !res.data_in.is_empty() && in_len != 0 {
                    let n = res.data_in.len().min(in_len as usize);
                    let slice = res.data_in[..n].to_vec();
                    self.write(in_addr, &slice)?;
                }
                self.host.rsp_transferred = if in_len != 0 {
                    res.transferred().min(in_len as usize)
                } else {
                    res.transferred()
                };
                self.host.rsp_status = res.status;
                self.host.sense = res.sense.clone();
                // The layout the dispatcher writes back at 0x82F5E0..0x82F60C.
                let (status, transferred, sense_len) = (
                    u32::from(res.status),
                    self.host.rsp_transferred as u32,
                    res.sense.len() as u32,
                );
                let ret = res.ret;
                self.scsi_log.push((req, res));
                self.put32(r0, status)?;
                self.put32(r0 + 4, transferred)?;
                self.put32(r0 + 8, sense_len)?;
                self.setr(0, ret as u32);
            }

            HostCall::SenseRead => {
                if !self.in_ram(r0, r1 as usize) {
                    return Ok(false);
                }
                let n = (r1 as usize).min(self.host.sense.len());
                let slice = self.host.sense[..n].to_vec();
                self.write(r0, &slice)?;
                self.setr(0, n as u32);
            }

            HostCall::LogStr => {
                if !self.in_ram(r0, r1 as usize) {
                    return Ok(false);
                }
                // FUN_0082f9e0: a zero-length string answers -22 before the
                // slot is ever consulted.
                if r1 == 0 {
                    self.setr(0, RET_BAD_ARG);
                    return Ok(true);
                }
                let raw = self.read(r0, r1 as usize)?;
                let text = String::from_utf8_lossy(trim_nul(&raw)).into_owned();
                host.say(format!("LOG {text:?}"));
                self.log_lines.push(text.clone());
                // A NULL slot answers -38 and the records tolerate it; a host
                // that installs the slot (sdftool) answers 0. `callbacks_enabled`
                // is the older opt-in that forced 0 without a service, kept so
                // the existing LibreDrive paths behave exactly as measured.
                //
                // The slot's own return value is discarded (`xor eax,eax`
                // after the call at 0x82FA98): a served log answers 0 no
                // matter what the callback returned.
                if self.callbacks_enabled {
                    self.setr(0, 0);
                } else {
                    let r = host.services.log(&text);
                    self.svc(r.map(|_| 0));
                }
            }

            HostCall::Cb09 => {
                // r0 = string (may be NULL), r1 = its length, r2 = a status code.
                let text = if r0 == 0 {
                    None
                } else {
                    // 0x82F88D: an empty string, or one whose last byte is
                    // not NUL, answers -22 without consulting the slot.
                    match self.read_nul_string(r0, r1, (r1 as usize).max(1))? {
                        NulArg::Stop => return Ok(false),
                        NulArg::Refused => return Ok(true),
                        NulArg::Text(text) => Some(text),
                    }
                };
                let r = host.services.status(text.as_deref(), r2);
                // The slot's return is discarded (`xor edi,edi` at
                // 0x82F8A1): a called slot answers 0, a NULL one -38.
                self.svc(r.map(|_| 0));
            }

            HostCall::Cb0A => {
                if r0 == 0 {
                    // The original dereferences a wild pointer here (the
                    // NULL check at 0x82F883 only skips the length bounds,
                    // then 0x82F891 reads str[-1] through a NULL host
                    // pointer); no record survives doing that, and we do
                    // not crash answering it.
                    self.setr(0, 0);
                    return Ok(true);
                }
                // 0x82F7DE: same empty/non-NUL refusal as CB 9 -- but this
                // slot's return value IS kept (uniquely among the string
                // slots), so only the pre-checks answer -22.
                let text = match self.read_nul_string(r0, r1, (r1 as usize).max(1))? {
                    NulArg::Stop => return Ok(false),
                    NulArg::Refused => return Ok(true),
                    NulArg::Text(text) => text,
                };
                let r = host.services.question(&text);
                self.svc(r);
            }

            HostCall::Cb0B => {
                // r0 = item id, r1 = where the u64 size goes (lo, hi),
                // r2 = name buffer, r3 = its capacity.
                let r3 = self.r(3);
                // The size out-pointer is written as two u32s, so the
                // original demands it aligned (`test r14b,3` at 0x82F948);
                // a name buffer of under 2 bytes cannot hold even an empty
                // NUL-terminated name, and answers -22 (dispatcher-level at
                // 0x82F943 for 0, callback-level in FUN_00831d60 for 1).
                if !self.in_ram(r1, 8) || r1 & 3 != 0 {
                    return Ok(false);
                }
                if r3 != 0 && !self.in_ram(r2, r3 as usize) {
                    return Ok(false);
                }
                if r3 < 2 {
                    self.setr(0, RET_BAD_ARG);
                    return Ok(true);
                }
                match host.services.item_stat(r0) {
                    Ok((size, name)) => {
                        self.put32(r1, size as u32)?;
                        self.put32(r1 + 4, (size >> 32) as u32)?;
                        let mut raw = name.into_bytes();
                        raw.truncate(r3 as usize - 1);
                        raw.push(0);
                        self.hostcall_store(r2, r3 as usize, &raw)?;
                        self.setr(0, 0);
                    }
                    Err(Declined(code)) => self.setr(0, code),
                }
            }

            HostCall::Cb0C | HostCall::Cb0D => {
                // r0 = item, (r1,r2) = 64-bit offset, r3 = buffer, [r13] = length.
                let r3 = self.r(3);
                let cap_ptr = self.r(13);
                if cap_ptr & 3 != 0 || !self.in_ram(cap_ptr, 4) {
                    return Ok(false);
                }
                let length = self.u32_at(cap_ptr)? as usize;
                if length != 0 && !self.in_ram(r3, length) {
                    return Ok(false);
                }
                let offset = Self::u64_arg(r1, r2);
                if call == HostCall::Cb0C {
                    match host.services.item_read(r0, offset, length) {
                        Ok(data) => {
                            self.hostcall_store(r3, length, &data)?;
                            self.setr(0, 0);
                        }
                        Err(Declined(code)) => self.setr(0, code),
                    }
                } else {
                    let data = if length != 0 {
                        self.read(r3, length)?
                    } else {
                        Vec::new()
                    };
                    let r = host.services.item_write(r0, offset, &data);
                    self.svc(r);
                }
            }

            HostCall::Cb0E => {
                // (r0,r1) = 64-bit size, r2 = NUL-terminated name of r3 bytes.
                //
                // The size is SIXTY-FOUR bits: the dispatcher passes the whole 8
                // bytes at ctx+0x80, i.e. r0 | r1<<32, not r0 alone (case
                // -0x3ffffff2). Reading r0 only agrees with the binary exactly as
                // long as r1 is zero and silently disagrees the moment it is not.
                let r3 = self.r(3);
                // 0x82F186: an empty name answers -22 but the program KEEPS
                // RUNNING -- only a bounds failure stops it. The last-byte
                // NUL check is the dispatcher's own (`raw.last()` in the
                // transcription; with the zero length refused above, that is
                // the byte `raw[r3-1]` the other string slots index).
                let name = match self.read_nul_string(r2, r3, r3 as usize)? {
                    NulArg::Stop => return Ok(false),
                    NulArg::Refused => return Ok(true),
                    NulArg::Text(name) => name,
                };
                let size = Self::u64_arg(r0, r1);
                let r = host.services.item_create(size, &name);
                self.svc(r);
            }

            HostCall::Cb0F => {
                let r = host.services.item_resize(r0, Self::u64_arg(r1, r2));
                self.svc(r);
            }

            HostCall::CodegenSub => {
                // Recursive codegen_get on the context stored at ctx+0x1E0.
                //
                // This is how a RECORD's program calls back into the
                // identification program: makemkvcon builds the record context
                // with the root context as its sub-context, so the record can ask
                // questions only the root index can answer. Record #1012's unlock
                // entry point does exactly this -- CODEGEN_SUB(ident=0x15) --
                // BEFORE it issues a single SCSI command (measured, session-007).
                // While this returned the "no sub-context" constant, the unlock
                // program ran on with an answer it never got.
                //
                // ABI, from the dispatcher case -0x3ffffff0:
                //   r0 = ident, r1/r2 = input buffer / length,
                //   r3 = output buffer, [r13] = u32 output capacity.
                // The sub-context writes straight into THIS VM's memory.
                if host.sub_context.is_none() {
                    self.setr(0, RET_NO_SUBCONTEXT);
                    return Ok(true);
                }
                let (ident, in_ptr, in_len, out_ptr) = (r0, r1, r2, self.r(3));
                let cap_ptr = self.r(13);
                if !self.in_ram(cap_ptr, 4) || cap_ptr & 3 != 0 {
                    return Ok(false);
                }
                let out_cap = self.u32_at(cap_ptr)? as usize;
                if in_len != 0 && !self.in_ram(in_ptr, in_len as usize) {
                    return Ok(false);
                }
                if out_cap != 0 && !self.in_ram(out_ptr, out_cap) {
                    return Ok(false);
                }
                let in_buf = if in_len != 0 {
                    self.read(in_ptr, in_len as usize)?
                } else {
                    Vec::new()
                };
                host.say(format!(
                    "CODEGEN_SUB ident=0x{ident:x} in={in_len}B out=0x{out_ptr:x} cap={out_cap}"
                ));
                // Disjoint field borrows: `sub_context` and `drive` are
                // different fields of the same `&mut VmHost`, so this is a split
                // borrow rather than aliasing.
                let VmHost {
                    sub_context, drive, ..
                } = host;
                let sub = sub_context.as_deref_mut().expect("checked above");
                match sub.get(ident, &in_buf, out_cap, &mut **drive) {
                    Ok(produced) => {
                        if !produced.is_empty() {
                            let n = produced.len().min(out_cap);
                            let slice = produced[..n].to_vec();
                            self.write(out_ptr, &slice)?;
                        }
                        // codegen_get returns the OUTPUT BYTE COUNT on success,
                        // not 0 -- `return *(int *)(param_1 + 0x38)` at the tail
                        // of 0x82E9C0. Every caller checks it that way:
                        // FUN_006897d0 treats `result != 4` as the error case for
                        // a call it expects four bytes from. Returning 0 here
                        // would read as a failure to the very program we are
                        // trying to satisfy.
                        host.say(format!("CODEGEN_SUB -> ok {}B", produced.len()));
                        self.setr(0, produced.len() as u32);
                    }
                    Err(e) => {
                        // The caller is written to handle a failing sub-call:
                        // hand it the same code makemkvcon would, not an error.
                        host.say(format!("CODEGEN_SUB -> 0x{:08X}", e.code));
                        self.setr(0, e.code);
                    }
                }
            }

            HostCall::SleepUs => {
                // 0x82F806: the original usleep()s only for r0 in [1, 1e9] and
                // answers 0; anything else answers -22. We do not actually
                // sleep -- nothing a ripper observes depends on the delay --
                // but the range check IS observable, so it is kept.
                if (1..=1_000_000_000).contains(&r0) {
                    self.setr(0, 0);
                } else {
                    self.setr(0, RET_BAD_ARG);
                }
            }
        }
        Ok(true)
    }
}

/// What [`EvmVM::read_nul_string`] decided about a string argument.
///
/// Three outcomes, because the original distinguishes them and the tests
/// observe all three: a bounds failure STOPS the program, a malformed string
/// answers -22 while the program KEEPS RUNNING, and a valid one is decoded.
enum NulArg {
    Stop,
    Refused,
    Text(String),
}

fn trim_nul(raw: &[u8]) -> &[u8] {
    let end = raw.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    &raw[..end]
}
