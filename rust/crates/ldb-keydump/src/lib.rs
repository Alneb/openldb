//! Targeted ptrace tracer for MakeMKV 1.17.6's key ladder.
//!
//! This is the small-footprint answer to "do what gdb does, but targeted": it
//! runs `makemkvcon` as a traced child and reads the clear AACS keys at the two
//! engine boundaries -- exactly the points `python/dynamic/engine17/cap_seed_vuk.py`
//! breaks on -- using nothing but `ptrace(2)`. No gdb, no Python, one static
//! binary. It never modifies the target on disk and never sends anything to the
//! drive; it is a passive observer of a run the caller initiates.
//!
//! # What it captures (makemkvcon v1.17.6, sha1 b52431a9..., non-PIE => the
//! function addresses are absolute literals, no load base to resolve)
//!
//! * [`FUN_UNITKEY`] `FUN_0069eef0(ctx, keyptr, sel, out)` -- the CPS unit-key
//!   step, shared by AACS 1.x and 2.0. `out` (RCX at entry) is filled during the
//!   call, so we read it *after the function returns*: it holds the unit key in
//!   the engine lane mask; [`lane_unmask`] recovers the real content key.
//! * [`FUN_VUK`] `FUN_0069ae90(ctx, ...)` -- the AACS 1.x VUK step. After it
//!   returns, `ctx+0xa0` = the Volume ID and `ctx+0x88` = the VUK in engine
//!   encoding. `ctx` is RDI at entry.
//!
//! # How "read after return" works
//!
//! Both are captured with a two-phase breakpoint, the classic tracer dance: an
//! `int3` at the function entry records the argument pointer and the caller's
//! return address (top of stack), then a temporary `int3` planted at that return
//! address fires the instant the function returns, when the output is in memory.
//! Return breakpoints are reference-counted so a function called in a loop, or
//! one hooked function calling the other, both work.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;

/// `FUN_0069eef0` -- CPS unit-key step (AACS 1.x + 2.0).
pub const FUN_UNITKEY: u64 = 0x0069eef0;
/// `FUN_0069ae90` -- AACS 1.x VUK step.
pub const FUN_VUK: u64 = 0x0069ae90;

/// Why a trace could not be set up or read. Tracing failures are named by the
/// `ptrace` request that failed, because that is what a debugger reports too.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `fork(2)` failed.
    #[error("fork failed")]
    Fork,
    /// A `ptrace` request failed with this errno.
    #[error("ptrace {0} failed: errno {1}")]
    Ptrace(&'static str, i32),
    /// `waitpid(2)` failed.
    #[error("waitpid failed")]
    Wait,
    /// `/proc/<pid>/mem` could not be opened.
    #[error("could not open /proc/{0}/mem")]
    ProcMem(i32),
    /// The program path was not usable as a C string.
    #[error("bad program path")]
    BadPath,
}
type Result<T> = std::result::Result<T, Error>;

pub use ldb_hkd::lane_unmask;

/// Everything the trace recovered.
#[derive(Default, Debug)]
pub struct Capture {
    /// CPS unit keys in engine lane mask, in call order (dedup is the caller's job).
    pub unit_keys_masked: Vec<[u8; 16]>,
    /// (VUK in engine encoding, Volume ID) per `FUN_0069ae90` return.
    pub vuk_vid: Vec<([u8; 16], [u8; 16])>,
}

impl Capture {
    /// Unit keys with the lane mask stripped -- the actual content keys.
    pub fn unit_keys(&self) -> Vec<[u8; 16]> {
        self.unit_keys_masked.iter().map(lane_unmask).collect()
    }
}

/// Which engine boundary an entry breakpoint marks, i.e. what to read once the
/// function returns. Public so the same machinery can be pointed at any target
/// (the self-test drives a toy binary through [`HookKind::UnitKey`]).
#[derive(Clone, Copy, PartialEq)]
pub enum HookKind {
    /// 4th arg (RCX) is a 16-byte out buffer filled during the call. Read it on
    /// return -> a unit key in engine lane mask.
    UnitKey,
    /// 1st arg (RDI) is `ctx`. On return read ctx+0x88 (VUK) and ctx+0xa0 (VID).
    Vuk,
}
/// A breakpoint to install: an absolute code address and what it captures.
#[derive(Clone, Copy)]
pub struct HookSpec {
    /// Absolute code address of the function entry to trap.
    pub addr: u64,
    /// What to read once it returns.
    pub kind: HookKind,
}

struct Pending {
    kind: HookKind,
    ptr: u64,
    ret: u64,
}

/// A traced process (possibly multi-threaded). Owns the breakpoints, which live
/// in the shared address space so any thread that runs the code traps.
struct Tracer {
    /// address -> original byte, for every armed `int3` (entries + live returns).
    bps: HashMap<u64, u8>,
    /// return-address breakpoints are shared; count so we only disarm at zero.
    ret_refs: HashMap<u64, usize>,
    pending: Vec<Pending>,
    cap: Capture,
}

// -------------------------------------------------------------- ptrace helpers
unsafe fn ptrace(req: libc::c_uint, pid: libc::pid_t, addr: u64, data: u64) -> Result<i64> {
    *libc::__errno_location() = 0;
    let r = libc::ptrace(
        req as _,
        pid,
        addr as *mut libc::c_void,
        data as *mut libc::c_void,
    );
    let e = *libc::__errno_location();
    if r == -1 && e != 0 {
        return Err(Error::Ptrace(req_name(req), e));
    }
    Ok(r as i64)
}
fn req_name(r: libc::c_uint) -> &'static str {
    match r {
        libc::PTRACE_TRACEME => "TRACEME",
        libc::PTRACE_CONT => "CONT",
        libc::PTRACE_SINGLESTEP => "SINGLESTEP",
        libc::PTRACE_GETREGS => "GETREGS",
        libc::PTRACE_SETREGS => "SETREGS",
        libc::PTRACE_PEEKTEXT => "PEEKTEXT",
        libc::PTRACE_POKETEXT => "POKETEXT",
        libc::PTRACE_SETOPTIONS => "SETOPTIONS",
        _ => "?",
    }
}

impl Tracer {
    fn getregs(&self, tid: libc::pid_t) -> Result<libc::user_regs_struct> {
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        unsafe {
            ptrace(libc::PTRACE_GETREGS, tid, 0, &mut regs as *mut _ as u64)?;
        }
        Ok(regs)
    }
    fn setregs(&self, tid: libc::pid_t, regs: &libc::user_regs_struct) -> Result<()> {
        unsafe {
            ptrace(libc::PTRACE_SETREGS, tid, 0, regs as *const _ as u64)?;
        }
        Ok(())
    }
    /// PEEKTEXT one 8-byte word via a STOPPED tid. The address space is shared by
    /// all threads, so any stopped tid reads the same memory — and PEEKTEXT (unlike
    /// /proc/pid/mem) is valid precisely because the tid we hold is stopped, even
    /// when the thread-group leader is running.
    fn read_word(&self, tid: libc::pid_t, addr: u64) -> Result<u64> {
        Ok(unsafe { ptrace(libc::PTRACE_PEEKTEXT, tid, addr, 0)? } as u64)
    }
    /// Read 16 bytes (two little-endian words) at `addr`.
    fn read16(&self, tid: libc::pid_t, addr: u64) -> [u8; 16] {
        let mut a = [0u8; 16];
        for i in 0..2u64 {
            let w = self.read_word(tid, addr + i * 8).unwrap_or(0);
            a[(i * 8) as usize..(i * 8 + 8) as usize].copy_from_slice(&w.to_le_bytes());
        }
        a
    }
    fn poke_byte(&self, tid: libc::pid_t, addr: u64, byte: u8) -> Result<()> {
        // read-modify-write a word so we touch only one byte
        let word = unsafe { ptrace(libc::PTRACE_PEEKTEXT, tid, addr, 0)? } as u64;
        let new = (word & !0xff) | byte as u64;
        unsafe { ptrace(libc::PTRACE_POKETEXT, tid, addr, new)? };
        Ok(())
    }
    fn arm(&mut self, tid: libc::pid_t, addr: u64) -> Result<()> {
        if self.bps.contains_key(&addr) {
            return Ok(());
        }
        let orig = (self.read_word(tid, addr)? & 0xff) as u8;
        self.poke_byte(tid, addr, 0xcc)?;
        self.bps.insert(addr, orig);
        Ok(())
    }
    fn arm_ret(&mut self, tid: libc::pid_t, addr: u64) -> Result<()> {
        *self.ret_refs.entry(addr).or_insert(0) += 1;
        self.arm(tid, addr)
    }
    fn disarm_ret(&mut self, tid: libc::pid_t, addr: u64) -> Result<()> {
        if let Some(c) = self.ret_refs.get_mut(&addr) {
            *c -= 1;
            if *c == 0 {
                self.ret_refs.remove(&addr);
                if let Some(orig) = self.bps.remove(&addr) {
                    self.poke_byte(tid, addr, orig)?;
                }
            }
        }
        Ok(())
    }
    /// Execute the real instruction under the breakpoint at `addr` on `tid`, then
    /// (unless it was just disarmed) put the `int3` back. Assumes tid's rip == addr.
    fn step_over(&mut self, tid: libc::pid_t, addr: u64) -> Result<()> {
        let orig = match self.bps.get(&addr) {
            Some(&b) => b,
            None => {
                self.singlestep(tid)?;
                return Ok(());
            }
        };
        self.poke_byte(tid, addr, orig)?;
        self.singlestep(tid)?;
        if self.bps.contains_key(&addr) {
            self.poke_byte(tid, addr, 0xcc)?;
        }
        Ok(())
    }
    fn singlestep(&self, tid: libc::pid_t) -> Result<()> {
        unsafe { ptrace(libc::PTRACE_SINGLESTEP, tid, 0, 0)? };
        let mut status = 0;
        if unsafe { libc::waitpid(tid, &mut status, libc::__WALL) } < 0 {
            return Err(Error::Wait);
        }
        Ok(())
    }
    fn cont(&self, tid: libc::pid_t, sig: i32) -> Result<()> {
        unsafe { ptrace(libc::PTRACE_CONT, tid, 0, sig as u64)? };
        Ok(())
    }
}

/// Spawn `program args...` under trace and capture MakeMKV's two engine
/// boundaries ([`FUN_UNITKEY`], [`FUN_VUK`]). Thin wrapper over [`trace_hooks`].
pub fn trace(program: &str, args: &[String], envp: &[(String, String)]) -> Result<Capture> {
    let hooks = [
        HookSpec {
            addr: FUN_UNITKEY,
            kind: HookKind::UnitKey,
        },
        HookSpec {
            addr: FUN_VUK,
            kind: HookKind::Vuk,
        },
    ];
    trace_hooks(program, args, envp, &hooks)
}

/// Spawn `program args...` (with `envp` added to the environment) under trace,
/// run it to completion, and capture at every [`HookSpec`]. Generic over the
/// addresses so the tracer machinery is exercised by the self-test, not only by
/// the hard-coded makemkvcon offsets.
pub fn trace_hooks(
    program: &str,
    args: &[String],
    envp: &[(String, String)],
    hooks: &[HookSpec],
) -> Result<Capture> {
    let entry_hooks: HashMap<u64, HookKind> = hooks.iter().map(|h| (h.addr, h.kind)).collect();
    // Everything the child needs is built BEFORE fork: after fork only
    // async-signal-safe calls are allowed, so the child must not allocate,
    // touch the environment, or panic on a NUL byte.
    let cstr = |s: &str| CString::new(s).map_err(|_| Error::BadPath);
    let prog = cstr(program)?;
    let cargs: Vec<CString> = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(cstr)
        .collect::<Result<_>>()?;
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| !envp.iter().any(|(e, _)| e == k))
        .collect();
    env.extend(envp.iter().cloned());
    let cenv: Vec<CString> = env
        .iter()
        .map(|(k, v)| cstr(&format!("{k}={v}")))
        .collect::<Result<_>>()?;
    let mut argv: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envv: Vec<*const libc::c_char> = cenv.iter().map(|c| c.as_ptr()).collect();
    envv.push(std::ptr::null());

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(Error::Fork);
    }
    if pid == 0 {
        unsafe {
            libc::ptrace(
                libc::PTRACE_TRACEME as _,
                0,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
            libc::execvpe(prog.as_ptr(), argv.as_ptr(), envv.as_ptr());
            libc::_exit(127); // exec failed
        }
    }

    let mut status = 0;
    if unsafe { libc::waitpid(pid, &mut status, libc::__WALL) } < 0 {
        return Err(Error::Wait);
    }
    let mut t = Tracer {
        bps: HashMap::new(),
        ret_refs: HashMap::new(),
        pending: Vec::new(),
        cap: Capture::default(),
    };
    // Kill the child if we die, and FOLLOW threads + child processes: makemkvcon
    // derives the keys on a worker thread, so a single-thread tracer never sees
    // the breakpoints. TRACECLONE/FORK/VFORK make every new task traced too.
    let opts = libc::PTRACE_O_EXITKILL
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK;
    unsafe { ptrace(libc::PTRACE_SETOPTIONS, pid, 0, opts as u64)? };
    for h in hooks {
        t.arm(pid, h.addr)?; // breakpoints are in shared text -> visible to all threads
    }
    let mut known: HashSet<libc::pid_t> = HashSet::new();
    known.insert(pid);
    t.cont(pid, 0)?;

    // Wait on ANY task in the traced group/tree (__WALL covers clone threads).
    loop {
        let mut st = 0;
        let tid = unsafe { libc::waitpid(-1, &mut st, libc::__WALL) };
        if tid < 0 {
            break; // ECHILD: no tasks left
        }
        if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
            known.remove(&tid);
            continue;
        }
        if !libc::WIFSTOPPED(st) {
            continue;
        }
        let sig = libc::WSTOPSIG(st);
        // PTRACE_EVENT_* (clone/fork/vfork) sit in status>>16. The new task also
        // stops on its own and is resumed below; just resume the announcer here.
        if (st >> 16) != 0 {
            let _ = t.cont(tid, 0);
            continue;
        }
        if sig != libc::SIGTRAP {
            // A freshly-cloned thread's first stop is a SIGSTOP we must swallow,
            // not forward; anything else is a real signal we pass through.
            if sig == libc::SIGSTOP && known.insert(tid) {
                let _ = t.cont(tid, 0);
            } else {
                let _ = t.cont(tid, sig);
            }
            continue;
        }
        let mut regs = t.getregs(tid)?;
        let bpaddr = regs.rip.wrapping_sub(1);
        if !t.bps.contains_key(&bpaddr) {
            let _ = t.cont(tid, 0); // a SIGTRAP that isn't one of ours
            continue;
        }
        // rewind rip onto the breakpoint instruction
        regs.rip = bpaddr;
        t.setregs(tid, &regs)?;

        if let Some(&kind) = entry_hooks.get(&bpaddr) {
            // entry: record the pending capture and plant a return breakpoint.
            // ptr = the arg we will read on return (RCX for UnitKey, RDI for Vuk).
            let ret = t.read_word(tid, regs.rsp)?;
            let ptr = match kind {
                HookKind::UnitKey => regs.rcx,
                HookKind::Vuk => regs.rdi,
            };
            t.pending.push(Pending { kind, ptr, ret });
            t.arm_ret(tid, ret)?;
        } else {
            // return breakpoint: capture the topmost pending that returns here
            if let Some(pos) = t.pending.iter().rposition(|p| p.ret == bpaddr) {
                let p = t.pending.remove(pos);
                match p.kind {
                    HookKind::UnitKey => {
                        let k = t.read16(tid, p.ptr);
                        t.cap.unit_keys_masked.push(k);
                    }
                    HookKind::Vuk => {
                        let vuk = t.read16(tid, p.ptr + 0x88);
                        let vid = t.read16(tid, p.ptr + 0xa0);
                        t.cap.vuk_vid.push((vuk, vid));
                    }
                }
                t.disarm_ret(tid, bpaddr)?;
            }
        }
        t.step_over(tid, bpaddr)?;
        let _ = t.cont(tid, 0);
    }
    Ok(t.cap)
}
