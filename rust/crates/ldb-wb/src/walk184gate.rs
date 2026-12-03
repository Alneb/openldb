//! Bounded static model of the 1.18.4 gate/dispatcher region.
//!
//! `FUN_0048de60` (`0x38de60`) folds the tag/arg/value into the engine
//! object, runs the gate `FUN_0048e560` (`0x38e560`) - core+squeeze+compact
//! until the verdict is negative - and on accept writes the tag-derived
//! digest to `*out`. The gate advances the object with `FUN_0048e860`
//! (`0x38e860`, four feistels + `FUN_0048e960`), whose kind selects a
//! 16-bit id from `0x1e5da0`; the id indexes the relocated code-pointer
//! table at `0x73a3c0` and the handler is called with a kind-shifted object
//! pointer. `GEN184_ALL=1` emits every relocated entry of that table
//! (8020 handlers); `whitebox/gen_walk184gate.py` also supports a sparse
//! set from `/tmp/con_trace3.va` via `GEN184_EXTRA=0x...`.
//!
//! The five primitives (`0x393a80` prep, `0x393d30` fold, `0x3941f0` core,
//! `0x393f90` squeeze, `0x393a30` compact) run natively here over the
//! keyed 1.18.4 banks (`Banks::from_keyed`). `.rodata` constants and the
//! relocated RW image (handler table included) are carried in the emitted
//! blobs, so the region executes with no process, no emulator and no key
//! material in the repository.
//!
//! Test-only: `Engine` keeps `walk_gate` as its documented stub; with
//! `walk184gate-blobs` the feature routes `Engine::call` here.
//!
//! Validation status (`decode_synth[0]`): the fold, gate loop and update
//! chain reproduce the native mid digest `0xaebe7efa` exactly, and all four
//! absorbs accept with their primed words. The final squeeze words are not
//! reproducible statically: the walk reaches two live service/vtable calls
//! (`0x41cb52`, `0x49128d`). Both resolve through the app's platform object
//! to libc `syscall`: `syscall(0x60=gettimeofday, rsp, 0)` and
//! `syscall(5=fstat, 5, rsp+8)`, and the caller feeds `tv_sec`/`tv_usec`
//! and the `struct stat` into `prep` at `0x393a80`. Those are wall-clock
//! and file-descriptor state, not image constants. They are stubbed to
//! `rax=0` (their observed return) without reproducing the writes, so the
//! first selector divergence is
//! absorb-1 round 74 (native `0x87cf`->`0x4ac9d0`, model
//! `0xaad7`->`0x4c9c40`). `static_184` therefore stays ignored.
#![allow(clippy::needless_range_loop)]

use std::sync::LazyLock;

use crate::{Banks, Variant};

/// IR blob: 37-byte rows, see the generator for the layout.
const CODE: &[u8] = include_bytes!("walk184gate_code.bin");
/// Captured syscall inputs for the platform-layer calls the walk reaches:
/// `gettimeofday` at `0x41cb52` and `fstat(fd=5)` at `0x49128d`.
/// Layout: `n_a u32`, `n_a x (tv_sec u64, tv_usec u64)`, `n_b u32`,
/// `n_b x 0x90` stat records.
const SYS: &[u8] = include_bytes!("walk184gate_sys.bin");
/// `.rodata` [0x170000, 0x300000): salts, round keys, kind tables.
const RODATA: &[u8] = include_bytes!("walk184gate_rodata.bin");
/// Function entries + jump tables.
const META: &[u8] = include_bytes!("walk184gate_meta.bin");
/// Relocated RW load range [0x73a2f0, 0x7c1c98): handler table, globals.
const DATA: &[u8] = include_bytes!("walk184gate_data.bin");
/// Per-row code VA (u32).
const VATAB: &[u8] = include_bytes!("walk184gate_va.bin");

const ROW: usize = 37;
const RO_LO: u64 = 0x17_0000;
const RO_HI: u64 = 0x30_0000;
const RW_LO: u64 = 0x73_a2f0;
const RW_HI: u64 = 0x7c_1c98;
/// Reference capture's PIE base: the warm object carries code/data pointers
/// at this base; reads through them are resolved to link-time addresses.
const PIE: u64 = 0x5555_5555_4000;

const OBJ_WIN: u64 = 0x83_0000;
const OBJ_LEN_WIN: usize = 0x4_0000;
const OBJ_BASE: u64 = 0x86_fc60;
const STACK: u64 = 0x1_0000_0000;
const STACK_LEN: usize = 0x10_0000;
const ENTRY_SP: u64 = STACK + STACK_LEN as u64 - 0x400 - 8;
const OUT_PAGE: u64 = 0x2_0000_0000;
const OUT_LEN: usize = 0x1000;
/// 0x7fffefd2c000 / 0x7fffefdec000 in the warm object: the engine arena.
const HEAP: u64 = 0x7fff_efd0_0000;
const HEAP_LEN: usize = 0x20_0000;
/// The warm object's arena pointer (`obj[8]`) inside that window.
const HEAP_ARENA: usize = 0x2c000;
const FS: u64 = 0x7ffe_0000;
const FS_LEN: usize = 0x1_0000;
/// Anonymous mmap range: the engine's working tables live at high user
/// addresses (e.g. 0x7ffff431f000) that the capture never characterised.
/// Back them with zero pages, allocated per touched page.
const ANON_LO: u64 = 0x7ff0_0000_0000;
const ANON_HI: u64 = 0x8000_0000_0000;
const PAGE: u64 = 0x1000;

/// Native entry points and region limits.
const ENTRY_TRANSFORM: u64 = 0x38_de60;
const ENTRY_GATE: u64 = 0x38_e560;
// KEPT: walk17 uses the same pair to bound indirect-call targets; the 1.18.4
// VM does not validate call targets yet, so nothing reads them here.
#[allow(dead_code)]
const CODE_LO: u64 = 0x38_2a80;
#[allow(dead_code)]
const CODE_HI: u64 = 0x73_8375;
/// Harness return address: `ret` to here ends the dispatcher call.
const RET_VA: u64 = 0x2_0010_0000;

#[inline]
fn va_of(pc: usize) -> u64 {
    u32::from_le_bytes(VATAB[pc * 4..pc * 4 + 4].try_into().unwrap()) as u64
}

fn row_of_va(v: u64) -> Option<usize> {
    static IDX: LazyLock<Vec<(u32, u32)>> = LazyLock::new(|| {
        let n = VATAB.len() / 4;
        let mut s: Vec<(u32, u32)> = (0..n as u32)
            .map(|i| (va_of(i as usize) as u32, i))
            .collect();
        s.sort_unstable();
        s
    });
    IDX.binary_search_by_key(&(v as u32), |&(a, _)| a)
        .ok()
        .map(|i| IDX[i].1 as usize)
}

// ---------------------------------------------------------------- IR
#[derive(Clone, Copy)]
struct Op {
    op: u8,
    dk: u8,
    ds: u8,
    dr: u8,
    di: u8,
    dsc: u8,
    dsh: u8,
    sk: u8,
    ss: u8,
    sr: u8,
    si: u8,
    ssc: u8,
    ssh: u8,
    target: i32,
    dv: u64,
    sv: u64,
}

fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn rd_i32(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn parse_op(b: &[u8]) -> Op {
    Op {
        op: b[0],
        dk: b[1],
        ds: b[2],
        dr: b[3],
        di: b[4],
        dsc: b[5],
        dsh: b[6],
        sk: b[7],
        ss: b[8],
        sr: b[9],
        si: b[10],
        ssc: b[11],
        ssh: b[12],
        target: rd_i32(b, 13),
        dv: rd_u64(b, 21),
        sv: rd_u64(b, 29),
    }
}

struct Program {
    ops: Vec<Op>,
    entries: Vec<(u64, u32)>,
    jt: Vec<Vec<i32>>,
    transform: u32,
    // KEPT: the gate entry index, parsed from META like `transform`; dispatch
    // reaches the gate through `entries` today.
    #[allow(dead_code)]
    gate: u32,
}

static PROGRAM: LazyLock<Program> = LazyLock::new(load_program);

fn load_program() -> Program {
    let n = CODE.len() / ROW;
    let mut ops = Vec::with_capacity(n);
    for i in 0..n {
        ops.push(parse_op(&CODE[i * ROW..(i + 1) * ROW]));
    }
    let mut o = 0usize;
    let n_ent = rd_u32(META, o) as usize;
    o += 4;
    let mut entries = Vec::with_capacity(n_ent);
    for _ in 0..n_ent {
        let va = rd_u64(META, o);
        let idx = rd_i32(META, o + 8) as u32;
        entries.push((va, idx));
        o += 12;
    }
    let n_jt = rd_u32(META, o) as usize;
    o += 4;
    let mut jt = Vec::with_capacity(n_jt);
    for _ in 0..n_jt {
        let m = rd_u32(META, o) as usize;
        o += 4;
        let mut t = Vec::with_capacity(m);
        for _ in 0..m {
            t.push(rd_i32(META, o));
            o += 4;
        }
        jt.push(t);
    }
    let find = |va: u64| {
        entries
            .binary_search_by_key(&va, |(a, _)| *a)
            .ok()
            .map(|i| entries[i].1)
            .unwrap_or_else(|| panic!("entry {va:#x} in blob"))
    };
    let transform = find(ENTRY_TRANSFORM);
    let gate = find(ENTRY_GATE);
    Program {
        ops,
        entries,
        jt,
        transform,
        gate,
    }
}

// ---------------------------------------------------------------- memory
struct Mem {
    anon: std::collections::HashMap<u64, Box<[u8]>>,
    obj: Vec<u8>,
    stack: Vec<u8>,
    out: Vec<u8>,
    rw: Vec<u8>,
    heap: Vec<u8>,
    // Opt-in write log for the handler probe (WB_GATE_PROBE).
    log_writes: bool,
    writes: Vec<(u64, u32, u64)>,
}

impl Mem {
    fn new() -> Self {
        let mut heap = vec![0u8; HEAP_LEN];
        // Test-only arena image, when the user has it: the warm object's
        // two heap pointers point into this buffer.
        if let Some(p) = std::env::var_os("WB17_WARM_BUF")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|h| {
                    std::path::PathBuf::from(h)
                        .join(".cache/mkv-warm-cores/warm184/warm184_buf.bin")
                })
            })
        {
            if let Ok(b) = std::fs::read(p) {
                let n = b.len().min(heap.len() - HEAP_ARENA);
                heap[HEAP_ARENA..HEAP_ARENA + n].copy_from_slice(&b[..n]);
            }
        }
        Mem {
            anon: std::collections::HashMap::new(),
            obj: vec![0u8; OBJ_LEN_WIN],
            stack: vec![0u8; STACK_LEN],
            out: vec![0u8; OUT_LEN],
            rw: DATA.to_vec(),
            heap,
            log_writes: false,
            writes: Vec::new(),
        }
    }

    /// Resolve PIE-relative pointer values (warm object) to link-time VAs.
    #[inline]
    fn norm(a: u64) -> u64 {
        if a >= PIE && a - PIE < RW_HI {
            a - PIE
        } else {
            a
        }
    }

    #[inline]
    fn anon_read(&self, a: u64) -> u8 {
        self.anon
            .get(&(a & !(PAGE - 1)))
            .map(|p| p[(a & (PAGE - 1)) as usize])
            .unwrap_or(0)
    }

    #[inline]
    fn anon_write(&mut self, a: u64, v: u8) {
        let page = a & !(PAGE - 1);
        self.anon
            .entry(page)
            .or_insert_with(|| vec![0u8; PAGE as usize].into_boxed_slice())
            [(a & (PAGE - 1)) as usize] = v;
    }

    fn read(&self, a: u64, n: usize) -> Result<u64, String> {
        let a = Self::norm(a);
        let src: &[u8] = if a >= RO_LO && a + n as u64 <= RO_HI {
            &RODATA[(a - RO_LO) as usize..]
        } else if a >= RW_LO && a + n as u64 <= RW_HI {
            &self.rw[(a - RW_LO) as usize..]
        } else if a >= OBJ_WIN && a + n as u64 <= OBJ_WIN + OBJ_LEN_WIN as u64 {
            &self.obj[(a - OBJ_WIN) as usize..]
        } else if a >= STACK && a + n as u64 <= STACK + STACK_LEN as u64 {
            &self.stack[(a - STACK) as usize..]
        } else if a >= OUT_PAGE && a + n as u64 <= OUT_PAGE + OUT_LEN as u64 {
            &self.out[(a - OUT_PAGE) as usize..]
        } else if a >= HEAP && a + n as u64 <= HEAP + HEAP_LEN as u64 {
            &self.heap[(a - HEAP) as usize..]
        } else if a >= FS && a + n as u64 <= FS + FS_LEN as u64 {
            // Only fs:0x28 is modelled (the stack guard).  The handlers hash
            // stack slots that still hold a saved guard, so a fixed value
            // selects a different walk: WB_GATE_CANARY carries the native
            // process's guard for same-run replay.
            if a - FS == 0x28 {
                static GUARD: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
                return Ok(*GUARD.get_or_init(|| {
                    std::env::var("WB_GATE_CANARY")
                        .ok()
                        .and_then(|v| {
                            u64::from_str_radix(v.trim_start_matches("0x"), 16).ok()
                        })
                        .unwrap_or(0)
                }));
            }
            return Ok(0);
        } else if a >= ANON_LO && a + n as u64 <= ANON_HI {
            let mut v = 0u64;
            for i in 0..n {
                v |= (self.anon_read(a + i as u64) as u64) << (8 * i);
            }
            return Ok(v);
        } else {
            return Err(format!("read {n} @ {a:#x}"));
        };
        Ok(match n {
            1 => src[0] as u64,
            2 => u16::from_le_bytes([src[0], src[1]]) as u64,
            4 => rd_u32(src, 0) as u64,
            8 => rd_u64(src, 0),
            _ => {
                let mut v = 0u64;
                for i in 0..n {
                    v |= (src[i] as u64) << (8 * i);
                }
                v
            }
        })
    }

    fn write(&mut self, a: u64, n: usize, v: u64) -> Result<(), String> {
        let a = Self::norm(a);
        if self.log_writes {
            self.writes.push((a, n as u32, v));
        }
        let dst: &mut [u8] = if a >= RW_LO && a + n as u64 <= RW_HI {
            &mut self.rw[(a - RW_LO) as usize..]
        } else if a >= OBJ_WIN && a + n as u64 <= OBJ_WIN + OBJ_LEN_WIN as u64 {
            &mut self.obj[(a - OBJ_WIN) as usize..]
        } else if a >= STACK && a + n as u64 <= STACK + STACK_LEN as u64 {
            &mut self.stack[(a - STACK) as usize..]
        } else if a >= OUT_PAGE && a + n as u64 <= OUT_PAGE + OUT_LEN as u64 {
            &mut self.out[(a - OUT_PAGE) as usize..]
        } else if a >= HEAP && a + n as u64 <= HEAP + HEAP_LEN as u64 {
            &mut self.heap[(a - HEAP) as usize..]
        } else if a >= FS && a + n as u64 <= FS + FS_LEN as u64 {
            return Ok(());
        } else if a >= ANON_LO && a + n as u64 <= ANON_HI {
            for i in 0..n {
                self.anon_write(a + i as u64, (v >> (8 * i)) as u8);
            }
            return Ok(());
        } else {
            return Err(format!("write {n} @ {a:#x}"));
        };
        for i in 0..n {
            dst[i] = (v >> (8 * i)) as u8;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- VM
#[derive(Clone, Copy, Default)]
struct Flags {
    cf: bool,
    zf: bool,
    sf: bool,
    of: bool,
}

fn sign_ext(v: u64, bits: u32) -> i128 {
    if bits >= 64 {
        v as i64 as i128
    } else {
        let sh = 64 - bits;
        ((v << sh) as i64 >> sh) as i128
    }
}
fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// The bounded 1.18.4 gate model.
pub struct Gate184 {
    p: &'static Program,
    mem: Mem,
    regs: [u64; 16],
    f: Flags,
    pc: usize,
    max_steps: u64,
    gate_runs: u64,
    sys_a: Vec<[u64; 2]>,
    sys_b: Vec<[u8; 0x90]>,
    sys_ia: usize,
    sys_ib: usize,
    // Live-replay out buffer priming: bytes copied into the out page after
    // it is zeroed (empty = all zero, the synthetic recipes' state).
    out_init: Vec<u8>,
    // Opt-in same-run trace (WB_GATE_DISP): one line per dispatcher round
    // and per platform-input consumption, tagged with the recipe-call index.
    trace_path: Option<std::path::PathBuf>,
    cur_call: u32,
    round: u32,
    disp_log: Vec<(u32, u32, u32, u32, u32)>,
    sys_log: Vec<(u32, u32, u32, u32)>,
    // Opt-in per-round object snapshot (WB_GATE_OBJDUMP): 0x310 bytes per
    // dispatcher round, taken at the dispatch trap before the handler runs.
    obj_dump: Option<std::path::PathBuf>,
    obj_log: Vec<u8>,
    // Handler probe (WB_GATE_PROBE="call,round,target_hex"): capture the
    // entry/exit register state and every Mem::write of one dispatch
    // handler invocation.
    probe: Option<(u32, u32, u64)>,
    probe_out: Option<std::path::PathBuf>,
    probe_pending: bool,
    probing: bool,
    probe_entry: Option<([u64; 16], u64)>,
    probe_exit: Option<([u64; 16], u64)>,
    probe_mem_ent: Option<Vec<u8>>,
    probe_mem_ext: Option<Vec<u8>>,
}

impl Gate184 {
    pub fn new() -> Self {
        Gate184 {
            p: &PROGRAM,
            mem: Mem::new(),
            regs: [0; 16],
            f: Flags::default(),
            pc: 0,
            max_steps: 400_000_000,
            gate_runs: 0,
            sys_a: Vec::new(),
            sys_b: Vec::new(),
            sys_ia: 0,
            sys_ib: 0,
            out_init: Vec::new(),
            trace_path: std::env::var_os("WB_GATE_DISP").map(std::path::PathBuf::from),
            cur_call: u32::MAX,
            round: 0,
            disp_log: Vec::new(),
            sys_log: Vec::new(),
            obj_dump: std::env::var_os("WB_GATE_OBJDUMP").map(std::path::PathBuf::from),
            obj_log: Vec::new(),
            probe: std::env::var("WB_GATE_PROBE").ok().and_then(|v| {
                let p: Vec<&str> = v.split(',').collect();
                if p.len() != 3 {
                    return None;
                }
                Some((
                    p[0].parse().ok()?,
                    p[1].parse().ok()?,
                    u64::from_str_radix(p[2].trim_start_matches("0x"), 16).ok()?,
                ))
            }),
            probe_out: std::env::var_os("WB_GATE_PROBE_OUT")
                .map(std::path::PathBuf::from),
            probe_pending: false,
            probing: false,
            probe_entry: None,
            probe_exit: None,
            probe_mem_ent: None,
            probe_mem_ext: None,
        }
        .with_sys_inputs()
    }

    /// The captured platform inputs are the recipe's environment, like the
    /// keyed banks: replay them in order at the two call sites.
    fn with_sys_inputs(mut self) -> Self {
        if SYS.len() >= 4 {
            let na = u32::from_le_bytes(SYS[0..4].try_into().unwrap()) as usize;
            let mut o = 4usize;
            if SYS.len() >= o + 16 * na + 4 {
                for _ in 0..na {
                    let sec = u64::from_le_bytes(SYS[o..o + 8].try_into().unwrap());
                    let usec = u64::from_le_bytes(SYS[o + 8..o + 16].try_into().unwrap());
                    self.sys_a.push([sec, usec]);
                    o += 16;
                }
                let nb = u32::from_le_bytes(SYS[o..o + 4].try_into().unwrap()) as usize;
                o += 4;
                if SYS.len() >= o + 0x90 * nb {
                    for _ in 0..nb {
                        let mut b = [0u8; 0x90];
                        b.copy_from_slice(&SYS[o..o + 0x90]);
                        self.sys_b.push(b);
                        o += 0x90;
                    }
                }
            }
        }
        self
    }

    /// Serve one platform call the image cannot compute: gettimeofday /
    /// fstat values captured from the native replay. Both return 0.
    fn sys_feed(&mut self, site: u64) -> Result<(), String> {
        let trace = self.trace_path.is_some();
        match site {
            0x41cb52 => {
                let seq = self.sys_ia;
                if let Some(v) = self.sys_a.get(self.sys_ia).copied() {
                    self.sys_ia += 1;
                    if trace {
                        self.sys_log.push((0, self.cur_call, self.round, seq as u32));
                    }
                    let p = self.regs[6];
                    self.mem.write(p, 8, v[0])?;
                    self.mem.write(p + 8, 8, v[1])?;
                } else if trace {
                    self.sys_log.push((2, self.cur_call, self.round, seq as u32));
                }
            }
            0x49128d => {
                let seq = self.sys_ib;
                if let Some(v) = self.sys_b.get(self.sys_ib).copied() {
                    self.sys_ib += 1;
                    if trace {
                        self.sys_log.push((1, self.cur_call, self.round, seq as u32));
                    }
                    self.mem.write(
                        self.regs[2],
                        0x90,
                        u64::from_le_bytes(v[0..8].try_into().unwrap()),
                    )?;
                    for i in 1..0x90 / 8 {
                        let w = u64::from_le_bytes(v[8 * i..8 * i + 8].try_into().unwrap());
                        self.mem.write(self.regs[2] + 8 * i as u64, 8, w)?;
                    }
                } else if trace {
                    self.sys_log.push((3, self.cur_call, self.round, seq as u32));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Prime the out buffer contents for the next call (live replay).
    pub fn set_out_init(&mut self, bytes: &[u8]) {
        self.out_init.clear();
        self.out_init.extend_from_slice(bytes);
    }

    /// One dispatcher call. Returns the gate verdict (nonzero = accept) and,
    /// on accept, writes the tag-derived digest to `*out`.
    pub fn call(
        &mut self,
        banks: &Banks,
        obj: &mut [u8; crate::OBJ_LEN],
        out: &mut u32,
        tag: u32,
        arg: u32,
        val: u32,
        flag: u32,
    ) -> u32 {
        self.cur_call = self.cur_call.wrapping_add(1);
        self.round = 0;
        let o = (OBJ_BASE - OBJ_WIN) as usize;
        // The live object sits in a 0x310-byte malloc chunk; handlers read
        // the chunk-size word at obj-8 (0x310 | PREV_INUSE).
        self.mem.obj[o - 8..o].copy_from_slice(&0x311u64.to_le_bytes());
        self.mem.obj[o..o + crate::OBJ_LEN].copy_from_slice(obj);
        for i in 0..OUT_LEN / 8 {
            self.mem.write(OUT_PAGE + 8 * i as u64, 8, 0).unwrap();
        }
        if !self.out_init.is_empty() {
            for (i, &b) in self.out_init.iter().enumerate() {
                self.mem.write(OUT_PAGE + i as u64, 1, b as u64).unwrap();
            }
        }
        self.regs = [0; 16];
        self.f = Flags::default();
        self.regs[4] = ENTRY_SP;
        self.regs[7] = OBJ_BASE;
        self.regs[6] = OUT_PAGE;
        self.regs[2] = tag as u64;
        self.regs[1] = arg as u64;
        self.regs[8] = val as u64;
        self.regs[9] = flag as u64;
        self.mem.write(ENTRY_SP, 8, RET_VA).unwrap();
        let r = self.run(banks, self.p.transform as usize);
        let verdict = self.regs[0] as u32;
        obj.copy_from_slice(&self.mem.obj[o..o + crate::OBJ_LEN]);
        if let Err(e) = r {
            panic!(
                "walk184gate: {e} pc={} va={:#x} regs={:x?}",
                self.pc,
                va_of(self.pc),
                self.regs
            );
        }
        if verdict != 0 {
            *out = self.mem.read(OUT_PAGE, 4).unwrap() as u32;
        } else {
            *out = 0;
        }
        verdict
    }

    fn run(&mut self, banks: &Banks, start: usize) -> Result<(), String> {
        let mut pc = start;
        let mut steps: u64 = 0;
        loop {
            steps += 1;
            if steps > self.max_steps {
                return Err(format!(
                    "step limit at pc {pc} gate_runs={}",
                    self.gate_runs
                ));
            }
            if pc >= self.p.ops.len() {
                return Err(format!("pc {pc:#x} out of range"));
            }
            let op = self.p.ops[pc];
            self.pc = pc;
            let va = va_of(pc);
            if va == 0x38e63a {
                self.gate_runs += 1;
            }
            match op.op {
                1 => {} // nop
                2 => {
                    let v = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, v)?;
                }
                3 => {
                    let a = self.ea(op.sr, op.si, op.ssc, op.sv)?;
                    self.write_val(1, op.ds, op.dr, 0xff, 0, op.dsh, 0, a)?;
                }
                4 | 5 => {
                    let v = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let sb = op.ss as u32 * 8;
                    let v = if op.op == 4 {
                        v & mask(sb)
                    } else {
                        sign_ext(v & mask(sb), sb) as u64
                    };
                    self.write_val(1, op.ds, op.dr, 0xff, 0, op.dsh, 0, v)?;
                }
                6 | 7 | 8 | 9 | 10 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let b = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let bits = op.ds as u32 * 8;
                    let r = match op.op {
                        6 => self.alu_add(a, b, bits),
                        7 => self.alu_sub(a, b, bits),
                        8 => self.logic(a & b, bits),
                        9 => self.logic(a | b, bits),
                        _ => self.logic(a ^ b, bits),
                    };
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                11 | 12 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let b = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let bits = op.ds as u32 * 8;
                    if op.op == 11 {
                        self.alu_sub(a, b, bits);
                    } else {
                        self.logic(a & b, bits);
                    }
                }
                13 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let bits = op.ds as u32 * 8;
                    let m = mask(bits);
                    let r = 0u64.wrapping_sub(a) & m;
                    self.f.cf = (a & m) != 0;
                    self.f.zf = r == 0;
                    self.f.sf = (r >> (bits - 1)) & 1 != 0;
                    self.f.of = (a & m) == (1u64 << (bits - 1));
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                14 | 15 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let bits = op.ds as u32 * 8;
                    let m = mask(bits);
                    let sign = 1u64 << (bits - 1);
                    let r = if op.op == 14 {
                        a.wrapping_add(1) & m
                    } else {
                        a.wrapping_sub(1) & m
                    };
                    self.f.zf = r == 0;
                    self.f.sf = (r & sign) != 0;
                    self.f.of = if op.op == 14 {
                        (r & sign) != 0 && (a & sign) == 0
                    } else {
                        (r & sign) == 0 && (a & sign) != 0
                    };
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                16 | 17 => {
                    let (a, b) = if op.op == 17 {
                        (
                            self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?,
                            op.dv,
                        )
                    } else {
                        (
                            self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?,
                            self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?,
                        )
                    };
                    let bits = op.ds as u32 * 8;
                    let m = mask(bits);
                    let r = (a & m).wrapping_mul(b & m) & m;
                    let wide = sign_ext(a & m, bits) * sign_ext(b & m, bits);
                    self.f.cf = wide != sign_ext(r, bits);
                    self.f.of = self.f.cf;
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                18 | 19 | 20 | 60 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let b = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let bits = op.ds as u32 * 8;
                    let m = mask(bits);
                    let cnt = (b & (bits as u64 - 1)) as u32;
                    let a = a & m;
                    let r = match op.op {
                        18 => (a << cnt) & m,
                        19 => (a >> cnt) & m,
                        60 => (sign_ext(a, bits) >> cnt) as u64 & m,
                        _ => {
                            if cnt == 0 {
                                a
                            } else {
                                ((a << cnt) | (a >> (bits - cnt))) & m
                            }
                        }
                    };
                    if cnt > 0 {
                        match op.op {
                            18 => {
                                self.f.cf = (a >> (bits - cnt)) & 1 != 0;
                                self.f.of = ((r >> (bits - 1)) & 1 != 0) != self.f.cf;
                            }
                            19 | 60 => self.f.cf = (a >> (cnt - 1)) & 1 != 0,
                            _ => self.f.cf = (r & 1) != 0,
                        }
                    }
                    self.f.zf = r == 0;
                    self.f.sf = (r >> (bits - 1)) & 1 != 0;
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                21 => {
                    let v = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let sp = self.regs[4] - 8;
                    self.regs[4] = sp;
                    self.mem.write(sp, 8, v)?;
                }
                22 => {
                    let sp = self.regs[4];
                    let v = self.mem.read(sp, 8)?;
                    self.regs[4] = sp + 8;
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, v)?;
                }
                23 => {
                    let sp = self.regs[4] - 8;
                    self.regs[4] = sp;
                    self.mem.write(sp, 8, va_of(pc + 1))?;
                    pc = op.target as usize;
                    continue;
                }
                24 => {
                    let sp = self.regs[4];
                    let v = self.mem.read(sp, 8)?;
                    self.regs[4] = sp + 8;
                    if self.probing && v == 0x38e936 {
                        self.probe_exit = Some((self.regs, self.regs[4]));
                        let lo = (OBJ_BASE - 0x40 - OBJ_WIN) as usize;
                        self.probe_mem_ext =
                            Some(self.mem.obj[lo..lo + 0x390].to_vec());
                        self.mem.log_writes = false;
                        self.probing = false;
                    }
                    if v == RET_VA {
                        return Ok(());
                    }
                    pc = row_of_va(v).ok_or_else(|| format!("ret to {v:#x} (not a known row)"))?;
                    continue;
                }
                25 => {
                    pc = op.target as usize;
                    continue;
                }
                30..=43 => {
                    if self.cond(op.op) {
                        pc = op.target as usize;
                        continue;
                    }
                }
                50 => {
                    self.write_val(
                        op.dk,
                        1,
                        op.dr,
                        op.di,
                        0,
                        op.dsh,
                        op.dv,
                        (!self.f.sf) as u64,
                    )?;
                }
                51 => {
                    if self.f.zf {
                        let v = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                        self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, v)?;
                    }
                }
                52 => {
                    if !self.f.cf {
                        let v = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                        self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, v)?;
                    }
                }
                53 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let b = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let bits = op.ds as u32 * 8;
                    self.f.cf = (a >> (b & (bits as u64 - 1))) & 1 != 0;
                }
                54 => {}
                56 => self.prim(banks, op.dv as u32)?,
                57 => {
                    let va = self.norm(self.regs[op.dv as usize]);
                    let Some(idx) = self.target_idx(va) else {
                        // Platform syscall (gettimeofday/fstat): replay the
                        // captured inputs, return 0 as the native call does.
                        self.sys_feed(va_of(pc))?;
                        self.regs[0] = 0;
                        pc += 1;
                        continue;
                    };
                    let sp = self.regs[4] - 8;
                    self.regs[4] = sp;
                    self.mem.write(sp, 8, va_of(pc + 1))?;
                    pc = idx as usize;
                    continue;
                }
                58 => {
                    return Err(format!(
                        "trap at pc {pc} va={:#x} target={:#x}",
                        va_of(pc),
                        op.dv
                    ))
                }
                59 => {
                    let idx = self.regs[op.di as usize] as usize;
                    let t = match self.p.jt.get(op.target as usize).and_then(|t| t.get(idx)) {
                        Some(&t) if t >= 0 => t as usize,
                        _ => {
                            let ent = self.mem.read(op.dv + 8 * idx as u64, 8)?;
                            row_of_va(ent).ok_or_else(|| {
                                format!("jmp table {} idx {idx} -> {ent:#x} not a row", op.target)
                            })?
                        }
                    };
                    pc = t;
                    continue;
                }
                61 => {
                    let va = self
                        .norm(self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?);
                    if self.trace_path.is_some() && va_of(pc) == 0x38e933 {
                        let sel = self.regs[op.di as usize] as u32;
                        let kind = self.regs[6] as u32;
                        self.disp_log.push((
                            self.cur_call,
                            self.round,
                            sel,
                            kind,
                            va as u32,
                        ));
                        if self.obj_dump.is_some() {
                            let o = (OBJ_BASE - OBJ_WIN) as usize;
                            self.obj_log
                                .extend_from_slice(&self.mem.obj[o..o + 0x310]);
                        }
                        if let Some((pcall, prone, ptgt)) = self.probe {
                            if !self.probing && self.probe_entry.is_none()
                                && self.cur_call == pcall && self.round == prone
                                && va as u32 == ptgt as u32
                            {
                                self.probe_pending = true;
                            }
                        }
                        self.round += 1;
                    }
                    let Some(idx) = self.target_idx(va) else {
                        // Platform syscall (gettimeofday/fstat): replay the
                        // captured inputs, return 0 as the native call does.
                        self.sys_feed(va_of(pc))?;
                        self.regs[0] = 0;
                        pc += 1;
                        continue;
                    };
                    let sp = self.regs[4] - 8;
                    self.regs[4] = sp;
                    self.mem.write(sp, 8, va_of(pc + 1))?;
                    if self.probe_pending {
                        self.probe_pending = false;
                        self.probe_entry = Some((self.regs, sp));
                        let lo = (OBJ_BASE - 0x40 - OBJ_WIN) as usize;
                        self.probe_mem_ent =
                            Some(self.mem.obj[lo..lo + 0x390].to_vec());
                        self.mem.log_writes = true;
                        self.mem.writes.clear();
                        self.probing = true;
                    }
                    pc = idx as usize;
                    continue;
                }
                63 => {
                    if self.cond(op.dv as u8) {
                        let v = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                        self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, 0, v)?;
                    }
                }
                64 => self.regs[0] = self.regs[0] as u32 as i32 as i64 as u64,
                65 => {
                    self.regs[2] = if (self.regs[0] as i64) < 0 {
                        u64::MAX
                    } else {
                        0
                    }
                }
                66 => {
                    let e = self.regs[0] as u32 as i32 as i64;
                    self.regs[2] = ((e >> 32) as u32) as u64;
                }
                67 => {
                    let v = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let bits = op.ds as u32 * 8;
                    let w = v.swap_bytes() >> (64 - bits);
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, w)?;
                }
                68 => {
                    let a = self.read_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv)?;
                    let b = self.read_val(op.sk, op.ss, op.sr, op.si, op.ssc, op.ssh, op.sv)?;
                    let bits = op.ds as u32 * 8;
                    let m = mask(bits);
                    let x = a & m;
                    let y = b & m;
                    let c = self.f.cf as u64;
                    let wide = x as u128 + y as u128 + c as u128;
                    let r = (wide as u64) & m;
                    self.f.cf = wide > m as u128;
                    self.f.zf = r == 0;
                    self.f.sf = (r >> (bits - 1)) & 1 != 0;
                    self.f.of = ((x ^ r) & (y ^ r) & (1u64 << (bits - 1))) != 0;
                    self.write_val(op.dk, op.ds, op.dr, op.di, op.dsc, op.dsh, op.dv, r)?;
                }
                69 => {
                    if op.dv != 0x40 {
                        return Err(format!("libcall {:#x}", op.dv));
                    }
                    // cpuid: program constants on the host family; the
                    // decode output is CPU-independent.
                    let leaf = self.regs[0] as u32;
                    if leaf == 0 {
                        let amd = std::fs::read_to_string("/proc/cpuinfo")
                            .map(|v| v.contains("AuthenticAMD"))
                            .unwrap_or(false);
                        let (bx, cx, dx) = if amd {
                            (0x6874_7541u64, 0x444d_4163, 0x6974_6e65)
                        } else {
                            (0x756e_6547u64, 0x6c65_746e, 0x4965_6e69)
                        };
                        self.regs[0] = 0;
                        self.regs[1] = bx;
                        self.regs[2] = cx;
                        self.regs[3] = dx;
                    } else {
                        self.regs[0] = 0;
                        self.regs[1] = 0;
                        self.regs[2] = 0;
                        self.regs[3] = 0;
                    }
                }
                70 => {
                    let v = if self.cond(op.sv as u8) { 1u64 } else { 0 };
                    self.write_val(op.dk, 1, op.dr, op.di, 0, op.dsh, op.dv, v)?;
                }
                71 => {
                    let va = self.norm(self.regs[op.dv as usize]);
                    let Some(idx) = self.target_idx(va) else {
                        return Err(format!("jmp *{va:#x} not a known row"));
                    };
                    pc = idx as usize;
                    continue;
                }
                _ => return Err(format!("bad op {} at pc {pc}", op.op)),
            }
            pc += 1;
        }
    }

    fn target_idx(&self, va: u64) -> Option<u32> {
        if let Some(r) = row_of_va(va) {
            return Some(r as u32);
        }
        self.p
            .entries
            .binary_search_by_key(&va, |(a, _)| *a)
            .ok()
            .map(|i| self.p.entries[i].1)
    }

    fn norm(&self, a: u64) -> u64 {
        Mem::norm(a)
    }

    fn cond(&self, op: u8) -> bool {
        match op {
            30 => self.f.zf,
            31 => !self.f.zf,
            32 => self.f.cf,
            33 => !self.f.cf,
            34 => self.f.cf || self.f.zf,
            35 => !self.f.cf && !self.f.zf,
            36 => self.f.sf != self.f.of,
            37 => self.f.sf == self.f.of,
            38 => self.f.zf || self.f.sf != self.f.of,
            39 => !self.f.zf && self.f.sf == self.f.of,
            40 => self.f.sf,
            41 => !self.f.sf,
            42 => self.f.of,
            43 => !self.f.of,
            _ => unreachable!(),
        }
    }

    fn alu_add(&mut self, a: u64, b: u64, bits: u32) -> u64 {
        let m = mask(bits);
        let x = a & m;
        let y = b & m;
        let wide = x as u128 + y as u128;
        let r = (wide as u64) & m;
        self.f.cf = wide > m as u128;
        self.f.zf = r == 0;
        self.f.sf = (r >> (bits - 1)) & 1 != 0;
        self.f.of = ((x ^ r) & (y ^ r) & (1u64 << (bits - 1))) != 0;
        r
    }

    fn alu_sub(&mut self, a: u64, b: u64, bits: u32) -> u64 {
        let m = mask(bits);
        let x = a & m;
        let y = b & m;
        let r = x.wrapping_sub(y) & m;
        self.f.cf = x < y;
        self.f.zf = r == 0;
        self.f.sf = (r >> (bits - 1)) & 1 != 0;
        self.f.of = ((x ^ y) & (x ^ r) & (1u64 << (bits - 1))) != 0;
        r
    }

    fn logic(&mut self, v: u64, bits: u32) -> u64 {
        let r = v & mask(bits);
        self.f.cf = false;
        self.f.of = false;
        self.f.zf = r == 0;
        self.f.sf = (r >> (bits - 1)) & 1 != 0;
        r
    }

    fn ea(&self, base: u8, index: u8, scale: u8, disp: u64) -> Result<u64, String> {
        let mut a = disp;
        if base != 0xff {
            a = a.wrapping_add(self.regs[base as usize]);
        }
        if index != 0xff {
            a = a.wrapping_add(self.regs[index as usize] << scale);
        }
        Ok(a)
    }

    fn read_reg(&self, r: u8, size: u8, shift: u8) -> u64 {
        if size >= 8 {
            self.regs[r as usize]
        } else {
            (self.regs[r as usize] >> shift) & mask(size as u32 * 8)
        }
    }

    fn read_val(
        &self,
        kind: u8,
        size: u8,
        r: u8,
        index: u8,
        scale: u8,
        shift: u8,
        imm: u64,
    ) -> Result<u64, String> {
        match kind {
            1 => Ok(self.read_reg(r, size, shift)),
            2 => Ok(imm & mask(size as u32 * 8)),
            3 => {
                let a = self.ea(r, index, scale, imm)?;
                self.mem.read(a, size as usize)
            }
            _ => Err(format!("read kind {kind}")),
        }
    }

    fn write_val(
        &mut self,
        kind: u8,
        size: u8,
        r: u8,
        index: u8,
        scale: u8,
        shift: u8,
        disp: u64,
        v: u64,
    ) -> Result<(), String> {
        match kind {
            1 => {
                if size >= 8 {
                    self.regs[r as usize] = v;
                } else if size == 4 {
                    self.regs[r as usize] = v & 0xffff_ffff;
                } else {
                    let m = mask(size as u32 * 8) << shift;
                    self.regs[r as usize] =
                        (self.regs[r as usize] & !m) | ((v & mask(size as u32 * 8)) << shift);
                }
                Ok(())
            }
            3 => {
                let a = self.ea(r, index, scale, disp)?;
                self.mem.write(a, size as usize, v)
            }
            _ => Err(format!("write kind {kind}")),
        }
    }

    fn r16(&self, a: u64) -> Result<[u8; 16], String> {
        let mut b = [0u8; 16];
        for i in 0..16 {
            b[i] = self.mem.read(a + i as u64, 1)? as u8;
        }
        Ok(b)
    }

    fn w12(&mut self, a: u64, v: &[u8; 12]) -> Result<(), String> {
        for i in 0..12 {
            self.mem.write(a + i as u64, 1, v[i] as u64)?;
        }
        Ok(())
    }

    fn prim(&mut self, banks: &Banks, id: u32) -> Result<(), String> {
        match id {
            1 => {
                // 0x393a80(out=rdi, arg=rsi)
                let out = self.regs[7];
                let b = crate::prep(self.regs[6] as u32);
                self.w12(out, (&b[0..12]).try_into().unwrap())?;
                self.regs[0] = out;
            }
            3 | 4 | 5 => {
                // 0x393d30 fold / 0x393f90 squeeze / 0x3941f0 core:
                // (p1=rdi const side, p2=rsi key side, out=rdx, kt=rcx)
                let p1 = self.r16(self.regs[7])?;
                let p2 = self.r16(self.regs[6])?;
                let mut k64 = [0u8; 64];
                for j in 0..4 {
                    let b = self.r16(self.regs[1] + 16 * j as u64)?;
                    k64[16 * j..16 * (j + 1)].copy_from_slice(&b);
                }
                let v = match id {
                    3 => Variant::Fold,
                    4 => Variant::Squeeze,
                    _ => Variant::Core,
                };
                let out = crate::feistel(v, banks, &p2, &p1, &k64);
                self.w12(self.regs[2], &out)?;
                self.regs[0] = 0;
            }
            6 => {
                // 0x393a30(blk=rdi) -> eax
                let b = self.r16(self.regs[7])?;
                self.regs[0] = crate::compact(&b) as u64;
            }
            _ => return Err(format!("prim {id}")),
        }
        Ok(())
    }
}

impl Default for Gate184 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Gate184 {
    /// Write the opt-in same-run trace (`WB_GATE_DISP`). Format:
    ///   u32 magic "WBSV", u32 version=1, u32 0, u32 n_sys, u32 n_disp
    ///   n_sys  x { u32 kind, u32 call, u32 round, u32 idx }
    ///              0/1 = gettimeofday/fstat consumed, 2/3 = exhausted
    ///   n_disp x { u32 call, u32 round, u32 sel, u32 kind, u32 target_va }
    fn drop(&mut self) {
        use std::io::Write;
        if let Some(p) = self.trace_path.as_ref() {
            let Ok(mut f) = std::fs::File::create(p) else {
                return;
            };
            let mut buf = Vec::new();
            buf.extend_from_slice(&0x5653_4257u32.to_le_bytes());
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&(self.sys_log.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(self.disp_log.len() as u32).to_le_bytes());
            for &(kind, call, round, idx) in &self.sys_log {
                for v in [kind, call, round, idx] {
                    buf.extend_from_slice(&v.to_le_bytes());
                }
            }
            for &(call, round, sel, kind, target) in &self.disp_log {
                for v in [call, round, sel, kind, target] {
                    buf.extend_from_slice(&v.to_le_bytes());
                }
            }
            let _ = f.write_all(&buf);
        }
        if let Some(p) = self.obj_dump.as_ref() {
            let Ok(mut f) = std::fs::File::create(p) else {
                return;
            };
            let mut buf = Vec::with_capacity(8 + self.obj_log.len());
            buf.extend_from_slice(b"WBO1");
            buf.extend_from_slice(&(self.obj_log.len() as u32 / 0x310).to_le_bytes());
            buf.extend_from_slice(&self.obj_log);
            let _ = f.write_all(&buf);
        }
        if let Some(p) = self.probe_out.as_ref() {
            let Some((ent, ent_sp)) = self.probe_entry else {
                return;
            };
            let (ext, ext_sp) = match self.probe_exit {
                Some((r, s)) => (r, s),
                None => ([0u64; 16], 0),
            };
            let Ok(mut f) = std::fs::File::create(p) else {
                return;
            };
            let mut buf = Vec::new();
            buf.extend_from_slice(&0x5650_5357u32.to_le_bytes()); // "WSPV"
            buf.extend_from_slice(&1u32.to_le_bytes());
            buf.extend_from_slice(
                &(1u32 | if self.probe_exit.is_some() { 2 } else { 0 }).to_le_bytes(),
            );
            buf.extend_from_slice(&(self.mem.writes.len() as u32).to_le_bytes());
            for v in [ent_sp, ext_sp, OBJ_BASE, 0, 0] {
                buf.extend_from_slice(&v.to_le_bytes());
            }
            for v in ent.iter().chain(ext.iter()) {
                buf.extend_from_slice(&v.to_le_bytes());
            }
            let zero = [0u8; 0x390];
            let me = self.probe_mem_ent.as_deref().unwrap_or(&zero);
            let mx = self.probe_mem_ext.as_deref().unwrap_or(&zero);
            buf.extend_from_slice(me);
            buf.extend_from_slice(mx);
            for &(a, n, v) in &self.mem.writes {
                buf.extend_from_slice(&a.to_le_bytes());
                buf.extend_from_slice(&n.to_le_bytes());
                buf.extend_from_slice(&0u32.to_le_bytes());
                buf.extend_from_slice(&v.to_le_bytes());
            }
            let _ = f.write_all(&buf);
        }
    }
}
