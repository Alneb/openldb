//! Offline model of makemkvcon 1.18.4's whitebox op engine
//! (`FUN_0048de60` @ vaddr 0x38de60, decomp addr +0x100000).
//!
//! Provenance (WHITEBOX 20-21):
//! - primitives transcribed from `makemkv/1.18.4/decomp/func_393*.c` with
//!   semantics fixed against the disassembly; capture-validated in
//!   `python/dynamic/wb/{wb_model,sponge}.py` (100% vs the img2 process
//!   capture and the emulated warm core);
//! - table banks extracted from the shipped binary's `.rodata`
//!   (vaddr == file offset, ELF PT_LOAD-asserted, cross-checked against the
//!   capture) and ANF-reduced in `tables.rs` (generated, do not edit);
//! - the store op's 18 fold steps + IV layout from `func_38de60.c`;
//! - the walk (`func_38e560.c`) gates on a *constant*: its const-side input
//!   is `obj+0xb4`, which `store_folds` rewrites to the same after9 IV on
//!   every call, and its per-step state advance `FUN_00493a20` is a bare
//!   `ret` in the shipped binary. For well-formed op sequences the gate is
//!   therefore call-invariant and passes on iteration 0 (`FUN_0048e860`
//!   never runs). The acceptance vectors pin this; if a vector ever shows
//!   `rax == 0`, the one-shot walk model is insufficient and the 8e860
//!   handler chain must be ported.
//!
//! Call ABI (native): `rdi`=obj, `rsi`=out, `rdx`=tag, `rcx`=idx,
//! `r8`=word, `r9`=flag. `call` mirrors the native out semantics: `*out` is
//! written only when the walk gate passes, so a failed gate leaves the
//! caller's primed value observable - exactly what the recipe checks test.
//!
//! No key material lives here: everything is program constants plus the
//! caller-supplied op stream.
#![forbid(unsafe_code)]

pub mod obj0;
mod tables_rt;
#[cfg(feature = "walk17-blobs")]
pub mod walk17;
/// Bounded 1.18.4 dispatcher/gate VM (test-only blobs).
#[cfg(feature = "walk184gate-blobs")]
pub mod walk184gate;

use tables_rt::AnfTable;

/// Low vaddr of the consts blob (`CONSTS[0]` == .rodata byte at 0x1f5efc).
const CONSTS_LO: u32 = 0x1f5efc;

// ---------------------------------------------------------------- tags
// Tag vocabulary (lib.rs / eng.py).
// 1.18.4 vocabulary (measured natively, Continuation 17; the 1.17.6
// constants 0xa0d9d56b/0x19963f07/0x5effc093/0xe8cf39e7/0x7128a6b3/
// 0x9b3cf6df appear nowhere in the 1.18.4 binary).
pub const ABSORB: u32 = 0x1ef09df8;
pub const MID: u32 = 0xfbaf0a3a;
pub const SQUEEZE_WORD: u32 = 0x76e0e610;
/// absorb sub-id base: native a4 = ABSORB_BASE + i (a3 = the word itself)
pub const ABSORB_BASE: u32 = 0x3f648d06;
/// squeeze sub-id base and fixed tail arg: a3 = SQZ_BASE + i, a4 = SQZ_ARG
pub const SQZ_BASE: u32 = 0x578be4f0;
pub const SQZ_ARG: u32 = 0xe5ef2b38;
/// mid sub-id = signed per-record value; dispatcher args =
/// (id - MID_OFF, id + 2). The static decode recipe = id -2.
pub const MID_OFF: u32 = 0x6a8ce10f;
pub const DECODE_MID_ID: i32 = -2;
/// synthetic unwrap vectors replay id -2 as well (native unwrap mid ids
/// are per-record; banked vectors pin id -2)
pub const UNITKEY_MID_ID: i32 = -2;

pub fn mid_args(id: i32) -> (u32, u32) {
    ((id as i64 - MID_OFF as i64) as u32, (id as i64 + 2) as u32)
}

/// obj extent the recipes touch (native engine block is larger).
pub const OBJ_LEN: usize = 0x310;

/// The engine object block. A fresh engine starts from the warm core
/// ctor's state (`obj0::PRISTINE_OBJ`): the core folds read each slot's
/// prior content as their key-side input, so the initial state is part of
/// the computation. The acceptance vectors pin this (obj snapshots).
#[derive(Clone)]
pub struct Obj(pub Box<[u8; OBJ_LEN]>);

impl Default for Obj {
    fn default() -> Self {
        Obj(Box::new(obj0::PRISTINE_OBJ))
    }
}

// ---------------------------------------------------------------- tables
/// Expanded flat table banks (live index cube per slot).
pub struct Banks {
    /// fold variant (func_00393d30): F1, B1, G1, H1, F2, E1, G2, H2
    pub fold: [Vec<u32>; 8],
    /// core variant (func_003941f0): A, B, C, D, F, E, G, H
    pub core: [Vec<u32>; 8],
    /// squeeze variant (func_00393f90): A2, B2, C2, D2, F2', E2, G2', H2'
    pub squeeze: [Vec<u32>; 8],
}

/// Rebuild the flat live table from the ANF-reduced form: scatter the
/// coefficients at their monomial positions, then invert the Mobius
/// transform (it is an involution over GF(2)).
pub fn expand(t: &AnfTable) -> Vec<u32> {
    let n = 1usize << t.bits;
    let mut v = vec![0u32; n];
    let mut k = 0usize;
    for (wi, &w) in t.nz.iter().enumerate() {
        let mut w = w;
        while w != 0 {
            let x = wi * 64 + w.trailing_zeros() as usize;
            v[x] = t.coeffs[k];
            k += 1;
            w &= w - 1;
        }
    }
    debug_assert_eq!(k, t.coeffs.len(), "coeff count must match nz popcount");
    for i in 0..t.bits as usize {
        let bit = 1usize << i;
        for x in 0..n {
            if x & bit != 0 {
                v[x] ^= v[x ^ bit];
            }
        }
    }
    v
}

impl Banks {
    /// Expand all 24 reduced tables once at init.
    ///
    /// Panics with the generator's message when the tables are unavailable;
    /// callers that can report the failure use [`Banks::try_new`].
    pub fn new() -> Self {
        Self::try_new().unwrap_or_else(|e| panic!("ldb-wb: {e}"))
    }

    /// Expand all 24 reduced tables from the runtime pack.
    pub fn try_new() -> Result<Self, String> {
        let t = tables_rt::get()?;
        let mut it = t.banks.iter();
        let mut next8 = || {
            std::array::from_fn(|_| expand(it.next().expect("table count checked by the loader")))
        };
        Ok(Banks {
            fold: next8(),
            core: next8(),
            squeeze: next8(),
        })
    }

    /// Test-only: build the banks from the keyed 1.18.4 module image
    /// (`wb_replay184.so` WB_DUMP_BANKS output: 24 blocks in wb_anf ALLOC
    /// order, `ALLOC[i]` u32 words each; the static lookup uses the first
    /// `LEN[i]` words of each block).
    pub fn from_keyed(data: &[u8]) -> Option<Self> {
        const ALLOC: [usize; 24] = [
            32, 8192, 256, 256, 32, 8192, 256, 256, 128, 8192, 256, 256, 32, 8192, 256, 256, 128,
            8192, 256, 256, 8, 2048, 16, 16,
        ];
        const LEN: [usize; 24] = [
            32, 1024, 64, 64, 32, 8192, 64, 64, 128, 8192, 256, 256, 32, 8192, 64, 64, 128, 8192,
            256, 256, 8, 2048, 16, 16,
        ];
        let mut off = 0usize;
        let mut tabs: Vec<Vec<u32>> = Vec::with_capacity(24);
        for i in 0..24 {
            let need = ALLOC[i] * 4;
            if off + need > data.len() {
                return None;
            }
            let mut v = Vec::with_capacity(LEN[i]);
            for k in 0..LEN[i] {
                let o = off + 4 * k;
                v.push(u32::from_le_bytes([
                    data[o],
                    data[o + 1],
                    data[o + 2],
                    data[o + 3],
                ]));
            }
            tabs.push(v);
            off += need;
        }
        let mut it = tabs.into_iter();
        let mut next8 = || -> [Vec<u32>; 8] { std::array::from_fn(|_| it.next().unwrap()) };
        let fold = next8();
        let core = next8();
        let squeeze = next8();
        Some(Banks {
            fold,
            core,
            squeeze,
        })
    }
}

impl Default for Banks {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Variant {
    Fold,
    Core,
    Squeeze,
}

// ---------------------------------------------------------------- consts
/// 16-B slice of the consts blob at .rodata vaddr `va`.
pub fn consts16(va: u32) -> [u8; 16] {
    let o = (va - CONSTS_LO) as usize;
    let mut b = [0u8; 16];
    b.copy_from_slice(&tables_rt::consts()[o..o + 16]);
    b
}

/// 64-B round-key table at .rodata vaddr `va`.
pub fn kt64(va: u32) -> [u8; 64] {
    let o = (va - CONSTS_LO) as usize;
    let mut b = [0u8; 64];
    b.copy_from_slice(&tables_rt::consts()[o..o + 64]);
    b
}

// Walk salts (func_38e560.c locals; only the first 12 bytes are ever read
// by the round functions - rounds read dwords at byte offsets 0/4/8).
/// local_78/local_70: 0x1f3473e4986163ea / 0x398c76b8
const SALT_A: [u8; 16] = [
    0xea, 0x63, 0x61, 0x98, 0xe4, 0x73, 0x34, 0x1f, 0xb8, 0x76, 0x8c, 0x39, 0, 0, 0, 0,
];
/// local_68/local_60: 0x7b2a65206b0e5157 / 0x6b9a8b5f
const SALT_C: [u8; 16] = [
    0x57, 0x51, 0x0e, 0x6b, 0x20, 0x65, 0x2a, 0x7b, 0x5f, 0x8b, 0x9a, 0x6b, 0, 0, 0, 0,
];
/// local_88/local_80: 0x4aa6add80147feaf / 0x73eff848 (inner counter block
/// only - unreachable while the gate passes on iteration 0; kept as
/// documentation of the full walk contract).
#[allow(dead_code)]
const SALT_B: [u8; 16] = [
    0xaf, 0xfe, 0x47, 0x01, 0xd8, 0xad, 0xa6, 0x4a, 0x48, 0xf8, 0xef, 0x73, 0, 0, 0, 0,
];

// ---------------------------------------------------------------- primitives
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn words16(b: &[u8; 16]) -> [u32; 4] {
    [u32le(b, 0), u32le(b, 4), u32le(b, 8), u32le(b, 12)]
}

/// func_00393a80 / sponge.prep: spread the 32 arg bits into a 16-byte block.
pub fn prep(arg: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    for k in 0..32u32 {
        if (arg >> k) & 1 != 0 {
            let off = ((k + 8) >> 4) * 4;
            let bit = (0x10 + 2 * k) & 0x1e;
            b[(off + (bit >> 3)) as usize] |= 1 << (bit & 7);
        }
    }
    b
}

/// func_00393a30 / sponge.compact: compress a 12-byte state back to a u32
/// (only dwords 0..2 are read; `blk` may be longer).
pub fn compact(blk: &[u8]) -> u32 {
    assert!(blk.len() >= 12, "compact needs 12 bytes");
    let mut out = 0u32;
    for i in 0..32u32 {
        let off = ((i + 8) >> 4) as usize * 4;
        let bit = (0x10 + 2 * i) & 0x1e;
        if (u32le(blk, off) >> bit) & 1 != 0 {
            out |= 1 << i;
        }
    }
    out
}

/// One 40-round round-function instance (sponge.RoundFn.run).
///
/// `inp16` = param_2 side ("key"), `salt16` = param_1 side ("const"),
/// matching the native ABI of 393d30/3941f0/393f90. The key-side words are
/// latched before the accumulator is written, so `inp16` may alias the
/// destination (the native code does; the capture-validated model reads
/// unmodified values).
pub fn feistel(
    v: Variant,
    b: &Banks,
    inp16: &[u8; 16],
    salt16: &[u8; 16],
    kt: &[u8; 64],
) -> [u8; 12] {
    let inp = words16(inp16);
    let sal = words16(salt16);
    let mut acc = [0u32; 3];
    // asm: mov (%rsi),%eax; xor (%rdi),%eax; and $0xffff0000 -> out word 2
    acc[2] = (inp[0] ^ sal[0]) & 0xffff0000;
    let t: &[Vec<u32>; 8] = match v {
        Variant::Fold => &b.fold,
        Variant::Core => &b.core,
        Variant::Squeeze => &b.squeeze,
    };
    let mut u2 = 0u32;
    let mut u7 = 0u32;
    for r in 0..40u32 {
        let kb = kt[(r >> 1) as usize] as u32;
        let keysel = if r & 1 == 0 { kb * 8 } else { kb >> 1 };
        let wix = (r >> 4) as usize; // word slot: 0 x16, 4 x16, 8 x8
        let bb = (2 * r) & 0x1e;
        let inp_dw = inp[wix];
        let sal_dw = sal[wix];
        let p2 = (inp_dw >> bb) & 3;
        let s2 = (sal_dw >> bb) & 3;
        let (u2n, u7n, obits);
        match v {
            Variant::Fold => {
                let idx = ((u2 >> 12) & 0x3e0) | p2 | ((s2 * 2) & 6) | (keysel & 0x78);
                u2n = t[0][((u2 >> 12) & 0x1f) as usize]
                    ^ t[1][idx as usize]
                    ^ t[2][((u2 >> 6) & 0x3f) as usize]
                    ^ t[3][(u2 & 0x3f) as usize];
                let eidx =
                    ((u7 >> 8) & 0x1e00) | kt[(0x14 + r) as usize] as u32 | ((u2n >> 16) & 0x1c0);
                u7n = t[4][((u7 >> 12) & 0x1f) as usize]
                    ^ t[5][eidx as usize]
                    ^ t[6][((u7 >> 6) & 0x3f) as usize]
                    ^ t[7][(u7 & 0x3f) as usize];
                obits = (u7n >> 0x15) & 3;
            }
            Variant::Core => {
                let idx = ((((u2 >> 16) & 0x1f80) | p2) + s2 * 4) | (keysel & 0x78);
                u2n = t[0][((u2 >> 16) & 0x7f) as usize]
                    ^ t[1][idx as usize]
                    ^ t[2][((u2 >> 8) & 0xff) as usize]
                    ^ t[3][(u2 & 0xff) as usize];
                let eidx =
                    ((u7 >> 8) & 0x1e00) | kt[(0x14 + r) as usize] as u32 | ((u2n >> 0x17) & 0x1c0);
                u7n = t[4][((u7 >> 12) & 0x1f) as usize]
                    ^ t[5][eidx as usize]
                    ^ t[6][((u7 >> 6) & 0x3f) as usize]
                    ^ t[7][(u7 & 0x3f) as usize];
                obits = (u7n >> 0x15) & 3;
            }
            Variant::Squeeze => {
                let idx = ((((u2 >> 16) & 0x1f80) | p2) + s2 * 4) | (keysel & 0x78);
                u2n = t[0][((u2 >> 16) & 0x7f) as usize]
                    ^ t[1][idx as usize]
                    ^ t[2][((u2 >> 8) & 0xff) as usize]
                    ^ t[3][(u2 & 0xff) as usize];
                let eidx =
                    ((u7 >> 3) & 0x700) | kt[(0x14 + r) as usize] as u32 | ((u2n >> 0x18) & 0xe0);
                u7n = t[4][((u7 >> 8) & 7) as usize]
                    ^ t[5][eidx as usize]
                    ^ t[6][((u7 >> 4) & 0xf) as usize]
                    ^ t[7][(u7 & 0xf) as usize];
                obits = (u7n >> 0xe) & 3;
            }
        }
        acc[wix] |= obits << bb;
        u2 = u2n;
        u7 = u7n;
    }
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&acc[0].to_le_bytes());
    out[4..8].copy_from_slice(&acc[1].to_le_bytes());
    out[8..12].copy_from_slice(&acc[2].to_le_bytes());
    out
}

// ---------------------------------------------------------------- store op
/// 18 fold steps: (src, salt_va, fold_kt_va, slot_off, core_kt_va);
/// src: 3 = tag, 4 = idx(arg), 5 = value (dispatcher params 3/4/5).
const STEPS: [(u8, u32, u32, u32, u32); 18] = [
    (4, 0x1f5efc, 0x1f6030, 0x30, 0x1f6070),
    (4, 0x1f5f14, 0x1f60b0, 0x48, 0x1f60f0),
    (5, 0x1f5f20, 0x1f6030, 0x54, 0x1f6070),
    (4, 0x1f5f2c, 0x1f6130, 0x60, 0x1f6170),
    (3, 0x1f5f38, 0x1f61b0, 0x6c, 0x1f61f0),
    (3, 0x1f5f50, 0x1f6230, 0x84, 0x1f6270),
    (3, 0x1f5f5c, 0x1f6030, 0x90, 0x1f6070),
    (5, 0x1f5f68, 0x1f6230, 0x9c, 0x1f6270),
    (3, 0x1f5f74, 0x1f6030, 0xa8, 0x1f6070),
    (4, 0x1f5f8c, 0x1f61b0, 0xc0, 0x1f61f0),
    (4, 0x1f5f98, 0x1f62b0, 0xcc, 0x1f62f0),
    (3, 0x1f5fa4, 0x1f6330, 0xd8, 0x1f6370),
    (5, 0x1f5fb0, 0x1f63b0, 0xe4, 0x1f63f0),
    (5, 0x1f5fbc, 0x1f6430, 0xf0, 0x1f6470),
    (4, 0x1f5fc8, 0x1f64b0, 0xfc, 0x1f64f0),
    (4, 0x1f5fd4, 0x1f6130, 0x108, 0x1f6170),
    (4, 0x1f5fec, 0x1f6530, 0x120, 0x1f6570),
    (4, 0x1f5ff8, 0x1f6130, 0x12c, 0x1f6170),
];

/// 12-byte IV reseeds: (offset, qword, dword).
type Iv = (u32, u64, u32);
const IVS_START: [Iv; 2] = [
    (0x18, 0x70c8_0423_752d_bfe7, 0x420d_d0ba),
    (0x24, 0x4612_53de_ac39_a84b, 0xbb3c_857c),
];
const IVS_AFTER1: [Iv; 1] = [(0x3c, 0xc9ed_73f0_bd0c_e157, 0x5233_e71c)];
const IVS_AFTER5: [Iv; 1] = [(0x78, 0x8e37_4e9a_c549_4e8b, 0xfe64_f1a4)];
const IVS_AFTER9: [Iv; 1] = [(0xb4, 0xfebf_759d_8865_3200, 0x6ad8_b6f0)];
const IVS_AFTER16: [Iv; 1] = [(0x114, 0xae74_6d87_ed0c_2a57, 0xb61b_04f2)];
const IVS_TAIL: [Iv; 3] = [
    (0x138, 0xd039_b5a2_2cf8_2ca0, 0x47c8_7431),
    (0x144, 0x4cb7_3ddb_e610_4dca, 0x59b7_14fa),
    (0x150, 0x4117_33e3_8cea_9f44, 0xe8d2_77e2),
];

fn write_ivs(obj: &mut [u8], ivs: &[Iv]) {
    for &(off, q, d) in ivs {
        obj[off as usize..off as usize + 8].copy_from_slice(&q.to_le_bytes());
        obj[off as usize + 8..off as usize + 12].copy_from_slice(&d.to_le_bytes());
    }
}

/// The whitebox engine: expanded tables + the op dispatcher.
pub struct Engine {
    banks: Banks,
    /// Test-only: the bounded 1.18.4 dispatcher/gate VM. When present,
    /// `call` runs the real dispatcher (folds + gate + digest) instead of
    /// the documented one-shot stub `walk_gate`.
    #[cfg(feature = "walk184gate-blobs")]
    gate184: Option<std::cell::RefCell<walk184gate::Gate184>>,
}

impl Engine {
    pub fn new() -> Self {
        Engine {
            banks: Banks::new(),
            #[cfg(feature = "walk184gate-blobs")]
            gate184: None,
        }
    }

    /// Test-only: engine over supplied (keyed) banks.
    pub fn with_banks(banks: Banks) -> Self {
        Engine {
            banks,
            #[cfg(feature = "walk184gate-blobs")]
            gate184: None,
        }
    }

    /// Test-only: drive the emitted 1.18.4 dispatcher/gate VM. Keyed banks
    /// must already be installed (`with_banks`); the VM never reads key
    /// material from the repository.
    #[cfg(feature = "walk184gate-blobs")]
    pub fn with_walk184gate(mut self) -> Self {
        self.gate184 = Some(std::cell::RefCell::new(walk184gate::Gate184::new()));
        self
    }

    /// One dispatcher call (func_0038de60 with flag=0, the recipe ops).
    /// One dispatcher call. Mirrors eng.py `call`: runs the store ops, then
    /// the walk gate decides the out write - pass: `*out = digest`; fail:
    /// the native zero buffer write makes `*out = 0`. Returns `*out` after
    /// the call (the recipes' `rc`); the nonzero RAX residue on pass is CPU
    /// state the model does not reproduce (the native recipes only branch
    /// on `rax == 0`, which coincides with `*out == 0`).
    pub fn call(&self, obj: &mut Obj, out: &mut u32, tag: u32, idx: u32, word: u32) -> u32 {
        #[cfg(feature = "walk184gate-blobs")]
        if let Some(g) = &self.gate184 {
            // Native ABI: (tag, arg, value, flag). The dispatcher folds the
            // object itself, so the stub store_folds is skipped.
            let primed = *out;
            let verdict = g
                .borrow_mut()
                .call(&self.banks, &mut obj.0, out, tag, idx, word, 0);
            if tag == ABSORB {
                // Native absorbs leave the caller's primed word in `out`
                // (the harness's run_decode primes it and ignores it); only
                // the accept flag is the recipe contract here.
                *out = if verdict != 0 { primed } else { 0 };
            }
            if std::env::var_os("WB17_ENGTRACE").is_some() {
                eprintln!(
                    "ENG184 tag={tag:#x} arg={idx:#x} val={word:#x} verdict={verdict:#x} out={:#x}",
                    *out
                );
            }
            return *out;
        }
        self.store_folds(&mut obj.0[..], tag, idx, word);
        let gate = self.walk_gate(&obj.0[..]);
        if gate != 0 {
            *out = self.final_digest(&obj.0[..]);
        } else {
            *out = 0;
        }
        if std::env::var_os("WB17_ENGTRACE").is_some() {
            eprintln!(
                "ENG tag={tag:#x} idx={idx:#x} word={word:#x} gate={gate:#x} out={:#x}",
                *out
            );
        }
        *out
    }

    /// One dispatcher call with the native `flag` argument. `call` passes 0;
    /// live-capture replay needs the recorded flag (entry r9).
    #[cfg_attr(not(feature = "walk184gate-blobs"), allow(unused_variables))]
    pub fn call6(
        &self,
        obj: &mut Obj,
        out: &mut u32,
        tag: u32,
        idx: u32,
        word: u32,
        flag: u32,
    ) -> u32 {
        #[cfg(feature = "walk184gate-blobs")]
        if let Some(g) = &self.gate184 {
            let primed = *out;
            let verdict = g
                .borrow_mut()
                .call(&self.banks, &mut obj.0, out, tag, idx, word, flag);
            if tag == ABSORB {
                *out = if verdict != 0 { primed } else { 0 };
            }
            if std::env::var_os("WB17_ENGTRACE").is_some() {
                eprintln!(
                    "ENG184 tag={tag:#x} arg={idx:#x} val={word:#x} flag={flag} verdict={verdict:#x} out={:#x}",
                    *out
                );
            }
            return *out;
        }
        self.call(obj, out, tag, idx, word)
    }

    /// Prime the live gate's out buffer for the next call (live replay).
    #[cfg_attr(not(feature = "walk184gate-blobs"), allow(unused_variables))]
    pub fn set_out_init(&self, bytes: &[u8]) {
        #[cfg(feature = "walk184gate-blobs")]
        if let Some(g) = &self.gate184 {
            g.borrow_mut().set_out_init(bytes);
        }
    }

    /// The 18 fold steps + IV layout (func_0038de60 body up to the walk).
    pub fn store_folds(&self, obj: &mut [u8], tag: u32, arg: u32, value: u32) {
        write_ivs(obj, &IVS_START);
        for (i, &(src, sel, fkt, slot, ckt)) in STEPS.iter().enumerate() {
            let val = match src {
                3 => tag,
                4 => arg,
                _ => value,
            };
            // fold: 393d30(salt [p1], prep(val) [p2], acc, kt)
            let p = prep(val);
            let salt = consts16(sel);
            let acc = feistel(Variant::Fold, &self.banks, &p, &salt, &kt64(fkt));
            // core: 3941f0(acc [p1], slot [p2], slot, kt) - in-place
            let mut acc16 = [0u8; 16];
            acc16[..12].copy_from_slice(&acc);
            let mut slot16 = [0u8; 16];
            slot16.copy_from_slice(&obj[slot as usize..slot as usize + 16]);
            let out = feistel(Variant::Core, &self.banks, &slot16, &acc16, &kt64(ckt));
            obj[slot as usize..slot as usize + 12].copy_from_slice(&out);
            match i {
                0 => write_ivs(obj, &IVS_AFTER1),
                4 => write_ivs(obj, &IVS_AFTER5),
                8 => write_ivs(obj, &IVS_AFTER9),
                15 => write_ivs(obj, &IVS_AFTER16),
                _ => {}
            }
        }
        write_ivs(obj, &IVS_TAIL);
    }

    /// The walk (func_0038e560, one-shot model): core(obj+0xb4 [p1],
    /// SALT_A [p2]) -> squeeze(core_out [p1], SALT_C [p2]) -> compact;
    /// gate = the compact result's top bit.
    pub fn walk_gate(&self, obj: &[u8]) -> u32 {
        let mut iv16 = [0u8; 16];
        iv16[..12].copy_from_slice(&obj[0xb4..0xc0]);
        let co = feistel(Variant::Core, &self.banks, &SALT_A, &iv16, &kt64(0x1f65f0));
        let mut co16 = [0u8; 16];
        co16[..12].copy_from_slice(&co);
        let sq = feistel(
            Variant::Squeeze,
            &self.banks,
            &SALT_C,
            &co16,
            &kt64(0x1f6630),
        );
        compact(&sq) >> 31
    }

    /// Final digest on gate pass: squeeze(obj+0x6c [p1], OUT_SALT [p2],
    /// kt 0x1f65b0) -> compact -> *out (func_0038de60 tail).
    pub fn final_digest(&self, obj: &[u8]) -> u32 {
        let mut seed16 = [0u8; 16];
        seed16[..12].copy_from_slice(&obj[0x6c..0x78]);
        let sq = feistel(
            Variant::Squeeze,
            &self.banks,
            tables_rt::out_salt(),
            &seed16,
            &kt64(0x1f65b0),
        );
        compact(&sq)
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------- recipes
/// func_0069c880 PROTECTED recipe: absorb 4 words, mid, squeeze 4.
/// Returns None where the native recipe's checks fail.
pub fn decode(eng: &Engine, obj: &mut Obj, payload: &[u8; 16]) -> Option<[u8; 16]> {
    let mut out = 0u32;
    for i in 0..4u32 {
        let w = u32le(payload, i as usize * 4);
        out = w; // native primes the out buffer with the word first
                 // 1.18.4 native ABI: a3 = the word, a4 = ABSORB_BASE + i
                 // (wb_replay184.c `run_decode`). `Engine::call` passes its first
                 // extra argument as a3 and the second as a4.
        let rc = eng.call(obj, &mut out, ABSORB, w, ABSORB_BASE + i);
        if rc == 0 {
            return None;
        }
    }
    let (mid_lo, mid_hi) = mid_args(DECODE_MID_ID);
    let rc = eng.call(obj, &mut out, MID, mid_lo, mid_hi);
    if rc == 0 || out == 0 {
        return None;
    }
    let mut o = [0u8; 16];
    for i in 0..4u32 {
        eng.call(obj, &mut out, SQUEEZE_WORD, SQZ_BASE + i, SQZ_ARG);
        o[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&out.to_le_bytes());
    }
    Some(o)
}

/// eng.lane_unmask: w0^w1, w1, w2^w3, w3 as big-endian words.
pub fn lane_unmask(masked: &[u8; 16]) -> [u8; 16] {
    let w = |i: usize| u32::from_be_bytes(masked[i..i + 4].try_into().unwrap());
    let (w0, w1, w2, w3) = (w(0), w(4), w(8), w(12));
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&(w0 ^ w1).to_be_bytes());
    out[4..8].copy_from_slice(&w1.to_be_bytes());
    out[8..12].copy_from_slice(&(w2 ^ w3).to_be_bytes());
    out[12..16].copy_from_slice(&w3.to_be_bytes());
    out
}

/// The HKD unwrap recipe (WHITEBOX 13.3): decode, absorb w + both
/// contexts, unit-key mid, squeeze 4, lane-unmask.
pub fn unwrap_unit_key(
    eng: &Engine,
    obj: &mut Obj,
    rec: &[u8; 16],
    ctx_a: &[u8; 16],
    ctx_b: &[u8; 16],
) -> Option<[u8; 16]> {
    let w = decode(eng, obj, rec)?;
    let mut out = 0u32;
    for (base, blk) in [
        (0u32, w.as_slice()),
        (4u32, ctx_a.as_slice()),
        (8u32, ctx_b.as_slice()),
    ] {
        for i in 0..4u32 {
            let ww = u32le(blk, i as usize * 4);
            out = ww;
            let rc = eng.call(obj, &mut out, ABSORB, ww, ABSORB_BASE + base + i);
            if rc == 0 {
                return None;
            }
        }
    }
    let (mid_lo, mid_hi) = mid_args(UNITKEY_MID_ID);
    let rc = eng.call(obj, &mut out, MID, mid_lo, mid_hi);
    if rc == 0 || out == 0 {
        return None;
    }
    let mut masked = [0u8; 16];
    for i in 0..4u32 {
        eng.call(obj, &mut out, SQUEEZE_WORD, SQZ_BASE + i, SQZ_ARG);
        masked[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&out.to_le_bytes());
    }
    Some(lane_unmask(&masked))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ANF self-consistency: the Mobius transform of each expanded table has
    /// support exactly `nz` with the stored coefficients.
    #[test]
    fn anf_round_trip() {
        let b = match Banks::try_new() {
            Ok(b) => b,
            Err(e) => {
                if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
                    panic!("MISSING FIXTURE: whitebox tables: {e}");
                }
                eprintln!("SKIPPED: whitebox tables: {e}");
                return;
            }
        };
        let tables = tables_rt::tables();
        let slots: Vec<&Vec<u32>> = b.fold.iter().chain(&b.core).chain(&b.squeeze).collect();
        for (t, slot) in tables.banks.iter().zip(slots) {
            let n = 1usize << t.bits;
            assert_eq!(slot.len(), n, "live size mismatch");
            // mobius of the expanded table
            let mut v = slot.clone();
            for i in 0..t.bits as usize {
                let bit = 1usize << i;
                for x in 0..n {
                    if x & bit != 0 {
                        v[x] ^= v[x ^ bit];
                    }
                }
            }
            // support must be exactly nz with matching coefficients
            let mut k = 0usize;
            for (wi, &w) in t.nz.iter().enumerate() {
                for bit in 0..64u64 {
                    let x = wi * 64 + bit as usize;
                    if x >= n {
                        break;
                    }
                    if (w >> bit) & 1 == 1 {
                        assert_eq!(v[x], t.coeffs[k], "table {:?} monomial {:#x}", t.bits, x);
                        k += 1;
                    } else {
                        assert_eq!(v[x], 0, "table {:?} unexpected nonzero at {:#x}", t.bits, x);
                    }
                }
            }
            assert_eq!(k, t.coeffs.len());
        }
    }
}
