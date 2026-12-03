//! `ldb-unwrap` — static, offline unwrapper for MakeMKV's HKD key cache.
//!
//! MakeMKV protects its cached AACS keys with an obfuscated key transform that it
//! JIT-compiles into a `/dev/zero` arena at runtime, then wraps in a per-process
//! external encoding. There is no clean static key to lift yet (that is the
//! parallel RE effort), so we do the next best thing that is still fully offline:
//! run MakeMKV's *own* transform, byte-faithfully, from a **shrunk warm-core
//! image** — a ~2.8 MB snapshot of exactly the memory pages one decode touches
//! (down from a 372 MB `gcore`). No MakeMKV process, no drive, no disc.
//!
//! The one net operation that matters is process-independent (the hkd cache is
//! reused across MakeMKV restarts, so `record -> key` MUST be fixed): decode the
//! cached record to the engine's internal `W`, then run the CPS-unit-key step in
//! the SAME machine so the per-process mask cancels, giving the clear key. This
//! mirrors the verified Python `unicorn_decrypt.py` passthrough.
//!
//! Two on-disk core formats are accepted:
//!
//! * `MKVCORE1` (**preferred**, single self-contained file `warm_core_full.bin`):
//!   `magic[8] · u32 meta_len · meta_json[meta_len] · u32 count · {u64 vaddr,
//!   [u8;4096]}×count`. The meta JSON is embedded, so there is no companion
//!   `.json` and no dependency on the makemkvcon binary — every page the transform
//!   touches is baked in.
//! * `MKVMIN01` (legacy pair `minimal_core.bin` + `minimal_core.json`): `magic[8]
//!   · u32 count · {u64 vaddr, [u8;4096]}×count`, with the scalar addresses in the
//!   companion JSON. Kept as a fallback.
//!
//! Both decode to the same in-memory shape — a set of `(vaddr, page)` plus a
//! [`Meta`] of scalar addresses — which [`Unwrapper::build`] maps into Unicorn.

use std::path::{Path, PathBuf};

use unicorn_engine::{Arch, Mode, Prot, RegisterX86, Unicorn};

const PAGE: u64 = 0x1000;
const MAGIC_MIN: &[u8; 8] = b"MKVMIN01"; // legacy pages-only image (+ sidecar json)
const MAGIC_SINGLE: &[u8; 8] = b"MKVCORE1"; // self-contained image (embedded meta)

// The transform's tag vocabulary (from the RE'd engine; see unicorn_decrypt.py).
const ABSORB: u32 = 0xa0d9_d56b; // absorb `word` into slot `idx`
const MID: u32 = 0x1996_3f07; // mid-op: (idx=arg_a, word=arg_b)
const SQUEEZE_WORD: u32 = 0x5eff_c093; // squeeze slot `idx` (word is a fixed constant)
const MID_TAIL: u32 = 0xe8cf_39e7; // arg_b of every mid-op
const DECODE_MID: u32 = 0x7128_a6b3; // record-decode mid-op selector
const UNITKEY_MID: u32 = 0x9b3c_f6df; // unit-key-step mid-op selector

#[derive(Debug, thiserror::Error)]
pub enum UnwrapError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("bad core image: {0}")]
    BadImage(String),
    #[error("bad core meta: {0}")]
    BadMeta(String),
    #[error("unicorn: {0}")]
    Unicorn(String),
}

/// The scalar addresses the loader needs, from `minimal_core.json`.
struct Meta {
    eng: u64,       // engine context pointer (RDI to every call)
    fsbase: u64,    // %fs base the transform's TLS reads expect
    transform: u64, // entry point of the transform function
    stack: u64,     // scratch stack base
    stack_sz: u64,
    out: u64, // 4-byte output cell (RSI)
    ret: u64, // sentinel return address emu_start stops at
}

fn meta_u64(v: &serde_json::Value, k: &str) -> Result<u64, UnwrapError> {
    v.get(k)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| UnwrapError::BadMeta(format!("missing/!u64 field `{k}`")))
}

impl Meta {
    /// Parse the scalar addresses from a meta JSON object (the sidecar
    /// `minimal_core.json`, or the embedded meta of an `MKVCORE1` file). Extra
    /// fields like `pages`/`self_contained` are ignored.
    fn from_json(mv: &serde_json::Value) -> Result<Self, UnwrapError> {
        Ok(Meta {
            eng: meta_u64(mv, "eng")?,
            fsbase: meta_u64(mv, "fsbase")?,
            transform: meta_u64(mv, "transform")?,
            stack: meta_u64(mv, "stack")?,
            stack_sz: meta_u64(mv, "stack_sz")?,
            out: meta_u64(mv, "out")?,
            ret: meta_u64(mv, "ret")?,
        })
    }
}

/// Read a little-endian `u32` at `off`, bounds-checked.
fn rd_u32(b: &[u8], off: usize) -> Result<u32, UnwrapError> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or_else(|| UnwrapError::BadImage(format!("truncated at {off:#x}")))
}

/// Decode the `{u64 vaddr, [u8;4096]}×count` page table that begins at `off`.
fn read_pages(img: &[u8], off: usize, count: usize) -> Result<Vec<(u64, &[u8])>, UnwrapError> {
    let rec = 8 + PAGE as usize; // u64 vaddr + one page
    let end = off
        .checked_add(count * rec)
        .filter(|&e| e <= img.len())
        .ok_or_else(|| UnwrapError::BadImage("truncated page table".into()))?;
    let mut pages = Vec::with_capacity(count);
    let mut o = off;
    while o < end {
        let va = u64::from_le_bytes(img[o..o + 8].try_into().unwrap());
        pages.push((va, &img[o + 8..o + 8 + PAGE as usize]));
        o += rec;
    }
    Ok(pages)
}

/// The default cache directory the shrunk core lives in (never the repo). Honours
/// `$MKV_WARMCORE_DIR`, else `$HOME/.cache/mkv-warm-cores/warm`.
pub fn default_core_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("MKV_WARMCORE_DIR") {
        return Some(PathBuf::from(d));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache/mkv-warm-cores/warm"))
}

pub use ldb_hkd::lane_unmask;

fn words_le(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

/// A loaded shrunk warm core, ready to unwrap keys.
pub struct Unwrapper<'a> {
    uc: Unicorn<'a, ()>,
    meta: Meta,
    /// The mapped pages' INITIAL bytes, retained so [`Unwrapper::reset`] can
    /// restore them. The engine's arena state is consumed by every transform
    /// call chain -- a second decode on a spent machine produces garbage, not
    /// an error -- so every record needs a reset between decodes.
    pristine: Vec<(u64, Vec<u8>)>,
}

impl Unwrapper<'_> {
    /// Load from a directory, preferring the self-contained `warm_core_full.bin`
    /// (`MKVCORE1`) and falling back to the legacy `minimal_core.bin` +
    /// `minimal_core.json` pair (`MKVMIN01`).
    pub fn open_dir(dir: impl AsRef<Path>) -> Result<Self, UnwrapError> {
        let dir = dir.as_ref();
        let single = dir.join("warm_core_full.bin");
        if single.exists() {
            return Self::open_single(single);
        }
        Self::open(dir.join("minimal_core.bin"), dir.join("minimal_core.json"))
    }

    /// Load a self-contained `MKVCORE1` image (embedded meta, no sidecar json).
    pub fn open_single(bin: impl AsRef<Path>) -> Result<Self, UnwrapError> {
        let img = std::fs::read(bin)?;
        if img.len() < 12 || &img[..8] != MAGIC_SINGLE {
            return Err(UnwrapError::BadImage("MKVCORE1 magic mismatch".into()));
        }
        let meta_len = rd_u32(&img, 8)? as usize;
        let meta_start = 12usize;
        let meta_end = meta_start
            .checked_add(meta_len)
            .filter(|&e| e <= img.len())
            .ok_or_else(|| UnwrapError::BadImage("truncated embedded meta".into()))?;
        let mv: serde_json::Value = serde_json::from_slice(&img[meta_start..meta_end])
            .map_err(|e| UnwrapError::BadMeta(e.to_string()))?;
        let meta = Meta::from_json(&mv)?;
        let count = rd_u32(&img, meta_end)? as usize;
        let pages = read_pages(&img, meta_end + 4, count)?;
        Self::build(meta, &pages)
    }

    /// Load a legacy `MKVMIN01` image plus its sidecar meta JSON.
    pub fn open(bin: impl AsRef<Path>, json: impl AsRef<Path>) -> Result<Self, UnwrapError> {
        let img = std::fs::read(bin)?;
        let meta_txt = std::fs::read_to_string(json)?;
        let mv: serde_json::Value =
            serde_json::from_str(&meta_txt).map_err(|e| UnwrapError::BadMeta(e.to_string()))?;
        let meta = Meta::from_json(&mv)?;

        if img.len() < 12 || &img[..8] != MAGIC_MIN {
            return Err(UnwrapError::BadImage("MKVMIN01 magic mismatch".into()));
        }
        let count = rd_u32(&img, 8)? as usize;
        let pages = read_pages(&img, 12, count)?;
        Self::build(meta, &pages)
    }

    /// Map a decoded page set + scalar meta into a fresh Unicorn machine. Shared
    /// by every loader so the two on-disk formats can never drift in how they set
    /// up memory.
    fn build(meta: Meta, pages: &[(u64, &[u8])]) -> Result<Self, UnwrapError> {
        let mut uc = Unicorn::new_with_data(Arch::X86, Mode::MODE_64, ())
            .map_err(|e| UnwrapError::Unicorn(format!("new: {e:?}")))?;

        // Map every saved page. They are a distinct set, but an adjacent region
        // may have already been mapped by a neighbour — the write is what matters.
        for &(va, data) in pages {
            let _ = uc.mem_map(va, PAGE, Prot::ALL);
            uc.mem_write(va, data)
                .map_err(|e| UnwrapError::Unicorn(format!("write page {va:#x}: {e:?}")))?;
        }

        // Scratch stack + output cell (the sentinel `ret` need not be mapped: emu
        // stops at it before any fetch).
        uc.mem_map(meta.stack, meta.stack_sz, Prot::ALL)
            .map_err(|e| UnwrapError::Unicorn(format!("map stack: {e:?}")))?;
        uc.mem_map(meta.out, PAGE, Prot::ALL)
            .map_err(|e| UnwrapError::Unicorn(format!("map out: {e:?}")))?;

        // The transform reads TLS through %fs; point it at the captured base.
        uc.reg_write(RegisterX86::FS_BASE, meta.fsbase)
            .map_err(|e| UnwrapError::Unicorn(format!("set fsbase: {e:?}")))?;

        Ok(Self {
            uc,
            meta,
            pristine: pages.iter().map(|&(va, d)| (va, d.to_vec())).collect(),
        })
    }

    /// Restore the machine to its just-warmed state. The transform chain
    /// mutates only a handful of the mapped pages (the engine arena and its
    /// scratch), so each page is diffed against its initial bytes and only the
    /// changed ones are rewritten -- a blind rewrite of all ~700 pages costs
    /// several ms per record, the diff a fraction of that. Call between
    /// records: a transform chain consumes the engine's arena state, and a
    /// second decode on a spent machine yields garbage rather than an error.
    pub fn reset(&mut self) {
        for &(va, ref data) in &self.pristine {
            let page = PAGE as usize;
            if let Ok(cur) = self.uc.mem_read_as_vec(va, page) {
                if cur == *data {
                    continue;
                }
            }
            let _ = self.uc.mem_write(va, data);
        }
        let m = &self.meta;
        let zeros = vec![0u8; m.stack_sz as usize];
        let _ = self.uc.mem_write(m.stack, &zeros);
        let _ = self.uc.mem_write(m.out, &[0u8; 16]);
        let _ = self.uc.reg_write(RegisterX86::FS_BASE, m.fsbase);
        // Unicorn keeps every translated block forever: without this flush the
        // per-record cost grows with the record count (quadratic sweep).
        let _ = self.uc.ctl_flush_tb();
    }

    /// One transform call: `transform(eng, out, tag, idx, word)`; returns the
    /// 32-bit value written to the output cell.
    fn call(&mut self, tag: u32, idx: u32, word: u32) -> Result<u32, UnwrapError> {
        let m = &self.meta;
        let mut rsp = m.stack + m.stack_sz - 0x400;
        rsp &= !0xf;
        rsp -= 8;
        self.uc
            .mem_write(rsp, &m.ret.to_le_bytes())
            .map_err(|e| UnwrapError::Unicorn(format!("push ret: {e:?}")))?;
        let set = |uc: &mut Unicorn<()>, r: RegisterX86, v: u64| {
            uc.reg_write(r, v)
                .map_err(|e| UnwrapError::Unicorn(format!("reg: {e:?}")))
        };
        set(&mut self.uc, RegisterX86::RSP, rsp)?;
        set(&mut self.uc, RegisterX86::RDI, m.eng)?;
        set(&mut self.uc, RegisterX86::RSI, m.out)?;
        set(&mut self.uc, RegisterX86::RDX, tag as u64)?;
        set(&mut self.uc, RegisterX86::RCX, idx as u64)?;
        set(&mut self.uc, RegisterX86::R8, word as u64)?;
        set(&mut self.uc, RegisterX86::R9, 0)?;
        self.uc
            .emu_start(m.transform, m.ret, 0, 0)
            .map_err(|e| UnwrapError::Unicorn(format!("emu_start: {e:?}")))?;
        let out = self
            .uc
            .mem_read_as_vec(m.out, 4)
            .map_err(|e| UnwrapError::Unicorn(format!("read out: {e:?}")))?;
        Ok(u32::from_le_bytes([out[0], out[1], out[2], out[3]]))
    }

    fn absorb_block(&mut self, base_slot: u32, block: &[u8; 16]) -> Result<(), UnwrapError> {
        for (i, w) in words_le(block).iter().enumerate() {
            self.call(ABSORB, base_slot + i as u32, *w)?;
        }
        Ok(())
    }

    fn squeeze4(&mut self) -> Result<[u8; 16], UnwrapError> {
        let mut out = [0u8; 16];
        for i in 0..4 {
            let v = self.call(ABSORB, 4 + i as u32, SQUEEZE_WORD)?;
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode a cached hkd record to the engine's internal `W` (its per-process
    /// encoded VUK): absorb the 16-byte record into slots 0..4, mid-op, squeeze
    /// slots 4..8.
    pub fn decode_record(&mut self, record: &[u8; 16]) -> Result<[u8; 16], UnwrapError> {
        self.absorb_block(0, record)?;
        self.call(MID, DECODE_MID, MID_TAIL)?;
        self.squeeze4()
    }

    /// The full unwrap: decode the record to `W`, then run the CPS-unit-key step
    /// in the SAME machine (absorb `W`, `ctx_a` = the disc's encrypted unit key,
    /// `ctx_b`; mid-op; squeeze) so the per-process mask cancels. Returns the
    /// clear CPS unit key. `ctx_b` is zero for a single-CPS-unit disc.
    pub fn unwrap_unit_key(
        &mut self,
        record: &[u8; 16],
        ctx_a: &[u8; 16],
        ctx_b: &[u8; 16],
    ) -> Result<[u8; 16], UnwrapError> {
        Ok(self.decode_and_unwrap(record, ctx_a, ctx_b)?.1)
    }

    /// [`Self::unwrap_unit_key`] plus the record's own plain decode: returns
    /// `(lane_unmask(W), clear content key)` from ONE op chain on the machine.
    /// The machine is consumed either way; [`Self::reset`] between records.
    pub fn decode_and_unwrap(
        &mut self,
        record: &[u8; 16],
        ctx_a: &[u8; 16],
        ctx_b: &[u8; 16],
    ) -> Result<([u8; 16], [u8; 16]), UnwrapError> {
        let w = self.decode_record(record)?;
        let plain = lane_unmask(&w);
        self.absorb_block(0, &w)?;
        self.absorb_block(4, ctx_a)?;
        self.absorb_block(8, ctx_b)?;
        self.call(MID, UNITKEY_MID, MID_TAIL)?;
        let masked = self.squeeze4()?;
        Ok((plain, lane_unmask(&masked)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex16(s: &str) -> [u8; 16] {
        let mut a = [0u8; 16];
        for i in 0..16 {
            a[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        a
    }

    #[test]
    fn lane_unmask_vector() {
        // Synthetic masked squeeze -> clear value; the expected bytes are the
        // [w0^w1, w1, w2^w3, w3] formula worked by hand. The real AKIRA/IDAHO
        // vectors live in the untracked fixture and are exercised below.
        assert_eq!(
            lane_unmask(&hex16("11111111222222223333333344444444")),
            hex16("33333333222222227777777744444444")
        );
    }

    /// Real vectors live in the untracked fixture, never in this source.
    fn vector(name: &str) -> Option<String> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/private/disc-keys/vectors.txt");
        let text = std::fs::read_to_string(p).ok()?;
        text.lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_ascii_lowercase()))
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }

    fn missing(what: &str) {
        if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
            panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
        }
        eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
    }

    fn assert_akira(u: &mut Unwrapper) {
        let (Some(record), Some(enc_uk), Some(key)) = (
            vector("akira.record"),
            vector("akira.enc_uk"),
            vector("akira.unit_key"),
        ) else {
            missing("data/private/disc-keys/vectors.txt akira.record/enc_uk/unit_key");
            return;
        };
        let uk = u
            .unwrap_unit_key(&hex16(&record), &hex16(&enc_uk), &[0u8; 16])
            .expect("unwrap");
        assert_eq!(uk, hex16(&key), "AKIRA unit key mismatch");
    }

    /// End-to-end via `open_dir`, which now prefers the self-contained
    /// `warm_core_full.bin` (`MKVCORE1`) and falls back to the legacy pair.
    /// Skips with a named message if no core image is present.
    #[test]
    fn unwraps_akira_from_shrunk_core() {
        let Some(dir) = default_core_dir() else {
            return;
        };
        if !dir.join("warm_core_full.bin").exists() && !dir.join("minimal_core.bin").exists() {
            missing(&format!("a warm core image at {}", dir.display()));
            return;
        }
        assert_akira(&mut Unwrapper::open_dir(&dir).expect("load core"));
    }

    /// The self-contained single-file loader specifically. Proves `MKVCORE1`
    /// parses its embedded meta and unwraps with NO sidecar json and NO binary.
    #[test]
    fn unwraps_akira_from_single_core() {
        let Some(dir) = default_core_dir() else {
            return;
        };
        let single = dir.join("warm_core_full.bin");
        if !single.exists() {
            missing(&format!("warm_core_full.bin at {}", dir.display()));
            return;
        }
        assert_akira(&mut Unwrapper::open_single(&single).expect("load single core"));
    }
}
