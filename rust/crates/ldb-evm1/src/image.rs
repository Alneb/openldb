//! The `evm1` image header.

use crate::consts::{EVM1_MAGIC, STACK_HEADROOM};
use crate::Evm1Error;

/// The 0x18-byte `evm1` header plus its code, exactly as validated by
/// makemkvcon `0x82EEE0..0x82EFC0`.
///
/// Note `base` addresses the *header itself*: the loader memcpy's from the magic
/// bytes onward, so VM address `base` holds `"evm1"`.
///
/// Every field is range-checked by the original and those checks are kept: an
/// image that fails them is one we have **mis-parsed**, not one we should run.
#[derive(Clone, PartialEq, Eq)]
pub struct EvmImage {
    /// Load address == VM address of the header.
    pub base: u32,
    /// End of the bytes present in the container.
    pub code_end: u32,
    /// End of `.bss` (zero-filled).
    pub data_end: u32,
    /// Total RAM to allocate.
    pub mem_size: u32,
    /// Initial PC, Thumb bit SET.
    pub entry: u32,
    /// `code_end - base` bytes, starting at the magic.
    pub body: Vec<u8>,
}

impl EvmImage {
    /// Parse and range-check an `evm1` section. The checks and their order are
    /// the original's (`0x82EEE0..0x82EFC0`); failing one means our parse is
    /// wrong, not that the program is.
    pub fn parse(payload: &[u8]) -> Result<Self, Evm1Error> {
        let bad = |m: &str| Evm1Error::Image(m.to_string());
        if payload.len() < 4 || &payload[..4] != EVM1_MAGIC {
            return Err(bad("not an evm1 image"));
        }
        if payload.len() < 0x20 {
            return Err(bad("evm1 section shorter than its header"));
        }
        let le = |o: usize| {
            u32::from_le_bytes([payload[o], payload[o + 1], payload[o + 2], payload[o + 3]])
        };
        let (base, code_end, data_end, mem_size, entry) = (le(4), le(8), le(12), le(16), le(20));
        let img_len = code_end.wrapping_sub(base) as usize;

        // The original's validation, in the original's order.
        if code_end < base || data_end < code_end {
            return Err(bad("evm1: non-monotonic base/code_end/data_end"));
        }
        if payload.len() < img_len || img_len < 0x20 {
            return Err(bad("evm1: implausible image length"));
        }
        if base > 0xFFFE_FFFF || (data_end - base) > 0xFFFE_FFFF {
            return Err(bad("evm1: address space too large"));
        }
        if mem_size > 0xFFFE_FFFF || (mem_size as u64 + base as u64) > 0xFFFF_0000 {
            return Err(bad("evm1: mem_size too large"));
        }
        if mem_size < (data_end - base) + STACK_HEADROOM {
            return Err(bad("evm1: mem_size leaves no stack headroom"));
        }
        if mem_size & 0xF != 0 || (data_end - base) & 3 != 0 || base & 0xF != 0 {
            return Err(bad("evm1: misaligned header fields"));
        }
        if entry & 1 == 0 {
            return Err(bad("evm1: entry point is not Thumb"));
        }
        if entry >= data_end || entry < base {
            return Err(bad("evm1: entry point outside the image"));
        }
        Ok(Self {
            base,
            code_end,
            data_end,
            mem_size,
            entry,
            body: payload[..img_len].to_vec(),
        })
    }
}

impl std::fmt::Display for EvmImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "evm1 base=0x{:x} code_end=0x{:x} data_end=0x{:x} mem=0x{:x} entry=0x{:x} ({} B)",
            self.base,
            self.code_end,
            self.data_end,
            self.mem_size,
            self.entry,
            self.body.len()
        )
    }
}

impl std::fmt::Debug for EvmImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// The flat `[id:u32be][len:u32be][payload]` list used by the root index and by
/// every drive record.
///
/// A record whose length runs past the blob is a **shape violation**: the walk
/// stops there and the malformed record is never yielded (no truncated payload,
/// no wraparound). Callers walking untrusted bytes check `tlv_wellformed`
/// first and refuse loudly; the iterator itself stays infallible for the
/// byte-pinned records the gate pins.
pub fn iter_tlv(blob: &[u8]) -> impl Iterator<Item = (u32, &[u8], usize)> {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        if off + 8 > blob.len() {
            return None;
        }
        let be = |o: usize| u32::from_be_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
        let (ident, length) = (be(off), be(off + 4) as usize);
        let start = off + 8;
        let end = start.checked_add(length)?;
        if end > blob.len() {
            // Shape violation: stop before it, yielding nothing truncated.
            off = blob.len();
            return None;
        }
        off = end;
        Some((ident, &blob[start..end], start))
    })
}

/// True when every TLV record in `blob` fits inside it — the check the
/// untrusted-input walkers owe before trusting `iter_tlv`'s silence. A short
/// trailing tail (< 8 B, too small to hold a header) is tolerated as padding.
pub fn tlv_wellformed(blob: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 8 <= blob.len() {
        let be = |o: usize| u32::from_be_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
        let length = be(off + 4) as usize;
        let start = off + 8;
        let Some(end) = start.checked_add(length) else {
            return false;
        };
        if end > blob.len() {
            return false;
        }
        off = end;
    }
    // Either the blob ended exactly on a record boundary or what is left is
    // smaller than a header.
    blob.len() - off < 8
}
