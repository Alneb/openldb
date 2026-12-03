//! The callback slots the host installs at ctx+0x198..0x1D8 (host calls 8..15).
//!
//! Host calls 8..15 are not part of the VM: they are C function pointers the
//! host stores in the context, and the dispatcher at makemkvcon `0x82F050`
//! simply forwards to whichever slot is non-NULL. Two hosts install different
//! sets:
//!
//! * the LibreDrive paths leave every optional slot NULL, which is why the
//!   records there tolerate `-38`;
//! * `sdftool` (== `makemkvcon f`) installs ALL of them, and its drive-tool
//!   record — the one that answers `help`, `dump`, `flash` — is written against
//!   them. Without these a drive-tool command cannot run at all.
//!
//! Declining is an **explicit** `Err(Declined(code))` carrying the very code
//! makemkvcon's NULL slot would have produced, never a stray return value that
//! the record would read as success.

use std::collections::BTreeMap;

use crate::consts::{
    ITEM_BUDGET, RET_NO_CALLBACK, RET_NO_SUCH_ITEM, RET_OUT_OF_BUDGET, RET_STORE_FULL,
};

/// A host service that is not provided, with makemkvcon's own return code.
#[derive(Clone, Copy, Debug)]
pub struct Declined(
    /// The return code handed back in R1 (`RET_*` from [`crate::consts`]).
    pub u32,
);

impl Default for Declined {
    fn default() -> Self {
        Declined(RET_NO_CALLBACK)
    }
}

/// Either an answer the record can use, or an explicit decline carrying
/// makemkvcon's own return code.
pub type SvcResult<T> = Result<T, Declined>;

/// One method per callback slot; see the dispatcher cases 8..15.
///
/// Register mappings are recorded on each method because they were recovered
/// from the dispatcher's own bounds checks and are the only thing keeping a
/// reimplementation honest.
pub trait HostServices {
    /// CB 8, ctx+0x198: `r0=string, r1=length`. sdftool -> `FUN_0083A9E0`.
    fn log(&mut self, _text: &str) -> SvcResult<u32> {
        Err(Declined::default())
    }
    /// CB 9, ctx+0x1A0: `r0=string (may be NULL), r1=length, r2=code`.
    fn status(&mut self, _text: Option<&str>, _code: u32) -> SvcResult<u32> {
        Err(Declined::default())
    }
    /// CB 10, ctx+0x1A8: `r0=string, r1=length`.
    ///
    /// Uniquely among the slots, a NULL here returns **0, not -38** — dispatcher
    /// case `-0x3ffffff6` falls through with `eax` already zeroed.
    fn question(&mut self, _text: &str) -> SvcResult<u32> {
        Ok(0)
    }
    /// CB 11: `r0=item id` -> `(size, name)`.
    fn item_stat(&mut self, _item: u32) -> SvcResult<(u64, String)> {
        Err(Declined::default())
    }
    /// CB 12: `r0=item, (r1,r2)=offset64, r3=buffer, [r13]=length`.
    fn item_read(&mut self, _item: u32, _offset: u64, _length: usize) -> SvcResult<Vec<u8>> {
        Err(Declined::default())
    }
    /// CB 13: same shape as read, data flows the other way.
    fn item_write(&mut self, _item: u32, _offset: u64, _data: &[u8]) -> SvcResult<u32> {
        Err(Declined::default())
    }
    /// CB 14: `(r0,r1)=size64, r2=name, r3=name length`.
    fn item_create(&mut self, _size: u64, _name: &str) -> SvcResult<u32> {
        Err(Declined::default())
    }
    /// CB 15: `r0=item, (r1,r2)=size64`.
    fn item_resize(&mut self, _item: u32, _size: u64) -> SvcResult<u32> {
        Err(Declined::default())
    }
}

/// Every slot NULL — what the LibreDrive record paths actually run against.
#[derive(Default)]
pub struct NullHostServices;
impl HostServices for NullHostServices {}

/// One entry of the store — an input file, or something a record made.
#[derive(Clone, Debug)]
pub struct Item {
    /// The (sanitised) name the record gave it.
    pub name: String,
    /// Current contents; grows by zero-fill on resize/write-past-end.
    pub data: Vec<u8>,
    /// True for items a record created (slots 8..0x27), false for host inputs.
    pub created: bool,
}

/// The exact character filter `FUN_00831E60` applies to a created name.
///
/// Anything outside `[0-9A-Za-z]` and the punctuation set below becomes `_`.
/// Reproduced rather than approximated because a record's output file name is
/// part of what we are trying to observe faithfully.
pub fn sanitise_item_name(name: &str) -> String {
    const ALLOWED: &str = "!#+,-.=@[]^_{}~";
    name.chars()
        .map(|c| {
            if c.is_ascii() && (c.is_ascii_alphanumeric() || ALLOWED.contains(c)) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The five item slots, in memory. Console slots decline, as a NULL would.
///
/// Slots ctx+0x1B8..+0x1D8 (host calls 11..15) are a tiny object store: named,
/// resizable byte blobs addressed by a small integer id. A record that has
/// something bigger than its return buffer to hand back — a firmware image, a
/// capability table — does NOT return it. It calls `item_create(size, name)`,
/// writes into the item, and leaves; the host is expected to look afterwards.
///
/// That is why entry `0x004` could issue 268 SCSI commands and "return 0 bytes":
/// with every slot NULL the record computed its answer and had nowhere to put
/// it. This store is that missing destination, and it is deliberately
/// **headless** — no printing, no stdin — so it can be installed on any path
/// without a console attached.
///
/// Slots 0..7 are host-provided inputs and 8..0x27 are created outputs — the
/// same split the original uses.
pub struct MemoryItemStore {
    /// Slot -> item, in slot order.
    pub items: BTreeMap<u32, Item>,
    /// Total bytes this store may hold ([`ITEM_BUDGET`] by default).
    pub budget: u64,
    /// Bytes currently allocated, including host inputs.
    used: u64,
}

impl Default for MemoryItemStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryItemStore {
    /// An empty store with the full budget.
    pub fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            budget: ITEM_BUDGET,
            used: 0,
        }
    }

    /// Install a host-provided input in one of slots 0..7.
    /// SCAN-KEEP: the host half of the item store: slots 0..7 are how a host hands a
    /// record its input. The getter is used; deleting the setter would leave a store
    /// that can only be read.
    pub fn put_input(&mut self, slot: u32, name: &str, data: Vec<u8>) {
        self.used += data.len() as u64;
        self.items.insert(
            slot,
            Item {
                name: name.into(),
                data,
                created: false,
            },
        );
    }

    /// Everything a record produced, in slot order — the actual answer.
    pub fn created_items(&self) -> Vec<(u32, &Item)> {
        self.items
            .iter()
            .filter(|(_, i)| i.created)
            .map(|(s, i)| (*s, i))
            .collect()
    }
}

impl HostServices for MemoryItemStore {
    fn item_stat(&mut self, item: u32) -> SvcResult<(u64, String)> {
        match self.items.get(&item) {
            Some(i) => Ok((i.data.len() as u64, i.name.clone())),
            None => Err(Declined(RET_NO_SUCH_ITEM)),
        }
    }

    fn item_read(&mut self, item: u32, offset: u64, length: usize) -> SvcResult<Vec<u8>> {
        let i = self.items.get(&item).ok_or(Declined(RET_NO_SUCH_ITEM))?;
        let start = (offset as usize).min(i.data.len());
        let end = start.saturating_add(length).min(i.data.len());
        let mut out = i.data[start..end].to_vec();
        // A short read is zero-filled rather than refused: the record asked for
        // a fixed-size window and reads past EOF as zeros.
        out.resize(length, 0);
        Ok(out)
    }

    fn item_write(&mut self, item: u32, offset: u64, data: &[u8]) -> SvcResult<u32> {
        let budget = self.budget;
        let i = self
            .items
            .get_mut(&item)
            .ok_or(Declined(RET_NO_SUCH_ITEM))?;
        // Checked: a 64-bit offset from the program must not wrap into range.
        let end = match offset.checked_add(data.len() as u64) {
            Some(end) if end <= budget => end as usize,
            _ => return Err(Declined(RET_OUT_OF_BUDGET)),
        };
        if i.data.len() < end {
            i.data.resize(end, 0);
        }
        i.data[offset as usize..end].copy_from_slice(data);
        Ok(0)
    }

    fn item_create(&mut self, size: u64, name: &str) -> SvcResult<u32> {
        if size > self.budget || self.used + size > self.budget {
            return Err(Declined(RET_OUT_OF_BUDGET));
        }
        // Created outputs live in 8..0x27, matching FUN_00831E60's free-slot scan.
        let slot = (8u32..0x28)
            .find(|s| !self.items.contains_key(s))
            .ok_or(Declined(RET_STORE_FULL))?;
        self.used += size;
        self.items.insert(
            slot,
            Item {
                name: sanitise_item_name(name),
                data: vec![0u8; size as usize],
                created: true,
            },
        );
        Ok(slot)
    }

    fn item_resize(&mut self, item: u32, size: u64) -> SvcResult<u32> {
        if size > self.budget {
            return Err(Declined(RET_OUT_OF_BUDGET));
        }
        let i = self
            .items
            .get_mut(&item)
            .ok_or(Declined(RET_NO_SUCH_ITEM))?;
        i.data.resize(size as usize, 0);
        Ok(0)
    }
}
