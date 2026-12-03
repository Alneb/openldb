//! The **slot store** — BD+'s persistent per-disc state.
//!
//! Transcribed from libbdplus (`src/libbdplus/bdsvm/slot.c`,
//! `src/libbdplus/internal.c`, `src/libbdplus/bdplus.c`, LGPL-2.1-or-later).
//!
//! A slot is 256 bytes of player-side storage one disc's content code may
//! claim. The fields, by offset (the reference's own comments misstate two of
//! them; the sizes are what the struct adds up to):
//!
//! ```text
//!   0x00  creator media ID   16 B   written once, at allocation
//!   0x10  last-update media ID 16 B  same, at allocation
//!   0x20  private data        16 B
//!   0x40  authorisation hash  20 B   what TRAP_SlotAttach must match
//!   0x54  (unnamed)            4 B
//!   0x58  sequence counter     4 B   incremented by every SlotWrite
//!   0x5C  payload            180 B   the content code's own data
//! ```
//!
//! 500 of them. One is **attached** at a time: SlotRead of a non-attached
//! slot returns it with the authorisation hash *zeroed* — a slot's hash is
//! readable only by the code that proved it belongs to it.

/// `BDPLUS_NUM_SLOTS`.
pub const NUM_SLOTS: usize = 500;
/// One slot, and the fields' offsets in it.
pub const SLOT_SIZE: usize = 256;
/// Field offsets within one 256-byte slot (see the module header).
pub const CREATOR_MEDIA_ID: usize = 0x00;
/// Offset of the last-update media ID.
pub const LAST_UPDATE_MEDIA_ID: usize = 0x10;
/// Offset of the private-data field.
pub const PRIVATE_DATA: usize = 0x20;
/// Offset of the 20-byte authorisation hash.
pub const AUTH_HASH: usize = 0x40;
/// Offset of the sequence counter.
pub const SEQUENCE_COUNTER: usize = 0x58;
/// Offset of the 180-byte payload.
pub const PAYLOAD: usize = 0x5C;

/// `slot == 0xFFFFFFFF` — the "currently attached" (or "allocate new")
/// wildcard.
pub const SLOT_WILDCARD: u32 = 0xFFFF_FFFF;

/// The whole store. Lives with the VM (the reference keeps it in its `app`
/// object, which has the same lifetime), and persists as a raw 500×256-byte
/// file — the reference's `slots.bin` in its cache dir.
#[derive(Clone)]
pub struct SlotStore {
    slots: Vec<[u8; SLOT_SIZE]>,
    /// Next slot to hand out on the wildcard, counting DOWN.
    free_slot: u32,
    /// The attached slot; 0 means "none".
    attached_slot: u32,
    /// `attachedStatus[0]` counts down allocations, `[1]` is its budget. The
    /// reference initials `{0, 7}` and calls the meaning "What is this
    /// really?" — transcribed as-is.
    attached_status: [u32; 2],
}

impl Default for SlotStore {
    fn default() -> SlotStore {
        SlotStore::new()
    }
}

impl SlotStore {
    /// An empty store: all slots zero, `free_slot` at the last index, no
    /// attachment, status `{0, 7}` exactly as the reference initialises them.
    pub fn new() -> SlotStore {
        SlotStore {
            slots: vec![[0u8; SLOT_SIZE]; NUM_SLOTS],
            free_slot: NUM_SLOTS as u32 - 1,
            attached_slot: 0,
            attached_status: [0, 7],
        }
    }

    /// `bdplus_getSlot`: the slot's bytes, or the attached slot's for the
    /// wildcard. The authorisation hash of a slot nobody is attached to is
    /// zeroed on the way out.
    pub fn get(&self, slot: u32) -> Option<[u8; SLOT_SIZE]> {
        let slot = if slot == SLOT_WILDCARD {
            self.attached_slot
        } else {
            slot
        };
        if slot as usize >= NUM_SLOTS {
            return None;
        }
        let mut out = self.slots[slot as usize];
        if slot != self.attached_slot {
            out[AUTH_HASH..AUTH_HASH + 20].fill(0);
        }
        Some(out)
    }

    /// `bdplus_getAttachStatus`: 12 bytes — attached slot, both status words.
    pub fn attach_status(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&self.attached_slot.to_be_bytes());
        out[4..8].copy_from_slice(&self.attached_status[0].to_be_bytes());
        out[8..12].copy_from_slice(&self.attached_status[1].to_be_bytes());
        out
    }

    /// `bdplus_resetSlotStatus` — run before every SlotAttach, successful or
    /// not.
    pub fn reset_status(&mut self) {
        self.attached_slot = 0;
        self.attached_status[0] = 0;
    }

    /// `bdplus_new_slot`: hand out the next slot counting down, clear it,
    /// stamp both media IDs with the disc's volume ID, and step the status
    /// counters.
    pub fn allocate(&mut self, volume_id: &[u8]) -> u32 {
        self.attached_slot = self.free_slot;
        self.free_slot = self.free_slot.saturating_sub(1);
        let slot = &mut self.slots[self.attached_slot as usize];
        *slot = [0u8; SLOT_SIZE];
        // Creator media ID at 0x00, last-update media ID at 0x10 -- both
        // stamped with the disc's volume ID at allocation.
        let n = volume_id.len().min(32);
        slot[..n].copy_from_slice(&volume_id[..n]);
        if self.attached_status[1] > 2 {
            self.attached_status[1] -= 1;
        }
        self.attached_status[0] = self.attached_status[1];
        self.attached_slot
    }

    /// `bdplus_slot_authenticate`: the 20-byte digest must match the slot's
    /// authorisation hash. Success attaches; failure attaches slot 0 ("none")
    /// — both transitions are the reference's.
    pub fn authenticate(&mut self, slot: u32, digest: &[u8; 20]) -> bool {
        if slot as usize >= NUM_SLOTS {
            return false;
        }
        if self.slots[slot as usize][AUTH_HASH..AUTH_HASH + 20] == *digest {
            self.attached_slot = slot;
            return true;
        }
        self.attached_slot = 0;
        false
    }

    /// `bdplus_slot_write`: a whole slot into the ATTACHED slot, exactly as
    /// given. The reference is a plain `memcpy` — no counter stepping, no
    /// validation; the sequence counter travels INSIDE the image, so a
    /// round-tripping content code is what makes it move.
    pub fn write(&mut self, contents: &[u8; SLOT_SIZE]) {
        self.slots[self.attached_slot as usize] = *contents;
    }

    /// A whole slot written directly. The traps never need this — a slot's
    /// content is the content code's business — but the loader does, and a
    /// test that wants a slot whose authorisation hash is already known
    /// stamps it here rather than pretending `authenticate` writes.
    pub fn set(&mut self, slot: u32, bytes: &[u8; SLOT_SIZE]) {
        if (slot as usize) < NUM_SLOTS {
            self.slots[slot as usize] = *bytes;
        }
    }

    /// `bdplus_load_slots` / `bdplus_save_slots`: exactly 128,000 raw bytes,
    /// slot 0 first. Short reads leave the untouched slots zeroed.
    pub fn load(&mut self, bytes: &[u8]) {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            let at = i * SLOT_SIZE;
            if at + SLOT_SIZE > bytes.len() {
                break;
            }
            *slot = bytes[at..at + SLOT_SIZE].try_into().expect("256 bytes");
        }
    }

    /// The 128,000 raw bytes of the slots file, slot 0 first.
    pub fn save(&self) -> Vec<u8> {
        self.slots.concat()
    }
}
