//! The **conversion table** — the output everything else in this crate exists
//! to produce, and the input a corrupted stream needs.
//!
//! Transcribed from **libbdplus** (`src/libbdplus/bdsvm/segment.c`,
//! VideoLAN, **LGPL-2.1-or-later**), the same reference every other module in
//! this crate is transcribed from and verified against. See [`crate::dlx`]
//! for why these are transcriptions and not re-implementations.
//!
//! # What a conversion table is
//!
//! A list of byte patches keyed by clip. Each **entry** names two positions
//! in a `.m2ts` file and five replacement bytes for each:
//!
//! ```text
//!   offset0 = (index + adjust0) * 0xC0 + buffer_offset0        → patch0[0..5]
//!   offset1 = (index + adjust0 + adjust1) * 0xC0 + buffer_offset1 → patch1[0..5]
//! ```
//!
//! `0xC0` is the m2ts sector size (4-byte TP extra header + 188 TS bytes), so
//! an entry addresses the stream the player actually reads, headers included.
//!
//! # The wire format (`convtab.bin`)
//!
//! ```text
//!   u16  number of subtables
//!   repeated, per subtable:
//!     u32  tableID             the m2ts file number it patches (00800 → 800)
//!     u16  number of segments
//!     u32  segment offsets[N]  file offsets of each segment's entry block
//!     per segment, AT ITS OFFSET (the blocks are not in sequence):
//!       u32  number of entries
//!       u32  index[N]          one per entry, in a flat array first
//!       then, per entry, 16 bytes:
//!         u8   flags           top two bits are the type (0 none, 1 always,
//!                              2 forensic — active only if a mask bit says so)
//!         3+1  adjustments     a 32-bit word whose bits 20-31 are adjust0 and
//!                              8-19 adjust1; its low byte is re-read below
//!         u8   buffer_offset0
//!         u8   buffer_offset1
//!         5    patch0
//!         5    patch1
//! ```
//!
//! Three details a tidier transcription would lose, all reproduced exactly:
//!
//! * the per-entry `u32` read for the adjustments advances the cursor by
//!   **three**, then re-reads the fourth byte as `buffer_offset0` — the
//!   word's low byte is masked off and immediately consumed again;
//! * a subtable with zero segments does NOT advance the cursor past its own
//!   header: the next subtable's ID is read immediately after this one's
//!   segment count, and the parser depends on that;
//! * a segment with zero entries is skipped for allocation but its four-byte
//!   count still moves the shared cursor.
//!
//! # Encrypted segments and the two ways they open
//!
//! A segment with entries is assumed **encrypted** when parsed. Two paths
//! open one:
//!
//! * **live** — the content code computes a segment key (16 bytes, XORed
//!   straight over the entry fields) and an 8-byte forensic mask during
//!   `EVENT_ComputeSP`; [`ConvTable::decrypt_segment`] applies it. This is
//!   what a real run does.
//! * **cached** — a table saved after a successful run is already plaintext;
//!   [`ConvTable::activate`] marks every segment decrypted and every entry
//!   active, type-2 entries included, because a saved table has already had
//!   its forensic bits resolved. This is what loading `convtab.bin` from the
//!   cache does, and it is the path the per-disc tables distributed for
//!   MakeMKV take: their entries arrive decrypted (flags only of type 1 and
//!   2, indexes sorted within each segment).
//!
//! # Not here
//!
//! The `ct_derivation_data` table type is named in the reference's enum but
//! has no code path of its own — `segment_set_m2ts` runs the full-table
//! checks for it and then processes its stream exactly like the mask type.
//! The variant is carried so the honest answer to "what kind is this table"
//! stays available.

#![forbid(unsafe_code)]

/// The m2ts sector size every entry offset is measured in.
pub const SECTOR: u64 = 0xC0;
/// A cached table may not exceed the VM's memory (libbdplus's own guard).
pub const MAX_TABLE_LEN: usize = 0x40_0000;
/// The most bytes one `TRAP_ConversionTable` may carry (`interface.c`:
/// `len > 0x100000` is refused with `STATUS_NOT_SUPPORTED`).
pub const MAX_TRAP_TABLE_LEN: u32 = 0x10_0000;
/// The stream-mode entry cache size (`E1_CACHE_SIZE` in the reference; the
/// comment there says "there must be some upper bound in the specs (?)").
pub const STREAM_CACHE: usize = 50;

/// Why a table could not be parsed. Every case carries where it stopped,
/// because a table that fails at byte 0x9F is a different bug from one that
/// fails at byte 0x9F000.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Shorter than the two-byte table count, or over the 4 MiB VM limit.
    Length {
        /// The table's size in bytes.
        len: usize,
    },
    /// The cursor ran past the buffer while reading a subtable header or a
    /// segment-offset array.
    Header {
        /// Byte offset where the read started.
        at: usize,
        /// The table's total size in bytes.
        len: usize,
    },
    /// A segment offset pointed outside the table.
    SegmentOffset {
        /// The offset that was read.
        at: usize,
        /// The table's total size in bytes.
        len: usize,
    },
    /// The cursor ran past the buffer inside an entry block.
    Entries {
        /// Byte offset where the block started.
        at: usize,
        /// The table's total size in bytes.
        len: usize,
    },
}

/// The three table types the reference names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Kind {
    /// Entries parsed from a `convtab.bin`; patched from the table alone.
    #[default]
    Full,
    /// Entries carry no data; patches arrive embedded in the stream itself
    /// as private-data descriptors, opened with per-segment keys.
    SegmentMasks,
    /// Named in the reference, never observed carrying data. Treated as a
    /// mask table for patching and as a full table for the empty/encrypted
    /// checks — which is exactly how the reference treats it.
    DerivationData,
}

/// One patch: two five-byte writes at two computed offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Sector index the patch is based on.
    pub index: u32,
    /// Two high bits are the patch type (0 apply, 1 conditional, 2 forensic).
    pub flags: u8,
    /// 12 bits. Added to `index` for offset0 — and to offset1 as well.
    pub adjust0: u16,
    /// 12 bits. Added on top of `adjust0` for offset1, so the two
    /// adjustments are relative to each other, not both to `index`.
    pub adjust1: u16,
    /// Byte offset within the sector for the first patch (8..=187).
    pub buffer_offset0: u8,
    /// Byte offset within the sector for the second patch (8..=187).
    pub buffer_offset1: u8,
    /// Five bytes written at [`Self::offset0`].
    pub patch0: [u8; 5],
    /// Five bytes written at [`Self::offset1`].
    pub patch1: [u8; 5],
    /// Set by [`ConvTable::activate`] or [`ConvTable::decrypt_segment`];
    /// inactive entries are skipped by every patch path.
    pub active: bool,
}

impl Entry {
    /// The first patch position, in bytes from the start of the `.m2ts`.
    pub fn offset0(&self) -> u64 {
        (u64::from(self.index) + u64::from(self.adjust0)) * SECTOR + u64::from(self.buffer_offset0)
    }

    /// The second patch position.
    pub fn offset1(&self) -> u64 {
        (u64::from(self.index) + u64::from(self.adjust0) + u64::from(self.adjust1)) * SECTOR
            + u64::from(self.buffer_offset1)
    }

    /// The reference's own sanity check (`_is_invalid_entry`), applied to
    /// every entry after decryption. Deliberately incomplete there — the
    /// point is to catch tables of random or still-encrypted data, which it
    /// does because there are thousands of entries and the fakes cannot all
    /// stay plausible.
    pub fn is_invalid(&self, prev: Option<&Entry>) -> bool {
        // Type 3 is reserved; an entry wearing it means the table or the
        // key is wrong.
        if self.flags >> 6 == 3 {
            return true;
        }
        // Only unconditionally-applied entries are checked: inactive ones
        // are most likely random filler protecting the segment key.
        if self.flags >> 6 == 1 {
            // Buffer offsets in the TP extra header or the sync/control area
            // are "too easy to reconstruct" or not user-visible — the
            // reference refuses them outright, with that reason in a comment.
            if !(8..=187).contains(&self.buffer_offset0)
                || !(8..=187).contains(&self.buffer_offset1)
            {
                return true;
            }
            // Tables are always sorted: offset0 < offset1 within an entry,
            // and each entry starts no earlier than the previous one ended.
            if self.offset0() >= self.offset1() {
                return true;
            }
            if let Some(prev) = prev {
                if prev.flags >> 6 == 1 && self.offset0() < prev.offset1() {
                    return true;
                }
            }
        }
        false
    }
}

/// One segment of one subtable: the entries that share a decode key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Segment {
    /// Set when entries were parsed from a table; cleared by
    /// [`ConvTable::activate`] or [`ConvTable::decrypt_segment`].
    pub encrypted: bool,
    /// The entries in table order; decoded lazily as the segment is opened.
    pub entries: Vec<Entry>,
    /// The 16 XOR bytes the content code supplies per segment. In the
    /// stream-fixup mode the SAME 16 bytes double as the descriptor mask.
    pub key: [u8; 16],
    /// The 8-byte mask whose bits decide which type-2 (forensic) entries are
    /// active. Bit `n` lives at `mask[7 - n/8]`, bit `n%8` — the reference
    /// numbers the bits from the TOP of the last byte.
    pub mask: [u8; 8],
}

/// The patches for one m2ts file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubTable {
    /// The m2ts file number this table patches (`00800.m2ts` → `800`).
    pub table_id: u32,
    /// The segments this subtable splits into, in index order.
    pub segments: Vec<Segment>,
}

/// A whole parsed conversion table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConvTable {
    /// Which of the three table types this is.
    pub kind: Kind,
    /// One subtable per m2ts file.
    pub tables: Vec<SubTable>,
    /// The `segment_nextSegment`/`segment_setSegment` cursor: a table INDEX
    /// and a segment index, with `u32::MAX` as the "never started" sentinel —
    /// the reference's own values, kept because the walk order is observable
    /// by content code.
    pub current_table: u32,
    /// Segment index within the current table; same sentinel.
    pub current_segment: u32,
}

impl Default for ConvTable {
    fn default() -> Self {
        ConvTable {
            kind: Kind::Full,
            tables: Vec::new(),
            current_table: u32::MAX,
            current_segment: u32::MAX,
        }
    }
}

impl ConvTable {
    /// `segment_setTable` — parse the raw `convtab.bin` byte stream.
    ///
    /// Every bound check is the reference's own, including the ones that
    /// look redundant (`len < 6` is re-checked inside the loop after `len >=
    /// 2` outside) — a hand-tidied guard is a new bug, and the point of a
    /// transcription is that this is the reference, not an improvement on it.
    pub fn parse(bytes: &[u8]) -> Result<ConvTable, ParseError> {
        let len = bytes.len();
        if !(2..=MAX_TABLE_LEN).contains(&len) {
            return Err(ParseError::Length { len });
        }
        let read4 = |at: usize| {
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let read2 = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);

        let mut ct = ConvTable::default();
        let num_tables = usize::from(read2(0));
        let mut ptr = 2usize;

        for _table in 0..num_tables {
            if len < 6 || ptr > len - 6 {
                return Err(ParseError::Header { at: ptr, len });
            }
            let mut sub = SubTable {
                table_id: read4(ptr),
                segments: Vec::new(),
            };
            ptr += 4;
            let num_segments = usize::from(read2(ptr));
            ptr += 2;

            // Zero segments: the cursor does NOT move again — there is no
            // offset array — so the next subtable's ID follows immediately.
            if num_segments == 0 {
                ct.tables.push(sub);
                continue;
            }

            // The offsets array is read from `ptr`; the entry blocks
            // themselves are walked from their own offsets. The shared
            // cursor `ptr` does not advance here at all — after the last
            // segment it is set to wherever that segment's walk ended.
            let mut offset;
            let mut end = ptr;
            for currseg in 0..num_segments {
                if ptr + currseg * 4 > len - 4 {
                    return Err(ParseError::Header {
                        at: ptr + currseg * 4,
                        len,
                    });
                }
                offset = usize::try_from(read4(ptr + currseg * 4)).unwrap_or(len);
                if offset > len - 4 {
                    return Err(ParseError::SegmentOffset { at: offset, len });
                }
                let num_entries = read4(offset) as usize;
                offset += 4;
                if num_entries == 0 {
                    // The segment still EXISTS — the reference calloc'd it
                    // before looking at the count — it just has no entries
                    // and no key yet. Dropping it here would shift every
                    // later segment index and break the mask lookup.
                    sub.segments.push(Segment::default());
                    end = offset;
                    continue;
                }

                // An entry carries a four-byte index and sixteen bytes of
                // data. A count larger than the remaining bytes can hold is
                // forged -- a four-byte disc field asking for gigabytes of
                // reservation -- so refuse it before either `Vec` is given a
                // capacity rather than relying on the walk to fail later.
                if num_entries > len.saturating_sub(offset) / 4 {
                    return Err(ParseError::Entries { at: offset, len });
                }

                // First the flat index array, then the entry data — the
                // format splits them even though each index is only ever
                // used with its own data.
                let mut indexes = Vec::with_capacity(num_entries);
                for _ in 0..num_entries {
                    if offset > len - 4 {
                        return Err(ParseError::Entries { at: offset, len });
                    }
                    indexes.push(read4(offset));
                    offset += 4;
                }
                if num_entries > len.saturating_sub(offset) / 16 {
                    return Err(ParseError::Entries { at: offset, len });
                }
                let mut entries = Vec::with_capacity(num_entries);
                for index in indexes {
                    // The reference also guards `len < 16` here, which its
                    // own outer checks make unreachable; the live check is
                    // the offset one, and both are kept.
                    if len < 16 || offset > len - 16 {
                        return Err(ParseError::Entries { at: offset, len });
                    }
                    let flags = bytes[offset];
                    offset += 1;
                    // Four bytes read, cursor advanced by THREE: the word's
                    // low byte is masked off, then consumed as buffer_offset0.
                    let tmp = read4(offset) & 0xFFFF_FF00;
                    offset += 3;
                    let adjust0 = ((tmp & 0xFFF0_0000) >> 20) as u16;
                    let adjust1 = ((tmp & 0x000F_FF00) >> 8) as u16;
                    let buffer_offset0 = bytes[offset];
                    offset += 1;
                    let buffer_offset1 = bytes[offset];
                    offset += 1;
                    let mut patch0 = [0u8; 5];
                    patch0.copy_from_slice(&bytes[offset..offset + 5]);
                    offset += 5;
                    let mut patch1 = [0u8; 5];
                    patch1.copy_from_slice(&bytes[offset..offset + 5]);
                    offset += 5;
                    entries.push(Entry {
                        index,
                        flags,
                        adjust0,
                        adjust1,
                        buffer_offset0,
                        buffer_offset1,
                        patch0,
                        patch1,
                        // Parsed entries start inactive; only activate() or
                        // decrypt_segment() turns them on.
                        active: false,
                    });
                }
                sub.segments.push(Segment {
                    // Entries present ⇒ the segment is treated as encrypted
                    // until something opens it.
                    encrypted: true,
                    entries,
                    key: [0; 16],
                    mask: [0; 8],
                });
                end = offset;
            }
            ptr = end;
            ct.tables.push(sub);
        }
        Ok(ct)
    }

    /// `segment_setMasks` — parse a `segment_masks.bin` (a `SEGK` file) into
    /// this table. These carry per-segment KEYS, not entries: the entries
    /// then arrive embedded in the stream and are opened with the key as
    /// their XOR mask.
    ///
    /// Two file generations exist: `SEGK0100` (16-byte keys, every mask bit
    /// enabled) and `SEGK0200` (keys plus 8-byte masks). A different
    /// FM_ID is refused; a file with NO header is parsed anyway — the
    /// reference's `return -1` for a missing header is commented out, and a
    /// transcription keeps that decision visible rather than quietly
    /// "fixing" it into a refusal that would break real files.
    pub fn set_masks(&mut self, bytes: &[u8]) -> Result<(), ParseError> {
        let mut rec_size = 16usize;
        let mut bytes = bytes;

        if self.kind == Kind::Full {
            // The reference refuses anything that is not already a mask
            // table; an empty table adopts the type instead.
            if !self.tables.is_empty() {
                return Err(ParseError::Length { len: bytes.len() });
            }
            self.kind = Kind::SegmentMasks;
        }

        if bytes.len() >= 4 && &bytes[..4] == b"SEGK" {
            if bytes.len() >= 8 && &bytes[..8] == b"SEGK0200" {
                rec_size += 8;
            } else if bytes.len() < 8 || &bytes[..8] != b"SEGK0100" {
                return Err(ParseError::Length { len: bytes.len() });
            }
            bytes = &bytes[8..];
        }

        let read4 =
            |b: &[u8], at: usize| u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);

        let mut ptr = 0usize;
        while ptr + 4 + 2 + rec_size <= bytes.len() {
            let table_id = read4(bytes, ptr);
            ptr += 4;
            let subtable_id = usize::from(u16::from_be_bytes([bytes[ptr], bytes[ptr + 1]]));
            ptr += 2;

            // Find or create the subtable — keyed by ID, in file order.
            let table = match self.tables.iter().position(|t| t.table_id == table_id) {
                Some(i) => i,
                None => {
                    self.tables.push(SubTable {
                        table_id,
                        segments: Vec::new(),
                    });
                    self.tables.len() - 1
                }
            };
            let sub = &mut self.tables[table];
            if sub.segments.len() <= subtable_id {
                sub.segments.resize(subtable_id + 1, Segment::default());
            }
            let segment = &mut sub.segments[subtable_id];
            segment.encrypted = true;
            segment.key.copy_from_slice(&bytes[ptr..ptr + 16]);
            ptr += 16;
            if rec_size >= 16 + 8 {
                segment.mask.copy_from_slice(&bytes[ptr..ptr + 8]);
                ptr += 8;
            } else {
                // No masks in this generation: every forensic entry active.
                segment.mask = [0xFF; 8];
            }
        }
        Ok(())
    }

    /// `segment_activateTable` — the CACHED-table path. Every segment is
    /// marked decrypted and every entry active, type-2 entries included: a
    /// table saved after a successful run has already had its forensic bits
    /// resolved, so there is nothing left to ask.
    pub fn activate(&mut self) {
        for table in &mut self.tables {
            for segment in &mut table.segments {
                segment.encrypted = false;
                for entry in &mut segment.entries {
                    entry.active = true;
                }
            }
        }
    }

    /// `segment_validateTable` — count entries the reference's own sanity
    /// check rejects. `segment_load` DROPS a cached table with any invalid
    /// entry rather than patching a stream with it.
    pub fn validate(&self) -> u32 {
        let mut errors = 0;
        for table in &self.tables {
            for segment in &table.segments {
                for (i, entry) in segment.entries.iter().enumerate() {
                    let prev = i.checked_sub(1).and_then(|p| segment.entries.get(p));
                    if entry.is_invalid(prev) {
                        errors += 1;
                    }
                }
            }
        }
        errors
    }

    /// The index of the subtable patching `m2ts`, if there is one.
    pub fn subtable_for(&self, m2ts: u32) -> Option<usize> {
        self.tables.iter().position(|t| t.table_id == m2ts)
    }

    /// `segment_setSegment` — point the iteration cursor at a subtable by
    /// ID and a segment within it. A tableID that is not present sets the
    /// cursor to table 0 rather than failing — the reference's own choice
    /// ("Function should probably signal failures", it says, and does not).
    pub fn set_segment(&mut self, table_id: u32, segment: u32) {
        self.current_table = match self.subtable_for(table_id) {
            Some(i) => i as u32,
            None => 0,
        };
        self.current_segment = segment;
    }

    /// `segment_nextSegment` — the next ENCRYPTED segment, as (tableID,
    /// segment index). This is the loop the live run walks: the content
    /// code is asked for each segment's key in this order, and the cursor
    /// persists across calls. On exhaustion the table cursor resets to 0
    /// (the reference does that too, so a second walk starts over).
    pub fn next_encrypted(&mut self) -> Option<(u32, u32)> {
        if self.current_table == u32::MAX {
            self.current_table = 0;
        }
        if self.current_segment == u32::MAX {
            self.current_segment = 0;
        }
        let mut table = self.current_table as usize;
        while table < self.tables.len() {
            let num_segments = self.tables[table].segments.len() as u32;
            let mut segment = self.current_segment;
            while segment < num_segments {
                if self.tables[table].segments[segment as usize].encrypted {
                    self.current_table = table as u32;
                    self.current_segment = segment;
                    return Some((self.tables[table].table_id, segment));
                }
                segment += 1;
            }
            self.current_segment = 0;
            table += 1;
            self.current_table = table as u32;
        }
        self.current_table = 0;
        None
    }

    /// `segment_decrypt` — apply the segment key the content code computed
    /// (during `EVENT_ComputeSP`) to one segment: XOR it over the entry
    /// fields, then re-derive each entry's active bit from its type and the
    /// forensic mask. Returns whether anything was done, as the reference
    /// does.
    ///
    /// The XOR is its own inverse, so a segment decrypted twice with the
    /// SAME key must not be decrypted again; the reference checks for that
    /// explicitly and so does this.
    pub fn decrypt_segment(
        &mut self,
        table: usize,
        segment: usize,
        key: &[u8; 16],
        mask: &[u8; 8],
    ) -> bool {
        if table >= self.tables.len() {
            return false;
        }
        let sub = &mut self.tables[table];
        if segment >= sub.segments.len() {
            return false;
        }
        let seg = &mut sub.segments[segment];

        if !seg.encrypted {
            if seg.key == *key {
                return false; // same key again: nothing to do
            }
            if seg.key != [0u8; 16] {
                // Already decrypted with a DIFFERENT key — refuse, loudly in
                // the reference ("WARNING: Segment already decrypted with
                // different key"), silently here.
                return false;
            }
            // Old key was empty — the segment was reset; decrypt again.
        }

        seg.key = *key;
        seg.mask = *mask;
        seg.encrypted = false;

        for entry in &mut seg.entries {
            // The key's own layout mirrors the entry's: byte 0 over the
            // flags, a masked word over the adjustments, bytes 4/5 over the
            // buffer offsets, then five and five over the patches. The
            // masked word reuses key bytes 1..4 and — like the parser —
            // advances only three, so key[4] is read twice.
            entry.flags ^= key[0];
            let tmp = u32::from_be_bytes([key[1], key[2], key[3], key[4]]) & 0xFFFF_FF00;
            entry.adjust0 ^= ((tmp & 0xFFF0_0000) >> 20) as u16;
            entry.adjust1 ^= ((tmp & 0x000F_FF00) >> 8) as u16;
            entry.buffer_offset0 ^= key[4];
            entry.buffer_offset1 ^= key[5];
            for i in 0..5 {
                entry.patch0[i] ^= key[6 + i];
                entry.patch1[i] ^= key[11 + i];
            }
        }

        for i in 0..seg.entries.len() {
            // Split so the previous entry can be read while this one is
            // written — the reference just indexes `entry - 1`.
            let (head, tail) = seg.entries.split_at_mut(i);
            let entry = &mut tail[0];
            let prev = i.checked_sub(1).and_then(|p| head.get(p));
            match entry.flags >> 6 {
                // Type 0: "no transform" — the reference does not know what
                // to do with it either, and deactivates the entry.
                0 => entry.active = false,
                // Type 1: always applied.
                1 => entry.active = true,
                // Type 2: forensic — active only if the mask's bit says so.
                2 => {
                    let bits = usize::from(entry.flags & 0x3F);
                    entry.active = mask[7 - bits / 8] & (1 << (bits % 8)) != 0;
                }
                // Type 3: reserved. Deactivated, as the reference does.
                _ => entry.active = false,
            }
            if entry.is_invalid(prev) {
                entry.active = false;
            }
        }
        true
    }

    /// `segment_mergeTables` — absorb another table's subtables. Only
    /// subtables whose ID is NOT already present are merged (the reference
    /// assumes whole tables arrive and skips duplicates), which is why a
    /// content code that re-sends a table cannot double-patch a stream.
    pub fn merge(&mut self, other: ConvTable) -> u32 {
        let mut merged = 0;
        for sub in other.tables {
            if self.tables.iter().any(|t| t.table_id == sub.table_id) {
                continue;
            }
            self.tables.push(sub);
            merged += 1;
        }
        merged
    }

    /// The readiness both application paths check: the subtable has entries
    /// and (for a not-yet-activated table) its first segment is not still
    /// encrypted. The reference checks segment 0 only, and so does this.
    /// `Err` carries the reason; the streamed path flattens it to `None`.
    fn entries_ready(&self, m2ts: u32, table: usize) -> Result<(), String> {
        let sub = &self.tables[table];
        let entries: usize = sub.segments.iter().map(|s| s.entries.len()).sum();
        if entries < 1 {
            return Err(format!("conversion table for {m2ts:05}.m2ts is empty"));
        }
        if sub.segments.first().is_some_and(|s| s.encrypted) {
            return Err(format!(
                "conversion table for {m2ts:05}.m2ts is still encrypted"
            ));
        }
        Ok(())
    }

    /// `segment_set_m2ts` — begin patching one m2ts file. Returns the
    /// per-stream cursor, or `None` when there is no table for this file,
    /// the table is empty, or (for a not-yet-activated table) its first
    /// segment is still encrypted.
    pub fn stream(&mut self, m2ts: u32) -> Option<Stream<'_>> {
        if self.tables.is_empty() {
            return None;
        }
        let table = self.subtable_for(m2ts)?;
        if self.kind != Kind::SegmentMasks {
            // The reason is not reported here: the streamed path's contract
            // with its caller is a cursor or nothing.
            self.entries_ready(m2ts, table).ok()?;
        }
        Some(Stream {
            table,
            segment: 0,
            entry: 0,
            offset: 0,
            next_patch_offset: 0,
            process_stream: self.kind != Kind::Full,
            ct: self,
        })
    }

    /// `segment_save` — write the table back out, subtables sorted by ID.
    ///
    /// The inverse of [`ConvTable::parse`] for a table this crate parsed,
    /// which is how the differential vectors check the parser: parse, save,
    /// compare bytes.
    pub fn save(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tables: Vec<&SubTable> = self.tables.iter().collect();
        tables.sort_by_key(|t| t.table_id);

        out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        // `offset` walks the file as it WILL be written, so each segment's
        // offset can name a position that does not exist yet. Both loops —
        // the offset array and the blocks — are PER TABLE, as the reference
        // writes them.
        let mut offset = 2usize;
        for sub in &tables {
            out.extend_from_slice(&sub.table_id.to_be_bytes());
            offset += 4;
            out.extend_from_slice(&(sub.segments.len() as u16).to_be_bytes());
            offset += 2;
            offset += sub.segments.len() * 4;
            for seg in &sub.segments {
                out.extend_from_slice(&(offset as u32).to_be_bytes());
                offset += 4; // the entry count
                offset += seg.entries.len() * 4; // the index array
                offset += seg.entries.len() * 16; // the entry data
            }
            for seg in &sub.segments {
                out.extend_from_slice(&(seg.entries.len() as u32).to_be_bytes());
                for e in &seg.entries {
                    out.extend_from_slice(&e.index.to_be_bytes());
                }
                for e in &seg.entries {
                    out.push(e.flags);
                    // The same 3-byte trick as the parser, in reverse: the
                    // word's low byte is written here and then reused as
                    // buffer_offset0 — which is why parse advances by 3.
                    let word = (u32::from(e.adjust0) << 20) | (u32::from(e.adjust1) << 8);
                    out.extend_from_slice(&word.to_be_bytes()[..3]);
                    out.push(e.buffer_offset0);
                    out.push(e.buffer_offset1);
                    out.extend_from_slice(&e.patch0);
                    out.extend_from_slice(&e.patch1);
                }
            }
        }
        out
    }

    /// `segment_patchfile` — apply every active entry of one m2ts's
    /// subtable directly to a file on disk, seeking to each patch position.
    ///
    /// This is the application path for a rip that writes `.m2ts` files:
    /// the offsets are absolute in the clip file exactly as they are in the
    /// disc's own stream, so a written clip is patched in place after
    /// extraction and before muxing. Returns the number of patches written.
    pub fn patch_file(&self, path: &std::path::Path, m2ts: u32) -> Result<u64, String> {
        let table = self
            .subtable_for(m2ts)
            .ok_or_else(|| format!("no conversion table for {m2ts:05}.m2ts"))?;
        let sub = &self.tables[table];
        if self.kind != Kind::Full {
            return Err(format!(
                "table for {m2ts:05}.m2ts is a segment-mask table; its patches are \
                 embedded in the stream, not in the table"
            ));
        }
        self.entries_ready(m2ts, table)?;

        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = file
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("{}: {e}", path.display()))?;

        let mut written = 0u64;
        let fail = |offset: u64, which: &str, e: std::io::Error| {
            format!(
                "{}: {which} at offset {offset}: {e} -- stopping; the rest of this \
                 table is NOT applied",
                path.display()
            )
        };
        for segment in &sub.segments {
            for entry in &segment.entries {
                if !entry.active {
                    continue;
                }
                for (offset, patch, which) in [
                    (entry.offset0(), &entry.patch0, "patch0"),
                    (entry.offset1(), &entry.patch1, "patch1"),
                ] {
                    // The reference seeks and writes whatever lands, even
                    // past EOF; here a patch beyond the clip's end means the
                    // table and the clip DISAGREE, which is a report, not a
                    // silently extended file.
                    if offset + 5 > file_len {
                        return Err(format!(
                            "{}: {which} for entry index {:#x} lands at offset \
                             {offset}, past the {file_len}-byte file -- table and \
                             clip disagree",
                            path.display(),
                            entry.index,
                        ));
                    }
                    file.seek(SeekFrom::Start(offset))
                        .map_err(|e| fail(offset, which, e))?;
                    file.write_all(patch).map_err(|e| fail(offset, which, e))?;
                    written += 1;
                }
            }
        }
        file.flush()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(written)
    }
}

/// The per-stream patching cursor (`bdplus_st_t`), over one subtable.
///
/// Driven the way a player reads: [`Stream::seek`] before a jump,
/// [`Stream::patch`] once per read. The cursor only ever moves FORWARD —
/// entries behind the read position are finished, which is why seeking
/// resets it.
///
/// Two modes, chosen by the table's kind:
///
/// * **`Full`** — patches come from the parsed entries. Nothing is mutated;
///   the cursor just walks the entry list.
/// * **mask kinds** (`process_stream` in the reference) — the table carries
///   KEYS only, and the entries arrive embedded in the stream as private-
///   data descriptors, XORed with the segment key. Harvesting them mutates
///   the table's segments (the reference injects into the same shared
///   structures), and a seek DISCARDS everything harvested, because the
///   descriptors are behind the read position and will not be seen again.
pub struct Stream<'a> {
    table: usize,
    segment: usize,
    entry: usize,
    offset: u64,
    next_patch_offset: u64,
    process_stream: bool,
    ct: &'a mut ConvTable,
}

impl Stream<'_> {
    /// `segment_patchseek`. Errors on an unaligned seek in stream mode, as
    /// the reference does.
    pub fn seek(&mut self, offset: u64) -> Result<(), String> {
        if self.process_stream {
            // Harvested entries live in the table's segments; a seek makes
            // them unrepresentable, so they are dropped — all of them, for
            // the whole subtable, as the reference does.
            for seg in &mut self.ct.tables[self.table].segments {
                seg.entries = Vec::new();
            }
            if offset % SECTOR != 0 {
                return Err("unaligned seek in stream-fixup mode".into());
            }
        }
        self.segment = 0;
        self.entry = 0;
        self.offset = offset;
        self.next_patch_offset = 0;
        Ok(())
    }

    /// `segment_patch` — apply the entries falling inside one read.
    ///
    /// `buffer` holds the bytes starting at `offset`; patches are written
    /// into it in place. Returns the number of memcpys performed (which
    /// counts a zero-byte write at a boundary), or **−1** on input the
    /// reference refuses: a non-sector-aligned buffer in stream mode.
    pub fn patch(&mut self, buffer: &mut [u8]) -> i32 {
        let len = buffer.len() as u64;
        let start = self.offset;
        let end = start + len;
        self.offset = end;

        if self.process_stream {
            // "segment_patch() input error: unaligned data in stream fixup
            // mode" — and the reference's own sync-byte check first.
            if buffer.len() % SECTOR as usize != 0 || (buffer.len() > 4 && buffer[4] != 0x47) {
                return -1;
            }
            for (i, chunk) in buffer.chunks_exact(SECTOR as usize).enumerate() {
                if chunk[5] == 0x41
                    && chunk[6] == 0x00
                    && chunk[7] & 0x20 == 0
                    && chunk[21] == 0x89
                    && chunk[22] == 0x14
                {
                    self.harvest(start / SECTOR + i as u64, start / SECTOR, chunk);
                }
            }
        }

        if self.next_patch_offset > end {
            return 0;
        }

        let mut patches = 0i32;
        while self.segment < self.ct.tables[self.table].segments.len() {
            // `Entry` is `Copy`: index the table in place instead of cloning
            // the segment's whole entry list on every read -- this runs per
            // packet in the streamed path.
            while self.entry
                < self.ct.tables[self.table].segments[self.segment]
                    .entries
                    .len()
            {
                let entry = self.ct.tables[self.table].segments[self.segment].entries[self.entry];
                // NOTE: the cursor advances only where the reference's `for`
                // loop does — an early `return` leaves the overshooting
                // entry UNCONSUMED, to be seen again on the next read.
                if !entry.active {
                    self.entry += 1;
                    continue;
                }
                let offset0 = entry.offset0();
                if offset0 > end {
                    self.next_patch_offset = offset0;
                    return patches;
                }
                let offset1 = entry.offset1();
                if offset1 + 5 <= start {
                    self.entry += 1;
                    continue;
                }

                // patch0 — the same three cases for both patches: began in
                // an earlier read (write the tail), ends inside this one
                // (write what fits), or lies wholly inside (write it all).
                if offset0 < start {
                    let skip = (start - offset0) as usize;
                    if skip < 5 {
                        buffer[..5 - skip].copy_from_slice(&entry.patch0[skip..]);
                        patches += 1;
                    }
                } else {
                    let room = (end - offset0) as usize;
                    if room < 5 {
                        let at = buffer.len() - room;
                        buffer[at..].copy_from_slice(&entry.patch0[..room]);
                    } else {
                        let at = (offset0 - start) as usize;
                        buffer[at..at + 5].copy_from_slice(&entry.patch0);
                    }
                    patches += 1;
                }

                if offset1 > end {
                    return patches;
                }
                if offset1 < start {
                    let skip = (start - offset1) as usize;
                    if skip < 5 {
                        buffer[..5 - skip].copy_from_slice(&entry.patch1[skip..]);
                        patches += 1;
                    }
                } else {
                    let room = (end - offset1) as usize;
                    if room < 5 {
                        let at = buffer.len() - room;
                        buffer[at..].copy_from_slice(&entry.patch1[..room]);
                    } else {
                        let at = (offset1 - start) as usize;
                        buffer[at..at + 5].copy_from_slice(&entry.patch1);
                    }
                    patches += 1;
                }
                self.entry += 1;
            }
            self.entry = 0;
            self.segment += 1;
        }
        patches
    }

    /// `ts_parse_desc_0x89` — harvest one embedded descriptor into the
    /// subtable's segment, where [`Stream::patch`] will then apply it.
    fn harvest(&mut self, spn: u64, spn0: u64, chunk: &[u8]) {
        let d = &chunk[21..];
        if d.len() < 20 {
            return;
        }
        let sp_id = usize::from(u16::from_be_bytes([d[2], d[3]]));
        let sub = &self.ct.tables[self.table];
        if sp_id >= sub.segments.len() {
            return; // broken table or stream
        }
        // The segment KEY doubles as the descriptor's XOR mask.
        let key = sub.segments[sp_id].key;
        if key == [0u8; 16] {
            return; // mask missing — the reference defers to the VM
        }
        let flags = d[4] ^ key[0];
        match flags >> 6 {
            0 => return, // fuzzing filler
            3 => return, // invalid flags value — incorrect mask?
            2 => {
                // Forensic: the TABLE's 8-byte mask decides, not the key.
                let bit = usize::from(flags & 0x3F);
                if self.ct.tables[self.table].segments[sp_id].mask[7 - bit / 8] & (1 << (bit % 8))
                    == 0
                {
                    return;
                }
            }
            _ => {}
        }
        // "avoid polluting tables with incomplete lists": the previous
        // segment's harvest is dropped when a later one arrives.
        if sp_id > 0 {
            self.ct.tables[self.table].segments[sp_id - 1].entries = Vec::new();
        }
        let segment = &mut self.ct.tables[self.table].segments[sp_id];
        // Keep the ordered cache bounded, dropping entries the stream has
        // already passed — the comparison is the reference's own, in 32-bit
        // arithmetic, where `spn0 - 1` wraps at zero.
        while !segment.entries.is_empty() {
            let e = &segment.entries[0];
            if u32::wrapping_add(
                u32::wrapping_add(e.index, u32::from(e.adjust0)),
                u32::from(e.adjust1),
            ) < (spn0 as u32).wrapping_sub(1)
            {
                segment.entries.remove(0);
            } else {
                break;
            }
        }
        if segment.entries.len() >= STREAM_CACHE - 1 {
            return; // "stream entry cache overflow"
        }
        let entry = Entry {
            index: spn as u32,
            flags,
            // 12 bits each, from three XORed bytes exactly as the table
            // format packs them.
            adjust0: ((u16::from(d[5] ^ key[1]) << 4) | (u16::from(d[6] ^ key[2]) >> 4)) & 0x0FFF,
            adjust1: (((u16::from(d[6] ^ key[2]) & 0x0F) << 8) | u16::from(d[7] ^ key[3])) & 0x0FFF,
            buffer_offset0: d[8] ^ key[4],
            buffer_offset1: d[9] ^ key[5],
            patch0: [
                d[10] ^ key[6],
                d[11] ^ key[7],
                d[12] ^ key[8],
                d[13] ^ key[9],
                d[14] ^ key[10],
            ],
            patch1: [
                d[15] ^ key[11],
                d[16] ^ key[12],
                d[17] ^ key[13],
                d[18] ^ key[14],
                d[19] ^ key[15],
            ],
            active: true,
        };
        segment.entries.push(entry);
        self.segment = sp_id;
        self.entry = 0;
        self.next_patch_offset = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One table, one segment, whose `num_entries` is a forged `u32::MAX`.
    ///
    /// Layout: `[tables:u16=1][table_id:u32][segments:u16=1][offset:u32=16]`
    /// then at 16 the count, with the index array after it. Only 12 bytes
    /// remain, so no honest count can exceed three.
    fn forged_entry_count() -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[0..2].copy_from_slice(&1u16.to_be_bytes());
        b[6..8].copy_from_slice(&1u16.to_be_bytes());
        b[8..12].copy_from_slice(&16u32.to_be_bytes());
        b[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        b
    }

    #[test]
    fn a_forged_entry_count_is_refused_at_the_count_before_any_reservation() {
        // A `Vec::with_capacity(0xFFFF_FFFF)` asks for ~16 GiB of index array
        // before a single byte is validated. The cap must fire AT the count
        // field (offset 20), not after walking three indexes.
        match ConvTable::parse(&forged_entry_count()) {
            Err(ParseError::Entries { at: 20, len: 32 }) => {}
            other => panic!("wanted an Entries error at the count field, got {other:?}"),
        }
    }
}
