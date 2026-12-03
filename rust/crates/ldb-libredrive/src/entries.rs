//! The cross-family entry ABI.
//!
//! Drive-specific records of BOTH families declare the SAME entry numbers
//! (`0x000`–`0x007`, `0x009`–`0x00c`, `0x41f`). **The entry number is the
//! portable name of a capability; the record's program is the family-specific
//! implementation.**
//!
//! This distinction is the single most expensive lesson in the project. Twice —
//! sessions 011–013 on the VID, 013–014 on the status probe — a byte sequence
//! was pulled OUT of one family's record, replayed from the host, and its
//! failure elsewhere read as "this family does not support it". Ask the record.

use ldb_evm1::iter_tlv;

/// Returns the drive's LibreDrive status buffer.
pub const ENTRY_STATUS: u32 = 0x000;
/// The microcode upload — **the only entry that writes**.
pub const ENTRY_ENABLE: u32 = 0x001;
/// 16 bytes: the disc's AACS Volume ID.
pub const ENTRY_VOLUME_ID: u32 = 0x002;
/// 32 bytes, deliberately unnamed. Session-021 measured it returning a different
/// value on every run, so it is a per-session value; session-013's reading of it
/// as a "media key slot" is withdrawn.
pub const ENTRY_SECOND_VALUE: u32 = 0x003;
/// The long capability enumeration (~268 commands).
pub const ENTRY_DRIVE_INFO: u32 = 0x004;
/// NUL-separated embedded info strings — the labels makemkvcon prints under
/// `[Identification SDF]` (`FUN_006c551e` @ 0x6c5519 feeds them to
/// `DriveInfoList_AddItem` during enumeration).
pub const ENTRY_INFO_STRINGS: u32 = 0x006;
/// One embedded status message (`FUN_00839820` @ 0x839999, sdftool listing).
pub const ENTRY_STATUS_MESSAGE: u32 = 0x007;
/// The drive-autodetect ("salt") string. Identical on both families — the
/// one universal entry besides the per-record `0x100+n` space.
pub const ENTRY_AUTODETECT: u32 = 0x400;
/// Fetch an SDF object as a list of items. Request: 8 bytes
/// `{u32 entry_id LE, u32 chunk LE}`; **every** call (chunk 0 included)
/// answers `{BE u32 declared_len, data}`, and a call answering fewer than
/// 5 bytes ends the list (`FUN_00831b10`). Chunk 0 is capped at `0x40`
/// bytes, the rest at `0x20000`; at most `0x2000` items are fetched.
pub const ENTRY_SDF_OBJECT: u32 = 0x41f;
/// Run a host-services command: a 4-byte command word, a `0x10000`-byte
/// response. Measured commands: `1` = stop (`FUN_00689f30`), `0x10006` =
/// the HKD query (`FUN_00688e20`).
pub const ENTRY_HOST_SERVICES: u32 = 0x2008;
/// Run a sdftool command against the record. Request: the env-style block
/// built by [`crate::sdfio::sdftool_request`] (`ARGC=%u`, `ARG%u=%s` …,
/// `--all-yes`, `--verbose`); this is the entry `sdftool dump`/`flash` run.
pub const ENTRY_SDFTOOL_COMMAND: u32 = 0x422;

/// Measured; tried first, never trusted.
pub const UNLOCK_ENTRY_HINT: u32 = ENTRY_ENABLE;
/// The payload names itself.
pub const MICROCODE_BANNER: &[u8] = b"LibreDrive";
/// Below this it is a mode page, not code.
pub const MIN_MICROCODE_BYTES: usize = 256;
pub const LIBREDRIVE_MARKER: &[u8] = b"MMkv";

/// The kind-1 (direct VM call) entry points a record declares, in order.
///
/// Kind-0 sections are section *lists* — they walk the message resources
/// (`ldb_evm1::message`, makemkvcon `FUN_0082fad0`), which append text to the
/// output and may issue CDBs through the drive callback. They are real
/// behaviour since session-046 — but not *entry points*: a kind-1 probe is a
/// VM call with a selector, which a list is not, so the unlock probe order
/// still excludes them by design.
pub fn record_entry_points(payload: &[u8]) -> Vec<u32> {
    iter_tlv(payload)
        .filter(|(ident, section, _)| ident >> 16 == 0x0800 && section.len() >= 4)
        .filter(|(_, section, _)| {
            u32::from_be_bytes([section[0], section[1], section[2], section[3]]) == 1
        })
        .map(|(ident, _, _)| ident & 0xFFFF)
        .collect()
}

/// The order to dry-run entry points in: the measured one first.
///
/// A hint, never a hardcoded answer — the whole list is still probed, so a drive
/// family whose unlock lives elsewhere is found rather than missed. All the hint
/// buys is that the common case costs one VM boot instead of ten.
pub fn probe_order(idents: &[u32]) -> Vec<u32> {
    if !idents.contains(&UNLOCK_ENTRY_HINT) {
        return idents.to_vec();
    }
    std::iter::once(UNLOCK_ENTRY_HINT)
        .chain(idents.iter().copied().filter(|i| *i != UNLOCK_ENTRY_HINT))
        .collect()
}

/// Does this intercepted write look like a microcode upload? Say **why**.
///
/// Shape-based on purpose: a drive nobody has seen before must still be
/// recognised. The banner is the strong signal and the only one that names
/// itself; the size/opcode rule is the fallback for a payload that does not.
/// Returns the reason when it matches — never a bare bool, because a decision to
/// write to firmware has to carry its justification.
pub fn microcode_verdict(cdb: &[u8], data_out: &[u8]) -> Option<String> {
    if data_out.len() < MIN_MICROCODE_BYTES {
        return None;
    }
    if data_out
        .windows(MICROCODE_BANNER.len())
        .any(|w| w == MICROCODE_BANNER)
    {
        return Some("payload carries the LibreDrive banner".into());
    }
    // MODE SELECT(10) / WRITE BUFFER with a big opaque payload: the shape of a
    // code upload rather than a mode page, even without a banner to confirm it.
    if matches!(cdb.first(), Some(0x55) | Some(0x3B)) && data_out.len() >= 512 {
        let printable = data_out
            .iter()
            .filter(|b| (0x20u8..0x7F).contains(b))
            .count();
        if printable * 100 < data_out.len() * 60 {
            return Some(format!(
                "opcode 0x{:02x} with {} B of mostly non-printable payload",
                cdb[0],
                data_out.len()
            ));
        }
    }
    None
}
