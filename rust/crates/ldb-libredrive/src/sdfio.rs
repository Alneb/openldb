//! Host-side plumbing for the tool-side SDF entries (`0x41f`, `0x2008`,
//! `0x422`, `0x006`, `0x007`), measured in makemkvcon 1.17.6 (session-052).
//!
//! These are the entries makemkvcon's **C** layer calls directly (unlike
//! `0x000`–`0x004`, which only ever run nested from inside a record's program
//! via host call `0xC0000010` — see `ldb_evm1`'s `HostCall::CodegenSub`).
//! The request formats here are the C callers' formats:
//!
//! * `0x41f` — `FUN_00831b10`: 8 bytes `{u32 entry_id LE, u32 chunk LE}`,
//!   first call capped at `0x40`, every call answers
//!   `{BE u32 declared_len, data}`, `< 5` produced bytes = end of list,
//!   max `0x2000` items.
//! * `0x2008` — `FUN_00689f30`/`FUN_00688e20`: a 4-byte command word, a
//!   `0x10000`-byte response buffer.
//! * `0x422` — `FUN_008383c0:490-544`: the NUL-separated env block
//!   [`sdftool_request`] builds.
//!
//! Endianness of the `0x2008` command is **inferred** (an x86 host writes
//! its native LE); everything else in this module is measured.

use ldb_evm1::{CodegenContext, HostServices, VmHost};
use ldb_scsi::Drive;

use crate::entries::{ENTRY_INFO_STRINGS, ENTRY_SDF_OBJECT, ENTRY_STATUS_MESSAGE};
use crate::LibreDriveError;

/// Chunk-0 response cap (`FUN_00831b10` @ `0x831ba3`).
pub const SDF_OBJECT_FIRST_CAP: usize = 0x40;
/// Chunk-1+ response cap (`FUN_00831b10` @ `0x831c03`).
pub const SDF_OBJECT_CHUNK_CAP: usize = 0x20000;
/// `FUN_00831b10` refuses to enumerate past `0x2000` items
/// (`cmp ebx,0x2000` @ `0x831cfe`).
pub const SDF_OBJECT_MAX_ITEMS: u32 = 0x2000;

/// One item of an SDF object: the declared length word plus the data the
/// record actually produced.
#[derive(Clone, Debug)]
pub struct SdfObjectItem {
    pub declared_len: u32,
    pub data: Vec<u8>,
}

/// An SDF object, as `FUN_00831b10` sees it: a list of items.
#[derive(Clone, Debug, Default)]
pub struct SdfObject {
    pub items: Vec<SdfObjectItem>,
}

/// The 8-byte `0x41f` request: `{u32 entry_id LE, u32 chunk LE}`
/// (`FUN_00831b10` @ `0x831b3d-0x831b8b` — the id is stored byte-wise LE,
/// the chunk counter starts at 0).
pub fn sdf_object_request(entry_id: u32, chunk: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&entry_id.to_le_bytes());
    out[4..].copy_from_slice(&chunk.to_le_bytes());
    out
}

/// Interpret one `0x41f` response: `{BE u32 declared_len, data}`, with
/// `produced` the byte count the VM wrote. `None` = fewer than 5 bytes
/// were produced, makemkvcon's end-of-list.
pub fn sdf_object_item(response: &[u8]) -> Option<SdfObjectItem> {
    if response.len() < 5 {
        return None;
    }
    let declared_len = u32::from_be_bytes(response[..4].try_into().expect("fixed size"));
    Some(SdfObjectItem {
        declared_len,
        data: response[4..].to_vec(),
    })
}

/// Fetch a whole SDF object through entry `0x41f`, as `FUN_00831b10` does:
/// chunk 0 (cap `0x40`), then chunks `1..` (cap `0x20000`) until a call
/// produces fewer than 5 bytes, at most [`SDF_OBJECT_MAX_ITEMS`] items.
pub fn fetch_sdf_object(
    ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    services: &mut dyn HostServices,
    entry_id: u32,
) -> Result<SdfObject, LibreDriveError> {
    let mut out = SdfObject::default();
    let mut chunk: u32 = 0;
    let mut cap = SDF_OBJECT_FIRST_CAP;
    loop {
        let req = sdf_object_request(entry_id, chunk);
        let mut host = VmHost::new(drive, services);
        let response = ctx
            .get(ENTRY_SDF_OBJECT, &req, cap, &mut host)
            .map_err(|e| LibreDriveError::Identify(format!("sdf object {entry_id:#x}: {e}")))?;
        match sdf_object_item(&response) {
            Some(item) => out.items.push(item),
            None => break,
        }
        chunk += 1;
        if chunk >= SDF_OBJECT_MAX_ITEMS {
            break;
        }
        cap = SDF_OBJECT_CHUNK_CAP;
    }
    Ok(out)
}

/// Measured first-namespace `0x2008` command words. The second namespace's
/// selectors (`0x0001nnnn`) live in [`crate::hostsvc`], where the string query
/// is served.
pub const HOST_SERVICE_STOP: u32 = 1;
/// The `0x2008` response is a `0x10000`-byte buffer (`FUN_00688e20`).
pub const HOST_SERVICE_RESPONSE_CAP: usize = 0x10000;

/// The 4-byte `0x2008` request.
pub fn host_service_request(cmd: u32) -> [u8; 4] {
    cmd.to_le_bytes()
}

/// Build the `0x422` sdftool command request — the exact env-style block
/// `FUN_008383c0` builds at `0x8394b0` (`ARGC=%u` @ strings.txt:995, then
/// `ARG%u=%s` per argument, then the `--all-yes`/`--verbose` pair,
/// everything NUL-separated, one extra NUL at the end):
///
/// ```text
/// ARGC=1\0ARG0=report\0--all-yes=1\0--verbose=0\0\0
/// ```
pub fn sdftool_request(args: &[&str], all_yes: bool, verbose: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("ARGC={}\0", args.len()).as_bytes());
    for (i, a) in args.iter().enumerate() {
        out.extend_from_slice(format!("ARG{i}={a}\0").as_bytes());
    }
    out.extend_from_slice(format!("--all-yes={}\0", u32::from(all_yes)).as_bytes());
    out.extend_from_slice(format!("--verbose={verbose}\0").as_bytes());
    out.push(0);
    out
}

/// Run entry `0x006` on a context and split its NUL-separated info strings
/// (the labels makemkvcon prints under `[Identification SDF]`).
pub fn info_strings(
    ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    services: &mut dyn HostServices,
) -> Result<Vec<String>, LibreDriveError> {
    let mut objects = ldb_scsi::HostObjectServices::new(drive);
    let mut host = VmHost::new(&mut objects, services);
    let raw = ctx
        .get(ENTRY_INFO_STRINGS, &[], 0x200, &mut host)
        .map_err(|e| LibreDriveError::Identify(format!("entry 0x006: {e}")))?;
    Ok(raw
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

/// Run entry `0x007` on a context: one embedded status message.
pub fn status_message(
    ctx: &mut CodegenContext,
    drive: &mut dyn Drive,
    services: &mut dyn HostServices,
) -> Result<String, LibreDriveError> {
    let mut objects = ldb_scsi::HostObjectServices::new(drive);
    let mut host = VmHost::new(&mut objects, services);
    let raw = ctx
        .get(ENTRY_STATUS_MESSAGE, &[], 0x200, &mut host)
        .map_err(|e| LibreDriveError::Identify(format!("entry 0x007: {e}")))?;
    Ok(String::from_utf8_lossy(&raw)
        .trim_end_matches('\0')
        .to_owned())
}
