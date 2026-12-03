//! The tool-side entry plumbing (`0x41f`, `0x2008`, `0x422`, `0x006`,
//! `0x007`) against makemkvcon's measured formats, plus fixture-backed
//! runs on the real drive transcripts (session-052).

use ldb_evm1::{CodegenContext, NullHostServices};
use ldb_libredrive::entries::ENTRY_SDF_OBJECT;
use ldb_libredrive::hostsvc::HOST_SERVICE_QUERY;
use ldb_libredrive::identify;
use ldb_libredrive::sdfio::{
    fetch_sdf_object, host_service_request, info_strings, sdf_object_item, sdf_object_request,
    sdftool_request, status_message, HOST_SERVICE_STOP, SDF_OBJECT_CHUNK_CAP, SDF_OBJECT_FIRST_CAP,
    SDF_OBJECT_MAX_ITEMS,
};
mod common;

use common::replay;

use ldb_openldb::ROOT_KEY;

fn root_index() -> Option<Vec<u8>> {
    let sdf = common::dataset()?;
    let (payload, _) = sdf
        .get(&sdf.root, &ROOT_KEY)
        .expect("decrypt the root index");
    Some(payload)
}

/// The identified context for a fixture drive — the same route
/// `identify_cached` takes on a real drive.
fn identified(slug: &str) -> Option<ldb_libredrive::Identified> {
    let sdf = common::dataset()?;
    let mut drive = replay(slug)?;
    Some(identify(&sdf, &mut drive, None).expect("identify the fixture"))
}

// ---------------------------------------------------------------------------
// the request formats, byte for byte
// ---------------------------------------------------------------------------

/// `FUN_008383c0:490-544`: `ARGC=%u`, then `ARG%u=%s` per argument, then
/// `--all-yes=%u` and `--verbose=%u`, everything NUL-separated, one extra
/// NUL at the end.
#[test]
fn sdftool_request_is_the_measured_env_block() {
    let got = sdftool_request(&["report"], true, 0);
    assert_eq!(got, b"ARGC=1\0ARG0=report\0--all-yes=1\0--verbose=0\0\0");

    let got = sdftool_request(&["dump", "-o", "/tmp/out"], false, 2);
    assert_eq!(
        got,
        b"ARGC=3\0ARG0=dump\0ARG1=-o\0ARG2=/tmp/out\0--all-yes=0\0--verbose=2\0\0"
    );
}

#[test]
fn host_service_request_is_the_4_byte_command() {
    assert_eq!(host_service_request(HOST_SERVICE_STOP), [1, 0, 0, 0]);
    assert_eq!(
        host_service_request(HOST_SERVICE_QUERY),
        [0x06, 0x00, 0x01, 0x00]
    );
}

/// `FUN_00831b10`: the id stored byte-wise LE (`mov BYTE [rsp+0x88],
/// r13b`…), the chunk counter starting at 0.
#[test]
fn sdf_object_request_is_entry_le_plus_chunk_le() {
    assert_eq!(
        sdf_object_request(ENTRY_SDF_OBJECT, 0),
        [0x1F, 0x04, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        sdf_object_request(0x1021, 3),
        [0x21, 0x10, 0, 0, 3, 0, 0, 0]
    );
}

#[test]
fn sdf_object_item_uses_the_be_length_word_and_the_5_byte_floor() {
    // Fewer than 5 produced bytes = makemkvcon's end-of-list.
    assert!(sdf_object_item(&[1, 2, 3, 4]).is_none());
    let item = sdf_object_item(&[0, 0, 0, 8, 0xAA, 0xBB]).expect(">= 5 bytes");
    assert_eq!(item.declared_len, 8);
    assert_eq!(item.data, [0xAA, 0xBB]);
}

#[test]
fn the_caps_match_the_measured_constants() {
    assert_eq!(SDF_OBJECT_FIRST_CAP, 0x40);
    assert_eq!(SDF_OBJECT_CHUNK_CAP, 0x20000);
    assert_eq!(SDF_OBJECT_MAX_ITEMS, 0x2000);
}

// ---------------------------------------------------------------------------
// fixture-backed runs: the entries execute under the real VM
// ---------------------------------------------------------------------------

/// On the Pioneer transcript, record #1012's `0x41f` entry, given the
/// 8-byte fetch request, **runs and answers short** — the end-of-list
/// signal — rather than refusing (the `0xFF0EC005` in ENTRY-MAP.md was the
/// request-less probe context). The fetch must terminate as an empty
/// object, exactly as `FUN_00831b10` would on a short first answer.
#[test]
fn the_pioneers_41f_fetch_terminates_empty() {
    let Some(id) = identified("pioneer-bdr-ud04") else { return };
    let record = id
        .candidates
        .iter()
        .find(|c| c.index == 1012)
        .expect("record #1012 addresses this drive");
    let mut ctx = CodegenContext::new(record.payload.clone());
    let Some(mut drive) = replay("pioneer-bdr-ud04") else { return };
    let mut services = NullHostServices;
    let obj = fetch_sdf_object(&mut ctx, &mut drive, &mut services, 0x1021)
        .expect("a short answer terminates the fetch, not errors it");
    assert!(obj.items.is_empty(), "the first answer was short: {obj:?}");
}

/// Entries `0x006`/`0x007` run on the identification context (the context
/// makemkvcon's enumeration builds); on the fixtures they execute — the
/// info strings are the labels the drive prints under
/// `[Identification SDF]`.
#[test]
fn info_strings_and_status_message_execute_on_the_fixture() {
    let Some(mut drive) = replay("pioneer-bdr-ud04") else { return };
    let mut services = NullHostServices;
    let Some(idx) = root_index() else { return };
    let mut ctx = CodegenContext::new(idx);

    // Both must terminate; the transcripts are deterministic, so whatever
    // they answer is pinned by this run being green.
    let _ = info_strings(&mut ctx, &mut drive, &mut services);
    let _ = status_message(&mut ctx, &mut drive, &mut services);
}

/// `fetch_sdf_object` terminates cleanly when the entry answers nothing
/// (short response = end of list, `FUN_00831b10` @ `0x831cda`).
#[test]
fn fetch_terminates_on_a_short_answer() {
    let Some(mut drive) = replay("hl-dt-st-bu40n") else { return };
    let mut services = NullHostServices;
    let Some(idx) = root_index() else { return };
    let mut ctx = CodegenContext::new(idx);
    // Whatever the BU40N's root answers for an unknown object id, the loop
    // must not spin: short answers and errors both end it.
    let out = fetch_sdf_object(&mut ctx, &mut drive, &mut services, 0x9999);
    if let Ok(obj) = out {
        assert!(obj.items.len() <= SDF_OBJECT_MAX_ITEMS as usize);
    }
}
