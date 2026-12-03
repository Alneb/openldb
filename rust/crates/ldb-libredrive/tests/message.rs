//! The kind-0 message resources, validated against the two drives' real records.
//!
//! Ground truth (measured, session-046): entry `0x005` of the Pioneer's record
//! #1012 and the BU40N's #274 each walk one list to one `0x0804…` item, whose
//! literal payload **is** the banner makemkvcon prints:
//!
//! ```text
//! #1012 (Pioneer)  "Using LibreDrive mode (v02.1 id=489CDFD6D392)\0"
//! #274  (BU40N)    "Using LibreDrive mode (v06.3 id=866A98CB9C4E)\0"
//! ```
//!
//! Until this port, `CodegenContext::get` refused kind-0 sections outright
//! (`ERR_BAD_KIND`) — the one place our engine answered a question makemkvcon
//! answers, with behaviour makemkvcon has, that we did not have at all.

mod common;

use common::{replay, sdf};

use ldb_evm1::{CodegenContext, NullHostServices, VmHost};
use ldb_libredrive::identify;
use ldb_scsi::NullDrive;

fn record_payload(slug: &str, index: i32) -> Option<Vec<u8>> {
    let sdf = sdf()?;
    let mut drive = replay(slug)?;
    let id = identify(&sdf, &mut drive, None).expect("identify");
    Some(
        id.candidates
            .iter()
            .find(|c| c.index == index)
            .unwrap_or_else(|| panic!("{slug} serves no record #{index}"))
            .payload
            .clone(),
    )
}

/// Run one kind-0 entry of one record: the same call makemkvcon makes.
fn kind0_output(payload: &[u8], entry: u32) -> Vec<u8> {
    let mut ctx = CodegenContext::new(payload.to_vec());
    let mut drive = NullDrive;
    let mut services = NullHostServices;
    let mut host = VmHost::new(&mut drive, &mut services);
    ctx.get(entry, &[], 0x200, &mut host)
        .expect("the kind-0 entry runs")
}

#[test]
fn both_families_render_their_libredrive_banner_through_kind0_entry_0x005() {
    // The Pioneer: the banner byte-for-byte as the committed record carries it.
    let Some(pi_payload) = record_payload("pioneer-bdr-ud04", 1012) else { return };
    let pi = kind0_output(&pi_payload, 0x005);
    assert_eq!(
        String::from_utf8_lossy(&pi),
        "Using LibreDrive mode (v02.1 id=489CDFD6D392)\0",
        "the Pioneer's banner comes out of the record's own bytes"
    );

    // The BU40N: same entry, same mechanism, its own id.
    let Some(bu_payload) = record_payload("hl-dt-st-bu40n", 274) else { return };
    let bu = kind0_output(&bu_payload, 0x005);
    assert_eq!(
        String::from_utf8_lossy(&bu),
        "Using LibreDrive mode (v06.3 id=866A98CB9C4E)\0",
        "the BU40N's banner comes out of the record's own bytes"
    );
}

#[test]
fn entry_0x006_is_the_full_libredrive_information_panel() {
    let Some(pi_payload) = record_payload("pioneer-bdr-ud04", 1012) else { return };
    let pi = kind0_output(&pi_payload, 0x006);
    let text = String::from_utf8_lossy(&pi);
    // The panel the dictionaries leaked (docs/libredrive/SDF.md): Status,
    // Drive platform, Firmware — the record's own words, not ours.
    assert!(
        text.contains("LibreDrive Information"),
        "the panel header, in {}",
        text.escape_default()
    );
    assert!(
        text.contains("Status"),
        "the status line, in {}",
        text.escape_default()
    );
    assert!(
        text.contains("RS8A10"),
        "the Pioneer's platform, in {}",
        text.escape_default()
    );

    let Some(bu_payload) = record_payload("hl-dt-st-bu40n", 274) else { return };
    let bu = kind0_output(&bu_payload, 0x006);
    let text = String::from_utf8_lossy(&bu);
    assert!(
        text.contains("MT1959"),
        "the BU40N's platform, in {}",
        text.escape_default()
    );
}

/// Entry `0x007` carries the TEMPLATE form (`"8099:Using LibreDrive mode
/// (v%1 id=%2)\n:02.1\n:489CDFD6D392\n\0"`) — message id + the two substitution
/// values, the structure `openldb.py` decodes as "the value is itself a message
/// id, already spelled out".
#[test]
fn entry_0x007_carries_the_template_form_with_the_id_spelled_out() {
    let Some(pi_payload) = record_payload("pioneer-bdr-ud04", 1012) else { return };
    let pi = kind0_output(&pi_payload, 0x007);
    let text = String::from_utf8_lossy(&pi);
    assert!(
        text.contains("8099:Using LibreDrive mode (v%1 id=%2)"),
        "the template with its substitution slots, in {}",
        text.escape_default()
    );
    assert!(
        text.contains(":489CDFD6D392"),
        "the drive id spelled out as the %2 substitution, in {}",
        text.escape_default()
    );
}
