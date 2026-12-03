//! The kind-0 probe items (`0x0802`/`0x0803`), pinned against the disassembly.
//!
//! No record we hold carries an item of either ident (measured: the root index
//! and records #1012/#274/#332/#1017/#1024 have zero of them), so these tests
//! drive the handlers with synthetic sections through a canned drive — the
//! semantics below are transcribed from the *instructions* of `FUN_0082fc10`/
//! `FUN_0082ff40`, where the decompiler's own stack names are shifted by an
//! alloca and untrustworthy. If a real record ever carries one of these items,
//! re-validate against its bytes.
//!
//! The layouts measured there (all big-endian):
//!
//! ```text
//! 0x0802 item  {u16 data_out_len, u16 expect_len, u8 cdb_len ≤ 0x10,
//!              CDB, data_out[data_out_len], expected[expect_len]}
//! 0x0803 item  {u16 data_out_len, u16 mask_len, u16 append_off, u16 append_len,
//!              u8 cdb_len ≤ 0x10, CDB, data_out[data_out_len],
//!              expected[mask_len], mask[mask_len]}
//! request      {cdb[0x10], u32 cdb_len@0x10, u32 timeout@0x14 (0x1e = 30 s),
//!              ptr data_out@0x18, u32 data_out_len@0x20,
//!              ptr data_in@0x28, u32 data_in_len@0x30}
//! response     {u32 len@+0, u8 status@+4, u32 senselen@+8, sense[]@+0xc}
//! ```

use std::collections::BTreeMap;

use ldb_evm1::{CodegenContext, NullHostServices, VmHost};
use ldb_scsi::{Drive, ScsiRequest, ScsiResult, Transferred};

/// A drive that answers from a script and records every request it got.
struct CannedDrive {
    responses: Vec<ScsiResult>,
    seen: Vec<ScsiRequest>,
}

impl CannedDrive {
    fn one(response: ScsiResult) -> Self {
        Self {
            responses: vec![response],
            seen: Vec::new(),
        }
    }
    fn seen(&self) -> &ScsiRequest {
        self.seen.first().expect("the item issued a command")
    }
}

impl Drive for CannedDrive {
    fn name(&self) -> String {
        "canned".into()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.seen.push(req.clone());
        self.responses.pop().expect("one response per command")
    }
}

fn ok_in(data_in: Vec<u8>) -> ScsiResult {
    let n = data_in.len();
    ScsiResult::new(0, 0, data_in, Vec::new(), Transferred::In(n), "canned")
}

fn be32(v: u32) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}

/// A section payload: the kind-0 entry walks `list`, which walks `items`.
///
/// `sections` holds every ident's payload (the same shape `iter_tlv` builds
/// from a real root index); the key is the big-endian ident.
fn sections_of(
    entry: u32,
    kind: u32,
    lists: &[(u32, u32, &[u32])],
    items: &[(u32, Vec<u8>)],
) -> CodegenContext {
    let mut map = BTreeMap::new();
    // The entry: {u32 kind, list idents[]}.
    let mut entry_payload = be32(kind);
    for (ident, _, _) in lists {
        entry_payload.extend(be32(*ident));
    }
    map.insert(entry, entry_payload);
    for (ident, flags, item_idents) in lists {
        let mut p = be32(*flags);
        p.extend(be32(item_idents.len() as u32));
        for item in *item_idents {
            p.extend(be32(*item));
        }
        map.insert(*ident, p);
    }
    for (ident, payload) in items {
        map.insert(*ident, payload.clone());
    }
    CodegenContext {
        root_index: Vec::new(),
        sections: map,
        vm: None,
        callbacks_enabled: false,
    }
}

fn probe2(data_out: &[u8], cdb: &[u8], expected: &[u8]) -> (u32, Vec<u8>) {
    let mut p = (data_out.len() as u16).to_be_bytes().to_vec();
    p.extend((expected.len() as u16).to_be_bytes());
    p.push(cdb.len() as u8);
    p.extend(cdb);
    p.extend(data_out);
    p.extend(expected);
    (0x0802_0001, p)
}

fn probe3(
    data_out: &[u8],
    cdb: &[u8],
    expected: &[u8],
    mask: &[u8],
    append_off: u16,
    append_len: u16,
) -> (u32, Vec<u8>) {
    let mut p = (data_out.len() as u16).to_be_bytes().to_vec();
    p.extend((mask.len() as u16).to_be_bytes());
    p.extend(append_off.to_be_bytes());
    p.extend(append_len.to_be_bytes());
    p.push(cdb.len() as u8);
    p.extend(cdb);
    p.extend(data_out);
    p.extend(expected);
    p.extend(mask);
    (0x0803_0001, p)
}

/// Run one synthetic kind-0 entry through the real walk.
fn run(ctx: &mut CodegenContext, drive: &mut CannedDrive, cap: usize) -> Result<Vec<u8>, u32> {
    let mut services = NullHostServices;
    let mut host = VmHost::new(drive, &mut services);
    ctx.get(0x005, &[], cap, &mut host).map_err(|e| e.code)
}

const LIST: u32 = 0x0801_0001;

#[test]
fn a_0x0802_probe_sends_its_data_out_and_appends_the_0x0804_text_after_it() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x24, 0x00];
    let item = probe2(&[0xAA, 0xBB], &cdb, &[0x00; 0x24]);
    let mut text = be32(3);
    text.extend(b"ok\0");
    let items = [item, (0x0804_0001, text)];
    let mut ctx = sections_of(
        0x0800_0005,
        0,
        &[(LIST, 1, &[0x0802_0001, 0x0804_0001])],
        &items,
    );
    let mut drive = CannedDrive::one(ok_in(vec![0x00; 0x24]));

    let out = run(&mut ctx, &mut drive, 0x200).expect("the probe matches");
    assert_eq!(out, b"ok\0");
    let req = drive.seen();
    assert_eq!(req.cdb, cdb);
    assert_eq!(
        req.data_out,
        vec![0xAA, 0xBB],
        "the item's data region is sent out"
    );
    assert_eq!(req.data_in_len, 0x24);
    assert_eq!(req.timeout_s, 30, "the literal 0x1e");
}

#[test]
fn a_0x0802_mismatch_reports_8c_and_the_first_differing_index() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x04, 0x00];
    let item = probe2(&[], &cdb, &[0x01, 0x02, 0x03, 0x04]);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0802_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(vec![0x01, 0x02, 0xFF, 0x04]));

    let code = run(&mut ctx, &mut drive, 0x200).expect_err("the third byte differs");
    assert_eq!(code, 0x8C00_0002);
}

#[test]
fn a_0x0802_short_answer_reports_8b_and_what_actually_moved() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x04, 0x00];
    let item = probe2(&[], &cdb, &[0x01, 0x02, 0x03, 0x04]);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0802_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(vec![0x01, 0x02]));

    let code = run(&mut ctx, &mut drive, 0x200).expect_err("2 of 4 bytes moved");
    assert_eq!(code, 0x8B00_0002);
}

#[test]
fn a_0x0803_probe_sends_data_out_reads_mask_len_and_appends_its_slice() {
    let cdb = [0x03u8, 0x00, 0x00, 0x00, 0x08, 0x00];
    let answer = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
    let mask = [0xFFu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    let expected: Vec<u8> = answer.to_vec();
    let item = probe3(&[0x55, 0x66], &cdb, &expected, &mask, 2, 4);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0803_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(answer.to_vec()));

    let out = run(&mut ctx, &mut drive, 0x200).expect("the mask matches");
    assert_eq!(
        out,
        &answer[2..6],
        "append_off/append_len slice of the answer"
    );
    let req = drive.seen();
    assert_eq!(
        req.data_out,
        vec![0x55, 0x66],
        "the item's data region is sent out"
    );
    assert_eq!(
        req.data_in_len,
        mask.len(),
        "the read is mask_len, not 2×mask_len"
    );
    assert_eq!(req.timeout_s, 30);
}

#[test]
fn a_0x0803_short_answer_passes_only_when_the_unanswered_mask_is_all_zero() {
    let cdb = [0x03u8, 0x00, 0x00, 0x00, 0x08, 0x00];
    let mask = [0xFFu8, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let expected = [0x01u8, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    // The drive answers 2 of 8: compare covers [0, 2), the rest of the mask
    // must be zero — it is, so this passes even though the answer was short.
    let item = probe3(&[], &cdb, &expected, &mask, 0, 0);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0803_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(vec![0x01, 0x02]));
    run(&mut ctx, &mut drive, 0x200).expect("unanswered mask bytes are don't-care");

    // Same, but mask[4] requires an answer the drive never gave: 0x8C | 4.
    let mask = [0xFFu8, 0xFF, 0x00, 0x00, 0x0F, 0x00, 0x00, 0x00];
    let expected = [0x01u8, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let item = probe3(&[], &cdb, &expected, &mask, 0, 0);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0803_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(vec![0x01, 0x02]));
    let code =
        run(&mut ctx, &mut drive, 0x200).expect_err("mask[4] cares about a byte that never came");
    assert_eq!(code, 0x8C00_0004);
}

#[test]
fn a_0x0803_answer_longer_than_the_mask_is_8b_and_the_raw_length() {
    let cdb = [0x03u8, 0x00, 0x00, 0x00, 0x08, 0x00];
    let mask = [0xFFu8; 4];
    let expected = [0u8; 4];
    let item = probe3(&[], &cdb, &expected, &mask, 0, 0);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0803_0001])], &[item]);
    let mut drive = CannedDrive::one(ok_in(vec![0u8; 5]));

    let code = run(&mut ctx, &mut drive, 0x200).expect_err("5 > mask_len 4");
    assert_eq!(code, 0x8B00_0005);
}

#[test]
fn a_check_condition_decodes_into_82_key_asc_ascq_at_the_fixed_sense_offsets() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x04, 0x00];
    let item = probe2(&[], &cdb, &[0x00; 4]);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0802_0001])], &[item]);
    // Fixed format (0x70/0x71), len ≥ 0x11: ASC@12, ASCQ@13, key nibble from
    // sense[2]&0xF.
    let mut sense = vec![0u8; 18];
    sense[0] = 0x70;
    sense[2] = 0x6A; // & 0xF = 0xA
    sense[12] = 0x3A; // ASC
    sense[13] = 0x00; // ASCQ
    let mut drive = CannedDrive::one(ScsiResult::new(
        0,
        2,
        Vec::new(),
        sense,
        Transferred::None,
        "check",
    ));

    let code = run(&mut ctx, &mut drive, 0x200).expect_err("CHECK CONDITION");
    assert_eq!(code, 0x8200_0000 | (0x3A << 8) | (0x0A << 16));
}

#[test]
fn the_vendor_refusal_decodes_into_97_or_c0_from_the_word_at_sense_3() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x04, 0x00];
    let item = probe2(&[], &cdb, &[0x00; 4]);

    // FE 00 01 w0 w1 w2 w3 → the full BE32 word | 0xC0000000.
    let mut ctx = sections_of(
        0x0800_0005,
        0,
        &[(LIST, 1, &[0x0802_0001])],
        std::slice::from_ref(&item),
    );
    let sense = [0xFEu8, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78];
    let mut drive = CannedDrive::one(ScsiResult::new(
        0,
        0xFF,
        Vec::new(),
        sense.to_vec(),
        Transferred::None,
        "vendor",
    ));
    let code = run(&mut ctx, &mut drive, 0x200).expect_err("vendor refusal");
    assert_eq!(code, 0xC000_0000 | 0x1234_5678);

    // FE xx yy … → 0x97000000 | the BE24 at sense[4..7].
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0802_0001])], &[item]);
    let sense = [0xFEu8, 0x02, 0x00, 0x99, 0xAA, 0xBB, 0xCC];
    let mut drive = CannedDrive::one(ScsiResult::new(
        0,
        0xFF,
        Vec::new(),
        sense.to_vec(),
        Transferred::None,
        "vendor",
    ));
    let code = run(&mut ctx, &mut drive, 0x200).expect_err("vendor refusal, other form");
    assert_eq!(code, 0x9700_0000 | 0x00AA_BBCC);
}

#[test]
fn any_other_status_is_81_and_the_raw_byte() {
    let cdb = [0x12u8, 0x00, 0x00, 0x00, 0x04, 0x00];
    let item = probe2(&[], &cdb, &[0x00; 4]);
    let mut ctx = sections_of(0x0800_0005, 0, &[(LIST, 1, &[0x0802_0001])], &[item]);
    let mut drive = CannedDrive::one(ScsiResult::new(
        0,
        0x42,
        Vec::new(),
        Vec::new(),
        Transferred::None,
        "busy",
    ));

    let code = run(&mut ctx, &mut drive, 0x200).expect_err("status 0x42");
    assert_eq!(code, 0x8100_0042);
}
