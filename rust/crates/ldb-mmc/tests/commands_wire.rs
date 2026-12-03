//! CDB pins for every host-built MMC command.
//!
//! The allocation length, the direction and the semantic bytes are checked
//! together: a wrong length and a right opcode still gets `INVALID FIELD IN
//! CDB`, which is indistinguishable from an unsupported command. The expected
//! bytes come from the in-tree MMC/AACS tables and from the 1.18.4 capture
//! (`data/libredrive/drives/*/capture`), where the same commands appear on the
//! wire.

use std::collections::VecDeque;

use ldb_mmc::key::{self, KeyFormat};
use ldb_mmc::mechanism::mechanism;
use ldb_mmc::{current_profile, inquiry, read12, read_capacity};
use ldb_scsi::{Direction, Drive, ReadyDrive, ScsiRequest, ScsiResult, Transferred};

struct Scripted {
    requests: Vec<ScsiRequest>,
    replies: VecDeque<Vec<u8>>,
}

impl Scripted {
    fn new(replies: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            requests: Vec::new(),
            replies: replies.into_iter().collect(),
        }
    }
}

impl Drive for Scripted {
    fn name(&self) -> String {
        "scripted".into()
    }

    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.requests.push(req.clone());
        let data = self.replies.pop_front().unwrap_or_default();
        ScsiResult::new(0, 0, data, Vec::new(), Transferred::In(0), "canned")
    }
}

fn inquiry_reply() -> Vec<u8> {
    let mut d = vec![0u8; 96];
    d[0] = 0x05;
    d[8..16].copy_from_slice(b"HL-DT-ST");
    d[16..32].copy_from_slice(b"BD-RE  WH16NS40 ");
    d[32..36].copy_from_slice(b"1.02");
    d
}

#[test]
fn inquiry_is_six_bytes_and_96_allocated() {
    let mut drive = Scripted::new([inquiry_reply()]);
    inquiry(&mut drive).unwrap();
    let req = &drive.requests[0];
    assert_eq!(req.cdb, vec![0x12, 0, 0, 0, 0x60, 0]);
    assert_eq!(req.data_in_len, 0x60);
    assert_eq!(req.direction(), Direction::FromDrive);
}

#[test]
fn get_configuration_current_profile_is_pinned() {
    let mut profile = vec![0u8; 32];
    profile[0..4].copy_from_slice(&0x1cu32.to_be_bytes());
    profile[6..8].copy_from_slice(&0x0040u16.to_be_bytes()); // BD-ROM
    let mut drive = Scripted::new([profile]);
    let got = current_profile(&mut drive).unwrap();
    assert_eq!(got.profile, 0x0040);
    assert_eq!(
        drive.requests[0].cdb,
        vec![0x46, 0x00, 0, 0, 0, 0, 0, 0x00, 0x20, 0]
    );
}

#[test]
fn read_capacity_10_is_pinned() {
    let mut drive = Scripted::new([1_000u32.to_be_bytes().into_iter().chain(2048u32.to_be_bytes()).collect()]);
    let mut ready = ReadyDrive::bypass(&mut drive, "test");
    let cap = read_capacity(&mut ready).unwrap();
    assert_eq!(cap.last_lba, 1_000);
    assert_eq!(
        drive.requests[0].cdb,
        vec![0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(drive.requests[0].data_in_len, 8);
}

#[test]
fn read12_carries_lba_and_count_big_endian() {
    let payload = vec![0x47u8; 32 * 2048];
    let mut drive = Scripted::new([payload.clone()]);
    let mut ready = ReadyDrive::bypass(&mut drive, "test");
    let got = read12(&mut ready, 0x0102_0304, 32, 2048).unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(
        drive.requests[0].cdb,
        vec![0xA8, 0, 1, 2, 3, 4, 0, 0, 0, 32, 0, 0]
    );
    assert_eq!(drive.requests[0].data_in_len, 32 * 2048);
}

#[test]
fn read12_chunks_at_the_measured_32_block_ceiling() {
    let mut drive = Scripted::new([vec![0u8; 32 * 2048], vec![0u8; 8 * 2048]]);
    let mut ready = ReadyDrive::bypass(&mut drive, "test");
    read12(&mut ready, 0, 40, 2048).unwrap();
    let counts: Vec<u32> = drive
        .requests
        .iter()
        .map(|r| u32::from_be_bytes([r.cdb[6], r.cdb[7], r.cdb[8], r.cdb[9]]))
        .collect();
    assert_eq!(counts, vec![32, 8]);
    assert_eq!(drive.requests[1].cdb[2..6], [0, 0, 0, 32]);
}

#[test]
fn dvd_copyright_structure_is_format_one() {
    let mut drive = Scripted::new([vec![0u8; 12]]);
    let mut ready = ReadyDrive::bypass(&mut drive, "test");
    key::read_dvd_structure(&mut ready, key::DVD_STRUCT_COPYRIGHT, 1, 8).unwrap();
    assert_eq!(
        drive.requests[0].cdb,
        vec![0xAD, 0x00, 0, 0, 0, 0, 0, 0x01, 0x00, 12, 0x40, 0]
    );
}

#[test]
fn dvd_disc_key_block_is_format_two_and_2048_bytes() {
    let mut drive = Scripted::new([vec![0u8; 2052]]);
    let mut ready = ReadyDrive::bypass(&mut drive, "test");
    key::read_dvd_structure(&mut ready, key::DVD_STRUCT_DISC_KEY, 0, 2048).unwrap();
    assert_eq!(
        drive.requests[0].cdb,
        vec![0xAD, 0x00, 0, 0, 0, 0, 0, 0x02, 0x08, 0x04, 0x00, 0]
    );
}

fn granted_agid(drive: &mut Scripted) -> key::Agid {
    // REPORT KEY class 0, format 0, 8-byte structure; byte 7 carries the slot.
    drive.replies.push_front(vec![0, 6, 0, 0, 0, 0, 0, 2 << 6]);
    key::agid(drive).unwrap()
}

#[test]
fn report_key_formats_are_pinned() {
    for (format, code, length) in [
        (KeyFormat::Agid, 0x00u8, 8u16),
        (KeyFormat::TitleKey, 0x04, 12),
        (KeyFormat::Asf, 0x05, 8),
        (KeyFormat::RpcState, 0x08, 8),
    ] {
        let mut drive = Scripted::new([vec![0u8; length as usize]]);
        let agid = granted_agid(&mut drive);
        let before = drive.requests.len();
        let _ = key::report_key(&mut drive, format, agid.slot(), 0x0a0b_0c0d);
        let cdb = &drive.requests[before].cdb;
        assert_eq!(cdb[0], 0xA4, "{format:?}");
        assert_eq!(cdb[7], 0x00, "{format:?} CSS key class");
        assert_eq!(cdb[10], (2 << 6) | code, "{format:?}");
        assert_eq!(u16::from_be_bytes([cdb[8], cdb[9]]), length, "{format:?}");
        if format == KeyFormat::TitleKey {
            assert_eq!(&cdb[2..6], &[0x0a, 0x0b, 0x0c, 0x0d]);
        } else {
            assert_eq!(&cdb[2..6], &[0x0a, 0x0b, 0x0c, 0x0d]);
        }
    }
}

#[test]
fn send_key_css_structures_are_pinned() {
    for (format, code, payload, structure, header) in [
        (KeyFormat::Challenge, 0x01u8, 12usize, 16usize, 0x0eu8),
        (KeyFormat::Key2, 0x03, 8, 12, 0x0a),
    ] {
        let mut drive = Scripted::new([]);
        let agid = granted_agid(&mut drive);
        let before = drive.requests.len();
        let body = vec![0x5Au8; payload];
        key::send_key(&mut drive, format, agid, &body).unwrap();
        let req = &drive.requests[before];
        assert_eq!(
            req.cdb,
            vec![0xA3, 0, 0, 0, 0, 0, 0, 0x00, 0x00, structure as u8,
                 (2 << 6) | code, 0],
            "{format:?}"
        );
        assert_eq!(req.data_out.len(), structure, "{format:?}");
        assert_eq!(req.data_out[1], header, "{format:?} structure length is payload+2");
        assert_eq!(&req.data_out[4..], &body[..], "{format:?}");
        assert_eq!(req.direction(), Direction::ToDrive);
    }
}

#[test]
fn mechanism_asks_feature_0108_then_010c_with_28_bytes() {
    let mut f0108 = vec![0u8; 28];
    f0108[0..4].copy_from_slice(&0x18u32.to_be_bytes());
    f0108[6..8].copy_from_slice(&0x0040u16.to_be_bytes());
    f0108[8..10].copy_from_slice(&0x0108u16.to_be_bytes());
    f0108[11] = 0x0c;
    f0108[12..24].copy_from_slice(b"MOBP9QJ3536 ");
    let mut f010c = vec![0u8; 28];
    f010c[0..4].copy_from_slice(&0x18u32.to_be_bytes());
    f010c[6..8].copy_from_slice(&0x0040u16.to_be_bytes());
    f010c[8..10].copy_from_slice(&0x010Cu16.to_be_bytes());
    f010c[11] = 0x10;
    f010c[12..24].copy_from_slice(b"211810024193");
    let mut drive = Scripted::new([f0108, f010c]);
    let m = mechanism(&mut drive, "HL-DT-ST");
    assert_eq!(m.serial.as_deref(), Some("MOBP9QJ3536"));
    assert_eq!(m.firmware_date.as_deref(), Some("211810024193"));
    let cdbs: Vec<Vec<u8>> = drive.requests.iter().map(|r| r.cdb.clone()).collect();
    assert_eq!(
        cdbs,
        vec![
            vec![0x46, 0x00, 0x01, 0x08, 0, 0, 0, 0, 0x1C, 0],
            vec![0x46, 0x00, 0x01, 0x0C, 0, 0, 0, 0, 0x1C, 0],
        ]
    );
    assert_eq!(drive.requests[0].data_in_len, 0x1C);
}
