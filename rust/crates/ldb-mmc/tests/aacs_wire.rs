//! Wire-level pins for the AACS key-class commands.
//!
//! The binary's own builders are at `0x694430` (SEND KEY) and `0x690b01`/
//! `0x690bf0` (REPORT KEY challenge/key). They construct:
//!
//! ```text
//! SEND KEY:    A3 00 00 00 00 00 00 <class> <len+4 BE16> <agid|format> 00
//!              data: <len+2 BE16> 00 00 <payload>
//! REPORT KEY:  A4 00 00 00 00 00 00 <class> <len BE16>   <agid|format> 00
//! ```
//!
//! These tests pin those bytes, not just the length: a CDB that is one byte
//! short still looks plausible and is refused as `INVALID FIELD IN CDB`.

use ldb_mmc::aacs::{self, AacsFormat, KEY_CLASS_AACS};
use ldb_scsi::{Direction, Drive, ScsiRequest, ScsiResult, Transferred};

struct Recording {
    requests: Vec<ScsiRequest>,
    reply: Vec<u8>,
}

impl Drive for Recording {
    fn name(&self) -> String {
        "recording".into()
    }

    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.requests.push(req.clone());
        ScsiResult::new(
            0,
            0,
            self.reply.clone(),
            Vec::new(),
            Transferred::In(self.reply.len()),
            "canned",
        )
    }
}

fn recording(reply: Vec<u8>) -> Recording {
    Recording {
        requests: Vec::new(),
        reply,
    }
}

/// `REPORT KEY` for the drive's certificate: opcode A4, class 2, format 1 in
/// the low six bits of byte 10, 116-byte allocation in bytes 8-9.
#[test]
fn report_challenge_cdb_is_pinned() {
    let mut drive = recording(vec![0u8; 116]);
    let _ = aacs::report(&mut drive, AacsFormat::Challenge, 2).unwrap();
    let req = &drive.requests[0];
    assert_eq!(
        req.cdb,
        vec![0xA4, 0, 0, 0, 0, 0, 0, KEY_CLASS_AACS, 0x00, 116, 0x81, 0]
    );
    assert_eq!(req.data_in_len, 116);
    assert_eq!(req.direction(), Direction::FromDrive);
}

/// `SEND KEY` with the host certificate: 112-byte payload, 116-byte structure.
/// The structure's own length field is **payload + 2** (0x0072) at bytes 0-1,
/// and the payload starts at byte 4.
#[test]
fn send_challenge_cdb_and_structure_header_are_pinned() {
    let body = vec![0xAB; 20 + 92];
    let mut drive = recording(Vec::new());
    aacs::send(&mut drive, AacsFormat::Challenge, 2, &body).unwrap();
    let req = &drive.requests[0];
    assert_eq!(
        req.cdb,
        vec![0xA3, 0, 0, 0, 0, 0, 0, KEY_CLASS_AACS, 0x00, 116, 0x81, 0]
    );
    assert_eq!(req.data_out.len(), 116);
    assert_eq!(&req.data_out[..4], &[0x00, 0x72, 0x00, 0x00]);
    assert_eq!(&req.data_out[4..], &body[..]);
    assert_eq!(req.direction(), Direction::ToDrive);
}

/// The key exchange halves: 80-byte payload, 84-byte structure, 0x0052.
#[test]
fn send_key_cdb_and_structure_header_are_pinned() {
    let body = vec![0xCD; 40 + 40];
    let mut drive = recording(Vec::new());
    aacs::send(&mut drive, AacsFormat::Key, 1, &body).unwrap();
    let req = &drive.requests[0];
    assert_eq!(
        req.cdb,
        vec![0xA3, 0, 0, 0, 0, 0, 0, KEY_CLASS_AACS, 0x00, 84, 0x42, 0]
    );
    assert_eq!(req.data_out.len(), 84);
    assert_eq!(&req.data_out[..4], &[0x00, 0x52, 0x00, 0x00]);
    assert_eq!(&req.data_out[4..], &body[..]);
}

/// AGID parsing is at payload byte 3 (response byte 7), not "last byte": a
/// drive that answered more than the 8-byte structure must not shift the slot.
#[test]
fn agid_is_payload_byte_three() {
    let mut drive = recording(vec![0, 6, 0, 0, 0, 0, 0, 2 << 6]);
    assert_eq!(aacs::agid(&mut drive).unwrap(), 2);

    // A short answer is an error, not slot 0.
    let mut short = recording(vec![0, 2, 0, 0]);
    assert!(aacs::agid(&mut short).is_err());
}

/// `report` strips exactly the 4-byte header; a header-only answer is empty,
/// and a full one keeps every payload byte in order.
#[test]
fn report_strips_the_structure_header() {
    let payload: Vec<u8> = (0..112).map(|b| b as u8).collect();
    let mut reply = vec![0x00, 0x72, 0x00, 0x00];
    reply.extend_from_slice(&payload);
    let mut drive = recording(reply);
    let got = aacs::report(&mut drive, AacsFormat::Challenge, 0).unwrap();
    assert_eq!(got, payload);

    let mut empty = recording(vec![0x00, 0x02, 0x00, 0x00]);
    assert!(aacs::report(&mut empty, AacsFormat::Challenge, 0)
        .unwrap()
        .is_empty());
}

/// Invalidation: REPORT KEY class 2, six-bit format 0x3F, AGID in byte 10,
/// zero allocation.
#[test]
fn invalidate_agid_cdb_is_pinned() {
    let mut drive = recording(Vec::new());
    aacs::invalidate_agid(&mut drive, 3);
    let req = &drive.requests[0];
    assert_eq!(
        req.cdb,
        vec![0xA4, 0, 0, 0, 0, 0, 0, KEY_CLASS_AACS, 0x00, 0x00, 0xFF, 0]
    );
    assert_eq!(req.data_in_len, 0);
    assert_eq!(req.direction(), Direction::None);
}
