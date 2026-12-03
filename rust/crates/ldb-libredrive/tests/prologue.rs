//! The arming order the BU40N measured.
//!
//! makemkvcon runs prologue -> the record's status entry (0x000) -> the enable,
//! with nothing in between. Without the status step the 1888-byte upload is
//! accepted and inert; `at_count` must therefore include it, or
//! `perform_unlock` cannot see that the window was still armed at write time.

use ldb_libredrive::{arm_vendor_channel, CountingDrive, ENUMERATION_PROLOGUE};
use ldb_scsi::{Drive, ScsiRequest, ScsiResult, Transferred};

struct AlwaysOk;

impl Drive for AlwaysOk {
    fn name(&self) -> String {
        "always-ok".into()
    }

    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        ScsiResult::new(
            0,
            0,
            vec![0; req.data_in_len],
            Vec::new(),
            Transferred::In(req.data_in_len),
            "test drive",
        )
    }
}

#[test]
fn the_status_entry_is_the_last_command_before_the_enable() {
    let mut counting = CountingDrive::new(AlwaysOk);
    let mut status_calls = 0usize;

    let armed = arm_vendor_channel(
        &mut counting,
        Some(&mut |d| {
            status_calls += 1;
            // Order, not just count: if the status entry were moved ahead of
            // the prologue, the callback would still run once and `at_count`
            // would still be 22, so only this pins it AFTER the whole prologue.
            assert_eq!(
                d.count,
                ENUMERATION_PROLOGUE.len(),
                "the status entry must run after the enumeration prologue, not before it"
            );
            // A status read: the same shape entry 0x000 emits.
            let res = d.execute(&ScsiRequest::read(
                vec![0x3c, 0x01, 0x44, 0, 0, 0, 0, 0, 0x40, 0],
                30,
                64,
            ));
            assert!(res.ok(), "the fake drive must answer the status read");
        }),
    );

    assert_eq!(status_calls, 1, "the status callback must run exactly once");
    assert_eq!(
        armed.at_count,
        ENUMERATION_PROLOGUE.len() + 1,
        "at_count must be sampled after the status entry, not before it"
    );
    assert_eq!(
        armed.intervening(counting.count),
        0,
        "nothing may slip in between arming and the enable"
    );
}
