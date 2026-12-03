//! Degraded-drive detection.
//!
//! A LibreDrive unlock that is applied but not completed leaves the drive in a
//! state worth naming, because the recovery is a physical act nobody would
//! guess: the window write points a firmware jump vector at RAM microcode that
//! was never loaded, and the drive starts answering commands with nothing in
//! them.
//!
//! OBSERVED (session-007, real Pioneer BDR-UD04): INQUIRY returned GOOD status
//! with 96 bytes of ZEROS — no vendor, no product, no revision — where a moment
//! earlier it had returned `PIONEER BD-RW   BDR-UD04`. The drive was still on
//! the bus and still ACKing; it had simply stopped being able to answer.
//!
//! The check is shape-based, not a match against one drive's strings: a
//! SCSI-compliant INQUIRY always carries a non-blank vendor or product field.
//! Blank ones on a GOOD status mean the firmware is not answering properly,
//! whatever the drive.

use crate::Drive;

/// The user-facing recovery text printed when [`detect_degraded`] fires.
///
/// Measured recovery, session-007: the only thing that clears the state is
/// actual power removal. Recorded as a constant so every caller says the same
/// thing and no one is tempted to suggest a bus reset.
pub const POWER_CYCLE_ADVICE: &str = "\
The drive is in a DEGRADED state -- it answers commands but returns empty data.
This happens when a LibreDrive microcode patch was applied but not completed.

  FIX: POWER-CYCLE THE DRIVE -- physically unplug it and plug it back in
       (or switch the enclosure off and on).

The patch lives in the drive's RAM, so removing power clears it and the
original firmware comes back. An eject, a bus reset or `sg_reset` will NOT
clear it -- it needs actual power removal. There is no permanent harm.";

/// Is this drive answering with empty data? Returns *why*, or `None`.
///
/// Deliberately returns the reason rather than a bool: a warning this alarming
/// has to be able to say what was observed, or a user cannot tell a real
/// degradation from a false alarm.
pub fn detect_degraded(drive: &mut dyn Drive) -> Option<String> {
    let res = drive.execute(&crate::inquiry_request());
    if res.ret != 0 || res.status != 0 || res.data_in.len() < 36 {
        // A refusal is a different story, told elsewhere.
        return None;
    }
    let blank = |b: &[u8]| b.iter().all(|c| *c == 0 || *c == b' ');
    if !blank(&res.data_in[8..16]) || !blank(&res.data_in[16..32]) {
        return None;
    }
    Some("INQUIRY returned GOOD status but its vendor and product fields are empty".into())
}
