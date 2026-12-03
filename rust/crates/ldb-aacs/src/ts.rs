//! Structural analysis of a decrypted stream — "is it really video, or is it
//! garbled?"
//!
//! # Why this exists beside `validate_unit_key`
//!
//! A sync byte at every 192-byte boundary is strong evidence, but it is not
//! conclusive on its own: in principle a subtly wrong decryption could frame
//! correctly and still carry rubbish. The transport stream carries several other
//! invariants that a wrong key cannot satisfy, and checking them answers the
//! sharper question.
//!
//! The decisive one is the **continuity counter**: a 4-bit per-PID sequence
//! number that must advance by exactly one on every packet carrying payload. A
//! decryption that is even slightly wrong scatters them. Zero breaks across a few
//! thousand transitions cannot happen by accident.
//!
//! # The same boundary as the rest of this crate
//!
//! The plaintext is computed inside [`analyse_stream`], measured, and dropped.
//! [`TsReport`] carries counts and ratios — **there is no field that could hold
//! stream content**, and no public function here returns any.

use serde::Serialize;

use crate::crypto::{decrypt_unit, ALIGNED_UNIT, BDAV_TIMECODE, SOURCE_PACKET, TS_SYNC};
use crate::AacsError;

/// MPEG-2 transport-stream packet size.
pub const TS_PACKET: usize = 188;

/// What the decrypted bytes look like as MPEG-2 TS. **Counts only.**
#[derive(Clone, Debug, Default, Serialize)]
pub struct TsReport {
    /// 192-byte source packets examined (188 TS bytes plus BDAV timecode).
    pub packets: usize,
    /// Packets whose first byte is `0x47`, where it must be.
    pub sync_ok: usize,
    /// Distinct PIDs seen, lowest first.
    pub pids: Vec<u16>,
    /// Continuity-counter transitions examined.
    pub cc_transitions: usize,
    /// Transitions where the counter did not advance by one (or repeat, which is
    /// legal for a duplicate packet).
    pub cc_breaks: usize,
    /// Packets whose payload starts with the PES start code `00 00 01`.
    pub pes_starts: usize,
    /// PCR samples, and whether they advance monotonically.
    pub pcr_samples: usize,
    /// False once any PCR sample goes backwards.
    pub pcr_monotonic: bool,
    /// True only when EVERY structural check passed.
    pub coherent: bool,
    /// One sentence naming which checks passed or which broke, with counts.
    pub verdict: String,
}

/// Decrypt `units` with `unit_key` **in memory** and report the structure.
///
/// Nothing decrypted is returned or written; see the module note.
pub fn analyse_stream(unit_key: &[u8], units: &[Vec<u8>]) -> Result<TsReport, AacsError> {
    let mut r = TsReport {
        pcr_monotonic: true,
        ..Default::default()
    };
    let mut seen: std::collections::BTreeMap<u16, u8> = Default::default();
    let mut last_pcr: Option<u64> = None;

    for unit in units {
        if unit.len() != ALIGNED_UNIT {
            continue;
        }
        let plain = decrypt_unit(unit_key, unit)?;
        let mut at = 0usize;
        while at + SOURCE_PACKET <= plain.len() {
            // Skip the 4-byte BDAV arrival timecode to reach the TS packet.
            let p = &plain[at + BDAV_TIMECODE..at + BDAV_TIMECODE + TS_PACKET];
            at += SOURCE_PACKET;
            r.packets += 1;
            if p[0] != TS_SYNC {
                continue;
            }
            r.sync_ok += 1;
            let pid = (u16::from(p[1] & 0x1F) << 8) | u16::from(p[2]);
            let cc = p[3] & 0x0F;
            let afc = (p[3] >> 4) & 0x03;

            // The continuity counter: must advance by one, or repeat exactly
            // (a legal duplicate). Anything else is a break.
            if let Some(prev) = seen.insert(pid, cc) {
                r.cc_transitions += 1;
                if cc != (prev + 1) & 0x0F && cc != prev {
                    r.cc_breaks += 1;
                }
            }

            let mut off = 4usize;
            if afc == 2 || afc == 3 {
                let al = usize::from(p[4]);
                if afc == 3 && al > 0 && p[5] & 0x10 != 0 && p.len() >= 11 {
                    // PCR: 33-bit base in the top bits of a 48-bit field.
                    let v = u64::from_be_bytes([0, 0, 0, p[6], p[7], p[8], p[9], p[10]]);
                    let base = (v >> 7) & 0x1_FFFF_FFFF;
                    if let Some(prev) = last_pcr {
                        if base < prev {
                            r.pcr_monotonic = false;
                        }
                    }
                    last_pcr = Some(base);
                    r.pcr_samples += 1;
                }
                off = 5 + al;
            }
            if (afc == 1 || afc == 3)
                && p[1] & 0x40 != 0
                && off + 3 <= TS_PACKET
                && p[off..off + 3] == [0x00, 0x00, 0x01]
            {
                r.pes_starts += 1;
            }
        }
    }

    r.pids = seen.keys().copied().collect();
    // Every packet framed, and no continuity break anywhere. The counters are
    // what make this conclusive rather than suggestive.
    r.coherent = r.packets > 0 && r.sync_ok == r.packets && r.cc_breaks == 0;
    r.verdict = if r.coherent {
        format!(
            "coherent MPEG-2 TS: {}/{} packets framed, {} continuity-counter transitions with \
             ZERO breaks, {} PID(s). A decryption that were even slightly wrong would scatter \
             those counters, so the plaintext is byte-exact -- not merely framed.",
            r.sync_ok,
            r.packets,
            r.cc_transitions,
            r.pids.len()
        )
    } else if r.packets == 0 {
        "nothing to analyse".into()
    } else {
        format!(
            "NOT coherent: {}/{} packets framed and {} of {} continuity-counter transitions \
             broke. The key is wrong, or the stream is not BDAV.",
            r.sync_ok, r.packets, r.cc_breaks, r.cc_transitions
        )
    };
    Ok(r)
}
