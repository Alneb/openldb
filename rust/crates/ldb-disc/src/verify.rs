//! Is this written video actually decrypted?
//!
//! Independent of the decrypt path's own bookkeeping: it judges the BYTES on
//! disk. Three signals, each measured rather than assumed:
//!
//! 1. **192-byte source-packet framing.** AACS scrambles an Aligned Unit with
//!    AES-CBC over everything but the first 16 bytes, which destroys the sync
//!    byte of 31 of the unit's 32 packets — the ~3% sync rate
//!    `ldb_aacs::validate_unit_key` measures on ciphertext. A decrypted (or
//!    shipped-clear) stream syncs at 100%.
//! 2. **CPI flags.** The first byte of a unit's `TP_extra_header` carries the
//!    CPI bits (`ldb_aacs::CPI_MASK`); the decrypt path clears them. Flags
//!    still set on a synced stream mean the file was copied without
//!    decryption.
//! 3. **PES structure.** In a real MPEG-2 TS, every packet with the
//!    payload-unit-start bit set begins `00 00 01` in its payload (PSI
//!    packets excepted, and they are rare). Random bytes match that ~0.4% of
//!    the time, so the rate separates a framed-but-garbage stream from a real
//!    one.
//!
//! The verdict is deliberately conservative: anything between the two
//! well-separated signatures is `Unclear`, with the numbers carried alongside
//! so a person can decide — a detector that guesses on the ambiguous case is
//! the one that eventually lies confidently.

use std::io::{Read, Seek, SeekFrom};

use serde::Serialize;

use ldb_aacs::{ALIGNED_UNIT, CPI_MASK, SOURCE_PACKET, TS_SYNC};
/// Source packets examined per window: 2048 units' worth is 12 MiB — large
/// enough that a stray anomaly cannot move the ratios, small enough that the
/// check stays invisible next to the disc read that produced the file.
const UNITS_PER_WINDOW: u64 = 2048;

/// What the bytes on disk say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Framed, unflagged, structured: a player can decode this.
    Decrypted,
    /// The AACS ciphertext signature: framing destroyed.
    Scrambled,
    /// Between the two signatures — the numbers say, not a guess.
    Unclear,
}

/// One check of one file, with the evidence.
#[derive(Clone, Debug, Serialize)]
pub struct VideoCheck {
    pub verdict: Verdict,
    /// Source packets examined (sync and PES signals).
    pub packets_sampled: u64,
    /// Aligned units examined (the CPI signal).
    pub units_sampled: u64,
    /// Fraction of sampled packets whose sync byte is `0x47` at the 192-byte
    /// stride. ~1.0 decrypted or clear, ~1/32 AACS-scrambled.
    pub sync_ratio: f64,
    /// Fraction of sampled units whose first `TP_extra_header` byte still
    /// carries CPI bits. 0 in anything the decrypt path wrote.
    pub cpi_flag_ratio: f64,
    /// Of the packets with payload-unit-start set, the fraction whose payload
    /// begins `00 00 01`. ~0.9+ in a real stream, ~0.004 in noise.
    pub pes_start_ratio: f64,
    /// Why the verdict, in one line.
    pub why: String,
}

/// Sample up to three windows (start, middle, end) of a written stream file.
pub fn check_file(path: &std::path::Path) -> std::io::Result<VideoCheck> {
    let len = std::fs::metadata(path)?.len();
    if len < ALIGNED_UNIT as u64 {
        return Ok(VideoCheck {
            verdict: Verdict::Unclear,
            packets_sampled: 0,
            units_sampled: 0,
            sync_ratio: 0.0,
            cpi_flag_ratio: 0.0,
            pes_start_ratio: 0.0,
            why: format!("file is {len} B, smaller than one Aligned Unit"),
        });
    }
    let mut file = std::fs::File::open(path)?;
    let window = ALIGNED_UNIT as u64 * UNITS_PER_WINDOW;
    // Offsets snapped to the unit grid, so the CPI signal lands on unit heads.
    let mut offsets = vec![0];
    if len > window * 2 {
        offsets.push(len / 2 / ALIGNED_UNIT as u64 * ALIGNED_UNIT as u64);
    }
    if len > window {
        offsets.push(len.saturating_sub(window) / ALIGNED_UNIT as u64 * ALIGNED_UNIT as u64);
    }
    offsets.dedup();
    let mut units = Vec::new();
    for off in offsets {
        let mut buf = vec![0u8; window as usize];
        file.seek(SeekFrom::Start(off))?;
        let mut got = 0usize;
        while got < buf.len() {
            match file.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        buf.truncate(got / ALIGNED_UNIT * ALIGNED_UNIT);
        units.push(buf);
    }
    Ok(check_units(&units.concat()))
}

/// The verdict over already-read unit bytes. Exposed for tests and for a
/// caller that already holds the data in memory.
pub fn check_units(data: &[u8]) -> VideoCheck {
    let n_units = data.len() / ALIGNED_UNIT;
    if n_units == 0 {
        return VideoCheck {
            verdict: Verdict::Unclear,
            packets_sampled: 0,
            units_sampled: 0,
            sync_ratio: 0.0,
            cpi_flag_ratio: 0.0,
            pes_start_ratio: 0.0,
            why: "no whole Aligned Unit in the sample".into(),
        };
    }
    let mut sync = 0u64;
    let mut packets = 0u64;
    let mut flagged = 0u64;
    let mut pes_ok = 0u64;
    let mut pes_seen = 0u64;
    for unit in data.chunks_exact(ALIGNED_UNIT) {
        if unit[0] & CPI_MASK != 0 {
            flagged += 1;
        }
        for packet in unit.chunks_exact(SOURCE_PACKET) {
            packets += 1;
            // The TS packet starts after the 4-byte TP_extra_header.
            if packet[4] == TS_SYNC {
                sync += 1;
            }
            // Header: [4] sync, [5] TEI/PUSI/PRIO/PID-hi, [6] PID-lo,
            // [7] flags, [8] adaptation length when the flag is set.
            if packet[5] & 0x40 == 0 {
                continue;
            }
            let adaptation = packet[7] & 0x20 != 0;
            let payload_at = if adaptation {
                8 + 1 + packet[8] as usize
            } else {
                8
            };
            if payload_at + 3 > packet.len() {
                // A malformed length is itself evidence against a real
                // stream; count the packet as seen but not matching.
                pes_seen += 1;
                continue;
            }
            pes_seen += 1;
            let payload = &packet[payload_at..];
            if payload[0] == 0 && payload[1] == 0 && payload[2] == 1 {
                pes_ok += 1;
            }
        }
    }
    let sync_ratio = sync as f64 / packets.max(1) as f64;
    let cpi_ratio = flagged as f64 / n_units as f64;
    // No PUSI packet in the whole sample is itself suspicious: real streams
    // start payload units constantly. 0.0 makes it fail the Decrypted rule.
    let pes_ratio = if pes_seen == 0 {
        0.0
    } else {
        pes_ok as f64 / pes_seen as f64
    };
    let (verdict, why) = if sync_ratio >= 0.95 && cpi_ratio == 0.0 && pes_ratio >= 0.7 {
        (
            Verdict::Decrypted,
            "framed at 192 B, no CPI flags, PES structure present".into(),
        )
    } else if sync_ratio <= 0.2 {
        (
            Verdict::Scrambled,
            format!(
                "only {:.0}% of source packets carry the sync byte -- the AACS ciphertext \
                 signature (31 of 32 packets per unit are under the CBC chain)",
                sync_ratio * 100.0
            ),
        )
    } else {
        (
            Verdict::Unclear,
            format!(
                "sync {:.0}%, CPI flags {:.0}%, PES starts {:.0}% -- between the two signatures",
                sync_ratio * 100.0,
                cpi_ratio * 100.0,
                pes_ratio * 100.0
            ),
        )
    };
    VideoCheck {
        verdict,
        packets_sampled: packets,
        units_sampled: n_units as u64,
        sync_ratio,
        cpi_flag_ratio: cpi_ratio,
        pes_start_ratio: pes_ratio,
        why,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic clear stream: 4 units of 32 packets, alternating PUSI.
    fn clear_units(units: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(units * ALIGNED_UNIT);
        for u in 0..units {
            for p in 0..32 {
                let mut pkt = vec![0u8; SOURCE_PACKET];
                pkt[0] = 0x00; // TP_extra_header: CPI bits clear
                pkt[4] = TS_SYNC;
                pkt[5] = if p % 2 == 0 { 0x40 } else { 0x00 }; // PUSI on even packets
                pkt[7] = 0x10; // payload-only
                if p % 2 == 0 {
                    pkt[8..11].copy_from_slice(&[0, 0, 1]); // PES start
                }
                out.append(&mut pkt);
            }
            let _ = u;
        }
        out
    }

    #[test]
    fn a_clear_stream_reads_decrypted() {
        let c = check_units(&clear_units(8));
        assert_eq!(c.verdict, Verdict::Decrypted, "{}", c.why);
        assert_eq!(c.units_sampled, 8);
        assert_eq!(c.sync_ratio, 1.0);
        assert_eq!(c.cpi_flag_ratio, 0.0);
    }

    #[test]
    fn scrambled_bytes_show_the_ciphertext_signature() {
        // Real AACS ciphertext, produced by the crate's own unit encryptor:
        // CBC over everything but the clear prefix, CPI bits set.
        let mut units = clear_units(8);
        for unit in units.chunks_mut(ALIGNED_UNIT) {
            let enc = ldb_aacs::testunit::encrypt_unit(unit, &[0x42u8; 16], 0x80);
            unit.copy_from_slice(&enc);
        }
        let c = check_units(&units);
        assert_eq!(c.verdict, Verdict::Scrambled, "{}", c.why);
        assert!(
            c.sync_ratio > 0.02 && c.sync_ratio < 0.06,
            "sync {}",
            c.sync_ratio
        );
        assert_eq!(c.cpi_flag_ratio, 1.0);
    }

    #[test]
    fn cpi_flags_still_set_are_not_decrypted() {
        let mut data = clear_units(4);
        for unit in data.chunks_mut(ALIGNED_UNIT) {
            unit[0] |= 0x80; // CPI bits set: the decrypt path never writes this
        }
        let c = check_units(&data);
        assert_eq!(c.verdict, Verdict::Unclear, "{}", c.why);
        assert_eq!(c.cpi_flag_ratio, 1.0);
    }

    #[test]
    fn framed_but_structureless_is_unclear_not_decrypted() {
        // Right framing, no PES starts: the case sync bytes alone would pass.
        let mut data = clear_units(4);
        for pkt in data.chunks_mut(SOURCE_PACKET) {
            pkt[5] = 0x00; // never PUSI
        }
        let c = check_units(&data);
        assert_ne!(c.verdict, Verdict::Decrypted, "{}", c.why);
    }
}
