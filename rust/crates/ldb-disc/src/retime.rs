//! One clock for a title made of several clips.
//!
//! Every clip on a Blu-ray runs on its own clock (an *STC sequence*), and a clip
//! may restart it part-way. A player knows where each one begins and ends from
//! the clip information file and lays them end to end. A muxer reading the clips
//! down one pipe does not: ffmpeg sees the time jump back, guesses, and guesses
//! per stream, so audio still queued from the old clip pushes the join apart.
//! MEASURED: two 2-second clips piped together came out 5.9 seconds long, with a
//! 1.9-second hole.
//!
//! So the timestamps are moved before the muxer sees them. [`TitleClock`] works
//! out how far each sequence moves; [`Retimer`] rewrites the 33-bit PTS, DTS and
//! PCR fields in place. No payload byte changes and no packet is dropped.

use std::io::{self, Write};

use crate::clpi::{Clpi, SOURCE_PACKET};

const PACKET: usize = SOURCE_PACKET as usize;
/// The 4-byte arrival time in front of each transport packet.
const TS_AT: usize = 4;
/// PTS and DTS are 33 bits at 90 kHz.
const WRAP: u64 = 1 << 33;

/// From source packet `from_packet` on, timestamps move forward by `shift`
/// 90 kHz ticks (modulo 2^33, so a move backwards is a large number).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub from_packet: u64,
    pub shift: u64,
}

/// The title's running time, as clips are added to it in play order.
#[derive(Clone, Copy, Debug, Default)]
pub struct TitleClock {
    /// Where the next sequence starts, in 90 kHz ticks.
    next: Option<u64>,
}

impl TitleClock {
    /// How to move this clip's timestamps so it follows the ones before it.
    ///
    /// The title's first sequence stays where it is: that keeps every time
    /// positive, and the muxer brings the start to zero.
    pub fn follow(&mut self, clip: &Clpi) -> Result<Vec<Run>, String> {
        let mut runs = Vec::new();
        for s in clip.atc_sequences.iter().flat_map(|a| a.stc.iter()) {
            // The disc counts these at 45 kHz.
            let start = u64::from(s.presentation_start) * 2;
            let end = u64::from(s.presentation_end) * 2;
            if end <= start {
                return Err(format!(
                    "a clock sequence ends ({end}) before it starts ({start})"
                ));
            }
            let at = self.next.unwrap_or(start);
            runs.push(Run {
                from_packet: u64::from(s.spn_start),
                shift: (at + WRAP - start % WRAP) % WRAP,
            });
            self.next = Some(at + (end - start));
        }
        if runs.is_empty() {
            return Err("its clip information lists no clock sequence".into());
        }
        Ok(runs)
    }
}

/// Whether the whole clip runs on one clock, so its timestamps can be believed
/// as they stand.
pub fn one_clock(clip: &Clpi) -> bool {
    clip.atc_sequences
        .iter()
        .map(|a| a.stc.len())
        .sum::<usize>()
        == 1
}

/// A writer that moves the timestamps of one clip's source packets.
pub struct Retimer<W: Write> {
    out: W,
    runs: Vec<Run>,
    packet: u64,
    partial: Vec<u8>,
}

impl<W: Write> Retimer<W> {
    pub fn new(out: W, runs: Vec<Run>) -> Self {
        Retimer {
            out,
            runs,
            packet: 0,
            partial: Vec::new(),
        }
    }

    /// Write what is left. A clip is whole packets, so that is normally nothing.
    pub fn finish(mut self) -> io::Result<()> {
        if !self.partial.is_empty() {
            self.out.write_all(&self.partial)?;
        }
        self.out.flush()
    }

    fn shift(&self) -> u64 {
        self.runs
            .iter()
            .rev()
            .find(|r| r.from_packet <= self.packet)
            .or(self.runs.first())
            .map_or(0, |r| r.shift)
    }
}

impl<W: Write> Write for Retimer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut data = std::mem::take(&mut self.partial);
        data.extend_from_slice(buf);
        let whole = data.len() - data.len() % PACKET;
        self.partial = data.split_off(whole);
        for p in data.chunks_exact_mut(PACKET) {
            let by = self.shift();
            if by != 0 {
                retime(&mut p[TS_AT..], by).map_err(io::Error::other)?;
            }
            self.packet += 1;
        }
        if !data.is_empty() {
            self.out.write_all(&data)?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Move every timestamp in one 188-byte transport packet.
fn retime(ts: &mut [u8], by: u64) -> Result<(), String> {
    if ts[0] != 0x47 {
        return Ok(());
    }
    let starts_unit = ts[1] & 0x40 != 0;
    let (has_adaptation, has_payload) = (ts[3] & 0x20 != 0, ts[3] & 0x10 != 0);
    let mut at = 4;
    if has_adaptation {
        let len = usize::from(ts[4]);
        if len >= 7 && ts[5] & 0x10 != 0 {
            move_pcr(&mut ts[6..12], by);
        }
        at = 5 + len;
    }
    if !starts_unit || !has_payload || at + 3 > ts.len() || ts[at..at + 3] != [0, 0, 1] {
        return Ok(());
    }
    let split = || "a packet header is split across two transport packets".to_string();
    let id = *ts.get(at + 3).ok_or_else(split)?;
    // These stream ids carry no optional header, so no timestamps.
    if matches!(id, 0xBC | 0xBE | 0xBF | 0xF0 | 0xF1 | 0xF2 | 0xF8 | 0xFF) {
        return Ok(());
    }
    let flags = *ts.get(at + 7).ok_or_else(split)? >> 6;
    let fields = match flags {
        0b10 => 1,
        0b11 => 2,
        _ => 0,
    };
    for n in 0..fields {
        let from = at + 9 + n * 5;
        move_stamp(ts.get_mut(from..from + 5).ok_or_else(split)?, by);
    }
    Ok(())
}

/// A PTS or DTS: 33 bits spread over 5 bytes between marker bits.
fn move_stamp(b: &mut [u8], by: u64) {
    let old = (u64::from(b[0] & 0x0E) << 29)
        | (u64::from(b[1]) << 22)
        | (u64::from(b[2] & 0xFE) << 14)
        | (u64::from(b[3]) << 7)
        | (u64::from(b[4]) >> 1);
    let v = (old + by) % WRAP;
    b[0] = (b[0] & 0xF1) | ((v >> 29) & 0x0E) as u8;
    b[1] = (v >> 22) as u8;
    b[2] = (b[2] & 1) | ((v >> 14) & 0xFE) as u8;
    b[3] = (v >> 7) as u8;
    b[4] = (b[4] & 1) | ((v << 1) & 0xFE) as u8;
}

/// A PCR: a 33-bit base, then reserved and extension bits that stay.
fn move_pcr(b: &mut [u8], by: u64) {
    let old = (u64::from(b[0]) << 25)
        | (u64::from(b[1]) << 17)
        | (u64::from(b[2]) << 9)
        | (u64::from(b[3]) << 1)
        | (u64::from(b[4]) >> 7);
    let v = (old + by) % WRAP;
    b[0] = (v >> 25) as u8;
    b[1] = (v >> 17) as u8;
    b[2] = (v >> 9) as u8;
    b[3] = (v >> 1) as u8;
    b[4] = (b[4] & 0x7F) | ((v & 1) << 7) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clpi::{AtcSequence, StcSequence};

    fn clip(seqs: &[(u32, u32, u32)]) -> Clpi {
        Clpi {
            atc_sequences: vec![AtcSequence {
                spn_start: 0,
                offset_stc_id: 0,
                stc: seqs
                    .iter()
                    .map(|&(spn_start, start, end)| StcSequence {
                        pcr_pid: 0x1001,
                        spn_start,
                        presentation_start: start,
                        presentation_end: end,
                    })
                    .collect(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn clips_and_clock_restarts_are_laid_end_to_end() {
        let mut t = TitleClock::default();
        let run = |from_packet, shift| Run { from_packet, shift };
        assert_eq!(t.follow(&clip(&[(0, 1000, 3000)])).unwrap(), [run(0, 0)]);
        // The title is now at 6000 ticks; both sequences move there in turn.
        assert_eq!(
            t.follow(&clip(&[(0, 500, 1500), (40, 9000, 9500)]))
                .unwrap(),
            [run(0, 5000), run(40, WRAP + 8000 - 18000)]
        );
        assert!(t.follow(&clip(&[])).is_err());
        assert!(t.follow(&clip(&[(0, 5, 5)])).is_err());
        assert!(one_clock(&clip(&[(0, 1, 2)])) && !one_clock(&clip(&[(0, 1, 2), (9, 1, 2)])));
    }

    #[test]
    fn stamps_move_and_wrap_and_keep_their_marker_bits() {
        let mut pts = [0x31, 0x00, 0x01, 0x00, 0x01];
        move_stamp(&mut pts, 0x1_2345_6789);
        assert_eq!(pts.map(|b| b & 1), [1, 0x8D & 1, 1, 0xCF & 1, 1]);
        assert_eq!(pts[0] >> 4, 3);
        let there = pts;
        move_stamp(&mut pts, WRAP - 1);
        move_stamp(&mut pts, 1);
        assert_eq!(pts, there);
        let mut pcr = [0, 0, 0, 0, 0x7E, 0x55];
        move_pcr(&mut pcr, 3);
        assert_eq!(pcr, [0, 0, 0, 1, 0xFE, 0x55]);
    }

    #[test]
    fn packets_are_moved_by_their_own_run_however_the_writes_are_cut() {
        let mut packet = [0u8; PACKET];
        packet[4..8].copy_from_slice(&[0x47, 0x50, 0x11, 0x10]);
        packet[8..22].copy_from_slice(&[0, 0, 1, 0xE0, 0, 0, 0x80, 0x80, 5, 0x21, 0, 1, 0, 1]);
        let source = packet.repeat(3);
        let runs = vec![
            Run {
                from_packet: 0,
                shift: 0,
            },
            Run {
                from_packet: 2,
                shift: 7,
            },
        ];
        let mut out = Vec::new();
        let mut r = Retimer::new(&mut out, runs);
        for piece in source.chunks(100) {
            r.write_all(piece).unwrap();
        }
        r.finish().unwrap();
        let mut want = source.clone();
        want[2 * PACKET + 21] = 0x0F;
        assert_eq!(out, want);
    }
}
