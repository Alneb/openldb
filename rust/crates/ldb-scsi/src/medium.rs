//! Does the drive have a disc, and has it finished loading it?
//!
//! # Why this is a TYPE and not a helper function (session-021, session-023)
//!
//! The LG BU40N takes tens of seconds to load a disc, and *everything* this
//! project does to a drive is ordered around the drive's own answers: the
//! LibreDrive status entry, the enable, the Volume ID peek, every sector read.
//! Asking any of them while the medium is still spinning up gets an answer about
//! **readiness** that reads exactly like an answer about **LibreDrive**.
//!
//! That confound was measured, twice in one session and in both directions:
//! `ldb status` reported `LibreDrive: not active` shortly after a replug, and
//! minutes later — with nothing having unlocked anything — reported `ACTIVE`.
//! The drive's firmware is MakeMKV-patched, so LibreDrive was on the whole time;
//! what changed was that the disc had finished loading. Three separate readings
//! from that session had to be withdrawn. Conclusions drawn in that window are
//! worthless, and worse, they look solid.
//!
//! Python's answer was `drivecli.wait_for_medium()`, called from `open_drive()`.
//! That works exactly as long as every future caller remembers to call it — and
//! a rule that can be forgotten is a rule that will be. So here the check is a
//! **capability token**: [`ReadyDrive`] has private fields and exactly two
//! constructors, [`ReadyDrive::wait`] (which performs the check) and
//! [`ReadyDrive::bypass`] (which demands a written reason). Every disc-reading
//! API takes `&mut ReadyDrive`, so "read the disc without establishing that
//! there is one" does not compile.
//!
//! The escape hatch is deliberate and is not a hole: `--no-wait-medium` exists
//! because *not-ready is sometimes the thing being measured*. What
//! [`ReadyDrive::bypass`] removes is the ability to skip the check **by
//! accident** — a bypass must be named, it is greppable, and it travels into
//! every report as [`Readiness::Bypassed`], so an answer obtained without the
//! gate can never be mistaken for one obtained with it.

use std::time::{Duration, Instant};

use crate::{Drive, ScsiRequest, ScsiResult};

/// How long to wait for a disc before giving up. The BU40N routinely needs
/// 30–40 s from a cold tray close; 90 s leaves headroom without hanging a
/// script forever.
pub const DEFAULT_MEDIUM_TIMEOUT: Duration = Duration::from_secs(90);

/// How often to re-ask. TEST UNIT READY is the cheapest command in SCSI and one
/// per second is what a person watching a progress line expects.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// What one TEST UNIT READY said about the medium.
///
/// The variants are kept apart on purpose. "There is no disc" and "the disc is
/// still loading" want **opposite** things from the caller — return immediately
/// versus keep waiting — and collapsing them into one "not ready" is how a tool
/// ends up spinning for 90 s in front of an empty tray.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MediumState {
    /// GOOD: the drive has a disc and will answer reads.
    Ready,
    /// ASC `3A` — MEDIUM NOT PRESENT. A legitimate state, not an error: `info`
    /// -style commands work fine on an empty drive.
    NoDisc,
    /// ASC `04`, ASCQ `01`–`03` — becoming ready / initialising / manual
    /// intervention. This is the one that takes tens of seconds.
    Loading {
        /// Additional Sense Code (`0x04`).
        asc: u8,
        /// Additional Sense Code Qualifier (`0x01`..=`0x03`).
        ascq: u8,
    },
    /// ASC `28` (medium may have changed) or `29` (power-on / bus reset). Both
    /// resolve themselves; both mean any earlier reading is stale.
    Changed {
        /// Additional Sense Code (`0x28` or `0x29`).
        asc: u8,
        /// Additional Sense Code Qualifier.
        ascq: u8,
    },
    /// NOT READY for a reason we have no name for. The raw sense codes are kept
    /// rather than summarised, because the next unknown drive family's reason
    /// will arrive here and a number can be looked up.
    NotReady {
        /// ASC, when a sense buffer long enough to carry it was returned.
        asc: Option<u8>,
        /// ASCQ, on the same condition.
        ascq: Option<u8>,
    },
    /// The command never reached the drive at all (transport failure, no
    /// backend). Distinct from every NOT READY above: those are the drive
    /// answering, this is the drive not being spoken to.
    Unreachable {
        /// The backend's own explanation of the failure.
        why: String,
    },
}

impl MediumState {
    /// True only for [`MediumState::Ready`].
    pub fn is_ready(&self) -> bool {
        matches!(self, MediumState::Ready)
    }

    /// Would waiting longer plausibly change this answer?
    ///
    /// `NoDisc` is the only `false`: no amount of patience puts a disc in the
    /// tray, and pretending otherwise wastes the whole timeout.
    pub fn worth_waiting(&self) -> bool {
        !matches!(self, MediumState::Ready | MediumState::NoDisc)
    }

    /// One short phrase, for the `[disc]` progress line.
    pub fn describe(&self) -> String {
        match self {
            MediumState::Ready => "ready".into(),
            MediumState::NoDisc => "no disc in the drive".into(),
            MediumState::Loading { .. } => "loading the disc".into(),
            MediumState::Changed { .. } => "medium changed / drive reset".into(),
            MediumState::NotReady {
                asc: Some(a),
                ascq: Some(q),
            } => {
                format!("not ready (sense {a:02x}/{q:02x})")
            }
            MediumState::NotReady { .. } => "not ready".into(),
            MediumState::Unreachable { why } => format!("cannot reach the drive: {why}"),
        }
    }
}

/// Classify one TEST UNIT READY answer.
///
/// Split out from the polling loop so the decode can be tested against captured
/// sense bytes without a drive and without a clock.
pub fn classify(res: &ScsiResult) -> MediumState {
    if res.ret != 0 {
        return MediumState::Unreachable {
            why: res.explanation.clone(),
        };
    }
    if res.status == 0 {
        return MediumState::Ready;
    }
    // The shared decoder handles both fixed-format (0x70/0x71) and descriptor
    // format (0x72/0x73) sense; reading bytes 12/13 directly silently turned a
    // descriptor-format "no medium" into "not ready".
    let (asc, ascq) = match crate::sense::asc_ascq(&res.sense) {
        Some(pair) => pair,
        None => {
            return MediumState::NotReady {
                asc: None,
                ascq: None,
            }
        }
    };
    match (asc, ascq) {
        (0x3A, _) => MediumState::NoDisc,
        // 01 BECOMING READY, 02 INITIALISING, 03 MANUAL INTERVENTION REQUIRED.
        // 04/04 (FORMAT IN PROGRESS) and beyond are deliberately NOT loading.
        (0x04, q @ 0x01..=0x03) => MediumState::Loading { asc: 0x04, ascq: q },
        (a @ (0x28 | 0x29), q) => MediumState::Changed { asc: a, ascq: q },
        _ => MediumState::NotReady {
            asc: Some(asc),
            ascq: Some(ascq),
        },
    }
}

/// Ask the drive once: TEST UNIT READY.
///
/// Read-only, no data phase, and the most benign command in SCSI — it cannot
/// perturb a vendor channel, which is why it is safe to use as a gate in front
/// of the LibreDrive work.
pub fn probe_medium(drive: &mut dyn Drive) -> MediumState {
    // TEST UNIT READY is opcode 0x00 with an all-zero 6-byte CDB.
    let res = drive.execute(&ScsiRequest::none([0u8; 6], 15));
    classify(&res)
}

/// How long to wait, and how often to look.
#[derive(Clone, Copy, Debug)]
pub struct WaitOptions {
    /// Give up after this long in total.
    pub timeout: Duration,
    /// Sleep this long between TEST UNIT READY probes.
    pub poll: Duration,
}

impl Default for WaitOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_MEDIUM_TIMEOUT,
            poll: DEFAULT_POLL_INTERVAL,
        }
    }
}

impl WaitOptions {
    /// The default poll interval, with a custom timeout — the `--wait N` form.
    pub fn timeout_secs(secs: u64) -> Self {
        Self {
            timeout: Duration::from_secs(secs),
            ..Self::default()
        }
    }
}

/// How a [`ReadyDrive`] came to exist. Carried into every report, because an
/// answer obtained without the gate must never look like one obtained with it.
// No `Eq`: `waited_s` is a duration in seconds and floats have no total order.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
#[serde(tag = "how", rename_all = "snake_case")]
pub enum Readiness {
    /// The drive answered TEST UNIT READY with GOOD, after this long.
    Confirmed {
        /// Seconds from the first probe to readiness, rounded to 0.1 s.
        waited_s: f64,
    },
    /// Not physical hardware — a replay, a synthetic identity, the null drive.
    /// There is no medium to wait for and no clock that would make one appear.
    NotPhysical,
    /// The caller deliberately skipped the check, and said why.
    Bypassed {
        /// The caller's justification; travels into the report verbatim.
        why: String,
    },
}

impl Readiness {
    /// One phrase for reports and progress lines. Phrased so a bypassed check
    /// reads as skipped, never as confirmed.
    pub fn describe(&self) -> String {
        match self {
            Readiness::Confirmed { waited_s } if *waited_s < 0.5 => {
                "the drive reported a disc immediately".into()
            }
            Readiness::Confirmed { waited_s } => {
                format!("the drive reported a disc after {waited_s:.0}s")
            }
            Readiness::NotPhysical => {
                "not a physical drive, so there is no medium to wait for".into()
            }
            Readiness::Bypassed { why } => format!("readiness check SKIPPED: {why}"),
        }
    }
}

/// The drive has no readable disc, so a disc read cannot be attempted.
#[derive(Clone, Debug)]
pub struct NotReady {
    /// The last medium state observed.
    pub state: MediumState,
    /// Total seconds spent polling before giving up.
    pub waited_s: f64,
}

impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.waited_s < 0.5 {
            write!(f, "{}", self.state.describe())
        } else {
            write!(
                f,
                "{} (after waiting {:.0}s)",
                self.state.describe(),
                self.waited_s
            )
        }
    }
}

impl std::error::Error for NotReady {}

/// A drive that has been shown to have a readable disc.
///
/// **This type is the gate.** Its fields are private and it has exactly two
/// constructors: [`ReadyDrive::wait`], which performs the check, and
/// [`ReadyDrive::bypass`], which demands a written reason. Any API that reads
/// the disc takes `&mut ReadyDrive` and therefore cannot be reached without one
/// of the two having happened.
///
/// It implements [`Drive`] by delegation, so a `ReadyDrive` is usable anywhere a
/// backend is — the gate constrains what you must *prove*, never what you can
/// *do*.
pub struct ReadyDrive<'d> {
    drive: &'d mut dyn Drive,
    readiness: Readiness,
}

impl<'d> ReadyDrive<'d> {
    /// Block until the drive says it has a readable disc, narrating as it goes.
    ///
    /// `announce` receives one line per **state change**, not one per poll: a
    /// user watching a disc utility sit still deserves to know the difference
    /// between "spinning up" and "hung", but not to be told it once a second.
    ///
    /// A non-physical backend short-circuits to [`Readiness::NotPhysical`]
    /// without issuing anything — a replay transcript has no tray, and sending
    /// it a TEST UNIT READY it never recorded would fail for the wrong reason.
    ///
    /// Returns `Err(NotReady)` when there is no disc or the wait timed out. It
    /// is an ordinary `Result`, not a panic, because an empty drive is a
    /// perfectly legitimate state — only the *caller* knows whether its command
    /// needs a medium.
    pub fn wait(
        drive: &'d mut dyn Drive,
        opts: &WaitOptions,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Self, NotReady> {
        Self::wait_or_return(drive, opts, announce).map_err(|(_, why)| why)
    }

    /// [`ReadyDrive::wait`], but **hands the drive back** when there is no disc.
    ///
    /// For the caller that has more than one kind of command to run: `identify`,
    /// `status` and `unlock` are drive-level questions that an empty drive
    /// answers perfectly well, so a missing disc must not cost them their
    /// backend. Only the disc-reading commands need the token, and only they
    /// should fail without one.
    ///
    /// The reborrow inside means `drive` is still owned by this function on the
    /// error path, so returning it is sound and needs no `unsafe`, no `Option`
    /// dance, and no second `open()`.
    pub fn wait_or_return(
        drive: &'d mut dyn Drive,
        opts: &WaitOptions,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Self, (&'d mut dyn Drive, NotReady)> {
        // The reborrow ends before `drive` is moved into the struct, so the
        // check and the token do not both hold the borrow.
        let readiness = match Self::check(&mut *drive, opts, announce) {
            Ok(r) => r,
            Err(why) => return Err((drive, why)),
        };
        Ok(Self { drive, readiness })
    }

    /// Skip the check, on the record.
    ///
    /// `why` is mandatory and ends up in the report as
    /// [`Readiness::Bypassed`]. The legitimate use is measuring what a *not*
    /// ready drive answers — `--no-wait-medium` exists for exactly that — and
    /// the point of forcing a reason is that such a run can never be mistaken
    /// for a gated one afterwards.
    pub fn bypass(drive: &'d mut dyn Drive, why: impl Into<String>) -> Self {
        Self {
            drive,
            readiness: Readiness::Bypassed { why: why.into() },
        }
    }

    /// How this token was obtained. Put it in your output.
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// The underlying backend, for the drive-level work that does not read the
    /// disc (identify, status, unlock). Having a `ReadyDrive` is strictly more
    /// than those need, so handing one down is always sound.
    pub fn as_drive(&mut self) -> &mut dyn Drive {
        self.drive
    }

    /// The polling loop. Private: the only way to its result is a `ReadyDrive`.
    fn check(
        drive: &mut dyn Drive,
        opts: &WaitOptions,
        announce: &mut dyn FnMut(&str),
    ) -> Result<Readiness, NotReady> {
        if !drive.is_real() {
            return Ok(Readiness::NotPhysical);
        }
        let started = Instant::now();
        let mut said: Option<String> = None;
        loop {
            let state = probe_medium(drive);
            let waited = started.elapsed().as_secs_f64();
            if state.is_ready() {
                // Only report the wait if we ever reported waiting -- a drive
                // that was ready on the first ask should print nothing at all.
                if said.is_some() {
                    announce(&format!("[disc]  ready after {waited:.0}s"));
                }
                return Ok(Readiness::Confirmed {
                    waited_s: round1(waited),
                });
            }

            let phrase = state.describe();
            if said.as_deref() != Some(phrase.as_str()) {
                announce(&format!(
                    "[disc]  {phrase} -- waiting up to {}s",
                    opts.timeout.as_secs()
                ));
                said = Some(phrase);
            }
            if !state.worth_waiting() {
                return Err(NotReady {
                    state,
                    waited_s: round1(waited),
                });
            }
            if started.elapsed() >= opts.timeout {
                announce(&format!(
                    "[disc]  still {} after {}s -- giving up",
                    state.describe(),
                    opts.timeout.as_secs()
                ));
                return Err(NotReady {
                    state,
                    waited_s: round1(waited),
                });
            }
            std::thread::sleep(opts.poll);
        }
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

// Delegation, so a `ReadyDrive` is a `Drive`. Note `is_real` forwards too: a
// gated real drive is still a real drive, and every prompt and degraded-state
// warning that keys off `is_real` must keep firing.
impl Drive for ReadyDrive<'_> {
    fn name(&self) -> String {
        self.drive.name()
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.drive.execute(req)
    }
    fn is_real(&self) -> bool {
        self.drive.is_real()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transferred;

    /// Descriptor-format sense (`0x72`/`0x73`) keeps ASC/ASCQ at bytes 2/3 and
    /// need only reach 4 bytes, while the fixed format needs 14. The previous
    /// fixed-offset read turned a descriptor-format "no medium" into a blank
    /// "not ready", so every descriptor-format answer stalled the gate.
    #[test]
    fn descriptor_format_sense_classifies_the_medium() {
        let result = |asc: u8, ascq: u8| {
            let mut sense = vec![0u8; 8];
            sense[0] = 0x72;
            sense[1] = 0x02; // NOT READY
            sense[2] = asc;
            sense[3] = ascq;
            ScsiResult::new(0, 0x02, Vec::new(), sense, Transferred::None, "test")
        };

        assert_eq!(classify(&result(0x3A, 0x00)), MediumState::NoDisc);
        assert_eq!(
            classify(&result(0x04, 0x02)),
            MediumState::Loading {
                asc: 0x04,
                ascq: 0x02
            }
        );
        assert_eq!(
            classify(&result(0x04, 0x04)),
            MediumState::NotReady {
                asc: Some(0x04),
                ascq: Some(0x04)
            }
        );
    }
}
