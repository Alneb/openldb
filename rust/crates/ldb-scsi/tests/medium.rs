//! The readiness gate: classification, the two escape hatches, and the one
//! behaviour that would otherwise waste a whole timeout.

use std::time::{Duration, Instant};

use ldb_scsi::{
    classify, Drive, MediumState, NullDrive, Readiness, ReadyDrive, ScsiRequest, ScsiResult,
    Transferred, WaitOptions,
};

/// Fixed-format sense with the given ASC/ASCQ, long enough to be decoded.
fn sense(asc: u8, ascq: u8) -> Vec<u8> {
    let mut s = vec![0u8; 18];
    s[0] = 0x70;
    s[2] = 0x02; // NOT READY
    s[12] = asc;
    s[13] = ascq;
    s
}

fn not_ready(asc: u8, ascq: u8) -> ScsiResult {
    ScsiResult::new(
        0,
        0x02,
        Vec::new(),
        sense(asc, ascq),
        Transferred::None,
        "test",
    )
}

/// A drive that answers TEST UNIT READY from a script and claims to be real, so
/// the gate does not short-circuit on `is_real`.
struct ScriptedDrive {
    answers: Vec<ScsiResult>,
    asked: usize,
}

impl Drive for ScriptedDrive {
    fn name(&self) -> String {
        "scripted".into()
    }
    fn is_real(&self) -> bool {
        true
    }
    fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
        let i = self.asked.min(self.answers.len() - 1);
        self.asked += 1;
        self.answers[i].clone()
    }
}

#[test]
fn the_four_medium_states_are_told_apart_by_sense() {
    let good = ScsiResult::new(0, 0, Vec::new(), Vec::new(), Transferred::None, "test");
    assert_eq!(classify(&good), MediumState::Ready);

    assert_eq!(classify(&not_ready(0x3A, 0x00)), MediumState::NoDisc);
    assert_eq!(
        classify(&not_ready(0x3A, 0x01)),
        MediumState::NoDisc,
        "any 3A qualifier is no disc"
    );

    assert_eq!(
        classify(&not_ready(0x04, 0x01)),
        MediumState::Loading {
            asc: 0x04,
            ascq: 0x01
        }
    );
    assert_eq!(
        classify(&not_ready(0x04, 0x02)),
        MediumState::Loading {
            asc: 0x04,
            ascq: 0x02
        }
    );
    // 04/04 is NOT one of the three loading qualifiers and must not be folded in.
    assert!(matches!(
        classify(&not_ready(0x04, 0x04)),
        MediumState::NotReady { .. }
    ));

    assert_eq!(
        classify(&not_ready(0x28, 0x00)),
        MediumState::Changed {
            asc: 0x28,
            ascq: 0x00
        }
    );
    assert_eq!(
        classify(&not_ready(0x29, 0x00)),
        MediumState::Changed {
            asc: 0x29,
            ascq: 0x00
        }
    );

    // A transport failure is NOT a medium state: the drive never answered.
    let dead = ScsiResult::refused("no drive attached");
    assert!(matches!(classify(&dead), MediumState::Unreachable { .. }));
}

/// The distinction that pays for the whole enum: "no disc" must not be waited on.
///
/// Collapsing NoDisc into "not ready" is how a tool sits in front of an empty
/// tray for the full timeout, so this asserts the *elapsed time*, not just the
/// verdict.
#[test]
fn an_empty_tray_returns_at_once_instead_of_burning_the_timeout() {
    let mut drive = ScriptedDrive {
        answers: vec![not_ready(0x3A, 0x00)],
        asked: 0,
    };
    let opts = WaitOptions {
        timeout: Duration::from_secs(600),
        poll: Duration::from_millis(10),
    };

    let started = Instant::now();
    let outcome = ReadyDrive::wait(&mut drive, &opts, &mut |_| {});
    let elapsed = started.elapsed();

    let why = outcome.err().expect("an empty drive is not ready");
    assert_eq!(why.state, MediumState::NoDisc);
    assert!(
        elapsed < Duration::from_secs(1),
        "returned after {elapsed:?}, should be immediate"
    );
}

#[test]
fn a_loading_drive_is_waited_for_and_the_wait_is_announced() {
    // Three "loading" answers, then ready -- the BU40N's actual shape.
    let mut drive = ScriptedDrive {
        answers: vec![
            not_ready(0x04, 0x01),
            not_ready(0x04, 0x01),
            not_ready(0x04, 0x01),
            ScsiResult::new(0, 0, Vec::new(), Vec::new(), Transferred::None, "test"),
        ],
        asked: 0,
    };
    let opts = WaitOptions {
        timeout: Duration::from_secs(30),
        poll: Duration::from_millis(5),
    };
    let mut said: Vec<String> = Vec::new();

    let ready = ReadyDrive::wait(&mut drive, &opts, &mut |l| said.push(l.to_string()))
        .expect("it becomes ready on the fourth ask");
    assert!(matches!(ready.readiness(), Readiness::Confirmed { .. }));

    // One line per STATE CHANGE, not one per poll: three identical "loading"
    // answers must not produce three identical lines.
    assert_eq!(
        said.len(),
        2,
        "expected a 'loading' line and a 'ready' line, got {said:?}"
    );
    assert!(said[0].contains("loading the disc"), "{:?}", said[0]);
    assert!(said[1].contains("ready after"), "{:?}", said[1]);
}

#[test]
fn a_wait_that_times_out_gives_up_and_says_what_it_was_waiting_for() {
    let mut drive = ScriptedDrive {
        answers: vec![not_ready(0x04, 0x01)],
        asked: 0,
    };
    let opts = WaitOptions {
        timeout: Duration::from_millis(30),
        poll: Duration::from_millis(5),
    };
    let why = ReadyDrive::wait(&mut drive, &opts, &mut |_| {})
        .err()
        .expect("a drive that never becomes ready must fail");
    assert_eq!(
        why.state,
        MediumState::Loading {
            asc: 0x04,
            ascq: 0x01
        }
    );
    assert!(why.to_string().contains("loading the disc"), "{why}");
}

/// A replay/synthetic/null backend has no tray. It must pass the gate WITHOUT a
/// TEST UNIT READY ever being issued -- a transcript never recorded one, and
/// sending it would fail for a reason that has nothing to do with a medium.
#[test]
fn a_non_physical_backend_passes_without_being_asked_anything() {
    struct Counting(usize);
    impl Drive for Counting {
        fn name(&self) -> String {
            "counting".into()
        }
        fn is_real(&self) -> bool {
            false
        }
        fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
            self.0 += 1;
            ScsiResult::refused("should never be reached")
        }
    }
    let mut drive = Counting(0);
    {
        let ready = ReadyDrive::wait(&mut drive, &WaitOptions::default(), &mut |_| {})
            .expect("a non-physical backend is never 'not ready'");
        assert_eq!(*ready.readiness(), Readiness::NotPhysical);
    }
    assert_eq!(
        drive.0, 0,
        "the gate must not issue anything to a non-physical backend"
    );
}

/// The escape hatch is deliberate, but it cannot be silent: a bypass must carry
/// its reason all the way into the report.
#[test]
fn a_bypass_records_why_and_never_looks_like_a_confirmed_reading() {
    let mut null = NullDrive;
    let ready = ReadyDrive::bypass(&mut null, "--no-wait-medium was given");
    match ready.readiness() {
        Readiness::Bypassed { why } => assert!(why.contains("--no-wait-medium")),
        other => panic!("a bypass must not report as {other:?}"),
    }
    assert!(ready.readiness().describe().contains("SKIPPED"));
}

/// `wait_or_return` hands the backend back, which is what lets the CLI keep
/// running drive-level commands on a drive with no disc in it.
#[test]
fn a_failed_wait_hands_the_drive_back_so_drive_level_work_can_continue() {
    let mut drive = ScriptedDrive {
        answers: vec![not_ready(0x3A, 0x00)],
        asked: 0,
    };
    let opts = WaitOptions {
        timeout: Duration::from_millis(20),
        poll: Duration::from_millis(5),
    };
    match ReadyDrive::wait_or_return(&mut drive, &opts, &mut |_| {}) {
        Ok(_) => panic!("an empty drive must not pass the gate"),
        Err((returned, why)) => {
            assert_eq!(why.state, MediumState::NoDisc);
            // The point of the whole signature: the backend is usable again.
            assert_eq!(returned.name(), "scripted");
            let res = returned.execute(&ScsiRequest::none([0u8; 6], 5));
            assert_eq!(res.status, 0x02);
        }
    }
}

/// `is_real` must survive the wrapper. Every confirmation prompt and
/// degraded-drive warning keys off it, and a gated real drive is still real.
#[test]
fn the_token_does_not_disguise_a_real_drive_as_a_fake_one() {
    let mut drive = ScriptedDrive {
        answers: vec![ScsiResult::new(
            0,
            0,
            Vec::new(),
            Vec::new(),
            Transferred::None,
            "test",
        )],
        asked: 0,
    };
    let ready = ReadyDrive::wait(&mut drive, &WaitOptions::default(), &mut |_| {}).unwrap();
    assert!(
        ready.is_real(),
        "a gated real drive must still report as real"
    );
}
