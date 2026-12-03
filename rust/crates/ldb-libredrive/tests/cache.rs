//! The identification transcript cache.
//!
//! # What these tests are actually protecting
//!
//! Not speed. On the MediaTek family the identification VM issues vendor
//! `3c 06 ...` READ BUFFERs, and MEASURED same-state on the LG BU40N
//! (session-021) that traffic takes the vendor channel down: by the first
//! `3c 01 44` — before anything is written — the drive answers 5/24/00, and the
//! 1888-byte enable that follows is accepted with status 0 and is **inert**.
//! makemkvcon never sends a single `3c 06`, because it identified the drive once
//! and remembers.
//!
//! So "the drive was not touched" is the property under test, and it is asserted
//! by COUNTING COMMANDS — the only way to fail loudly. A test that merely
//! checked the transcript file exists would pass while the drive was being
//! re-identified every run.

use std::sync::atomic::{AtomicUsize, Ordering};

mod common;

use common::{capture, dataset};

use ldb_libredrive::{identify_cached, inquiry_key, IdentityCache, IdentitySource};
use ldb_scsi::{Drive, ReplayDrive, ScsiRequest, ScsiResult};

const BU40N: &str = "hl-dt-st-bu40n";
const PIONEER: &str = "pioneer-bdr-ud04";

/// A replay transcript that claims to be hardware, and counts what it is asked.
///
/// Needed because the cache path is deliberately inert on non-physical
/// backends: there is nothing to protect and nothing to store. Without a backend
/// that answers `is_real() == true`, none of the behaviour under test would run.
struct PretendReal {
    inner: ReplayDrive,
    commands: AtomicUsize,
}

impl PretendReal {
    fn from_capture(slug: &str) -> Option<Self> {
        let p = capture(slug)?;
        Some(Self {
            inner: ReplayDrive::from_file(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
            commands: AtomicUsize::new(0),
        })
    }
    fn count(&self) -> usize {
        self.commands.load(Ordering::Relaxed)
    }
    fn reset(&self) {
        self.commands.store(0, Ordering::Relaxed);
    }
}

impl Drive for PretendReal {
    fn name(&self) -> String {
        "pretend-real".into()
    }
    fn is_real(&self) -> bool {
        true
    }
    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.commands.fetch_add(1, Ordering::Relaxed);
        self.inner.execute(req)
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "ldb-ident-{tag}-{}-{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

#[test]
fn the_second_identification_replays_and_the_drive_is_not_touched() {
    let Some(sdf) = dataset() else { return };
    let dir = temp_dir("replay");
    let cache = IdentityCache::at(&dir);
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };

    // -- first run: measured against the "drive", and stored ----------------
    let (first, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    let measured_commands = drive.count();
    assert!(
        measured_commands > 0,
        "the first identification must ask the drive something"
    );
    println!("MEASURED: identifying cost {measured_commands} commands");
    let stored = match &source {
        IdentitySource::MeasuredAndStored { path, exchanges } => {
            assert!(*exchanges > 0, "an empty transcript is not worth storing");
            std::path::PathBuf::from(path)
        }
        other => panic!("expected the first run to measure and store, got {other:?}"),
    };
    assert!(
        stored.exists(),
        "the transcript must be on disk at {}",
        stored.display()
    );

    // -- second run: the SAME cache, and the drive is asked almost nothing ---
    drive.reset();
    let (second, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    match &source {
        IdentitySource::StoredTranscript { .. } => {}
        other => panic!("expected the second run to replay the transcript, got {other:?}"),
    }

    // ONE command: the INQUIRY that names the hardware. Everything else came
    // from the file. Python's own note is that INQUIRY "is in the prologue
    // regardless, so asking costs nothing new" -- but it is still a command, and
    // pretending otherwise would make this assertion a lie.
    assert_eq!(
        drive.count(),
        1,
        "replaying must cost exactly the one INQUIRY that identifies WHICH drive this is; \
         {} commands reached the drive",
        drive.count()
    );
    assert!(
        drive.count() < measured_commands,
        "the whole point is that replaying is cheaper than measuring"
    );

    // And it must be the same identification, not merely a cheap one.
    assert_eq!(
        first.salt, second.salt,
        "the replayed identification must agree with the measured one"
    );
    let a: Vec<i32> = first.candidates.iter().map(|c| c.index).collect();
    let b: Vec<i32> = second.candidates.iter().map(|c| c.index).collect();
    assert_eq!(a, b, "the replayed run must reach the same records");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn two_different_drives_do_not_share_a_transcript() {
    // The key is SHA1 of INQUIRY bytes 8..80 -- vendor, product, revision AND
    // serial. Not the device path: /dev/sr0 named the Pioneer yesterday and the
    // BU40N today, and a cache keyed on the path would hand one drive's
    // identification to the other.
    let Some(mut bu) = PretendReal::from_capture(BU40N) else { return };
    let Some(mut pi) = PretendReal::from_capture(PIONEER) else { return };
    let kb = inquiry_key(&mut bu).expect("the BU40N capture answers INQUIRY");
    let kp = inquiry_key(&mut pi).expect("the Pioneer capture answers INQUIRY");
    assert_ne!(
        kb, kp,
        "two different drives must not key to the same transcript"
    );
    assert_eq!(kb.len(), 16, "the key is a 16-hex-character digest");

    // Stable: asking twice gives the same name, or the cache would never hit.
    let kb2 = inquiry_key(&mut bu).expect("INQUIRY again");
    assert_eq!(kb, kb2, "the key must be stable for one piece of hardware");
}

#[test]
fn a_disabled_cache_stores_nothing_and_finds_nothing() {
    let Some(sdf) = dataset() else { return };
    let cache = IdentityCache::disabled();
    assert!(!cache.is_enabled());
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };

    let (_id, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    match &source {
        IdentitySource::Measured { why } => {
            assert!(!why.is_empty(), "a refusal to cache must say why");
        }
        other => {
            panic!("a disabled cache must still identify, and say it did not store: {other:?}")
        }
    }
    assert!(
        source.touched_the_drive(),
        "with no cache, identification is a live measurement"
    );
}

#[test]
fn with_the_disk_cache_off_a_second_identification_replays_the_first() {
    // One `unlock` identifies several times; without a disk cache each used to
    // be a fresh cold measurement -- including right after the enable.
    let Some(sdf) = dataset() else { return };
    let cache = IdentityCache::disabled();
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };
    let (first, _) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    let (again, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify again");
    assert!(
        matches!(source, IdentitySource::Remembered { .. }),
        "got {source:?}"
    );
    assert!(!source.touched_the_drive());
    assert_eq!(first.salt, again.salt);
}

#[test]
fn a_corrupt_transcript_degrades_to_re_identifying_rather_than_failing() {
    // A cache is an optimisation of the WIRE, not a source of truth. If the
    // stored file is unreadable the tool must fall back to asking the drive --
    // never refuse to work because a discardable file went bad.
    let Some(sdf) = dataset() else { return };
    let dir = temp_dir("corrupt");
    let cache = IdentityCache::at(&dir);
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };

    let path = cache.path_for(&mut drive).expect("a cache path");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "{ this is not json").unwrap();

    drive.reset();
    let (_id, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    assert!(
        source.touched_the_drive(),
        "an unreadable transcript must send us back to the drive, got {source:?}"
    );
    assert!(
        drive.count() > 1,
        "and that means really asking it, not replaying"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_transcript_missing_a_required_cdb_is_forgotten_and_re_measured() {
    // Parsing is not the same as answering. A stored transcript that no longer
    // covers a command identification actually issues must degrade to a live
    // measurement and be replaced -- not make every later run fail forever.
    let Some(sdf) = dataset() else { return };
    let dir = temp_dir("incomplete");
    let cache = IdentityCache::at(&dir);
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };

    let (first, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    let measured_exchanges = match source {
        IdentitySource::MeasuredAndStored { exchanges, .. } => exchanges,
        other => panic!("the first run must measure and store, got {other:?}"),
    };
    let path = cache.path_for(&mut drive).expect("a cache path");

    // Drop every exchange with the first recorded CDB: the file is still
    // valid JSON and still loads, but the salt program's first command is now
    // absent from it.
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let exchanges = doc["exchanges"].as_array_mut().expect("an exchanges array");
    let missing_cdb = exchanges[0]["cdb"].clone();
    exchanges.retain(|e| e["cdb"] != missing_cdb);
    assert!(
        !exchanges.is_empty(),
        "the truncated transcript must still load"
    );
    std::fs::write(&path, serde_json::to_string(&doc).unwrap()).unwrap();

    drive.reset();
    let (again, source) =
        identify_cached(&sdf, &mut drive, &cache, None).expect("a stale transcript must not fail");
    assert!(
        source.touched_the_drive(),
        "a transcript that cannot answer must send us back to the drive, got {source:?}"
    );
    assert!(
        drive.count() > 1,
        "and that means really asking it, not replaying"
    );
    assert_eq!(
        again.salt, first.salt,
        "the re-measured identification is the drive's own"
    );

    let repaired: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        repaired["exchanges"].as_array().unwrap().len(),
        measured_exchanges,
        "the stale transcript must be forgotten and replaced by the measurement"
    );

    // The replacement is complete: the next run replays it without measuring.
    drive.reset();
    let (_third, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    assert!(
        matches!(source, IdentitySource::StoredTranscript { .. }),
        "the repaired transcript must be usable, got {source:?}"
    );
    assert_eq!(
        drive.count(),
        1,
        "a replay costs only the INQUIRY that names the drive"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_non_physical_backend_is_never_cached() {
    // A replay transcript has no vendor channel to protect and no identity to
    // store. Caching one would key every synthetic run under whatever INQUIRY
    // the fixture happened to carry.
    let Some(sdf) = dataset() else { return };
    let dir = temp_dir("nonphysical");
    let cache = IdentityCache::at(&dir);
    let Some(p) = capture(BU40N) else { return };
    let mut drive = ReplayDrive::from_file(p).expect("capture");

    let (_id, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    assert!(
        matches!(source, IdentitySource::NotPhysical),
        "got {source:?}"
    );
    let stored: Vec<_> = std::fs::read_dir(&dir)
        .map(|d| d.flatten().collect())
        .unwrap_or_default();
    assert!(
        stored.is_empty(),
        "nothing should have been written to {}",
        dir.display()
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn forgetting_a_transcript_sends_the_next_run_back_to_the_drive() {
    let Some(sdf) = dataset() else { return };
    let dir = temp_dir("forget");
    let cache = IdentityCache::at(&dir);
    let Some(mut drive) = PretendReal::from_capture(BU40N) else { return };

    identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    let path = cache
        .forget(&mut drive)
        .expect("the transcript existed and was removed");
    assert!(!path.exists());

    drive.reset();
    let (_id, source) = identify_cached(&sdf, &mut drive, &cache, None).expect("identify");
    assert!(
        source.touched_the_drive(),
        "after forgetting, identification must be live again"
    );

    std::fs::remove_dir_all(&dir).ok();
}
