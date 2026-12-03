//! **Run a disc's own BD-J and record what it plays** — one call, typed options.
//!
//! # What this is for
//!
//! A Blu-ray whose titles are BD-J does not say in its filesystem which playlist
//! a title plays: the disc's Java decides at run time. Everything under
//! [`crate::session`] is the protocol that makes running it possible; this
//! module is the thing a command actually wants — *"open this disc, start each
//! title, write down what it selected"*.
//!
//! # Why it exists as a module rather than as test code
//!
//! It was test code. The scan lived in `tests/live_jvm.rs` as forty lines of
//! `exec_action` / `run_until` steered by **eleven environment variables**
//! (`LDB_BLUES_MENU`, `_DEPTH`, `_NAV`, `_STEP`, `_SETTLE`, `_WAKE`, `_BDJ_MS`,
//! `_HDMV_MS`, `_LOG`, `_TRACE`, `_VFS`). That is not a set of options, it is a
//! set of undocumented globals: nothing declares them, nothing validates them,
//! nothing lists them, and a typo in one is silently the default.
//!
//! So they are [`ScanOptions`] now — named, defaulted, documented, and bound to
//! CLI flags — and the sequence is one function. The env vars are gone rather
//! than deprecated: a second way to set the same value is how two callers end up
//! disagreeing about what was measured.
//!
//! # The action ids are the disc-facing protocol
//!
//! `ldb.Boot` (this crate's `java/ldb/`) answers four actions, and the ids are
//! part of the wire contract with it, not arbitrary:
//!
//! ```text
//!   11 / 12   open, then scan every title
//!   31 / 32   open, then explore the menu
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::{Blob, Blues, Bridge, ClassDir, DirHost, JvmSetup};

/// The mount point the disc is presented at inside the JVM.
///
/// The disc's own code sees this path, so it is fixed rather than derived from
/// wherever the tree happens to sit on this machine: a BD-J title that recorded
/// an absolute path once would otherwise behave differently on two hosts.
const MOUNT: &str = "/mnt/vfs";

/// The PSR31 value a UHD player reports: `BLURAY_PLAYER_PROFILE_6_v3_0` from
/// blues' `hdmv/REG.java` (`(0x00 << 16) | 0x0300`), the same value
/// `ldb-bdnav` sets through libbluray's `BD_PLAYER_PROFILE` player setting.
///
/// PSR31 is not a small ordinal. `LB.init` writes this argument into PSR31
/// only when it is nonzero (`if ((b.args.length>=2) && (b.args[1]!=0))
/// Libbluray.writePSR(...)`; `libbluray/LB.java`); a zero leaves whatever the
/// mode initialised — with the mode-3 UHD init below, 6 v3.1; with no UHD
/// init, `REG.bd_registers_init()`'s Profile 2 v2.0. Passing the value
/// explicitly pins the version to 6 v3.0. (With the old `[boot_ms, 0, 0]`
/// open, a UHD disc's own `Libbluray.getPSR(31)` test saw the 2.0 register and
/// took the non-UHD branch, so the scan recorded the wrong playlist and every
/// segment map built from it was wrong.)
pub const PLAYER_PROFILE_6_V3_0: i32 = 0x0300;

/// The `ldb.Boot.open` request shared by [`play`], [`scan`] and [`explore`].
///
/// `args` is `(boot ms, player profile, 3D/UHD mode)`, passed straight to
/// `LB.init`. The second value is what it writes into PSR31.
///
/// The mode is `3`, whose low nibble `LB.init` maps to
/// `REG.psr_init_UHD(false)`: that routine sets PSR25/26 (UHD capability and
/// UHD display capability) and would write PSR31 = 6 v3.1. It runs BEFORE the
/// profile write, so PSR31 ends at the pinned 6 v3.0 value below while the
/// UHD capability registers stay advertised — the same stance as
/// `ldb-bdnav`'s `declare_a_capable_player`, which sets PSR25/26 to 1. Mode
/// `0` left `bd_psr_init`'s zeros there, so an Xlet that tests PSR25 rather
/// than PSR31 still saw a non-UHD player.
fn open_blob(id: i32, opts: &ScanOptions) -> Blob {
    Blob::new(id)
        .with_strings(&[MOUNT, MOUNT, &opts.log_sources])
        .with_args(&[opts.boot_ms, PLAYER_PROFILE_6_V3_0, 3])
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("{0} is not a Blu-ray tree: no BDMV/index.bdmv")]
    NotADisc(PathBuf),
    #[error("no BD-J driver classes: this build compiled none, and none were given")]
    NoDriver,
    #[error(transparent)]
    Jvm(#[from] crate::JvmError),
    #[error(transparent)]
    Protocol(#[from] crate::BluesError),
}

type Result<T> = std::result::Result<T, ScanError>;

/// How to run the disc's Java.
///
/// Every field has a default that works on the discs this was measured against;
/// they exist because a disc that boots slowly, or whose menu needs a different
/// key, otherwise cannot be scanned at all.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    /// How long to WAIT for a BD-J title to choose, at most.
    ///
    /// A deadline, not a duration: the driver polls and returns as soon as the
    /// title has selected something, so a title that decides in two seconds
    /// costs two seconds. That is what makes a generous default affordable.
    ///
    /// MEASURED on ALIEN, and it is why the default is not small: at 2.5 s
    /// every one of its 89 BD-J titles reported nothing. Given time, title 1
    /// starts `com.foxbd.sdac.alien.ww.StandardMenuXlet` and selects
    /// `00003.mpls`. A budget too small does not report "not enough time" — it
    /// reports "this title plays nothing", which is the same shape as the truth
    /// and is why it went unnoticed.
    ///
    /// It can afford to be generous because [`ScanOptions::group_by_program`]
    /// means only the ~10 distinct programs pay it, not all 93 titles.
    pub bdj_ms: i32,
    /// The same, for an HDMV title — which is an interpreter, not a JVM, and
    /// settles faster.
    pub hdmv_ms: i32,
    /// How long to let the disc boot before the first title is started.
    pub boot_ms: i32,
    /// Which of the disc's Java log sources to forward, comma-separated.
    /// Empty means none, which is the default because a chatty disc drowns the
    /// answer it is being asked for.
    pub log_sources: String,
    /// Echo every host request the JVM makes. For finding out why a disc's code
    /// stalled, and far too loud for anything else.
    pub trace: bool,
    /// The whole scan's deadline.
    pub timeout: Duration,
    /// Where the compiled `ldb.Boot` classes are. `None` uses the ones this
    /// build compiled.
    pub driver: Option<PathBuf>,
    /// Run each distinct PROGRAM once and attribute its result to every title
    /// that points at it.
    ///
    /// A title is a pointer to a program, and discs reuse them heavily:
    /// MEASURED on ALIEN, 93 entries pointing at NINE programs, 84 of them at
    /// one BDJO. Running that Xlet 84 times to watch it do the same thing is
    /// where a half-hour sweep goes.
    ///
    /// `false` forces the exhaustive sweep — for the day a disc turns out to
    /// behave differently on the second run of the same program, which would be
    /// worth knowing and is currently an assumption.
    pub group_by_program: bool,
    /// How many titles one round trip may walk.
    ///
    /// Bounds each page's TIME (`titles x bdj_ms` at worst), where the driver's
    /// row cap bounds its SIZE. Small enough to see progress, large enough that
    /// the paging costs nothing.
    pub titles_per_page: i32,
    /// Called with each page as it arrives: `(page, first entry, total)`.
    ///
    /// A sweep runs for tens of minutes and a command that says nothing for
    /// that long looks hung. Not an `Option`: a caller that wants silence
    /// passes a closure that does nothing, and has to have decided to.
    pub progress: fn(&Scan, i32, i32),
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            bdj_ms: 20000,
            hdmv_ms: 4000,
            boot_ms: 2000,
            log_sources: String::new(),
            trace: false,
            // 91 titles x a 20s ceiling is just over half an hour, and a
            // deadline shorter than the work it is given produces a run that
            // reports NOTHING rather than a partial answer. So the default
            // matches what the other defaults can actually take.
            timeout: Duration::from_secs(2400),
            driver: None,
            group_by_program: true,
            titles_per_page: 8,
            progress: |_, _, _| {},
        }
    }
}

/// How to walk a disc's menu, for the discs whose titles are reached by
/// pressing keys rather than by being started directly.
#[derive(Clone, Debug)]
pub struct MenuOptions {
    /// Which title carries the menu. `0` means the disc's first playback.
    pub menu: i32,
    /// How many entries deep to walk before giving up.
    pub depth: i32,
    /// Milliseconds between key presses.
    pub step_ms: i32,
    /// Milliseconds to let a selection settle before recording it.
    pub settle_ms: i32,
    /// The key that moves between entries: `up`, `down`, `left`, `right`.
    pub nav: String,
    /// The key that activates one: `enter`, `play`, `popup`.
    pub wake: String,
    pub scan: ScanOptions,
}

impl Default for MenuOptions {
    fn default() -> Self {
        Self {
            menu: 0,
            depth: 10,
            step_ms: 2000,
            settle_ms: 5000,
            nav: "down".into(),
            wake: "enter".into(),
            scan: ScanOptions::default(),
        }
    }
}

/// What one title turned out to play.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TitlePlays {
    pub title: i32,
    /// The playlists it selected, in order, deduplicated — `00123.mpls`.
    pub playlists: Vec<String>,
}

/// The result of running a disc's own code.
// Deserialize as well as Serialize: a scan is CACHED. Running a disc's own
// Java over 91 titles takes tens of minutes, so the answer is written down and
// re-read by every later `titles` and `rip` -- which is what lets those
// commands resolve a BD-J disc without anyone invoking a BD-J command.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Scan {
    pub titles: Vec<TitlePlays>,
    /// Every selection the disc made, including repeats — the raw count, so a
    /// title that chose the same playlist six times is distinguishable from one
    /// that chose it once.
    pub selections: i32,
    /// What the disc's own code said on the way. Kept because on a disc that
    /// answers nothing this is the only evidence of why.
    pub notes: Vec<String>,
}

/// Where this build put the driver classes it compiled.
///
/// `None` when the build could not compile them — no JDK, or no jar to take the
/// GPLv2 sources from. The caller then has nothing to run and says so, rather
/// than shelling out to `javac` at run time, which is what the test code did and
/// which makes a scan's result depend on the machine's toolchain.
pub fn built_driver() -> Option<PathBuf> {
    let p = PathBuf::from(option_env!("LDB_BLUES_DRIVER_CLASSES")?);
    p.join("ldb").is_dir().then_some(p)
}

/// How to run ONE title.
///
/// Separate from [`ScanOptions`] because the questions differ: a sweep asks
/// "what does this disc do unprompted", one title asks "what does *this* do,
/// and what if I press these keys" — and only the second has any business
/// pressing keys.
#[derive(Clone, Debug)]
pub struct TitleOptions {
    /// The title to start. `0` is the top menu, `65535` first playback.
    pub title: i32,
    /// How long to let it run.
    pub wait_ms: i32,
    /// A remote-control script, e.g. `enter,down,enter`. Empty means "just
    /// watch", which is the more interesting measurement: what a title does
    /// UNPROMPTED is what a ripper needs to know.
    pub keys: String,
    /// Milliseconds between those key presses.
    pub gap_ms: i32,
    /// Steer the disc's own `selectTitleN` at one title, which is how MakeMKV
    /// explores a BD-J disc. `-1` leaves it alone.
    pub force_title: i32,
    pub scan: ScanOptions,
}

impl Default for TitleOptions {
    fn default() -> Self {
        Self {
            title: 0,
            wait_ms: 8000,
            keys: String::new(),
            gap_ms: 1500,
            force_title: -1,
            scan: ScanOptions::default(),
        }
    }
}

/// Start ONE title and record what it plays.
///
/// The answer's rows are `(playlist, item, mark, title)`, and a playlist of
/// `-1` is a request to JUMP to another title — which is information, and is
/// why it reaches the caller instead of being filtered in the Java.
pub fn play(root: &Path, opts: &TitleOptions) -> Result<Scan> {
    let (mut child, mut blues, container, classes) = start(root, &opts.scan)?;
    let mut host =
        Bridge::new(ClassDir::new(&classes), DirHost::new(root, MOUNT)).verbose(opts.scan.trace);

    let open = open_blob(7, &opts.scan);
    blues.exec_action(container, "ldb.Boot.open", &open)?;
    blues.run_until(&mut host, Some(7), Duration::from_secs(120))?;

    let go = Blob::new(8)
        .with_args(&[opts.title, opts.wait_ms, opts.gap_ms, opts.force_title])
        .with_strings(&[&opts.keys]);
    blues.exec_action(container, "ldb.Boot.play", &go)?;
    let answer = blues.run_until(&mut host, Some(8), opts.scan.timeout)?;

    // `play` answers with its own shape: [started, selections] then 4-int rows
    // of (playlist, item, mark, title). Not the paged `scan` shape, so it is
    // read here rather than through `interpret`.
    let mut out = Scan {
        titles: Vec::new(),
        selections: answer.args.get(1).copied().unwrap_or(0),
        notes: answer.strings.clone(),
    };
    out.notes.insert(
        0,
        format!(
            "title {} started={} selections={}",
            opts.title,
            answer.args.first().copied().unwrap_or(0),
            out.selections
        ),
    );
    let mut playlists: Vec<String> = Vec::new();
    for row in answer.args.iter().skip(2).collect::<Vec<_>>().chunks(4) {
        if row.len() < 4 {
            continue;
        }
        if *row[0] < 0 {
            out.notes
                .push(format!("title {} asks to JUMP to title {}", row[3], row[1]));
            continue;
        }
        let name = format!("{:05}.mpls", row[0]);
        if !playlists.contains(&name) {
            playlists.push(name);
        }
    }
    if !playlists.is_empty() {
        out.titles.push(TitlePlays {
            title: opts.title,
            playlists,
        });
    }
    stop(&mut child, blues);
    Ok(out)
}

/// **Scan every title on a disc tree**, recording what each one plays.
///
/// `root` is a directory holding `BDMV/` — what `openldb dump` produces.
/// It is a directory and not the drive because the disc's Java does thousands of
/// small reads, seeks backwards constantly, and would spend the whole scan
/// waiting on optical seek times.
pub fn scan(root: &Path, opts: &ScanOptions) -> Result<Scan> {
    let (mut child, mut blues, container, classes) = start(root, opts)?;
    let mut host =
        Bridge::new(ClassDir::new(&classes), DirHost::new(root, MOUNT)).verbose(opts.trace);

    let open = open_blob(11, opts);
    blues.exec_action(container, "ldb.Boot.open", &open)?;
    blues.run_until(&mut host, Some(11), Duration::from_secs(120))?;

    // -- one page at a time -------------------------------------------------
    //
    // `blues.Blob` refuses an args array over 249 ints (`writeExternal`:
    // `if (maxbytes > 1000) throw new IOException()`), which is 61 selections.
    // MEASURED on ALIEN, 91 titles: the scan finished, the answer did not fit,
    // and the JVM died mid-write with a bare IOException that reached this side
    // as a truncated stream. So the driver returns a page and says where to
    // resume, and this loops until every entry has been walked.
    let started = std::time::Instant::now();
    let mut all = Scan {
        titles: Vec::new(),
        selections: 0,
        notes: Vec::new(),
    };
    let mut from = 0i32;
    loop {
        let left = opts.timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            all.notes
                .push(format!("stopped at entry {from}: out of time"));
            break;
        }
        let go = Blob::new(12).with_args(&[
            opts.bdj_ms,
            opts.hdmv_ms,
            from,
            opts.titles_per_page,
            i32::from(!opts.group_by_program),
        ]);
        blues.exec_action(container, "ldb.Boot.scan", &go)?;
        // `run_until` already fails on the deadline, so this is the answer.
        let answer = blues.run_until(&mut host, Some(12), left)?;
        let (page, next, total) = interpret_scan(&answer);
        // Report each page AS IT ARRIVES. A sweep of 91 titles takes tens of
        // minutes, and a command that says nothing for that long is
        // indistinguishable from one that has hung -- which is exactly how the
        // 28-minute deadline blowout looked from outside.
        (opts.progress)(&page, from, total);
        merge(&mut all, page);
        // `next <= from` would loop forever on a driver that made no progress,
        // which is a bug worth stopping on rather than spinning through.
        if next <= from || next >= total {
            break;
        }
        from = next;
    }

    stop(&mut child, blues);
    Ok(all)
}

/// Walk the disc's menu, activating each entry, and record what it plays.
///
/// For the discs whose titles are not startable directly — the menu is the only
/// way in, and the disc's own code decides what each entry means.
pub fn explore(root: &Path, opts: &MenuOptions) -> Result<Scan> {
    let (mut child, mut blues, container, classes) = start(root, &opts.scan)?;
    let mut host =
        Bridge::new(ClassDir::new(&classes), DirHost::new(root, MOUNT)).verbose(opts.scan.trace);

    let open = open_blob(31, &opts.scan);
    blues.exec_action(container, "ldb.Boot.open", &open)?;
    blues.run_until(&mut host, Some(31), Duration::from_secs(120))?;

    let go = Blob::new(32)
        .with_args(&[opts.menu, opts.depth, opts.step_ms, opts.settle_ms])
        .with_strings(&[&opts.nav, &opts.wake]);
    blues.exec_action(container, "ldb.Boot.explore", &go)?;
    let answer = blues.run_until(&mut host, Some(32), opts.scan.timeout)?;

    // The menu walk is bounded by --depth, so its answer fits in one blob --
    // and it has its OWN header (no resume/total), not the paged scan shape.
    let out = interpret_explore(&answer);
    stop(&mut child, blues);
    Ok(out)
}

/// Start a JVM with this crate's driver, on a checked disc tree.
type Started = (
    crate::jvm::JvmProcess,
    Blues<std::net::TcpStream, std::net::TcpStream>,
    i32,
    PathBuf,
);

fn start(root: &Path, opts: &ScanOptions) -> Result<Started> {
    if !root.join("BDMV/index.bdmv").is_file() {
        return Err(ScanError::NotADisc(root.to_path_buf()));
    }
    let classes = opts
        .driver
        .clone()
        .or_else(built_driver)
        .ok_or(ScanError::NoDriver)?;
    let setup = JvmSetup::locate()?;
    let (child, stream) = setup.start(Duration::from_secs(30))?;
    let mut blues = Blues::on_socket(stream)?;
    blues.handshake()?;
    let container = blues.create_container()?;
    Ok((child, blues, container, classes))
}

/// Shut the JVM down. Errors are ignored on purpose: the answer is already in
/// hand, and a scan that succeeded must not be reported as failed because the
/// child was slow to die.
fn stop(
    child: &mut crate::jvm::JvmProcess,
    mut blues: Blues<std::net::TcpStream, std::net::TcpStream>,
) {
    // The protocol's own end first: `-1` lets the sandbox stop its Xlets and run
    // its shutdown path. Dropping the socket then gives `blues.Main` the EOF it
    // exits on. Ignored on error because the answer is already in hand and a
    // scan that succeeded must not be reported as failed over cleanup.
    let _ = blues.end_session();
    drop(blues);
    // Give the graceful path a moment, then kill a JVM that will not go.
    if child.wait_timeout(std::time::Duration::from_millis(500)).is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// The answer blob's shape for `ldb.Boot.scan`, which is its own contract:
///
/// ```text
///   args[0]  selections in THIS page
///   args[1]  the entry to resume from
///   args[2]  how many entries there are in total
///   args[3.. four ints per selection: (title, playlist, playitem, playmark)
/// ```
///
/// `ldb.Boot.explore` answers a DIFFERENT shape -- `args[0]` is the row count
/// and the rows begin at `args[1]`, with no resume/total header (see
/// [`interpret_explore`]). One parser for both shifted every explore row by two
/// ints and formatted a playmark as the playlist name.
///
/// Returns `(page, resume-from, total)`.
fn interpret_scan(answer: &Blob) -> (Scan, i32, i32) {
    let next = answer.args.get(1).copied().unwrap_or(0);
    let total = answer.args.get(2).copied().unwrap_or(0);
    let page = Scan {
        titles: plays_from_rows(answer.args.get(3..).unwrap_or_default()),
        selections: answer.args.first().copied().unwrap_or(0),
        notes: answer.strings.clone(),
    };
    (page, next, total)
}

/// The answer blob's shape for `ldb.Boot.explore`:
///
/// ```text
///   args[0]  playlist selections recorded
///   args[1.. four ints per selection: (target title, playlist, playitem, playmark)
/// ```
///
/// No resume/total: a menu walk is bounded by `--depth`, so it fits one blob.
fn interpret_explore(answer: &Blob) -> Scan {
    Scan {
        titles: plays_from_rows(answer.args.get(1..).unwrap_or_default()),
        selections: answer.args.first().copied().unwrap_or(0),
        notes: answer.strings.clone(),
    }
}

/// Fold four-int rows into one entry per title.
///
/// Both actions write `(title, playlist, playitem, playmark)`. A playlist of
/// `-1` is `selectTitleN` -- the disc asking to JUMP -- and the TARGET lives
/// in the playitem slot (`row[2]`), so the row holds no playlist the title
/// plays: formatting `row[1]` would produce `-0001.mpls`, and the target is
/// not a playlist either. `play()` checks `row[0]`, which is the playlist
/// there; this is the same test on the paged row layout. The `title < 0` half
/// guards a raw selection row (`{-1, target, 0, currentTitle}`, the watcher's
/// own shape) handed over unchanged: its `-1` is in the TITLE slot, and
/// reading it as a title would attribute the jump target's playlist to title
/// `-1`.
fn plays_from_rows(rows: &[i32]) -> Vec<TitlePlays> {
    let mut by_title: BTreeMap<i32, Vec<String>> = BTreeMap::new();
    for row in rows.chunks_exact(4) {
        let (title, playlist) = (row[0], row[1]);
        if title < 0 || playlist < 0 {
            continue;
        }
        let name = format!("{playlist:05}.mpls");
        let e = by_title.entry(title).or_default();
        if !e.contains(&name) {
            e.push(name);
        }
    }
    by_title
        .into_iter()
        .map(|(title, playlists)| TitlePlays { title, playlists })
        .collect()
}

/// Fold one page into the running answer.
///
/// A title can legitimately appear in two pages — the driver stops on a row
/// budget, not on a title boundary — so playlists are merged into the existing
/// entry rather than appended as a second row for the same title.
fn merge(all: &mut Scan, page: Scan) {
    all.selections += page.selections;
    all.notes.extend(page.notes);
    for t in page.titles {
        match all.titles.iter_mut().find(|x| x.title == t.title) {
            Some(existing) => {
                for p in t.playlists {
                    if !existing.playlists.contains(&p) {
                        existing.playlists.push(p);
                    }
                }
            }
            None => all.titles.push(t),
        }
    }
    all.titles.sort_by_key(|t| t.title);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bd_registers_init` and `psr_init_UHD` both write PSR31; this argument
    /// is the LAST write, so it decides the profile version the disc's Java
    /// reads. A zero would leave the mode's own value — 6 v3.1 under the
    /// mode-3 UHD init — rather than the pinned 6 v3.0.
    #[test]
    fn the_scan_jvm_is_told_it_is_a_profile_6_v3_0_player() {
        let open = open_blob(11, &ScanOptions::default());
        assert_eq!(
            open.args.len(),
            3,
            "args are (boot ms, profile, 3D/UHD mode)"
        );
        assert_eq!(
            open.args[1], 0x0300,
            "LB.init writes PSR31 only when this is nonzero; a UHD player is 6 v3.0"
        );
        // `LB.init` switches on `args[2] & 0x0f`: `3` calls
        // `REG.psr_init_UHD(false)`, which sets PSR25/26 (UHD capability and
        // UHD display capability) and PSR31 = 6 v3.1. That runs BEFORE the
        // `writePSR(31, args[1])` above, so the final register is the pinned
        // 6 v3.0 value with the UHD capabilities still advertised.
        assert_eq!(
            open.args[2] & 0x0f,
            3,
            "mode 3 is the UHD-init branch; mode 0 leaves PSR25/26 at bd_psr_init's 0"
        );
        // Read the register the way libbluray's BD-J `Libbluray` class and
        // blues' `REG` do: `(profile << 16) | version`, with the UHD test
        // `(profile == 0 && version >= 0x0300)`.
        let version = open.args[1] & 0xffff;
        let profile = (open.args[1] >> 16) & 0x1f;
        assert_eq!(
            (profile, version),
            (0, 0x0300),
            "not profile 6 v3.0: {:#06x}",
            open.args[1]
        );
        assert!(
            version >= 0x0300,
            "a UHD title's `getPSR(31) >= 0x0300` check must see UHD, not 0x0200"
        );
    }

    /// `ldb.Boot.scan` writes `[rows, resume, total]` then four ints per row.
    /// A jump row carries playlist `-1` with its TARGET in the playitem slot,
    /// so neither field is a playlist name. A raw selection row carries `-1`
    /// in the TITLE slot and must not become a title.
    #[test]
    fn scan_rows_are_read_from_after_the_three_int_header() {
        let answer = Blob::new(12).with_args(&[
            4, 8, 91, // rows, resume-from, total
            3, 800, 0, 0, // title 3 plays 00800.mpls
            3, -1, 4, 0, // title 3 JUMPS to title 4 -- not a playlist
            -1, 4, 0, 0, // raw watcher row: -1 in the title slot, 4 is its jump target
            7, 852, 1, 2, // title 7 plays 00852.mpls
        ]);
        let (page, next, total) = interpret_scan(&answer);
        assert_eq!((next, total), (8, 91));
        assert_eq!(page.selections, 4);
        let got: Vec<(i32, Vec<String>)> = page
            .titles
            .iter()
            .map(|t| (t.title, t.playlists.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                (3, vec!["00800.mpls".to_string()]),
                (7, vec!["00852.mpls".to_string()])
            ],
            "a jump row's -1 playlist is not a playlist number, and a raw \
             selection row (-1 in the title slot) is not a title"
        );
    }

    /// `ldb.Boot.explore` writes `[rows]` and nothing else before the rows.
    /// Reading it with the scan header dropped the last two ints of the header
    /// AND the first two of the first row, so a playmark was formatted as the
    /// playlist.
    #[test]
    fn explore_rows_start_immediately_after_the_count() {
        let answer = Blob::new(32).with_args(&[
            2, // rows
            3, 800, 0, 0, // target title 3 plays 00800.mpls
            4, 852, 1, 2, // target title 4 plays 00852.mpls
        ]);
        let page = interpret_explore(&answer);
        assert_eq!(page.selections, 2);
        let got: Vec<(i32, Vec<String>)> = page
            .titles
            .iter()
            .map(|t| (t.title, t.playlists.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                (3, vec!["00800.mpls".to_string()]),
                (4, vec!["00852.mpls".to_string()])
            ],
            "the menu rows are not shifted by the scan-only resume/total header"
        );
    }
}
