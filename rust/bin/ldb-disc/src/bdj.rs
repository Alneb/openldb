//! BD-J for the disc commands: run the disc's own Java to learn which playlists it
//! plays, remember the answer per disc, and turn it into a segment map.

use super::*;

static CACHE_ROOT: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();

/// Record the cache root for this run (`--cache`, else the XDG default). Set
/// once by `run()`; the helpers below have no `cli` to ask.
pub(super) fn set_cache_root(root: Option<PathBuf>) {
    let _ = CACHE_ROOT.set(root);
}

/// `<cache>/bdj`: where disc trees and remembered scans live. Honours `--cache`.
pub(super) fn bdj_dir() -> Option<PathBuf> {
    CACHE_ROOT
        .get()
        .cloned()
        .flatten()
        .or_else(ldb_openldb::cache_dir)
        .map(|d| d.join("bdj"))
}

/// Where a disc's BD-J answer is remembered.
///
/// Keyed by the volume label, beside the navigation tree the run needed. This
/// file is what makes a BD-J *command* unnecessary: the expensive run happens
/// once, on request, and every later `titles` reads the answer for free.
///
/// It is a CACHE and not a record -- deleting it costs a re-run and nothing
/// else -- which is why it lives under the cache directory rather than beside
/// the rip.
pub(super) fn bdj_cache_path(label: &str) -> Option<PathBuf> {
    Some(bdj_dir()?.join(format!("{}.scan.json", ldb_disc::rip::disc_slug(label))))
}

/// The remembered answer for this disc, if there is one.
///
/// Every failure here is a MISS, not an error: an absent, unreadable or
/// stale-format cache file means "this disc has not been run", which is a
/// perfectly ordinary state and must not stop a title listing.
/// Run the disc's BD-J once, from a command that already has the disc open.
///
/// # Why this exists rather than a second `titles --resolve`
///
/// `rip` reaches the point of needing this with the volume open and the keys
/// settled — everything the scan needs. Telling the person to quit and run
/// another command makes them pay for it a second time: the disc is re-read,
/// the keys re-derived, and the rip restarted. So the same work is done here,
/// through the SAME functions `titles --resolve` uses (`copy_navigation`,
/// `run_bdj`, `remember_bdj_scan`), so there is one implementation and the two
/// routes cannot drift apart.
///
/// The options are [`BdjOptions::default()`], which is clap's own declared
/// defaults — the same values `titles --resolve` gets when the user passes no
/// BD-J flags.
///
/// Returns `Ok(None)` when the run completed but named no title. Every failure
/// is the caller's to report and none of them is fatal: not knowing which title
/// the disc prefers is the state the caller was already in.
pub(super) fn resolve_bdj_now<S: ldb_udf::SectorSource>(
    cli: &Cli,
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    label: &str,
) -> Result<Option<ldb_blues::Scan>, CliError> {
    let into = bdj_dir().ok_or_else(|| CliError::Usage("no cache directory".into()))?;
    let root = into.join(ldb_disc::rip::disc_slug(label));
    copy_navigation(vol, keys, &root)?;
    // Not the command's answer: the caller (rip) prints its own result line.
    run_bdj(cli, &BdjOptions::default(), &root, None, false)?;
    // `run_bdj` writes the scan through `remember_bdj_scan`; reading it back is
    // how this returns it, rather than duplicating the run's own bookkeeping.
    Ok(load_bdj_scan(label))
}

pub(super) fn load_bdj_scan(label: &str) -> Option<ldb_blues::Scan> {
    let path = bdj_cache_path(label)?;
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Every playlist a remembered run saw the disc's own code play, across all of
/// its titles.
///
/// `None` means *no run has ever been made*, which is a different statement from
/// a run that found nothing — `survey_disc_titles_with` distinguishes them, and
/// so must anything else that asks.
///
/// One function because three call sites want this set: the feature picker, the
/// segment map, and the line `rip` prints about which titles the disc plays.
/// Three flat-maps written out three times is three chances for the sets to
/// disagree, and a title list that disagrees with the segment map that produced
/// it is the kind of fault that only shows up on someone else's disc.
pub(super) fn bdj_reachable(
    scan: Option<&ldb_blues::Scan>,
) -> Option<std::collections::BTreeSet<String>> {
    scan.map(|s| {
        s.titles
            .iter()
            .flat_map(|t| t.playlists.iter().cloned())
            .collect()
    })
}

/// The segment map the offline sources imply, and nothing when none of them
/// has anything to say.
///
/// Three sources, and `SegmentMap::from_sources` owns their precedence and
/// deduplication (session-070):
///
/// * the live BD-J RUN sees what the code SELECTS — a handful, but the ground
///   truth, since the disc actually played them;
/// * HDMV NAVIGATION (`MovieObject.bdmv`) names the playlists the disc's own
///   programs start, resolving `move r4075, id; PLAY_PL r4075` through one
///   register — 166 of ALIEN's 167 playlists;
/// * the JAR HARVEST reads playlist ids as integer constants in the bytecode.
///   It is a blind byte scan: 750 of the integers 0–999 occur somewhere in
///   ALIEN's classes, so it is consulted only when navigation names nothing.
pub(super) fn bdj_segment_map(
    scan: Option<&ldb_blues::Scan>,
    label: &str,
) -> ldb_disc::titles::SegmentMap {
    let run = bdj_reachable(scan).unwrap_or_default();
    let mut hdmv: Vec<String> = Vec::new();
    let mut harvested = std::collections::BTreeSet::new();
    if let Some(tree) = bdj_tree(label) {
        let bdmv = tree.join("BDMV");
        // HDMV navigation: an exact, static statement until it names nothing
        // (a BD-J-only disc), which is when the harvest below gets a vote.
        match std::fs::read(bdmv.join("MovieObject.bdmv")) {
            Ok(bytes) => match ldb_disc::mobj::parse(&bytes) {
                Some(mo) => {
                    hdmv = mo.playlist_order();
                    if !hdmv.is_empty() {
                        eprintln!(
                            "[titles] {} playlist(s) named by HDMV navigation",
                            hdmv.len()
                        );
                    }
                }
                None => eprintln!("[titles] MovieObject.bdmv is not a MOBJ file"),
            },
            Err(e) => eprintln!("[titles] MovieObject.bdmv: {e}"),
        }
        let on_disc = ldb_disc::bdj_jar::playlist_numbers(&bdmv.join("PLAYLIST"));
        if !on_disc.is_empty() {
            harvested = ldb_disc::bdj_jar::playlist_names(&bdmv.join("JAR"), &on_disc);
            if !harvested.is_empty() {
                eprintln!(
                    "[titles] {} playlist id(s) harvested from the disc's JAR bytecode{}",
                    harvested.len(),
                    if hdmv.is_empty() {
                        ""
                    } else {
                        " (ignored: HDMV navigation names playlists)"
                    }
                );
            }
        }
    }
    ldb_disc::titles::SegmentMap::from_sources(run, hdmv, harvested)
}

/// The dumped tree for a disc, if `test bdj`/`--resolve` ever wrote one.
///
/// Same layout the scan cache uses -- `<cache>/bdj/<slug>` -- so the JARs sit
/// beside the remembered run. `None` when nothing has been dumped, which is the
/// common live case and simply means the JAR source contributes nothing.
pub(super) fn bdj_tree(label: &str) -> Option<std::path::PathBuf> {
    let tree = bdj_dir()?.join(ldb_disc::rip::disc_slug(label));
    tree.join("BDMV").is_dir().then_some(tree)
}

/// Write a scan down so nothing has to run it again.
///
/// Keyed off the TREE's own directory name, which is the disc slug for both
/// callers: the drive path builds `<cache>/bdj/<slug>`, and `--from` is given a
/// tree that was built that way. Reported and never fatal -- a scan that
/// succeeded and could not be cached is still a scan.
pub(super) fn remember_bdj_scan(root: &std::path::Path, scan: &ldb_blues::Scan) {
    let Some(name) = root.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Some(path) = bdj_cache_path(name) else {
        return;
    };
    // OVERLAY, never overwrite. A `test bdj --title N` probe covers one title;
    // writing its Scan verbatim used to erase a whole 91-title sweep from the
    // cache, so a later `titles` saw only the probed title. Each title the new
    // scan covers replaces that title's row; titles it does not mention are kept
    // from what was there. A full sweep still fully replaces, because it covers
    // every title -- the same reason `titles` merges its own pages per row.
    let merged = match load_bdj_scan(name) {
        Some(mut existing) => {
            for t in &scan.titles {
                existing.titles.retain(|x| x.title != t.title);
                existing.titles.push(t.clone());
            }
            existing.titles.sort_by_key(|t| t.title);
            // The notes and selection total describe THIS run; a stale sweep's
            // notes alongside a one-title probe would read as one measurement.
            existing.notes = scan.notes.clone();
            existing.selections = scan.selections;
            existing
        }
        None => scan.clone(),
    };
    let wrote = std::fs::create_dir_all(path.parent().unwrap_or(&path)).and_then(|()| {
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&merged).unwrap_or_default(),
        )
    });
    match wrote {
        Ok(()) => eprintln!("[bdj]    remembered in {}", path.display()),
        Err(e) => eprintln!(
            "[bdj]    could not remember the run in {}: {e}",
            path.display()
        ),
    }
}

/// The progress line a sweep prints as it walks.
///
/// One function, shared by every caller, so a scan run from `titles` and one
/// run from `test bdj` cannot narrate themselves differently. It says WHERE the
/// sweep is, never what it found: the answer is printed once, at the end, from
/// the merged result, and two listings of the same thing read as two
/// measurements.
pub(super) fn bdj_progress(page: &ldb_blues::Scan, from: i32, total: i32) {
    eprintln!(
        "[bdj]    {} of {total} entries walked, {} title(s) answering so far",
        from + 1,
        page.titles.len()
    );
}

/// Run the disc's own code over an already-dumped tree, with the ordinary
/// budgets.
///
/// The plain path, for `titles --resolve`. `test bdj` exists for the same run
/// with every budget exposed -- that is the difference between the two, and the
/// reason the option-heavy one is filed under testing.
pub(super) fn scan_bdj_tree(root: &std::path::Path) -> Result<ldb_blues::Scan, CliError> {
    eprintln!(
        "[bdj]    starting the disc's own Java from {}",
        root.display()
    );
    let opts = ldb_blues::ScanOptions {
        progress: bdj_progress,
        ..Default::default()
    };
    ldb_blues::scan(root, &opts).map_err(|e| CliError::Failed(e.to_string()))
}

/// Run the disc's own Java over a tree, and report what each title plays.
///
/// Shared by both entry points — `--from <tree>`, which returns before a drive
/// is ever resolved, and the drive case, which copies the tree first. One
/// implementation, so the two cannot answer differently.
pub(super) fn run_bdj(
    cli: &Cli,
    opts: &BdjOptions,
    root: &std::path::Path,
    ctx: Option<Context>,
    result: bool,
) -> Result<u8, CliError> {
    // Taking the options rather than reaching back into `cli.cmd` is what
    // deleted this function's old "unreachable by construction" branch: there
    // is no longer a shape of the arguments that means "called for another
    // command", so there is nothing left to report about one.
    let BdjOptions {
        menu,
        title,
        wait_ms,
        keys,
        gap_ms,
        force_title,
        bdj_ms,
        hdmv_ms,
        boot_ms,
        deadline,
        page_titles,
        no_group,
        log,
        trace,
        menu_title,
        depth,
        step_ms,
        settle_ms,
        nav,
        wake,
        ..
    } = opts;
    let scan = ldb_blues::ScanOptions {
        bdj_ms: *bdj_ms,
        hdmv_ms: *hdmv_ms,
        boot_ms: *boot_ms,
        log_sources: log.clone(),
        trace: *trace,
        timeout: std::time::Duration::from_secs(*deadline),
        driver: None,
        group_by_program: !*no_group,
        titles_per_page: *page_titles,
        // Each page as it arrives. A 91-title sweep runs for tens of minutes,
        // and a command silent for that long is indistinguishable from one that
        // has hung.
        // Progress says WHERE it is, not what it found: the answer is printed
        // once, at the end, from the merged result. Two listings of the same
        // thing read as two measurements.
        progress: bdj_progress,
    };
    eprintln!(
        "[bdj]    starting the disc's own Java from {}",
        root.display()
    );
    let got = if let Some(one) = title {
        ldb_blues::play(
            root,
            &ldb_blues::TitleOptions {
                title: *one,
                wait_ms: *wait_ms,
                keys: keys.clone(),
                gap_ms: *gap_ms,
                force_title: *force_title,
                scan,
            },
        )
    } else if *menu {
        ldb_blues::explore(
            root,
            &ldb_blues::MenuOptions {
                menu: *menu_title,
                depth: *depth,
                step_ms: *step_ms,
                settle_ms: *settle_ms,
                nav: nav.clone(),
                wake: wake.clone(),
                scan,
            },
        )
    } else {
        ldb_blues::scan(root, &scan)
    }
    .map_err(|e| CliError::Failed(e.to_string()))?;

    // Remembered even when this was a one-title probe: a partial answer is
    // still an answer for the titles it covers, and `titles` merges per row.
    remember_bdj_scan(root, &got);
    for n in &got.notes {
        eprintln!("[bdj]    {n}");
    }
    for t in &got.titles {
        eprintln!("  title {:<6} {}", t.title, t.playlists.join(" "));
    }
    eprintln!(
        "[bdj]    {} selection(s) over {} title(s)",
        got.selections,
        got.titles.len()
    );
    let doc = serde_json::json!({ "schema": "ldb-disc/bdj/1", "scan": got });
    match ctx {
        Some(c) if result => c.emit(cli.json, doc),
        None if cli.json && result => ldb_cli::emit_result(&doc),
        _ => {}
    }
    Ok(if got.titles.is_empty() {
        exit::NEGATIVE
    } else {
        exit::OK
    })
}
