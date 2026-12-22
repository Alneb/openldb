//! `openldb rip`: the Blu-ray and DVD rip paths, moved out of `run()`'s match.
//!
//! A child module of the CLI crate, so it uses the crate's private helpers
//! directly; the decisions themselves live in `ldb_disc::rip`.

use super::*;
use std::path::Path;

/// `openldb rip`: choose titles, decrypt, and mux each to a playable file.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rip(
    cli: &Cli,
    ctx: &Context,
    gated: &mut Gated<'_>,
    title: &[usize],
    out: &PathBuf,
    min_length: &u64,
    keep_streams: &bool,
    no_mux: &bool,
    no_key_record: &bool,
    k: &KeyArgs,
) -> Result<u8, CliError> {
    let (mut vol, keys, family) =
        open_disc_content(cli, gated, false, k)?;
    if ldb_disc::dvd::is_dvd_video(&mut vol) {
        // CSS is already handled: `open_volume` authenticated and the
        // sector source descrambles, so the DVD path needs no keys of
        // its own and none of the AACS machinery above applies to it.
        return rip_dvd(cli, ctx, &mut vol, title, out, *min_length, *no_mux, family);
    }
    describe_keys("rip", &keys);
    // Before a single content byte: is the drive giving us the disc?
    require_content_trust(&cli.key_context(), &mut vol, &keys)?;

    // -- which ladder this disc needs -------------------------------
    //
    // REPORTED, never a precondition. An earlier version of this
    // refused an AACS 2.0 disc before trying anything, and that was
    // wrong: the question a rip has to answer is "does a key I hold
    // open this disc", and only the bytes can answer it. A disc whose
    // header says 2.0 and whose content a key in the keystore
    // decrypts is a disc that RIPS -- and a gate in front of the
    // attempt would have called it impossible without looking.
    //
    // So the generation is here to EXPLAIN a failure, and it is used
    // where `why` is built below: the one place that already knows
    // whether decryption actually worked.
    // Computed, and PRINTED ONLY IF IT MATTERS. It is an explanation
    // for a failure, and a failure that has not happened needs none:
    // announcing "AACS 2.0, whose ladder this project does not
    // implement" to someone whose key is about to work is three lines
    // of alarm about a non-event. `-v` still shows it, and so does the
    // `why` of any segment that really did stay ciphertext.
    let generation = ldb_disc::aacs_generation(&mut vol);
    if cli.verbose {
        eprintln!("[rip]    {}", generation.describe());
    }

    // -- BD+, which fails in the OPPOSITE way -----------------------
    //
    // An AACS-2.0 disc produces obvious ciphertext. A BD+ disc
    // produces something that decrypts perfectly, muxes without a
    // complaint, opens in a player, and is CORRUPT -- because the
    // disc's own content code was supposed to run and patch the
    // stream. No stage fails, so nothing would say so.
    //
    // The conversion table is the repair, and this project can APPLY one
    // when it exists: libbdplus caches conversion tables under a filename
    // that begins with the first 16 bytes of the disc's AACS media key --
    // which the key ladder above just computed -- so "is there a table for
    // this disc" is one directory scan, and a hit is for THIS disc by
    // construction. Found: the rip proceeds and every extracted clip is
    // patched in place. Not found: the refusal stands, and now names the
    // exact thing missing rather than the whole subsystem.
    let protections = ldb_disc::survey_protections(&mut vol);
    let bdplus_table: Option<ldb_bdplus::segment::ConvTable> = if protections.bdplus.present {
        let what = protections
            .bdplus
            .generation
            .clone()
            .unwrap_or_else(|| "generation unknown".into());
        eprintln!("[rip]    BD+ IS PRESENT -- {what}");
        // The media key, as bytes: the table's filename IS these bytes.
        let media_key: Option<[u8; 16]> = keys
            .stored
            .as_ref()
            .and_then(|r| r.media_key.as_ref())
            .and_then(|hex| ldb_keystore::unhex(hex).ok())
            .and_then(|k| <[u8; 16]>::try_from(k.as_slice()).ok());
        let looked = match &media_key {
            Some(mk) => match ldb_bdplus::convtab::load_cached(mk) {
                Ok(table) => Some(Ok(table)),
                // A table the loader DROPPED (broken entries, wrong size) is
                // a fact worth reporting in the refusal, not a bare "no".
                Err(why) => Some(Err(why)),
            },
            None => None,
        };
        match looked {
            Some(Ok(table)) => {
                eprintln!(
                    "[rip]    BD+ conversion table found for this disc's media \
key -- clips will be patched after extraction"
                );
                Some(table)
            }
            looked => {
                let why = match looked {
                    Some(Err(why)) => format!("  {why}\n"),
                    None if media_key.is_none() => "  no media key was derived \
for this disc, so no conversion table can be looked up\n"
                        .to_string(),
                    _ => String::new(),
                };
                if !cli.yes {
                    return Err(CliError::Failed(format!(
                        "this disc carries BD+, and openldb has no conversion \
table for it.\n{why}         AACS decryption will be CORRECT and the output will still \
be CORRUPT: the disc's own program was supposed to patch the stream, and nothing in the \
pipeline fails when it does not run. Pass --yes to rip anyway, knowing what the file is."
                    )));
                }
                eprintln!("[rip]    --yes: output will be CORRUPT where BD+ should patch");
                None
            }
        }
    } else {
        None
    };

    std::fs::create_dir_all(out)
        .map_err(|e| CliError::Failed(format!("{}: {e}", out.display())))?;

    // The SAME selection `titles` prints, so a number a person read
    // there is the number they can rip. Anything else would be a second
    // rule that agrees with the first only by accident.
    //
    // ANNOUNCED, because it is slow and silent: this reads every
    // playlist and every clip-info file off optical media, which on a
    // 167-playlist disc is tens of seconds before the first byte of
    // content is touched. A command that says nothing for that long is
    // indistinguishable from one that has hung -- which is exactly how
    // it was reported.
    eprintln!("[rip]    reading playlists and clip info (slow on optical)");
    let mut bdmv_notes = Vec::new();
    let (playlists, clips) = ldb_disc::read_bdmv(&mut vol, &mut bdmv_notes);
    for n in &bdmv_notes {
        eprintln!("[rip]    {n}");
    }
    eprintln!(
        "[rip]    {} playlist(s), {} clip(s)",
        playlists.len(),
        clips.len()
    );

    // The disc's own recorded choices, read BEFORE the selection --
    // they are one of its four conditions. Loading the scan afterwards
    // (which is what this did) meant `rip` printed what the disc plays
    // and then selected as if it did not know.
    let disc_name = vol.info.volume_identifier.clone();
    let mut scan = load_bdj_scan(&disc_name);
    let mut map = bdj_segment_map(scan.as_ref(), &disc_name);
    eprintln!("[rip]    deciding with {}", map.explain());
    let mut selection = ldb_disc::titles::select(&playlists, &clips, &map);
    // The SAME filter `titles` applies, so the numbers agree.
    let mut hidden = apply_min_length(&mut selection, *min_length);
    if hidden > 0 {
        eprintln!(
            "[rip]    {hidden} title(s) under {min_length}s hidden (--min-length 0 \
             shows them)"
        );
    }

    // -- what the disc's own code plays, if anyone has ever run it ---
    //
    // Read from the cache `titles --resolve` writes. It is
    // INFORMATIONAL and never reorders the selection: a title's number
    // has to mean the same thing here as in `titles`, or a number
    // someone read there rips something else. So this says which of
    // those numbers the disc actually plays, and leaves the choosing
    // to the person.
    if let Some(played) = bdj_reachable(scan.as_ref()) {
        let mut reachable: Vec<String> = Vec::new();
        for (n, t) in selection.titles.iter().enumerate() {
            if let ldb_disc::titles::Source::Playlist(name) = &t.source {
                if played.contains(name) {
                    reachable.push(format!("{n} ({name})"));
                }
            }
        }
        if reachable.is_empty() {
            eprintln!(
                "[rip]    remembered BD-J run: none of its {} playlist(s) is rippable",
                played.len()
            );
        } else {
            eprintln!(
                "[rip]    the disc's own code plays {} of these titles: {}",
                reachable.len(),
                reachable.join(", ")
            );
        }
    } else if title.is_empty()
        // The survey at the top of this function already read the BDMV
        // structures; surveying AGAIN here would re-read them off optical
        // media to answer a question the first pass answered.
        && !protections.bdj.bdjo.is_empty()
    {
        // ONLY when no `-t` was given. This exists to help someone
        // CHOOSE a title; a caller who already named one has nothing to
        // resolve, and telling them their disc's navigation is
        // unknowable answers a question they did not ask. Asked
        // directly, of the old unconditional line: *"wtf is this"*.
        //
        // And now it OFFERS instead of instructing. The old text ended
        // with "`titles --resolve` runs it once" -- telling a person to
        // go and run a second command, at the one moment the tool has
        // everything it needs to run it itself: the volume is open, the
        // keys are settled, and the answer is about to be needed.
        //
        // Asked earlier in the project: *"why isn't --resolve
        // automatic"*. The answer stands and is why this is a QUESTION
        // and not a default -- resolving copies the navigation tree off
        // the disc and then EXECUTES THE DISC'S OWN JAVA in a JVM, which
        // is a real escalation and not something to slip in silently.
        // What was wrong was making the person pay for that consent by
        // restarting their command.
        //
        // `ask` treats silence as NO, so a pipeline or a script is
        // unchanged; `--yes` is how a non-interactive caller authorises
        // it deliberately.
        eprintln!("[rip]    BD-J disc, no remembered run -- played title unknown");
        let consented = ldb_cli::ask(
            "run the disc's own BD-J now to find out? it executes the disc's Java \
             in a sandboxed JVM, and the answer is remembered for later commands",
            cli.yes,
        );
        if consented {
            match resolve_bdj_now(cli, &mut vol, &keys, &disc_name) {
                Ok(Some(got)) => {
                    // USE the answer in THIS invocation. The JVM run has
                    // just dumped the navigation tree and written the scan
                    // cache; rebuilding the map here also lets the JAR
                    // harvest see the tree for the first time. Leaving the
                    // old `selection` in place made `rip` choose from the
                    // pre-run list while `titles --resolve` re-surveyed,
                    // so the two disagreed on a first-run disc.
                    scan = Some(got);
                    map = bdj_segment_map(scan.as_ref(), &disc_name);
                    selection = ldb_disc::titles::select(&playlists, &clips, &map);
                    hidden = apply_min_length(&mut selection, *min_length);
                    eprintln!(
                        "[rip]    selection rebuilt with the run: {} title(s), \
                         deciding with {}",
                        selection.titles.len(),
                        map.explain()
                    );
                    if hidden > 0 {
                        eprintln!(
                            "[rip]    {hidden} title(s) under {min_length}s hidden \
                             (--min-length 0 shows them)"
                        );
                    }
                    let sc = scan.as_ref().expect("just stored");
                    let played: std::collections::BTreeSet<&String> =
                        sc.titles.iter().flat_map(|t| t.playlists.iter()).collect();
                    let reachable: Vec<String> = selection
                        .titles
                        .iter()
                        .enumerate()
                        .filter_map(|(n, t)| match &t.source {
                            ldb_disc::titles::Source::Playlist(name) if played.contains(name) => {
                                Some(format!("{n} ({name})"))
                            }
                            _ => None,
                        })
                        .collect();
                    eprintln!(
                        "[rip]    BD-J run saw {}/{} titles; of these it plays: {}",
                        sc.titles.len(),
                        sc.notes
                            .iter()
                            .find_map(|n| n
                                .split_once("declares ")
                                .and_then(|(_, r)| r.split_once(' '))
                                .and_then(|(n, _)| n.parse::<usize>().ok()))
                            .unwrap_or(sc.titles.len()),
                        if reachable.is_empty() {
                            "none".to_string()
                        } else {
                            reachable.join(", ")
                        }
                    );
                }
                Ok(None) => eprintln!("[rip]    the run finished without naming a title"),
                // Never fatal: not knowing which title the disc prefers
                // is the state we were already in, and a failed scan
                // must not cost someone their rip.
                Err(e) => eprintln!(
                    "[rip]    the BD-J run did not answer ({e}); \
                                     choosing by length as before"
                ),
            }
        } else {
            eprintln!("[rip]    not run. `titles --resolve` does the same thing later, once.");
        }
    }

    // -- WHICH titles ------------------------------------------------
    //
    // With no `-t`, ask. The old behaviour was to rip everything, which
    // on a disc like this one means tens of gigabytes chosen by nobody;
    // and the only way to find out what the numbers meant was to guess
    // one and be told off. The rows carry the SAME numbers the listing
    // above prints, and `ldb_cli::choose` falls back to the old
    // all-titles behaviour whenever there is no terminal to ask (a
    // pipeline, a script, `--yes`), so nothing automated changes.
    // Which clips are already covered by a longer, multi-segment title.
    let part_of: std::collections::BTreeMap<String, usize> = selection
        .titles
        .iter()
        .enumerate()
        .filter(|(_, t)| matches!(t.source, ldb_disc::titles::Source::Playlist(_)))
        .flat_map(|(n, t)| {
            let plan = ldb_disc::rip::plan(t, &playlists);
            // One-clip playlists are not "made of" that clip in any
            // sense worth reporting -- they ARE it.
            let clips = ldb_disc::rip::distinct_clips(&plan);
            let many = clips.len() > 1;
            clips
                .into_iter()
                .filter(move |_| many)
                .map(move |c| (format!("{c}.m2ts"), n))
        })
        .collect();
    let rows: Vec<ldb_cli::Choice> = selection
        .titles
        .iter()
        .enumerate()
        .map(|(i, t)| {
            // Through the RIPPER'S OWN plan, so every row resolves --
            // playlist-backed and clip-backed alike. Looking titles up
            // by playlist name left every `.m2ts` row as a line of
            // dashes, which was half the table.
            let plan = ldb_disc::rip::plan(t, &playlists);
            let distinct = ldb_disc::rip::distinct_clips(&plan);
            let bytes = ldb_disc::rip::title_bytes(&mut vol, &distinct);
            // The DECLARED streams, not `tracks::offer`'s output.
            //
            // `offer` is the ripper's track plan: it adds the decodable
            // core of every lossless audio stream, and emits each PGS
            // subtitle TWICE (as muxed, and forced-captions-only). That
            // is right for muxing and wrong for a listing -- ALIEN's
            // clips declare 16 audio and 31 subtitles, and the table
            // read "19" and "62". Reported by the user as "the aud and
            // sub numbers are wrong i think"; independently confirmed
            // against the raw .clpi, where 62 is exactly 2x31.
            let declared = ldb_disc::rip::declared_streams(t, &playlists, &clips);
            let count =
                |k: ldb_disc::mpls::StreamKind| declared.iter().filter(|x| x.kind == k).count();
            ldb_cli::Choice {
                number: i,
                name: t.source.name().to_string(),
                duration: t.duration.to_string(),
                note: match part_of.get(t.source.name()) {
                    // Observed by the user: *"these files i think are
                    // just part of the normal movies, not new content"*.
                    // They are -- ALIEN's feature is 31 segments, and
                    // each segment also has a one-item wrapper playlist,
                    // which MakeMKV's demote rule turns into a title of
                    // its own. Saying so beats dropping them: a segment
                    // IS sometimes what a person wants.
                    Some(n) => format!("segment of #{n}"),
                    None => t.tag().to_string(),
                },
                size: if bytes > 0 {
                    ldb_mmc::human(bytes)
                } else {
                    String::new()
                },
                segments: distinct.len(),
                // Height alone: "MpegH 3840x2160" is three columns of
                // information nobody chooses a title on, and "2160p" is
                // the one word that distinguishes the versions.
                video: declared
                    .iter()
                    .find(|x| x.kind == ldb_disc::mpls::StreamKind::Video)
                    .map(|v| match v.resolution.split_once('x') {
                        Some((_, h)) => format!("{h}p"),
                        None => v.resolution.clone(),
                    })
                    .unwrap_or_default(),
                // Counts, not language lists. `eng,spa,+14 (62)` was the
                // noisiest thing in the table and said less than "62".
                // `-v` prints the languages.
                audio: match count(ldb_disc::mpls::StreamKind::Audio) {
                    0 => String::new(),
                    n => n.to_string(),
                },
                subs: match count(ldb_disc::mpls::StreamKind::Subtitle) {
                    0 => String::new(),
                    n => n.to_string(),
                },
            }
        })
        .collect();
    let wanted: Vec<usize> = match ldb_cli::choose::choose(
        &rows,
        title,
        ldb_cli::Fallback {
            titles: (0..selection.titles.len()).collect(),
            because: format!(
                "no title given -- ripping all {} of them",
                selection.titles.len()
            ),
        },
        cli.yes,
    )
    .map_err(CliError::Usage)?
    {
        ldb_cli::Chosen::Titles(t) => t,
        ldb_cli::Chosen::Cancelled => {
            eprintln!("[rip]    cancelled -- nothing was written");
            return Ok(exit::OK);
        }
    };
    let mux_ok = !no_mux && ldb_disc::rip::muxer_available();
    // WHERE, always. `--out` defaults to the current directory, and a
    // command that writes ten gigabytes without naming the folder it
    // is writing them into is a command nobody should run twice.
    // Canonicalised so it is an absolute path rather than ".".
    let where_to = std::fs::canonicalize(out).unwrap_or_else(|_| out.clone());
    eprintln!(
        "[rip]    {} title(s) -> {}, muxer {}",
        wanted.len(),
        where_to.display(),
        if mux_ok {
            "ffmpeg"
        } else if *no_mux {
            "off (--no-mux)"
        } else {
            "not found -- install ffmpeg, or point OPENLDB_FFMPEG at one"
        }
    );

    // -- room to land, asked BEFORE a byte is read ------------------
    //
    // Every clip's size is in the filesystem, so the total is knowable
    // now, while the answer can still change what happens. A rip that
    // discovers this after reading a gigabyte has wasted the read AND
    // left a truncated file behind.
    //
    // The estimate DOUBLES the streams' size when a mux will run,
    // because the .m2ts and the .mkv coexist until the mux finishes.
    // Distinct clips only: a title that plays one clip 400 times still
    // writes it once.
    let mut needed = 0u64;
    let mut counted: Vec<String> = Vec::new();
    for n in &wanted {
        for (clip, _, _) in ldb_disc::rip::plan(&selection.titles[*n], &playlists) {
            if counted.contains(&clip) {
                continue;
            }
            counted.push(clip.clone());
            needed += vol
                .resolve(&format!("/BDMV/STREAM/{clip}.m2ts"))
                .map(|e| e.information_length)
                .unwrap_or(0);
        }
    }
    // Doubled ONLY when the clips will be written before the mux.
    //
    // The streaming path feeds the muxer directly and never writes them,
    // so it needs the output alone. Leaving the doubling unconditional
    // made the check refuse rips that would have fitted easily -- and
    // worse, refuse them BEFORE the streaming path could run, so the
    // whole feature was unreachable on exactly the discs it was built
    // for. Reported by the user against a 113.7 GiB estimate on 99.8 GiB
    // free, for a title that streams in about 57.
    //
    // BD+ takes the file path too (the conversion table patches a written
    // clip in place), so a BD+ rip also writes the .m2ts beside the .mkv
    // and also needs the doubling -- estimating it at 1x is exactly the
    // disk-full incident `ensure_room` exists to prevent.
    let streaming = mux_ok && !*keep_streams && bdplus_table.is_none();
    let needed = if mux_ok && !streaming {
        needed * 2
    } else {
        needed
    };
    ensure_room(
        out,
        needed,
        if streaming {
            " -- the streams are fed to the muxer directly and never written, so this \
             is the output alone"
        } else if mux_ok && bdplus_table.is_some() {
            ", doubled because the BD+ conversion table patches a written clip, so \
             the .m2ts and the .mkv coexist until the mux ends"
        } else if mux_ok {
            ", doubled because --keep-streams means the .m2ts and the .mkv coexist \
             until the mux ends"
        } else {
            ""
        },
    )?;

    let mut done: Vec<ldb_disc::rip::Ripped> = Vec::new();
    'title: for n in wanted {
        let t = &selection.titles[n];
        let plan = ldb_disc::rip::plan(t, &playlists);

        // -- the streaming path: no intermediate files at all -------
        //
        // Chosen when a mux is wanted and the streams are not, which is
        // the ordinary case, because it needs the size of the OUTPUT
        // rather than twice the size of the title. The file path stays
        // for `--keep-streams` (the streams are the point) and for
        // `--no-mux` (there is nothing to stream into), and it is the
        // only one with a mkvmerge fallback and a partial result after
        // a failure.
        //
        // BD+ takes the file path too: the conversion table patches a
        // written clip in place, and the streamed path has no file to
        // patch — the patches would have to interleave with the muxer's
        // stdin feed, which is a second machinery for the same bytes.
        if mux_ok && !*keep_streams && bdplus_table.is_none() {
            let output = out.join(ldb_disc::rip::output_name(&disc_name, n, "mkv"));
            let meta = write_chapter_metadata(t, &playlists, out);
            let declared = ldb_disc::rip::declared_streams(t, &playlists, &clips);
            let offered = ldb_disc::tracks::offer(declared);
            let streamed = rip_title_streamed(
                &mut vol,
                &keys,
                &plan,
                &clips,
                &offered,
                &output,
                meta.as_deref(),
                t.seconds,
                family,
                cli.verbose,
            );
            drop_meta(&meta);
            match streamed {
                Ok((bytes, out_tracks, notes)) => {
                    for note in &notes {
                        eprintln!("[rip]    {note}");
                    }
                    print_track_plan(&out_tracks);
                    eprintln!("[rip]    title {n} -> {}  (streamed)", output.display());
                    done.push(ldb_disc::rip::Ripped {
                        index: n,
                        source: t.source.name().to_string(),
                        output: output.clone(),
                        // Empty by construction: a streamed title has no
                        // intermediate files, and inventing Segment rows
                        // for files that never existed would be a record
                        // of something that did not happen.
                        segments: Vec::new(),
                        checks: Vec::new(),
                        chapters: t.chapters,
                        seconds: t.seconds,
                        bytes,
                        muxed: true,
                        why: "streamed straight into the muxer -- no intermediate \
                              files, so peak disk was the .mkv alone"
                            .into(),
                    });
                    continue;
                }
                // NEVER fatal for the whole command: the file path can
                // still do it, and a person who asked for three titles
                // should not lose the other two to one refusal.
                Err(e) => eprintln!("[rip]    streaming refused ({e}) -- writing clips first"),
            }
        }

        let mut segments = Vec::new();
        let mut bytes = 0u64;
        // A clip is written ONCE however many times the title plays it:
        // 00021.mpls names two clips four hundred and one times, and
        // adding each segment's size gave 105 GB for a 2-minute title.
        let mut written: std::collections::BTreeMap<String, ldb_disc::extract::Payload> =
            std::collections::BTreeMap::new();
        // Same whole-title measurement as the streaming path, for the
        // same reason: the bar reports the title, not the segment.
        let distinct = ldb_disc::rip::distinct_clips(&plan);
        let distinct_clips = distinct.len();
        let title_total = ldb_disc::rip::title_bytes(&mut vol, &distinct);
        // -- the disc's own stream table, and the offered tracks ------------
        //
        // Computed BEFORE the first clip is written, because the gates below
        // -- dual-layer Dolby Vision, ciphertext -- read it, and both of them
        // can end the rip after ONE clip.
        let declared = ldb_disc::rip::declared_streams(t, &playlists, &clips);
        let offered = ldb_disc::tracks::offer(declared);
        let output = out.join(ldb_disc::rip::output_name(&disc_name, n, "mkv"));
        let meta = write_chapter_metadata(t, &playlists, out);
        for (clip, in_time, out_time) in &plan {
            // The clip name comes from the disc's own playlist, so it is
            // disc-controlled input on its way to a path -- the same
            // class as the volume label and the playlist file name.
            // Refused rather than rewritten, for the same reason as
            // `extract::stays_inside`: the name is also used to READ
            // `/BDMV/STREAM/<clip>.m2ts` off the disc, so rewriting it
            // would make the two halves disagree and look for a file
            // that is not there.
            if !ldb_disc::extract::stays_inside(&format!("{clip}.m2ts")) {
                // The chapter file is already on disk; a refusal does not
                // get to leave it behind either.
                drop_meta(&meta);
                return Err(CliError::Failed(format!(
                    "the disc names a clip {clip:?}, which is not a file name this \
                     tool will write -- refused rather than rewritten, because the \
                     same name is used to read it back off the disc"
                )));
            }
            let path = format!("/BDMV/STREAM/{clip}.m2ts");
            let file = out.join(format!("{clip}.m2ts"));
            let payload = match written.get(clip) {
                Some(p) => p.clone(),
                None => {
                    let (total, extents) = size_and_place(&mut vol, &path);
                    let mut bar =
                        ldb_disc::rip::Bar::reading(format!("{clip}.m2ts"), total, family)
                            .over(extents)
                            .within(ldb_disc::rip::Whole {
                                done_before: bytes,
                                total: title_total,
                                index: written.len() + 1,
                                count: distinct_clips,
                            });
                    let got =
                        ldb_disc::extract::file(&mut vol, &path, &file, &keys, |d, _| bar.set(d))
                            .map_err(CliError::Failed)?;
                    bar.finish();
                    // Restated as a line, because the bar is erased and
                    // only exists on a terminal: the throughput of a rip
                    // is exactly what someone reads out of a log later.
                    eprintln!(
                        "[rip]    {clip}.m2ts  {}  {}",
                        ldb_mmc::human(got.bytes),
                        bar.rate(got.bytes)
                    );
                    // The BD+ repair: the conversion table keyed by this
                    // clip's m2ts number, applied in place while the clip
                    // is on disk and before anything muxes it. A clip the
                    // table says nothing about needs no patches (the
                    // reference plays it unpatched too); a patch that
                    // cannot be WRITTEN — past the clip's end — is a
                    // table/clip disagreement, fatal rather than silent.
                    if let Some(table) = &bdplus_table {
                        match clip.parse::<u32>() {
                            Ok(m2ts) => match table.patch_file(&file, m2ts) {
                                Ok(count) => {
                                    if count > 0 {
                                        eprintln!(
                                            "[rip]    {clip}.m2ts  BD+ conversion \
table: {count} patch(es) applied"
                                        );
                                    }
                                }
                                Err(e) if e.starts_with("no conversion table") => {
                                    eprintln!(
                                        "[rip]    {clip}.m2ts  no BD+ patches \
listed for this clip; written unpatched"
                                    )
                                }
                                Err(e) => {
                                    return Err(CliError::Failed(format!(
                                        "BD+ conversion table: {e}"
                                    )))
                                }
                            },
                            // A clip name that is not a number cannot name
                            // a conversion table; nothing to look up.
                            Err(_) => eprintln!(
                                "[rip]    {clip}.m2ts  clip name is not an m2ts \
number; no BD+ table lookup"
                            ),
                        }
                    }
                    bytes += got.bytes;
                    written.insert(clip.clone(), got.payload.clone());
                    got.payload
                }
            };
            let got = ldb_disc::extract::Extracted {
                source: path.clone(),
                target: file.display().to_string(),
                bytes: 0,
                declared: 0,
                payload,
            };
            let whole = clips
                .get(clip)
                .map(|c| {
                    *out_time == 0
                        || (c.seconds()
                            - (f64::from(out_time.saturating_sub(*in_time))
                                / ldb_disc::mpls::TIME_HZ as f64))
                            .abs()
                            < 1.0
                })
                .unwrap_or(true);
            segments.push(ldb_disc::rip::Segment {
                clip: clip.clone(),
                file,
                in_time: *in_time,
                out_time: *out_time,
                whole,
                one_clock: clips.get(clip).is_some_and(ldb_disc::retime::one_clock),
                payload: got.payload,
            });

            // -- the gates that can end this rip after ONE clip ------------
            //
            // Both questions are answerable from the first clip's bytes
            // alone, and both used to be answered only after every clip was
            // written -- a 401-segment title burned its whole rip to learn
            // what its first megabytes already knew, and left the raw
            // streams behind as consolation. Now the refusal comes when the
            // answer is still cheap. Both gates are about the MUXED product,
            // so they fire only when a mux is actually wanted: `--no-mux`
            // and `--keep-streams` ask for the raw streams, and those are
            // what the disc muxed -- correct either way.
            if mux_ok && segments.len() == 1 {
                // Dual-layer Dolby Vision: two HEVC video tracks where a
                // later one carries the enhancement layer. See
                // `rip::dolby_vision_dual_layer` for what MakeMKV does with
                // the case and why this port refuses rather than merging.
                let dv = match ldb_disc::rip::dolby_vision_verdict(&segments[0].file, &offered) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[rip]    dolby-vision check skipped ({e})");
                        None
                    }
                };
                // The ciphertext question the final mux decision would have
                // asked of the WHOLE title: the first segment's payload
                // already answers it, because a key that does not open one
                // clip does not open the next.
                let cipher = segments[0].payload.is_encrypted();
                let why = dv.or_else(|| cipher.then(|| ciphertext_sentence(&generation)));
                if let Some(why) = why {
                    // The bytes' own verdict, for the record, before they go.
                    let mut checks = Vec::new();
                    for s in &segments {
                        if let Ok(c) = ldb_disc::verify::check_file(&s.file) {
                            checks.push(ldb_disc::rip::SegmentCheck {
                                clip: s.clip.clone(),
                                file: s.file.display().to_string(),
                                check: c,
                            });
                        }
                    }
                    // `--keep-streams` asked for the raw streams, and the raw
                    // streams are fine: what cannot be built is the merged
                    // MKV. So only an ordinary rip deletes what it wrote.
                    if !*keep_streams {
                        ldb_disc::rip::discard_intermediates(&segments, &output);
                    }
                    drop_meta(&meta);
                    let mut why = why;
                    if *keep_streams {
                        why.push_str(" -- the decrypted streams are kept, as --keep-streams asked");
                    }
                    let r = ldb_disc::rip::Ripped {
                        index: n,
                        source: t.source.name().to_string(),
                        // The one clip that was written is gone; the record
                        // still names it, because it is what the rip got as
                        // far as before it was refused.
                        output: segments[0].file.clone(),
                        chapters: t.chapters,
                        seconds: t.seconds,
                        segments,
                        bytes,
                        muxed: false,
                        why,
                        checks,
                    };
                    eprintln!(
                        "  {n:>3}  {:<14} {:>9}  {:>10}  {}",
                        r.source,
                        t.duration,
                        ldb_mmc::human(r.bytes),
                        r.why
                    );
                    done.push(r);
                    continue 'title;
                }
            }
        }

        // -- the disc's own stream table, joined to the container --
        //
        // Probed from the FIRST segment: every segment of one title
        // carries the same selection (that is what makes it one title),
        // and probing each of 401 segments to learn the same answer is
        // pure cost.
        let plaintext = !ldb_disc::rip::any_ciphertext(&segments);
        let (out_tracks, track_notes) = match segments.first() {
            // Probing ciphertext asks ffprobe to find streams in noise:
            // it fails, and the failure is reported as if the prober
            // were the problem. The real reason is one line above.
            Some(first) if mux_ok && plaintext => match ldb_disc::rip::probe_streams(&first.file) {
                Ok(probed) => ldb_disc::rip::plan_tracks(&offered, &probed),
                Err(e) => (
                    Vec::new(),
                    vec![format!(
                        "{e} -- the tracks go in unlabelled, which loses their \
                             languages and names but not a byte of their samples"
                    )],
                ),
            },
            _ => (Vec::new(), Vec::new()),
        };
        for n in &track_notes {
            eprintln!("[rip]    {n}");
        }
        print_track_plan(&out_tracks);

        let cipher = ldb_disc::rip::any_ciphertext(&segments);
        // -- the detector, on the bytes as written -----------------------------
        //
        // The payload labels above are the decrypt path's own claim. This is
        // the independent check: the written file is judged by its bytes
        // (framing, CPI flags, PES structure), so a rip that wrote ciphertext
        // while believing otherwise is caught here, not by a player.
        let mut checks = Vec::new();
        for s in &segments {
            match ldb_disc::verify::check_file(&s.file) {
                Ok(c) => {
                    let verdict = match c.verdict {
                        ldb_disc::verify::Verdict::Decrypted => "decrypted",
                        ldb_disc::verify::Verdict::Scrambled => "SCRAMBLED",
                        ldb_disc::verify::Verdict::Unclear => "unclear",
                    };
                    eprintln!("[rip]    {:<12} {verdict} -- {}", s.clip, c.why);
                    checks.push(ldb_disc::rip::SegmentCheck {
                        clip: s.clip.clone(),
                        file: s.file.display().to_string(),
                        check: c,
                    });
                }
                Err(e) => {
                    eprintln!(
                        "[rip]    {}: the check could not read the file: {e}",
                        s.clip
                    )
                }
            }
        }

        // Set when only the parts could be written: the joined file the record
        // would otherwise name does not exist.
        let mut first_part: Option<PathBuf> = None;
        let (muxed, why) = if cipher {
            (false, ciphertext_sentence(&generation))
        } else if !mux_ok {
            (
                false,
                "no muxer; the decrypted streams are written and playable".into(),
            )
        } else {
            match ldb_disc::rip::mux(&segments, meta.as_deref(), &output, t.seconds, &out_tracks) {
                Ok(said) => (true, said),
                // ffmpeg refused. Before giving up on a whole title,
                // try the OTHER muxer: mkvmerge has its own transport
                // stream demuxer and rebuilds timestamps, so it writes
                // files ffmpeg will not copy. It is second and not
                // first because it normalises -- see rip.rs's header
                // for the slice-level comparison -- but a slightly
                // normalised file beats no file by a wide margin.
                Err(e) if ldb_disc::rip::alt_muxer_available() => {
                    eprintln!("[rip]    ffmpeg refused ({e}); trying mkvmerge");
                    match ldb_disc::rip::mux_alt(&segments, meta.as_deref(), &output, &out_tracks) {
                        Ok(said) => (true, format!("ffmpeg refused ({e}); {said}")),
                        Err(alt) => (false, format!("ffmpeg: {e}; mkvmerge: {alt}")),
                    }
                }
                // The join refused and there is no second muxer. Every
                // clip still muxes alone, so produce the parts rather
                // than leaving raw .m2ts and a complaint.
                Err(e) if segments.len() > 1 => {
                    let (parts, part_err) =
                        ldb_disc::rip::mux_parts(&segments, &output, t.seconds, &out_tracks);
                    if parts.is_empty() {
                        (false, format!("{e}; and no part muxed either"))
                    } else {
                        first_part = parts.first().cloned();
                        let names: Vec<String> = parts
                            .iter()
                            .filter_map(|p| p.file_name().map(|f| f.to_string_lossy().to_string()))
                            .collect();
                        (
                            true,
                            format!(
                                "joined output refused ({e}) -- wrote {} part(s): {}{}",
                                parts.len(),
                                names.join(", "),
                                part_err.map(|x| format!("; {x}")).unwrap_or_default()
                            ),
                        )
                    }
                }
                Err(e) => (false, e),
            }
        };
        let r = ldb_disc::rip::Ripped {
            index: n,
            source: t.source.name().to_string(),
            // An unmuxed title points at its first clip; a title with no
            // segments at all (an empty plan) has nothing but the name.
            output: match segments.first() {
                Some(first) if !muxed => first.file.clone(),
                _ => first_part.unwrap_or_else(|| output.clone()),
            },
            chapters: t.chapters,
            seconds: t.seconds,
            segments,
            bytes,
            muxed,
            why,
            checks,
        };
        eprintln!(
            "  {n:>3}  {:<14} {:>9}  {:>10}  {}",
            r.source,
            t.duration,
            ldb_mmc::human(r.bytes),
            if r.muxed {
                r.output.display().to_string()
            } else {
                r.why.clone()
            }
        );
        // A mux that was WANTED owns the intermediates either way: success
        // removes them because the .mkv stands, and failure removes them
        // because leaving gigabytes of raw streams beside an error is a
        // cleanup problem handed to the user. `--keep-streams` keeps them in
        // every case, and so does a rip that never attempted a mux
        // (--no-mux, or no muxer installed) -- there the decrypted streams
        // ARE the product, and the report says so.
        if mux_ok && !keep_streams {
            ldb_disc::rip::discard_intermediates(&r.segments, &output);
        }
        drop_meta(&meta);
        done.push(r);
    }
    // The record that outlives the terminal: what disc this was, how it
    // was opened, and what came out. Written on EVERY rip.
    let report = ldb_disc::rip::Report {
        disc: disc_name.clone(),
        facts: rip_facts(&mut vol, &keys, !*no_key_record),
        titles: done.clone(),
    };
    let note = out.join(ldb_disc::rip::output_name(&disc_name, 0, "txt").replace("_t00.", "."));
    match std::fs::write(&note, report.render()) {
        Ok(()) => eprintln!("[rip]    {}", note.display()),
        Err(e) => eprintln!("[rip]    could not write {}: {e}", note.display()),
    }
    // What counts as a FAILED title, which is not the same as an
    // unmuxed one.
    //
    // This counted `!muxed`, so `--no-mux` -- where not muxing is the
    // whole request -- made every title "failed" and the command exit
    // non-zero while its own line said "the decrypted streams are
    // written and playable". A script asking for streams got told it
    // had failed at getting them.
    //
    // `Ripped::has_ciphertext` already carried the right definition and
    // was called by nothing: "the output is not playable however well
    // the mux went". A title failed if it is unplayable, or if a mux
    // was WANTED and did not happen.
    let failed = done
        .iter()
        .filter(|r| r.has_ciphertext() || (mux_ok && !r.muxed))
        .count();
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/rip/1", "disc": disc_name, "titles": done,
        }),
    );
    Ok(if failed > 0 { exit::NEGATIVE } else { exit::OK })
}

/// A stream file's length and where it lies on the disc, from one lookup.
fn size_and_place<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    path: &str,
) -> (u64, Vec<ldb_udf::DiscExtent>) {
    match vol.resolve(path) {
        Ok(e) => (e.information_length, vol.extents(&e)),
        Err(_) => (0, Vec::new()),
    }
}

/// A refusal does not get to leave the chapter file behind: whatever stopped
/// the rip, the metadata it already wrote is not a deliverable. The rule in
/// one place, instead of four copies of the same `if let`.
fn drop_meta(meta: &Option<std::path::PathBuf>) {
    if let Some(m) = meta {
        let _ = std::fs::remove_file(m);
    }
}

/// The one ciphertext verdict, shared by the one-clip gate and the final mux
/// decision. The mux branch used to write out its own copy of the AACS 2.0
/// sentence, which is how `why_the_ladder_may_not_apply` came to exist and
/// then be called by nothing at all -- the claim was moved out of
/// `describe()` for being a forecast, and never wired in where it would be a
/// fact. Found by `rust/tests/codebase_scan.py`, which is exactly the shape
/// it looks for; found a second time by the structural review when the
/// sentence had been copied into the one-clip gate too.
fn ciphertext_sentence(generation: &ldb_disc::AacsVerdict) -> String {
    format!(
        "a segment is still ciphertext -- muxing it would produce noise ({})",
        generation.why_the_ladder_may_not_apply().unwrap_or(
            "the disc is AACS 1.x, so this is a key that does not fit rather than a \
             ladder that does not apply",
        )
    )
}

/// Assemble the key sources for an extraction, and say what was found.
///
/// Only the explicitly-given keys: the keystore needs an open volume to
/// identify the disc, so it is added by [`add_stored_key`] once there is one.
/// The disc's identity, its AACS generation and the KEYS that opened it.
///
/// # What belongs here
///
/// The first version of this listed the ten file names under `/AACS` and the
/// path of the store, which the user correctly called not useful: a file
/// listing is the same on every AACS disc, and a path is a property of this
/// machine, not of this disc. What is worth writing down is what cannot be
/// recomputed from the files beside it — the generation, the MKB version, and
/// **the keys**.
///
/// The keys ARE included. A rip whose keys are only in a store on one machine
/// is a rip you can lose; the `Report` doc says so plainly so nobody is
/// surprised by what is in the file.
///
/// `--no-key-record` leaves the values out and keeps the route, for a caller
/// that files the folder somewhere others can read.
fn rip_facts<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    with_keys: bool,
) -> Vec<(String, String)> {
    let mut f: Vec<(String, String)> = Vec::new();
    f.push(("volume label".into(), vol.info.volume_identifier.clone()));
    let ids = ldb_disc::disc_ids(vol);
    if let Some(id) = &ids.keydb_id {
        f.push(("disc id".into(), id.clone()));
    }
    if let Some(id) = &ids.mkb_id {
        f.push(("MKB id".into(), id.clone()));
    }
    // The generation and the MKB version come from the disc's own MKB, which is
    // plaintext: readable whether or not any key was found. `disc_ids` above
    // already read that same file to hash it -- a second read off optical
    // media to parse bytes we are holding would be waste.
    match ids.mkb.as_deref() {
        Some(bytes) => {
            let m = ldb_aacs::parse_mkb(bytes);
            // The MKB type is what says which AACS this is: 0x10 is the 1.x
            // media key block, 0x03/0x0e the 2.0 one on a UHD disc.
            // The GENERATION is what the key ladder recorded, not something to
            // re-guess from the MKB type here: an earlier version read
            // mkb_type 0x41003 and announced "AACS 2.0" for a 1.x disc. The
            // ladder knows; ask it, and say so honestly when it has not run.
            f.push((
                "AACS".into(),
                match keys.stored.as_ref().and_then(|r| r.generation) {
                    Some(1) => "1.x".into(),
                    Some(2) => "2.0".into(),
                    Some(g) => format!("generation {g}"),
                    None => "generation not recorded (no key ladder has run on this disc)".into(),
                },
            ));
            if let Some(v) = m.version {
                f.push(("MKB version".into(), v.to_string()));
            }
            f.push((
                "MKB records".into(),
                format!("{} in {} B", m.records.len(), m.size),
            ));
        }
        None => f.push((
            "AACS".into(),
            "no /AACS/MKB_RO.inf -- not AACS protected".into(),
        )),
    }
    // The keys themselves, from whichever route supplied them.
    match &keys.stored {
        Some(r) => {
            f.push(("key route".into(), r.derived_by.clone()));
            if !with_keys {
                return f;
            }
            if let Some(v) = &r.vid {
                f.push(("volume id".into(), v.clone()));
            }
            if let Some(v) = &r.media_key {
                f.push(("media key".into(), v.clone()));
            }
            if let Some(v) = &r.vuk {
                f.push(("VUK".into(), v.clone()));
            }
            for (i, k) in r.unit_keys.iter().enumerate() {
                f.push((format!("CPS unit key {i}"), k.clone()));
            }
        }
        None => {
            if let Some(k) = &keys.unit_key {
                f.push((
                    "key route".into(),
                    "a CPS unit key given on the command line".into(),
                ));
                if with_keys {
                    f.push(("CPS unit key 0".into(), ldb_disc::hex(k)));
                }
            } else if let Some(v) = &keys.vuk {
                f.push(("key route".into(), "a VUK given on the command line".into()));
                if with_keys {
                    f.push(("VUK".into(), ldb_disc::hex(v)));
                }
            } else {
                f.push((
                    "key route".into(),
                    "none -- content copied as ciphertext".into(),
                ));
            }
        }
    }
    f
}

/// Create the probe sample at a fresh, unpredictable sibling of `output`.
///
/// The name used to be `output.with_extension("probe.ts")`, created with
/// `File::create`: a predictable path in the user's output directory that a
/// planted symlink could redirect. A random suffix plus `O_EXCL|O_NOFOLLOW`
/// makes the write land only in a file this call created; the caller removes
/// it on every path out.
fn create_probe_temp(output: &Path) -> Result<(PathBuf, std::fs::File), CliError> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let mut last = None;
    for _ in 0..32 {
        let tmp = parent.join(format!(".{name}.probe-{:016x}.ts", random_suffix()));
        match create_new_file(&tmp) {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some((tmp, e));
                continue;
            }
            Err(e) => return Err(CliError::Failed(format!("{}: {e}", tmp.display()))),
        }
    }
    let (tmp, e) = last.unwrap_or_else(|| {
        (
            output.to_path_buf(),
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "no unused probe name beside the output",
            ),
        )
    });
    Err(CliError::Failed(format!("{}: {e}", tmp.display())))
}

/// Create a brand-new file that can be neither an existing path nor a symlink.
fn create_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    opts.open(path)
}

/// A 64-bit suffix from the OS, so a temp name cannot be predicted.
fn random_suffix() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u64::from_le_bytes(b);
    }
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    t ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(std::process::id()).rotate_left(32)
}

/// Rip one Blu-ray title WITHOUT ever writing its clips to disk.
///
/// # Why
///
/// The file path writes every decrypted `.m2ts`, then muxes them, and both
/// exist until the mux ends — so a 57 GiB title needs about 114 GiB. Asked
/// directly, and correctly: *"we cannot requiere twice the space the film
/// actually takes makemkv doesnt need ut"*. Here the decrypted bytes go
/// straight into ffmpeg's stdin and the peak is the `.mkv` alone.
///
/// # The probe, which is the whole difficulty
///
/// The track plan is a JOIN between the disc's STN table and what the container
/// really carries, and the second half of that normally comes from probing the
/// written file. With nothing written there is nothing to probe — and mapping
/// blind would throw away the languages, names and dispositions, plus the
/// both-ways guarantee that a declared-but-absent track is dropped and an
/// undeclared-but-present one is carried.
///
/// So a bounded sample of the FIRST clip is written to a temporary file and
/// probed. Every segment of one title carries the same stream selection — that
/// is what makes it one title — so the first clip answers for all of them, and
/// the sample is a few MB rather than gigabytes.
///
/// # What is given up
///
/// **No resume.** Nothing is on disk, so a failure at 90 % loses the lot, where
/// the file path leaves the written clips behind. And there is **no second
/// muxer**: `mkvmerge` requires seekable input and cannot read a pipe, so a
/// title ffmpeg refuses cannot fall back here. Both are why this is chosen only
/// when the caller wants a mux and does not want the streams kept.
#[allow(clippy::too_many_arguments)]
fn rip_title_streamed<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    plan: &[(String, u32, u32)],
    clips: &std::collections::BTreeMap<String, ldb_disc::clpi::Clpi>,
    offered: &[ldb_disc::tracks::Track],
    output: &std::path::Path,
    meta: Option<&std::path::Path>,
    seconds: f64,
    family: ldb_mmc::DiscFamily,
    verbose: bool,
) -> Result<(u64, Vec<ldb_disc::rip::OutTrack>, Vec<String>), CliError> {
    /// Enough of a clip to see every stream it declares. A PAT/PMT sits at the
    /// head of a transport stream and the elementary streams start immediately
    /// after, so this is generous rather than tuned.
    const PROBE_BYTES: u64 = 24 * 1024 * 1024;

    let first = plan.first().map(|(c, _, _)| c.clone()).ok_or_else(|| {
        CliError::Failed("the title names no clips, so there is nothing to stream".into())
    })?;

    // -- 1. the probe sample, and the track plan it makes possible ----------
    // The old name was `<output>.probe.ts`: predictable, in a directory the
    // user controls, and `File::create` follows a symlink planted there. A
    // random suffix plus `O_EXCL|O_NOFOLLOW` makes the write land only in a
    // file this call created.
    let (sample_path, sample) = create_probe_temp(output)?;
    let probed = {
        let mut sample = sample;
        let label = sample_path.display().to_string();
        // NOT `?` on the extraction: an early return here would jump past the
        // `remove_file` below and leave a stray `.probe.ts` in someone's output
        // directory -- which the comment on that cleanup says it prevents. A
        // guarantee stated in a comment and defeated by one `?` on the failure
        // path is exactly this session's recurring bug, so the error is carried
        // to the cleanup rather than around it.
        let got = ldb_disc::extract::to_writer(
            vol,
            &format!("/BDMV/STREAM/{first}.m2ts"),
            &mut sample,
            &label,
            keys,
            Some(PROBE_BYTES),
            |_, _| {},
        );
        drop(sample);
        let got = match got {
            Ok(g) => g,
            Err(e) => {
                let _ = std::fs::remove_file(&sample_path);
                return Err(CliError::Failed(e));
            }
        };
        // THE CIPHERTEXT GUARD, which the file path has and this one lost.
        //
        // MEASURED: streaming ALIEN's title 34 fed 1.1 GiB of undecrypted noise
        // into ffmpeg, which reported it as a pile of `mp3float`/"Header
        // missing" and finally "sample rate not set" -- a diagnosis about the
        // muxer for a problem that is entirely about the key. The file path
        // refuses before muxing, with the reason; there is no excuse for this
        // path to be worse, and it can refuse EARLIER because the probe sample
        // already answered the question after a few MB.
        if got.payload.is_encrypted() {
            let _ = std::fs::remove_file(&sample_path);
            return Err(CliError::Failed(format!(
                "the first segment is still ciphertext, so there is nothing worth streaming \
                 ({})",
                match &got.payload {
                    ldb_disc::extract::Payload::Encrypted { why } => why.clone(),
                    _ => "no key".into(),
                }
            )));
        }
        ldb_disc::rip::probe_streams(&sample_path)
    };
    // The sample has served its purpose either way; leaving it behind would be
    // a stray file in someone's output directory.
    //
    // NOT before the gate below: the same bytes answer the dual-layer
    // Dolby Vision question, and a title refused for it must not spend
    // the whole rip learning what the 24 MB sample knew for free.
    match ldb_disc::rip::dolby_vision_verdict(&sample_path, offered) {
        // Refusal: the caller falls back to the file path, which re-runs
        // this gate after one written clip and produces the title's
        // failed record there.
        Ok(Some(why)) => {
            let _ = std::fs::remove_file(&sample_path);
            return Err(CliError::Failed(why));
        }
        Ok(None) => {}
        Err(e) => eprintln!("[rip]    dolby-vision check skipped ({e})"),
    }
    let _ = std::fs::remove_file(&sample_path);

    let (out_tracks, mut notes) = match probed {
        Ok(p) => ldb_disc::rip::plan_tracks(offered, &p),
        Err(e) => (
            Vec::new(),
            vec![format!(
                "{e} -- the tracks go in unlabelled, which loses their languages and names \
                 but not a byte of their samples"
            )],
        ),
    };

    // Every clip onto the title's one clock. Worked out before the muxer starts:
    // a clip that cannot be placed sends the title down the file path instead.
    let mut clock = ldb_disc::retime::TitleClock::default();
    let mut runs = Vec::new();
    for clip in ldb_disc::rip::distinct_clips(plan) {
        let placed = clips
            .get(&clip)
            .ok_or_else(|| "no clip information file".to_string())
            .and_then(|c| clock.follow(c));
        runs.push(placed.map_err(|e| {
            CliError::Failed(format!("{clip}.m2ts cannot be placed in the title: {e}"))
        })?);
    }

    // -- 2. the muxer, reading from a pipe ---------------------------------
    let mut child = ldb_disc::rip::spawn_streaming_mux(output, meta, seconds, &out_tracks)
        .map_err(CliError::Failed)?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| CliError::Failed("the muxer gave us no stdin to write to".into()))?;
    // The disc and the muxer no longer take turns. See `rip::ReadAhead`: the
    // drive reads on this thread and a writer thread feeds the pipe, so a busy
    // muxer no longer stops the spindle -- and the buffer counts which side
    // waited, which is what actually answers "is ffmpeg the bottleneck".
    let mut stdin = ldb_disc::rip::ReadAhead::new(stdin);
    // Drain the muxer's stderr WHILE it runs: left in the pipe, a long rip of
    // a damaged stream fills it, ffmpeg blocks writing there, stops reading
    // stdin, and the rip hangs for good.
    let stderr = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut e, &mut text);
            text
        })
    });
    let said = |h: Option<std::thread::JoinHandle<String>>| {
        h.and_then(|h| h.join().ok())
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
    };
    // A streamed rip that fails leaves no partial file: the message says so,
    // so the file must actually be gone.
    let discard = || {
        let _ = std::fs::remove_file(output);
    };

    // -- 3. every distinct clip, in play order, straight down the pipe ------
    //
    // DISTINCT: a menu playlist can name two clips four hundred times, and
    // feeding the same bytes four hundred times is not the title. Same rule the
    // file path applies when it de-duplicates its concat list.
    let mut fed: Vec<String> = Vec::new();
    let mut bytes = 0u64;
    // Measured up front so the bar can report progress through the TITLE rather
    // than through whichever segment happens to be under the head. On a 31-clip
    // title a per-segment bar fills and restarts 31 times and never answers
    // "how far along is this rip".
    let distinct = ldb_disc::rip::distinct_clips(plan);
    let title_total = ldb_disc::rip::title_bytes(vol, &distinct);
    let mut runs = runs.into_iter();
    for (clip, _, _) in plan {
        if fed.contains(clip) {
            continue;
        }
        fed.push(clip.clone());
        let path = format!("/BDMV/STREAM/{clip}.m2ts");
        let (total, extents) = size_and_place(vol, &path);
        let mut bar = ldb_disc::rip::Bar::reading(format!("{clip}.m2ts"), total, family)
            .over(extents)
            .within(ldb_disc::rip::Whole {
                done_before: bytes,
                total: title_total,
                index: fed.len(),
                count: distinct.len(),
            });
        let label = format!("{clip}.m2ts -> muxer");
        let mut timed =
            ldb_disc::retime::Retimer::new(&mut stdin, runs.next().unwrap_or_default());
        let got =
            ldb_disc::extract::to_writer(vol, &path, &mut timed, &label, keys, None, |d, _| {
                bar.set(d)
            })
            .and_then(|g| timed.finish().map(|()| g).map_err(|e| format!("{label}: {e}")))
            // Every clip, not only the probed first one: noise from a later clip
            // muxes without complaint and is found by whoever watches it.
            .and_then(|g| match &g.payload {
                ldb_disc::extract::Payload::Encrypted { why } => {
                    Err(format!("{clip}.m2ts is still ciphertext ({why})"))
                }
                _ => Ok(g),
            });
        bar.finish();
        match got {
            Ok(g) => {
                // -v only. One line per segment is 31 lines for one ALIEN
                // title, and since the bar started reporting the WHOLE title
                // with an ETA they add nothing a person is watching for. The
                // per-title line at the end still says what was produced.
                if verbose {
                    eprintln!(
                        "[rip]    {clip}.m2ts  {}  {}",
                        ldb_mmc::human(g.bytes),
                        bar.rate(g.bytes)
                    );
                }
                bytes += g.bytes;
            }
            Err(e) => {
                // Close the pipe so the muxer stops rather than waiting on a
                // writer that is never coming back. Through the buffer, which
                // owns the writer thread: dropping our end alone would leave
                // the thread holding the pipe open.
                let _ = stdin.finish();
                drop(stdin);
                let _ = child.wait();
                let said = said(stderr);
                discard();
                return Err(CliError::Failed(match said {
                    Some(why) => format!(
                        "{e} -- and the muxer had already stopped: {} (nothing was kept: a \
                         streamed rip has no partial output)",
                        why.lines().collect::<Vec<_>>().join("; ")
                    ),
                    None => format!("{e} (nothing was kept: a streamed rip has no partial output)"),
                }));
            }
        }
    }

    // -- 4. EOF, then the muxer's own verdict -------------------------------
    //
    // `finish` first: it drains the queue, waits for the writer thread and only
    // then lets the pipe close. Dropping our end without it would close the
    // pipe while chunks were still queued, and the muxer would see a truncated
    // stream with nothing reporting why.
    if let Err(e) = stdin.finish() {
        drop(stdin);
        let _ = child.wait();
        let why = said(stderr)
            .map(|t| format!(" -- the muxer said: {t}"))
            .unwrap_or_default();
        discard();
        return Err(CliError::Failed(format!("feeding the muxer: {e}{why}")));
    }
    // -v only. It is a measurement worth having when someone is asking why a
    // rip is slow, and noise on every ordinary run that is not slow.
    if verbose {
        notes.push(stdin.verdict());
    }
    drop(stdin);
    let status = child
        .wait()
        .map_err(|e| CliError::Failed(format!("{}: {e}", ldb_disc::rip::MUXER)))?;
    let said = said(stderr);
    if !status.success() {
        discard();
        let said = said
            .map(|t| {
                t.lines()
                    .filter(|l| !l.trim().is_empty())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_else(|| "no message".to_string());
        return Err(CliError::Failed(format!("the muxer refused: {said}")));
    }
    Ok((bytes, out_tracks, notes))
}

/// Write the title's chapter marks where a muxer can read them, if it has any.
///
/// # Why a function
///
/// Both rip paths need it and both wrote it out, which the codebase scan found
/// as a duplicated block — in code added earlier the same day. It is not a pure
/// computation: it WRITES a file that the muxer then opens as a second input,
/// so having two copies is two places that can disagree about where that file
/// lives.
///
/// `None` for a clip-sourced title: a clip has no playlist and therefore no
/// chapter marks, and an empty metadata file is worse than none.
fn write_chapter_metadata(
    t: &ldb_disc::titles::Title,
    playlists: &std::collections::BTreeMap<String, ldb_disc::mpls::Mpls>,
    out: &std::path::Path,
) -> Option<std::path::PathBuf> {
    match &t.source {
        ldb_disc::titles::Source::Playlist(name) => playlists.get(name).map(|m| {
            // SANITISED, like the volume label already is.
            //
            // `name` is a PLAYLIST FILE NAME read out of `/BDMV/PLAYLIST` on the
            // disc -- disc-controlled input, exactly like the volume identifier
            // that `output_name` is careful about. It was being interpolated
            // straight into a path, so a disc offering a playlist called
            // `../../x.mpls` would have this write outside the directory the
            // person named. UDF forbids a separator in a name component; a disc
            // that means harm is not bound by that.
            //
            // `disc_slug` is the sanitiser the volume label already goes
            // through, and it is a general "make this one safe path component"
            // -- which is why it was extracted in the first place.
            let p = out.join(format!("{}.ffmeta", ldb_disc::rip::disc_slug(name)));
            let _ = std::fs::write(&p, ldb_disc::rip::ffmetadata(m));
            p
        }),
        ldb_disc::titles::Source::Clip(_) => None,
    }
}

/// Show the track plan: what the output will contain, and what the disc calls it.
///
/// # Why a function
///
/// Written out twice — once on the file path and once on the streaming path I
/// added an hour earlier — and found by `rust/tests/codebase_scan.py` in its own
/// author's code, which is the second time that has happened today. The listing
/// is what a person checks to see whether their language made it; two copies is
/// two places for the columns to drift apart.
///
/// Silent on an empty plan: "0 track(s)" above nothing is noise, and the reason
/// the plan is empty has already been reported as a note.
fn print_track_plan(tracks: &[ldb_disc::rip::OutTrack]) {
    if tracks.is_empty() {
        return;
    }
    eprintln!(
        "[rip]    {} track(s) from the disc's own table:",
        tracks.len()
    );
    for tr in tracks {
        eprintln!(
            "           {:<9} pid {:#06x}  {:<5} {}{}",
            tr.codec_type,
            tr.pid,
            if tr.language.is_empty() {
                "--"
            } else {
                &tr.language
            },
            if tr.title.is_empty() {
                "(unlabelled)"
            } else {
                &tr.title
            },
            if tr.default { "  [default]" } else { "" },
        );
    }
}

/// Refuse before reading a byte if the output will not fit.
///
/// # Why this is asked at all, and why BOTH rip paths must ask it
///
/// `rip::free_bytes`' own documentation records the incident that produced it:
/// a rip aimed at a 6.7 GB tmpfs filled it, and every later command in that
/// shell failed with an empty message because the harness could no longer write
/// its own output. The rip itself reported the disk-full error honestly — after
/// reading 1.4 GB, and only about the one file it happened to be writing.
///
/// It was then wired into the Blu-ray path and **only** the Blu-ray path.
/// `rip_dvd` never asked, so a DVD rip could still fill a disk exactly the way
/// the incident describes — the guard existed, was documented, and half the
/// callers could not see it. Found by `rust/tests/codebase_scan.py`, which
/// reported `free_bytes` with a single call site.
///
/// A filesystem that will not answer is NOT an error: an unreadable `statvfs`
/// is a reason to carry on and say so, not to refuse a rip that would have
/// worked.
fn ensure_room(out: &std::path::Path, needed: u64, note: &str) -> Result<(), CliError> {
    match ldb_disc::rip::free_bytes(out) {
        Some(free) if needed > free => Err(CliError::Failed(format!(
            "this rip needs about {} and {} has {} free.\n         \
             (the estimate counts each distinct title once{note}). Pick a --out on a \
             bigger filesystem, or rip fewer titles.",
            ldb_disc::rip::human(needed),
            out.display(),
            ldb_disc::rip::human(free),
        ))),
        Some(free) => {
            eprintln!(
                "[rip]    about {} to write, {} free at {}",
                ldb_disc::rip::human(needed),
                ldb_disc::rip::human(free),
                out.display()
            );
            Ok(())
        }
        None => {
            eprintln!(
                "[rip]    could not read the free space at {} -- carrying on",
                out.display()
            );
            Ok(())
        }
    }
}

/// The `rip` prompt rows and default title for a DVD, after `--min-length`.
///
/// The prompt, the default feature and the filter are ONE call so they cannot
/// disagree: `titles --min-length 300` and `rip --min-length 300` show the same
/// rows, and the default is the longest title still listed. UNRESOLVED rows are
/// kept by [`retain_dvd_titles`] because their length is unknown, not short.
pub(crate) fn dvd_prompt(
    survey: &mut ldb_disc::dvd::DvdSurvey,
    min_length: u64,
) -> (Vec<ldb_cli::Choice>, ldb_cli::Fallback, usize) {
    let hidden = retain_dvd_titles(survey, min_length);
    let feature = survey.feature().map(|f| f.title);
    let rows: Vec<ldb_cli::Choice> = survey
        .titles
        .iter()
        .map(|t| ldb_cli::Choice {
            number: usize::from(t.title),
            name: format!("VTS {:02}", t.title_set),
            duration: t.duration.to_string(),
            note: match (&t.unresolved, feature == Some(t.title)) {
                (Some(why), _) => format!("UNRESOLVED -- {why}"),
                (None, true) => format!("{:>9}   <== FEATURE", ldb_mmc::human(t.bytes)),
                (None, false) => format!("{:>9}", ldb_mmc::human(t.bytes)),
            },
            ..Default::default()
        })
        .collect();
    let fallback = match survey.feature() {
        Some(f) => ldb_cli::Fallback {
            titles: vec![usize::from(f.title)],
            because: format!("no title given -- ripping the feature, title {}", f.title),
        },
        // No feature to fall back to. Rather than inventing one, offer the
        // choice and let an unanswerable prompt fail with the reason below.
        // The filter can be why: a title DID resolve, it is just shorter than
        // `--min-length`, so saying "nothing resolves" would contradict what
        // `titles` printed for the same survey.
        None => ldb_cli::Fallback {
            titles: Vec::new(),
            because: if min_length == 0 {
                "no title given, and no title resolves to a program chain".into()
            } else {
                format!(
                    "no title given, and no title at least {min_length}s resolves to a \
                     program chain"
                )
            },
        },
    };
    (rows, fallback, hidden)
}

/// The error a DVD rip ends with when the prompt and fallback leave nothing.
///
/// Separate from `dvd_prompt` so the message can be checked without a disc: it
/// is where the filter's reason reaches the user when every resolved title was
/// under `--min-length`. Saying "no title resolves" there would contradict the
/// feature `titles` printed before filtering.
pub(crate) fn no_dvd_title_error(min_length: u64) -> CliError {
    CliError::Failed(if min_length == 0 {
        "no title resolved to a program chain".into()
    } else {
        format!(
            "no title at least {min_length}s resolves to a program chain \
             (--min-length 0 shows the shorter ones)"
        )
    })
}

/// `rip` for a DVD-Video disc.
///
/// # Why this one does NOT stream into the muxer
///
/// The Blu-ray path feeds decrypted bytes straight to ffmpeg and never writes
/// the clips, so it needs the output alone rather than twice the title. The
/// obvious next step is to do the same here, and it would be **wrong**.
///
/// A DVD's track plan is the IFO's table intersected with what the VOB really
/// carries, and that second half needs a probe of the WHOLE file. MEASURED
/// earlier today: all twelve of TWELVE_ANGRY_MEN's subpicture streams have
/// their single PES packet in the last 0.3 MB of a 147 MB title. A pipe cannot
/// be probed backwards, and a probe window big enough to reach the end of a
/// 5 GB VOB would have to buffer 5 GB — which is the very cost streaming
/// exists to avoid.
///
/// So streaming a DVD would silently drop exactly the sparse subtitle tracks
/// that were recovered this morning. The file path stays, and the 2x cost with
/// it, because on a DVD the alternative is a smaller file with fewer tracks in
/// it.
///
/// # Why a `.vob` and not a stream per cell
///
/// A DVD title is one MPEG-2 program stream cut into cells that are already in
/// playback order; concatenating their sectors reproduces the stream exactly.
/// There is no equivalent of the Blu-ray clip/playlist split and nothing to
/// join across files, so the rip is a copy with the other angles left out —
/// and the muxing step afterwards is the same `ffmpeg` call the Blu-ray path
/// makes.
#[allow(clippy::too_many_arguments)]
fn rip_dvd<S: ldb_udf::SectorSource>(
    cli: &Cli,
    ctx: &Context,
    vol: &mut ldb_udf::UdfVolume<S>,
    want: &[usize],
    out: &std::path::Path,
    min_length: u64,
    no_mux: bool,
    family: ldb_mmc::DiscFamily,
) -> Result<u8, CliError> {
    let mut survey = ldb_disc::dvd::survey(vol)
        .ok_or_else(|| CliError::Failed("VIDEO_TS.IFO is not a video manager".into()))?;
    std::fs::create_dir_all(out)
        .map_err(|e| CliError::Failed(format!("{}: {e}", out.display())))?;

    // No argument means the feature, not everything: a DVD's title table
    // routinely lists the feature beside twenty menus and trailers, and ripping
    // all of them by default would be forty gigabytes nobody asked for. The
    // Blu-ray path's "all" default is safe because its titles are playlists
    // over shared clips; here each title is its own copy of the bytes.
    //
    // The numbers here are the DISC's own, from `TT_SRPT`, so they start at 1 —
    // unlike the Blu-ray path, whose titles are a selection this project
    // computes and numbers from zero. That difference is real and is kept; what
    // is shared is everything else, so both paths list, prompt, validate and
    // complain identically. (`no title 0 -- the disc offers 1..2` was the whole
    // of the old help.)
    //
    // `--min-length` is applied HERE, through the same function `titles` uses,
    // so `titles --min-length 300` and `rip --min-length 300` cannot disagree
    // about which rows exist. An UNRESOLVED title stays: its length is unknown,
    // and its row is the only place the reason is shown.
    let (rows, fallback, hidden) = dvd_prompt(&mut survey, min_length);
    if hidden > 0 {
        eprintln!(
            "[rip]    {hidden} title(s) under {min_length}s hidden (--min-length 0 \
             shows them)"
        );
    }
    let chosen: Vec<u16> =
        match ldb_cli::choose::choose(&rows, want, fallback, cli.yes).map_err(CliError::Usage)? {
            ldb_cli::Chosen::Titles(t) => t.into_iter().map(|n| n as u16).collect(),
            ldb_cli::Chosen::Cancelled => {
                eprintln!("[rip]    cancelled -- nothing was written");
                return Ok(exit::OK);
            }
        };
    if chosen.is_empty() {
        return Err(no_dvd_title_error(min_length));
    }

    let mux_ok = !no_mux && ldb_disc::rip::muxer_available();
    eprintln!(
        "[rip]    {} title(s), muxer {}",
        chosen.len(),
        if mux_ok {
            "ffmpeg"
        } else if no_mux {
            "off (--no-mux)"
        } else {
            "not found"
        }
    );

    // Room to land, BEFORE a byte is read -- the same question the Blu-ray path
    // asks, which this path never did. A DVD title's size is in its own tables,
    // so the total is knowable now, while the answer can still change what
    // happens. Doubled when muxing, because the .vob and the .mkv coexist until
    // the mux ends; this path deliberately does not stream (see above).
    let needed: u64 = chosen
        .iter()
        .filter_map(|n| survey.get(*n))
        .map(|t| if mux_ok { t.bytes * 2 } else { t.bytes })
        .sum();
    ensure_room(
        out,
        needed,
        if mux_ok {
            ", doubled because the .vob and the .mkv coexist until the mux ends"
        } else {
            ""
        },
    )?;

    let disc_name = vol.info.volume_identifier.clone();
    let mut done = Vec::new();
    for n in chosen {
        let t = survey.get(n).expect("checked above").clone();
        let vobs = ldb_disc::dvd::TitleVobs::open(vol, t.title_set);
        if vobs.is_empty() {
            return Err(CliError::Failed(format!(
                "title {n} lives in title set {} but /VIDEO_TS/VTS_{:02}_1.VOB is not on this disc",
                t.title_set, t.title_set
            )));
        }
        let stem = ldb_disc::rip::output_name(&disc_name, usize::from(n), "vob");
        let vob_path = out.join(&stem);
        let mut file = std::fs::File::create(&vob_path)
            .map_err(|e| CliError::Failed(format!("{}: {e}", vob_path.display())))?;

        let mut bar = ldb_disc::rip::Bar::reading(stem.clone(), t.bytes, family);
        let mut written = 0u64;
        let mut short = 0u64;
        for cell in t.cells.iter().filter(|c| c.in_default_angle()) {
            let mut at = u64::from(cell.first_sector);
            let end = u64::from(cell.last_sector) + 1;
            while at < end {
                // 512 sectors = 1 MiB per read: big enough that the per-command
                // overhead disappears, small enough that the progress bar moves
                // and a failure names a narrow range.
                let take = (end - at).min(512);
                let data = vobs
                    .read(vol, at, take)
                    // The KIND, not just the sentence. `ldb-mmc` decoded the
                    // sense and `ldb-udf` carried the verdict up, so a rip can
                    // finally say which kind of failure this was instead of
                    // repeating "read failed" and leaving the reader to guess.
                    .map_err(|e| {
                        CliError::Failed(format!("cell at sector {at}: {e}{}", e.explain()))
                    })?;
                let advanced = (data.len() / ldb_disc::ifo::SECTOR) as u64;
                if advanced == 0 {
                    short += end - at;
                    break;
                }
                use std::io::Write;
                file.write_all(&data)
                    .map_err(|e| CliError::Failed(format!("{}: {e}", vob_path.display())))?;
                written += data.len() as u64;
                bar.set(written);
                at += advanced;
            }
        }
        bar.finish();
        eprintln!(
            "[rip]    {stem}  {}  {}",
            ldb_mmc::human(written),
            bar.rate(written)
        );
        drop(file);
        if short > 0 {
            eprintln!("[rip]    WARNING: {short} sector(s) of title {n} past the VOBs, missing");
        }

        let (output, muxed, why) = if !mux_ok {
            (
                vob_path.clone(),
                false,
                "no muxer; the .vob is a playable program stream".to_string(),
            )
        } else {
            let mkv = out.join(ldb_disc::rip::output_name(
                &disc_name,
                usize::from(n),
                "mkv",
            ));
            let seg = ldb_disc::rip::Segment {
                clip: format!("title{n:02}"),
                file: vob_path.clone(),
                in_time: 0,
                out_time: 0,
                whole: true,
                one_clock: false,
                payload: ldb_disc::extract::Payload::Plain,
            };
            // The IFO's own track table, joined to what the VOB really
            // carries. Same guarantee as the Blu-ray path: a declared track the
            // VOB lacks is reported and skipped, an undeclared one the VOB has
            // is carried anyway.
            let (out_tracks, notes) = match ldb_disc::rip::probe_streams(&vob_path) {
                Ok(probed) => ldb_disc::rip::keep_present(&t.tracks, &probed),
                Err(e) => (
                    Vec::new(),
                    vec![format!(
                        "{e} -- the tracks go in unlabelled, samples untouched"
                    )],
                ),
            };
            for note in &notes {
                eprintln!("[rip]    {note}");
            }
            for tr in &out_tracks {
                eprintln!(
                    "           {:<9} stream {:#04x}  {:<3} {}{}",
                    tr.codec_type,
                    tr.pid,
                    if tr.language.is_empty() {
                        "--"
                    } else {
                        &tr.language
                    },
                    if tr.title.is_empty() {
                        "(unlabelled)"
                    } else {
                        &tr.title
                    },
                    if tr.default { "  [default]" } else { "" },
                );
            }
            match ldb_disc::rip::mux(
                std::slice::from_ref(&seg),
                None,
                &mkv,
                t.duration_ms as f64 / 1000.0,
                &out_tracks,
            ) {
                Ok(said) => (mkv, true, said),
                Err(e) => (
                    vob_path.clone(),
                    false,
                    format!("muxing refused ({e}); the .vob stands"),
                ),
            }
        };
        eprintln!("[rip]    title {n} -> {}  ({why})", output.display());
        done.push(serde_json::json!({
            "title": n, "title_set": t.title_set, "output": output.display().to_string(),
            "vob": vob_path.display().to_string(),
            "bytes": written, "missing_sectors": short, "muxed": muxed, "note": why,
            "duration": t.duration, "chapters": t.chapters,
        }));
    }
    ctx.emit(
        cli.json,
        serde_json::json!({
            "schema": "ldb-disc/rip-dvd/1", "out": out.display().to_string(), "titles": done,
        }),
    );
    // The SAME definition of failure the Blu-ray path uses, and for the same
    // reason: an exit code should answer "is the output what was asked for?"
    //
    // This returned `OK` unconditionally -- including for a title that printed
    // "WARNING: N sector(s) ... are missing from the output", and for one whose
    // mux was refused. The two paths were wrong in opposite directions: the
    // Blu-ray one called `--no-mux` a failure, this one called a truncated rip
    // a success. A script could not distinguish either case from a clean run.
    let failed = done
        .iter()
        .filter(|r| {
            let truncated = r
                .get("missing_sectors")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                > 0;
            let unmuxed = mux_ok && !r.get("muxed").and_then(|v| v.as_bool()).unwrap_or(false);
            truncated || unmuxed
        })
        .count();
    Ok(if failed > 0 { exit::NEGATIVE } else { exit::OK })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-probe-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    fn made(output: &Path) -> (PathBuf, std::fs::File) {
        match create_probe_temp(output) {
            Ok(v) => v,
            Err(e) => panic!("{}", e),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_at_the_old_probe_name_is_not_followed() {
        use std::io::Write;
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let output = dir.join("title.mkv");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"SAFE").unwrap();
        // The old writer used `output.with_extension("probe.ts")` with
        // `File::create`, which follows a symlink planted there.
        symlink(&victim, output.with_extension("probe.ts")).unwrap();

        let (path, mut f) = made(&output);
        f.write_all(b"TS-SAMPLE").unwrap();
        drop(f);

        assert_ne!(path, output.with_extension("probe.ts"));
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"SAFE",
            "the planted symlink's target must not be written"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"TS-SAMPLE");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_probe_temps_do_not_collide() {
        use std::io::Write;
        use std::sync::{Arc, Barrier};

        let dir = temp_dir("concurrent");
        let output = dir.join("title.mkv");
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::new();
        for i in 0..8u8 {
            let output = output.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let (path, mut f) = made(&output);
                f.write_all(format!("sample-{i}").as_bytes()).unwrap();
                drop(f);
                (i, path)
            }));
        }
        let mut seen = std::collections::HashSet::new();
        for t in threads {
            let (i, path) = t.join().expect("a probe thread panicked");
            assert!(seen.insert(path.clone()), "two probes shared {path:?}");
            assert_eq!(std::fs::read(&path).unwrap(), format!("sample-{i}").into_bytes());
        }
        assert_eq!(seen.len(), 8);
        for path in seen {
            std::fs::remove_file(path).ok();
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
