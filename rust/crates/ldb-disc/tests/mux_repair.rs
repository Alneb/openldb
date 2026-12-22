//! [`rip::TS_REPAIR`] — that it fixes a backwards DTS, and that it is a no-op
//! on everything else.
//!
//! # What these tests can and cannot prove
//!
//! The **failure** these tests exist for cannot be miniaturised, and that is a
//! measurement rather than an excuse. `00304.m2ts` (277 MB, off
//! MY_OWN_PRIVATE_IDAHO) carries 24 video packets whose DTS has wrapped to
//! about −44,926 s while their PTS is correct, and Matroska refuses it. A
//! synthetic clip was built with the SAME shape — isolated backwards spikes,
//! correct PTS — and swept across the plausible triggers:
//!
//! ```text
//!   corrected DTS  −4.4 s   −50 s   −6554 s   −28777 s   −44926 s   -> mux ok
//!   damaged packets   5       21       31                           -> mux ok
//! ```
//!
//! **None of them reproduced it.** So neither magnitude nor density is the
//! trigger, and whatever is left is a property of the real clip that a
//! generated file does not have — the BDAV 192-byte framing, the 1521 access
//! unit delimiters, or something inside ffmpeg that is not ours to model. The
//! failure was reproduced, diagnosed and fixed against the real bytes, and the
//! proof that the fix is lossless is in `rip.rs`'s header: 9663 NAL units in,
//! 9663 out, one md5 over 262,967,763 payload bytes on both sides.
//!
//! What IS worth guarding here is the risk the fix introduces. The repair is
//! applied to **every** stream of every rip, so the question these tests answer
//! is the one that matters day to day: *does it damage a file that was fine?*
//!
//! The fixtures are 2 seconds of `testsrc2` + a sine tone, and
//! `fixtures/make-backwards-dts.py` is the script that damaged the second one,
//! kept so the fixture can be rebuilt rather than merely trusted.

use std::path::{Path, PathBuf};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// ffmpeg is not a build dependency of this crate and a machine without it is a
/// normal machine. Skipping loudly beats failing for the wrong reason.
fn have_ffmpeg() -> bool {
    if ldb_disc::rip::muxer_available() {
        return true;
    }
    eprintln!("SKIPPED: ffmpeg is not on $PATH, so the muxer cannot be exercised");
    false
}

/// Every coded NAL payload of a video stream, start codes stripped.
///
/// The comparison has to be at NAL level and not at file level: MPEG-TS frames
/// with Annex B start codes and Matroska frames with length prefixes, so the
/// same stream is a different number of bytes in each. Only the payloads are
/// the invariant a stream copy must hold.
fn nal_payloads(container: &Path) -> Vec<Vec<u8>> {
    let annexb = std::env::temp_dir().join(format!(
        "ldb-mux-repair-{}-{}.264",
        std::process::id(),
        container
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
    ));
    let ok = std::process::Command::new("ffmpeg")
        .args(["-nostdin", "-y", "-v", "error", "-i"])
        .arg(container)
        .args(["-map", "0:v", "-c", "copy", "-f", "h264"])
        .arg(&annexb)
        .status()
        .is_ok_and(|s| s.success());
    assert!(
        ok,
        "extracting the elementary stream from {} failed",
        container.display()
    );
    let d = std::fs::read(&annexb).expect("the extracted stream");
    let _ = std::fs::remove_file(&annexb);

    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= d.len() {
        if d[i..i + 3] == [0, 0, 1] {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(n, &s)| {
            let mut e = starts.get(n + 1).map(|x| x - 3).unwrap_or(d.len());
            // A four-byte start code is a three-byte one with a zero in front;
            // that zero belongs to neither NAL.
            while e > s && d[e - 1] == 0 {
                e -= 1;
            }
            d[s..e].to_vec()
        })
        .collect()
}

fn mux_one(source: &Path, out: &Path) -> Result<String, String> {
    let seg = ldb_disc::rip::Segment {
        clip: "fixture".into(),
        file: source.to_path_buf(),
        in_time: 0,
        out_time: 0,
        whole: true,
        one_clock: true,
        payload: ldb_disc::extract::Payload::Plain,
    };
    ldb_disc::rip::mux(std::slice::from_ref(&seg), None, out, 2.0, &[])
}

/// The claim the whole repair rests on: it changes timestamps and nothing else.
#[test]
fn the_repair_does_not_touch_one_byte_of_coded_video() {
    if !have_ffmpeg() {
        return;
    }
    for name in ["healthy.ts", "backwards-dts.ts"] {
        let src = fixture(name);
        let out =
            std::env::temp_dir().join(format!("ldb-repair-{}-{name}.mkv", std::process::id()));
        let said = mux_one(&src, &out).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(said.contains("copied"), "{name}: {said}");

        let before = nal_payloads(&src);
        let after = nal_payloads(&out);
        assert!(!before.is_empty(), "{name}: the fixture has no video");
        assert_eq!(
            before.len(),
            after.len(),
            "{name}: a NAL unit was lost or invented"
        );
        let differing = before.iter().zip(&after).filter(|(a, b)| a != b).count();
        assert_eq!(differing, 0, "{name}: {differing} NAL payload(s) changed");
        let _ = std::fs::remove_file(&out);
    }
}

/// The audio is the part the user cares most about, and for AC-3 a Matroska
/// copy is byte-for-byte — so this is an exact equality, not a count.
#[test]
fn the_audio_comes_out_byte_identical() {
    if !have_ffmpeg() {
        return;
    }
    let src = fixture("backwards-dts.ts");
    let out = std::env::temp_dir().join(format!("ldb-repair-audio-{}.mkv", std::process::id()));
    mux_one(&src, &out).expect("the mux");

    let raw = |p: &Path, tag: &str| -> Vec<u8> {
        let f = std::env::temp_dir().join(format!("ldb-repair-{tag}-{}.ac3", std::process::id()));
        let ok = std::process::Command::new("ffmpeg")
            .args(["-nostdin", "-y", "-v", "error", "-i"])
            .arg(p)
            .args(["-map", "0:a:0", "-c", "copy", "-f", "ac3"])
            .arg(&f)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "extracting audio from {} failed", p.display());
        let d = std::fs::read(&f).expect("the audio");
        let _ = std::fs::remove_file(&f);
        d
    };
    let before = raw(&src, "src");
    let after = raw(&out, "mkv");
    assert!(!before.is_empty());
    assert_eq!(before.len(), after.len(), "the AC-3 stream changed length");
    assert!(before == after, "the AC-3 stream is not byte-identical");
    let _ = std::fs::remove_file(&out);
}

/// A backwards DTS goes in; a monotonic one comes out. This is the repair
/// doing its job, as opposed to merely not breaking anything.
#[test]
fn a_backwards_dts_is_monotonic_afterwards() {
    if !have_ffmpeg() {
        return;
    }
    let dts = |p: &Path| -> Vec<f64> {
        let out = std::process::Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v",
                "-show_entries",
                "packet=dts_time",
                "-of",
                "csv=p=0",
            ])
            .arg(p)
            .output()
            .expect("ffprobe");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().trim_end_matches(',').parse::<f64>().ok())
            .collect()
    };
    let src = fixture("backwards-dts.ts");
    let before = dts(&src);
    let backwards = before.windows(2).filter(|w| w[1] < w[0]).count();
    assert!(
        backwards > 0,
        "the fixture is supposed to be damaged; it has no backwards DTS"
    );

    let out = std::env::temp_dir().join(format!("ldb-repair-dts-{}.mkv", std::process::id()));
    mux_one(&src, &out).expect("the mux");
    let after = dts(&out);
    assert_eq!(
        after.windows(2).filter(|w| w[1] < w[0]).count(),
        0,
        "the output still has a backwards DTS"
    );
    // NOT `before.len() == after.len()`: Matroska stores a DTS only where it
    // differs from the PTS, so ffprobe reports `N/A` for the frames where they
    // coincide and this list is legitimately shorter. MEASURED: 50 video
    // packets in and 50 out, of which 48 report a DTS. Packet loss is
    // `the_repair_does_not_touch_one_byte_of_coded_video`'s question, and it is
    // asked there against the coded data rather than against a timestamp
    // column that is allowed to be sparse.
    assert!(
        !after.is_empty(),
        "the output reported no decode timestamps at all"
    );
    let _ = std::fs::remove_file(&out);
}

/// The filter is applied to every rip, so it has to leave a healthy file's
/// timestamps exactly as they were -- not merely monotonic, IDENTICAL.
#[test]
fn a_healthy_file_keeps_the_timestamps_it_came_with() {
    if !have_ffmpeg() {
        return;
    }
    let pts = |p: &Path| -> Vec<i64> {
        let out = std::process::Command::new("ffprobe")
            .args([
                "-v",
                "error",
                "-select_streams",
                "v",
                "-show_entries",
                "packet=pts_time",
                "-of",
                "csv=p=0",
            ])
            .arg(p)
            .output()
            .expect("ffprobe");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.trim().trim_end_matches(',').parse::<f64>().ok())
            // Matroska's default timescale is a millisecond, so the comparison
            // is at millisecond resolution -- anything finer would be measuring
            // the container's granularity, not the filter's behaviour.
            .map(|v| (v * 1000.0).round() as i64)
            .collect()
    };
    let src = fixture("healthy.ts");
    let out = std::env::temp_dir().join(format!("ldb-repair-healthy-{}.mkv", std::process::id()));
    mux_one(&src, &out).expect("the mux");

    // In PACKET order, and only shifted to start at zero (`-avoid_negative_ts`
    // is the muxer's doing, not the repair's).
    //
    // This used to SORT both lists, on the belief that ffprobe walks a Matroska
    // in presentation order. It does not: both containers are walked in decode
    // order. What the sort was hiding is the repair giving every B-frame its
    // DECODE time as its display time -- the same set of instants, attached to
    // the wrong pictures. Found on a real disc by a full decode (2026-12-22).
    let normalise = |v: Vec<i64>| -> Vec<i64> {
        let base = v.iter().copied().min().unwrap_or(0);
        v.into_iter().map(|x| x - base).collect()
    };
    let before = normalise(pts(&src));
    let after = normalise(pts(&out));
    assert_eq!(before.len(), after.len(), "a frame was lost or invented");
    assert!(
        before.windows(2).any(|w| w[1] < w[0]),
        "the fixture has no B-frames, so it cannot show a lost display order"
    );
    assert_eq!(
        before, after,
        "the repair moved a healthy file's presentation times"
    );
    let _ = std::fs::remove_file(&out);
}

// ---------------------------------------------------------------------------
// The other muxer
// ---------------------------------------------------------------------------

fn have_mkvmerge() -> bool {
    if ldb_disc::rip::alt_muxer_available() {
        return true;
    }
    eprintln!("SKIPPED: mkvmerge is not on $PATH");
    false
}

/// mkvmerge numbers tracks 0,1,2 and carries the PID in `stream_id`.
///
/// This is the assertion that would have caught the bug this test was written
/// after: PIDs were passed where track numbers were wanted, mkvmerge answered
/// "a track with ID 4113 was requested but not found in the file", **exited 1**
/// -- the same code a perfectly healthy BD clip returns -- and wrote a file
/// with no labels on it at all. Survivable and silent.
#[test]
fn mkvmerge_track_numbers_are_not_pids() {
    if !have_mkvmerge() {
        return;
    }
    let found = ldb_disc::rip::identify_alt(&fixture("healthy.ts")).expect("identify");
    assert_eq!(
        found.len(),
        2,
        "the fixture has one video and one audio track"
    );
    // mkvmerge's own ids, dense from zero...
    let mut numbers: Vec<usize> = found.iter().map(|t| t.index).collect();
    numbers.sort_unstable();
    assert_eq!(numbers, vec![0, 1]);
    // ...and the PIDs, which are the fixture's and are nothing like them.
    let mut pids: Vec<u32> = found.iter().map(|t| t.id).collect();
    pids.sort_unstable();
    assert_eq!(pids, vec![0x100, 0x101]);
    assert!(
        pids.iter().all(|p| !numbers.contains(&(*p as usize))),
        "if these ever coincided this test would stop proving anything"
    );
}

/// The labels have to survive the second backend too, or a title muxed by the
/// fallback loses its languages while claiming success.
#[test]
fn the_other_muxer_labels_the_same_tracks_the_same_way() {
    if !have_ffmpeg() || !have_mkvmerge() {
        return;
    }
    let src = fixture("backwards-dts.ts");
    let probed = ldb_disc::rip::probe_streams(&src).expect("probe");
    let video = probed
        .iter()
        .find(|p| p.codec_type == "video")
        .expect("a video stream");
    let audio = probed
        .iter()
        .find(|p| p.codec_type == "audio")
        .expect("an audio stream");
    let tracks = vec![
        ldb_disc::rip::OutTrack {
            pid: video.id,
            codec_type: "video".into(),
            language: String::new(),
            title: "H.264".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
        ldb_disc::rip::OutTrack {
            pid: audio.id,
            codec_type: "audio".into(),
            language: "eng".into(),
            title: "DD Stereo English".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
    ];
    let seg = ldb_disc::rip::Segment {
        clip: "fixture".into(),
        file: src.clone(),
        in_time: 0,
        out_time: 0,
        whole: true,
        one_clock: true,
        payload: ldb_disc::extract::Payload::Plain,
    };
    let out = std::env::temp_dir().join(format!("ldb-alt-{}.mkv", std::process::id()));
    let said = ldb_disc::rip::mux_alt(std::slice::from_ref(&seg), None, &out, &tracks)
        .unwrap_or_else(|e| panic!("mkvmerge: {e}"));
    assert!(said.contains("copied the streams"), "{said}");

    let got = std::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=index,codec_type:stream_tags=language,title",
            "-of",
            "json",
        ])
        .arg(&out)
        .output()
        .expect("ffprobe");
    let text = String::from_utf8_lossy(&got.stdout);
    assert!(
        text.contains("DD Stereo English"),
        "the audio track lost its name: {text}"
    );
    assert!(
        text.contains("\"language\": \"eng\""),
        "the audio track lost its language: {text}"
    );
    let _ = std::fs::remove_file(&out);
}

// ---------------------------------------------------------------------------
// Mapping a track plan through the concat demuxer
// ---------------------------------------------------------------------------

/// A segmented title must reach ffmpeg with its tracks, not fall back.
///
/// # The bug this pins
///
/// `mux` named streams on the command line by PID — `-map 0:i:4113` — under a
/// comment promising that a track plan puts the output in the DISC's order.
/// **The concat demuxer does not preserve stream ids.** MEASURED on a two-file
/// concat of an MPEG-TS whose PIDs are `0x100` and `0x101`: probed directly,
/// ffprobe reports `id=0x100`; probed through `-f concat`, `id=N/A` for every
/// stream. So the map matched nothing and ffmpeg refused the whole title with
/// `Stream map '' matches no streams.`
///
/// It was live on **every multi-segment Blu-ray title** — which is most of them,
/// since a modern disc fragments its feature — and invisible, because the
/// mkvmerge fallback caught the refusal and produced a file anyway. The visible
/// symptom was one line, `ffmpeg refused (...); trying mkvmerge`, on a rip that
/// then succeeded. The promise about disc order was simply never kept there.
///
/// Found only by ripping a real Blu-ray; no test reached it, because every
/// existing mux test uses a single segment.
#[test]
fn a_two_segment_title_maps_its_tracks_instead_of_refusing() {
    if !have_ffmpeg() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("ldb_concat_map_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Two identical parts, as a segmented title's clips are: same layout, and
    // concat requires that.
    let part = dir.join("part.ts");
    let made = std::process::Command::new("ffmpeg")
        .args([
            "-v",
            "error",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=320x240:rate=25:duration=1",
            "-f",
            "lavfi",
            "-i",
            "sine=duration=1",
            "-map",
            "0:v",
            "-map",
            "1:a",
            "-c:v",
            "mpeg2video",
            "-b:v",
            "1M",
            "-c:a",
            "ac3",
            "-mpegts_start_pid",
            "256",
            "-f",
            "mpegts",
        ])
        .arg(&part)
        .status()
        .unwrap();
    assert!(made.success(), "could not build the fixture");

    let probed = ldb_disc::rip::probe_streams(&part).expect("probe the part directly");
    // The premise: ids ARE visible on a direct input. If this ever stops being
    // true the test below would pass for the wrong reason.
    assert_eq!(probed.len(), 2, "video + audio");
    let video = probed
        .iter()
        .find(|p| p.codec_type == "video")
        .expect("a video stream");
    let audio = probed
        .iter()
        .find(|p| p.codec_type == "audio")
        .expect("an audio stream");

    let seg = |n: &str| ldb_disc::rip::Segment {
        clip: n.into(),
        file: part.clone(),
        in_time: 0,
        out_time: 0,
        whole: true,
        one_clock: true,
        payload: ldb_disc::extract::Payload::Plain,
    };
    // Deliberately AUDIO FIRST: the disc's order, not the container's, is what
    // the plan is for -- and it is the thing that silently stopped happening.
    let tracks = vec![
        ldb_disc::rip::OutTrack {
            pid: audio.id,
            codec_type: "audio".into(),
            language: "eng".into(),
            title: "the disc's first track".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
        ldb_disc::rip::OutTrack {
            pid: video.id,
            codec_type: "video".into(),
            language: String::new(),
            title: "the picture".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
    ];

    let out = dir.join("joined.mkv");
    let said = ldb_disc::rip::mux(&[seg("a"), seg("b")], None, &out, 2.0, &tracks)
        .expect("a two-segment mux must not be refused");
    assert!(out.is_file(), "{said}");

    // Asked of ffprobe directly, NOT through `rip::probe_streams`: that helper
    // joins on stream id and drops anything without one, and a Matroska stream
    // has no id at all -- so it reports zero streams for a perfectly good .mkv.
    // (It cost this test a false failure before the distinction was noticed.)
    let listed = std::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=codec_type:stream_tags=title",
            "-of",
            "csv=p=0",
        ])
        .arg(&out)
        .output()
        .expect("ffprobe the output");
    let text = String::from_utf8_lossy(&listed.stdout);
    let rows: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(rows.len(), 2, "both tracks survived the join: {text:?}");
    // The ORDER is the plan's, which is the whole promise that was being broken.
    assert!(
        rows[0].starts_with("audio"),
        "the disc's first track is first: {text:?}"
    );
    assert!(rows[1].starts_with("video"), "{text:?}");
    // And the names came from the disc's table, not from the container.
    assert!(text.contains("the disc's first track"), "{text:?}");
    assert!(text.contains("the picture"), "{text:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The streaming muxer
// ---------------------------------------------------------------------------

/// A title fed through a pipe comes out with its tracks, in the disc's order.
///
/// # Why this needed its own test
///
/// `spawn_streaming_mux` is how a rip avoids needing twice the size of the
/// film, and it was written with no coverage at all — the only thing exercising
/// it was a Blu-ray, which then became unavailable mid-session when the drive
/// stopped returning decrypted content. New code whose only test is a disc in a
/// drive is untested code.
///
/// The property that matters here is the one the file path gets from probing:
/// a piped input KEEPS its stream ids, so `-map 0:i:<pid>` selects, and the
/// output order is the plan's rather than the container's. That is the whole
/// reason streaming is not a downgrade.
#[test]
fn a_piped_title_keeps_its_tracks_and_the_discs_order() {
    if !have_ffmpeg() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("ldb_stream_mux_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let part = dir.join("part.ts");
    assert!(
        std::process::Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-y",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=320x240:rate=25:duration=1",
                "-f",
                "lavfi",
                "-i",
                "sine=duration=1",
                "-map",
                "0:v",
                "-map",
                "1:a",
                "-c:v",
                "mpeg2video",
                "-b:v",
                "1M",
                "-c:a",
                "ac3",
                "-mpegts_start_pid",
                "256",
                "-f",
                "mpegts"
            ])
            .arg(&part)
            .status()
            .unwrap()
            .success(),
        "could not build the fixture"
    );
    let probed = ldb_disc::rip::probe_streams(&part).expect("probe the fixture");
    let video = probed
        .iter()
        .find(|p| p.codec_type == "video")
        .expect("video");
    let audio = probed
        .iter()
        .find(|p| p.codec_type == "audio")
        .expect("audio");

    // AUDIO FIRST on purpose: the disc's order, not the container's.
    let tracks = vec![
        ldb_disc::rip::OutTrack {
            pid: audio.id,
            codec_type: "audio".into(),
            language: "eng".into(),
            title: "the disc's first track".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
        ldb_disc::rip::OutTrack {
            pid: video.id,
            codec_type: "video".into(),
            language: String::new(),
            title: "the picture".into(),
            default: true,
            forced: false,
            unexpected: false,
        },
    ];

    let out = dir.join("streamed.mkv");
    let mut child =
        ldb_disc::rip::spawn_streaming_mux(&out, None, 2.0, &tracks).expect("spawn the muxer");
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().expect("the muxer must give us stdin");
        // TWO copies, as a segmented title arrives: MPEG-TS concatenates at the
        // byte level, which is what makes feeding a title as one stream legal.
        let bytes = std::fs::read(&part).unwrap();
        stdin.write_all(&bytes).unwrap();
        stdin.write_all(&bytes).unwrap();
    }
    let done = child.wait_with_output().expect("wait for the muxer");
    assert!(
        done.status.success(),
        "the streaming mux refused: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(out.is_file(), "no output was written");

    // Asked of ffprobe directly: `rip::probe_streams` joins on stream id and a
    // Matroska stream has none, so it reports zero streams for a good .mkv.
    let listed = std::process::Command::new("ffprobe")
        .args([
            "-v",
            "error",
            "-show_entries",
            "stream=codec_type:stream_tags=title",
            "-of",
            "csv=p=0",
        ])
        .arg(&out)
        .output()
        .expect("ffprobe the output");
    let text = String::from_utf8_lossy(&listed.stdout);
    let rows: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(rows.len(), 2, "both tracks survived the pipe: {text:?}");
    assert!(
        rows[0].starts_with("audio"),
        "the disc's first track is first: {text:?}"
    );
    assert!(rows[1].starts_with("video"), "{text:?}");
    assert!(
        text.contains("the disc's first track"),
        "labels survive: {text:?}"
    );
    assert!(text.contains("the picture"), "{text:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// The intermediates a rip leaves behind are REMOVED when the cleanup runs.
///
/// Exercised on the same fixture bytes the mux tests use, written under a
/// real clip name the way a rip would have left them, plus the concat list
/// the multi-segment mux builds. This is the half of the old rule that
/// changed: a rip whose mux was attempted and did not produce a container no
/// longer leaves gigabytes of `.m2ts` beside its error. The OUTPUT file is
/// deliberately not the cleanup's business — the streaming path's `discard`
/// owns that one, and the distinction is asserted rather than assumed.
#[test]
fn the_rip_discards_its_intermediates() {
    let dir = std::env::temp_dir().join(format!("ldb-discard-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let clip = dir.join("00304.m2ts");
    std::fs::copy(fixture("healthy.ts"), &clip).unwrap();
    let output = dir.join("disc_t00.mkv");
    std::fs::write(
        &output,
        b"not really an mkv -- the cleanup must not touch it",
    )
    .unwrap();
    std::fs::write(dir.join("disc_t00.concat.txt"), b"file '00304.m2ts'\n").unwrap();
    let segment = ldb_disc::rip::Segment {
        clip: "00304".into(),
        file: clip.clone(),
        in_time: 0,
        out_time: 0,
        whole: true,
        one_clock: true,
        payload: ldb_disc::extract::Payload::Decrypted {
            source: "the test".into(),
            tail: 0,
        },
    };
    ldb_disc::rip::discard_intermediates(&[segment], &output);
    assert!(!clip.exists(), "the .m2ts intermediate is gone");
    assert!(
        !dir.join("disc_t00.concat.txt").exists(),
        "the concat list is gone"
    );
    assert!(output.exists(), "the output file is left for its own owner");
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------
// Display times, packet by packet
// ---------------------------------------------------------------------------

/// Display times of one kind of stream in packet order, from its earliest, in ms.
fn shown(file: &Path, kind: &str) -> Vec<i64> {
    let out = std::process::Command::new("ffprobe")
        .args(["-v", "error", "-select_streams", kind])
        .args(["-show_entries", "packet=pts_time", "-of", "csv=p=0"])
        .arg(file)
        .output()
        .expect("ffprobe");
    let v: Vec<i64> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().trim_end_matches(',').parse::<f64>().ok())
        .map(|v| (v * 1000.0).round() as i64)
        .collect();
    let base = v.iter().copied().min().unwrap_or(0);
    v.into_iter().map(|x| x - base).collect()
}

/// A damaged DTS is repaired without moving the picture it belongs to: ffmpeg's
/// own correction used to carry that frame half a day away.
#[test]
fn a_damaged_clip_shows_every_frame_when_the_disc_says() {
    if !have_ffmpeg() {
        return;
    }
    let src = fixture("backwards-dts.ts");
    let out = std::env::temp_dir().join(format!("ldb-repair-shown-{}.mkv", std::process::id()));
    mux_one(&src, &out).expect("the mux");
    for kind in ["v", "a"] {
        let (want, got) = (shown(&src, kind), shown(&out, kind));
        assert_eq!(want.len(), got.len(), "{kind}: a packet was lost");
        // A Matroska time is rounded to 1 ms, and so is each list's start.
        let moved = want.iter().zip(&got).filter(|(a, b)| (*a - *b).abs() > 2);
        assert_eq!(moved.count(), 0, "{kind}: {want:?} became {got:?}");
    }
    let _ = std::fs::remove_file(&out);
}

/// Two clips down one pipe play back to back, as the disc lays them out.
#[test]
fn piped_clips_follow_each_other_without_a_hole() {
    use ldb_disc::clpi::{AtcSequence, Clpi, StcSequence};
    use std::io::Write;
    if !have_ffmpeg() {
        return;
    }
    // The fixture as a disc holds it: 4 bytes of arrival time before each packet.
    let ts = std::fs::read(fixture("healthy.ts")).unwrap();
    let m2ts: Vec<u8> = ts
        .chunks_exact(188)
        .flat_map(|p| [0u8; 4].into_iter().chain(p.iter().copied()))
        .collect();
    // 50 frames of 40 ms, the first shown at 1.48 s, at 45 kHz.
    let clip = Clpi {
        atc_sequences: vec![AtcSequence {
            spn_start: 0,
            offset_stc_id: 0,
            stc: vec![StcSequence {
                pcr_pid: 0x100,
                spn_start: 0,
                presentation_start: 66_600,
                presentation_end: 66_600 + 90_000,
            }],
        }],
        ..Default::default()
    };
    let out = std::env::temp_dir().join(format!("ldb-piped-join-{}.mkv", std::process::id()));
    let mut child = ldb_disc::rip::spawn_streaming_mux(&out, None, 4.0, &[]).expect("the muxer");
    let mut stdin = child.stdin.take().unwrap();
    let mut clock = ldb_disc::retime::TitleClock::default();
    for _ in 0..2 {
        let mut w = ldb_disc::retime::Retimer::new(&mut stdin, clock.follow(&clip).unwrap());
        w.write_all(&m2ts).unwrap();
        w.finish().unwrap();
    }
    drop(stdin);
    let done = child.wait_with_output().unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let got = shown(&out, "v");
    assert!(
        got.windows(2).any(|w| w[1] < w[0]),
        "the display order of B-frames was lost"
    );
    let mut order = got.clone();
    order.sort_unstable();
    assert_eq!(order.len(), 100, "a frame was lost");
    assert!(
        order.windows(2).all(|w| (39..=41).contains(&(w[1] - w[0]))),
        "frames are not 40 ms apart across the join: {order:?}"
    );
    let _ = std::fs::remove_file(&out);
}
