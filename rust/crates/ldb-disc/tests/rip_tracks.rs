//! The track plan: what a rip puts in the container, and what it calls it.
//!
//! # Why these are unit tests and not a rip
//!
//! Every fact here is a JOIN between two tables the disc wrote, and a join is
//! exactly the kind of code that is right on the disc in the drive and wrong on
//! the next one. The measurements that produced these expectations came off
//! real discs (see `rip.rs`'s header); what is asserted here is that the join
//! survives the cases a real disc will eventually present -- a declared stream
//! the file does not carry, an undeclared stream it does, a language the disc
//! left blank.

use ldb_disc::ifo::{DvdAudioAttr, DvdAudioFormat, DvdSubpAttr};
use ldb_disc::mpls::{Stream, StreamKind};
use ldb_disc::rip::{dvd_tracks, keep_present, plan_tracks, ProbedStream};
use ldb_disc::tracks;

fn probed(index: usize, id: u32, kind: &str, name: &str) -> ProbedStream {
    ProbedStream {
        index,
        id,
        codec_type: kind.into(),
        codec_name: name.into(),
    }
}

fn stream(kind: StreamKind, pid: u16, coding: u8, language: &str) -> Stream {
    Stream {
        kind,
        pid,
        coding,
        codec: String::new(),
        resolution: String::new(),
        frame_rate: String::new(),
        aspect: String::new(),
        language: language.into(),
    }
}

/// The ordinary case: the disc's table and the container agree.
#[test]
fn the_disc_decides_the_order_and_the_names() {
    // 0x1011 video, 0x1100 English AC-3, 0x1101 French AC-3 -- the shape of
    // every Blu-ray, and the order is the disc's, not the demuxer's.
    let declared = tracks::offer(&[
        stream(StreamKind::Audio, 0x1100, 0x81, "eng"),
        stream(StreamKind::Video, 0x1011, 0x1b, ""),
        stream(StreamKind::Audio, 0x1101, 0x81, "fra"),
    ]);
    let (plan, notes) = plan_tracks(
        &declared,
        &[
            probed(0, 0x1100, "audio", "ac3"),
            probed(1, 0x1101, "audio", "ac3"),
            probed(2, 0x1011, "video", "h264"),
        ],
    );
    assert!(
        notes.is_empty(),
        "nothing disagreed, so there is nothing to say: {notes:?}"
    );
    // `offer` groups by kind, so video comes first however the STN listed it.
    let pids: Vec<u32> = plan.iter().map(|t| t.pid).collect();
    assert_eq!(pids, vec![0x1011, 0x1100, 0x1101]);
    assert_eq!(plan[1].language, "eng");
    assert_eq!(plan[2].language, "fra");
    // One default per kind, and it is the disc's first -- EXCEPT video,
    // which the reference implementation never flags: measured against
    // makemkvcon's own listing (SINFO field 38, all 143 ALIEN and 19 IDAHO
    // titles), a `d` lands on the first audio and on a subtitle's forced-only
    // twin and never on a video track.
    assert!(!plan[0].default, "a video track is never the default");
    assert!(
        plan[1].default,
        "the disc's first audio is the default audio"
    );
    assert!(!plan[2].default, "the second audio is not also a default");
}

/// A derived track has no PID of its own and cannot be produced by a copy.
#[test]
fn a_derived_track_is_never_mapped() {
    // TrueHD carries an AC-3 core, so `offer` returns two rows on ONE pid.
    let declared = tracks::offer(&[stream(StreamKind::Audio, 0x1100, 0x83, "eng")]);
    assert_eq!(declared.len(), 2, "the core is offered as its own track");
    let (plan, _) = plan_tracks(&declared, &[probed(0, 0x1100, "audio", "truehd")]);
    assert_eq!(plan.len(), 1, "but only the stream as muxed is mapped");
    assert_eq!(plan[0].pid, 0x1100);
}

/// The forced-only PGS twin is the forced track — and only it.
///
/// The MPLS STN carries no per-stream forced bit (every ALIEN stream entry's
/// reserved bytes are zero, and neither libbluray nor the decompile-derived
/// libfreemkv parses one), so the forced fact comes from the twin's own
/// definition. MakeMKV's listing agrees from the other side: SINFO field 38
/// never marks a full PGS track `f` across all 162 captured titles.
#[test]
fn the_forced_only_twin_is_the_forced_track() {
    let declared = tracks::offer(&[
        stream(StreamKind::Video, 0x1011, 0x1b, ""),
        stream(StreamKind::Subtitle, 0x12a0, 0x90, "eng"),
    ]);
    let (full, twin) = (
        declared
            .iter()
            .find(|t| t.origin == tracks::Origin::AsMuxed)
            .unwrap(),
        declared
            .iter()
            .find(|t| t.origin == tracks::Origin::ForcedOnly)
            .unwrap(),
    );
    assert!(
        !full.forced,
        "the full stream carries normal AND forced captions"
    );
    assert!(twin.forced, "the twin is the forced variant");
}

/// The disposition string a muxer is handed, over the whole matrix.
///
/// ffmpeg spells it `+`-joined with `0` for none; mkvmerge takes the same
/// facts as two separate flags. The mapping is exercised on every rip for
/// `default`; `forced` has no disc-side trigger today (see
/// `OutTrack::forced`), which is exactly why the mapping is pinned here.
#[test]
fn the_disposition_mapping_is_total() {
    let mk = |default: bool, forced: bool| ldb_disc::rip::OutTrack {
        pid: 0x12a0,
        codec_type: "subtitle".into(),
        language: "eng".into(),
        title: String::new(),
        default,
        forced,
        unexpected: false,
    };
    use ldb_disc::rip::disposition;
    assert_eq!(disposition(&mk(false, false)), "0", "no flags at all");
    assert_eq!(disposition(&mk(true, false)), "default");
    assert_eq!(disposition(&mk(false, true)), "forced");
    assert_eq!(disposition(&mk(true, true)), "default+forced");
}

/// A stream the disc promises and the file does not have must not be mapped:
/// ffmpeg aborts the whole mux with "matches no streams".
#[test]
fn a_declared_stream_the_file_lacks_is_reported_and_dropped() {
    let declared = tracks::offer(&[
        stream(StreamKind::Video, 0x1011, 0x1b, ""),
        stream(StreamKind::Audio, 0x1100, 0x81, "eng"),
        stream(StreamKind::Audio, 0x1102, 0x86, "deu"),
    ]);
    let (plan, notes) = plan_tracks(
        &declared,
        &[
            probed(0, 0x1011, "video", "h264"),
            probed(1, 0x1100, "audio", "ac3"),
        ],
    );
    assert_eq!(plan.len(), 2);
    assert!(plan.iter().all(|t| t.pid != 0x1102));
    assert_eq!(notes.len(), 1);
    assert!(
        notes[0].contains("0x1102"),
        "the note names the missing pid: {}",
        notes[0]
    );
}

/// The opposite direction, and the one that matters more: content the disc's
/// table forgot is still carried. Dropping it would be silent data loss.
#[test]
fn an_undeclared_stream_is_carried_unlabelled_and_never_dropped() {
    let declared = tracks::offer(&[stream(StreamKind::Video, 0x1011, 0x1b, "")]);
    let (plan, notes) = plan_tracks(
        &declared,
        &[
            probed(0, 0x1011, "video", "h264"),
            probed(1, 0x1200, "subtitle", "hdmv_pgs_subtitle"),
        ],
    );
    assert_eq!(
        plan.len(),
        2,
        "the unexpected stream is still in the output"
    );
    assert!(plan[1].unexpected);
    assert!(plan[1].title.is_empty(), "it is not given an invented name");
    // The same rule reaches the unexpected: the SUBTITLE is the first of its
    // kind and so the default; the declared video is never flagged.
    assert!(
        plan[1].default,
        "an unexpected subtitle is still the first subtitle"
    );
    assert!(!plan[0].default, "and the video is still not the default");
    assert_eq!(notes.len(), 1);
    assert!(notes[0].contains("carried, unlabelled"), "{}", notes[0]);
}

/// A DVD's audio table and its chain's control words, joined.
#[test]
fn a_dvd_audio_slot_becomes_its_substream_id() {
    let audio = vec![
        DvdAudioAttr {
            format: DvdAudioFormat::Ac3,
            channels: 6,
            language: "en".into(),
        },
        DvdAudioAttr {
            format: DvdAudioFormat::Dts,
            channels: 6,
            language: "en".into(),
        },
        DvdAudioAttr {
            format: DvdAudioFormat::Ac3,
            channels: 2,
            language: String::new(),
        },
    ];
    let subp = vec![DvdSubpAttr {
        language: "en".into(),
    }];
    // The chain plays slots 0, 1 and 2, carried as substreams 0, 0 and 2 --
    // deliberately NOT equal to the slot, because the two are separate fields
    // and a disc is allowed to make them differ.
    let plan = dvd_tracks(&audio, &subp, &[(0, 0), (1, 0), (2, 2)], &[(0, 0)]);
    let ids: Vec<u32> = plan.iter().map(|t| t.pid).collect();
    assert_eq!(
        ids,
        vec![0x1E0, 0x80, 0x88, 0x82, 0x20],
        "video, AC-3 #0, DTS #0 (a different base), AC-3 #2, subpicture #0"
    );
    assert_eq!(plan[1].title, "DD 6ch en");
    assert_eq!(plan[2].title, "DTS 6ch en");
    // A blank language is left blank rather than guessed at.
    assert_eq!(plan[3].title, "DD 2ch");
    assert!(plan[3].language.is_empty());
    assert_eq!(plan[4].codec_type, "subtitle");
}

/// The DVD intersection has the same both-ways guarantee as the Blu-ray join.
#[test]
fn a_dvd_track_the_vob_lacks_is_dropped_and_an_extra_one_is_kept() {
    let declared = dvd_tracks(
        &[DvdAudioAttr {
            format: DvdAudioFormat::Ac3,
            channels: 6,
            language: "en".into(),
        }],
        &[],
        &[(0, 0)],
        &[],
    );
    let (plan, notes) = keep_present(
        &declared,
        &[
            probed(0, 0x1E0, "video", "mpeg2video"),
            probed(1, 0x21, "subtitle", "dvd_subtitle"),
        ],
    );
    let ids: Vec<u32> = plan.iter().map(|t| t.pid).collect();
    assert_eq!(
        ids,
        vec![0x1E0, 0x21],
        "the promised AC-3 is gone, the surprise subtitle stays"
    );
    assert_eq!(notes.len(), 2);
    assert!(notes.iter().any(|n| n.contains("does not carry it")));
    assert!(notes.iter().any(|n| n.contains("carried, unlabelled")));
}

/// The DVD attribute tables, read out of bytes laid out as the specification
/// says. Synthesised rather than taken from a disc, because the point is the
/// OFFSETS -- and an offset that is wrong by eight bytes reads a neighbouring
/// field and produces a plausible answer, which is the failure mode this
/// guards.
#[test]
fn the_vts_attribute_tables_are_read_at_the_specified_offsets() {
    let mut b = vec![0u8; 0x400];
    b[..12].copy_from_slice(b"DVDVIDEO-VTS");
    b[0x203] = 2; // two audio streams
                  // slot 0: AC-3 (format 0), 6 channels (stored as 5), "en"
    b[0x204] = 0 << 5;
    b[0x205] = 5;
    b[0x206] = b'e';
    b[0x207] = b'n';
    // slot 1: DTS (format 6), 6 channels, "fr"
    b[0x20C] = 6 << 5;
    b[0x20D] = 5;
    b[0x20E] = b'f';
    b[0x20F] = b'r';
    b[0x255] = 1; // one sub-picture stream
    b[0x258] = b'e';
    b[0x259] = b'n';

    let a = ldb_disc::ifo::vts_audio_attrs(&b);
    assert_eq!(a.len(), 2);
    assert_eq!(
        a[0],
        DvdAudioAttr {
            format: DvdAudioFormat::Ac3,
            channels: 6,
            language: "en".into()
        }
    );
    assert_eq!(
        a[1],
        DvdAudioAttr {
            format: DvdAudioFormat::Dts,
            channels: 6,
            language: "fr".into()
        }
    );
    let s = ldb_disc::ifo::vts_subp_attrs(&b);
    assert_eq!(
        s,
        vec![DvdSubpAttr {
            language: "en".into()
        }]
    );
}

/// A count field a damaged header inflated must not walk off the table.
#[test]
fn an_impossible_stream_count_is_clamped_not_trusted() {
    let mut b = vec![0u8; 0x400];
    b[0x203] = 200;
    b[0x255] = 200;
    assert!(ldb_disc::ifo::vts_audio_attrs(&b).len() <= 8);
    assert!(ldb_disc::ifo::vts_subp_attrs(&b).len() <= 32);
    // And a short buffer yields nothing rather than panicking.
    assert!(ldb_disc::ifo::vts_audio_attrs(&[0u8; 16]).is_empty());
    assert!(ldb_disc::ifo::vts_subp_attrs(&[0u8; 16]).is_empty());
}

/// Bytes the disc controls must not reach a Matroska language tag.
#[test]
fn a_language_field_that_is_not_two_letters_comes_out_empty() {
    let mut b = vec![0u8; 0x400];
    b[0x203] = 2;
    b[0x206] = 0x00; // the common "unset" case
    b[0x207] = 0x00;
    b[0x20E] = 0xff; // and outright garbage
    b[0x20F] = 0x01;
    let a = ldb_disc::ifo::vts_audio_attrs(&b);
    assert!(a[0].language.is_empty());
    assert!(a[1].language.is_empty());
}

// ---------------------------------------------------------------------------
// The regression, taken off a real disc
// ---------------------------------------------------------------------------
//
// TWELVE_ANGRY_MEN (DVD-Video 1.1, region 2/4, CSS), `/dev/sr1`, title 2 --
// a 140 MiB trailer that declares exactly what the feature declares and rips
// in under a minute, which is why it is the fixture and the 5.4 GB feature is
// not.
//
// The IFO's tables:  5 audio (AC-3, en de fr it es), 12 subpicture
//                    (en en de de fr it es nl sv fi no da).
// What `ffprobe -show_entries stream=index,id,codec_type,codec_name` really
// reported for the ripped `.vob`, VERBATIM, with a probe window covering the
// whole file:
//
//     0  data      dvd_nav_packet  0x1bf
//     1  video     mpeg2video      0x1e0
//     2..6   audio ac3             0x80 0x81 0x82 0x83 0x84
//     7..18  subtitle dvd_subtitle 0x20 .. 0x2b
//
// Three separate bugs were live against this exact list, and each one is
// asserted below. All three were invisible to the suite as it stood, because
// nothing in it had ever been shown what ffprobe actually says about a VOB.

/// The disc's own declaration, as `dvd.rs` builds it from the IFO.
fn twelve_angry_men_declared() -> Vec<ldb_disc::rip::OutTrack> {
    let audio: Vec<DvdAudioAttr> = ["en", "de", "fr", "it", "es"]
        .iter()
        .map(|l| DvdAudioAttr {
            format: DvdAudioFormat::Ac3,
            channels: 2,
            language: (*l).into(),
        })
        .collect();
    let subp: Vec<DvdSubpAttr> = [
        "en", "en", "de", "de", "fr", "it", "es", "nl", "sv", "fi", "no", "da",
    ]
    .iter()
    .map(|l| DvdSubpAttr {
        language: (*l).into(),
    })
    .collect();
    let audio_slots: Vec<(u8, u8)> = (0..5u8).map(|n| (n, n)).collect();
    let subp_slots: Vec<(u8, u8)> = (0..12u8).map(|n| (n, n)).collect();
    dvd_tracks(&audio, &subp, &audio_slots, &subp_slots)
}

/// What ffprobe reported for the ripped `.vob`, transcribed.
fn twelve_angry_men_probed() -> Vec<ProbedStream> {
    let mut v = vec![
        probed(0, 0x1bf, "data", "dvd_nav_packet"),
        probed(1, 0x1e0, "video", "mpeg2video"),
    ];
    for n in 0..5 {
        v.push(probed(2 + n, 0x80 + n as u32, "audio", "ac3"));
    }
    for n in 0..12 {
        v.push(probed(7 + n, 0x20 + n as u32, "subtitle", "dvd_subtitle"));
    }
    v
}

/// BUG 1 -- the video id was written without the start-code prefix.
///
/// `0xE0` is the DVD's stream id; ffprobe reports the full start code `0x1E0`.
/// The join missed, so the video was dropped from the declared side ("the IFO
/// declares MPEG-2 on stream 0xe0 and the VOB does not carry it") and re-added
/// from the probed side as an anonymous "unexpected" stream. The picture was
/// never lost -- only its identity, on every DVD ever ripped.
#[test]
fn the_dvd_video_track_joins_to_what_ffprobe_actually_reports() {
    let declared = twelve_angry_men_declared();
    assert_eq!(
        declared[0].pid, 0x1E0,
        "the declared video id is the start code"
    );

    let (plan, notes) = keep_present(&declared, &twelve_angry_men_probed());
    let video: Vec<_> = plan.iter().filter(|t| t.codec_type == "video").collect();
    assert_eq!(
        video.len(),
        1,
        "exactly one video track, not one dropped and one re-added"
    );
    assert!(
        !video[0].unexpected,
        "the video is recognised, not a surprise"
    );
    assert_eq!(
        video[0].title, "MPEG-2",
        "and it keeps the name the IFO gave it"
    );
    assert!(
        !notes
            .iter()
            .any(|n| n.contains("MPEG-2") && n.contains("does not carry")),
        "no note claims the VOB has no video: {notes:?}"
    );
}

/// BUG 2 -- twelve declared subtitles, all present, all reported missing.
///
/// The packets are real but sparse: on this title every one of the twelve has
/// its single PES packet at byte ~146.9 M of a 147.2 M file, far past ffprobe's
/// default 5 MB / 5 s discovery window. `keep_present` is right to drop a track
/// the file does not carry; what it could not do was tell that apart from a
/// track nobody had looked for. The window is now the file, so this list is
/// what a correct probe hands it.
#[test]
fn every_declared_subtitle_survives_when_the_probe_covers_the_file() {
    let declared = twelve_angry_men_declared();
    let (plan, notes) = keep_present(&declared, &twelve_angry_men_probed());

    let subs: Vec<_> = plan.iter().filter(|t| t.codec_type == "subtitle").collect();
    assert_eq!(subs.len(), 12, "all twelve, not none: {notes:?}");
    assert!(
        subs.iter().all(|t| !t.unexpected),
        "each is a DECLARED track, so each is named"
    );
    let langs: Vec<&str> = subs.iter().map(|t| t.language.as_str()).collect();
    assert_eq!(
        langs,
        ["en", "en", "de", "de", "fr", "it", "es", "nl", "sv", "fi", "no", "da"]
    );
    assert!(
        subs[0].default,
        "the disc's first subtitle is the default one"
    );

    let audio: Vec<_> = plan.iter().filter(|t| t.codec_type == "audio").collect();
    assert_eq!(
        audio.len(),
        5,
        "and all five audio tracks, in the disc's order"
    );
    assert_eq!(
        audio.iter().map(|t| t.pid).collect::<Vec<_>>(),
        vec![0x80, 0x81, 0x82, 0x83, 0x84]
    );
}

/// BUG 3 -- the navigation stream killed the mux.
///
/// `0x1BF` is `data / dvd_nav_packet`. It is in no IFO table, so the
/// carry-everything-undeclared rule mapped it, and Matroska answered `Could not
/// write header (incorrect codec parameters ?)` -- which is not a lost track but
/// a lost FILE: no `.mkv` at all, the rip falling back to the raw `.vob`.
#[test]
fn the_dvd_navigation_stream_is_left_out_and_said_so() {
    let (plan, notes) = keep_present(&twelve_angry_men_declared(), &twelve_angry_men_probed());
    assert!(
        !plan.iter().any(|t| t.pid == 0x1bf),
        "the nav stream is not offered to the muxer"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.contains("0x1bf") && n.contains("left out")),
        "and its absence is explained, never silent: {notes:?}"
    );
    // The whole point of the exclusion: what remains is exactly the disc's own
    // eighteen tracks, in the disc's own order.
    assert_eq!(plan.len(), 1 + 5 + 12);
}

/// The two id namespaces, stated as the type now states them.
#[test]
fn a_private_substream_is_bare_and_an_elementary_stream_keeps_its_start_code() {
    use ldb_disc::ifo::PsCarriage;
    // AC-3 #0 and #2 ride in private stream 1: reported bare.
    assert_eq!(PsCarriage::PrivateSubstream(0x80).prober_id(0), 0x80);
    assert_eq!(PsCarriage::PrivateSubstream(0x80).prober_id(2), 0x82);
    // MPEG audio and video are ordinary streams: reported as the start code.
    assert_eq!(PsCarriage::Elementary(0xC0).prober_id(0), 0x1C0);
    assert_eq!(PsCarriage::Elementary(0xE0).prober_id(0), 0x1E0);
    // And the formats map to the right side of that line.
    assert_eq!(
        DvdAudioFormat::Ac3.carriage(),
        Some(PsCarriage::PrivateSubstream(0x80))
    );
    assert_eq!(
        DvdAudioFormat::Dts.carriage(),
        Some(PsCarriage::PrivateSubstream(0x88))
    );
    assert_eq!(
        DvdAudioFormat::Lpcm.carriage(),
        Some(PsCarriage::PrivateSubstream(0xA0))
    );
    assert_eq!(
        DvdAudioFormat::Mpeg1.carriage(),
        Some(PsCarriage::Elementary(0xC0))
    );
    assert_eq!(DvdAudioFormat::Other(7).carriage(), None);
}

// ---------------------------------------------------------------------------
// Free space, which decides whether a rip starts at all
// ---------------------------------------------------------------------------

/// `free_bytes` answers for a real directory and declines for a missing one.
///
/// # Why the "declines" half matters most
///
/// The caller treats `None` as *"could not read the free space -- carrying on"*,
/// deliberately: a filesystem that will not answer is a reason to proceed and
/// say so, not to refuse a rip that would have worked. That policy is only safe
/// if `None` really means "no answer" and never "zero bytes free" — a
/// `statvfs` failure mistaken for an answer of 0 would refuse every rip on the
/// machine.
///
/// The guard itself exists because of a measured outage: a rip aimed at a
/// 6.7 GB tmpfs filled it, and every later command in that shell failed with an
/// empty message because the harness could no longer write its own output.
#[test]
fn free_space_is_reported_for_a_real_directory_and_declined_for_a_missing_one() {
    let tmp = std::env::temp_dir();
    let here = ldb_disc::rip::free_bytes(&tmp);
    assert!(
        here.is_some(),
        "a real directory must answer: {}",
        tmp.display()
    );
    // Not asserting a magnitude -- that is the machine's business, not ours.
    // What must hold is that an answer is an answer.
    assert!(
        here.unwrap() > 0,
        "a writable temp dir with zero bytes free is not a useful fixture"
    );

    // A path that does not exist yields None, NOT Some(0). The difference is
    // the whole policy: None carries on, Some(0) would refuse everything.
    let missing = tmp.join("ldb-no-such-directory-6f3a9c21");
    assert!(
        !missing.exists(),
        "the fixture must not exist for this to mean anything"
    );
    assert_eq!(ldb_disc::rip::free_bytes(&missing), None);
}

// ---------------------------------------------------------------------------
// A volume label is disc-controlled input that ends up as a path
// ---------------------------------------------------------------------------

/// A hostile or empty volume label cannot escape the output directory.
///
/// # Why this is worth a test
///
/// `output_name` and `disc_slug` take the disc's own volume identifier and put
/// it in a filename. `output_name`'s doc says it plainly: *"a volume label is
/// disc-controlled input, and it ends up as a path"*. Nothing was asserting
/// that, and the failure would not be a crash — it would be a rip writing
/// outside the directory the person named.
///
/// The rule is a WHITELIST (alphanumerics, space, `-`, `_`), which is what makes
/// it safe against separators, dots and control characters at once, rather than
/// a blacklist that has to anticipate them.
#[test]
fn a_disc_controlled_label_cannot_escape_the_output_directory() {
    use ldb_disc::rip::{disc_slug, output_name};
    use std::path::Path;

    for hostile in [
        "../../etc/passwd",
        "/absolute/root",
        "..",
        ".",
        "a/b/c",
        "with\0nul",
        "new\nline",
        "quote\"and'apostrophe",
        "$(command) `substitution`",
    ] {
        let name = output_name(hostile, 0, "mkv");
        let slug = disc_slug(hostile);
        for (what, s) in [("output_name", &name), ("disc_slug", &slug)] {
            assert!(
                !s.contains('/'),
                "{what}({hostile:?}) = {s:?} contains a separator"
            );
            assert!(
                !s.contains('\\'),
                "{what}({hostile:?}) = {s:?} contains a separator"
            );
            assert!(
                !s.contains('\0'),
                "{what}({hostile:?}) = {s:?} contains a NUL"
            );
            assert!(
                !s.starts_with('.'),
                "{what}({hostile:?}) = {s:?} could be `..`"
            );
            // The decisive check: joined to a directory, it stays inside it.
            let joined = Path::new("/out").join(s);
            assert!(
                joined.starts_with("/out") && joined.components().count() == 3,
                "{what}({hostile:?}) escaped: {}",
                joined.display()
            );
        }
    }

    // An unnamed disc must still produce a component, or everything written
    // under it is silently reparented.
    assert!(!disc_slug("").is_empty(), "an empty label must not vanish");
    assert!(!output_name("", 3, "mkv").is_empty());

    // And the ordinary case still reads well.
    assert_eq!(
        output_name("TWELVE_ANGRY_MEN", 2, "mkv"),
        "TWELVE_ANGRY_MEN_t02.mkv"
    );
}

fn item(clip: &str, in_time: u32, out_time: u32) -> ldb_disc::mpls::PlayItem {
    ldb_disc::mpls::PlayItem {
        clip: clip.into(),
        codec: "M2TS".into(),
        in_time,
        out_time,
        streams: Vec::new(),
    }
}

#[test]
fn chapters_are_placed_on_the_output_timeline_not_at_raw_clip_timestamps() {
    use ldb_disc::mpls::{Mark, Mpls};
    // Clip A runs 1000..5000 (45 kHz), clip B 2000..4000, then A again.
    // Marks are in each item's CLIP timebase, as the disc writes them.
    let m = Mpls {
        items: vec![
            item("A", 1000, 5000),
            item("B", 2000, 4000),
            item("A", 1000, 5000),
        ],
        marks: vec![
            Mark {
                kind: 1,
                play_item: 0,
                at: 1000,
            },
            Mark {
                kind: 1,
                play_item: 0,
                at: 3000,
            },
            Mark {
                kind: 1,
                play_item: 1,
                at: 2000,
            },
            Mark {
                kind: 1,
                play_item: 2,
                at: 1000,
            }, // a repeat of A: same chapter
        ],
        ..Default::default()
    };
    let meta = ldb_disc::rip::ffmetadata(&m);
    let starts: Vec<&str> = meta.lines().filter(|l| l.starts_with("START=")).collect();
    // A starts at 0, B at A's 4000 -- B's mark at 2000 is B's own IN time.
    assert_eq!(starts, ["START=0", "START=2000", "START=4000"], "{meta}");
    assert!(
        meta.contains("END=6000"),
        "the last chapter ends at the unique-clip total: {meta}"
    );
}

#[test]
fn a_progress_record_reports_the_title_not_the_segment() {
    // Segment 2 of 3, 100 of its 400 bytes read, 1000 of the title before it.
    let bar = ldb_disc::rip::Bar::reading("00002.m2ts", 400, ldb_mmc::DiscFamily::Bd).within(
        ldb_disc::rip::Whole {
            done_before: 1000,
            total: 2000,
            index: 2,
            count: 3,
        },
    );
    let p = bar.progress(100);
    assert_eq!((p.done, p.total, p.segment), (1100, 2000, Some((2, 3))));
    assert!((p.fraction - 0.55).abs() < 1e-9);
    let line = serde_json::to_string(&p).unwrap();
    assert!(line.starts_with(r#"{"type":"progress""#), "{line}");
}
