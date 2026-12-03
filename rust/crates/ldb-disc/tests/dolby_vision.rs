//! Dual-layer Dolby Vision: the detection that keeps a second HEVC video
//! track out of the output.
//!
//! # What is tested, and why synthetically
//!
//! MakeMKV detects the case in its own muxer (docs/MUXING.md §3): a second
//! HEVC video track whose first packets carry the RPU NAL signature
//! `7f fe 80 01` — or a `dvcC`/`dvvC` configuration box — is the enhancement
//! layer of a profile-7 disc, and it merges that layer into the first track
//! and drops the second. This port copies streams and cannot merge, so the
//! case is detected and the title REFUSED: the deliverable is the refusal,
//! and a refusal is only as good as its detector.
//!
//! No committed fixture carries a dual-layer DV title (ALIEN and IDAHO are
//! H.264/HEVC single-layer discs), so the detection is exercised on
//! synthetic bytes: a hand-built BDAV clip whose transport packets are
//! constructed packet by packet, and a hand-built MPLS whose STN table names
//! the enhancement layer the way the format's eighth stream group does. The
//! byte shapes are the format's own — 192-byte BDAV units, the STN group
//! order libbluray walks — not invented ones.

use std::collections::BTreeMap;

use ldb_disc::mpls::{self, StreamKind};
use ldb_disc::rip::{
    clip_pid_payloads, dolby_vision_dual_layer, payload_carries_dolby_vision, DOLBY_VISION_RPU_NAL,
};
use ldb_disc::tracks;

/// One BDAV unit: 4-byte TP extra header, then a 188-byte TS packet carrying
/// `payload` on `pid`.
fn bdav_unit(pid: u16, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 184, "the test builds payload-only packets");
    let mut pkt = vec![0u8; 188];
    pkt[0] = 0x47;
    pkt[1..3].copy_from_slice(&(pid | 0x4000).to_be_bytes()); // payload_unit_start
    pkt[3] = 0x10; // payload only, no adaptation field
    pkt[4..4 + payload.len()].copy_from_slice(payload);
    let mut unit = vec![0u8; 4]; // TP extra header (arrival timestamp)
    unit.extend_from_slice(&pkt);
    unit
}

/// An HEVC access-unit head as it stands in a PES payload: an AUD, a slice,
/// and then — the case under test — an RPU NAL, start-code prefixed.
fn hevc_payload_with_rpu() -> Vec<u8> {
    let mut v = vec![0x00, 0x00, 0x01, 0x46, 0x01]; // AUD (type 35)
    v.extend_from_slice(&[0x00, 0x00, 0x01, 0x26, 0x01]); // an IDR slice
    v.extend_from_slice(&[0x00, 0x00, 0x01]);
    v.extend_from_slice(&DOLBY_VISION_RPU_NAL);
    v
}

/// The RPU signature, on its own, is recognised.
#[test]
fn the_rpu_nal_signature_is_recognised() {
    assert!(payload_carries_dolby_vision(&DOLBY_VISION_RPU_NAL));
    assert!(payload_carries_dolby_vision(&hevc_payload_with_rpu()));
    // A plain slice stream is not.
    assert!(!payload_carries_dolby_vision(&[
        0x00, 0x00, 0x01, 0x26, 0x01, 0xaa, 0xbb
    ]));
}

/// A `dvcC` configuration box is recognised, wherever it stands in the
/// payload — the second of MakeMKV's two evidence forms.
#[test]
fn a_dolby_vision_configuration_box_is_recognised() {
    let mut payload = vec![0x00, 0x00, 0x01, 0x4e, 0x01, 0x00]; // an SEI
    payload.extend_from_slice(b"\x00\x00\x00\x00dvcC");
    payload.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    assert!(payload_carries_dolby_vision(&payload));
    assert!(payload_carries_dolby_vision(b"junkjunkdvvCjunk"));
}

/// The walker reads a BDAV clip the way a clip is actually framed, and keys
/// the payloads by PID — which is what makes the verdict attributable to the
/// SECOND video track rather than to the file.
#[test]
fn the_clip_head_is_walked_by_pid() {
    let mut clip = Vec::new();
    clip.extend(bdav_unit(0x1011, b"base-layer-bytes"));
    clip.extend(bdav_unit(0x1015, &hevc_payload_with_rpu()));
    clip.extend(bdav_unit(0x1100, b"audio-bytes"));
    // A trailing partial unit is not a parse error; it is just not read.
    clip.extend([0u8; 100]);

    let payloads = clip_pid_payloads(std::path::Path::new("/nonexistent"), 1 << 20);
    assert!(
        payloads.is_err(),
        "an unreadable file is an Err, not silence"
    );

    // The real walk, against bytes written to a real temp file.
    let dir = std::env::temp_dir().join(format!("ldb-dv-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("clip.m2ts");
    std::fs::write(&file, &clip).unwrap();
    let payloads = clip_pid_payloads(&file, 1 << 20).unwrap();
    let base = payloads.get(&0x1011).unwrap();
    assert!(
        base.starts_with(b"base-layer-bytes"),
        "the base layer's payload is keyed by its PID (the TS stuffing after the test's          bytes is the packet's own padding): {base:?}"
    );
    assert!(
        payload_carries_dolby_vision(payloads.get(&0x1015).unwrap()),
        "the enhancement layer's payload carries the RPU signature"
    );
    let audio = payloads.get(&0x1100).unwrap();
    assert!(
        audio.starts_with(b"audio-bytes"),
        "an audio PID is walked too, and is nobody's evidence: {audio:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The verdict, over the matrix that matters:
///
/// * two HEVC video tracks + RPU under the SECOND → refused;
/// * RPU under the FIRST only → a single-layer profile-5/8 stream, copies
///   through fine — no refusal;
/// * one video track + RPU → nothing to merge into, and nothing to drop;
/// * a `dvcC` box under the second track is the other evidence form;
/// * a NON-HEVC second video track carrying DV-looking bytes is still the
///   case MakeMKV's hack fires on — but the declared track list here must
///   say video, and it does.
fn declared_two_video(pids: [u16; 2], second_kind: StreamKind) -> Vec<tracks::Track> {
    let mut streams = vec![
        mpls::Stream {
            kind: StreamKind::Video,
            pid: pids[0],
            coding: 0x24,
            codec: String::new(),
            resolution: String::new(),
            frame_rate: String::new(),
            aspect: String::new(),
            language: String::new(),
        },
        mpls::Stream {
            kind: second_kind,
            pid: pids[1],
            coding: 0x24,
            codec: String::new(),
            resolution: String::new(),
            frame_rate: String::new(),
            aspect: String::new(),
            language: String::new(),
        },
    ];
    if second_kind == StreamKind::Video {
        streams.pop();
        streams.push(mpls::Stream {
            kind: StreamKind::Video,
            pid: pids[1],
            coding: 0x24,
            codec: String::new(),
            resolution: String::new(),
            frame_rate: String::new(),
            aspect: String::new(),
            language: String::new(),
        });
    }
    tracks::offer(&streams)
}

fn payloads(entries: &[(u16, Vec<u8>)]) -> BTreeMap<u16, Vec<u8>> {
    entries.iter().cloned().collect()
}

#[test]
fn a_second_video_track_carrying_the_rpu_is_refused() {
    let offered = declared_two_video([0x1011, 0x1015], StreamKind::SecondaryVideo);
    let verdict = dolby_vision_dual_layer(
        &offered,
        &payloads(&[
            (0x1011, b"base".to_vec()),
            (0x1015, hevc_payload_with_rpu()),
        ]),
    );
    let why = verdict.expect("the dual-layer case is detected");
    assert!(
        why.contains("0x1015") && why.contains("Dolby Vision"),
        "the refusal names the offending PID and the reason: {why}"
    );
}

#[test]
fn rpu_under_the_base_track_alone_is_a_single_layer_stream() {
    let offered = declared_two_video([0x1011, 0x1015], StreamKind::SecondaryVideo);
    let verdict = dolby_vision_dual_layer(
        &offered,
        &payloads(&[(0x1011, hevc_payload_with_rpu()), (0x1015, b"pip".to_vec())]),
    );
    assert!(
        verdict.is_none(),
        "profile-5/8 RPU inside ONE video stream copies through fine"
    );
}

#[test]
fn one_video_track_with_rpu_is_not_the_dual_layer_case() {
    let streams = [mpls::Stream {
        kind: StreamKind::Video,
        pid: 0x1011,
        coding: 0x24,
        codec: String::new(),
        resolution: String::new(),
        frame_rate: String::new(),
        aspect: String::new(),
        language: String::new(),
    }];
    let offered = tracks::offer(&streams);
    let verdict =
        dolby_vision_dual_layer(&offered, &payloads(&[(0x1011, hevc_payload_with_rpu())]));
    assert!(
        verdict.is_none(),
        "a single video track has nothing to drop"
    );
}

#[test]
fn a_configuration_box_under_the_second_track_is_refused_too() {
    let offered = declared_two_video([0x1011, 0x1015], StreamKind::SecondaryVideo);
    let verdict = dolby_vision_dual_layer(
        &offered,
        &payloads(&[(0x1011, b"base".to_vec()), (0x1015, b"xxdvcCxx".to_vec())]),
    );
    assert!(verdict.is_some(), "dvcC under the second track is evidence");
}

// -- the STN's enhancement-layer group -------------------------------------

/// A minimal MPLS whose one PlayItem declares one HEVC base track and — in
/// the STN's EIGHTH count group — the enhancement layer.
///
/// Built to the format's shapes: 10-byte stream entries (a length byte, a
/// type byte, a PID, six reserved bytes), length-prefixed attributes, and
/// the group order libbluray walks: video, audio, PG, IG, secondary audio,
/// secondary video, DV.
struct StnGroups {
    counts: [u8; 8],
    /// `(entry bytes, attribute bytes)` per group, in group order.
    groups: Vec<Vec<(Vec<u8>, Vec<u8>)>>,
    /// Raw bytes appended after each group's entries, in group order — the
    /// shape a group can carry BEYOND its entries (a secondary stream's
    /// reference block lives exactly there).
    tails: Vec<Vec<u8>>,
}

impl StnGroups {
    fn mpls_bytes(&self) -> Vec<u8> {
        // One PlayItem: 32 fixed bytes + the STN table.
        let mut stn = Vec::new();
        stn.extend(0u16.to_be_bytes()); // placeholder for the table length
        stn.extend(0u16.to_be_bytes()); // reserved
        stn.extend_from_slice(&self.counts);
        stn.extend([0u8; 4]); // reserved
        for (i, group) in self.groups.iter().enumerate() {
            for (entry, attr) in group {
                stn.push(entry.len() as u8);
                stn.extend_from_slice(entry);
                stn.push(attr.len() as u8);
                stn.extend_from_slice(attr);
            }
            stn.extend_from_slice(self.tails.get(i).map(|v| v.as_slice()).unwrap_or(&[]));
        }
        let stn_len = stn.len() - 4;
        stn[..2].copy_from_slice(&(stn_len as u16).to_be_bytes());

        let item_len = 32 + stn.len();
        let mut item = Vec::new();
        item.extend_from_slice(b"00684"); // clip
        item.extend_from_slice(b"M2TS"); // codec id + NUL
        item.extend([0u8; 3]); // to offset 12
        item.extend(0u32.to_be_bytes()); // in_time
        item.extend(450_000u32.to_be_bytes()); // out_time
        item.extend([0u8; 32 - 20]); // UO mask, flags, still mode
        assert_eq!(item.len(), 32);
        item.extend_from_slice(&stn);

        // PlayList: length, reserved, n_items, n_subpaths, then the item.
        let mut pl = Vec::new();
        pl.extend(0u32.to_be_bytes()); // placeholder
        pl.extend(0u16.to_be_bytes()); // reserved
        pl.extend(1u16.to_be_bytes()); // one PlayItem
        pl.extend(0u16.to_be_bytes()); // no subpaths
        pl.extend((item_len as u16).to_be_bytes());
        pl.extend_from_slice(&item);
        let pl_len = pl.len() - 4;
        pl[..4].copy_from_slice(&(pl_len as u32).to_be_bytes());

        let mut data = b"MPLS0200".to_vec();
        data.extend(48u32.to_be_bytes()); // playlist_start_address
        let mark_at = 48 + pl.len() as u32;
        data.extend(mark_at.to_be_bytes()); // playlist_mark_start_address
        data.extend(0u32.to_be_bytes()); // extension_data_start_address
        data.extend([0u8; 28]); // bytes 20..48: AppInfoPlayList et al.
        data.extend_from_slice(&pl);
        // PlayListMark: a length, then ZERO marks -- present, so the mark
        // address does not point into random bytes and read a bogus count.
        data.extend(4u32.to_be_bytes());
        data.extend(0u16.to_be_bytes());
        data
    }
}

/// The eighth group's entries are the enhancement layer, and they arrive as
/// secondary video: two HEVC video tracks in the declared list, which is the
/// input the DV verdict needs.
#[test]
fn the_stn_dolby_vision_group_arrives_as_a_second_video_track() {
    let m = StnGroups {
        counts: [1, 0, 0, 0, 0, 0, 0, 1],
        groups: vec![
            vec![(
                // type 1: in-mux PID, then the six reserved bytes.
                vec![0x01, 0x10, 0x11, 0, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
            vec![(
                vec![0x01, 0x10, 0x15, 0, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
        ],
        tails: vec![vec![], vec![]],
    };
    let mpls = mpls::parse(&m.mpls_bytes()).expect("the hand-built playlist parses");
    assert!(
        mpls.notes.is_empty(),
        "no walk complaints: {:?}",
        mpls.notes
    );
    let streams = &mpls.items[0].streams;
    assert_eq!(streams.len(), 2, "both video groups were read");
    assert_eq!(streams[0].kind, StreamKind::Video);
    assert_eq!(streams[0].pid, 0x1011);
    assert_eq!(
        streams[1].kind,
        StreamKind::SecondaryVideo,
        "the enhancement layer is a second video track to the output"
    );
    assert_eq!(streams[1].pid, 0x1015);
}

/// The DV group can also name its stream through a SUBPATH entry (types 3/4
/// carry a subpath id before the PID), and the walk must not confuse the two
/// shapes.
#[test]
fn a_subpath_shaped_enhancement_layer_entry_is_read_by_its_own_layout() {
    let m = StnGroups {
        counts: [1, 0, 0, 0, 0, 0, 0, 1],
        groups: vec![
            vec![(
                vec![0x01, 0x10, 0x11, 0, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
            vec![(
                // type 3: subpath id, then the PID.
                vec![0x03, 0x02, 0x10, 0x15, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
        ],
        tails: vec![vec![], vec![]],
    };
    let mpls = mpls::parse(&m.mpls_bytes()).expect("the hand-built playlist parses");
    let streams = &mpls.items[0].streams;
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[1].pid, 0x1015, "the PID sits after the subpath id");
}

/// A secondary stream's reference block sits BETWEEN groups; the walk skips
/// it by its own count, so a disc that mixes secondary audio and an
/// enhancement layer still lands the DV entries where they belong.
#[test]
fn the_walk_survives_a_secondary_stream_between_the_groups() {
    let m = StnGroups {
        counts: [1, 0, 0, 0, 1, 0, 0, 1],
        groups: vec![
            vec![(
                vec![0x01, 0x10, 0x11, 0, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
            // Secondary audio: entry + attributes, then the tail.
            vec![(
                vec![0x01, 0x11, 0x00, 0, 0, 0, 0, 0, 0],
                vec![0x86, 0x61, b'e', b'n', b'g'],
            )],
            vec![(
                vec![0x01, 0x10, 0x15, 0, 0, 0, 0, 0, 0],
                vec![0x24, 0x81, 0x12, 0x00, 0x00],
            )],
        ],
        // The reference block after the secondary entry+attributes: a count
        // (ONE primary-audio reference), a reserved byte, the reference, and
        // the pad byte the odd count owes.
        tails: vec![vec![], vec![0x01, 0x00, 0xaa, 0x00], vec![]],
    };
    let mpls = mpls::parse(&m.mpls_bytes()).expect("the hand-built playlist parses");
    assert!(
        mpls.notes.is_empty(),
        "no walk complaints: {:?}",
        mpls.notes
    );
    let streams = &mpls.items[0].streams;
    assert_eq!(streams.len(), 3, "video, secondary audio, and the DV layer");
    assert_eq!(streams[1].kind, StreamKind::SecondaryAudio);
    assert_eq!(streams[1].language, "eng");
    assert_eq!(
        streams[2].pid, 0x1015,
        "the reference block did not desynchronise the DV group"
    );
}
