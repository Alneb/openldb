//! `FUN_006e0400`'s DI dispatch and `FUN_00698a20`'s AACS-directory switch,
//! pinned against the decomp measurements (session-052).

use ldb_aacs::di::{Di, DiClass, DI_LEN};
use ldb_aacs::directory::{
    mkb_version, parse_stream, scan, scan_stream, DirRecord, DirectoryFlags,
};

/// Build one directory record frame: `{type, BE u24 len, payload}`.
fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = (payload.len() + 4) as u32;
    let mut out = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    out.extend_from_slice(payload);
    out
}

// ---------------------------------------------------------------------------
// the DI record (FUN_006e0400)
// ---------------------------------------------------------------------------

/// The 12-byte structure makemkvcon reads at disc offset 0: tag `0x10`,
/// BE u24 length `0x0c`, then the 8-byte DI payload whose first u32 is the
/// type word.
fn di_record(type_word: u32) -> [u8; DI_LEN] {
    let mut out = [0u8; DI_LEN];
    out[0] = 0x10;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 0x0c;
    out[4..8].copy_from_slice(&type_word.to_be_bytes());
    out[8..].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    out
}

#[test]
fn uhd_di_selects_mode_2_and_the_uhd_mask() {
    let di = Di::parse(&di_record(0x151003)).expect("parse");
    assert_eq!(di.class, DiClass::T151003Uhd);
    assert_eq!(di.mode(), 2, "UHD -> mode 2 = AACS 2.0");
    assert_eq!(di.required_flags(), Some(0x1E035));
    assert_eq!(di.class.dispatch_code(), 0xD2);
}

#[test]
fn bd_di_selects_mode_3() {
    let di = Di::parse(&di_record(0x141003)).expect("parse");
    assert_eq!(di.class, DiClass::T141003Bd);
    assert_eq!(di.mode(), 3, "BD AACS 1.x -> mode 3");
    assert_eq!(di.required_flags(), Some(0x203D));
    assert_eq!(di.class.dispatch_code(), 200);
}

/// 0x131003 shares BD's 0x203d mask, NOT the DVD 0x3f — the decompiler
/// places it in the 0x141003 branch, and an earlier reading of the raw
/// disasm got this wrong. Pin the correction.
#[test]
fn avchd_di_shares_bds_mask_not_dvds() {
    let di = Di::parse(&di_record(0x131003)).expect("parse");
    assert_eq!(di.required_flags(), Some(0x203D));
    assert_eq!(di.mode(), 3);
    assert_eq!(di.class.dispatch_code(), 0xBE);
}

#[test]
fn dvd_di_types() {
    for (word, code) in [(0x31003u32, 0x65u32), (0x41003, 0x65)] {
        let di = Di::parse(&di_record(word)).expect("parse");
        assert_eq!(di.required_flags(), Some(0x3F), "DVD mask");
        assert_eq!(di.mode(), 3);
        assert_eq!(di.class.dispatch_code(), code);
    }
    let di = Di::parse(&di_record(0xA1003)).expect("parse");
    assert_eq!(di.required_flags(), Some(0x21));
    assert_eq!(di.class.dispatch_code(), 0x66);
}

/// An unknown DI type is makemkvcon's hard error (`LAB_006996f2`), not a
/// "decrypt anyway": no mask exists to satisfy.
#[test]
fn unknown_di_type_refuses() {
    let di = Di::parse(&di_record(0x999999)).expect("parse");
    assert_eq!(di.class, DiClass::Unknown);
    assert_eq!(di.class.required_flags(), None);
    assert_eq!(di.class.dispatch_code(), 1);
    assert_eq!(di.mode(), 3);
}

#[test]
fn di_parse_rejects_wrong_tag_and_size() {
    let mut bad = di_record(0x141003);
    bad[0] = 0x0f;
    assert!(Di::parse(&bad).is_err(), "byte 0 must be 0x10");
    assert!(
        Di::parse(&di_record(0x141003)[..11]).is_err(),
        "must be 12 bytes"
    );
}

// ---------------------------------------------------------------------------
// the directory framing (func_00698a20.c:217-223)
// ---------------------------------------------------------------------------

#[test]
fn framing_accepts_aligned_records_and_walks_all_of_them() {
    let mut stream = frame(0x28, &[]); // len 4, empty payload
    stream.extend_from_slice(&frame(0x10, &[0, 0, 0x14, 0x10, 0x03, 1, 2, 3]));
    let records = parse_stream(&stream).expect("parse");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].kind, 0x28);
    assert_eq!(records[1].payload.len(), 8);
}

#[test]
fn framing_rejects_unaligned_short_and_overlong_lengths() {
    // length 5: not a multiple of 4.
    let bad = [0x28u8, 0, 0, 5];
    assert!(parse_stream(&bad).is_err());
    // length 3: below the minimum of 4.
    let bad = [0x28u8, 0, 0, 3];
    assert!(parse_stream(&bad).is_err());
    // length 8 with only 4 bytes present.
    let bad = [0x28u8, 0, 0, 8];
    assert!(parse_stream(&bad).is_err());
    // truncated header.
    let bad = [0x28u8, 0];
    assert!(parse_stream(&bad).is_err());
}

// ---------------------------------------------------------------------------
// the flags switch (func_00698a20.c:225-605)
// ---------------------------------------------------------------------------

/// An MKB body of `n` version groups (first byte < 0x40) then a terminator
/// group (first byte >= 0x40).
fn mkb_body(groups: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..groups {
        let b = if i + 1 == groups { 0x40 } else { 0x17 };
        out.extend_from_slice(&[b, 1, 2, 3, 4]);
    }
    // Record lengths must stay 4-aligned, so pad past the terminator group
    // (the version walk stops before it).
    while out.len() % 4 != 0 {
        out.push(0x17);
    }
    out
}

#[test]
fn mkb_version_counts_leading_groups_below_0x40() {
    // Terminator at group 2 -> version 2.
    assert_eq!(mkb_version(&mkb_body(3)), 2);
    // No terminator: the cap path counts one past the last group.
    let all_soft = [
        0x17u8, 1, 2, 3, 4, 0x17, 1, 2, 3, 4, 0x17, 1, 2, 3, 4, 0x17, 1, 2, 3, 4,
    ]; // 4 groups, 20 B < 0x19
    assert_eq!(mkb_version(&all_soft), 4);
}

/// A stream carrying every flag type, for a UHD disc: the flags word must
/// satisfy the UHD mask `0x1e035` exactly.
#[test]
fn a_full_uhd_directory_meets_the_uhd_mask() {
    let payload_2 = {
        let mut p = vec![0u8; 0x28]; // payload len 0x28 -> record len 0x2c
        p[4..12].copy_from_slice(&[9u8; 8]);
        p
    };
    let type_21 = {
        // declared 2 units; two sub-records of {count 1, 0x28 B, 8 B key}.
        let mut p = 2u32.to_be_bytes().to_vec();
        for _ in 0..2 {
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&[0u8; 0x28]);
            p.extend_from_slice(&[0xEE; 8]);
        }
        p
    };
    let mut stream = Vec::new();
    stream.extend_from_slice(&frame(0x10, &[0x00, 0x15, 0x10, 0x03, 1, 2, 3, 4])); // DI, type 0x151003
    stream.extend_from_slice(&frame(4, &mkb_body(3))); // MKB, version 2
    stream.extend_from_slice(&frame(2, &payload_2));
    stream.extend_from_slice(&frame(5, &[0u8; 0x30])); // 3 units >= version 2
    stream.extend_from_slice(&frame(0xC, &[0u8; 0x30]));
    stream.extend_from_slice(&frame(0x21, &type_21));
    stream.extend_from_slice(&frame(0x28, &[]));
    stream.extend_from_slice(&frame(0x2D, &{
        let mut p = vec![0x41u8, 9, 0x17, 9, 9]; // 5 B of header-ish bytes
        p.extend_from_slice(&[7u8; 15]); // total payload 0x14: body 4 = 2 units >= version 2
        p
    }));
    stream.extend_from_slice(&frame(0x2F, &[0u8; 0x20])); // 2 units of 16
    stream.extend_from_slice(&frame(0x81, &[0x11; 0x10]));
    stream.extend_from_slice(&frame(0x86, &[0x22; 0x10]));

    let s = scan_stream(&stream).expect("scan");
    let expected = DirectoryFlags(
        DirectoryFlags::DI
            | DirectoryFlags::MKB
            | DirectoryFlags::TYPE_2
            | DirectoryFlags::TYPE_5
            | DirectoryFlags::TYPE_C
            | DirectoryFlags::TYPE_21
            | DirectoryFlags::TYPE_28
            | DirectoryFlags::TYPE_2D
            | DirectoryFlags::TYPE_2F
            | DirectoryFlags::TYPE_81
            | DirectoryFlags::TYPE_86,
    );
    assert_eq!(s.flags, expected);
    assert!(s.flags.meets(0x1E035), "UHD mask");
    assert!(s.flags.meets(0x203D), "BD mask");
    assert_eq!(s.mkb_version, Some(2));
    assert_eq!(s.type_21.as_deref(), Some(&[0xEE; 16][..]));
    assert_eq!(s.type_2_value, Some([9u8; 8]));
    assert_eq!(s.type_81_value, Some([0x11; 16]));
    assert_eq!(s.type_86_value, Some([0x22; 16]));
    let di = s.di.expect("the DI payload");
    assert_eq!(di.len(), 8);
    // The 12-byte disc record is `0x10`, BE u24 `0x0c`, payload — and the
    // type word is payload[0..4] (masked & 0xffffff by FUN_00698a20).
    assert_eq!(&di[..4], &0x00151003u32.to_be_bytes());
}

/// Every type the switch skips silently must stay skipped — flags unchanged.
#[test]
fn noop_types_are_skipped_without_touching_the_flags() {
    let stream: Vec<u8> = [
        3u8, 6, 7, 8, 9, 0xB, 0xD, 0xE, 0xF, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x29, 0x2A, 0x2B,
        0x2E,
    ]
    .iter()
    .flat_map(|k| frame(*k, &[0u8; 8]))
    .collect();
    let s = scan_stream(&stream).expect("scan");
    assert_eq!(s.flags, DirectoryFlags(0));
}

#[test]
fn validation_errors_match_the_measured_ones() {
    // type 2 with the wrong length
    assert!(scan(&[DirRecord {
        kind: 2,
        payload: &[0u8; 8]
    }])
    .is_err());
    // type 5 without an MKB seen first -> makemkvcon 0xcb42247
    let e = scan(&[DirRecord {
        kind: 5,
        payload: &[0u8; 0x30],
    }])
    .unwrap_err();
    assert!(e.to_string().contains("0xcb42247"), "{e}");
    // type 5 with too few units for the version
    let e = scan(&[
        DirRecord {
            kind: 4,
            payload: &mkb_body(3),
        },
        DirRecord {
            kind: 5,
            payload: &[0u8; 0x10],
        }, // 1 unit < version 2
    ])
    .unwrap_err();
    assert!(e.to_string().contains("0x73a579b"), "{e}");
    // type 0x21 whose counts do not add up
    let mut p = 5u32.to_be_bytes().to_vec(); // declares 5, delivers 1
    p.extend_from_slice(&1u32.to_be_bytes());
    p.extend_from_slice(&[0u8; 0x28 + 8]);
    let e = scan(&[DirRecord {
        kind: 0x21,
        payload: &p,
    }])
    .unwrap_err();
    assert!(
        e.to_string().contains("0xcb424cb") || e.to_string().contains("0x73a57e0"),
        "{e}"
    );
    // type 0x2f with a body that is not 16-aligned
    assert!(scan(&[DirRecord {
        kind: 0x2F,
        payload: &[0u8; 10]
    }])
    .is_err());
}

/// Type 5 needs the MKB BEFORE it in the stream — the version is
/// stream-order state in makemkvcon, and this port keeps that.
#[test]
fn types_5_and_2d_depend_on_stream_order() {
    let e = scan(&[
        DirRecord {
            kind: 5,
            payload: &[0u8; 0x30],
        },
        DirRecord {
            kind: 4,
            payload: &mkb_body(3),
        },
    ])
    .unwrap_err();
    assert!(e.to_string().contains("0xcb42247"), "{e}");
    let ok = scan(&[
        DirRecord {
            kind: 4,
            payload: &mkb_body(3),
        },
        DirRecord {
            kind: 0x2D,
            payload: &[
                0x41u8, 9, 0x17, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF,
            ],
        },
    ]);
    assert!(ok.is_ok());
}
