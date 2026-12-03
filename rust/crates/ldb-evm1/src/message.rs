//! The kind-0 section lists — makemkvcon's message resources.
//!
//! Ported from `FUN_0082e9c0` (kind-0 branch, decomp lines 239–312), driven by
//! `FUN_0082fad0` (one resource item) with `FUN_0082fc10`/`FUN_0082ff40` behind
//! idents `0x0802…`/`0x0803…`. Every error code below is the value the original
//! returns, kept so our failures read like makemkvcon's.
//!
//! # The mechanism (validated against record #1012 and #274's real bytes)
//!
//! ```text
//! entry 0x08000005 (kind 0)  →  {u32 hdr, list_idents[] 0x0801xxxx}
//! list  0x0801xxxx           →  {u32be flags (1 = abort on error), u32be count, items[]}
//! item  0x0804xxxx            →  {u32be len, raw text}        — append, cap-limited
//! item  0x0802xxxx            →  issue CDB, byte-compare      (none exist in our data)
//! item  0x0803xxxx            →  issue CDB, masked compare    (none exist in our data)
//! ```
//!
//! The `0x0804` text is not a template we fill — it IS the output. Entry
//! `0x005` of record #1012 appends `"Using LibreDrive mode (v02.1
//! id=489CDFD6D392)\0"` byte-for-byte; the same entry of the BU40N's #274
//! appends the `v06.3 id=866A98CB9C4E` variant. That is how makemkvcon prints
//! its banner: it runs the record's kind-0 entry, which walks these lists.
//!
//! # What did NOT come from the decompilation
//!
//! The `0x0802`/`0x0803` handlers are transcribed from the disassembly of
//! `FUN_0082fc10`/`FUN_0082ff40` (the decompiled C's stack names there are
//! shifted by an alloca; the offsets below are measured from the actual
//! instructions) but are **unvalidated against a live drive**: a scan of every
//! unsealed container we hold (root index, records #1012/#274/#332/#1017/#1024)
//! found **zero** items of either ident. See the notes on each handler.

use std::collections::BTreeMap;

use ldb_scsi::{Drive, ScsiRequest};

use crate::consts::*;
use crate::CodegenError;

/// `FUN_0082e9c0` kind-0: run one kind-0 entry section against the drive.
///
/// Returns the bytes the items appended, in order, cap-limited — the buffer the
/// original accumulates at `ctx+0x28` with its length at `ctx+0x38`, which is
/// also what it returns to its caller.
pub fn run_section_list(
    sections: &BTreeMap<u32, Vec<u8>>,
    section: &[u8],
    drive: &mut dyn Drive,
    out_cap: usize,
) -> Result<Vec<u8>, CodegenError> {
    let mut out = Vec::new();

    // {u32 hdr@0, u32 items[]@4} — the length is the header plus whole u32s.
    if section.len() < 8 {
        return Err(CodegenError::new(
            ERR_LIST_SHORT,
            format!("kind-0 section {} B, shorter than 8", section.len()),
        ));
    }
    if section.len() & 3 != 0 {
        return Err(CodegenError::new(
            ERR_LIST_ALIGN,
            format!(
                "kind-0 section {} B, not a whole number of u32s",
                section.len()
            ),
        ));
    }
    let count = (section.len() - 4) / 4;

    for i in 0..count {
        let raw = u32::from_le_bytes(section[4 + 4 * i..8 + 4 * i].try_into().unwrap());
        // Each item names a list TLV: a big-endian ident 0x0801xxxx, which read
        // little-endian carries 0x0108 in its low half — the original's check.
        if raw & 0xFFFF != 0x0108 {
            return Err(CodegenError::new(
                ERR_LIST_ITEM_BAD,
                format!("item {raw:#010x} is not a list ident (low half != 0x0108)"),
            ));
        }
        let ident = raw.swap_bytes();

        let list = sections.get(&ident).ok_or_else(|| {
            CodegenError::new(ERR_NO_SECTION, format!("no list TLV 0x{ident:08x}"))
        })?;
        run_list(sections, list, drive, &mut out, out_cap)?;
    }
    Ok(out)
}

/// One list TLV: `FUN_0082e9c0` lines 253–311.
fn run_list(
    sections: &BTreeMap<u32, Vec<u8>>,
    list: &[u8],
    drive: &mut dyn Drive,
    out: &mut Vec<u8>,
    out_cap: usize,
) -> Result<(), CodegenError> {
    if list.len() < 8 {
        return Err(CodegenError::new(
            ERR_LIST_PAYLOAD_SHORT,
            format!("list {} B, shorter than 8", list.len()),
        ));
    }
    let be = |o: usize| u32::from_be_bytes(list[o..o + 4].try_into().unwrap());
    let flags = be(0);
    let count = be(4) as usize;
    // The original returns plain -1 (0xFFFFFFFF) on this shape violation.
    if list.len() != count * 4 + 8 {
        return Err(CodegenError::new(
            0xFFFF_FFFF,
            format!("list {} B != 8 + {count} items × 4", list.len()),
        ));
    }
    if count == 0 {
        return Err(CodegenError::new(ERR_LIST_EMPTY, "list declares no items"));
    }

    // flags == 1: abort on the first NEGATIVE item code. Otherwise: run every
    // item and act only on the last code. Either way a negative code is an
    // Err and a positive one stops the walk with the output so far.
    let mut code = 0u32;
    for j in 0..count {
        let raw = u32::from_le_bytes(list[8 + 4 * j..12 + 4 * j].try_into().unwrap());
        let item = raw.swap_bytes();
        code = process_resource(sections, item, drive, out, out_cap);
        if flags == 1 && (code as i32) < 0 {
            break;
        }
    }
    if code != 0 {
        if (code as i32) < 0 {
            return Err(CodegenError::new(
                code,
                format!("message item failed 0x{code:08X}"),
            ));
        }
        // A positive code stops the entry with the bytes appended so far.
        return Ok(());
    }
    Ok(())
}

/// `FUN_0082fad0`: resolve and run one resource item by ident.
fn process_resource(
    sections: &BTreeMap<u32, Vec<u8>>,
    ident: u32,
    drive: &mut dyn Drive,
    out: &mut Vec<u8>,
    out_cap: usize,
) -> u32 {
    let Some(sec) = sections.get(&ident) else {
        return ERR_NO_SECTION;
    };
    if sec.len() < 4 {
        return ERR_SHORT_SECTION;
    }
    match ident >> 16 {
        0x804 => append_raw(sec, out, out_cap),
        0x803 => masked_probe(sec, drive, out, out_cap),
        0x802 => match_probe(sec, drive),
        _ => ERR_NOT_RESOURCE,
    }
}

/// Ident `0x0804…`: append the literal payload, cap-limited.
///
/// `{u32be data_len@0, data@4}`, section length `== data_len + 4`. The append
/// happens only while `out.len() < out_cap`, of `min(data_len, cap - len)`
/// bytes — the original's `ctx+0x30/0x38` room computation.
fn append_raw(sec: &[u8], out: &mut Vec<u8>, out_cap: usize) -> u32 {
    let data_len = u32::from_be_bytes(sec[..4].try_into().unwrap()) as usize;
    if sec.len() != data_len + 4 {
        return ERR_RESOURCE_LEN;
    }
    if out.len() < out_cap {
        let room = (out_cap - out.len()).min(data_len);
        out.extend_from_slice(&sec[4..4 + room]);
    }
    0
}

/// Ident `0x0802…` — `FUN_0082fc10`, **transcribed from the disassembly and
/// checked against it instruction-by-instruction, but never observed live**
/// (no such item exists in any container we hold; see the module doc).
///
/// `{u16be data_out_len@0, u16be expect_len@2, u8 cdb_len@4 ≤ 0x10, CDB@5,
/// data_out@5+cdb_len, expected@5+cdb_len+data_out_len}` with section length
/// `== cdb_len + 5 + data_out_len + expect_len`. Sends `data_out` out with a
/// 30 s timeout (the literal `0x1e` the original loads at req+0x14) and
/// byte-compares `expect_len` of the answer against `expected`.
fn match_probe(sec: &[u8], drive: &mut dyn Drive) -> u32 {
    let bad_len = || ERR_RESOURCE_LEN_2;
    if sec.len() < 5 {
        return 0x8A20_0173;
    }
    let cdb_len = sec[4] as usize;
    if cdb_len > 0x10 {
        return 0x8A20_0177;
    }
    let be16 = |o: usize| u16::from_be_bytes(sec[o..o + 2].try_into().unwrap()) as usize;
    let data_out_len = be16(0);
    let expect_len = be16(2);
    if sec.len() != cdb_len + 5 + data_out_len + expect_len {
        return bad_len();
    }
    let cdb = &sec[5..5 + cdb_len];
    let data_out = &sec[5 + cdb_len..5 + cdb_len + data_out_len];
    let expected = &sec[5 + cdb_len + data_out_len..];

    let res = drive.execute(&ScsiRequest::new(
        cdb.to_vec(),
        30,
        data_out.to_vec(),
        expect_len,
    ));
    // The callback's own return: negative is a transport failure, propagated.
    if res.ret < 0 {
        return res.ret as u32;
    }
    if res.ret == 0 && res.status == 0 {
        if expect_len == 0 {
            return 0;
        }
        if res.transferred() != expect_len {
            // 0x8B | the length the drive actually moved.
            return 0x8B00_0000 | res.transferred() as u32;
        }
        let got = &res.data_in[..expect_len];
        for (i, (g, e)) in got.iter().zip(expected).enumerate() {
            if g != e {
                // 0x8C | the first differing byte.
                return 0x8C00_0000 | i as u32;
            }
        }
        return 0;
    }
    // A CHECK CONDITION decodes into a composed 0x82xxxxxx code from the
    // sense; 0xFF with the vendor signature into 0x97…/0xC0… — see
    // sense_decode for the measured offsets. Never observed live.
    sense_decode(&res)
}

/// Ident `0x0803…` — `FUN_0082ff40`, **transcribed from the disassembly and
/// checked against it instruction-by-instruction, but never observed live**
/// (no such item exists in any container we hold; see the module doc).
///
/// `{u16be data_out_len@0, u16be mask_len@2, u16be append_off@4, u16be
/// append_len@6, u8 cdb_len@8 ≤ 0x10, CDB@9, data_out@9+cdb_len,
/// expected@9+cdb_len+data_out_len, mask@+mask_len}` with section length
/// `== cdb_len + 9 + data_out_len + 2 × mask_len`. Sends `data_out_len` bytes
/// out, reads up to `mask_len` in (the request's data-in buffer is
/// `mask_len`, not `2 × mask_len`), requires `moved ≤ mask_len` and
/// `append_off + append_len ≤ moved`, mask-compares
/// `(answer[i] & mask[i]) == expected[i]` over `[0, moved)` and requires the
/// `mask` bytes in `[moved, mask_len)` to be zero (don't-care), then appends
/// `answer[append_off .. +append_len]`, cap-limited.
fn masked_probe(sec: &[u8], drive: &mut dyn Drive, out: &mut Vec<u8>, out_cap: usize) -> u32 {
    if sec.len() < 9 {
        return 0x8A20_019C;
    }
    let cdb_len = sec[8] as usize;
    if cdb_len > 0x10 {
        return 0x8A20_01A2;
    }
    let be16 = |o: usize| u16::from_be_bytes(sec[o..o + 2].try_into().unwrap()) as usize;
    let data_out_len = be16(0);
    let mask_len = be16(2);
    let append_off = be16(4);
    let append_len = be16(6);
    if mask_len == 0 {
        return 0x8A20_01A3;
    }
    if sec.len() != cdb_len + 9 + data_out_len + 2 * mask_len {
        return 0x8A20_01A4;
    }
    let cdb = &sec[9..9 + cdb_len];
    let data_out = &sec[9 + cdb_len..9 + cdb_len + data_out_len];
    let expected = &sec[9 + cdb_len + data_out_len..9 + cdb_len + data_out_len + mask_len];
    let mask = &sec[9 + cdb_len + data_out_len + mask_len..];

    let res = drive.execute(&ScsiRequest::new(
        cdb.to_vec(),
        30,
        data_out.to_vec(),
        mask_len,
    ));
    if res.ret < 0 {
        return res.ret as u32;
    }
    if res.ret == 0 && res.status == 0 {
        let moved = res.transferred();
        if moved <= mask_len && append_off + append_len <= moved {
            let answer = |i: usize| res.data_in.get(i).copied().unwrap_or(0);
            for i in 0..moved {
                if (answer(i) & mask[i]) != expected[i] {
                    return 0x8C00_0000 | i as u32;
                }
            }
            // The mask's don't-care rule: every mask byte the drive did not
            // answer must be zero, at its own index.
            for (i, m) in mask.iter().enumerate().take(mask_len).skip(moved) {
                if *m != 0 {
                    return 0x8C00_0000 | i as u32;
                }
            }
            if append_len != 0 && out.len() < out_cap {
                let room = (out_cap - out.len()).min(append_len);
                out.extend_from_slice(&res.data_in[append_off..append_off + room]);
            }
            return 0;
        }
        return 0x8B00_0000 | moved as u32;
    }
    sense_decode(&res)
}

/// The CHECK/vendor decode shared by both probes — the composed codes the
/// original builds from the response block
/// `{u32 len@+0, u8 status@+4, u32 senselen@+8, sense[]@+0xc}` (measured from
/// the disassembly; the decompiler's own stack names in these functions are
/// shifted by an alloca and untrustworthy).
///
/// - status `0xFF`, sense = `{FE, 00, 01, w}` (len 7): `w | 0xC000_0000`,
///   with `w` the BE32 at sense[3..7].
/// - status `0xFF`, sense = `{FE, …}` otherwise: `0x9700_0000 |` the BE24 at
///   sense[4..7].
/// - status `2` (CHECK CONDITION), sense[0] `& 0x7f` in `{0x72, 0x73}`
///   (descriptor format), sense len ≥ 8:
///   `0x8200_0000 | sense[4] | sense[2] << 8 | (sense[1] & 0xF) << 16`.
/// - status `2`, sense[0] `& 0x7f` in `{0x70, 0x71}` (fixed format),
///   sense len ≥ 0x11: `0x8200_0000 | sense[13] | sense[12] << 8 |
///   (sense[2] & 0xF) << 16` — the standard fixed-sense ASC/ASCQ positions.
/// - anything else: `0x81 | the raw status byte`.
fn sense_decode(res: &ldb_scsi::ScsiResult) -> u32 {
    let sense = &res.sense;
    let byte = |i: usize| sense.get(i).copied().unwrap_or(0);
    if res.status == 0xFF {
        if sense.len() == 7 && byte(0) == 0xFE {
            let word = u32::from_be_bytes([byte(3), byte(4), byte(5), byte(6)]);
            if byte(1) == 0x00 && byte(2) == 0x01 {
                return word | 0xC000_0000;
            }
            return (word & 0x00FF_FFFF) | 0x9700_0000;
        }
    } else if res.status == 2 && sense.len() >= 2 {
        let key = byte(0) & 0x7F;
        if key == 0x72 || key == 0x73 {
            if sense.len() >= 8 {
                return 0x8200_0000
                    | u32::from(byte(4))
                    | (u32::from(byte(2)) << 8)
                    | (u32::from(byte(1) & 0x0F) << 16);
            }
        } else if (key == 0x70 || key == 0x71) && sense.len() >= 0x11 {
            return 0x8200_0000
                | u32::from(byte(13))
                | (u32::from(byte(12)) << 8)
                | (u32::from(byte(2) & 0x0F) << 16);
        }
    }
    0x8100_0000 | u32::from(res.status)
}
