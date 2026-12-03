//! Encoding bytes for the dataset, and reading a preset dictionary as the drive
//! report it actually is.
//!
//! Ported from `openldb.py:106-146` and `:1397-1433`.

use serde_json::{json, Value};
use sha1::{Digest, Sha1};

/// Above this many bytes a blob becomes a checked block instead of one long
/// hex string. `openldb.py:97`.
pub const INLINE_HEX_MAX: usize = 48;
/// Bytes per hex line in the block form (64 characters). `openldb.py:98`.
pub const HEX_LINE_BYTES: usize = 32;

pub use ldb_hex::encode as hex;

/// Encode bytes for the file: short becomes a hex string, long becomes a
/// checked block.
///
/// The block form carries `length` and `sha1` so a blob that has been
/// truncated, reflowed or hand-edited fails at decode instead of decrypting
/// into plausible nonsense three layers down.
pub fn encode_blob(data: &[u8]) -> Value {
    if data.len() <= INLINE_HEX_MAX {
        return Value::String(hex(data));
    }
    let lines: Vec<String> = data.chunks(HEX_LINE_BYTES).map(hex).collect();
    json!({
        "length": data.len(),
        "sha1": hex(&Sha1::digest(data)),
        "hex": lines,
    })
}

/// Printable rendering of a mostly-textual blob, for eyes only.
pub fn text_preview(data: &[u8], limit: usize) -> String {
    data.iter()
        .take(limit)
        .map(|&c| {
            if (32..127).contains(&c) || c == 9 || c == 10 || c == 13 {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Turn a preset dictionary into the structured drive report it is.
///
/// A dictionary is a verbatim sample of the plaintext it compresses, and that
/// plaintext is one complete drive-info report: a run of length-prefixed
/// strings alternating `NNNN:Label` and `:value` (or `NNNN:` for a value that is
/// itself a message id). Splitting on the non-printable separators recovers the
/// pairs without needing the container's string encoding.
///
/// Stored structured rather than as a text blob because a label/value map is
/// what a reader actually wants -- and because it is what lets the salts
/// catalogue NAME these drives instead of printing sludge.
pub fn parse_drive_report(data: &[u8]) -> Value {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for &byte in data {
        if (32..127).contains(&byte) {
            cur.push(byte);
        } else {
            if cur.len() >= 2 {
                tokens.push(latin1(&cur));
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        tokens.push(latin1(&cur));
    }

    let mut report = serde_json::Map::new();
    let mut pending: Option<String> = None;
    for tok in tokens {
        let (head, tail) = match tok.find(':') {
            Some(i) => (&tok[..i], &tok[i + 1..]),
            None => (tok.as_str(), ""),
        };
        let head_is_digits = !head.is_empty() && head.bytes().all(|b| b.is_ascii_digit());
        if head_is_digits && !tail.is_empty() {
            // `NNNN:Label` -- a label, whose value is the next token.
            pending = Some(tail.to_string());
        } else if tok.starts_with(':') && pending.is_some() {
            let key = pending.take().expect("checked just above");
            report.insert(key, Value::String(tok[1..].to_string()));
        } else if head_is_digits && tail.is_empty() && pending.is_some() {
            // `NNNN:` -- the value is itself a message id, already spelled out.
            pending = None;
        }
    }
    Value::Object(report)
}

/// Latin-1 decode: every byte is a code point. Used wherever Python does
/// `.decode("latin-1")`, which is its way of moving bytes through a `str`
/// without loss.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// Latin-1 encode, the inverse. Characters above `0xFF` cannot occur in data
/// that came from bytes, and are dropped rather than silently mangled.
pub fn to_latin1(s: &str) -> Vec<u8> {
    s.chars()
        .filter(|c| (*c as u32) < 0x100)
        .map(|c| c as u8)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_blob_stays_one_hex_string_and_a_long_one_becomes_a_block() {
        assert_eq!(encode_blob(&[0xAB, 0xCD]), Value::String("abcd".into()));
        let long = vec![0x41u8; INLINE_HEX_MAX + 1];
        let v = encode_blob(&long);
        assert_eq!(v["length"], INLINE_HEX_MAX + 1);
        assert_eq!(v["hex"].as_array().unwrap().len(), 2);
        assert_eq!(v["sha1"], hex(&Sha1::digest(&long)));
    }

    #[test]
    fn the_boundary_is_inclusive_exactly_as_python_writes_it() {
        // `len(data) <= INLINE_HEX_MAX` -- off by one here would reflow every
        // 48-byte blob in the dataset and fail the byte-identical gate.
        assert!(encode_blob(&[0u8; INLINE_HEX_MAX]).is_string());
        assert!(encode_blob(&[0u8; INLINE_HEX_MAX + 1]).is_object());
    }

    #[test]
    fn a_drive_report_becomes_labels_and_values() {
        let mut data = Vec::new();
        for tok in [
            b"0001:Drive id".as_slice(),
            b":BU40N".as_slice(),
            b"0002:Firmware version".as_slice(),
            b":1.03".as_slice(),
        ] {
            data.push(0x00);
            data.extend_from_slice(tok);
        }
        let r = parse_drive_report(&data);
        assert_eq!(r["Drive id"], "BU40N");
        assert_eq!(r["Firmware version"], "1.03");
    }
}
