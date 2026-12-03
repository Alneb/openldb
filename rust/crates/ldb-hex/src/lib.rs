//! Hex, once.
//!
//! Nine crates each had their own `hex`, and three their own `unhex`. One of
//! the three once accepted `"+f+f"` (via `from_str_radix`) while the others
//! refused it — in a function that parses key material. Copies agree until one
//! of them answers a different question; this is the one answer.

/// Lowercase hex, unseparated.
pub fn encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Lowercase hex, space-separated — the form every log line in this project uses.
pub fn encode_spaced(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Text that is not hex: an odd number of digits, or a character that is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotHex;

impl std::fmt::Display for NotHex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not hexadecimal (an odd number of digits, or a non-hex character)")
    }
}

impl std::error::Error for NotHex {}

/// Parse hex of either case, ignoring ASCII whitespace (long blobs are wrapped).
///
/// Digits only: no sign, no `0x`, no separators other than whitespace.
pub fn decode(text: &str) -> Result<Vec<u8>, NotHex> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return Err(NotHex);
    }
    digits
        .chunks_exact(2)
        .map(|pair| {
            match (
                (pair[0] as char).to_digit(16),
                (pair[1] as char).to_digit(16),
            ) {
                (Some(hi), Some(lo)) => Ok(((hi << 4) | lo) as u8),
                _ => Err(NotHex),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_is_lowercase() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), 512);
        assert_eq!(text, text.to_lowercase());
        assert_eq!(decode(&text).unwrap(), bytes);
        assert_eq!(decode(&text.to_uppercase()).unwrap(), bytes);
        assert_eq!(encode_spaced(&[0xde, 0xad]), "de ad");
        assert_eq!(decode("de ad\n be\tef").unwrap(), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn refuses_what_is_not_hex_digits() {
        // "+f+f" is the one that `from_str_radix` would have accepted.
        for bad in ["f", "+f+f", "0x10", "zz", "de-ad", "dé"] {
            assert_eq!(decode(bad), Err(NotHex), "{bad:?}");
        }
    }
}
