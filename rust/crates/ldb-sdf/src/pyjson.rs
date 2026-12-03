//! Serialising JSON **exactly the way Python's `json.dump(..., indent=2)` does**.
//!
//! # Why this file exists at all
//!
//! Milestone 2's gate is `sha256(ldb-sdf build) == sha256(openldb.py build)`.
//! That is the strongest possible check on a port -- and it is decided entirely
//! by punctuation. Two differences would otherwise show up as a whole-file diff:
//!
//! 1. **Key order.** Python writes dict insertion order. `serde_json` matches
//!    only with the `preserve_order` feature (backed by `indexmap`), which the
//!    workspace enables.
//! 2. **`ensure_ascii=True`**, Python's default. Its escape rule is *not*
//!    "escape control characters": `py_encode_basestring_ascii` escapes
//!    everything outside `0x20..=0x7E`. So DEL is escaped even though C would
//!    call it ASCII, and every non-ASCII character becomes a `\uXXXX` escape --
//!    a **surrogate pair** above the BMP. `serde_json` emits raw UTF-8 for all
//!    of that, and leaves DEL alone.
//!
//! Today the dataset contains exactly one escape (a NUL in a drive's
//! `firmware_info`, where `serde_json` happens to agree). Relying on that would
//! be relying on an accident: the first drive whose INQUIRY carries a byte above
//! `0x7E` would produce a file that is *correct JSON, same data, different
//! bytes* -- and the gate would fail with no bug to find. So the rule is
//! implemented rather than assumed.

use std::io;

use serde::Serialize;
use serde_json::ser::{Formatter, PrettyFormatter};

/// Python's `json.dump` escaping, over `serde_json`'s pretty printer.
///
/// Only [`Formatter::write_string_fragment`] is overridden. `serde_json` splits
/// a string into fragments of characters it does **not** escape plus explicit
/// escapes for the ones it does, so every byte Python escapes and `serde_json`
/// does not arrives here unescaped, and this is the one place that needs to
/// know the difference.
struct PythonFormatter<'a> {
    inner: PrettyFormatter<'a>,
}

impl PythonFormatter<'_> {
    fn new() -> Self {
        Self {
            inner: PrettyFormatter::with_indent(b"  "),
        }
    }
}

impl Formatter for PythonFormatter<'_> {
    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        let mut plain_from = 0usize;
        for (i, ch) in fragment.char_indices() {
            // 0x20..=0x7E is what Python leaves alone. Everything else in this
            // fragment (serde_json has already taken the quote, the backslash
            // and the C0 controls) is escaped as a \uXXXX sequence.
            if matches!(ch, ' '..='~') {
                continue;
            }
            if plain_from < i {
                writer.write_all(&fragment.as_bytes()[plain_from..i])?;
            }
            let cp = ch as u32;
            if cp > 0xFFFF {
                // Above the BMP Python emits a UTF-16 surrogate pair, because
                // a \uXXXX escape cannot express a code point wider than 16 bits.
                let v = cp - 0x1_0000;
                let hi = 0xD800 + (v >> 10);
                let lo = 0xDC00 + (v & 0x3FF);
                write!(writer, "\\u{hi:04x}\\u{lo:04x}")?;
            } else {
                write!(writer, "\\u{cp:04x}")?;
            }
            plain_from = i + ch.len_utf8();
        }
        if plain_from < fragment.len() {
            writer.write_all(&fragment.as_bytes()[plain_from..])?;
        }
        Ok(())
    }

    // Everything else is the pretty printer's, unchanged: 2-space indent, and
    // `": "` / `",\n"` separators, which is what `indent=2` gives in Python.
    fn begin_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.begin_array(w)
    }
    fn end_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.end_array(w)
    }
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.inner.begin_array_value(w, first)
    }
    fn end_array_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.end_array_value(w)
    }
    fn begin_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.begin_object(w)
    }
    fn end_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.end_object(w)
    }
    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.inner.begin_object_key(w, first)
    }
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.begin_object_value(w)
    }
    fn end_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.inner.end_object_value(w)
    }
}

/// Render a document the way `openldb.py` writes its files: `indent=2`,
/// `ensure_ascii=True`, and a **trailing newline** -- the builder writes one
/// after the dump, and without it every file differs in its last byte.
pub fn dumps(value: &impl Serialize) -> Result<String, serde_json::Error> {
    let mut out = Vec::with_capacity(1 << 16);
    let mut ser = serde_json::Serializer::with_formatter(&mut out, PythonFormatter::new());
    value.serialize(&mut ser)?;
    out.push(b'\n');
    Ok(String::from_utf8(out).expect("serde_json emits valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four classes that separate the two encoders, pinned against what
    /// `json.dumps(..., indent=2)` produces for the same input.
    #[test]
    fn matches_python_on_the_characters_that_differ() {
        let v = serde_json::json!({
            "nul": "a\u{0}b",       // both encoders agree here
            "del": "a\u{7f}b",      // ASCII by C's rules, NOT by Python's
            "latin": "caf\u{e9}",   // an e-acute, never raw UTF-8
            "astral": "\u{1f600}",  // one char, TWO escapes
        });
        let got = dumps(&v).unwrap();
        for want in [
            "\"nul\": \"a\\u0000b\"",
            "\"del\": \"a\\u007fb\"",
            "\"latin\": \"caf\\u00e9\"",
            "\"astral\": \"\\ud83d\\ude00\"",
        ] {
            assert!(got.contains(want), "expected {want} in\n{got}");
        }
    }

    #[test]
    fn the_ordinary_escapes_are_still_pythons() {
        let v = serde_json::json!({ "s": "a\"b\\c\nd\te" });
        let got = dumps(&v).unwrap();
        assert!(got.contains("\"s\": \"a\\\"b\\\\c\\nd\\te\""), "{got}");
    }

    #[test]
    fn every_file_ends_in_exactly_one_newline() {
        let got = dumps(&serde_json::json!({})).unwrap();
        assert_eq!(got, "{}\n");
    }
}
