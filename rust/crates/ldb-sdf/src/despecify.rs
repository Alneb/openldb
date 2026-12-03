//! Removing project narrative from the dataset at emit time.
//!
//! Ported from `openldb.py:1450-1504` (`_despecify`, `technical_only`).
//!
//! The dataset is meant to be readable by someone who has never heard of this
//! repository, so a `session-NNN` reference -- meaningful only here -- is
//! stripped from every string on the way out, and `test_openldb.py` walks the
//! emitted files asserting none survives.
//!
//! # The trap this function is shaped around
//!
//! **A string that mentions no session must come back BYTE FOR BYTE.** That is
//! not an optimisation, it is a correctness requirement: this runs over every
//! string in the dataset, and many of them are DATA rather than prose. The
//! Pioneer's name salt is
//!
//! ```text
//! pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-
//! ```
//!
//! whose runs of spaces are significant bytes of the drive's INQUIRY response.
//! An earlier Python version tidied whitespace unconditionally, silently
//! rewrote that salt, and the drive stopped matching its own records. The
//! tidy-up exists only to clean up after a removal, so it may only run when
//! something was actually removed.

use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

/// Keys that carry project metadata and never reach the dataset.
pub const PROJECT_META_KEYS: &[&str] = &["established_in", "settled_in"];

struct Patterns {
    session_paren: Regex,
    session_inline: Regex,
    open_punct: Regex,
    punct_close: Regex,
    empty_parens: Regex,
    runs_of_blanks: Regex,
    space_before_punct: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        // Shape-based, not a list of the session numbers that exist today: any
        // `session-<n>` mention goes, in a parenthetical or inline, however
        // many are chained together.
        session_paren: Regex::new(
            r"\s*\((?:see\s+)?session-\d+(?:\s*(?:,|/|and)\s*session-\d+)*\)",
        )
        .expect("static pattern"),
        session_inline: Regex::new(
            r"[,;]?\s*(?:see\s+|in\s+)?session-\d+(?:\s*(?:,|/|and)\s*session-\d+)*",
        )
        .expect("static pattern"),
        open_punct: Regex::new(r"\(\s*[,;]\s*").expect("static pattern"),
        punct_close: Regex::new(r"[,;]\s*\)").expect("static pattern"),
        empty_parens: Regex::new(r"\(\s*\)").expect("static pattern"),
        // Runs of BLANKS only -- never newlines. This also runs over the
        // plain-text salts catalogue, where a newline-eating pattern would turn
        // the whole file into one paragraph.
        runs_of_blanks: Regex::new(r"[ \t]{2,}").expect("static pattern"),
        space_before_punct: Regex::new(r"[ \t]+([,.;:])").expect("static pattern"),
    })
}

/// Remove session references from prose, leaving the technical claim.
pub fn despecify(text: &str) -> String {
    let p = patterns();
    let out = p.session_paren.replace_all(text, "");
    let out = p.session_inline.replace_all(&out, "");
    if out == text {
        // Nothing removed -> nothing to tidy. THE load-bearing branch.
        return text.to_string();
    }
    // Tidy what the removal leaves behind: "(MediaTek MT1959, )" becomes
    // "(MediaTek MT1959)", doubled spaces close up, a space before punctuation
    // goes.
    let out = p.open_punct.replace_all(&out, "(");
    let out = p.punct_close.replace_all(&out, ")");
    let out = p.empty_parens.replace_all(&out, "");
    let out = p.runs_of_blanks.replace_all(&out, " ");
    let out = p.space_before_punct.replace_all(&out, "$1");
    if out.contains('\n') {
        out.trim_matches('\n').to_string()
    } else {
        out.trim().to_string()
    }
}

/// Recursively drop project metadata from a document about to be emitted, and
/// despecify every string in it.
///
/// **One gate, at emit time**: no section can carry project metadata into the
/// dataset, whatever its literal happens to say.
pub fn technical_only(node: &Value) -> Value {
    match node {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| !PROJECT_META_KEYS.contains(&k.as_str()))
                .map(|(k, v)| (k.clone(), technical_only(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(technical_only).collect()),
        Value::String(s) => Value::String(despecify(s)),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_with_no_session_reference_is_returned_byte_for_byte() {
        // The salt whose runs of spaces are INQUIRY bytes. If this test ever
        // fails, a drive has stopped matching its own records.
        let salt = "pioneer:SAT :8A10:GENE:RAL :PIONEER :BD-RW   BDR-UD041.14: 20/06/15  :-";
        assert_eq!(despecify(salt), salt);
    }

    #[test]
    fn a_parenthetical_reference_goes_and_the_sentence_closes_up() {
        assert_eq!(
            despecify("MEASURED (session-013): the seed is empty"),
            "MEASURED: the seed is empty"
        );
        assert_eq!(
            despecify("the LG BU40N (MediaTek MT1959, session-013)"),
            "the LG BU40N (MediaTek MT1959)"
        );
    }

    #[test]
    fn chained_references_go_as_one() {
        assert_eq!(
            despecify("proved (see session-011 and session-012) at last"),
            "proved at last"
        );
        assert_eq!(
            despecify("cost us sessions, in session-011/session-012."),
            "cost us sessions."
        );
    }

    #[test]
    fn it_is_idempotent_so_running_it_twice_cannot_drift() {
        // The Rust builder despecifies a template Python already despecified.
        // If that were not a no-op, every rebuild would differ from the last.
        for s in [
            "MEASURED (session-013): the seed is empty",
            "pioneer:SAT :8A10:GENE:RAL :  spaces  kept",
            "a line\nand another\n",
        ] {
            let once = despecify(s);
            assert_eq!(despecify(&once), once, "not idempotent for {s:?}");
        }
    }

    #[test]
    fn project_metadata_keys_never_reach_the_dataset() {
        let doc = serde_json::json!({
            "why": "because (session-007)",
            "established_in": ["session-007"],
            "nested": { "settled_in": ["session-021"], "keep": 1 },
            "list": [{ "established_in": [] , "k": "v" }],
        });
        let out = technical_only(&doc);
        assert_eq!(out["why"], "because");
        assert!(out.get("established_in").is_none());
        assert!(out["nested"].get("settled_in").is_none());
        assert_eq!(out["nested"]["keep"], 1);
        assert!(out["list"][0].get("established_in").is_none());
        assert_eq!(out["list"][0]["k"], "v");
    }
}
