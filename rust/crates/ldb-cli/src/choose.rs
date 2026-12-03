//! Choosing which titles to rip, when the caller did not say.
//!
//! # Why this is here and not in each rip path
//!
//! There are two rip paths — Blu-ray and DVD — and they number their titles
//! differently for a real reason: a DVD has its own title table and the numbers
//! in it belong to the disc, while a Blu-ray's titles are a *selection* this
//! project computes, numbered from zero in the order it prints them. That
//! difference is legitimate. What is not legitimate is each path growing its own
//! idea of what "no `-t`" means, its own validation, and its own error text —
//! which is exactly what had happened: one said `the disc offers 0..N`, the
//! other `1..N`, and neither offered any way to find out except to guess and be
//! told off.
//!
//! So the *numbering* stays with the medium that owns it, and everything else —
//! the listing, the prompt, the grammar, the validation, the message when the
//! answer is impossible — lives here once.
//!
//! # Silence is not consent, but it is not refusal either
//!
//! Unlike [`crate::announce_unlock`], nothing here writes to a drive or leaves the
//! machine, so a closed stdin does not have to mean "no". It means "nobody is
//! there to ask", and the caller's own default applies — announced, with the
//! reason it was chosen, so a scripted run says what it decided instead of
//! quietly deciding it. That default is [`Fallback`], and it carries its
//! explanation in a **mandatory field**: there is no way to construct one
//! without saying why, so no caller can add a silent default later.

use std::io::{BufRead, IsTerminal, Write};

/// One title, as the person will see it.
///
/// `number` is whatever the caller's own listing prints — this module never
/// renumbers, because a number someone read in `titles` has to be the number
/// that rips.
#[derive(Default, Clone, Debug)]
pub struct Choice {
    /// This medium's own title number; never renumbered.
    pub number: usize,
    /// Playlist name, VTS, whatever identifies it on this medium.
    pub name: String,
    /// Human duration, already formatted.
    pub duration: String,
    /// Anything worth seeing in the list: `FEATURE`, a size, a warning.
    pub note: String,
    /// Size on disc, already formatted. Empty when unknown.
    pub size: String,
    /// How many segments the title is stitched from. 1 for a plain one.
    pub segments: usize,
    /// `MpegH 3840x2160`, or empty when nothing declared it.
    pub video: String,
    /// `eng,spa,+6 (8)` — languages and how many tracks.
    pub audio: String,
    /// Subtitle tracks, formatted like `audio`.
    pub subs: String,
}

/// What happens when nobody answers — and why.
///
/// The `because` field is not optional and has no default: a fallback that
/// cannot explain itself is exactly the thing that makes a rip surprising.
#[derive(Clone, Debug)]
pub struct Fallback {
    /// The title numbers to take when nobody answers.
    pub titles: Vec<usize>,
    /// Why that is the right default, in words; never empty.
    pub because: String,
}

/// The outcome of asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chosen {
    /// The title numbers to rip, in the caller's own numbering.
    Titles(Vec<usize>),
    /// The person asked to stop. Not an error — a decision.
    Cancelled,
}

/// How many times a malformed answer is re-asked before the fallback applies.
const RETRIES: usize = 3;

/// Ask which titles to rip.
///
/// * `explicit` — what `-t` said. Non-empty means no question is asked.
/// * `assume` — `--yes`: take the fallback without asking, deliberately.
///
/// Validation happens here for BOTH the explicit and the interactive answer, so
/// a number that cannot rip is refused the same way whichever route it arrived
/// by.
pub fn choose(
    rows: &[Choice],
    explicit: &[usize],
    fallback: Fallback,
    assume: bool,
) -> Result<Chosen, String> {
    if !explicit.is_empty() {
        validate(rows, explicit)?;
        return Ok(Chosen::Titles(explicit.to_vec()));
    }
    if rows.is_empty() {
        return Err("this disc offers no titles to rip".into());
    }
    // No terminal (a pipeline, a cron job, a test) or an explicit `--yes`: the
    // fallback applies, and it says out loud what it decided.
    if assume || !std::io::stdin().is_terminal() {
        eprintln!("[rip]    {}", fallback.because);
        return Ok(Chosen::Titles(fallback.titles));
    }

    eprintln!();
    let header = format!(
        "  {:>5}  {:<14} {:>9} {:>4} {:>9} {:>7} {:>5} {:>5}  {}",
        "title", "name", "length", "segs", "size", "video", "aud", "sub", "kind"
    );
    eprintln!("{header}");
    for r in rows {
        let dash = |s: &str| {
            if s.is_empty() {
                "-".to_string()
            } else {
                s.to_string()
            }
        };
        eprintln!(
            "  {:>5}  {:<14} {:>9} {:>4} {:>9} {:>7} {:>5} {:>5}  {}",
            r.number,
            r.name,
            r.duration,
            if r.segments > 1 {
                r.segments.to_string()
            } else {
                "-".into()
            },
            dash(&r.size),
            dash(&r.video),
            dash(&r.audio),
            dash(&r.subs),
            r.note,
        );
    }
    eprintln!();
    eprintln!("  Enter title numbers: `2`, `1,3`, `0-4`, `all`, or `q` to cancel.");
    eprintln!("  Just Enter: {}", fallback.because);

    for attempt in 0..RETRIES {
        eprint!("   titles> ");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            // Stdin ended mid-session: treat it as "nobody there", same as the
            // non-terminal case above rather than as a cancel.
            Ok(0) | Err(_) => {
                eprintln!("\n[rip]    {}", fallback.because);
                return Ok(Chosen::Titles(fallback.titles));
            }
            Ok(_) => {}
        }
        let answer = line.trim();
        if answer.is_empty() {
            eprintln!("[rip]    {}", fallback.because);
            return Ok(Chosen::Titles(fallback.titles));
        }
        if matches!(answer.to_lowercase().as_str(), "q" | "quit" | "cancel") {
            return Ok(Chosen::Cancelled);
        }
        if answer.eq_ignore_ascii_case("all") {
            return Ok(Chosen::Titles(rows.iter().map(|r| r.number).collect()));
        }
        match parse(answer).and_then(|picked| validate(rows, &picked).map(|()| picked)) {
            Ok(picked) => return Ok(Chosen::Titles(picked)),
            Err(e) => {
                eprintln!("   {e}");
                if attempt + 1 == RETRIES {
                    eprintln!("[rip]    {}", fallback.because);
                    return Ok(Chosen::Titles(fallback.titles));
                }
            }
        }
    }
    unreachable!("the loop returns on its last iteration")
}

/// `1,3` / `0-4` / `2 5` -> the numbers, in the order given, without duplicates.
///
/// Order is preserved rather than sorted: someone who types `3,1` is allowed to
/// mean it, and a ripper that silently reorders the outputs is one more thing
/// that does not do what it was told.
fn parse(s: &str) -> Result<Vec<usize>, String> {
    let mut out: Vec<usize> = Vec::new();
    for tok in s.split([',', ' ', '\t']).filter(|t| !t.is_empty()) {
        let nums: Vec<usize> = match tok.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (num(a, tok)?, num(b, tok)?);
                if a > b {
                    return Err(format!("`{tok}` counts backwards -- write it as {b}-{a}"));
                }
                (a..=b).collect()
            }
            None => vec![num(tok, tok)?],
        };
        for n in nums {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    if out.is_empty() {
        return Err("nothing recognisable in that -- try `2`, `1,3`, `0-4` or `all`".into());
    }
    Ok(out)
}

fn num(s: &str, tok: &str) -> Result<usize, String> {
    s.trim()
        .parse::<usize>()
        .map_err(|_| format!("`{tok}` is not a title number"))
}

/// Every number must be one this disc actually offers.
///
/// The message names the numbers that EXIST rather than a range, because the
/// numbers a medium offers are not always contiguous and "the disc offers 1..2"
/// is not much help to someone who typed 0.
fn validate(rows: &[Choice], picked: &[usize]) -> Result<(), String> {
    let have: Vec<usize> = rows.iter().map(|r| r.number).collect();
    let missing: Vec<String> = picked
        .iter()
        .filter(|n| !have.contains(n))
        .map(|n| n.to_string())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "no title {} on this disc. It offers {}",
        missing.join(", "),
        summarise(&have)
    ))
}

/// `[0,1,2,3,7]` -> `0-3, 7`. Ranges, because a 143-title Blu-ray must not
/// print 143 numbers to say "any of them".
fn summarise(have: &[usize]) -> String {
    let mut sorted = have.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < sorted.len() {
        let start = i;
        while i + 1 < sorted.len() && sorted[i + 1] == sorted[i] + 1 {
            i += 1;
        }
        parts.push(if i == start {
            sorted[start].to_string()
        } else {
            format!("{}-{}", sorted[start], sorted[i])
        });
        i += 1;
    }
    parts.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(ns: &[usize]) -> Vec<Choice> {
        ns.iter()
            .map(|n| Choice {
                number: *n,
                name: format!("t{n}"),
                duration: "0:00".into(),
                note: String::new(),
                // The detail columns are not what these tests are about.
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse("1,3").unwrap(), vec![1, 3]);
        assert_eq!(parse("0-4").unwrap(), vec![0, 1, 2, 3, 4]);
        assert_eq!(parse("2 5").unwrap(), vec![2, 5]);
        // The order typed is the order kept.
        assert_eq!(parse("3,1").unwrap(), vec![3, 1]);
        // A repeat is not two rips of the same title.
        assert_eq!(parse("2,2,2").unwrap(), vec![2]);
    }

    #[test]
    fn rejects_nonsense_by_naming_it() {
        assert!(parse("banana").unwrap_err().contains("banana"));
        assert!(parse("5-2").unwrap_err().contains("backwards"));
    }

    #[test]
    fn validation_names_what_exists_not_a_range() {
        // The DVD case that started this: a disc numbering its titles 1 and 2,
        // and someone typing 0 out of Blu-ray habit.
        let e = validate(&rows(&[1, 2]), &[0]).unwrap_err();
        assert!(e.contains("no title 0"), "{e}");
        assert!(e.contains("1-2"), "{e}");
    }

    #[test]
    fn gaps_are_shown_as_gaps() {
        assert_eq!(summarise(&[0, 1, 2, 3, 7]), "0-3, 7");
        assert_eq!(summarise(&[4]), "4");
    }

    #[test]
    fn explicit_is_validated_the_same_way() {
        let r = rows(&[1, 2]);
        let fb = Fallback {
            titles: vec![1],
            because: "the feature".into(),
        };
        assert!(choose(&r, &[0], fb.clone(), false).is_err());
        assert_eq!(
            choose(&r, &[2], fb, false).unwrap(),
            Chosen::Titles(vec![2])
        );
    }

    #[test]
    fn assume_yes_takes_the_fallback_without_asking() {
        let r = rows(&[1, 2]);
        let fb = Fallback {
            titles: vec![1],
            because: "the feature".into(),
        };
        assert_eq!(choose(&r, &[], fb, true).unwrap(), Chosen::Titles(vec![1]));
    }
}
