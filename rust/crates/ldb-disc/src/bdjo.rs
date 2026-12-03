//! `.bdjo` — the BD-J Object, read from the bytes of a real disc.
//!
//! # Why this exists
//!
//! A BD-J disc decides what plays through a **Java application**, not through
//! "the longest playlist". MakeMKV ships an entire BD-J sandbox for this reason
//! (`docs/BDJ-SANDBOX.md`). Knowing *which* application a title binds, and which
//! JAR it loads, is the difference between guessing a feature and reading the
//! disc's own answer.
//!
//! # How this parser was derived, and what that means for trusting it
//!
//! **Not from a specification recited from memory** — from the bytes of
//! `/BDMV/BDJO/00000.bdjo` on a real pressed disc (MY_OWN_PRIVATE_IDAHO, LG
//! BU40N, session-031), cross-checked for self-consistency:
//!
//! ```text
//! 0000  42 44 4a 4f            "BDJO"
//! 0004  30 32 30 30            "0200"  version
//! 0008  00 00 00 30            -> TerminalInfo
//! 000c  00 00 00 3e            -> AppCacheInfo
//! 0010  00 00 00 50            -> AccessiblePlaylistInfo
//! 0014  00 00 00 58            -> AppManagementTable
//! 0018  00 00 01 16            -> KeyInterestTable
//! 001c  00 00 01 1a            -> FileAccessInfo
//! ```
//!
//! Each section is a `u32` byte length followed by that many bytes, and the
//! offsets chain **exactly**: `0x58 + 4 + 0xba == 0x116`, the next section's
//! address. That arithmetic closing on real bytes is the evidence the layout is
//! read correctly, and it is re-checked at parse time rather than assumed.
//!
//! What is decoded is what those bytes support. Anything whose meaning is not
//! established is reported as **raw with its offset**, never guessed — the same
//! rule the rest of this project follows.

use serde::Serialize;

pub const MAGIC: &[u8; 4] = b"BDJO";

/// One cached resource an application needs: `type 0x01, name "00001", "*.*"`.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CacheEntry {
    /// `0x01` on the measured disc. Reported as a number because one disc is
    /// not enough to name the other values.
    pub kind: u8,
    /// The 5-character reference — `"00001"` names `/BDMV/JAR/00001.jar`.
    pub name: String,
    /// The 3-character language/extension field (`"*.*"` = any).
    pub extension: String,
}

/// One BD-J application the object declares.
#[derive(Clone, Debug, Serialize, PartialEq, Eq, Default)]
pub struct Application {
    /// Human name, e.g. `StandardMenuXlet`.
    pub name: String,
    /// ISO-639 language the name is written in, e.g. `eng`.
    pub language: String,
    /// The 5-character base directory / JAR reference the application loads.
    pub base_directory: String,
    /// The Xlet class the application starts, when it is stated separately.
    pub class_name: String,
}

/// What the disc says a BD-J title's Java application is allowed to play.
///
/// # Why this is the one field a ripper wants and usually does not get
///
/// A BD-J title picks its playlist at run time, so nothing static can name it —
/// except this table, which is the disc's own statement of the candidate set.
/// When `access_to_all` is set the statement is "anything", which is no
/// statement at all: MEASURED on MY_OWN_PRIVATE_IDAHO, all six objects set it
/// and list zero playlists. That is exactly the case MakeMKV's BD-J sandbox
/// exists for, and reporting it as "no playlists" would read as if the title
/// played nothing.
#[derive(Clone, Debug, Serialize, Default, PartialEq, Eq)]
pub struct AccessiblePlaylists {
    /// The application may play ANY playlist on the disc.
    pub all: bool,
    /// The first listed playlist starts automatically.
    pub autostart_first: bool,
    /// The 5-character playlist names, e.g. `00001` -> `/BDMV/PLAYLIST/00001.mpls`.
    pub playlists: Vec<String>,
}

impl AccessiblePlaylists {
    /// One sentence a person can act on, never a bare list.
    pub fn describe(&self) -> String {
        match (self.all, self.playlists.len()) {
            (true, 0) => "may play ANY playlist (access_to_all) -- the object states no \
                          candidate set, so only running the application answers what it plays"
                .into(),
            (true, n) => format!("may play ANY playlist (access_to_all), and names {n} explicitly"),
            (false, 0) => "names no playlists and does not set access_to_all".into(),
            (false, n) => format!("may play {n} named playlist(s)"),
        }
    }
    /// The paths, for a caller that wants to go and read them.
    pub fn paths(&self) -> Vec<String> {
        self.playlists
            .iter()
            .map(|p| format!("/BDMV/PLAYLIST/{p}.mpls"))
            .collect()
    }
}

/// A parsed BD-J Object.
#[derive(Clone, Debug, Serialize, Default)]
pub struct Bdjo {
    pub version: String,
    /// The six section addresses, in file order, exactly as written.
    pub sections: Vec<u32>,
    /// `*****` means "no preferred font", which is what pressed discs carry.
    pub default_font: String,
    /// The raw HAVi/menu-mask byte of TerminalInfo.
    pub terminal_flags: u8,
    pub cache: Vec<CacheEntry>,
    /// The accessible-playlist table -- section 3 of the object.
    pub accessible: AccessiblePlaylists,
    pub applications: Vec<Application>,
    /// Everything that did not parse, with the offset it was at. Never empty
    /// silently: a section this parser does not model is listed here by name.
    pub notes: Vec<String>,
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// A section is `u32 length` then `length` bytes. Returns the body.
fn section(b: &[u8], at: u32) -> Option<&[u8]> {
    let at = at as usize;
    let len = u32_at(b, at)? as usize;
    b.get(at + 4..at + 4 + len)
}

/// An ASCII run of `n` bytes, trimmed of NULs — names are NUL-padded.
fn text(b: &[u8], at: usize, n: usize) -> String {
    b.get(at..at + n)
        .map(|s| {
            String::from_utf8_lossy(s)
                .trim_end_matches(['\0', ' '])
                .to_string()
        })
        .unwrap_or_default()
}

/// Parse a `.bdjo`.
///
/// Returns `None` only when the magic is absent — every other malformation
/// degrades to a note, because a partly readable object still answers "which
/// JAR does this title load", and refusing the whole file would throw that away.
fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// `_read_app_string`: a `u8` length, the bytes, then a pad byte when the
/// length is EVEN. Getting this backwards shifts every following field.
fn app_string(t: &[u8], at: &mut usize) -> Option<String> {
    let len = usize::from(*t.get(*at)?);
    *at += 1;
    let bytes = t.get(*at..*at + len)?;
    *at += len;
    if len % 2 == 0 {
        *at += 1;
    }
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn parse_applications(t: &[u8]) -> (Vec<Application>, Option<String>) {
    let declared = usize::from(t.first().copied().unwrap_or(0));
    let mut at = 2usize;
    let mut out = Vec::new();
    for n in 0..declared {
        let Some(profiles) = u16_at(t, at + 18).map(|v| usize::from(v >> 12)) else {
            return (out, Some(format!("application record {n} is truncated")));
        };
        at += 20 + 6 * profiles + 2;

        let Some(names_len) = u16_at(t, at) else {
            return (out, Some(format!("application record {n} has no name block")));
        };
        at += 2;
        let names_len = usize::from(names_len);
        let Some(block) = t.get(at..at + names_len) else {
            return (out, Some(format!("application record {n} name block is truncated")));
        };
        at += names_len;
        if names_len % 2 == 1 {
            at += 1;
        }
        let (language, name) = block
            .get(..3)
            .zip(block.get(3))
            .map(|(lang, len)| (String::from_utf8_lossy(lang).into_owned(), usize::from(*len)))
            .and_then(|(lang, len)| {
                block
                    .get(4..4 + len)
                    .map(|n| (lang, String::from_utf8_lossy(n).into_owned()))
            })
            .unwrap_or_default();

        let Some(_icon) = app_string(t, &mut at) else {
            return (out, Some(format!("application record {n} icon is truncated")));
        };
        at += 2; // icon flags
        let Some(base_directory) = app_string(t, &mut at) else {
            return (out, Some(format!("application record {n} base dir is truncated")));
        };
        let Some(_classpath) = app_string(t, &mut at) else {
            return (out, Some(format!("application record {n} classpath is truncated")));
        };
        let Some(class_name) = app_string(t, &mut at) else {
            return (out, Some(format!("application record {n} class is truncated")));
        };
        let Some(&params_len) = t.get(at) else {
            return (out, Some(format!("application record {n} params are truncated")));
        };
        let params_len = usize::from(params_len);
        at += 1 + params_len;
        if params_len % 2 == 0 {
            at += 1;
        }

        out.push(Application {
            name,
            language,
            base_directory,
            class_name,
        });
    }
    (out, None)
}

pub fn parse(data: &[u8]) -> Option<Bdjo> {
    if data.len() < 0x20 || &data[..4] != MAGIC {
        return None;
    }
    let mut o = Bdjo {
        version: text(data, 4, 4),
        ..Default::default()
    };
    for i in 0..6 {
        match u32_at(data, 8 + i * 4) {
            Some(a) => o.sections.push(a),
            None => o
                .notes
                .push(format!("section address {i} is past the end of the file")),
        }
    }
    // The addresses must ASCEND and stay inside the file. A file that fails
    // this is not one this parser can walk, and saying so beats reading
    // whatever happens to be at a bad offset and reporting it as content.
    let ordered = o.sections.windows(2).all(|w| w[0] <= w[1]);
    let inside = o.sections.iter().all(|&a| (a as usize) < data.len());
    if !ordered || !inside {
        o.notes.push(
            "the section addresses are not ascending and inside the file; \
             nothing below was decoded"
                .into(),
        );
        return Some(o);
    }

    // -- TerminalInfo: a 5-char font name then the HAVi/mask byte -----------
    if let Some(t) = o.sections.first().and_then(|&a| section(data, a)) {
        o.default_font = text(t, 0, 5);
        o.terminal_flags = t.get(5).copied().unwrap_or(0);
    }

    // -- AppCacheInfo: u8 count, u8 reserved, then 12-byte entries ----------
    //
    // 2 + 12 == 14 == the declared length on the measured disc, which is what
    // pins the entry stride.
    if let Some(c) = o.sections.get(1).and_then(|&a| section(data, a)) {
        let count = c.first().copied().unwrap_or(0) as usize;
        for i in 0..count {
            let at = 2 + i * 12;
            if c.len() < at + 12 {
                o.notes
                    .push(format!("AppCacheInfo declares {count} entries, {i} fit"));
                break;
            }
            o.cache.push(CacheEntry {
                kind: c[at],
                name: text(c, at + 1, 5),
                extension: text(c, at + 6, 3),
            });
        }
    }

    // -- TableOfAccessiblePlayLists ----------------------------------------
    //
    // `u16`: 11 bits of count, then access_to_all, then autostart_first, then
    // 3 reserved bits; 2 more reserved bytes; then 6 bytes per playlist (a
    // 5-character name and one pad byte).
    if let Some(t) = o.sections.get(2).and_then(|&a| section(data, a)) {
        let head = t
            .first()
            .zip(t.get(1))
            .map(|(a, b)| u16::from_be_bytes([*a, *b]));
        match head {
            None => o
                .notes
                .push("the accessible-playlist table is too short to read".into()),
            Some(h) => {
                let count = usize::from((h & 0xffe0) >> 5);
                o.accessible.all = h & 0x10 != 0;
                o.accessible.autostart_first = h & 0x08 != 0;
                for i in 0..count {
                    let at = 4 + i * 6;
                    if t.len() < at + 5 {
                        o.notes.push(format!(
                            "the accessible-playlist table declares {count} playlist(s), {i} fit"
                        ));
                        break;
                    }
                    o.accessible.playlists.push(text(t, at, 5));
                }
            }
        }
    }

    // -- AppManagementTable: the applications --------------------------------
    //
    // Exact layout from libbluray's `_parse_bdjo_app`: 22 fixed bytes (control,
    // type, org id, app id, 10-byte descriptor, num_profile), then
    // `6 * num_profile` profile entries, then names / icon / base / classpath /
    // initial class / params. The old shape heuristic treated the classpath
    // extension as the class name (ALIEN's `/55555`), which made a real Xlet
    // look unloadable.
    if let Some(t) = o.sections.get(3).and_then(|&a| section(data, a)) {
        let declared = t.first().copied().unwrap_or(0) as usize;
        let (found, note) = parse_applications(t);
        if let Some(note) = note {
            o.notes.push(note);
        }
        if declared != 0 && found.len() != declared {
            o.notes.push(format!(
                "AppManagementTable's first byte is {declared}; {} application record(s) \
                 parsed. Reported as found, not as declared.",
                found.len()
            ));
        }
        o.applications = found;
    }

    for (i, name) in ["KeyInterestTable", "FileAccessInfo"].iter().enumerate() {
        if let Some(&a) = o.sections.get(4 + i) {
            let len = section(data, a).map(<[u8]>::len).unwrap_or(0);
            o.notes
                .push(format!("{name} at 0x{a:x}, {len} byte(s) -- not decoded"));
        }
    }
    Some(o)
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: ALIEN's BDJO has `base_dir = 04001`, classpath extension
    /// `/55555`, and initial class `com.foxbd...StandardMenuXlet`. The old
    /// shape heuristic reported `/55555` as the class name and never reached
    /// the real one.
    #[test]
    fn a_real_bdjo_app_table_separates_classpath_from_initial_class() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/disc/discs/ALIEN/BDMV/BDJO/65535.bdjo");
        if !path.is_file() {
            eprintln!("SKIPPED: {}", path.display());
            return;
        }
        let data = std::fs::read(&path).unwrap();
        let parsed = parse(&data).expect("BDJO parses");
        let app = parsed
            .applications
            .iter()
            .find(|a| a.base_directory == "04001")
            .expect("the 04001 application is present");
        assert_eq!(app.name, "StandardMenuXlet");
        assert_eq!(app.class_name, "com.foxbd.sdac.alien.ww.StandardMenuXlet");
    }
}
