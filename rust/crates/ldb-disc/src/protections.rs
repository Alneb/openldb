//! BD+ and BD-J: the two protections that are not AACS, surveyed.

use ldb_udf::{SectorSource, UdfVolume};
use serde::Serialize;
use sha1::Digest;

use crate::*;

/// What a BD+ disc carries, and what that means for extraction.
///
/// # What BD+ is, in one paragraph
///
/// BD+ is a **second, independent** protection layer that sits on top of AACS.
/// The disc ships a program -- "content code" -- for a small virtual machine
/// (the SVM), in `/BDMV/AUXDATA/*.svm`. A licensed player runs it, and the
/// program hands back a **conversion table** describing byte ranges in the
/// `.m2ts` streams that were deliberately corrupted at authoring time, together
/// with the correct bytes. AACS decryption alone therefore yields a stream that
/// decrypts perfectly and still will not play: the corruption is *underneath*
/// the encryption.
///
/// # What this project does and does not do about it
///
/// Detects it, names the files, and says plainly what it means. Running the SVM
/// -- which is what would actually repair a stream -- is a whole interpreter and
/// is NOT implemented here. Reporting the presence of BD+ is nonetheless the
/// difference between "the key is wrong" and "the key is right and this disc
/// needs a layer this tool does not implement", and those two look identical
/// from the output of a decryption.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BdPlusInfo {
    /// Every `.svm` found, with its size and content hash.
    pub content_code: Vec<AacsFile>,
    /// The 8-byte magic of the first `.svm`, when it has one.
    pub magic: Option<String>,
    pub present: bool,
    /// What the first `.svm`'s header says about itself: its build date, the
    /// BD+ generation that implies, and whether that generation is beyond what
    /// the reference implementation handles.
    ///
    /// BD+ carries no version field -- the build DATE is the version -- so this
    /// is the only thing a disc says about how hard it is going to be. Worth
    /// reporting on the title screen, because "BD+ generation 11, beyond what
    /// libbdplus supports" and "BD+ present" are very different news.
    pub generation: Option<String>,
}

/// What a BD-J disc carries.
///
/// BD-J is the disc's **interactive application** layer -- Java Xlets in
/// `/BDMV/JAR/`, described by objects in `/BDMV/BDJO/`, signed against
/// `/CERTIFICATE/`. It is not a content protection by itself, but it is how a
/// disc implements menus and, on some titles, gates playback behind an
/// application. MakeMKV ships a whole BD-J sandbox for exactly this reason
/// (see `docs/BDJ-SANDBOX.md`).
///
/// Inventoried here, not executed: knowing a disc is application-driven
/// explains why a naive "play the longest playlist" answer can be wrong.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BdjInfo {
    pub bdjo: Vec<String>,
    pub jars: Vec<String>,
    pub certificates: Vec<String>,
    pub present: bool,
    /// Every `.bdjo` that parsed, by file name — the applications the disc
    /// declares, which is the disc's own answer to "what drives playback".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<(String, crate::bdjo::Bdjo)>,
    /// A JAR an object asks the player to cache that is NOT in `/BDMV/JAR`.
    ///
    /// A cross-check between two independent parts of the disc, and the reason
    /// the cache entries are worth parsing at all: it either confirms the
    /// parser reads them correctly, or finds a real inconsistency.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_jars: Vec<String>,
}

/// The BDMV structures that say what the disc actually contains.
#[derive(Clone, Debug, Default, Serialize)]
pub struct BdmvInfo {
    pub index: bool,
    pub movie_object: bool,
    pub playlists: Vec<String>,
    pub clips: Vec<String>,
    pub streams: Vec<String>,
}

/// Everything found beyond AACS, and a plain verdict about it.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ProtectionSurvey {
    pub bdmv: BdmvInfo,
    pub bdplus: BdPlusInfo,
    pub bdj: BdjInfo,
    /// Sentences a person can act on. Never empty.
    pub notes: Vec<String>,
}

/// List one directory's file names, or nothing if it is not there.
///
/// A missing directory is the COMMON case here -- most discs have no `/BDMV/BDJO`
/// -- so it is not an error and does not produce a note. An unreadable one does.
pub fn list_names<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    path: &str,
    notes: &mut Vec<String>,
) -> Vec<String> {
    let Ok(dir) = vol.resolve(path) else {
        return Vec::new();
    };
    match vol.listdir(&dir) {
        Ok(children) => {
            let mut names: Vec<String> = children
                .into_iter()
                .filter(|c| !c.is_directory)
                .map(|c| c.name)
                .collect();
            names.sort();
            names
        }
        Err(e) => {
            notes.push(format!("{path} exists but will not list: {e}"));
            Vec::new()
        }
    }
}

/// Survey the disc for BD+, BD-J and the BDMV structures.
///
/// Read-only, filesystem-only: every path here is plaintext on the disc, so this
/// works with no keys at all and can be run before any of the AACS work. That is
/// deliberate -- what protections a disc uses is exactly the thing worth knowing
/// BEFORE spending a ladder on it.
pub fn survey_protections<S: SectorSource>(vol: &mut UdfVolume<S>) -> ProtectionSurvey {
    let mut s = ProtectionSurvey::default();

    // -- BDMV: what the disc says it contains ------------------------------
    s.bdmv.index = vol.resolve("/BDMV/index.bdmv").is_ok();
    s.bdmv.movie_object = vol.resolve("/BDMV/MovieObject.bdmv").is_ok();
    s.bdmv.playlists = list_names(vol, "/BDMV/PLAYLIST", &mut s.notes);
    s.bdmv.clips = list_names(vol, "/BDMV/CLIPINF", &mut s.notes);
    s.bdmv.streams = list_names(vol, "/BDMV/STREAM", &mut s.notes);

    // -- BD+ ----------------------------------------------------------------
    //
    // Located by EXTENSION inside AUXDATA rather than by the one file name that
    // is usually there (`00000.svm`): discs in the wild also carry `FILE.svm`
    // and numbered variants, and a name test would report "no BD+" on a disc
    // that plainly has it.
    for name in list_names(vol, "/BDMV/AUXDATA", &mut s.notes) {
        if !name.to_uppercase().ends_with(".SVM") {
            continue;
        }
        let path = format!("/BDMV/AUXDATA/{name}");
        match read_file(vol, &path) {
            Ok(data) => {
                if s.bdplus.magic.is_none() && data.len() >= 8 {
                    s.bdplus.magic = Some(String::from_utf8_lossy(&data[..8]).trim().to_string());
                }
                // From the FIRST readable one: a disc with several .svm files
                // built them together, and four copies of one sentence is not
                // four measurements.
                if s.bdplus.generation.is_none() {
                    match ldb_bdplus::svm::parse(&data) {
                        Ok(code) => s.bdplus.generation = Some(code.describe()),
                        Err(e) => s.notes.push(format!("{path}: {e}")),
                    }
                }
                s.bdplus.content_code.push(AacsFile {
                    name,
                    size: data.len(),
                    sha1: hex(&sha1::Sha1::digest(&data)),
                    description: "BD+ content code: a program for the BD+ SVM".into(),
                    lba: None,
                });
            }
            Err(e) => s.notes.push(format!("{path}: unreadable ({e})")),
        }
    }
    s.bdplus.present = !s.bdplus.content_code.is_empty();

    // -- BD-J ---------------------------------------------------------------
    s.bdj.bdjo = list_names(vol, "/BDMV/BDJO", &mut s.notes);
    s.bdj.jars = list_names(vol, "/BDMV/JAR", &mut s.notes);
    s.bdj.certificates = list_names(vol, "/CERTIFICATE", &mut s.notes);
    s.bdj.present = !s.bdj.bdjo.is_empty() || !s.bdj.jars.is_empty();

    // Read each object and ask it which application it runs.
    for name in s.bdj.bdjo.clone() {
        let path = format!("/BDMV/BDJO/{name}");
        match read_file(vol, &path) {
            Ok(data) => match crate::bdjo::parse(&data) {
                Some(o) => {
                    // Cross-check the object's cache list against the JARs that
                    // are actually on the disc.
                    for c in &o.cache {
                        let want = format!("{}.jar", c.name);
                        if !s.bdj.jars.iter().any(|j| j.eq_ignore_ascii_case(&want))
                            && !s.bdj.missing_jars.contains(&want)
                        {
                            s.bdj.missing_jars.push(want);
                        }
                    }
                    s.bdj.objects.push((name, o));
                }
                None => s.notes.push(format!("{path}: not a BDJO (no magic)")),
            },
            Err(e) => s.notes.push(format!("{path}: unreadable ({e})")),
        }
    }

    s.verdict();
    s
}

impl ProtectionSurvey {
    /// Turn the inventory into sentences a person can act on.
    ///
    /// Separated from the scan so it can be tested without a disc: the scan is
    /// I/O and the verdict is the judgement, and the judgement is the part that
    /// can be WRONG in a way nobody notices.
    pub fn verdict(&mut self) {
        let s = self;
        if s.bdplus.present {
            s.notes.push(format!(
                "BD+ IS PRESENT ({} content-code file(s){}). BD+ is a SECOND protection \
                 layer under AACS: the disc's SVM program returns a conversion table \
                 repairing byte ranges that were corrupted at authoring time. An AACS \
                 decryption of this disc is therefore correct and still not playable, and \
                 the two failures look identical from the output. This tool does NOT run \
                 the SVM.",
                s.bdplus.content_code.len(),
                s.bdplus
                    .magic
                    .as_ref()
                    .map(|m| format!(", magic {m:?}"))
                    .unwrap_or_default()
            ));
        } else {
            s.notes.push(
                "no BD+ content code found -- AACS decryption alone should yield playable \
                 streams on this disc"
                    .into(),
            );
        }
        if s.bdj.present {
            s.notes.push(format!(
                "BD-J IS PRESENT ({} BDJO, {} JAR, {} certificate file(s)). The disc is \
                 application-driven, so which playlist is the feature is decided by a Java \
                 Xlet rather than by size. Inventoried, not executed.",
                s.bdj.bdjo.len(),
                s.bdj.jars.len(),
                s.bdj.certificates.len()
            ));
            // The applications themselves -- the disc's own statement of what
            // runs, which is the whole point of reading the objects.
            let mut seen: Vec<String> = Vec::new();
            for (file, o) in &s.bdj.objects {
                for a in &o.applications {
                    let line = format!(
                        "{file}: application {:?} [{}]{}{}",
                        a.name,
                        if a.language.is_empty() {
                            "?"
                        } else {
                            &a.language
                        },
                        if a.base_directory.is_empty() {
                            String::new()
                        } else {
                            format!(", loads /BDMV/JAR/{}.jar", a.base_directory)
                        },
                        if a.class_name.is_empty() || a.class_name == a.name {
                            String::new()
                        } else {
                            format!(", class {}", a.class_name)
                        },
                    );
                    if !seen.contains(&line) {
                        seen.push(line);
                    }
                }
            }
            for l in seen {
                s.notes.push(l);
            }
            if !s.bdj.missing_jars.is_empty() {
                s.notes.push(format!(
                    "INCONSISTENT: object(s) ask the player to cache {:?}, which is not in \
                     /BDMV/JAR",
                    s.bdj.missing_jars
                ));
            }
        } else {
            s.notes.push("no BD-J application layer found".into());
        }
        s.notes.push(format!(
            "BDMV: {} playlist(s), {} clip(s), {} stream(s); index.bdmv {}, MovieObject.bdmv {}",
            s.bdmv.playlists.len(),
            s.bdmv.clips.len(),
            s.bdmv.streams.len(),
            if s.bdmv.index { "present" } else { "ABSENT" },
            if s.bdmv.movie_object {
                "present"
            } else {
                "ABSENT"
            },
        ));
    }
}
