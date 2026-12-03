//! What the disc's `/AACS` directory holds, the ids derived from it, and which
//! AACS generation the disc is.

use ldb_udf::{SectorSource, UdfError, UdfVolume};
use serde::Serialize;
use sha1::Digest;

use crate::*;

/// One file found in `/AACS`.
#[derive(Clone, Debug, Serialize)]
pub struct AacsFile {
    pub name: String,
    pub size: usize,
    pub sha1: String,
    pub description: String,
    pub lba: Option<u64>,
}

fn describe(name: &str) -> &'static str {
    match name {
        "MKB_RO.inf" => "the Media Key Block: the revocation tree a player processes to get Km",
        "Unit_Key_RO.inf" => "the encrypted CPS unit keys, and what the keydb disc id hashes",
        "Content000.cer" | "Content001.cer" => "the content certificate",
        "ContentHash000.tbl" | "ContentHash001.tbl" => "the content hash table",
        "CPSUnit00001.cci" => "copy-control information for one CPS unit",
        _ => "not a standard AACS file name -- reported as found",
    }
}

/// The inventory of an AACS directory: every file, its size, digest and LBA.
#[derive(Clone, Debug, Default, Serialize)]
pub struct AacsScan {
    pub files: Vec<AacsFile>,
    /// Everything worth telling a human that is not an error.
    pub notes: Vec<String>,
}

/// Inventory `/AACS`.
///
/// Digests are recorded because they are what makes a report **comparable**: the
/// same title pressed twice, or the same disc read on two drives, should produce
/// identical AACS files, and a mismatch is a fact worth having.
pub fn scan_aacs<S: SectorSource>(vol: &mut UdfVolume<S>, path: &str) -> AacsScan {
    let mut scan = AacsScan::default();
    let dir = match vol.resolve(path) {
        Ok(d) => d,
        Err(e) => {
            scan.notes.push(format!("no {path} directory: {e}"));
            return scan;
        }
    };
    let children = match vol.listdir(&dir) {
        Ok(c) => c,
        Err(e) => {
            scan.notes.push(format!("{path} will not list: {e}"));
            return scan;
        }
    };
    for child in children {
        // /AACS holds a DUPLICATE subdirectory (a mirror of the same files); it
        // is a directory, not a file, and reading its raw entry as content would
        // report it with a bogus size and hash.
        if child.is_directory {
            continue;
        }
        let entry = match vol.entry_of(&child) {
            Ok(e) => e,
            Err(e) => {
                scan.notes.push(format!("{}: unreadable ({e})", child.name));
                continue;
            }
        };
        let data = match vol.read_entry_data(&entry, 0, None) {
            Ok(d) => d,
            Err(e) => {
                scan.notes.push(format!("{}: unreadable ({e})", child.name));
                continue;
            }
        };
        if data.len() as u64 != entry.information_length {
            scan.notes.push(format!(
                "{}: read {} B but the file entry says {} B",
                child.name,
                data.len(),
                entry.information_length
            ));
        }
        let lba = entry
            .ads
            .first()
            .and_then(|a| vol.to_lba(a.partition, a.block));
        scan.files.push(AacsFile {
            name: child.name.clone(),
            size: data.len(),
            sha1: hex(&sha1::Sha1::digest(&data)),
            description: describe(&child.name).into(),
            lba,
        });
    }
    scan.files.sort_by(|a, b| a.name.cmp(&b.name));
    for expected in ["MKB_RO.inf", "Unit_Key_RO.inf"] {
        if !scan.files.iter().any(|f| f.name == expected) {
            scan.notes.push(format!(
                "{expected} is absent, which a pre-recorded AACS title should not be"
            ));
        }
    }
    scan
}

/// Read one file from the volume by absolute path.
pub fn read_file<S: SectorSource>(vol: &mut UdfVolume<S>, path: &str) -> Result<Vec<u8>, UdfError> {
    let entry = vol.resolve(path)?;
    vol.read_entry_data(&entry, 0, None)
}

/// What the disc says about bus encryption: `Some(flag)` from
/// `/AACS/Content000.cer` byte 1 bit 7, `None` when the certificate is
/// missing or mis-shaped (the honest unknown — makemkvcon keeps trying the
/// bus route when its CC is absent, and so do we).
pub fn bus_encryption_enabled<S: SectorSource>(vol: &mut UdfVolume<S>) -> Option<bool> {
    let bytes = read_file(vol, "/AACS/Content000.cer").ok()?;
    ldb_aacs::ContentCert::parse(&bytes)
        .ok()
        .map(|cc| cc.bus_encryption_enabled)
}

/// **Both** disc-id conventions, because each is right for a different job.
///
/// `SHA1(Unit_Key_RO.inf)` is what a keydb is keyed by. `SHA1(MKB_RO.inf)` is
/// what this project's fixture directories are named by. Mixing the two silently
/// produces an id that matches nothing — so both are computed, named, and kept.
#[derive(Clone, Debug, Default, Serialize)]
pub struct DiscIds {
    /// `SHA1(/AACS/Unit_Key_RO.inf)` — the keydb convention.
    pub keydb_id: Option<String>,
    /// `SHA1(/AACS/MKB_RO.inf)` — the fixture-directory convention.
    pub mkb_id: Option<String>,
    /// The 24-bit selector MakeMKV's own key cache files this disc under.
    pub hkd_selector: Option<u32>,
    /// The disc's ENCRYPTED unit keys (`encUK`), verbatim from
    /// `/AACS/Unit_Key_RO.inf`, and the AACS type byte beside them.
    ///
    /// # Why these are worth more than anything else read off the disc
    ///
    /// `encUK` is disc-manufacturing ciphertext and there is **no second
    /// source for it**: MakeMKV's cache files a record under a HASH of it and
    /// stores the wrapped VUK, not the encUK itself, and SHA-1 does not run
    /// backwards. So the disc is the only place it exists.
    ///
    /// Which means: read the disc ONCE, write these down, and that entry can be
    /// re-opened offline forever — the disc is never needed again. That is the
    /// same argument as the drive salts in `openldb-salts.txt`, applied to
    /// discs, and it is why they are recorded rather than used and dropped.
    pub enc_unit_keys: Vec<String>,
    pub unit_key_type: Option<u8>,
    /// The MKB itself, exactly as it sits on the disc.
    ///
    /// Carried out of here because computing `mkb_id` already read the whole
    /// file: filing a backup afterwards would otherwise cost a SECOND read of
    /// the same bytes off spinning optical media, to produce a value the
    /// function had in its hand and dropped. Not serialised — a few hundred KB
    /// of binary has no business in a JSON report; [`Store::note_mkb`] is where
    /// it goes.
    #[serde(skip)]
    pub mkb: Option<Vec<u8>>,
}

/// Which AACS generation a disc needs, decided from the disc's own files.
///
/// # Why this exists, and what it cost not to have it
///
/// MEASURED on ALIEN (session-037): a rip of a 100 GB UHD disc read two
/// gigabytes off it and then reported *"none of the keystore decrypts it"*.
/// True, and useless. The keystore's key was a **keydb** entry, never proved
/// against this disc, and the disc is **AACS 2.0** -- a generation whose ladder
/// this project does not implement. Two facts that turn an inexplicable failure
/// into a one-line answer, both of them knowable before a single content sector
/// is read.
///
/// A message that names the wall is worth more than a message that is merely
/// accurate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "generation")]
pub enum AacsGeneration {
    /// AACS 1.x: the ladder this project implements end to end.
    One,
    /// AACS 2.0, the UHD generation. A different key ladder, and on most discs
    /// also **bus encryption** -- the drive encrypts content on the wire, so
    /// even a correct content key yields ciphertext without the drive/host
    /// pairing that `DH_Pairing_Server.cer` is there to perform.
    Two,
    /// No `/AACS` at all: an unencrypted disc, or not a Blu-ray.
    Absent,
}

/// What generation this disc is, and the evidence for saying so.
#[derive(Clone, Debug, Serialize)]
pub struct AacsVerdict {
    pub generation: AacsGeneration,
    /// The signals that decided it, in the words they will be printed in.
    pub because: Vec<String>,
}

impl AacsVerdict {
    /// True when this project's key ladder can be expected to open the disc.
    pub fn ladder_applies(&self) -> bool {
        self.generation == AacsGeneration::One
    }

    /// One sentence of FACT: what the disc is, and the evidence for saying so.
    ///
    /// # Why this no longer predicts failure
    ///
    /// It used to end the 2.0 case with *"whose key ladder this project does not
    /// implement"*, and `titles` printed it on every AACS 2.0 disc — before any
    /// key had been tried, and regardless of whether the rip then succeeded.
    /// That is a forecast dressed as an observation, and on a disc that goes on
    /// to decrypt perfectly well (from a stored or catalogued VUK, which needs
    /// no ladder at all) it is simply wrong.
    ///
    /// Asked directly: *"dont say this unless vuk fails"*. So the claim moved to
    /// where it can be true — the refusal path, which reaches it only after a
    /// key was TRIED against the real bytes. See [`Self::why_the_ladder_may_not_apply`].
    pub fn describe(&self) -> String {
        match self.generation {
            AacsGeneration::One => format!("AACS 1.x ({})", self.because.join("; ")),
            AacsGeneration::Two => {
                format!("AACS 2.0, the UHD generation ({})", self.because.join("; "))
            }
            AacsGeneration::Absent => "no /AACS -- the disc is not AACS-protected".into(),
        }
    }

    /// Why a key that did not work may have been doomed by the generation.
    ///
    /// For the refusal path ONLY: it is an explanation offered after a failure,
    /// never a prediction offered before an attempt.
    pub fn why_the_ladder_may_not_apply(&self) -> Option<&'static str> {
        match self.generation {
            AacsGeneration::Two => Some(
                "this disc is AACS 2.0, whose ladder openldb does not implement -- the likely \
                 reason, though the key was still tried against the real bytes",
            ),
            _ => None,
        }
    }
}

/// The size above which an MKB is a 2.0 MKB.
///
/// AACS 1.x MKBs are ~1 MiB; the 2.0 ones measured are 5 MiB. The threshold
/// sits between two well-separated populations rather than on a boundary
/// anyone has to defend.
pub const MKB_1X_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Decide a disc's AACS generation from what is in `/AACS`.
///
/// The decisive signal is the **MKB's own type word** (`ldb_aacs::parse_mkb`):
/// the high byte is `0x48` on the measured AACS 2.0 MKBs and `0x00` on 1.x,
/// corroborated by which verify record the block carries. That is a property of
/// the generation's cryptography, not of the file listing.
///
/// Shape signals only back it up when the MKB is missing or unreadable:
/// `DH_Pairing_Server.cer` (drive/host pairing is 2.0-only) and the MKB size
/// (1.x blocks are ~1 MiB, the measured 2.0 ones 5 MiB).
///
/// Deliberately NOT a signal: the number of `Content*.cer` files. The rule
/// "1.x carries one" was measured false — RESURRECTION (MKB v82, AACS 1.x)
/// carries two, and counting certificates mislabelled it 2.0 (session-055).
pub fn aacs_generation<S: SectorSource>(vol: &mut UdfVolume<S>) -> AacsVerdict {
    let scan = scan_aacs(vol, "/AACS");
    if scan.files.is_empty() {
        return AacsVerdict {
            generation: AacsGeneration::Absent,
            because: scan.notes,
        };
    }
    if let Some(mkb) = scan
        .files
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case("MKB_RO.inf"))
    {
        // Read by the name the directory actually lists: UDF is case-sensitive,
        // so a differently-cased MKB_RO.inf must not fail the read and fall to
        // the weaker shape signals.
        match read_file(vol, &format!("/AACS/{}", mkb.name)) {
            Ok(bytes) => {
                let info = ldb_aacs::parse_mkb(&bytes);
                let gen = if info.is_aacs2() {
                    AacsGeneration::Two
                } else {
                    AacsGeneration::One
                };
                let verify = info
                    .verify_record_type
                    .map_or_else(String::new, |t| format!(", verify record 0x{t:02X}"));
                let mut because = vec![format!(
                    "the MKB's own type word says {} (type word 0x{:08X}{verify})",
                    if gen == AacsGeneration::Two {
                        "AACS 2.0"
                    } else {
                        "AACS 1.x"
                    },
                    info.mkb_type.unwrap_or(0),
                )];
                because.extend(scan.notes);
                return AacsVerdict {
                    generation: gen,
                    because,
                };
            }
            Err(e) => {
                // Fall through to the shape signals, and say why they are being
                // used at all.
                return shape_verdict(
                    &scan,
                    format!("MKB_RO.inf unreadable ({e}); deciding from shapes"),
                );
            }
        }
    }
    shape_verdict(
        &scan,
        "no MKB_RO.inf in /AACS; deciding from shapes".to_string(),
    )
}

/// The pre-session-055 heuristic, kept for the case the MKB cannot speak:
/// shapes only, and the content-certificate count is no longer one of them.
fn shape_verdict(scan: &AacsScan, header: String) -> AacsVerdict {
    let mut because = vec![header];
    let named = |n: &str| scan.files.iter().any(|f| f.name.eq_ignore_ascii_case(n));
    if named("DH_Pairing_Server.cer") {
        because.push(
            "/AACS/DH_Pairing_Server.cer is present, and drive/host pairing is 2.0 only".into(),
        );
    }
    if let Some(mkb) = scan
        .files
        .iter()
        .find(|f| f.name.eq_ignore_ascii_case("MKB_RO.inf"))
    {
        if mkb.size > MKB_1X_MAX_BYTES {
            because.push(format!(
                "MKB_RO.inf is {} B, where a 1.x MKB is about a megabyte",
                mkb.size
            ));
        }
    }
    if because.len() > 1 {
        because.push(
            "more than one Content*.cer is no longer counted: RESURRECTION (AACS 1.x) carries \
             two (session-055)"
                .into(),
        );
    }
    if because.len() > 1 {
        AacsVerdict {
            generation: AacsGeneration::Two,
            because,
        }
    } else {
        because.push("one content certificate and a 1.x-sized MKB".into());
        AacsVerdict {
            generation: AacsGeneration::One,
            because,
        }
    }
}

pub fn disc_ids<S: SectorSource>(vol: &mut UdfVolume<S>) -> DiscIds {
    let mkb = read_file(vol, "/AACS/MKB_RO.inf").ok();
    let ukro = read_file(vol, "/AACS/Unit_Key_RO.inf").ok();
    let parsed = ukro.as_deref().and_then(ldb_hkd::UnitKeyRo::parse);
    DiscIds {
        keydb_id: ukro.as_deref().map(|d| hex(&sha1::Sha1::digest(d))),
        mkb_id: mkb.as_deref().map(|d| hex(&sha1::Sha1::digest(d))),
        // The 24-bit address MakeMKV files THIS disc under in its own key cache.
        // Computable from `Unit_Key_RO.inf` alone -- no drive, no VID, no server
        // -- and NOT recomputable later, because the preimage is the disc's
        // ENCRYPTED unit keys and the store keeps only the decrypted ones. So it
        // is taken while the file is in hand.
        hkd_selector: parsed.as_ref().map(|u| u.selector()),
        enc_unit_keys: parsed
            .as_ref()
            .map(|u| u.enc_unit_keys.iter().map(|k| hex(k)).collect())
            .unwrap_or_default(),
        unit_key_type: parsed.as_ref().map(|u| u.type_byte),
        mkb,
    }
}

/// Where a disc's MKB was filed in the store.
#[derive(Clone, Debug, Serialize)]
pub struct MkbDump {
    pub sha1: String,
    pub path: std::path::PathBuf,
    /// True when THIS run wrote it. Reported rather than guessed, for the same
    /// reason `Store::learn` reports whether it published: a run that announces
    /// a write it did not make is worse than one that says nothing.
    pub fresh: bool,
}
