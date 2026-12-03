//! Is the drive handing back this disc's content? The sampled unit, the
//! verdict, and the stream helpers the key tests share.

use ldb_udf::{Ad, SectorSource, UdfError, UdfVolume};
use serde::Serialize;

use crate::*;

/// Read the first 6144-byte Aligned Unit of a file, for a key test.
///
/// One unit is enough to tell a correct key from a wrong one and is a single
/// read; pulling a whole 30 GB stream to check a key would be absurd. Offset 0
/// is a unit boundary, so its first 16 bytes are the cleartext seed the content
/// layer needs.
pub fn first_aligned_unit<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    path: &str,
) -> Result<Vec<u8>, UdfError> {
    let entry = vol.resolve(path)?;
    vol.read_entry_data(&entry, 0, Some(ldb_aacs::ALIGNED_UNIT as u64))
}

/// How much reason there is to believe the drive handed back THIS disc.
///
/// # Why a comparison of two reads is not enough
///
/// The old test read one Aligned Unit twice and trusted the drive when the bytes
/// matched. It catches a real failure -- on the Pioneer BDR-UD04 with UHD ALIEN,
/// five reads of unit 0 of `/BDMV/STREAM/00002.m2ts` before the unlock gave
/// several distinct results -- but it has a **false negative that cost 25 GB**:
///
/// Session-040, same drive, same disc, LibreDrive off: three reads of the same
/// unit from three separate processes, interleaved with far-away reads to defeat
/// the drive's read-ahead buffer, came back BYTE-IDENTICAL. The encrypted body
/// was substituted *deterministically*. Reads agreed, the gate passed, and a rip
/// wrote 25 GB of ciphertext.
///
/// So agreement between reads is **necessary and not sufficient**, and this type
/// makes that impossible to forget: the weak verdict is a variant of its own
/// ([`ContentTrust::Unproved`]) rather than a `true` indistinguishable from the
/// strong one.
///
/// # The decisive test, when it is available
///
/// A key that decrypts a sampled unit to valid MPEG-2 TS proves the bytes are
/// the disc's, because nothing else decrypts under that key. That is the same
/// judgement [`ldb_aacs::validate_unit_key`] makes for `vuk`, applied to the
/// question "is this the disc?" instead of "is this the key?" -- and the two
/// questions have the same evidence, which is why one function answers both.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ContentTrust {
    /// A key decrypted a sampled unit. Decisive.
    Proved { path: String, sync: f64 },
    /// A key was tried against real bytes and failed. Either the drive is
    /// substituting content or the key is wrong -- and after an unlock has been
    /// ensured, substitution is by far the likelier of the two.
    KeyFails { path: String, sync: f64 },
    /// No key to try, and two reads of the same unit disagreed.
    ReadsDiffer {
        path: String,
        differing: usize,
        head_same: bool,
    },
    /// No key to try; two reads agreed. The weak pass -- a locked drive
    /// returning stable substituted bytes reaches exactly this verdict.
    Unproved { path: String },
    /// No `.m2ts`, or the read failed outright -- a different fault, reported by
    /// whoever does the real read.
    Untestable,
}

impl ContentTrust {
    /// May content read from this drive be relied on?
    ///
    /// `Unproved` answers **true**: everything checkable passed, and refusing
    /// every disc for which no key is in hand would refuse `--raw` dumps and
    /// every disc the ladder has not opened yet. The weakness is carried in
    /// [`Self::because`] instead of in the boolean.
    pub fn trusted(&self) -> bool {
        !matches!(
            self,
            ContentTrust::KeyFails { .. } | ContentTrust::ReadsDiffer { .. }
        )
    }

    /// Whether the verdict rests on a decryption rather than on a comparison.
    pub fn decisive(&self) -> bool {
        matches!(
            self,
            ContentTrust::Proved { .. } | ContentTrust::KeyFails { .. }
        )
    }

    /// One short line. The long form lives in `--verbose`, not here.
    pub fn because(&self) -> String {
        match self {
            ContentTrust::Proved { sync, .. } => {
                format!("a key decrypts it ({:.0}% TS sync)", sync * 100.0)
            }
            ContentTrust::KeyFails { sync, .. } => {
                format!("a key does NOT decrypt it ({:.0}% TS sync)", sync * 100.0)
            }
            ContentTrust::ReadsDiffer {
                differing,
                head_same,
                ..
            } => format!(
                "one unit read twice differs in {differing} B{}",
                if *head_same {
                    ", clear head intact"
                } else {
                    ""
                }
            ),
            ContentTrust::Unproved { .. } => "two reads agree; no key to prove it".into(),
            ContentTrust::Untestable => "no stream to test".into(),
        }
    }

    /// The file the verdict was measured on, when there was one.
    pub fn path(&self) -> Option<&str> {
        match self {
            ContentTrust::Proved { path, .. }
            | ContentTrust::KeyFails { path, .. }
            | ContentTrust::ReadsDiffer { path, .. }
            | ContentTrust::Unproved { path } => Some(path),
            ContentTrust::Untestable => None,
        }
    }
}

/// Judge whether the drive is handing back this disc's content.
///
/// `unit_key` is the decisive input when present; without one this falls back to
/// comparing two reads, which is weaker and says so. See [`ContentTrust`].
pub fn content_trust<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    keys: &crate::extract::Keys,
) -> ContentTrust {
    let Some(path) = sample_stream(vol) else {
        return ContentTrust::Untestable;
    };
    let Ok(a) = first_aligned_unit(vol, &path) else {
        return ContentTrust::Untestable;
    };
    if a.len() < ldb_aacs::ALIGNED_UNIT {
        return ContentTrust::Untestable;
    }
    // The decisive route: does a key we already hold open these very bytes?
    //
    // EVERY source, through the same resolver `extract` uses -- not just
    // `--unit-key`. The first version of this took `Option<&[u8]>` and was
    // handed `keys.unit_key`, which is the COMMAND-LINE key and is `None` on
    // every ordinary run; the stored record lives in `keys.stored`. So on the
    // common path -- a disc the keystore knows -- the decisive test silently
    // never ran and the check fell through to the weak read comparison, which
    // is the exact blindness this type was introduced to remove. Reported by
    // the user from a real run: `[read] unverified: two reads agree; no key to
    // prove it`, printed while the keystore was holding a proved key.
    if keys.decrypt && keys.has_any() {
        match resolve_unit_key(
            vol,
            keys.unit_key.as_deref(),
            keys.vuk.as_deref(),
            keys.stored.as_ref(),
            &keys.hkd,
            &a,
            &keys.bus_rdks,
        ) {
            Ok(Some(k)) => {
                // The same variant the resolver validated must be measured
                // here: on a BEE disc the raw unit stays noise even under a
                // correct key, and reporting that as a low sync ratio would
                // undo the proof the resolver just made.
                let sync = match k.bus_rdk {
                    Some(i) => {
                        let mut unit = a.clone();
                        if ldb_aacs::ake::decrypt_bus_unit(
                            keys.bus_rdks.get(i).expect("the key the resolver used"),
                            &mut unit,
                        ) {
                            ldb_aacs::validate_unit_key(&k.unit_key, &unit)
                                .map(|v| v.decrypted_sync_ratio)
                                .unwrap_or(0.0)
                        } else {
                            0.0
                        }
                    }
                    None => ldb_aacs::validate_unit_key(&k.unit_key, &a)
                        .map(|v| v.decrypted_sync_ratio)
                        .unwrap_or(1.0),
                };
                return ContentTrust::Proved { path, sync };
            }
            // Every candidate was tried against the disc's own bytes and none
            // worked. That is a fact about these bytes, not a missing key.
            Ok(None) => return ContentTrust::KeyFails { path, sync: 0.0 },
            // The resolver itself failed (a malformed key file, say). Not a
            // verdict about the drive, so fall through to the weak test.
            Err(_) => {}
        }
    }
    // The fallback: a second read of the same unit. Weak, and named as such.
    let Ok(b) = first_aligned_unit(vol, &path) else {
        return ContentTrust::Untestable;
    };
    if a == b {
        return ContentTrust::Unproved { path };
    }
    ContentTrust::ReadsDiffer {
        differing: a.iter().zip(&b).filter(|(x, y)| x != y).count(),
        head_same: a[..ldb_aacs::CLEAR_PREFIX] == b[..ldb_aacs::CLEAR_PREFIX],
        path,
    }
}

/// `n` consecutive Aligned Units from the start of a file.
///
/// One read of `n * 6144` bytes rather than `n` reads: offset 0 is a unit
/// boundary, so consecutive units are simply consecutive slices, and a single
/// read is one seek instead of `n` on an optical drive.
pub fn aligned_units<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    path: &str,
    n: usize,
) -> Result<Vec<Vec<u8>>, UdfError> {
    let want = (ldb_aacs::ALIGNED_UNIT * n) as u64;
    let entry = vol.resolve(path)?;
    let data = vol.read_entry_data(&entry, 0, Some(want))?;
    Ok(data
        .chunks_exact(ldb_aacs::ALIGNED_UNIT)
        .map(<[u8]>::to_vec)
        .collect())
}

/// The stream to test a key against: the first `.m2ts` that OPENS with an
/// encrypted Aligned Unit.
///
/// A disc may ship clear streams (a logo, a warning) beside its encrypted ones,
/// and a clear unit proves no key -- judged on one, a good key is thrown away.
/// Bounded, because each candidate costs a read; when none of the first
/// [`SAMPLE_STREAMS`] qualifies the first stream is returned and the caller's
/// test says it could not judge.
pub fn sample_stream<S: SectorSource>(vol: &mut UdfVolume<S>) -> Option<String> {
    let streams: Vec<String> = vol
        .walk(None, "", 32)
        .ok()?
        .into_iter()
        .map(|(p, _, _)| p)
        .filter(|p| p.to_uppercase().ends_with(".M2TS"))
        .take(SAMPLE_STREAMS)
        .collect();
    let encrypted = streams
        .iter()
        .find(|p| first_aligned_unit(vol, p).is_ok_and(|u| ldb_aacs::unit_is_encrypted(&u)));
    encrypted.or(streams.first()).cloned()
}

/// How many streams [`sample_stream`] will look at before settling for the first.
pub const SAMPLE_STREAMS: usize = 64;

/// Resolve a directory child to its File Entry.
///
/// Lives here rather than in `ldb-udf` only because it is the shape callers
/// outside the parser need; the ICB walk itself is the parser's.
pub trait EntryOf {
    fn entry_of(&mut self, child: &ldb_udf::DirEntry) -> Result<ldb_udf::FileEntry, UdfError>;
}

impl<S: SectorSource> EntryOf for UdfVolume<S> {
    fn entry_of(&mut self, child: &ldb_udf::DirEntry) -> Result<ldb_udf::FileEntry, UdfError> {
        self.entry_at_public(Ad::at(child.block, child.partition))
    }
}
