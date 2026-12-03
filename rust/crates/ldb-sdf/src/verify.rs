//! `ldb-sdf verify` -- the invariants of `OPENLDB.spec.md` section 4.
//!
//! Ported from `openldb.py:2360-2422` (`OpenLdb.verify`).
//!
//! # What each check is FOR
//!
//! The dataset's claim is that `sdf.bin` is no longer needed by anyone. These
//! are the checks that make that claim falsifiable rather than merely stated,
//! and they are ordered from cheapest to most load-bearing.

use ldb_openldb::{decode_blob, OpenLdb, OpenLdbError};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::blob::hex;

/// One invariant, and whether it held.
///
/// # Why the explanation is mandatory
///
/// A verification that prints `FAIL` without saying what was compared is a
/// report nobody can act on. Making the field non-optional means a new check
/// cannot be added without one.
pub struct Invariant {
    pub outcome: Outcome,
    pub what: String,
}

/// How one check ended. Three outcomes, because "could not run" is neither a
/// pass nor a failure and must not be countable as either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail,
    Skipped,
}

impl Invariant {
    fn pass(what: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Pass,
            what: what.into(),
        }
    }
    fn fail(what: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Fail,
            what: what.into(),
        }
    }
    fn skip(what: impl Into<String>) -> Self {
        Self {
            outcome: Outcome::Skipped,
            what: what.into(),
        }
    }
    fn judge(ok: bool, what: impl Into<String>) -> Self {
        if ok {
            Self::pass(what)
        } else {
            Self::fail(what)
        }
    }
    /// Not a failure: passed, or could not run.
    pub fn ok(&self) -> bool {
        self.outcome != Outcome::Fail
    }
    pub fn skipped(&self) -> bool {
        self.outcome == Outcome::Skipped
    }
    pub fn tag(&self) -> &'static str {
        match self.outcome {
            Outcome::Skipped => "skip",
            Outcome::Pass => "ok  ",
            Outcome::Fail => "FAIL",
        }
    }
}

pub struct VerifyReport {
    pub checks: Vec<Invariant>,
}

impl VerifyReport {
    pub fn failed(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Fail)
            .count()
    }
    pub fn passed(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Pass)
            .count()
    }
    pub fn skipped(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Skipped)
            .count()
    }
}

pub fn verify_dataset(db: &OpenLdb) -> Result<VerifyReport, OpenLdbError> {
    let mut checks = Vec::new();

    // 1. every blob decodes AND self-checks (length + sha1).
    let records = db.sealed_records()?;
    let mut bad_len = 0usize;
    for rec in records {
        match decode_blob(&rec["ciphertext"]) {
            Ok(ct) => {
                let want = rec["length_bytes"].as_u64().unwrap_or_default() as usize;
                if ct.len() != want {
                    bad_len += 1;
                    checks.push(Invariant::fail(format!(
                        "record {}: ciphertext is {} B, the table says {want}",
                        rec["index"],
                        ct.len()
                    )));
                }
            }
            Err(e) => {
                bad_len += 1;
                checks.push(Invariant::fail(format!("record {}: {e}", rec["index"])));
            }
        }
    }
    if bad_len == 0 {
        checks.push(Invariant::pass(format!(
            "{} sealed ciphertexts decode and self-check",
            records.len()
        )));
    }

    decode_blob(&db.core["root_index"]["image"])?;
    let dicts = db.core["dictionaries"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    if let Some(ds) = db.core["dictionaries"].as_array() {
        for d in ds {
            decode_blob(&d["data"])?;
        }
    }
    checks.push(Invariant::pass(format!(
        "root index + {dicts} preset dictionaries decode"
    )));

    // 2. core and sealed describe the SAME container.
    let a = db.core["provenance"]["source_sha256"]
        .as_str()
        .unwrap_or("");
    let b = db.sealed()?["provenance"]["source_sha256"]
        .as_str()
        .unwrap_or("");
    checks.push(Invariant::judge(
        a == b && !a.is_empty(),
        "core and sealed transcribe the same sdf.bin",
    ));

    // 3. nothing was lost: the container comes back BYTE FOR BYTE.
    let rebuilt = db.rebuild_container()?;
    let got = hex(&Sha256::digest(&rebuilt));
    checks.push(Invariant::judge(
        got == a,
        format!(
            "the original sdf.bin rebuilds byte for byte (sha256 {}...)",
            &got[..16]
        ),
    ));

    // 4. THE load-bearing check: every unsealed record is reproducible from the
    //    sealed ciphertext ALONE. Without this the drives file is a set of
    //    assertions about the sealed file rather than a consequence of it.
    let iv_hex = db.core["container"]["iv"].as_str().unwrap_or("");
    let iv = to_array(&ldb_openldb::unhex(iv_hex)?)
        .ok_or_else(|| OpenLdbError::Dataset("container.iv is not 16 bytes".into()))?;
    for drive in db.drive_entries()? {
        let slug = drive["slug"].as_str().unwrap_or("?");
        let Some(recs) = drive["records"].as_array() else {
            continue;
        };
        for rec in recs {
            let index = rec["index"].as_i64().unwrap_or(-1);
            let Some(key_hex) = rec.get("aes_key").and_then(|v| v.as_str()) else {
                checks.push(Invariant::skip(format!(
                    "{slug} #{index}: no key captured, plaintext taken on trust"
                )));
                continue;
            };
            let key = to_array(&ldb_openldb::unhex(key_hex)?).ok_or_else(|| {
                OpenLdbError::Dataset(format!("{slug} #{index}: aes_key is not 16 bytes"))
            })?;
            let ct = db.ciphertext(index)?;
            let pt = ldb_openldb::aes_cbc_decrypt(&key, &iv, &ct)?;
            let want = db.sealed_record(index)?["checksum"].as_str().unwrap_or("");
            let good = hex(&Sha1::digest(&pt))[..16] == *want;
            checks.push(Invariant::judge(
                good,
                format!("{slug} #{index}: sealed ciphertext + this key -> the sealed checksum"),
            ));
        }
    }

    Ok(VerifyReport { checks })
}

fn to_array(v: &[u8]) -> Option<[u8; 16]> {
    if v.len() != 16 {
        return None;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(v);
    Some(out)
}
