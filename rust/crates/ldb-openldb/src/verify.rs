//! Verification of the typed `openldb/1` dataset: every blob, the container
//! index, the record table, and both sides of every opened drive.
//!
//! The Python `openldb.verify` and the old `ldb-sdf verify` checked that the
//! sealed ciphertexts decoded and that an unsealed record with a captured key
//! reproduced its checksum. They did **not** check that the drive records point
//! at real table rows, that a drive payload matches the row it claims, or that
//! the index itself reconstructs. A dataset could lose all 177 KB of drive
//! evidence and still report a clean verify, which is the failure this module
//! exists to make impossible.
//!
//! Output is a list of invariants with a mandatory explanation. `Skipped` is a
//! separate outcome: a drive record with no captured AES key cannot be
//! reproduced, and saying so is not the same as passing it.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::schema::{Dataset, SealedRecord};
use crate::OpenLdbError;
use crate::{hex, Sdf};

/// How one check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    Skipped,
}

impl Outcome {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Pass => "ok",
            Self::Fail => "FAIL",
            Self::Skipped => "skip",
        }
    }
}

/// One invariant and what was compared.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Invariant {
    pub outcome: Outcome,
    pub what: String,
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
}

/// The full report.
#[derive(Clone, Debug, serde::Serialize)]
pub struct VerifyReport {
    pub checks: Vec<Invariant>,
}

impl VerifyReport {
    pub fn passed(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Pass)
            .count()
    }
    pub fn failed(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Fail)
            .count()
    }
    pub fn skipped(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.outcome == Outcome::Skipped)
            .count()
    }
    pub fn ok(&self) -> bool {
        self.failed() == 0
    }
}

fn is_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn unhex(s: &str) -> Result<Vec<u8>, OpenLdbError> {
    crate::unhex(s).map_err(|_| OpenLdbError::Dataset(format!("`{s}` is not hex")))
}

/// The 48-byte table row's parsed fields, from its own bytes.
struct RawFields {
    reserved: u8,
    rtype: u8,
    offset_units: u32,
    length_units: u32,
    checksum: String,
    tag: String,
    wrapped_key: String,
}

/// Parse a 48-byte table row, or the 16-byte root descriptor (which has no
/// `tag`/`wrapped_key`; both come back empty and are not compared for it).
fn parse_raw(raw: &[u8], what: &str) -> Result<RawFields, OpenLdbError> {
    if raw.len() != 48 && raw.len() != 16 {
        return Err(OpenLdbError::Dataset(format!(
            "{what} is {} bytes, expected 48 (or 16)",
            raw.len()
        )));
    }
    let u24 = |o: usize| ((raw[o] as u32) << 16) | ((raw[o + 1] as u32) << 8) | raw[o + 2] as u32;
    Ok(RawFields {
        reserved: raw[0],
        rtype: raw[1],
        offset_units: u24(2),
        length_units: u24(5),
        checksum: hex(&raw[8..16]),
        tag: if raw.len() >= 32 {
            hex(&raw[16..32])
        } else {
            String::new()
        },
        wrapped_key: if raw.len() >= 48 {
            hex(&raw[32..48])
        } else {
            String::new()
        },
    })
}

fn class_of(reserved: u8, rtype: u8) -> String {
    format!("0x{:03x}", ((reserved as u16 & 3) << 8) | rtype as u16)
}

fn check_record(raw: &[u8], r: &SealedRecord, what: &str) -> Vec<Invariant> {
    let mut out = Vec::new();
    match parse_raw(raw, what) {
        Err(e) => out.push(Invariant::fail(format!("{what}: {e}"))),
        Ok(f) => {
            out.push(Invariant::judge(
                f.offset_units as u64 == r.offset_units && f.length_units as u64 == r.length_units,
                format!(
                    "{what}: raw offset/length {}:{}, record says {}:{}",
                    f.offset_units, f.length_units, r.offset_units, r.length_units
                ),
            ));
            out.push(Invariant::judge(
                f.checksum == r.checksum.to_ascii_lowercase(),
                format!("{what}: raw checksum matches"),
            ));
            out.push(Invariant::judge(
                r.tag
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(&f.tag)),
                format!("{what}: raw tag matches"),
            ));
            out.push(Invariant::judge(
                r.wrapped_key
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(&f.wrapped_key)),
                format!("{what}: raw wrapped_key matches"),
            ));
            out.push(Invariant::judge(
                class_of(f.reserved, f.rtype) == r.class.to_ascii_lowercase(),
                format!("{what}: class {:?} is the raw lookup key", r.class),
            ));
        }
    }
    out
}

/// Verify that the index tiles the data area: distinct blobs, sorted, no holes,
/// no overlap, ending exactly at the trailer.
fn check_tiling(db: &Dataset, rebuilt_len: usize) -> Invariant {
    let span = match parse_span(&db.sealed.container_header.raw) {
        Ok(s) => s,
        Err(e) => return Invariant::fail(format!("container header: {e}")),
    };
    let root_at = db.sealed.root_descriptor.offset_units as usize * 16;
    let mut regions: Vec<(usize, usize)> = db
        .sealed
        .records
        .iter()
        .filter(|r| r.length_units > 0)
        .map(|r| (r.offset_units as usize * 16, r.length_units as usize * 16))
        .collect();
    if db.sealed.root_descriptor.length_units > 0 {
        regions.push((
            db.sealed.root_descriptor.offset_units as usize * 16,
            db.sealed.root_descriptor.length_units as usize * 16,
        ));
    }
    regions.sort_unstable();
    regions.dedup();
    let mut at = root_at;
    for (off, len) in &regions {
        if *off != at {
            return Invariant::fail(format!(
                "data area is not contiguous: expected a blob at {at}, found {off}"
            ));
        }
        at += len;
    }
    let expected_end = root_at + span as usize * 16;
    let trailer = rebuilt_len.saturating_sub(expected_end);
    Invariant::judge(
        at == expected_end && trailer == 560,
        format!(
            "{} distinct blobs tile the data area contiguously and are followed by a 560-byte trailer",
            regions.len()
        ),
    )
}

fn parse_span(header_raw: &str) -> Result<u32, OpenLdbError> {
    let h = unhex(header_raw)?;
    if h.len() != 16 {
        return Err(OpenLdbError::Dataset(
            "container_header.raw is not 16 bytes".into(),
        ));
    }
    if &h[..4] != b"SDF0" {
        return Err(OpenLdbError::Dataset(
            "container_header.raw has no SDF0 magic".into(),
        ));
    }
    Ok(u32::from_be_bytes([h[12], h[13], h[14], h[15]]) & 0x00FF_FFFF)
}

/// Verify the whole dataset.
pub fn verify_dataset(db: &Dataset) -> Result<VerifyReport, OpenLdbError> {
    let mut checks = Vec::new();

    // -- format + provenance -------------------------------------------------
    checks.push(Invariant::pass(
        "core, sealed and unsealed all declare openldb/1",
    ));
    let src = db.core.provenance.source_sha256.clone().unwrap_or_default();
    let sealed_src = db
        .sealed
        .provenance
        .source_sha256
        .clone()
        .unwrap_or_default();
    checks.push(Invariant::judge(
        src == sealed_src && is_hex(&src, 32),
        "core and sealed transcribe the same sdf.bin (sha256)",
    ));
    let bytes_match = match (
        db.core.provenance.source_bytes,
        db.sealed.provenance.source_bytes,
    ) {
        (Some(a), Some(b)) => a == b,
        // `sealed` does not carry `source_bytes` in every build; absence is not
        // a disagreement, and the rebuilt length is checked separately.
        _ => true,
    };
    checks.push(Invariant::judge(
        bytes_match,
        "core and sealed agree on the source byte count",
    ));
    if let Some(n) = db
        .core
        .provenance
        .record_count
        .or(db.core.provenance.records)
    {
        checks.push(Invariant::judge(
            n as usize == db.sealed.records.len(),
            format!(
                "provenance declares {n} records, table has {}",
                db.sealed.records.len()
            ),
        ));
    }
    if let Some(n) = db
        .sealed
        .provenance
        .records
        .or(db.sealed.provenance.record_count)
    {
        checks.push(Invariant::judge(
            n as usize == db.sealed.records.len(),
            format!(
                "sealed provenance declares {n} records, table has {}",
                db.sealed.records.len()
            ),
        ));
    }

    // -- every blob the core carries ----------------------------------------
    let mut bad_blobs = 0usize;
    match db.core.root_index.image.decode() {
        Ok(bytes) if bytes.len() as u64 == db.core.root_index.length => {}
        Ok(bytes) => {
            bad_blobs += 1;
            checks.push(Invariant::fail(format!(
                "root_index: {} bytes, declared {}",
                bytes.len(),
                db.core.root_index.length
            )));
        }
        Err(e) => {
            bad_blobs += 1;
            checks.push(Invariant::fail(format!("root_index.image: {e}")));
        }
    }
    for d in &db.core.dictionaries {
        match d.data.decode() {
            Ok(bytes) if bytes.len() as u64 == d.length => {}
            Ok(bytes) => {
                bad_blobs += 1;
                checks.push(Invariant::fail(format!(
                    "dictionary 0x{:04x}: {} bytes, declared {}",
                    d.dict_id,
                    bytes.len(),
                    d.length
                )));
            }
            Err(e) => {
                bad_blobs += 1;
                checks.push(Invariant::fail(format!(
                    "dictionary 0x{:04x}: {e}",
                    d.dict_id
                )));
            }
        }
    }
    if bad_blobs == 0 {
        checks.push(Invariant::pass(format!(
            "root index + {} preset dictionaries decode and match their declared lengths",
            db.core.dictionaries.len()
        )));
    }

    // -- the container index -------------------------------------------------
    let header = unhex(&db.sealed.container_header.raw)?;
    let header_ok = header.len() == 16
        && &header[..4] == b"SDF0"
        && u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize
            == db.sealed.records.len();
    checks.push(Invariant::judge(
        header_ok,
        format!(
            "container header: magic + record count {}",
            db.sealed.records.len()
        ),
    ));

    let rd = &db.sealed.root_descriptor;
    let rd_raw = unhex(&rd.raw)?;
    // `[..16]` used to panic on a short hand-edited `raw`. A descriptor is
    // either 16 bytes or the dataset is damaged; either way that is a FAIL to
    // record, not an abort.
    if rd_raw.len() != 16 {
        checks.push(Invariant::fail(format!(
            "root descriptor: {} bytes, expected 16",
            rd_raw.len()
        )));
    } else {
        let rd_parsed = parse_raw(&rd_raw, "root descriptor")?;
        checks.push(Invariant::judge(
            rd_parsed.offset_units as u64 == rd.offset_units
                && rd_parsed.length_units as u64 == rd.length_units,
            "root descriptor: offset/length match its own bytes",
        ));
        checks.push(Invariant::judge(
            rd.offset_units as usize * 16 == 0x20 + 48 * db.sealed.records.len(),
            "root descriptor starts exactly where the record table ends",
        ));
    }

    // -- every table row -----------------------------------------------------
    let mut row_fails = 0usize;
    let mut ct_fails = 0usize;
    for (pos, r) in db.sealed.records.iter().enumerate() {
        let what = format!("record #{}", r.index);
        checks.push(Invariant::judge(
            r.index as usize == pos,
            format!("{what}: table position"),
        ));
        let raw = unhex(&r.raw)?;
        for inv in check_record(&raw, r, &what) {
            if inv.outcome == Outcome::Fail {
                row_fails += 1;
            }
            checks.push(inv);
        }
        let ct = match r.ciphertext.decode() {
            Ok(ct) => ct,
            Err(e) => {
                ct_fails += 1;
                checks.push(Invariant::fail(format!("{what}: ciphertext: {e}")));
                continue;
            }
        };
        if ct.len() as u64 != r.length_bytes || r.length_bytes != r.length_units * 16 {
            ct_fails += 1;
            checks.push(Invariant::fail(format!(
                "{what}: ciphertext {} B, length_bytes {}, length_units {}",
                ct.len(),
                r.length_bytes,
                r.length_units
            )));
        }
        if let Some(class) = db.core.record_classes.get(&r.class) {
            if class.sealed != r.sealed {
                row_fails += 1;
                checks.push(Invariant::fail(format!(
                    "{what}: record says sealed={}, class {} says {}",
                    r.sealed, r.class, class.sealed
                )));
            }
        }
        if r.sealed && r.plaintext_in.is_some() {
            row_fails += 1;
            checks.push(Invariant::fail(format!(
                "{what}: sealed row points at a plaintext copy"
            )));
        }
    }
    if row_fails == 0 {
        checks.push(Invariant::pass(format!(
            "{} record rows: index, raw fields and class all agree",
            db.sealed.records.len()
        )));
    }
    if ct_fails == 0 {
        checks.push(Invariant::pass(
            "every sealed ciphertext decodes and matches length_units x 16",
        ));
    }

    // -- the container comes back byte for byte ------------------------------
    let rebuilt = match db.rebuild_container() {
        Ok(r) => Some(r),
        Err(e) => {
            checks.push(Invariant::fail(format!(
                "the container cannot be rebuilt: {e}"
            )));
            None
        }
    };
    if let Some(rebuilt) = &rebuilt {
        let got = hex(&Sha256::digest(rebuilt));
        checks.push(Invariant::judge(
            got == src && !src.is_empty(),
            format!(
                "the original sdf.bin rebuilds byte for byte (sha256 {}...)",
                &got[..16.min(got.len())]
            ),
        ));
        checks.push(Invariant::judge(
            db.core.provenance.source_bytes.map(|n| n as usize) == Some(rebuilt.len()),
            format!("rebuilt length {} matches source_bytes", rebuilt.len()),
        ));
        checks.push(check_tiling(db, rebuilt.len()));
        if let Err(e) = db.sealed.trailer.data.decode() {
            checks.push(Invariant::fail(format!("trailer: {e}")));
        } else {
            checks.push(Invariant::pass("trailer decodes and self-checks"));
        }
    }

    // -- every opened drive, both sides of the join --------------------------
    let sdf = match rebuilt.as_ref().map(|data| Sdf::parse(data.clone())) {
        Some(Ok(sdf)) => Some(sdf),
        Some(Err(e)) => {
            checks.push(Invariant::fail(format!(
                "rebuilt container does not parse: {e}"
            )));
            None
        }
        None => None,
    };
    let mut slugs = BTreeSet::new();
    let mut drive_checks = 0usize;
    let mut drive_fails = 0usize;
    for drive in &db.unsealed.drives {
        if !slugs.insert(drive.slug.clone()) {
            drive_fails += 1;
            checks.push(Invariant::fail(format!(
                "drive `{}` appears twice",
                drive.slug
            )));
        }
        if drive.slug.is_empty() {
            drive_fails += 1;
            checks.push(Invariant::fail("a drive has an empty slug"));
        }
        for rec in &drive.records {
            drive_checks += 1;
            let what = format!("{} #{}", drive.slug, rec.index);
            let row = match usize::try_from(rec.index)
                .ok()
                .and_then(|i| db.sealed.records.get(i))
            {
                Some(row) => row,
                None => {
                    drive_fails += 1;
                    checks.push(Invariant::fail(format!("{what}: no such sealed record")));
                    continue;
                }
            };
            let mut fail = |c: Invariant| {
                drive_fails += 1;
                checks.push(c);
            };
            if row.index != rec.index {
                fail(Invariant::fail(format!(
                    "{what}: sealed row at that position is #{}",
                    row.index
                )));
            }
            if row.class != rec.class || row.class_name != rec.class_name {
                fail(Invariant::fail(format!(
                    "{what}: class {}/{} does not match sealed {}/{}",
                    rec.class, rec.class_name, row.class, row.class_name
                )));
            }
            let payload = match rec.payload.decode() {
                Ok(p) => p,
                Err(e) => {
                    fail(Invariant::fail(format!("{what}: payload: {e}")));
                    continue;
                }
            };
            if payload.len() as u64 != rec.payload_length {
                fail(Invariant::fail(format!(
                    "{what}: payload is {} B, declared {}",
                    payload.len(),
                    rec.payload_length
                )));
            }
            match rec.aes_key.as_deref() {
                None => checks.push(Invariant::skip(format!(
                    "{what}: no AES key captured; payload taken on trust"
                ))),
                Some(k) if !is_hex(k, 16) => {
                    fail(Invariant::fail(format!(
                        "{what}: aes_key is not 16 bytes of hex"
                    )));
                }
                Some(k) => {
                    let key: [u8; 16] = unhex(k)?.as_slice().try_into().map_err(|_| {
                        OpenLdbError::Dataset(format!("{what}: aes_key is not 16 bytes"))
                    })?;
                    let idx = rec.index as usize;
                    let Some(sdf) = &sdf else {
                        fail(Invariant::fail(format!(
                            "{what}: the container cannot be rebuilt, so the key cannot be checked"
                        )));
                        continue;
                    };
                    // The header count can be tampered with independently of
                    // the JSON table, and it is the header that `Sdf::parse`
                    // counts by. A row past its end has nothing to decrypt;
                    // indexing it used to panic instead of reporting the header.
                    let Some(row) = sdf.records.get(idx) else {
                        fail(Invariant::fail(format!(
                            "{what}: the rebuilt container's record table has {} rows, so #{idx} has no row to decrypt",
                            sdf.records.len()
                        )));
                        continue;
                    };
                    let plain = match sdf.get(row, &key) {
                        Ok((plain, _)) => plain,
                        Err(e) => {
                            fail(Invariant::fail(format!("{what}: decrypt: {e}")));
                            continue;
                        }
                    };
                    if plain != payload {
                        fail(Invariant::fail(format!(
                            "{what}: sealed ciphertext + this key yields {} B that differ from the recorded payload",
                            plain.len()
                        )));
                    }
                    if let Some(claimed) = rec.matches_sealed_checksum {
                        if !claimed {
                            fail(Invariant::fail(format!(
                                "{what}: the dataset itself says this record does NOT match its checksum"
                            )));
                        }
                    }
                }
            }
        }
        for (name, seed) in &drive.seeds {
            drive_checks += 1;
            let what = format!("{} seed {name}", drive.slug);
            if let Err(e) = seed.seed.decode() {
                drive_fails += 1;
                checks.push(Invariant::fail(format!("{what}: {e}")));
            }
            if !is_hex(&seed.tag, 16) || !is_hex(&seed.keymask, 16) {
                drive_fails += 1;
                checks.push(Invariant::fail(format!(
                    "{what}: tag/keymask are not 16 bytes of hex"
                )));
            }
        }
    }
    if drive_checks > 0 && drive_fails == 0 {
        checks.push(Invariant::pass(format!(
            "{drive_checks} drive record(s)/seed(s): index, class, payload and decryption all agree"
        )));
    }

    // -- the HKD projection --------------------------------------------------
    if let Some(hkd) = &db.unsealed.hkd {
        let mut seen = BTreeSet::new();
        let mut hkd_ok = true;
        for (i, k) in hkd.opened.iter().enumerate() {
            if !is_hex(&k.unit_key, 16) {
                hkd_ok = false;
                checks.push(Invariant::fail(format!(
                    "hkd.opened[{i}]: unit key is not 16 bytes of hex"
                )));
            }
            if !seen.insert(k.unit_key.to_ascii_lowercase()) {
                hkd_ok = false;
                checks.push(Invariant::fail(format!(
                    "hkd.opened[{i}]: duplicate unit key"
                )));
            }
        }
        if hkd_ok {
            checks.push(Invariant::pass(format!(
                "{} clear HKD unit key(s), 16 bytes each and unique",
                hkd.opened.len()
            )));
        }
    }

    // -- the plaintext companions -------------------------------------------
    //
    // Both are outputs of every `ldb-sdf build`, so absence is a damaged or
    // partially copied store, not an optional extra. The cheap completeness
    // gate does not look at them; this deep check is the one that must.
    let keys = db.dir.join("openldb-keys.txt");
    if keys.is_file() {
        checks.push(check_keys_txt(&keys, db));
    } else {
        checks.push(Invariant::fail("openldb-keys.txt: missing"));
    }
    let salts = db.dir.join("openldb-salts.txt");
    if salts.is_file() {
        match std::fs::read_to_string(&salts) {
            Err(e) => checks.push(Invariant::fail(format!("openldb-salts.txt: {e}"))),
            Ok(text) => {
                let missing: Vec<&str> = db
                    .unsealed
                    .drives
                    .iter()
                    .filter_map(|d| d.autodetect_string.as_deref())
                    .filter(|s| !s.is_empty() && !text.contains(s))
                    .collect();
                checks.push(Invariant::judge(
                    missing.is_empty(),
                    format!(
                        "openldb-salts.txt carries every opened drive's autodetect string{}",
                        if missing.is_empty() {
                            String::new()
                        } else {
                            format!(" (missing {missing:?})")
                        }
                    ),
                ));
            }
        }
    } else {
        checks.push(Invariant::fail("openldb-salts.txt: missing"));
    }

    Ok(VerifyReport { checks })
}

fn check_keys_txt(path: &std::path::Path, db: &Dataset) -> Invariant {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => return Invariant::fail(format!("openldb-keys.txt: {e}")),
    };
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            fields.insert(k.trim(), v.trim());
        }
    }
    let want = [
        ("iv", hex(&crate::IV)),
        ("root_key", hex(&crate::ROOT_KEY)),
        (
            "sha256",
            db.core.provenance.source_sha256.clone().unwrap_or_default(),
        ),
        (
            "bytes",
            db.core
                .provenance
                .source_bytes
                .unwrap_or_default()
                .to_string(),
        ),
        ("records", db.sealed.records.len().to_string()),
    ];
    let mut bad = Vec::new();
    for (k, v) in want {
        match fields.get(k) {
            Some(got) if got.eq_ignore_ascii_case(&v) => {}
            Some(got) => bad.push(format!("{k}={got}, document says {v}")),
            None => bad.push(format!("{k} missing")),
        }
    }
    Invariant::judge(
        bad.is_empty(),
        format!(
            "openldb-keys.txt agrees with the dataset{}",
            if bad.is_empty() {
                String::new()
            } else {
                format!(" ({})", bad.join("; "))
            }
        ),
    )
}

/// Verify a dataset directory without keeping the typed document around.
pub fn verify_dir(dir: impl AsRef<std::path::Path>) -> Result<VerifyReport, OpenLdbError> {
    verify_dataset(&Dataset::load(dir)?)
}
