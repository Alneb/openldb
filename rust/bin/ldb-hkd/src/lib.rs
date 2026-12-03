//! `ldb-hkd` -- statically decode and decrypt MakeMKV's HKD key cache.
//!
//! All behaviour lives in the `ldb-hkd` crate; this binary only parses arguments
//! and formats output (the workspace's layout rule).

use std::collections::HashSet;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ldb_hkd::{HkdType, Store};
use ldb_keystore::{HkdKey, HkdKeyKind, HkdSource};

#[derive(Parser)]
#[command(
    name = "ldb-hkd",
    about = "Static decryptor for MakeMKV's HKD key cache"
)]
pub struct Cli {
    /// The store: MakeMKV's `_private_data.tar` ...
    ///
    /// Default: $MAKEMKV_HOME/_private_data.tar, else ~/.MakeMKV/... . Resolved
    /// by `ldb_openldb::makemkv_private_data` rather than written as a literal
    /// `"~/..."` string with a private tilde-expander next to it -- MakeMKV's
    /// directory is now named in ONE place, shared with `ldb-sdf`, which finds
    /// the container in the same install at `~/.MakeMKV/fw/sdf.bin`.
    #[arg(long, global = true, value_name = "FILE")]
    pub tar: Option<PathBuf>,
    /// ... or a directory of already-extracted `hkd_*.bin` members.
    #[arg(long, global = true)]
    pub dir: Option<PathBuf>,
    /// Where the key store lives, so the harvest below writes to the same place
    /// the rest of the tool reads from. Not declared as a flag: `openldb`
    /// already has one global `--store`, and two spellings of one path is
    /// exactly the drift this crate's `main` was collapsed to avoid.
    #[clap(skip)]
    pub store: Option<PathBuf>,
    /// Machine mode: answers move to stderr and one JSON result line goes to stdout.
    #[arg(skip)]
    pub json: bool,
    /// Run the warm-core engine decode of the sealed records as part of the
    /// harvest -- MakeMKV's own on-disk key-engine blob, NOT the lookup-table
    /// emulation (that one ships its output as a file, see `--decoded`).
    /// Later runs skip already-decoded records via the keystore. Off by
    /// default: a casual `summary` must not pay it. `store build` passes true.
    #[arg(long, global = true)]
    pub engine: bool,
    /// File the keys a lookup-table decode of the sealed records produced --
    /// the whitebox engine's JSONL (one object per record: `sel`, `payload`,
    /// `type`, and the recovered `dec`/`unmask`). The decode itself is the
    /// expensive part and runs out-of-band (whitebox/hkd_decode_mass.py);
    /// this only files what it yielded, into the same dedup as `--engine`.
    /// Default: `openldb-hkd-decoded.jsonl` in the store root, when present.
    #[arg(long, global = true, value_name = "FILE")]
    pub decoded: Option<PathBuf>,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Print record counts per type (the framing baseline).
    Summary,
    /// List the clear CPS unit keys; with --keydb, flag the novel ones.
    ///
    /// Default output is safe to log: the key count on stderr and one
    /// SHA-256-derived fingerprint per key on stdout. `--reveal` prints the
    /// 32-hex key itself, which is key material.
    Keys {
        /// A `keydb.cfg` to check each key against; keys absent from it are novel.
        /// Default: the one beside the store (`--store`, else $LDB_HOME or
        /// ~/.config/openldb). A named file that does not exist is an error.
        #[arg(long)]
        keydb: Option<PathBuf>,
        /// Print only the novel keys (requires --keydb).
        #[arg(long)]
        novel_only: bool,
        /// Print each key's 32 hex characters instead of its fingerprint.
        /// This writes key material to stdout: use it only for a destination
        /// you are willing to log.
        #[arg(long)]
        reveal: bool,
    },
    /// Emit the openldb-shaped view of MakeMKV's key cache.
    ///
    /// ```text
    /// openldb-hkd.json          the cache, whole: sealed records and the clear
    ///                           keys recovered from them. Mode 0600.
    /// openldb-hkd-unlocks.txt   plain text: which disc opens which record.
    /// ```
    Json {
        #[arg(long)]
        keydb: Option<PathBuf>,
        /// The DIRECTORY the two files go in. Default: the store folder,
        /// which is where every other command reads them from.
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
    /// Join a ladder-derived plaintext into the protected records a disc's
    /// selector addresses -- the pairing check, and with --vuk both sides of it.
    Pair {
        #[arg(long)]
        selector: String,
        /// The disc's VUK (32 hex chars), from the AACS ladder or keydb.cfg.
        /// Optional: without it the command is a match count; with it, each
        /// matched record prints its encrypted AND decrypted side.
        #[arg(long)]
        vuk: Option<String>,
    },
    /// Compute a disc's selector from its /AACS/Unit_Key_RO.inf and find its
    /// cached VUK record in the store -- fully offline record lookup (session-030).
    Selector {
        /// Path to the disc's /AACS/Unit_Key_RO.inf.
        #[arg(long)]
        inf: PathBuf,
    },
}

fn load(cli: &Cli) -> Result<Store, String> {
    let r = match &cli.dir {
        Some(d) => Store::from_dir(d),
        None => match cli.tar.clone().or_else(ldb_openldb::makemkv_private_data) {
            Some(t) => Store::from_tar(t),
            None => return Err("$HOME is unset -- pass --tar or --dir explicitly".into()),
        },
    };
    r.map_err(|e| e.to_string())
}

/// Report a failure the way every other `openldb` command does, and give the
/// shared exit code -- never `process::exit` from code the front door runs,
/// which would end `openldb store build` halfway through its sources.
fn failed(msg: impl std::fmt::Display) -> std::process::ExitCode {
    eprintln!("[fail]   ldb-hkd: {msg}");
    std::process::ExitCode::from(3)
}

/// `--keydb`, else the catalogue beside the store -- but only if it is
/// actually there. `None` still means "do not run the novelty check", so a
/// machine with no catalogue behaves exactly as before instead of erroring.
///
/// An EXPLICIT `--keydb` is different: a path the user named must exist. A
/// typo used to become an empty catalogue, and every key was then reported
/// NOVEL with no sign that the file was never read.
fn keydb_or_store(
    store: Option<&std::path::Path>,
    explicit: Option<&PathBuf>,
) -> Result<Option<PathBuf>, String> {
    if let Some(path) = explicit {
        if !path.is_file() {
            return Err(format!("--keydb {} does not exist", path.display()));
        }
        return Ok(Some(path.clone()));
    }
    Ok(ldb_openldb::keydb_path(store).filter(|p| p.is_file()))
}

/// Every 16-byte unit key that appears anywhere in a keydb.cfg. Matches
/// hkd_json's novelty test (whole-file substring) by scanning the lowercased
/// text for each candidate; we return the set of candidates found so the caller
/// flags the rest as novel.
fn keydb_contains(
    keydb: &std::path::Path,
    candidates: &[[u8; 16]],
) -> Result<HashSet<[u8; 16]>, String> {
    let text = std::fs::read_to_string(keydb)
        .map_err(|e| format!("read keydb {}: {e}", keydb.display()))?
        .to_lowercase();
    // One pass: split into maximal hex runs. A 32-char run is an exact key
    // token; longer runs (MKB hashes etc.) are kept whole so a key that only
    // appears as their substring is still matched -- preserving the whole-file
    // substring semantics of the reference tool, but at O(text) not O(text*keys).
    let mut exact: HashSet<[u8; 16]> = HashSet::new();
    let mut long_runs: Vec<String> = Vec::new();
    for run in text.split(|c: char| !c.is_ascii_hexdigit()) {
        if run.len() == 32 {
            if let Some(k) = parse16(run) {
                exact.insert(k);
            }
        } else if run.len() > 32 {
            long_runs.push(run.to_string());
        }
    }
    let mut found = HashSet::new();
    for k in candidates {
        if exact.contains(k) {
            found.insert(*k);
            continue;
        }
        let h = hex(k);
        if long_runs.iter().any(|r| r.contains(&h)) {
            found.insert(*k);
        }
    }
    Ok(found)
}

fn parse16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

use ldb_hex::encode as hex;

/// A log-safe identifier for a key: SHA-256 truncated to 8 bytes (16 hex
/// chars). Stable, collision-resistant enough for human comparison, and not
/// the key. Never print a 32-hex key unless `--reveal` asked for it.
fn fingerprint(key: &[u8; 16]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(key)[..8])
}

/// `ldb-hkd`'s typed record type -> the store's typed kind. Kept in this
/// binary because it is the seam between two crates that deliberately do not
/// depend on each other: the decoder names what it read, the store names what
/// it keeps.
fn store_kind(t: HkdType) -> HkdKeyKind {
    match t {
        HkdType::Vuk => HkdKeyKind::Vuk,
        HkdType::MediaKey => HkdKeyKind::MediaKey,
        HkdType::SingleUnit => HkdKeyKind::SingleUnit,
        HkdType::Aacs2Indexed => HkdKeyKind::Aacs2Indexed,
        HkdType::Container => HkdKeyKind::Container,
        HkdType::Blob32 => HkdKeyKind::Blob32,
        HkdType::VukAltSlot => HkdKeyKind::VukAltSlot,
        HkdType::Blob544 => HkdKeyKind::Blob544,
        HkdType::VukAlias => HkdKeyKind::VukAlias,
        HkdType::Unknown(b) => HkdKeyKind::Other(format!("unknown:0x{b:02x}")),
    }
}

/// The whole binary, callable as a library so `openldb` can nest it.
pub fn main_impl() -> std::process::ExitCode {
    main_with(Cli::parse())
}

/// Run an ALREADY-PARSED command line, so `openldb store hkd …` is the same
/// code path as `ldb-hkd …` rather than a second copy of it.
pub fn main_with(cli: Cli) -> std::process::ExitCode {
    let store = match load(&cli) {
        Ok(s) => s,
        Err(e) => return failed(e),
    };
    harvest(
        &store,
        cli.store.as_deref(),
        cli.engine,
        cli.decoded.as_deref(),
    );

    // Human answers go to stdout, unless a program is reading stdout for JSON.
    let json = cli.json;
    macro_rules! say {
        ($($t:tt)*) => {
            if json { eprintln!($($t)*) } else { println!($($t)*) }
        };
    }
    // Each arm builds its own JSON document while it has the parsed data in
    // hand. This used to be a second `match` after the human output, which
    // re-walked the enum and recomputed what the arm already had --
    // `clear_unit_keys` ran three times on one `keys` invocation.
    // A member whose framing is broken loses its records; that must be both
    // reported and a non-zero exit, or `summary` calls a truncated cache
    // "decoded". The count is the same one hkd_json.py prints as block errors.
    let mut framing_errors = 0usize;
    let result: Option<serde_json::Value> = match &cli.cmd {
        Cmd::Summary => {
            let counts = store.type_counts();
            let errors: Vec<(&str, &str)> = store
                .members
                .iter()
                .filter_map(|m| m.error.as_deref().map(|e| (m.name.as_str(), e)))
                .collect();
            framing_errors = errors.len();
            let (mut tot, mut totp) = (0, 0);
            say!("members decoded : {}", store.members.len());
            say!("members skipped : {}", store.skipped.len());
            say!("framing errors  : {}", errors.len());
            for (name, why) in &errors {
                say!("  {name}: {why}");
            }
            say!("\n  type                      records   protected");
            for (t, (n, p)) in &counts {
                say!(
                    "  0x{:02x} ({:<16}) {:8}   {:8}",
                    t,
                    HkdType::from_u8(*t).kind(),
                    n,
                    p
                );
                tot += n;
                totp += p;
            }
            say!("  {:<24} {:8}   {:8}", "TOTAL", tot, totp);
            Some(serde_json::json!({
                "schema": "ldb-hkd/summary/1",
                "members": store.members.len(),
                "skipped": store.skipped.len(),
                "errors": {
                    "count": errors.len(),
                    "members": errors.iter().map(|(name, why)| serde_json::json!({
                        "member": name, "error": why,
                    })).collect::<Vec<_>>(),
                },
                "types": counts.iter().map(|(t, (n, p))| serde_json::json!({
                    "type": format!("0x{t:02x}"), "kind": HkdType::from_u8(*t).kind(),
                    "records": n, "protected": p,
                })).collect::<Vec<_>>(),
            }))
        }
        Cmd::Keys {
            keydb,
            novel_only,
            reveal,
        } => {
            let keydb = match keydb_or_store(cli.store.as_deref(), keydb.as_ref()) {
                Ok(k) => k,
                Err(e) => return failed(e),
            };
            if *novel_only && keydb.is_none() {
                return failed(
                    "--novel-only needs a keydb.cfg to compare against; pass --keydb FILE or \
                     place keydb.cfg beside the store (the silence this replaces printed zero \
                     lines and exited 0)",
                );
            }
            let keys = store.clear_unit_keys();
            let known = match keydb.as_ref().map(|k| keydb_contains(k, &keys)).transpose() {
                Ok(k) => k.unwrap_or_default(),
                Err(e) => return failed(e),
            };
            // One filtered vector for BOTH outputs: the JSON document used to
            // be built from the unfiltered list, so `--novel-only --json`
            // returned every key while stderr showed the filtered count.
            let shown: Vec<(&[u8; 16], bool)> = keys
                .iter()
                .filter_map(|k| {
                    let is_novel = keydb.is_some() && !known.contains(k);
                    (!*novel_only || is_novel).then_some((k, is_novel))
                })
                .collect();
            let mut total_novel = 0;
            let mut shown_novel = 0;
            for k in &keys {
                if keydb.is_some() && !known.contains(k) {
                    total_novel += 1;
                }
            }
            for (k, is_novel) in &shown {
                if *is_novel {
                    shown_novel += 1;
                }
                // Default output is a FINGERPRINT: a command whose result is
                // routinely redirected into a log must not carry key bytes.
                let body = if *reveal { hex(*k) } else { fingerprint(k) };
                let tag = if keydb.is_none() {
                    ""
                } else if *is_novel {
                    "  NOVEL"
                } else {
                    ""
                };
                say!("{body}{tag}");
            }
            if keydb.is_some() {
                eprintln!(
                    "{} clear unit keys, {} novel (absent from keydb); {} shown{}",
                    keys.len(),
                    total_novel,
                    shown.len(),
                    if *reveal { ", keys revealed" } else { "" }
                );
            } else {
                eprintln!("{} clear unit keys", keys.len());
            }
            Some(serde_json::json!({
                "schema": "ldb-hkd/keys/2",
                "revealed": reveal,
                "count": shown.len(),
                "novel": shown_novel,
                "keys": shown.iter().map(|(k, is_novel)| {
                    let mut doc = serde_json::json!({
                        "fingerprint": fingerprint(k),
                        "novel": is_novel,
                    });
                    if *reveal {
                        doc["unit_key"] = serde_json::json!(hex(*k));
                    }
                    doc
                }).collect::<Vec<_>>(),
            }))
        }
        Cmd::Json { keydb, out } => {
            let keydb = match keydb_or_store(cli.store.as_deref(), keydb.as_ref()) {
                Ok(k) => k,
                Err(e) => return failed(e),
            };
            // Novelty must classify the UNION's membership: a key that only
            // the durable store holds is still "known" when keydb.cfg lists
            // it, so it has to be a candidate when the catalogue is scanned.
            let stored = store_clear_keys(cli.store.as_deref());
            let mut candidates = store.clear_unit_keys();
            candidates.extend(stored.iter().copied());
            candidates.sort_unstable();
            candidates.dedup();
            let known = match keydb
                .as_ref()
                .map(|k| keydb_contains(k, &candidates))
                .transpose()
            {
                Ok(k) => k.unwrap_or_default(),
                Err(e) => return failed(e),
            };
            let view = store.to_openldb(&known);
            let n_novel = view.opened.iter().filter(|k| k.novel).count();
            let dir = match out
                .clone()
                .or_else(|| ldb_keystore::locate(cli.store.as_deref()).ok())
            {
                Some(d) => d,
                None => return failed("nowhere to write -- pass --out DIR"),
            };
            if let Err(e) = std::fs::create_dir_all(&dir) {
                return failed(format!("{}: {e}", dir.display()));
            }
            // One file, mode 0600: it is a key cache, sealed half included.
            if let Err(e) = write_json(&dir.join(HKD_FILE), &view) {
                return failed(e);
            }
            eprintln!(
                "[hkd]    {HKD_FILE}  {} sealed, {} opened ({n_novel} novel)",
                view.sealed.len(),
                view.opened.len()
            );
            write_unlocks(&store, &dir, cli.store.as_deref());
            merge_into_unsealed(&view, &dir, &known, &stored);
            Some(serde_json::json!({
                "schema": "ldb-hkd/json/1",
                "file": dir.join(HKD_FILE).display().to_string(),
                "sealed": view.sealed.len(),
                "opened": view.opened.len(),
                "novel": n_novel,
            }))
        }
        Cmd::Pair { selector, vuk } => {
            let Ok(sel) = u32::from_str_radix(selector.trim_start_matches("0x"), 16) else {
                eprintln!("[usage]  --selector {selector:?} is not hex (e.g. 0af3c1)");
                return std::process::ExitCode::from(2);
            };
            let plaintext = match vuk.as_deref() {
                None => [0u8; 16],
                Some(hex) => match parse16(hex) {
                    Some(k) => k,
                    None => {
                        eprintln!("[usage]  --vuk must be 32 hex chars, got {hex:?}");
                        return std::process::ExitCode::from(2);
                    }
                },
            };
            let pairs = store.pair_protected(sel, &plaintext);
            say!(
                "{} protected record(s) match selector {sel:06x}",
                pairs.len()
            );
            // The pt side is printed only when a real plaintext was supplied:
            // a zero placeholder printed as if it paired would be exactly the
            // "count wearing a pairing's name" the API refuses to be.
            let joined = vuk.is_some();
            for p in &pairs {
                if joined {
                    say!(
                        "  {} {} selector {:06x}  ct {}  pt {}",
                        p.member,
                        p.kind,
                        p.selector,
                        hex(&p.ciphertext),
                        hex(&p.plaintext)
                    );
                } else {
                    say!(
                        "  {} {} selector {:06x}  ct {}",
                        p.member,
                        p.kind,
                        p.selector,
                        hex(&p.ciphertext)
                    );
                }
            }
            Some(serde_json::json!({
                "schema": "ldb-hkd/pair/1", "selector": selector,
            }))
        }
        Cmd::Selector { inf } => {
            let raw = match std::fs::read(inf) {
                Ok(r) => r,
                Err(e) => return failed(format!("read {}: {e}", inf.display())),
            };
            let Some(uk) = ldb_hkd::UnitKeyRo::parse(&raw) else {
                return failed(format!(
                    "{} is not a parseable Unit_Key_RO.inf",
                    inf.display()
                ));
            };
            let sel = uk.selector();
            say!("type       : 0x{:02x}", uk.type_byte);
            say!("cps_units  : {}", uk.enc_unit_keys.len());
            for (i, k) in uk.enc_unit_keys.iter().enumerate() {
                say!("  encUK[{i}] : {}", hex(k));
            }
            say!("selector   : {sel:06x}");
            let found = store.find_by_selector(sel);
            match &found {
                Some((m, _, r)) => {
                    say!(
                        "record     : {} (selector {:06x}, protected={}) payload={}",
                        m.name,
                        r.header.selector,
                        r.header.protected,
                        hex(&r.payload)
                    );
                }
                None => say!("record     : (none in store for selector {sel:06x})"),
            }
            // The record the selector addresses, stated the way the JSON
            // reader needs it -- not a debug dump of the command line.
            let record = found.as_ref().map(|(m, _, r)| {
                serde_json::json!({
                    "member": m.name,
                    "selector": format!("{:06x}", r.header.selector),
                    "protected": r.header.protected,
                    "payload": hex(&r.payload),
                })
            });
            Some(serde_json::json!({
                "schema": "ldb-hkd/selector/1",
                "file": inf.display().to_string(),
                "type": format!("0x{:02x}", uk.type_byte),
                "cps_units": uk.enc_unit_keys.len(),
                "selector": format!("{sel:06x}"),
                "record": record,
            }))
        }
    };
    // Machine mode only: the JSON result line is stdout's answer when --json
    // is set. In human mode stdout belongs to the report lines (the server
    // waiter matches them verbatim); the envelope would be noise there.
    if let Some(doc) = result {
        if json {
            ldb_cli::emit_result(doc);
        }
    }
    if framing_errors > 0 {
        // The summary has been printed; the exit status is the part a script
        // reads. A broken frame is a failed decode even when other members
        // decoded fine.
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::SUCCESS
}

/// The sealed records the static decoder cannot open, run through MakeMKV's own
/// key engine -- but ONLY when a warm core is present on this machine. This is
/// an optional capability on purpose: the store stays fully readable without
/// the blob, and every value the engine yields enters the same dedup as the
/// statically harvested ones.
///
/// # What it yields, precisely
///
/// `decode_record` returns the engine's internal `W` (its per-process encoded
/// VUK), and `lane_unmask` only undoes the fixed lane mask. The per-process
/// encoding cancels only when the CPS-unit-key step runs in the SAME warmed
/// machine with the disc's encrypted unit key, and this pass has no disc. So
/// the value is filed as [`HkdSource::EngineEncoded`]: evidence tied to the
/// record address, never offered as a key. Calling it a "clear key" was the
/// schema-3 defect this replaced.
fn engine_keys(store: &ldb_hkd::Store, done: &std::collections::BTreeSet<String>) -> Vec<HkdKey> {
    let Some(dir) = ldb_unwrap::default_core_dir() else {
        return Vec::new();
    };
    let mut uw = match ldb_unwrap::Unwrapper::open_dir(&dir) {
        Ok(uw) => uw,
        Err(e) => {
            eprintln!(
                "[hkd]    warm core present but unusable ({e}) -- sealed records stay sealed"
            );
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (sel, ty, ct) in store.protected_records() {
        let kind = store_kind(ty);
        if !kind.is_key() {
            continue;
        }
        let ct_hex = hex(&ct);
        if ct.len() != 16 || done.contains(&ct_hex) {
            continue;
        }
        let Ok(rec) = <[u8; 16]>::try_from(ct.as_slice()) else {
            continue;
        };
        // One transform chain consumes the engine's arena state: reset between
        // records or every decode after the first yields garbage.
        uw.reset();
        // A refused record stays sealed; the loop keeps walking.
        if let Ok(w) = uw.decode_record(&rec) {
            out.push(HkdKey::decoded(
                hex(&ldb_hkd::lane_unmask(&w)),
                kind,
                HkdSource::EngineEncoded,
                sel,
                ct_hex,
                String::new(),
            ));
        }
    }
    if !out.is_empty() {
        eprintln!(
            "[hkd]    warm core: {} sealed record(s) decoded to engine-internal values (not keys)",
            out.len()
        );
    }
    out
}

/// One row of the lookup-table decode (`whitebox/hkd_decode_mass.py`'s JSONL).
///
/// Typed rather than a `serde_json::Value` map, so the fields this pass reads
/// are named once. `dec`/`unmask` are optional because a gated row carries
/// `gate` instead; a row missing `sel` or `payload` is skipped, and a line that
/// is not this shape at all is counted as malformed.
#[derive(serde::Deserialize)]
struct DecodedRow {
    sel: Option<u64>,
    #[serde(rename = "type")]
    htype: Option<u64>,
    payload: Option<String>,
    dec: Option<String>,
    unmask: Option<String>,
}

/// Keys from the lookup-table decode of the sealed records (`--decoded`).
///
/// The whitebox engine decodes MakeMKV's protected records offline -- the same
/// absorb/mid/squeeze recipe the warm core runs, replayed under Unicorn -- and
/// writes one JSON object per record. The recovered value is the engine's
/// encoded `W` (`unmask` = `lane_unmask(W)`), so it is filed as
/// [`HkdSource::LookupEncoded`], addressed by `(selector, ciphertext)`, and is
/// never presented as a key. A gated row carries `gate` instead of `dec` and
/// stays sealed.
fn lookup_table_keys(
    path: &std::path::Path,
    done: &mut std::collections::BTreeSet<String>,
) -> Vec<HkdKey> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[hkd]    lookup table unreadable ({}): {e}", path.display());
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    let mut bad_rows = 0usize;
    for (line_no, line) in text.lines().enumerate() {
        let Ok(row) = serde_json::from_str::<DecodedRow>(line) else {
            bad_rows += 1;
            continue;
        };
        let (Some(dec), Some(sel), Some(ct)) = (row.dec, row.sel, row.payload) else {
            continue; // a gated row has no `dec`; nothing to file.
        };
        if !done.insert(ct.clone()) {
            continue;
        }
        let kind = store_kind(HkdType::from_u8(row.htype.unwrap_or(0xff) as u8));
        if !kind.is_key() {
            continue;
        }
        let key = match row.unmask {
            Some(u) => u,
            None => match ldb_hex::decode(&dec) {
                // `dec` present without `unmask`: an older decode run that
                // predated the unmask column -- unmask here, same as the engine
                // path files.
                Ok(d) if d.len() == 16 => {
                    let a: [u8; 16] = d.as_slice().try_into().unwrap_or([0; 16]);
                    hex(&ldb_hkd::lane_unmask(&a))
                }
                _ => {
                    eprintln!(
                        "[hkd]    lookup table line {}: `dec` is not 16 bytes",
                        line_no + 1
                    );
                    continue;
                }
            },
        };
        out.push(HkdKey::decoded(
            key,
            kind,
            HkdSource::LookupEncoded,
            sel as u32,
            ct,
            String::new(),
        ));
    }
    if bad_rows > 0 {
        eprintln!("[hkd]    lookup table: {bad_rows} malformed line(s) skipped");
    }
    if !out.is_empty() {
        eprintln!(
            "[hkd]    lookup table: {} sealed record(s) decoded to engine-internal values from {}",
            out.len(),
            path.display()
        );
    }
    out
}

/// Report (and complete) a store that was converted on open.
///
/// Split out from [`harvest`] so the conversion is TESTABLE as a fact -- the
/// lines are what the user sees, and "the store was rewritten" without a line
/// saying so is the failure this exists to prevent.
fn migration_report(ks: &mut ldb_keystore::Store) -> Vec<String> {
    let Some(from) = ks.migrated_from.clone() else {
        return Vec::new();
    };
    let mut out = vec![format!(
        "detected schema {from}; converting to {} automatically",
        ldb_keystore::SCHEMA
    )];
    out.extend(ks.migration_notes.iter().cloned());
    match ks.finish_migration() {
        Ok(Some((_, path, published))) => {
            out.push(format!("converted and saved {}", path.display()));
            // `republish_learned` writes nothing when the store holds no
            // derived row (a catalogue-only store): saying "republished" then
            // would name a file that did not change and may not exist.
            if published > 0 {
                out.push(format!("republished {}", ks.learned_path().display()));
            }
        }
        Ok(None) => {}
        Err(e) => out.push(format!("WARNING: could not write the converted store: {e}")),
    }
    out
}

/// File every clear key this cache yields into the key store, on every run.
///
/// # Why here, and why unconditionally
///
/// The standing rule for this project is that anything learned is written back
/// without an export step. `_private_data.tar` is MakeMKV's own working file:
/// it is rewritten as MakeMKV runs, and a key that sat in it last month may not
/// be in it today. So the moment it is parsed for ANY reason -- a summary, a
/// key listing, a JSON dump -- is the moment to copy what it holds.
///
/// Failure is reported and never fatal. This is a side effect of the command
/// the user asked for; a store that cannot be opened must not stop `summary`
/// from printing a table.
fn harvest(
    store: &ldb_hkd::Store,
    root: Option<&std::path::Path>,
    engine_wanted: bool,
    decoded_flag: Option<&std::path::Path>,
) {
    // The store opens FIRST: the engine harvest below needs the selectors it
    // has already decoded, so a second run costs nothing instead of repeating
    // a ~7-minute Unicorn pass over 19k records.
    let mut ks = match ldb_keystore::locate(root).and_then(ldb_keystore::Store::open) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[hkd]    keys NOT filed -- the store will not open: {e}");
            return;
        }
    };
    // A format conversion is automatic but never silent (the same report
    // `ldb-aacs`'s `open_store` prints): the caller opened a v1/v2/v3 store and
    // now has it in v4, and `finish_migration` also republishes
    // `learned.keydb.cfg` in the full dialect. Reporting it matters especially
    // here, because this path SAVES the store anyway -- an unreported rewrite
    // is indistinguishable from data loss.
    for line in migration_report(&mut ks) {
        eprintln!("[hkd]    {line}");
    }
    // A record opened once is addressed by its ciphertext (the engine's whole
    // input); the selector repeats across records and cannot decide this.
    let mut done: std::collections::BTreeSet<String> = ks
        .doc
        .hkd
        .iter()
        .filter_map(|k| k.ciphertext.clone())
        .collect();
    let located: Vec<HkdKey> = store
        .clear_keys_located()
        .into_iter()
        .filter(|(_, ty, _)| ty.is_unit_key())
        .map(|(key, _, member)| HkdKey::clear_unit(key, member, String::new()))
        .collect();
    let engine = if engine_wanted {
        engine_keys(store, &done)
    } else {
        Vec::new()
    };
    // The lookup table defaults to a file in the store root; `--decoded`
    // points somewhere else (the whitebox run's own output directory). A
    // missing DEFAULT is announced: it used to be indistinguishable from "there
    // was nothing for the corpus to open", which is a different fact.
    let default_corpus = ks.root.join(DECODED_FILE);
    let decoded_path = decoded_flag.map(|p| p.to_path_buf()).or_else(|| {
        if default_corpus.is_file() {
            Some(default_corpus.clone())
        } else {
            eprintln!(
                "[hkd]    no lookup corpus at {} -- sealed records it could have opened stay sealed",
                default_corpus.display()
            );
            None
        }
    });
    let lookup = decoded_path
        .as_deref()
        .map(|p| lookup_table_keys(p, &mut done))
        .unwrap_or_default();
    if located.is_empty() && engine.is_empty() && lookup.is_empty() {
        refresh_unsealed_if_stale(store, &ks);
        return;
    }
    let (added, filled) = ks.note_hkd_keys(located.into_iter().chain(engine).chain(lookup));
    // The store folder, resolved by the one rule every command uses
    // (`--store` > $LDB_HOME > ~/.config/openldb), with `openldb`'s own global
    // flag threaded in through `Cli::store`.
    if added == 0 && filled == 0 {
        refresh_unsealed_if_stale(store, &ks);
        return;
    }
    if let Err(e) = ks.save() {
        eprintln!("[hkd]    keys NOT filed: {e}");
        refresh_unsealed_if_stale(store, &ks);
        return;
    }
    refresh_unsealed_if_stale(store, &ks);
    // Both numbers, because both are writes -- a run that only completed rows
    // that were already there has still changed the store.
    match (added, filled) {
        (0, f) => eprintln!("[hkd]    {f} key(s) completed"),
        (a, 0) => eprintln!("[hkd]    {a} new key(s) filed"),
        (a, f) => eprintln!("[hkd]    {a} new key(s) filed, {f} completed"),
    }
}

/// `openldb-hkd.json` — MakeMKV's key cache, whole: sealed records AND the
/// clear keys. Mode 0600.
pub const HKD_FILE: &str = "openldb-hkd.json";
/// `openldb-hkd-unlocks.txt` — which disc opens which record, in plain text.
pub const UNLOCKS_FILE: &str = "openldb-hkd-unlocks.txt";
/// `openldb-hkd-decoded.jsonl` — the lookup-table decode of the sealed
/// records, as the whitebox engine writes it; dropped into the store root it
/// is picked up by every harvest without a flag.
pub const DECODED_FILE: &str = "openldb-hkd-decoded.jsonl";

/// Write a key-bearing file atomically, mode 0600 **from creation**.
///
/// The temp file is created with `O_EXCL` + `mode(0o600)`, so the key material
/// is never on disk under the umask, not even for the duration of the write.
/// `rename` within a filesystem is atomic: a reader sees the old bytes or the
/// new ones, never a truncated document.
fn write_secret_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("openldb-hkd");
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut fh = opts.open(&tmp)?;
        fh.write_all(bytes)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Serialise one document. It always holds key material (the sealed half
/// included), so it is written 0600 from birth by [`write_secret_file`].
///
/// It used to be `std::fs::write` followed by `set_permissions(0600)` -- the
/// document was world-readable until the chmod, and the chmod was ignored on
/// error.
fn write_json<T: serde::Serialize>(path: &std::path::Path, doc: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(doc).expect("serialise");
    write_secret_file(path, json.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Write `openldb-hkd-unlocks.txt`: for every disc this project has opened,
/// which record in MakeMKV's own cache that disc addresses.
///
/// # What "unlock" means here, precisely
///
/// MakeMKV files a disc's cached keys under a 24-bit selector computed from the
/// disc's `/AACS/Unit_Key_RO.inf` — no drive, no VID, no server. Our store
/// records that selector for every disc it has opened (`hkd_selector`), taken
/// while the file was in hand, because the preimage is the disc's ENCRYPTED
/// unit keys and the store keeps only the decrypted ones.
///
/// So this file is the join between the two sides: our key, their record. It
/// says which of MakeMKV's sealed payloads we can now attribute to a named
/// disc, and with which key — the thing a sealed archive alone cannot tell you.
///
/// Plain text, deliberately, for the same reason `openldb-salts.txt` is: it is
/// short, readable, diffable, and the one thing worth handing to someone who
/// has never heard of this project.
fn write_unlocks(store: &ldb_hkd::Store, dir: &std::path::Path, ks_root: Option<&std::path::Path>) {
    let Ok(ks) = ldb_keystore::locate(ks_root).and_then(ldb_keystore::Store::open) else {
        return;
    };
    let mut lines = vec![
        format!("# {UNLOCKS_FILE} -- what opens each record, in full."),
        "#".into(),
        "# MakeMKV files a disc's cached keys under a 24-bit selector computed from".into(),
        "# that disc's /AACS/Unit_Key_RO.inf -- no drive, no VID, no server. Every".into(),
        "# disc this project has opened carries that selector, so this is the join".into(),
        "# between their record and our key.".into(),
        "#".into(),
        "# Each block below carries EVERYTHING needed to open that entry again:".into(),
        "# the selector that addresses it, the disc it belongs to, its encUK, and".into(),
        "# the whole key ladder. A line that only said WHICH record matched would".into(),
        "# be an index, not a backup -- it could not reproduce anything.".into(),
        "#".into(),
        "# `encUK` is the part that matters most. It is the disc's ENCRYPTED unit".into(),
        "# keys, straight out of /AACS/Unit_Key_RO.inf, and it has NO second".into(),
        "# source: MakeMKV files a record under SHA1 of it and stores the wrapped".into(),
        "# key, and SHA-1 does not run backwards. No catalogue publishes it. So".into(),
        "# the disc is the only place it exists -- and writing it here means the".into(),
        "# disc is needed ONCE. After that the selector recomputes, the record is".into(),
        "# addressable, and the entry re-opens offline forever. Same argument as".into(),
        "# openldb-salts.txt makes for drives, applied to discs.".into(),
        "#".into(),
        "# `cached` says whether MakeMKV's own tar currently holds a record at that".into(),
        "# selector. `no` is not a failure: it means we opened a disc MakeMKV never".into(),
        "# saw on this machine, and our keys for it stand on their own.".into(),
        String::new(),
    ];
    let mut rows = 0;
    for (id, rec) in &ks.doc.discs {
        let Some(sel_hex) = &rec.hkd_selector else {
            continue;
        };
        let Ok(sel) = u32::from_str_radix(sel_hex, 16) else {
            continue;
        };
        // Is there a record at that selector? Answered from the tar in hand,
        // never assumed -- a disc we opened that MakeMKV never saw legitimately
        // has none, and saying "cached" about it would be a lie.
        let cached = match store.find_by_selector(sel) {
            Some((m, b, r)) => format!(
                "{} {} {}",
                m.name,
                b.htype.kind(),
                if r.header.protected {
                    "sealed"
                } else {
                    "clear"
                }
            ),
            None => "no".into(),
        };
        lines.push(format!("[{sel_hex}]"));
        lines.push(format!(
            "title       = {}",
            if rec.title.is_empty() {
                "(untitled)"
            } else {
                &rec.title
            }
        ));
        lines.push(format!(
            "disc_id     = {id}          # SHA1(/AACS/Unit_Key_RO.inf)"
        ));
        lines.push(format!("cached      = {cached}"));
        // The ladder, top to bottom. Every rung, because which one a future
        // reader has is not knowable from here: with the Media Key and the
        // Volume ID the VUK is recomputable, with the VUK the unit keys are,
        // and with the unit keys the content decrypts directly.
        for (name, val) in [
            ("mkb_sha1", rec.mkb_sha1.clone()),
            ("volume_id", rec.vid.clone()),
            ("media_key", rec.media_key.clone()),
            ("vuk", rec.vuk.clone()),
        ] {
            if let Some(v) = val {
                lines.push(format!("{name:<11} = {v}"));
            }
        }
        // The INPUTS first, then the outputs: encUK and the type byte are what
        // `selector24(type, encUKs)` consumes, so a reader can recompute the
        // address of this very block from the two lines above the keys.
        if let Some(t) = rec.unit_key_type {
            lines.push(format!(
                "aacs_type   = 0x{t:02x}       # /AACS/Unit_Key_RO.inf +0x10"
            ));
        }
        for (i, k) in rec.enc_unit_keys.iter().enumerate() {
            lines.push(format!("encUK[{i}]     = {k}"));
        }
        for (i, k) in rec.unit_keys.iter().enumerate() {
            lines.push(format!("unit_key[{i}]  = {k}"));
        }
        if rec.unit_keys.is_empty() && rec.vuk.is_none() {
            lines.push("# no key held for this disc yet".into());
        }
        lines.push(String::new());
        rows += 1;
    }
    if rows == 0 {
        // Nothing to say. Writing a header-only file would look like a failure
        // to record rather than the absence of anything to record.
        return;
    }
    let path = dir.join(UNLOCKS_FILE);
    match write_secret_file(&path, (lines.join("\n") + "\n").as_bytes()) {
        Ok(()) => {
            eprintln!("[hkd]    {UNLOCKS_FILE}  {rows} disc(s) attributed");
        }
        Err(e) => eprintln!("[hkd]    {UNLOCKS_FILE} not written: {e}"),
    }
}

/// Every clear type-0x02 CPS unit key the durable store holds, parsed back to
/// bytes. One loader for the union and its novelty classification.
fn store_clear_keys(ks_root: Option<&std::path::Path>) -> Vec<[u8; 16]> {
    let Ok(ks) = ldb_keystore::locate(ks_root).and_then(ldb_keystore::Store::open) else {
        return Vec::new();
    };
    ks.clear_unit_keys()
        .filter_map(|k| {
            let bytes = ldb_hex::decode(&k.key).ok()?;
            <[u8; 16]>::try_from(bytes.as_slice()).ok()
        })
        .collect()
}

/// Regenerate `openldb-unsealed.json` when its HKD half no longer matches the
/// union the store and this cache can produce.
///
/// The file is a PROJECTION, and a projection that is only rebuilt by `json` is
/// stale the moment any other command harvests a key. Measured on the live
/// store: the file said 1,604 opened while the durable store held 1,686. This
/// compares the two SETS (not just counts, which can agree by accident) and
/// repairs the file through the same `merge_into_unsealed` the `json` command
/// uses -- one writer, so the repair cannot invent a differently-shaped file.
fn refresh_unsealed_if_stale(store: &ldb_hkd::Store, ks: &ldb_keystore::Store) {
    let mut candidates = store.clear_unit_keys();
    candidates.extend(ks.clear_unit_keys().filter_map(|k| {
        let bytes = ldb_hex::decode(&k.key).ok()?;
        <[u8; 16]>::try_from(bytes.as_slice()).ok()
    }));
    candidates.sort_unstable();
    candidates.dedup();
    let wanted: std::collections::BTreeSet<String> =
        candidates.iter().map(|k| hex(k)).collect();

    let dir = &ks.root;
    let Ok((doc, created)) = ldb_openldb::UnsealedDoc::load_or_new(dir) else {
        return;
    };
    let current: std::collections::BTreeSet<String> = doc
        .hkd
        .as_ref()
        .map(|h| h.opened.iter().map(|o| o.unit_key.clone()).collect())
        .unwrap_or_default();
    if current == wanted {
        return;
    }
    if created && wanted.is_empty() {
        // Nothing has ever been opened; writing an empty projection would
        // claim an answer nobody asked for.
        return;
    }
    eprintln!(
        "[hkd]    {} is stale ({} opened vs {} clear key(s) known) -- regenerating",
        ldb_openldb::UNSEALED_FILE,
        current.len(),
        wanted.len()
    );
    let keydb = ldb_openldb::keydb_path(Some(dir)).filter(|p| p.is_file());
    let known = match keydb.as_ref().map(|p| keydb_contains(p, &candidates)).transpose() {
        Ok(k) => k.unwrap_or_default(),
        Err(e) => {
            eprintln!("[hkd]    catalogue unreadable while repairing the view: {e}");
            HashSet::new()
        }
    };
    let view = store.to_openldb(&known);
    merge_into_unsealed(&view, dir, &known, &candidates);
}

/// Fold the HKD side into `openldb-unsealed.json`.
///
/// # Why the two sources share one file
///
/// The dataset's axis is **sealed vs unsealed**, not one file per source. The
/// SDF half of that file already lists the records a drive's salt opens; this
/// adds the records opened out of MakeMKV's key cache. A reader asking "what
/// have we actually got open?" should get one answer, not have to union two
/// files and know which is which.
///
/// The SDF half is written by `openldb store build --only sdf` and is left
/// exactly as it is here: this reads the file, replaces its `hkd` section, and
/// writes it back. A rebuild of either source therefore keeps the other, which
/// is the same rule that stopped a container rebuild erasing the drives.
///
/// `opened` is the UNION of this tar's clear keys and the store's
/// `clear_unit_keys()` (deduplicated by key value). The store is the durable
/// record and can hold keys from a cache that MakeMKV has since rewritten, so
/// projecting only the tar used to drop 82 keys the project had already
/// recovered — the file claimed to be the one answer and was not.
fn merge_into_unsealed(
    view: &ldb_hkd::OpenLdbHkd,
    dir: &std::path::Path,
    known: &HashSet<[u8; 16]>,
    stored: &[[u8; 16]],
) {
    let (mut doc, created) = match ldb_openldb::UnsealedDoc::load_or_new(dir) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("[hkd]    could not read the unsealed document: {e}");
            return;
        }
    };
    // Key value -> novel. The view's flags win for keys it carries; a key only
    // the store holds is classified against the same catalogue.
    let mut opened: std::collections::BTreeMap<String, bool> = view
        .opened
        .iter()
        .map(|k| (k.unit_key.clone(), k.novel))
        .collect();
    for key in stored {
        opened.entry(hex(key)).or_insert(!known.contains(key));
    }
    // The hkd half is a PROJECTION: this command owns it, and the SDF half is
    // left exactly as it was. A rebuild of either source therefore keeps the
    // other, the same rule that stopped a container rebuild erasing drives.
    doc.hkd = Some(ldb_openldb::HkdView {
        what_this_is: "Records opened out of MakeMKV's own key cache, unioned with the \
                       project's durable store. `opened` are clear type-0x02 CPS unit \
                       keys; `still_sealed` counts the protected records that remain \
                       closed, which only MakeMKV's key engine can unwrap. The \
                       ciphertext itself stays in openldb-hkd.json."
            .into(),
        opened: opened
            .into_iter()
            .map(|(unit_key, novel)| ldb_openldb::OpenedKey { unit_key, novel })
            .collect(),
        still_sealed: view.sealed.len() as u64,
        extra: Default::default(),
    });
    match doc.save(dir) {
        Ok(path) => eprintln!(
            "[hkd]    {}  +{} opened record(s){}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(ldb_openldb::UNSEALED_FILE),
            doc.hkd.as_ref().map(|h| h.opened.len()).unwrap_or(0),
            if created { " (started)" } else { "" }
        ),
        Err(e) => eprintln!("[hkd]    could not update the unsealed document: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn view() -> ldb_hkd::OpenLdbHkd {
        ldb_hkd::OpenLdbHkd {
            source: "test",
            what_this_is: "test",
            record_totals: Default::default(),
            protected_totals: Default::default(),
            sealed: Vec::new(),
            opened: vec![ldb_hkd::ClearKey {
                unit_key: "00112233445566778899aabbccddeeff".into(),
                novel: true,
            }],
        }
    }

    /// A v3 store opened by this path is converted, and the conversion is
    /// REPORTED -- not just performed. `harvest` used to save the migrated doc
    /// with no line anywhere, and for v1/v2 it skipped the `learned.keydb.cfg`
    /// republish that makes the conversion complete.
    #[test]
    fn a_converted_store_is_reported_and_fully_migrated() {
        let dir = std::env::temp_dir().join(format!("ldb-hkd-test-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(ldb_keystore::STORE_FILE),
            r#"{"schema":"ldb-keystore/3","sources":[],"aacs1":{},"aacs2":{},
                "discs":{},"drives":{},"hkd":[]}"#,
        )
        .unwrap();
        let mut store = ldb_keystore::Store::open_at(dir.clone(), dir.join("cache")).unwrap();
        assert_eq!(store.migrated_from.as_deref(), Some("ldb-keystore/3"));

        let lines = migration_report(&mut store);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("detected schema ldb-keystore/3")
                    && l.contains(ldb_keystore::SCHEMA)),
            "the conversion names both schemas: {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.starts_with("converted and saved")),
            "the rewritten file is named: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("republished")),
            "a store with no derived row writes nothing, so nothing is republished: {lines:?}"
        );
        assert!(
            !dir.join(ldb_keystore::LEARNED_FILE).exists(),
            "the no-write republish leaves no projection behind"
        );
        // It really was written, and the report is a one-shot.
        let text = std::fs::read_to_string(dir.join(ldb_keystore::STORE_FILE)).unwrap();
        assert!(text.contains(ldb_keystore::SCHEMA), "the file was saved");
        assert!(
            migration_report(&mut store).is_empty(),
            "nothing left to migrate"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The republished line is tied to the WRITE, not to the migration: a
    /// store that holds a derived row does publish it, and says where.
    #[test]
    fn a_converted_store_with_a_derived_row_names_the_republished_projection() {
        let dir =
            std::env::temp_dir().join(format!("ldb-hkd-test-republish-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(ldb_keystore::STORE_FILE),
            r#"{"schema":"ldb-keystore/3","sources":[],"aacs1":{},"aacs2":{},
                "discs":{"b90b36427038a3e9461baf4fc8534057b0b51587":{
                    "title":"Test Disc",
                    "vuk":"32784a4a000000000000000000000000"
                }},"drives":{},"hkd":[]}"#,
        )
        .unwrap();
        let mut store = ldb_keystore::Store::open_at(dir.clone(), dir.join("cache")).unwrap();
        let lines = migration_report(&mut store);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("republished") && l.contains(ldb_keystore::LEARNED_FILE)),
            "the republished projection is named: {lines:?}"
        );
        let learned = std::fs::read_to_string(dir.join(ldb_keystore::LEARNED_FILE)).unwrap();
        assert!(
            learned.contains("B90B36427038A3E9461BAF4FC8534057B0B51587"),
            "the derived row was published: {learned}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn read_doc(dir: &Path) -> serde_json::Value {
        serde_json::from_str(
            &std::fs::read_to_string(dir.join(ldb_openldb::UNSEALED_FILE)).unwrap(),
        )
        .unwrap()
    }

    /// The reader refuses any dataset file without `format.id`. This was the
    /// bug that left every drive verb unable to open a fresh store's dataset.
    #[test]
    fn fresh_file_carries_format_header() {
        let dir = std::env::temp_dir().join(format!("ldb-hkd-test-fresh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::remove_file(dir.join(ldb_openldb::UNSEALED_FILE)).ok();
        merge_into_unsealed(&view(), &dir, &HashSet::new(), &[]);
        let doc = read_doc(&dir);
        assert_eq!(
            doc["format"]["id"],
            ldb_openldb::FORMAT_ID,
            "the hkd merge must start the unsealed file with the format header"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A file written before the header existed — or by the bare
    /// `{"drives": []}` fallback — must be healed, not preserved broken.
    #[test]
    fn headerless_existing_file_is_healed() {
        let dir = std::env::temp_dir().join(format!("ldb-hkd-test-heal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ldb_openldb::UNSEALED_FILE), r#"{"drives": []}"#).unwrap();
        merge_into_unsealed(&view(), &dir, &HashSet::new(), &[]);
        let doc = read_doc(&dir);
        assert_eq!(doc["format"]["id"], ldb_openldb::FORMAT_ID);
        assert_eq!(doc["drives"], serde_json::json!([]), "carried forward");
        assert_eq!(doc["hkd"]["opened"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Every writer of a key-bearing document creates it 0600 **from birth**,
    /// not at the umask followed by a chmod: under `umask 000` the file must
    /// still be 0600 the instant it exists. `write_unlocks` goes through the
    /// same `write_secret_file` helper, so this covers both paths.
    #[cfg(unix)]
    #[test]
    fn key_documents_are_0600_from_birth_under_umask_000() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ldb-hkd-test-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let json = dir.join(HKD_FILE);
        let unlocks = dir.join(UNLOCKS_FILE);
        let old = unsafe { libc::umask(0o000) };
        let json_ok = write_json(&json, &view()).is_ok();
        let unlocks_ok = write_secret_file(
            &unlocks,
            b"unit_key[0] = 00112233445566778899aabbccddeeff\n",
        )
        .is_ok();
        unsafe { libc::umask(old) };
        let mode = |p: &std::path::Path| {
            std::fs::metadata(p)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0)
        };
        assert!(json_ok, "the JSON view was written");
        assert!(unlocks_ok, "the unlocks file was written");
        assert_eq!(mode(&json), 0o600, "{}", json.display());
        assert_eq!(mode(&unlocks), 0o600, "{}", unlocks.display());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `openldb-unsealed.json` is the ONE answer to "what is opened": the tar
    /// projection is unioned with the durable store, so a key the cache no
    /// longer carries is not dropped from the view. Novelty for the added rows
    /// is classified against the same catalogue.
    #[test]
    fn unsealed_opened_unions_the_store_with_the_tar_view() {
        let dir = std::env::temp_dir().join(format!("ldb-hkd-test-union-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kept = parse16("00112233445566778899aabbccddeeff").unwrap();
        let extra = parse16("ffeeddccbbaa99887766554433221100").unwrap();
        let mut ks = ldb_keystore::Store::open_at(dir.clone(), dir.join("cache")).unwrap();
        ks.note_hkd_keys([
            ldb_keystore::HkdKey::clear_unit(hex(&kept), "hkd_a.bin", ""),
            ldb_keystore::HkdKey::clear_unit(hex(&extra), "hkd_b.bin", ""),
        ]);
        ks.save().unwrap();

        let stored = store_clear_keys(Some(&dir));
        assert_eq!(stored.len(), 2, "the loader returns the store's clear keys");

        let known: HashSet<[u8; 16]> = [kept].into_iter().collect();
        let mut v = view();
        v.opened[0].novel = false;
        merge_into_unsealed(&v, &dir, &known, &stored);

        let doc = read_doc(&dir);
        let rows = doc["hkd"]["opened"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "tar key + store-only key: {rows:?}");
        let row = |key: &str| {
            rows.iter()
                .find(|r| r["unit_key"] == key)
                .expect("the key is in the union")
        };
        assert_eq!(row(&hex(&kept))["novel"], false);
        assert_eq!(
            row(&hex(&extra))["novel"],
            true,
            "a key absent from the catalogue stays novel"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
