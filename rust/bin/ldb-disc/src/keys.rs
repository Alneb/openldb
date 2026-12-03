//! Getting a key for the disc, and proving it against the disc's own bytes.
//!
//! # Why this is its own module
//!
//! Everything here answers one question -- *may this command decrypt, and with
//! what?* -- and it is the part of the tool that has been wrong most often and
//! most expensively. It lived in the middle of a 4,000-line `lib.rs` between
//! the argument parser and the DVD ripper, which is why the unlock rule could be
//! added to `ensure_keys_for` and silently miss `cat --decrypt` two hundred
//! lines away.
//!
//! The order is the whole design and it is enforced here rather than remembered
//! by callers:
//!
//! 1. **Unlock the drive.** A locked drive substitutes the encrypted body of
//!    every Aligned Unit, so any key judged before this looks broken.
//! 2. **Offline routes** -- the store, the catalogue, the disc's own MKB.
//! 3. **Prove what they produced** against a real Aligned Unit, and throw it
//!    away if it does not decrypt. A key from a catalogue is a claim, not a key.
//! 4. **Only then** the VID-dependent routes, which cost a write to the drive.

use ldb_cli::device::Gated;

// A glob, deliberately: this module is a descendant of the crate root, so the
// root's private helpers (`require_disc`, `open_volume`, `say`, the `Volume`
// alias) are visible to it, and naming twelve of them individually would be a
// list to maintain every time the split moves another function.
use crate::*;

/// What key resolution needs from the command line -- and nothing else.
///
/// These functions used to take the whole [`Cli`] in order to read four fields,
/// which is why nothing outside this binary could call them: reaching key
/// resolution meant constructing a parsed command line, subcommand and all.
/// `openldb-play` is a second binary that must settle keys **exactly** the way
/// `rip` does -- the doc comment on `DiscSource::open` insists on it, because
/// two implementations of "may this command decrypt" can disagree -- so the
/// dependency had to become nameable. Session-041.
#[derive(Clone, Copy)]
pub struct KeyContext<'a> {
    /// Which drive, and how it was named.
    pub drive: &'a DriveArgs,
    /// Where the dataset, store and cache live.
    pub paths: &'a PathArgs,
    /// Explain every decision rather than summarising.
    pub verbose: bool,
    /// Answer yes to a confirmation this run would otherwise ask for.
    pub yes: bool,
}

impl Cli {
    /// The four fields key resolution reads, and no more.
    pub fn key_context(&self) -> KeyContext<'_> {
        KeyContext {
            drive: &self.drive,
            paths: &self.paths,
            verbose: self.verbose,
            yes: self.yes,
        }
    }
}

/// The `--unit-key` / `--vuk` pair, parsed, for a caller that only plays.
///
/// `build_keys` is the private original and stays private: it also carries the
/// `raw` flag, which means "do not decrypt at all" and is meaningless to a
/// player -- a menu that cannot read its own JARs is not a menu.
pub fn playback_keys(
    unit_key: Option<&str>,
    vuk: Option<&str>,
) -> Result<ldb_disc::extract::Keys, CliError> {
    crate::build_keys(false, unit_key, vuk, false)
}

/// Get a key for this disc, deriving one if the store has none — and RECORDING
/// what it derived.
///
/// Asked directly: *"i imagine that rip calls vuk if it doesn't have it in
/// store right?"* It does now. A ripper that writes 20 GB of ciphertext because
/// nobody ran a second command first is not a ripper.
///
/// The ladder is the same one `openldb vuk` runs, so there is one
/// implementation and one answer; the VID-dependent routes are simply absent
/// here because reading a VID needs an explicit unlock, and rip does not write
/// to a drive without being asked. What it finds goes straight into the store,
/// which is the auto-learn rule: nothing a disc teaches is thrown away.
///
/// # Why this owns the drive rather than taking a volume
///
/// It may need to open the volume TWICE, and between the two it needs the drive
/// itself — which a `UdfVolume` is holding. So it takes the `Gated` and opens
/// its own volumes; the caller opens its own afterwards, which costs a handful
/// of sector reads and removes the borrow tangle entirely.
///
/// Two phases, cheap first, and the order is the point:
///
/// 1. **No drive traffic beyond reading the disc.** The store, the catalogue,
///    and the disc's own MKB. Most discs stop here.
/// 2. **Only if that found nothing**: read the Volume ID — which may need a
///    vendor microcode WRITE to the drive — and run the ladder again with it.
///
/// Phase 2 exists because the VID-dependent routes are exactly the ones that
/// open a disc no catalogue has ever seen, and skipping them made `rip` report
/// "no key" for a disc it could have opened. Putting it second means the write
/// is never paid for by a disc that did not need it.
pub fn ensure_keys_for(
    cli: &KeyContext<'_>,
    gated: &mut Gated<'_>,
    keys: &mut ldb_disc::extract::Keys,
) -> Result<(), CliError> {
    // -- the medium decides whether there is a ladder to run at all ---------
    //
    // AACS is a Blu-ray system. On a DVD the protection is CSS, and `open_volume`
    // has already authenticated for it -- so running this ladder on a DVD was not
    // merely wasted work, it was actively wrong in two visible ways: it announced
    // "no key -- content will be written as ciphertext" about a disc that was
    // being descrambled correctly, and then phase 2 offered to upload VENDOR
    // MICROCODE TO THE DRIVE to read a Volume ID that a DVD does not have. A
    // prompt to write to the drive must never appear for a disc whose format
    // has nothing for it to read.
    //
    // Asked directly: *"why does dvd try to get the vid from a dvd"*. It no
    // longer does. The check is the drive's own profile -- the same question
    // `css_session_if_needed` asks to decide whether CSS applies, so the two
    // cannot disagree about what kind of disc is loaded.
    {
        let ready = require_disc(gated)?;
        let profile = ldb_mmc::current_profile(ready.as_drive())
            .map_err(|e| CliError::Failed(format!("GET CONFIGURATION: {e}")))?;
        if ldb_mmc::DiscFamily::from_profile(profile.profile) != ldb_mmc::DiscFamily::Bd {
            eprintln!(
                "[keys]   {} ({:#06x}) -- not Blu-ray, so no AACS ladder{}",
                profile.name,
                profile.profile,
                if ldb_mmc::DiscFamily::from_profile(profile.profile) == ldb_mmc::DiscFamily::Dvd {
                    "; this disc's CSS is handled when the volume is opened"
                } else {
                    ""
                }
            );
            return Ok(());
        }
    }
    // -- UNLOCK FIRST, then look for keys --------------------------------
    //
    // Order matters and it changed for a reason. The unlock used to come AFTER
    // the offline routes, which meant every key found in phase 1 was judged
    // against a LOCKED drive's substituted bytes. A good key looks broken
    // there, and the check below would then have thrown it away and burned the
    // whole ladder to re-derive a key it already had.
    let mut vid_from_unlock = None;
    if keys.decrypt {
        vid_from_unlock = ensure_unlocked_for_decrypt(cli, gated).vid;
    }

    // Phase 1: the offline routes -- store, catalogue, the disc's own MKB.
    {
        let ready = require_disc(gated)?;
        let mut vol = open_volume(ready)?;
        ensure_keys(cli, &mut vol, keys, vid_from_unlock.clone());
    }

    // -- DOES IT ACTUALLY OPEN THE DISC? ----------------------------------
    //
    // Asked for directly: *"if the vuk fails to decrypt the drive you should
    // exhaust the rest of the possible combinations in the ladder we have to
    // obtain it"*.
    //
    // Phase 1 used to be trusted on sight. A key from the store or a catalogue
    // is a CLAIM about this disc -- `verified: null` in the store means nobody
    // ever tested it, and a catalogue entry can simply be wrong -- and holding
    // an untested claim made `keys.has_any()` true, which returned early and
    // stopped every remaining route from running. So a disc that one later
    // route would have opened was reported as "no key" on the strength of an
    // earlier route's guess.
    //
    // Now the key is tried against a real Aligned Unit, and a key that does not
    // decrypt is DISCARDED rather than kept -- because it is not a key for this
    // disc, whatever its provenance. Discarding it is what lets the ladder
    // continue. The drive is already unlocked by this point, so a failure here
    // is about the key and not about the drive.
    if keys.decrypt && keys.has_any() {
        let ready = require_disc(gated)?;
        let mut vol = open_volume(ready)?;
        // Only a DECISIVE failure discards: a test that could not be made (no
        // encrypted unit to try, reads that disagree) says nothing about the key.
        if matches!(
            ldb_disc::content_trust(&mut vol, keys),
            ldb_disc::ContentTrust::KeyFails { .. }
        ) {
            // -- THE BUS-ENCRYPTION QUESTION, BEFORE THE DISCARD --------------
            //
            // A key that is RIGHT but measured against the drive's bus wrapper
            // looks exactly like a wrong key: both decrypt to noise. ALIEN
            // (session-055) reported its stored key "verified NO" although the
            // key was correct — the reads were bus-encrypted and nothing had
            // run the AKE. So before a key is discarded, the drive is offered
            // the handshake; if a bus-stripped variant then validates, the key
            // stays and the read data keys ride along for the extraction.
            let mut opened_by_bus = false;
            let bus = ldb_keystore::locate(cli.paths.store.as_deref())
                .ok()
                .and_then(|root| {
                    match ldb_disc::bus::BusKeys::acquire(
                        vol.source_mut().drive_mut().as_drive(),
                        &root,
                    ) {
                        Ok(bus) => Some(bus),
                        Err(e) => {
                            eprintln!("[ake]    not acquired: {e}");
                            None
                        }
                    }
                });
            if let Some(bus) = bus {
                for line in &bus.log {
                    eprintln!("[ake]    {line}");
                }
                keys.bus_rdks = bus.rdks.clone();
                if !matches!(
                    ldb_disc::content_trust(&mut vol, keys),
                    ldb_disc::ContentTrust::KeyFails { .. }
                ) {
                    eprintln!(
                        "[keys]   the key was right all along -- the reads were bus-encrypted"
                    );
                    opened_by_bus = true;
                }
            }
            if !opened_by_bus {
                eprintln!("[keys]   what we had does not open this disc -- trying the rest");
                keys.unit_key = None;
                keys.vuk = None;
                keys.stored = None;
                keys.bus_rdks = Vec::new();
            }
        }
    }

    if !keys.decrypt || keys.has_any() {
        return Ok(());
    }
    // Phase 2. The prompt is the gate: `-y`/`--unlock` pre-authorises, a closed
    // stdin declines, and declining leaves the command running with no key
    // rather than failing -- writing ciphertext is a legitimate outcome.
    eprintln!("[keys]   nothing opened it offline -- reading the Volume ID");
    let plan = ldb_cli::VidPlan::full();
    let got = ldb_cli::acquire_volume_id(
        gated,
        cli.drive,
        cli.paths.dataset.as_deref(),
        &plan,
        &mut |line| eprintln!("{line}"),
    );
    let Some(vid) = got.vid else {
        eprintln!("[keys]   no Volume ID: {}", got.why);
        add_hkd_fallback(cli, keys);
        return Ok(());
    };
    eprintln!("[keys]   Volume ID {}", got.why);
    let ready = require_disc(gated)?;
    let mut vol = open_volume(ready)?;
    ensure_keys(cli, &mut vol, keys, Some(vid));
    // LAST: the store and the Volume ID had their turn. A clear type-0x02 CPS
    // unit key needs neither, so it is the one source that can still open a
    // disc no catalogue and no drive ever answered for.
    add_hkd_fallback(cli, keys);
    Ok(())
}

/// Load MakeMKV's clear HKD keys as the final candidate pool.
///
/// The store is the durable one (`keystore.json`), not the tar: it holds the
/// union of every cache MakeMKV has rewritten, and each row was harvested as a
/// clear type-0x02 record. A key here is a CLAIM like any other -- `extract`
/// proves it against the file's own first Aligned Unit via
/// [`ldb_disc::resolve_unit_key`], so a wrong cached key costs a measurement
/// and never an accepted key.
fn add_hkd_fallback(cli: &KeyContext<'_>, keys: &mut ldb_disc::extract::Keys) {
    if !keys.decrypt || keys.no_hkd {
        return;
    }
    let Some(store) = ldb_keystore::locate(cli.paths.store.as_deref())
        .ok()
        .and_then(|root| ldb_keystore::Store::open(root).ok())
    else {
        eprintln!("[hkd]    no key store to read MakeMKV's cache from");
        return;
    };
    let hkd: Vec<[u8; 16]> = store
        .clear_unit_keys()
        .filter_map(|k| {
            let bytes = ldb_keystore::unhex(&k.key).ok()?;
            <[u8; 16]>::try_from(bytes.as_slice()).ok()
        })
        .collect();
    if hkd.is_empty() {
        eprintln!("[hkd]    the store holds no clear type-0x02 CPS unit keys");
        return;
    }
    eprintln!(
        "[hkd]    {} clear CPS unit key(s) from MakeMKV's cache -- the last candidate",
        hkd.len()
    );
    keys.hkd = hkd;
}

/// Proof that the drive was unlocked before this command decrypted anything.
///
/// # Why this is a type and not a call everyone has to remember
///
/// The rule — *every decrypt operation on the disc unlocks the drive first, and
/// logs a line* — was first written as a call inside `ensure_keys_for`. That
/// covered `rip`, `extract` and `dump`, and **silently missed `cat --decrypt`**,
/// which builds its keys through `decrypt_in_place` and never goes near
/// `ensure_keys_for`. One decrypt path with no unlock is exactly the hole this
/// rule exists to close, and finding it depended on someone noticing.
///
/// So the proof is a value. [`decrypt_in_place`] takes one, which means a new
/// decrypt call site cannot be written without producing one, and the only way
/// to produce one is [`ensure_unlocked_for_decrypt`] — which always logs. Same
/// reasoning as `ReadyDrive` for medium readiness: a rule in a docstring cannot
/// fail, a type can.
///
/// It is deliberately **not** `Copy` and carries no "it worked" flag: an unlock
/// that failed still yields the token, because the command is allowed to carry
/// on and write ciphertext — what it is not allowed to do is carry on *without
/// having tried and said so*.
#[must_use]
pub struct Unlocked {
    /// The Volume ID the enable produced, when it ran and got one. Worth
    /// keeping: it is the input to the key routes that would otherwise need a
    /// second enable to reach.
    pub(crate) vid: Option<Vec<u8>>,
}

/// Put the drive in a state where decrypted content means the disc, then say so.
///
/// # Why this is unconditional rather than "enable it if the drive looks wrong"
///
/// It used to be conditional, on a comparison of two reads of one unit — which
/// trusts a drive when two reads of the same Aligned Unit agree. That test has a
/// FALSE NEGATIVE this project has now paid for:
///
/// MEASURED (session-040, Pioneer BDR-UD04, UHD ALIEN, `disc status` reporting
/// "not active", medium ready): three reads of the same unit, from three
/// separate processes, interleaved with far-away reads to defeat the drive's own
/// read-ahead buffer, came back BYTE-IDENTICAL — md5 `44c4f29b`, three times.
/// The encrypted body was substituted, but *deterministically*. So the condition
/// said "readable", the enable never ran, and a rip of ALIEN wrote 25 GB of
/// ciphertext behind a gate that had just reported everything fine.
///
/// The docstring on `ldb_disc::ContentTrust` records the OTHER behaviour (five
/// reads, several distinct results). Both are real; only one is visible to a
/// test that compares reads, which is why that test may stay as a symptom
/// detector but must not be what decides whether to unlock.
///
/// The proof it was substitution and not a bad key: the same stored unit key
/// gives 3% TS sync against the locked drive's bytes and 100% against the
/// unlocked drive's, for the same file at the same offset on the same disc —
/// with a byte-identical 16-byte cleartext head in both, which is precisely why
/// nothing downstream could tell them apart.
///
/// Enabling is RAM-only microcode undone by a power cycle, so doing it when it
/// turns out to have been unnecessary costs a few commands and no state. That is
/// a far better trade than the 25 GB.
pub fn ensure_unlocked_for_decrypt(cli: &KeyContext<'_>, gated: &mut Gated<'_>) -> Unlocked {
    Unlocked {
        vid: ldb_cli::ensure_libredrive_active(gated, cli.drive, cli.paths.dataset.as_deref()),
    }
}

pub fn ensure_keys<S: ldb_udf::SectorSource>(
    cli: &KeyContext<'_>,
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &mut ldb_disc::extract::Keys,
    volume_id: Option<Vec<u8>>,
) {
    if !keys.decrypt {
        return;
    }
    // The store is the input, not a bonus. Completeness is the dispatch's
    // business now (`require` at the entry); by the time a verb's key ladder
    // runs, the store exists whole or the run already failed saying why.
    // Opened ONCE: on a mirrored catalogue the store is ~80 MB and parsing it
    // costs seconds, which the stored-key lookup and the ladder used to pay twice.
    let Some(mut store) = ldb_keystore::locate(cli.paths.store.as_deref())
        .ok()
        .and_then(|root| ldb_keystore::Store::open(root).ok())
    else {
        return;
    };
    add_stored_key(cli, vol, keys, &store);
    if keys.has_any() {
        return;
    }
    let keydb = ldb_aacs::keydb::load(store.root.join("keydb.cfg")).ok();
    eprintln!("[keys]   not in the store -- running the ladder");
    let had_vid = volume_id.is_some();
    let inputs = ldb_disc::DeriveInputs {
        volume_id,
        volume_id_from: if had_vid {
            "read from the drive by this command".into()
        } else {
            "not read yet -- the offline routes are tried first".into()
        },
        keydb: keydb.as_ref(),
        // No `--vuk` here: this command derives from the disc's own material;
        // a handed-in key belongs to `vuk`, which verifies it against samples.
        supplied_vuk: None,
        // The HKD fallback is deliberately NOT part of this ladder: it runs
        // after the Volume-ID phase, so a disc a catalogue or the disc itself
        // can open never pays for a 1,686-key trial.
        hkd_unit_keys: Vec::new(),
        // One real Aligned Unit, so a derived key is VERIFIED rather than
        // merely produced -- the same gate `openldb vuk` applies.
        sample_units: ldb_disc::sample_stream(vol)
            .and_then(|p| ldb_disc::first_aligned_unit(vol, &p).ok())
            .into_iter()
            .collect(),
        try_mkb: true,
        only: None,
        bus_rdks: keys.bus_rdks.clone(),
        bus_encryption_enabled: ldb_disc::bus_encryption_enabled(vol),
    };
    let d = ldb_disc::derive_disc_keys(vol, &store, &inputs);
    match (&d.vuk, d.route) {
        (Some(v), Some(route)) => {
            eprintln!("[keys]   from {}", route.describe());
            keys.vuk = ldb_keystore::unhex(&v.value).ok();
            // Auto-learn: what the disc taught goes back to the store now, not
            // on some later export the user has to remember.
            if let Some(id) = d.disc_id.clone() {
                let label = vol.info.volume_identifier.clone();
                let rec = ldb_disc::as_record(&d, &label, &label);
                match store.learn(&id, rec).and_then(|_| store.save().map(|_| ())) {
                    Ok(()) => eprintln!("[keys]   recorded in the store ({id})"),
                    Err(e) => eprintln!("[keys]   could not record it: {e}"),
                }
            }
        }
        _ => eprintln!("[keys]   no key -- content will be written as ciphertext"),
    }
}

/// The store-side lookup ladder, shared by the rip (`[keys]`) and cat
/// (`[cat]`) paths: this disc's own row with keys, else the CPS unit keys of
/// another pressing of the same title+MKB, else the known-but-keyless own
/// row.
///
/// THE FINDING (keystore.md): the CPS unit key transfers across pressings,
/// the VUK does not -- the content is authored and encrypted once, and each
/// pressing wraps that same key under its own VUK. Whatever comes back is a
/// CLAIM: it joins the candidate pool and `resolve_unit_key` proves it
/// against a real Aligned Unit like any other, so a wrong donor key costs a
/// measurement, never an accepted key.
///
/// ONE `disc_ids` pass: it reads the whole MKB to hash it, and the fallback
/// needs the MKB version out of those same bytes -- calling it twice would
/// re-read a megabyte off spinning optical media to hash the same file
/// again.
///
/// `verbose` gates only the "the store knows this disc" lines: in the rip
/// path they ran before the line that says a lookup is happening, printing
/// the lookup's RESULT first -- reported by the user from a real run. The
/// cross-pressing attempt is always announced. The cat path passes `true`:
/// it has no quieter mode to protect.
pub(crate) fn stored_record_for<S: ldb_udf::SectorSource>(
    store: Option<&ldb_keystore::Store>,
    vol: &mut ldb_udf::UdfVolume<S>,
    verbose: bool,
    tag: &str,
) -> Option<ldb_keystore::DiscRecord> {
    let store = store?;
    let ids = ldb_disc::disc_ids(vol);
    let id = ids.keydb_id.clone()?;
    let own = store.disc(&id).cloned();
    if own
        .as_ref()
        .is_some_and(|r| r.vuk.is_some() || !r.unit_keys.is_empty())
    {
        if verbose {
            eprintln!("[{tag}]   the store knows this disc ({id})");
        }
        return own;
    }
    // The row is missing, or it names this disc and carries no usable key.
    let mkb_version = ids
        .mkb
        .as_deref()
        .and_then(|m| ldb_aacs::parse_mkb(ldb_aacs::trim_mkb(m).0).version);
    let title = vol.info.volume_identifier.clone();
    match store.cross_pressing_record(own.as_ref(), &title, mkb_version) {
        Some(rec) => {
            eprintln!(
                "[{tag}]   the store holds no key for this disc ({id}) -- trying the CPS unit \
                 keys of other pressings of {title}{}",
                mkb_version
                    .map(|v| format!(" (MKBv{v})"))
                    .unwrap_or_default()
            );
            Some(rec)
        }
        // Nothing to fall back to. A known-but-keyless row keeps its previous
        // behaviour exactly, down to the line -- the fallback must not turn
        // "the store has seen this disc" into silence.
        None => {
            if let Some(rec) = own {
                if verbose {
                    eprintln!("[{tag}]   the store knows this disc ({id})");
                }
                return Some(rec);
            }
            None
        }
    }
}

pub fn add_stored_key<S: ldb_udf::SectorSource>(
    cli: &KeyContext<'_>,
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &mut ldb_disc::extract::Keys,
    store: &ldb_keystore::Store,
) {
    // No message on a miss: `ensure_keys` runs the ladder next and narrates it.
    if let Some(rec) = stored_record_for(Some(store), vol, cli.verbose, "keys") {
        keys.stored = Some(rec);
    }
}

/// Refuse to read content the drive is not actually giving us.
///
/// Short by design: the reasoning lives on [`ldb_disc::ContentTrust`], and a log
/// line is not the place to re-tell it. `-v` prints the verdict even when it
/// passes, because "checked and fine" and "never checked" must not look alike.
pub fn require_content_trust<S: ldb_udf::SectorSource>(
    cli: &KeyContext<'_>,
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
) -> Result<(), CliError> {
    let trust = ldb_disc::content_trust(vol, keys);
    if trust.trusted() {
        if cli.verbose {
            eprintln!("[read]   {}", trust.because());
        } else if !trust.decisive() {
            // Said even without -v: a pass that proves nothing is worth one
            // short line, because it is the pass that let 25 GB through.
            eprintln!("[read]   unverified: {}", trust.because());
        }
        return Ok(());
    }
    eprintln!("[read]   {}", trust.because());
    if cli.yes {
        eprintln!("[read]   --yes: reading anyway; it will not decrypt");
        return Ok(());
    }
    Err(CliError::Failed(format!(
        "the drive is not returning this disc's content ({}).\n         \
         Power-cycle the drive (not an eject) and retry; `openldb status` \
         reports its state. Pass --yes to read it anyway.",
        trust.because()
    )))
}
