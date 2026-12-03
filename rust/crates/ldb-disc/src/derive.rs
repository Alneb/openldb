//! Unit keys and the VUK ladder: which key opens a file, by which route a VUK
//! was reached, and the record the store keeps.

use ldb_aacs::{Generation, KeyDb};
use ldb_keystore::{DiscRecord, Store};
use ldb_udf::{SectorSource, UdfVolume};
use serde::Serialize;

use crate::*;

/// Where the CPS unit key used for an extraction came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeySource {
    /// Given on the command line as a CPS unit key.
    GivenUnitKey,
    /// Given as a VUK, then unwrapped against this disc's `Unit_Key_RO.inf`.
    GivenVuk,
    /// The keystore already held this disc's unit keys.
    StoredUnitKey,
    /// The keystore held a VUK for this disc; unwrapped as above.
    StoredVuk,
    /// A clear type-0x02 CPS unit key from MakeMKV's HKD cache -- tried last,
    /// and only when it decrypts the file's own sample.
    Hkd,
}

impl KeySource {
    pub fn describe(self) -> &'static str {
        match self {
            KeySource::GivenUnitKey => "the CPS unit key given on the command line",
            KeySource::GivenVuk => {
                "the VUK given on the command line, unwrapped against /AACS/Unit_Key_RO.inf"
            }
            KeySource::StoredUnitKey => "a CPS unit key already in the keystore",
            KeySource::StoredVuk => {
                "a VUK already in the keystore, unwrapped against /AACS/Unit_Key_RO.inf"
            }
            KeySource::Hkd => "MakeMKV's HKD cache, a clear type-0x02 CPS unit key",
        }
    }
}

/// A key that has been **proved against this disc's own bytes**, and its origin.
///
/// # Why there is no way to build one without the proof
///
/// A CPS unit key that is merely plausible produces output that looks like a
/// file and is noise. The only constructor is [`resolve_unit_key`], which tries
/// every candidate against a real Aligned Unit and returns `None` when none of
/// them decrypts it -- so "extract with a key that does not work" is not a state
/// this type can be in.
#[derive(Clone, Debug, Serialize)]
pub struct ExtractionKey {
    #[serde(skip)]
    pub unit_key: Vec<u8>,
    pub source: KeySource,
    /// Which candidate of the file's wrapped keys won, when several were tried.
    pub cps_unit: Option<usize>,
    /// Which read data key stripped the drive's bus layer from the sample, when
    /// the raw bytes would not validate (`None` = no bus layer met).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bus_rdk: Option<usize>,
    pub verdict: ldb_aacs::KeyVerdict,
}

/// Every CPS unit key candidate for this disc, from whatever inputs exist.
///
/// The order is the order they are TRIED, and it is deliberate: something the
/// caller typed beats something a file remembered, because the caller is the one
/// who can see the disc in front of them.
fn unit_key_candidates<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    unit_key: Option<&[u8]>,
    vuk: Option<&[u8]>,
    stored: Option<&DiscRecord>,
    hkd: &[[u8; 16]],
) -> Vec<(KeySource, Vec<u8>)> {
    // Unwrapping a VUK needs the disc's wrapped keys; read the file at most once.
    let mut wrapped: Option<Vec<[u8; 16]>> = None;
    let mut unwrap = |vuk: &[u8], out: &mut Vec<(KeySource, Vec<u8>)>, src: KeySource| {
        let keys = wrapped.get_or_insert_with(|| {
            read_file(vol, "/AACS/Unit_Key_RO.inf")
                .ok()
                .and_then(|d| ldb_aacs::parse_unit_key_file(&d).ok())
                .map(|f| f.encrypted_keys)
                .unwrap_or_default()
        });
        for w in keys.iter() {
            if let Ok(k) = ldb_aacs::cps_unit_key(vuk, w) {
                out.push((src, k.to_vec()));
            }
        }
    };

    let mut out: Vec<(KeySource, Vec<u8>)> = Vec::new();
    if let Some(k) = unit_key {
        out.push((KeySource::GivenUnitKey, k.to_vec()));
    }
    if let Some(v) = vuk {
        unwrap(v, &mut out, KeySource::GivenVuk);
    }
    if let Some(rec) = stored {
        for k in &rec.unit_keys {
            if let Ok(b) = ldb_keystore::unhex(k) {
                out.push((KeySource::StoredUnitKey, b));
            }
        }
        if let Some(v) = rec.vuk.as_deref().and_then(|v| ldb_keystore::unhex(v).ok()) {
            unwrap(&v, &mut out, KeySource::StoredVuk);
        }
    }
    // LAST: MakeMKV's clear cache. It needs no VUK and no VID, so it is the one
    // source that can still answer when every other route has failed -- and
    // because it is appended after everything the caller supplied or the store
    // remembered, it is only paid for on a failure.
    for k in hkd {
        out.push((KeySource::Hkd, k.to_vec()));
    }
    out
}

/// Find the CPS unit key that actually decrypts `sample_unit`.
///
/// `sample_unit` must be one real 6144-byte Aligned Unit of the file about to be
/// extracted -- not of some other file. A disc with several CPS units has a
/// different key per unit, and a key proved on the wrong stream is exactly the
/// failure this function exists to make impossible.
pub fn resolve_unit_key<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    unit_key: Option<&[u8]>,
    vuk: Option<&[u8]>,
    stored: Option<&DiscRecord>,
    hkd: &[[u8; 16]],
    sample_unit: &[u8],
    bus_rdks: &[[u8; 16]],
) -> Result<Option<ExtractionKey>, ldb_aacs::AacsError> {
    let candidates = unit_key_candidates(vol, unit_key, vuk, stored, hkd);
    for (i, (source, key)) in candidates.iter().enumerate() {
        let (verdict, bus_rdk) = ldb_aacs::ake::validate_unit_key_bus(key, sample_unit, bus_rdks)?;
        // An HKD candidate is a bare cache entry with no provenance: demand all
        // 32 sync packets, the same bound the dedicated trial uses. A VUK that
        // was unwrapped against THIS disc's Unit_Key_RO.inf keeps the historical
        // 0.9 threshold.
        let correct = verdict.correct
            && (*source != KeySource::Hkd || verdict.decrypted_sync_ratio >= 1.0);
        if correct {
            return Ok(Some(ExtractionKey {
                unit_key: key.clone(),
                source: *source,
                // Only meaningful when several were tried; a single candidate
                // that works needs no unit number to explain itself.
                cps_unit: (candidates.len() > 1).then_some(i),
                bus_rdk,
                verdict,
            }));
        }
    }
    Ok(None)
}

/// Where a Volume Unique Key came from. **Never a bare key.**
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VukRoute {
    /// The VUK handed in on the command line (`--vuk`) — from another
    /// session's derivation (the HKD lane). Tried first: nothing here
    /// second-guesses a key the caller brought.
    Supplied,
    /// The store already knew this disc.
    Store,
    /// A `V` line in a `keydb.cfg`, matched by disc id — the unambiguous lookup.
    KeydbDiscId,
    /// A `V` line matched by the drive-read Volume ID.
    KeydbVolumeId,
    /// A Media Key from a keydb `M` field, plus the Volume ID: `AES-G(Km, VID)`.
    KeydbMediaKey,
    /// Derived here from nothing but a Device Key: the disc's own MKB processed
    /// through the subset-difference tree, verified against its own Verify Media
    /// Key Record.
    MkbLadder,
    /// A clear type-0x02 CPS unit key from MakeMKV's HKD cache, tried directly
    /// against a real Aligned Unit -- no VUK, no Volume ID, no AKE. The last
    /// resort, because it is the one route that needs nothing else to work.
    Hkd,
}

impl VukRoute {
    /// Every route, in the order the search tries them — so `--help` and the
    /// parser cannot disagree with the search about what exists.
    pub const ALL: [VukRoute; 7] = [
        VukRoute::Supplied,
        VukRoute::Store,
        VukRoute::KeydbDiscId,
        VukRoute::KeydbVolumeId,
        VukRoute::KeydbMediaKey,
        VukRoute::MkbLadder,
        VukRoute::Hkd,
    ];
    /// The name `--route` accepts.
    pub fn name(self) -> &'static str {
        match self {
            VukRoute::Supplied => "supplied",
            VukRoute::Store => "store",
            VukRoute::KeydbDiscId => "keydb-disc-id",
            VukRoute::KeydbVolumeId => "keydb-volume-id",
            VukRoute::KeydbMediaKey => "keydb-media-key",
            VukRoute::MkbLadder => "mkb",
            VukRoute::Hkd => "hkd",
        }
    }
    pub fn describe(self) -> &'static str {
        match self {
            VukRoute::Supplied => "the --vuk argument",
            VukRoute::Store => "the keystore (seen before)",
            VukRoute::KeydbDiscId => "keydb.cfg, V line matched by disc id",
            VukRoute::KeydbVolumeId => "keydb.cfg, V line matched by Volume ID",
            VukRoute::KeydbMediaKey => "keydb.cfg M field + the Volume ID, via AES-G",
            VukRoute::MkbLadder => "the disc's own MKB, from a Device Key",
            VukRoute::Hkd => "MakeMKV's HKD cache, a clear type-0x02 CPS unit key",
        }
    }
}

impl std::str::FromStr for VukRoute {
    type Err = String;
    /// Accepts the names in [`VukRoute::name`]. An unknown name lists the real
    /// ones rather than saying "invalid value", because the point of the flag
    /// is to pick from a set the user cannot be expected to have memorised.
    fn from_str(s: &str) -> Result<Self, String> {
        let want = s.trim().to_ascii_lowercase().replace('_', "-");
        VukRoute::ALL
            .into_iter()
            .find(|r| r.name() == want)
            .ok_or_else(|| {
                format!(
                    "unknown route {s:?} -- one of {}",
                    VukRoute::ALL.map(|r| r.name()).join(", ")
                )
            })
    }
}

/// One route's attempt: what it produced, or why it produced nothing.
///
/// Recorded for every route the search reached, so the report can say **where
/// each key came from** and what was consulted on the way — a bare key with no
/// account of its origin is exactly what this project refuses to hand back.
#[derive(Clone, Debug, Serialize)]
pub struct RouteAttempt {
    pub route: VukRoute,
    /// False when the route could not even be attempted (no keydb, no Volume ID,
    /// no Device Key) — which is a different fact from "attempted and found
    /// nothing".
    pub tried: bool,
    pub media_key: Option<String>,
    pub vuk: Option<String>,
    /// A CPS unit key this route produced directly (the HKD route). Kept apart
    /// from `vuk` because it is a different rung of the ladder, and reporting
    /// one as the other would make the derivation's provenance false. Not
    /// serialised: the route's own log names the candidate INDEX, and the key
    /// travels only where the derivation's unit-key list already does.
    #[serde(skip)]
    pub unit_key: Option<String>,
    /// Mandatory: a route that did nothing has to say why.
    pub note: String,
}

impl RouteAttempt {
    /// Did this route produce anything usable?
    pub fn hit(&self) -> bool {
        self.vuk.is_some() || self.unit_key.is_some()
    }
}

/// Where one particular value came from.
#[derive(Clone, Debug, Serialize)]
pub struct Origin {
    pub value: String,
    pub from: String,
}

/// The end-to-end answer, with everything it took to get there.
#[derive(Clone, Debug, Serialize)]
pub struct Derivation {
    /// The route that answered. **The first one that worked.**
    pub route: Option<VukRoute>,
    pub disc_id: Option<String>,
    pub mkb_id: Option<String>,
    /// The 24-bit selector MakeMKV's own key cache files this disc under.
    pub hkd_selector: Option<String>,
    /// The disc's encrypted unit keys -- the one value with no second source.
    pub enc_unit_keys: Vec<String>,
    pub unit_key_type: Option<u8>,
    /// Where this disc's MKB was filed. Set on every derivation that could read
    /// one, whichever route ended up answering — the dump is a backup of the
    /// disc, not a by-product of the ladder.
    pub mkb_dump: Option<MkbDump>,
    /// Every value, with the origin it came from.
    pub volume_id: Option<Origin>,
    pub media_key: Option<Origin>,
    pub vuk: Option<Origin>,
    pub unit_keys: Vec<String>,
    pub unit_keys_from: String,
    pub mkb_version: Option<u32>,
    pub generation: Option<u8>,
    /// `Some(true)` only when a unit key was **proved** to decrypt an Aligned
    /// Unit — not merely derived.
    pub verified: Option<bool>,
    /// Is the decrypted stream coherent MPEG-2 TS, not merely framed? Counts
    /// only -- see [`ldb_aacs::TsReport`].
    pub ts: Option<ldb_aacs::TsReport>,
    /// Every route the search reached, in the order it reached them. The search
    /// STOPS at the first hit, so the routes after it are absent rather than
    /// reported as failures they never were.
    pub attempts: Vec<RouteAttempt>,
    pub notes: Vec<String>,
}

/// What the caller already knows, so this function does not have to guess.
pub struct DeriveInputs<'a> {
    /// Read from the drive by LibreDrive, or supplied on the command line.
    pub volume_id: Option<Vec<u8>>,
    /// Where that Volume ID came from, for the report.
    pub volume_id_from: String,
    /// The catalogue. `None` forces the search past it.
    pub keydb: Option<&'a KeyDb>,
    /// Aligned Units to decrypt and check. The only thing that turns "derived"
    /// into "verified".
    ///
    /// Beyond counting sync bytes, the structural check in
    /// [`ldb_aacs::analyse_stream`] runs over the same units and lands in
    /// [`Derivation::ts`].
    ///
    /// A `Vec`, not a single unit: one unit passing could in principle be luck,
    /// and a run of them at 100 % against a negative control that fails is
    /// evidence. Nothing here is ever returned — see
    /// [`ldb_aacs::validate_unit_key`].
    pub sample_units: Vec<Vec<u8>>,
    /// Allow the from-scratch route (process the disc's own MKB with a Device
    /// Key). **AACS 1.x in practice**: no AACS 2.0 device key exists publicly,
    /// so on a UHD disc this route reports that and stops.
    pub try_mkb: bool,
    /// A VUK handed in on the command line (`--vuk`). Tried before every
    /// consultative route: when the caller already has the key — the HKD
    /// lane's derivation, another tool's run — re-deriving it would be
    /// theatre. Verified like every other candidate before it wins.
    pub supplied_vuk: Option<String>,
    /// Clear type-0x02 CPS unit keys from MakeMKV's HKD cache. The search tries
    /// them LAST, directly against a sampled Aligned Unit: they need no VUK, no
    /// Volume ID and no AKE, which is exactly why they are the fallback. Empty
    /// when the cache has none, or when `--no-hkd` disabled the route.
    pub hkd_unit_keys: Vec<[u8; 16]>,
    /// Force ONE route and refuse the rest (`--route`).
    ///
    /// The search normally stops at the first route that answers, which is what
    /// you want day to day and exactly what you do NOT want when the question is
    /// *"can this disc be opened without the catalogue?"*. Forcing a route turns
    /// the tool into an experiment: every other route reports itself skipped,
    /// with the reason naming the flag, so a failure is attributable.
    pub only: Option<VukRoute>,
    /// Read data keys from an AACS bus-encryption handshake (AKE), empty when
    /// none was run. On a BEE disc the sampled units are encrypted TWICE — by
    /// the author under the unit key, and by the drive on the way out — so a
    /// correct unit key alone still measures ~3% sync. The validator tries
    /// each key's bus-stripped variant and says which one answered; empty here
    /// makes the check identical to the pre-BEE behavior.
    pub bus_rdks: Vec<[u8; 16]>,
    /// What `/AACS/Content000.cer` byte 1 bit 7 says: `Some(false)` = the
    /// disc itself declares bus encryption OFF, so no bus layer can be present
    /// and the bus trials are skipped with a note; `Some(true)`/`None` (cert
    /// unreadable — the honest unknown) keeps the trials. makemkvcon's own
    /// predicate (`sub_5b1130`) is `bus key known AND this flag`.
    pub bus_encryption_enabled: Option<bool>,
}

fn attempt(route: VukRoute, note: impl Into<String>) -> RouteAttempt {
    RouteAttempt {
        route,
        tried: true,
        media_key: None,
        vuk: None,
        unit_key: None,
        note: note.into(),
    }
}

fn skipped(route: VukRoute, why: impl Into<String>) -> RouteAttempt {
    RouteAttempt {
        route,
        tried: false,
        media_key: None,
        vuk: None,
        unit_key: None,
        note: why.into(),
    }
}

/// Find this disc's keys. **The first route that works wins.**
///
/// # The order, and why it is this one
///
/// 1. **The store** — seen before; neither the drive nor the ladder is needed.
/// 2. **The keydb by disc id** — the unambiguous lookup. A title collides (six
///    entries in a real keydb are called `RESURRECTION`); an id does not.
/// 3. **The keydb by Volume ID**, then **its Media Key + the VID** — the same
///    catalogue reached two other ways, for rows keyed differently.
/// 4. **The disc's own MKB**, from a Device Key — the general case, which needs
///    no catalogue at all but does need a licensed key.
///
/// Cheap and certain first, expensive and general last. Each step that is
/// reached is recorded in [`Derivation::attempts`] with what it found or why it
/// found nothing; the steps after a hit are not attempted and are not listed,
/// because reporting them as failures would be a claim nobody made.
pub fn derive_disc_keys<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    store: &Store,
    inputs: &DeriveInputs<'_>,
) -> Derivation {
    let ids = disc_ids(vol);
    let mut mkb_note: Option<String> = None;
    let mut out = Derivation {
        route: None,
        disc_id: ids.keydb_id.clone(),
        mkb_id: ids.mkb_id.clone(),
        hkd_selector: ids.hkd_selector.map(|s| format!("{s:06x}")),
        enc_unit_keys: ids.enc_unit_keys.clone(),
        unit_key_type: ids.unit_key_type,
        // Filed FIRST, before any route runs. Every route is allowed to return
        // early -- the store route usually does, on the second sighting of a
        // disc -- so anything done after the ladder would only ever back up the
        // discs the ladder had to work hardest on. The bytes are already in
        // hand from `disc_ids`, so this costs no read.
        mkb_dump: ids
            .mkb
            .as_deref()
            .and_then(|bytes| match store.note_mkb(bytes) {
                Ok((sha1, path, fresh)) => Some(MkbDump { sha1, path, fresh }),
                // A cache that cannot be written is not a reason to refuse to
                // derive a key: say so in the notes and carry on.
                Err(e) => {
                    mkb_note = Some(format!("the MKB could not be filed: {e}"));
                    None
                }
            }),
        volume_id: inputs.volume_id.as_deref().map(|v| Origin {
            value: hex(v),
            from: inputs.volume_id_from.clone(),
        }),
        media_key: None,
        vuk: None,
        unit_keys: Vec::new(),
        unit_keys_from: String::new(),
        mkb_version: None,
        generation: None,
        verified: None,
        attempts: Vec::new(),
        ts: None,
        notes: Vec::new(),
    };
    out.notes.extend(mkb_note.take());

    // -- 0. the command line --------------------------------------------------
    // Before every consultative route: a VUK the caller supplied is tried
    // first and judged by the same measurement as anything derived here.
    if let Some(v) = &inputs.supplied_vuk {
        let mut a = attempt(VukRoute::Supplied, "passed in on the command line");
        a.vuk = Some(v.clone());
        if push_and_stop(&mut out, a, vol, inputs) {
            return finish(vol, out, inputs);
        }
    }

    // -- 1. the store -------------------------------------------------------
    let mut a = skipped(VukRoute::Store, "the store has not seen this disc");
    if let Some(rec) = out.disc_id.as_deref().and_then(|id| store.disc(id)) {
        a.tried = true;
        match &rec.vuk {
            Some(v) => {
                a.vuk = Some(v.clone());
                a.media_key = rec.media_key.clone();
                a.note = format!("seen before ({})", rec.derived_by);
            }
            None => a.note = "the store knows this disc but holds no VUK for it".into(),
        }
    }
    if push_and_stop(&mut out, a, vol, inputs) {
        return finish(vol, out, inputs);
    }

    // -- 2/3. the keydb, three ways -----------------------------------------
    match inputs.keydb {
        None => out
            .attempts
            .push(skipped(VukRoute::KeydbDiscId, "no keydb.cfg was supplied")),
        Some(db) => {
            let mut a = attempt(VukRoute::KeydbDiscId, "no keydb row carries this disc id");
            if let Some(id) = out
                .disc_id
                .as_deref()
                .and_then(|s| ldb_keystore::unhex(s).ok())
            {
                if let Some(v) = db.find_vuk_by_disc_id(&id) {
                    a.vuk = Some(hex(v));
                    a.note = "matched by disc id, SHA1(Unit_Key_RO.inf)".into();
                }
            }
            if push_and_stop(&mut out, a, vol, inputs) {
                return finish(vol, out, inputs);
            }

            match &inputs.volume_id {
                None => {
                    out.attempts.push(skipped(
                        VukRoute::KeydbVolumeId,
                        "no Volume ID, so this lookup cannot be made",
                    ));
                }
                Some(vid) => {
                    let entry = db.find_by_volume_id(vid);
                    let mut a = attempt(
                        VukRoute::KeydbVolumeId,
                        "no keydb row carries this Volume ID",
                    );
                    if let Some(e) = entry {
                        if let Some(v) = e.any_vuk() {
                            a.vuk = Some(hex(v));
                            a.note = format!("matched by Volume ID, row {:?}", e.title);
                        }
                    }
                    if push_and_stop(&mut out, a, vol, inputs) {
                        return finish(vol, out, inputs);
                    }

                    let mut a = attempt(
                        VukRoute::KeydbMediaKey,
                        "no keydb row for this Volume ID carries an M field",
                    );
                    if let Some(km) = entry.and_then(|e| e.any_media_key()) {
                        match ldb_aacs::volume_unique_key(km, vid) {
                            Ok(kvu) => {
                                a.media_key = Some(hex(km));
                                a.vuk = Some(hex(&kvu));
                                a.note = "Kvu = AES-G(Km from the keydb M field, VID)".into();
                            }
                            Err(e) => a.note = format!("AES-G failed: {e}"),
                        }
                    }
                    if push_and_stop(&mut out, a, vol, inputs) {
                        return finish(vol, out, inputs);
                    }
                }
            }
        }
    }

    // -- 4. the disc's own MKB, from a Device Key ---------------------------
    // Gated separately from the others because it is the expensive one: it
    // reads and processes the disc's MKB. `--route` must not pay for a route it
    // has already excluded.
    let a = if inputs.only.is_some_and(|r| r != VukRoute::MkbLadder) {
        skipped(VukRoute::MkbLadder, "excluded by --route")
    } else if inputs.try_mkb {
        mkb_route(ids.mkb.as_deref(), store, inputs, &mut out)
    } else {
        skipped(VukRoute::MkbLadder, "not attempted (--no-derive)")
    };
    if push_and_stop(&mut out, a, vol, inputs) {
        return finish(vol, out, inputs);
    }

    // -- 5. MakeMKV's clear HKD keys: the last resort ------------------------
    //
    // No VUK, no Volume ID, no AKE: each clear type-0x02 record IS a CPS unit
    // key, so the only question is whether it decrypts this disc's own bytes.
    // Bounded and early-exiting (see `ldb_hkd::trial_unit_key`), and the log
    // names the candidate's INDEX -- never the key.
    let a = if inputs.only.is_some_and(|r| r != VukRoute::Hkd) {
        skipped(VukRoute::Hkd, "excluded by --route")
    } else {
        hkd_route(&mut out, inputs)
    };
    if a.hit() {
        out.route = Some(VukRoute::Hkd);
        out.attempts.push(a);
        return out;
    }
    out.attempts.push(a);
    finish(vol, out, inputs)
}

/// Try the cached clear keys against one encrypted Aligned Unit.
///
/// On a hit this writes the key and its provenance into `out` (the route has
/// already proved them) and returns an attempt carrying the key; on a miss it
/// returns an attempt whose note carries the measured cost.
fn hkd_route(out: &mut Derivation, inputs: &DeriveInputs<'_>) -> RouteAttempt {
    if inputs.hkd_unit_keys.is_empty() {
        return skipped(
            VukRoute::Hkd,
            "the store holds no clear type-0x02 CPS unit keys",
        );
    }
    let Some(unit) = inputs
        .sample_units
        .iter()
        .find(|u| ldb_aacs::unit_is_encrypted(u))
    else {
        return skipped(
            VukRoute::Hkd,
            "no encrypted Aligned Unit was sampled, so a clear HKD key cannot be proved",
        );
    };
    let report = match ldb_hkd::trial_unit_key(
        &inputs.hkd_unit_keys,
        unit,
        ldb_hkd::TRIAL_MIN_SYNC,
    ) {
        Ok(r) => r,
        Err(e) => {
            let mut a = attempt(VukRoute::Hkd, format!("the trial could not run: {e}"));
            a.tried = false;
            return a;
        }
    };
    let ms = report.elapsed.as_secs_f64() * 1000.0;
    let Some(hit) = report.hit else {
        return attempt(
            VukRoute::Hkd,
            format!(
                "none of {} candidate(s) decrypted the sample unit ({:.2} ms, {} tried)",
                report.candidates, ms, report.tried
            ),
        );
    };
    let key = inputs.hkd_unit_keys[hit.index];
    let mut a = attempt(
        VukRoute::Hkd,
        format!(
            "candidate {} of {} decrypted the sample unit: {}/{} TS sync, {:.2} ms, {} tried",
            hit.index, report.candidates, hit.sync, hit.total, ms, report.tried
        ),
    );
    a.unit_key = Some(hex(&key));
    out.unit_keys = vec![hex(&key)];
    out.unit_keys_from = format!(
        "MakeMKV's HKD cache, clear type-0x02 candidate {} of {} -- proved against the sample \
         Aligned Unit ({}/{} TS sync)",
        hit.index, report.candidates, hit.sync, hit.total
    );
    out.verified = Some(true);
    // Sync bytes alone would not rule out a decryption that frames correctly
    // and carries rubbish; the same structural check every other route gets
    // (PES starts, continuity counters, PMT/PID shape) runs on the same unit.
    match ldb_aacs::analyse_stream(&key, &[(*unit).clone()]) {
        Ok(ts) => {
            out.notes.push(ts.verdict.clone());
            out.ts = Some(ts);
        }
        Err(e) => out.notes.push(format!("TS analysis: {e}")),
    }
    out.notes.push(format!(
        "the HKD clear-key trial decrypted the sample in {:.2} ms ({} key(s) tried, hit at index \
         {})",
        ms, report.tried, hit.index
    ));
    a
}

/// Record an attempt; return true when it answered and the search should stop.
fn push_and_stop<S: SectorSource>(
    out: &mut Derivation,
    a: RouteAttempt,
    vol: &mut UdfVolume<S>,
    inputs: &DeriveInputs<'_>,
) -> bool {
    // ONE place enforces `--route`, so a new route cannot be added that quietly
    // ignores it: whatever the route produced is discarded and replaced by a
    // skip whose reason names the flag.
    if inputs.only.is_some_and(|only| only != a.route) {
        out.attempts.push(skipped(a.route, "excluded by --route"));
        return false;
    }
    let mut a = a;
    let won = a
        .vuk
        .as_deref()
        .is_some_and(|v| vuk_verifies(vol, v, inputs));
    if !won && a.vuk.is_some() {
        // A key that does not decrypt the sample is not a working key, and
        // stopping here would report a route as WON that the measurement just
        // refuted (measured on ALIEN: the store's FindVUK-era record won the
        // search and every later route was never tried). Continue instead.
        a.note
            .push_str(" -- the key did NOT decrypt the sample unit");
        out.vuk = None;
    }
    if won {
        out.route = Some(a.route);
        out.vuk = Some(Origin {
            value: a.vuk.clone().expect("hit() checked it"),
            from: a.route.describe().into(),
        });
        if let Some(km) = &a.media_key {
            out.media_key = Some(Origin {
                value: km.clone(),
                from: a.route.describe().into(),
            });
        }
    }
    out.attempts.push(a);
    won
}

/// Does this VUK decrypt the sample units?
///
/// The same measurement [`finish`] reports, asked as a question so the route
/// search can reject a candidate instead of stopping on it. `None` = nothing
/// to judge (no samples, or `Unit_Key_RO.inf` unreadable) — the search then
/// keeps the historical first-hit behaviour rather than inventing a verdict.
fn vuk_verifies<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    vuk_hex: &str,
    inputs: &DeriveInputs<'_>,
) -> bool {
    if inputs.sample_units.is_empty() {
        return true; // nothing to judge: first hit wins, verified stays None
    }
    let Ok(vuk) = ldb_keystore::unhex(vuk_hex) else {
        return false;
    };
    let Ok(ukf) = read_file(vol, "/AACS/Unit_Key_RO.inf") else {
        return false;
    };
    let Ok(parsed) = ldb_aacs::parse_unit_key_file(&ukf) else {
        return false;
    };
    // The disc's own certificate gate: with bus encryption declared OFF the
    // bus-stripped variants are noise (see `finish` for the full note).
    let rdks: &[[u8; 16]] = if inputs.bus_encryption_enabled == Some(false) {
        &[]
    } else {
        &inputs.bus_rdks
    };
    let mut any_judged = false;
    for ek in &parsed.encrypted_keys {
        let Ok(k) = ldb_aacs::cps_unit_key(&vuk, ek) else {
            continue;
        };
        for unit in inputs
            .sample_units
            .iter()
            .filter(|u| ldb_aacs::unit_is_encrypted(u))
        {
            any_judged = true;
            if let Ok((v, _rdk)) = ldb_aacs::ake::validate_unit_key_bus(&k, unit, rdks) {
                if v.correct {
                    return true;
                }
            }
        }
    }
    !any_judged
}

/// Process the disc's own MKB with whatever Device Keys the store holds.
fn mkb_route(
    mkb: Option<&[u8]>,
    store: &Store,
    inputs: &DeriveInputs<'_>,
    out: &mut Derivation,
) -> RouteAttempt {
    // The bytes come from `disc_ids`, which read them to hash them. This used
    // to re-read the file off the drive, so a run that took this route read the
    // same MKB twice.
    let Some(mkb) = mkb else {
        return skipped(
            VukRoute::MkbLadder,
            "no MKB to process: /AACS/MKB_RO.inf is unreadable",
        );
    };
    let (block, _padding) = ldb_aacs::trim_mkb(mkb);
    let info = ldb_aacs::parse_mkb(block);
    out.mkb_version = info.version;
    out.generation = info
        .generation
        .map(|g| if g == Generation::Aacs2 { 2 } else { 1 });
    let gen = out.generation.unwrap_or(1);
    let dks = store.device_keys(gen);
    let pks = store.processing_keys(gen);
    if dks.is_empty() && pks.is_empty() {
        // The honest boundary, and the reason it is a SKIP rather than a
        // failure: the algorithm is here in full, the licensed input is not.
        return skipped(
            VukRoute::MkbLadder,
            format!(
                "the store holds no AACS {} keys, so the ladder has no input. The algorithm \
                 is implemented in full; what is missing is a licensed Device Key{}",
                if gen == 2 { "2.0" } else { "1.x" },
                if gen == 2 {
                    " -- and AACS 2.0 device keys are a distinct, un-leaked set, not \
                     derivable from AACS 1.x ones"
                } else {
                    ""
                }
            ),
        );
    }
    let mut a = attempt(VukRoute::MkbLadder, String::new());
    let res = match ldb_aacs::process(block, &dks, &pks) {
        Ok(r) => r,
        Err(e) => {
            a.note = format!("MKB processing failed: {e}");
            return a;
        }
    };
    out.notes.extend(res.notes.clone());
    let Some(km_hex) = res.media_key.clone() else {
        a.note = format!(
            "no Media Key verified after {} candidate(s) from {} device key(s) and {} \
             processing key(s) -- either they are revoked in MKB v{}, or none covers this \
             disc's subset-differences",
            res.candidates_tried,
            dks.len(),
            pks.len(),
            info.version.unwrap_or(0)
        );
        return a;
    };
    a.media_key = Some(km_hex.clone());
    let Some(vid) = &inputs.volume_id else {
        a.note = format!(
            "Media Key derived and VERIFIED via {}, but there is no Volume ID, so the ladder \
             stops one rung short of the VUK",
            res.device_key_note
        );
        return a;
    };
    match ldb_keystore::unhex(&km_hex).map(|km| ldb_aacs::volume_unique_key(&km, vid)) {
        Ok(Ok(kvu)) => {
            a.vuk = Some(hex(&kvu));
            a.note = format!(
                "Media Key derived and VERIFIED against the disc's own Verify Media Key \
                 Record via {}, then Kvu = AES-G(Km, VID)",
                res.device_key_note
            );
        }
        Ok(Err(e)) => a.note = format!("VUK: {e}"),
        Err(e) => a.note = format!("the derived Media Key is not valid hex: {e}"),
    }
    a
}

/// Unwrap the CPS unit keys and, if a sample unit was supplied, **prove** one
/// works.
fn finish<S: SectorSource>(
    vol: &mut UdfVolume<S>,
    mut out: Derivation,
    inputs: &DeriveInputs<'_>,
) -> Derivation {
    let Some(vuk_hex) = out.vuk.as_ref().map(|o| o.value.clone()) else {
        return out;
    };
    let Ok(vuk) = ldb_keystore::unhex(&vuk_hex) else {
        return out;
    };

    match read_file(vol, "/AACS/Unit_Key_RO.inf") {
        Ok(ukf) => match ldb_aacs::parse_unit_key_file(&ukf) {
            Ok(parsed) => {
                for ek in &parsed.encrypted_keys {
                    match ldb_aacs::cps_unit_key(&vuk, ek) {
                        Ok(k) => out.unit_keys.push(hex(&k)),
                        Err(e) => out.notes.push(format!("unit key: {e}")),
                    }
                }
                out.unit_keys_from =
                    "AES-128D(VUK, encrypted key) over /AACS/Unit_Key_RO.inf".into();
            }
            Err(e) => out.notes.push(format!("Unit_Key_RO.inf: {e}")),
        },
        Err(e) => out.notes.push(format!("no Unit_Key_RO.inf: {e}")),
    }

    // Deriving a key and PROVING it works are different claims, and only the
    // second may set `verified`.
    // Only encrypted units can prove a key; a clear one is skipped, not counted
    // against it.
    let judged: Vec<&Vec<u8>> = inputs
        .sample_units
        .iter()
        .filter(|u| ldb_aacs::unit_is_encrypted(u))
        .collect();
    // makemkvcon's own peel predicate (`sub_5b1130`): bus decryption applies
    // only when the bus key is known AND the disc's Content Certificate says
    // bus encryption is enabled. A certificate saying OFF is the disc's own
    // word that no bus layer exists — the bus-stripped variants are then noise,
    // and the trials run plain.
    let try_bus = inputs.bus_encryption_enabled != Some(false);
    let rdks: &[[u8; 16]] = if try_bus { &inputs.bus_rdks } else { &[] };
    match inputs.bus_encryption_enabled {
        Some(b) => out.notes.push(format!(
            "the content certificate says bus encryption is {}",
            if b { "ENABLED" } else { "disabled" }
        )),
        None => out.notes.push(
            "the content certificate is unreadable, so bus encryption is an honest unknown".into(),
        ),
    }
    if judged.is_empty() && !inputs.sample_units.is_empty() && !out.unit_keys.is_empty() {
        out.notes.push(format!(
            "none of the {} sampled Aligned Unit(s) is encrypted, so they cannot prove a key \
             either way",
            inputs.sample_units.len()
        ));
    }
    if !judged.is_empty() && !out.unit_keys.is_empty() {
        for k in &out.unit_keys {
            let Ok(kb) = ldb_keystore::unhex(k) else {
                continue;
            };
            let mut ok = 0usize;
            let (mut before_lo, mut before_hi) = (1.0f64, 0.0f64);
            let (mut after_lo, mut after_hi) = (1.0f64, 0.0f64);
            // Which read data key answered, per unit — so a mixed result is
            // visible instead of silently averaged.
            let mut rdks_used: Vec<Option<usize>> = Vec::new();
            let mut analysed: Vec<Vec<u8>> = Vec::new();
            for unit in &judged {
                let (v, rdk) = match ldb_aacs::ake::validate_unit_key_bus(&kb, unit, rdks) {
                    Ok(x) => x,
                    Err(_) => continue,
                };
                ok += usize::from(v.correct);
                before_lo = before_lo.min(v.encrypted_sync_ratio);
                before_hi = before_hi.max(v.encrypted_sync_ratio);
                after_lo = after_lo.min(v.decrypted_sync_ratio);
                after_hi = after_hi.max(v.decrypted_sync_ratio);
                rdks_used.push(rdk);
                // The structural analysis must see the same bytes the verdict
                // saw: bus-stripped where the strip is what made it valid.
                analysed.push(match rdk {
                    Some(i) => ldb_aacs::ake::bus_strip_candidates(unit, rdks)
                        .into_iter()
                        .find(|(idx, _)| *idx == i)
                        .map(|(_, b)| b)
                        .unwrap_or_else(|| unit.to_vec()),
                    None => (*unit).clone(),
                });
            }
            let n = judged.len();
            out.notes.push(format!(
                "{ok}/{n} encrypted Aligned Unit(s) decrypted to valid MPEG-2 TS -- sync {:.0}%-{:.0}% \
                 in the ciphertext, {:.0}%-{:.0}% after. (Nothing decrypted is kept: the plaintext \
                 is measured inside the validator and dropped.)",
                before_lo * 100.0,
                before_hi * 100.0,
                after_lo * 100.0,
                after_hi * 100.0
            ));
            if !rdks.is_empty() && rdks_used.iter().any(|r| r.is_some()) {
                let same = rdks_used.iter().all(|r| *r == rdks_used[0]);
                let rdk = rdks_used.iter().flatten().next().unwrap_or(&0);
                out.notes.push(format!(
                    "the bus layer was {} -- stripped with read data key {rdk}{}",
                    if rdks_used.iter().all(|r| r.is_some()) {
                        "present on every unit"
                    } else {
                        "present on some units"
                    },
                    if same {
                        ""
                    } else {
                        " (and different keys answered different units -- unexplained)"
                    }
                ));
            }
            // ALL of them, not most: a key that decrypts 99 of 100 units is not
            // a key that works, it is a measurement that needs explaining.
            if ok == n && n > 0 {
                // Sync bytes alone would not rule out a decryption that frames
                // correctly and carries rubbish, so ask the harder question too.
                match ldb_aacs::analyse_stream(&kb, &analysed) {
                    Ok(ts) => {
                        out.notes.push(ts.verdict.clone());
                        out.ts = Some(ts);
                    }
                    Err(e) => out.notes.push(format!("TS analysis: {e}")),
                }
                out.verified = Some(true);
                return out;
            }
        }
        out.verified = Some(false);
    }
    out
}

/// Turn a finished derivation into the record the store keeps.
pub fn as_record(d: &Derivation, title: &str, volume_label: &str) -> DiscRecord {
    DiscRecord {
        title: title.to_string(),
        volume_label: volume_label.to_string(),
        mkb_sha1: d.mkb_id.clone(),
        hkd_selector: d.hkd_selector.clone(),
        enc_unit_keys: d.enc_unit_keys.clone(),
        unit_key_type: d.unit_key_type,
        mkb_version: d.mkb_version,
        mkb_type: None,
        generation: d.generation,
        vid: d.volume_id.as_ref().map(|o| o.value.clone()),
        media_key: d.media_key.as_ref().map(|o| o.value.clone()),
        vuk: d.vuk.as_ref().map(|o| o.value.clone()),
        unit_keys: d.unit_keys.clone(),
        // The catalogue-only fields. A derivation measures the disc; it does
        // not know a release date, and `volume_size`/`media` are transcriptions
        // of what a catalogue said rather than anything we read off the drive.
        // Left unset so `merge` keeps whatever an import already learned --
        // writing `Some(..)` from a guess would overwrite a stated fact.
        date: None,
        volume_size: None,
        media: None,
        main_playlist: None,
        protections: Vec::new(),
        // A derivation MEASURES the disc, so it never writes the catalogue's
        // "this row is doubtful" flags: `verified` is where a measurement's
        // verdict goes, and it is a stronger claim than either of these.
        validated: None,
        note: String::new(),
        derived_by: d
            .route
            .map(|r| r.describe().to_string())
            .unwrap_or_default(),
        // Derived here, so it belongs to no catalogue.
        source: None,
        verified: d.verified,
        first_seen: String::new(),
        last_seen: String::new(),
    }
}
