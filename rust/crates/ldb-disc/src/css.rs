//! CSS on a **live drive**: the handshake, the keys, and a descrambling
//! sector source.
//!
//! `ldb-css` is the arithmetic and `ldb-mmc::key` is the wire; this is where
//! they meet, and it is the only file in the project that knows both.
//!
//! # The thing that surprises people about CSS
//!
//! AACS lets you read the ciphertext and withholds the key. **CSS withholds the
//! sectors.** A compliant drive answers `READ(12)` over a scrambled region with
//! `5/6F/03 READ OF SCRAMBLED SECTOR WITHOUT AUTHENTICATION` and returns
//! nothing at all, so on a DVD there is no "rip it now, decrypt it later" —
//! authentication is a precondition of the *read*, not of the decryption.
//!
//! That is why [`CssSectors`] exists as a sector source rather than a
//! post-processing pass over a dump: the descrambling and the reading have to
//! happen on the same authenticated session.
//!
//! # Why the title key is fetched per file, not per sector
//!
//! `REPORT KEY` format 4 answers "which key covers this LBA", and the answer is
//! constant across a whole title — but the drive will not tell you how far the
//! answer extends. Asking per sector would cost one SCSI command per 2 KiB.
//! libdvdread's rule is to ask once per file opened, and libdvdcss caches by
//! start block; the rule here is the same idea expressed as a **discontinuity**:
//! ask again whenever a read does not continue where the last one stopped.
//! Sequential reading of a VOB then costs exactly one `REPORT KEY`, and every
//! seek — which is what crossing into another title looks like — refreshes it.

use ldb_css::auth::{self, KeyKind};
use ldb_css::Key;
use ldb_mmc::key::{self as mmckey, Agid, Copyright};
use ldb_scsi::ReadyDrive;
use ldb_udf::SectorSource as _;

/// A CSS failure, kept apart from a general drive failure.
///
/// Every variant names something a user can act on. "Authentication failed" is
/// deliberately three different errors here, because a drive that will not
/// grant an AGID, a drive whose `key1` no variant reproduces, and a disc whose
/// key block no published player key opens are three unrelated problems with
/// three unrelated remedies.
#[derive(Debug, thiserror::Error)]
pub enum CssDriveError {
    #[error("the drive would not grant an authentication slot (AGID): {0}")]
    NoAgid(String),
    #[error(
        "the drive's key1 matches none of the 32 CSS variants -- it is not \
             authenticating as a CSS device"
    )]
    DriveWouldNotAuthenticate,
    #[error("the drive rejected our key2: it did not accept us as a licensed player")]
    HostRejected(String),
    #[error("{0}")]
    Drive(String),
    #[error("{0}")]
    Css(#[from] ldb_css::CssError),
}

impl From<ldb_mmc::DiscError> for CssDriveError {
    fn from(e: ldb_mmc::DiscError) -> Self {
        CssDriveError::Drive(e.to_string())
    }
}

/// An established CSS session: the drive has accepted us, and we hold the keys.
///
/// There is no way to build one except by completing the handshake, so a
/// descrambler cannot be handed a bus key that was never agreed — the same
/// reasoning as `ReadyDrive` for medium readiness.
#[derive(Debug)]
pub struct CssSession {
    agid: Agid,
    /// Which of the 32 algorithm variants this drive chose.
    pub variant: usize,
    pub bus_key: Key,
    /// The drive's own authentication success flag, recorded but not obeyed.
    pub asf: bool,
    /// The disc key, and which published player key opened it.
    pub disc_key: Option<ldb_css::DiscKeyFound>,
    /// Every step, in order, for `--verbose` and for the record.
    pub log: Vec<String>,
}

impl CssSession {
    /// Run the full mutual authentication and recover the disc key.
    ///
    /// The disc key is fetched here rather than lazily because it needs the
    /// same AGID and the AGID is a scarce, leakable resource: doing all the
    /// authenticated work in one place means one slot is taken once.
    pub fn open(drive: &mut ReadyDrive<'_>) -> Result<Self, CssDriveError> {
        let mut log = Vec::new();

        let agid =
            mmckey::agid(drive.as_drive()).map_err(|e| CssDriveError::NoAgid(e.to_string()))?;
        log.push(format!("granted {agid}"));

        // Our challenge goes on the wire REVERSED. This is not decoration: the
        // MMC structure carries the challenge most-significant byte first while
        // the cipher indexes it least-significant first, and getting it the
        // wrong way round produces a key1 that no variant matches — which reads
        // exactly like a drive refusing to authenticate.
        let mut wire = [0u8; 10];
        for i in 0..10 {
            wire[9 - i] = auth::HOST_CHALLENGE[i];
        }
        mmckey::send_key(drive.as_drive(), mmckey::KeyFormat::Challenge, agid, &wire).map_err(
            |e| {
                mmckey::invalidate_agid(drive.as_drive(), agid.slot());
                CssDriveError::Drive(e.to_string())
            },
        )?;
        log.push("sent our challenge".into());

        let d = mmckey::report_key(drive.as_drive(), mmckey::KeyFormat::Key1, agid.slot(), 0)
            .map_err(|e| {
                mmckey::invalidate_agid(drive.as_drive(), agid.slot());
                CssDriveError::Drive(e.to_string())
            })?;
        if d.len() < 9 {
            mmckey::invalidate_agid(drive.as_drive(), agid.slot());
            return Err(CssDriveError::Drive(format!(
                "REPORT KEY key1: returned {} B, need 9",
                d.len()
            )));
        }
        let mut key1 = [0u8; 5];
        for i in 0..5 {
            key1[i] = d[4 + (4 - i)];
        }

        let Some(variant) = auth::find_variant(&auth::HOST_CHALLENGE, &key1) else {
            mmckey::invalidate_agid(drive.as_drive(), agid.slot());
            return Err(CssDriveError::DriveWouldNotAuthenticate);
        };
        log.push(format!("drive authenticated with variant {variant}"));

        let d = mmckey::report_key(
            drive.as_drive(),
            mmckey::KeyFormat::Challenge,
            agid.slot(),
            0,
        )
        .map_err(|e| {
            mmckey::invalidate_agid(drive.as_drive(), agid.slot());
            CssDriveError::Drive(e.to_string())
        })?;
        if d.len() < 14 {
            mmckey::invalidate_agid(drive.as_drive(), agid.slot());
            return Err(CssDriveError::Drive(format!(
                "REPORT KEY challenge: returned {} B, need 14",
                d.len()
            )));
        }
        let mut their_challenge = [0u8; 10];
        for i in 0..10 {
            their_challenge[i] = d[4 + (9 - i)];
        }

        let key2 = auth::crypt_key(KeyKind::Key2, variant, &their_challenge);
        let mut wire2 = [0u8; 5];
        for i in 0..5 {
            wire2[4 - i] = key2[i];
        }
        mmckey::send_key(drive.as_drive(), mmckey::KeyFormat::Key2, agid, &wire2).map_err(|e| {
            mmckey::invalidate_agid(drive.as_drive(), agid.slot());
            CssDriveError::HostRejected(e.to_string())
        })?;
        log.push("drive accepted our key2".into());

        // The bus key is derived from both halves and never travels.
        let mut both = [0u8; 10];
        both[..5].copy_from_slice(&key1);
        both[5..].copy_from_slice(&key2);
        let bus_key = auth::crypt_key(KeyKind::Bus, variant, &both);

        // Ask the drive to confirm, and RECORD the answer rather than acting on
        // it. A clear flag here is worth seeing, but it is not the verdict: the
        // disc-key block below is self-verifying (entry 0 is the disc key
        // encrypted with itself), so a bus key that is actually wrong cannot
        // survive it, while a drive with an idiosyncratic ASF still works.
        let asf = match mmckey::asf(drive.as_drive(), agid) {
            Ok(true) => {
                log.push("authentication success flag set".into());
                true
            }
            Ok(false) => {
                log.push(
                    "authentication success flag is CLEAR -- the drive completed the \
                     handshake without declaring the session authenticated"
                        .into(),
                );
                false
            }
            Err(e) => {
                log.push(format!("could not read the ASF ({e})"));
                false
            }
        };

        let mut session = CssSession {
            agid,
            variant,
            bus_key,
            asf,
            disc_key: None,
            log,
        };
        session.load_disc_key(drive);
        Ok(session)
    }

    /// Fetch and open the disc-key block. Recorded as a log line either way.
    ///
    /// A disc can be CSS-stamped with no key block at all (some are), and that
    /// is not an error — the title keys the drive reports are then already
    /// usable. So this never fails the session; it records what happened.
    fn load_disc_key(&mut self, drive: &mut ReadyDrive<'_>) {
        match mmckey::disc_key_block(drive, self.agid) {
            Ok(mut block) => {
                auth::unobfuscate(&self.bus_key, &mut block);
                match ldb_css::disc_key(&block) {
                    Ok(found) => {
                        self.log.push(format!(
                            "disc key opened by published player key #{} at block position {}",
                            found.player, found.position
                        ));
                        self.disc_key = Some(found);
                    }
                    Err(e) => self.log.push(format!("disc-key block unusable: {e}")),
                }
            }
            Err(e) => self.log.push(format!("no disc-key block: {e}")),
        }
    }

    /// The title key covering `lba`, unwrapped and ready to descramble with.
    ///
    /// `Ok(None)` means the drive says this region carries **no** copyright
    /// protection (`CPM` clear) — a real and common answer, not a failure, and
    /// one that must not be turned into a key that scrambles clear sectors.
    pub fn title_key_at(
        &self,
        drive: &mut ReadyDrive<'_>,
        lba: u32,
    ) -> Result<Option<Key>, CssDriveError> {
        let reported = mmckey::title_key(drive.as_drive(), self.agid, lba)?;
        if !reported.cpm {
            return Ok(None);
        }
        let mut wrapped = reported.wrapped;
        auth::unobfuscate(&self.bus_key, &mut wrapped);
        // With no disc key the reported value cannot be unwrapped. Say so
        // rather than returning the wrapped bytes, which would descramble into
        // noise that looks like a corrupt disc.
        let Some(disc) = self.disc_key else {
            return Err(CssDriveError::Css(ldb_css::CssError::NoPlayerKey));
        };
        Ok(Some(ldb_css::title_key(&disc.key, &wrapped)))
    }

    /// Give the slot back. Cheap politeness that costs a wedged drive later.
    pub fn close(self, drive: &mut ReadyDrive<'_>) {
        mmckey::invalidate_agid(drive.as_drive(), self.agid.slot());
    }
}

/// Is this disc CSS-scrambled at all? One command, no AGID.
///
/// # Why a refusal here is not an answer
///
/// MEASURED on the LG BU40N: this drive answers the copyright structure with
/// `5/6F/01 COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT PRESENT` on a disc
/// that is unmistakably CSS-scrambled (its content sectors are refused with
/// `6F/03`). So the structure is an **optimisation, not a gate** -- a `Yes` is
/// worth acting on and a `No` is worth acting on, but an error means only that
/// this drive will not say, and the handshake must still be tried.
pub fn copyright(drive: &mut ReadyDrive<'_>) -> Result<Copyright, CssDriveError> {
    Ok(mmckey::copyright(drive)?)
}

/// What the disc says about protection, when it will say anything.
///
/// Three outcomes, and they are genuinely different: an explicit "no
/// protection" means skip the handshake, an explicit protection type means run
/// it, and a refusal means run it anyway and find out.
#[derive(Clone, Debug)]
pub enum ProtectionDeclaration {
    /// The drive answered: this is what the disc declares.
    Declared(Copyright),
    /// The drive would not answer, and said why.
    Unavailable(String),
}

impl ProtectionDeclaration {
    /// Read it, never failing.
    pub fn read(drive: &mut ReadyDrive<'_>) -> Self {
        match copyright(drive) {
            Ok(c) => ProtectionDeclaration::Declared(c),
            Err(e) => ProtectionDeclaration::Unavailable(e.to_string()),
        }
    }

    /// Should the CSS handshake be attempted?
    ///
    /// Only a positive statement of "no copy protection" says no. Everything
    /// else -- a declared scheme, or a drive that will not answer -- says try.
    pub fn worth_authenticating(&self) -> bool {
        !matches!(self, ProtectionDeclaration::Declared(c) if c.protection == 0)
    }

    pub fn describe(&self) -> String {
        match self {
            ProtectionDeclaration::Declared(c) => c.describe(),
            ProtectionDeclaration::Unavailable(why) => {
                format!("nothing -- the drive would not answer ({why})")
            }
        }
    }
}

/// The sector source **every** disc command reads through.
///
/// It wraps `DriveSectors` and descrambles CSS on the way past. The session is
/// an `Option` on purpose: a Blu-ray, a pressed DVD with no protection and a
/// CSS disc all use this one type, so `ls`, `cat`, `extract`, `dump`, `rip`,
/// the IFO parser and the BD-J scanner get DVD support **by having nothing to
/// change**. A second "DVD path" alongside the existing one is exactly how two
/// readers drift until one of them is quietly wrong.
///
/// With `session: None` this is a pure pass-through and costs one branch per
/// sector.
pub struct CssSectors<'a, 'd> {
    inner: ldb_mmc::DriveSectors<'a, 'd>,
    session: Option<CssSession>,
    /// The key in force. Cleared by a region change or a seek.
    current: Option<Key>,
    next_lba: Option<u64>,
    /// Keys recovered by CRACKING, kept by the LBA the region started at.
    /// Asking the drive is one command; cracking is a scan, so only the
    /// expensive answer is worth caching.
    cracked: std::collections::BTreeMap<u64, Key>,
    /// Set once the drive has refused a title key, so the next region does not
    /// pay for the same refusal again.
    drive_gives_no_keys: Option<String>,
    /// Counters for the report: a run that descrambled nothing is worth seeing.
    pub descrambled: usize,
    pub clear: usize,
    pub key_fetches: usize,
    pub cracks: usize,
    pub sectors_attacked: usize,
    /// Sectors whose header said "scrambled" while the drive said the region
    /// carries no protection. Copied through untouched, and counted, because
    /// silently choosing either side of that disagreement produces a file that
    /// looks fine and is not.
    pub unprotected_regions: usize,
    /// Every key decision, in order, for the report.
    pub notes: Vec<String>,
}

/// How many sectors a crack may scan before giving up on a region.
///
/// libdvdcss scans to the end of the title. That is unbounded and, on a drive
/// that answers every read, indistinguishable from a hang. 20 000 sectors is
/// 40 MiB -- far more than the few hundred a pattern attack normally needs, and
/// still under a second of reading.
const CRACK_BUDGET: usize = 20_000;

/// Sectors per read while cracking. Large enough that the scan is one
/// sequential stream rather than 20 000 commands.
const CRACK_CHUNK: usize = 64;

impl<'a, 'd> CssSectors<'a, 'd> {
    /// A CSS-aware source.
    pub fn new(inner: ldb_mmc::DriveSectors<'a, 'd>, session: Option<CssSession>) -> Self {
        Self {
            inner,
            session,
            current: None,
            next_lba: None,
            cracked: std::collections::BTreeMap::new(),
            drive_gives_no_keys: None,
            descrambled: 0,
            clear: 0,
            key_fetches: 0,
            cracks: 0,
            sectors_attacked: 0,
            unprotected_regions: 0,
            notes: Vec::new(),
        }
    }

    /// A pass-through source: no disc protection, or none we can act on.
    pub fn plain(inner: ldb_mmc::DriveSectors<'a, 'd>) -> Self {
        Self::new(inner, None)
    }

    pub fn session(&self) -> Option<&CssSession> {
        self.session.as_ref()
    }

    /// The gated drive underneath, for commands that are not sector reads.
    ///
    /// The bus-encryption (AKE) flow needs the drive while the filesystem
    /// reader owns it — the same reason [`ldb_mmc::DriveSectors::drive_mut`]
    /// exists one layer down.
    pub fn drive_mut(&mut self) -> &mut ldb_scsi::ReadyDrive<'d> {
        self.inner.drive_mut()
    }

    /// A one-line summary for the tool's report, or `None` when CSS never
    /// entered into it.
    pub fn summary(&self) -> Option<String> {
        self.session.as_ref()?;
        let mut s = format!(
            "CSS: {} sector(s) descrambled, {} already clear, {} key(s) from the drive, \
             {} key(s) cracked from ciphertext",
            self.descrambled, self.clear, self.key_fetches, self.cracks
        );
        if self.unprotected_regions > 0 {
            s.push_str(&format!(
                "; {} scrambled sector(s) lay in a region the drive calls unprotected and \
                 were copied through AS-IS",
                self.unprotected_regions
            ));
        }
        Some(s)
    }

    /// The key for a region beginning at `lba`, by whichever route answers.
    ///
    /// # The order, and why
    ///
    /// 1. **Ask the drive.** One `REPORT KEY`, exact, and it names the region
    ///    boundary implicitly. Free when it works.
    /// 2. **Attack the sector in hand.** If the drive refuses -- a region
    ///    mismatch, most often -- this sector may already carry enough
    ///    repeating plaintext to solve. One attack, microseconds.
    /// 3. **Reuse a key already cracked earlier on the disc.** A DVD's title
    ///    key covers a whole title set, so the previous one usually still
    ///    applies; step 2 runs first precisely so a region with a *different*
    ///    key overrides the reuse rather than inheriting a wrong one.
    /// 4. **Scan forward and crack.** Seconds, and only when nothing else
    ///    answered.
    fn key_for(&mut self, lba: u64, sector: &[u8]) -> Result<Option<Key>, ldb_udf::UdfError> {
        if self.drive_gives_no_keys.is_none() {
            self.key_fetches += 1;
            // The session and the drive are both reachable through `self`, and
            // `title_key_at` needs one while borrowing the other. Moving the
            // session aside for the call is how that is said without `unsafe`;
            // it is put back on every path.
            let taken = self.session.take().expect("only called with a session");
            let asked = taken.title_key_at(self.inner.drive_mut(), lba as u32);
            self.session = Some(taken);
            match asked {
                Ok(Some(k)) => {
                    self.notes
                        .push(format!("LBA {lba}: title key from the drive"));
                    return Ok(Some(k));
                }
                Ok(None) => {
                    self.unprotected_regions += 1;
                    return Ok(None);
                }
                Err(e) => {
                    // Recorded ONCE, then remembered: a drive with no region set
                    // refuses every title key, and repeating the refusal per
                    // region would bury the one line that explains the disc.
                    let why = e.to_string();
                    self.notes.push(format!(
                        "the drive will not report title keys ({why}) -- recovering them from \
                         the ciphertext instead, which needs no region and spends nothing"
                    ));
                    self.drive_gives_no_keys = Some(why);
                }
            }
        }

        // 2. The sector in hand.
        self.sectors_attacked += 1;
        if let Some(k) = ldb_css::crack::attack_pattern(sector) {
            if self.cracked.values().all(|v| *v != k) {
                self.notes
                    .push(format!("LBA {lba}: title key cracked from this sector"));
                self.cracks += 1;
            }
            self.cracked.insert(lba, k);
            return Ok(Some(k));
        }

        // 3. A key already cracked earlier and still plausible.
        if let Some((from, k)) = self
            .cracked
            .range(..=lba)
            .next_back()
            .map(|(a, b)| (*a, *b))
        {
            self.notes
                .push(format!("LBA {lba}: reusing the key cracked at LBA {from}"));
            return Ok(Some(k));
        }

        // 4. Scan.
        self.scan_and_crack(lba)
    }

    /// Read forward from `lba` and attack until two sectors agree.
    fn scan_and_crack(&mut self, lba: u64) -> Result<Option<Key>, ldb_udf::UdfError> {
        let bs = self.inner.block_size();
        let mut cracker = ldb_css::crack::Cracker::new();
        let mut at = lba;
        let mut outcome = None;
        while cracker.scanned() < CRACK_BUDGET && outcome.is_none() {
            // A read failure ENDS the scan rather than failing the whole read:
            // running off the end of the recorded area is the normal way a
            // title finishes, and it is not an error about this sector.
            let Ok(chunk) = self.inner.read(at, CRACK_CHUNK) else {
                break;
            };
            if chunk.is_empty() {
                break;
            }
            for s in chunk.chunks(bs) {
                if let Some(o) = cracker.feed(s) {
                    outcome = Some(o);
                    break;
                }
            }
            at += (chunk.len() / bs) as u64;
        }
        let outcome = outcome.unwrap_or_else(|| cracker.finish());
        match outcome {
            ldb_css::crack::CrackOutcome::Found {
                key,
                agreements,
                sectors_scanned,
                attacked,
            } => {
                self.cracks += 1;
                self.sectors_attacked += attacked;
                self.notes.push(format!(
                    "LBA {lba}: title key cracked from the ciphertext -- {agreements} \
                     sector(s) agreed, after scanning {sectors_scanned} and attacking {attacked}"
                ));
                self.cracked.insert(lba, key);
                Ok(Some(key))
            }
            ldb_css::crack::CrackOutcome::NothingScrambled { sectors_scanned } => {
                self.notes.push(format!(
                    "LBA {lba}: nothing scrambled in {sectors_scanned} sector(s)"
                ));
                Ok(None)
            }
            ldb_css::crack::CrackOutcome::Failed {
                sectors_scanned,
                attacked,
            } => {
                // CLASSIFIED, not just described: the drive would not hand
                // over a title key and the crack could not recover one, so
                // these bytes are protected -- not scratched, not a drive that
                // fell off the bus. A caller can now say which without parsing
                // this sentence.
                Err(ldb_udf::UdfError::Read {
                    kind: ldb_udf::ReadFailure::Protection,
                    message: format!(
                        "LBA {lba}: the drive will not report a title key ({}) and none could be \
                     recovered from the ciphertext -- {sectors_scanned} sector(s) scanned, \
                     {attacked} attacked. These bytes stay scrambled.",
                        self.drive_gives_no_keys
                            .as_deref()
                            .unwrap_or("no reason recorded")
                    ),
                })
            }
        }
    }
}

impl ldb_udf::SectorSource for CssSectors<'_, '_> {
    fn block_size(&self) -> usize {
        self.inner.block_size()
    }

    fn begin_region(&mut self) {
        self.current = None;
        self.next_lba = None;
    }

    fn read(&mut self, lba: u64, count: usize) -> Result<Vec<u8>, ldb_udf::UdfError> {
        let bs = self.inner.block_size();
        let mut data = self.inner.read(lba, count)?;
        if self.session.is_none() {
            return Ok(data);
        }

        // A read that does not continue the last one is a seek, and a seek may
        // have landed in a different title.
        if self.next_lba != Some(lba) {
            self.current = None;
        }

        for i in 0..count {
            let at = i * bs;
            let Some(sector) = data.get(at..at + bs) else {
                break;
            };
            if !ldb_css::is_scrambled_pack(sector) {
                self.clear += 1;
                continue;
            }
            if self.current.is_none() {
                // The sector is copied out because `key_for` reads more sectors
                // through `self`, which cannot happen while `data` is borrowed.
                let sample = sector.to_vec();
                match self.key_for(lba + i as u64, &sample)? {
                    Some(k) => self.current = Some(k),
                    None => continue,
                }
            }
            if let Some(k) = self.current {
                let Some(sector) = data.get_mut(at..at + bs) else {
                    break;
                };
                ldb_css::unscramble(&k, sector).map_err(|e| ldb_udf::UdfError::Read {
                    kind: ldb_udf::ReadFailure::Other,
                    message: e.to_string(),
                })?;
                self.descrambled += 1;
            }
        }
        self.next_lba = Some(lba + count as u64);
        Ok(data)
    }
}
