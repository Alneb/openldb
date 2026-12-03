//! Bus encryption (BEE): the drive's own layer on top of the author's.
//!
//! On a UHD disc whose flags say bus encryption is enabled, a LibreDrive-mode
//! drive hands out sectors that are encrypted **twice**: by the author under
//! the CPS unit key, and by the drive on the way out under a key only an
//! authenticated host holds. A correct VUK then still measures ~3% sync —
//! indistinguishable from a wrong key, which is exactly the trap: ALIEN's
//! stored key was reported "verified NO" although it was right (session-055).
//!
//! The rule here is **no speculation**: the AKE changes drive state (it takes
//! an AGID and puts the drive into an authenticated mode), so it is run only
//! when the evidence asks for it — a key that exists, a unit that declares
//! itself encrypted, and a decryption that stays noise. When the bus-stripped
//! variant then validates, the same read data key is used for the whole
//! extraction; when it does not, nothing on the drive was changed by trying.

use std::path::Path;

/// The AKE outcome: read data keys plus the handshake's narration.
///
/// The session is closed **before** this returns. The AGID must not outlive
/// the command — a drive left in an authenticated state keeps wrapping reads
/// for whoever asks next, and there is no clean way to hand a `Session` across
/// a volume that owns the drive. Whether the drive stops or keeps encrypting
/// after the release is its own decision: both are handled, because every bus
/// strip is chosen by measurement per unit, and a drive that stopped produces
/// units that validate raw.
pub struct BusKeys {
    /// The data keys in structure order: the read key first, the write key
    /// second. Both arrive AES-128E-wrapped under the bus key and are returned
    /// decrypted; only the read key can unwrap the drive's bus layer.
    pub rdks: Vec<[u8; 16]>,
    /// The AKE's own narration, for the report.
    pub log: Vec<String>,
}

impl BusKeys {
    /// Run the handshake, if the store carries a host key pair to run it with.
    ///
    /// `Err` means "the AKE could not even be attempted or failed" — the caller
    /// says so and moves on; a bus-encrypted disc with no host key pair is a
    /// dead end this function makes explicit, not a crash.
    pub fn acquire(drive: &mut dyn ldb_scsi::Drive, store_root: &Path) -> Result<Self, String> {
        let db = ldb_aacs::keydb::load(store_root.join("keydb.cfg"))
            .map_err(|e| format!("keydb.cfg: {e}"))?;
        let Some(hc) = db.host_certs.first() else {
            return Err(
                "no host certificate in keydb.cfg (an HC line) -- the AKE cannot run".into(),
            );
        };
        let keys = ldb_aacs::ake::HostKeys {
            cert: &hc.cert,
            private_key: &hc.private_key,
        };
        if !keys.agree() {
            return Err("HOST_PRIV_KEY does not match HOST_CERT".into());
        }
        let session = ldb_aacs::ake::authenticate(drive, &keys)
            .map_err(|e| format!("the AKE handshake failed: {e}"))?;
        let mut log = session.log.clone();
        log.push(format!(
            "AGID {} granted; drive certificate {}",
            session.agid,
            if session.drive_cert_verified {
                "verified"
            } else {
                "NOT verified against the AACS LA"
            }
        ));
        let rdks = match ldb_aacs::ake::read_data_keys(drive, &session) {
            Ok(k) => {
                vec![
                    k[..16].try_into().expect("16 of 32"),
                    k[16..32].try_into().expect("16 of 32"),
                ]
            }
            Err(e) => {
                ldb_aacs::ake::close(drive, &session);
                return Err(format!("READ DATA KEYS: {e}"));
            }
        };
        log.push(format!("{} read data key(s) acquired", rdks.len()));
        ldb_aacs::ake::close(drive, &session);
        log.push(
            "the AGID released -- later reads may or may not stay wrapped, and the \
                  per-unit measurement handles either"
                .into(),
        );
        Ok(Self { rdks, log })
    }
}
