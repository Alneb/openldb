//! **AACS drive-host authentication** — the handshake a *compliant* drive
//! demands before it will say anything about a disc.
//!
//! # Why this exists when LibreDrive already works
//!
//! LibreDrive removes the entity that would demand an AKE: with the drive's own
//! microcode replaced, sectors come off raw and the Volume ID is read through a
//! vendor peek. That is why this project got as far as it did without ever
//! authenticating. But it only works on the drives whose records `sdf.bin`
//! carries, and it is not what a *compliant* drive does. This module is the
//! other path: the one every licensed player takes, and the only one available
//! on a drive LibreDrive cannot unlock.
//!
//! It is also the prerequisite for **bus encryption** (`BEE` — 9.9 % of the
//! discs in the community keydb): a bus-encrypted disc hands the host content
//! that is *additionally* encrypted on the wire, under a key derived from this
//! handshake. Without the handshake there is no bus key, and without the bus
//! key a correct content key still yields noise.
//!
//! # The exchange
//!
//! The handshake is five commands, all `REPORT KEY` / `SEND KEY` in the AACS key
//! class ([`ldb_mmc::aacs`]):
//!
//! ```text
//!   1. REPORT KEY  format 0x00  -> an AGID (an authentication slot)
//!   2. SEND   KEY  format 0x01  <- host nonce (20) || host certificate (92)
//!   3. REPORT KEY  format 0x01  -> drive nonce (20) || drive certificate (92)
//!   4. REPORT KEY  format 0x02  -> drive key point (40) || drive signature (40)
//!        the signature is over  host nonce || drive key point,
//!        under the public key inside the DRIVE's certificate
//!   5. SEND   KEY  format 0x02  <- host key point (40) || host signature (40)
//!        the signature is over  drive nonce || host key point,
//!        under our HOST private key
//!
//!   bus key = low 128 bits of the x-coordinate of  host scalar · drive point
//!
//!   6. READ DISC STRUCTURE format 0x80 -> Volume ID (16) || CMAC (16)
//!   7. READ DISC STRUCTURE format 0x84 -> read key (16) || write key (16),
//!        each encrypted with the bus key using AES-128E
//! ```
//!
//! The identifiers and data keys are **not** `REPORT KEY` formats: they are
//! `READ DISC STRUCTURE`'s 8-bit formats, and sending them through 0xA4 asks a
//! different question entirely (audit A1).
//!
//! Each side proves it holds the private half of a certified key **and** binds
//! the proof to the other side's nonce, so neither exchange can be replayed.
//!
//! # The certificate layout was derived here, not copied
//!
//! A host certificate is 92 bytes. Where its public key sits was established
//! from the repository's own data: `keydb.cfg` carries `HOST_PRIV_KEY` and
//! `HOST_CERT` for the same host, and computing `d · G` on the AACS curve
//! ([`ldb_ec`]) finds the resulting 40-byte point at **offset 12** of the
//! certificate. That leaves bytes 52..92 for the 40-byte signature, and 0..52
//! as the signed range. A layout that was merely plausible would not reproduce
//! a point that is already written down.
//!
//! # What is NOT verified, and why that is stated rather than hidden
//!
//! A licensed player verifies the drive's certificate against the **AACS LA's**
//! public key before trusting anything in it. That key is not in this
//! repository, so [`Session::drive_cert_verified`] is `false` and the field
//! exists to say so. The consequence is precise and worth being clear about:
//! the handshake still produces a working bus key, because the bus key comes
//! from the key exchange rather than from the certificate chain — what is
//! missing is the assurance that the drive on the other end is a *licensed*
//! one, which protects the content owner, not us. The drive's own signature
//! over our nonce **is** checked, so a drive that cannot sign is still caught.

use ldb_ec::{point_from_bytes, point_to_bytes, sig_to_bytes, Curve, Point};
use ldb_mmc::aacs::{self, AacsFormat};
use ldb_mmc::DiscError;
use ldb_scsi::Drive;
use num_bigint::BigInt;

use crate::{crypto::decrypt_stream_with, crypto::ts_sync_ratio, unit_is_encrypted, AacsError};

/// A certificate is 92 bytes.
pub const CERT_BYTES: usize = 92;
/// Its public key sits at offset 12 and is 40 bytes.
pub const CERT_PUBLIC_KEY_AT: usize = 12;
/// Its signature sits at offset 52 and is 40 bytes; 0..52 is what is signed.
pub const CERT_SIGNATURE_AT: usize = 52;
/// A nonce is 20 bytes, on both sides.
pub const NONCE_BYTES: usize = 20;

/// Does a 92-byte certificate carry the type and length the AKE requires?
///
/// Spec §4.3: the host checks the drive certificate's Certificate Type is
/// `01h` and its Length is `005Ch` (step 14); the drive checks the host's is
/// `02h`/`005Ch` (step 8). This is distinct from — and much cheaper than — the
/// AACS-LA signature verification this project cannot do; it stops a malformed
/// or mis-framed certificate from being parsed as a key before either side
/// signs anything.
pub fn certificate_header_ok(cert: &[u8], cert_type: u8) -> bool {
    cert.len() == CERT_BYTES
        && cert[0] == cert_type
        && u16::from_be_bytes([cert[2], cert[3]]) == CERT_BYTES as u16
}

/// What went wrong, in terms of the step that was being attempted.
///
/// A bare "authentication failed" is useless here: refusing at step 2 means the
/// drive rejects our certificate (revoked, or not AACS at all), while failing at
/// step 4 means it answered and its signature did not check out — completely
/// different problems with completely different next moves.
#[derive(Debug)]
pub enum AkeError {
    /// A command was refused by the drive.
    Wire {
        /// Which protocol step was running.
        step: &'static str,
        /// The decoded refusal.
        err: DiscError,
    },
    /// The drive answered with the wrong number of bytes for the step.
    Truncated {
        /// Which protocol step was running.
        step: &'static str,
        /// Bytes the step requires.
        want: usize,
        /// Bytes the drive actually returned.
        got: usize,
    },
    /// The drive's signature over our nonce did not verify.
    DriveSignature,
    /// A value the drive returned did not carry a valid MAC under the bus key.
    Mac {
        /// Which protocol step was running.
        step: &'static str,
    },
    /// Our own key material is unusable — a certificate of the wrong length, a
    /// private key that is not a scalar, or a point that is not on the curve.
    HostKey(&'static str),
    /// The system had no randomness to offer.
    NoRandomness(std::io::Error),
    /// A fixed-size crypto step failed (a key or block of the wrong length).
    Crypto(crate::AacsError),
    /// A certificate's type/length header is not the one the handshake requires.
    Certificate(&'static str),
}

impl std::fmt::Display for AkeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AkeError::Wire { step, err } => write!(f, "{step}: {}", err.sense_text),
            AkeError::Truncated { step, want, got } => {
                write!(f, "{step}: expected {want} bytes, the drive returned {got}")
            }
            AkeError::DriveSignature => {
                write!(f, "the drive's signature over our nonce did not verify")
            }
            AkeError::Mac { step } => write!(
                f,
                "{step}: the MAC under the bus key did not verify -- the value, or the bus key \
                 derivation, is wrong"
            ),
            AkeError::HostKey(why) => write!(f, "the host key material is unusable: {why}"),
            AkeError::NoRandomness(e) => write!(f, "no randomness available: {e}"),
            AkeError::Crypto(e) => write!(f, "crypto: {e}"),
            AkeError::Certificate(why) => write!(f, "certificate: {why}"),
        }
    }
}

/// The host's certified key pair, as `keydb.cfg` carries it.
///
/// Borrowed rather than owned, and never printed: the private key is the one
/// piece of genuinely secret material this project handles, and a `Debug` that
/// showed it would leak it into every error log.
pub struct HostKeys<'a> {
    /// The 92-byte `HOST_CERT` (public key at 12, signature at 52).
    pub cert: &'a [u8],
    /// The 20-byte `HOST_PRIV_KEY` scalar. Never logged.
    pub private_key: &'a [u8],
}

impl HostKeys<'_> {
    fn scalar(&self) -> Result<BigInt, AkeError> {
        if self.private_key.len() != NONCE_BYTES {
            return Err(AkeError::HostKey("the private key is not 20 bytes"));
        }
        if self.cert.len() != CERT_BYTES {
            return Err(AkeError::HostKey("the certificate is not 92 bytes"));
        }
        if !certificate_header_ok(self.cert, 0x02) {
            return Err(AkeError::HostKey(
                "the host certificate type/length is not 02/005C",
            ));
        }
        Ok(ldb_ec::be(self.private_key))
    }

    /// Does `HOST_PRIV_KEY · G` match the public key inside `HOST_CERT`?
    ///
    /// Worth checking before the drive is touched: a mismatched pair produces a
    /// signature the drive rejects at step 5, which is indistinguishable from a
    /// revoked certificate and sends the reader looking in the wrong place.
    pub fn agree(&self) -> bool {
        let Ok(d) = self.scalar() else { return false };
        let curve = Curve::aacs();
        let want = &self.cert[CERT_PUBLIC_KEY_AT..CERT_PUBLIC_KEY_AT + ldb_ec::POINT_BYTES];
        point_to_bytes(&curve.public_key(&d)).map(|got| got == want) == Some(true)
    }
}

/// The public key a certificate carries.
pub fn cert_public_key(cert: &[u8]) -> Option<Point> {
    if cert.len() != CERT_BYTES {
        return None;
    }
    point_from_bytes(&cert[CERT_PUBLIC_KEY_AT..CERT_PUBLIC_KEY_AT + ldb_ec::POINT_BYTES])
}

/// An authenticated session with the drive.
pub struct Session {
    /// The slot the drive granted. Must be released when done.
    pub agid: u8,
    /// The 16-byte bus key. Everything the drive says afterwards is
    /// authenticated with it.
    pub bus_key: [u8; 16],
    /// The certificate the drive presented, verbatim.
    pub drive_cert: Vec<u8>,
    /// Whether that certificate was checked against the AACS LA's key.
    /// Always `false` here — see the module note.
    pub drive_cert_verified: bool,
    /// What each step did, in order, for a command that has to explain itself.
    pub log: Vec<String>,
}

/// 20 bytes from the kernel's CSPRNG.
///
/// Not a crate dependency: this is one read of `/dev/urandom`, and the nonce
/// and the ephemeral scalar are the only randomness in the whole project.
/// Reusing either across two runs would leak the host private key, so a
/// deterministic "for testing" mode is deliberately not offered.
fn random20() -> Result<[u8; 20], AkeError> {
    use std::io::Read;
    let mut out = [0u8; 20];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .map_err(AkeError::NoRandomness)?;
    Ok(out)
}

/// The message both signatures are over: `nonce || point`, 60 bytes.
///
/// One function because the two sides sign the *same shape* over *different*
/// nonces, and getting the order or the operand wrong produces a signature that
/// verifies nowhere — which looks like a bad key rather than a bad message.
fn signed_message(nonce: &[u8], point: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(nonce.len() + point.len());
    m.extend_from_slice(nonce);
    m.extend_from_slice(point);
    m
}

/// Run the handshake and come back with a bus key.
pub fn authenticate(drive: &mut dyn Drive, host: &HostKeys<'_>) -> Result<Session, AkeError> {
    let curve = Curve::aacs();
    let d = host.scalar()?;
    if !host.agree() {
        return Err(AkeError::HostKey(
            "HOST_PRIV_KEY does not match the public key in HOST_CERT",
        ));
    }
    let mut log = Vec::new();

    // 1. A slot.
    let agid = aacs::agid(drive).map_err(|err| AkeError::Wire {
        step: "REPORT KEY AGID",
        err,
    })?;
    log.push(format!("the drive granted AGID {agid}"));

    // Every later failure must hand the slot back: a drive has four, does not
    // reclaim them, and a few failed handshakes wedge it until a power cycle.
    match exchange(drive, host, &curve, &d, agid, &mut log) {
        Ok((bus_key, drive_cert)) => Ok(Session {
            agid,
            bus_key,
            drive_cert,
            drive_cert_verified: false,
            log,
        }),
        Err(e) => {
            aacs::invalidate_agid(drive, agid);
            Err(e)
        }
    }
}

/// Steps 2-5 inside a granted slot: returns the bus key and the drive's
/// certificate. Split out so [`authenticate`] can release the slot on ANY
/// failure here.
fn exchange(
    drive: &mut dyn Drive,
    host: &HostKeys<'_>,
    curve: &Curve,
    d: &BigInt,
    agid: u8,
    log: &mut Vec<String>,
) -> Result<([u8; 16], Vec<u8>), AkeError> {
    // 2. Our nonce and certificate.
    let host_nonce = random20()?;
    let mut body = signed_message(&host_nonce, host.cert);
    aacs::send(drive, AacsFormat::Challenge, agid, &body).map_err(|err| AkeError::Wire {
        step: "SEND KEY host certificate",
        err,
    })?;
    log.push("sent our nonce and host certificate".into());

    // 3. Its nonce and certificate.
    let got = aacs::report(drive, AacsFormat::Challenge, agid).map_err(|err| AkeError::Wire {
        step: "REPORT KEY drive certificate",
        err,
    })?;
    if got.len() < NONCE_BYTES + CERT_BYTES {
        return Err(AkeError::Truncated {
            step: "drive certificate",
            want: NONCE_BYTES + CERT_BYTES,
            got: got.len(),
        });
    }
    let drive_nonce = got[..NONCE_BYTES].to_vec();
    let drive_cert = got[NONCE_BYTES..NONCE_BYTES + CERT_BYTES].to_vec();
    if !certificate_header_ok(&drive_cert, 0x01) {
        return Err(AkeError::Certificate(
            "the drive certificate type/length is not 01/005C",
        ));
    }
    log.push(format!(
        "the drive presented a {}-byte certificate",
        drive_cert.len()
    ));

    // 4. Its key point, and the proof it holds the matching private half.
    let got = aacs::report(drive, AacsFormat::Key, agid).map_err(|err| AkeError::Wire {
        step: "REPORT KEY drive key",
        err,
    })?;
    if got.len() < 2 * ldb_ec::POINT_BYTES {
        return Err(AkeError::Truncated {
            step: "drive key",
            want: 2 * ldb_ec::POINT_BYTES,
            got: got.len(),
        });
    }
    let (drive_point_bytes, drive_sig) = got.split_at(ldb_ec::POINT_BYTES);
    let drive_point = point_from_bytes(drive_point_bytes).ok_or(AkeError::Truncated {
        step: "drive key point",
        want: 40,
        got: 0,
    })?;
    let drive_q = cert_public_key(&drive_cert).ok_or(AkeError::Truncated {
        step: "drive certificate",
        want: CERT_BYTES,
        got: drive_cert.len(),
    })?;
    let message = signed_message(&host_nonce, drive_point_bytes);
    if !curve.verify_sha1(&message, &drive_sig[..ldb_ec::SIG_BYTES], &drive_q) {
        return Err(AkeError::DriveSignature);
    }
    log.push("the drive's signature over our nonce VERIFIES".into());

    // 5. Our key point, signed over the drive's nonce.
    //
    // The scalar is ephemeral and per-session: it is the private half of the
    // Diffie-Hellman, and the bus key is exactly what an eavesdropper cannot
    // compute without it.
    let host_scalar = ldb_ec::be(&random20()?);
    let host_point = curve.public_key(&host_scalar);
    let host_point_bytes = point_to_bytes(&host_point)
        .ok_or(AkeError::HostKey("the host key point is at infinity"))?;
    let k = ldb_ec::be(&random20()?);
    let (r, s) = curve
        .sign_sha1(&signed_message(&drive_nonce, &host_point_bytes), d, &k)
        .ok_or(AkeError::HostKey("the signature degenerated; retry"))?;
    let sig = sig_to_bytes(&r, &s).ok_or(AkeError::HostKey("the signature does not fit"))?;
    body = signed_message(&host_point_bytes, &sig);
    aacs::send(drive, AacsFormat::Key, agid, &body).map_err(|err| AkeError::Wire {
        step: "SEND KEY host key",
        err,
    })?;
    log.push("sent our key point, signed over the drive's nonce".into());

    // The shared secret. See `bus_key` for what is assumed and what proves it.
    let key = bus_key(curve, &host_scalar, &drive_point)
        .ok_or(AkeError::HostKey("the shared point is at infinity"))?;
    log.push("derived a bus key".into());
    Ok((key, drive_cert))
}

/// The bus key: the **low 128 bits** of the shared point's x-coordinate.
///
/// AACS CE §4.3: "`BK = [x-coordinate of Hk Dv]lsb_128`", and libaacs does
/// exactly `memcpy(bus_key, q_x_bin + n - 16, 16)`. The x-coordinate is 160 bits
/// on this curve, so the key is its last 16 bytes — not a hash of them. The
/// drive proves the value on the first read: the Volume ID comes back with a
/// 16-byte CMAC under this key ([`check_mac`]), so a wrong derivation fails a
/// 128-bit test rather than silently producing a bad VUK.
pub fn bus_key(curve: &Curve, host_scalar: &BigInt, drive_point: &Point) -> Option<[u8; 16]> {
    let shared = curve.mul(host_scalar, drive_point)?;
    let (x, _) = shared;
    let mut wide = [0u8; ldb_ec::COORD_BYTES];
    let bytes = x.to_bytes_be().1;
    if bytes.len() > wide.len() {
        return None;
    }
    let at = wide.len() - bytes.len();
    wide[at..].copy_from_slice(&bytes);
    let mut key = [0u8; 16];
    key.copy_from_slice(&wide[ldb_ec::COORD_BYTES - 16..]);
    Some(key)
}

/// AES-CMAC (RFC 4493) over exactly one 16-byte block.
///
/// Written out rather than pulled in: the only message this protocol MACs is a
/// 16-byte identifier, so the general case — padding, multiple blocks — is code
/// that would never run and could never be wrong in a way anything here would
/// notice. The single-block case is the whole subkey derivation plus one
/// encryption, and it is exercised against RFC 4493's own test vector.
pub fn cmac16(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    use aes::cipher::{BlockEncrypt, KeyInit};
    let cipher = aes::Aes128::new(key.into());

    // Subkey K1 = L << 1, xor Rb if L's top bit was set, where L = E(key, 0).
    let mut l = aes::cipher::generic_array::GenericArray::from([0u8; 16]);
    cipher.encrypt_block(&mut l);
    let mut k1 = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        k1[i] = (l[i] << 1) | carry;
        carry = l[i] >> 7;
    }
    if l[0] & 0x80 != 0 {
        k1[15] ^= 0x87;
    }

    // A complete final block is xored with K1 and encrypted.
    let mut b = [0u8; 16];
    for i in 0..16 {
        b[i] = block[i] ^ k1[i];
    }
    let mut out = aes::cipher::generic_array::GenericArray::from(b);
    cipher.encrypt_block(&mut out);
    out.into()
}

/// Does this 16-byte value carry the drive's MAC under the bus key?
///
/// The compare is branchless: every byte is folded into one accumulator, so the
/// time does not depend on how many leading bytes matched. The left side is a
/// value keyed by the secret bus key, which is why the ordinary slice `==`
/// (which stops at the first difference) is not used even though the only
/// party that supplies `mac` here is the drive.
pub fn check_mac(bus_key: &[u8; 16], value: &[u8; 16], mac: &[u8; 16]) -> bool {
    let computed = cmac16(bus_key, value);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= computed[i] ^ mac[i];
    }
    diff == 0
}

/// Read the Volume ID over an authenticated session.
///
/// The MAC is **checked**, and a failure is an error rather than a warning: an
/// unverified Volume ID is not a weaker answer, it is a different number, and
/// carrying it forward produces a VUK that fails much later with nothing
/// pointing back here.
pub fn read_volume_id(drive: &mut dyn Drive, session: &Session) -> Result<[u8; 16], AkeError> {
    let got =
        aacs::report(drive, AacsFormat::VolumeId, session.agid).map_err(|err| AkeError::Wire {
            step: "READ DISC STRUCTURE volume id",
            err,
        })?;
    if got.len() < 32 {
        return Err(AkeError::Truncated {
            step: "volume id",
            want: 32,
            got: got.len(),
        });
    }
    let mut vid = [0u8; 16];
    let mut mac = [0u8; 16];
    vid.copy_from_slice(&got[..16]);
    mac.copy_from_slice(&got[16..32]);
    if !check_mac(&session.bus_key, &vid, &mac) {
        return Err(AkeError::Mac { step: "volume id" });
    }
    Ok(vid)
}

/// Release the session's slot.
pub fn close(drive: &mut dyn Drive, session: &Session) {
    aacs::invalidate_agid(drive, session.agid);
}

// ---------------------------------------------------------------------------
// Bus encryption
// ---------------------------------------------------------------------------

/// One aligned unit: three 2048-byte sectors.
pub const ALIGNED_UNIT: usize = 6144;
/// One sector.
pub const SECTOR: usize = 2048;
/// The header of each sector, which bus encryption leaves in the clear.
pub const SECTOR_HEADER: usize = 16;

/// Does this drive certificate say the drive can do bus encryption?
///
/// Byte 1, bit 0. It is the drive's own statement of capability, and it is why
/// a bus-encrypted disc can still be unreadable on a drive that authenticates
/// perfectly well: **enabled** is a property of the disc, **capable** of the
/// drive, and both are required.
pub fn drive_is_bus_encryption_capable(drive_cert: &[u8]) -> bool {
    drive_cert.len() > 1 && drive_cert[1] & 1 != 0
}

/// The drive's read and write data keys, over an authenticated session.
///
/// Returns the two 16-byte **plaintext** values, in the order the structure
/// carries them: read key at 0, write key at 16.
///
/// The drive sends both values AES-128E-encrypted under the bus key
/// (CE §4.14.3.5: "Bytes 4-19 contain the Read Data Key value, encrypted with
/// the Bus Key … using AES-128E"; the write key follows at bytes 20-35).
/// Returning the ciphertext would make [`decrypt_bus_unit`] use noise as an AES
/// key, and the resulting failure looks exactly like a wrong VUK. The audit's
/// A3 records that the earlier code did this; the spec and libaacs'
/// `_read_data_keys` both decrypt, and so does this.
pub fn read_data_keys(drive: &mut dyn Drive, session: &Session) -> Result<[u8; 32], AkeError> {
    let got =
        aacs::report(drive, AacsFormat::DataKeys, session.agid).map_err(|err| AkeError::Wire {
            step: "READ DISC STRUCTURE data keys",
            err,
        })?;
    if got.len() < 32 {
        return Err(AkeError::Truncated {
            step: "data keys",
            want: 32,
            got: got.len(),
        });
    }
    let mut out = [0u8; 32];
    for (i, block) in got[..32].chunks_exact(16).enumerate() {
        let plain = crate::crypto::aes_d(&session.bus_key, block).map_err(AkeError::Crypto)?;
        out[i * 16..i * 16 + 16].copy_from_slice(&plain);
    }
    Ok(out)
}

/// Strip the bus encryption from one 6144-byte aligned unit, in place.
///
/// A bus-encrypted disc's content is encrypted **twice**: once by the author,
/// under the CPS unit key, and once by the drive on the way out, under a key
/// only an authenticated host holds. This removes the second layer, and it must
/// run **before** the ordinary unit decryption — the author's ciphertext is what
/// is underneath, so doing it the other way round decrypts the drive's wrapper
/// with the content key and yields noise that looks exactly like a wrong VUK.
///
/// Per 2048-byte sector, the first 16 bytes are the sector header and are left
/// alone; the remaining 2032 are AES-128-CBC under the read data key. Three
/// sectors per unit, each starting fresh: the header is what re-synchronises
/// them, which is why the range is per sector and not one 6128-byte run.
///
/// Bus encryption, with the read data key, starts each sector body at the
/// AACS default IV `iv0` (CE §2.1.2, §4.11: "with the default iv0"), not at
/// zero. libaacs' `crypto_aacs_decrypt` sets that IV before every call, and
/// the constant is already [`crate::crypto::AACS_CONTENT_IV`]. A zero IV
/// decrypts every sector to noise — which is indistinguishable from a wrong
/// key, the exact trap this module's docs warn about.
///
/// **Untested against real bus-encrypted content** — see [`read_data_keys`].
/// The shape is transcribed from libaacs' read path; what has not happened is a
/// disc proving it.
pub fn decrypt_bus_unit(read_data_key: &[u8; 16], unit: &mut [u8]) -> bool {
    use aes::cipher::block_padding::NoPadding;
    use aes::cipher::{BlockDecryptMut, KeyIvInit};
    type Dec = cbc::Decryptor<aes::Aes128>;
    if unit.len() < ALIGNED_UNIT {
        return false;
    }
    for sector in unit[..ALIGNED_UNIT].chunks_mut(SECTOR) {
        let body = &mut sector[SECTOR_HEADER..];
        let n = body.len();
        // Each sector body is its own CBC chain, but the chain starts at the
        // AACS default iv0, not at zero.
        let Ok(dec) = Dec::new_from_slices(read_data_key, &crate::crypto::AACS_CONTENT_IV) else {
            return false;
        };
        if dec.decrypt_padded_mut::<NoPadding>(&mut body[..n]).is_err() {
            return false;
        }
    }
    true
}

/// Strip the bus layer from one unit with every candidate read data key.
///
/// The bus layer must come off BEFORE the ordinary unit decryption (see
/// [`decrypt_bus_unit`]); which of the two read data keys applies is not
/// declared anywhere, so each is tried and the CALLER judges by measurement
/// (TS sync after the content decryption). A unit that was never
/// bus-encrypted comes back damaged by this — never hand the result to
/// anything without validating it.
pub fn bus_strip_candidates(unit: &[u8], rdks: &[[u8; 16]]) -> Vec<(usize, Vec<u8>)> {
    rdks.iter()
        .enumerate()
        .filter_map(|(i, key)| {
            let mut copy = unit.to_vec();
            decrypt_bus_unit(key, &mut copy).then_some((i, copy))
        })
        .collect()
}

/// Decrypt a whole `.m2ts` payload, stripping the drive's bus layer where the
/// measurement says it is present.
///
/// Per Aligned Unit, in order: a unit the CPI flag calls clear passes through
/// (the drive has no reason to wrap it, and stripping a clear unit destroys
/// it); a flagged unit is decrypted raw first, then over each bus-stripped
/// variant, and the variant whose result syncs best wins. On a non-BEE disc
/// (`rdks` empty) this is exactly [`crate::decrypt_stream`].
///
/// Returns the plaintext, the undecrypted tail length, and the read data key
/// index that first proved the bus layer present (`None` = no bus layer met).
pub fn decrypt_stream_bus(
    unit_key: &[u8],
    rdks: &[[u8; 16]],
    data: &[u8],
) -> Result<(Vec<u8>, usize, Option<usize>), AacsError> {
    // The unit chunking and the tail contract are decrypt_stream_with's (see
    // crypto.rs); only the per-unit decision lives here.
    let mut bus_rdk = None;
    let (out, tail) = decrypt_stream_with(data, |unit| {
        if !unit_is_encrypted(unit) {
            return Ok(unit.to_vec());
        }
        // Raw first: on a non-BEE drive this is the right answer, and on a BEE
        // drive it is the noise we must beat.
        let plain = crate::decrypt_unit(unit_key, unit)?;
        let mut best = (ts_sync_ratio(&plain), plain, None);
        for (idx, candidate) in bus_strip_candidates(unit, rdks) {
            let dec = crate::decrypt_unit(unit_key, &candidate)?;
            let ratio = ts_sync_ratio(&dec);
            if ratio > best.0 {
                best = (ratio, dec, Some(idx));
            }
        }
        if bus_rdk.is_none() {
            bus_rdk = best.2;
        }
        Ok(best.1)
    })?;
    Ok((out, tail, bus_rdk))
}

/// [`crate::validate_unit_key`] over the raw unit and its bus-stripped
/// variants: the first correct answer wins, and the read data key index that
/// produced it (if any) travels with the verdict.
pub fn validate_unit_key_bus(
    unit_key: &[u8],
    encrypted_unit: &[u8],
    rdks: &[[u8; 16]],
) -> Result<(crate::KeyVerdict, Option<usize>), AacsError> {
    let verdict = crate::validate_unit_key(unit_key, encrypted_unit)?;
    if verdict.correct {
        return Ok((verdict, None));
    }
    for (idx, candidate) in bus_strip_candidates(encrypted_unit, rdks) {
        let v = crate::validate_unit_key(unit_key, &candidate)?;
        if v.correct {
            return Ok((v, Some(idx)));
        }
    }
    Ok((verdict, None))
}
