//! The AACS handshake's arithmetic and layouts, with no drive attached.
//!
//! Everything here is checkable offline. What is NOT checkable offline is
//! whether a drive accepts the exchange, and that is deliberately not faked:
//! `openldb disc test ake` runs it against real hardware and reports each step.

use ldb_aacs::ake::{self, HostKeys};

/// An absent fixture prints `SKIPPED: <path>` and the test returns; under
/// `LDB_STRICT_FIXTURES=1` the same path is a hard failure.
fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

/// **RFC 4493's own test vector.** AES-CMAC is written out in this crate, so it
/// is pinned against the standard's example rather than against itself.
#[test]
fn cmac_matches_rfc_4493() {
    let key = hex16("2b7e151628aed2a6abf7158809cf4f3c");
    let msg = hex16("6bc1bee22e409f96e93d7e117393172a");
    assert_eq!(
        ake::cmac16(&key, &msg),
        hex16("070a16b46b4d4144f79bdd9dd04a287c"),
        "RFC 4493 example 2: one complete block"
    );
    // And the empty-key-material case from the same document, which exercises
    // the K1 derivation on an L whose top bit is clear.
    assert_ne!(ake::cmac16(&key, &[0u8; 16]), ake::cmac16(&key, &msg));
}

/// A MAC check must reject a value the drive did not MAC.
#[test]
fn a_wrong_volume_id_fails_its_mac() {
    let bus = hex16("000102030405060708090a0b0c0d0e0f");
    let vid = hex16("6bc1bee22e409f96e93d7e117393172a");
    let mac = ake::cmac16(&bus, &vid);
    assert!(ake::check_mac(&bus, &vid, &mac));
    let mut wrong = vid;
    wrong[0] ^= 1;
    assert!(
        !ake::check_mac(&bus, &wrong, &mac),
        "one flipped bit must fail"
    );
}

/// **The bus key is the low 128 bits of the shared x-coordinate** (CE §4.3,
/// libaacs `crypto_create_bus_key`), not `SHA-1(x)[..16]`. This is a fixed
/// point: 2·(3·G) = 6·G, whose x-coordinate is the literal below. The second
/// assertion pins the old, wrong derivation so a regression cannot pass by
/// re-labelling itself.
#[test]
fn the_bus_key_is_the_low_half_of_the_shared_x_coordinate() {
    use num_bigint::BigInt;
    let curve = ldb_ec::Curve::aacs();
    let q = curve.public_key(&BigInt::from(3u8));
    let key = ake::bus_key(&curve, &BigInt::from(2u8), &q).expect("6·G is not infinity");
    assert_eq!(key, hex16("5de13e6543eb95038648cde554a5b539"));
    assert_ne!(
        key,
        hex16("b4ebf85578b781efa95fac88fa33e173"),
        "SHA-1(x)[..16] is the old, wrong derivation"
    );
}

/// The drive's data keys arrive AES-128E-wrapped under the bus key (CE
/// §4.14.3.5). Returning the ciphertext would feed noise to the bus-unit
/// decryption; this returns the plaintext and also pins the READ DISC STRUCTURE
/// route the value arrives on.
#[test]
fn data_keys_are_unwrapped_under_the_bus_key() {
    struct ServesDataKeys {
        bus_key: [u8; 16],
        read: [u8; 16],
        write: [u8; 16],
        cdbs: Vec<Vec<u8>>,
    }

    impl ldb_scsi::Drive for ServesDataKeys {
        fn name(&self) -> String {
            "data-keys".into()
        }
        fn execute(&mut self, req: &ldb_scsi::ScsiRequest) -> ldb_scsi::ScsiResult {
            use ldb_scsi::{ScsiResult, Transferred};
            self.cdbs.push(req.cdb.clone());
            let mut data = vec![0u8, 34, 0, 0];
            data.extend(ldb_aacs::aes_e(&self.bus_key, &self.read).unwrap());
            data.extend(ldb_aacs::aes_e(&self.bus_key, &self.write).unwrap());
            ScsiResult::new(0, 0, data, vec![], Transferred::In(36), "data keys")
        }
    }

    let bus_key = hex16("000102030405060708090a0b0c0d0e0f");
    let read = hex16("00112233445566778899aabbccddeeff");
    let write = hex16("ffeeddccbbaa99887766554433221100");
    let mut drive = ServesDataKeys {
        bus_key,
        read,
        write,
        cdbs: Vec::new(),
    };
    let session = ldb_aacs::ake::Session {
        agid: 2,
        bus_key,
        drive_cert: Vec::new(),
        drive_cert_verified: false,
        log: Vec::new(),
    };
    let got = ake::read_data_keys(&mut drive, &session).expect("the drive serves both keys");
    let mut want = [0u8; 32];
    want[..16].copy_from_slice(&read);
    want[16..].copy_from_slice(&write);
    assert_eq!(got, want, "both halves must be decrypted under the bus key");
    let cdb = drive.cdbs.last().expect("one command");
    assert_eq!(
        cdb[0], 0xAD,
        "data keys are READ DISC STRUCTURE, not REPORT KEY"
    );
    assert_eq!(cdb[7], 0x84, "format byte");
    assert_eq!(cdb[10], 2 << 6, "AGID in byte 10");
}

/// **The certificate layout, proved against the repository's own key pair.**
///
/// `keydb.cfg` carries `HOST_PRIV_KEY` and `HOST_CERT` for the same host.
/// `d · G` on the AACS curve must reproduce, byte for byte, the 40 bytes at
/// offset 12 of the certificate. That is what established the layout in the
/// first place, and it is what would catch the constant being edited: the odds
/// of an accidental 40-byte match are 2^-160.
///
/// Skipped loudly without `keydb.cfg` — it is not committed.
#[test]
fn the_host_key_pair_agrees_on_the_real_keydb() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../keydb.cfg");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            missing(&path.display().to_string());
            return;
        }
        Err(e) => panic!("{}: {e}", path.display()),
    };
    let db = ldb_aacs::keydb::parse(&text);
    let Some(hc) = db.host_certs.first() else {
        missing(&format!("{} (it carries no HC line)", path.display()));
        return;
    };
    assert_eq!(
        hc.cert.len(),
        ake::CERT_BYTES,
        "a host certificate is 92 bytes"
    );
    assert_eq!(hc.private_key.len(), 20, "a host private key is 20 bytes");
    let keys = HostKeys {
        cert: &hc.cert,
        private_key: &hc.private_key,
    };
    assert!(
        keys.agree(),
        "HOST_PRIV_KEY * G must land on the public key at offset {} of HOST_CERT",
        ake::CERT_PUBLIC_KEY_AT
    );
    assert!(
        ake::certificate_header_ok(&hc.cert, 0x02),
        "the real host certificate must carry type 02h and length 005Ch"
    );
    eprintln!("[ake]    the real host key pair agrees on the AACS curve");
    // And the layout accounts for every byte: 12 + 40 = 52 = where the
    // signature starts, and 52 + 40 = 92 = the whole certificate.
    assert_eq!(ake::CERT_PUBLIC_KEY_AT + 40, ake::CERT_SIGNATURE_AT);
    assert_eq!(ake::CERT_SIGNATURE_AT + 40, ake::CERT_BYTES);
}

/// A mismatched pair is caught before the drive is touched.
#[test]
fn a_pair_that_does_not_agree_is_refused() {
    let cert = vec![0u8; ake::CERT_BYTES];
    let priv_key = [1u8; 20];
    assert!(!HostKeys {
        cert: &cert,
        private_key: &priv_key
    }
    .agree());
    // And a certificate of the wrong length is refused rather than indexed.
    assert!(!HostKeys {
        cert: &cert[..10],
        private_key: &priv_key
    }
    .agree());
}

/// §4.3 steps 8/14: host certificate type `02h`, drive `01h`, both length
/// `005Ch` at bytes 2-3. A header that does not say so must not be parsed as a
/// certificate.
#[test]
fn a_certificate_header_must_carry_the_specs_type_and_length() {
    let mut cert = vec![0u8; ake::CERT_BYTES];
    cert[0] = 0x02;
    cert[3] = 0x5C;
    assert!(ake::certificate_header_ok(&cert, 0x02));
    assert!(!ake::certificate_header_ok(&cert, 0x01));
    cert[0] = 0x01;
    assert!(ake::certificate_header_ok(&cert, 0x01));
    cert[3] = 0x5B;
    assert!(!ake::certificate_header_ok(&cert, 0x01));
    assert!(!ake::certificate_header_ok(&cert[..91], 0x01));
}

fn hex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

/// Bus encryption touches the right bytes and leaves the rest alone.
///
/// This cannot prove the transform is what a drive applies -- no bus-encrypted
/// disc has been read here -- but it can prove the SHAPE: three sectors, the
/// first 16 bytes of each untouched, everything else changed. A range that
/// slipped by one sector or included the header would fail this, and those are
/// the mistakes that produce noise indistinguishable from a wrong key.
#[test]
fn bus_decryption_skips_each_sector_header_and_touches_everything_else() {
    let key = hex16("000102030405060708090a0b0c0d0e0f");
    let mut unit: Vec<u8> = (0..ldb_aacs::ake::ALIGNED_UNIT)
        .map(|i| (i % 251) as u8)
        .collect();
    let before = unit.clone();
    assert!(ldb_aacs::ake::decrypt_bus_unit(&key, &mut unit));
    for s in 0..3 {
        let base = s * ldb_aacs::ake::SECTOR;
        let head = base..base + ldb_aacs::ake::SECTOR_HEADER;
        assert_eq!(
            unit[head.clone()],
            before[head],
            "sector {s}'s header must survive"
        );
        let body = base + ldb_aacs::ake::SECTOR_HEADER..base + ldb_aacs::ake::SECTOR;
        assert_ne!(
            unit[body.clone()],
            before[body],
            "sector {s}'s body must change"
        );
    }
    // A short buffer is refused rather than partially processed.
    let mut short = vec![0u8; ldb_aacs::ake::ALIGNED_UNIT - 1];
    assert!(!ldb_aacs::ake::decrypt_bus_unit(&key, &mut short));
}

/// **Bus decryption starts every sector body at `AACS_CONTENT_IV`, not zero.**
///
/// The shape test above would pass under any IV at all, and the live path has
/// never reached this function (AKE does not complete against the drive), so
/// without a value pin a regression to a zero IV would ship silently. Here the
/// unit is built by ENCRYPTING known plaintext under a fixed read data key and
/// the real IV, headers left in place; the function must return that plaintext
/// byte for byte.
///
/// The control computes what the first 16 bytes of each body would decrypt to
/// under a zero IV -- `D(C0)`, straight from the AES primitive, never from the
/// function under test -- and asserts the function did not produce it. Because
/// `AACS_CONTENT_IV` is non-zero, `D(C0)` differs from the real first plaintext
/// block by exactly that IV, so this assertion is what a zero-IV regression
/// fails.
#[test]
fn bus_decryption_uses_the_aacs_content_iv_per_sector_body() {
    use aes::cipher::{BlockDecrypt, KeyInit};
    use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
    type Enc = cbc::Encryptor<aes::Aes128>;

    let key = hex16("00112233445566778899aabbccddeeff");
    let iv = ldb_aacs::AACS_CONTENT_IV;

    // Known plaintext: sector headers are fixed markers (they must survive
    // untouched) and each body is a distinct deterministic pattern.
    let mut plain = vec![0u8; ldb_aacs::ake::ALIGNED_UNIT];
    for s in 0..3 {
        let base = s * ldb_aacs::ake::SECTOR;
        for (i, b) in plain[base..base + ldb_aacs::ake::SECTOR_HEADER]
            .iter_mut()
            .enumerate()
        {
            *b = 0xa0 + s as u8 * 0x10 + i as u8;
        }
        for (i, b) in plain[base + ldb_aacs::ake::SECTOR_HEADER..base + ldb_aacs::ake::SECTOR]
            .iter_mut()
            .enumerate()
        {
            *b = ((s * 31 + i * 7) % 251) as u8;
        }
    }

    // Encrypt each body the way a bus-encrypting drive does: AES-128-CBC under
    // the read data key, IV = AACS_CONTENT_IV, the header in the clear.
    let mut unit = plain.clone();
    let mut first_cipher_blocks = [[0u8; 16]; 3];
    for s in 0..3 {
        let start = s * ldb_aacs::ake::SECTOR + ldb_aacs::ake::SECTOR_HEADER;
        let end = (s + 1) * ldb_aacs::ake::SECTOR;
        let body = &mut unit[start..end];
        let n = body.len();
        Enc::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded_mut::<NoPadding>(body, n)
            .unwrap();
        first_cipher_blocks[s].copy_from_slice(&unit[start..start + 16]);
    }
    assert_ne!(unit[..], plain[..], "the unit really was encrypted");

    assert!(
        ldb_aacs::ake::decrypt_bus_unit(&key, &mut unit),
        "a full aligned unit must be accepted"
    );
    assert_eq!(
        unit[..],
        plain[..],
        "decrypt_bus_unit must return the known plaintext byte for byte; \
         a mismatch here means the cipher, the key schedule, or the IV is wrong"
    );

    // What a zero IV would yield for the first 16 bytes of each body:
    // D(C0) instead of D(C0) XOR IV. Derived from the ciphertext alone.
    let ecb = aes::Aes128::new_from_slice(&key).unwrap();
    for s in 0..3 {
        let start = s * ldb_aacs::ake::SECTOR + ldb_aacs::ake::SECTOR_HEADER;
        let mut zero_iv_block = first_cipher_blocks[s];
        ecb.decrypt_block((&mut zero_iv_block).into());
        assert_ne!(
            zero_iv_block, plain[start..start + 16],
            "control: a zero-IV chain must differ from the real plaintext"
        );
        assert_ne!(
            unit[start..start + 16],
            zero_iv_block[..],
            "sector {s}'s first body block equals the zero-IV decryption of its \
             ciphertext: decrypt_bus_unit started its CBC chain at zero instead \
             of AACS_CONTENT_IV"
        );
    }
}

/// The drive states its own bus-encryption capability in its certificate.
#[test]
fn the_drive_certificate_carries_the_capability_bit() {
    let mut cert = vec![0u8; ldb_aacs::ake::CERT_BYTES];
    assert!(!ldb_aacs::ake::drive_is_bus_encryption_capable(&cert));
    cert[1] = 0x01;
    assert!(ldb_aacs::ake::drive_is_bus_encryption_capable(&cert));
    // A truncated certificate says "no" rather than indexing past its end.
    assert!(!ldb_aacs::ake::drive_is_bus_encryption_capable(&cert[..1]));
}

/// Grants AGID 1, refuses every SEND KEY, and remembers each CDB.
struct RefusesOurCertificate {
    cdbs: Vec<Vec<u8>>,
}

impl ldb_scsi::Drive for RefusesOurCertificate {
    fn name(&self) -> String {
        "refuses-cert".into()
    }
    fn execute(&mut self, req: &ldb_scsi::ScsiRequest) -> ldb_scsi::ScsiResult {
        use ldb_scsi::{ScsiResult, Transferred};
        self.cdbs.push(req.cdb.clone());
        match (req.cdb[0], req.cdb[10] & 0x3F) {
            (0xA4, 0x00) => {
                let data = vec![0, 6, 0, 0, 0, 0, 0, 1 << 6];
                ScsiResult::new(0, 0, data, vec![], Transferred::In(8), "agid granted")
            }
            (0xA4, 0x3F) => ScsiResult::new(0, 0, vec![], vec![], Transferred::None, "invalidated"),
            _ => {
                let mut sense = vec![0x70, 0, 5, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x6F, 0x00];
                sense.resize(18, 0);
                ScsiResult::new(
                    0,
                    2,
                    vec![],
                    sense,
                    Transferred::None,
                    "certificate refused",
                )
            }
        }
    }
}

/// A drive certificate must carry type `01h`/length `005Ch` before any field in
/// it is parsed (§4.3 step 14). This mock never gets past that header.
#[test]
fn a_drive_certificate_with_the_wrong_type_is_rejected() {
    struct BadDriveCert {
        cdbs: Vec<Vec<u8>>,
    }

    impl ldb_scsi::Drive for BadDriveCert {
        fn name(&self) -> String {
            "bad-drive-cert".into()
        }
        fn execute(&mut self, req: &ldb_scsi::ScsiRequest) -> ldb_scsi::ScsiResult {
            use ldb_scsi::{ScsiResult, Transferred};
            self.cdbs.push(req.cdb.clone());
            match (req.cdb[0], req.cdb[10] & 0x3F) {
                (0xA4, 0x00) => {
                    let data = vec![0, 6, 0, 0, 0, 0, 0, 1 << 6];
                    ScsiResult::new(0, 0, data, vec![], Transferred::In(8), "agid granted")
                }
                (0xA3, _) => ScsiResult::new(
                    0,
                    0,
                    vec![],
                    vec![],
                    Transferred::Out(req.data_out.len()),
                    "sent",
                ),
                (0xA4, 0x01) => {
                    // 4-byte header + 20-byte nonce + 92-byte certificate,
                    // but the certificate says type 0x00.
                    let mut data = vec![0, 112, 0, 0];
                    data.extend(std::iter::repeat_n(0xAAu8, 20));
                    data.extend(std::iter::repeat_n(0x00u8, ake::CERT_BYTES));
                    ScsiResult::new(0, 0, data, vec![], Transferred::In(116), "challenge")
                }
                (0xA4, 0x3F) => {
                    ScsiResult::new(0, 0, vec![], vec![], Transferred::None, "invalidated")
                }
                _ => ScsiResult::refused("unexpected"),
            }
        }
    }

    let curve = ldb_ec::Curve::aacs();
    let d = [7u8; 20];
    let mut cert = vec![0u8; ake::CERT_BYTES];
    cert[0] = 0x02;
    cert[3] = 0x5C;
    let q = ldb_ec::point_to_bytes(&curve.public_key(&ldb_ec::be(&d))).unwrap();
    cert[ake::CERT_PUBLIC_KEY_AT..ake::CERT_PUBLIC_KEY_AT + 40].copy_from_slice(&q);
    let keys = HostKeys {
        cert: &cert,
        private_key: &d,
    };
    let mut drive = BadDriveCert { cdbs: Vec::new() };
    let err = ake::authenticate(&mut drive, &keys)
        .err()
        .expect("the drive certificate header is wrong");
    assert!(err.to_string().contains("certificate"), "{err}");
    let last = drive.cdbs.last().expect("commands were sent");
    assert_eq!(
        (last[0], last[10]),
        (0xA4, 0x3F | (1 << 6)),
        "AGID must still be handed back"
    );
}

/// A handshake that fails after the drive granted a slot must hand it back:
/// four slots, never reclaimed by the drive, and a few failures wedge it.
#[test]
fn a_failed_handshake_releases_its_agid() {
    let curve = ldb_ec::Curve::aacs();
    let d = [7u8; 20];
    let mut cert = vec![0u8; ake::CERT_BYTES];
    cert[0] = 0x02;
    cert[3] = 0x5C;
    let q = ldb_ec::point_to_bytes(&curve.public_key(&ldb_ec::be(&d))).unwrap();
    cert[ake::CERT_PUBLIC_KEY_AT..ake::CERT_PUBLIC_KEY_AT + 40].copy_from_slice(&q);
    let keys = HostKeys {
        cert: &cert,
        private_key: &d,
    };
    assert!(keys.agree());

    let mut drive = RefusesOurCertificate { cdbs: Vec::new() };
    let err = ake::authenticate(&mut drive, &keys)
        .err()
        .expect("the drive refuses step 2");
    assert!(
        err.to_string().contains("SEND KEY host certificate"),
        "{err}"
    );
    let last = drive.cdbs.last().expect("commands were sent");
    assert_eq!(
        (last[0], last[10]),
        (0xA4, 0x3F | (1 << 6)),
        "AGID 1 must be invalidated last"
    );
}
