//! The drive-side AACS dialogue: `REPORT KEY` / `READ DISC STRUCTURE`, and
//! borrowing an AGID.
//!
//! Ported from `python/disc/aacs.py:535-731`.
//!
//! # Why this is where enforcement is actually visible
//!
//! The AACS key class (`REPORT KEY` key class `0x02`, and the Blu-ray formats of
//! `READ DISC STRUCTURE` above `0x7F`) is the AACS dialogue. Unlike a sector
//! read, a compliant drive answers it **only** after a drive-host AKE using a
//! licensed Host Certificate. Asking without one is therefore a direct test of
//! whether the drive still enforces — which a plain `READ(12)` on a Blu-ray is
//! not (see [`ldb_mmc::BD_PROFILES`]).

use ldb_mmc::{is_authentication_required, run, DiscError};
use ldb_scsi::Drive;
use serde::Serialize;

/// MMC `REPORT KEY` opcode (`0xA4`).
pub const OP_REPORT_KEY: u8 = 0xA4;
/// The AACS key class, CDB byte 7.
pub const KEY_CLASS_AACS: u8 = 0x02;

/// Ask the drive for an Authentication Grant ID.
pub const KF_AGID: u8 = 0x00;
/// The 128-bit Volume Identifier.
pub const KF_VOLUME_ID: u8 = 0x80;
/// The Pre-recorded Media Serial Number.
pub const KF_MEDIA_SERIAL: u8 = 0x81;
/// The Media Key Block, served by the drive rather than the filesystem.
///
/// `0x82` is the Media **Identifier**; the MKB is `0x83` (AACS text Table 4-17,
/// libaacs `MMC_READ_DISC_STRUCTURE_BLURAY_MKB`). Both are READ DISC STRUCTURE
/// formats, not REPORT KEY ones.
pub const KF_MEDIA_KEY_BLOCK: u8 = 0x83;
/// The Media Identifier (`0x82`), as distinct from the MKB (`0x83`).
pub const KF_MEDIA_IDENTIFIER: u8 = 0x82;
/// The read/write bus-encryption data keys (`0x84`).
pub const KF_DATA_KEYS: u8 = 0x84;
/// Hand an AGID back.
pub const KF_INVALIDATE_AGID: u8 = 0x3F;

/// Does this READ DISC STRUCTURE format require an established AKE/bus key?
///
/// §4.14.3.1, .2, .3 and .5 all terminate the command with `5/6F/02 KEY NOT
/// ESTABLISHED` until the bus key exists. The MKB (`0x83`) is the exception:
/// §4.14.3.4 transfers it "without using the AACS authentication process".
fn requires_bus_key(format: u8) -> bool {
    matches!(
        format,
        KF_VOLUME_ID | KF_MEDIA_SERIAL | KF_MEDIA_IDENTIFIER | KF_DATA_KEYS
    )
}

/// Human name of a REPORT KEY key-format byte, for logs and reports.
pub fn key_format_name(f: u8) -> String {
    match f {
        KF_AGID => "AGID".into(),
        KF_VOLUME_ID => "Volume ID".into(),
        KF_MEDIA_SERIAL => "Media Serial Number".into(),
        KF_MEDIA_IDENTIFIER => "Media Identifier".into(),
        KF_MEDIA_KEY_BLOCK => "Media Key Block".into(),
        KF_DATA_KEYS => "Data Keys".into(),
        KF_INVALIDATE_AGID => "invalidate AGID".into(),
        other => format!("key format 0x{other:02X}"),
    }
}

/// Issue the command that carries one AACS structure and return the raw
/// response.
///
/// The two opcodes are not interchangeable. AGID (`0x00`) and invalidation
/// (`0x3F`) are `REPORT KEY`'s six-bit formats: byte 7 is the AACS key class
/// and byte 10 packs AGID over the format. Everything from `0x80` up is a
/// `READ DISC STRUCTURE` 8-bit format living in byte 7 -- Volume ID (`0x80`),
/// PMSN (`0x81`), Media Identifier (`0x82`), MKB (`0x83`) and data keys
/// (`0x84`). Sending 0x80 through `REPORT KEY` sets the AGID bit instead and
/// asks for format 0, so the drive answers an AGID request or an empty
/// envelope. A refusal is still the informative case and comes back as a
/// `DiscError` carrying decoded sense.
pub fn report_key(
    drive: &mut dyn Drive,
    key_format: u8,
    agid: u8,
    length: u16,
    lba: u32,
    blocks: u8,
) -> Result<Vec<u8>, DiscError> {
    let (cdb, what) = if key_format & 0x80 != 0 {
        (
            ldb_mmc::key::disc_structure_cdb(key_format, agid, lba, 0, length),
            format!("READ DISC STRUCTURE ({})", key_format_name(key_format)),
        )
    } else {
        debug_assert!(
            key_format <= 0x3F,
            "REPORT KEY format 0x{key_format:02X} is not a 6-bit key format"
        );
        let cdb = [
            OP_REPORT_KEY,
            0,
            (lba >> 24) as u8,
            (lba >> 16) as u8,
            (lba >> 8) as u8,
            lba as u8,
            blocks,
            KEY_CLASS_AACS,
            (length >> 8) as u8,
            length as u8,
            ((agid & 0x03) << 6) | (key_format & 0x3F),
            0,
        ];
        (cdb, format!("REPORT KEY ({})", key_format_name(key_format)))
    };
    run(drive, &cdb, usize::from(length), &what)
}

/// Borrow an AGID from the drive and give it back.
///
/// # Why this is a guard object and not a parameter
///
/// An Authentication Grant ID is a **scarce drive resource** — typically the
/// drive has ONE — allocated by `REPORT KEY(AGID)` and released by
/// `REPORT KEY(invalidate)`. Asking a key-class question with a hardcoded
/// `agid=0` that was never allocated does not merely fail: it can leave the
/// drive's single AGID tied up, so every LATER probe fails with `0x55/0x00`
/// "system resource failure" and the report blames the drive for a mess the tool
/// made. That is exactly what happened on a real Pioneer BDR-UD04 (session-006).
///
/// If the drive will not grant an AGID at all, **that is itself the finding**,
/// and the session degrades to agid 0 with `granted = false` rather than
/// failing: the caller still wants to record what the refusal was.
pub struct AgidSession {
    /// The slot, or 0 when none was granted (a real AGID can be 0, so
    /// [`Self::granted`] is the flag that matters).
    pub agid: u8,
    /// Did the drive grant a slot at all?
    pub granted: bool,
    /// Why it did not, when it did not.
    pub error: Option<String>,
}

impl AgidSession {
    /// Ask for a slot. A refusal is recorded, not raised: the caller still
    /// wants to know what the refusal was.
    pub fn open(drive: &mut dyn Drive) -> Self {
        match report_key(drive, KF_AGID, 0, 8, 0, 0) {
            Ok(raw) if raw.len() >= 8 => {
                // The AGID is returned in the top two bits of the last byte.
                Self {
                    agid: (raw[7] >> 6) & 0x03,
                    granted: true,
                    error: None,
                }
            }
            Ok(raw) => Self {
                agid: 0,
                granted: false,
                error: Some(format!("the drive answered {} B, not 8", raw.len())),
            },
            Err(e) => Self {
                agid: 0,
                granted: false,
                error: Some(e.sense_text),
            },
        }
    }

    /// Give the AGID back. **Best effort**: the drive may already have
    /// reclaimed it, and failing to release must not mask the actual result.
    ///
    /// Explicit rather than a `Drop` impl because releasing needs the drive, and
    /// a destructor cannot be handed one — making the hand-back visible at the
    /// call site is better than a silent leak.
    pub fn close(self, drive: &mut dyn Drive) {
        if self.granted {
            let _ = report_key(drive, KF_INVALIDATE_AGID, self.agid, 0, 0, 0);
        }
    }
}

/// What the drive did when asked for the Volume ID.
#[derive(Clone, Debug, Serialize)]
pub struct VolumeIdReport {
    /// True only for a non-empty, non-zero VID answer.
    pub served: bool,
    /// The full response, space-separated hex, always kept as evidence.
    pub raw: Option<String>,
    /// The 16-byte VID field, lowercase hex.
    pub vid: Option<String>,
    /// The 16-byte MAC field, lowercase hex.
    pub mac: Option<String>,
    /// The response's own declared data length.
    pub declared_length: Option<u16>,
    /// True when the VID field was all zeros (an empty envelope).
    pub all_zero: bool,
    /// Whether an AGID was granted for the attempt.
    pub agid_granted: bool,
    /// The AGID refusal, when there was one.
    pub agid_error: Option<String>,
    /// True when the result is consistent with an enforcing drive.
    pub enforced: bool,
    /// Decoded sense, when the drive refused.
    pub sense: Option<String>,
    /// The verdict in words, including the empty-envelope case.
    pub reason: String,
}

/// Ask the drive for the Volume ID, and report **exactly what it did**.
///
/// The response is a 4-byte header (2-byte data length, 2 reserved) followed by
/// the 16-byte Volume ID and a 16-byte MAC. The raw bytes are always reported
/// alongside the parse, because if a drive answers with a different layout the
/// hex is the evidence and the parse is only an interpretation.
pub fn read_volume_id(drive: &mut dyn Drive) -> VolumeIdReport {
    let session = AgidSession::open(drive);
    let out = read_volume_id_in(drive, &session);
    session.close(drive);
    out
}

/// As [`read_volume_id`], but inside a session the caller already holds.
pub fn read_volume_id_in(drive: &mut dyn Drive, session: &AgidSession) -> VolumeIdReport {
    let (granted, agid, agid_error) = (session.granted, session.agid, session.error.clone());
    if !granted {
        // §4.14.3.1: without an established bus key this format is terminated
        // with 5/6F/02. Sending it with agid 0 anyway asks a slot we do not own
        // and cannot succeed; report the grant refusal instead.
        return VolumeIdReport {
            served: false,
            raw: None,
            vid: None,
            mac: None,
            declared_length: None,
            all_zero: false,
            agid_granted: false,
            agid_error: agid_error.clone(),
            enforced: false,
            sense: None,
            reason: format!(
                "no AGID was granted ({}); READ DISC STRUCTURE(Volume ID) needs an \
                 established AKE/bus key, so the query was not sent",
                agid_error.as_deref().unwrap_or("no reason given")
            ),
        };
    }
    let result = report_key(drive, KF_VOLUME_ID, agid, 36, 0, 0);

    let raw = match result {
        Ok(raw) => raw,
        Err(e) => {
            return VolumeIdReport {
                served: false,
                raw: None,
                vid: None,
                mac: None,
                declared_length: None,
                all_zero: false,
                agid_granted: granted,
                agid_error,
                enforced: is_authentication_required(&e.sense),
                sense: Some(e.sense_text.clone()),
                reason: format!(
                    "the drive refused READ DISC STRUCTURE(Volume ID): {}",
                    e.sense_text
                ),
            }
        }
    };

    let vid = if raw.len() >= 20 {
        raw[4..20].to_vec()
    } else {
        Vec::new()
    };
    let mac = if raw.len() >= 36 {
        raw[20..36].to_vec()
    } else {
        Vec::new()
    };
    let all_zero = vid.len() == 16 && vid.iter().all(|&b| b == 0);
    // The first two bytes are the response's own data length. For format 0x80
    // the spec fixes that field at 0x0022 (34) and the structure at 36 bytes
    // (Table 4-15), so anything shorter is a truncated or empty envelope -- a
    // refusal wearing a success's clothes -- and must not be reported as a VID.
    let declared = if raw.len() >= 2 {
        u16::from_be_bytes([raw[0], raw[1]])
    } else {
        0
    };
    let empty_envelope = declared < 34 || raw.len() < 36;

    if all_zero || empty_envelope {
        return VolumeIdReport {
            served: false,
            raw: Some(ldb_scsi::hex_spaced(&raw)),
            vid: Some(ldb_scsi::hex(&vid)),
            mac: None,
            declared_length: Some(declared),
            all_zero,
            agid_granted: granted,
            agid_error,
            enforced: true,
            sense: Some("no sense -- the command succeeded but returned nothing".into()),
            reason: format!(
                "the drive accepted READ DISC STRUCTURE(Volume ID) and returned a well-formed \
                 but EMPTY response (declared data length {declared}, Volume ID field all \
                 zeros). That is not a Volume ID: it is the drive declining to produce one \
                 because no AACS authentication has taken place."
            ),
        };
    }
    VolumeIdReport {
        served: true,
        raw: Some(ldb_scsi::hex_spaced(&raw)),
        vid: Some(ldb_scsi::hex(&vid)),
        mac: Some(ldb_scsi::hex(&mac)),
        declared_length: Some(declared),
        all_zero: false,
        agid_granted: granted,
        agid_error,
        enforced: false,
        reason: "the drive returned a Volume ID with no AACS authentication having taken place"
            .into(),
        sense: None,
    }
}

/// One key format's outcome in the sweep.
#[derive(Clone, Debug, Serialize)]
pub struct KeyClassAnswer {
    /// The key format, by name.
    pub format: String,
    /// Did the drive produce real data for it?
    pub served: bool,
    /// Response length, when there was one.
    pub bytes: Option<usize>,
    /// First 16 bytes of the response, space-separated hex.
    pub head: Option<String>,
    /// Decoded sense or the empty-response note.
    pub sense: Option<String>,
}

/// Try the read-side AACS key formats and tabulate what the drive allows.
///
/// **Shape-based rather than a single hardcoded question**: an AGID request that
/// succeeds while the Volume ID is refused says something different from both
/// being refused, and only asking all of them shows which.
///
/// One AGID is held across the whole sweep. Requesting a fresh one per format
/// would exhaust a drive that owns a single AGID, and every format after the
/// first would report `0x55/0x00` — the tool measuring **its own footprint**
/// instead of the drive.
pub fn probe_key_class(drive: &mut dyn Drive) -> Vec<KeyClassAnswer> {
    let session = AgidSession::open(drive);
    let out = probe_key_class_in(drive, &session);
    session.close(drive);
    out
}

/// As [`probe_key_class`], but inside a session the caller already holds.
pub fn probe_key_class_in(drive: &mut dyn Drive, session: &AgidSession) -> Vec<KeyClassAnswer> {
    let mut out = vec![KeyClassAnswer {
        format: "AGID".into(),
        served: session.granted,
        bytes: session.granted.then_some(8),
        head: session
            .granted
            .then(|| format!("granted, agid={}", session.agid)),
        sense: if session.granted {
            None
        } else {
            Some(
                session
                    .error
                    .clone()
                    .unwrap_or_else(|| "not granted".into()),
            )
        },
    }];
    for (fmt, length) in [
        (KF_VOLUME_ID, 36u16),
        (KF_MEDIA_SERIAL, 36),
        // One MKB pack: 32,768 bytes of pack plus the 4-byte structure header.
        // The identifier structure (0x82) is 36 bytes, which is why 0x82 could
        // never have been the MKB.
        (KF_MEDIA_KEY_BLOCK, 32_772),
    ] {
        let name = key_format_name(fmt);
        if !session.granted && requires_bus_key(fmt) {
            // The format is refused 5/6F/02 without a bus key, and agid 0 may
            // belong to another process. Do not send it.
            out.push(KeyClassAnswer {
                format: name,
                served: false,
                bytes: None,
                head: None,
                sense: Some(format!(
                    "not attempted: no AGID/bus key ({}) -- this format requires an \
                     established AKE",
                    session.error.as_deref().unwrap_or("no reason given")
                )),
            });
            continue;
        }
        match report_key(drive, fmt, session.agid, length, 0, 0) {
            Ok(raw) => {
                let declared = if raw.len() >= 2 {
                    u16::from_be_bytes([raw[0], raw[1]])
                } else {
                    0
                };
                let empty = declared < 8 || raw.get(4..).is_none_or(|t| t.iter().all(|&b| b == 0));
                out.push(KeyClassAnswer {
                    format: name,
                    served: !empty,
                    bytes: Some(raw.len()),
                    head: Some(ldb_scsi::hex_spaced(&raw[..16.min(raw.len())])),
                    sense: empty.then(|| {
                        format!(
                            "empty response (declared length {declared}) -- accepted but \
                             produced nothing"
                        )
                    }),
                });
            }
            Err(e) => out.push(KeyClassAnswer {
                format: name,
                served: false,
                bytes: None,
                head: None,
                sense: Some(e.sense_text),
            }),
        }
    }
    out
}

/// Everything the AACS key class will say, asked in **one** AGID session.
#[derive(Clone, Debug, Serialize)]
pub struct KeyClassInterrogation {
    /// Whether the shared AGID was granted.
    pub agid_granted: bool,
    /// The AGID refusal, when there was one.
    pub agid_error: Option<String>,
    /// The Volume ID attempt, inside the same session.
    pub volume_id: VolumeIdReport,
    /// Every read-side key format tried, in order.
    pub formats: Vec<KeyClassAnswer>,
}

/// Ask the drive everything about the AACS key class, in ONE session.
///
/// # Why this exists, and why a caller should never do it by hand
///
/// [`read_volume_id`] and [`probe_key_class`] each open and close their own
/// `AgidSession`. Calling them back to back therefore asks a drive with ONE AGID
/// for a second one immediately after handing the first back, and a real Pioneer
/// BDR-UD04 answers the whole second sweep `0x55/0x00` "system resource
/// failure". The report then blames the drive for a mess the tool made -- the
/// session-006 hazard in miniature, and a known-open issue since session-025.
///
/// This is the fix, and it is a *structural* one rather than a note telling
/// callers to be careful: the two questions that must share a session are asked
/// by one function that owns it, so there is no call sequence a caller can
/// write that reproduces the bug.
pub fn interrogate_key_class(drive: &mut dyn Drive) -> KeyClassInterrogation {
    let session = AgidSession::open(drive);
    let out = KeyClassInterrogation {
        agid_granted: session.granted,
        agid_error: session.error.clone(),
        volume_id: read_volume_id_in(drive, &session),
        formats: probe_key_class_in(drive, &session),
    };
    session.close(drive);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldb_scsi::{ScsiRequest, ScsiResult, Transferred};

    struct Recording {
        cdbs: Vec<Vec<u8>>,
    }

    impl Drive for Recording {
        fn name(&self) -> String {
            "recording".into()
        }
        fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
            self.cdbs.push(req.cdb.clone());
            ScsiResult::new(
                0,
                0,
                vec![0u8; req.data_in_len],
                Vec::new(),
                Transferred::In(req.data_in_len),
                "canned answer",
            )
        }
    }

    fn cdb_for(format: u8, len: u16) -> Vec<u8> {
        let mut drive = Recording { cdbs: Vec::new() };
        let _ = report_key(&mut drive, format, 1, len, 0, 0);
        drive.cdbs.pop().expect("one command per report")
    }

    /// The three identifiers/materials above 0x7F are READ DISC STRUCTURE: the
    /// opcode is 0xAD and the format is the full byte 7. The old code masked
    /// 0x80 to 0x00 and sent it as an AGID on REPORT KEY, which is why a drive
    /// answered "nothing" instead of a Volume ID.
    #[test]
    fn identifiers_use_read_disc_structure_and_agid_stays_report_key() {
        for (format, code, len) in [
            (KF_VOLUME_ID, 0x80u8, 36u16),
            (KF_MEDIA_SERIAL, 0x81, 36),
            (KF_MEDIA_KEY_BLOCK, 0x83, 32_772),
        ] {
            let cdb = cdb_for(format, len);
            assert_eq!(cdb[0], 0xAD, "format 0x{format:02X} opcode");
            assert_eq!(cdb[1], 0x01, "Blu-ray media type");
            assert_eq!(cdb[7], code, "format 0x{format:02X} byte");
            assert_eq!(
                u16::from_be_bytes([cdb[8], cdb[9]]),
                len,
                "allocation length"
            );
            assert_eq!(cdb[10], 1 << 6, "AGID in byte 10");
        }

        let cdb = cdb_for(KF_AGID, 8);
        assert_eq!(cdb[0], 0xA4, "AGID allocation is still REPORT KEY");
        assert_eq!(cdb[7], KEY_CLASS_AACS);
        assert_eq!(cdb[10], 1 << 6, "AGID over a six-bit format of zero");
    }

    /// `0x82` is the Media Identifier (a 36-byte structure), not the MKB.
    #[test]
    fn the_mkb_is_format_0x83_not_the_media_identifier() {
        assert_eq!(KF_MEDIA_KEY_BLOCK, 0x83);
        assert_eq!(KF_MEDIA_IDENTIFIER, 0x82);
        assert_eq!(key_format_name(KF_MEDIA_KEY_BLOCK), "Media Key Block");
        assert_eq!(key_format_name(KF_MEDIA_IDENTIFIER), "Media Identifier");
    }

    /// Without an AGID the VID/PMSN/data-key structures are refused `5/6F/02`
    /// and must not be sent with a slot we do not own. The MKB is the exception:
    /// §4.14.3.4 reads it without AACS authentication, so it is still asked.
    #[test]
    fn an_ungranted_session_skips_the_bus_key_structures() {
        let mut drive = Recording { cdbs: Vec::new() };
        let session = AgidSession {
            agid: 0,
            granted: false,
            error: Some("refused".into()),
        };
        let report = read_volume_id_in(&mut drive, &session);
        assert!(!report.served);
        assert!(report.reason.contains("not sent"), "{}", report.reason);
        assert!(drive.cdbs.is_empty(), "the VID query must not be sent");

        let answers = probe_key_class_in(&mut drive, &session);
        for answer in answers
            .iter()
            .filter(|a| matches!(a.format.as_str(), "Volume ID" | "Media Serial Number"))
        {
            assert!(!answer.served, "{answer:?}");
            assert!(
                answer
                    .sense
                    .as_deref()
                    .is_some_and(|s| s.contains("not attempted")),
                "{answer:?}"
            );
        }
        assert_eq!(
            drive.cdbs.len(),
            1,
            "only the unauthenticated MKB structure may be asked"
        );
        assert_eq!((drive.cdbs[0][0], drive.cdbs[0][7]), (0xAD, 0x83));
    }

    /// Table 4-15 fixes the VID data-length field at `0x0022` and the
    /// structure at 36 bytes. A shorter declared length is a truncated
    /// envelope, not a served Volume ID.
    #[test]
    fn a_truncated_vid_envelope_is_not_served() {
        struct Canned(Vec<u8>);
        impl Drive for Canned {
            fn name(&self) -> String {
                "canned".into()
            }
            fn execute(&mut self, _req: &ScsiRequest) -> ScsiResult {
                ScsiResult::new(
                    0,
                    0,
                    self.0.clone(),
                    Vec::new(),
                    Transferred::In(self.0.len()),
                    "canned",
                )
            }
        }
        let session = AgidSession {
            agid: 1,
            granted: true,
            error: None,
        };
        let mut body = vec![0x11u8; 36];
        body[..2].copy_from_slice(&20u16.to_be_bytes());
        let report = read_volume_id_in(&mut Canned(body), &session);
        assert!(!report.served, "a declared 20 is not a 36-byte VID");

        let mut valid = vec![0x22u8; 36];
        valid[..2].copy_from_slice(&34u16.to_be_bytes());
        let report = read_volume_id_in(&mut Canned(valid), &session);
        assert!(report.served, "declared 34 and 36 bytes is the valid shape");
    }
}
