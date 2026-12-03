//! How a LibreDrive drive takes part in disc decryption: makemkvcon's decision,
//! ported.
//!
//! # The gate, measured
//!
//! makemkvcon merges drive-info into the disc object (`FUN_00698a20`) and then
//! tests **one bit** — `disc+0x9c` bit 0, "the Volume ID is available" —
//! at `0x699b99`:
//!
//! ```text
//! 0x699b99: test BYTE PTR [r12+0x9c],0x1
//!           je   0x699bc4            ; skip the whole host ladder
//! 0x699bbf: call FUN_0069ae90        ; VUK = AES-G(Km, VID), unit keys
//! ```
//!
//! Bit set → the host ladder runs (`ldb_aacs::crypto`: `volume_unique_key`,
//! `cps_unit_key` — the port of exactly that call). Bit clear → the ladder is
//! **skipped entire**, and the rip proceeds on plain sector reads. That is the
//! whole decision: there is no "drive-decrypt mode" flag anywhere, because
//! there is no mode — the transport is the same either way.
//!
//! # How "the drive decrypts" actually works
//!
//! **There is no decrypt transport.** Measured in the transport layer: sector
//! reads are ordinary READ(6)/READ(10)/READ(12) sent verbatim through SG_IO
//! (`FUN_006b36f0` → `FUN_006b31b0`); the only opcodes the transport
//! special-cases are `0x28`/`0x08`/`0xA8` — and only to *skip pre-zeroing the
//! bounce buffer*, an optimisation that is itself the proof that these three
//! opcodes are the sector reads. No vendor read command, no "decrypted read"
//! CDB exists.
//!
//! On a MediaTek-family drive (LG BU40N), the **record's own entry program**
//! uploads a second volatile microcode stage (the 1904-byte `MODE SELECT(10)`,
//! distinct from the 1248-byte stage-1 unlock) — after which the *drive's own
//! firmware* decrypts AACS sectors before answering READ. makemkvcon issues
//! zero host AES in that state (measured, session-045: a full BU40N rip
//! performs no AES-G white-box operations), and the gate above stays clear
//! because the record serves no VID on that family. On the Renesas/Pioneer the
//! record peeks the VID instead, the gate sets, and the host ladder runs.
//!
//! # Can the drive decrypt *anything*, then?
//!
//! **No — and the boundary is structural, not a policy we chose.** The
//! in-drive decryption is the drive **firmware's own AACS implementation**,
//! uploaded per family by that family's record:
//!
//! * only the **disc in its own tray**, only **Blu-ray AACS** — including
//!   **AACS 2.0/UHD**: the drive-decrypt route is not gated on disc type at
//!   all (measured in `FUN_00698a20`/`FUN_006e0400`: the AACS1/AACS2 fork is
//!   host-side bookkeeping off the DI type `0x151003` and the mode byte; the
//!   stage-2 upload and the raw READ path it enables are disc-agnostic), so a
//!   stage-2 drive answers plaintext READs for UHD discs too;
//! * only on a **family whose record carries the decrypt stage** (measured:
//!   the BU40N/MediaTek does; the Pioneer/Renesas does not — it serves the VID
//!   and the host does the rest);
//! * and only while the **volatile microcode is loaded** — a power cycle ends
//!   it, exactly as with the stage-1 unlock.
//!
//! **Owning the keys is preferred, and both our drives permit it.** The host
//! ladder is the primary route, taken whenever the record serves key material
//! — and **both measured families serve entry `0x002`**: the Pioneer peeks the
//! VID (`READ BUFFER 02 77`), and the BU40N answers it with ten read-only
//! commands (measured: `1479f3f0…`, identical across runs, and identical to the
//! value the Pioneer served — two drives, two mechanisms, one value; see
//! [`crate::vid`]). What differs is **makemkvcon's own flow**: on the
//! MediaTek family it *prefers* stage-2 drive-decrypt and hands BD+ a random
//! VID — the keys-never-cross-the-bus state. Our port does not have to make
//! that choice: where makemkvcon falls back to drive-decrypt, we can still
//! ask `0x002` first and own the ladder. `DriveDecrypted` is what remains
//! when no record serves a VID at all.
//!
//! **AACS 2.0 changes the ladder's input, not the policy:** mode 3 iterates
//! the 4-candidate block instead of the single VID block — already ported as
//! `ldb_aacs::crypto::aacs2_vuk_candidates`.
//!
//! **Bus encryption (the "drive would not give even encrypted bytes"
//! failure).** The same flags word carries it: bit 24 (`0x1000000`) = "bus
//! encryption required" (from the drive-info block, byte 1 bit 0), bit 1 =
//! "bus key known" (item `0x4000084`, obtained by the AKE). makemkvcon's
//! answer to a bus-encrypting drive is the AKE — `FUN_0068ed40`, curve
//! `FUN_00693040` — and when BE is required but the bus key did not arrive it
//! **warns** (msg `0xd0f`: *"Both disc and drive require bus encryption, but
//! the bus key is not known."*) and **continues into a decryption that may
//! fail**. There is no read bypass, no alternate opcode, no vendor read
//! around a refused READ(10) — the generic retry count is all there is. Our
//! port of that AKE is `ldb_aacs::ake`.
//!
//! makemkvcon's own strings mark the same boundary: *"LibreDrive compatible
//! drive is required to open this disc - video can't be decrypted"* (neither
//! route available), and *"The volume Id is unknown for this disc, reporting
//! random VID to BD+ code"* — when the gate is clear but the drive decrypts,
//! makemkvcon **fabricates a random VID** for the BD+ VM rather than failing.
//!
//! # The route this crate recommends
//!
//! The VID route is the primary one — `HostLadder` — because it is the one
//! that works on *any* LibreDrive drive whose record serves entry `0x002`,
//! needs nothing volatile, and feeds the full ladder we already have. The
//! `DriveDecrypted` route is what makemkvcon silently falls back to, and this
//! module reports it as a first-class value with its evidence rather than
//! letting "the ladder did not run" be an implicit success.

use ldb_openldb::Sdf;
#[cfg(test)]
use ldb_scsi::hex;
use ldb_scsi::{Drive, ReadyDrive, ScsiRequest};

use crate::cache::IdentityCache;
use crate::status::{libredrive_state, DriveStatus, LibreDrive, LibreDriveState};
use crate::vid::{volume_id, VidRefusal, VolumeId};
use crate::LibreDriveError;

/// makemkvcon's bus-encryption flags word, as a value. Measured at the merge
/// (`FUN_00698730` → `disc+0x9c`) and the warn site (`FUN_00698a20` @
/// `0x699b31`).
///
/// **The failure mode this models** ("the drive would not give even the
/// encrypted bytes"): a bus-encrypting drive scrambles everything on the
/// bus, so host-side decryption gets ciphertext that no ladder key helps
/// with. makemkvcon's answer — and ours — is the AKE: run the handshake, take
/// the bus key (bit 1 here), decrypt bus units with its read data key
/// (`ldb_aacs::ake::decrypt_bus_unit`). When BE is required and the bus key
/// is missing, makemkvcon **warns and continues into a decryption that may
/// fail** — this type is how the Rust side states that instead of failing
/// silently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct BusEncryptionFlags(pub u32);

impl BusEncryptionFlags {
    /// Bit 24 (`0x1000000`): the drive requires bus encryption. Source: the
    /// drive-info block, byte 1 bit 0 (`FUN_0068ea80` @ `0x68eb43`,
    /// `test [data+1],1 → flags |= 0x5000000`).
    pub const REQUIRED: u32 = 0x100_0000;
    /// Bit 0: the VID is available (item `0x4000080`) — the host-ladder gate.
    pub const VID_AVAILABLE: u32 = 1;
    /// Bit 1: the bus key is known (item `0x4000084`, from the AKE
    /// `FUN_0068ed40`).
    pub const BUS_KEY_KNOWN: u32 = 2;

    pub fn required(self) -> bool {
        self.0 & Self::REQUIRED != 0
    }
    pub fn bus_key_known(self) -> bool {
        self.0 & Self::BUS_KEY_KNOWN != 0
    }
    /// The warn condition at `0x699b31`: BE required (`0x1000000`) and bus
    /// key unknown (`&0x1000002 == 0x1000000`). makemkvcon emits msg `0xd0f`
    /// ("Both disc and drive require bus encryption, but the bus key is not
    /// known.") and **continues**.
    pub fn warns_and_continues(self) -> bool {
        self.0 & 0x100_0002 == 0x100_0000
    }
}

/// Which side of the AACS ladder this disc+drive pair rides — makemkvcon's
/// gate at `disc+0x9c`, as a value.
///
/// The evidence travels with the verdict, as everywhere in this crate: a
/// `DriveDecrypted` without the state it was reached in is exactly the kind of
/// claim that cost earlier sessions when a closed vendor channel read as
/// "unsupported".
#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum DecryptRoute {
    /// VID available → the host ladder: `VUK = AES-G(Km, VID)` → unit keys.
    /// (`ldb_aacs::crypto::volume_unique_key` / `cps_unit_key`.)
    HostLadder {
        #[serde(flatten)]
        volume_id: VolumeId,
    },
    /// No VID, LibreDrive active → the record's own decrypt microcode is (or
    /// will be) loaded and **the drive decrypts**; reads stay plain READ(10).
    DriveDecrypted {
        /// How LibreDrive was found active — the status entry's own evidence.
        #[serde(flatten)]
        state: LibreDriveState,
        /// Why no record served a VID, per record tried.
        refusal: VidRefusal,
    },
    /// No VID **and** LibreDrive not answering → makemkvcon's capability error
    /// ("video can't be decrypted"); decryption is not available at all.
    Undetermined {
        /// The state that could not be confirmed ACTIVE.
        #[serde(flatten)]
        state: LibreDriveState,
        /// Why no record served a VID, per record tried.
        refusal: VidRefusal,
    },
}

/// The pure gate, for the caller that already holds both halves.
///
/// This is the literal port of the branch at `0x699b99`: VID present wins,
/// then LibreDrive-active, else undetermined.
pub fn route_from(vid: Result<&VolumeId, &VidRefusal>, status: &DriveStatus) -> DecryptRoute {
    match vid {
        Ok(v) => DecryptRoute::HostLadder {
            volume_id: v.clone(),
        },
        Err(refusal) => {
            let active = matches!(status.state.mode, LibreDrive::Active);
            if active {
                DecryptRoute::DriveDecrypted {
                    state: status.state.clone(),
                    refusal: refusal.clone(),
                }
            } else {
                DecryptRoute::Undetermined {
                    state: status.state.clone(),
                    refusal: refusal.clone(),
                }
            }
        }
    }
}

/// Ask the record for the VID, then classify the pair onto a route.
///
/// The drive must already be in LibreDrive mode for the `DriveDecrypted`
/// verdict to be reachable (that verdict's whole content is "the drive is
/// active and serves no VID"); enabling is the caller's decision, exactly as
/// in [`crate::vid::volume_id`].
pub fn decrypt_route(
    sdf: &Sdf,
    drive: &mut ReadyDrive<'_>,
    cache: &IdentityCache,
) -> Result<DecryptRoute, LibreDriveError> {
    decrypt_route_with(
        sdf,
        drive,
        cache,
        DecryptPreference::HostKeys,
        false,
        &mut |_| false,
    )
}

/// Which route to take when both are possible. Both our drives serve entry
/// `0x002`, so the host ladder is always *available* — this preference is
/// which one to *use*.
///
/// makemkvcon's own flow is `DriveDecrypt` where the family carries the
/// stage (it prefers the drive on MediaTek and hands BD+ a random VID); our
/// default is `HostKeys` because we prefer to own the keys. The stage-2
/// uploads are never host-built CDBs either way — they are what the record's
/// own entry programs emit when they run ([`crate::lib`] rule: ask the
/// record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptPreference {
    /// Ask entry `0x002`, own the keys, run the ladder on the host. Default.
    HostKeys,
    /// Load the record's stage-2 decrypt microcode (by running its entries)
    /// and let the drive decrypt — plain READ(10) answers plaintext.
    DriveDecrypt,
}

/// The full decision, with the stage-1 unlock and the stage-2 sweep wired in.
///
/// `DriveDecrypt` needs the record's entries **run** to load the decrypt
/// stage: `enable = true` performs the stage-1 unlock
/// ([`crate::unlock::unlock_drive`], the caller confirms the write), and the
/// route then performs the drive-info sweep — entry `0x004` — which is where
/// the MediaTek record emits its stage-2 uploads. On a family whose record
/// carries no stage this sweep is harmless (it measured 268 read-only
/// commands on the BU40N, and on the Pioneer it serves drive info).
pub fn decrypt_route_with(
    sdf: &Sdf,
    drive: &mut ReadyDrive<'_>,
    cache: &IdentityCache,
    preference: DecryptPreference,
    enable: bool,
    confirm: &mut dyn FnMut(&crate::unlock::UnlockPlan) -> bool,
) -> Result<DecryptRoute, LibreDriveError> {
    if enable {
        // Not fatal, and not silently swallowed: `DriveDecrypted` and
        // `Undetermined` both report the state the sweep then measures.
        let _report = crate::unlock::unlock_drive(sdf, &mut *drive, cache, confirm)?;
    }
    let status = libredrive_state(sdf, &mut *drive, cache)?;
    match preference {
        DecryptPreference::HostKeys => {
            let vid = volume_id(sdf, drive, cache)?;
            Ok(route_from(vid.as_ref(), &status))
        }
        DecryptPreference::DriveDecrypt => {
            if !matches!(status.state.mode, LibreDrive::Active) {
                // Honest fallback rather than a wrong verdict: without an
                // ACTIVE drive there is no stage-2 route to prefer.
                let vid = volume_id(sdf, drive, cache)?;
                return Ok(route_from(vid.as_ref(), &status));
            }
            // THE STAGE-2 LOAD: run the record's entries. The record's own
            // programs emit the uploads; the host never builds them.
            let sweep = crate::vid::run_drive_info(sdf, &mut *drive, cache);
            Ok(DecryptRoute::DriveDecrypted {
                state: status.state,
                refusal: VidRefusal {
                    attempts: vec![
                        "preference DriveDecrypt: the VID was not requested; the record's \
                         entries were run to load the decrypt stage"
                            .into(),
                        format!(
                            "stage-2 sweep (entry 0x004): ran={}, commands={}",
                            sweep.ran, sweep.commands
                        ),
                    ],
                },
            })
        }
    }
}

/// The in-drive decryption route: reads are **plain READ(10)**, nothing else.
///
/// Kept as a type rather than a convention so the "can we just decrypt
/// anything with the drive?" question has a place whose documentation is the
/// answer: no — see the module docs for the three-part boundary (this tray,
/// AACS only, this family's microcode, and volatile at that).
#[derive(Clone, Debug)]
pub struct DriveDecrypt {
    /// The status evidence this route was reached on.
    pub state: LibreDriveState,
}

impl DriveDecrypt {
    /// Build the route from an active status. Returns `None` if the state is
    /// not ACTIVE — a caller that cannot show the evidence should not be able
    /// to construct the verdict.
    pub fn from_active(state: &LibreDriveState) -> Option<Self> {
        matches!(state.mode, LibreDrive::Active).then(|| Self {
            state: state.clone(),
        })
    }

    /// Read `blocks` 2048-byte sectors at `lba` **as the drive answers them**.
    ///
    /// With the decrypt stage loaded the answer is plaintext; this function is
    /// the identical READ(10) either way, because that sameness is the finding:
    /// the transport layer (`FUN_006b36f0`) has no other form.
    ///
    /// Only a GOOD status with exactly `blocks * 2048` bytes is a successful
    /// read. A CHECK CONDITION arrives with `ret == 0` (the command was
    /// delivered and answered); returning its empty or partial `data_in` as if
    /// it were plaintext would hand the caller a silently short sector.
    pub fn read_decrypted(
        &self,
        drive: &mut dyn Drive,
        lba: u32,
        blocks: u16,
    ) -> Result<Vec<u8>, String> {
        let cdb = read10(lba, blocks);
        let expected = usize::from(blocks) * 2048;
        let req = ScsiRequest::read(cdb, 30, expected);
        let res = drive.execute(&req);
        if !res.ok() {
            return Err(format!(
                "READ(10) LBA 0x{lba:08x}, {blocks} block(s) failed: transport ret {}, \
                 status 0x{:02x}, sense [{}]: {}",
                res.ret,
                res.status,
                ldb_scsi::hex_spaced(&res.sense),
                res.explanation,
            ));
        }
        if res.data_in.len() != expected {
            return Err(format!(
                "READ(10) LBA 0x{lba:08x}, {blocks} block(s) returned {} bytes, expected \
                 {expected}: transport ret {}, status 0x{:02x}, sense [{}]: {}",
                res.data_in.len(),
                res.ret,
                res.status,
                ldb_scsi::hex_spaced(&res.sense),
                res.explanation,
            ));
        }
        Ok(res.data_in)
    }
}

/// READ(10) as the transport itself builds it: opcode 0x28, LBA big-endian at
/// bytes 2..6, transfer length (blocks) big-endian at 7..9.
fn read10(lba: u32, blocks: u16) -> Vec<u8> {
    let mut cdb = vec![0x28, 0];
    cdb.extend_from_slice(&lba.to_be_bytes());
    cdb.push(0);
    cdb.extend_from_slice(&blocks.to_be_bytes());
    cdb.push(0);
    cdb
}

/// The CDB shape, for anyone diffing against a capture.
#[cfg(test)]
pub(crate) fn read10_hex(lba: u32, blocks: u16) -> String {
    hex(&read10(lba, blocks))
}

#[cfg(test)]
mod tests {
    use super::read10_hex;

    /// The transport builds exactly the READ(10) a capture shows: opcode 0x28,
    /// BE LBA at [2..6], BE block count at [7..9].
    #[test]
    fn read10_is_the_standard_shape() {
        assert_eq!(read10_hex(0x0010_0000, 0x0200), "28000010000000020000");
    }
}
