//! Enumerating the optical drives attached to this machine.
//!
//! This module only *lists* what is there. It deliberately makes no decision
//! about what to do when there are several — that is interface behaviour and
//! belongs to whatever is talking to a person, not to a library that other
//! programs embed.

use std::path::PathBuf;

use crate::{Drive, ScsiRequest, SgioDrive};

/// Standard INQUIRY, 96 bytes: vendor `[8..16]`, product `[16..32]`, revision
/// `[32..36]`. One definition, so identity and degraded-state checks ask the same.
pub fn inquiry_request() -> ScsiRequest {
    ScsiRequest::read(vec![0x12, 0, 0, 0, 0x60, 0], 15, 96)
}

/// One optical drive found on this machine.
#[derive(Clone, Debug, serde::Serialize)]
pub struct DriveNode {
    /// The block device, e.g. `/dev/sr0`.
    pub block: PathBuf,
    /// The SCSI-generic node, e.g. `/dev/sg2`. Vendor commands need this one.
    pub generic: Option<PathBuf>,
    /// INQUIRY `[8:16]`, raw (untrimmed: trailing spaces are part of the field).
    pub vendor: String,
    /// INQUIRY `[16:32]`, raw.
    pub product: String,
    /// INQUIRY `[32:36]`, raw.
    pub revision: String,
    /// False when the node exists but we could not open it (permissions), in
    /// which case the identity fields are empty rather than invented.
    pub readable: bool,
}

impl DriveNode {
    /// `PIONEER BD-RW   BDR-UD04 1.14` — trimmed, for a one-line listing.
    pub fn describe(&self) -> String {
        if self.readable {
            format!(
                "{} {} {} {}",
                self.block.display(),
                self.vendor.trim(),
                self.product.trim(),
                self.revision.trim()
            )
        } else {
            format!("{} (cannot open: permission denied?)", self.block.display())
        }
    }
}

/// Vendor / product / revision from a drive that is **already open**.
///
/// [`discover_drives`] answers "what is attached"; this answers "what is THIS
/// handle". They are different questions -- by the time a command is running it
/// holds a `Drive` that may be a replay, a synthetic drive or a dry run, none
/// of which appear in `/sys/block` -- and a caller that had to re-enumerate to
/// name the drive it is already talking to could name the wrong one.
///
/// INQUIRY is read-only and is the first command any host sends at enumeration,
/// so asking costs nothing that was not going to be asked anyway.
pub fn inquiry_identity(drive: &mut dyn Drive) -> Option<(String, String, String)> {
    let res = drive.execute(&inquiry_request());
    if !res.ok() || res.data_in.len() < 36 {
        return None;
    }
    Some((
        String::from_utf8_lossy(&res.data_in[8..16]).into_owned(),
        String::from_utf8_lossy(&res.data_in[16..32]).into_owned(),
        String::from_utf8_lossy(&res.data_in[32..36]).into_owned(),
    ))
}

/// `PIONEER BD-RW BDR-UD04 1.14` — the one-line name a drive is filed under.
pub fn inquiry_name(drive: &mut dyn Drive) -> Option<String> {
    let (v, p, r) = inquiry_identity(drive)?;
    let name = format!("{} {} {}", v.trim(), p.trim(), r.trim());
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    (!name.is_empty()).then_some(name)
}

/// Every `/dev/srN` the kernel knows about, in name order, with its identity
/// read via INQUIRY where that is possible.
///
/// INQUIRY is read-only and cannot change drive state, so enumerating is always
/// safe. A drive that cannot be opened is still *listed* — with `readable:
/// false` — because "there is a second drive here but you lack permission on
/// it" is exactly the situation a caller must be able to distinguish from
/// "there is only one drive".
pub fn discover_drives() -> Vec<DriveNode> {
    let Ok(entries) = std::fs::read_dir("/sys/block") else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("sr"))
        .collect();
    names.sort();

    names
        .into_iter()
        .map(|name| {
            let block = PathBuf::from("/dev").join(&name);
            let generic = SgioDrive::generic_node(&block);
            let mut node = DriveNode {
                block: block.clone(),
                generic,
                vendor: String::new(),
                product: String::new(),
                revision: String::new(),
                readable: false,
            };
            if let Some((v, p, r)) = SgioDrive::open(&block)
                .ok()
                .and_then(|mut d| inquiry_identity(&mut d))
            {
                (node.vendor, node.product, node.revision, node.readable) = (v, p, r, true);
            }
            node
        })
        .collect()
}
