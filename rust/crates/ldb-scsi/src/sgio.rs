//! A real optical drive, over Linux SG_IO.
//!
//! Ported from `python/libredrive/evm1.py:1678-1799`.

use std::fs::File;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};

use crate::{Direction, Drive, ScsiError, ScsiRequest, ScsiResult, Transferred};

const SG_IO: libc::c_ulong = 0x2285;
const SG_DXFER_NONE: i32 = -1;
const SG_DXFER_TO_DEV: i32 = -2;
const SG_DXFER_FROM_DEV: i32 = -3;

const SENSE_LEN: usize = 32;

/// `DRIVER_SENSE` from `<scsi/scsi.h>`. When set, `driver_status` is a delivered
/// answer with sense data attached, not a transport failure.
const DRIVER_SENSE: u16 = 0x08;

/// Did the kernel refuse the command instead of delivering an answer?
///
/// `ioctl() == 0` only says the SG_IO plumbing worked. The SCSI midlayer records
/// transport failures in `host_status` (`DID_NO_CONNECT`, `DID_TIME_OUT`, ...)
/// rather than an errno, and a non-zero `driver_status` without `DRIVER_SENSE`
/// means the low-level driver failed and supplied no sense buffer. In both cases
/// `status` is 0 and the command never reached the drive, so returning it as an
/// ordinary result would read as GOOD. The raw codes go into the explanation
/// because they are the only diagnosis available.
fn transport_refusal(hdr: &SgIoHdr) -> Option<String> {
    if hdr.host_status != 0 {
        return Some(format!(
            "SG_IO transport failed: host_status=0x{:04x}, driver_status=0x{:04x}",
            hdr.host_status, hdr.driver_status
        ));
    }
    if hdr.driver_status != 0 && hdr.driver_status & DRIVER_SENSE == 0 {
        return Some(format!(
            "SG_IO refused by the driver: driver_status=0x{:04x}, no sense data",
            hdr.driver_status
        ));
    }
    None
}

/// `struct sg_io_hdr` from Linux `<scsi/sg.h>`.
///
/// # Two traps this layout removes
///
/// 1. **Size.** Python packed this by hand and `struct.pack` does *not* emit a C
///    struct's trailing padding, so it produced 84 bytes while the kernel writes
///    `sizeof(sg_io_hdr_t)` = 88 (84 rounded up to 8-byte alignment). SG_IO wrote
///    past the buffer and surfaced as `SystemError: buffer overflow` on real
///    hardware. `#[repr(C)]` gets this right by construction; the static
///    assertion below pins it anyway.
/// 2. **Field indices.** The Python code read the reply by tuple index and had
///    `resid` at 11 (which is `pack_id`), truncating returned data by a garbage
///    amount whenever the kernel set `resid`. Named fields make that class of bug
///    impossible.
#[repr(C)]
#[derive(Default)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut libc::c_void,
    cmdp: *mut u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    usr_ptr: *mut libc::c_void,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
}

const _: () = assert!(
    std::mem::size_of::<SgIoHdr>() == 88,
    "sg_io_hdr must be 88 bytes on this target; the kernel writes that many"
);

/// A real optical drive addressed through Linux SG_IO.
///
/// Construct with [`SgioDrive::open`] (which upgrades `/dev/srN` to the
/// SCSI-generic node) or [`SgioDrive::open_with`] to keep the caller's node.
pub struct SgioDrive {
    /// The node the caller asked for, before any sysfs upgrade.
    pub requested: PathBuf,
    /// The node actually opened.
    pub path: PathBuf,
    file: File,
}

impl SgioDrive {
    /// `/dev/srN` -> `/dev/sgM`, via sysfs. `None` when there is no mapping.
    ///
    /// Vendor commands need the SCSI-generic node, not the block device. Ground
    /// truth (session-007): traced with strace, the real `makemkvcon` opens
    /// `/dev/sg2` `O_RDWR|O_NONBLOCK` — never `/dev/sr0` — and its WRITE BUFFER
    /// succeeds. Ours, on `/dev/sr0`, failed with EPERM: the block layer's SCSI
    /// command filter rejects an unlisted opcode without `CAP_SYS_RAWIO`, while
    /// the sg driver admits it on an `O_RDWR` handle. Same drive, same CDB,
    /// different door.
    ///
    /// The kernel itself publishes the mapping, so this is a lookup, not a
    /// guess, and works for any drive on any machine.
    pub fn generic_node(path: &Path) -> Option<PathBuf> {
        let name = path.file_name()?.to_str()?;
        let dir = format!("/sys/block/{name}/device/scsi_generic");
        let mut entries = std::fs::read_dir(dir).ok()?;
        let first = entries.next()?.ok()?;
        Some(PathBuf::from("/dev").join(first.file_name()))
    }

    /// Open a drive, upgrading `/dev/srN` to its generic node when that node is
    /// actually usable. If it is not, the caller's node is kept so the real open
    /// error speaks for itself rather than being masked by a fallback.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ScsiError> {
        Self::open_with(path, true)
    }

    /// [`SgioDrive::open`] with the node upgrade under caller control.
    /// `prefer_generic: false` opens exactly the path given — needed when a test
    /// pins a node, or when the caller already knows it holds an `sg` handle.
    pub fn open_with(path: impl AsRef<Path>, prefer_generic: bool) -> Result<Self, ScsiError> {
        let requested = path.as_ref().to_path_buf();
        let mut target = requested.clone();
        let is_sg = requested
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("sg"));
        if prefer_generic && !is_sg {
            if let Some(generic) = Self::generic_node(&requested) {
                // Only switch if it is readable AND writable.
                let usable = unsafe {
                    let c = std::ffi::CString::new(generic.as_os_str().as_encoded_bytes())
                        .map_err(|_| ScsiError::Open {
                            path: generic.clone(),
                            source: std::io::Error::other("path contains NUL"),
                        })?;
                    libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0
                };
                if usable {
                    target = generic;
                }
            }
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&target)
            .map_err(|source| ScsiError::Open {
                path: target.clone(),
                source,
            })?;
        Ok(Self {
            requested,
            path: target,
            file,
        })
    }

    fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

// `custom_flags` lives on the Unix extension trait.
use std::os::unix::fs::OpenOptionsExt;

impl Drive for SgioDrive {
    fn name(&self) -> String {
        format!("sgio:{}", self.path.display())
    }

    fn is_real(&self) -> bool {
        true
    }

    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        let mut sense = [0u8; SENSE_LEN];
        let mut cdb = req.cdb.clone();

        let direction = req.direction();
        // One buffer for either direction. For ToDrive it starts as the payload;
        // for FromDrive it starts zeroed and the kernel fills it.
        let mut buf: Vec<u8> = match direction {
            Direction::FromDrive => vec![0u8; req.data_in_len],
            Direction::ToDrive => req.data_out.clone(),
            Direction::None => Vec::new(),
        };
        let dxfer_direction = match direction {
            Direction::FromDrive => SG_DXFER_FROM_DEV,
            Direction::ToDrive => SG_DXFER_TO_DEV,
            Direction::None => SG_DXFER_NONE,
        };
        let blen = buf.len() as u32;

        let mut hdr = SgIoHdr {
            interface_id: i32::from(b'S'),
            dxfer_direction,
            cmd_len: cdb.len() as u8,
            mx_sb_len: SENSE_LEN as u8,
            iovec_count: 0,
            dxfer_len: blen,
            dxferp: if buf.is_empty() {
                std::ptr::null_mut()
            } else {
                buf.as_mut_ptr().cast()
            },
            cmdp: cdb.as_mut_ptr(),
            sbp: sense.as_mut_ptr(),
            timeout: req.timeout_s.max(1) * 1000,
            ..Default::default()
        };

        let rc = unsafe { libc::ioctl(self.fd(), SG_IO, std::ptr::addr_of_mut!(hdr)) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return ScsiResult::refused(format!("SG_IO ioctl failed: {err}"));
        }
        // A zero ioctl return does not mean the drive answered: the kernel can
        // fail the command in the midlayer (host_status) or the driver can
        // report a failure with no sense data (driver_status without
        // DRIVER_SENSE). Treating either as a normal result would hand back
        // status 0, i.e. GOOD, for a command the drive never saw.
        if let Some(why) = transport_refusal(&hdr) {
            return ScsiResult::refused(why);
        }

        let resid = hdr.resid.max(0) as usize;
        let sense_len = (hdr.sb_len_wr as usize).min(SENSE_LEN);

        let (data_in, transferred) = match direction {
            Direction::FromDrive => {
                let n = buf.len().saturating_sub(resid);
                buf.truncate(n);
                (buf, Transferred::In(n))
            }
            // For a data-OUT command the kernel reports what it could NOT send in
            // `resid`, so what the drive took is the request minus that. Computed
            // here, FROM THE KERNEL, rather than assumed to equal the request — a
            // short write is exactly the case the record's program checks for, and
            // getting this wrong is the eight-session bug in `Transferred`'s docs.
            Direction::ToDrive => (
                Vec::new(),
                Transferred::Out(req.data_out.len().saturating_sub(resid)),
            ),
            Direction::None => (Vec::new(), Transferred::None),
        };

        // SGIO_TRACE=1: one stderr line per command — CDB, SCSI status, sense
        // and transferred counts. The per-command visibility the disc-vid
        // diagnosis needs (which op inside a record's program gets CHECK
        // CONDITION on a given disc class).
        if std::env::var_os("SGIO_TRACE").is_some() {
            let hex =
                |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
            let (in_n, out_n) = match &transferred {
                Transferred::In(n) => (*n, 0),
                Transferred::Out(n) => (0, *n),
                Transferred::None => (0, 0),
            };
            eprintln!(
                "[sgio] cdb={} status=0x{:02x} sense={} in={in_n} out={out_n}",
                hex(&cdb),
                hdr.status,
                hex(&sense[..sense_len]),
            );
        }

        ScsiResult::new(
            0, // transport succeeded; see ScsiResult::ret on why a CHECK CONDITION is ret=0
            hdr.status,
            data_in,
            sense[..sense_len].to_vec(),
            transferred,
            format!("SG_IO on {}", self.path.display()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The decision the kernel's reply fields feed, exercised on a synthetic
    /// header — no ioctl, no device.
    #[test]
    fn transport_failures_are_refusals_not_good_answers() {
        let mut hdr = SgIoHdr::default();
        assert_eq!(
            transport_refusal(&hdr),
            None,
            "DID_OK/DRIVER_OK is an answer"
        );

        // DID_TIME_OUT: the midlayer failed the command and `status` remains 0,
        // so without this check the result would read as GOOD.
        hdr.host_status = 0x03;
        let why = transport_refusal(&hdr).expect("a host timeout must be refused");
        assert!(
            why.contains("0x0003"),
            "the code stays in the explanation: {why}"
        );
        hdr.host_status = 0;

        // A driver error without DRIVER_SENSE supplies nothing to decode.
        hdr.driver_status = 0x04;
        let why = transport_refusal(&hdr).expect("a sense-less driver error must be refused");
        assert!(
            why.contains("0x0004"),
            "the code stays in the explanation: {why}"
        );

        // DRIVER_SENSE means the sense buffer carries the answer; deliver it.
        hdr.driver_status = DRIVER_SENSE | 0x04;
        assert_eq!(transport_refusal(&hdr), None);
    }
}
