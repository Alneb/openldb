//! makemkvcon's host-object service intercept, as a [`Drive`] wrapper.
//!
//! Ground truth (makemkvcon 1.17.6, objdump, session-055): the SDF session
//! object's SCSI callback is three vtable slots (`0x3c2790`):
//!
//! ```text
//!   +0x38 FUN_006ba1b0  intercept:  cdb[0]==0 && cdb_len==16  -> service path
//!   +0x48 FUN_006bb3c0  translator: svc < 0xf600 -> only 0x12 passes;
//!                                   else idx = svc - 0xf600
//!   +0x58 FUN_006bc320  49-case dispatcher (`cmp esi,0x30; ja default`,
//!                                   jump table `.rodata 0x39b9f8`)
//! ```
//!
//! A record program that asks for a host object does **not** send a SCSI
//! command: it issues host call 6 with a 16-byte pseudo-CDB
//! `{0, 0, u16 service LE, u32 a, u32 b, u32 c}`. makemkvcon's marker for
//! "this is a service, not a command" is the request block's CDB length field
//! (`u32 == 0x10` at block +0x10) — here the same fact arrives as
//! [`ScsiRequest::cdb`] being exactly 16 bytes, which no real opcode-0 command
//! is (TEST UNIT READY CDBs are 6 bytes).
//!
//! The dispatcher is a **libcurl wrapper** (`dlsym` table at `0x84ccb8`:
//! `easy_init`, `easy_setopt`, `easy_perform`, `slist_append`, …) — an HTTP
//! transfer API for record programs. All 29 implemented cases are enumerated in
//! `docs/libredrive/HOST-SERVICE.md` §9. The census (session-055) found exactly
//! one service any repo record issues, from record #1020 selector 1:
//!
//! * `0xf62a` — create a transfer object (`0x83cd50`), `[obj+0x28] = a`;
//!   makemkvcon answers with a handle `0xabf0000 | n`.
//!
//! The wire special `0x12` (`arg7 == 0x12`, handler `0x6bafc0`) copies
//! `{[obj+0xe0], [obj+0xe8], u16 [obj+0xf0]}` — the session object's identity
//! fields, which its constructor zeroes (`0x825020e/19/24`) and nothing else
//! ever writes — so the faithful answer is twelve zero bytes.
//!
//! Everything else declines with `ret = -1` (the dispatcher's default), the
//! same answer makemkvcon gives its 20 empty jump-table slots and every
//! non-`0xf6xx` wire service. The 27 implemented-but-unissued curl cases are a
//! documented boundary: no measured issuer exists, so there is nothing to be
//! faithful *to* yet.
//!
//! The response, for every service path: `ret` in r0, SCSI status `0xab`,
//! and a 12-byte sense carrying the (possibly mutated) `a`, `b`, `c` echoed —
//! the intercept's response block `{u32 ret, u8 0xab, u32 12, a', b', c'}`
//! read straight out of `func_006ba1b0.c`.

use crate::{Drive, ScsiRequest, ScsiResult, Transferred};

/// First service number of the host-object range (`0xf600 + jump index`).
pub const SERVICE_BASE: u16 = 0xf600;
/// The handle base: makemkvcon returns `0xabf0000 | registry_index`.
pub const HANDLE_BASE: u32 = 0xabf0000;
/// The status byte makemkvcon's intercept stamps on every service answer.
pub const SERVICE_STATUS: u8 = 0xab;
/// Create a transfer object (`FUN_006bc320` case 42, target `0x6bc58e`):
/// `malloc(0x60)`, vtable `0x403900`, `[obj+0x28] = a`.
pub const SERVICE_OBJECT_CREATE: u16 = 0xf62a;
/// The identity read (`0x6bafc0`, vtable+0xb0): twelve zero bytes.
pub const SERVICE_IDENTITY: u16 = 0x12;

/// One host-object service a record issued, for tests and traces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Issued {
    /// Service number from the pseudo-CDB (`0xf600..=0xf631`, or wire `0x12`).
    pub service: u16,
    /// First operand (`cdb[4..8]`, LE).
    pub a: u32,
    /// Second operand (`cdb[8..12]`, LE).
    pub b: u32,
    /// Third operand (`cdb[12..16]`, LE).
    pub c: u32,
    /// Data-OUT bytes the record wanted to send.
    pub data_out_len: usize,
    /// Data-IN capacity the record asked for.
    pub data_in_len: usize,
}

/// Sits between the record VM and the real backend: answers host-object
/// services the way `FUN_006ba1b0` does and forwards everything else.
pub struct HostObjectServices<D: Drive> {
    inner: D,
    /// Registered object ids, in creation order; handle = `HANDLE_BASE | idx`.
    objects: Vec<u32>,
    /// Every service the run issued, in order.
    pub issued: Vec<Issued>,
}

impl<D: Drive> HostObjectServices<D> {
    /// Install the intercept in front of `inner`. The registry starts empty, so
    /// the first create answers `HANDLE_BASE | 0`, matching a fresh session.
    pub fn new(inner: D) -> Self {
        Self {
            inner,
            objects: Vec::new(),
            issued: Vec::new(),
        }
    }

    /// The pseudo-CDB service of a request, or `None` for a real command.
    ///
    /// `cdb[0] == 0 && cdb[1] == 0 && cdb.len() == 16` is makemkvcon's
    /// `cdb[0]==0 && u32@(block+0x10)==0x10`: the length marker and the
    /// leading zeros together cannot be a real SCSI command.
    fn service(req: &ScsiRequest) -> Option<(u16, u32, u32, u32)> {
        if req.cdb.len() != 16 || req.cdb[0] != 0 || req.cdb[1] != 0 {
            return None;
        }
        let le16 = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]);
        let le32 = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let service = le16(&req.cdb[2..4]);
        let (a, b, c) = (
            le32(&req.cdb[4..8]),
            le32(&req.cdb[8..12]),
            le32(&req.cdb[12..16]),
        );
        Some((service, a, b, c))
    }

    /// The 12-byte sense makemkvcon echoes back: `a`, `b`, `c`, little-endian.
    fn echoed(a: u32, b: u32, c: u32) -> Vec<u8> {
        let mut sense = Vec::with_capacity(12);
        sense.extend_from_slice(&a.to_le_bytes());
        sense.extend_from_slice(&b.to_le_bytes());
        sense.extend_from_slice(&c.to_le_bytes());
        sense
    }

    fn answer(req: &ScsiRequest, ret: i32, data_in: Vec<u8>, a: u32, b: u32, c: u32) -> ScsiResult {
        // makemkvcon's intercept reports the service answer through the same
        // struct a SCSI exchange uses: ret in r0, status 0xab, and the 12-byte
        // sense area carrying the echoed operands. The `data_in` byte count is
        // honest per phase: the 0x12 read moves its 12 bytes, everything else
        // moves nothing.
        let transferred = if data_in.is_empty() {
            Transferred::None
        } else {
            Transferred::In(12)
        };
        ScsiResult::new(
            ret,
            SERVICE_STATUS,
            data_in,
            Self::echoed(a, b, c),
            transferred,
            format!(
                "host-object service 0x{:04x} (a=0x{a:x} b=0x{b:x} c=0x{c:x})",
                Self::service(req).map_or(0, |(s, ..)| s)
            ),
        )
    }

    fn intercept(&mut self, req: &ScsiRequest) -> Option<ScsiResult> {
        let (service, a, b, c) = Self::service(req)?;
        self.issued.push(Issued {
            service,
            a,
            b,
            c,
            data_out_len: req.data_out.len(),
            data_in_len: req.data_in_len,
        });
        let res = match service {
            // makemkvcon creates a transfer object and answers with a handle.
            // `0xf600`-family creators (`easy_init`, `slist_append`, buffer
            // objects) share this shape but have no measured issuer.
            SERVICE_OBJECT_CREATE => {
                let handle = HANDLE_BASE | self.objects.len() as u32;
                self.objects.push(a);
                Self::answer(req, handle as i32, Vec::new(), a, b, c)
            }
            // The identity read: twelve zero bytes, capacity must be 0x12.
            SERVICE_IDENTITY if req.data_in_len == 0x12 => {
                Self::answer(req, 0, vec![0; 12], a, b, c)
            }
            // The dispatcher's default, and every case with no measured issuer.
            _ => Self::answer(req, -1, Vec::new(), a, b, c),
        };
        Some(res)
    }
}

impl<D: Drive> Drive for HostObjectServices<D> {
    fn name(&self) -> String {
        format!("host-objects:{}", self.inner.name())
    }

    fn execute(&mut self, req: &ScsiRequest) -> ScsiResult {
        self.intercept(req)
            .unwrap_or_else(|| self.inner.execute(req))
    }

    fn is_real(&self) -> bool {
        self.inner.is_real()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NullDrive;

    fn pseudo_cdb(service: u16, a: u32, b: u32, c: u32) -> ScsiRequest {
        let mut cdb = vec![0u8, 0u8];
        cdb.extend_from_slice(&service.to_le_bytes());
        cdb.extend_from_slice(&a.to_le_bytes());
        cdb.extend_from_slice(&b.to_le_bytes());
        cdb.extend_from_slice(&c.to_le_bytes());
        ScsiRequest::new(cdb, 30, Vec::new(), 0x40)
    }

    #[test]
    fn object_create_answers_with_a_registry_handle() {
        let mut d = HostObjectServices::new(NullDrive);
        let res = d.execute(&pseudo_cdb(SERVICE_OBJECT_CREATE, 0x1000_0000, 0, 0));
        assert_eq!(res.ret, HANDLE_BASE as i32);
        assert_eq!(res.status, SERVICE_STATUS);
        assert_eq!(res.sense.len(), 12);
        assert_eq!(res.sense[0..4], 0x1000_0000u32.to_le_bytes());
        // The next object gets the next index.
        let res2 = d.execute(&pseudo_cdb(SERVICE_OBJECT_CREATE, 7, 0, 0));
        assert_eq!(res2.ret, (HANDLE_BASE | 1) as i32);
    }

    #[test]
    fn identity_read_returns_the_constructor_zeroes() {
        let mut d = HostObjectServices::new(NullDrive);
        let mut req = pseudo_cdb(SERVICE_IDENTITY, 0, 0, 0);
        req.data_in_len = 0x12;
        let res = d.execute(&req);
        assert_eq!(res.ret, 0);
        assert_eq!(res.data_in, vec![0u8; 12]);
    }

    #[test]
    fn everything_else_declines_with_the_dispatcher_default() {
        let mut d = HostObjectServices::new(NullDrive);
        for svc in [0xf600u16, 0xf604, 0xf610, 0xf62b, 0xf631, 0x11, 0x13] {
            let res = d.execute(&pseudo_cdb(svc, 1, 2, 3));
            assert_eq!(res.ret, -1, "service 0x{svc:04x}");
            assert_eq!(res.status, SERVICE_STATUS);
        }
        // A 0x12 with the wrong capacity does not take the identity path.
        let res = d.execute(&pseudo_cdb(SERVICE_IDENTITY, 0, 0, 0));
        assert_eq!(res.ret, -1);
    }

    #[test]
    fn real_commands_pass_through_untouched() {
        let mut d = HostObjectServices::new(NullDrive);
        // A genuine TEST UNIT READY: opcode 0, six-byte CDB.
        let res = d.execute(&ScsiRequest::none([0u8; 6], 30));
        assert_eq!(
            res.ret, -2,
            "NullDrive refuses; the wrapper must not answer it"
        );
        assert_eq!(d.issued.len(), 0);
    }
}
