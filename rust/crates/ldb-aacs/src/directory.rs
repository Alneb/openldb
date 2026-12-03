//! The AACS directory scan — `FUN_00698a20`'s record switch, as a value.
//!
//! makemkvcon walks the AACS directory as a stream of records
//! (`{u8 type, BE u24 len, payload}`), validates each, and accumulates a
//! **flags word** (`local_b40`). After the walk it requires
//! `(required_mask & flags) == required_mask` — the mask coming from the
//! DI record ([`crate::di`]) — before the host ladder may run. Everything
//! measured below is `func_00698a20.c` lines 217–610 (session-052):
//!
//! | type | validation | flag | collected |
//! |---|---|---|---|
//! | `4` | len ≥ 10 | `0x4` | MKB body (`payload[0..]`) + version ([`mkb_version`]) |
//! | `0x10` | len == `0xc` | `0x1` | the 8-byte DI payload (the 12-byte disc record: `0x10`, len, payload) |
//! | `2` | len == `0x2c` | `0x20` | 8-byte value `payload[4..12]` |
//! | `5` | len ≥ `0x14`, `(len-4)%16==0`, units ≥ version | `0x8` | unit list |
//! | `0xc` | same as `5` | `0x4000` | unit list |
//! | `0x21` | unit-key file: `{BE u32 total, {BE u32 count, 0x28 B, count*8 B}…}`, counts add up | `0x10` | unit-key data |
//! | `0x28` | — | `0x1000` | — |
//! | `0x2d` | len ≥ `0x14`, version ≠ 0, `(len-0x14)` even, units ≥ version | `0x8000` | `payload[0x10..]` |
//! | `0x2f` | `(len-4)%16==0` | `0x10000` | the full payload as 16-byte units |
//! | `0x81` | len ≥ `0x14` | `0x2` | `payload[0..0x10]` as two u64s |
//! | `0x86` | len ≥ `0x14` | `0x2000` | `payload[0..0x10]` as two u64s |
//! | other (`3`,`6`–`0x1f`,`0x22`–`0x27`,`0x29`–`0x2b`,`0x2e`) | — | — | skipped |
//!
//! `len` in the table **includes the 4-byte record header**, as in the C.
//! The type-2 value is collected with a high marker bit in makemkvcon
//! (`| 0x8000000000000000`); this port keeps the raw 8 bytes instead.

use crate::di::DI_LEN;
use crate::AacsError;

/// The AACS-directory flags word (`local_b40` in `FUN_00698a20`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectoryFlags(
    /// The accumulated flag bits; combine with [`DirectoryFlags::meets`].
    pub u32,
);

impl DirectoryFlags {
    /// Type `0x10` present (the DI record).
    pub const DI: u32 = 0x1;
    /// Type `4` present (the MKB body).
    pub const MKB: u32 = 0x4;
    /// Type `5` present (unit list).
    pub const TYPE_5: u32 = 0x8;
    /// Type `2` present (the 8-byte value).
    pub const TYPE_2: u32 = 0x20;
    /// Type `0x21` present (unit-key data).
    pub const TYPE_21: u32 = 0x10;
    /// Type `0x28` present (recognised, contents unused).
    pub const TYPE_28: u32 = 0x1000;
    /// Type `0x81` present (AACS 1.x Verify Media Key value).
    pub const TYPE_81: u32 = 0x2;
    /// Type `0x86` present (AACS 2.0 Verify Media Key value).
    pub const TYPE_86: u32 = 0x2000;
    /// Type `0xc` present (second unit list).
    pub const TYPE_C: u32 = 0x4000;
    /// Type `0x2d` present.
    pub const TYPE_2D: u32 = 0x8000;
    /// Type `0x2f` present (16-byte units).
    pub const TYPE_2F: u32 = 0x10000;

    /// makemkvcon's gate @ `0x69970c`: `(mask & flags) == mask`.
    pub fn meets(self, mask: u32) -> bool {
        self.0 & mask == mask
    }
}

/// One parsed directory record: `(type, payload)`.
#[derive(Clone, Debug)]
pub struct DirRecord<'a> {
    /// Record type byte.
    pub kind: u8,
    /// Payload after the 4-byte header; the header's length includes itself.
    pub payload: &'a [u8],
}

/// Split a raw AACS-directory stream into records.
///
/// Framing, measured: type byte, then a **big-endian u24 length**, then the
/// payload. The length must be a multiple of 4 and at least 4
/// (`func_00698a20.c:217-223`, error `0x1c087fe`), and must fit in what
/// remains of the stream.
pub fn parse_stream(data: &[u8]) -> Result<Vec<DirRecord<'_>>, AacsError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let rest = data.len() - off;
        if rest < 4 {
            return Err(AacsError::Structure(format!(
                "truncated record header at +0x{off:x} (makemkvcon 0x1c087fe)"
            )));
        }
        let kind = data[off];
        let len = u32::from_be_bytes([0, data[off + 1], data[off + 2], data[off + 3]]) as usize;
        if len & 3 != 0 || len < 4 || len > rest {
            return Err(AacsError::Structure(format!(
                "record 0x{kind:02x} at +0x{off:x}: bad length {len} (makemkvcon 0x1c087fe)"
            )));
        }
        out.push(DirRecord {
            kind,
            payload: &data[off + 4..off + len],
        });
        off += len;
    }
    Ok(out)
}

/// The MKB version, as `FUN_00698a20` scans it out of the MKB body
/// (`local_a4c`, `func_00698a20.c:325-337`).
///
/// The measured loop: 5-byte groups, first byte `< 0x40` continues the walk;
/// the scan **starts at group `groups - 4`** (or 0 when the MKB is shorter
/// than `0x19`), walks forward to the first group whose byte is `>= 0x40`
/// (or the end), and reports `index - 1`. Its intent — locating the last
/// version block — is inferred; the shape is measured, and this function
/// reproduces the shape.
pub fn mkb_version(mkb: &[u8]) -> u32 {
    let groups = (mkb.len() / 5) as u32;
    let mut i = if mkb.len() < 0x19 { 0 } else { groups - 4 };
    let mut off = (i * 5) as usize;
    loop {
        // bVar35: the cap check happens before the increment, and the
        // break lands after it — so even the cap path counts one group.
        let capped = groups <= i;
        let cur = off;
        i += 1;
        if capped {
            break;
        }
        off += 5;
        if mkb[cur] >= 0x40 {
            break;
        }
    }
    i - 1
}

/// Everything the directory scan collected.
#[derive(Clone, Debug, Default)]
pub struct DirectoryScan {
    /// The accumulated flags word; compare with [`DirectoryFlags::meets`].
    pub flags: DirectoryFlags,
    /// Type `0x10` — the 8-byte DI payload. Feed [`crate::di::Di::parse`] the full
    /// 12-byte record (`0x10`, BE u24 `len`, this payload) for the class.
    pub di: Option<[u8; DI_LEN - 4]>,
    /// Type `4` — the MKB body.
    pub mkb: Option<Vec<u8>>,
    /// Type `4` — [`mkb_version`] of the collected MKB.
    pub mkb_version: Option<u32>,
    /// Type `2` — the 8-byte value.
    pub type_2_value: Option<[u8; 8]>,
    /// Types `5`/`0xc` — unit lists.
    pub type_5: Option<Vec<u8>>,
    /// Type `0xc` unit list (same validation as `5`, different flag).
    pub type_c: Option<Vec<u8>>,
    /// Type `0x21` — unit-key data (the `count*8` bytes of every
    /// sub-record concatenated).
    pub type_21: Option<Vec<u8>>,
    /// Type `0x2d` — `payload[0x10..]`.
    pub type_2d: Option<Vec<u8>>,
    /// Type `0x2f` — the full payload as 16-byte units.
    pub type_2f: Option<Vec<u8>>,
    /// Types `0x81`/`0x86` — the value pair `payload[0..0x10]`, read as two
    /// u64s (`local_a6c`/`local_a64`).
    pub type_81_value: Option<[u8; 16]>,
    /// The AACS 2.0 relocation (`0x86`) of the same value.
    pub type_86_value: Option<[u8; 16]>,
}

fn fail(kind: u8, what: &str) -> AacsError {
    AacsError::Structure(format!("AACS record 0x{kind:02x}: {what} (FUN_00698a20)"))
}

/// Scan parsed records, exactly as `FUN_00698a20`'s switch does.
///
/// Validation failures are errors, matching makemkvcon's `goto
/// LAB_00699a2f` paths; unknown record *types* are skipped silently.
pub fn scan<'a>(records: &[DirRecord<'a>]) -> Result<DirectoryScan, AacsError> {
    let mut s = DirectoryScan::default();
    let mut flags = 0u32;
    let mut version = 0u32; // local_a4c: known once the MKB record is seen

    for r in records {
        let len = r.payload.len() + 4; // the C checks include the 4-byte header
        let p = r.payload;
        match r.kind {
            2 => {
                if len != 0x2C {
                    return Err(fail(2, &format!("length {len:#x} != 0x2c")));
                }
                s.type_2_value = Some(p[4..12].try_into().expect("fixed size"));
                flags |= DirectoryFlags::TYPE_2;
            }
            4 => {
                if len < 10 {
                    return Err(fail(
                        4,
                        &format!("length {len} < 10 (makemkvcon 0x1c088fb)"),
                    ));
                }
                version = mkb_version(p);
                s.mkb_version = Some(version);
                s.mkb = Some(p.to_vec());
                flags |= DirectoryFlags::MKB;
            }
            5 | 0xC => {
                if len < 0x14 {
                    return Err(fail(
                        r.kind,
                        &format!("length {len:#x} < 0x14 (makemkvcon 0xcb42219)"),
                    ));
                }
                let body = len - 4;
                if body % 16 != 0 {
                    return Err(fail(
                        r.kind,
                        &format!("body {body:#x} not a multiple of 16 (makemkvcon 0xcb42219)"),
                    ));
                }
                let units = (body / 16) as u32;
                if version == 0 {
                    return Err(fail(r.kind, "no MKB version yet (makemkvcon 0xcb42247)"));
                }
                if units < version {
                    return Err(fail(
                        r.kind,
                        &format!("{units} units < MKB version {version} (makemkvcon 0x73a579b)"),
                    ));
                }
                if r.kind == 5 {
                    s.type_5 = Some(p.to_vec());
                    flags |= DirectoryFlags::TYPE_5;
                } else {
                    s.type_c = Some(p.to_vec());
                    flags |= DirectoryFlags::TYPE_C;
                }
            }
            0x10 => {
                if len != 0xC {
                    return Err(fail(0x10, &format!("length {len:#x} != 0xc")));
                }
                s.di = Some(p.try_into().expect("len checked"));
                flags |= DirectoryFlags::DI;
            }
            0x21 => {
                if len < 8 {
                    return Err(fail(0x21, &format!("length {len:#x} < 8")));
                }
                // The unit-key file: a declared total unit count, then
                // sub-records of {BE u32 count, 0x28 B, count*8 B} (stride
                // 0x2c + count*8), whose counts must add up exactly.
                let declared = u32::from_be_bytes(p[0..4].try_into().expect("fixed size")) as usize;
                let mut units = 0usize;
                let mut off = 4usize;
                let mut data = Vec::new();
                while off < p.len() {
                    if p.len() - off < 0x10 {
                        return Err(fail(
                            0x21,
                            &format!("truncated sub-record at +{off:#x} (makemkvcon 0x73a5881)"),
                        ));
                    }
                    let count = u32::from_be_bytes(p[off..off + 4].try_into().expect("fixed size"))
                        as usize;
                    if count > declared - units {
                        return Err(fail(
                            0x21,
                            &format!(
                            "{count} units overruns the declared {declared} (makemkvcon 0xcb424cb)"
                        ),
                        ));
                    }
                    let body = 0x28 + count * 8;
                    if p.len() - off - 4 < body {
                        return Err(fail(
                            0x21,
                            &format!("sub-record at +{off:#x} overruns the record"),
                        ));
                    }
                    data.extend_from_slice(&p[off + 4 + 0x28..off + 4 + body]);
                    units += count;
                    off += 0x2C + count * 8;
                }
                if units != declared {
                    return Err(fail(
                        0x21,
                        &format!(
                            "unit count {units} != declared {declared} (makemkvcon 0x73a57e0)"
                        ),
                    ));
                }
                s.type_21 = Some(data);
                flags |= DirectoryFlags::TYPE_21;
            }
            0x28 => {
                flags |= DirectoryFlags::TYPE_28;
            }
            0x2D => {
                if len < 0x14 {
                    return Err(fail(0x2D, &format!("length {len:#x} < 0x14")));
                }
                let body = len - 0x14;
                if version == 0 {
                    return Err(fail(0x2D, "no MKB version yet"));
                }
                if body % 2 != 0 || body / 2 < version as usize {
                    return Err(fail(
                        0x2D,
                        &format!("body {body:#x} short or odd (makemkvcon 0xcb424f9)"),
                    ));
                }
                s.type_2d = Some(p[0x10..].to_vec());
                flags |= DirectoryFlags::TYPE_2D;
            }
            0x2F => {
                if (len - 4) % 16 != 0 {
                    return Err(fail(0x2F, &format!("body {len:#x} not a multiple of 16")));
                }
                s.type_2f = Some(p.to_vec());
                flags |= DirectoryFlags::TYPE_2F;
            }
            0x81 | 0x86 => {
                // len >= 0x14 -> payload >= 0x10: the two u64s makemkvcon
                // reads as local_a6c/local_a64 span payload[0..0x10].
                if len < 0x14 {
                    return Err(fail(r.kind, &format!("length {len:#x} < 0x14")));
                }
                let value: [u8; 16] = p[..0x10].try_into().expect("fixed size");
                if r.kind == 0x81 {
                    s.type_81_value = Some(value);
                    flags |= DirectoryFlags::TYPE_81;
                } else {
                    s.type_86_value = Some(value);
                    flags |= DirectoryFlags::TYPE_86;
                }
            }
            // The measured no-op set: 3, 6..0x1f, 0x22..0x27, 0x29..0x2b, 0x2e.
            _ => {}
        }
    }
    s.flags = DirectoryFlags(flags);
    Ok(s)
}

/// Scan a raw stream (framing + the switch).
pub fn scan_stream(data: &[u8]) -> Result<DirectoryScan, AacsError> {
    scan(&parse_stream(data)?)
}
