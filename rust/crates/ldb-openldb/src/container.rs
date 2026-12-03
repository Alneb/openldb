//! The SDF0 container: byte layout, addressing, and the AES/SHA-1/zlib pipeline.
//!
//! Ported from `python/libredrive/sdf_tool.py:60-250`. The authoritative written spec is
//! `data/libredrive/openldb/openldb-keys.txt`, which cites the makemkvcon address each
//! constant was read from.
//!
//! Nothing here is a secret. The root key is sixteen zero bytes, the IV is a
//! format constant, and every record key is a SHA-1 of a name built out of the
//! drive's own public INQUIRY response.

use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use sha1::{Digest, Sha1};

use crate::OpenLdbError;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;

/// `.rodata 0x399b50`, loaded into xmm0 at `0x831782` and handed to
/// `OSSL_AES_cbc_decrypt`. A FIXED IV shared by every blob.
///
/// This was once transcribed as sixteen zero bytes, and `openldb verify` caught
/// it. It is pinned by a test against the dataset's own `core.container.iv`.
pub const IV: [u8; 16] = [
    0x0b, 0xa0, 0xf8, 0xdd, 0xfe, 0xa6, 0x1f, 0xb3, 0xd8, 0xdf, 0x9f, 0x56, 0x6a, 0x05, 0x0f, 0x78,
];

/// `.rodata 0x402bf0` — the key used for the root descriptor: all zeroes.
pub const ROOT_KEY: [u8; 16] = [0u8; 16];

pub const MAGIC: &[u8; 4] = b"SDF0";
/// One table entry.
pub const REC_SIZE: usize = 48;
/// Offsets and lengths are counted in 16-byte units.
pub const UNIT: usize = 16;

/// Big-endian 24-bit integer — the container's native width.
fn u24(b: &[u8]) -> usize {
    (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
}

/// AES-128-CBC decrypt. Length must be a multiple of 16.
pub fn aes_cbc_decrypt(
    key: &[u8; 16],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, OpenLdbError> {
    if data.len() % 16 != 0 {
        return Err(OpenLdbError::Crypto(format!(
            "ciphertext length {} is not a multiple of the 16-byte block",
            data.len()
        )));
    }
    let mut buf = data.to_vec();
    Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|e| OpenLdbError::Crypto(format!("AES-CBC: {e}")))?;
    Ok(buf)
}

/// One 48-byte table entry, or the 16-byte root descriptor.
///
/// The root descriptor has no checksum/tag/wrapped-key fields of its own — its
/// checksum lives in the same `+8` slot and its key is [`ROOT_KEY`] — so it is
/// modelled as a record whose tail is simply absent.
#[derive(Clone, Debug)]
pub struct Record {
    pub index: i32,
    pub raw: Vec<u8>,
    pub resv: u8,
    pub rtype: u8,
    pub off: usize,
    pub len: usize,
    pub checksum: [u8; 8],
    pub tag: Option<[u8; 16]>,
    pub wrapped: Option<[u8; 16]>,
}

impl Record {
    pub fn parse(raw: &[u8], index: i32) -> Result<Self, OpenLdbError> {
        if raw.len() < 16 {
            return Err(OpenLdbError::Container(format!(
                "record #{index}: {} bytes, need at least 16",
                raw.len()
            )));
        }
        let mut checksum = [0u8; 8];
        checksum.copy_from_slice(&raw[8..16]);
        let tag = (raw.len() >= 32).then(|| {
            let mut t = [0u8; 16];
            t.copy_from_slice(&raw[16..32]);
            t
        });
        let wrapped = (raw.len() >= 48).then(|| {
            let mut w = [0u8; 16];
            w.copy_from_slice(&raw[32..48]);
            w
        });
        Ok(Self {
            index,
            raw: raw.to_vec(),
            resv: raw[0],
            rtype: raw[1],
            off: u24(&raw[2..5]),
            len: u24(&raw[5..8]),
            checksum,
            tag,
            wrapped,
        })
    }

    /// The 10-bit lookup key the binary computes at `0x8305fd`.
    pub fn key(&self) -> u16 {
        ((u16::from(self.resv) & 3) << 8) | u16::from(self.rtype)
    }
    pub fn byte_off(&self) -> usize {
        self.off * UNIT
    }
    pub fn byte_len(&self) -> usize {
        self.len * UNIT
    }
}

/// How a blob's compression wrapper was undone — reported so a caller can say
/// which path a payload came out of rather than guessing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unpacked {
    Raw,
    Zlib,
    DeflateWithDict(u16),
}

impl Unpacked {
    /// The name the dataset records this route under.
    ///
    /// These exact strings appear in `openldb-core.json` and in every drive
    /// record's `encoding_in_container`, so they are part of the file format,
    /// not a debug rendering. `sdf_tool.py:190-201` is the other end.
    pub fn describe(&self) -> String {
        match self {
            Unpacked::Raw => "raw".into(),
            Unpacked::Zlib => "zlib".into(),
            Unpacked::DeflateWithDict(id) => format!("deflate+dict:0x{id:04x}"),
        }
    }
}

impl std::fmt::Display for Unpacked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// A parsed SDF0 container.
pub struct Sdf {
    pub data: Vec<u8>,
    pub version: u32,
    pub count: u32,
    pub field3: u32,
    /// In 16-byte units.
    pub span: u32,
    /// Observed: always 0x80.
    pub flags: u8,
    pub root: Record,
    pub records: Vec<Record>,
}

impl std::fmt::Debug for Sdf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Terse on purpose: `data` is ~2 MB.
        write!(
            f,
            "<Sdf v0x{:04x} {} records, {} bytes>",
            self.version,
            self.count,
            self.data.len()
        )
    }
}

impl Sdf {
    pub fn parse(data: Vec<u8>) -> Result<Self, OpenLdbError> {
        if data.len() < 0x20 || &data[..4] != MAGIC {
            return Err(OpenLdbError::Container("not an SDF0 container".into()));
        }
        let be = |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let (version, count, field3) = (be(4), be(8), be(12));
        let root = Record::parse(&data[0x10..0x20], -1)?;
        let need = 0x20 + count as usize * REC_SIZE;
        if data.len() < need {
            return Err(OpenLdbError::Container(format!(
                "container declares {count} records but is only {} bytes",
                data.len()
            )));
        }
        let records = (0..count as usize)
            .map(|i| {
                Record::parse(
                    &data[0x20 + i * REC_SIZE..0x20 + (i + 1) * REC_SIZE],
                    i as i32,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            data,
            version,
            count,
            field3,
            span: field3 & 0x00FF_FFFF,
            flags: (field3 >> 24) as u8,
            root,
            records,
        })
    }

    /// How many rows at the END of the table are name-addressed (types 3 and 4).
    ///
    /// The u16be at `0x10` — the root descriptor's first two bytes. makemkvcon's
    /// loader (1.18.4 `0x825ce0`) computes `split = count - this`; its seeded
    /// lookup scans `[0, split)` and its name lookups `[split, count)`.
    pub fn named_rows(&self) -> usize {
        (usize::from(self.root.resv) << 8) | usize::from(self.root.rtype)
    }

    /// Index of the first name-addressed row, when the header's count is sane.
    pub fn named_split(&self) -> Option<usize> {
        self.records.len().checked_sub(self.named_rows())
    }

    /// Stage 1+2: AES-CBC decrypt and verify the SHA-1 checksum.
    ///
    /// The checksum is a **wrong-key detector**, not an integrity afterthought:
    /// makemkvcon does exactly this at `0x830f0b` and fails with `0x8A100182`,
    /// so a wrong key is caught here rather than producing garbage three layers
    /// up.
    pub fn decrypt(&self, rec: &Record, key: &[u8; 16]) -> Result<Vec<u8>, OpenLdbError> {
        let (start, end) = (rec.byte_off(), rec.byte_off() + rec.byte_len());
        if end > self.data.len() {
            return Err(OpenLdbError::Container(format!(
                "record {}: blob runs past EOF",
                rec.index
            )));
        }
        let pt = aes_cbc_decrypt(key, &IV, &self.data[start..end])?;
        let got = &Sha1::digest(&pt)[..8];
        if got != rec.checksum {
            return Err(OpenLdbError::WrongKey {
                index: rec.index,
                got: crate::hex(got),
                want: crate::hex(&rec.checksum),
            });
        }
        Ok(pt)
    }

    /// Stage 4: undo the container's compression wrapper.
    ///
    /// The marker byte at `[0]` selects: `< 0xFE` raw, `0xFF` zlib (stream from
    /// `[4:]`), `0xFE` raw deflate (`windowBits = -15`) against a preset
    /// dictionary named by a u16be at `[4..6]`.
    ///
    /// The u24be at `[1..4]` of both compressed forms is the GROWTH: the output
    /// is `[1..4] + pt.len()` bytes. makemkvcon (1.18.4 `0x825ff0`) allocates
    /// exactly that and fails on anything longer, so it is enforced as a ceiling.
    pub fn unpack(
        &self,
        pt: &[u8],
        dicts: &mut dyn FnMut(u16) -> Result<Vec<u8>, OpenLdbError>,
    ) -> Result<(Vec<u8>, Unpacked), OpenLdbError> {
        let marker = *pt
            .first()
            .ok_or_else(|| OpenLdbError::Container("empty plaintext blob".into()))?;
        if marker < 0xFE {
            return Ok((pt.to_vec(), Unpacked::Raw));
        }
        // Both compressed forms carry a header (4 B zlib, 6 B deflate+dict); a
        // blob shorter than its header is corrupt, and must not panic the reader.
        let header = if marker == 0xFF { 4 } else { 6 };
        if pt.len() < header {
            return Err(OpenLdbError::Container(format!(
                "compressed blob (marker 0x{marker:02x}) is {} bytes, shorter than its {header}-byte header",
                pt.len()
            )));
        }
        let ceiling = u24(&pt[1..4]) + pt.len();
        if marker == 0xFF {
            let out = inflate(&pt[4..], None, ceiling)?;
            return Ok((out, Unpacked::Zlib));
        }
        let dict_id = u16::from_be_bytes([pt[4], pt[5]]);
        let dict = dicts(dict_id)?;
        let out = inflate(&pt[6..], Some(&dict), ceiling)?;
        Ok((out, Unpacked::DeflateWithDict(dict_id)))
    }

    // -- name-based addressing ---------------------------------------------

    /// Reproduce makemkvcon `0x8311c0`.
    ///
    /// The lookup buffer's FIRST byte is a domain separator that the code
    /// overwrites with 0 then 1, so the caller's name effectively starts at
    /// `buffer[1]`. `tag` selects the record; `keymask` unwraps its AES key.
    pub fn name_tag_and_keymask(name: &[u8]) -> ([u8; 16], [u8; 16]) {
        let mut buf = name.to_vec();
        if buf.is_empty() {
            buf.push(0);
        }
        buf[0] = 0;
        let tag = first16(&Sha1::digest(&buf));
        buf[0] = 1;
        let keymask = first16(&Sha1::digest(&buf));
        (tag, keymask)
    }

    /// AES-128-CBC decrypt the 16-byte wrapped key (makemkvcon `0x8312cd`).
    pub fn unwrap_key(wrapped: &[u8; 16], keymask: &[u8; 16]) -> Result<[u8; 16], OpenLdbError> {
        let out = aes_cbc_decrypt(keymask, &IV, wrapped)?;
        Ok(first16(&out))
    }

    /// Locate a preset dictionary (a type-4 record) — makemkvcon `0x830ff7`.
    ///
    /// The dictionary is addressed by a synthetic 8-byte "name":
    /// `00 da 00 00 00 00 <dict_id big-endian>`, run through the same
    /// tag/keymask construction as a real name.
    ///
    /// The binary's filter at `0x8310b5` reads `cmp esi, 0x400`, but `esi` there
    /// holds the key already shifted up by 8 — the key stored in a record is
    /// `0x004`. Comparing against `0x400` here matched nothing and silently
    /// broke every dictionary-compressed (`0xFE`) blob.
    pub fn dictionary(&self, dict_id: u16) -> Result<Vec<u8>, OpenLdbError> {
        let mut vrec = vec![0u8, 0xDA, 0, 0, 0, 0];
        vrec.extend_from_slice(&dict_id.to_be_bytes());
        let (tag, keymask) = Self::name_tag_and_keymask(&vrec);
        // Only the name-addressed tail of the table: makemkvcon (1.18.4 `0x8267d0`)
        // starts at the loader's split, so a type-4 row before it is never a
        // dictionary. Found by running that routine (python/dynamic/oracle_sdf_open.py).
        let split = self.named_split().unwrap_or(self.records.len());
        for r in &self.records[split..] {
            if r.key() == 0x004 && r.tag.as_ref() == Some(&tag) {
                // makemkvcon (1.18.4 `0x8267d0`) keeps scanning when a tag
                // match does not open, so one bad record cannot hide a good one.
                let Some(wrapped) = r.wrapped else { continue };
                let Ok(key) = Self::unwrap_key(&wrapped, &keymask) else {
                    continue;
                };
                let Ok(pt) = self.decrypt(r, &key) else {
                    continue;
                };
                // The binary would recurse into a dictionary's own dictionary;
                // no container has one, and refusing cannot loop.
                let Ok((out, _)) = self.unpack(&pt, &mut |id| {
                    Err(OpenLdbError::Container(format!(
                        "preset dictionary 0x{id:04x} would need another dictionary"
                    )))
                }) else {
                    continue;
                };
                return Ok(out);
            }
        }
        Err(OpenLdbError::NoDictionary(dict_id))
    }

    /// Decrypt and unpack in one step, resolving preset dictionaries from this
    /// same container.
    pub fn get(&self, rec: &Record, key: &[u8; 16]) -> Result<(Vec<u8>, Unpacked), OpenLdbError> {
        let pt = self.decrypt(rec, key)?;
        self.unpack(&pt, &mut |id| self.dictionary(id))
    }
}

fn first16(d: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Inflate a stream. `dict = None` means a zlib-wrapped stream; `Some` means raw
/// deflate (`windowBits = -15`) with a preset dictionary.
/// Inflate into at most `ceiling` bytes — the buffer makemkvcon gives zlib.
fn inflate(data: &[u8], dict: Option<&[u8]>, ceiling: usize) -> Result<Vec<u8>, OpenLdbError> {
    use flate2::{Decompress, FlushDecompress, Status};

    let mut dec = Decompress::new_with_window_bits(dict.is_none(), 15);
    if let Some(d) = dict {
        dec.set_dictionary(d)
            .map_err(|e| OpenLdbError::Crypto(format!("preset dictionary rejected: {e}")))?;
    }
    // Grow geometrically up to the ceiling, never past it: a blob declaring a
    // small growth cannot make us allocate what it actually inflates to.
    let mut out = Vec::with_capacity(data.len().saturating_mul(4).clamp(1024, ceiling.max(1024)));
    loop {
        let before = dec.total_out();
        let status = dec
            .decompress_vec(
                &data[dec.total_in() as usize..],
                &mut out,
                FlushDecompress::Finish,
            )
            .map_err(|e| OpenLdbError::Crypto(format!("inflate: {e}")))?;
        match status {
            Status::StreamEnd => break,
            Status::Ok | Status::BufError => {
                if out.len() > ceiling {
                    return Err(OpenLdbError::Container(format!(
                        "compressed blob inflates past the {ceiling} bytes it declares"
                    )));
                }
                if out.len() == out.capacity() {
                    out.reserve(out.capacity().max(1024));
                } else if dec.total_out() == before {
                    return Err(OpenLdbError::Crypto("inflate stalled".into()));
                }
            }
        }
    }
    if out.len() > ceiling {
        return Err(OpenLdbError::Container(format!(
            "compressed blob inflates to {} bytes, past the {ceiling} it declares",
            out.len()
        )));
    }
    Ok(out)
}
