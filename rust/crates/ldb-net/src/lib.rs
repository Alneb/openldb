//! MakeMKV's update protocol: the endpoints, the transport, and the envelope.
//!
//! Transcribed from `makemkvcon` and from a capture of the real client taken
//! through its own `MMCURL_PATH` hook (`docs/NETWORK.md` §§7b-7f). The two
//! halves of that sentence matter and are kept apart on purpose:
//!
//! * the **envelope** is a format, read from real payloads and verified by
//!   round-tripping them, so it is stated as fact;
//! * the **endpoints** are what one capture and one probe sweep showed, so the
//!   things that could change under us -- the host, the `?c=` tag -- are
//!   constants in one place rather than scattered through the code.
//!
//! # What is known, and what is not
//!
//! Known: the request is a plain `GET` with no authentication of any kind. The
//! only `curl_slist_append` calls in the capture were `CURLOPT_RESOLVE` pins,
//! which are DNS overrides rather than HTTP headers; the sole client
//! identification is the `?c=` query parameter, in the clear. Every file here
//! was fetched with plain `curl`, no MakeMKV and no licence, and returned 200.
//!
//! The payloads are also **authenticated**, and that check is implemented: see
//! [`signature`], transcribed from the ECDSA verify at `0x830d6e` and confirmed
//! against two real containers. [`Envelope::parse`] still only tells you the
//! bytes are well-formed — authenticity comes from [`verify`], which is the only
//! way to obtain a [`Verified`].

mod rsa_modulus;
pub mod signature;
pub use signature::{verify, SignedBy, Verified, VerifyError};

use std::io::Read;

/// The largest response body this crate will hold in memory.
///
/// The real archives are ~23 MiB (`sdf.dat.gz` 2.0 MB, `hkd.dat.gz` 321 KB,
/// the store bundle ~23 MB); 64 MiB leaves room for growth without letting a
/// replaced or hostile mirror hand the process an unbounded body before any
/// signature check (which runs on the decompressed payload and therefore
/// cannot gate the download). Both the declared `Content-Length` and the bytes
/// actually read are checked.
pub const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// Read a response body, refusing anything above `cap` bytes.
///
/// The declared length is checked first, so an oversized body is refused
/// before it is read. A missing or lying `Content-Length` is still caught by
/// reading at most `cap + 1` bytes: if that extra byte exists, the body is
/// over the cap and is discarded rather than accumulated.
fn read_capped(
    reader: impl Read,
    declared: Option<u64>,
    cap: u64,
) -> std::io::Result<Vec<u8>> {
    if let Some(len) = declared {
        if len > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("response declares {len} bytes, over the {cap}-byte cap"),
            ));
        }
    }
    let mut bytes = Vec::new();
    reader.take(cap + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("response exceeds the {cap}-byte cap"),
        ));
    }
    Ok(bytes)
}

/// Where the update files live.
///
/// Discovered by capture: 1.18.4 resolves this host through a DNS-over-HTTPS
/// TXT lookup (`info._dksf.makemkv.com`) rather than carrying it in the binary,
/// which is why `strings` finds it in neither version. We use the name directly
/// -- it resolves through ordinary DNS -- and keep the discovery mechanism
/// documented rather than reimplemented, because a hardcoded host that stops
/// working is a clear failure, whereas a half-implemented discovery path that
/// silently picks the wrong host is not.
pub const HOST: &str = "makemkv.top";

/// The section every current file sits under. 1.17.6's `download/` now 404s.
pub const SECTION: &str = "svq";

/// The client tag the real 1.18.4 sends. Product, version and platform, in the
/// clear; the leading `2-` is unexplained and is reproduced rather than guessed
/// at. Sent verbatim so we ask exactly what the real client asks.
pub const CLIENT_TAG: &str = "2-MakeMKV_v1.18.4_linux(x64-release)";

/// One downloadable file.
///
/// An enum rather than a free-form path so a caller cannot invent an endpoint:
/// the bulk files are the three that answered 200 in the probe sweep, and
/// [`File::Shard`] is the per-shard route NETWORK.md §7j proved by probing both
/// edges of the served range (an earlier sweep that probed only two
/// nonexistent ids read their 404s as "no such route" — the control that had to
/// exist on a known id was missing). `sd1`, `sd2` and `download/sdf.dat.gz`
/// 404.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    /// The SDF container, enveloped. Unwraps to a bare `SDF0`.
    Sdf,
    /// The hkd update bundle: one enveloped record per shard.
    Hkd,
    /// The full hkd store bundle. Gzip-*framed* but NOT deflate (see
    /// [`Payload::decompress`]), so this crate fetches it without decoding.
    Store,
    /// One hkd shard by id, `svq/hkd_%08x.bin.gz`: a **plain gzip of the raw
    /// shard** — §7j shows `0x59` ungzips byte-identical to the local copy, no
    /// envelope. 404s for ids outside the served range.
    Shard(u32),
}

/// The range of shard ids the server serves, measured by the edge probe of
/// NETWORK.md §7j: every id here answered 200, every id below `0x59` and above
/// `0x2b9` 404'd. The bundle (`File::Hkd`) carries only the recent end of this;
/// a store that predates the bundle needs the per-shard route for the rest.
pub const SERVED_HKD_SHARDS: std::ops::RangeInclusive<u32> = 0x59..=0x2b9;

impl File {
    /// The path segment the server serves this file under.
    pub fn filename(self) -> String {
        match self {
            File::Sdf => "sdf.dat.gz".to_string(),
            File::Hkd => "hkd.dat.gz".to_string(),
            File::Store => "sd0.dat.gz".to_string(),
            File::Shard(id) => format!("hkd_{id:08x}.bin.gz"),
        }
    }

    /// Whether the payload is real gzip. `sd0.dat.gz` is not: its header says
    /// compression method `0x00` where deflate is `0x08`, with an extra field
    /// tagged `TA`. Naming this per-file stops a caller feeding it to a gzip
    /// decoder and reading the resulting error as a corrupt download.
    pub fn is_gzip(self) -> bool {
        !matches!(self, File::Store)
    }

    /// The full URL, including the `?c=` client tag. See the module docs for
    /// what that tag is and is not (it is the whole of the "authentication").
    pub fn url(self) -> String {
        format!(
            "https://{HOST}/{SECTION}/{}?c={CLIENT_TAG}",
            self.filename()
        )
    }

    /// The three whole-store files, in fetch order.
    pub fn all() -> [File; 3] {
        [File::Sdf, File::Hkd, File::Store]
    }
}

/// A fetched file, still enveloped.
pub struct Payload {
    /// Which file this is.
    pub file: File,
    /// Its bytes exactly as fetched.
    pub bytes: Vec<u8>,
}

impl Payload {
    /// Un-gzip, for the files that really are gzip.
    ///
    /// Returns `None` for [`File::Store`] rather than an error: not being
    /// deflate is a property of that file, not a failure of this one.
    pub fn decompress(&self) -> Option<std::io::Result<Vec<u8>>> {
        if !self.file.is_gzip() {
            return None;
        }
        // The server wraps most files in real deflate (CM=8) but serves some
        // members (per-shard HKD files) as CM=0 "stored" framing: a valid
        // RFC-1952 header with FLG = FEXTRA|FHCRC, the raw bytes as the body,
        // and a real CRC32+ISIZE footer. GzDecoder rejects CM=0 at the header,
        // so dispatch on the method byte before it can error.
        if self.bytes.len() >= 18 && self.bytes[2] == 0 {
            return Some(stored_decompress(&self.bytes));
        }
        let mut d = flate2::read::GzDecoder::new(&self.bytes[..]);
        Some(read_capped(&mut d, None, MAX_RESPONSE_BYTES))
    }
}

/// Decode a CM=0 gzip member: header `magic(2) CM(1) FLG(1) MTIME(4) XFL(1)
/// OS(1)`, then per FLG: FEXTRA `XLEN(2 LE) + XLEN bytes`, FHCRC 2 bytes, then
/// the stored body, then `CRC32(4) + ISIZE(4)`. Both footer fields are
/// verified against the body; the framing is not assumed, it is checked.
fn stored_decompress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    if bytes.len() < 18 || &bytes[0..2] != b"\x1f\x8b" || bytes[2] != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a CM=0 stored gzip member",
        ));
    }
    let flg = bytes[3];
    let mut off = 10usize;
    if flg & 0x04 != 0 {
        if off + 2 > bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "FEXTRA truncated",
            ));
        }
        let xlen = u16::from_le_bytes([bytes[off], bytes[off + 1]]) as usize;
        off += 2 + xlen;
        if off > bytes.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "FEXTRA extends past the member",
            ));
        }
    }
    if flg & 0x08 != 0 {
        let nul = bytes[off..].iter().position(|&b| b == 0).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "FNAME unterminated")
        })?;
        off += nul + 1;
    }
    if flg & 0x02 != 0 {
        off += 2; // FHCRC
    }
    if bytes.len() < off + 8 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stored body truncated before footer",
        ));
    }
    let body = &bytes[off..bytes.len() - 8];
    let (crc, isize) = {
        let f = &bytes[bytes.len() - 8..];
        (
            u32::from_le_bytes([f[0], f[1], f[2], f[3]]),
            u32::from_le_bytes([f[4], f[5], f[6], f[7]]),
        )
    };
    if (crc32c_rust(body)) != crc || body.len() as u32 != isize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stored framing footer mismatch",
        ));
    }
    Ok(body.to_vec())
}

fn crc32c_rust(data: &[u8]) -> u32 {
    let mut h = flate2::Crc::new();
    h.update(data);
    h.sum()
}

/// A parsed envelope: a flat chain of `(u32 tag, u32 len, value[len])`, big-endian.
///
/// Verified by round-tripping the real files: `sdf.dat.gz` consumes exactly
/// 2,011,868 of 2,011,868 bytes, `hkd.dat.gz` 321,472 of 321,472, with no
/// trailing slack in either. That exactness is the reason the format is stated
/// as read rather than as guessed -- a wrong record boundary anywhere in a
/// 2 MB chain would not land on the final byte.
///
/// **This is a structural check, not an authenticity one**, and the type
/// deliberately carries no `verified` flag — parsing cannot establish
/// authenticity, so nothing here could set one honestly. Authenticity is
/// [`verify`]'s job, and it hands back a [`Verified`] to prove it ran.
#[derive(Debug)]
pub struct Envelope {
    /// Records in file order, the format marker first.
    pub records: Vec<Record>,
}

/// One `[tag:u32be][len:u32be][body]` record of an envelope.
#[derive(Debug)]
pub struct Record {
    /// The record's tag word.
    pub tag: u32,
    /// The record's own 4-byte prefix. For [`TAG_PAYLOAD`] records in
    /// `hkd.dat.gz` this is the **shard id** (0x200, 0x201, … observed
    /// sequential); in `sdf.dat.gz`'s single record it is 156, whose meaning is
    /// not established.
    pub id: u32,
    /// The second prefix word. 3 for the SDF payload, 2 for every hkd record --
    /// consistent with a content type, which is inference, so the field is
    /// named for its position and not for that reading.
    pub kind: u32,
    /// The record's contents, after the 8-byte prefix.
    pub body: Vec<u8>,
}

/// Format marker; its body is the four bytes `TARD`.
pub const TAG_FORMAT: u32 = 0x0001_0003;
/// A content record.
pub const TAG_PAYLOAD: u32 = 0x0001_0004;
/// The `TAG_FORMAT` body every observed file carries.
pub const FORMAT_MAGIC: &[u8; 4] = b"TARD";

/// Why an envelope could not be parsed. Every variant names the numbers that
/// made it fail.
#[derive(Debug)]
pub enum EnvelopeError {
    /// A record's declared length runs past the end of the buffer. Reported
    /// with both numbers, because "malformed" alone cannot be acted on.
    Truncated {
        /// Offset of the record header.
        at: usize,
        /// Bytes the record declared after its header.
        need: usize,
        /// Bytes actually remaining.
        have: usize,
    },
    /// Bytes left over after the final record. The real files leave none, so
    /// any remainder means the chain was misparsed and the result must not be
    /// used -- which is why this is an error and not a warning.
    TrailingBytes(usize),
    /// The file does not open with the `TARD` marker.
    NotAnEnvelope,
}

impl std::fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { at, need, have } => write!(
                f,
                "record at offset {at} declares {need} bytes but only {have} remain"
            ),
            Self::TrailingBytes(n) => write!(
                f,
                "{n} bytes left after the last record (a real file leaves none, \
                 so the chain was misparsed)"
            ),
            Self::NotAnEnvelope => write!(f, "does not start with a TARD format record"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

impl Envelope {
    /// Walk the record chain. Refuses truncation and trailing bytes: the real
    /// files consume exactly, so a remainder means the chain was misparsed.
    pub fn parse(data: &[u8]) -> Result<Self, EnvelopeError> {
        let mut records = Vec::new();
        let mut off = 0usize;
        while off + 8 <= data.len() {
            let tag = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
            let len = u32::from_be_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
            let start = off + 8;
            if start + len > data.len() {
                return Err(EnvelopeError::Truncated {
                    at: off,
                    need: len,
                    have: data.len() - start,
                });
            }
            let value = &data[start..start + len];
            // Payload records carry an 8-byte prefix before their content; the
            // format marker does not, and reading one off a 4-byte body would
            // panic on the slice.
            let (id, kind, body) = if tag == TAG_PAYLOAD && len >= 8 {
                (
                    u32::from_be_bytes(value[0..4].try_into().unwrap()),
                    u32::from_be_bytes(value[4..8].try_into().unwrap()),
                    value[8..].to_vec(),
                )
            } else {
                (0, 0, value.to_vec())
            };
            records.push(Record {
                tag,
                id,
                kind,
                body,
            });
            off = start + len;
        }
        if off != data.len() {
            return Err(EnvelopeError::TrailingBytes(data.len() - off));
        }
        match records.first() {
            Some(r) if r.tag == TAG_FORMAT && r.body == FORMAT_MAGIC => Ok(Self { records }),
            _ => Err(EnvelopeError::NotAnEnvelope),
        }
    }

    /// The content records, in file order.
    pub fn payloads(&self) -> impl Iterator<Item = &Record> {
        self.records.iter().filter(|r| r.tag == TAG_PAYLOAD)
    }
}

/// Fetch one file. Performs a plain `GET` -- no headers, because the real
/// client sends none.
pub fn fetch(file: File) -> Result<Payload, Box<dyn std::error::Error>> {
    let resp = ureq::get(&file.url()).call()?;
    let declared = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok());
    let bytes = read_capped(resp.into_reader(), declared, MAX_RESPONSE_BYTES)?;
    Ok(Payload { file, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal well-formed envelope, so the parser is exercised without
    /// committing a vendor blob to the repository.
    fn envelope(records: &[(u32, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (tag, body) in records {
            v.extend_from_slice(&tag.to_be_bytes());
            v.extend_from_slice(&(body.len() as u32).to_be_bytes());
            v.extend_from_slice(body);
        }
        v
    }

    #[test]
    fn parses_a_well_formed_chain() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0x200u32.to_be_bytes()); // shard id
        payload.extend_from_slice(&2u32.to_be_bytes()); // kind
        payload.extend_from_slice(b"HKD\0rest");
        let raw = envelope(&[(TAG_FORMAT, FORMAT_MAGIC), (TAG_PAYLOAD, &payload)]);

        let env = Envelope::parse(&raw).expect("should parse");
        let p: Vec<_> = env.payloads().collect();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, 0x200, "the prefix is the shard id");
        assert_eq!(p[0].kind, 2);
        assert_eq!(p[0].body, b"HKD\0rest");
    }

    #[test]
    fn trailing_bytes_are_an_error_not_a_warning() {
        let mut raw = envelope(&[(TAG_FORMAT, FORMAT_MAGIC)]);
        raw.push(0xAA);
        assert!(matches!(
            Envelope::parse(&raw),
            Err(EnvelopeError::TrailingBytes(1))
        ));
    }

    #[test]
    fn a_length_past_the_end_is_reported_with_both_numbers() {
        let mut raw = envelope(&[(TAG_FORMAT, FORMAT_MAGIC)]);
        raw.extend_from_slice(&TAG_PAYLOAD.to_be_bytes());
        raw.extend_from_slice(&9999u32.to_be_bytes());
        raw.extend_from_slice(b"short");
        match Envelope::parse(&raw) {
            Err(EnvelopeError::Truncated { need, have, .. }) => {
                assert_eq!(need, 9999);
                assert_eq!(have, 5);
            }
            other => panic!("wanted Truncated, got {other:?}"),
        }
    }

    #[test]
    fn something_else_entirely_is_not_an_envelope() {
        assert!(matches!(
            Envelope::parse(&envelope(&[(TAG_FORMAT, b"NOPE")])),
            Err(EnvelopeError::NotAnEnvelope)
        ));
    }

    #[test]
    fn a_body_over_the_cap_is_refused_even_without_a_content_length() {
        let body = vec![0xAAu8; 33];
        let err = read_capped(std::io::Cursor::new(body), None, 32)
            .expect_err("a body past the cap must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("32-byte cap"),
            "the refusal must name the cap: {err}"
        );
    }

    #[test]
    fn an_oversized_content_length_is_refused_before_any_read() {
        /// A reader whose first read is a test failure: if `Content-Length` is
        /// honoured first, this is never touched.
        struct MustNotBeRead;
        impl std::io::Read for MustNotBeRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("the body was read despite an oversized Content-Length");
            }
        }

        let err = read_capped(MustNotBeRead, Some(33), 32)
            .expect_err("a declared length over the cap must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(
            err.to_string().contains("declares 33"),
            "the refusal must name the declared length: {err}"
        );
    }

    #[test]
    fn a_body_exactly_at_the_cap_is_accepted() {
        let bytes = read_capped(std::io::Cursor::new(vec![7u8; 32]), Some(32), 32)
            .expect("the cap is inclusive");
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn urls_match_what_the_capture_showed() {
        assert_eq!(
            File::Sdf.url(),
            "https://makemkv.top/svq/sdf.dat.gz?c=2-MakeMKV_v1.18.4_linux(x64-release)"
        );
        // The store bundle is gzip-framed but not deflate, and the type says so
        // rather than a comment at one call site.
        assert!(File::Sdf.is_gzip() && File::Hkd.is_gzip());
        assert!(!File::Store.is_gzip());
    }
}
