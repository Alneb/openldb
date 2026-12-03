//! Keeping `keydb.cfg` current from the community database.
//!
//! # What the endpoint actually serves, measured
//!
//! `https://fvonline-db.bplaced.net/fv_download.php?lang=eng` answers
//! `content-type: application/zip`, ~22.9 MB, holding a single member named
//! `keydb.cfg` (~65 MB uncompressed, deflate). Measured on 2026-08-27 rather
//! than assumed — the site's own page does not say.
//!
//! # Why the download shells out to `curl`
//!
//! An HTTPS client means a TLS stack, and the whole `ldb` story so far is a
//! binary with nothing but libc behind it (unicorn is *statically linked in*).
//! Dragging rustls or OpenSSL in for one optional convenience command would cost
//! that for every user, including the ones who never fetch anything.
//!
//! `curl` is on every machine this project runs on, and shelling out has a
//! second virtue: **the network call is visible**. The exact command is printed
//! before it runs, so a person can see what is being contacted and can run it
//! themselves instead.
//!
//! The **unzip is ours**, though — a 90-line central-directory reader over the
//! `flate2` the container crypto already needs. That avoids both a zip
//! dependency and a second external tool.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::KeystoreError;

/// The community database's download endpoint.
pub const FINDVUK_URL: &str = "https://fvonline-db.bplaced.net/fv_download.php?lang=eng";

/// The largest archive this fetch will read into memory.
///
/// The real archive is ~22.9 MB (measured 2026-08-27); 64 MiB leaves room for
/// growth while refusing a replaced or hostile endpoint that would otherwise
/// make the process read an unbounded file `curl` has already written to disk.
/// The file length is checked first, and the bytes actually read are capped as
/// well, so a file that grows under us is still refused.
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Read at most `cap` bytes, checking the declared length first.
fn read_capped(
    reader: impl Read,
    declared: Option<u64>,
    cap: u64,
) -> Result<Vec<u8>, KeystoreError> {
    if let Some(len) = declared {
        if len > cap {
            return Err(KeystoreError::Fetch(format!(
                "archive declares {len} bytes, over the {cap}-byte cap"
            )));
        }
    }
    let mut bytes = Vec::new();
    reader
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| KeystoreError::Fetch(e.to_string()))?;
    if bytes.len() as u64 > cap {
        return Err(KeystoreError::Fetch(format!(
            "archive exceeds the {cap}-byte cap"
        )));
    }
    Ok(bytes)
}

/// What a fetch did.
pub struct Fetched {
    pub url: String,
    pub archive_bytes: usize,
    pub member: String,
    pub written: PathBuf,
    pub written_bytes: usize,
    /// True when the new file differs from what was already there.
    pub changed: bool,
}

/// Download the community `keydb.cfg` and write it beside the store.
///
/// **Never overwrites without saying so**: the previous file is kept as
/// `keydb.cfg.bak` whenever the content changed, because this is the one input a
/// user may have edited by hand.
pub fn fetch_keydb(
    url: &str,
    dest: &Path,
    announce: &mut dyn FnMut(&str),
) -> Result<Fetched, KeystoreError> {
    let tmp = dest.with_extension("zip.tmp");
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|source| KeystoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    // -- ask the server whether it is worth downloading at all --------------
    //
    // The catalogue is 65 MB and changes a few times a month. Downloading it on
    // every `store build` to discover it is byte-identical is 65 MB of someone
    // else's bandwidth spent to learn nothing.
    //
    // `-z <file>` sends If-Modified-Since with that file's mtime, and `-w
    // '%{http_code}'` reports what the server said. **304 Not Modified means
    // stop** -- the answer comes from the server's own timestamp, not from a
    // guess here about how often the file changes. On a first run there is no
    // local file, `-z` is omitted, and the download happens as before.
    let mut curl = std::process::Command::new("curl");
    curl.arg("-fsSL").arg("--max-time").arg("300");
    if dest.exists() {
        curl.arg("-z").arg(dest);
    }
    curl.arg("-w")
        .arg("%{http_code}")
        .arg(url)
        .arg("-o")
        .arg(&tmp);
    announce(&format!(
        "curl {}{url:?} -o {}",
        if dest.exists() {
            "-z <the copy we already have> "
        } else {
            ""
        },
        tmp.display()
    ));
    let out = curl.output().map_err(|source| KeystoreError::Io {
        path: PathBuf::from("curl"),
        source,
    })?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(KeystoreError::Fetch(format!(
            "curl exited {}. The endpoint is a third-party community database; if it \
             is down, try again later or download by hand and use `keydb import`.",
            out.status
        )));
    }
    let code = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if code == "304" {
        let _ = std::fs::remove_file(&tmp);
        announce("304 Not Modified -- the server's copy is no newer than ours, nothing downloaded");
        let bytes = std::fs::metadata(dest)
            .map(|m| m.len() as usize)
            .unwrap_or(0);
        return Ok(Fetched {
            url: url.to_string(),
            archive_bytes: 0,
            member: "(not downloaded: 304 Not Modified)".into(),
            written: dest.to_path_buf(),
            written_bytes: bytes,
            changed: false,
        });
    }
    let declared = std::fs::metadata(&tmp).map(|m| m.len()).ok();
    let file = std::fs::File::open(&tmp).map_err(|source| KeystoreError::Io {
        path: tmp.clone(),
        source,
    })?;
    let archive = read_capped(file, declared, MAX_ARCHIVE_BYTES)?;
    let archive_bytes = archive.len();

    let (member, data) = extract_first(&archive, "keydb.cfg")?;
    let changed = std::fs::read(dest).map(|old| old != data).unwrap_or(true);
    if changed && dest.exists() {
        let bak = dest.with_extension("cfg.bak");
        // Kept, not clobbered: this is the one input a user may have edited.
        std::fs::copy(dest, &bak).map_err(|source| KeystoreError::Io {
            path: bak.clone(),
            source,
        })?;
        announce(&format!("the previous file was kept as {}", bak.display()));
        prune_backups(dest, &bak, announce);
    }
    if changed {
        // Same temp-file-and-rename discipline as the store, through the same
        // function: a random `O_EXCL|O_NOFOLLOW` temp, so a symlink planted at
        // a predictable `keydb.cfg.tmp` cannot redirect the catalogue write.
        crate::write_atomically(dest, &data)?;
    }
    let _ = std::fs::remove_file(&tmp);
    Ok(Fetched {
        url: url.to_string(),
        archive_bytes,
        member,
        written: dest.to_path_buf(),
        written_bytes: data.len(),
        changed,
    })
}

fn u16le(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Pull one member out of a zip, preferring the one whose name ends with `want`.
///
/// Read through the **central directory**, not by walking local headers: when a
/// member is written with a streaming data descriptor its local header carries
/// zero sizes, and a reader that trusts them extracts nothing. The central
/// directory always has the real numbers.
pub fn extract_first(archive: &[u8], want: &str) -> Result<(String, Vec<u8>), KeystoreError> {
    // End of Central Directory: scan back for PK\x05\x06 (the comment is at most
    // 64 KiB, so this is bounded).
    let eocd = (0..archive.len().saturating_sub(21))
        .rev()
        .take(66_000)
        .find(|&i| archive[i..i + 4] == [0x50, 0x4B, 0x05, 0x06])
        .ok_or_else(|| {
            KeystoreError::Fetch("not a zip archive (no end-of-central-directory)".into())
        })?;
    let count = u16le(archive, eocd + 10) as usize;
    let mut at = u32le(archive, eocd + 16) as usize;

    // (name, local header offset, declared uncompressed size, declared CRC-32)
    let mut first: Option<(String, usize, u32, u32)> = None;
    let mut chosen: Option<(String, usize, u32, u32)> = None;
    for _ in 0..count {
        if at + 46 > archive.len() || archive[at..at + 4] != [0x50, 0x4B, 0x01, 0x02] {
            break;
        }
        let name_len = u16le(archive, at + 28) as usize;
        let extra_len = u16le(archive, at + 30) as usize;
        let comment_len = u16le(archive, at + 32) as usize;
        let local = u32le(archive, at + 42) as usize;
        // From the CENTRAL directory, not the local header: a member written
        // with a streaming data descriptor carries zeros in its local header,
        // and these two numbers are the only thing standing between a corrupted
        // download and a keydb that looks fine but is missing most of its discs.
        let crc = u32le(archive, at + 16);
        let uncompressed = u32le(archive, at + 24);
        let name =
            String::from_utf8_lossy(&archive[at + 46..(at + 46 + name_len).min(archive.len())])
                .into_owned();
        if first.is_none() {
            first = Some((name.clone(), local, uncompressed, crc));
        }
        if name.ends_with(want) {
            chosen = Some((name, local, uncompressed, crc));
            break;
        }
        at += 46 + name_len + extra_len + comment_len;
    }
    let (name, local, declared_len, declared_crc) = chosen
        .or(first)
        .ok_or_else(|| KeystoreError::Fetch(format!("the archive holds no {want}")))?;

    // The local header: 30 fixed bytes, then the name and extra field.
    if local + 30 > archive.len() || archive[local..local + 4] != [0x50, 0x4B, 0x03, 0x04] {
        return Err(KeystoreError::Fetch(format!("{name}: bad local header")));
    }
    let method = u16le(archive, local + 8);
    let name_len = u16le(archive, local + 26) as usize;
    let extra_len = u16le(archive, local + 28) as usize;
    let start = local + 30 + name_len + extra_len;
    let body = archive.get(start..).ok_or_else(|| {
        KeystoreError::Fetch(format!("{name}: the archive ends inside the member"))
    })?;

    let data = match method {
        0 => body
            .get(..declared_len as usize)
            .ok_or_else(|| {
                KeystoreError::Fetch(format!(
                    "{name}: the stored member is shorter than its declared {declared_len} B"
                ))
            })?
            .to_vec(),
        8 => inflate_raw(body)?,
        other => {
            return Err(KeystoreError::Fetch(format!(
                "{name}: compression method {other} is not supported (only stored and deflate)"
            )))
        }
    };
    // THE check that makes a partial answer impossible.
    //
    // A short keydb.cfg is not obviously broken -- it parses, it just holds
    // fewer discs -- so every later lookup would report "no key" for a reason
    // nobody could see. MEASURED while writing this: corrupting 40 bytes of the
    // deflate stream produced a stream the decoder considered COMPLETE at
    // 160,756 of 200,000 bytes, with no error at all. Length alone catches that
    // one; the CRC catches the ones where the length survives.
    if declared_len as usize != data.len() {
        return Err(KeystoreError::Fetch(format!(
            "{name}: decompressed to {} B but the archive declares {declared_len} B -- a truncated or corrupted download",
            data.len()
        )));
    }
    let got = crc32(&data);
    if got != declared_crc {
        return Err(KeystoreError::Fetch(format!(
            "{name}: CRC-32 is {got:08x} but the archive declares {declared_crc:08x} -- the download is corrupt"
        )));
    }
    Ok((name, data))
}

/// CRC-32 (IEEE), computed the plain way. Small enough not to be worth a
/// dependency, and it is the difference between "the file arrived" and "some
/// bytes arrived".
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Raw deflate (`windowBits = -15`), streaming to the end of the member.
///
/// The compressed length is not trusted: the stream states its own end, and a
/// truncated member should fail loudly rather than yield a short file that looks
/// like a valid but small keydb.
fn inflate_raw(data: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    use flate2::{Decompress, FlushDecompress, Status};
    let mut dec = Decompress::new_with_window_bits(false, 15);
    let mut out: Vec<u8> = Vec::with_capacity(data.len() * 3);
    loop {
        let before = dec.total_out();
        let taken = dec.total_in() as usize;
        let status = dec
            .decompress_vec(
                &data[taken.min(data.len())..],
                &mut out,
                FlushDecompress::None,
            )
            .map_err(|e| KeystoreError::Fetch(format!("inflate: {e}")))?;
        match status {
            Status::StreamEnd => break,
            _ => {
                if out.len() == out.capacity() {
                    out.reserve(out.capacity().max(1 << 20));
                } else if dec.total_out() == before && dec.total_in() as usize >= data.len() {
                    return Err(KeystoreError::Fetch(
                        "the member's deflate stream ends before its data does -- truncated \
                         download?"
                            .into(),
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// Keep exactly ONE backup: the one just written.
///
/// # Why stale backups are worse than no backups
///
/// A `.bak` sitting beside the real file is picked up by anything that globs
/// the folder — a loader, a diff, a future importer — and an old catalogue
/// silently participating in a lookup is a wrong answer with a plausible
/// source. One backup answers "what did it look like before this change?",
/// which is the only question a backup here is for; a pile of them answers
/// nothing and gets read by accident.
///
/// Only siblings that are clearly backups OF THIS FILE are touched, matched by
/// the `<stem>.` prefix and a `bak` in the extension. Nothing else in the
/// folder is a candidate, so this cannot wander.
fn prune_backups(dest: &Path, keep: &Path, announce: &mut dyn FnMut(&str)) {
    let (Some(dir), Some(stem)) = (dest.parent(), dest.file_stem().and_then(|s| s.to_str())) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut removed = 0;
    for e in entries.flatten() {
        let path = e.path();
        if path == keep || path == dest {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(&format!("{stem}."))
            && name.contains("bak")
            && std::fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    if removed > 0 {
        announce(&format!(
            "{removed} older backup(s) removed -- only the newest is kept"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archive_past_the_cap_is_refused() {
        let err = read_capped(std::io::Cursor::new(vec![0u8; 33]), None, 32)
            .expect_err("a body past the cap must be refused");
        assert!(
            err.to_string().contains("32-byte cap"),
            "the refusal must name the cap: {err}"
        );
    }

    #[test]
    fn a_declared_length_over_the_cap_is_refused_before_reading() {
        struct MustNotBeRead;
        impl Read for MustNotBeRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("the file was read despite an oversized declared length");
            }
        }

        let err = read_capped(MustNotBeRead, Some(33), 32)
            .expect_err("a declared length over the cap must be refused");
        assert!(
            err.to_string().contains("declares 33"),
            "the refusal must name the declared length: {err}"
        );
    }

    #[test]
    fn an_archive_exactly_at_the_cap_is_accepted() {
        let bytes = read_capped(std::io::Cursor::new(vec![1u8; 32]), Some(32), 32)
            .expect("the cap is inclusive");
        assert_eq!(bytes.len(), 32);
    }
}
