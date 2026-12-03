//! **Playing the disc, menus and all** — libbluray driven from openldb's reader.
//!
//! # What this is for
//!
//! libbluray implements BD-J, HDMV navigation and the menu graphics. What it
//! cannot do is open an AACS 2.0 (UHD) disc, because its decryption comes from
//! libaacs. This project can. `bd_open_files` lets a caller supply the
//! filesystem, so serving libbluray a view that decrypts on the way out gives it
//! a disc in the clear — and libaacs is never loaded.
//!
//! # Why the drive lives on a thread
//!
//! A [`ldb_udf::UdfVolume`] borrows a `ReadyDrive`, which borrows the resolved
//! device. A `Source` cannot own that chain without a self-referential struct,
//! and libbluray's BD-J calls the filesystem from **several threads**, so the
//! source must be `Send + Sync` regardless.
//!
//! Both problems have the same answer: a thread that **owns the whole chain on
//! its own stack** and serves `(path, offset, len)` requests over a channel.
//! That is not a workaround for the borrow checker — a drive has one head, so
//! requests to it are serial whatever the caller does, and a request/response
//! queue is the honest model of that. The thread never returns, so the borrows
//! never escape.
//!
//! # Decryption at arbitrary offsets is free
//!
//! [`ldb_aacs::decrypt_unit`] is **stateless per 6144-byte unit** — each
//! unit's block key derives from its own 16-byte cleartext seed — so a random
//! read rounds down to a unit boundary, decrypts the units it spans, and slices.
//! No sequential state, which is what makes serving a seeking player possible at
//! all.

use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};

use ldb_cli::{CliError, DriveArgs, Gated};

/// One question for the drive thread.
enum Req {
    List(String),
    Size(String),
    Read {
        path: String,
        offset: u64,
        len: usize,
    },
    /// Stop, so the thread can drop the drive and let the process exit.
    Stop,
}

/// Its answer. `Err` carries the reason, never a bare `None`.
enum Resp {
    Names(Vec<String>),
    Size(u64),
    Bytes(Vec<u8>),
    Err(String),
    /// Acknowledges [`Req::Stop`]: the thread has stopped answering, and the
    /// caller may join it to know the volume is actually gone.
    Stopped,
}

/// A [`ldb_bdnav::Source`] backed by the live drive, decrypting as it reads.
pub struct DiscSource {
    /// Serialised because a request and its reply must not interleave with
    /// another thread's. The drive is serial anyway; this makes it explicit.
    tx: Mutex<Sender<(Req, Sender<Resp>)>>,
    /// The reader thread. Held so [`Drop`] can JOIN it: sending `Stop` alone
    /// only asks, and the volume would still be open on the thread's stack
    /// while a later `open` tried to claim the same drive.
    reader: Option<std::thread::JoinHandle<()>>,
}

impl DiscSource {
    /// Open the drive on a thread of its own and serve it to libbluray.
    ///
    /// `keys` is resolved by the CALLER, before this runs: unlocking the drive
    /// and running the key ladder is the ordinary `ensure_keys_for` path, and
    /// doing it here would be a second copy of it that could disagree.
    pub fn open(drive: DriveArgs, keys: ldb_disc::extract::Keys) -> Result<DiscSource, CliError> {
        let (tx, rx) = channel::<(Req, Sender<Resp>)>();
        // The thread reports whether the drive opened, so `open` can fail like
        // a function instead of succeeding and then serving errors forever.
        let (ready_tx, ready_rx) = channel::<Result<(), String>>();
        let reader = std::thread::Builder::new()
            .name("ldb-disc-reader".into())
            .spawn(move || {
                // The whole borrow chain lives here, on this stack, and this
                // function never returns while the player is running.
                let mut resolved = match ldb_cli::resolve(&drive) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let mut gated = Gated::open(resolved.as_drive(), &drive);
                let ready = match gated.ready() {
                    Ok(r) => r,
                    Err(why) => {
                        let _ = ready_tx.send(Err(why.to_string()));
                        return;
                    }
                };
                // `CssSectors::plain` rather than the CSS-authenticating
                // opener the ldb-disc commands use: CSS is a DVD system and a
                // DVD carries no BD-J, so there is no session to negotiate here.
                // Stated rather than assumed, because a silent `None` would look
                // like an oversight to the next reader.
                let mut vol = match ldb_udf::UdfVolume::open(ldb_disc::css::CssSectors::plain(
                    ldb_mmc::DriveSectors::new(ready, 2048),
                )) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("{e}{}", e.explain())));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                serve(&mut vol, &keys, &rx);
            })
            .map_err(|e| CliError::Failed(format!("could not start the reader thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(DiscSource {
                tx: Mutex::new(tx),
                reader: Some(reader),
            }),
            Ok(Err(e)) => {
                // The thread has already returned; join it so its volume is
                // dropped before `open` reports failure.
                drop(tx);
                let _ = reader.join();
                Err(CliError::Failed(e))
            }
            Err(_) => {
                drop(tx);
                let why = match reader.join() {
                    Ok(()) => "the reader thread died on startup".to_string(),
                    Err(_) => "the reader thread panicked on startup".to_string(),
                };
                Err(CliError::Failed(why))
            }
        }
    }

    /// Ask the thread one question and wait for its answer.
    fn ask(&self, req: Req) -> Result<Resp, String> {
        let (tx, rx) = channel();
        self.tx
            .lock()
            .map_err(|_| "the reader lock is poisoned".to_string())?
            .send((req, tx))
            .map_err(|_| "the reader thread has stopped".to_string())?;
        rx.recv()
            .map_err(|_| "the reader thread dropped the reply".to_string())
    }

    /// Stop the thread and WAIT for it to drop the volume.
    ///
    /// The reply to `Stop` means the request loop will serve nothing further,
    /// not that the thread is gone: the volume lives on that stack and is
    /// dropped as the closure unwinds. Joining is what turns "we asked" into
    /// "the drive is free", which a subsequent `open` on the same drive
    /// depends on.
    fn shutdown(&mut self) -> Result<(), String> {
        let Some(reader) = self.reader.take() else {
            return Ok(());
        };
        // Best effort: if the thread already died, the join below still tells
        // us whether it panicked.
        let _ = self.ask(Req::Stop);
        reader
            .join()
            .map_err(|_| "the reader thread panicked while shutting down".to_string())
    }
}

impl Drop for DiscSource {
    fn drop(&mut self) {
        // A destructor has no caller to return an error to, so a failure here
        // is reported where a person can see it rather than swallowed.
        if let Err(why) = self.shutdown() {
            eprintln!("ldb-play: {why}");
        }
    }
}

impl ldb_bdnav::Source for DiscSource {
    fn list(&self, rel: &str) -> Result<Vec<String>, String> {
        match self.ask(Req::List(rel.to_string()))? {
            Resp::Names(n) => Ok(n),
            Resp::Err(e) => Err(e),
            _ => Err("the reader answered the wrong question".into()),
        }
    }
    fn size(&self, rel: &str) -> Result<u64, String> {
        match self.ask(Req::Size(rel.to_string()))? {
            Resp::Size(n) => Ok(n),
            Resp::Err(e) => Err(e),
            _ => Err("the reader answered the wrong question".into()),
        }
    }
    fn read_at(&self, rel: &str, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        match self.ask(Req::Read {
            path: rel.to_string(),
            offset,
            len: buf.len(),
        })? {
            Resp::Bytes(b) => {
                let n = b.len().min(buf.len());
                buf[..n].copy_from_slice(&b[..n]);
                Ok(n)
            }
            Resp::Err(e) => Err(e),
            _ => Err("the reader answered the wrong question".into()),
        }
    }
}

/// Disc-relative (`BDMV/index.bdmv`) to volume-absolute (`/BDMV/index.bdmv`).
fn absolute(rel: &str) -> String {
    format!("/{}", rel.trim_start_matches('/'))
}

/// Files at or under this size are read ONCE and served from memory.
///
/// # Why a cache is not an optimisation here
///
/// MEASURED on the live drive: BD-J booted, started first playback, and then its
/// loader died with
///
/// ```text
/// org.videolan.BDJActionQueue: ERROR: Callback timeout ...
///   at java.io.BDFileSystem.isInvalid(BDFileSystem.java:233)
/// ```
///
/// The disc's Java does thousands of small reads and seeks backwards constantly
/// -- `disc test bdj` already refuses a drive and demands a directory for the
/// same reason -- and an optical seek is ~100 ms. BD-J's action queue has a
/// timeout, so a player that reads the JARs straight off the drive does not run
/// slowly, it FAILS.
///
/// 8 MiB covers every navigation file: `index.bdmv`, the playlists, the clip
/// info, the BDJOs and the JARs. It deliberately does NOT cover
/// `/BDMV/STREAM/*.m2ts`, which are gigabytes and are read once, forwards.
const CACHE_WHOLE_UNDER: u64 = 8 * 1024 * 1024;

/// The thread body: answer questions until asked to stop.
fn serve<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    rx: &std::sync::mpsc::Receiver<(Req, Sender<Resp>)>,
) {
    // Resolved once, from the first content file that answers. One CPS unit
    // covers the whole disc on every disc this project has met, and re-deriving
    // per read would be an AES pass per 6 KB.
    // Per stream, not per disc: a disc with several CPS units has one unit key
    // per unit, and the key that opens the first clip need not open the next.
    let mut unit_keys: std::collections::BTreeMap<String, Arc<ContentKey>> =
        std::collections::BTreeMap::new();
    // Whole small files, kept for the life of the session. Bounded by the disc's
    // own navigation area rather than by a policy: nothing over
    // `CACHE_WHOLE_UNDER` ever enters, so this cannot grow with playback.
    let mut whole: std::collections::BTreeMap<String, std::sync::Arc<Vec<u8>>> =
        std::collections::BTreeMap::new();
    // Listings too: BD-J walks directories repeatedly, and a listing is a read
    // of the directory's own extent.
    let mut listings: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    while let Ok((req, reply)) = rx.recv() {
        let answer = match req {
            Req::Stop => {
                // Ack BEFORE returning: the caller joins after this reply and
                // must not wait on a thread that is still in `recv`.
                let _ = reply.send(Resp::Stopped);
                return;
            }
            Req::List(p) => {
                // A FILE MUST FAIL HERE, and this is not a detail.
                //
                // `BD_DIRENT` carries only a name, so libbluray tells files from
                // directories by CALLING `open_dir` and seeing whether it works.
                // The first version answered every path with a list -- empty for
                // a file, since `list_names` swallows the failure -- so every
                // file looked like an empty directory. libbluray's BD-J VFS
                // cache then faithfully created
                //
                //     .../BDMV/JAR/04001/projectsettings.xml   as a DIRECTORY
                //
                // and BD-J died on `FileNotFoundException: ... (is a directory)`
                // with no menu and no explanation. So the type is answered from
                // the File Entry, which knows.
                match vol.resolve(&absolute(&p)) {
                    Ok(e) if !e.is_directory() => Resp::Err(format!("{p}: not a directory")),
                    Ok(_) => {
                        let names = listings.entry(p.clone()).or_insert_with(|| {
                            let mut notes = Vec::new();
                            ldb_disc::list_names(vol, &absolute(&p), &mut notes)
                        });
                        // An empty listing is legitimate (an empty AUXDATA) and
                        // is NOT an error once the entry says it is a directory.
                        Resp::Names(names.clone())
                    }
                    Err(e) => Resp::Err(format!("{p}: {e}")),
                }
            }
            Req::Size(p) => match vol.resolve(&absolute(&p)) {
                Ok(e) => Resp::Size(e.information_length),
                Err(e) => Resp::Err(format!("{p}: {e}")),
            },
            Req::Read { path, offset, len } => {
                match cached_read(vol, keys, &mut unit_keys, &mut whole, &path, offset, len) {
                    Ok(b) => Resp::Bytes(b),
                    Err(e) => Resp::Err(e),
                }
            }
        };
        // A caller that gave up waiting is not an error worth stopping for.
        let _ = reply.send(answer);
    }
}

/// A CPS unit key proved against one file, and how to undo the drive's bus
/// layer for it.
///
/// `bus_rdk` indexes [`ldb_disc::extract::Keys::bus_rdks`]: on a bus-encrypted
/// disc the unit must be unwrapped with that read data key before the content
/// key applies. Keeping the index beside the key is what stops the two from
/// being chosen by different reads.
struct ContentKey {
    key: Vec<u8>,
    bus_rdk: Option<usize>,
}

/// Serve a read from memory when the file is small enough to hold, else stream.
fn cached_read<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    unit_keys: &mut std::collections::BTreeMap<String, Arc<ContentKey>>,
    whole: &mut std::collections::BTreeMap<String, std::sync::Arc<Vec<u8>>>,
    path: &str,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    if let Some(b) = whole.get(path) {
        return Ok(slice_of(b, offset, len));
    }
    let abs = absolute(path);
    let size = vol
        .resolve(&abs)
        .map(|e| e.information_length)
        .unwrap_or(u64::MAX);
    // Streams are excluded by size alone -- no name list, so a disc that puts
    // something unexpected in STREAM still behaves.
    if size > CACHE_WHOLE_UNDER {
        return read_decrypted(vol, keys, unit_keys, path, offset, len);
    }
    let all = read_decrypted(vol, keys, unit_keys, path, 0, size as usize)?;
    let all = std::sync::Arc::new(all);
    whole.insert(path.to_string(), all.clone());
    Ok(slice_of(&all, offset, len))
}

/// `len` bytes of `data` from `offset`, clamped -- never a panic on a bad seek.
fn slice_of(data: &[u8], offset: u64, len: usize) -> Vec<u8> {
    let start = (offset as usize).min(data.len());
    let end = start.saturating_add(len).min(data.len());
    data[start..end].to_vec()
}

/// Read `len` bytes at `offset`, decrypting if the file is AACS content.
fn read_decrypted<S: ldb_udf::SectorSource>(
    vol: &mut ldb_udf::UdfVolume<S>,
    keys: &ldb_disc::extract::Keys,
    unit_keys: &mut std::collections::BTreeMap<String, Arc<ContentKey>>,
    path: &str,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, String> {
    let abs = absolute(path);
    let entry = vol.resolve(&abs).map_err(|e| format!("{path}: {e}"))?;
    let size = entry.information_length;
    if offset >= size || len == 0 {
        return Ok(Vec::new());
    }
    // Playlists, clip info, the JARs and index.bdmv are plaintext: copied
    // straight through, which is also why a keyless disc still navigates.
    if !keys.decrypt || !ldb_disc::extract::is_content(&abs) {
        let want = len.min((size - offset) as usize) as u64;
        return vol
            .read_entry_data(&entry, offset, Some(want))
            .map_err(|e| e.to_string());
    }

    const AU: u64 = ldb_aacs::ALIGNED_UNIT as u64;
    // Round DOWN to a unit boundary: the first 16 bytes of a unit are the seed
    // its block key comes from, so a read that starts mid-unit cannot decrypt.
    let start = (offset / AU) * AU;
    let end = ((offset + len as u64).div_ceil(AU) * AU).min(size);
    let raw = vol
        .read_entry_data(&entry, start, Some(end - start))
        .map_err(|e| format!("{path}: {e}"))?;

    // Units decide for themselves whether they are encrypted, so a clip that is
    // clear -- or opens clear -- needs no key at all for those units.
    let Some(sample) = raw
        .chunks_exact(ldb_aacs::ALIGNED_UNIT)
        .find(|unit| ldb_aacs::unit_is_encrypted(unit))
    else {
        return Ok(slice_of(&raw, offset - start, len));
    };

    // The key is proved against a real ENCRYPTED unit of THIS file, which is
    // the same gate `extract` applies. The bus read data keys are the caller's
    // too, exactly as `extract` passes them: a bus-encrypted disc hands the
    // host content wrapped by the drive, and the resolver cannot prove a key
    // underneath that wrapper without them.
    let mut fresh = None;
    let selected = match unit_keys.get(path) {
        Some(k) => k.clone(),
        None => {
            let resolved = match ldb_disc::resolve_unit_key(
                vol,
                keys.unit_key.as_deref(),
                keys.vuk.as_deref(),
                keys.stored.as_ref(),
                &keys.hkd,
                sample,
                &keys.bus_rdks,
            ) {
                Ok(Some(k)) => k,
                Ok(None) => return Err(format!("{path}: no key opens this disc's content")),
                Err(e) => return Err(format!("{path}: {e}")),
            };
            let k = Arc::new(ContentKey {
                key: resolved.unit_key,
                bus_rdk: resolved.bus_rdk,
            });
            fresh = Some(k.clone());
            k
        }
    };

    // Decrypt the span, then prove EACH decrypted unit before serving it or
    // keeping the key. AES-CBC has no integrity check: a key wrong for one CPS
    // unit -- or content the drive substituted -- decrypts to plausible noise,
    // which a player would happily consume as a corrupt stream.
    let out = match decrypt_units(&selected, keys, &raw, path, start) {
        Ok(out) => out,
        Err(e) => {
            // A cached key that has stopped decrypting must not be replayed;
            // evict it so the next read resolves against fresh bytes.
            unit_keys.remove(path);
            return Err(e);
        }
    };
    if let Some(k) = fresh {
        unit_keys.insert(path.to_string(), k);
    }
    // Trim back to what was actually asked for.
    let skip = (offset - start) as usize;
    let take = len.min(out.len().saturating_sub(skip));
    Ok(out[skip..skip + take].to_vec())
}

/// Undo the bus layer where the proving unit needed it, then the content layer,
/// and refuse the result unless every decrypted unit is valid MPEG-2 TS.
fn decrypt_units(
    content: &ContentKey,
    keys: &ldb_disc::extract::Keys,
    raw: &[u8],
    path: &str,
    start: u64,
) -> Result<Vec<u8>, String> {
    let plain = match content.bus_rdk {
        Some(i) => {
            let rdk = keys.bus_rdks.get(i).ok_or_else(|| {
                format!("{path}: read data key {i}, which proved this key, is not in the key set")
            })?;
            // The same rule `extract` uses: only the read data key that proved
            // the layer is applied, and `decrypt_stream_bus` still keeps a
            // clear unit clear by measuring each unit.
            ldb_aacs::ake::decrypt_stream_bus(&content.key, std::slice::from_ref(rdk), raw)
                .map(|(plain, _, _)| plain)
        }
        None => ldb_aacs::decrypt_stream(&content.key, raw).map(|(plain, _)| plain),
    }
    .map_err(|e| format!("{path} at {start}: {e}"))?;

    for (i, (encrypted, decrypted)) in raw
        .chunks(ldb_aacs::ALIGNED_UNIT)
        .zip(plain.chunks(ldb_aacs::ALIGNED_UNIT))
        .enumerate()
    {
        // A clear unit and a trailing partial unit are passed through, not
        // decrypted, so neither is evidence for or against the key.
        if encrypted.len() != ldb_aacs::ALIGNED_UNIT || !ldb_aacs::unit_is_encrypted(encrypted) {
            continue;
        }
        if !decrypted_unit_is_valid(decrypted) {
            let at = start + (i * ldb_aacs::ALIGNED_UNIT) as u64;
            return Err(format!(
                "{path}: the key does not decrypt the unit at {at} -- the result is not MPEG-2 \
                 TS, so it is neither served nor kept"
            ));
        }
    }
    Ok(plain)
}

/// Does this decrypted Aligned Unit look like the MPEG-2 TS a player can use?
///
/// AES-CBC has no integrity check, so this is the only evidence that the key
/// (and the bus layer) were right: every source packet must have stopped
/// claiming to be ciphertext, and the sync byte must reappear at the source
/// packet positions. The 90% floor is the one [`ldb_aacs::validate_unit_key`]
/// uses, so the sampler that proved the key and this per-unit gate cannot
/// disagree about what valid TS means.
fn decrypted_unit_is_valid(unit: &[u8]) -> bool {
    if unit.len() != ldb_aacs::ALIGNED_UNIT {
        return false;
    }
    let (mut synced, mut packets) = (0usize, 0usize);
    for packet in unit.chunks_exact(ldb_aacs::SOURCE_PACKET) {
        packets += 1;
        // A packet still flagged as ciphertext was never decrypted at all.
        if packet[0] & ldb_aacs::CPI_MASK != 0 {
            return false;
        }
        if packet[ldb_aacs::BDAV_TIMECODE] == ldb_aacs::TS_SYNC {
            synced += 1;
        }
    }
    packets > 0 && synced * 10 >= packets * 9
}

#[cfg(test)]
mod per_unit_tests {
    use super::read_decrypted;
    use ldb_aacs::testunit::{encrypt_unit, plain_unit};
    use ldb_aacs::ALIGNED_UNIT;
    use ldb_disc::extract::Keys;
    use ldb_udf::{testimage, BytesSectors, UdfVolume};
    use std::collections::BTreeMap;

    const KEY: [u8; 16] = [0x5A; 16];
    const RDK: [u8; 16] = [0x3C; 16];
    const OTHER_KEY: [u8; 16] = [0x77; 16];
    const CLIP: &str = "BDMV/STREAM/00001.m2ts";

    fn volume(stream: &[u8]) -> UdfVolume<BytesSectors> {
        UdfVolume::open(BytesSectors::new(testimage::build(&[(CLIP, stream)]))).expect("open")
    }

    fn read(stream: &[u8], key: [u8; 16], offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let mut vol = volume(stream);
        let keys = Keys {
            unit_key: Some(key.to_vec()),
            decrypt: true,
            ..Keys::default()
        };
        read_decrypted(&mut vol, &keys, &mut BTreeMap::new(), CLIP, offset, len)
    }

    /// The inverse of `ldb_aacs::ake::decrypt_bus_unit`: wrap each sector's
    /// body (after its 16-byte header) in AES-128-CBC under `rdk`, starting at
    /// the AACS default iv0.
    fn bus_wrap(unit: &[u8], rdk: &[u8; 16]) -> Vec<u8> {
        let mut out = unit.to_vec();
        for sector in out[..ALIGNED_UNIT].chunks_mut(ldb_aacs::ake::SECTOR) {
            let body = &mut sector[ldb_aacs::ake::SECTOR_HEADER..];
            let mut chain = ldb_aacs::AACS_CONTENT_IV;
            for block in body.chunks_mut(16) {
                for (b, c) in block.iter_mut().zip(&chain) {
                    *b ^= c;
                }
                let encrypted = ldb_aacs::aes_e(rdk, block).expect("a 16-byte key and block");
                block.copy_from_slice(&encrypted);
                chain.copy_from_slice(&encrypted);
            }
        }
        out
    }

    #[test]
    fn a_clip_that_opens_clear_plays_through_its_encrypted_units() {
        let (a, b) = (plain_unit(0x11), plain_unit(0x22));
        let stream = [a.clone(), encrypt_unit(&b, &KEY, 0x40)].concat();
        // Starting in the clear unit: no key was needed yet, none is demanded.
        assert_eq!(read(&stream, [0; 16], 100, 500).unwrap(), a[100..600]);
        // Across the boundary the key is proved on the encrypted unit, not on unit 0.
        let got = read(&stream, KEY, ALIGNED_UNIT as u64 - 50, 100).unwrap();
        assert_eq!(got, [&a[ALIGNED_UNIT - 50..], &b[..50]].concat());
        // And a wrong key is refused rather than played as noise.
        assert!(read(&stream, [0; 16], ALIGNED_UNIT as u64, 100).is_err());
    }

    #[test]
    fn a_bus_wrapped_clip_is_opened_with_the_callers_read_data_key() {
        let plain = plain_unit(0x33);
        let wrapped = bus_wrap(&encrypt_unit(&plain, &KEY, 0x40), &RDK);
        let mut vol = volume(&wrapped);
        let keys = Keys {
            unit_key: Some(KEY.to_vec()),
            bus_rdks: vec![RDK],
            decrypt: true,
            ..Keys::default()
        };
        let mut unit_keys = BTreeMap::new();
        let got = read_decrypted(&mut vol, &keys, &mut unit_keys, CLIP, 0, ALIGNED_UNIT)
            .expect("the read data key proves and strips the drive's bus layer");
        assert_eq!(got, plain);
        assert_eq!(
            unit_keys.len(),
            1,
            "the proved key is kept for the next read"
        );
    }

    #[test]
    fn a_key_that_stops_decrypting_a_later_unit_is_not_kept() {
        let stream = [
            encrypt_unit(&plain_unit(0x11), &KEY, 0x40),
            encrypt_unit(&plain_unit(0x22), &OTHER_KEY, 0x40),
        ]
        .concat();
        let mut vol = volume(&stream);
        let keys = Keys {
            unit_key: Some(KEY.to_vec()),
            decrypt: true,
            ..Keys::default()
        };
        let mut unit_keys = BTreeMap::new();
        let err = read_decrypted(&mut vol, &keys, &mut unit_keys, CLIP, 0, stream.len())
            .expect_err("the second unit is not under the key the first one proved");
        assert!(err.contains("does not decrypt"), "{err}");
        assert!(
            unit_keys.is_empty(),
            "a key that failed a unit must not be cached"
        );
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::{DiscSource, Req, Resp};
    use std::sync::mpsc::{channel, Sender};
    use std::sync::Mutex;
    use std::time::Duration;

    /// A stand-in reader: it acknowledges `Stop`, then runs `on_stop` on the
    /// thread's own stack, exactly where the real one drops the volume.
    fn source(on_stop: impl FnOnce() + Send + 'static) -> DiscSource {
        let (tx, rx) = channel::<(Req, Sender<Resp>)>();
        let reader = std::thread::spawn(move || {
            while let Ok((req, reply)) = rx.recv() {
                if let Req::Stop = req {
                    let _ = reply.send(Resp::Stopped);
                    on_stop();
                    return;
                }
            }
        });
        DiscSource {
            tx: Mutex::new(tx),
            reader: Some(reader),
        }
    }

    #[test]
    fn drop_waits_for_the_reader_to_finish() {
        let (finished_tx, finished_rx) = channel::<()>();
        let source = source(move || {
            // Without a join, Drop returns while the thread is still here, and
            // the assertion below runs before this send.
            std::thread::sleep(Duration::from_millis(150));
            let _ = finished_tx.send(());
        });
        drop(source);
        assert!(
            finished_rx.try_recv().is_ok(),
            "Drop returned before the reader thread finished with the volume"
        );
    }

    #[test]
    fn a_reader_that_panics_while_stopping_is_reported() {
        let mut source = source(|| panic!("reader exploded"));
        let why = source
            .shutdown()
            .expect_err("joining a panicked thread must fail");
        assert!(why.contains("panicked"), "{why}");
    }
}
