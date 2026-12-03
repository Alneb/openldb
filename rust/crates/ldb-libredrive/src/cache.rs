//! The identification transcript cache — our `~/.MakeMKV`.
//!
//! # This is a CORRECTNESS feature, not an optimisation
//!
//! Ported from `libredrive.py:953-1045`, where the reasoning is written out at
//! length. The short version, MEASURED same-state minutes apart on the LG BU40N
//! (session-021):
//!
//! * makemkvcon enables the drive and `3c 01 44` answers for the next 2000
//!   commands. It never sends a single `3c 06`. Its whole cold-drive enable is
//!   22 commands and **none of them identify the drive** — it identified once,
//!   long ago, and remembers (`--cache=1`, the `~/.MakeMKV` tree,
//!   libdriveio's `DriveInfoList_Serialize`).
//! * Our identification VM issues `3c 06 00 …` vendor READ BUFFERs on the
//!   MediaTek family. Run it and by the very first `3c 01 44` — BEFORE anything
//!   is written — the drive answers 5/24/00. The vendor channel is down, and the
//!   1888-byte upload that follows is accepted with status 0 and is **inert**.
//!
//! So re-identifying is not merely extra traffic: on this family it is what
//! breaks the thing we are about to use. Caching the transcript is how our wire
//! sequence becomes the one makemkvcon actually performs — prologue, status
//! probe, enable, and nothing else.
//!
//! Only the CACHE is ours. The wire is what has to match.
//!
//! # Why this replaces BOTH of Python's mechanisms
//!
//! Python needs two: an in-process memo keyed on the drive object
//! (`_IDENT_CACHE`) *and* the on-disk transcript. Rust cannot key on object
//! identity — `&mut dyn Drive` is a borrow, not an identity — but it does not
//! need to: the first identification of a run writes the transcript, and every
//! later one in the same run loads it. One mechanism, same guarantee, and it
//! survives process exit as well.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ldb_scsi::{hex, Drive, Exchange, ReplayDrive};
use sha1::{Digest, Sha1};

/// Set this to any non-empty value to disable the cache entirely.
pub const DISABLE_ENV: &str = "OPENLDB_NO_IDENTITY_CACHE";

/// Where transcripts live: `$XDG_CACHE_HOME/openldb/identify`.
///
/// The **cache** directory rather than config, deliberately: this is derived
/// data that can be thrown away at any time and will simply be re-measured.
pub fn default_dir() -> Option<PathBuf> {
    ldb_openldb::cache_dir().map(|d| d.join("identify"))
}

/// The identification transcript store.
///
/// Two layers: the on-disk transcripts (optional), and an in-process memo that
/// is **always** on. Without the memo a run with the disk cache off — `--no-
/// identity-cache`, or no `$HOME` inside a container — re-identified the drive
/// cold at every step of one `unlock`/`vid`, including right after the enable,
/// which is the very traffic this cache exists to prevent.
pub struct IdentityCache {
    dir: Option<PathBuf>,
    memo: RefCell<HashMap<String, Vec<Exchange>>>,
}

impl IdentityCache {
    /// The cache as the environment configures it. `$OPENLDB_NO_IDENTITY_CACHE`
    /// (any non-empty value) turns it off; so does having no home directory.
    pub fn from_env() -> Self {
        let off = std::env::var_os(DISABLE_ENV).is_some_and(|v| !v.is_empty());
        Self::with_dir(if off { None } else { default_dir() })
    }

    /// A cache rooted at an explicit directory — used by the tests, and by any
    /// caller that wants the transcripts somewhere specific.
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self::with_dir(Some(dir.into()))
    }

    /// No disk cache: the first identification in this process is measured
    /// cold, and later ones replay that measurement from memory.
    pub fn disabled() -> Self {
        Self::with_dir(None)
    }

    fn with_dir(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            memo: RefCell::new(HashMap::new()),
        }
    }

    /// This drive's transcript from earlier in THIS process, if any.
    pub fn recall(&self, drive: &mut dyn Drive) -> Option<ReplayDrive> {
        let key = inquiry_key(drive)?;
        let memo = self.memo.borrow();
        ReplayDrive::new(memo.get(&key)?.iter().cloned()).ok()
    }

    /// Keep a measured transcript for the rest of this process.
    pub fn remember(&self, drive: &mut dyn Drive, exchanges: &[Exchange]) {
        if let Some(key) = inquiry_key(drive) {
            self.memo.borrow_mut().insert(key, exchanges.to_vec());
        }
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    pub fn is_enabled(&self) -> bool {
        self.dir.is_some()
    }

    /// Where this particular piece of hardware's transcript lives.
    pub fn path_for(&self, drive: &mut dyn Drive) -> Option<PathBuf> {
        let dir = self.dir.as_ref()?;
        let key = inquiry_key(drive)?;
        Some(dir.join(format!("{key}.json")))
    }

    /// This drive's stored transcript as a replay backend, if there is one.
    ///
    /// Any failure — missing, unreadable, malformed — is `None`, never an
    /// error: a broken cache must degrade to re-identifying, not to refusing to
    /// work.
    pub fn load(&self, drive: &mut dyn Drive) -> Option<(PathBuf, ReplayDrive)> {
        let path = self.path_for(drive)?;
        let text = std::fs::read_to_string(&path).ok()?;
        let replay = ReplayDrive::from_json(&text).ok()?;
        Some((path, replay))
    }

    /// Store a transcript for this drive. Returns where it went.
    ///
    /// Written through a temporary file and renamed, so a crash mid-write
    /// cannot leave a half-written transcript that a later run would replay as
    /// if it were a complete identification.
    pub fn save(&self, drive: &mut dyn Drive, exchanges: &[Exchange]) -> Result<PathBuf, String> {
        if exchanges.is_empty() {
            return Err("nothing to store: the identification issued no commands".into());
        }
        let path = self
            .path_for(drive)
            .ok_or_else(|| "no cache directory, or the drive did not answer INQUIRY".to_string())?;
        let dir = path
            .parent()
            .ok_or_else(|| "cache path has no parent".to_string())?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let doc = serde_json::json!({
            "schema": "openldb-identify/1",
            "exchanges": exchanges,
        });
        let text = serde_json::to_string(&doc).map_err(|e| e.to_string())?;
        write_atomically(&path, text.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(path)
    }

    /// Drop this drive's transcript — the one case that needs it is a physical
    /// power cycle, after which the stored identification describes a machine
    /// that no longer exists in that state.
    pub fn forget(&self, drive: &mut dyn Drive) -> Option<PathBuf> {
        if let Some(key) = inquiry_key(drive) {
            self.memo.borrow_mut().remove(&key);
        }
        let path = self.path_for(drive)?;
        std::fs::remove_file(&path).ok().map(|()| path)
    }
}

/// A 64-bit suffix from the OS, so a temp name cannot be predicted.
fn random_suffix() -> u64 {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u64::from_le_bytes(b);
    }
    // A machine with no urandom is broken, but a name still has to differ
    // between calls and processes; time, pid and a counter do that.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    t ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(std::process::id()).rotate_left(32)
}

/// Create a brand-new file that can be neither an existing path nor a symlink.
///
/// `create_new` is `O_CREAT|O_EXCL`, which refuses a symlink at the name even
/// if the kernel would follow it; `O_NOFOLLOW` states that intent at the
/// syscall rather than relying on the reader to know the rule.
fn create_new_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    opts.open(path)
}

/// Replace `path` atomically through a fresh sibling that cannot be redirected.
///
/// The name used to be the predictable `<name>.json.tmp`, written with
/// `fs::write`: a symlink planted there under the user cache would have been
/// followed, sending this process's write to a path of someone else's choosing.
/// A random suffix plus `O_EXCL|O_NOFOLLOW` makes the write land only in a file
/// this call created; a failed write or rename removes that file again.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("identify");
    let mut last = None;
    for _ in 0..32 {
        let tmp = parent.join(format!(".{name}.{:016x}.tmp", random_suffix()));
        let mut f = match create_new_file(&tmp) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        if let Err(e) = f.write_all(bytes) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(());
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "no unused temp name beside the transcript",
        )
    }))
}

/// A stable name for this hardware, taken from its own INQUIRY answer.
///
/// **Not the device path**: `/dev/sr0` named the Pioneer yesterday and the BU40N
/// today. **Not a serial alone** either — the 80-byte INQUIRY carries vendor,
/// product, revision and serial, and hashing all of it means two identical
/// models cannot share a transcript.
///
/// INQUIRY is the first command makemkvcon sends and is in the enumeration
/// prologue regardless, so asking costs nothing that was not going to be asked.
pub fn inquiry_key(drive: &mut dyn Drive) -> Option<String> {
    let res = drive.execute(&ldb_scsi::inquiry_request());
    if !res.ok() || res.data_in.len() < 36 {
        return None;
    }
    // Bytes 8..80 are vendor+product+revision+serial. Byte 0..8 carries the
    // peripheral type and version flags, which are identical across every
    // optical drive and would add nothing.
    let end = res.data_in.len().min(80);
    let mut h = Sha1::new();
    h.update(&res.data_in[8..end]);
    Some(hex(&h.finalize())[..16].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-ident-write-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).expect("temp dir");
        d
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_symlink_at_the_old_temp_name_is_not_written_through() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        let path = dir.join("drive.json");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"SAFE").unwrap();
        // The old writer used exactly this predictable name with `fs::write`,
        // which follows a symlink planted there.
        symlink(&victim, path.with_extension("json.tmp")).unwrap();

        write_atomically(&path, b"NEW").expect("the transcript write must succeed");

        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"SAFE",
            "the planted symlink's target must not be written"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"NEW");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_writes_to_one_transcript_do_not_collide_or_leave_temps() {
        use std::sync::{Arc, Barrier};

        let dir = temp_dir("concurrent");
        let path = dir.join("same.json");
        let barrier = Arc::new(Barrier::new(8));
        let mut threads = Vec::new();
        for i in 0..8u8 {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                write_atomically(&path, format!("payload-{i}").as_bytes())
            }));
        }
        for t in threads {
            t.join().expect("a writer thread panicked").expect("write");
        }

        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            (0..8u8).any(|i| body == format!("payload-{i}")),
            "the destination must hold one writer's complete payload, got {body:?}"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n != "same.json")
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp file may be left behind: {leftovers:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
