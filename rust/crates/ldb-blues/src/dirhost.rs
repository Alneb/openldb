//! A host backend that serves a **directory** to the JVM.
//!
//! The JVM asks for paths through `blues`' jail filesystem: a mount maps a path
//! it sees (`/mnt/vfs`) onto a prefix the host understands, and every `stat`,
//! `read`, `close` and `list` then arrives here with that prefix in front.
//!
//! # Why a directory backend exists at all, when the target is a disc
//!
//! Two reasons, both practical. A BD-ROM's `/BDMV` (everything but the streams)
//! is a few megabytes, so a session can be iterated on without spinning the
//! drive for every run — and a drive read takes seconds where a file read takes
//! microseconds. And a **backup folder** is a first-class source in this project
//! already: `makemkvcon` accepts `file:<folder>`, and so should this.
//!
//! Every path is resolved INSIDE the root and a request that escapes it is
//! refused. The JVM on the other end is running a commercial disc's Java, and
//! `../../..` in a file name is exactly the kind of thing a sandbox exists for.

use crate::session::{DirEntry, FileStat, Host};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

/// Serves one directory tree, read-only.
pub struct DirHost {
    root: PathBuf,
    /// The prefix the JVM sees. Requests arrive with it and it is stripped.
    mount: String,
    open: HashMap<i32, File>,
    next_handle: i32,
    /// Every request, for the trace. A BD-J title that reads nothing is a
    /// different failure from one that reads and then stops.
    pub log: Vec<String>,
    /// Paths asked for and not found — usually the reason a title does nothing.
    pub missing: Vec<String>,
}

impl DirHost {
    /// `mount` is the path the JVM was told about, e.g. `/mnt/vfs`.
    pub fn new(root: impl AsRef<Path>, mount: &str) -> DirHost {
        // Resolve a root that is itself a symlink ONCE, and keep the target.
        // Checking components later would trust whatever the link points at on
        // every request; this pins it for the lifetime of the host. A root that
        // does not exist yet stays as given (there is nothing to resolve), and
        // every later open fails normally.
        let root = root.as_ref();
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        DirHost {
            root,
            mount: mount.trim_end_matches('/').to_string(),
            open: HashMap::new(),
            // 0 means "the stat failed" to the peer, and 1 and 2 are stdout and
            // stderr in its own numbering, so handles start where its do.
            next_handle: 3,
            log: Vec::new(),
            missing: Vec::new(),
        }
    }

    /// Map a path the JVM used onto a real one, or `None` if it escapes the
    /// root. Rejects `..` outright rather than normalising it: a normalised
    /// path that lands back inside the root is still a request the disc's Java
    /// had no business making.
    ///
    /// A component that is a symlink is refused too. Rejecting `..` only makes
    /// the *name* stay under the root; a symlink planted inside it (a backup
    /// tree copied with `cp -a`, an unpacked untrusted archive) would still
    /// make `metadata`/`read_dir`/`open` leave it. Each component is `lstat`ed
    /// and a symlink is a refusal at any depth, not a file to read through.
    pub fn resolve(&self, requested: &str) -> Option<PathBuf> {
        // Strip the mount only at a path boundary: `/discX/a` is not under `/disc`.
        let rel = match requested.strip_prefix(&self.mount) {
            Some(r) if r.is_empty() || r.starts_with('/') => r,
            _ => requested,
        };
        let rel = rel.trim_start_matches('/');
        let p = Path::new(rel);
        if p.components().any(|c| !matches!(c, Component::Normal(_))) {
            return None;
        }
        let mut real = self.root.clone();
        for c in p.components() {
            let Component::Normal(name) = c else {
                return None;
            };
            real.push(name);
            // A missing component is not a symlink; the operation that follows
            // reports it as missing exactly as it did before. `lstat`, never
            // `stat`: the question is what the name IS, not what it points at.
            if std::fs::symlink_metadata(&real)
                .map(|md| md.file_type().is_symlink())
                .unwrap_or(false)
            {
                return None;
            }
        }
        Some(real)
    }
}

/// Open a file without following a final symlink.
///
/// `resolve` already rejected one, but the check and the open are two syscalls:
/// `O_NOFOLLOW` closes the window on the last component (an intermediate one
/// still needs the `lstat` walk above).
fn open_nofollow(path: &Path) -> std::io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

impl Host for DirHost {
    fn stat(&mut self, path: &str, want_handle: bool) -> Option<FileStat> {
        let real = self.resolve(path)?;
        let Some(md) = std::fs::symlink_metadata(&real).ok() else {
            self.missing.push(path.to_string());
            return None;
        };
        if md.file_type().is_symlink() {
            self.missing.push(path.to_string());
            return None;
        }
        let modified_ms = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let handle = if want_handle && md.is_file() {
            let f = open_nofollow(&real).ok()?;

            let h = self.next_handle;
            self.next_handle += 1;
            self.open.insert(h, f);
            h
        } else {
            0
        };
        self.log.push(format!("stat {path} -> {} bytes", md.len()));
        Some(FileStat {
            modified_ms,
            length: md.len(),
            handle,
        })
    }

    fn read(&mut self, handle: i32, offset: u64, len: usize) -> Option<Vec<u8>> {
        let f = self.open.get_mut(&handle)?;
        // `len` is the disc's Java asking; allocate only what the file can give.
        let left = f.metadata().ok()?.len().saturating_sub(offset);
        let len = len.min(usize::try_from(left).unwrap_or(usize::MAX));
        f.seek(SeekFrom::Start(offset)).ok()?;
        let mut buf = vec![0u8; len];
        let mut got = 0;
        while got < len {
            match f.read(&mut buf[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => break,
            }
        }
        buf.truncate(got);
        self.log
            .push(format!("read {handle} @{offset} +{len} -> {got}"));
        Some(buf)
    }

    fn close(&mut self, handle: i32) {
        self.open.remove(&handle);
    }

    fn list_dir(&mut self, path: &str) -> Option<Vec<DirEntry>> {
        let real = self.resolve(path)?;
        let mut out = Vec::new();
        let Some(entries) = std::fs::read_dir(&real).ok() else {
            self.missing.push(path.to_string());
            return None;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let native = format!("{}/{}", path.trim_end_matches('/'), name);
            match e.file_type() {
                Ok(t) if t.is_symlink() => continue,
                Ok(t) if t.is_dir() => out.push(DirEntry::NativeDir(name, native)),
                Ok(_) => out.push(DirEntry::NativeFile(name, native)),
                Err(_) => continue,
            }
        }
        // A stable order: the peer builds a HashMap from this, but a person
        // reads the trace, and a shuffled listing makes two runs incomparable.
        out.sort_by_key(|e| match e {
            DirEntry::Dir(n) | DirEntry::File(n) => n.clone(),
            DirEntry::NativeDir(n, _) | DirEntry::NativeFile(n, _) => n.clone(),
        });
        self.log
            .push(format!("list {path} -> {} entries", out.len()));
        Some(out)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-dirhost-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ordinary_paths_still_read_and_list() {
        let dir = tree("ordinary");
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("BDMV")).unwrap();
        std::fs::write(root.join("BDMV/MovieObject.bdmv"), b"hello").unwrap();

        let mut h = DirHost::new(&root, "/mnt/vfs");
        let names: Vec<String> = h
            .list_dir("/mnt/vfs/BDMV")
            .unwrap()
            .into_iter()
            .map(|e| match e {
                DirEntry::Dir(n) | DirEntry::File(n) => n,
                DirEntry::NativeDir(n, _) | DirEntry::NativeFile(n, _) => n,
            })
            .collect();
        assert_eq!(names, vec!["MovieObject.bdmv".to_string()]);

        let st = h.stat("/mnt/vfs/BDMV/MovieObject.bdmv", true).unwrap();
        assert_eq!(st.length, 5);
        let got = h.read(st.handle, 0, 64).unwrap();
        assert_eq!(got, b"hello");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlink_inside_the_root_is_refused_for_stat_read_and_list() {
        let dir = tree("inside");
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("BDMV")).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let outside_dir = dir.join("outside-dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("x"), b"x").unwrap();
        symlink(&outside, root.join("BDMV/link")).unwrap();
        symlink(&outside_dir, root.join("BDMV/linkdir")).unwrap();

        let mut h = DirHost::new(&root, "/mnt/vfs");
        assert!(
            h.stat("/mnt/vfs/BDMV/link", true).is_none(),
            "stat must not follow a symlink out of the root"
        );
        assert!(
            h.list_dir("/mnt/vfs/BDMV/linkdir").is_none(),
            "list must not follow a symlink out of the root"
        );
        let names = h.list_dir("/mnt/vfs/BDMV").unwrap();
        assert!(
            names.iter().all(|e| {
                let n = match e {
                    DirEntry::Dir(n) | DirEntry::File(n) => n,
                    DirEntry::NativeDir(n, _) | DirEntry::NativeFile(n, _) => n,
                };
                n != "link" && n != "linkdir"
            }),
            "symlink entries are not offered to the peer"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_symlinked_root_is_resolved_once_and_pinned() {
        let dir = tree("root");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("f"), b"first").unwrap();
        let alias = dir.join("alias");
        symlink(&real, &alias).unwrap();

        let mut h = DirHost::new(&alias, "/mnt/vfs");
        // Retarget the alias. The host pinned `real` at construction, so the
        // request must still be served from it and never from `stolen`.
        std::fs::remove_file(&alias).unwrap();
        let stolen = dir.join("stolen");
        std::fs::create_dir_all(&stolen).unwrap();
        std::fs::write(stolen.join("f"), b"second").unwrap();
        symlink(&stolen, &alias).unwrap();

        let st = h.stat("/mnt/vfs/f", true).unwrap();
        assert_eq!(st.length, 5);
        assert_eq!(h.read(st.handle, 0, 64).unwrap(), b"first");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
