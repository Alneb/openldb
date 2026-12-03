//! A [`Source`](crate::Source) over an ordinary directory.
//!
//! Not a toy: it is the **control experiment** for everything else here. If
//! libbluray cannot run this disc's menus from a plain decrypted tree, then
//! decryption was never the obstacle and the drive-backed source would not have
//! fixed it either. Isolating that question costs thirty lines, and it is the
//! cheapest way to tell a libbluray problem from an openldb one.

use std::path::{Path, PathBuf};

use crate::Source;

pub struct DirSource {
    root: PathBuf,
}

impl DirSource {
    pub fn new(root: impl AsRef<Path>) -> DirSource {
        // A root that is itself a symlink is resolved ONCE and pinned, so a
        // later retarget cannot move the tree out from under the session.
        let root = root.as_ref();
        DirSource {
            root: std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf()),
        }
    }

    /// Join a disc-relative path, refusing anything that climbs out.
    ///
    /// The paths come from libbluray, which got them from the disc's own
    /// structures — disc-controlled input on its way to the filesystem, the
    /// same class as a playlist's clip name in `extract::stays_inside`.
    ///
    /// A component that is a symlink is refused as well: keeping `..` out only
    /// keeps the *name* under the root, while a symlink inside a pre-populated
    /// tree (`cp -a`, an unpacked archive) would make `open`/`read_dir` leave
    /// it. Every component is checked with `lstat`, so a symlink is refused at
    /// any depth rather than followed.
    fn resolve(&self, rel: &str) -> Result<PathBuf, String> {
        if rel.split('/').any(|c| c == ".." || c == ".") {
            return Err(format!("{rel}: refused, it leaves the disc root"));
        }
        let mut real = self.root.clone();
        for c in Path::new(rel).components() {
            match c {
                std::path::Component::Normal(name) => {
                    real.push(name);
                    if std::fs::symlink_metadata(&real)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        return Err(format!("{rel}: refused, it is a symlink"));
                    }
                }
                // `..`/`.` were rejected above; an absolute path would discard
                // the root in `join`, so it is refused here too.
                _ => return Err(format!("{rel}: refused, it leaves the disc root")),
            }
        }
        Ok(real)
    }
}


impl Source for DirSource {
    fn list(&self, rel: &str) -> Result<Vec<String>, String> {
        let dir = self.resolve(rel)?;
        // Must FAIL for a file: libbluray distinguishes files from directories
        // by whether `open_dir` succeeds. `read_dir` already errors on a file,
        // and this says so out loud so the invariant is not re-derived.
        if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_file()) {
            return Err(format!("{rel}: not a directory"));
        }
        let mut names = Vec::new();
        for e in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            // A symlink is never offered to libbluray: its next call would be
            // refused anyway, and listing it would leak a name that only works
            // outside the sandbox.
            if e.file_type().is_ok_and(|t| t.is_symlink()) {
                continue;
            }
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        Ok(names)
    }

    fn size(&self, rel: &str) -> Result<u64, String> {
        let p = self.resolve(rel)?;
        std::fs::symlink_metadata(&p)
            .map(|m| m.len())
            .map_err(|e| format!("{}: {e}", p.display()))
    }

    fn read_at(&self, rel: &str, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        use std::io::{Read, Seek};
        let p = self.resolve(rel)?;
        let mut f = open_nofollow(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        f.seek(std::io::SeekFrom::Start(offset))
            .map_err(|e| e.to_string())?;
        // A SHORT read is not an error and must not be retried into one: the
        // caller's contract is "bytes read, 0 means EOF".
        f.read(buf).map_err(|e| e.to_string())
    }
}

/// Open without following a final symlink. `resolve` already rejected one, but
/// its `lstat` and this `open` are separate syscalls; `O_NOFOLLOW` closes the
/// window on the last component.
fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-dirsource-{tag}-{}-{}",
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
    fn a_path_that_climbs_out_is_refused() {
        let s = DirSource::new("/tmp");
        assert!(s.list("../etc").is_err());
        assert!(s.size("BDMV/../../etc/passwd").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_inside_the_root_is_refused_for_read_and_list() {
        use std::os::unix::fs::symlink;
        let dir = tree("inside");
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("ordinary"), b"hello").unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, b"secret").unwrap();
        let outside_dir = dir.join("outside-dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside, root.join("link")).unwrap();
        symlink(&outside_dir, root.join("linkdir")).unwrap();

        let s = DirSource::new(&root);
        let mut buf = [0u8; 16];
        assert!(s.read_at("link", 0, &mut buf).is_err());
        assert!(s.size("link").is_err());
        assert!(s.list("linkdir").is_err());
        assert!(
            !s.list("").unwrap().iter().any(|n| n == "link" || n == "linkdir"),
            "symlink entries are not listed"
        );

        // The normal path is unchanged.
        assert_eq!(s.read_at("ordinary", 0, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(s.list("").unwrap(), vec!["ordinary".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_root_is_resolved_once_and_pinned() {
        use std::os::unix::fs::symlink;
        let dir = tree("root");
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("f"), b"first").unwrap();
        let alias = dir.join("alias");
        symlink(&real, &alias).unwrap();

        let s = DirSource::new(&alias);
        std::fs::remove_file(&alias).unwrap();
        let stolen = dir.join("stolen");
        std::fs::create_dir_all(&stolen).unwrap();
        std::fs::write(stolen.join("f"), b"second").unwrap();
        symlink(&stolen, &alias).unwrap();

        let mut buf = [0u8; 16];
        assert_eq!(s.read_at("f", 0, &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"first");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
