//! Serving libbluray a filesystem of our own — the point of this crate.
//!
//! # Why libbluray needs one
//!
//! libbluray decrypts through **libaacs**, which cannot open an AACS 2.0 (UHD)
//! disc. This project can. `bd_open_files` lets a caller supply `open_dir` and
//! `open_file` instead, so a filesystem that decrypts on the way out is a disc
//! libbluray sees in the clear — and libaacs is never loaded at all.
//!
//! # The shape of the problem
//!
//! libbluray calls C function pointers with a `void*` handle, from **whatever
//! thread its BD-J JVM happens to be on**. So:
//!
//! * the source is a `dyn` trait object behind an `Arc`, not a generic — there
//!   is one `void*` and it cannot carry a type parameter;
//! * it must be `Send + Sync`, because the JVM will call it from several
//!   threads. Implementations that own something un-`Sync` (a drive) put it
//!   behind a mutex, which is [`crate::disc_source`]'s job and not this
//!   module's;
//! * every callback is `extern "C"` and must not unwind. Each one catches and
//!   turns a panic into the error the C API expects, because unwinding into C
//!   is undefined behaviour and a player that crashes inside a menu is
//!   indistinguishable from a disc that does not work.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::Arc;

/// Where the disc's bytes come from.
///
/// Paths are **relative and disc-shaped**: `BDMV/index.bdmv`,
/// `BDMV/STREAM/00800.m2ts`. libbluray passes them without a leading slash.
pub trait Source: Send + Sync {
    /// Every name directly inside `rel_path`. Order is not significant.
    fn list(&self, rel_path: &str) -> Result<Vec<String>, String>;
    /// Total size of a file, for `seek(END)`.
    fn size(&self, rel_path: &str) -> Result<u64, String>;
    /// Read at an absolute offset. Short reads are allowed; 0 means EOF.
    ///
    /// **Decryption belongs here.** libbluray must never see ciphertext.
    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, String>;
}

/// `filesystem.h:121`
#[repr(C)]
pub struct BD_DIRENT {
    pub d_name: [c_char; 256],
}

/// `filesystem.h` — `struct bd_dir_s`. Field order is the header's.
#[repr(C)]
pub struct BD_DIR_H {
    pub internal: *mut c_void,
    pub close: Option<unsafe extern "C" fn(*mut BD_DIR_H)>,
    pub read: Option<unsafe extern "C" fn(*mut BD_DIR_H, *mut BD_DIRENT) -> c_int>,
}

/// `filesystem.h` — `struct bd_file_s`. Field order is the header's.
#[repr(C)]
pub struct BD_FILE_H {
    pub internal: *mut c_void,
    pub close: Option<unsafe extern "C" fn(*mut BD_FILE_H)>,
    pub seek: Option<unsafe extern "C" fn(*mut BD_FILE_H, i64, i32) -> i64>,
    pub tell: Option<unsafe extern "C" fn(*mut BD_FILE_H) -> i64>,
    pub eof: Option<unsafe extern "C" fn(*mut BD_FILE_H) -> c_int>,
    pub read: Option<unsafe extern "C" fn(*mut BD_FILE_H, *mut u8, i64) -> i64>,
    pub write: Option<unsafe extern "C" fn(*mut BD_FILE_H, *const u8, i64) -> i64>,
}

/// The Rust state hanging off a `BD_DIR_H`.
struct DirState {
    names: Vec<String>,
    next: usize,
}

/// The Rust state hanging off a `BD_FILE_H`.
struct FileState {
    source: Arc<dyn Source>,
    path: String,
    pos: u64,
    size: u64,
}

/// Turn a C string libbluray gave us into a path, rejecting anything odd.
fn rel_path(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(p) }.to_str().ok()?;
    // libbluray asks for disc-relative paths; a leading slash appears on some
    // versions and means the same thing.
    Some(s.trim_start_matches('/').replace('\\', "/"))
}

/// Run `f`, turning a panic into `None` rather than unwinding into C.
fn guard<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

// -- directory callbacks ------------------------------------------------------

unsafe extern "C" fn dir_close(dir: *mut BD_DIR_H) {
    if dir.is_null() {
        return;
    }
    let _ = guard(|| {
        let d = &mut *dir;
        if !d.internal.is_null() {
            drop(Box::from_raw(d.internal as *mut DirState));
            d.internal = std::ptr::null_mut();
        }
        drop(Box::from_raw(dir));
    });
}

unsafe extern "C" fn dir_read(dir: *mut BD_DIR_H, entry: *mut BD_DIRENT) -> c_int {
    // 1 means "no more entries", 0 means "filled one in" -- libbluray's
    // convention, and the inverse of what a reader expects.
    guard(|| {
        if dir.is_null() || entry.is_null() {
            return 1;
        }
        let st = &mut *((*dir).internal as *mut DirState);
        let Some(name) = st.names.get(st.next) else {
            return 1;
        };
        st.next += 1;
        let bytes = name.as_bytes();
        // 255 + NUL: a name that does not fit is skipped rather than truncated,
        // because a truncated name is a file libbluray will then fail to open
        // with a confusing error.
        if bytes.len() >= 256 {
            return 1;
        }
        let out = &mut (*entry).d_name;
        for (i, b) in bytes.iter().enumerate() {
            out[i] = *b as c_char;
        }
        out[bytes.len()] = 0;
        0
    })
    .unwrap_or(1)
}

// -- file callbacks -----------------------------------------------------------

unsafe extern "C" fn file_close(file: *mut BD_FILE_H) {
    if file.is_null() {
        return;
    }
    let _ = guard(|| {
        let f = &mut *file;
        if !f.internal.is_null() {
            drop(Box::from_raw(f.internal as *mut FileState));
            f.internal = std::ptr::null_mut();
        }
        drop(Box::from_raw(file));
    });
}

unsafe extern "C" fn file_seek(file: *mut BD_FILE_H, offset: i64, origin: i32) -> i64 {
    guard(|| {
        let st = &mut *((*file).internal as *mut FileState);
        // SEEK_SET 0, SEEK_CUR 1, SEEK_END 2 -- C's values, not an enum here.
        let base = match origin {
            0 => 0i64,
            1 => st.pos as i64,
            2 => st.size as i64,
            _ => return -1,
        };
        let want = base.saturating_add(offset);
        if want < 0 {
            return -1;
        }
        // Seeking PAST the end is legal in C and must stay legal: libbluray
        // seeks to the end to size a file and then seeks back.
        st.pos = want as u64;
        want
    })
    .unwrap_or(-1)
}

unsafe extern "C" fn file_tell(file: *mut BD_FILE_H) -> i64 {
    guard(|| (*((*file).internal as *mut FileState)).pos as i64).unwrap_or(-1)
}

unsafe extern "C" fn file_eof(file: *mut BD_FILE_H) -> c_int {
    guard(|| {
        let st = &*((*file).internal as *mut FileState);
        c_int::from(st.pos >= st.size)
    })
    .unwrap_or(1)
}

unsafe extern "C" fn file_read(file: *mut BD_FILE_H, buf: *mut u8, size: i64) -> i64 {
    guard(|| {
        if file.is_null() || buf.is_null() || size < 0 {
            return -1;
        }
        if size == 0 {
            return 0;
        }
        let st = &mut *((*file).internal as *mut FileState);
        let out = std::slice::from_raw_parts_mut(buf, size as usize);
        match st.source.read_at(&st.path, st.pos, out) {
            Ok(n) => {
                st.pos += n as u64;
                n as i64
            }
            // A read error is NOT end of file. Mapping it to 0 makes libbluray
            // treat the rest of the file as absent and quietly play a truncated
            // stream; -1 is the error its own file backend reports, and it is
            // the only value that lets the caller tell "the disc ended" from
            // "the read failed". The text is kept in the log because a callback
            // signature this old has nowhere else to put it.
            Err(e) => {
                eprintln!("ldb-bdnav: read {} at {} failed: {e}", st.path, st.pos);
                -1
            }
        }
    })
    // A panic inside a callback is also a failed read, not EOF.
    .unwrap_or(-1)
}

unsafe extern "C" fn file_write(_f: *mut BD_FILE_H, _b: *const u8, _s: i64) -> i64 {
    // A disc is read-only, and BD-J's persistent storage is a different path
    // that libbluray handles itself. Refusing is the honest answer.
    -1
}

// -- the two entry points libbluray is given ---------------------------------

/// `open_dir` for `bd_open_files`. `handle` is an `Arc<dyn Source>`.
pub(crate) unsafe extern "C" fn open_dir(
    handle: *mut c_void,
    path: *const c_char,
) -> *mut BD_DIR_H {
    guard(|| {
        let source = &*(handle as *const Arc<dyn Source>);
        let Some(p) = rel_path(path) else {
            return std::ptr::null_mut();
        };
        let Ok(names) = source.list(&p) else {
            return std::ptr::null_mut();
        };
        let st = Box::into_raw(Box::new(DirState { names, next: 0 }));
        Box::into_raw(Box::new(BD_DIR_H {
            internal: st as *mut c_void,
            close: Some(dir_close),
            read: Some(dir_read),
        }))
    })
    .unwrap_or(std::ptr::null_mut())
}

/// `open_file` for `bd_open_files`. `handle` is an `Arc<dyn Source>`.
pub(crate) unsafe extern "C" fn open_file(
    handle: *mut c_void,
    path: *const c_char,
) -> *mut BD_FILE_H {
    guard(|| {
        let source = &*(handle as *const Arc<dyn Source>);
        let Some(p) = rel_path(path) else {
            return std::ptr::null_mut();
        };
        let Ok(size) = source.size(&p) else {
            return std::ptr::null_mut();
        };
        let st = Box::into_raw(Box::new(FileState {
            source: source.clone(),
            path: p,
            pos: 0,
            size,
        }));
        Box::into_raw(Box::new(BD_FILE_H {
            internal: st as *mut c_void,
            close: Some(file_close),
            seek: Some(file_seek),
            tell: Some(file_tell),
            eof: Some(file_eof),
            read: Some(file_read),
            write: Some(file_write),
        }))
    })
    .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A source whose reads fail and whose size is known.
    struct FailsOnRead(&'static str);

    impl Source for FailsOnRead {
        fn list(&self, _rel_path: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        fn size(&self, _rel_path: &str) -> Result<u64, String> {
            Ok(4)
        }
        fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> Result<usize, String> {
            Err(self.0.into())
        }
    }

    /// A source that has exactly reached its end.
    struct AtEof;

    impl Source for AtEof {
        fn list(&self, _rel_path: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        fn size(&self, _rel_path: &str) -> Result<u64, String> {
            Ok(0)
        }
        fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> Result<usize, String> {
            Ok(0)
        }
    }

    /// The `BD_FILE_H` libbluray gets from `open_file`, around `source`.
    fn open(source: Arc<dyn Source>) -> *mut BD_FILE_H {
        let st = Box::into_raw(Box::new(FileState {
            source,
            path: "BDMV/index.bdmv".into(),
            pos: 0,
            size: 4,
        }));
        Box::into_raw(Box::new(BD_FILE_H {
            internal: st as *mut c_void,
            close: Some(file_close),
            seek: Some(file_seek),
            tell: Some(file_tell),
            eof: Some(file_eof),
            read: Some(file_read),
            write: Some(file_write),
        }))
    }

    /// The bug this pins: a failed read used to be reported as 0, which is EOF
    /// to every caller, so libbluray would play a truncated file without ever
    /// seeing an error. Only a genuine `Ok(0)` may mean end of file.
    #[test]
    fn a_read_error_is_minus_one_not_end_of_file() {
        unsafe {
            let f = open(Arc::new(FailsOnRead("the drive went away")));
            let mut buf = [0u8; 4];
            assert_eq!(file_read(f, buf.as_mut_ptr(), 4), -1);
            assert_eq!(
                file_tell(f),
                0,
                "a failed read must not advance the position"
            );

            let eof = open(Arc::new(AtEof));
            assert_eq!(file_read(eof, buf.as_mut_ptr(), 4), 0);

            file_close(f);
            file_close(eof);
        }
    }
}
