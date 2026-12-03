//! Putting the two halves of a host together.
//!
//! The JVM asks this process for exactly two kinds of thing — **classes** it
//! cannot find in the jar, and **files** from the disc — and they come from
//! completely different places: one from a directory of compiled Java, the other
//! from a UDF volume or a backup folder. Keeping them as separate [`Host`]
//! implementations and composing them here means the disc backend never has to
//! know what a class is, and the class backend never has to know what a disc is.

use crate::session::{DirEntry, FileStat, Host};
use crate::ClassDir;

/// A [`Host`] made of a class source and a file source.
pub struct Bridge<F: Host> {
    pub classes: ClassDir,
    pub files: F,
    /// When set, every exchange is printed to stderr as it happens. A BD-J
    /// session that produces no answer is diagnosed almost entirely from this.
    pub verbose: bool,
    /// Everything traced, kept whether or not it was printed.
    pub trace: Vec<String>,
}

impl<F: Host> Bridge<F> {
    pub fn new(classes: ClassDir, files: F) -> Bridge<F> {
        Bridge {
            classes,
            files,
            verbose: false,
            trace: Vec::new(),
        }
    }
    pub fn verbose(mut self, on: bool) -> Self {
        self.verbose = on;
        self
    }
}

impl<F: Host> Host for Bridge<F> {
    fn find_class(&mut self, name: &str) -> Option<Vec<u8>> {
        self.classes.find_class(name)
    }
    fn stat(&mut self, path: &str, want_handle: bool) -> Option<FileStat> {
        self.files.stat(path, want_handle)
    }
    fn read(&mut self, handle: i32, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.files.read(handle, offset, len)
    }
    fn close(&mut self, handle: i32) {
        self.files.close(handle)
    }
    fn list_dir(&mut self, path: &str) -> Option<Vec<DirEntry>> {
        self.files.list_dir(path)
    }
    fn trace(&mut self, direction: &str, what: &str) {
        let line = format!("  {direction} {what}");
        if self.verbose {
            eprintln!("{line}");
        }
        self.trace.push(line);
    }
}
