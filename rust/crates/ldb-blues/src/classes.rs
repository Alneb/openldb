//! Serving classes to the JVM's loader.
//!
//! `blues.ClientClassLoader` looks in the jar first and asks the host for
//! anything it does not find there. That is the hook this project needs twice
//! over: once for **our own action provider** (`ldb.Boot`, which is deliberately
//! NOT on the JVM's classpath, so the JVM cannot run anything we did not hand it
//! deliberately), and once for **the disc's own Xlet classes**, which come out
//! of `/BDMV/JAR/*.jar` and must be handed over with a transformer name so the
//! sandbox rewrites them.

use crate::session::Host;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Classes read from a directory of `.class` files, laid out by package.
///
/// Every lookup is recorded — a missing class surfaces in the JVM as a
/// `ClassNotFoundException` several frames from its cause, so the host's own
/// record of what was asked for is usually the only readable evidence.
#[derive(Debug, Default)]
pub struct ClassDir {
    root: PathBuf,
    /// Every name asked for, and whether it was served. In request order.
    pub asked: Vec<(String, bool)>,
    cache: HashMap<String, Vec<u8>>,
}

impl ClassDir {
    pub fn new(root: impl AsRef<Path>) -> ClassDir {
        ClassDir {
            root: root.as_ref().to_path_buf(),
            ..Default::default()
        }
    }
    /// `ldb.Boot$Hello` -> `Some(<root>/ldb/Boot$Hello.class)`.
    ///
    /// Anything but dot-separated Java identifiers is refused. `PathBuf::push`
    /// treats an absolute part as a replacement for the root, so without this a
    /// disc's `findClass("//etc/hosts")` would read `/etc/hosts.class`; `..`,
    /// empty parts and path separators are escapes for the same reason.
    pub fn path_of(&self, name: &str) -> Option<PathBuf> {
        let mut p = self.root.clone();
        for part in name.split('.') {
            if !is_java_identifier(part) {
                return None;
            }
            p.push(part);
        }
        p.set_extension("class");
        Some(p)
    }
    /// The names that were asked for and not found. The first thing to look at
    /// when the JVM reports a class it cannot load.
    pub fn missing(&self) -> Vec<&str> {
        self.asked
            .iter()
            .filter(|(_, ok)| !ok)
            .map(|(n, _)| n.as_str())
            .collect()
    }
}

/// The binary-name alphabet the JVM's loader can actually ask for, minus the
/// Unicode identifier classes: every part starts with a letter, `_` or `$` and
/// contains only those or digits. This is the same conservative shape as
/// `DirHost::resolve`'s component check, applied to a name rather than a path.
fn is_java_identifier(part: &str) -> bool {
    let mut bytes = part.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {}
        _ => return false,
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

impl Host for ClassDir {
    fn find_class(&mut self, name: &str) -> Option<Vec<u8>> {
        if let Some(hit) = self.cache.get(name) {
            self.asked.push((name.to_string(), true));
            return Some(hit.clone());
        }
        let bytes = self.path_of(name).and_then(|p| std::fs::read(p).ok());
        self.asked.push((name.to_string(), bytes.is_some()));
        if let Some(b) = &bytes {
            self.cache.insert(name.to_string(), b.clone());
        }
        bytes
    }
}
