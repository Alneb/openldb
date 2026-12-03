//! Starting the JVM, exactly the way `makemkvcon` starts it.
//!
//! # Where the argv comes from
//!
//! Decompiled from the shipped binary (`FUN_007c6390`, session-033) rather than
//! guessed or copied from a forum:
//!
//! ```text
//! <java> -Djava.security.policy=<jar path minus "jar">policy
//!        -cp <jar path>
//!        -Djava.security.manager=default
//!        [--add-opens=java.base/java.lang=ALL-UNNAMED]   (only past Java 8)
//!        blues.Main connect 127.0.0.1 <port>
//! ```
//!
//! The policy path is built by chopping the last three characters off the jar's
//! name and appending `policy`, so `blues.jar` becomes `blues.policy` — which is
//! why the binary refuses a jar whose name has no dot four characters from the
//! end. That refusal is reproduced here: the same input gets the same error,
//! and a silently-missing policy file turns into a permission failure much later
//! and much harder to read.
//!
//! The host **listens** and the JVM connects to it. `blues.Main` also has a
//! `listen` mode, but reproducing what MakeMKV does is the point.

use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum JvmError {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("no `java` was found: set $LDB_BLUES_JAVA, or install a JRE")]
    NoJava,
    #[error(
        "no blues jar was found, and none is embedded in this build (it needs a JDK and \
         MakeMKV's GPLv2 sources at COMPILE time). Set $LDB_BLUES_JAR to one, or rebuild \
         with a JDK installed -- see docs/BDJ-SANDBOX.md"
    )]
    NoJar,
    #[error(
        "{0} is not a usable jar path: MakeMKV derives the policy file from it by \
             replacing the last three characters, so the name must end in a 3-letter extension"
    )]
    JarName(PathBuf),
    /// The JVM never dialled back. Carries the COMMAND, because this is the
    /// failure the comment in `start` predicts -- "the JVM dies during start-up,
    /// which it does whenever the policy file is wrong" -- and the first thing
    /// anyone debugging it needs is the exact line that was run. `command_line`
    /// existed to provide that and had no caller; this is the caller.
    #[error(
        "the JVM did not connect back within {seconds}s. It was started as:\n         {command}"
    )]
    NoConnection { seconds: u64, command: String },
}

type Result<T> = std::result::Result<T, JvmError>;

/// Where the blues jar and the java binary are, and how they were found — the
/// second half matters, because two jars answer the same question differently.
#[derive(Clone, Debug)]
pub struct JvmSetup {
    pub java: PathBuf,
    pub jar: PathBuf,
    pub policy: PathBuf,
    pub how: String,
}

/// The directories a MakeMKV install puts its jar in. Used only as a LAST
/// resort and always reported, because using MakeMKV's own jar is a different
/// experiment from using one built from source.
fn candidate_jars() -> Vec<(PathBuf, &'static str)> {
    let mut out = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        out.push((
            PathBuf::from(&home).join(".local/share/openldb/blues.jar"),
            "built from source into ~/.local/share/openldb",
        ));
        // The flatpak install, whose long hash directory is globbed for.
        let fp = PathBuf::from(&home).join(".local/share/flatpak/app/com.makemkv.MakeMKV/x86_64");
        if let Ok(entries) = std::fs::read_dir(&fp) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(inner) = std::fs::read_dir(&p) {
                    for i in inner.flatten() {
                        out.push((
                            i.path().join("files/share/MakeMKV/blues.jar"),
                            "MakeMKV's own jar, from the flatpak install",
                        ));
                    }
                }
            }
        }
    }
    out.push((
        PathBuf::from("/usr/share/MakeMKV/blues.jar"),
        "MakeMKV's own jar, from /usr/share",
    ));
    out
}

impl JvmSetup {
    /// Locate a java and a jar, honouring `$LDB_BLUES_JAVA` and `$LDB_BLUES_JAR`
    /// first. Returns the rule that chose each, never just the paths.
    pub fn locate() -> Result<JvmSetup> {
        Self::locate_in(&embedded_dir())
    }

    /// As [`JvmSetup::locate`], but materialises the embedded jar into `dir`.
    ///
    /// Split out so a test can point it somewhere disposable instead of at the
    /// user's real cache.
    pub fn locate_in(dir: &Path) -> Result<JvmSetup> {
        let java = match std::env::var("LDB_BLUES_JAVA") {
            Ok(j) if !j.is_empty() => PathBuf::from(j),
            _ => which_java().ok_or(JvmError::NoJava)?,
        };
        let (jar, how) = match std::env::var("LDB_BLUES_JAR") {
            Ok(j) if !j.is_empty() => (PathBuf::from(j), "$LDB_BLUES_JAR".to_string()),
            // The jar this build compiled from source, written out once. It
            // comes BEFORE any installed jar: a build that carries its own
            // server should not silently run MakeMKV's instead, because the two
            // answer the same question differently and only one of them is
            // reproducible from this repository.
            _ => match unpack_embedded(dir) {
                Some(p) => (
                    p,
                    "compiled from the GPLv2 sources into this binary".to_string(),
                ),
                None => candidate_jars()
                    .into_iter()
                    .find(|(p, _)| p.is_file())
                    .map(|(p, why)| (p, why.to_string()))
                    .ok_or(JvmError::NoJar)?,
            },
        };
        let policy = policy_path(&jar).ok_or_else(|| JvmError::JarName(jar.clone()))?;
        Ok(JvmSetup {
            java,
            jar,
            policy,
            how,
        })
    }

    /// Listen on a loopback port, spawn the JVM against it, and wait for it to
    /// dial in. Both halves are here because the port has to be known before the
    /// process starts, and leaking a spawned JVM on a failed accept would leave
    /// a stray process holding the disc.
    pub fn start(&self, timeout: Duration) -> Result<(JvmProcess, TcpStream)> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        let mut cmd = Command::new(&self.java);
        cmd.args(self.args(port))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        // Drain BEFORE anything else can block. A piped stream nobody reads is
        // not merely silent: the JVM stops on a full pipe buffer, and what it
        // was trying to say was the reason it stopped.
        let log = JvmProcess::draining(&mut child);
        let mut child = JvmProcess { child, log };

        listener.set_nonblocking(false)?;
        // An accept with no timeout would hang forever when the JVM dies during
        // start-up, which it does whenever the policy file is wrong.
        let deadline = std::time::Instant::now() + timeout;
        listener.set_nonblocking(true)?;
        let stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        return Err(JvmError::NoConnection {
                            seconds: timeout.as_secs(),
                            command: self.command_line(port),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    return Err(e.into());
                }
            }
        };
        stream.set_nonblocking(false)?;
        Ok((child, stream))
    }

    /// Every argument after the executable, in order.
    ///
    /// # Why this is one function
    ///
    /// `start` built the command and `command_line` built a STRING of the same
    /// command, separately -- and they had already drifted: `command_line`
    /// always claimed `--add-opens=java.base/java.lang=ALL-UNNAMED`, while
    /// `start` adds it only when the JVM is modular. So the line offered for
    /// debugging misreported what had actually run, on precisely the flag whose
    /// presence depends on the machine.
    ///
    /// A printable form of a command must be derived from the command, or it
    /// becomes a plausible lie at the moment someone needs the truth.
    fn args(&self, port: u16) -> Vec<String> {
        let mut v = vec![
            format!("-Djava.security.policy={}", self.policy.display()),
            "-cp".into(),
            self.jar.display().to_string(),
            "-Djava.security.manager=default".into(),
        ];
        if java_is_modular(&self.java) {
            v.push("--add-opens=java.base/java.lang=ALL-UNNAMED".into());
        }
        v.extend([
            "blues.Main".into(),
            "connect".into(),
            "127.0.0.1".into(),
            port.to_string(),
        ]);
        v
    }

    /// The command line, for printing. A tool that spawns a JVM and does not say
    /// how cannot be debugged by the person running it.
    ///
    /// Built from [`Self::args`], the same list `start` passes, so it cannot
    /// describe a command that was not run.
    pub fn command_line(&self, port: u16) -> String {
        std::iter::once(self.java.display().to_string())
            .chain(self.args(port))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// `blues.jar` -> `blues.policy`, the way the binary builds it: drop three
/// characters, append `policy`.
pub fn policy_path(jar: &Path) -> Option<PathBuf> {
    let s = jar.to_str()?;
    // Byte-wise: the last four bytes must be `.xyz`, which also guarantees the
    // cut below falls on a character boundary.
    let b = s.as_bytes();
    if b.len() < 4 || b[b.len() - 4] != b'.' || !b[b.len() - 3..].is_ascii() {
        return None;
    }
    Some(PathBuf::from(format!("{}policy", &s[..s.len() - 3])))
}

fn which_java() -> Option<PathBuf> {
    for p in ["/usr/bin/java", "/bin/java"] {
        if Path::new(p).is_file() {
            return Some(PathBuf::from(p));
        }
    }
    // The same directory sweep the binary does, for a system with no java on the
    // usual path but a JDK installed under /usr/lib/jvm.
    let jvms = std::fs::read_dir("/usr/lib/jvm").ok()?;
    jvms.flatten()
        .map(|e| e.path().join("bin/java"))
        .find(|p| p.is_file())
}

/// Java 9 and later need `--add-opens` for the reflection `blues.Main` does on
/// `java.lang.Module`. Asked of the binary rather than assumed, because a
/// wrongly-added flag is fatal on Java 8 and a wrongly-omitted one is fatal
/// after it.
fn java_is_modular(java: &Path) -> bool {
    let Ok(out) = Command::new(java).arg("-version").output() else {
        return true;
    };
    let text = String::from_utf8_lossy(&out.stderr);
    // `1.8.0_x` is the old scheme; anything else is 9+.
    !text.contains("version \"1.8") && !text.contains("version \"1.7")
}

/// A running JVM whose output is **read**, not merely piped.
///
/// # Why this type exists rather than a bare `Child`
///
/// The first version handed back `Child` with both streams `Stdio::piped()` and
/// nothing reading them. That is two bugs wearing one coat:
///
/// * **Everything the platform said was thrown away.** `Libbluray.startTitle`
///   catches every `Throwable` and prints the stack to the jailed stderr; a
///   title that fails to start therefore returns `true`, prints the reason, and
///   the reason went into a pipe nobody read. The observable result was
///   "started=1, selections=0" — a silent failure that looks like a quiet
///   success, which is exactly the shape this project refuses elsewhere.
/// * **A full pipe buffer stops the JVM.** 64 KiB of unread output and the next
///   `println` blocks forever, inside the platform thread that was supposed to
///   be running the disc's code. Turning on `blues.Log` without draining would
///   have deadlocked rather than explained.
///
/// So both streams are drained by threads for the life of the process. Lines go
/// to this host's stderr as they arrive — the JVM is quiet unless the driver
/// asks `blues.Log` to speak, so the volume is the caller's own choice — and the
/// last [`LOG_LINES`] are kept for a caller that wants to assert on them.
pub struct JvmProcess {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
}

/// How many lines to keep. Enough to hold a stack trace and the exchange around
/// it; bounded so that `Log.enableAll()` on a long run cannot grow without end.
pub const LOG_LINES: usize = 4096;

impl JvmProcess {
    /// Take both pipes off the child and read them on their own threads.
    fn draining(child: &mut Child) -> Arc<Mutex<Vec<String>>> {
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut sinks: Vec<(&'static str, Box<dyn std::io::Read + Send>)> = Vec::new();
        if let Some(o) = child.stdout.take() {
            sinks.push(("out", Box::new(o)));
        }
        if let Some(e) = child.stderr.take() {
            sinks.push(("err", Box::new(e)));
        }
        for (which, stream) in sinks {
            let log = Arc::clone(&log);
            // Detached on purpose: the threads end when the pipes close, which
            // happens when the JVM exits, and joining them would mean waiting
            // for a process this host may be about to kill.
            std::thread::spawn(move || {
                for line in BufReader::new(stream)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    eprintln!("[jvm:{which}] {line}");
                    let mut l = log
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if l.len() == LOG_LINES {
                        l.remove(0);
                    }
                    l.push(line);
                }
            });
        }
        log
    }

    /// Everything the JVM has said so far, oldest first.
    pub fn lines(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The lines containing `needle` — for a test that wants to assert the JVM
    /// reported something, rather than assert on a return value the platform
    /// produces whether or not it worked.
    /// SCAN-KEEP: exists for tests that assert the JVM REPORTED something rather than
    /// asserting on a return value the platform produces either way; used from a test,
    /// which detector A deliberately does not count as a caller.
    pub fn lines_matching(&self, needle: &str) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|l| l.contains(needle))
            .collect()
    }

    pub fn kill(&mut self) -> std::io::Result<()> {
        self.child.kill()
    }

    pub fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait()
    }

    /// Wait up to `limit` for the JVM to exit on its own, then give up.
    ///
    /// # Why the graceful path is the first one
    ///
    /// `end_session` sends the protocol's own `-1`, which lets the sandbox stop
    /// its Xlets and run `shutdown`; killing the process takes that away and
    /// leaves the tray of destroyed virtual machines to the OS. The deadline is
    /// short because the answer being scanned for is already in hand: this is
    /// cleanup, and a scan that succeeded must not become slow because a JVM is
    /// wedged.
    pub fn wait_timeout(&mut self, limit: std::time::Duration) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + limit;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(_) => return None,
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for JvmProcess {
    /// A JVM left running holds the disc and the socket. Killing it on drop is
    /// what makes an early `?` in a caller safe.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

// ---------------------------------------------------------------------------
// The embedded jar
// ---------------------------------------------------------------------------

/// `blues.jar`, compiled from its own GPLv2 sources by this crate's `build.rs`.
///
/// **Empty when the build could not make one** — no JDK, or no jar to take the
/// sources from. That is a normal state for a machine that only reads discs, so
/// it is a runtime condition (`is_empty`) rather than a compile error, and the
/// locator falls back to an installed jar exactly as it did before.
pub const EMBEDDED_JAR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/blues.jar"));

/// Where the embedded jar is written the first time it is needed.
///
/// `~/.local/share/openldb` and not the cache: a jar is a program, it is what
/// `java -cp` is pointed at, and the policy file must sit beside it under a
/// matching name. Somewhere a cleaner can delete mid-run is the wrong place.
fn embedded_dir() -> PathBuf {
    std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(std::env::temp_dir)
        .join("openldb")
}

/// Write [`EMBEDDED_JAR`] into `dir` if it is not already there, and return it.
///
/// # Why it is written rather than piped
///
/// The JVM is a separate process started with `-cp <path>`, and MakeMKV's
/// launcher derives the security policy file's name from the jar's
/// (`blues.jar` -> `blues.policy`). Both need a real path on disk.
///
/// Rewritten whenever the size differs, so upgrading the binary upgrades the
/// jar. Size and not a hash on purpose: hashing 6.5 MB on every BD-J start to
/// detect a change that only happens on reinstall is work for its own sake, and
/// a same-size-different-content jar is not a case this can produce -- the
/// build is deterministic.
fn unpack_embedded(dir: &Path) -> Option<PathBuf> {
    if EMBEDDED_JAR.is_empty() {
        return None;
    }
    let path = dir.join("blues.jar");
    // Same BYTES, not same length: a stale or damaged jar of equal size would
    // otherwise be run as if it were this build's.
    if std::fs::read(&path).is_ok_and(|b| b == EMBEDDED_JAR) {
        // The jar is current -- but the POLICY may not be. It is a separate
        // file, and the first version of this returned here before writing it,
        // which produced a jar that started and then died in
        // `setupJavaRuntime` with an AccessControlException. Both files are the
        // artefact; neither is optional.
        write_policy(dir);
        return Some(path);
    }
    std::fs::create_dir_all(dir).ok()?;
    // Through a temp file and a rename: two `openldb` processes starting BD-J at
    // once must not have one of them read a half-written jar. The name carries
    // a random suffix and the open is `O_EXCL|O_NOFOLLOW`: a temp name this
    // process has not created itself cannot be a symlink someone planted in
    // the shared data directory to redirect the write somewhere else.
    write_atomically(&path, EMBEDDED_JAR).ok()?;
    write_policy(dir);
    Some(path)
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
/// `create_new` is `O_CREAT|O_EXCL`, which on POSIX refuses a symlink at the
/// name even if the kernel would follow it; `O_NOFOLLOW` states that intent at
/// the syscall rather than relying on the reader to know the rule.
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

/// Replace `path` atomically, through a fresh sibling that cannot be redirected.
fn write_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("blues");
    let mut last = None;
    for _ in 0..32 {
        let tmp = parent.join(format!(".{name}.{:016x}.tmp", random_suffix()));
        match create_new_file(&tmp) {
            Ok(mut f) => {
                let written = f.write_all(bytes);
                drop(f);
                if let Err(e) = written {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "no unused temp name beside the destination",
        )
    }))
}

/// The security policy the server requires, written beside the jar.
///
/// # Why the jar alone is not enough
///
/// `blues.Main.setupJavaRuntime` installs a `SecurityManager` and then asks for
/// `AllPermission`. Without a policy granting it, the very next line throws:
///
/// ```text
/// java.security.AccessControlException: access denied ("java.security.AllPermission")
///         at blues.Main.setupJavaRuntime(Main.java:178)
/// ```
///
/// Measured -- that is exactly what happened the first time this crate ran its
/// own jar. MakeMKV ships a `blues.policy` next to `blues.jar` for this, and
/// `-Djava.security.policy` is pointed at it by a name derived from the jar's.
///
/// The grant is what MakeMKV's own file grants, verbatim. This process exists to
/// run a disc's untrusted Java, and the sandbox that contains it is the jar's
/// `SManager` plus its class rewriting, NOT the JVM policy. Narrowing the policy
/// here would not add safety; it would break the sandbox that provides it.
fn write_policy(dir: &Path) {
    const POLICY: &str = concat!(
        "grant {\n",
        " permission java.security.AllPermission;\n",
        " permission java.lang.RuntimePermission \"blues\";\n",
        "};\n"
    );
    let path = dir.join("blues.policy");
    if std::fs::read_to_string(&path).is_ok_and(|t| t == POLICY) {
        return;
    }
    // Not `fs::write`: the final name may be a symlink planted in the shared
    // data directory, and a policy file is loaded by the JVM.
    let _ = write_atomically(&path, POLICY.as_bytes());
}

#[cfg(all(test, unix))]
mod temp_tests {
    use super::*;

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "ldb-jvm-temp-{tag}-{}-{}",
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
    fn a_planted_symlink_cannot_receive_the_temp_write() {
        use std::os::unix::fs::symlink;
        let dir = tree("symlink");
        let victim = dir.join("victim");
        let trap = dir.join("blues.jar.tmp");
        symlink(&victim, &trap).unwrap();

        let err = create_new_file(&trap).expect_err("an existing symlink name must not open");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(!victim.exists(), "nothing was written through the link");

        // The replacement path never reuses a predictable name at all.
        let dest = dir.join("blues.jar");
        write_atomically(&dest, b"jar").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"jar");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn normal_writes_land_atomically_and_leave_no_temp() {
        let dir = tree("atomic");
        let dest = dir.join("blues.jar");
        write_atomically(&dest, b"one").unwrap();
        write_atomically(&dest, b"two").unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"two");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "blues.jar")
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
