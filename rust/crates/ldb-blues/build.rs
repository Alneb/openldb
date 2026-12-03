//! Build `blues.jar` **from its own GPLv2 sources**, and embed it in the binary.
//!
//! # Why this exists
//!
//! `ldb-blues` is the host half of MakeMKV's BD-J emulation protocol; the other
//! half is `blues.jar`, which MakeMKV ships **with its 986 `.java` sources
//! inside it** under the GPLv2. Until now this crate located and ran MakeMKV's
//! shipped jar, which meant: no MakeMKV install, no BD-J.
//!
//! So the jar is compiled here, from those sources, and `include_bytes!`'d into
//! the binary. `openldb` then carries its own BD-J server and needs nothing but
//! a `java` at run time.
//!
//! # What "from source" means here, precisely
//!
//! Measured against the shipped jar (2,496 entries):
//!
//! ```text
//!   1,161  .class.gz   the sandbox inflates these at run time
//!   1,160  of them regenerate byte-for-byte-equivalent from the 986 sources
//!       1  does not: net/java/bd/tools/bdjo/package-info -- javadoc-only, inert
//!      37  .class      the `blues/*` bootstrap the JVM loads directly
//!     986  .java       the sources themselves
//! ```
//!
//! So every executable class in the output is compiled here. Nothing is copied
//! out of MakeMKV's jar except the sources it publishes for exactly this
//! purpose, and the sources are carried into the output too — a GPLv2 binary
//! that ships its own source is the point of the arrangement.
//!
//! # This build never fails the crate
//!
//! No JDK, or no jar to take sources from, is the normal state of a machine
//! that only wants to read a disc. Either one emits a `cargo:warning`, writes an
//! empty artefact, and sets `no_embedded_blues`; the runtime then falls back to
//! locating an installed jar exactly as it did before. A missing optional
//! feature must not make `cargo build` fail.

use std::io::Write;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=LDB_BLUES_JAR");
    println!("cargo:rerun-if-changed=java");
    println!("cargo:rustc-check-cfg=cfg(no_embedded_blues)");

    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let jar = out.join("blues.jar");

    // `no-embed-blues` OPTS OUT. Embedding is the default because it is what
    // makes the tool self-contained, and it is licence-clean: the jar runs as a
    // SEPARATE PROCESS reached over a socket, so carrying it is aggregation
    // rather than a combined work -- and its complete corresponding source,
    // patches included, travels inside it. See docs/LICENSING.md.
    if std::env::var_os("CARGO_FEATURE_NO_EMBED_BLUES").is_some() {
        let _ = std::fs::write(&jar, []);
        // Not a warning: this is the DEFAULT and correct state, and warning on
        // every build about the licence working as intended is noise.
        let _ = std::fs::write(
            out.join("blues.provenance"),
            "not embedded (the `no-embed-blues` feature is on)",
        );
        // The driver classes are OURS, and BD-J needs them whichever jar runs.
        // They are compiled even without the feature -- what the feature gates
        // is shipping MakeMKV's sources, not our own action provider.
        if let Err(e) = driver_only(&out) {
            println!("cargo:warning=BD-J driver not compiled: {e}");
        }
        return;
    }

    match build(&out, &jar) {
        // Deliberately SILENT on success. `cargo:warning=` is the only channel a
        // build script has, and using it for good news puts two warnings on
        // every build of the whole workspace -- which trains the reader to skip
        // the line that matters. The provenance is reported at run time instead,
        // by `JvmSetup::how`, where someone is actually asking.
        Ok(_) => {}
        Err(why) => {
            // An empty file, so `include_bytes!` still compiles and the runtime
            // has one obvious thing to test (`is_empty`) rather than a cfg that
            // has to be threaded through every call site.
            let _ = std::fs::write(&jar, []);
            println!("cargo:rustc-cfg=no_embedded_blues");
            println!("cargo:warning=blues.jar NOT embedded: {why}");
        }
    }
}

/// Compile only OUR action provider, for the default (GPLv3) build.
///
/// It still needs the platform classes to compile AGAINST, which come from an
/// installed blues.jar — the same one the runtime will load. Compiling against
/// it is not distributing it, so this is clean; a machine with no MakeMKV
/// simply gets no BD-J, which is what the feature is for.
fn driver_only(out: &Path) -> Result<(), String> {
    let javac = tool("javac")?;
    let source_jar = find_source_jar().ok_or("no blues.jar to compile against")?;
    let cp = out.join("cp");
    let classes = out.join("classes");
    let _ = std::fs::remove_dir_all(&classes);
    std::fs::create_dir_all(&classes).map_err(|e| e.to_string())?;
    if !cp.join("org").is_dir() {
        std::fs::create_dir_all(&cp).map_err(|e| e.to_string())?;
        let raw = std::fs::read(&source_jar).map_err(|e| e.to_string())?;
        for (name, body) in zip::entries(&raw)? {
            if let Some(rel) = name.strip_suffix(".gz") {
                if rel.ends_with(".class") {
                    write_file(&cp.join(rel), &gz::inflate(&body)?)?;
                }
            }
        }
    }
    let ours = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("java/ldb");
    let mut sources: Vec<PathBuf> = Vec::new();
    for e in std::fs::read_dir(&ours)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "java") {
            sources.push(p);
        }
    }
    let status = std::process::Command::new(&javac)
        .args(["-nowarn", "-proc:none", "--release", "8"])
        .arg("-cp")
        .arg(format!("{}:{}", source_jar.display(), cp.display()))
        .arg("-d")
        .arg(&classes)
        .args(&sources)
        .output()
        .map_err(|e| format!("javac: {e}"))?;
    if !status.status.success() {
        return Err(String::from_utf8_lossy(&status.stderr)
            .lines()
            .take(3)
            .collect());
    }
    export_driver(out, &classes)
}

fn build(out: &Path, jar_out: &Path) -> Result<usize, String> {
    let javac = tool("javac")?;
    let source_jar = find_source_jar()
        .ok_or("no blues.jar to take the GPLv2 sources from (set $LDB_BLUES_JAR)")?;

    let src = out.join("src");
    let cp = out.join("cp");
    let classes = out.join("classes");
    for d in [&src, &cp, &classes] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }

    // The jar's entries, read once: sources to compile, and the compressed
    // platform classes to compile AGAINST (javac cannot read `.class.gz`).
    let raw = std::fs::read(&source_jar).map_err(|e| e.to_string())?;
    let entries = zip::entries(&raw)?;
    let mut sources = Vec::new();
    let mut manifest: Option<Vec<u8>> = None;
    let mut patched = 0usize;
    for (name, body) in &entries {
        if let Some(rel) = name.strip_prefix("SOURCE/") {
            if rel.ends_with(".java") {
                let path = src.join(rel);
                let body = match patch(rel, body) {
                    Some(fixed) => {
                        patched += 1;
                        fixed
                    }
                    None => body.clone(),
                };
                write_file(&path, &body)?;
                sources.push(path);
            }
        } else if let Some(rel) = name.strip_suffix(".gz") {
            if rel.ends_with(".class") {
                write_file(&cp.join(rel), &gz::inflate(body)?)?;
            }
        } else if name == "META-INF/MANIFEST.MF" {
            manifest = Some(body.clone());
        }
    }
    if sources.is_empty() {
        return Err(format!("{} carries no .java sources", source_jar.display()));
    }
    if patched != PATCHES.len() {
        // Loud, not silent. A patch that stops applying means this jar's source
        // changed under us, and carrying on would build something that looks
        // right and fails on the disc the patch existed for.
        return Err(format!(
            "{} of {} source patches applied -- blues.jar's sources have changed",
            patched,
            PATCHES.len()
        ));
    }

    // Our own action provider compiles in the same pass, so it is checked
    // against the very classes it will run beside rather than against whatever
    // jar happened to be installed.
    let ours = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("java/ldb");
    if let Ok(dir) = std::fs::read_dir(&ours) {
        for e in dir.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "java") {
                sources.push(p);
            }
        }
    }

    let list = out.join("sources.txt");
    let mut fh = std::fs::File::create(&list).map_err(|e| e.to_string())?;
    for s in &sources {
        writeln!(fh, "{}", s.display()).map_err(|e| e.to_string())?;
    }
    drop(fh);

    // `--release 8`: the disc's own bytecode is BD-J, i.e. Java 1.4/5 era, and
    // the JVM this runs on is whatever the operator has. `-proc:none` because
    // an annotation processor on the classpath would run for no reason.
    let status = std::process::Command::new(&javac)
        .args(["-nowarn", "-proc:none", "--release", "8"])
        .arg("-cp")
        .arg(format!("{}:{}", source_jar.display(), cp.display()))
        .arg("-d")
        .arg(&classes)
        .arg(format!("@{}", list.display()))
        .output()
        .map_err(|e| format!("javac: {e}"))?;
    if !status.status.success() {
        let log = out.join("javac.log");
        let _ = std::fs::write(&log, &status.stderr);
        return Err(format!("javac failed; see {}", log.display()));
    }

    // -- assemble ----------------------------------------------------------
    //
    // The layout is the shipped jar's, because the loader in `blues/*` expects
    // it: the bootstrap package plain, everything else gzipped for the sandbox
    // to inflate. Getting this wrong produces a jar that starts and then cannot
    // find a single disc class.
    let mut z = zip::Writer::new();
    z.add(
        "META-INF/MANIFEST.MF",
        &manifest
            .unwrap_or_else(|| b"Manifest-Version: 1.0\nPermissions: all-permissions\n".to_vec()),
    );
    let mut plain = 0usize;
    let mut packed = 0usize;
    for (rel, body) in walk(&classes, &classes)? {
        // Our own action provider is NOT put in the jar. It is served to the
        // JVM over the protocol (command 7) so the SANDBOX loader supplies it,
        // and a copy in the jar would be found by the AppClassLoader first --
        // which then cannot resolve the `jail.*` types the provider references,
        // because those only exist through the sandbox loader. Measured, as
        // `NoClassDefFoundError: jail/java/awt/AWTEvent` from
        // `Container.findAction`. It is compiled above so the build checks it,
        // and the classes are handed to the caller through OUT_DIR instead.
        if rel.starts_with("ldb/") {
            continue;
        }
        // The bootstrap is the `blues` package ITSELF, not everything under it:
        // in the shipped jar `blues/libbluray/*` is `.class.gz` like any other
        // sandboxed class. A `starts_with("blues/")` rule put those in plain and
        // the loader could not find them where it looks.
        let top_level_blues = rel.starts_with("blues/") && rel[6..].find('/').is_none();
        if top_level_blues {
            z.add(&rel, &body);
            plain += 1;
        } else {
            z.add(&format!("{rel}.gz"), &gz::deflate(&body));
            packed += 1;
        }
    }
    // The sources travel with the binary, as they do in the jar this took them
    // from: this is GPLv2 code and shipping it without its source is the one
    // thing the licence does not allow.
    for (name, body) in &entries {
        // The COMPLETE CORRESPONDING SOURCE, and it must correspond.
        //
        // GPLv2 s3 requires the source for the binaries actually distributed.
        // This shipped the ORIGINAL entries while the classes beside them were
        // compiled from PATCHED sources (the UHD `0300` fix) -- unpatched
        // source next to patched binaries, which does not satisfy s3 and is a
        // licence violation rather than an untidiness. The patch is applied
        // here too, so the source in the jar is the source the jar was built
        // from.
        //
        // `SOURCE/LICENSE` is the GPLv2 text itself and travels with them.
        if name.starts_with("SOURCE/") && !name.ends_with('/') {
            let rel = name.trim_start_matches("SOURCE/");
            match patch(rel, body) {
                Some(fixed) => z.add(name, &fixed),
                None => z.add(name, body),
            }
        }
    }
    // Our own modifications, named. GPLv2 s2(a) wants changed files carrying
    // notices of what changed and when; the PATCHES table is that record, and
    // it travels in the jar rather than only in this repository.
    let mut notice = String::from(concat!(
        "openldb modifications to the sources in this jar\n",
        "================================================\n\n",
        "These sources are MakeMKV's, shipped inside blues.jar under the GPL.\n",
        "openldb compiles them and applies the patches below before doing so.\n",
        "Each patch is a single line; nothing else is altered.\n\n",
    ));
    for (file, needle, replacement) in PATCHES {
        notice.push_str(&format!("--- {file}\n-   {needle}\n+   {replacement}\n\n"));
    }
    z.add("SOURCE/OPENLDB-CHANGES.txt", notice.as_bytes());
    let bytes = z.finish();
    std::fs::write(jar_out, &bytes).map_err(|e| e.to_string())?;
    // -- our action provider, ON ITS OWN ------------------------------------
    //
    // `classes/` holds all 1197 compiled classes -- the whole BD-J platform as
    // well as our four. Handing THAT to `ClassDir` makes the host offer to
    // serve `blues/*` and `jail/*` over the wire, which is not what the sandbox
    // loader expects to receive and which broke the session on its first
    // request. What is served is only ever `ldb/*`, so only `ldb/*` is exported.
    export_driver(out, &classes)?;
    // Recorded for `--verbose` rather than warned about, same reasoning.
    let _ = std::fs::write(
        out.join("blues.provenance"),
        format!(
            "{plain} bootstrap + {packed} sandboxed classes, from {}",
            source_jar.display()
        ),
    );
    Ok(bytes.len())
}

/// Targeted fixes to the GPLv2 sources, applied before they are compiled.
///
/// # Why patching is the right shape here
///
/// These are upstream's sources, shipped for exactly this purpose, and they
/// carry real bugs against discs that did not exist when they were written. The
/// alternative to patching them is to ship a fork, which is a much larger claim
/// and a much larger thing to keep current.
///
/// Every entry is `(file, needle, replacement)`. The build FAILS when any needle
/// stops matching, so a jar update that rewrites a patched line is a loud
/// failure rather than a silent un-patching.
const PATCHES: &[(&str, &str, &str)] = &[
    // -- UHD MovieObject.bdmv is version 0300 -----------------------------
    //
    // `MovieObjectFile.readObject` accepts "0100" and "0200" and throws on
    // anything else. MEASURED on ALIEN, whose MovieObject.bdmv begins
    // `MOBJ0300`: the parse threw, `LB.readMovieObject` returned null, and
    // every HDMV title then died with
    //
    //     NullPointerException: MovieObjects.num_objects()
    //     because "this.movie_objects" is null
    //
    // -- a null-pointer three layers away from a version string. The 0300
    // container is structurally identical; only the number moved.
    (
        "net/java/bd/tools/movieobject/MovieObjectFile.java",
        r#"if ("0100".equals(version) || "0200".equals(version)) {"#,
        r#"if ("0100".equals(version) || "0200".equals(version) || "0300".equals(version)) {"#,
    ),
];

/// Apply any patch registered for `rel`. `None` when there is none.
fn patch(rel: &str, body: &[u8]) -> Option<Vec<u8>> {
    let (_, needle, replacement) = PATCHES.iter().find(|(f, _, _)| *f == rel)?;
    let text = std::str::from_utf8(body).ok()?;
    if !text.contains(needle) {
        return None;
    }
    Some(text.replacen(needle, replacement, 1).into_bytes())
}

/// Publish OUR compiled action provider, on its own.
///
/// `classes/` may hold the whole BD-J platform as well as our four classes.
/// Handing THAT to `ClassDir` makes the host offer to serve `blues/*` and
/// `jail/*` over the wire, which is not what the sandbox loader expects and
/// which broke the session on its first request. So only `ldb/*` is exported.
fn export_driver(out: &Path, classes: &Path) -> Result<(), String> {
    let driver = out.join("driver");
    let _ = std::fs::remove_dir_all(&driver);
    std::fs::create_dir_all(driver.join("ldb")).map_err(|e| e.to_string())?;
    let mut n = 0usize;
    for (rel, body) in walk(&classes.join("ldb"), classes)? {
        write_file(&driver.join(&rel), &body)?;
        n += 1;
    }
    if n == 0 {
        return Err("no ldb/*.class were compiled -- the action provider is missing".into());
    }
    // An env var rather than a fixed path, so a rebuild in a different target
    // directory cannot be served stale classes from an older one.
    println!(
        "cargo:rustc-env=LDB_BLUES_DRIVER_CLASSES={}",
        driver.display()
    );
    Ok(())
}

fn write_file(path: &Path, body: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, body).map_err(|e| e.to_string())
}

/// Every `.class` under `dir`, as (path relative to `root`, bytes).
fn walk(dir: &Path, root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "class") {
                let rel = p.strip_prefix(root).map_err(|e| e.to_string())?;
                let body = std::fs::read(&p).map_err(|e| e.to_string())?;
                out.push((rel.to_string_lossy().replace('\\', "/"), body));
            }
        }
    }
    // Sorted, so the embedded jar is byte-stable across machines and a rebuild
    // that changed nothing produces an identical binary.
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn tool(name: &str) -> Result<PathBuf, String> {
    // $JAVA_HOME first, then PATH: a machine with several JDKs usually means
    // the one on PATH is not the one intended.
    if let Ok(home) = std::env::var("JAVA_HOME") {
        let p = PathBuf::from(home).join("bin").join(name);
        if p.exists() {
            return Ok(p);
        }
    }
    let path = std::env::var("PATH").unwrap_or_default();
    for dir in path.split(':') {
        let p = Path::new(dir).join(name);
        if p.exists() {
            return Ok(p);
        }
    }
    Err(format!(
        "no {name} on $PATH or in $JAVA_HOME -- a JDK is needed to build the BD-J server"
    ))
}

/// A jar carrying the GPLv2 sources. `$LDB_BLUES_JAR` wins; otherwise the
/// places MakeMKV installs one, newest first.
fn find_source_jar() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("LDB_BLUES_JAR") {
        let p = PathBuf::from(p);
        return p.exists().then_some(p);
    }
    let mut found: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let flatpak = Path::new(&home).join(".local/share/flatpak/app/com.makemkv.MakeMKV/x86_64");
        // Two levels of unpredictable directory (branch, then commit hash), so
        // this walks rather than globs.
        if let Ok(branches) = std::fs::read_dir(&flatpak) {
            for b in branches.flatten() {
                if let Ok(commits) = std::fs::read_dir(b.path()) {
                    for c in commits.flatten() {
                        let p = c.path().join("files/share/MakeMKV/blues.jar");
                        if p.exists() {
                            found.push(p);
                        }
                    }
                }
            }
        }
    }
    for p in [
        "/usr/share/MakeMKV/blues.jar",
        "/opt/makemkv/share/MakeMKV/blues.jar",
    ] {
        let p = PathBuf::from(p);
        if p.exists() {
            found.push(p);
        }
    }
    found.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
    found.pop()
}

/// The two zip halves this build needs: reading entries, and writing a jar.
///
/// Hand-rolled rather than pulled in as a build-dependency, and STORED rather
/// than deflated: the payload is already-gzipped class files, so a second
/// compression pass would spend time to grow the file.
mod zip {
    /// Every entry of a zip, read through the **central directory**.
    ///
    /// Not by walking local headers: a member written with a streaming data
    /// descriptor carries zero sizes in its local header, and a reader that
    /// trusts them extracts nothing. The same lesson `ldb-keystore::fetch`
    /// learned on the catalogue archive.
    pub fn entries(archive: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
        let eocd = (0..archive.len().saturating_sub(21))
            .rev()
            .find(|&i| archive[i..i + 4] == [0x50, 0x4B, 0x05, 0x06])
            .ok_or("not a zip (no end-of-central-directory)")?;
        let count = u16le(archive, eocd + 10) as usize;
        let mut at = u32le(archive, eocd + 16) as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if at + 46 > archive.len() || archive[at..at + 4] != [0x50, 0x4B, 0x01, 0x02] {
                break;
            }
            let method = u16le(archive, at + 10);
            let csize = u32le(archive, at + 20) as usize;
            let usize_ = u32le(archive, at + 24) as usize;
            let nlen = u16le(archive, at + 28) as usize;
            let elen = u16le(archive, at + 30) as usize;
            let clen = u16le(archive, at + 32) as usize;
            let lho = u32le(archive, at + 42) as usize;
            let name = String::from_utf8_lossy(&archive[at + 46..at + 46 + nlen]).into_owned();
            at += 46 + nlen + elen + clen;
            if lho + 30 > archive.len() {
                continue;
            }
            let ln = u16le(archive, lho + 26) as usize;
            let le = u16le(archive, lho + 28) as usize;
            let start = lho + 30 + ln + le;
            let end = start + csize;
            if end > archive.len() {
                continue;
            }
            let body = match method {
                0 => archive[start..end].to_vec(),
                8 => super::gz::raw_inflate(&archive[start..end], usize_)?,
                m => return Err(format!("{name}: unsupported zip method {m}")),
            };
            out.push((name, body));
        }
        Ok(out)
    }

    /// A minimal STORED-only zip writer. Enough for a jar, which is a zip.
    pub struct Writer {
        body: Vec<u8>,
        dir: Vec<u8>,
        count: u16,
    }

    impl Writer {
        pub fn new() -> Self {
            Self {
                body: Vec::new(),
                dir: Vec::new(),
                count: 0,
            }
        }

        pub fn add(&mut self, name: &str, data: &[u8]) {
            let crc = crc32(data);
            let offset = self.body.len() as u32;
            let n = name.as_bytes();
            // local file header
            self.body.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
            self.body.extend_from_slice(&20u16.to_le_bytes()); // version needed
            self.body.extend_from_slice(&0u16.to_le_bytes()); // flags
            self.body.extend_from_slice(&0u16.to_le_bytes()); // STORED
                                                              // A fixed timestamp, not "now": the artefact must be reproducible,
                                                              // and a jar whose bytes change every build defeats caching and
                                                              // makes two identical builds look different.
            self.body.extend_from_slice(&0u16.to_le_bytes()); // time
            self.body.extend_from_slice(&0x21u16.to_le_bytes()); // date: 1980-01-01
            self.body.extend_from_slice(&crc.to_le_bytes());
            self.body
                .extend_from_slice(&(data.len() as u32).to_le_bytes());
            self.body
                .extend_from_slice(&(data.len() as u32).to_le_bytes());
            self.body.extend_from_slice(&(n.len() as u16).to_le_bytes());
            self.body.extend_from_slice(&0u16.to_le_bytes()); // extra
            self.body.extend_from_slice(n);
            self.body.extend_from_slice(data);
            // central directory entry
            self.dir.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
            self.dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
            self.dir.extend_from_slice(&20u16.to_le_bytes());
            self.dir.extend_from_slice(&0u16.to_le_bytes());
            self.dir.extend_from_slice(&0u16.to_le_bytes());
            self.dir.extend_from_slice(&0u16.to_le_bytes());
            self.dir.extend_from_slice(&0x21u16.to_le_bytes());
            self.dir.extend_from_slice(&crc.to_le_bytes());
            self.dir
                .extend_from_slice(&(data.len() as u32).to_le_bytes());
            self.dir
                .extend_from_slice(&(data.len() as u32).to_le_bytes());
            self.dir.extend_from_slice(&(n.len() as u16).to_le_bytes());
            self.dir.extend_from_slice(&0u16.to_le_bytes()); // extra
            self.dir.extend_from_slice(&0u16.to_le_bytes()); // comment
            self.dir.extend_from_slice(&0u16.to_le_bytes()); // disk
            self.dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            self.dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            self.dir.extend_from_slice(&offset.to_le_bytes());
            self.dir.extend_from_slice(n);
            self.count += 1;
        }

        pub fn finish(mut self) -> Vec<u8> {
            let dir_at = self.body.len() as u32;
            let dir_len = self.dir.len() as u32;
            self.body.extend_from_slice(&self.dir);
            self.body.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
            self.body.extend_from_slice(&0u16.to_le_bytes());
            self.body.extend_from_slice(&0u16.to_le_bytes());
            self.body.extend_from_slice(&self.count.to_le_bytes());
            self.body.extend_from_slice(&self.count.to_le_bytes());
            self.body.extend_from_slice(&dir_len.to_le_bytes());
            self.body.extend_from_slice(&dir_at.to_le_bytes());
            self.body.extend_from_slice(&0u16.to_le_bytes());
            self.body
        }
    }

    fn u16le(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }
    fn u32le(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    /// CRC-32 (IEEE), table built on first use.
    pub fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (i, e) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
        }
        crc ^ 0xFFFF_FFFF
    }
}

/// gzip in and out, via `flate2` (already a workspace dependency).
mod gz {
    use std::io::{Read, Write};

    pub fn inflate(data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut out)
            .map_err(|e| format!("gunzip: {e}"))?;
        Ok(out)
    }

    /// gzip in the EXACT shape `blues.ClientClassLoader.readCompressedClassData`
    /// demands.
    ///
    /// # Why not just `GzEncoder`
    ///
    /// That reader does not parse a gzip header — it compares the first sixteen
    /// bytes against literals and returns `null` on the first mismatch:
    ///
    /// ```java
    /// if (is.read()!=0x1f) return null;   // magic
    /// if (is.read()!=0x8b) return null;
    /// if (is.read()!=0x08) return null;   // deflate
    /// if (is.read()!=0x06) return null;   // FLG = FEXTRA|FHCRC   <-- not 0x00
    /// ...
    /// if (is.read()!=0xc7) return null;   // the extra field's subfield id
    /// ```
    ///
    /// A stock `GzEncoder` writes `FLG = 0x00`, so every class silently failed
    /// this check, the loader fell through to asking the host over the wire, and
    /// the run died as `ClassNotFoundException: jail.java.awt.AWTEvent` — a
    /// failure that reads like a missing class when the class was present and
    /// merely wrapped in the wrong envelope.
    ///
    /// The layout, taken from a real entry and verified byte for byte:
    ///
    /// ```text
    ///   1f 8b 08 06        magic, deflate, FEXTRA|FHCRC
    ///   00 00 00 00        mtime 0   -- fixed, so the build is reproducible
    ///   00 05              XFL 0, OS 5
    ///   08 00              XLEN = 8
    ///   c7 24 04 00        subfield id 0x24c7, length 4
    ///   <u32 LE>           the subfield: the COMPRESSED size
    ///   <u16 LE>           FHCRC: low 16 bits of CRC32 over the 20 bytes above
    ///   <deflate>          raw, no zlib wrapper
    ///   <u32 LE> <u32 LE>  CRC32 and size of the uncompressed data (standard)
    /// ```
    ///
    /// The result is still a VALID gzip stream — `FEXTRA` and `FHCRC` are in the
    /// spec — so `gunzip` and `GzDecoder` read it too. It is only the header
    /// that had to be spelled this particular way.
    pub fn deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).expect("write to a Vec cannot fail");
        let body = e.finish().expect("finish to a Vec cannot fail");

        let mut head: Vec<u8> = vec![
            0x1f, 0x8b, 0x08, 0x06, // magic, deflate, FEXTRA|FHCRC
            0x00, 0x00, 0x00, 0x00, // mtime
            0x00, 0x05, // XFL, OS
            0x08, 0x00, // XLEN
            0xc7, 0x24, 0x04, 0x00, // subfield id + length
        ];
        head.extend_from_slice(&(body.len() as u32).to_le_bytes());
        let hcrc = (super::zip::crc32(&head) & 0xFFFF) as u16;

        let mut out = head;
        out.extend_from_slice(&hcrc.to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&super::zip::crc32(data).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out
    }

    /// Raw deflate, for a zip member stored with method 8.
    pub fn raw_inflate(data: &[u8], hint: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(hint);
        flate2::read::DeflateDecoder::new(data)
            .read_to_end(&mut out)
            .map_err(|e| format!("inflate: {e}"))?;
        Ok(out)
    }
}
