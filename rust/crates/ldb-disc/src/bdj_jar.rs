//! **Harvesting playlist ids from a BD-J disc's JAR bytecode.**
//!
//! A BD-J title names no playlist in the filesystem: its Java decides at run
//! time. This project's other instrument for that — [`crate::titles::SegmentMap`]
//! built from a live `ldb-blues` run — records what the code *selects*, and a
//! run of ALIEN selects two playlists where MakeMKV lists 143. Session-042
//! measured why: `blues` gates only `selectPlaylistN`/`selectTitleN`, and a run
//! of the menu touches exactly the playlists it selects. **A run cannot be the
//! source of MakeMKV's map.**
//!
//! So MakeMKV reads the JARs without running them, and this module does the
//! same, but by **walking the class files** rather than scanning their bytes:
//! the constant pool, each method's `Code` attribute, and every instruction at
//! its real boundary. A playlist id is a `bipush`/`sipush`/`iconst_*`/`ldc`
//! operand, a `static final` field constant, a locator string
//! (`bd://PLAYLIST:00702`) or playlist file name (`00702.mpls`), or — the
//! strongest evidence — the constant argument of a BD-J playlist call such as
//! `org/bluray/net/BDPS.selectPlaylist(int)`.
//!
//! Every id is reported with its provenance ([`PlaylistRef`]): the declaring
//! class and, for code, the method. [`playlist_ids`] keeps the old
//! intersection-with-the-disc filter, because a bare integer is not a playlist
//! id until a playlist by that number exists.
//!
//! # Measured on ALIEN, against the old blind scan
//!
//! The ALIEN classes hold 65 585 UTF-8 constants and 780 classes; the walk finds
//! **121 candidate ids** on disc, of which **115 are MakeMKV titles** and 6 are
//! not. A seeded random map of the same size (121 of the disc's 167 playlists)
//! intersects MakeMKV's 143 in 103.6 ± 2.0 and carries 17.4 spurious ids across
//! 1000 draws, so as an id classifier the walk is far better than chance: +11.4
//! true ids and 11.4 fewer false ones. `segment_map_from_jars` pins that null.
//!
//! The old byte scan found 122 ids, 116 matching, only because it also read
//! operand and constant-pool bytes as if they were opcodes: its extra `00706`
//! lives inside `ws.class`'s constant pool (offset 12023), not in any
//! instruction. It is not evidence, and this walk does not invent it.
//!
//! The walk still cannot reach MakeMKV's whole map. The 28 ids it misses —
//! most of `00702`–`00743`, plus `00870`, `00872`–`00874` and `00876` — are
//! **not present anywhere in the class files** — not as immediates, pool integers, locator strings, switch
//! keys, or fields. The disc's own playlist catalogue is the exploded
//! `BDMV/JAR/04001/bluray_project.bin` (167 ids, matching the 167 `.mpls`
//! files), which `th.loadProject` reads and `tb.unBinarizeThis` turns into the
//! `PlayList[]` the menu walks. The committed skeleton deliberately carries
//! only `*.jar` (see `data/disc/discs/README.md`), so that catalogue is not a
//! bytecode source and the class-only ceiling on ALIEN is what the walk reaches.
//!
//! Whether those ids become *titles* is `crate::titles::select`'s decision, not
//! this module's: the aggregation measured this set at 114 titles against the
//! blind scan's 115, the difference being exactly the invented `00706`. The
//! claim this module owns is the id-level one above.
//!
//! # Fallback only
//!
//! HDMV navigation (`crate::mobj`) is the exact offline source and it must be
//! preferred: [`crate::titles::SegmentMap::from_sources`] consults this harvest
//! only when the disc's `MovieObject.bdmv` names no playlist at all. The
//! intersection with real playlists bounds the damage further: an id that
//! matches no `.mpls` cannot promote anything.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

/// One piece of bytecode evidence for a playlist id.
///
/// `class` is the class that carries it (`a/b/C`) and `method` the method whose
/// code contains it, when there is one. The variant says *why* the integer is
/// believed to be a playlist reference; the variants are ordered strongest
/// first so a `Vec<PlaylistRef>` sorts the strongest evidence for an id first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlaylistRef {
    /// The id (`nnnnn` of `nnnnn.mpls`).
    pub id: u16,
    /// The class the evidence lives in, as an internal name (`pkg/Name`).
    pub class: String,
    /// The method whose code carries the evidence, if it is in code.
    pub method: Option<String>,
    /// What kind of evidence this is.
    pub evidence: Evidence,
}

/// Why a [`PlaylistRef`] names its id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Evidence {
    /// The id was the constant argument of a BD-J playlist call. Carries the
    /// callee as `class.method`.
    CallArgument(String),
    /// A string constant spelling a playlist (`bd://PLAYLIST:00702`,
    /// `00702`, or `00702.mpls`).
    String,
    /// A `bipush`/`sipush`/`iconst_*`/`ldc` immediate in a method body.
    Immediate,
    /// A `static final` field's `ConstantValue`. Carries the field name.
    Field(String),
}

/// Every playlist id (`nnnnn` of `nnnnn.mpls`) that the class bytecode under
/// `jar_dir` references, intersected with `on_disc`.
///
/// `on_disc` is the set of playlist numbers the disc actually carries; the
/// intersection is what keeps a scattered integer constant from being reported
/// as a playlist. Reads both `*.jar` archives and exploded JAR directories,
/// since a dumped tree can hold either.
pub fn playlist_ids(jar_dir: &Path, on_disc: &BTreeSet<u16>) -> BTreeSet<u16> {
    let mut ids = BTreeSet::new();
    harvest(jar_dir, on_disc, &mut |id, _, _, _| {
        ids.insert(id);
    });
    ids
}

/// The ids under `jar_dir` with the bytecode evidence for each, strongest
/// first, deduplicated by (id, class, method, evidence) and intersection-filtered
/// by `on_disc`.
///
/// This is the inspectable form of [`playlist_ids`]: it answers "which class,
/// which method, which instruction" rather than only "which numbers". A class
/// can contribute the same id through several sites, and several classes can
/// contribute it; each distinct provenance is kept.
pub fn playlist_refs(jar_dir: &Path, on_disc: &BTreeSet<u16>) -> Vec<PlaylistRef> {
    let mut refs = BTreeSet::new();
    harvest(jar_dir, on_disc, &mut |id, class, method, evidence| {
        refs.insert(PlaylistRef {
            id,
            class: class.to_string(),
            method: method.map(str::to_string),
            evidence,
        });
    });
    refs.into_iter().collect()
}

/// The playlist numbers a directory of `.mpls` carries — the `on_disc` argument
/// to [`playlist_ids`]. A file whose stem is not a number is skipped rather than
/// guessed at.
pub fn playlist_numbers(playlist_dir: &Path) -> BTreeSet<u16> {
    let mut out = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(playlist_dir) else {
        return out;
    };
    for e in entries.flatten() {
        let p = e.path();
        if !p
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("mpls"))
        {
            continue;
        }
        if let Some(n) = p
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse().ok())
        {
            out.insert(n);
        }
    }
    out
}

/// The candidate ids as `SegmentMap`-ready `nnnnn.mpls` file names.
pub fn playlist_names(jar_dir: &Path, on_disc: &BTreeSet<u16>) -> BTreeSet<String> {
    playlist_ids(jar_dir, on_disc)
        .iter()
        .map(|n| format!("{n:05}.mpls"))
        .collect()
}

/// Walk every class under `dir`, calling `emit` for each id that `on_disc`
/// carries. `emit` receives (id, class, method, evidence); keeping the sink a
/// closure lets [`playlist_ids`] skip provenance allocation entirely.
fn harvest(
    dir: &Path,
    on_disc: &BTreeSet<u16>,
    emit: &mut dyn FnMut(u16, &str, Option<&str>, Evidence),
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            harvest(&p, on_disc, emit);
        } else if p
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("class"))
        {
            if let Ok(bytes) = std::fs::read(&p) {
                walk_class(&bytes, on_disc, emit);
            }
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("jar")) {
            if let Ok(bytes) = std::fs::read(&p) {
                for class in zip_classes(&bytes) {
                    walk_class(&class, on_disc, emit);
                }
            }
        }
    }
}

// --- class file -----------------------------------------------------------------

/// Parsed constant-pool entry. Slices point into the class bytes; nothing is
/// copied until an id is actually emitted.
#[derive(Clone, Copy)]
enum Const<'a> {
    Empty,
    Utf8(&'a [u8]),
    Int(i32),
    Long(i64),
    Class(u16),
    Str(u16),
    Ref { class: u16, name_type: u16 },
    NameType { name: u16, desc: u16 },
    Other,
}

/// A bounds-checked big-endian cursor over class bytes.
struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }

    fn u1(&mut self) -> Option<u8> {
        let v = *self.b.get(self.p)?;
        self.p += 1;
        Some(v)
    }

    fn u2(&mut self) -> Option<u16> {
        let s: [u8; 2] = self.bytes(2)?.try_into().ok()?;
        Some(u16::from_be_bytes(s))
    }

    fn u4(&mut self) -> Option<u32> {
        let s: [u8; 4] = self.bytes(4)?.try_into().ok()?;
        Some(u32::from_be_bytes(s))
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.b.get(self.p..end)?;
        self.p = end;
        Some(s)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        self.bytes(n).map(|_| ())
    }
}

/// A `CONSTANT_Utf8` as text, when it is valid UTF-8 (class, method and field
/// names always are; only string payloads can be modified UTF-8).
fn utf8<'a>(cp: &[Const<'a>], i: u16) -> Option<&'a str> {
    match cp.get(i as usize) {
        Some(Const::Utf8(b)) => std::str::from_utf8(b).ok(),
        _ => None,
    }
}

fn class_name<'a>(cp: &[Const<'a>], i: u16) -> Option<&'a str> {
    match cp.get(i as usize) {
        Some(Const::Class(name)) => utf8(cp, *name),
        _ => None,
    }
}

fn int_constant(cp: &[Const<'_>], i: u16) -> Option<i64> {
    match cp.get(i as usize) {
        Some(Const::Int(v)) => Some(*v as i64),
        Some(Const::Long(v)) => Some(*v),
        _ => None,
    }
}

fn string_constant<'a>(cp: &[Const<'a>], i: u16) -> Option<&'a [u8]> {
    match cp.get(i as usize) {
        Some(Const::Str(u)) => match cp.get(*u as usize) {
            Some(Const::Utf8(b)) => Some(b),
            _ => None,
        },
        _ => None,
    }
}

fn method_ref<'a>(cp: &[Const<'a>], i: u16) -> Option<(&'a str, &'a str, &'a str)> {
    let (class, nt) = match cp.get(i as usize) {
        Some(Const::Ref { class, name_type }) => (*class, *name_type),
        _ => return None,
    };
    let (name, desc) = match cp.get(nt as usize) {
        Some(Const::NameType { name, desc }) => (utf8(cp, *name)?, utf8(cp, *desc)?),
        _ => return None,
    };
    Some((class_name(cp, class)?, name, desc))
}

/// Parse a playlist id out of a string constant.
///
/// Only the two forms that actually name a playlist count: a locator
/// (`bd://PLAYLIST:00702`, optionally `.mpls`) and a file name (`00702.mpls`).
/// A bare number is deliberately **not** accepted — `sp` (a charset table)
/// carries `"850"` and `aca` (a glyph table) carries `"710"`, and both are
/// playlists on ALIEN by coincidence, which is exactly the false positive a
/// bytecode walk is supposed to stop making.
fn playlist_from_text(bytes: &[u8]) -> Option<u16> {
    let s = std::str::from_utf8(bytes).ok()?.trim();
    if let Some(rest) = s.strip_prefix("bd://PLAYLIST:") {
        return digits(rest.strip_suffix(".mpls").unwrap_or(rest));
    }
    digits(s.strip_suffix(".mpls")?)
}

fn digits(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// One class file: parse the pool and the members, emitting evidence.
fn walk_class(
    bytes: &[u8],
    on_disc: &BTreeSet<u16>,
    emit: &mut dyn FnMut(u16, &str, Option<&str>, Evidence),
) {
    if bytes.get(0..4) != Some(b"\xca\xfe\xba\xbe") {
        return;
    }
    let mut c = Cur::new(bytes);
    if c.skip(8).is_none() {
        return; // magic + minor + major
    }
    let Some(count) = c.u2() else { return };
    let count = count as usize;
    if count == 0 {
        return;
    }
    let mut cp: Vec<Const> = Vec::with_capacity(count);
    cp.push(Const::Empty);
    let mut i = 1usize;
    while i < count {
        let Some(tag) = c.u1() else { return };
        let entry = match tag {
            1 => match c.u2() {
                Some(n) => match c.bytes(n as usize) {
                    Some(b) => Const::Utf8(b),
                    None => return,
                },
                None => return,
            },
            3 => match c.bytes(4) {
                Some(b) => Const::Int(i32::from_be_bytes(be_array(b))),
                None => return,
            },
            4 => {
                if c.skip(4).is_none() {
                    return;
                }
                Const::Other
            }
            5 => match c.bytes(8) {
                Some(b) => Const::Long(i64::from_be_bytes(be_array(b))),
                None => return,
            },
            6 => {
                if c.skip(8).is_none() {
                    return;
                }
                Const::Other
            }
            7 => match c.u2() {
                Some(v) => Const::Class(v),
                None => return,
            },
            8 => match c.u2() {
                Some(v) => Const::Str(v),
                None => return,
            },
            9 | 10 | 11 => match (c.u2(), c.u2()) {
                (Some(class), Some(name_type)) => Const::Ref { class, name_type },
                _ => return,
            },
            12 => match (c.u2(), c.u2()) {
                (Some(name), Some(desc)) => Const::NameType { name, desc },
                _ => return,
            },
            15 => {
                if c.skip(3).is_none() {
                    return;
                }
                Const::Other
            }
            16 | 19 | 20 => {
                if c.skip(2).is_none() {
                    return;
                }
                Const::Other
            }
            17 | 18 => {
                if c.skip(4).is_none() {
                    return;
                }
                Const::Other
            }
            _ => return,
        };
        let wide = matches!(tag, 5 | 6);
        cp.push(entry);
        if wide {
            cp.push(Const::Empty);
            i += 2;
        } else {
            i += 1;
        }
    }

    let Some(_access) = c.u2() else { return };
    let Some(this_class) = c.u2() else { return };
    if c.u2().is_none() {
        return; // super_class
    }
    let Some(nif) = c.u2() else { return };
    if c.skip(nif as usize * 2).is_none() {
        return;
    }
    let Some(this) = class_name(&cp, this_class) else {
        return;
    };

    // A string that spells a playlist is evidence wherever it sits in the pool.
    for i in 1..cp.len() {
        if let Some(id) = string_constant(&cp, i as u16).and_then(playlist_from_text) {
            emit_if_on_disc(id as i64, on_disc, emit, this, None, Evidence::String);
        }
    }

    let Some(nfields) = c.u2() else { return };
    for _ in 0..nfields {
        let (Some(_acc), Some(name), Some(_desc)) = (c.u2(), c.u2(), c.u2()) else {
            return;
        };
        let Some(nattr) = c.u2() else { return };
        for _ in 0..nattr {
            let (Some(an), Some(len)) = (c.u2(), c.u4()) else {
                return;
            };
            let Some(body) = c.bytes(len as usize) else {
                return;
            };
            if utf8(&cp, an) == Some("ConstantValue") {
                if let (Some(v), Some(fname)) = (
                    body.get(0..2)
                        .map(|b| u16::from_be_bytes([b[0], b[1]]))
                        .and_then(|idx| int_constant(&cp, idx)),
                    utf8(&cp, name),
                ) {
                    emit_if_on_disc(
                        v,
                        on_disc,
                        emit,
                        this,
                        None,
                        Evidence::Field(fname.to_string()),
                    );
                }
            }
        }
    }

    let Some(nmethods) = c.u2() else { return };
    for _ in 0..nmethods {
        let (Some(_acc), Some(name), Some(_desc)) = (c.u2(), c.u2(), c.u2()) else {
            return;
        };
        let Some(nattr) = c.u2() else { return };
        for _ in 0..nattr {
            let (Some(an), Some(len)) = (c.u2(), c.u4()) else {
                return;
            };
            let Some(body) = c.bytes(len as usize) else {
                return;
            };
            if utf8(&cp, an) == Some("Code") {
                if let Some(mname) = utf8(&cp, name) {
                    walk_code(body, &cp, this, mname, on_disc, emit);
                }
            }
        }
    }
}

/// `[u8; N]` from a slice the caller has already length-checked.
fn be_array<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(b);
    out
}

fn emit_if_on_disc(
    id: i64,
    on_disc: &BTreeSet<u16>,
    emit: &mut dyn FnMut(u16, &str, Option<&str>, Evidence),
    class: &str,
    method: Option<&str>,
    evidence: Evidence,
) {
    let Ok(id) = u16::try_from(id) else { return };
    if on_disc.contains(&id) {
        emit(id, class, method, evidence);
    }
}

// --- method code ----------------------------------------------------------------

/// A decoded instruction, only as much as the walk needs.
struct Insn {
    off: usize,
    op: u8,
    len: usize,
}

/// Length of the instruction at `at`, or `None` for an invalid opcode or a
/// truncated operand. `tableswitch`/`lookupswitch`/`wide` are the variable ones.
fn insn_len(code: &[u8], at: usize) -> Option<usize> {
    let op = *code.get(at)?;
    match op {
        0xaa => {
            let pad = (4 - (at + 1) % 4) % 4;
            let p = at + 1 + pad;
            let lo = i32::from_be_bytes(code.get(p + 4..p + 8)?.try_into().ok()?);
            let hi = i32::from_be_bytes(code.get(p + 8..p + 12)?.try_into().ok()?);
            let n = (hi as i64 - lo as i64 + 1).clamp(0, 65_536) as usize;
            1usize.checked_add(pad + 12 + 4 * n)
        }
        0xab => {
            let pad = (4 - (at + 1) % 4) % 4;
            let p = at + 1 + pad;
            let n = i32::from_be_bytes(code.get(p + 4..p + 8)?.try_into().ok()?);
            let n = n.clamp(0, 65_536) as usize;
            1usize.checked_add(pad + 8 + 8 * n)
        }
        0xc4 => {
            let op2 = *code.get(at + 1)?;
            Some(if op2 == 0x84 { 6 } else { 4 })
        }
        _ => fixed_len(op),
    }
}

/// Fixed instruction lengths (JVM spec §6.5); `None` for opcodes that do not
/// exist or are variable and handled above.
fn fixed_len(op: u8) -> Option<usize> {
    Some(match op {
        0x00..=0x0f => 1,
        0x10 => 2,
        0x11 => 3,
        0x12 => 2,
        0x13 | 0x14 => 3,
        0x15..=0x19 => 2,
        0x1a..=0x35 => 1,
        0x36..=0x3a => 2,
        0x3b..=0x83 => 1,
        0x84 => 3,
        0x85..=0x98 => 1,
        0x99..=0xa8 => 3,
        0xa9 => 2,
        0xac..=0xb1 => 1,
        0xb2..=0xb8 => 3,
        0xb9 | 0xba => 5,
        0xbb => 3,
        0xbc => 2,
        0xbd => 3,
        0xbe | 0xbf => 1,
        0xc0 | 0xc1 => 3,
        0xc2 | 0xc3 => 1,
        0xc5 => 4,
        0xc6 | 0xc7 => 3,
        0xc8 | 0xc9 => 5,
        _ => return None,
    })
}

fn i16_at(b: &[u8]) -> Option<i16> {
    Some(i16::from_be_bytes(b.get(0..2)?.try_into().ok()?))
}

fn i32_at(b: &[u8]) -> Option<i32> {
    Some(i32::from_be_bytes(b.get(0..4)?.try_into().ok()?))
}

/// Walk one method's code, emitting every constant that can be a playlist id and
/// the constant arguments of playlist calls.
///
/// The stack model tracks one *value* per JVM value (a `long` is one entry, not
/// two) and only remembers values that were pushed by an instruction whose value
/// is statically known. It is deliberately not a verifier: a wrong value in a
/// slot only suppresses an evidence entry, never invents one. The stack is
/// cleared at every branch target, so a block never inherits a guess.
fn walk_code(
    attr: &[u8],
    cp: &[Const<'_>],
    class: &str,
    method: &str,
    on_disc: &BTreeSet<u16>,
    emit: &mut dyn FnMut(u16, &str, Option<&str>, Evidence),
) {
    let mut c = Cur::new(attr);
    let (Some(_max_stack), Some(_max_locals), Some(len)) = (c.u2(), c.u2(), c.u4()) else {
        return;
    };
    let Some(code) = c.bytes(len as usize) else {
        return;
    };

    let mut insns = Vec::new();
    let mut targets = BTreeSet::new();
    let mut at = 0usize;
    while at < code.len() {
        let op = code[at];
        let Some(len) = insn_len(code, at) else { break };
        if len == 0 || at.checked_add(len).is_none_or(|e| e > code.len()) {
            break;
        }
        match op {
            0x99..=0xa8 | 0xc6 | 0xc7 => {
                if let Some(d) = i16_at(&code[at + 1..at + len]) {
                    add_target(&mut targets, at, d as i32, code.len());
                }
            }
            0xc8 | 0xc9 => {
                if let Some(d) = i32_at(&code[at + 1..at + len]) {
                    add_target(&mut targets, at, d, code.len());
                }
            }
            0xaa => {
                let pad = (4 - (at + 1) % 4) % 4;
                let p = at + 1 + pad;
                if let Some(d) = i32_at(code.get(p..p + 4).unwrap_or_default()) {
                    add_target(&mut targets, at, d, code.len());
                }
                if let (Some(lo), Some(hi)) = (
                    i32_at(code.get(p + 4..p + 8).unwrap_or_default()),
                    i32_at(code.get(p + 8..p + 12).unwrap_or_default()),
                ) {
                    // The payload puts `hi - lo + 1` jump offsets after `hi`;
                    // the keys themselves are `lo..=hi`, not targets.
                    for k in 0..=(hi.saturating_sub(lo)) {
                        let q = p + 12 + 4 * k as usize;
                        if let Some(d) = i32_at(code.get(q..q + 4).unwrap_or_default()) {
                            add_target(&mut targets, at, d, code.len());
                        }
                    }
                }
            }
            0xab => {
                let pad = (4 - (at + 1) % 4) % 4;
                let p = at + 1 + pad;
                if let Some(d) = i32_at(code.get(p..p + 4).unwrap_or_default()) {
                    add_target(&mut targets, at, d, code.len());
                }
                if let Some(n) = i32_at(code.get(p + 4..p + 8).unwrap_or_default()) {
                    // Each pair is (match, offset); the offset is the target.
                    for k in 0..n.clamp(0, 4096) {
                        let q = p + 8 + 8 * k as usize + 4;
                        if let Some(d) = i32_at(code.get(q..q + 4).unwrap_or_default()) {
                            add_target(&mut targets, at, d, code.len());
                        }
                    }
                }
            }
            _ => {}
        }
        insns.push(Insn { off: at, op, len });
        at += len;
    }

    let mut stack: Vec<Option<i64>> = Vec::new();
    for ins in &insns {
        if targets.contains(&ins.off) {
            stack.clear();
        }
        let operands = &code[ins.off + 1..ins.off + ins.len];
        match ins.op {
            // One-slot constants.
            0x01 => stack.push(None),
            0x02..=0x08 => {
                let v = ins.op as i64 - 3;
                emit_if_on_disc(v, on_disc, emit, class, Some(method), Evidence::Immediate);
                stack.push(Some(v));
            }
            0x09..=0x0f => stack.push(None),
            0x10 => {
                let v = operands[0] as i8 as i64;
                emit_if_on_disc(v, on_disc, emit, class, Some(method), Evidence::Immediate);
                stack.push(Some(v));
            }
            0x11 => {
                let v = i16::from_be_bytes([operands[0], operands[1]]) as i64;
                emit_if_on_disc(v, on_disc, emit, class, Some(method), Evidence::Immediate);
                stack.push(Some(v));
            }
            0x12 | 0x13 | 0x14 => {
                let idx = match ins.op {
                    0x12 => operands[0] as u16,
                    _ => u16::from_be_bytes([operands[0], operands[1]]),
                };
                if let Some(v) = int_constant(cp, idx) {
                    emit_if_on_disc(v, on_disc, emit, class, Some(method), Evidence::Immediate);
                    stack.push(Some(v));
                } else if let Some(id) = string_constant(cp, idx).and_then(playlist_from_text) {
                    emit_if_on_disc(
                        id as i64,
                        on_disc,
                        emit,
                        class,
                        Some(method),
                        Evidence::String,
                    );
                    stack.push(None);
                } else {
                    stack.push(None);
                }
            }
            // Loads and stores.
            0x2e..=0x35 => {
                pop(&mut stack, 2);
                stack.push(None);
            }
            0x15..=0x19 | 0x1a..=0x2d => stack.push(None),
            0x36..=0x3a | 0x3b..=0x4e => pop(&mut stack, 1),
            0x4f..=0x56 => pop(&mut stack, 3),
            0x57 => pop(&mut stack, 1),
            0x58 => pop(&mut stack, 2),
            0x59 => {
                let top = stack.last().copied().unwrap_or(None);
                stack.push(top);
            }
            0x5a | 0x5b | 0x5c | 0x5d | 0x5e | 0x5f => {
                // dup_x*/swap: keep the shape plausible without pretending to
                // model slot widths; no evidence depends on these.
                stack.push(None);
                pop(&mut stack, 1);
            }
            // Arithmetic, shifts, conversions and comparisons.
            0x60..=0x73 | 0x78..=0x83 | 0x94..=0x98 => {
                pop(&mut stack, 2);
                stack.push(None);
            }
            0x74..=0x77 | 0x85..=0x93 => {
                pop(&mut stack, 1);
                stack.push(None);
            }
            0x84 => {} // iinc: local only
            // Branches.
            0x99..=0x9e | 0xc6 | 0xc7 => pop(&mut stack, 1),
            0x9f..=0xa6 => pop(&mut stack, 2),
            0xa7 => {}
            0xa8 => stack.push(None),
            0xa9 => {}
            0xaa | 0xab => pop(&mut stack, 1),
            // Returns: no successor, so the stack is empty afterwards.
            0xac..=0xb0 => {
                pop(&mut stack, 1);
                stack.clear();
            }
            0xb1 => stack.clear(),
            // Fields.
            0xb2 => stack.push(None),
            0xb3 => pop(&mut stack, 1),
            0xb4 => {
                pop(&mut stack, 1);
                stack.push(None);
            }
            0xb5 => pop(&mut stack, 2),
            // Invocations — the only place a call argument is known.
            0xb6..=0xb9 => {
                let idx = u16::from_be_bytes([operands[0], operands[1]]);
                let Some((callee, name, desc)) = method_ref(cp, idx) else {
                    stack.clear();
                    continue;
                };
                let Some((args, returns)) = descriptor_shape(desc) else {
                    stack.clear();
                    continue;
                };
                let receiver = usize::from(ins.op != 0xb8);
                if is_playlist_call(name, desc) {
                    if let Some(base) = stack.len().checked_sub(args + receiver) {
                        if let Some(Some(v)) = stack.get(base).copied() {
                            emit_if_on_disc(
                                v,
                                on_disc,
                                emit,
                                class,
                                Some(method),
                                Evidence::CallArgument(format!("{callee}.{name}")),
                            );
                        }
                    }
                }
                pop(&mut stack, args + receiver);
                if returns {
                    stack.push(None);
                }
            }
            0xba => stack.clear(),
            0xbb => stack.push(None), // new
            0xbc | 0xbd => {
                pop(&mut stack, 1);
                stack.push(None);
            }
            0xbe => {
                pop(&mut stack, 1);
                stack.push(None);
            }
            0xbf => {
                pop(&mut stack, 1);
                stack.clear();
            }
            0xc0 | 0xc1 => {
                pop(&mut stack, 1);
                stack.push(None);
            }
            0xc2 | 0xc3 => pop(&mut stack, 1),
            0xc4 => {
                // wide: the wrapped opcode is the first operand byte.
                match operands.first().copied() {
                    Some(0x15..=0x19) => stack.push(None),
                    Some(0x36..=0x3a) => pop(&mut stack, 1),
                    _ => {}
                }
            }
            0xc5 => {
                pop(&mut stack, operands.last().copied().unwrap_or(0) as usize);
                stack.push(None);
            }
            0xc8 | 0xc9 => {}
            _ => stack.clear(),
        }
    }
}

fn add_target(targets: &mut BTreeSet<usize>, at: usize, delta: i32, len: usize) {
    if let Ok(t) = usize::try_from(at as isize + delta as isize) {
        if t < len {
            targets.insert(t);
        }
    }
}

fn pop(stack: &mut Vec<Option<i64>>, n: usize) {
    for _ in 0..n {
        stack.pop();
    }
}

/// The number of argument *values* in a method descriptor and whether it returns
/// one. `long`/`double` count once, matching the stack model above.
fn descriptor_shape(desc: &str) -> Option<(usize, bool)> {
    let b = desc.as_bytes();
    if b.first() != Some(&b'(') {
        return None;
    }
    let mut i = 1usize;
    let mut args = 0usize;
    while *b.get(i)? != b')' {
        skip_param(b, &mut i)?;
        args += 1;
    }
    let returns = *b.get(i + 1)? != b'V';
    Some((args, returns))
}

fn skip_param(b: &[u8], i: &mut usize) -> Option<()> {
    match *b.get(*i)? {
        b'[' => {
            *i += 1;
            skip_param(b, i)
        }
        b'L' => {
            *i += 1;
            while *b.get(*i)? != b';' {
                *i += 1;
            }
            *i += 1;
            Some(())
        }
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => {
            *i += 1;
            Some(())
        }
        _ => None,
    }
}

/// A BD-J playlist call whose *first* parameter is the playlist id.
///
/// The names are the BD-J/media API surface (`org.bluray.net.BDPS` and
/// `org.bluray.media`, plus the disc's own wrapper methods that keep the same
/// signature). `selectPlayList(BDLocator)` is deliberately absent: its id is
/// inside an object, not in the argument list.
fn is_playlist_call(name: &str, desc: &str) -> bool {
    let named = matches!(
        name,
        "selectPlaylist"
            | "selectPlayList"
            | "startPlaylist"
            | "startPlaylistAtMark"
            | "startPlaylistAtTime"
            | "startPlaylistWithTargetResolution"
            | "startPlaylistWithTargetResolutionAtMark"
            | "startPlaylistWithTargetResolutionAtTime"
            | "switchPlaylist"
    );
    named && matches!(desc.as_bytes().get(1), Some(&b'I') | Some(&b'J'))
}

// --- ZIP ------------------------------------------------------------------------

/// A little-endian `u32` at `at`, when four bytes are present.
fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

/// Every deflated/stored `.class` in a ZIP, inflated.
///
/// Reads the **central directory** first: it carries the real sizes of entries
/// written with a trailing data descriptor (bit 3), which the old local-header
/// walk had to skip. Each entry's local header then gives the data offset. Only
/// methods 0 (stored) and 8 (deflate) are handled, the two a JAR uses; anything
/// else is skipped rather than mis-inflated. Nested `.jar` entries are not
/// descended into (a JAR's nested libraries are not the disc's Xlets).
fn zip_classes(data: &[u8]) -> Vec<Vec<u8>> {
    const CENTRAL: u32 = 0x0201_4b50;
    const LOCAL: u32 = 0x0403_4b50;
    let mut out = Vec::new();

    let Some((cd, count)) = find_central_directory(data) else {
        return out;
    };
    let mut p = cd;
    for _ in 0..count {
        if le_u32(data, p) != Some(CENTRAL) {
            break;
        }
        let (Some(method), Some(comp), Some(uncomp)) = (
            le_u16(data, p + 10),
            le_u32(data, p + 20),
            le_u32(data, p + 24),
        ) else {
            break;
        };
        let (Some(name_len), Some(extra_len), Some(comment_len)) = (
            le_u16(data, p + 28),
            le_u16(data, p + 30),
            le_u16(data, p + 32),
        ) else {
            break;
        };
        let Some(local_at) = le_u32(data, p + 42) else {
            break;
        };
        let (name_len, comp, uncomp, local_at) = (
            name_len as usize,
            comp as usize,
            uncomp as usize,
            local_at as usize,
        );
        let Some(name) = data.get(p + 46..p + 46 + name_len) else {
            break;
        };
        p += 46 + name_len + extra_len as usize + comment_len as usize;

        if !name.ends_with(b".class") || uncomp > MAX_CLASS_BYTES {
            continue;
        }
        if le_u32(data, local_at) != Some(LOCAL) {
            continue;
        }
        let (Some(lname), Some(lextra)) =
            (le_u16(data, local_at + 26), le_u16(data, local_at + 28))
        else {
            continue;
        };
        let Some(start) = local_at.checked_add(30 + lname as usize + lextra as usize) else {
            continue;
        };
        let Some(raw) = start.checked_add(comp).and_then(|end| data.get(start..end)) else {
            continue;
        };
        let bytes = match method {
            0 => raw.to_vec(),
            8 => inflate(raw, uncomp),
            _ => Vec::new(),
        };
        if !bytes.is_empty() {
            out.push(bytes);
        }
    }
    out
}

/// The central directory offset and entry count from the end-of-central-directory
/// record, found by scanning backwards over the (at most 64 KiB) comment.
fn find_central_directory(data: &[u8]) -> Option<(usize, usize)> {
    const EOCD: u32 = 0x0605_4b50;
    let first = data.len().saturating_sub(65_557);
    let mut at = data.len().checked_sub(22)?;
    loop {
        if u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) == EOCD {
            let count = u16::from_le_bytes(data.get(at + 10..at + 12)?.try_into().ok()?) as usize;
            let cd = u32::from_le_bytes(data.get(at + 16..at + 20)?.try_into().ok()?) as usize;
            if cd <= data.len() {
                return Some((cd, count));
            }
        }
        if at == first {
            return None;
        }
        at -= 1;
    }
}

/// The most one class file may inflate to. Real classes are kilobytes; the
/// declared size and the stream both come off the disc and are not trusted.
const MAX_CLASS_BYTES: usize = 16 << 20;

fn inflate(raw: &[u8], hint: usize) -> Vec<u8> {
    use flate2::read::DeflateDecoder;
    let mut out = Vec::with_capacity(hint.clamp(1, MAX_CLASS_BYTES));
    let mut capped = DeflateDecoder::new(raw).take(MAX_CLASS_BYTES as u64 + 1);
    if capped.read_to_end(&mut out).is_err() || out.len() > MAX_CLASS_BYTES {
        return Vec::new();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A minimal class-file writer: enough pool entries to build the shapes the
    /// walker has to recognise, with a single `run()V` method.
    #[derive(Default)]
    struct Class {
        cp: Vec<u8>,
        next: u16,
    }

    impl Class {
        fn new() -> Class {
            Class {
                cp: Vec::new(),
                next: 1,
            }
        }

        fn add(&mut self, tag: u8, body: &[u8]) -> u16 {
            let idx = self.next;
            self.next += 1;
            self.cp.push(tag);
            self.cp.extend_from_slice(body);
            idx
        }

        fn utf8(&mut self, s: &str) -> u16 {
            let mut body = (s.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(s.as_bytes());
            self.add(1, &body)
        }

        fn integer(&mut self, v: i32) -> u16 {
            self.add(3, &v.to_be_bytes())
        }

        fn class(&mut self, name: &str) -> u16 {
            let u = self.utf8(name);
            self.add(7, &u.to_be_bytes())
        }

        fn string(&mut self, s: &str) -> u16 {
            let u = self.utf8(s);
            self.add(8, &u.to_be_bytes())
        }

        fn method_ref(&mut self, class: &str, name: &str, desc: &str) -> u16 {
            let c = self.class(class);
            let n = self.utf8(name);
            let d = self.utf8(desc);
            let mut nt = n.to_be_bytes().to_vec();
            nt.extend_from_slice(&d.to_be_bytes());
            let nt = self.add(12, &nt);
            let mut body = c.to_be_bytes().to_vec();
            body.extend_from_slice(&nt.to_be_bytes());
            self.add(10, &body)
        }

        /// The class with one `public static void run()` whose `Code` is `code`.
        fn file(mut self, this: u16, code: &[u8]) -> Vec<u8> {
            let object = self.class("java/lang/Object");
            let run = self.utf8("run");
            let run_desc = self.utf8("()V");
            let code_name = self.utf8("Code");

            let mut out = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52];
            out.extend_from_slice(&(self.next).to_be_bytes());
            out.extend_from_slice(&self.cp);

            out.extend_from_slice(&0x0021u16.to_be_bytes()); // public super
            out.extend_from_slice(&this.to_be_bytes());
            out.extend_from_slice(&object.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes()); // interfaces

            out.extend_from_slice(&0u16.to_be_bytes()); // fields

            out.extend_from_slice(&1u16.to_be_bytes()); // methods
            out.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
            out.extend_from_slice(&run.to_be_bytes());
            out.extend_from_slice(&run_desc.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // attributes
            out.extend_from_slice(&code_name.to_be_bytes());

            let mut body = Vec::new();
            body.extend_from_slice(&4u16.to_be_bytes()); // max_stack
            body.extend_from_slice(&4u16.to_be_bytes()); // max_locals
            body.extend_from_slice(&(code.len() as u32).to_be_bytes());
            body.extend_from_slice(code);
            body.extend_from_slice(&0u16.to_be_bytes()); // exception table
            body.extend_from_slice(&0u16.to_be_bytes()); // nested attributes
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(&body);

            out.extend_from_slice(&0u16.to_be_bytes()); // class attributes
            out
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("ldb-bdj-jar-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        p
    }

    fn on_disc(ids: &[u16]) -> BTreeSet<u16> {
        ids.iter().copied().collect()
    }

    #[test]
    fn a_playlist_id_used_as_a_call_argument_is_found_with_provenance() {
        let dir = temp_dir("call");
        let mut b = Class::new();
        let this = b.class("Example");
        let select = b.method_ref("org/bluray/net/BDPS", "selectPlaylist", "(I)V");
        let mut code = vec![0x11, 0x02, 0xbe]; // sipush 702
        code.push(0xb8); // invokestatic
        code.extend_from_slice(&select.to_be_bytes());
        code.push(0xb1); // return
        std::fs::write(dir.join("Example.class"), b.file(this, &code)).unwrap();

        let refs = playlist_refs(&dir, &on_disc(&[702]));
        let hit = refs
            .iter()
            .find(|r| r.id == 702 && matches!(r.evidence, Evidence::CallArgument(_)))
            .expect("the call-argument evidence");
        assert_eq!(hit.class, "Example");
        assert_eq!(hit.method.as_deref(), Some("run"));
        assert_eq!(
            hit.evidence,
            Evidence::CallArgument("org/bluray/net/BDPS.selectPlaylist".into())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn integers_that_are_not_referenced_are_not_playlist_ids() {
        let dir = temp_dir("unrelated");
        // A real class with a 702 in the constant pool but no instruction that
        // loads it: the pool entry alone is not a reference.
        let mut b = Class::new();
        let this = b.class("Dead");
        b.integer(702);
        std::fs::write(dir.join("Dead.class"), b.file(this, &[0xb1])).unwrap();
        // Bytes that merely look like `sipush 702`, in a file that is not a
        // class at all.
        std::fs::write(
            dir.join("noise.class"),
            [0u8; 8]
                .iter()
                .copied()
                .chain([0x11, 0x02, 0xbe])
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(playlist_ids(&dir, &on_disc(&[702])).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn immediate_and_string_evidence_carry_the_method() {
        let dir = temp_dir("immediate");
        let mut b = Class::new();
        let this = b.class("Evidence");
        let locator = b.string("bd://PLAYLIST:00704");
        assert!(locator < 256, "ldc takes a one-byte index");
        let mut code = vec![0x12, locator as u8, 0x57]; // ldc "…:00704"; pop
        code.extend_from_slice(&[0x11, 0x02, 0xc1, 0x57]); // sipush 705; pop
        code.push(0xb1); // return
        std::fs::write(dir.join("Evidence.class"), b.file(this, &code)).unwrap();

        let refs = playlist_refs(&dir, &on_disc(&[704, 705]));
        for (id, evidence) in [(704, Evidence::String), (705, Evidence::Immediate)] {
            let hit = refs
                .iter()
                .find(|r| {
                    r.id == id && r.evidence == evidence && r.method.as_deref() == Some("run")
                })
                .unwrap_or_else(|| panic!("id {id} with {evidence:?} in run"));
            assert_eq!(hit.class, "Evidence");
            assert_eq!(hit.method.as_deref(), Some("run"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_stored_jar_is_read_through_its_central_directory() {
        let dir = temp_dir("zip");
        let mut b = Class::new();
        let this = b.class("InJar");
        let mut code = vec![0x11, 0x02, 0xbe]; // sipush 702
        code.push(0x57); // pop
        code.push(0xb1);
        let class = b.file(this, &code);
        std::fs::write(dir.join("menu.jar"), stored_zip("InJar.class", &class)).unwrap();

        assert!(playlist_ids(&dir, &on_disc(&[702])).contains(&702));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A one-entry ZIP with method 0 (stored): local header + central directory +
    /// EOCD. CRC is left zero; the reader does not verify it.
    fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let name = name.as_bytes();
        let mut out = Vec::new();
        // local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&[10, 0, 0, 0]); // version, flags
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // method, time, date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        // central directory
        let cd_at = out.len() as u32;
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&[20, 0, 10, 0]); // made by, needed
        out.extend_from_slice(&[0; 8]); // flags, method, time, date
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 4]); // extra + comment lengths
        out.extend_from_slice(&[0; 4]); // disk + internal attrs
        out.extend_from_slice(&[0; 4]); // external attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // local offset
        out.extend_from_slice(name);
        let cd_len = out.len() as u32 - cd_at;

        // end of central directory
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]); // disk numbers
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out
    }
}
