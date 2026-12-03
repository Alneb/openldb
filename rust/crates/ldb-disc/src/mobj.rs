//! `MovieObject.bdmv` — the **HDMV navigation programs**, and therefore which
//! playlist an HDMV title actually plays.
//!
//! # Why a ripper has to read this
//!
//! `index.bdmv` binds a title to an object, not to a playlist ([`crate::index`]).
//! For a BD-J title that object is Java and only running it gives an answer. For
//! an **HDMV** title the object is a short program in a documented 12-byte
//! instruction encoding, and the playlist it starts is written in the program as
//! an immediate operand. Reading it is exact where every filename heuristic is a
//! guess.
//!
//! MEASURED on MY_OWN_PRIVATE_IDAHO (session-032): 7 of its 11 titles are HDMV,
//! and their objects name playlists directly. The disc that defeats
//! "biggest .mpls wins" answers this question in plain text.
//!
//! # Where this layout comes from
//!
//! From the disc's own 35,658-byte `MovieObject.bdmv`, cross-checked against a
//! real reader: MakeMKV ships the GPLv2 source of its BD-J stack inside
//! `blues.jar` (`docs/BDJ-SANDBOX.md`), which carries both the HD Cookbook
//! `net.java.bd.tools.movieobject` reader and an HDMV interpreter (`hdmv.VM`).
//! This is an independent Rust implementation of the same *format*; no code was
//! copied.
//!
//! ```text
//! 0000  "MOBJ"  0004  "0200"   0008  u32 -> ExtensionData   000c  28 reserved
//! MovieObjects: u32 length, u32 reserved, u16 n_objects, then the objects
//! object:       u8 flags (resume/menu-mask/title-search), u8 pad,
//!               u16 n_commands, then 12 bytes per command
//! command:      u32 opcode, u32 dst, u32 src
//! opcode:       bits 31..29 operand count, 28..27 group, 26..24 sub-group,
//!               23 imm(dst), 22 imm(src), 19..16 branch option,
//!               11..8 compare option, 4..0 set option
//! ```
//!
//! The object walk must land exactly on the declared section end; it is checked
//! at parse time and asserted by a test, because a stride that is wrong by two
//! bytes still yields a plausible-looking list of instructions.

use serde::Serialize;
use std::collections::BTreeSet;

pub const MAGIC: &[u8; 4] = b"MOBJ";
/// Every navigation command is exactly 12 bytes: opcode, dst, src.
pub const CMD: usize = 12;

/// Command groups, as encoded in bits 28..27 of the opcode.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    Branch,
    Compare,
    Set,
    /// Group 3 is not defined; reported rather than folded into one of the others.
    Undefined,
}

/// What a BRANCH command does. The `Play*` variants are the ones that name a
/// playlist, which is the whole reason this module exists.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Branch {
    Nop,
    Goto,
    Break,
    JumpObject,
    JumpTitle,
    CallObject,
    CallTitle,
    Resume,
    PlayPl,
    PlayPlPi,
    PlayPlMk,
    TerminatePl,
    LinkPi,
    LinkMk,
    /// A (sub-group, option) pair this decoder does not name.
    Unknown(u8, u8),
}

impl Branch {
    fn decode(sub_grp: u8, opt: u8) -> Branch {
        match (sub_grp, opt) {
            (0, 0) => Branch::Nop,
            (0, 1) => Branch::Goto,
            (0, 2) => Branch::Break,
            (1, 0) => Branch::JumpObject,
            (1, 1) => Branch::JumpTitle,
            (1, 2) => Branch::CallObject,
            (1, 3) => Branch::CallTitle,
            (1, 4) => Branch::Resume,
            (2, 0) => Branch::PlayPl,
            (2, 1) => Branch::PlayPlPi,
            (2, 2) => Branch::PlayPlMk,
            (2, 3) => Branch::TerminatePl,
            (2, 4) => Branch::LinkPi,
            (2, 5) => Branch::LinkMk,
            (s, o) => Branch::Unknown(s, o),
        }
    }
    pub fn mnemonic(self) -> String {
        match self {
            Branch::Nop => "nop".into(),
            Branch::Goto => "goto".into(),
            Branch::Break => "break".into(),
            Branch::JumpObject => "JUMP_OBJECT".into(),
            Branch::JumpTitle => "JUMP_TITLE".into(),
            Branch::CallObject => "CALL_OBJECT".into(),
            Branch::CallTitle => "CALL_TITLE".into(),
            Branch::Resume => "RESUME".into(),
            Branch::PlayPl => "PLAY_PL".into(),
            Branch::PlayPlPi => "PLAY_PL_PI".into(),
            Branch::PlayPlMk => "PLAY_PL_MK".into(),
            Branch::TerminatePl => "TERMINATE_PL".into(),
            Branch::LinkPi => "LINK_PI".into(),
            Branch::LinkMk => "LINK_MK".into(),
            Branch::Unknown(s, o) => format!("branch({s},{o})"),
        }
    }
}

/// One decoded navigation command.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Command {
    pub opcode: u32,
    pub dst: u32,
    pub src: u32,
    pub group: Group,
    /// Set only for `Group::Branch`, which is the group with playlist operands.
    pub branch: Option<Branch>,
    pub operands: u8,
    pub imm_dst: bool,
    pub imm_src: bool,
    pub sub_group: u8,
    pub branch_opt: u8,
    pub cmp_opt: u8,
    pub set_opt: u8,
}

/// The SET group's operations, indexed by `set_opt`. Named because a program
/// printed as `set(0.1) r4075, 4` is unreadable, and the whole value of the
/// disassembly is that a person can follow what the disc's own code does.
const SET_OPS: [&str; 16] = [
    "?", "move", "swap", "add", "sub", "mul", "div", "mod", "rnd", "and", "or", "xor", "bset",
    "bclr", "shl", "shr",
];
/// The SETSYSTEM sub-group, same reasoning.
const SETSYSTEM_OPS: [&str; 12] = [
    "?",
    "SET_STREAM",
    "SET_NV_TIMER",
    "SET_BUTTON_PAGE",
    "ENABLE_BUTTON",
    "DISABLE_BUTTON",
    "SET_SEC_STREAM",
    "POPUP_OFF",
    "STILL_ON",
    "STILL_OFF",
    "SET_OUTPUT_MODE",
    "SET_STREAM_SS",
];
/// The COMPARE group's conditions, indexed by `cmp_opt`.
const CMP_OPS: [&str; 8] = ["?", "bc", "eq", "ne", "ge", "gt", "le", "lt"];

/// Immediate operands are literal numbers; the others name a register — `PSR`
/// when the top bit is set, otherwise a general register. A playlist id taken
/// from a register is only knowable by *running* the program, and this is the
/// distinction that decides whether an answer is available statically.
fn operand(imm: bool, v: u32) -> String {
    if imm {
        format!("{v}")
    } else if v & 0x8000_0000 != 0 {
        format!("PSR{}", v & 0x7f)
    } else {
        format!("r{}", v & 0xfff)
    }
}

impl Command {
    fn decode(opcode: u32, dst: u32, src: u32) -> Command {
        let operands = ((opcode >> 29) & 7) as u8;
        let grp = ((opcode >> 27) & 3) as u8;
        let sub_group = ((opcode >> 24) & 7) as u8;
        let branch_opt = ((opcode >> 16) & 0x0f) as u8;
        let group = match grp {
            0 => Group::Branch,
            1 => Group::Compare,
            2 => Group::Set,
            _ => Group::Undefined,
        };
        Command {
            opcode,
            dst,
            src,
            group,
            branch: (group == Group::Branch).then(|| Branch::decode(sub_group, branch_opt)),
            operands,
            imm_dst: (opcode >> 23) & 1 != 0,
            imm_src: (opcode >> 22) & 1 != 0,
            sub_group,
            branch_opt,
            cmp_opt: ((opcode >> 8) & 0x0f) as u8,
            set_opt: (opcode & 0x1f) as u8,
        }
    }

    /// A one-line disassembly, in the same shape a person reading the disc's
    /// program would want: mnemonic then operands, registers named as registers.
    pub fn disassemble(&self) -> String {
        let mnemonic = match (self.group, self.branch) {
            (Group::Branch, Some(b)) => b.mnemonic(),
            (Group::Compare, _) => CMP_OPS
                .get(usize::from(self.cmp_opt))
                .filter(|m| **m != "?")
                .map(|m| (*m).to_string())
                .unwrap_or_else(|| format!("cmp({})", self.cmp_opt)),
            (Group::Set, _) => {
                let table: &[&str] = match self.sub_group {
                    0 => &SET_OPS,
                    1 => &SETSYSTEM_OPS,
                    _ => &[],
                };
                table
                    .get(usize::from(self.set_opt))
                    .filter(|m| **m != "?")
                    .map(|m| (*m).to_string())
                    .unwrap_or_else(|| format!("set({}.{})", self.sub_group, self.set_opt))
            }
            _ => format!("op({:#010x})", self.opcode),
        };
        let mut out = mnemonic;
        if self.operands > 0 {
            out.push(' ');
            out.push_str(&operand(self.imm_dst, self.dst));
        }
        if self.operands > 1 {
            out.push_str(", ");
            out.push_str(&operand(self.imm_src, self.src));
        }
        out
    }

    /// When this command ASSIGNS to a general register, the register and the
    /// value — `Some((reg, Some(v)))` for `move r, <immediate>`, and
    /// `Some((reg, None))` for every other write, which makes the register
    /// unknown rather than stale.
    ///
    /// Only `move` is modelled deliberately: `add`/`and`/`shr` and the rest do
    /// produce values, but propagating them would mean implementing the whole
    /// HDMV machine, and a half-implemented one gives *confident wrong* playlist
    /// ids. Everything else marks the register unknown, so the failure direction
    /// is "cannot say" and never "says the wrong thing".
    pub fn assignment(&self) -> Option<(u32, Option<u32>)> {
        // SET group, SET sub-group: dst is the register, src is the value.
        if self.group != Group::Set || self.sub_group != 0 || self.operands == 0 {
            return None;
        }
        if self.imm_dst || self.dst & 0x8000_0000 != 0 {
            return None; // not a general register
        }
        let reg = self.dst & 0xfff;
        // set_opt 1 == move. Anything else writes a computed value.
        Some((reg, (self.set_opt == 1 && self.imm_src).then_some(self.src)))
    }

    /// The command this one branches to, when it is a `goto` with a literal
    /// target. Used to find basic-block boundaries, nothing more.
    pub fn goto_target(&self) -> Option<u32> {
        match self.branch {
            Some(Branch::Goto) if self.imm_dst => Some(self.dst),
            _ => None,
        }
    }

    /// The playlist this command starts, when it names one **as a literal**.
    ///
    /// `None` covers two very different cases and the caller must not conflate
    /// them: the command does not play a playlist at all, or it plays one whose
    /// id is in a register. [`MovieObject::runtime_chosen_playlist`] answers the
    /// second.
    pub fn playlist(&self) -> Option<u32> {
        match self.branch {
            Some(Branch::PlayPl | Branch::PlayPlPi | Branch::PlayPlMk) if self.imm_dst => {
                Some(self.dst)
            }
            _ => None,
        }
    }
}

/// One HDMV navigation program.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct MovieObject {
    /// Its index in the file — what `index.bdmv` refers to.
    pub id: u16,
    pub resume_intention: bool,
    pub menu_call_mask: bool,
    pub title_search_mask: bool,
    pub commands: Vec<Command>,
}

impl MovieObject {
    /// The command indices that begin a basic block: index 0, every `goto`
    /// target, and the command after every branch.
    ///
    /// This is the boundary a value may not be carried across. Within one block
    /// control arrives only from the top, so the nearest preceding write to a
    /// register is the one that produced its value — unless that write is
    /// guarded by a compare, which [`MovieObject::is_guarded`] covers. Across a
    /// boundary it is merely the textually nearest one, which is how a static
    /// reader invents answers.
    pub fn block_starts(&self) -> BTreeSet<usize> {
        let mut starts: BTreeSet<usize> = BTreeSet::new();
        starts.insert(0);
        for (i, c) in self.commands.iter().enumerate() {
            if let Some(t) = c.goto_target() {
                starts.insert(t as usize);
            }
            if c.group == Group::Branch {
                starts.insert(i + 1);
            }
        }
        starts
    }

    /// The literal value of general register `reg` as seen by command `at`, or
    /// `None` when it is not decidable without running the program.
    ///
    /// # The whole technique, in one paragraph
    ///
    /// MEASURED on MY_OWN_PRIVATE_IDAHO: no `PLAY_PL` on this disc names a
    /// playlist directly. Every one of them plays `r4075`, and the object that
    /// hands over does `move r4075, 4; JUMP_TITLE r4075`. The literal is right
    /// there — one instruction earlier, in the same block — so refusing to look
    /// backwards means reporting "not knowable" about something the disc states
    /// plainly. Looking backwards *past a block boundary* would mean reporting a
    /// value that another path overwrites. This does the first and not the
    /// second.
    pub fn value_at(&self, at: usize, reg: u32) -> Option<u32> {
        let block = *self.block_starts().range(..=at).next_back().unwrap_or(&0);
        for i in (block..at).rev() {
            match self.commands[i].assignment() {
                // A guarded write may not have happened, so the register holds
                // either this value or an older one: not decidable.
                Some((r, _)) if r == reg && self.is_guarded(i) => return None,
                Some((r, v)) if r == reg => return v,
                _ => continue,
            }
        }
        None
    }

    /// Whether command `at` runs only when the compare before it holds.
    ///
    /// An HDMV compare that fails SKIPS the next command; it is the machine's
    /// only conditional. So the command after a compare is not certain to run,
    /// even in the middle of a block.
    pub fn is_guarded(&self, at: usize) -> bool {
        at > 0 && self.commands[at - 1].group == Group::Compare
    }

    /// The playlist a command plays, resolving one level of register indirection.
    fn playlist_of(&self, at: usize) -> Option<u32> {
        let c = &self.commands[at];
        if !matches!(
            c.branch,
            Some(Branch::PlayPl | Branch::PlayPlPi | Branch::PlayPlMk)
        ) {
            return None;
        }
        if c.imm_dst {
            Some(c.dst)
        } else if c.dst & 0x8000_0000 == 0 {
            self.value_at(at, c.dst & 0xfff)
        } else {
            None // a PSR: player state, not disc state
        }
    }

    /// The title a command jumps to, resolving one level of register indirection.
    fn title_of(&self, at: usize) -> Option<u32> {
        let c = &self.commands[at];
        if !matches!(c.branch, Some(Branch::JumpTitle | Branch::CallTitle)) {
            return None;
        }
        if c.imm_dst {
            Some(c.dst)
        } else if c.dst & 0x8000_0000 == 0 {
            self.value_at(at, c.dst & 0xfff)
        } else {
            None
        }
    }

    /// The object a command transfers to, resolving one level of indirection.
    fn object_of(&self, at: usize) -> Option<u32> {
        let c = &self.commands[at];
        if !matches!(c.branch, Some(Branch::JumpObject | Branch::CallObject)) {
            return None;
        }
        if c.imm_dst {
            Some(c.dst)
        } else if c.dst & 0x8000_0000 == 0 {
            self.value_at(at, c.dst & 0xfff)
        } else {
            None
        }
    }

    /// True when the program plays a playlist whose id comes from a register.
    /// Such an object cannot be resolved without executing it, and saying so is
    /// the difference between "plays nothing" and "the answer is not static".
    pub fn runtime_chosen_playlist(&self) -> bool {
        self.commands.iter().enumerate().any(|(i, c)| {
            matches!(
                c.branch,
                Some(Branch::PlayPl | Branch::PlayPlPi | Branch::PlayPlMk)
            ) && self.playlist_of(i).is_none()
        })
    }

    /// Every playlist this object plays, literal or propagated.
    pub fn playlists(&self) -> Vec<u32> {
        (0..self.commands.len())
            .filter_map(|i| self.playlist_of(i))
            .collect()
    }
}

/// A parsed `MovieObject.bdmv`.
#[derive(Clone, Debug, Serialize, Default)]
pub struct MovieObjects {
    pub version: String,
    pub objects: Vec<MovieObject>,
    /// Where the object walk finished, and where the declared section ends.
    /// Equal on a well-formed file; kept as data so a test can assert it.
    pub walked_to: usize,
    pub section_end: usize,
    pub notes: Vec<String>,
}

/// What an HDMV object plays, resolved by following its jumps.
#[derive(Clone, Debug, Serialize, Default, PartialEq, Eq)]
pub struct Resolution {
    /// Playlist ids named as literals, by this object or one it reaches.
    pub playlists: Vec<u32>,
    /// The objects visited to get there, starting with the one asked about.
    pub via: Vec<u32>,
    /// Titles it hands control to. A title that only jumps to another title is
    /// answered by that title, and pretending otherwise would invent a playlist.
    pub titles: Vec<u32>,
    /// At least one reachable object picks its playlist from a register whose
    /// value is not decidable statically.
    pub runtime_chosen: bool,
    /// At least one reachable object jumps to a TITLE chosen at run time. The
    /// chain continues somewhere this reader cannot follow.
    pub runtime_chosen_title: bool,
}

impl Resolution {
    pub fn playlist_files(&self) -> Vec<String> {
        self.playlists
            .iter()
            .map(|p| format!("{p:05}.mpls"))
            .collect()
    }
}

impl MovieObjects {
    pub fn get(&self, id: u16) -> Option<&MovieObject> {
        self.objects.iter().find(|o| o.id == id)
    }

    /// Every playlist any object in the file plays, as `nnnnn.mpls`.
    ///
    /// The union of [`MovieObject::playlists`] over the whole file, deduplicated
    /// and sorted. This is the set a segment map needs: HDMV navigation states
    /// which playlists the disc's own programs start, including ALIEN's
    /// `move r4075, id; PLAY_PL r4075` form, which `playlists` already resolves
    /// through one level of register indirection.
    pub fn playlist_names(&self) -> BTreeSet<String> {
        self.playlist_order().into_iter().collect()
    }

    /// The same playlists, **in the order the navigation names them**: object
    /// order, command order, first mention only.
    ///
    /// That order is evidence, not decoration. MakeMKV walks the disc's
    /// playlists in its scanner's order and keeps the first of two playlists
    /// that decode to the same title (`FUN_006df860` logs
    /// `"Title X is equal to title Y and was skipped"`). On ALIEN the title
    /// capture follows this file's order closely (title #1 is `00102.mpls`,
    /// whose navigation reference is the second one), so among content-identical
    /// playlists the first one the disc names is the one MakeMKV keeps. ALIEN
    /// proves it in both directions: `00102` precedes `00002`, `00103` precedes
    /// `00600`/`00601`, and `00800`–`00803` precede their `0085x` twins.
    pub fn playlist_order(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        self.objects
            .iter()
            .flat_map(MovieObject::playlists)
            .map(|p| format!("{p:05}.mpls"))
            .filter(|name| seen.insert(name.clone()))
            .collect()
    }

    /// Every playlist reachable from `id`, following `JUMP_OBJECT`/`CALL_OBJECT`
    /// transitively.
    ///
    /// # Why the closure and not just the object's own commands
    ///
    /// Real discs write a title object that sets a register or two and jumps to
    /// a shared player object; reading only the entry object then reports "no
    /// playlists" for a title that plainly plays one. The visited set makes a
    /// cycle terminate rather than hang — navigation programs loop by design.
    pub fn resolve(&self, id: u16) -> Resolution {
        let mut out = Resolution::default();
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        let mut queue = vec![u32::from(id)];
        while let Some(cur) = queue.pop() {
            if !seen.insert(cur) {
                continue;
            }
            let Ok(cur16) = u16::try_from(cur) else {
                continue;
            };
            let Some(o) = self.get(cur16) else {
                out.via.push(cur);
                continue;
            };
            out.via.push(cur);
            out.runtime_chosen |= o.runtime_chosen_playlist();
            for i in 0..o.commands.len() {
                if let Some(p) = o.playlist_of(i) {
                    if !out.playlists.contains(&p) {
                        out.playlists.push(p);
                    }
                }
                if let Some(t) = o.title_of(i) {
                    if !out.titles.contains(&t) {
                        out.titles.push(t);
                    }
                }
                if let Some(next) = o.object_of(i) {
                    queue.push(next);
                }
                // A jump whose target stays unknown is itself a finding: the
                // title is reachable only by running the program.
                if matches!(
                    o.commands[i].branch,
                    Some(Branch::JumpTitle | Branch::CallTitle)
                ) && o.title_of(i).is_none()
                {
                    out.runtime_chosen_title = true;
                }
            }
        }
        out.via.sort_unstable();
        out.playlists.sort_unstable();
        out.titles.sort_unstable();
        out
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Parse `MovieObject.bdmv`. `None` only when the magic is absent.
pub fn parse(data: &[u8]) -> Option<MovieObjects> {
    if data.len() < 0x28 || &data[..4] != MAGIC {
        return None;
    }
    let mut mo = MovieObjects {
        version: String::from_utf8_lossy(&data[4..8]).to_string(),
        ..Default::default()
    };
    // The MovieObjects section always starts at 0x28: the 40 bytes before it are
    // the magic, the version, the ExtensionData address and 28 reserved bytes.
    const START: usize = 0x28;
    let Some(len) = u32_at(data, START) else {
        mo.notes
            .push("the file is too short to hold a MovieObjects section".into());
        return Some(mo);
    };
    let end = START + 4 + len as usize;
    mo.section_end = end.min(data.len());
    if end > data.len() {
        mo.notes.push(format!(
            "MovieObjects declares {len} bytes, which runs past the {} the file has",
            data.len()
        ));
    }
    let Some(n) = u16_at(data, START + 8).map(usize::from) else {
        mo.notes
            .push("the file ends before the object count".into());
        return Some(mo);
    };
    let mut at = START + 10;
    for i in 0..n {
        // 4 bytes of header, then 12 per command -- so a short read is caught
        // before any of it is decoded.
        let Some(n_cmds) = u16_at(data, at + 2).map(usize::from) else {
            mo.notes.push(format!(
                "MovieObjects declares {n} objects, {i} fit in the file"
            ));
            break;
        };
        let body = at + 4;
        if body + n_cmds * CMD > mo.section_end {
            mo.notes.push(format!(
                "object {i} at {at:#x} declares {n_cmds} command(s), which do not fit -- stopped"
            ));
            break;
        }
        let flags = data[at];
        let mut cmds = Vec::with_capacity(n_cmds);
        for c in 0..n_cmds {
            let p = body + c * CMD;
            cmds.push(Command::decode(
                u32_at(data, p)?,
                u32_at(data, p + 4)?,
                u32_at(data, p + 8)?,
            ));
        }
        mo.objects.push(MovieObject {
            id: i as u16,
            resume_intention: flags & 0x80 != 0,
            menu_call_mask: flags & 0x40 != 0,
            title_search_mask: flags & 0x20 != 0,
            commands: cmds,
        });
        at = body + n_cmds * CMD;
    }
    mo.walked_to = at;
    if mo.objects.len() == n && at != mo.section_end {
        mo.notes.push(format!(
            "the object walk ended at {at:#x} but the section ends at {:#x}",
            mo.section_end
        ));
    }
    Some(mo)
}
