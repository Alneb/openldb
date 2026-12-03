//! `sdftool` — `makemkvcon f`, the SDF drive tool, as a library.
//!
//! The per-drive functionality is not a fixed list of operations the host
//! knows: it is a **command vocabulary each drive's own record declares**, and
//! the host is a shell — a console, an argument block, a small item store
//! (`docs/libredrive/DRIVE-TOOL.md`). Reimplementing the shell is the generic
//! route to "every drive MakeMKV supports works here"; hand-porting one family
//! at a time is how the LG BU40N did not come along for free.
//!
//! The ABI, recovered from `FUN_008383c0` (sdftool main) and its callees:
//!
//! 1. **Two contexts from one container** — the tool record (the firmware
//!    *module* for a chip family, `-t`, default `"auto"`) and the
//!    drive-specific record (`name == NULL`, the seed path). `FUN_0082e940`
//!    links the drive context under the tool's ctx+0x1E0, so host call
//!    `CODEGEN_SUB` reaches it — **two levels**: tool → drive-specific → id.
//!    One level served every record path until now; the drive tool is the one
//!    caller that needs the second.
//! 2. The command line travels as a NUL-separated text block —
//!    [`sdftool_request`] — handed to `0x422` with **no output buffer**:
//!    everything a command produces comes back through the host callbacks.
//! 3. Those callbacks (host calls 8–15) are the whole console + item-store
//!    ABI ([`ToolHost`]); a dump does not *return* a firmware image, it
//!    `item_create`s one and the host saves it.
//!
//! Safety: the vocabulary includes `rawflash`. Every run wraps the drive in a
//! [`DryRunDrive`] unless `allow_write` is set — "this command only reads" is
//! not a property we may assume before watching a program run, and the
//! BU40N's own `dump` issues a 16-byte vendor `WRITE BUFFER` handshake.

use ldb_evm1::{
    CodegenContext, HostServices, Item, MemoryItemStore, NullHostServices, SubContext,
    SubContextAdapter, VmHost,
};
use ldb_openldb::{Sdf, ROOT_KEY};
use ldb_scsi::{Drive, DryRunDrive};
use sha1::{Digest, Sha1};

use crate::addressing::{present_record_types, unseal_for_seed, NamedHit};
use crate::sdfio::sdftool_request;
use crate::LibreDriveError;

/// Entry point of a drive-tool record that takes the argument block
/// (`makemkvcon:0x6B6FFD`, `codegen_get(ctx, 0x422)`).
pub const ENTRY_TOOL_MAIN: u32 = 0x422;

/// The record key type every name-addressed row carries.
const NAMED_KEY: u16 = 0x003;

/// First 16 bytes of `SHA1(name)` — the name half of a lookup buffer.
fn name_hash(name: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&Sha1::digest(name.as_bytes())[..16]);
    out
}

/// Every record the NAME addresses, in the engine's own order.
///
/// `FUN_00830310`'s `name != NULL` branch: `buf = SHA1(name)[..16] || salt`,
/// the whole buffer first, then truncated at each `':'` walking backwards, then
/// the **bare 16-byte hash** — the step that reaches records belonging to no
/// drive at all (`"makemkvcon"` → #1020). One special case precedes all of it:
/// the literal name `"id"` is **string-compared, not hashed**, and returns the
/// container's own root index — which is how the same call site opens the SDF
/// container embedded in makemkvcon's `.rodata` (`0x3BBB10`).
///
/// [`crate::addressing::unseal_for_salt`] is this same walk over the three
/// names makemkvcon itself passes; this is the generalization `-t` needs.
pub fn resolve_named(sdf: &Sdf, name: &str, salt: &[u8]) -> Vec<NamedHit> {
    if name == "id" {
        let Ok((root_index, _)) = sdf.get(&sdf.root, &ROOT_KEY) else {
            return Vec::new();
        };
        return vec![NamedHit {
            index: -1,
            key: NAMED_KEY,
            payload: root_index,
            aes_key: ROOT_KEY,
            user_name: "id".into(),
            salt_prefix: Vec::new(),
        }];
    }

    let mut base = name_hash(name).to_vec();
    base.extend_from_slice(salt);
    let bare = name_hash(name);

    let mut candidates: Vec<Vec<u8>> = crate::addressing::salt_prefixes(&base)
        .iter()
        .map(|c| c.to_vec())
        .collect();
    if !candidates.iter().any(|c| *c == bare) {
        candidates.push(bare.to_vec());
    }

    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for cand in &candidates {
        let (tag, keymask) = Sdf::name_tag_and_keymask(cand);
        for (index, aes_key, payload) in
            crate::addressing::unseal_matching(sdf, NAMED_KEY, &tag, &keymask, &mut seen)
        {
            out.push(NamedHit {
                index,
                key: NAMED_KEY,
                payload,
                aes_key,
                user_name: name.into(),
                salt_prefix: cand[16..].to_vec(),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// the host: console + item store
// ---------------------------------------------------------------------------

/// The console `sdftool` installs on top of the shared item store.
///
/// Everything about items — the 0..7 input / 8..0x27 created slot split, the
/// name filter, the budget, the error codes — is [`MemoryItemStore`], the
/// callback ABI rather than a property of this tool. What is the tool's own is
/// the **console** (a drive-tool command talks to a human) and saving what a
/// command produced to disk.
pub struct ToolHost {
    pub store: MemoryItemStore,
    /// Every line the commands printed, in order — the tool's real output.
    pub lines: Vec<String>,
    /// Every status callback, with its code.
    pub statuses: Vec<(Option<String>, u32)>,
    pub all_yes: bool,
    pub verbose: u32,
}

/// The answer convention is not guessed: MakeMKV's own `test` module states it
/// out loud — "Your answer was a number 0! (0=yes, -1=no, other=bug)". Our
/// first implementation returned 1 for yes and the module called it a bug,
/// which is exactly what an oracle is for.
pub const ANSWER_YES: u32 = 0;
pub const ANSWER_NO: u32 = 0xFFFF_FFFF;

impl ToolHost {
    pub fn new(inputs: &[(String, Vec<u8>)], all_yes: bool, verbose: u32) -> Self {
        let mut store = MemoryItemStore::new();
        for (slot, (name, data)) in inputs.iter().enumerate() {
            store.put_input(slot as u32, name, data.clone());
        }
        Self {
            store,
            lines: Vec::new(),
            statuses: Vec::new(),
            all_yes,
            verbose,
        }
    }

    /// Everything a command created, in slot order — the dump, the report.
    pub fn created(&self) -> Vec<(u32, &Item)> {
        self.store.created_items()
    }
}

impl HostServices for ToolHost {
    fn log(&mut self, text: &str) -> ldb_evm1::SvcResult<u32> {
        self.lines.push(text.to_string());
        Ok(0)
    }

    fn status(&mut self, text: Option<&str>, code: u32) -> ldb_evm1::SvcResult<u32> {
        self.statuses.push((text.map(str::to_string), code));
        Ok(0)
    }

    fn question(&mut self, text: &str) -> ldb_evm1::SvcResult<u32> {
        self.lines.push(text.to_string());
        // Non-interactive without --all-yes: decline. A question nobody can
        // see is not one we may answer on the user's behalf — and some of
        // these questions guard a firmware flash.
        if self.all_yes {
            Ok(ANSWER_YES)
        } else {
            Ok(ANSWER_NO)
        }
    }

    fn item_stat(&mut self, item: u32) -> ldb_evm1::SvcResult<(u64, String)> {
        self.store.item_stat(item)
    }
    fn item_read(&mut self, item: u32, offset: u64, length: usize) -> ldb_evm1::SvcResult<Vec<u8>> {
        self.store.item_read(item, offset, length)
    }
    fn item_write(&mut self, item: u32, offset: u64, data: &[u8]) -> ldb_evm1::SvcResult<u32> {
        self.store.item_write(item, offset, data)
    }
    fn item_create(&mut self, size: u64, name: &str) -> ldb_evm1::SvcResult<u32> {
        self.store.item_create(size, name)
    }
    fn item_resize(&mut self, item: u32, size: u64) -> ldb_evm1::SvcResult<u32> {
        self.store.item_resize(item, size)
    }
}

// ---------------------------------------------------------------------------
// the tool: open the records, link the contexts, run the command
// ---------------------------------------------------------------------------

/// What running one drive-tool command produced.
#[derive(Clone, Debug, Default)]
pub struct ToolRun {
    /// The tool record (#1024 on the BU40N, #1017 on the Pioneer, -1 for "id").
    pub tool_index: i32,
    /// The drive-specific record, when the container has one for this drive.
    pub drive_index: Option<i32>,
    /// The autodetect string the identification answered with.
    pub salt: Vec<u8>,
    /// 0, or the record's own failure code.
    pub code: u32,
    /// What `0x422` returned (usually empty: output travels via the host).
    pub returned: Vec<u8>,
    /// Every SCSI exchange the TOOL record's program issued.
    pub commands: Vec<crate::identify::ScsiExchange>,
    /// Every exchange the DRIVE-SPECIFIC record issued (its own log).
    pub drive_commands: Vec<crate::identify::ScsiExchange>,
    /// Writes the dry-run wrapper refused to send. Always empty with
    /// `allow_write`; non-empty means the command tried to change the drive
    /// and the caller must say so rather than let the synthetic GOOD pass as
    /// a real write.
    pub intercepted: Vec<ldb_scsi::Intercepted>,
}

/// The records sdftool main resolves, and everything a caller needs to run
/// one. The payloads travel as owned bytes: the contexts that chain them
/// borrow in place afterwards.
struct ToolChain {
    tool_payload: Vec<u8>,
    salt: Vec<u8>,
    tool_index: i32,
    drive_index: Option<i32>,
    drive_payload: Option<Vec<u8>>,
}

/// Identify the drive and resolve both records the tool needs, without
/// building any VM yet (the contexts that chain afterwards borrow in place,
/// so the payloads travel as owned bytes).
///
/// The trace pointer moves into the identification host and back out when
/// the identification is done — a reborrow cannot shorten an invariant
/// `&mut dyn FnMut`, and the caller still wants the trace for the run.
fn open_tool_records(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    tool_name: &str,
    ident_ctx: &mut CodegenContext,
    trace: &mut Option<&mut dyn FnMut(&str)>,
) -> Result<ToolChain, LibreDriveError> {
    let mut null = NullHostServices;
    let mut ident_host = VmHost {
        drive,
        services: &mut null,
        sub_context: None,
        trace: trace.take(),
    };

    // A failing salt is NOT fatal, and that is the original's behaviour too:
    // FUN_00830310 checks `codegen_get(0x400)` and, when it fails, jumps
    // straight to the bare-16-byte attempt. With no drive the salt aborts —
    // and a module named outright (`-t test`) still resolves, which is what
    // makes offline runs possible.
    let salt = ident_ctx
        .get(0x400, &[], 0x200, &mut ident_host)
        .unwrap_or_default();

    let hits = resolve_named(sdf, tool_name, &salt);
    let Some(tool) = hits.first() else {
        *trace = ident_host.trace;
        return Err(LibreDriveError::Identify(format!(
            "no drive tool logic found in SDF.bin for name {tool_name:?}"
        )));
    };

    // The drive-specific record: the `name == NULL` branch, the SEED path.
    let mut drive_hit: Option<(i32, Vec<u8>)> = None;
    for key in present_record_types(sdf) {
        let Ok(seed) = ident_ctx.get(0x100 + u32::from(key), &[], 0x200, &mut ident_host) else {
            continue;
        };
        let Ok(found) = unseal_for_seed(sdf, key, &seed) else {
            continue;
        };
        if let Some((index, _aes, payload)) = found.first() {
            drive_hit = Some((*index, payload.clone()));
            break;
        }
    }

    *trace = ident_host.trace;
    Ok(ToolChain {
        tool_payload: tool.payload.clone(),
        salt,
        tool_index: tool.index,
        drive_index: drive_hit.as_ref().map(|(i, _)| *i),
        drive_payload: drive_hit.map(|(_, p)| p),
    })
}

/// Run `0x422` on the tool payload with `sub` as its sub-context.
fn run_command(
    tool_payload: &[u8],
    sub: &mut dyn SubContext,
    drive: &mut dyn Drive,
    host: &mut ToolHost,
    block: &[u8],
    trace: Option<&mut dyn FnMut(&str)>,
) -> (u32, Vec<u8>, Vec<crate::identify::ScsiExchange>) {
    let mut tool_ctx = CodegenContext::new(tool_payload.to_vec());
    let mut tool_host = VmHost {
        drive,
        services: host,
        sub_context: Some(sub),
        trace,
    };
    let (code, returned) = match tool_ctx.get(ENTRY_TOOL_MAIN, block, 0, &mut tool_host) {
        Ok(out) => (0, out),
        Err(e) => (e.code, Vec::new()),
    };
    let commands = tool_ctx
        .vm
        .as_ref()
        .map(collect_exchanges)
        .unwrap_or_default();
    (code, returned, commands)
}

/// Run one drive-tool command end to end: identify, resolve the tool record by
/// name, resolve the drive-specific record by seed, link
/// `tool → drive-specific → id`, and call `0x422` with the argument block.
///
/// `drive` is wrapped in a [`DryRunDrive`] unless `allow_write`: the tool's own
/// vocabulary includes `rawflash`, and the BU40N's `dump` already issues a
/// vendor write handshake, so read-only is not assumed — it is enforced.
#[allow(clippy::too_many_arguments)]
pub fn run_tool(
    sdf: &Sdf,
    drive: &mut dyn Drive,
    tool_name: &str,
    argv: &[String],
    host: &mut ToolHost,
    allow_write: bool,
    mut trace: Option<&mut dyn FnMut(&str)>,
) -> Result<ToolRun, LibreDriveError> {
    let mut dry = DryRunDrive::new(drive).silent();
    let drive: &mut dyn Drive = if allow_write {
        &mut **dry.inner_mut()
    } else {
        &mut dry
    };

    let (root, _) = sdf.get(&sdf.root, &ROOT_KEY)?;
    let mut ident_ctx = CodegenContext::new(root);
    let chain = open_tool_records(sdf, drive, tool_name, &mut ident_ctx, &mut trace)?;
    let block = sdftool_request(
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        host.all_yes,
        host.verbose,
    );

    // -- link the chain: tool → drive-specific → id --------------------------
    //
    // The drive-specific context, when there is one, is the tool's sub-context
    // and itself chains to the identification context (makemkvcon
    // FUN_00831420 creates drive + id cross-linked; FUN_0082e940 is the link).
    // When there is none, the identification context is the tool's
    // sub-context directly — sdftool main's fallback.
    let (code, returned, commands, drive_commands) = if let Some(drv_payload) = &chain.drive_payload
    {
        let mut drv_ctx = CodegenContext::new(drv_payload.clone());
        let mut null_ident = NullHostServices;
        let mut null_drv = NullHostServices;
        let mut ident_sub = SubContextAdapter::new(&mut ident_ctx, &mut null_ident);
        let mut drv_sub = SubContextAdapter::new(&mut drv_ctx, &mut null_drv);
        drv_sub.sub = Some(&mut ident_sub);
        let (c, r, cmds) = run_command(
            &chain.tool_payload,
            &mut drv_sub,
            drive,
            host,
            &block,
            trace,
        );
        let dcmds = drv_ctx
            .vm
            .as_ref()
            .map(collect_exchanges)
            .unwrap_or_default();
        (c, r, cmds, dcmds)
    } else {
        let mut null_ident = NullHostServices;
        let mut ident_sub = SubContextAdapter::new(&mut ident_ctx, &mut null_ident);
        let (c, r, cmds) = run_command(
            &chain.tool_payload,
            &mut ident_sub,
            drive,
            host,
            &block,
            trace,
        );
        (c, r, cmds, Vec::new())
    };

    Ok(ToolRun {
        tool_index: chain.tool_index,
        drive_index: chain.drive_index,
        salt: chain.salt,
        code,
        returned,
        commands,
        drive_commands,
        intercepted: if allow_write {
            Vec::new()
        } else {
            std::mem::take(&mut dry.intercepted)
        },
    })
}

fn collect_exchanges(vm: &ldb_evm1::EvmVM) -> Vec<crate::identify::ScsiExchange> {
    vm.scsi_log
        .iter()
        .map(|(req, res)| crate::identify::ScsiExchange {
            cdb: ldb_scsi::hex_spaced(&req.cdb),
            opcode: req.opcode(),
            status: res.status,
            data_in: res.data_in.clone(),
        })
        .collect()
}
