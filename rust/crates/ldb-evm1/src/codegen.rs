//! `codegen_get` — the driver around the VM (makemkvcon `0x82E9C0`).

use std::collections::BTreeMap;

use crate::consts::*;
use crate::image::{iter_tlv, EvmImage};
use crate::vm::{EvmVM, SubContext, VmHost};
use crate::{CodegenError, Evm1Error};

/// Reimplementation of `codegen_get(ctx, id)`.
///
/// One instance owns one VM, and **the VM's memory persists across calls** —
/// that persistence is the whole point: `codegen_get(0x400)` makes the VM
/// interrogate the drive, and the later `codegen_get(0x100+K)` calls harvest
/// names derived from what it learnt.
pub struct CodegenContext {
    /// The whole root index, verbatim.
    pub root_index: Vec<u8>,
    /// Its TLVs by ident — what `codegen_get` looks an ident up in.
    pub sections: BTreeMap<u32, Vec<u8>>,
    /// The live VM, once booted. Kept here because its memory persists between
    /// calls (see the type docs).
    pub vm: Option<EvmVM>,
    /// Whether host calls 8..15 are dispatched to the services at all.
    pub callbacks_enabled: bool,
}

impl CodegenContext {
    /// Index a root index. Nothing runs until the first [`Self::get`].
    pub fn new(root_index: Vec<u8>) -> Self {
        let sections = iter_tlv(&root_index)
            .map(|(ident, payload, _)| (ident, payload.to_vec()))
            .collect();
        Self {
            root_index,
            sections,
            vm: None,
            callbacks_enabled: false,
        }
    }

    fn boot(&mut self, host: &mut VmHost<'_, '_, '_, '_>) -> Result<EvmVM, CodegenError> {
        let payload = self
            .sections
            .get(&TLV_ID_IMAGE)
            .ok_or_else(|| CodegenError::new(ERR_NO_IMAGE, "root index has no evm1 section"))?;
        let image = EvmImage::parse(payload)
            .map_err(|e| CodegenError::new(ERR_BAD_IMAGE, e.to_string()))?;
        if let Some(t) = host.trace.as_deref_mut() {
            t(&format!("boot {image}"));
        }
        let mut vm =
            EvmVM::new(image).map_err(|e| CodegenError::new(ERR_BAD_IMAGE, e.to_string()))?;
        vm.callbacks_enabled = self.callbacks_enabled;
        let status = vm
            .run(host)
            .map_err(|e| CodegenError::new(ERR_RUN_FAILED, e.to_string()))?;
        if status != STATUS_HALT {
            return Err(CodegenError::new(
                ERR_RUN_FAILED,
                format!("initial run ended with 0x{status:08x}"),
            ));
        }
        Ok(vm)
    }

    /// `codegen_get(ctx, ident)` -> the bytes the program wrote out.
    ///
    /// `ident` is ORed with `0x08000000` exactly as the original does, so callers
    /// pass the short form (`0x400`, `0x101`, ...).
    pub fn get(
        &mut self,
        ident: u32,
        in_buf: &[u8],
        out_cap: usize,
        host: &mut VmHost<'_, '_, '_, '_>,
    ) -> Result<Vec<u8>, CodegenError> {
        let full = ident | 0x0800_0000;
        let payload = self
            .sections
            .get(&full)
            .ok_or_else(|| {
                CodegenError::new(ERR_NO_SECTION, format!("no root-index entry 0x{full:08x}"))
            })?
            .clone();
        if payload.len() < 4 {
            return Err(CodegenError::new(
                ERR_SHORT_SECTION,
                "section shorter than 4 B",
            ));
        }
        let be = |o: usize| {
            u32::from_be_bytes([payload[o], payload[o + 1], payload[o + 2], payload[o + 3]])
        };
        let kind = be(0);
        if kind != 1 {
            // Kind-0 sections are section LISTS — makemkvcon walks them through
            // FUN_0082fad0 and its resource handlers, appending to the output
            // buffer; see `message`. Kind-1 is the direct VM call below.
            if kind != 0 {
                return Err(CodegenError::new(
                    ERR_BAD_KIND,
                    format!(
                        "entry 0x{full:08x} is kind {kind}, not a direct VM call or a section list"
                    ),
                ));
            }
            let drive = &mut *host.drive;
            let out = crate::message::run_section_list(&self.sections, &payload, drive, out_cap)?;
            return Ok(out);
        }
        if payload.len() < 0x10 {
            return Err(CodegenError::new(
                ERR_SHORT_CALL,
                "kind-1 entry shorter than 16 B",
            ));
        }
        let (selector, arg_a, arg_b) = (be(4), be(8), be(12));

        match &self.vm {
            None => self.vm = Some(self.boot(host)?),
            Some(vm) if vm.status != STATUS_HALT => {
                return Err(CodegenError::new(
                    ERR_NOT_HALTED,
                    "VM is not in a halted state",
                ))
            }
            Some(_) => {}
        }
        let vm = self.vm.as_mut().expect("booted above");

        if u64::from(vm.lr()) != LR_HALT_MARKER {
            return Err(CodegenError::new(
                ERR_BAD_STATE,
                format!("LR is 0x{:08x}, not the halt marker", vm.lr()),
            ));
        }

        // The program left a pointer to its request slot in r2 when it yielded.
        let req_ptr = vm.r(2);
        if req_ptr < vm.image.base || req_ptr & 3 != 0 {
            return Err(CodegenError::new(
                ERR_BAD_STATE,
                format!("request pointer 0x{req_ptr:x} is unusable"),
            ));
        }
        if vm.image.mem_size < 0x20
            || u64::from(vm.image.base) + u64::from(vm.image.mem_size) < u64::from(req_ptr) + 0x20
        {
            return Err(CodegenError::new(
                ERR_BAD_STATE,
                "request slot outside VM RAM",
            ));
        }

        vm.host.in_buf = in_buf.to_vec();
        vm.host.in_cursor = 0;
        vm.host.out_buf.clear();
        vm.host.out_cap = out_cap;

        // Fill the 0x20-byte request block: the two call arguments, then the
        // input length and the output capacity (0x82ECA0..0x82ECC0).
        let mut block = Vec::with_capacity(0x20);
        for w in [arg_a, arg_b, in_buf.len() as u32, out_cap as u32] {
            block.extend_from_slice(&w.to_le_bytes());
        }
        block.resize(0x20, 0);
        vm.write(req_ptr, &block)
            .map_err(|e| CodegenError::new(ERR_BAD_STATE, e.to_string()))?;
        vm.setr(0, selector);
        if let Some(t) = host.trace.as_deref_mut() {
            t(&format!(
                "call 0x{full:08x} selector={selector} a=0x{arg_a:x} b=0x{arg_b:x} in={}B",
                in_buf.len()
            ));
        }

        let status = vm
            .run(host)
            .map_err(|e| CodegenError::new(ERR_CALL_FAILED, e.to_string()))?;
        if status != STATUS_HALT {
            return Err(CodegenError::new(
                ERR_CALL_FAILED,
                format!("call ended with status 0x{status:08x}"),
            ));
        }
        let ret = vm.r(1);
        if ret >> 31 != 0 {
            // The program's own error code, passed through unchanged so our
            // failures read exactly like makemkvcon's.
            return Err(CodegenError::new(
                ret,
                format!("program returned 0x{ret:08x}"),
            ));
        }
        Ok(vm.host.out_buf.clone())
    }
}

/// Adapts a [`CodegenContext`] into the [`SubContext`] a record's VM calls back
/// into.
///
/// It deliberately holds NO drive: the drive arrives as an argument to
/// [`SubContext::get`], because the record's VM and this context share one
/// backend and must borrow it one at a time. It carries its own services,
/// because the identification context and the record context are two different
/// hosts and may legitimately answer a record differently.
///
/// `sub` is the context's own sub-context, installed into the [`VmHost`] its
/// VM runs with — so sub-contexts **chain**: the drive tool links
/// `tool ctx -> drive ctx -> ident ctx` (makemkvcon `FUN_0082e940`'s ctx+0x1E0
/// links, `FUN_008383c0`'s sdftool main being the one caller that builds two
/// levels). One level was enough for every record path until the drive tool
/// existed; `None` keeps that exact behaviour.
pub struct SubContextAdapter<'c, 's, 'u> {
    /// The context a nested `codegen_get` runs against.
    pub ctx: &'c mut CodegenContext,
    /// The host services its VM is given.
    pub services: &'s mut dyn crate::services::HostServices,
    /// A further level, when the original chains more than one.
    pub sub: Option<&'u mut dyn SubContext>,
}

impl<'c, 's> SubContextAdapter<'c, 's, '_> {
    /// The one-level adapter every record path used before contexts chained.
    pub fn new(
        ctx: &'c mut CodegenContext,
        services: &'s mut dyn crate::services::HostServices,
    ) -> Self {
        Self {
            ctx,
            services,
            sub: None,
        }
    }
}

impl SubContext for SubContextAdapter<'_, '_, '_> {
    fn get(
        &mut self,
        ident: u32,
        in_buf: &[u8],
        out_cap: usize,
        drive: &mut dyn ldb_scsi::Drive,
    ) -> Result<Vec<u8>, CodegenError> {
        // The sub-context pointer moves out (a reborrow cannot shorten an
        // invariant `&mut dyn SubContext`) and moves back when the VM is done.
        let sub = self.sub.take();
        // makemkvcon's session-object boundary applies to every VM run,
        // nested or not (`FUN_006ba1b0`); see `run_record_entry`.
        let mut objects = ldb_scsi::HostObjectServices::new(drive);
        let mut host = VmHost {
            drive: &mut objects,
            services: self.services,
            sub_context: sub,
            trace: None,
        };
        let out = self.ctx.get(ident, in_buf, out_cap, &mut host);
        self.sub = host.sub_context;
        out
    }
}

impl From<Evm1Error> for CodegenError {
    fn from(e: Evm1Error) -> Self {
        CodegenError::new(ERR_CALL_FAILED, e.to_string())
    }
}
