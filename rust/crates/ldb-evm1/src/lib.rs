//! The `evm1` host ABI — MakeMKV's ARM Thumb-2 record VM, driven on Unicorn.
//!
//! # Why this crate has to exist
//!
//! The open dataset deliberately carries **no replayable CDBs**. Session-021
//! removed the last of them on purpose: replaying one drive family's captured
//! bytes at another is the mistake that cost sessions 011–013 and 013–014. The
//! entry number is the portable name of a capability; the *record's program* is
//! the family-specific implementation. So records must be **run**, and running
//! them needs this VM at runtime — it is not an analysis tool.
//!
//! # What is and is not ported
//!
//! No instruction decoder is written here: a record is a real ARM Thumb-2 image
//! and Unicorn executes it. What is ported is the **host side of the contract** —
//! the magic-branch window, the 18 host calls, the 12 built-ins, the item store,
//! and `codegen_get`. That contract is `core.evm1` in the open dataset, and
//! `test`s assert the two agree in both directions so they cannot drift.
//!
//! `unicorn-engine` (Unicorn 2.x) is used deliberately, matching the unicorn
//! 2.1.4 that `python/libredrive/evm1.py` runs on, so differential tests against the
//! Python oracle measure this port rather than an emulator-version difference.

mod codegen;
pub mod consts;
mod image;
pub mod message;
mod services;
mod vm;

pub use codegen::{CodegenContext, SubContextAdapter};
pub use consts::{Builtin, HostCall};
pub use image::{iter_tlv, tlv_wellformed, EvmImage};
pub use services::{
    sanitise_item_name, Declined, HostServices, Item, MemoryItemStore, NullHostServices, SvcResult,
};
pub use vm::{EvmVM, HostState, SubContext, VmHost};

/// A failure inside the VM or its image. A *program* returning an error code is
/// not an error here: it comes back as the run status.
#[derive(Debug, thiserror::Error)]
pub enum Evm1Error {
    /// The `evm1` image header failed a check the original performs.
    #[error("{0}")]
    Image(String),
    /// The emulator stopped for a reason the original interpreter could not
    /// produce — i.e. our model is wrong, not the program.
    #[error("VM fault: {0}")]
    Fault(String),
    /// Unicorn itself failed (mapping, register access, ...).
    #[error("unicorn: {0}")]
    Unicorn(String),
}

/// A `codegen_get` failure, carrying makemkvcon's own error code.
///
/// The code is kept as the unsigned reading, which is how these appear in the
/// wild (`0xFF04F006` and friends), so our failures are greppable against the
/// project's captures and decompilation notes.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message} (code 0x{code:08X})")]
pub struct CodegenError {
    /// makemkvcon's own error code (`ERR_*` in [`crate::consts`]).
    pub code: u32,
    /// What happened, in words.
    pub message: String,
}

impl CodegenError {
    /// Build one from a code and a message.
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
