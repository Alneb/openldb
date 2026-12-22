//! The disc as a whole: survey it, inventory its `/AACS`, and derive its keys.
//!
//! # Why this crate exists rather than the logic living in the binaries
//!
//! The user's instruction was explicit: *"do libraries and then the actual
//! executables just call those libraries"*. Everything here is a decision — what
//! the disc is, which id keys it, which route produced a key, whether that key
//! actually works — and every one is something another program should be able to
//! reach without re-implementing a CLI.

pub mod bdj_jar;
pub mod bdjo;
pub mod clpi;
pub mod css;
pub mod dvd;
pub mod extract;
pub mod ifo;
pub mod index;
pub mod mobj;
pub mod mpls;
pub mod retime;
pub mod rip;
pub mod titles;
pub mod tracks;
pub mod verify;

pub use ldb_hex::encode as hex;

mod aacs_files;
pub mod bus;
mod derive;
mod disc_titles;
mod protections;
mod trust;

pub use aacs_files::*;
pub use derive::*;
pub use disc_titles::*;
pub use protections::*;
pub use trust::*;
