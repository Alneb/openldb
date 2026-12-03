//! **BD+** — the protection layer that ships a *program* instead of a key.
//!
//! AACS gives the player a key and the player decrypts. BD+ gives the player
//! **content code**: a program, in `/BDMV/AUXDATA/*.svm`, that the player runs
//! on a virtual machine of the disc's choosing. The program computes a
//! **conversion table** — a list of byte patches — and the player applies it to
//! the AACS-decrypted stream. So on a BD+ title a perfect key ladder still
//! yields video that does not play, and no amount of key work fixes it.
//!
//! That is why `titles` reports BD+ on the same screen as the title list: it is
//! not a separate subject, it is the reason a correct decryption is still
//! wrong.
//!
//! # Where this stands
//!
//! * [`dlx`] — **the VM**, complete and transcribed from libbdplus, and
//!   verified against it over 16,000 single-stepped instructions.
//! * [`svm`] — **the container**: the `.svm` header, the build date that
//!   serves as its version, and loading an image into a machine.
//! * [`segment`] — **the conversion table**: the `convtab.bin` wire format,
//!   the per-segment keys that open encrypted segments, the entry sanity
//!   check, and the patch application over a stream or a written file.
//!   Transcribed from `bdsvm/segment.c` and verified against it
//!   byte-for-byte (`tests/segments_against_libbdplus.rs`).
//! * [`convtab`] — **finding a disc's table on disk**, keyed — as libbdplus
//!   keys it — by the first 16 bytes of the disc's AACS media key.
//! * The traps that need a disc in a drive (reads, player identity, the
//!   persistent slots) are still not here. `docs/BDPLUS.md` records the
//!   whole shape and what each part needs.
//!
//! # The ceiling, stated up front
//!
//! **libbdplus itself supports only BD+ generations 1–3**, i.e. content code
//! built before August 2008. Everything from *Futurama: Bender's Game* onward
//! is untested there and its loader says so. So "matches the reference" is a
//! real claim about correctness and NOT a claim that a modern BD+ disc plays.
//! See [`svm::SUPPORTED_GENERATION`].
//!
//! # The licensed input
//!
//! BD+ content code interrogates the player it is running on, and it expects a
//! real one: a memory image of a licensed player, with its executable, its
//! name, its version and its keys. libbdplus calls this `vm0` and expects it in
//! `~/.config/bdplus/vm0`. It is BD+'s equivalent of AACS device keys — the one
//! input that cannot be derived from the disc — and this crate will read the
//! same directory rather than inventing a second convention.

#![forbid(unsafe_code)]

pub mod config;
pub mod convtab;
pub mod dlx;
pub mod segment;
pub mod sha1;
pub mod slot;
pub mod svm;
pub mod trap;
