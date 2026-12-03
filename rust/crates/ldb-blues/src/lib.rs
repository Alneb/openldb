//! **The host half of MakeMKV's BD-J emulation protocol.**
//!
//! # What this is for
//!
//! A Blu-ray whose titles are BD-J does not say in its filesystem which playlist
//! a title plays: the disc's own Java decides at run time. Measured on
//! MY_OWN_PRIVATE_IDAHO (session-033), all six of its BD-J objects set
//! `access_to_all` and name **zero** playlists, so `ldb-disc titles` can resolve
//! its HDMV titles exactly and can say nothing about the Java ones. The only way
//! to an answer is the one MakeMKV takes: run the disc's code.
//!
//! MakeMKV does that in a **separate JVM**. It ships `blues.jar` — "BLUES,
//! BD-Java emulation server", GPLv2, **with 986 `.java` sources inside the jar**
//! — which contains libbluray's BD-J stack (`org.videolan.*`), the HD Cookbook
//! BD-ROM readers (`net.java.bd.tools.*`), an HDMV interpreter (`hdmv.VM`) and a
//! sandbox that rewrites every class the disc loads. What MakeMKV does *not*
//! ship as source is the other end: the native host that starts that JVM, feeds
//! it the disc, and reads the answers back. **That half is what this crate is.**
//!
//! # The shape of it
//!
//! ```text
//!   ldb (Rust)                                    JVM (blues.jar, GPLv2)
//!   ----------                                    ----------------------
//!   listen on 127.0.0.1:0  ------ spawn ------->  blues.Main connect 127.0.0.1 <port>
//!   commands 1..7  ------------------------->     blues.Comm.processCommand
//!   answers to requests <-------------------      class bytes, file reads, dir lists
//! ```
//!
//! * [`wire`] — Java's serialization framing, which is all this protocol uses.
//! * [`blob`] — `blues.Blob`, the single message type.
//! * [`session`] — the seven commands and the loop that serves the JVM.
//! * [`jvm`] — starting `java` with `makemkvcon`'s own argv, taken from its
//!   decompiled launcher.
//!
//! # What it deliberately does not do
//!
//! Nothing here executes a disc's Java by itself, and nothing here is a BD-J
//! implementation. The sandbox, the class rewriting and the BD-J platform are
//! the jar's job; this crate is the host that jar talks to, and the disc-facing
//! backend (serving `/BDMV` out of a UDF volume) is the caller's.

pub mod blob;
pub mod bridge;
pub mod classes;
pub mod dirhost;
pub mod jvm;
pub mod scan;
pub mod session;
pub mod wire;

pub use blob::{Blob, BlobKind};
pub use bridge::Bridge;
pub use classes::ClassDir;
pub use dirhost::DirHost;
pub use jvm::{JvmError, JvmSetup};
pub use scan::{
    explore, play, scan, MenuOptions, Scan, ScanError, ScanOptions, TitleOptions, TitlePlays,
};
pub use session::{Blues, BluesError, DirEntry, FileStat, Host, PROTOCOL_VERSION};
