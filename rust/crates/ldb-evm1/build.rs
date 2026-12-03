//! Link `libatomic`, because unicorn's x86 core needs it and nothing else asks.
//!
//! # Why this is a build script and not a `.cargo/config.toml`
//!
//! `unicorn-engine` is built with `arch_x86` for the session-030 engine port.
//! QEMU's x86 core uses 128-bit atomics (`atomic16_cmpxchg` in
//! `qemu/include/qemu/atomic128.h`), which gcc and clang lower to libatomic
//! calls on x86-64. Nothing in the Rust dependency graph asks for libatomic, so
//! `rust-lld` fails EVERY binary in the workspace with
//!
//! ```text
//! undefined symbol: __atomic_compare_exchange_16
//! ```
//!
//! The first fix was a workspace `rs/.cargo/config.toml`. That works — but cargo
//! discovers `.cargo/config.toml` from the CURRENT DIRECTORY, so
//! `cargo build --manifest-path rust/Cargo.toml` run from the repository root
//! silently loses the flag and the link fails again. Measured, not theorised:
//! that is exactly how it came back. A build script travels with the crate that
//! needs it and cannot be left behind by where someone was standing.
fn main() {
    // Harmless where libatomic is not needed: the linker drops an unused
    // library. Only emitted for the platforms that have the problem.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        println!("cargo:rustc-link-lib=dylib=atomic");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
