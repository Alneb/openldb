// Unicorn's x86 TCG helpers use 128-bit atomics (cmpxchg16b), so anything that
// links the x86 arch pulls in `__atomic_*_16` from libatomic. ldb-evm1 (ARM only)
// never references these, so this is scoped to this crate.
fn main() {
    println!("cargo:rustc-link-lib=dylib=atomic");
}
