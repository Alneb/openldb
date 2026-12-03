//! End-to-end proof of the ptrace machinery WITHOUT needing makemkvcon or a
//! drive: compile a tiny non-PIE C program whose `fillbuf(ctx,kp,sel,out)` fills
//! its 4th-argument (RCX) buffer -- structurally identical to MakeMKV's
//! `FUN_0069eef0(ctx,keyptr,sel,out)` -- call it in a loop, then trace it with
//! the real [`ldb_keydump::trace_hooks`] pointed at `fillbuf`'s address.
//!
//! This exercises every moving part the makemkvcon capture relies on:
//! fork+TRACEME+exec, entry breakpoint, reading the caller's return address off
//! the stack, the reference-counted return breakpoint, reading the out buffer
//! AFTER the function returns, stepping over the int3, and re-arming -- across
//! repeated calls. If this passes, the same code will read makemkvcon's keys.

use ldb_keydump::{trace_hooks, HookKind, HookSpec};
use std::process::Command;

/// Serialises the tracing tests in this binary. **Not tidiness — correctness.**
///
/// # The race, which is a real defect in the library and not in these tests
///
/// `trace_hooks` waits for its tracees with `waitpid(-1, …)`. Its comment says
/// "wait on ANY task in the traced group/tree", but `-1` does not mean that:
/// it means **any child of the calling process whatsoever**. So while one test
/// is tracing, it will happily reap the `cc` and `nm` subprocesses the OTHER
/// test spawned on a sibling thread — and that test's own `Command::output()`
/// then fails with `ECHILD "No child processes"`, because its child's status
/// was already collected by someone else.
///
/// MEASURED: 1 failure in 4 full-suite runs, always at the `nm` call, always
/// `Os { code: 10, kind: Uncategorized, message: "No child processes" }`. It
/// never reproduces when the test is run alone, which is exactly what made it
/// look like flakiness rather than a finding.
///
/// The lock makes this binary deterministic. It does **not** fix the library:
/// any program that calls `trace_hooks` while spawning unrelated subprocesses
/// has the same problem.
///
/// **How far that reaches, measured rather than assumed:** nothing outside this
/// crate calls `trace_hooks`, and `openldb` does not depend on `ldb-keydump` at
/// all — the only consumer is `bin/ldb-keydump`, which spawns no subprocess but
/// its own tracee. So the defect is **not reachable in production today**, and
/// what it actually bit was this test binary, where two tests run concurrently
/// in one process and each spawns `cc` and `nm`.
///
/// That is why the library is left alone: narrowing the wait is a real design
/// change (the wildcard wait is currently how a freshly cloned thread is
/// discovered at all) and it would be paid for a bug nothing can currently hit.
/// If `trace_hooks` ever gains a caller that spawns other children, this becomes
/// urgent. See `docs/CONSTANT-AUDIT.md` § "the flake that was not a flake".
static TRACER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take the tracer lock, surviving a poisoned mutex.
///
/// If the other test panicked while holding it, its assertion is the failure
/// worth reading; turning this one into a second, derived panic would bury it.
fn tracer_lock() -> std::sync::MutexGuard<'static, ()> {
    TRACER.lock().unwrap_or_else(|e| e.into_inner())
}

fn have_cc() -> bool {
    Command::new("cc")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// A fixture is absent: loud skip, strict failure under the gate.
fn missing(what: &str) {
    if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
        panic!("MISSING FIXTURE: {what} (LDB_STRICT_FIXTURES is set)");
    }
    eprintln!("SKIPPED: {what}; set LDB_STRICT_FIXTURES=1 to make this a failure");
}

#[test]
fn traces_a_toy_out_buffer_across_repeated_calls() {
    // Held for the whole test: the first subprocess spawned is
    // already at risk from a sibling test's tracer.
    let _tracer = tracer_lock();
    if !have_cc() {
        missing("a C compiler (`cc`)");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ldb_keydump_toy_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("toy.c");
    let bin = dir.join("toy");
    // -no-pie so fillbuf's link-time address == its runtime address (like the
    // non-PIE makemkvcon). noinline + a loop bound the compiler can't fold keeps
    // the call real. Each call writes a byte pattern that depends on `sel` so the
    // three captures are distinguishable.
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
__attribute__((noinline))
void fillbuf(void* ctx, void* kp, int sel, unsigned char* out){
    for (int i=0;i<16;i++) out[i] = (unsigned char)(0xA0 + i + sel);
    __asm__ volatile("" ::: "memory");
}
int main(int argc, char** argv){
    (void)argc;(void)argv;
    unsigned char b[16];
    for (int r=0;r<3;r++){ fillbuf((void*)0x1,(void*)0x2,r,b); printf("%02x\n", b[0]); }
    return 0;
}
"#,
    )
    .unwrap();
    let ok = Command::new("cc")
        .args(["-no-pie", "-O0", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap()
        .success();
    assert!(ok, "toy compile failed");

    // resolve fillbuf's absolute address from the symbol table
    let nm = Command::new("nm").arg(&bin).output().unwrap();
    let syms = String::from_utf8_lossy(&nm.stdout);
    let addr = syms
        .lines()
        .find(|l| l.ends_with(" T fillbuf") || l.ends_with(" t fillbuf"))
        .and_then(|l| l.split_whitespace().next())
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .expect("fillbuf symbol not found");

    let hooks = [HookSpec {
        addr,
        kind: HookKind::UnitKey,
    }];
    let cap = trace_hooks(bin.to_str().unwrap(), &[], &[], &hooks).expect("trace failed");

    // three calls, sel = 0,1,2 -> out[i] = 0xA0+i+sel
    let expect = |sel: u8| {
        let mut a = [0u8; 16];
        for (i, b) in a.iter_mut().enumerate() {
            *b = 0xA0u8.wrapping_add(i as u8).wrapping_add(sel);
        }
        a
    };
    assert_eq!(
        cap.unit_keys_masked.len(),
        3,
        "should capture all three calls"
    );
    assert_eq!(cap.unit_keys_masked[0], expect(0));
    assert_eq!(cap.unit_keys_masked[1], expect(1));
    assert_eq!(cap.unit_keys_masked[2], expect(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lane_unmask_matches_known_vectors() {
    // Synthetic masked -> clear pair for the [w0^w1, w1, w2^w3, w3] lane mask;
    // the expected bytes are the formula worked by hand. Real disc vectors
    // live in the untracked fixture and are exercised in ldb-hkd/ldb-unwrap.
    let masked = hex16("11111111222222223333333344444444");
    assert_eq!(
        hex(&ldb_keydump::lane_unmask(&masked)),
        "33333333222222227777777744444444"
    );
}

fn hex16(s: &str) -> [u8; 16] {
    let mut a = [0u8; 16];
    for (i, b) in a.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    a
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Harden the return-breakpoint bookkeeping against the nesting makemkvcon
/// actually shows: `FUN_0069ae90` (VUK) calls `FUN_0069eef0` (unit key) while its
/// own return breakpoint is still pending. Model it with an `outer(ctxlike)` that
/// calls `inner(out)` before returning; hook BOTH. Both captures must survive the
/// interleaving (inner's return breakpoint arms and disarms inside outer's).
#[test]
fn nested_hooks_interleave_correctly() {
    // Held for the whole test: the first subprocess spawned is
    // already at risk from a sibling test's tracer.
    let _tracer = tracer_lock();
    if !have_cc() {
        missing("a C compiler (`cc`)");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ldb_keydump_nest_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("nest.c");
    let bin = dir.join("nest");
    // `inner` fills its RCX (4th arg) buffer -> a UnitKey hook.
    // `outer` takes ctx in RDI, calls inner, then writes ctx+0x88 / ctx+0xa0 so a
    // Vuk hook (which reads exactly those offsets) sees known values.
    std::fs::write(
        &src,
        r#"
#include <stdio.h>
#include <string.h>
__attribute__((noinline))
void inner(void* a, void* b, int sel, unsigned char* out){
    for (int i=0;i<16;i++) out[i]=(unsigned char)(0x10+i+sel);
    __asm__ volatile("" ::: "memory");
}
__attribute__((noinline))
void outer(unsigned char* ctx, int sel){
    unsigned char buf[16];
    inner((void*)0,(void*)0,sel,buf);          // nested hooked call
    for (int i=0;i<16;i++) ctx[0x88+i]=(unsigned char)(0x40+i); // VUK
    for (int i=0;i<16;i++) ctx[0xa0+i]=(unsigned char)(0x70+i); // VID
    __asm__ volatile("" ::: "memory");
}
int main(void){
    static unsigned char ctx[0x100];
    for (int r=0;r<2;r++) outer(ctx, r);
    printf("%d\n", ctx[0x88]);
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        Command::new("cc")
            .args(["-no-pie", "-O0", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .unwrap()
            .success(),
        "nest compile failed"
    );

    let sym = |name: &str| {
        let nm = Command::new("nm").arg(&bin).output().unwrap();
        String::from_utf8_lossy(&nm.stdout)
            .lines()
            .find(|l| l.ends_with(&format!(" T {name}")) || l.ends_with(&format!(" t {name}")))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or_else(|| panic!("symbol {name} not found"))
    };
    let hooks = [
        HookSpec {
            addr: sym("inner"),
            kind: HookKind::UnitKey,
        },
        HookSpec {
            addr: sym("outer"),
            kind: HookKind::Vuk,
        },
    ];
    let cap = trace_hooks(bin.to_str().unwrap(), &[], &[], &hooks).expect("trace failed");

    // two outer() calls, each nesting one inner()
    assert_eq!(
        cap.unit_keys_masked.len(),
        2,
        "both nested inner() captured"
    );
    let mut e0 = [0u8; 16];
    for (i, b) in e0.iter_mut().enumerate() {
        *b = 0x10u8.wrapping_add(i as u8);
    }
    let mut e1 = [0u8; 16];
    for (i, b) in e1.iter_mut().enumerate() {
        *b = 0x11u8.wrapping_add(i as u8);
    }
    assert_eq!(cap.unit_keys_masked[0], e0);
    assert_eq!(cap.unit_keys_masked[1], e1);

    assert_eq!(cap.vuk_vid.len(), 2, "both outer() captured");
    for (vuk, vid) in &cap.vuk_vid {
        let mut evuk = [0u8; 16];
        for (i, b) in evuk.iter_mut().enumerate() {
            *b = 0x40u8.wrapping_add(i as u8);
        }
        let mut evid = [0u8; 16];
        for (i, b) in evid.iter_mut().enumerate() {
            *b = 0x70u8.wrapping_add(i as u8);
        }
        assert_eq!(*vuk, evuk);
        assert_eq!(*vid, evid);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
