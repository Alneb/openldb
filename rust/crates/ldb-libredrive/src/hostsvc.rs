//! Record #1020 and ident `0x2008` — makemkvcon's own service context, as a
//! library.
//!
//! Ported from the measurements in `docs/libredrive/HOST-SERVICE.md` (the
//! selector map, §4) and `python/libredrive/hostsvc.py`. #1020 is reached by
//! the **bare 16-byte SHA-1 of `"makemkvcon"` with no drive salt at all** — no
//! drive addresses it, which is why every drive-driven search missed it.
//!
//! The call convention, from `FUN_00689f30`/`FUN_006897d0`: a **4-byte
//! little-endian selector** as the VM input; the answer capacity depends on the
//! selector (§4), and every selector has its own too-small code, so a bare
//! `0xFFxxxxxx` says which call site complained, never what went wrong.
//!
//! Selector 1 issues exactly one host-object service — `0xf62a`, create a
//! transfer object with id `0x10000000` — as a 16-byte pseudo-CDB
//! `00 00 2a f6 00 00 00 10 00 …`. makemkvcon answers it from the host-object
//! intercept (`FUN_006ba1b0`, see `ldb_scsi::HostObjectServices`); §7 of the
//! doc once recorded that CDB as "not a plausible vendor command" — the census
//! (session-055) closed the ambiguity: it is a well-formed service request.

use ldb_evm1::{CodegenContext, HostServices, VmHost};
use ldb_openldb::Sdf;
use ldb_scsi::Drive;

use crate::entries::ENTRY_HOST_SERVICES;
use crate::sdftool::resolve_named;

/// The name record #1020 answers to: its own 16-byte SHA-1, no salt.
pub const HOST_SERVICE_NAME: &str = "makemkvcon";

/// The selector map's answer sizes (`HOST-SERVICE.md` §4): selector 0/3/4 want
/// 4 bytes, selector 2 wants 32. A caller passing less gets that selector's
/// own too-small code, exactly as in makemkvcon.
pub const ANSWER_BYTES: [usize; 6] = [4, 0, 32, 4, 4, 0];

/// The second selector namespace: the request word is `0x0001_nnnn`, the high
/// half names the namespace and the low half the index.
///
/// The C layer's measured call sites: `FUN_00692f40` (objdump `0x592f40`) for
/// the six transport parameters, `FUN_00692040`/`FUN_006923a0` (`0x5920c5`,
/// `0x592436`) for `0x00010006`, and `FUN_006a3a60` (`0x5a3b51`) for
/// `0x00010007` — every one with capacity `0x1ff`.
pub const SELECTOR_NAMESPACE_BASE: u32 = 0x0001_0000;

/// The six transport parameters, in the order the binary asks for them
/// (`FUN_00692f40 @ 0x593042`, `0x5930b9`, `0x593127`, `0x593194`, `0x593201`,
/// `0x59326d`; every call uses capacity `0x1ff`). The binary stores them in a
/// network-settings object; their individual meanings are not established, so
/// they carry their indices, not invented names.
pub const TRANSPORT_PARAMETERS: [u32; 6] = [
    0x0001_0000,
    0x0001_0001,
    0x0001_0002,
    0x0001_0003,
    0x0001_0004,
    0x0001_0005,
];

/// `0x00010006` — the download key fetched at objdump `0x5920c5` and
/// `0x592436` (capacity `0x1ff`).
pub const HOST_SERVICE_QUERY: u32 = 0x0001_0006;

/// `0x00010007` — a one-byte answer, measured `1` (`0x5a3b51`, capacity
/// `0x1ff`). Its purpose is not established; the constant records the
/// measurement rather than guessing a name for it.
pub const HOST_SERVICE_FLAG: u32 = 0x0001_0007;

/// The capacity every C caller passes for a second-namespace string
/// (`FUN_00692f40`). The answer is a byte string; the caller NUL-terminates it
/// at the returned length, so a return of `<= 0` means "no string" rather than
/// a refusal.
pub const STRING_ANSWER_CAP: usize = 0x1ff;

/// The dispatcher's shared out-of-range code (`0xFF21A006`; record #1020's
/// evm1 image at VM `0x0c0fc`, used by every selector outside the two
/// namespaces).
pub const SELECTOR_OUT_OF_RANGE: u32 = 0xFF21_A006;

/// The context record #1020 runs in. Empty output: the record is
/// drive-independent (measured against a `NullDrive`, a live BU40N and a
/// locked BDR-UD04, with and without an identification sub-context).
pub struct HostServiceContext {
    payload: Vec<u8>,
}

/// Open #1020 by its bare hash. There is exactly one such record per
/// container; a container without one has no host-service context.
pub fn open_host_context(sdf: &Sdf) -> Option<HostServiceContext> {
    let hits = resolve_named(sdf, HOST_SERVICE_NAME, &[]);
    hits.first().map(|hit| HostServiceContext {
        payload: hit.payload.clone(),
    })
}

/// Run one selector: `codegen_get(ctx, 0x2008)` with the 4-byte selector as
/// the request. `Ok(answer)` on the record's own success; `Err(code)` is the
/// record's failure word (`0xFF1F1006`, `0xFF205006`, …) — a refusal with its
/// OWN code is an implemented service rejecting the input, not a dead record.
pub fn host_service(
    ctx: &mut HostServiceContext,
    drive: &mut dyn Drive,
    services: &mut dyn HostServices,
    selector: u32,
    out_cap: usize,
) -> Result<Vec<u8>, u32> {
    let mut inner = CodegenContext::new(ctx.payload.clone());
    // The session-object boundary, as on every VM run (`FUN_006ba1b0`).
    let mut objects = ldb_scsi::HostObjectServices::new(drive);
    let mut host = VmHost::new(&mut objects, services);
    // makemkvcon passes the request through ctx+0x40/+0x48 — the VM's input
    // buffer — which is `get`'s second argument here.
    match inner.get(
        ENTRY_HOST_SERVICES,
        &selector.to_le_bytes(),
        out_cap,
        &mut host,
    ) {
        Ok(answer) => Ok(answer),
        Err(e) => Err(e.code),
    }
}

/// Ask ident `0x2008` for a second-namespace string (`0x0001_nnnn`).
///
/// Only the string namespace is accepted; every other selector returns the
/// dispatcher's own out-of-range code without booting the record, because the
/// two namespaces answer different shapes and a caller must not mistake
/// selector 0's state word for a string.
///
/// The record is the authority for the bytes. Its dispatcher (record #1020's
/// evm1 image, selector dispatcher at VM `0x0c01c`) takes the high half
/// `0x0001` as the namespace, indexes a jump table at VM `0x0c060` for indices
/// `0..=7`, and answers an empty success for every other index in the
/// namespace. Indices 0 through 5 are six string pointers in the record's own
/// data (VM `0x42bfcc`..`0x42bfe0`) — all NULL in the shipped container, so
/// those six answers are empty; 6 answers `"c"` and 7 answers `"1"`. Nothing
/// here substitutes a value for an empty answer: a different container's
/// record supplies whatever it carries.
pub fn host_service_string(
    ctx: &mut HostServiceContext,
    drive: &mut dyn Drive,
    services: &mut dyn HostServices,
    selector: u32,
) -> Result<Vec<u8>, u32> {
    if selector & 0xFFFF_0000 != SELECTOR_NAMESPACE_BASE {
        return Err(SELECTOR_OUT_OF_RANGE);
    }
    host_service(ctx, drive, services, selector, STRING_ANSWER_CAP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ldb_evm1::MemoryItemStore;
    use ldb_scsi::{NullDrive, RecordingDrive};

    /// The committed open dataset, or the documented skip when it is absent.
    /// Only `NotFound` skips; an unreadable or malformed dataset still fails.
    fn sdf() -> Option<Sdf> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../data/libredrive/openldb");
        match ldb_openldb::load_sdf(&path) {
            Ok(sdf) => Some(sdf),
            Err(ldb_openldb::OpenLdbError::Open { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                if std::env::var_os("LDB_STRICT_FIXTURES").is_some() {
                    panic!(
                        "MISSING FIXTURE: {} (LDB_STRICT_FIXTURES is set)",
                        path.display()
                    );
                }
                eprintln!(
                    "SKIPPED: {} -- set LDB_STRICT_FIXTURES=1 to make a missing fixture a failure",
                    path.display()
                );
                None
            }
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }

    fn run(
        selector: u32,
        out_cap: usize,
    ) -> Option<(
        Result<Vec<u8>, u32>,
        ldb_scsi::RecordingDrive<NullDrive>,
    )> {
        let mut ctx = open_host_context(&sdf()?).expect("record #1020 must resolve by bare hash");
        let recorder = RecordingDrive::new(NullDrive);
        let mut services = MemoryItemStore::new();
        let mut recorder = recorder;
        let ans = host_service(&mut ctx, &mut recorder, &mut services, selector, out_cap);
        Some((ans, recorder))
    }

    fn run_string(selector: u32) -> Option<Result<Vec<u8>, u32>> {
        let mut ctx = open_host_context(&sdf()?).expect("record #1020 must resolve by bare hash");
        let mut drive = RecordingDrive::new(NullDrive);
        let mut services = MemoryItemStore::new();
        Some(host_service_string(
            &mut ctx,
            &mut drive,
            &mut services,
            selector,
        ))
    }

    /// §4, byte for byte.
    #[test]
    fn the_selector_map_matches_the_measurements() {
        let Some((a, _)) = run(0, 4) else { return };
        assert_eq!(a.unwrap(), vec![2, 0, 0, 0], "selector 0: the state word");
        let Some((a, _)) = run(2, 32) else { return };
        assert_eq!(a.unwrap(), vec![0u8; 32], "selector 2: 32 zero bytes");
        let Some((a, _)) = run(3, 4) else { return };
        assert_eq!(a.unwrap(), vec![2, 0, 0, 0], "selector 3: the same word");
        let Some((a, _)) = run(4, 4) else { return };
        assert_eq!(
            a.unwrap(),
            vec![2, 0, 0, 0],
            "selector 4: the same word, other path"
        );
    }

    #[test]
    fn each_selector_has_its_own_too_small_code() {
        let Some((a, _)) = run(0, 3) else { return };
        assert_eq!(a.unwrap_err(), 0xFF1F_1006, "selector 0 too small");
        let Some((a, _)) = run(2, 4) else { return };
        assert_eq!(
            a.unwrap_err(),
            0xFF20_5006,
            "selector 2 too small — capacity, not refusal"
        );
        let Some((a, _)) = run(6, 64) else { return };
        assert_eq!(
            a.unwrap_err(),
            SELECTOR_OUT_OF_RANGE,
            "selector 6: out of range"
        );
    }

    /// The selector values are the binary's own immediates: the six transport
    /// parameters at `0x593042`..`0x59326d`, the query at `0x5920c5`, the flag
    /// at `0x5a3b51` — every one with capacity `0x1ff`.
    #[test]
    fn the_second_namespace_selectors_are_the_binary_immediates() {
        assert_eq!(
            TRANSPORT_PARAMETERS,
            [
                0x0001_0000, 0x0001_0001, 0x0001_0002, 0x0001_0003, 0x0001_0004, 0x0001_0005
            ],
            "the six transport-parameter request words"
        );
        assert_eq!(HOST_SERVICE_QUERY, 0x0001_0006, "the registry lookup key");
        assert_eq!(HOST_SERVICE_FLAG, 0x0001_0007, "the one-byte flag");
        assert_eq!(SELECTOR_NAMESPACE_BASE, 0x0001_0000, "the namespace word");
        assert_eq!(STRING_ANSWER_CAP, 0x1ff, "the C caller's output capacity");
        assert_eq!(SELECTOR_OUT_OF_RANGE, 0xFF21_A006, "the shared refusal");
    }

    /// The answers, byte for byte, through record #1020's dispatcher (VM
    /// `0x0c01c`). The six transport slots are NULL in the record's data (VM
    /// `0x42bfcc`..`0x42bfe0`), so their answers are empty in this container;
    /// indices 6 and 7 are the one-byte literals at VM `0x27378` and `0x27073`.
    /// A container that populated the six slots would change only those rows.
    #[test]
    fn the_second_namespace_answers_pinned_bytes() {
        let expected: [(u32, &[u8]); 8] = [
            (0x0001_0000, b""),
            (0x0001_0001, b""),
            (0x0001_0002, b""),
            (0x0001_0003, b""),
            (0x0001_0004, b""),
            (0x0001_0005, b""),
            (0x0001_0006, b"c"),
            (0x0001_0007, b"1"),
        ];
        for (selector, want) in expected {
            let Some(got) = run_string(selector) else { return };
            assert_eq!(got.unwrap(), want, "selector {selector:#010x} answered differently");
        }
    }

    /// Index past the jump table (`cmp r2,#7; bls` at VM `0x0c048` falls
    /// through to the empty answer), so an unknown index in the namespace is a
    /// success with no bytes — not the out-of-range code.
    #[test]
    fn the_second_namespace_default_is_an_empty_success() {
        let Some(a) = run_string(0x0001_0008) else { return };
        assert!(a.unwrap().is_empty());
        let Some(a) = run_string(0x0001_ffff) else { return };
        assert!(a.unwrap().is_empty());
    }

    /// The string API serves one namespace only: the first namespace's state
    /// word must not be readable as a string, and an unheard-of namespace is
    /// the dispatcher's own refusal.
    #[test]
    fn the_string_query_rejects_every_other_namespace() {
        for selector in [0x0000_0000, 0x0000_0006, 0x0002_0000, 0xFFFF_0000] {
            let Some(got) = run_string(selector) else { return };
            assert_eq!(
                got.unwrap_err(),
                SELECTOR_OUT_OF_RANGE,
                "selector {selector:#010x}"
            );
        }
    }

    /// The regression that gives this module its reason: selector 1's request
    /// is a host-object service, answered by the intercept — it must never
    /// reach the drive as SCSI opcode 0.
    #[test]
    fn selector_1_issues_f62a_and_never_touches_the_drive() {
        let Some((a, recorder)) = run(1, 0) else { return };
        assert!(a.unwrap().is_empty(), "selector 1 answers 0 bytes");
        assert!(
            recorder.exchanges.is_empty(),
            "opcode 0 reached the drive: {:?}",
            recorder.exchanges
        );
    }
}
