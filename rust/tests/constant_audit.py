#!/usr/bin/env python3
"""Task #6 — audit every constant of the AACS content IV's class.

# The question this answers

Not "is the value right" — reading a constant back off a specification proves
nothing about the code, and the AACS content IV was WRONG for months while
looking entirely reasonable. The question is the one that bug actually posed:

    if this constant were wrong, would anything fail?

The IV survived because the only test that touched it sampled TS sync bytes at
offsets `4 + 192k`, and none of those offsets ever landed in the one block the
wrong IV damaged. The test passed. The product was corrupt. A constant defended
only by a test that cannot see it is not defended at all.

# The method

Mutation. For each constant: change it to a wrong-but-plausible value of the
same type, run the test suite, and record whether anything failed. A constant
whose mutation the suite does not notice is a finding — it is being carried on
nothing but the care of whoever typed it.

This is deliberately mechanical rather than by eye. Reading a constant and
judging it "obviously covered" is exactly the reasoning that let the IV through.

Usage:  python3 rust/tests/constant_audit.py [--quick] [--only SUBSTRING]
"""

import argparse
import atexit
import json
import pathlib
import re
import signal
import subprocess
import sys
import time

RS = pathlib.Path(__file__).resolve().parent.parent

# (label, file, exact-substring-to-find, replacement, why-this-mutation)
#
# Each mutation is chosen to be the kind of mistake a person actually makes:
# one byte off, one entry off, a plausible neighbouring size. A mutation so
# violent that the crate stops compiling proves nothing, so none of these
# change a type or a length.
MUTATIONS = [
    # -- AACS: the class the IV belongs to ---------------------------------
    ("aacs/AACS_CONTENT_IV", "crates/ldb-aacs/src/crypto.rs",
     "0x0b, 0xa0, 0xf8, 0xdd", "0x0b, 0xa0, 0xf8, 0xdc",
     "one byte of the IV, the exact shape of the bug this audit exists for"),
    ("aacs/VERIFICATION_PREFIX", "crates/ldb-aacs/src/crypto.rs",
     "[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]",
     "[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEE]",
     "one byte of the value a decryption is CHECKED against"),
    ("aacs/ALIGNED_UNIT", "crates/ldb-aacs/src/crypto.rs",
     "ALIGNED_UNIT: usize = 6144", "ALIGNED_UNIT: usize = 6160",
     "the unit the cipher is applied over"),
    ("aacs/SOURCE_PACKET", "crates/ldb-aacs/src/crypto.rs",
     "SOURCE_PACKET: usize = 192", "SOURCE_PACKET: usize = 188",
     "192 vs the bare TS 188 -- the classic confusion"),
    ("aacs/CLEAR_PREFIX", "crates/ldb-aacs/src/crypto.rs",
     "CLEAR_PREFIX: usize = 16", "CLEAR_PREFIX: usize = 8",
     "how much of each unit is left in the clear"),
    ("aacs/TS_SYNC", "crates/ldb-aacs/src/crypto.rs",
     "TS_SYNC: u8 = 0x47", "TS_SYNC: u8 = 0x46",
     "the byte every verification looks for"),
    ("aacs/CPI_MASK", "crates/ldb-aacs/src/crypto.rs",
     "CPI_MASK: u8 = 0xC0", "CPI_MASK: u8 = 0x80",
     "which bits say a unit is encrypted -- half of them and 01-flagged units pass as clear"),
    ("aacs/BDAV_TIMECODE", "crates/ldb-aacs/src/crypto.rs",
     "BDAV_TIMECODE: usize = 4", "BDAV_TIMECODE: usize = 5",
     "where the sync byte is looked for before a unit is deciphered"),
    ("libredrive/NAMED_RECORD_KEY", "crates/ldb-libredrive/src/addressing.rs",
     "NAMED_RECORD_KEY: u16 = 0x003", "NAMED_RECORD_KEY: u16 = 0x004",
     "which record type a name may address -- 4 is the dictionaries"),

    # -- the open container ------------------------------------------------
    ("openldb/IV", "crates/ldb-openldb/src/container.rs",
     "0x6a, 0x05, 0x0f, 0x78,\n];", "0x6a, 0x05, 0x0f, 0x79,\n];",
     "one byte of the container IV"),
    ("openldb/REC_SIZE", "crates/ldb-openldb/src/container.rs",
     "REC_SIZE: usize = 48", "REC_SIZE: usize = 40",
     "the record stride -- a wrong stride reads a neighbouring field"),
    ("openldb/UNIT", "crates/ldb-openldb/src/container.rs",
     "UNIT: usize = 16", "UNIT: usize = 8",
     "the AES block quantum"),

    # -- CSS: the closest analogue to the IV on the DVD side ---------------
    ("css/SCRAMBLED_FROM", "crates/ldb-css/src/lib.rs",
     "SCRAMBLED_FROM: usize = 0x80", "SCRAMBLED_FROM: usize = 0x84",
     "where the keystream starts -- affects 4 bytes of 2048, an invisible slice"),
    ("css/DISC_KEY_ENTRIES", "crates/ldb-css/src/lib.rs",
     "DISC_KEY_ENTRIES: usize = 409", "DISC_KEY_ENTRIES: usize = 408",
     "one entry short: the last player-key position is never tried"),
    ("css/PACK_START", "crates/ldb-css/src/lib.rs",
     "[0x00, 0x00, 0x01, 0xBA]", "[0x00, 0x00, 0x01, 0xBB]",
     "the pack start code that makes the filesystem ineligible"),
    ("css/VARIANTS", "crates/ldb-css/src/auth.rs",
     "VARIANTS: usize = 32", "VARIANTS: usize = 31",
     "one drive variant never tried"),
    ("css/SECRET", "crates/ldb-css/src/auth.rs",
     "[0x55, 0xD6, 0xC4, 0xC5, 0x28]", "[0x55, 0xD6, 0xC4, 0xC5, 0x29]",
     "one byte of the authentication secret"),
    ("css/BITS", "crates/ldb-css/src/auth.rs",
     "BITS: usize = 30", "BITS: usize = 29",
     "the LFSR width"),
    ("css/UNSCRAMBLED_STREAM_IDS", "crates/ldb-css/src/crack.rs",
     "[0xbb, 0xbe, 0xbf]", "[0xba, 0xbe, 0xbf]",
     "which stream ids are known-plaintext for the crack"),
    ("css/AGREEMENTS_REQUIRED", "crates/ldb-css/src/crack.rs",
     "AGREEMENTS_REQUIRED: usize = 2", "AGREEMENTS_REQUIRED: usize = 1",
     "how many independent agreements before a cracked key is believed"),

    # -- BD+ ---------------------------------------------------------------
    ("bdplus/MEMORY_SIZE", "crates/ldb-bdplus/src/dlx.rs",
     "MEMORY_SIZE: usize = 0x40_0000", "MEMORY_SIZE: usize = 0x20_0000",
     "the VM's address space"),
    ("bdplus/START_ADDR", "crates/ldb-bdplus/src/dlx.rs",
     "START_ADDR: u32 = 0x1000", "START_ADDR: u32 = 0x1004",
     "where the VM begins executing"),
    ("bdplus/WATCHDOG_RELOAD", "crates/ldb-bdplus/src/dlx.rs",
     "WATCHDOG_RELOAD: i32 = 0xFA0", "WATCHDOG_RELOAD: i32 = 0xFA1",
     "the watchdog period"),
    ("bdplus/SUPPORTED_GENERATION", "crates/ldb-bdplus/src/svm.rs",
     "SUPPORTED_GENERATION: usize = 3", "SUPPORTED_GENERATION: usize = 2",
     "which BD+ generation is accepted"),
    ("bdplus/HEADER_LEN", "crates/ldb-bdplus/src/svm.rs",
     "HEADER_LEN: usize = 0x18", "HEADER_LEN: usize = 0x1C",
     "the SVM header size"),
    ("bdplus/MIN_AES_KEYS", "crates/ldb-bdplus/src/config.rs",
     "MIN_AES_KEYS: usize = 7", "MIN_AES_KEYS: usize = 6",
     "how many AES keys a config must carry"),

    # -- the DVD ids fixed in session-039, to prove the new tests bite -----
    ("dvd/VIDEO carriage", "crates/ldb-disc/src/rip.rs",
     "PsCarriage::Elementary(0xE0)", "PsCarriage::PrivateSubstream(0xE0)",
     "the namespace confusion that cost every DVD rip its video label"),
    ("dvd/SUBPICTURE carriage", "crates/ldb-disc/src/rip.rs",
     "PsCarriage::PrivateSubstream(0x20)", "PsCarriage::Elementary(0x20)",
     "the same confusion, the other way"),
]


def run(cmd, timeout=1800):
    return subprocess.run(cmd, cwd=RS, capture_output=True, text=True, timeout=timeout)


# Every file this process has mutated and not yet put back, so ANY exit path can
# restore them. Keyed by path, valued by the original text.
_DIRTY: dict[pathlib.Path, str] = {}


def _restore_all(*_args) -> None:
    """Put every mutated file back. Safe to call twice.

    # Why this is not just `finally:`

    It was `finally:` alone, and that is not enough. MEASURED: the sweep was
    killed by a harness timeout mid-run and left
    `AGREEMENTS_REQUIRED: usize = 1` committed-adjacent in the working tree --
    a silently sabotaged crate, in the one repository whose whole subject is
    values being quietly wrong. Python runs `finally:` for exceptions, not for
    SIGTERM, and a long sweep is exactly the thing something eventually kills.

    So: a signal handler and an atexit hook share this function, and the
    mutation is recorded BEFORE it is written.
    """
    for path, original in list(_DIRTY.items()):
        try:
            path.write_text(original)
        except OSError as e:  # pragma: no cover - last-ditch
            print(f"[audit] COULD NOT RESTORE {path}: {e}", file=sys.stderr)
        else:
            _DIRTY.pop(path, None)


def _install_guards() -> None:
    atexit.register(_restore_all)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, lambda *_: (_restore_all(), sys.exit(130)))
        except (ValueError, OSError):  # not all signals exist everywhere
            pass


def suite_result():
    """Run the suite. Returns (ok, summary) -- ok=True means NOTHING failed.

    A build failure counts as CAUGHT, and is the STRONGEST result available:
    the wrong value could not even be expressed.

    # Why the two failure kinds are told apart so carefully

    The first version of this function asked `^error(\\[|:)` and called any hit
    "did not compile". That is wrong, and wrong in the direction this whole
    project keeps getting burned by: when a test binary fails, cargo itself
    prints

        error: test failed, to rerun pass `-p ldb-css --test against_libdvdcss`

    at the start of a line. So every constant defended by a real, passing,
    failing-when-mutated TEST was being reported as defended by the COMPILER
    instead -- the measurement was describing the plumbing rather than the
    thing measured, which is the exact failure mode `CLAUDE.md` warns about and
    the exact shape of the IV bug this script exists to hunt.
    (`css/SCRAMBLED_FROM` was the tell: a `usize` changed from `0x80` to `0x84`
    cannot possibly stop a crate compiling.)

    Test results are therefore read FIRST, and only their absence is allowed to
    mean a build failure.
    """
    p = run(["cargo", "test", "--release", "--no-fail-fast"])
    both = p.stdout + p.stderr
    passed = failed = 0
    for m in re.finditer(r"test result: \w+\. (\d+) passed; (\d+) failed", both):
        passed += int(m.group(1))
        failed += int(m.group(2))
    if failed:
        names = re.findall(r"^test (\S+) \.\.\. FAILED", both, re.M)
        shown = ", ".join(sorted(set(names))[:3]) or "unnamed"
        return False, f"a test failed: {failed} ({shown})"
    # No failures reported. Either everything ran and passed, or nothing ran
    # because the tree does not build -- and those must not be confused.
    if re.search(r"error\[E\d+\]|error: could not compile", both):
        return False, "did not compile"
    if passed == 0:
        return False, "no tests ran (and no compile error found -- investigate)"
    return True, f"{passed} passed, nothing noticed"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", help="run only mutations whose label contains this")
    ap.add_argument("--out", default="constant_audit.json")
    args = ap.parse_args()

    _install_guards()
    todo = [m for m in MUTATIONS if not args.only or args.only in m[0]]

    print(f"[audit] baseline: the suite must be green before any mutation means anything")
    ok, summary = suite_result()
    if not ok:
        print(f"[audit] ABORT -- the baseline suite is not green: {summary}")
        return 1
    print(f"[audit] baseline {summary}\n")

    results = []
    for i, (label, rel, find, repl, why) in enumerate(todo, 1):
        path = RS / rel
        original = path.read_text()
        if find not in original:
            print(f"[{i}/{len(todo)}] {label:<28} SKIPPED -- pattern not found in {rel}")
            results.append({"label": label, "verdict": "SKIPPED",
                            "detail": f"pattern not found in {rel}", "why": why})
            continue
        if original.count(find) > 1:
            print(f"[{i}/{len(todo)}] {label:<28} SKIPPED -- pattern is not unique in {rel}")
            results.append({"label": label, "verdict": "SKIPPED",
                            "detail": f"pattern occurs {original.count(find)}x", "why": why})
            continue

        t0 = time.time()
        try:
            # Recorded BEFORE the write, so a kill between the two still
            # restores. See `_restore_all`.
            _DIRTY[path] = original
            path.write_text(original.replace(find, repl, 1))
            ok, summary = suite_result()
        finally:
            _restore_all()
        verdict = "UNDEFENDED" if ok else "caught"
        print(f"[{i}/{len(todo)}] {label:<28} {verdict:<11} {summary}  ({time.time()-t0:.0f}s)")
        results.append({"label": label, "file": rel, "mutation": f"{find} -> {repl}",
                        "why": why, "verdict": verdict, "detail": summary})

    out = RS / args.out
    out.write_text(json.dumps(results, indent=2) + "\n")
    undefended = [r for r in results if r["verdict"] == "UNDEFENDED"]
    print(f"\n[audit] {len(results)} mutations, {len(undefended)} UNDEFENDED -> {out}")
    for r in undefended:
        print(f"  - {r['label']}: {r['why']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
