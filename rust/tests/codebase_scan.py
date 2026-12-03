#!/usr/bin/env python3
"""Find code that is not wired where it should be, or written more than once.

# Why a tool and not a reading

Every defect this session found had the same two shapes, and BOTH were invisible
to inspection until something mechanical or live exposed them:

  * **Computed and not used.** The BD-J scan ran the disc's own Java, and its
    answer was printed and then ignored while the feature was picked by length —
    the exact thing the scan exists to prevent. `ldb_disc::rip::human` was a
    correct unit formatter that eight sites could not reach, so each re-derived a
    worse one. `ffmpeg`'s track plan never reached a concat input at all.
  * **Written more than once.** The ten-times-repeated disc preamble; two
    title-selection implementations; `ldb-net` reinventing `makemkv_dir`.

Reading the code did not catch any of them; a mutation sweep, a live disc and a
grep did. So this looks for the *shapes* rather than the instances:

  A. **Unreferenced public items** — a `pub` thing named nowhere but its own
     file. Either dead, or an owner nobody was told about (which is how eight
     sites came to hand-roll their own byte formatter).
  B. **Duplicated blocks** — the same normalised lines appearing twice.
  C. **Literals repeated across crates** — the same magic number in two places
     is two things to get wrong, and the constant audit is about exactly that.
  D. **Re-exported-but-bypassed helpers** — a helper exists AND callers hand-roll
     the thing it does.

Every finding is a CANDIDATE, not a verdict. Triage from this session, which is
what the list actually contains:

  * **Unwired owner** — the valuable kind. `rip::free_bytes` (disk guard, wired
    to one of two rip paths), `Ripped::has_ciphertext` (the exit code's correct
    criterion, uncalled), `command_line` (built to be printed, never printed).
    Fix by connecting it.
  * **Weaker twin of live logic** — `mobj::calls_object` answered a question the
    resolver twenty lines down answers better. Dangerous, because the next
    caller reaches for the short obvious one. Fix by deleting it.
  * **Faithful mirror of an external interface** — `wire::read_i64`,
    `Blob::long_at`. These mirror Java's `DataInput`/`Blob` and their
    COMPLETENESS is the point: deleting the unused half of a symmetric protocol
    makes the next message harder to add and the mapping harder to check
    against the thing it mirrors. Leave them.
  * **Genuine future API** — plausible, and the least common. Leave, but say so
    in a comment, because otherwise the next scan re-raises it.

A tool that cannot tell these apart is still worth having; it finds the
candidates and a person decides which kind each one is.

Usage:  python3 rust/tests/codebase_scan.py [--min-block 6] [--top 25]
"""

import argparse
import collections
import pathlib
import re
import sys

RS = pathlib.Path(__file__).resolve().parent.parent

PUB_ITEM = re.compile(
    r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(fn|struct|enum|trait|const|static|type)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)"
)
# A literal worth caring about: hex of 3+ digits, or a decimal of 3+ digits that
# is not a plain small number. Skips 0 and single bytes, which are everywhere.
LITERAL = re.compile(r"\b(0x[0-9a-fA-F]{3,}|[0-9][0-9_]{2,})\b")


def sources(include_tests: bool = False):
    for root in ("crates", "bin"):
        for p in sorted((RS / root).rglob("*.rs")):
            if not include_tests and ("/tests/" in str(p) or p.name == "build.rs"):
                continue
            yield p


def strip_noise(line: str) -> str:
    """Normalise a line for duplicate detection: no comments, no indentation."""
    line = re.sub(r"//.*$", "", line)
    return " ".join(line.split())


def crate_of(p: pathlib.Path) -> str:
    parts = p.relative_to(RS).parts
    return f"{parts[0]}/{parts[1]}" if len(parts) > 2 else str(p)



# ---------------------------------------------------------------------------
# SCAN-KEEP: recording a triage decision so the next scan does not re-raise it
# ---------------------------------------------------------------------------
#
# The docstring above says a deliberate keep should "say so in a comment,
# because otherwise the next scan re-raises it". Nothing read those comments, so
# it re-raised them anyway: `ldb_disc::index::all_bdj` carries a five-line
# explanation ending "noted so the scan does not re-raise it", and was on the
# list regardless.
#
# So the note is machine-readable now, and it must carry a REASON -- a bare
# suppression is how a scanner becomes decoration:
#
#     /// SCAN-KEEP: mirrors libbluray's BD_EVENT enum; completeness is the point.
#     pub const PLAYMARK: u32 = 21;
#
# Kept findings are NOT deleted, they are MOVED: the counts still print, and
# `--show-keeps` lists every one with its reason. A pile of keeps growing
# quietly is the failure this is meant to avoid, so it stays visible.
# Anchored at the start of the comment body, not merely "contains SCAN-KEEP".
# A doc comment explaining WHY something is deliberately left on the scan says
# the words too, and the unanchored version suppressed exactly such a comment
# the first time one was written.
KEEP_RE = re.compile(r"^(?:///|//|#\[[^\]]*\])?\s*SCAN-KEEP:\s*(.+?)\s*$")


def keep_reasons(files):
    """{name: reason} for every item marked SCAN-KEEP in its preceding comments.

    Looks upward from the declaration through the contiguous run of `///`, `//`
    and `#[...]` lines above it, which is where the explanation belongs -- next
    to the thing it explains, not in a list somewhere else that drifts.
    """
    keeps = {}
    for p in files:
        lines = p.read_text(errors="replace").splitlines()
        for n, line in enumerate(lines):
            m = PUB_ITEM.match(line)
            if not m:
                continue
            for j in range(n - 1, -1, -1):
                above = lines[j].strip()
                if not (above.startswith(("///", "//", "#["))):
                    break
                hit = KEEP_RE.search(above)
                if hit:
                    keeps[m.group(2)] = hit.group(1)
                    break
    return keeps


def detector_a(files):
    """Public items referenced nowhere outside the file that defines them."""
    defs = {}  # name -> (path, kind, line)
    for p in files:
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            m = PUB_ITEM.match(line)
            if m:
                defs.setdefault(m.group(2), (p, m.group(1), n))

    # One pass over every file (tests included: a test IS a caller), counting
    # OCCURRENCES rather than files.
    #
    # It counted files at first, asking "is this name mentioned outside the file
    # that defines it?" -- which reports a helper used ten times by its own
    # module as unused. `ldb_mmc::one_x_bytes_per_second` is called by
    # `describe_rate` three lines away and was on the list. Counting occurrences
    # and subtracting the definition asks the question that was meant: is this
    # name written down anywhere other than where it is declared?
    # SCAN-KEEP notes are stripped BEFORE counting. A keep reason that names
    # another item ("mirrors the same enum; see ANGLE") would otherwise count as
    # a reference and quietly drop that item off the list -- the finding would
    # vanish for the wrong reason, which is worse than never suppressing it.
    # Measured: three items disappeared this way the first time these notes were
    # written.
    counts = collections.Counter()
    for p in list(sources(include_tests=True)):
        text = "\n".join(l for l in p.read_text(errors="replace").splitlines()
                          if "SCAN-KEEP" not in l)
        for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text):
            if name in defs:
                counts[name] += 1

    out = []
    for name, (path, kind, line) in defs.items():
        # One occurrence is the declaration itself.
        if counts[name] <= 1:
            out.append((crate_of(path), f"{path.relative_to(RS)}:{line}", kind, name))
    return sorted(out)


def detector_d(files):
    """Public items with exactly ONE use — under-wired, not unused.

    # Why "one" is its own signal

    `rip::free_bytes` had exactly one call site. It is the disk-space guard, its
    own documentation records the outage that produced it (a rip filled a 6.7 GB
    tmpfs and every later command in that shell failed with an empty message),
    and it had been wired into the Blu-ray rip and **only** the Blu-ray rip. The
    DVD rip could still fill a disk in precisely the way the incident describes.

    Zero uses says "dead or unreachable". ONE use says something sharper: this
    was written for a general problem and connected to one instance of it. That
    is where a guard goes missing from half its callers, and no compiler,
    clippy lint or test will ever mention it.

    Noisier than detector A by nature — plenty of things legitimately have one
    caller — so it is reported last and reads as a question, not a verdict.
    """
    defs = {}
    for p in files:
        for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
            m = PUB_ITEM.match(line)
            if m and m.group(1) == "fn":
                defs.setdefault(m.group(2), (p, n))
    counts = collections.Counter()
    for p in list(sources(include_tests=True)):
        # SCAN-KEEP notes stripped before counting, for the reason given in
        # detector_a: a note that names another item would count as a use of it.
        text = "\n".join(l for l in p.read_text(errors="replace").splitlines()
                          if "SCAN-KEEP" not in l)
        for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text):
            if name in defs:
                counts[name] += 1
    return sorted(
        (crate_of(path), f"{path.relative_to(RS)}:{line}", name)
        for name, (path, line) in defs.items()
        if counts[name] == 2
    )


def detector_b(files, min_block):
    """The same normalised block appearing more than once."""
    blocks = collections.defaultdict(list)
    for p in files:
        lines = [strip_noise(l) for l in p.read_text(errors="replace").splitlines()]
        for i in range(len(lines) - min_block + 1):
            win = lines[i:i + min_block]
            # Ignore windows that are mostly punctuation, blank, or `use` lines:
            # those repeat harmlessly everywhere.
            meaty = [l for l in win if len(l) > 12 and not l.startswith(("use ", "#[", "}"))]
            if len(meaty) < min_block - 1:
                continue
            blocks["\n".join(win)].append((p, i + 1))
    out = []
    for body, hits in blocks.items():
        if len(hits) < 2:
            continue
        # Overlapping windows of one long repeat are one finding, not many.
        spread = {(p, n // 50) for p, n in hits}
        if len(spread) < 2:
            continue
        out.append((len(hits), body.splitlines()[0][:70],
                    [f"{p.relative_to(RS)}:{n}" for p, n in hits[:4]]))
    return sorted(out, reverse=True)


def detector_c(files):
    """The same conspicuous literal in more than one crate.

    # Its premise, and where the premise fails

    "One number in two crates is two things to get wrong" — which found
    `SOURCE_PACKET = 192` declared in both `ldb-aacs` and `ldb-disc::clpi`, and
    `SECTOR = 2048` in both `ldb-css` and `ldb-disc::ifo`. Real, and both fixed.

    But a number can be the same by COINCIDENCE. `0x100` tops this list and is
    a false positive throughout: in `ldb-disc::ifo` it is the MPEG start-code
    prefix that distinguishes an elementary stream id from a substream id; in
    `ldb-css` it is a bit set while seeding an LFSR. Nothing connects them and
    consolidating them would be actively wrong.

    So this detector needs the most human judgement of the four, and the hits
    worth acting on share a shape: the same number appearing next to the same
    WORD (a size, a stride, a packet length), not merely the same digits.
    """
    where = collections.defaultdict(set)
    for p in files:
        for line in p.read_text(errors="replace").splitlines():
            s = strip_noise(line)
            if not s or s.startswith("///"):
                continue
            for lit in LITERAL.findall(s):
                where[lit].add((crate_of(p), str(p.relative_to(RS))))
    out = []
    for lit, places in where.items():
        crates = {c for c, _ in places}
        if len(crates) >= 2:
            out.append((len(places), lit, sorted({f for _, f in places})[:4]))
    return sorted(out, reverse=True)



# The log-line budget, in characters of RENDERED output including the `[tag] `.
#
# Set from the user's own review of a real run: three lines were quoted back with
# "they are too verbose you should not use sentences this long". A log line is a
# statement of what happened; the reasoning behind it belongs in the doc comment
# on the code that emits it, where it can be as long as it needs to be and costs
# the reader nothing at run time.
LOG_BUDGET = 72


def rendered_log(lit: str) -> str:
    """What a Rust string literal actually PRINTS.

    A `\\` at end of line eats the newline and the next line's indentation, so a
    literal that looks like four tidy short lines in source prints as one
    196-character paragraph -- which is exactly how the long ones got written
    without anyone noticing. Format placeholders stand in as a short token,
    since their runtime width is unknowable here.
    """
    s = re.sub(r"\\\s*\n\s*", "", lit)
    s = s.replace('\\"', '"').replace("\\'", "'")
    return re.sub(r"\{[^{}]*\}", "xxxx", s)


# Printed findings quote source text, and that text can contain the marker the
# gate treats as a skip. The gate fails a stage on ANY such line even when the
# command exits 0, so a quote must show the words without reproducing the
# marker spelling: the token is lower-cased and split with a middle dot.
# `skip·ped:` matches none of the gate's three alternatives (a colon form, a
# bare upper-case token, or `(skipping`); the finding and its count are
# unchanged.
SKIP_WORD = re.compile(r"(?i)skip(?:ped|ping)?")


def inert(text: str) -> str:
    """Break skip-marker spellings in text quoted from a source file."""
    def repl(m: re.Match) -> str:
        w = m.group(0).lower()
        return "skip·" + w[4:]
    return SKIP_WORD.sub(repl, text)


def detector_e(files):
    """Log lines that print longer than LOG_BUDGET."""
    hits = []
    for f in files:
        src = f.read_text(errors="replace")
        for m in re.finditer(r'eprintln!\(\s*"((?:[^"\\]|\\.)*)"', src, re.S):
            for part in rendered_log(m.group(1)).split("\\n"):
                part = re.sub(r"\s+", " ", part).strip()
                if len(part) > LOG_BUDGET:
                    line = src[: m.start()].count("\n") + 1
                    hits.append((len(part), f"{f}:{line}", part))
    hits.sort(reverse=True)
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--show-keeps", action="store_true",
                    help="list every SCAN-KEEP finding with the reason given for it")
    ap.add_argument("--min-block", type=int, default=6)
    ap.add_argument("--top", type=int, default=25)
    args = ap.parse_args()
    files = list(sources())
    print(f"[scan] {len(files)} source files under crates/ and bin/\n")

    print("=" * 72)
    print("A. PUBLIC ITEMS NAMED NOWHERE ELSE")
    print("   Dead, or an owner nobody was told about -- which is how eight")
    print("   sites came to hand-roll a byte formatter that already existed.")
    print("=" * 72)
    keeps = keep_reasons(list(sources(include_tests=True)))
    a_all = detector_a(files)
    a = [t for t in a_all if t[3] not in keeps]
    a_kept = [t for t in a_all if t[3] in keeps]
    for crate, loc, kind, name in a[:args.top]:
        print(f"  {kind:<7} {name:<34} {loc}")
    print(f"  ... {len(a)} total" + (f"  ({len(a_kept)} kept, see --show-keeps)" if a_kept else "") + "\n")

    print("=" * 72)
    print(f"B. BLOCKS OF >={args.min_block} LINES APPEARING MORE THAN ONCE")
    print("=" * 72)
    b = detector_b(files, args.min_block)
    for count, first, locs in b[:args.top]:
        print(f"  x{count}  {inert(first)}")
        print(f"        {', '.join(locs)}")
    print(f"  ... {len(b)} total\n")

    print("=" * 72)
    print("C. CONSPICUOUS LITERALS IN MORE THAN ONE CRATE")
    print("=" * 72)
    c = detector_c(files)
    for count, lit, locs in c[:args.top]:
        print(f"  {lit:<14} in {count} place(s): {', '.join(locs)}")
    print(f"  ... {len(c)} total\n")

    print("=" * 72)
    print(f"E. LOG LINES PRINTING LONGER THAN {LOG_BUDGET} CHARS")
    print("   A log line is a statement, not a paragraph. The `why` goes in the")
    print("   doc comment on the emitting code, and the detail behind `-v`.")
    print("=" * 72)
    e = detector_e(files)
    for n, loc, part in e[:args.top]:
        print(f"  {n:>4}  {loc}")
        print(f"        {inert(part[:110])}")
    print(f"  ... {len(e)} total\n")

    print("=" * 72)
    print("D. PUBLIC FUNCTIONS WITH EXACTLY ONE USE")
    print("   Under-wired rather than unused: written for a general problem and")
    print("   connected to one instance of it. `rip::free_bytes` -- the")
    print("   disk-space guard -- sat here while the DVD rip checked nothing.")
    print("=" * 72)
    d_all = detector_d(files)
    d = [t for t in d_all if t[2] not in keeps]
    d_kept = [t for t in d_all if t[2] in keeps]
    for crate, loc, name in d[:args.top]:
        print(f"  {name:<34} {loc}")
    print(f"  ... {len(d)} total" + (f"  ({len(d_kept)} kept, see --show-keeps)" if d_kept else ""))
    if args.show_keeps:
        print("=" * 72)
        print("KEPT -- findings with a recorded reason, still counted, never hidden")
        print("=" * 72)
        for label, kept, namei in (("A", a_kept, 3), ("D", d_kept, 2)):
            for t in kept:
                print(f"  {label}  {t[namei]:<34} {t[1]}")
                print(f"       {inert(keeps[t[namei]])}")
        if not (a_kept or d_kept):
            print("  none")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
