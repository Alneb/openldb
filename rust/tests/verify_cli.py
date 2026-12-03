#!/usr/bin/env python3
"""Prove a refactor changed nothing, by running the real CLI against a real disc.

# Why this exists

The test suite does not reach the command preamble — the part of
`bin/ldb-disc/src/lib.rs` that resolves a drive, waits for the medium, settles
keys and opens a volume. That is precisely the code a de-spaghetti refactor
touches, so "329 tests pass" is not evidence about it. The only thing that is,
is running the commands against a disc and comparing the output to what the same
commands produced before.

That was done by hand for the `open_disc_fs`/`open_disc_content` refactor, and
doing it by hand went wrong immediately:

  * the first comparison reported **five confident `DIFFERS`** — because the
    shell's working directory had drifted into `rust/`, so the relative path to
    the binary did not exist and every "after" file contained
    `no existe el fichero o el directorio`. A plumbing failure wearing the
    costume of a real finding, which is this project's signature bug;
  * a second run failed because `disc ls /VIDEO_TS` is not the syntax
    (`--path` is), and the error looked like a behaviour change too.

Both are the same class of mistake and both are eliminated the same way: never
let the harness depend on where it was invoked from, and never compare output
that was never produced.

# Usage

    python3 rust/tests/verify_cli.py capture --device /dev/sr1 --tag before
    # ... make the change ...
    python3 rust/tests/verify_cli.py capture --device /dev/sr1 --tag after
    python3 rust/tests/verify_cli.py diff before after

`capture` builds first, refuses to run if the build fails, and records the git
revision alongside the output so a snapshot can always be traced to a tree.

# On normalisation

Some output is legitimately different every run: elapsed times, transfer rates,
and any progress bar. Comparing those raw would make every snapshot differ and
the tool useless — but blanking them silently would hide real changes. So the
volatile fields are replaced with a visible placeholder, the substitutions are
listed in `--verbose`, and everything else is compared byte for byte.
"""

import argparse
import pathlib
import re
import subprocess
import sys

# The repo, from THIS FILE's location. Never from the working directory: the
# whole reason the manual comparison produced five false DIFFERS.
RS = pathlib.Path(__file__).resolve().parent.parent
REPO = RS.parent
SNAPS = RS / "target" / "cli-snapshots"

# Each entry is (name, [args...]). Args are a LIST, never a string to be split:
# in zsh an unquoted variable does not word-split, so `$cmd` with spaces arrives
# as a single argument -- which is how `disc info` once became one unknown
# command and returned exit 2 for reasons that had nothing to do with the code.
COMMANDS = [
    ("info", ["disc", "info"]),
    ("info_json", ["--json", "disc", "info"]),
    ("titles", ["disc", "titles"]),
    ("titles_json", ["--json", "disc", "titles"]),
    ("ls_root", ["disc", "ls"]),
    ("ls_video_ts", ["disc", "ls", "--path", "/VIDEO_TS"]),
    ("ls_bdmv", ["disc", "ls", "--path", "/BDMV"]),
]

# Volatile output: true every run, and never a behaviour change.
NOISE = [
    (re.compile(r"in \d+\.\d+s"), "in <T>s"),
    (re.compile(r"\d+\.\d+ [kMG]?B/s"), "<RATE>"),
    (re.compile(r"\d+ B/s"), "<RATE>"),
    (re.compile(r"\(\d+\.\d+x [A-Za-z-]+\)"), "(<MULT>)"),
    (re.compile(r"ready after \d+s"), "ready after <T>s"),
    (re.compile(r"waiting up to \d+s"), "waiting up to <T>s"),
]


def binary() -> pathlib.Path:
    return RS / "target" / "release" / "openldb"


def normalise(text: str, verbose: bool = False) -> str:
    for pattern, placeholder in NOISE:
        if verbose:
            hits = pattern.findall(text)
            if hits:
                print(f"    normalised {len(hits)}x {pattern.pattern}")
        text = pattern.sub(placeholder, text)
    return text


def cmd_capture(args) -> int:
    print(f"[verify] building (a snapshot of a stale binary is worse than none)")
    build = subprocess.run(
        ["cargo", "build", "--release"], cwd=RS, capture_output=True, text=True
    )
    if build.returncode != 0:
        print("[verify] BUILD FAILED -- refusing to capture", file=sys.stderr)
        print(build.stderr[-2000:], file=sys.stderr)
        return 1
    exe = binary()
    if not exe.is_file():
        # The exact failure that produced five false DIFFERS, now fatal.
        print(f"[verify] no binary at {exe} -- refusing to capture", file=sys.stderr)
        return 1

    out = SNAPS / args.tag
    out.mkdir(parents=True, exist_ok=True)
    rev = subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], cwd=REPO, capture_output=True, text=True
    ).stdout.strip()
    (out / "REVISION").write_text(f"{rev}\ndevice={args.device}\n")
    print(f"[verify] snapshot '{args.tag}' at {rev}, device {args.device}")

    for name, argv in COMMANDS:
        full = [str(exe), "--device", args.device, "-y", *argv]
        p = subprocess.run(full, capture_output=True, text=True, timeout=args.timeout)
        body = f"$ openldb --device <DEV> -y {' '.join(argv)}\n[exit {p.returncode}]\n{p.stdout}{p.stderr}"
        (out / f"{name}.txt").write_text(normalise(body, args.verbose))
        print(f"    {name:<14} exit {p.returncode}, {len(body)} B")
    print(f"[verify] wrote {out}")
    return 0


def cmd_diff(args) -> int:
    a, b = SNAPS / args.before, SNAPS / args.after
    for d in (a, b):
        if not d.is_dir():
            print(f"[verify] no snapshot at {d}", file=sys.stderr)
            return 1
    print(f"[verify] {args.before} ({(a/'REVISION').read_text().split()[0]}) "
          f"vs {args.after} ({(b/'REVISION').read_text().split()[0]})")

    names = sorted({p.name for p in a.glob("*.txt")} | {p.name for p in b.glob("*.txt")})
    if not names:
        # An empty comparison must never read as success.
        print("[verify] NOTHING TO COMPARE -- the snapshots are empty", file=sys.stderr)
        return 1
    differing = 0
    for n in names:
        fa, fb = a / n, b / n
        if not fa.is_file() or not fb.is_file():
            print(f"  MISSING    {n}")
            differing += 1
            continue
        ta, tb = fa.read_text(), fb.read_text()
        if ta == tb:
            print(f"  identical  {n}")
        else:
            differing += 1
            print(f"  DIFFERS    {n}")
            import difflib
            for line in list(difflib.unified_diff(
                ta.splitlines(), tb.splitlines(), args.before, args.after, lineterm=""
            ))[:args.context]:
                print(f"      {line}")
    print(f"[verify] {len(names) - differing}/{len(names)} identical, {differing} differing")
    return 1 if differing else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="what", required=True)

    c = sub.add_parser("capture", help="run every command and save the output")
    c.add_argument("--device", required=True, help="e.g. /dev/sr1")
    c.add_argument("--tag", required=True, help="a name for this snapshot, e.g. 'before'")
    c.add_argument("--timeout", type=int, default=600)
    c.add_argument("-v", "--verbose", action="store_true")
    c.set_defaults(func=cmd_capture)

    d = sub.add_parser("diff", help="compare two snapshots")
    d.add_argument("before")
    d.add_argument("after")
    d.add_argument("--context", type=int, default=20, help="max diff lines per file")
    d.set_defaults(func=cmd_diff)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
