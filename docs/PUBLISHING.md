# Publishing this repository

**Status: nothing has been published, no public remote exists, and nothing has
been pushed.** This page is the procedure and the review rules. The working
history in the private checkout must stay private until every item under
[Before you push](#before-you-push) is answered.

The public repository is a **new repository with one commit**. It shares no
object with the private history.

---

## What the public repository is

The public tree is the **Rust toolchain and the documents a Rust reader needs**:

| included | why |
|---|---|
| `README.md` | the front page: what the toolchain does, the crates, build and test commands |
| `COPYING`, `COPYING.GPL-2` | the GPLv3 text for this project, and the GPLv2 text for the BD-J jar's GPLv2 components |
| `rust/` | the runtime: the 36-member workspace, its tests and small synthetic fixtures |
| `docs/INDEX.md` | the index of exactly the documents that are public |
| `docs/INSTALL.md` | fresh machine to a built, tested toolchain |
| `docs/PUBLISHING.md` | this page |
| `docs/REFACTOR-rust-port.md` | the Rust design: layout rule, invariants, deliberate omissions |
| `docs/CLI-CONTRACT.md` | what a caller of `openldb --json` may rely on |
| `.github/workflows/ci.yml` | the Rust-only CI |
| `.gitignore` | so a later clone does not accidentally add stores, drivers or captures |

`rust/` includes the workspace `Cargo.toml` and `Cargo.lock`. The lockfile is
tracked because the workspace ships executables; without it "it worked here"
stops meaning anything.

Vendor-derived tables are generated, never shipped: `ldb-wb`'s 24 lookup banks,
the round-key consts and the output salt are extracted from the user's
installed `makemkvcon` by `ldb-wbgen` at first use, and cached under
`$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin`.
`rust/crates/ldb-wb/src/tables.rs` is gitignored and absent from the public
tree; the same applies to the raw walk blobs. The publisher denies that exact
path by name and, for a real (`--out`) publication, refuses a revision that
still tracks it rather than silently omitting it; `--dry-run` names the path
and prints the filtered manifest.

The boundary is a product decision: a public clone must build and test with
only published files and public system packages. A test that needs a licensed
artefact prints an explicit `SKIPPED:` line instead.

## Licence

The project is **GPL-3.0-or-later**. `COPYING` is the GNU GPL version 3 text and
`rust/Cargo.toml` declares the same licence for every workspace crate.

`COPYING.GPL-2` is not the project licence. It accompanies the BD-J server jar,
which is embedded by default and runs as a **separate process** over a socket.
Its third-party components include GPLv2-only material (OpenJDK with the
Classpath exception) and LGPL-2.1 material (libbluray's BD-J stack), and those
components keep their own licences. The separate-process arrangement is
aggregation rather than combination; `ldb-blues/no-embed-blues` opts out of
embedding and locates an installed jar instead.

## Why a fresh history, not a filtered one

The private working history contains MakeMKV's key store, captured AES key
dumps, process-memory traces, vendor firmware packs, and MakeMKV's decrypted
and decompiled payload. Most session transcripts that hold real Device and
Processing keys are untracked and gitignored; seven curated summaries were
committed before that rule existed and are still tracked by accident. Either
way, all of `docs/memory/` is excluded from publication, and the tracked
artefacts are already enough that the private history can never be published.
A key that has been in a commit is not removed by a later `git rm`: it is still
in the pack, in every clone that has the old branch, and in the host's object
store once pushed. Rewriting the private history would also destroy the research record
this project still depends on.

So the public tree is a new repository with one commit. It shares no object
with the private history. `docs/scripts/publish-public.sh` (maintainer tooling,
not part of the public tree) builds it from an explicit allowlist at a chosen
revision and refuses to commit a tree that contains the shape of key material.

## What is excluded, and why

| excluded | why |
|---|---|
| **all of `docs/memory/`** | session logs, verbatim transcripts and topic notes. Three transcripts contain real Device/Processing keys; the rule is that no transcript is ever published. Excluded as a whole tree, not file by file, so a new topic file cannot leak by being added. |
| `python/` | the laboratory: the engine reconstruction, capture trees, stores, the patched `makemkvcon` tracer, and the second implementation used as an oracle. Private research, not the public toolchain. |
| `data/` | the research corpus: MakeMKV's encrypted `sdf.bin`, the derived `openldb/1` dataset, decoded per-drive records, drive captures and a retail-disc skeleton. None of it is code, and none of it is asserted redistributable. |
| `makemkv/`, `whitebox/`, `sdf/`, `bin/`, `build/` | MakeMKV's proprietary binaries and everything derived from them: decompilations, engine traces, warm cores, decoded key dumps, vendor firmware, and the old laboratory's helpers. Not ours. |
| `docs/libredrive/`, `docs/keystore/`, `docs/makemkv/`, `docs/disc/`, `docs/spec/` | record-level and engine research that quotes real capture material, per-drive Volume IDs, HKD payloads and decompiled addresses. Not Rust design. |
| `docs/reference/` | extracted text of an AACS LA specification; third-party copyright |
| `rust/target/` | build output |
| `*.so`, `*.jar`, `*.class`, `*.zip`, `*.tgz`, `*.AppImage`, `*.jsonl` | compiled or captured artefacts; the build creates what it needs |
| large `*.bin`/`*.img`/`*.pem`/`*.der` | captured or derived blobs; only small synthetic test fixtures are public |

**The white-box blobs.** The `walk17_*` and `walk184gate_*` blobs are decoded
from shipped MakeMKV binaries. They are MakeMKV-derived payload, so the
publisher excludes them by name and size, and the modules that embed them sit
behind the non-default features `walk17-blobs` and `walk184gate-blobs`. The
public build and CI compile `ldb-wb` with no blobs on disk. They are gitignored;
never commit them.

A name-based ignore rule does not untrack a file that is already in the private
index. The script does not publish the whole tree, so the exclusions are
enforced on the public side regardless.

Published documents do not link into excluded trees. Their `_Updated in_`
trailers are plain text (no session link), and `docs/INDEX.md` indexes only what
a public clone actually carries.

## The key-material scan

The known real values are not in the script. They live in an **untracked,
gitignored** publisher secret list in the private checkout: one 31-, 32- or
40-hex value per line (the 31 is a truncated capture fragment), the MakeMKV
licence `app_Key` (a longer base64url token), and `#` comments allowed. Without
that file — or with fewer than 101 values (the current measured list is exactly
101: 100 hex values plus the licence key, so deleting an entry refuses), or any
line that is neither of those shapes — every run, **including `--dry-run`**,
refuses before printing the manifest. That is a content check, not a presence
check: deleting entries to get a build through is the one thing the guard is
designed to make visible.

Before `git init`, the extracted tree is scanned and the build **fails** when it
finds:

- a private key header (`BEGIN … PRIVATE KEY`);
- **any** known real value from the secret list, in any file, text or binary
  (`grep -a` scans true binary files too, but it matches the value's ASCII hex
  form only; a small renamed binary storing the same value as raw bytes is a
  residual risk the review step must cover);
- a keydb/catalogue row or a `DEVICE_KEY`/`PROCESSING_KEY` shaped value outside
  tests and docs (inside them it is printed for review);
- any `.cfg`, `.txt` or `.json` holding a key-shaped row; the scan flags any
  match, with no count threshold;
- a forbidden name (`keydb.cfg`, `keystore.json`, `_private_data*`, `keys17*`,
  `hkd_decoded*`, `seed_key*`, `*.vuk`, `*.jsonl`, `capture/`, the generated
  `ldb-wb/src/tables.rs`, the `walk17_*`/`walk184gate_*` blobs, large binaries,
  …), which the allowlist already removed. A run that still finds one at the
  revision being published **refuses** rather than extracting a tree that
  silently omits it; `--dry-run` reports the same paths and lets you review
  the filtered manifest.

A scan *error* (grep exit above 1: an I/O or pattern failure) aborts the run
rather than reading as "no match", and a failed or interrupted run removes the
partial extracted tree.

The publisher also asserts that **no manifest path is a non-Rust path**: any
entry under `python/`, `data/`, `makemkv/`, `whitebox/`, `sdf/`, `bin/`,
`build/`, `docs/memory/`, `docs/libredrive/`, `docs/keystore/`,
`docs/makemkv/`, `docs/disc/`, `docs/spec/` or `docs/reference/` is a refusal.
This is a separate guard, so widening the allowlist cannot silently reintroduce
the laboratory or the corpus.

Rust tests keep **synthetic** rows (`DEADBEEF`, `FEEDFACE`); the scan is a
backstop, not a proof. Read the review list, and keep the rule "no key material
in the repository" in front of it. Real per-disc vectors used by private tests
live under `data/`, which is excluded as a whole.

## Procedure A — a new public repository (recommended)

Prerequisites: a clean, committed private tree at the revision you mean to
publish, `git`, (for validation) `actionlint`, and the untracked publisher
secret list described above.

```sh
# 0. Commit the work first. The script publishes a revision, not the working
#    tree. If INCLUDE paths have uncommitted changes, --out refuses (fail
#    closed); --dry-run still prints the revision it would publish. The CI
#    workflow and the publisher itself must be tracked at that revision to
#    appear in the tree.
git status --short
git log -1 --oneline

# 1. Review the full manifest and the deny-list count. Writes nothing.
docs/scripts/publish-public.sh --dry-run

# 2. Build the single-commit tree in a temporary directory. It refuses (and
#    removes the extracted tree) if a known value or a forbidden name appears.
docs/scripts/publish-public.sh --out /tmp/openldb-public

# 3. Prove what was built.
git -C /tmp/openldb-public log --oneline          # exactly one commit
git -C /tmp/openldb-public rev-list --count HEAD  # 1
git -C /tmp/openldb-public ls-files | wc -l
git -C /tmp/openldb-public ls-files | grep -E '^(python|data|makemkv|whitebox|sdf|bin|build|docs/memory)/' && echo LEAK
git -C /tmp/openldb-public grep -nEi 'DEVICE_KEY|PROCESSING_KEY|HOST_PRIV_KEY|BEGIN .*PRIVATE KEY' || true
git -C /tmp/openldb-public status --short          # clean

# 4. Run the public CI commands from that tree, from a machine with the
#    system dependencies from docs/INSTALL.md.
cd /tmp/openldb-public/rust
cargo build --workspace --all-targets --release
cargo test --release --no-fail-fast \
  -p ldb-udf -p ldb-mmc -p ldb-ec -p ldb-hex \
  -p ldb-keystore -p ldb-keydump -p ldb-hkd -p ldb-hkd-cli \
  -p ldb-css -p ldb-bdplus -p ldb-aacs -p ldb-scsi \
  -p ldb -p ldb-cli -p ldb-play -p ldb-bdnav -p ldb-blues -p ldb-wb \
  -- --nocapture
cd /tmp/openldb-public

# 5. Check that every relative link in the published Markdown resolves inside
#    the tree, then lint the workflow.
actionlint .github/workflows/ci.yml

# 6. Create the remote and push ONLY this repository. The script never pushes.
git -C /tmp/openldb-public remote add origin git@github.com:OWNER/REPO.git
git -C /tmp/openldb-public push -u origin main
```

The first push is the irreversible step, and the only one that publishes
anything. Do not run it until every item under [Before you push](#before-you-push)
is answered.

### Procedure B — an orphan branch in the same repository

Valid if you must keep one repository, and acceptable *only* alongside a
separate remote that has never received the private history:

```sh
git fetch /tmp/openldb-public main:refs/heads/public
git push <public-remote> public:main
```

`git push` sends only objects reachable from `public`, so the private history is
not transferred. The source repository still contains it; never add a remote
that points at a public host from the private checkout, and never push a
wildcard refspec (`--all`, `--mirror`). Create the public repository empty;
importing the private one would copy its objects.

## Before you push

1. **The research data.** `data/` is excluded, and that is the current
   decision: it is not published. Publishing any of it later — the SDF
   container, the `openldb/1` dataset, drive captures, the disc skeleton — is a
   separate per-category decision. The real-key rows are not a decision: they
   must never be public.
2. **The repository name, owner, and badge URL.** Replace `OWNER/REPO` wherever
   the publisher adds a badge or remote. The public pages do not carry a
   placeholder badge.
3. **The CI scope.** The workflow runs the build and the data-free suites. It
   does not run the corpus-backed suites; do not describe it as the gate.
4. **The default branch.** The script names it `main`; the host may default to
   `master` for an existing account. Align the workflow triggers
   (`branches: [main, master]`) or rename the branch once, then remove the other
   trigger.
5. **Nothing else.** No secrets, tokens, deploy keys, or licensed artefacts are
   needed by the workflow; it uses the default `GITHUB_TOKEN` with
   `contents: read`.

## What CI covers, and what it does not

The workflow is honest about a limited claim:

| CI runs | CI does not run |
|---|---|
| `cargo build --workspace --all-targets --release` (every target compiles) | the corpus-backed integration suites: `ldb-disc`, `ldb-libredrive`, `ldb-evm1`, `ldb-openldb`, `ldb-sdf`, `ldb-ensure`, `ldb-net`, `ldb-unwrap`, `ldb-wbgen` |
| unit/integration tests for the data-free crates listed in the workflow, including `ldb-scsi` (its replay tests print `SKIPPED:` without captures) | any live drive, disc, MakeMKV installation or BD+ player image |
| a tracked-path check: no non-Rust tree, no key store, catalogue or captured key dump | the maintainer gate's strict fixture failure (`LDB_STRICT_FIXTURES=1`) |

The corpus-backed half is the maintainer gate, run from a private checkout where
`data/` exists. `docs/INSTALL.md` §4 names every suite and the expected output.
A public clone that wants more than CI's coverage must obtain its own `sdf.bin`
(from MakeMKV or `openldb store fetch --only sdf`), build the dataset, and
supply its own disc dumps; none of that is redistributed here.

## Updating the public repository

- **First publication:** one commit, built by the script.
- **Later updates:** ordinary commits on the public repository are fine; its
  history starts clean. Rebuilding with the script (`--ref <tag> --out DIR
  --force`) produces a fresh single commit and loses the public history; use it
  only if the history itself must be reset.
- **Rolling back a leak:** if key material ever reaches the public repo, remove
  the repository or rewrite it *and* rotate or invalidate the affected keys. A
  follow-up commit does not unpublish an object.

## A last check, in human terms

Before pushing, read the dry-run list and ask of every path: *did we write this,
or did MakeMKV, a disc, or a vendor write it?* If it is the second, it needs a
licensing rationale, and if it is key-shaped it needs to be absent. The script
enforces the mechanical part; the rationale is the publisher's.

_Updated in session-070 — 2026-12-02 (licence decided as GPL-3.0-or-later; publication rules tightened)._
