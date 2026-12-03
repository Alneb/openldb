# Documentation index

This is the index of the **public tree**, which is the Rust toolchain and the
pages a Rust reader needs. Every document linked here is part of the public
repository and resolves from this directory. The Python laboratory, the
research corpus under `data/`, MakeMKV's payload and all private memory
(`docs/memory/`: session logs, transcripts and topic notes) are **not
published**; see [PUBLISHING.md](PUBLISHING.md).

**New here?** [../README.md](../README.md) → [INSTALL.md](INSTALL.md) →
[REFACTOR-rust-port.md](REFACTOR-rust-port.md) →
[CLI-CONTRACT.md](CLI-CONTRACT.md).

The code lives in [`../rust/`](../rust/): 26 library crates and 10 `bin/`
packages, 36 workspace members.

---

## Repository-level documents

- [../README.md](../README.md) — the front page: what openldb does, the crates,
  the build and test commands, and the public CI scope.
- [INSTALL.md](INSTALL.md) — a fresh machine: dependencies, build, test, XDG
  paths, the store, and troubleshooting.
- [PUBLISHING.md](PUBLISHING.md) — what is public and what is not, the
  fresh-history procedure, the key-material scan, and what CI covers.

## The Rust toolchain

- [REFACTOR-rust-port.md](REFACTOR-rust-port.md) — the design: the layout rule
  (behaviour in libraries, binaries only parse and print), the invariants
  carried by types (`ReadyDrive`, `ArmedChannel`, `KeyVerdict`,
  `ExtractionKey`), the reporting rules, and what is deliberately not
  implemented.
- [CLI-CONTRACT.md](CLI-CONTRACT.md) — what a program driving
  `openldb --json` may rely on: NDJSON on stdout, progress lines, exit codes,
  schema versioning and non-interactive behaviour.
- [`../rust/Cargo.toml`](../rust/Cargo.toml) — the workspace manifest: the
  member list, the MSRV, and the licence and dependency notes.

## The CI workflow

- [`../.github/workflows/ci.yml`](../.github/workflows/ci.yml) — the Rust-only
  CI: build every target, run the data-free test set, and confirm the tree
  carries no non-Rust path or key material.

## Licence

- [`../COPYING`](../COPYING) — the GNU GPL version 3 text. The project is
  **GPL-3.0-or-later**.
- [`../COPYING.GPL-2`](../COPYING.GPL-2) — the GNU GPL version 2 text, carried
  for the GPLv2 components of the separate-process BD-J jar. It is not the
  licence of this project.

## What a public clone does not include

These are named so a reader does not mistake their absence for an oversight:

- **`docs/memory/`** — session logs, verbatim transcripts and the distilled
  topic notes. Private and excluded as a whole tree; some transcripts contain
  real key material.
- **`python/`** — the laboratory and the second implementation used as an
  oracle.
- **`data/`** — the research corpus: `sdf.bin`, the derived `openldb/1`
  dataset, drive records, captures and disc fixtures.
- **`makemkv/`, `whitebox/`, `sdf/`, `bin/`, `build/`** — MakeMKV's payload,
  everything derived from it, and the old laboratory's build helpers.
- **`docs/libredrive/`, `docs/keystore/`, `docs/makemkv/`, `docs/disc/`,
  `docs/spec/`, `docs/reference/`** — record-level research, engine notes and
  third-party specification text.
- **Every other `docs/` page** — the public tree carries only the five pages
  indexed above; the rest are private working documents.

The publisher's allowlist and the CI's tracked-path check both refuse these
paths. [PUBLISHING.md](PUBLISHING.md) gives the reasons.

_Updated in session-070 — 2026-12-02 (index aligned with the GPL-3.0-or-later public tree)._
