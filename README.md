# openldb

An open Blu-ray and DVD toolchain in Rust.

`openldb` talks to the drive and the disc directly. It opens MakeMKV's encrypted
LibreDrive drive database (`sdf.bin`), runs the ARM Thumb-2 VM that database's
records are written in, uploads the microcode a LibreDrive-capable drive expects,
reads the Volume ID, runs the AACS key ladder from the disc's own MKB or the
community catalogue, decrypts content, resolves titles by playlist duration, and
rips them to `.mkv`. On a UHD disc it can boot the disc's own BD-J Java and drive
it live without loading libaacs.

The project began as static reverse engineering of MakeMKV's Blu-ray handling.
The rule it is built on is **understand it, do not copy it**: a file that
reproduces the bytes without explaining them is a re-encoding, not a
reimplementation — it cannot be extended to a new drive, audited, or corrected
when it is wrong.

---

## What it does

| capability | what the toolchain does | main crates |
|---|---|---|
| **Decrypt** | Parses the drive container, supplies AACS 1.x device/processing keys, runs the MKB ladder, resolves CPS unit keys, removes the AACS content layer, handles bus encryption and CSS | `ldb-sdf`, `ldb-openldb`, `ldb-aacs`, `ldb-css`, `ldb-bdplus` |
| **Rip** | Resolves a disc's titles by summing playlist IN/OUT times, reads each clip, decrypts it, and muxes to `.mkv` with ffmpeg — streams are copied, never re-encoded | `ldb-disc`, `ldb-udf` |
| **Play** | Boots the disc's BD-J Java through libbluray and drives its menus and titles headlessly, with decryption served live from the drive | `ldb-blues`, `ldb-bdnav`, `ldb-play` |
| **Store** | Builds the open `openldb/1` dataset from `sdf.bin`, verifies it, rebuilds the original container byte-for-byte, and keeps the key store, catalogue and MKB cache | `ldb-openldb`, `ldb-ensure`, `ldb-keystore` |
| **Keys** | Reads the Volume ID, derives or validates VUKs and CPS unit keys, imports `keydb.cfg`, and writes what a disc teaches back to the store | `ldb-libredrive`, `ldb-aacs`, `ldb-keystore` |

No `makemkvcon`, `libaacs` or `libbdplus` is loaded. `openldb-play` uses
`libbluray` for navigation and BD-J, through a separate-process jar; `openldb`
itself does not link libbluray.

## Status

This is a working research toolchain, not a finished consumer ripper. It is
usable end to end on Blu-ray and DVD discs whose keys are available to it, and
every claim below names the crate or command that supports it. The honest
limits are in [Limitations](#limitations).

## Quick start

From the repository root:

```sh
cd rust
cargo build --release
target/release/openldb --help
```

`cargo build --release` builds all 36 workspace members and produces five
executables in `rust/target/release/`. System packages are listed in
[docs/INSTALL.md](docs/INSTALL.md); the short version is a C/C++ toolchain,
`cmake`, `pkg-config`, `libclang` and — for `openldb-play` — `libbluray`.

The offline half needs no drive, disc or MakeMKV licence. It obtains MakeMKV's
container from its update server (the signature is verified before the file is
written), builds the open dataset from it, and checks the result:

```sh
target/release/openldb store fetch --only sdf --yes
target/release/openldb store build --offline --yes --no-engine --only sdf
target/release/openldb store sdf verify
```

The last command prints one line per invariant and must end with `0 failed`.
A container-only dataset checks four invariants; a private checkout with drive
captures checks more. The dataset and the store both live in
`~/.config/openldb` by default; see
[Where files live](docs/INSTALL.md#5-where-files-live-xdg).

A drive and a disc are needed for the rest:

```sh
target/release/openldb drives
target/release/openldb titles --device /dev/sr0
target/release/openldb rip    --device /dev/sr0 --title 0 -o ~/rips

# Menu/BD-J playback is a separate binary; only it links libbluray.
target/release/openldb-play --device /dev/sr0
```

`openldb disc <verb>` is the old spelling of the drive and disc verbs and still
works.

## Build and test

```sh
cd rust

# Everything, including the menu player.
cargo build --release

# The command-line tool without libbluray.
cargo build --release -p openldb-cli
```

The workspace is Rust 2021 with `rust-version = "1.85"`. The public CI
(`.github/workflows/ci.yml`) builds every target and runs the data-free test
set:

```sh
cargo build --workspace --all-targets --release
cargo test --release --no-fail-fast \
  -p ldb-udf -p ldb-mmc -p ldb-ec -p ldb-hex \
  -p ldb-keystore -p ldb-keydump -p ldb-hkd -p ldb-hkd-cli \
  -p ldb-css -p ldb-bdplus -p ldb-aacs -p ldb-scsi \
  -p ldb -p ldb-cli -p ldb-play -p ldb-bdnav -p ldb-blues -p ldb-wb \
  -- --nocapture
```

There are two test scopes, and they are not interchangeable:

- **Data-free.** The command above. It uses inline vectors, small committed
  fixtures, or skips explicitly. It is what the public CI workflow reports.
- **Corpus-backed.** `ldb-disc`, `ldb-libredrive`, `ldb-evm1`, `ldb-openldb`,
  `ldb-sdf`, `ldb-ensure`, `ldb-net`, `ldb-unwrap` and `ldb-wbgen` need a research
  corpus, a licensed binary or real captures. Their tests compile on a public clone and print
  `SKIPPED: <path> — <how to obtain it>` when the input is absent.

A skip is a documented result, not a silent pass. `LDB_STRICT_FIXTURES=1` turns
every missing fixture into a failure; the maintainer gate exports it and also
fails on any printed `SKIP` line. A public clone is expected to run the
data-free set, not the gate.

There is no system installer. The binaries are self-contained apart from the
`libbluray` link in `openldb-play`; copy them from `rust/target/release/` onto
`$PATH`, or invoke them in place. All state lives under the XDG paths described
in [docs/INSTALL.md](docs/INSTALL.md).

## The command line

The front end splits the work by whether a drive is involved:

```text
openldb store …   no drive. Fetch and parse MakeMKV's files, import the
                  community catalogue, build and verify the store.
openldb <verb> …  a drive and/or disc. Identify, unlock, read, list, extract,
                  derive keys, rip.
```

### `openldb`

| group | verbs |
|---|---|
| drive | `drives`, `identify`, `status`, `plan-unlock`, `unlock`, `info`, `read`, `sdftool` |
| disc | `ls`, `cat`, `titles`, `aacs`, `vid`, `vuk`, `extract`, `dump`, `rip` |
| store | `store build`, `store sdf`, `store hkd`, `store aacs`, `store fetch`, `verify` |
| diagnostics | `test` (BD-J scan, HDMV disassembly, AKE, CSS, region, enforcement probe) |

`openldb --json` emits NDJSON on stdout. A command that produces a result
writes optional progress lines and then exactly one `{"type":"result",…}`
line carrying a versioned `schema`; `store build` narrates its stages on
stderr and reports through its exit code. Exit codes are
`0` ok, `1` a negative answer, `2` usage, `3` failed. The contract is
[docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md).

### The other executables

| binary | purpose |
|---|---|
| `openldb` | the command-line front end |
| `openldb-play` | the headless BD-J/menu player (the only libbluray consumer) |
| `ldb-keydump` | the ptrace tracer for MakeMKV's engine boundaries |
| `ldb-net` | the update-server client and protocol probes |
| `ldb-wbgen` | regenerates `ldb-wb`'s reduced lookup tables from a shipped `makemkvcon` |

The five `ldb-*` command packages under `rust/bin/` that are not executables —
`ldb-aacs`, `ldb-disc`, `ldb-hkd`, `ldb-sdf`, `ldb-sdftool` — are command
libraries; their verbs are subcommands of `openldb`.

## The workspace

`rust/` has 36 members: 26 library crates under `crates/` and 10 packages under
`bin/`. Behaviour lives in a library; a binary parses arguments and formats
output. `crates/ldb` is the facade a consumer depends on.

**Drive and container**

| crate | what it owns |
|---|---|
| `ldb-scsi` | SCSI transport, sense decoding, the readiness gate, drive enumeration |
| `ldb-openldb` | the `openldb/1` dataset and `sdf.bin`, behind one loader |
| `ldb-ensure` | the store-ensure pipeline: build what is missing and report why |
| `ldb-evm1` | the ARM Thumb-2 VM the drive records are written in |
| `ldb-libredrive` | identify → plan → arm → unlock → read the Volume ID |
| `ldb-sdf` | the dataset builder and container views |
| `ldb-mmc` | plain reads, capacity, profiles, the enforcement verdict |

**Disc and keys**

| crate | what it owns |
|---|---|
| `ldb-udf` | read-only UDF/ECMA-167; deliberately has no dependency on `ldb-scsi` |
| `ldb-aacs` | MKB, the AACS key ladder, the content layer, the drive-host AKE, `keydb.cfg` |
| `ldb-keystore` | `keystore.json`, `learned.keydb.cfg`, the MKB cache, catalogue fetch |
| `ldb-disc` | `/AACS` inventory, disc ids, key derivation, titles, tracks, ripping, the BD+/BD-J survey |
| `ldb-css` | CSS for DVDs |
| `ldb-bdplus` | the BD+ DLX VM and distributed conversion tables |

**Playback and analysis**

| crate | what it owns |
|---|---|
| `ldb-bdnav` | FFI for the libbluray calls a menu player needs; NULL keyfile, so libaacs is never loaded |
| `ldb-blues` | the BD-J sandbox: the jail, the JVM, the scan session |
| `ldb-play` | the headless playback/navigation engine |
| `ldb-keydump` | the ptrace tracer that reads keys out of a live `makemkvcon` |
| `ldb-hkd` | MakeMKV's host-key store (`_private_data.tar`) |
| `ldb-unwrap` | the 1.17.6 key engine over a warm core |
| `ldb-wb` | the offline white-box table/gate model; tables are extracted from your `makemkvcon` at first use, and the raw payload blobs are not published |
| `ldb-wbgen` | regenerates `ldb-wb`'s ANF-reduced tables from `makemkvcon`, with a round-trip check |
| `ldb-net` | the server transport and signature verification, parameterised by the dataset |

**Shared**

| crate | what it owns |
|---|---|
| `ldb-ec` | the elliptic-curve arithmetic the licensing and AKE code needs |
| `ldb-hex` | the one hex decode/encode used by every tool |
| `ldb-cli` | drive resolution, path flags, gating, exit codes |
| `ldb` | the facade, and home of the differential suite |

The design rules, the invariants carried by types (`ReadyDrive`,
`ArmedChannel`, `KeyVerdict`, `ExtractionKey`) and the deliberate omissions are
in [docs/REFACTOR-rust-port.md](docs/REFACTOR-rust-port.md).

## Public tree, private research

The public repository is the **Rust toolchain and the documents a Rust reader
needs**: `rust/`, this README, five pages under `docs/`, the two licence texts,
the ignore rules and the Rust-only CI. It does not carry the Python laboratory,
the research corpus under `data/`, MakeMKV's payload, drive captures, or any
private memory (`docs/memory/`).

That boundary is a product decision, not a build trick: a public clone must
build, test and run the offline half with only published files and public
system packages. Tests that need a licensed artefact print an explicit
`SKIPPED:` line instead of requiring it. The allowlist and the review procedure
are in [docs/PUBLISHING.md](docs/PUBLISHING.md).

## Limitations

Read this before trusting a claim elsewhere.

- **The menu player has no picture.** `openldb-play` is a headless navigation
  engine: no window, no video sink, no input. Decryption, BD-J boot and live
  drive reads work; rendering does not.
- **AACS 2.0 coverage depends on known key material.** The MKB, candidate-VUK
  and per-unit `.cci` code is implemented and tested, and UHD discs whose keys
  are in the catalogue decrypt and play. There is no public AACS 2.0 Device
  Key, so a UHD disc with no catalogue key cannot be opened from its MKB alone.
- **The warm-core engine is an oracle, not a key store.** `ldb-unwrap` replays
  the 1.17.6 engine over a memory image dumped from a live `makemkvcon`. That
  image is licensed-process material, so the replay path is private-checkout
  only. One fused algorithm with program selectors was measured; there is no
  per-generation table of processing keys to extract.
- **The static 1.18.4 white-box model is analysis, not a runtime.** The model
  lives in `ldb-wb`; its 24 lookup banks are not shipped — `ldb-wbgen` extracts
  them from your own `makemkvcon` into
  `$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin` at first use. The raw
  decoded blobs that drive its walk modules are likewise absent, and those
  modules sit behind non-default features. Do not read `ldb-wb` as a shipping
  key source.
- **BD+ live content-code execution is not implemented.** The DLX VM and the
  distributed conversion tables work; a disc that needs the player's own
  content code refuses, with the reason.
- **CPS unit → title mapping is not derived** from the BD-ROM structures.
  Extraction sidesteps it by proving which candidate key decrypts the actual
  file.
- **Drive coverage is finite.** LibreDrive needs a record in the container.
  The compliant-drive AKE path needs a host certificate and private key in
  `keydb.cfg`, and it does not verify the drive certificate against the AACS LA
  root (that public key is not in this repository).
- **MKB signature verification, Sequence Keys and Media Key Variants are not
  implemented.**

## Licence

The project is **GPL-3.0-or-later**. `COPYING` is the GNU GPL version 3 text,
and `rust/Cargo.toml` declares the licence for every workspace crate.

`COPYING.GPL-2` is carried for the separate-process BD-J jar, whose third-party
components include GPLv2 material (OpenJDK with the Classpath exception) and
LGPL-2.1 material (libbluray's BD-J stack). That jar keeps its own licences; it
is not the licence of this project.

## Read next

- [docs/INSTALL.md](docs/INSTALL.md) — dependencies, build, test, XDG paths,
  the first store, and troubleshooting.
- [docs/REFACTOR-rust-port.md](docs/REFACTOR-rust-port.md) — the layout rule,
  the invariants carried by types, the reporting rules, and what is
  deliberately left out.
- [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md) — what a program driving
  `openldb --json` may rely on.
- [docs/PUBLISHING.md](docs/PUBLISHING.md) — what is public and why, the
  fresh-history procedure, and what CI does and does not cover.
- [docs/INDEX.md](docs/INDEX.md) — every document in the public tree.

_Updated in session-070 — 2026-12-02 (public front page rewritten; licence GPL-3.0-or-later)._
