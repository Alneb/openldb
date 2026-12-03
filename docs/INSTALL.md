# Installing openldb

This is the path from a fresh clone to a working Rust toolchain on Linux x86_64
(Fedora, Debian/Ubuntu, Arch, or NixOS). It names what each step needs, what
works with only a compiler, and what needs a drive, a disc, a MakeMKV
installation or the network.

The public repository is the Rust toolchain. The Python laboratory, the research
corpus under `data/`, MakeMKV's payload and `docs/memory/` are private and are
not part of a public clone; every command below works without them.

See also: [README](../README.md) · [documentation index](INDEX.md) ·
[Rust design](REFACTOR-rust-port.md) · [CLI contract](CLI-CONTRACT.md).

---

## 1. What you need

| dependency | why | needed for |
|---|---|---|
| Rust **1.85+** (`cargo`, `rustc`) | edition 2021, `rust-version = "1.85"` | always |
| C/C++ compiler (`gcc`/`clang`) | `unicorn-engine-sys` builds Unicorn from source | always |
| `cmake` | the Unicorn build | always |
| `pkg-config` | probes system libraries | always |
| `libclang` development package (`clang-devel` / `libclang-dev`) | `bindgen`, used by `unicorn-engine-sys` | always |
| `libbluray` development package | `ldb-bdnav` links it through `pkg-config`; its build script panics when the package is absent | `openldb-play` and a full workspace build |
| `ffmpeg` / `ffprobe` | muxing a rip to `.mkv` | `rip`, `extract`, `dump` |
| a Java runtime (`java`) | runs the embedded BD-J server | `openldb-play` when BD-J is used |
| a JDK (`javac`) | compiles the embedded BD-J server at build time | optional; absent is normal and the build degrades |
| `mkvmerge` | one optional mux-repair test path | optional |
| Python **3.9+** (`python3`) | verifies the committed private dataset with the second implementation | optional; skipped when absent (the Rust toolchain does not use it) |
| a drive (`/dev/sr0`, …) | live LibreDrive work | hardware only |
| a disc | titles, keys, ripping | hardware only |
| MakeMKV's `sdf.bin` | the closed container the open dataset is built from | optional; fetched from MakeMKV's update server, or supplied from `~/.MakeMKV/fw/sdf.bin` |
| a MakeMKV installation | the HKD key cache and native white-box replay vectors | optional; never needed to build or to read a disc |
| a BD+ player image (`~/.config/bdplus/vm0`) | a licensed player's own memory image | optional; BD+ live content-code execution |

The command-line tool builds **without** libbluray:

```sh
cd rust
cargo build --release -p openldb-cli
```

Only `openldb-play` links libbluray. A full `cargo build --release` builds it
and therefore needs the development package.

## 2. Install the prerequisites

### Fedora

```sh
sudo dnf install -y gcc gcc-c++ cmake pkgconf-pkg-config clang clang-devel \
    libbluray-devel ffmpeg curl
```

`clang-devel` provides `libclang.so`, which `bindgen` loads at build time;
installing only the `clang` driver is not enough on Fedora.

### Debian / Ubuntu

```sh
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config clang libclang-dev \
    libbluray-dev ffmpeg curl
```

### Arch

```sh
sudo pacman -S --needed base-devel cmake pkgconf clang libbluray ffmpeg curl
```

### NixOS

The packages above are Nixpkgs names. A development shell is not part of the
public tree; this gives an equivalent environment:

```sh
nix-shell -p rustc cargo cmake pkg-config clang libclang libbluray ffmpeg
```

### Rust, without root

Use rustup rather than a distribution's `cargo`; the MSRV is 1.85 and a stale
distribution package is the usual cause of a build that fails for the wrong
reason.

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --profile minimal --default-toolchain stable
. "$HOME/.cargo/env"
rustc --version        # must be >= 1.85.0
```

## 3. Build

From the repository root:

```sh
cd rust
cargo build --release
```

Expected: `Finished release profile [optimized] target(s)` and five executables
in `rust/target/release/`:

| binary | purpose |
|---|---|
| `openldb` | the CLI: `store`, `drives`, `titles`, `rip`, `vid`, `vuk`, `verify`, … |
| `openldb-play` | the headless BD-J/menu player (**links libbluray**) |
| `ldb-keydump` | the ptrace tracer for MakeMKV's engine boundaries |
| `ldb-net` | the update-server client and protocol probes |
| `ldb-wbgen` | regenerates the white-box lookup tables from a shipped `makemkvcon` |

There should be no compiler warnings. One build-script `cargo:warning` about
the optional BD-J jar is normal when no JDK or no jar sources are present.

From the repository root, check:

```sh
ls rust/target/release/openldb rust/target/release/openldb-play \
   rust/target/release/ldb-keydump rust/target/release/ldb-net \
   rust/target/release/ldb-wbgen
rust/target/release/openldb --help
```

## 4. Test

The public repository is code and documentation only, so public CI runs the
build and the tests that need no private research corpus.

### The data-free set (what CI runs)

From `rust/`:

```sh
cargo build --workspace --all-targets --release
cargo test --release --no-fail-fast \
  -p ldb-udf -p ldb-mmc -p ldb-ec -p ldb-hex \
  -p ldb-keystore -p ldb-keydump -p ldb-hkd -p ldb-hkd-cli \
  -p ldb-css -p ldb-bdplus -p ldb-aacs -p ldb-scsi \
  -p ldb -p ldb-cli -p ldb-play -p ldb-bdnav -p ldb-blues -p ldb-wb \
  -- --nocapture
```

Every test binary must end in `test result: ok` / `0 failed`. Suites that meet a
licensed artefact print a `SKIPPED:` line and return; that is their documented
behaviour, not a failure. `ldb-scsi`'s replay tests and the private-vector tests
in `ldb-aacs` and `ldb-keystore` are in this class.

### A private checkout (the research corpus is present)

```sh
cd rust
cargo test --release -- --nocapture
```

The corpus-backed suites are `ldb-disc`, `ldb-libredrive`, `ldb-evm1`,
`ldb-openldb`, `ldb-sdf`, `ldb-ensure`, `ldb-net`, `ldb-unwrap` and `ldb-wbgen`.
A missing fixture prints an explicit line naming the path and how to obtain it:

```text
SKIPPED: <path> — <how to obtain it>
```

Missing fixtures are skips by design, not silent passes. `LDB_STRICT_FIXTURES=1`
turns them back into failures. The maintainer gate (a private-checkout script,
not part of this tree) exports it and also fails on any printed `SKIP` line.
Public CI never runs it.

## 5. Where files live (XDG)

Two directories matter, and the split is deliberate: one is yours and
hand-editable, the other is derived and discardable.

| what | default | override |
|---|---|---|
| **dataset** (`openldb-core.json`, `openldb-sealed.json`, `openldb-unsealed.json`, `openldb-keys.txt`, `openldb-salts.txt`) or an `sdf.bin` | `$XDG_CONFIG_HOME/openldb` (`~/.config/openldb`) | `--dataset DIR`, `$LDB_DATASET` |
| **store** (`keystore.json`, `keydb.cfg`, `learned.keydb.cfg`) | `$LDB_HOME`, else `$XDG_CONFIG_HOME/openldb` | `--store DIR`, `$LDB_HOME` |
| **cache** (MKB dumps, drive-identification transcripts) | `$XDG_CACHE_HOME/openldb` (`~/.cache/openldb`) | `--cache DIR`, `$XDG_CACHE_HOME` |
| white-box lookup tables (generated from `makemkvcon`) | `$XDG_CACHE_HOME/openldb/whitebox-tables-v1.bin` | `$LDB_WB_TABLES` (a file); `$LDB_MAKEMKVCON` (the binary to extract from) |
| MakeMKV's directory (`fw/sdf.bin`, `_private_data.tar`) | `$MAKEMKV_HOME`, else `~/.MakeMKV` | `$MAKEMKV_HOME` only — another program's directory |
| BD+ conversion tables | `$XDG_CONFIG_HOME/bdplus/convtab`, then `$XDG_CACHE_HOME/bdplus/convtab`, then `$XDG_CONFIG_DIRS/bdplus/convtab` | `$BDPLUS_CONVTAB` (a file), `$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`, `$XDG_CONFIG_DIRS` |
| BD-J server jar and player data | `$XDG_DATA_HOME/openldb` (`~/.local/share/openldb`) | `$XDG_DATA_HOME`, `$LDB_BLUES_JAR` |
| `ffmpeg` / `ffprobe` | `$PATH` | `$OPENLDB_FFMPEG`, `$OPENLDB_FFPROBE` |
| Java | `/usr/bin/java`, `/bin/java`, then a JDK under `/usr/lib/jvm/*/bin/java` | `$LDB_BLUES_JAVA` |

The dataset is looked up in this order: `--dataset`, `$LDB_DATASET`,
`$XDG_CONFIG_HOME/openldb`, `$XDG_CACHE_HOME/openldb`, beside the executable,
then `/usr/local/share/openldb` and `/usr/share/openldb`. A directory holding
either `openldb-core.json` or `sdf.bin` is accepted; an explicit path may name
either file directly.

The container (`sdf.bin`) is looked up in this order: the same explicit path
(or `$LDB_SDF`), `$XDG_CONFIG_HOME/openldb/sdf.bin`, **`~/.MakeMKV/fw/sdf.bin`**
where MakeMKV keeps its copy, `$XDG_CACHE_HOME/openldb/sdf.bin`, beside the
executable, then the system share directories.

Rules that matter:

- `XDG_CONFIG_HOME`, `XDG_CACHE_HOME` and `XDG_DATA_HOME` must be **absolute**;
  a relative value is ignored, as the XDG spec says. `docs/scripts/bootstrap.sh`
  applies the same rule to its default store and cache paths.
- `$HOME` must be set. A missing home is an error that names the variable, not a
  path relative to the working directory.
- No default looks inside a source checkout. A clone's data is used only when
  you point at it.
- `~/.config/openldb` is both the default dataset and the default store. They
  are the same folder on purpose: it is the one you own and edit.
- Key material never goes in the repository. The store is your copy and is
  gitignored; `keydb.cfg` is an input, never a commit.

Everything honours the environment, so a throwaway `HOME` works for a smoke
run:

```sh
T=$(mktemp -d)
env -i HOME="$T" PATH="$PATH" rust/target/release/openldb --help
```

## 6. Create the store and verify it

This part needs no drive and no disc. From the repository root, obtain
MakeMKV's container first (network), then build from it:

```sh
rust/target/release/openldb store fetch --only sdf --yes
rust/target/release/openldb store build --offline --yes --no-engine --only sdf

# Verify the built dataset:
rust/target/release/openldb store sdf verify
# -> 0 failed (a container-only build checks four invariants)
```

`store fetch` writes MakeMKV's `fw/sdf.bin`, after checking the container's
signature against MakeMKV's own public key. If you already have an `sdf.bin`
somewhere else, point the build at it with `LDB_SDF`:

```sh
LDB_SDF="$HOME/path/to/sdf.bin" rust/target/release/openldb store build \
  --offline --yes --no-engine --only sdf
```

`openldb store build` without `--only sdf` also builds the HKD view (needs
MakeMKV's `_private_data.tar`), imports the community catalogue (network), and
reports the warm-core dump. Each source is optional; a missing one is reported
and skipped, never fatal. `--offline` refuses the SDF, HKD and catalogue
downloads centrally, so a machine with no network can build from the sources it
has. A direct `openldb store aacs keydb import` is a different command and may
run the store-ensure pipeline; use `store build --offline` for a guaranteed
offline run.

The dataset built into `~/.config/openldb` is the one every later command reads.

## 7. What works with what

### No drive, no disc, no licence, no network

- `cargo build`, `cargo test` (absent fixtures print `SKIPPED:`).
- `openldb store --help`, `openldb store build --only sdf`, `openldb store sdf
  verify|build`, `openldb store aacs keys|keydb|mkb`, `openldb store hkd
  summary|keys|json` (with MakeMKV's tar).
- Parsing an `sdf.bin` and re-deriving the `openldb/1` dataset.
- `openldb drives` (lists attached drives; no disc needed).

### Needs a drive (but no disc)

`identify`, `status`, `plan-unlock`, `unlock`, `sdftool`, and the drive paths
under `test`. `unlock` and `sdftool --allow-write` write to the drive;
`plan-unlock` sends nothing, and `sdftool` without `--allow-write` refuses
every state-changing SCSI command while still allowing read-only ones.

### Needs a disc

`info`, `titles`, `aacs`, `vid`, `vuk`, `read`, `ls`, `cat`, `rip`, `extract`,
`dump`. `read` really reads sectors, so a drive alone is not enough.

### Needs a MakeMKV installation

- The native white-box replay vectors read a licensed `makemkvcon` and a
  non-empty settings file; without them those tests print `SKIPPED:` and fail
  under `LDB_STRICT_FIXTURES=1`. `ldb-wbgen`'s regeneration test reads a
  licensed `makemkvcon` for the same reason.
- MakeMKV's HKD key cache is `~/.MakeMKV/_private_data.tar`; the `hkd` stage of
  `store build` is absent without it.
- Nothing in the build needs MakeMKV.

### Needs network

Only these, and each says so before it connects:

```sh
rust/target/release/openldb store fetch --only sdf --yes   # MakeMKV's update server
rust/target/release/openldb store aacs keydb sync --yes   # the community catalogue
```

The community `keydb.cfg` is a third-party catalogue (default source: FindVUK).
It is an input: it lands in your store, is never redistributed, and is
gitignored.

### Needs a BD+ player image

Live content-code execution reads a licensed player's `vm0` image. Without it,
BD+ refuses with the reason; the DLX VM and distributed tables still work.

### What does not work at all yet

- **No picture.** `openldb-play` is a headless navigation engine: no window, no
  video sink, no input. Decryption, BD-J and live drive reads work.
- **AACS 2.0 without known key material.** The structures and the unit-key
  layer are implemented, but there is no public AACS 2.0 Device Key; a UHD disc
  absent from the catalogue cannot be opened from its MKB alone.
- **The static MakeMKV 1.18.4 white-box model** is analysis, not a runtime, and
  its decoded blobs are not published.
- **BD+ live content-code execution** without a player image.
- **CPS unit → title mapping** from the BD-ROM structures; extraction proves a
  key against the actual file instead.

The short version is in the [README](../README.md#limitations); the design and
the invariants are in [REFACTOR-rust-port.md](REFACTOR-rust-port.md).

## 8. Troubleshooting

| symptom | cause | fix |
|---|---|---|
| `ldb-bdnav` build script panics: no `libbluray` | the development package is missing | install `libbluray-devel`/`libbluray-dev`, or build only `-p openldb-cli` |
| `bindgen` fails to find `libclang` | only the `clang` driver is installed | install `clang-devel` (Fedora) / `libclang-dev` (Debian) |
| `cannot work out …: $HOME is unset` | `HOME` is missing (cron, container) | export `HOME`, or pass `--store`/`--cache`/`--dataset` |
| a drive command says the store is incomplete | no `keydb.cfg`, no dataset, or a half-built store | `openldb store build --only sdf`, and supply a catalogue with `keydb fetch`/`keydb import` |
| `vuk`/decryption refuses on a retail disc | no key fits, and AACS 2.0 has no public Device Key | supply `keydb.cfg`; UHD coverage depends on the catalogue |
| BD-J warning during build | no JDK or no jar sources | normal; install a JDK and the jar sources only if you need them |
| `rip` fails at mux | no `ffmpeg`/`ffprobe` | install ffmpeg, or set `OPENLDB_FFMPEG`/`OPENLDB_FFPROBE` |
| `store build --offline` tries to contact a network host | an explicit `keydb import` runs the ensure pipeline | use `store build --offline`, or close stdin on `keydb import` |

## 9. Uninstall

Everything the tool writes is under the XDG paths above; the build installs
nothing system-wide. Remove `~/.config/openldb`, `~/.cache/openldb`,
`~/.local/share/openldb`, and the clone. `cargo build` output stays in
`rust/target/` and is safe to delete.

## 10. Licence

The project is **GPL-3.0-or-later**; see `COPYING`. `COPYING.GPL-2` is carried
for the GPLv2 material inside the separate-process BD-J jar, not for this
project. The [README](../README.md#licence) has the full statement.

_Updated in session-070 — 2026-12-02 (install guide rewritten; licence GPL-3.0-or-later)._
