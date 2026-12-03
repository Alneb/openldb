# The Rust toolchain (`rust/`) — what it is, the rules it enforces, and what it deliberately leaves out

`rust/Cargo.toml` points here. This page describes the architecture of the
workspace, the rules it is built to enforce, the things it does **not** do, and
the mistakes that shaped it.

The public repository is this toolchain and the pages that describe it. The
Python laboratory, the research corpus under `data/`, MakeMKV's payload and all
private memory are not published; §8 says exactly what that means for a public
build.

---

## 1. What the workspace is

The Rust workspace is the project's **runtime**: the behaviour that reads
drives, derives keys, parses discs, rips and plays. It is written so that the
failures this project actually suffered become impossible to write rather than
merely documented.

The workspace has **36 members**: 26 library crates under `crates/` and 10
packages under `bin/`. Five of the `bin/` packages are command **libraries**
that `openldb` dispatches to; five produce executables (`openldb`,
`openldb-play`, `ldb-keydump`, `ldb-net`, `ldb-wbgen`).

Only the runtime is public. The research tooling that produced its constants —
binary-analysis drivers, white-box sweeps, dynamic traces, the second
implementation used as an oracle — stays in the private checkout. That is a
product boundary, not a build trick: a public clone builds, tests and runs the
offline half with what it has.

The project is **GPL-3.0-or-later**; `COPYING` is the licence text and
`rust/Cargo.toml` declares it for every crate.

---

## 2. The layout rule, which is load-bearing

> Every piece of behaviour lives in a library crate. `bin/` contains argument
> parsing and output formatting and nothing else.

If a binary needs a **decision** made, that decision belongs in a library
function it calls, so any other program can make the same one. The rule is why
the same key-resolution code serves `openldb`, `openldb-play` and the tests.

```text
crates/                    (26 libraries)
  ldb-scsi        SCSI transport, sense decoding, the readiness gate, drive enumeration
  ldb-openldb     the open dataset (openldb/1) and sdf.bin, behind one loader
  ldb-ensure      the store-ensure pipeline: build what is missing, report why
  ldb-evm1        the ARM Thumb-2 VM the drive records are written in
  ldb-libredrive  identify -> plan -> arm -> unlock -> read the Volume ID
  ldb-sdf         the dataset BUILDER and container views
  ldb-mmc         plain reads, capacity, profiles, the enforcement verdict
  ldb-udf         read-only UDF/ECMA-167 (no dependency on ldb-scsi -- see below)
  ldb-aacs        MKB, the key ladder, the content layer, the AKE, keydb.cfg
  ldb-keystore    keystore.json, learned.keydb.cfg, the MKB cache, keydb fetch
  ldb-disc        the disc as a whole: /AACS inventory, disc ids, key derivation,
                  extraction-key resolution, titles, tracks, ripping,
                  the BD+/BD-J survey
  ldb-css         CSS for DVDs, transcribed from libdvdcss
  ldb-bdplus      the BD+ DLX VM and distributed conversion tables
  ldb-blues       the BD-J sandbox: the jail, the JVM, the scan session
  ldb-bdnav       FFI for the libbluray calls a menu player needs,
                  plus a safe Disc and a typed Event -- NULL keyfile, so
                  libaacs is never loaded
  ldb-play        the headless playback/navigation engine
  ldb-keydump     the ptrace tracer that reads keys out of a live makemkvcon
  ldb-hkd         MakeMKV's host-key store
  ldb-unwrap      the 1.17.6 key engine over a warm core
  ldb-wb          the white-box replay/analysis boundary
  ldb-wbgen       rebuilds ldb-wb's ANF-reduced tables from a shipped makemkvcon
  ldb-net         the server transport and signature verification
  ldb-ec          the elliptic-curve arithmetic used by licensing and AKE code
  ldb-hex         the one hex decode/encode used by every tool
  ldb-cli         what the binaries share: drive resolution, path flags, gating,
                  exit codes
  ldb             the facade: one dependency for a consumer; home of the
                  differential suite
bin/                       (10 packages; 5 executables -- argument parsing and
                           formatting only. ldb-disc/-sdf/-aacs/-hkd/-sdftool are
                           command LIBRARIES that openldb dispatches to.)
  openldb      the front end (the only dependency most consumers need)
  openldb-play the menu player
  ldb-keydump  ldb-net  ldb-wbgen
```

Two structural choices worth naming:

- **`ldb-udf` cannot name a drive.** It has no dependency on `ldb-scsi`, which
  lets the filesystem layer be tested against a synthetic image with no
  hardware anywhere in the picture.
- **`ldb-mmc` is the only bridge** between `ldb-udf` and hardware, and it holds
  a `ReadyDrive`.

---

## 3. The four invariants the type system carries

This project's characteristic failure is **a plausible wrong answer**: a key
that is 16 bytes of something, a report that reads well, a status that
describes the tool's own footprint. Each of the following was a real, costly
bug first and a type second.

### 3.1 `ReadyDrive` — you cannot read a disc that is not there

A not-ready drive answers questions about readiness in a way that reads exactly
like an answer about LibreDrive. Three readings were withdrawn in one session
before this became structural. A `ReadyDrive` is obtainable *only* by passing
the readiness check, and every disc-reading API takes one. "Read the disc
without waiting for it" does not compile.

### 3.2 `ArmedChannel` — the unlock cannot skip its prologue

The LibreDrive enable write is accepted and silently does nothing unless a
22-command read-only enumeration prologue ran first. The armed channel is a
token produced by that prologue and consumed by the write.

### 3.3 `KeyVerdict` — checking a key is not producing video

`validate_unit_key` decrypts internally, measures, drops the plaintext, and
returns a verdict whose type has no field able to hold content. Extraction is a
*separate*, explicitly named pair of functions (`decrypt_aligned_unit`,
`decrypt_stream`). The point is not that decryption is withheld: it is that a
route which only needs to *check* a key cannot accidentally materialise a
stream.

### 3.4 `ExtractionKey` — a key that has not been proved cannot be used

Built only by `ldb_disc::resolve_unit_key`, which tries every candidate against
a real Aligned Unit of the file being extracted and returns `None` if none
works. "Extract with a key that does not decrypt" is not a state the type can
be in, because a wrong key writes a file-shaped pile of noise and that is worse
than an error.

---

## 4. Reporting rules the port enforces

- **Provenance travels with the value.** Every dataset load prints the path
  *and the rule that chose it*; every derived key names its route; every drive
  record says which route produced a VID. Two datasets give different answers
  to the same question, and nothing in a bare answer says which produced it.
- **Report what the write returned, never what the route implies.**
  `Store::learn` *returns* whether it published, because the first version of
  `openldb vuk` announced an append that had correctly not happened. The
  library was right and the report was a lie, which is the worse failure.
- **A refusal is a result.** `REPORT KEY` being declined is the enforcing
  drive's normal behaviour and is reported as a measurement, not an error.
- **An automatic conversion is never silent.** The keystore upgrades an older
  schema on load — and says so, says what changed, and says where it wrote it.
- **A cache key must cover every input to the cached work — including the
  reader.** `Source` records the file's `sha256` *and* `parsed_by`, the
  `SCHEMA` of the build that imported it, and `Store::import_need` re-imports
  when either moved. Recording only the hash answers "did the catalogue
  change?" and silently answers "can this build see more in it?" with *no*.
  **Absence of a field in a stored row is evidence about the reader, never
  about the file.**
- **The reason is a type, not a comment.** `import_need` returns an
  `ImportNeed` enum whose every variant carries `explain()`, so a call site
  cannot act on one reason and report another — and "never imported" cannot be
  collapsed with "imported by an older parser", which is exactly the collapse a
  `bool` invited.
- **A default that depends on where you were standing is not a default.** Every
  path flag is defined **once**, in `ldb_cli::PathArgs` (`--dataset`,
  `--store`, `--cache`), and resolved by one library rule per path
  (`ldb_openldb::{locate_dataset, locate_container, store_dir, keydb_path,
  makemkv_private_data, makemkv_sdf}`). **XDG by default everywhere, a flag to
  override everything.** See §9.

---

## 5. Capabilities that exist only in the Rust toolchain

Not every piece of behaviour has an older implementation. Things that exist
only here:

- **`ldb-keystore` schema `/4`** (reading `/1`–`/4`) — the CPS unit keys, the
  release date, the
  catalogue note and everything read out of it (MKB version, volume size, media
  class, main playlist, extra protections, the `NOTVALIDATED` flag), the host
  certificate, and per-source provenance by index.
- **`openldb cat --decrypt`** — extraction with the AACS content layer
  removed, keyed from `--unit-key`, `--vuk`, or the keystore, always proved
  first.
- **The BD+ / BD-J / BDMV protection survey** — `ldb_disc::survey_protections`,
  reported by `titles` and used by `rip` to decide what a disc actually needs.
- **`ldb_aacs::interrogate_key_class`** — both AACS key-class questions in
  **one** AGID session.
- **The compliant-drive AKE** — the five REPORT/SEND KEY steps, the host
  nonce/certificate exchange, the bus key, and the read data keys
  (`ldb_aacs::ake`, `ldb_disc::bus`).
- **The identity cache**, `ReadyDrive`, and the one/many/none drive resolution
  in `ldb-cli`. The last is interface behaviour: a daemon with two drives wants
  to use both, not be told off.

---

## 6. Bugs found by writing it in Rust

- **Two AGID sessions back to back.** `read_volume_id` and `probe_key_class`
  each opened and closed their own session; a drive with one AGID answers the
  second sweep `0x55/0x00` and the report blames the drive for the tool's own
  footprint. Fixed structurally by `interrogate_key_class`, which owns the
  session.
- **`keydb.cfg`'s `U` field was dropped.** Every CPS unit key in a large
  catalogue went into an unmodelled bucket, so a mirrored store said
  `unit_keys: []` while the file listed them in the clear.
- **`keydb.cfg`'s `HC` line was dropped, silently.** Its fields are `NAME
  0xVALUE` like `DK`'s, but it was read as bare hex; every field parsed to
  `None`, an emptiness guard skipped the push, and no parse note was emitted.
  That is the host certificate the drive-host AKE needs.
- **`learned.keydb.cfg` published the block dialect**, which can carry a VUK
  and nothing else — losing the Media Key, Volume ID and unit keys derived in
  the same run.
- **A residual extractor that split on `-`** turned `ZZ-99` into `ZZ 99`,
  corrupting the very text it existed to preserve. Caught by the test written
  to prove unmodelled notes survive.
- **Deduplicating device keys on the whole record** meant that the day a field
  was added, the next import stopped recognising every stored key and appended
  a second copy of all of them.

---

## 7. What is NOT implemented, stated plainly

- **BD+ live content-code execution.** The DLX VM and the distributed
  conversion tables are implemented and verified against libbdplus; a disc that
  needs the player's own content code still refuses, with the reason. An AACS
  decryption of such a disc is *correct* and still not playable, and that
  failure is indistinguishable from a wrong key by looking at the output.
  Naming it is the whole value of the survey.
- **BD-J rendering.** The sandbox, the JVM and the disc's own Xlets are booted
  and drive navigation (`ldb-blues`, `ldb-bdnav`, `ldb-play`), but
  `openldb-play` is headless: no window, no video sink, no input.
- **Drive-certificate trust in the AKE.** The handshake itself is implemented
  and produces a working bus key; it does not verify the drive's certificate
  against the AACS LA root, because that public key is not in this repository.
  `Session::drive_cert_verified` is `false` and says so.
- **MKB signature verification, Sequence Keys, Media Key Variants.**
- **An AACS 2.0 Device Key.** None exists publicly. The rest of the UHD route
  — candidate VUKs from REPORT KEY, the per-unit `.cci` addition — is
  implemented; a VUK or Media Key from the catalogue is what most UHD
  decryption actually uses.
- **CPS unit → title mapping** from the BD-ROM structures. Extraction
  sidesteps it by *measuring* which candidate key decrypts the actual file,
  which cannot be wrong — but it does not answer the mapping question itself.
- **The static 1.18.4 white-box model as a runtime.** The model and its
  ANF-reduced tables are in `ldb-wb`, but it is analysis; the raw decoded blobs
  and the walk modules that need them are not in the public tree and sit behind
  non-default features. The 1.17.6 warm-core replay is an oracle over a
  licensed process image, not a key store.

---

## 8. Gates

Public CI (`.github/workflows/ci.yml`) runs from `rust/`:

```sh
cargo build --workspace --all-targets --release
cargo test --release --no-fail-fast \
    -p ldb-udf -p ldb-mmc -p ldb-ec -p ldb-hex \
    -p ldb-keystore -p ldb-keydump -p ldb-hkd -p ldb-hkd-cli \
    -p ldb-css -p ldb-bdplus -p ldb-aacs -p ldb-scsi \
    -p ldb -p ldb-cli -p ldb-play -p ldb-bdnav -p ldb-blues -p ldb-wb \
    -- --nocapture
```

The corpus-backed packages (`ldb-disc`, `ldb-libredrive`, `ldb-evm1`,
`ldb-openldb`, `ldb-sdf`, `ldb-ensure`, `ldb-net`, `ldb-unwrap`, `ldb-wbgen`)
need the private corpus or a licensed binary and are not part of public CI. A public clone can build their
tests, but a missing fixture prints an explicit `SKIPPED: <path> — <how to
obtain it>` line and returns. `LDB_STRICT_FIXTURES=1` turns that skip into a
failure; the maintainer gate exports it and additionally fails on any printed
`SKIP` line. The gate is not what public CI runs.

---

## 9. Where things live (the path convention)

One table, because the previous state was five conventions and no table.

| what | default | override | rule |
|---|---|---|---|
| open dataset | `$XDG_CONFIG_HOME/openldb`, then cache, beside the executable, then `/usr/share/openldb` | `--dataset`, `$LDB_DATASET` | `locate_dataset` |
| `sdf.bin` | `$XDG_CONFIG_HOME/openldb/sdf.bin`, then **`~/.MakeMKV/fw/sdf.bin`**, then cache, beside the executable, then `/usr/share/openldb` | `--dataset` (may name the file), `--sdf` on the `store sdf` subcommands, `$LDB_SDF` | `locate_container` |
| store (`keystore.json`, `learned.keydb.cfg`, `keydb.cfg`) | `$XDG_CONFIG_HOME/openldb` | `--store`, `$LDB_HOME` | `store_dir` |
| catalogue | `<store>/keydb.cfg` | none — it is the store's catalogue | `keydb_path` |
| derived + discardable (MKB dumps, identification transcripts) | `$XDG_CACHE_HOME/openldb` | `--cache` | `cache_dir` |
| MakeMKV's HKD archive | `~/.MakeMKV/_private_data.tar` | `--tar` on `store hkd`, `$MAKEMKV_HOME` | `makemkv_private_data` |
| `makemkvcon` | **no default, by design** | the first positional argument of `ldb-keydump` | — |

**Config vs cache is a real distinction, not a tidiness one**: config holds what
a person installs or edits and would back up; cache holds what can be deleted
and re-measured. The identification transcripts are in cache even though
losing one costs a re-identification, because they are *derived* — but they are
a correctness cache, not merely a speed one (re-identifying a MediaTek drive
perturbs its vendor channel), which is why they are not thrown away casually.

**Measured, not assumed**: `sdf.bin` is **not** inside `_private_data.tar`.
That archive holds the `hkd_*.bin` records, some individual
`sdf_000000xx.bin` records, the MKB saves and index files. MakeMKV keeps the
container at `~/.MakeMKV/fw/sdf.bin`, beside the drive firmware images it
downloads. Both paths come from `ldb_openldb::makemkv_dir()`, so the binaries
that read MakeMKV's directory name it in one place.

### `ldb-keydump` is a wrapper, and wrappers have no options

It takes the `makemkvcon` path as its **first argument** (there is no correct
default — it is whichever copy the caller has), an optional disc index as its
second, and **nothing else**. stdout is the recovered VUKs, one lowercase
32-hex-digit line each; progress and failures go to stderr where they cannot
corrupt that; an empty stdout with a non-zero status means "nothing captured".
`--lib` became `LD_LIBRARY_PATH=... ldb-keydump ...` (the tracer *adds* to the
inherited environment, so the caller's own variable reaches the child), and the
`--keydb` cross-check is gone: `ldb-aacs` owns the catalogue and the keystore,
and a wrapper that printed four kinds of thing on one stream would make every
consumer parse it.

_Updated in session-070 — 2026-12-02 (design notes corrected: AKE implemented, paths XDG-only, licence GPL-3.0-or-later)._
