# CLI contract — how a program drives `openldb`

`openldb` is designed to be run as a **separate process** by another program.
This page is what such a caller may rely on. The design behind the Rust layering
is in [REFACTOR-rust-port.md](REFACTOR-rust-port.md).

## Invocation

- Drive and disc verbs are top-level: `openldb drives`, `openldb titles`,
  `openldb rip --title 0 -o DIR`, `openldb vid`, `openldb vuk`, …; offline work
  is `openldb store …`. `openldb disc <verb>` is the old spelling and still
  works.
- `--json` is global: `openldb --json rip …` and `openldb rip … --json` are the
  same. Pass it to get machine output.
- Pass `--device /dev/srN` explicitly. Autodetection uses the single attached
  drive and **refuses when several are attached** rather than guessing.
- Pass `--yes` to authorise defaults a run would otherwise ask about. A missing
  answer to a yes/no confirmation is "no"; title selection uses its stated
  fallback instead.
- Paths: `--dataset`, `--store`, `--cache` override the XDG defaults
  (`~/.config/openldb`, `~/.cache/openldb`). In a container, set them
  explicitly. `--dataset` accepts either the open dataset directory or an
  `sdf.bin` file.
- `--replay <transcript>` runs a recorded drive transcript instead of touching
  hardware. Useful for a caller that wants the disc-side logic without a drive.

## Output

- **stdout** with `--json`: JSON only, one object per line. A command that
  produces a result ends with exactly one line carrying `"type":"result"` and a
  versioned `"schema"`, for example:

  ```json
  {"schema":"ldb-disc/drives/2","drives":[],"type":"result"}
  ```

  `openldb store build` is a staged pipeline: it narrates each stage on stderr
  and may emit one result line per stage (for example `ldb-sdf/build/1`), so a
  caller must not assume exactly one result line from that command. A single
  command such as `openldb titles` emits exactly one.
- **stderr**: human narration (`[tag] message` lines). Safe to log: a rip, extract
  or dump names the key route, never a key. Not a
  contract. The optional terminal progress bar is drawn only when stderr is a
  terminal, and never in `--json` mode.
- **Progress** during a rip, before the result, at most one line a second (plus
  the last):

  ```json
  {"type":"progress","label":"00055.m2ts","unit":"bytes","done":123456,
   "total":987654,"fraction":0.13,"segment":[2,3],
   "bytes_per_second":24117248.0,"eta_seconds":36,
   "read":[[4821504,11776]]}
  ```

  `done`/`total`/`fraction` cover the whole title on a multi-clip title;
  `segment` is `[index, count]` of the clip being read, counted from 1; `read`
  is the disc sectors read since the last line, as `[first, count]` (left out
  when unknown: a DVD, the mux); the mux reports
  `"unit":"microseconds"`. Ignore any `type` you do not know.
- A disc command's result also carries the shared context: `backend` (for
  example `sgio:/dev/sg3` or `replay`), `dataset` (`path`, `kind`, `origin`,
  `note`) and `medium` (the readiness report).

### Schema versioning

The suffix is a shape version: `ldb-disc/titles/5`, `ldb-aacs/vuk/2`,
`ldb-disc/rip/1`, `openldb-verify/1`. A consumer should key on the full
`schema` string it was written for and ignore fields it does not know. Fields
are added within a version; an incompatible change bumps the suffix.

## Exit codes (`ldb_cli::exit`)

| code | meaning |
|---|---|
| 0 | ok |
| 1 | negative answer: asked properly, the answer is "no" / nothing found (for example `drives` with none attached, or a key that does not decrypt) |
| 2 | usage error: bad flags, no drive, several drives without `--device`, an unreadable path |
| 3 | failed: the drive or the dataset failed in a way worth reporting |

## Interaction

No prompt is shown unless stdin is a terminal. On a pipe, yes/no questions
answer **no**, and title selection takes the stated fallback (all titles) —
pass `--title` to choose. The LibreDrive enable is announced on stderr, never
asked for confirmation.

## `status` / `unlock`: the LibreDrive state

`status` (`ldb-disc/status/1`) carries one state object; `unlock`
(`ldb-disc/unlock/1`) carries `before` and `after`. Each state object has
`"mode": "active" | "inactive" | "unknown"` beside the older `active` and
`supported` booleans, which are derived from it and stay. Prefer `mode`: `inactive` means a record's status entry ran and refused;
`unknown` means no record that could answer was found. They are not the same
answer.

## `drives`: the mechanism's own identity (`ldb-disc/drives/2`)

Each drive object carries `mechanism`, or `null` when the node could not be
opened:

```json
{"block":"/dev/sr0","generic":"/dev/sg3","vendor":"HL-DT-ST",
 "product":"BD-RE BU40N","revision":"1.03","readable":true,
 "mechanism":{"serial":"SN0123456789","serial_source":"mmc_feature_0108",
              "firmware_date":"211810241934"}}
```

- `vendor`/`product`/`revision` are INQUIRY values. Over a USB bridge they are
  often the **enclosure's**.
- `mechanism.serial` is the drive's own: MMC GET CONFIGURATION feature 0x0108,
  or on a Pioneer its READ BUFFER 0xF1. `serial_source` says which.
- `firmware_date` is verbatim `YYYYMMDDHHMI` and may be a century ahead
  (`2118…`); keep it a string.
- Any field may be `null`. A drive that reports no serial is an answer, not an
  error.
- No disc and no dataset are needed: this is the cheap enumeration.

## `titles`: the selection and where it came from (`ldb-disc/titles/5`)

`selection.titles` is the list `rip --title N` numbers, longest first. Each row
carries `source` (`{"kind":"playlist"|"clip","name":"00800.mpls"}`), `seconds`,
`duration`, `chapters`, `clips` and `why` (the sentence that says why the row is
in the list). A playlist row also carries `detail` when the CLI could read its
CLIPINF — the streams a chooser needs without a second command:

```json
"detail": {"video":"H.265 3840x2160","audio":"eng,spa,fra","subs":"eng",
           "audio_tracks":3,"sub_tracks":1}
```

`selection.segment_map` states the provenance of the map that drives the
four-condition demotion, so a caller never has to parse `decided_with` prose:

```json
"segment_map": {"source":"navigation","sources":["navigation"],
                "covers":166,"playlists":167},
"hidden_under_min_length": 4
```

`source` is `none`, or the contributing sources joined with `+` in precedence
order: `run` (a remembered BD-J run), `navigation` (`MovieObject.bdmv`) and
`harvest` (a blind JAR bytecode scan, consulted only when navigation names
nothing). `covers` is how many playlists the map answers for out of
`playlists`; `hidden_under_min_length` counts what `--min-length` removed, so a
short list is never mistaken for the whole disc. These are additive fields
within shape version 5 — a consumer written for the older document still reads
it.

## `extract` / `dump` exit codes

`0` when every file landed as asked; `1` when a file that should have been
decrypted stayed ciphertext (`payload: "encrypted"`) or could not be read. With
`--raw` the streams are ciphertext by request (`payload: "not_attempted"`) and
the exit code is `0`: a successful raw copy is not a negative answer.

## Per-file `payload` values

An extracted file's result carries `payload`, one of:

| value | meaning |
|---|---|
| `plain` | not AACS content; copied byte for byte |
| `decrypted` | decrypted with a key proved against this file; carries `source` and `tail` |
| `clear` | AACS content with no unit flagged encrypted; copied verbatim |
| `encrypted` | AACS content and no key worked; carries `why`; the bytes are ciphertext |
| `not_attempted` | decryption not requested |

Treat only `encrypted` and `not_attempted` as unplayable, and an unknown value
as a newer `openldb` rather than as a failure.

_Updated in session-070 — 2026-12-02 (contract checked against the current CLI; schema versions and pipeline behaviour corrected)._
