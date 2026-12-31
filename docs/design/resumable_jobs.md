# Resumable Jobs, Progress, and Cancellation — Design (#49)

Status: **design for review**. No behavior changes in this document's PR.
Implementation follows in slices (see §10) once the open decisions in §11
are settled.

## 1. Where we start (verified on `main` f6de5cc)

What already exists:

- `src/engine/checkpoint.rs`: a versioned JSON checkpoint
  (`streamcrack-checkpoint-v1`), atomic write (temp file + fsync + rename),
  64 KiB read cap, validation of capture size/mtime and a config hash, and
  unit tests. **It is not wired**: nothing in `app.rs`, `cli.rs`, or
  `Pipeline::run` creates, reads, or deletes a checkpoint. The changelog
  says so honestly ("end-to-end pipeline resume remains unimplemented").
- `Pipeline::run` (`src/engine/mod.rs`) streams the capture, extracts up to
  `max_handshakes` handshakes, then verifies candidates per handshake in
  parallel chunks of `PARALLEL_BATCH_SIZE = 128`, reporting a `Progress`
  snapshot (tested, batches, handshakes ready, current handshake, estimated
  memory) through a callback. Returning `false` stops scheduling and drains
  in-flight verifications; the reported `tested` count is exact.
- `app.rs::run_crack` registers a SIGINT flag (`signal-hook`), polls it in
  the progress callback, and prints a 1-second progress line (tested, speed,
  elapsed, `NO RECENT PROGRESS` after 5 s). Ctrl+C yields
  `RESULT: ABORTED after N candidates`, exit 1.
- Candidate sources: `WordlistSource` (streamed lines, `reset` by seek),
  `MaskSource` (odometer counters), `CharsetSource` (length range +
  counters), `StdinSource` (not reachable from the CLI today). All are
  deterministic: same source definition ⇒ same candidate sequence.
- The TUI is inspection-only; `--tui --crack` is rejected. There is no TUI
  cancellation surface yet.

Gaps this design closes:

1. No source can report or restore its position (wordlist byte offset is
   not tracked; mask/charset counters are private).
2. The v1 checkpoint state cannot resume a real run: `handshake_index` +
   global `candidates_tested` + one `source_position` does not say which
   handshakes are finished, what the source *is*, or whether `--ssid` was
   supplied.
3. Capture identity is size + mtime in whole seconds — a same-size
   replacement within the same second passes validation.
4. A corrupt checkpoint makes `read()` return a raw serde error; version
   mismatch and oversized files silently return `None` (→ silent restart
   from zero, retesting everything and misreporting progress).
5. The extraction phase (full capture scan) has no progress and cannot be
   cancelled; SIGTERM is not handled; a second Ctrl+C does nothing special.

## 2. Principles

- **Non-secret state only.** A checkpoint never contains candidate strings,
  a recovered password, keys (PMK/PTK/KCK), nonces, MICs, SSIDs, MAC
  addresses, or packet payloads. Only counters, byte offsets, sizes, and
  one-way hashes. §4 lists every field and why it is safe.
- **At-least-once, never skip.** A checkpoint is written only at a chunk
  boundary where every fetched candidate has a known result. A crash
  re-tests at most the candidates since the last checkpoint; it can never
  skip an untested candidate.
- **Resume is explicit.** The tool never silently resumes and never
  silently restarts over an existing checkpoint (§7).
- **Checkpointing is engine-level.** The engine emits state snapshots; the
  TUI/CLI only render `Progress`. No TUI type appears in the checkpoint
  path, and the checkpoint writer does not depend on rendering.
- **Limits are re-derived on resume**, never trusted from the file (§8).

## 3. Job model

A *job* is one `--crack` invocation identity:

```
job identity = capture content + candidate source definition
             + SSID override (if any) + handshake set
```

Execution is two phases, as today: **extract** (scan capture, collect
handshakes) then **test** (for each handshake in extraction order, walk the
candidate sequence from the start). Resume re-runs extraction (it is
deterministic and bounded) and re-enters the test phase at the checkpointed
handshake and source position. Extraction state is *not* checkpointed —
recomputing it is cheaper and safer than serializing extractor internals;
the v1 `extractor_state` field is dropped.

Determinism requirements:

- Extraction order and the retained handshake set must be a pure function
  of (capture bytes, extractor limits). They are today; the resume
  validation in §5 detects any drift instead of assuming it.
- Candidate order is a pure function of the source definition (wordlist
  bytes; mask string; charset+length). Parallel verification may complete
  out of order, but a checkpoint boundary (§6) makes the *tested set* an
  exact prefix of the sequence, so resume continues at a well-defined
  ordinal regardless of worker count.

## 4. Checkpoint format (schema v2)

Because v1 was never wired to a user-visible run, we bump to **v2** and
reject v1 with a named error rather than migrating it (decision D5, §11).
JSON, `deny_unknown_fields`, hard cap 64 KiB on read (existing).

```json
{
  "version": 2,
  "schema": "streamcrack-checkpoint-v2",
  "created_unix_ms": 0,
  "updated_unix_ms": 0,
  "capture": {
    "size_bytes": 0,
    "sha256": "<hex of capture file bytes, computed while scanning>"
  },
  "source": {
    "kind": "wordlist | mask | charset",
    "definition_sha256": "<hex>",
    "size_bytes": 0
  },
  "ssid_override_sha256": "<hex or null>",
  "handshakes": {
    "total": 0,
    "fingerprint_sha256": "<hex>",
    "completed": 0,
    "current_index": 0
  },
  "progress": {
    "candidates_tested_total": 0,
    "candidates_tested_current_handshake": 0,
    "source_position": { "kind": "wordlist_offset", "offset": 0 }
  },
  "limits_at_write": { "max_candidates": 10000000, "max_memory_bytes": 268435456 },
  "payload_sha256": "<hex of the canonical JSON of all fields above>"
}
```

Field-by-field safety and purpose:

- `capture.sha256`: computed incrementally by the reader during the
  extraction scan (no extra pass over the file). Replaces size+mtime as
  identity; size kept as a cheap pre-check. A hash of the capture is not
  payload and cannot reconstruct it.
- `source.definition_sha256`: for a wordlist, hash of the file bytes
  (streamed once at job start — see cost note in §11 D2) plus `size_bytes`;
  for mask/charset, hash of the canonical spec string. The mask/spec text
  itself is *not* stored: a mask can literally contain password fragments
  (literal positions), so it is treated as candidate material.
- `ssid_override_sha256`: the SSID is a network identifier; store only its
  hash. On resume the user re-supplies `--ssid`; mismatch is an error.
  `null` means no override was used; resuming with one is also an error.
- `handshakes.fingerprint_sha256`: hash over the ordered list of
  per-handshake descriptor version + MIC bytes. MICs are not stored, only
  hashed, so the checkpoint proves "same handshake set, same order"
  without carrying verification material. MACs/SSIDs/nonces are excluded
  even from the hash input beyond what the MIC already binds.
- `handshakes.completed` / `current_index`: handshakes before
  `current_index` are exhausted; resume starts at `current_index`.
  Invariant: `completed == current_index` in v2 (handshakes are processed
  strictly in order); both fields exist so a future parallel-handshake
  mode does not need a schema break. Validation enforces the invariant.
- `progress.candidates_tested_*`: exact completed-verification counts at
  the checkpoint boundary. `total` is what the 10,000,000 cap is charged
  against, across resumes (§8).
- `progress.source_position`: the next *unfetched* position, per kind:
  - `wordlist_offset`: byte offset of the next unread line. An offset
    reveals nothing about line contents. Requires `WordlistSource` to
    track consumed bytes including skipped blank/overlong lines.
  - `mask_ordinal` / `charset_ordinal`: count of candidates emitted so
    far. **Not** the odometer counters: counters literally encode the
    current candidate (counter *i* selects character *i*), so storing
    them would store a candidate. The ordinal is a pure counter; counters
    are recomputed from it arithmetically on resume (mixed-radix
    decomposition), O(positions), no re-enumeration.
  - stdin: not resumable. If a stdin source is ever exposed in the CLI,
    `--checkpoint` with it is an explicit error, never a silent no-op.
- `limits_at_write`: informational, for the resume message and for the
  cap arithmetic in §8. Never trusted as enforcement values.
- `payload_sha256`: integrity over the rest of the file, so bit rot and
  truncated writes are detected as *corruption* (§5), distinct from
  *incompatibility* (valid file, wrong job).

What is deliberately absent: capture path (the user names the capture on
every invocation; storing paths leaks filesystem layout and breaks when
files move), wordlist path (same reason), timestamps of the capture,
host/user names, candidate values in any encoding, and the found password
(a found password ends the job and deletes the checkpoint, §7).

## 5. Writing, reading, corruption, compatibility

**Write** (extends the existing manager):

1. Serialize to `<checkpoint>.tmp.<pid>` in the same directory, mode
   `0600` on Unix (checkpoints reveal job size/timing metadata).
2. `write_all`, `fsync` file, `rename` over the target, `fsync` the
   directory (missing today; without it a power loss can lose the rename).
3. The pid-suffixed temp name avoids two concurrent jobs on the same
   checkpoint path clobbering each other's temp file. Concurrent jobs on
   the *same* checkpoint are still a user error: an advisory lock file
   (`<checkpoint>.lock`, `flock`-style via `O_EXCL` creation) makes the
   second job fail fast with a named error instead of interleaving writes.

**Read** returns a typed outcome, never a bare `None`/serde error:

| Outcome | Meaning | Behavior |
|---|---|---|
| `Absent` | no file | fresh job (or error if `--resume` was given) |
| `Valid(cp)` | integrity + identity match | resume |
| `Corrupt(reason)` | bad JSON, unknown fields, >64 KiB, payload hash mismatch, invariant violation | rename to `<checkpoint>.corrupt-<unix_ms>`, error message naming the reason and the quarantine path; **never** silently restart |
| `Incompatible(reason)` | schema version ≠ 2, capture/source/SSID/handshake fingerprint mismatch | error naming which identity part differs; file left untouched so the user can re-run with the original inputs |
| `Io(err)` | permission, disk, … | error, file untouched |

Validation order: size cap → JSON parse (`deny_unknown_fields`) → schema
version → payload hash → field invariants (counters ≤ caps, ordinal ≤
source space, `completed == current_index < total`, offset ≤ wordlist
size) → identity fingerprints. A checkpoint is untrusted input like a
capture: checked arithmetic everywhere, no allocation sized by file
contents beyond the 64 KiB cap.

**Version policy:** readers accept exactly their own major schema version.
A newer checkpoint read by an older binary is `Incompatible` with both
version numbers in the message. No silent downgrade, no partial resume.

## 6. When checkpoints are written; cancellation boundaries

Checkpoint triggers, whichever first (defaults in §11 D3):

- every *N* completed candidates since the last checkpoint, and
- every *T* seconds of test phase, and
- on graceful cancellation (after drain, before exit), and
- at each handshake transition.

Writes happen **only at chunk boundaries** in `Pipeline::run`: after
`verify_batch_parallel` returns and `tested` is updated, the source
position is exactly the next unfetched candidate. The engine gains an
optional checkpoint sink callback alongside `progress`; the app layer owns
the file. The callback receives a `JobSnapshot` (counters + source
position + handshake index) — plain data, no candidate values, no TUI
types.

Cancellation sources, all funneling into one `CancellationToken`
(atomic flag) checked at the same boundaries as today:

- **SIGINT** (exists): first Ctrl+C → stop scheduling, drain in-flight
  chunk, write checkpoint, print `ABORTED … checkpoint saved, resume with
  --resume`, exit 1. Second Ctrl+C during drain → immediate exit 130
  without writing (the previous checkpoint remains valid; at most one
  interval of work is repeated). Signal handlers only set flags; all I/O
  happens on the main thread.
- **SIGTERM**: same graceful path as first SIGINT (new; matters for
  `timeout`, systemd, closing a laptop lid scripts).
- **TUI** (future crack screen): `q`/`Esc` sets the same token; the TUI
  renders `Progress` and never touches checkpoint files. Until that screen
  exists, `--tui --crack` stays rejected.
- **Extraction phase**: the reader loop checks the token every 1,024
  records and reports `phase: extracting, records_read` progress. No
  checkpoint exists yet in this phase; aborting here is a clean exit with
  nothing to resume, and the message says so.

A crash (SIGKILL, power loss) loses at most one checkpoint interval.
Because writes are atomic renames, the file on disk is always either the
previous or the new checkpoint, never a torn one; `payload_sha256`
catches anything else.

## 7. CLI surface and checkpoint lifecycle

New flags (all require `--crack`, conflicts are explicit errors like the
existing mode flags):

- `--checkpoint <FILE>`: enable checkpointing at this path.
- `--resume`: require an existing valid checkpoint at the `--checkpoint`
  path and continue from it. Without `--checkpoint`, `--resume` is an
  error (no implicit path guessing in v1 of the feature; see D1).
- `--fresh`: discard any existing checkpoint at the path and start over.
  Deletion is the user's explicit act, never a side effect of corruption
  handling.

Lifecycle rules:

- Starting with `--checkpoint` where a file already exists, without
  `--resume` or `--fresh`: error naming the file and the two options.
  This prevents both accidental resume and accidental overwrite.
- `Found` → delete checkpoint, print result as today. The password is
  never written anywhere by the checkpoint path.
- `NotFound` (source exhausted on every handshake) → delete checkpoint;
  the job is provably complete.
- `LimitReached` → **keep** the checkpoint: raising the cap and resuming
  is the intended continuation (§8). Message says so.
- `Aborted` (graceful) → checkpoint written/kept, message includes the
  exact resume command shape (flags, not candidate values).
- `NoHandshake` → no checkpoint is created (extraction precedes the first
  write; if `--resume` was given, identity validation already failed
  earlier with the fingerprint reason).

## 8. Progress metrics and resource limits after resume

`Progress` gains, all exact counts (no candidate values, ever):

- `phase: Extracting { records_read } | Testing`
- `candidates_tested_total` (including prior resumes),
  `candidates_tested_this_run`
- `exact_total: Option<u64>` — mask/charset space size when it fits u64
  (already computed by `MaskSource::exact_total`; `CharsetSource` gains
  the same), `None` for wordlists (line count unknown without a pre-scan;
  the existing size/16 hint stays a display hint, labeled approximate).
  Percent is shown only when `exact_total` is `Some`.
- `handshakes_total`, `current_handshake`, `handshakes_completed`
- `checkpointed_tested: u64` — the durable count; the gap
  `candidates_tested_total - checkpointed_tested` is the most a crash can
  repeat. Shown in the progress line as `saved: N`.
- rate and ETA are computed by the *renderer* (app/TUI) from timestamped
  snapshots, as today; the engine stays clock-free and deterministic.

Resource limits on resume are re-derived from the *current* invocation
(`--max-memory`, `--max-file-size`, worker count from available
parallelism, extractor/handshake caps from the memory budget — all
existing derivations in `Pipeline::run`). The checkpoint contributes only
counters, each re-validated against current caps:

- `candidates_tested_total` is charged against `max_candidates`: a resumed
  job can never test more than the cap across its whole life. If the user
  resumes with a cap ≤ already-tested, the outcome is `LimitReached`
  immediately, with both numbers in the message.
- If current `--max-memory` yields a smaller handshake cap than the
  checkpoint's `handshakes.total`, extraction itself fails or the
  fingerprint mismatches — either way a named error, never a silent
  subset resume.
- Batch/chunk sizes may differ between runs; boundaries are ordinals, not
  batch counts, so this is safe. (The v1 config hash wrongly pinned
  `batch_size`; v2 identity excludes all performance-only knobs: batch
  size, worker count, progress interval, checkpoint interval.)

## 9. Synthetic test plan

All fixtures synthetic, generated in-test like the existing engine tests
(handshake built from a known synthetic PSK via `pmk_from_psk`); no real
captures, no real wordlists. New tests, mapped to #49 acceptance criteria:

1. **Round-trip**: snapshot → write → read → equal; file contains none of
   a canary candidate string, the synthetic PSK, SSID, or MIC bytes
   (byte-scan the checkpoint file).
2. **Interruption/resume equivalence**: run against a synthetic handshake
   with the PSK at a known ordinal; abort via progress callback at several
   boundaries (before it, in its chunk, after); resume; assert same
   `Found`, and `tested_total` ≥ uninterrupted `tested`, with the excess
   bounded by one chunk. Repeat for wordlist, mask, and charset sources,
   and across two handshakes (abort during handshake 2).
3. **Crash simulation**: drop the engine without the graceful write
   (checkpoint at last interval); resume; assert no candidate skipped
   (PSK still found) and retest bounded by the interval.
4. **Corruption**: truncated file, bit-flipped payload, unknown field,
   oversized file, invariant violations (ordinal beyond source space,
   `completed != current_index`) → `Corrupt`, quarantine file exists,
   original path gone, no candidates tested.
5. **Version mismatch**: v1 file and v3 file → `Incompatible` naming both
   versions; file untouched.
6. **Identity mismatch**: same checkpoint, changed wordlist byte, changed
   mask, different `--ssid`, capture with an extra handshake → each
   `Incompatible` with its specific reason.
7. **Cancellation**: token set during extraction (large synthetic pcap),
   during testing, and twice (force path, unit-level); SIGTERM handler
   registration tested at app level where feasible without signalling the
   test process.
8. **Limits after resume**: resume with cap below tested → immediate
   `LimitReached`; resume with smaller `--max-memory` → named error;
   counters in a hand-crafted checkpoint above caps → `Corrupt`.
9. **Lifecycle**: `Found`/`NotFound` delete the file; `LimitReached` and
   `Aborted` keep it; existing file without `--resume`/`--fresh` errors;
   `--fresh` replaces; concurrent lock holder makes the second job fail.
10. **Determinism**: same job run twice with different worker counts,
    aborted at the same ordinal, produces byte-identical checkpoints
    except timestamps.

## 10. Implementation slices (after design approval)

1. Source positions: `position()`/`seek_to()` on wordlist (byte offset),
   mask/charset (ordinal ⇄ counters), tests. No CLI change.
2. Checkpoint v2 module: schema, typed read outcomes, atomic write +
   directory fsync + `0600` + lock, payload hash, tests (plan items
   1, 4, 5, 8-counter part).
3. Engine wiring: `JobSnapshot` sink, extraction-phase progress/cancel,
   `Progress` fields, resume entry point in `Pipeline::run`, tests
   (items 2, 3, 6-engine part, 10).
4. CLI/app: flags, SIGTERM + double-Ctrl+C, lifecycle messages, README/
   CHANGELOG/help sync, tests (items 7, 9, 6-CLI part).

Each slice is its own PR, local tests only while GitHub Actions billing is
blocked, merged only on Patrick's approval.

## 11. Open decisions for Patrick

- **D1 — Default checkpoint location.** Recommendation: no default in the
  first implementation; `--checkpoint <FILE>` is always explicit (no
  surprise files next to captures, no XDG state dir to explain). Revisit
  after real use. Alternative: `<capture>.checkpoint.json` beside the
  capture with `--resume` alone.
- **D2 — Wordlist identity cost.** Hashing the whole wordlist at job start
  is one extra streamed read (fast vs PBKDF2, but noticeable on huge
  lists). Recommendation: hash it — size+mtime has the same same-second
  replacement hole as the capture did, and resuming into a different
  wordlist silently skips candidates. Alternative: size + mtime-ns +
  first/last 64 KiB hash (cheaper, weaker).
- **D3 — Checkpoint interval defaults.** Recommendation: every 50,000
  candidates or 30 s, whichever first, plus on abort/handshake change.
  At ~1,400 candidates/s (measured on the dev VM) 50k ≈ 36 s, so the time
  trigger dominates on slow machines and the count trigger on fast ones;
  fsync cost stays negligible either way.
- **D4 — `LimitReached` keeps the checkpoint** (so raising the cap
  resumes). Recommendation: yes, as designed in §7. Alternative: treat
  the cap as final and delete, forcing a fresh job to go further.
- **D5 — Schema v2, reject v1 without migration** (v1 was never wired, so
  no user checkpoint can exist). Recommendation: yes. Alternative: keep
  v1 number and extend fields, accepting that old test files parse.
