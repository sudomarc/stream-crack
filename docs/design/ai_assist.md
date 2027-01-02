# Backend AI Assist (NVIDIA NIM) — Design (#74)

Status: **thin first slice (use 9), slice 1 candidates (uses 1-8),
and slice 2 capture diagnostics (uses 10-13) implemented**; slices
3-5 in §7 are not implemented yet. Slice 2 notes: detection and
ranking are local and print without a key; uses 10-12 share one
budgeted phrasing call, use 13 is one call after an exhausted
search; relative times are seconds only for PCAP (PCAPNG ticks stay
unresolved rather than inventing a unit). Slice 1
notes: preparation applies to wordlist sources without
`--checkpoint` (a materialized ordering is not reproducible across
runs, so resumable jobs keep the plain source and exact identity);
wordlists over 1,000,000 candidates degrade to file-order streaming;
the SSID is only known pre-job when `--ssid` is given; use 5
(reprioritize from failure counts) is implemented in the facade and
local machinery, wired into a run at resume reordering (use 17).
Decisions D1–D5 in §11 were approved 2026-12-31. Nothing in this
document authorizes sending real capture data, real candidates, or a
real API key anywhere; implementation tests are synthetic with mocked
endpoints.

## 1. Where we start (verified on `main` cc38b87)

- The tool is offline today: no HTTP client, no network dependency in
  `Cargo.toml` (serde/serde_json, signal-hook, crossterm/ratatui, crypto
  crates). Adding NIM means adding the first network path; it must be
  optional and removable.
- Candidate sources (`src/engine/mod.rs`): wordlist (byte-offset
  positions), mask and charset (ordinal positions), stdin
  (non-resumable). Sources are deterministic; resumable jobs (#49) depend
  on that determinism.
- `Progress` already carries phase, exact totals, tested counts, and the
  durable checkpointed count. Diagnostics exist in
  `src/domain/diagnostics.rs`. The CLI (`src/cli.rs`) rejects conflicting
  modes explicitly; the TUI is inspection-only.
- Checkpoints (#49) contain non-secret state only. That invariant extends
  to everything in this design: no key, no candidate, no recovered
  password in checkpoints, logs, or reports.

Honest premise, stated once: AI does not speed up PBKDF2. Every candidate
costs the same to verify. The gain is testing **fewer, better-ordered**
candidates, plus clearer diagnostics and reports. Any slice that cannot
show that gain on synthetic benchmarks should not ship.

## 2. Decisions already taken (2026-12-31, issue #74)

1. Five NIM models hardcoded in code, in a fixed order. No model picker.
2. API key asked at first startup.
3. Automatic fallback: error, timeout, deprecation, rate limit.
4. User-facing features speak plainly but **never label themselves AI**:
   no badge, no "AI" wording, no branding in any UI string.
5. All 29 uses (§7) are in scope, in 5 slices, after #49 (done).
6. No key or no network = current behavior, fully functional.

Candidate model chain, to verify against the live catalog **and the
user's key** before any code (models deprecate fast):

| # | Model | Intended role |
|---|-------|---------------|
| 1 | Llama-3.3-Nemotron-Super-49B-v1.5 | default workhorse: ordering, generation, diagnostics |
| 2 | DeepSeek-V4-Pro | hard reasoning: strategy, stop/continue, failure analysis |
| 3 | Qwen3.5-122B-A10B | structured generation, multilingual output |
| 4 | GPT-OSS-120B | reports and plain-language explanation |
| 5 | Llama-3.1-8B-Instruct | cheap/fast: summaries, classification, tutorial text |

The chain is a preference order per call class (§7 names a preferred
entry point per use); fallback walks down the chain from there, then
wraps to the top entries not yet tried. A model that returns a
deprecation/unknown-model error is marked dead for the process lifetime
and skipped; the refresh procedure (§10) updates the list in a normal PR.

## 3. Architecture

```
app/cli ──► assist::Assist (facade, optional)
              ├─ key store (§5)
              ├─ budget + cache (§8)
              ├─ egress guard (§6): builds the exact outbound payload
              │    from allowlisted fields; nothing else can leave
              └─ nim client: HTTPS, timeout, fallback chain (§4)
engine ──► candidate source wrapper (slice 1): reordered/generated
           candidates presented as a normal deterministic source
```

Rules:

- The engine never calls the network. Assist produces inputs (a
  reordered candidate file/stream definition, a strategy hint, a text
  block) **before or between** runs; verification stays offline and
  deterministic. This keeps #49 resume semantics intact: an assisted
  ordering is materialized as a concrete source definition whose identity
  hash goes into the checkpoint like any other source.
- One facade, typed requests per use (`AssistRequest` enum), typed
  responses validated locally (schema, bounds, dedup). Model output is
  untrusted input: length caps, charset/length rules for candidates
  (8–63 printable), no shell, no file paths taken from output.
- The HTTP dependency is behind a Cargo feature (`assist`), default
  build stays offline and dependency-light. A build without the feature
  behaves exactly as today.
- Every assist call is time-boxed and budgeted (§8); failure of any call
  degrades that feature to current behavior, never aborts a job.

## 4. NIM client and fallback

- Endpoint: NVIDIA NIM OpenAI-compatible chat completions API. Exact base
  URL and model IDs verified at implementation time against the catalog
  with a real key; this design does not guess them.
- Per call: connect timeout 5 s, total timeout 30 s (generation) / 15 s
  (classification/summary), max 1 retry on the same model for transient
  5xx, then fallback. 429 = immediate fallback (no retry storm).
  401/403 = stop all assist for the process, tell the user once in plain
  language that the saved key was refused, offer to re-enter or continue
  without. 404/model-gone = mark model dead, fallback.
- Responses: JSON mode / structured output where the model supports it,
  otherwise strict local parsing with rejection on schema mismatch.
  A malformed response counts as a model failure and falls back.
- No streaming needed; batch requests only.
- All prompts are versioned constants in code, reviewed like code.
  Prompt text never contains user data beyond the §6 allowlist fields.

## 5. Key lifecycle

- Asked once, at first startup of an assist-enabled build, **before** any
  job, with one clear sentence (§6) and three choices: enter key,
  continue without (never asked again unless the user asks), or quit.
  Non-interactive runs (piped stdin, `--output`) never prompt: no key =
  no assist, silently.
- Storage: OS keyring where available; fallback file in the user config
  directory, mode 0600, directory 0700, atomic write like checkpoints.
  Never in the repo, checkpoints, logs, reports, error messages, or
  environment dumps. The key is held in a wrapper type whose `Debug`
  prints `***`, and is zeroized on drop where practical.
- A canary test (§9) proves the key string appears in no output artifact.
- Rotation/removal: a plain settings action ("replace saved key",
  "remove saved key") with no AI wording. Removing the key returns the
  tool to today's behavior immediately.

## 6. Egress contract — what leaves the machine

The sentence shown at key entry (plain language, French first):

> « Pour t'aider, l'outil envoie à NVIDIA des informations limitées :
> le nom du réseau, des statistiques de capture et des motifs de mots de
> passe. Jamais la capture elle-même, jamais un mot de passe trouvé,
> jamais tes fichiers. Sans clé, rien ne part et tout fonctionne comme
> avant. »

Exact allowlist, per data class. Anything not listed never leaves:

| Data | Leaves? | Notes |
|------|---------|-------|
| SSID | yes, only for uses 2, 7, 12, 20 | user-visible network name; decision D2 can disable |
| Capture statistics (counts, descriptor versions, frame-type histogram, durations) | yes | aggregates only |
| MAC addresses | **no** | replaced by local labels (device A/B) before sending |
| Handshake material (nonces, MIC, PMKID, key data) | **never** | |
| Raw capture / packet payloads | **never** | |
| Wordlist contents | **no** | only aggregate stats (size, length histogram, pattern-class counts) |
| Generated/ordered candidate strings | they are produced remotely | returned candidates are tested locally; they are guesses, not user secrets |
| Tested-and-failed candidate strings | **no** | only pattern-class failure counts (use 5, 17) |
| Recovered password | **never** | strength audit (19) runs on local features: length, classes, pattern flags — not the string |
| Mask/charset definitions | yes | they are user-chosen search shapes, not secrets |
| Machine info (cores, RAM class) | yes, coarse buckets | use 14 only |
| User's natural-language request (24) | yes, verbatim | it is typed for that purpose; UI says so plainly |
| API key | only as auth header to NVIDIA | never in payloads/logs |

The egress guard constructs payloads from typed structs with exactly
these fields; there is no free-form "send this JSON" path. Tests assert
payload keys against the allowlist (§9).

## 7. The 29 uses, in 5 slices

Each use: input → output, preferred chain entry, degradation without
key/network (= current behavior unless stated). Slices ship in order;
each is its own PR with synthetic tests.

### Slice 1 — Candidates (the performance slice)

1. **Order by probability.** In: wordlist aggregate stats + pattern
   classes. Out: a scoring rubric applied **locally** to reorder the
   wordlist into a materialized source. (The wordlist itself never
   leaves; ordering happens on-device.) Model 1. Degradation: file order.
2. **Generate from human patterns.** In: SSID (optional), locale hints,
   pattern budget. Out: candidate list, locally validated/deduped,
   capped. Model 1. Degradation: no generated source.
3. **Smart mutations.** In: base words the user supplies for mutation +
   mutation budget. Out: mutated candidates, validated locally.
   Model 3. Degradation: existing mask/charset only.
   Note: user-supplied base words do leave if this use runs; the UI
   states it before running. Decision D3.
4. **Intelligent dedup.** Local first (exact + normalized); model only
   adjudicates near-duplicate clusters by pattern description, not raw
   strings. Model 5. Degradation: exact dedup (today: none — dedup is
   new local behavior, assist or not).
5. **Learn from failures.** In: pattern-class failure counts. Out:
   reprioritized pattern classes for the remaining source. Model 2.
   Degradation: static order.
6. **Combine fragments.** In: fragment categories + proportions.
   Out: combination plan executed locally. Model 3. Degradation: none.
7. **SSID-adapted strategy.** In: SSID. Out: pattern priorities
   (family/commerce/default-router shapes). Model 1. Degradation:
   generic priorities.
8. **Success estimate.** In: source size, pattern mix, measured local
   rate. Out: plain-language estimate + suggested budget. Model 2.
   Degradation: raw candidate count and rate, as today.

### Slice 2 — Capture understanding

9. **Plain-language diagnosis.** In: diagnostic codes + capture stats.
   Out: explanation + next step. Model 5. Degradation: current codes.
10. **Handshake device/time.** Computed locally (labels, timestamps);
    model only phrases it. Model 5. Degradation: current summary.
11. **Anomalies.** Local detection (PMKID, WPS, weak AKM); model phrases
    risk. Model 1. Degradation: flags without prose.
12. **Rank networks.** In: per-network stats + SSIDs. Out: ranking with
    reasons. Model 1. Degradation: capture order.
13. **Explain not-found.** In: job stats, pattern coverage. Out: likely
    reasons + suggested next strategy. Model 2. Degradation: NOT FOUND
    line as today.

### Slice 3 — Job control

14. **Batch/workers.** Local heuristics first; model only when machine
    profile is unusual. In: coarse machine buckets. Model 5.
    Degradation: current auto selection.
15. **Remaining time.** Local model from measured rate; assist phrases
    uncertainty. No call needed most runs (§8). Model 5.
16. **Stop hopeless job.** In: coverage + failure pattern stats. Out:
    suggestion only — never auto-stop without user confirmation.
    Model 2. Degradation: runs to completion/limit.
17. **Resume reordering.** Same machinery as 5, applied at resume;
    materialized as a new source definition so checkpoint identity
    stays honest (a reordered resume is a new job identity, stated
    plainly). Model 2. Degradation: exact resume (#49).
18. **Multi-machine split.** Deterministic local sharding by ordinal
    ranges (positions from #49 slice 1); assist only proposes shard
    sizes. No coordination server in this design. Model 5.
    Degradation: manual ranges.

### Slice 4 — Security and audit

19. **Strength audit.** In: local features of the found password
    (length, classes, pattern flags), never the string. Out: plain
    verdict + hardening advice. Model 4. Degradation: none.
20. **Client audit report.** In: job stats, findings, SSID. Out: report
    text the user reviews before saving. Model 4. Degradation: raw
    result lines.
21. **Attacker simulation.** In: a password **policy** description.
    Out: synthetic candidate set + estimated resistance. Model 2.
    Degradation: none. Synthetic only, by construction.
22. **Default router passwords.** In: model/country the user names.
    Out: known default patterns to include as candidates. Model 1.
    Degradation: none. Accuracy caveat shown plainly.
23. **Breach check.** Local k-anonymity style check if a corpus is
    available locally; the password never leaves. Assist only phrases
    the result. Model 5. Degradation: skipped.

### Slice 5 — User experience

24. **Natural-language requests.** In: user text. Out: a proposed
    command/configuration shown for confirmation before anything runs.
    Never executes directly. Model 1. Degradation: flags only.
25. **Beginner tutorial.** Static local content first; assist answers
    follow-ups in plain language. Model 5. Degradation: static text.
26. **One-sentence summary.** In: result stats. Model 5.
    Degradation: current result line.
27. **Contextual suggestions.** In: capture/job stats. Out: one
    suggestion max, dismissible, never blocking. Model 5.
28. **Documentation upkeep.** Maintainer-side tooling, not shipped in
    the binary: draft doc updates from merged PRs, human-reviewed.
    Model 4.
29. **User's language.** All assist prose in the user's language
    (French default), simple words. Applies to every slice; listed
    here because it is verified here. Model per use.

## 8. Cost, latency, and when not to call

- Budget per job: max 6 assist calls by default (1 strategy, up to 2
  generation, 1 mid-job reprioritization, 1 explanation, 1 summary),
  configurable down to 0. Hard cap on tokens per call; generation
  outputs capped by candidate budget, not by model verbosity.
- Cache: strategy/diagnosis responses cached locally keyed by input
  hash (no secrets in keys or values), 30-day expiry, user-clearable.
- Never call: during candidate verification; on every progress tick;
  when the job will finish in under ~30 s anyway; when offline checks
  fail (one probe, then silent degradation for the process).
- Latency is shown honestly as a plain "preparing…" step before the
  job, never hidden inside progress numbers.

## 9. Test plan (synthetic, mocked)

- Mock NIM server in tests: success, 429, 5xx, timeout, malformed JSON,
  deprecated model (404), refused key (401). Assert fallback order,
  dead-model marking, budget enforcement, degradation equivalence.
- Offline/no-key equivalence: same synthetic job, assist on/off,
  identical result and tested count.
- Egress allowlist: serialize every request type, assert exact key set;
  canary strings (fake key, fake password, fake MAC) planted in inputs
  must appear in no payload, log, checkpoint, or report.
- Candidate validation: overlong/non-printable/duplicate model output
  rejected or deduped locally; caps enforced.
- UI strings: grep test — no "AI"/"IA"/model names in user-facing
  strings.
- Determinism: assisted ordering materializes to a source whose
  identity hash is stable; resume equivalence tests from #49 still pass.

## 10. Model-list refresh procedure

Quarterly or on dead-model reports: check the NIM catalog, verify each
model ID with a real key (maintainer's, never in CI), update the chain
in one PR with the verification date in a comment, run mocked tests.
The fallback chain means a stale list degrades gracefully, not breaks.

## 11. Open decisions for Patrick

- **D1 — Feature flag default.** Ship assist behind a Cargo feature,
  enabled in release builds, removable at build time.
  *Recommended: yes.*
- **D2 — SSID egress.** Allow SSID to leave for uses 2/7/12/20 as in
  §6, or never send it (weaker strategy, stronger privacy).
  *Recommended: allow, it is a broadcast name, and the key-entry
  sentence says so.*
- **D3 — Mutation base words (use 3).** User-supplied words leave the
  machine for mutation. Allow with an explicit per-run confirmation,
  or generate mutations locally from model-provided rules only.
  *Recommended: local rules only; words never leave.*
- **D4 — Key storage.** OS keyring first, 0600 file fallback (§5), or
  file only for simplicity.
  *Recommended: keyring first, file fallback.*
- **D5 — First slice scope.** Slice 1 as §7, or a thinner first PR:
  client + key lifecycle + use 9 (diagnosis) to prove the plumbing
  before candidate generation.
  *Recommended: thin plumbing PR first, then slice 1.*
