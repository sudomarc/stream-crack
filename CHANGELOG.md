# Changelog

All notable changes to StreamCrack are documented here. The website changelog is published from the same release history.

## Unreleased
- Add assist slice 2, capture diagnostics (issue #74, uses 10-13): inspection now computes local diagnostics in the same streaming pass — announced networks ranked weakest-first by advertised security (open/WEP/WPA/TKIP/WPS/PMF/SAE), anomalies (PMKID presence, WPS, weak cipher/AKM, incomplete handshake), and EAPOL pairs with local device labels and relative times, never MAC addresses or handshake material. With a key, one budgeted call phrases uses 10-12 (SSIDs may leave for the ranking, decision D2) and an exhausted search gets a plain-language explanation from job statistics only (use 13). Without a key or network, the local diagnostics still print and everything else is unchanged.
- Add assist slice 1, candidate preparation (issue #74, uses 1-8): before a wordlist job, aggregate statistics (and the SSID when `--ssid` is given) produce a locally applied scoring rubric, generated candidates, local mutation rules and fragment combinations (base words never leave the machine), near-duplicate adjudication by pattern shape, and a plain-language estimate. The result is a concrete materialized source (exact + normalized dedup, capped at 1,000,000 candidates); the engine stays offline and deterministic. Without a key or network, with `--checkpoint`, or over the cap, the wordlist streams in file order exactly as before. Use 5 reprioritization machinery is in place for resume reordering (use 17).
- Add the first backend assist slice (issue #74, decision D5): NIM client with the five hardcoded models and automatic fallback (429/timeout/5xx/deprecated/malformed, refused key stops assist for the process), access key asked once at first startup with a plain-language sentence about what is sent, stored in the OS keyring or a 0600 file, `--replace-saved-key`/`--remove-saved-key` actions, and plain-language capture diagnosis (use 9) from aggregate statistics only. Behind the `assist` Cargo feature, enabled by default and removable with `--no-default-features`; without a key or network, behavior is identical to before. Model IDs still need verification against the live catalog with a real key.
- Add the backend assist design document for issue #74 (docs/design/ai_assist.md): five hardcoded NVIDIA NIM models with automatic fallback, first-startup key entry with protected storage, an exact egress contract for what may leave the machine, the 29 planned uses in 5 slices, call budgets, and a mocked-endpoint synthetic test plan. Design only; no network code, no key handling, and no behavior change.
- Complete resumable jobs end to end (issue #49 slice 4): `--checkpoint <FILE>` (explicit path, no default), `--resume`, and `--fresh` CLI flags with the full lifecycle — existing checkpoint without `--resume`/`--fresh` is an error, corrupt checkpoints are quarantined and named, identity mismatches (capture, wordlist/mask/charset definition, `--ssid`, handshake set) refuse the resume untouched, found/exhausted jobs delete the checkpoint, and candidate-limit/aborted jobs keep it with a resume hint. SIGTERM now stops gracefully like Ctrl+C, a second Ctrl+C exits immediately with status 130 keeping the previous checkpoint, and the progress line shows the durable `saved:` count. Capture and wordlist identity are full SHA-256 hashes computed when checkpointing is enabled.
- Wire the resumable-job engine (issue #49 slice 3): `Pipeline::run_job` emits non-secret `JobSnapshot`s at chunk boundaries (testing start, every 50,000 candidates or 30 s by default, handshake transitions, graceful abort, candidate limit) and re-enters at a checkpointed handshake/source position with limits re-derived and the tested total charged against the cap. `Progress` gains phase (extraction records / testing), exact totals, handshake completion, and the durable checkpointed count; extraction is cancellable. No CLI flags yet (slice 4), so `--crack` behavior is unchanged.
- Add the checkpoint v2 module (issue #49 slice 2): non-secret schema with SHA-256 job identity (capture, source definition, SSID override, handshake set) and payload integrity hash, typed read outcomes (Absent/Valid/Corrupt-quarantined/Incompatible/Io, never a silent restart), atomic write with directory fsync and 0600 permissions, and an advisory lock. Schema v1, never wired, is rejected without migration. No engine wiring or CLI change yet; end-to-end resume remains unimplemented.
- Add candidate-source resume positions (issue #49 slice 1): `position()`/`seek_to()` on wordlist (byte offset, counting skipped blank/overlong lines), mask and charset (ordinal, never odometer counters), with exact-total reporting for charset. No CLI change; checkpoint wiring remains unimplemented.
- Add the resumable-jobs design document for issue #49 (docs/design/resumable_jobs.md): versioned non-secret checkpoint format, cancellation boundaries, exact progress metrics, and a synthetic test plan. Design only; end-to-end resume remains unimplemented.
- Fix PCAPNG reading of real captures: the SHB byte-order magic is 0x1A2B3C4D (the reader expected 0x01020304, rejecting real little-endian files and misreading big-endian block lengths). Both byte orders and later sections are now parsed, interface link types appear in inspection summaries, and retained diagnostics/interfaces are capped against hostile files.
- Fix handshake pairing shadowing: a stale M2 from an abandoned attempt no longer pairs with the next attempt's M1 and discards the pair before the real M2 arrives; fast-transition (802.11r) AKMs are named as unsupported instead of NOT FOUND.
- Fix legacy masks with more than 32 placeholders being rejected (length was counted in mask bytes, not positions); `??` is a literal question mark, and conflicting mode flags (`--tui`/`--crack`/`--output`) are explicit errors instead of being silently ignored.
- Support key descriptor version 1 (WPA/TKIP, HMAC-MD5 MIC, descriptor type 254 or 2) and version 3 (PSK-SHA256, AES-128-CMAC MIC with KDF-SHA256 PTK derivation) handshakes in `--crack`; both previously reported NO USABLE HANDSHAKE even with the right password in the wordlist. Unsupported descriptor types/versions are now named explicitly in the result instead of failing silently.
- Fix `--crack` taking at least one second even for a handful of candidates: the progress monitor now wakes promptly when the run finishes.
- Recover the SSID from probe responses and from announcements that appear after the handshake; hidden (empty) SSIDs no longer block later announcements.
- Accept M2+M3 handshake pairs when M1 was missed, and pair messages by replay counter so an earlier attempt cannot shadow the real pair. M4 is no longer mistaken for M2.
- Accept Ethernet-encapsulated EAPOL (link type 1) and add `--ssid <NAME>` for captures that never announce the SSID.

## 1.4.0 — 2026-12-01
- Rebuild the project website: new homepage, visual system, brand mark, and accessible interface interactions.
- Redesign the version-history page and align the web app manifest with the new design.
- Add a sitemap and robots directives for the public pages.
- Validate the static website pages and assets in CI before publication.
- Fix mobile navigation showing at desktop widths and add a clipboard fallback when permission is denied.

## 1.3.0 — 2026-12-01
- Fix the IEEE 802.11i SHA1 PRF implementation, verified against independent PTK and PMK known-answer vectors.
- Parallelize bounded WPA2 candidate verification with automatic worker selection, capped by a memory budget and worker stack/handshake limits.
- Remove allocations from WPA2 key/MIC verification and prepare the handshake crypto context once per search.
- Add synthetic WPA2 verification benchmarks comparing sequential and automatic worker counts.

## 1.2.2 — 2026-12-01
- Report pipeline progress and cancellation per candidate, with a timed progress heartbeat.
- Add graceful Ctrl+C handling so an audit stops cleanly between candidate verifications.

## 1.2.1 — 2026-12-01
- Print an explicit final result for successful, exhaustive, incomplete, aborted, and no-handshake runs.
- Distinguish candidate-source exhaustion from the 10,000,000-candidate limit.
- Add a dedicated changelog page to the project website.

## 1.2.0 — 2026-12-01
- Add readable character-set and password-length syntax with `--charset`, `--length`, and `--mask-file`; retain legacy `--mask` tokens.
- Add concise mask help and document the candidate limit.
- Render the website's displayed package version automatically from `Cargo.toml`.
- Consolidate CI, SemVer tagging, Debian package creation, APT publication, and Pages deployment in one release pipeline.

## 1.1.0 — 2026-12-01
- Rework the WPA2 processing pipeline to scan complete captures and process bounded candidate batches across discovered handshakes.
- Bound extractor state, retained handshakes, candidate lines, and memory-derived processing limits.
- Classify EAPOL M1/M2 frames using their Key Information flags and rewind reusable candidate sources between handshakes.
- Harden checkpoint serialization and validation; end-to-end pipeline resume remains unimplemented.

## 1.0.3 — 2026-11-28
- Initial stable release of offline WPA2 dictionary/mask auditing with a keyboard-driven terminal interface.
