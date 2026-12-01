# Changelog

All notable changes to StreamCrack are documented here. The website changelog is published from the same release history.

## Unreleased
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
