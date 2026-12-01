# Roadmap

StreamCrack is a local Rust TUI for authorized offline WPA2 auditing. This roadmap
reflects the repository implementation rather than the original bootstrap plan.

## Implemented

- [x] Rust CLI, configuration, typed errors, PCAP and PCAPNG readers.
- [x] Checked length/offset validation and parser resource limits.
- [x] Sanitized metadata models, human-readable and JSON reports.
- [x] Ratatui terminal interface and keyboard navigation.
- [x] WPA2 EAPOL extraction for supported 802.11 link types.
- [x] Offline PSK verification and dictionary/mask candidate sources.
- [x] Bounded candidate-line reading, bounded extractor state, and batched
      sequential processing across discovered handshakes.
- [x] Synthetic parser, protocol, fuzz, and pipeline regression fixtures.
- [x] CI formatting, Clippy, tests, and release-build checks.

## Remaining work

- [ ] Integrate checkpoints into the pipeline so source position and extractor
      state can be restored after interruption; serialization alone is not resume.
- [ ] Add deterministic tests for corrupted checkpoints, incompatible versions,
      source-file identity changes, and interruption during processing.
- [ ] Measure peak process memory in a reproducible benchmark environment; the
      progress event's retained-buffer estimate is not an RSS measurement.
- [ ] Complete supported-platform validation and publish measured compatibility.
- [ ] Keep release artifacts, installation instructions, and known limitations
      synchronized with actual release workflows.

## Scope boundaries

All processing remains local and offline. Do not add live capture, packet
injection, deauthentication, WPA3 or PMKID functionality without a separate
scope decision. Tests use synthetic or redistributable fixtures only; never
commit private captures, credentials, or personal traffic.

## Definition of done

Every change has focused regression coverage and synchronized documentation.
Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-targets`, and `git diff --check`. Report only checks actually run.
