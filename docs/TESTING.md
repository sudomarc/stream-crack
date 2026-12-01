# Testing Strategy

Testing must support StreamCrack's WPA2 auditing and recovery product direction.

## Test layers
- Unit: configuration, validation, typed errors, protocol-domain types, state transitions, and redaction.
- Input integration: valid, empty, truncated, malformed, unsupported, and oversized files.
- Protocol validation: documented protocol fixtures and boundary conditions.
- Resource: file, record, packet, and memory limits; cancellation; adversarial length fields.
- TUI: navigation, resize handling, progress, error states, and result presentation.
- Regression: every confirmed defect receives a focused regression test.
- CI: formatting, Clippy with warnings denied, tests, and release build.

## Fixture policy
Use synthetic or redistributable fixtures with documented provenance. Never commit private captures, credentials, or personal traffic.

## Reporting
Record the exact commands run and their outcomes. Do not describe unexecuted checks as passing.


## Pipeline regression coverage

Use synthetic fixtures to verify that the pipeline consumes the complete capture,
including records after the first complete handshake; discovers more than one
handshake within the configured retention limit; restarts rewindable sources for
each handshake; and reports a resource-limit error when the handshake cap is
exceeded. Include oversized dictionary lines, including lines without a newline,
and verify that the next valid line remains readable.

EAPOL fixtures must set realistic pairwise M1/M2 Key Information flags. Cover
duplicate, out-of-order, truncated, and unrelated EAPOL-Key messages. Keep stdin's
non-rewindable behavior explicit in tests and documentation.

Pipeline result tests must distinguish a missing usable handshake, complete
candidate-source exhaustion, the candidate-count ceiling with eligible
candidates remaining, and callback cancellation. Progress tests must verify an
initial zero-count snapshot and updates after individual candidate verifications,
even when the source returns larger batches. Cancellation must be testable before
the first candidate and between candidates in a batch. Include the exact-limit
case where the source is exhausted on the final permitted verification; this is
a completed search, not an incomplete one.

For CLI interruption, verify that SIGINT sets a cancellation flag rather than
terminating the process immediately, that an in-flight verification may finish,
and that the final result is `ABORTED` with the exact tested count. The heartbeat's
`NO RECENT PROGRESS` state indicates only that no candidate completed recently;
it must not be presented as proof of a deadlock.
