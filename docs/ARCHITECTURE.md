# Architecture

## Product objective
StreamCrack is intended for WPA2 Wi-Fi password auditing and recovery. The architecture must support a local-first Rust application with a terminal UI and efficient resource use.

## Architectural components
1. CLI/application: argument parsing, configuration, lifecycle, and error propagation.
2. Input layer: local file access, format identification, validation, and resource limits.
3. Protocol domain: typed WPA2-related data structures and protocol-level validation.
4. Core domain: workflow state, results, diagnostics, and application policies.
5. Execution layer: isolated processing components with explicit resource budgets and cancellation.
6. TUI: Ratatui screens, keyboard navigation, progress, and event handling.
7. Reporting: structured summaries with deliberate handling of sensitive information.

## Dependency direction
The core domain must not depend on the TUI. Input and protocol layers expose validated types to application workflows. TUI and reporting consume application state and domain results.

## Proposed layout
    src/
      main.rs
      app.rs
      cli.rs
      config.rs
      error.rs
      domain/
      input/
      protocol/
      engine/
      tui/
      report/
    tests/
      fixtures/
      input_validation.rs
      protocol_validation.rs
      resource_limits.rs
      report_sanitization.rs

## Engineering constraints
- Validate lengths and offsets with checked arithmetic.
- Enforce explicit file, record, and memory limits.
- Support cancellation and report progress for long-running work.
- Keep sensitive values out of routine logs.
- Use typed errors and avoid panics on malformed input.


## Implemented capture and candidate pipeline

The cracking path scans the complete capture through `CaptureReader` and feeds
records incrementally to `StreamingExtractor`. The extractor has hard limits on
tracked MAC pairs, SSID entries, and retained EAPOL messages per pair. It classifies
pairwise M1 and M2 messages using the Key Information ACK and MIC bits, rather than
assuming that the first two EAPOL-Key frames form a usable exchange.

Completed handshakes are retained only up to
`PipelineConfig.max_handshakes`, further reduced by the configured
`max_memory_bytes` budget. The pipeline reserves separate portions of that budget
for extractor state and completed handshakes, and derives the maximum number of
tracked pairs and retained handshakes from `max_packet_size` and the candidate
batch size. Exceeding the configured explicit handshake cap returns a resource
limit error. Candidate batches are processed sequentially; there is no worker
queue or concurrency, so the former `max_in_flight_batches` setting was removed
instead of implying backpressure that does not exist.

The memory figure reported during progress is a conservative retained-buffer
estimate based on allocated capacities and structural limits. It is not a
measurement of process RSS and does not promise that allocator/runtime overhead
can never push total process memory above the configured byte budget.

A rewindable wordlist or mask source restarts from its beginning for each handshake.
Stdin is intentionally non-rewindable and returns an explicit error if the capture
contains multiple handshakes. Wordlist and stdin lines are accumulated with a
64-byte ceiling; oversized lines are discarded without being fully allocated.
Progress is reported at completed batch boundaries, and the memory figure in
progress events is an estimate of retained buffers, not a process-RSS measurement.

The checkpoint serialization helper supports bounded-size reads, path-specific
checkpoint filenames, and capture-path identity checks. It is not yet integrated
with `Pipeline::run`, and therefore does not provide end-to-end resume. Do not
describe checkpoint persistence alone as a resumable processing job.
