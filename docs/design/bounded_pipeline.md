# Bounded-Memory Pipeline Design

## Overview

StreamCrack requires a true bounded-memory pipeline for offline WPA2 PSK recovery. The current implementation in `app.rs::run_crack` collects all packet records into memory before processing, violating the bounded-memory requirement. This document specifies the architecture for a streaming pipeline with explicit resource limits, flow control, cancellation, and progress reporting.

## Component Architecture

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Source    │────▶│  Extractor  │────▶│   Sink      │
│  (Capture)  │     │ (Handshake) │     │ (Cracking)  │
└─────────────┘     └─────────────┘     └─────────────┘
       │                   │                   │
       ▼                   ▼                   ▼
  ┌─────────────────────────────────────────────────┐
  │           Resource Budget & Limits              │
  │  - max_file_size  - max_record_count            │
  │  - max_packet_size - max_memory                 │
  └─────────────────────────────────────────────────┘
```

### 1. Source Layer (Capture Reading)

**Responsibility**: Stream packets from capture files with bounded memory.

**Interface**: `CaptureReader` (already implemented)
- `next_packet() -> Result<Option<PacketRecord>>`
- Enforces: `max_file_size`, `max_block_size`, `max_packet_size`, `max_record_count`
- Returns diagnostics (warnings) without payload interpretation

**Memory guarantee**: Each `PacketRecord` payload is bounded by `max_packet_size`. At most one record in memory at a time during iteration.

### 2. Extractor Layer (Handshake Discovery)

**Responsibility**: Consume streaming packets and extract WPA2 handshakes incrementally.

**New Interface**:
```rust
pub trait HandshakeExtractor {
    /// Feed one packet record; returns any complete handshakes discovered.
    fn feed(&mut self, record: PacketRecord) -> Result<Vec<Handshake>>;
    /// Signal end of stream; flush any pending handshakes.
    fn finish(&mut self) -> Result<Vec<Handshake>>;
    /// Current buffer size (for flow control).
    fn buffered(&self) -> usize;
}
```

**Implementation**: `Wpa2HandshakeExtractor`
- Maintains bounded internal state: beacon SSID map + EAPOL candidates per MAC pair
- Hard limit on concurrent MAC pairs (configurable, default 1024)
- Hard limit on EAPOL candidates per pair (2, since we only need first two)
- Discards excess pairs using LRU or FIFO when limit reached
- Emits `Handshake` as soon as both EAPOL messages for a pair are seen

**Memory guarantee**: Bounded by `max_concurrent_pairs * avg_eapol_size + ssid_map`. No unbounded accumulation.

### 3. Sink Layer (Candidate Verification)

**Responsibility**: Test password candidates against handshakes with explicit batching and cancellation.

**Existing Interface** (to extend): `CandidateSource`
```rust
pub trait CandidateSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>>;
    fn remaining_hint(&self) -> u64;
}
```

**New Batching Interface**:
```rust
pub trait BatchedCandidateSource: CandidateSource {
    /// Fetch up to `batch_size` candidates, or fewer at end of stream.
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>>;
    /// Exact known total if available (for progress bar max).
    fn exact_total(&self) -> Option<u64>;
}
```

**Implementation**:
- `WordlistSource`: batches by reading N lines
- `MaskSource`: batches by generating N combinations
- `StdinSource`: batches by reading N lines (or single if unknown length)

**Pipeline Runner**:
```rust
pub struct Pipeline {
    config: PipelineConfig,
}

pub struct PipelineConfig {
    pub max_candidates: u64,
    pub batch_size: usize,          // target batch size for verification
    pub worker_count: usize,        // 0 = available CPU parallelism
    pub max_in_flight_batches: usize, // flow control
    pub progress_every: u64,
}

impl Pipeline {
    pub fn run<S, E>(
        &self,
        source: &mut S,
        extractor: &mut E,
        reader: &mut CaptureReader<...>,
        mut progress: impl FnMut(Progress) -> bool,
    ) -> Result<PipelineOutcome>
    where S: BatchedCandidateSource, E: HandshakeExtractor
}
```

### 4. Resource Coordination

**PipelineConfig** ties all limits together:
- `max_memory`: total budget for all pipeline components
- `batch_size`: bounds candidates buffered from the source
- `worker_count`: bounds concurrent CPU verifications; zero selects available parallelism
- `max_in_flight_batches`: bounds channel/queue size between stages

**Flow Control**: 
- Backpressure via `HandshakeExtractor::buffered()` and channel capacity
- Cancellation via `progress` callback returning `false`
- Progress struct contains: tested, found (if any), current handshake index, memory estimate. Candidate verifications may complete out of order when multiple workers are enabled.

### 5. Cancellation & Progress

**Progress Callback**:
```rust
pub struct Progress {
    pub candidates_tested: u64,
    pub batches_completed: u64,
    pub handshakes_ready: usize,
    pub current_handshake: usize,
    pub estimated_memory: usize,
}
```

Return `false` from callback to abort. The engine stops scheduling new candidates, drains already in-flight verifications, and reports the exact number that completed. Worker stack memory is included in the pipeline memory estimate; worker count is reduced when the configured memory budget requires it.

### 6. Checkpointing (for #49)

**Checkpoint Format** (versioned, atomic write):
```json
{
  "version": 1,
  "schema": "streamcrack-checkpoint-v1",
  "capture_path": "relative/path.pcap",
  "capture_mtime": 1234567890,
  "capture_size": 1048576,
  "config_hash": "sha256...",
  "state": {
    "handshake_index": 0,
    "candidates_tested": 12345,
    "source_position": 67890,
    "extractor_state": { ...opaque... }
  }
}
```

**Rules**:
- NEVER write passwords, keys, nonces, MICs, or packet payloads
- Only write opaque positions and counters
- Atomic write: write to `.tmp`, fsync, rename
- Validate on resume: capture file unchanged (size + mtime), config compatible

## Implementation Order

1. **#47**: `HandshakeExtractor` trait + `Wpa2HandshakeExtractor` + pipeline runner
2. **#48**: `BatchedCandidateSource` trait + implementations + batch sizing
3. **#49**: `Checkpoint` struct + `CheckpointManager` with atomic write/read
4. **#50**: Synthetic tests for memory limits, batching, cancellation, resume

## Testing Strategy

- Unit tests for each component with synthetic fixtures
- Integration test: full pipeline with memory limit enforcement
- Property tests: pipeline produces same results as monolithic version
- Fuzz tests: malformed input at each stage boundary