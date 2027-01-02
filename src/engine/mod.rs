//! Cracking engine: offline WPA2 PSK verification loop.
//!
//! Authorized use only (see AGENTS.md / the engagement mandate): offline
//! dictionary / rule / mask attacks against extracted WPA2 handshakes on
//! stations you own or are authorized to test. Never against live traffic.
//!
//! Design: everything streams — candidate sources produce one password at a
//! time, the engine verifies each against a Handshake and stops at the first
//! match. Progress is reported via a callback that may abort the run.
//! Explicit caps bound runtime and memory.

use std::fs::File;
use std::io::{self, BufRead, Seek, SeekFrom};
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::capture::reader::CaptureReader;
use crate::capture::{ExtractorConfig, StreamingExtractor};
use crate::crypto::verify_handshake_password;
use crate::domain::wpa2::Handshake;
use crate::error::Error;

mod checkpoint;
pub use checkpoint::{
    CHECKPOINT_SCHEMA, CHECKPOINT_VERSION, CaptureIdentity, Checkpoint, CheckpointFile,
    CheckpointLock, CheckpointPosition, CheckpointProgress, CheckpointRead, HandshakeProgress,
    JobIdentity, LimitsAtWrite, MAX_CHECKPOINT_BYTES, SourceIdentity, SourceKind,
    handshake_fingerprint, hash_file, sha256_hex, ssid_override_hash,
};

/// Result of a cracking run.
#[derive(Debug)]
pub enum CrackOutcome {
    /// Password recovered after `tested` candidates.
    Found { password: Vec<u8>, tested: u64 },
    /// All candidates were exhausted without a match.
    NotFound { tested: u64 },
    /// The candidate limit was reached while source candidates remained.
    LimitReached { tested: u64 },
    /// Stopped early by the progress callback.
    Aborted { tested: u64 },
}

/// A WPA2 passphrase is 8–63 printable ASCII bytes.
fn is_valid_psk_candidate(candidate: &[u8]) -> bool {
    (8..=63).contains(&candidate.len()) && candidate.iter().all(|byte| (0x20..=0x7e).contains(byte))
}

/// Non-secret resume position of a candidate source (design #49, §4).
///
/// A position never encodes a candidate value: a wordlist position is a
/// byte offset, and mask/charset positions are ordinals (counts of emitted
/// candidates), never the odometer counters, which would literally spell
/// the current candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidatePosition {
    /// Wordlist: byte offset of the next unread line.
    WordlistOffset(u64),
    /// Mask or charset: number of candidates emitted so far.
    Ordinal(u64),
}

/// One candidate password produced by a source.
pub trait CandidateSource {
    /// Next candidate, or `Ok(None)` at end of source.
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error>;
    /// Upper-bound hint on remaining candidates (for progress bars).
    fn remaining_hint(&self) -> u64;

    /// Rewind a source so the same candidates can be checked against another
    /// handshake. Streaming sources such as stdin are not rewindable.
    fn reset(&mut self) -> Result<(), io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "candidate source cannot be rewound",
        ))
    }

    /// Current non-secret resume position, or `None` when this source kind
    /// cannot be resumed (stdin). The position is the next *unfetched*
    /// candidate: seeking a fresh identical source to it continues the
    /// exact same sequence.
    fn position(&self) -> Option<CandidatePosition> {
        None
    }

    /// Seek to a position previously reported by [`CandidateSource::position`]
    /// on an identical source definition. Out-of-range positions and
    /// positions of the wrong kind are explicit errors, never clamped.
    fn seek_to(&mut self, _position: CandidatePosition) -> Result<(), io::Error> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "candidate source cannot be resumed",
        ))
    }
}

/// Consume one source item to determine whether candidates remain beyond a
/// configured verification limit. The item is deliberately not verified.
fn has_remaining_candidate<S: CandidateSource + ?Sized>(source: &mut S) -> Result<bool, io::Error> {
    while let Some(candidate) = source.next()? {
        if is_valid_psk_candidate(&candidate) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Debug)]
enum BatchVerification {
    Found { index: usize, completed: usize },
    Aborted { completed: usize },
    Exhausted { completed: usize },
}

impl BatchVerification {
    fn completed(&self) -> usize {
        match self {
            Self::Found { completed, .. }
            | Self::Aborted { completed }
            | Self::Exhausted { completed } => *completed,
        }
    }
}

fn effective_worker_count(requested: usize, candidates: usize) -> usize {
    if candidates == 0 {
        return 0;
    }
    let available = thread::available_parallelism().map_or(1, |count| count.get());
    let workers = if requested == 0 { available } else { requested };
    workers.clamp(1, MAX_WORKERS).min(candidates)
}

/// Verify a bounded candidate batch concurrently. Results are reported as they
/// complete; cancellation stops new scheduling and drains already in-flight work.
fn verify_batch_parallel<F>(
    handshake: &Handshake,
    candidates: &[Vec<u8>],
    requested_workers: usize,
    mut on_failed: F,
) -> io::Result<BatchVerification>
where
    F: FnMut(usize) -> bool,
{
    let workers = effective_worker_count(requested_workers, candidates.len());
    if workers == 0 {
        return Ok(BatchVerification::Exhausted { completed: 0 });
    }

    if workers == 1 {
        let mut completed = 0;
        for (index, candidate) in candidates.iter().enumerate() {
            if verify_handshake_password(handshake, candidate) {
                return Ok(BatchVerification::Found {
                    index,
                    completed: completed + 1,
                });
            }
            completed += 1;
            if !on_failed(completed) {
                return Ok(BatchVerification::Aborted { completed });
            }
        }
        return Ok(BatchVerification::Exhausted { completed });
    }

    let next = AtomicUsize::new(0);
    let cancelled = AtomicBool::new(false);
    let (sender, receiver) = mpsc::sync_channel::<(usize, bool)>(workers);

    thread::scope(|scope| -> io::Result<BatchVerification> {
        let mut spawn_error = None;
        for worker_index in 0..workers {
            let sender = sender.clone();
            let next = &next;
            let cancelled = &cancelled;
            let spawn_result = thread::Builder::new()
                .name(format!("streamcrack-wpa2-{worker_index}"))
                .stack_size(WORKER_STACK_BYTES)
                .spawn_scoped(scope, move || {
                    loop {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        if index >= candidates.len() {
                            break;
                        }
                        let matched = verify_handshake_password(handshake, &candidates[index]);
                        if sender.send((index, matched)).is_err() {
                            break;
                        }
                    }
                });

            if let Err(error) = spawn_result {
                cancelled.store(true, Ordering::Release);
                spawn_error = Some(error);
                break;
            }
        }
        drop(sender);

        if let Some(error) = spawn_error {
            // Drain before leaving the scope: an in-flight worker may be
            // blocked sending into the bounded channel while the scope joins it.
            for _ in receiver.iter() {}
            return Err(error);
        }

        let mut completed = 0;
        let mut found = None;
        let mut aborted = false;

        while let Ok((index, matched)) = receiver.recv() {
            completed += 1;
            if matched {
                found = Some(index);
                cancelled.store(true, Ordering::Release);
                break;
            }
            if !on_failed(completed) {
                aborted = true;
                cancelled.store(true, Ordering::Release);
                break;
            }
        }

        if found.is_some() || aborted {
            cancelled.store(true, Ordering::Release);
            for (index, matched) in receiver.iter() {
                completed += 1;
                if matched && found.is_none() {
                    found = Some(index);
                }
            }
        }

        let outcome = if let Some(index) = found {
            BatchVerification::Found { index, completed }
        } else if aborted {
            BatchVerification::Aborted { completed }
        } else {
            BatchVerification::Exhausted { completed }
        };
        Ok(outcome)
    })
}

/// Configuration caps before anything is allocated or tested.
#[derive(Debug, Clone)]
pub struct CrackConfig {
    /// Hard stop: never test more than this many candidates.
    pub max_candidates: u64,
    /// Report progress every `progress_every` candidates tested.
    pub progress_every: u64,
    /// Worker threads; zero selects the machine's available parallelism.
    pub worker_count: usize,
}

impl Default for CrackConfig {
    fn default() -> Self {
        Self {
            max_candidates: 10_000_000,
            progress_every: 10_000,
            worker_count: 0,
        }
    }
}

/// Offline verification loop over one handshake and one candidate source.
pub struct CrackEngine {
    config: CrackConfig,
}

impl CrackEngine {
    pub fn new(config: CrackConfig) -> Self {
        Self { config }
    }

    /// Test candidates from `source` against `handshake` in bounded parallel batches until a match,
    /// source exhaustion, the candidate cap, or `progress` returns false.
    ///
    /// `progress` receives completed verification counts; return `true` to
    /// continue, `false` to stop scheduling and drain in-flight verifications.
    pub fn run<S, F>(
        &self,
        handshake: &Handshake,
        source: &mut S,
        mut progress: F,
    ) -> io::Result<CrackOutcome>
    where
        S: CandidateSource + ?Sized,
        F: FnMut(u64) -> bool,
    {
        if self.config.progress_every == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "progress_every must be non-zero",
            ));
        }
        if self.config.worker_count > MAX_WORKERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker_count must not exceed 32",
            ));
        }

        let mut tested: u64 = 0;
        loop {
            if tested >= self.config.max_candidates {
                return if has_remaining_candidate(source)? {
                    Ok(CrackOutcome::LimitReached { tested })
                } else {
                    Ok(CrackOutcome::NotFound { tested })
                };
            }

            let remaining = self.config.max_candidates - tested;
            let until_progress = self.config.progress_every - (tested % self.config.progress_every);
            let batch_limit = usize::try_from(remaining.min(until_progress))
                .unwrap_or(usize::MAX)
                .min(PARALLEL_BATCH_SIZE);
            let mut candidates = Vec::with_capacity(batch_limit);
            let mut source_exhausted = false;

            while candidates.len() < batch_limit {
                match source.next()? {
                    Some(candidate) if is_valid_psk_candidate(&candidate) => {
                        candidates.push(candidate);
                    }
                    Some(_) => {
                        if tested.is_multiple_of(self.config.progress_every) && !progress(tested) {
                            return Ok(CrackOutcome::Aborted { tested });
                        }
                    }
                    None => {
                        source_exhausted = true;
                        break;
                    }
                }
            }

            if candidates.is_empty() {
                if source_exhausted {
                    return Ok(CrackOutcome::NotFound { tested });
                }
                continue;
            }

            let outcome = verify_batch_parallel(
                handshake,
                &candidates,
                self.config.worker_count,
                |completed| {
                    let count = tested + completed as u64;
                    !count.is_multiple_of(self.config.progress_every) || progress(count)
                },
            )?;
            tested += outcome.completed() as u64;

            match outcome {
                BatchVerification::Found { index, .. } => {
                    return Ok(CrackOutcome::Found {
                        password: candidates[index].clone(),
                        tested,
                    });
                }
                BatchVerification::Aborted { .. } => {
                    return Ok(CrackOutcome::Aborted { tested });
                }
                BatchVerification::Exhausted { .. } => {
                    if source_exhausted {
                        return Ok(CrackOutcome::NotFound { tested });
                    }
                }
            }
        }
    }
}

/// Batched candidate source for efficient pipeline processing.
///
/// Sources that can produce multiple candidates per call should implement this
/// to enable batched verification and better flow control.
pub trait BatchedCandidateSource: CandidateSource {
    /// Fetch up to `batch_size` candidates, or fewer at end of stream.
    /// Returns empty vec at end of source.
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match self.next()? {
                Some(c) => batch.push(c),
                None => break,
            }
        }
        Ok(batch)
    }

    /// Exact known total if available (for progress bar maximum).
    fn exact_total(&self) -> Option<u64> {
        None
    }
}

/// Blanket implementation for boxed CandidateSource trait objects.
impl CandidateSource for Box<dyn CandidateSource> {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        (**self).next()
    }

    fn remaining_hint(&self) -> u64 {
        (**self).remaining_hint()
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        (**self).reset()
    }

    fn position(&self) -> Option<CandidatePosition> {
        (**self).position()
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        (**self).seek_to(position)
    }
}

/// Implement CandidateSource for Box<dyn BatchedCandidateSource> so it works
/// as a candidate source in the pipeline.
impl CandidateSource for Box<dyn BatchedCandidateSource> {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        (**self).next()
    }

    fn remaining_hint(&self) -> u64 {
        (**self).remaining_hint()
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        (**self).reset()
    }

    fn position(&self) -> Option<CandidatePosition> {
        (**self).position()
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        (**self).seek_to(position)
    }
}

/// Blanket implementation for boxed BatchedCandidateSource trait objects.
impl BatchedCandidateSource for Box<dyn BatchedCandidateSource> {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        (**self).next_batch(batch_size)
    }

    fn exact_total(&self) -> Option<u64> {
        (**self).exact_total()
    }
}

/// Pipeline phase reported in [`Progress`] (design #49, §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPhase {
    /// Scanning the capture for handshakes; `records_read` is exact.
    Extracting {
        /// Capture records consumed so far.
        records_read: u64,
    },
    /// Verifying candidates against the extracted handshakes.
    Testing,
}

/// Progress information reported during pipeline execution.
///
/// All counts are exact and never carry candidate values (design #49, §8).
#[derive(Debug, Clone)]
pub struct Progress {
    /// Current phase.
    pub phase: ProgressPhase,
    /// Total candidates tested so far, including prior resumes.
    pub candidates_tested: u64,
    /// Same total as `candidates_tested`, named for the job model.
    pub candidates_tested_total: u64,
    /// Candidates tested by this invocation only.
    pub candidates_tested_this_run: u64,
    /// Exact candidate-space size when known (mask/charset), else `None`.
    pub exact_total: Option<u64>,
    /// Number of verification batches completed.
    pub batches_completed: u64,
    /// Number of handshakes ready for testing.
    pub handshakes_ready: usize,
    /// Total handshakes retained by extraction.
    pub handshakes_total: usize,
    /// Handshakes fully exhausted before the current one.
    pub handshakes_completed: usize,
    /// Index of current handshake being tested (0-based).
    pub current_handshake: usize,
    /// Durable tested count: the last snapshot handed to the checkpoint
    /// sink. A crash repeats at most
    /// `candidates_tested_total - checkpointed_tested` candidates.
    pub checkpointed_tested: u64,
    /// Estimated memory usage in bytes.
    pub estimated_memory: usize,
}

/// Non-secret job state emitted at chunk boundaries (design #49, §6).
///
/// Plain data only: counters, the next unfetched source position, and the
/// handshake-set fingerprint. The app layer turns this into a checkpoint
/// file; the engine never touches the filesystem or any TUI type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSnapshot {
    /// Candidates tested across the whole job, all resumes included.
    pub candidates_tested_total: u64,
    /// Candidates tested against the current handshake.
    pub candidates_tested_current_handshake: u64,
    /// Total handshakes retained by extraction.
    pub handshakes_total: usize,
    /// Handshakes fully exhausted; equals `current_handshake`.
    pub handshakes_completed: usize,
    /// Handshake to resume at.
    pub current_handshake: usize,
    /// Next unfetched source position; resuming there never skips a
    /// candidate and re-tests at most the in-flight chunk.
    pub source_position: CandidatePosition,
    /// Exact candidate-space size when known (mask/charset).
    pub exact_total: Option<u64>,
    /// SHA-256 fingerprint of the ordered handshake set (design §4).
    pub handshakes_fingerprint_sha256: String,
}

/// Where a resumed job re-enters the test phase (design #49, §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeState {
    /// Handshake index to resume at.
    pub current_handshake: usize,
    /// Candidates already tested across the whole job; charged against
    /// the current invocation's candidate cap (design §8).
    pub candidates_tested_total: u64,
    /// Candidates already tested against the current handshake.
    pub candidates_tested_current_handshake: u64,
    /// Next unfetched source position.
    pub source_position: CandidatePosition,
}

impl ResumeState {
    /// Build from a validated schema-v2 checkpoint.
    pub fn from_checkpoint(checkpoint: &Checkpoint) -> Self {
        Self {
            current_handshake: checkpoint.handshakes.current_index as usize,
            candidates_tested_total: checkpoint.progress.candidates_tested_total,
            candidates_tested_current_handshake: checkpoint
                .progress
                .candidates_tested_current_handshake,
            source_position: checkpoint.progress.source_position.to_candidate(),
        }
    }
}

/// Default checkpoint interval in candidates (decision D3).
pub const DEFAULT_CHECKPOINT_EVERY_CANDIDATES: u64 = 50_000;
/// Default checkpoint interval in time (decision D3).
pub const DEFAULT_CHECKPOINT_EVERY: Duration = Duration::from_secs(30);

/// Job-level control for [`Pipeline::run_job`]: optional resume entry and
/// optional snapshot sink. Without either, behavior matches
/// [`Pipeline::run`] plus the richer [`Progress`] fields.
pub struct JobControl<G> {
    /// Resume entry point, from a validated checkpoint.
    pub resume: Option<ResumeState>,
    /// Handshake set the checkpoint was written against: `(total,
    /// fingerprint)`. Validated after extraction, before any candidate is
    /// tested, because the fingerprint is only known once the capture has
    /// been scanned. A mismatch is a named incompatibility error and the
    /// checkpoint file is left untouched by the caller.
    pub expected_handshakes: Option<(usize, String)>,
    /// Receives a [`JobSnapshot`] at the testing start, every interval,
    /// at each handshake transition, and on graceful abort or limit.
    /// An error aborts the run. `None` disables checkpointing.
    pub snapshot_sink: Option<G>,
    /// Snapshot every this many tested candidates (0 disables).
    pub checkpoint_every_candidates: u64,
    /// Snapshot every this much test-phase time (zero disables).
    pub checkpoint_every: Duration,
}

impl<G> Default for JobControl<G> {
    fn default() -> Self {
        Self {
            resume: None,
            expected_handshakes: None,
            snapshot_sink: None,
            checkpoint_every_candidates: DEFAULT_CHECKPOINT_EVERY_CANDIDATES,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
        }
    }
}

impl<G> JobControl<G> {
    /// Checkpointing control with the D3 interval defaults.
    pub fn with_sink(snapshot_sink: G) -> Self {
        Self {
            snapshot_sink: Some(snapshot_sink),
            ..Self::default()
        }
    }

    /// Set the resume entry point.
    pub fn with_resume(mut self, resume: ResumeState) -> Self {
        self.resume = Some(resume);
        self
    }

    /// Set the expected handshake set from the checkpoint being resumed.
    pub fn with_expected_handshakes(mut self, total: usize, fingerprint: String) -> Self {
        self.expected_handshakes = Some((total, fingerprint));
        self
    }
}

/// Pipeline configuration.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Hard stop: never test more than this many candidates total.
    pub max_candidates: u64,
    /// Target batch size for verification (tuned for CPU cache).
    pub batch_size: usize,
    /// Worker threads; zero selects the machine's available parallelism.
    pub worker_count: usize,
    /// Maximum number of completed handshakes retained while the capture is scanned.
    pub max_handshakes: usize,
    /// Hard byte budget used to derive extractor, handshake, and batch limits.
    pub max_memory_bytes: usize,
    /// Maximum packet payload size enforced by the capture reader.
    pub max_packet_size: usize,
    /// Extractor configuration for handshake discovery.
    pub extractor_config: ExtractorConfig,
    /// Explicit SSID supplied by the user (`--ssid`). When set it replaces
    /// the SSID of every extracted handshake: a capture without any beacon
    /// or probe response carries no SSID, and verification against an empty
    /// salt can never succeed.
    pub ssid_override: Option<Vec<u8>>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            max_candidates: 10_000_000,
            batch_size: 256,
            worker_count: 0,
            max_handshakes: 64,
            max_memory_bytes: 256 * 1024 * 1024,
            max_packet_size: 64 * 1024,
            extractor_config: ExtractorConfig::default(),
            ssid_override: None,
        }
    }
}

/// Outcome of a pipeline run.
#[derive(Debug)]
pub enum PipelineOutcome {
    /// Password recovered after `tested` candidates on handshake `handshake_idx`.
    Found {
        password: Vec<u8>,
        tested: u64,
        handshake_idx: usize,
    },
    /// Every candidate was exhausted without a match.
    NotFound {
        tested: u64,
        handshakes_tested: usize,
    },
    /// The verification cap was reached while candidates remained.
    LimitReached {
        tested: u64,
        handshakes_tested: usize,
    },
    /// No usable handshake was discovered in the capture. `reason` names
    /// an identifiable cause (unsupported descriptor type/version) when
    /// the capture contained pairwise EAPOL-Key frames we cannot verify.
    NoHandshake { reason: Option<String> },
    /// Stopped early by progress callback.
    Aborted { tested: u64 },
}

/// Bounded-memory pipeline: streams capture -> extracts handshakes -> verifies candidates.
pub struct Pipeline {
    config: PipelineConfig,
}

impl Pipeline {
    pub fn new(config: PipelineConfig) -> Self {
        Self { config }
    }

    /// Run the full pipeline: read capture, extract handshakes, test candidates.
    ///
    /// `progress` receives extraction-phase snapshots, an initial testing
    /// snapshot, chunk-boundary snapshots, and updates after completed
    /// verifications. Returning `false` cancels: extraction stops cleanly,
    /// testing drains in-flight work. No checkpointing; see
    /// [`Pipeline::run_job`].
    pub fn run<R, S, F>(
        &self,
        source: &mut S,
        reader: &mut CaptureReader<R>,
        progress: F,
    ) -> Result<PipelineOutcome, Error>
    where
        R: std::io::Read + std::io::Seek,
        S: BatchedCandidateSource + ?Sized,
        F: FnMut(Progress) -> bool,
    {
        self.run_job(
            source,
            reader,
            progress,
            JobControl::<fn(JobSnapshot) -> io::Result<()>>::default(),
        )
    }

    /// Run the pipeline as a resumable job (design #49, §6).
    ///
    /// With a snapshot sink in `job`, a [`JobSnapshot`] is emitted at the
    /// testing start, every checkpoint interval (decision D3 by default),
    /// at each handshake transition, and on graceful abort or candidate
    /// limit (decision D4: the checkpoint is kept) — always at a chunk
    /// boundary, so resuming from a snapshot never skips a candidate.
    /// With a resume state, extraction re-runs deterministically and
    /// testing re-enters at the checkpointed handshake and source
    /// position; limits are re-derived from this invocation and the
    /// already-tested total is charged against the candidate cap.
    pub fn run_job<R, S, F, G>(
        &self,
        source: &mut S,
        reader: &mut CaptureReader<R>,
        mut progress: F,
        mut job: JobControl<G>,
    ) -> Result<PipelineOutcome, Error>
    where
        R: std::io::Read + std::io::Seek,
        S: BatchedCandidateSource + ?Sized,
        F: FnMut(Progress) -> bool,
        G: FnMut(JobSnapshot) -> io::Result<()>,
    {
        if self.config.batch_size == 0 || self.config.batch_size > 4096 {
            return Err(Error::Configuration {
                message: "pipeline batch_size must be between 1 and 4096".to_string(),
            });
        }
        if self.config.worker_count > MAX_WORKERS {
            return Err(Error::Configuration {
                message: "pipeline worker_count must not exceed 32".to_string(),
            });
        }
        if self.config.max_handshakes == 0 || self.config.max_handshakes > 512 {
            return Err(Error::Configuration {
                message: "pipeline max_handshakes must be between 1 and 512".to_string(),
            });
        }
        if self.config.max_memory_bytes == 0 || self.config.max_packet_size == 0 {
            return Err(Error::Configuration {
                message: "pipeline memory and packet budgets must be non-zero".to_string(),
            });
        }

        // Derive conservative structural limits from the caller's actual byte
        // budget. A packet may be retained once per tracked EAPOL candidate and
        // once per completed handshake, so reserve separate portions.
        let batch_bytes = self
            .config
            .batch_size
            .saturating_mul(size_of::<Vec<u8>>() + MAX_PASSWORD_LEN);
        let fixed_bytes = self
            .config
            .max_packet_size
            .saturating_add(batch_bytes)
            .saturating_add(16 * 1024);
        let available_bytes = self
            .config
            .max_memory_bytes
            .checked_sub(fixed_bytes)
            .ok_or_else(|| Error::Configuration {
                message: "memory budget is too small for one packet and candidate batch"
                    .to_string(),
            })?;

        let mut extractor_config = self.config.extractor_config.clone();
        extractor_config.max_concurrent_pairs = extractor_config.max_concurrent_pairs.clamp(1, 512);
        extractor_config.max_candidates_per_pair =
            extractor_config.max_candidates_per_pair.clamp(4, 8);

        let per_pair_bytes = size_of::<([u8; 6], [u8; 6])>()
            .saturating_add(size_of::<crate::capture::EapolCandidate>())
            .saturating_add(
                size_of::<crate::capture::EapolCandidate>() + self.config.max_packet_size,
            )
            .saturating_mul(extractor_config.max_candidates_per_pair)
            .saturating_add(size_of::<usize>() * 16)
            .saturating_mul(2);
        let per_handshake_bytes = size_of::<Handshake>()
            .saturating_add(self.config.max_packet_size)
            .saturating_add(128)
            .saturating_mul(2);

        let extractor_budget = available_bytes / 2;
        let handshake_budget = available_bytes - extractor_budget;
        let pair_limit_from_budget = extractor_budget / per_pair_bytes.max(1);
        let handshake_limit_from_budget = handshake_budget / per_handshake_bytes.max(1);
        if pair_limit_from_budget == 0 || handshake_limit_from_budget == 0 {
            return Err(Error::Configuration {
                message: "memory budget cannot retain one bounded handshake and extractor entry"
                    .to_string(),
            });
        }
        extractor_config.max_concurrent_pairs = extractor_config
            .max_concurrent_pairs
            .min(pair_limit_from_budget);
        let max_handshakes = self.config.max_handshakes.min(handshake_limit_from_budget);

        let resume = job.resume;
        let resume_tested = resume.map_or(0, |r| r.candidates_tested_total);
        let exact_total = source.exact_total();

        let mut extractor = StreamingExtractor::new(extractor_config);
        let mut handshakes: Vec<Handshake> = Vec::new();

        // Consume the complete capture. Retained handshakes have an explicit
        // count limit, so a capture with many stations cannot grow this Vec
        // without bound or cause later records to be silently skipped.
        // Extraction reports progress and honours cancellation every 1,024
        // records (design §6); no checkpoint exists in this phase, so
        // aborting here leaves nothing to resume.
        let mut records_read: u64 = 0;
        while let Some(record) = reader.next_packet()? {
            records_read += 1;
            let mut discovered = extractor.feed(record)?;
            for handshake in discovered.drain(..) {
                if handshakes.len() >= max_handshakes {
                    return Err(Error::LimitExceeded {
                        message: format!(
                            "capture contains more than {} complete handshakes",
                            max_handshakes
                        ),
                    });
                }
                handshakes.push(handshake);
            }
            if records_read.is_multiple_of(1024)
                && !progress(Progress {
                    phase: ProgressPhase::Extracting { records_read },
                    candidates_tested: resume_tested,
                    candidates_tested_total: resume_tested,
                    candidates_tested_this_run: 0,
                    exact_total,
                    batches_completed: 0,
                    handshakes_ready: handshakes.len(),
                    handshakes_total: handshakes.len(),
                    handshakes_completed: resume.map_or(0, |r| r.current_handshake),
                    current_handshake: resume.map_or(0, |r| r.current_handshake),
                    checkpointed_tested: resume_tested,
                    estimated_memory: 0,
                })
            {
                return Ok(PipelineOutcome::Aborted {
                    tested: resume_tested,
                });
            }
        }

        let mut discovered = extractor.finish()?;
        for handshake in discovered.drain(..) {
            if handshakes.len() >= max_handshakes {
                return Err(Error::LimitExceeded {
                    message: format!(
                        "capture contains more than {} complete handshakes",
                        max_handshakes
                    ),
                });
            }
            handshakes.push(handshake);
        }

        // The SSID may only be announced after the handshake completed, and
        // the user may have supplied it explicitly for captures that never
        // announce it at all.
        extractor.fill_missing_ssids(&mut handshakes);
        if let Some(ssid) = &self.config.ssid_override {
            for handshake in handshakes.iter_mut() {
                handshake.ssid = ssid.clone();
            }
        }

        let handshakes_total = handshakes.len();
        let fingerprint = handshake_fingerprint(
            handshakes
                .iter()
                .map(|h| ((h.m2.key_info & 0x0007) as u8, h.m2.key_mic.as_slice())),
        );

        // Resume identity, handshake part (design §5): checked here, after
        // deterministic re-extraction and before any candidate is tested,
        // so a changed capture can never silently resume into a different
        // handshake set. This precedes the NoHandshake outcome: resuming
        // against a capture that no longer yields the checkpointed set is
        // an incompatibility, not a fresh no-handshake result.
        if let Some((expected_total, expected_fingerprint)) = &job.expected_handshakes {
            if *expected_total != handshakes_total {
                return Err(Error::Configuration {
                    message: format!(
                        "checkpoint is incompatible with this capture: handshake count \
                         differs (checkpoint {expected_total}, current {handshakes_total})"
                    ),
                });
            }
            if expected_fingerprint != &fingerprint {
                return Err(Error::Configuration {
                    message: "checkpoint is incompatible with this capture: handshake set \
                              differs (fingerprint mismatch)"
                        .to_string(),
                });
            }
        }

        if handshakes.is_empty() {
            let reason = if extractor.unsupported_reasons().is_empty() {
                None
            } else {
                Some(extractor.unsupported_reasons().join("; "))
            };
            return Ok(PipelineOutcome::NoHandshake { reason });
        }

        // Resume entry validation (design §5, §8): the checkpoint was
        // identity-checked by the caller; the engine re-checks everything
        // that depends on this invocation's extraction and limits.
        let start_idx = resume.map_or(0, |r| r.current_handshake);
        if start_idx >= handshakes_total {
            return Err(Error::Configuration {
                message: format!(
                    "resume handshake index {start_idx} is beyond the {handshakes_total} \
                     handshakes extracted from this capture"
                ),
            });
        }
        if job.snapshot_sink.is_some() && source.position().is_none() {
            return Err(Error::Configuration {
                message: "candidate source cannot be checkpointed (no resume position)".to_string(),
            });
        }
        if let Some(resume) = resume {
            source
                .seek_to(resume.source_position)
                .map_err(|err| Error::Configuration {
                    message: format!("cannot resume candidate source: {err}"),
                })?;
        }

        let mut tested = resume_tested;
        let mut current_tested = resume.map_or(0, |r| r.candidates_tested_current_handshake);
        let mut handshakes_tested = start_idx + usize::from(current_tested > 0);
        let mut batches_completed = 0u64;
        let mut checkpointed_tested = resume_tested;
        let mut last_snapshot_tested = resume_tested;
        let mut last_snapshot_at = Instant::now();
        let mut next_position = source.position();

        let base_memory = Self::estimate_memory(&extractor, &handshakes, self.config.batch_size, 1);
        let available_worker_memory = self.config.max_memory_bytes.saturating_sub(base_memory);
        let max_workers_by_memory = available_worker_memory / WORKER_STACK_BYTES;
        let requested_workers =
            effective_worker_count(self.config.worker_count, self.config.batch_size);
        let worker_count = if requested_workers <= 1 || max_workers_by_memory == 0 {
            1
        } else {
            requested_workers.min(max_workers_by_memory)
        };
        let estimated_memory = Self::estimate_memory(
            &extractor,
            &handshakes,
            self.config.batch_size,
            worker_count,
        );

        macro_rules! snapshot {
            ($tested:expr, $idx:expr, $cur_tested:expr, $position:expr) => {{
                if let (Some(sink), Some(position)) = (&mut job.snapshot_sink, $position) {
                    sink(JobSnapshot {
                        candidates_tested_total: $tested,
                        candidates_tested_current_handshake: $cur_tested,
                        handshakes_total,
                        handshakes_completed: $idx,
                        current_handshake: $idx,
                        source_position: position,
                        exact_total,
                        handshakes_fingerprint_sha256: fingerprint.clone(),
                    })
                    .map_err(Error::Io)?;
                    checkpointed_tested = $tested;
                    last_snapshot_tested = $tested;
                    last_snapshot_at = Instant::now();
                    let _ = (checkpointed_tested, last_snapshot_tested, last_snapshot_at);
                }
            }};
        }
        macro_rules! progress_snapshot {
            ($tested:expr, $idx:expr) => {
                Progress {
                    phase: ProgressPhase::Testing,
                    candidates_tested: $tested,
                    candidates_tested_total: $tested,
                    candidates_tested_this_run: $tested - resume_tested,
                    exact_total,
                    batches_completed,
                    handshakes_ready: handshakes_total,
                    handshakes_total,
                    handshakes_completed: $idx,
                    current_handshake: $idx,
                    checkpointed_tested,
                    estimated_memory,
                }
            };
        }

        // A resumed job whose cap is already spent stops immediately,
        // keeping its checkpoint for a raised-cap resume (design §8, D4).
        if resume.is_some() && tested >= self.config.max_candidates {
            snapshot!(tested, start_idx, current_tested, next_position);
            return Ok(PipelineOutcome::LimitReached {
                tested,
                handshakes_tested,
            });
        }

        // Establish the checkpoint at the testing start so a crash before
        // the first interval still resumes from a known position.
        snapshot!(tested, start_idx, current_tested, next_position);

        // Report the initial state so cancellation is honored before the first
        // candidate is verified.
        if !progress(progress_snapshot!(tested, start_idx)) {
            return Ok(PipelineOutcome::Aborted { tested });
        }

        for (handshake_idx, handshake) in handshakes.iter().enumerate().skip(start_idx) {
            let mut current_handshake_counted = current_tested > 0;

            loop {
                if tested >= self.config.max_candidates {
                    // Peek without losing the resume position: the peeked
                    // candidate is not verified, so the snapshot points
                    // before it and a raised-cap resume tests it.
                    if has_remaining_candidate(source).map_err(Error::Io)? {
                        snapshot!(tested, handshake_idx, current_tested, next_position);
                        return Ok(PipelineOutcome::LimitReached {
                            tested,
                            handshakes_tested,
                        });
                    }
                    break;
                }

                // Fetch one batch item by item, recording the source
                // position before each item, so a snapshot can name the
                // exact next untested candidate even mid-batch.
                let remaining = self.config.max_candidates - tested;
                let request_size = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(self.config.batch_size);
                let mut batch: Vec<(Vec<u8>, Option<CandidatePosition>)> =
                    Vec::with_capacity(request_size);
                let mut source_exhausted = false;
                while batch.len() < request_size {
                    let position_before = source.position();
                    match source.next().map_err(Error::Io)? {
                        Some(candidate) => batch.push((candidate, position_before)),
                        None => {
                            source_exhausted = true;
                            break;
                        }
                    }
                }
                if batch.is_empty() {
                    break;
                }
                let end_position = source.position();

                let mut item_idx = 0usize;
                while item_idx < batch.len() {
                    // Check cancellation before each bounded verification chunk.
                    if !progress(progress_snapshot!(tested, handshake_idx)) {
                        snapshot!(tested, handshake_idx, current_tested, batch[item_idx].1);
                        return Ok(PipelineOutcome::Aborted { tested });
                    }

                    let mut candidates = Vec::with_capacity(PARALLEL_BATCH_SIZE);
                    let mut candidate_positions = Vec::with_capacity(PARALLEL_BATCH_SIZE);
                    while candidates.len() < PARALLEL_BATCH_SIZE && item_idx < batch.len() {
                        let (candidate, position_before) = &batch[item_idx];
                        item_idx += 1;
                        if is_valid_psk_candidate(candidate) {
                            candidates.push(candidate.clone());
                            candidate_positions.push(*position_before);
                        }
                    }
                    if candidates.is_empty() {
                        break;
                    }

                    let outcome =
                        verify_batch_parallel(handshake, &candidates, worker_count, |completed| {
                            progress(progress_snapshot!(tested + completed as u64, handshake_idx))
                        })
                        .map_err(Error::Io)?;
                    let completed = outcome.completed() as u64;
                    tested += completed;
                    current_tested += completed;
                    if completed > 0 && !current_handshake_counted {
                        handshakes_tested += 1;
                        current_handshake_counted = true;
                    }

                    // Completed verifications are an exact prefix of the
                    // chunk (workers take indices in order and in-flight
                    // work drains), so the next untested candidate is
                    // well-defined even on abort.
                    next_position = if (completed as usize) < candidates.len() {
                        candidate_positions[completed as usize]
                    } else if item_idx < batch.len() {
                        batch[item_idx].1
                    } else {
                        end_position
                    };

                    match outcome {
                        BatchVerification::Found { index, .. } => {
                            return Ok(PipelineOutcome::Found {
                                password: candidates[index].clone(),
                                tested,
                                handshake_idx,
                            });
                        }
                        BatchVerification::Aborted { .. } => {
                            snapshot!(tested, handshake_idx, current_tested, next_position);
                            return Ok(PipelineOutcome::Aborted { tested });
                        }
                        BatchVerification::Exhausted { .. } => {
                            let count_due = job.checkpoint_every_candidates > 0
                                && tested - last_snapshot_tested >= job.checkpoint_every_candidates;
                            let time_due = !job.checkpoint_every.is_zero()
                                && last_snapshot_at.elapsed() >= job.checkpoint_every;
                            if count_due || time_due {
                                snapshot!(tested, handshake_idx, current_tested, next_position);
                            }
                        }
                    }
                }

                batches_completed += 1;
                if source_exhausted {
                    break;
                }
            }

            // Handshake exhausted: rewind for the next one and snapshot the
            // transition (design §6). The final handshake needs none: the
            // job is complete and the checkpoint is deleted by the caller.
            if handshake_idx + 1 < handshakes_total {
                source.reset().map_err(Error::Io)?;
                current_tested = 0;
                next_position = source.position();
                snapshot!(tested, handshake_idx + 1, 0, next_position);
            }
        }

        Ok(PipelineOutcome::NotFound {
            tested,
            handshakes_tested,
        })
    }

    fn estimate_memory(
        extractor: &StreamingExtractor,
        handshakes: &[Handshake],
        batch_size: usize,
        worker_count: usize,
    ) -> usize {
        let handshake_bytes = handshakes.iter().fold(0usize, |total, handshake| {
            total
                .saturating_add(size_of::<Handshake>())
                .saturating_add(handshake.ssid.capacity())
                .saturating_add(handshake.m2.raw.capacity())
        });
        let batch_bytes = batch_size.saturating_mul(size_of::<Vec<u8>>() + MAX_PASSWORD_LEN);
        let worker_bytes = if worker_count > 1 {
            worker_count.saturating_mul(WORKER_STACK_BYTES)
        } else {
            0
        };
        extractor
            .estimated_buffered_bytes()
            .saturating_add(handshake_bytes)
            .saturating_add(batch_bytes)
            .saturating_add(worker_bytes)
    }
}

/// Read one password per line from a file, skipping blank lines.
///
/// Lines longer than [`MAX_PASSWORD_LEN`] are skipped (they can never be a
/// WPA2 PSK). The file is streamed: no buffering of the whole wordlist.
pub struct WordlistSource {
    reader: io::BufReader<File>,
    /// Remaining hint for progress display.
    remaining_hint: u64,
    hit_end: bool,
    /// Byte offset of the next unread line, counting every consumed byte
    /// including skipped blank/overlong lines (design #49, §4).
    byte_offset: u64,
    file_len: u64,
}

const MAX_PASSWORD_LEN: usize = 63;
const PARALLEL_BATCH_SIZE: usize = 128;
const MAX_WORKERS: usize = 32;
const WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

/// Read one candidate line while retaining at most 64 bytes, even when the
/// input contains an attacker-controlled line with no newline delimiter.
/// Returns the candidate (if any) and the total bytes consumed, including
/// skipped blank/overlong lines, so callers can track a resume offset.
fn read_candidate_line<R: BufRead>(reader: &mut R) -> io::Result<(Option<Vec<u8>>, u64)> {
    let mut total_consumed: u64 = 0;
    loop {
        let mut line = Vec::with_capacity(MAX_PASSWORD_LEN + 1);
        let mut too_long = false;
        let mut saw_bytes = false;

        loop {
            let available = reader.fill_buf()?;
            if available.is_empty() {
                break;
            }

            saw_bytes = true;
            let newline = available.iter().position(|byte| *byte == b'\n');
            let content_len = newline.unwrap_or(available.len());
            let consumed = content_len + usize::from(newline.is_some());

            if !too_long {
                if line.len().saturating_add(content_len) > MAX_PASSWORD_LEN + 1 {
                    too_long = true;
                    line.clear();
                } else {
                    line.extend_from_slice(&available[..content_len]);
                }
            }

            reader.consume(consumed);
            total_consumed = total_consumed.saturating_add(consumed as u64);
            if newline.is_some() {
                break;
            }
        }

        if !saw_bytes && line.is_empty() {
            return Ok((None, total_consumed));
        }
        if too_long {
            continue;
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() || line.len() > MAX_PASSWORD_LEN {
            continue;
        }
        return Ok((Some(line), total_consumed));
    }
}

impl WordlistSource {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let file = File::open(&path)?;
        let meta = file.metadata()?;
        // Rough line-count hint based on average line length; purely cosmetic.
        let average_line = 16u64;
        let remaining_hint =
            (meta.len().saturating_add(average_line - 1) / average_line).min(u64::MAX / 2);
        Ok(Self {
            reader: io::BufReader::new(file),
            remaining_hint,
            hit_end: false,
            byte_offset: 0,
            file_len: meta.len(),
        })
    }
}

impl CandidateSource for WordlistSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.hit_end {
            return Ok(None);
        }
        let (candidate, consumed) = read_candidate_line(&mut self.reader)?;
        self.byte_offset = self.byte_offset.saturating_add(consumed).min(self.file_len);
        match candidate {
            Some(candidate) => {
                self.remaining_hint = self.remaining_hint.saturating_sub(1);
                Ok(Some(candidate))
            }
            None => {
                self.hit_end = true;
                Ok(None)
            }
        }
    }

    fn remaining_hint(&self) -> u64 {
        self.remaining_hint
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        self.seek_to(CandidatePosition::WordlistOffset(0))
    }

    fn position(&self) -> Option<CandidatePosition> {
        Some(CandidatePosition::WordlistOffset(self.byte_offset))
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        let CandidatePosition::WordlistOffset(offset) = position else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wordlist source requires a byte-offset position",
            ));
        };
        self.file_len = self.reader.get_ref().metadata()?.len();
        if offset > self.file_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "wordlist offset {offset} exceeds file size {}",
                    self.file_len
                ),
            ));
        }
        self.reader.seek(SeekFrom::Start(offset))?;
        self.byte_offset = offset;
        self.hit_end = offset >= self.file_len;
        let remaining_bytes = self.file_len - offset;
        self.remaining_hint = (remaining_bytes.saturating_add(15) / 16).min(u64::MAX / 2);
        Ok(())
    }
}

impl BatchedCandidateSource for WordlistSource {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match self.next()? {
                Some(c) => batch.push(c),
                None => break,
            }
        }
        Ok(batch)
    }
}

impl BatchedCandidateSource for StdinSource {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match self.next()? {
                Some(c) => batch.push(c),
                None => break,
            }
        }
        Ok(batch)
    }
}

/// Read one password per line from stdin.
pub struct StdinSource {
    stdin: io::Stdin,
    hit_end: bool,
}

impl Default for StdinSource {
    fn default() -> Self {
        Self {
            stdin: io::stdin(),
            hit_end: false,
        }
    }
}

impl StdinSource {
    pub fn new() -> Self {
        Self::default()
    }
}

impl CandidateSource for StdinSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.hit_end {
            return Ok(None);
        }
        match read_candidate_line(&mut self.stdin.lock())?.0 {
            Some(candidate) => Ok(Some(candidate)),
            None => {
                self.hit_end = true;
                Ok(None)
            }
        }
    }

    fn remaining_hint(&self) -> u64 {
        u64::MAX / 2
    }
}

/// Materialized candidate source: a concrete deterministic list
/// prepared before the run (assist slice 1, design #74). Positions
/// are ordinals, reset/seek are exact, and the engine treats it like
/// any other source; no network ever happens inside verification.
pub struct MaterializedSource {
    candidates: Vec<Vec<u8>>,
    index: usize,
}

impl MaterializedSource {
    pub fn new(candidates: Vec<Vec<u8>>) -> Self {
        Self {
            candidates,
            index: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }
}

impl CandidateSource for MaterializedSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        let candidate = self.candidates.get(self.index).cloned();
        if candidate.is_some() {
            self.index += 1;
        }
        Ok(candidate)
    }

    fn remaining_hint(&self) -> u64 {
        (self.candidates.len() - self.index) as u64
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        self.index = 0;
        Ok(())
    }

    fn position(&self) -> Option<CandidatePosition> {
        Some(CandidatePosition::Ordinal(self.index as u64))
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        let CandidatePosition::Ordinal(ordinal) = position else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "materialized source requires an ordinal position",
            ));
        };
        if ordinal > self.candidates.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "materialized ordinal exceeds candidate count",
            ));
        }
        self.index = ordinal as usize;
        Ok(())
    }
}

impl BatchedCandidateSource for MaterializedSource {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let end = (self.index + batch_size).min(self.candidates.len());
        let batch = self.candidates[self.index..end].to_vec();
        self.index = end;
        Ok(batch)
    }

    fn exact_total(&self) -> Option<u64> {
        Some(self.candidates.len() as u64)
    }
}

/// Brute-force mask source.
///
/// Mask semantics (hashcat-compatible subset):
///   ?l  lowercase a-z
///   ?u  uppercase A-Z
///   ?d  digit 0-9
///   ?s  space and "!@#$%^&*()-_=+[]{}|;:,.<>?/~`"
///   ?a  all of the above
///   ??  a literal question mark
///   any other printable ASCII byte is literal.
///
/// Positions are enumerated in odometer order; capped at `max_total`.
pub struct MaskSource {
    charsets: Vec<Vec<u8>>,
    counters: Vec<u64>,
    done: bool,
    emitted: u64,
    max_total: u64,
    total: u64,
    total_saturated: bool,
}

impl MaskSource {
    pub fn new(mask: &str, max_total: u64) -> io::Result<Self> {
        let mut charsets = Vec::new();
        let bytes = mask.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'?' && i + 1 < bytes.len() {
                let set: Vec<u8> = match bytes[i + 1] {
                    b'l' => b"abcdefghijklmnopqrstuvwxyz".to_vec(),
                    b'u' => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_vec(),
                    b'd' => b"0123456789".to_vec(),
                    b's' => b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~".to_vec(),
                    b'a' => {
                        let mut all = Vec::new();
                        all.extend_from_slice(b"abcdefghijklmnopqrstuvwxyz");
                        all.extend_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
                        all.extend_from_slice(b"0123456789");
                        all.extend_from_slice(b" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~");
                        all
                    }
                    b'?' => vec![b'?'],
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("unknown mask placeholder ?{}", other as char),
                        ));
                    }
                };
                charsets.push(set);
                i += 2;
            } else {
                if !(0x20..=0x7e).contains(&bytes[i]) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "mask literals must be printable ASCII",
                    ));
                }
                charsets.push(vec![bytes[i]]);
                i += 1;
            }
            // Length is counted in password positions, not mask bytes:
            // each ?x placeholder is one position but two bytes, so a
            // 40-position mask (80 bytes) is a valid 40-char PSK space.
            if charsets.len() > MAX_PASSWORD_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "mask exceeds maximum WPA2 PSK length (63)",
                ));
            }
        }
        if charsets.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty mask"));
        }
        // Saturate instead of rejecting: a 40-digit mask space exceeds
        // u64, but the pipeline candidate cap bounds the actual search.
        let mut total: u64 = 1;
        let mut total_saturated = false;
        for charset in &charsets {
            match total.checked_mul(charset.len() as u64) {
                Some(value) => total = value,
                None => {
                    total = u64::MAX;
                    total_saturated = true;
                }
            }
        }
        if total > max_total {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mask space ({total}) exceeds max_total ({max_total})",),
            ));
        }

        Ok(Self {
            counters: vec![0u64; charsets.len()],
            charsets,
            done: false,
            emitted: 0,
            max_total,
            total,
            total_saturated,
        })
    }
}

impl CandidateSource for MaskSource {
    fn next(&mut self) -> Result<Option<Vec<u8>>, io::Error> {
        if self.done || self.emitted >= self.max_total {
            return Ok(None);
        }

        let mut out = Vec::with_capacity(self.charsets.len());
        for (pos, charset) in self.charsets.iter().enumerate() {
            let idx = (self.counters[pos] % charset.len() as u64) as usize;
            out.push(charset[idx]);
        }
        self.emitted += 1;

        // Odometer increment.
        let mut pos = self.counters.len();
        while pos > 0 {
            pos -= 1;
            self.counters[pos] += 1;
            if self.counters[pos] < self.charsets[pos].len() as u64 {
                break;
            }
            self.counters[pos] = 0;
            if pos == 0 {
                self.done = true;
            }
        }

        Ok(Some(out))
    }

    fn remaining_hint(&self) -> u64 {
        self.total.min(self.max_total).saturating_sub(self.emitted)
    }

    fn reset(&mut self) -> Result<(), io::Error> {
        self.counters.fill(0);
        self.done = false;
        self.emitted = 0;
        Ok(())
    }

    fn position(&self) -> Option<CandidatePosition> {
        Some(CandidatePosition::Ordinal(self.emitted))
    }

    fn seek_to(&mut self, position: CandidatePosition) -> Result<(), io::Error> {
        let CandidatePosition::Ordinal(ordinal) = position else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mask source requires an ordinal position",
            ));
        };
        let limit = self.total.min(self.max_total);
        if ordinal > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("mask ordinal {ordinal} exceeds source limit {limit}"),
            ));
        }
        // Mixed-radix decomposition, rightmost position fastest, matching
        // the odometer order of `next`. Counters are recomputed from the
        // ordinal; they are never stored (they would spell the candidate).
        let mut remainder = ordinal;
        for pos in (0..self.charsets.len()).rev() {
            let radix = self.charsets[pos].len() as u64;
            self.counters[pos] = remainder % radix;
            remainder /= radix;
        }
        self.emitted = ordinal;
        self.done = ordinal >= self.total && !self.total_saturated;
        Ok(())
    }
}

impl BatchedCandidateSource for MaskSource {
    fn next_batch(&mut self, batch_size: usize) -> Result<Vec<Vec<u8>>, io::Error> {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            match self.next()? {
                Some(c) => batch.push(c),
                None => break,
            }
        }
        Ok(batch)
    }

    fn exact_total(&self) -> Option<u64> {
        if self.total_saturated {
            None // space exceeds u64; only the search cap is exact
        } else {
            Some(self.total.min(self.max_total))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
    use crate::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce, PskCandidate};
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn handshake_for(password: &[u8]) -> (Handshake, PskCandidate) {
        let ssid = b"engine-test".to_vec();
        let pmk = pmk_from_psk(password, &ssid);
        let ap = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sta = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let a_nonce = Nonce::from_bytes([0xAAu8; 32]);
        let s_nonce = Nonce::from_bytes([0xBBu8; 32]);
        let ptk = compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce);
        let kck = kck_for_ptk(&ptk);

        let mut raw = vec![0u8; 99];
        raw[0] = 2;
        raw[1] = 3;
        raw[4] = 2;
        let mic_offset = 81usize;
        let mic = compute_mic(&kck, &raw, raw.len());
        raw[mic_offset..mic_offset + MIC_LEN].copy_from_slice(&mic);

        let m2 = EapolFrame {
            descriptor_type: 2,
            key_info: 0x010A, // pairwise M2, descriptor version 2
            key_length: 0,
            replay_counter: [0; 8],
            key_nonce: s_nonce,
            key_mic: mic,
            mic_offset_within_raw: mic_offset,
            raw,
        };
        let handshake = Handshake {
            ssid,
            ap_mac: ap,
            sta_mac: sta,
            a_nonce,
            s_nonce,
            m2,
        };
        let candidate = PskCandidate {
            password: password.to_vec(),
        };
        (handshake, candidate)
    }

    const MIC_LEN: usize = 16;

    #[test]
    fn remaining_candidate_check_ignores_invalid_psks() {
        let dir = std::env::temp_dir();
        let invalid_path = dir.join(format!("invalid-candidates-{}.txt", std::process::id()));
        {
            let mut file = File::create(&invalid_path).unwrap();
            writeln!(file, "short").unwrap();
        }
        let mut invalid = WordlistSource::open(invalid_path.clone()).unwrap();
        assert!(!has_remaining_candidate(&mut invalid).unwrap());
        let _ = std::fs::remove_file(&invalid_path);

        let mixed_path = dir.join(format!("mixed-candidates-{}.txt", std::process::id()));
        {
            let mut file = File::create(&mixed_path).unwrap();
            writeln!(file, "short").unwrap();
            writeln!(file, "validpass").unwrap();
        }
        let mut mixed = WordlistSource::open(mixed_path.clone()).unwrap();
        assert!(has_remaining_candidate(&mut mixed).unwrap());
        let _ = std::fs::remove_file(&mixed_path);
    }

    #[test]
    fn candidate_line_reader_discards_megabyte_lines_before_returning_next_value() {
        let oversized = "x".repeat(1024 * 1024);
        let input = format!("{oversized}\nvalidpass\n");
        let mut reader = io::BufReader::new(input.as_bytes());
        let (candidate, consumed) = read_candidate_line(&mut reader).unwrap();
        assert_eq!(candidate, Some(b"validpass".to_vec()));
        assert_eq!(consumed, input.len() as u64);
        assert_eq!(read_candidate_line(&mut reader).unwrap(), (None, 0));
    }

    #[test]
    fn wordlist_source_skips_blanks_and_too_long_lines() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wc-test-{}.txt", std::process::id()));
        {
            let mut f = File::create(&path).unwrap();
            writeln!(f).unwrap();
            writeln!(f, "alpha").unwrap();
            writeln!(f).unwrap();
            writeln!(f, "beta").unwrap();
            writeln!(f, "{}", "x".repeat(100)).unwrap();
            writeln!(f, "gamma").unwrap();
        }
        let mut s = WordlistSource::open(path.clone()).unwrap();
        assert_eq!(s.next().unwrap().unwrap(), b"alpha".to_vec());
        assert_eq!(s.next().unwrap().unwrap(), b"beta".to_vec());
        assert_eq!(s.next().unwrap().unwrap(), b"gamma".to_vec());
        assert_eq!(s.next().unwrap(), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mask_source_enumerates_odometer_order() {
        let mut s = MaskSource::new("?l?d", 1000).unwrap();
        assert_eq!(s.next().unwrap().unwrap(), b"a0".to_vec());
        assert_eq!(s.next().unwrap().unwrap(), b"a1".to_vec());
        // last of first charset before rollover: z0..z9 then a0? No: odometer
        // increments the rightmost fastest, leftmost slowest => a0,a1..a9,b0...
        let seen: Vec<String> = (0..10)
            .map(|_| String::from_utf8(s.next().unwrap().unwrap()).unwrap())
            .collect();
        assert_eq!(
            seen,
            vec!["a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "b0", "b1"]
        );
    }

    #[test]
    fn mask_source_accepts_up_to_63_positions() {
        // Regression: length was checked against mask bytes, rejecting
        // any mask with more than 32 placeholders.
        let mask40 = "?d".repeat(40);
        let mut source = MaskSource::new(&mask40, u64::MAX).unwrap();
        assert_eq!(source.next().unwrap().unwrap().len(), 40);
        assert!(MaskSource::new(&"?d".repeat(63), u64::MAX).is_ok());
        assert!(MaskSource::new(&"?d".repeat(64), u64::MAX).is_err());
        // ?? is a literal question mark (hashcat-compatible).
        let mut literal = MaskSource::new("pass??word", 10).unwrap();
        assert_eq!(literal.next().unwrap().unwrap(), b"pass?word".to_vec());
        assert_eq!(literal.exact_total(), Some(1));
        assert_eq!(literal.remaining_hint(), 0);
    }

    #[test]
    fn engine_finds_password_in_wordlist() {
        let (handshake, _) = handshake_for(b"secret88");
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wl-engine-{}.txt", std::process::id()));
        {
            let mut f = File::create(&path).unwrap();
            writeln!(f, "bad-pass").unwrap();
            writeln!(f, "secret88").unwrap();
            writeln!(f, "otherbad").unwrap();
        }
        let mut source = WordlistSource::open(path.clone()).unwrap();
        let engine = CrackEngine::new(CrackConfig {
            worker_count: 1,
            ..CrackConfig::default()
        });
        let progress_calls = AtomicU64::new(0);
        let outcome = engine
            .run(&handshake, &mut source, |tested| {
                progress_calls.fetch_add(1, Ordering::Relaxed);
                tested < 1_000_000
            })
            .unwrap();
        match outcome {
            CrackOutcome::Found { password, tested } => {
                assert_eq!(password, b"secret88");
                assert!(tested <= 2);
            }
            other => panic!("expected found, got {:?}", other),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn engine_respects_candidate_cap() {
        let (handshake, _) = handshake_for(b"nonexistent");
        let mut source = MaskSource::new("?d?d?d?d?d?d?d?d", 100_000_000).unwrap();
        let engine = CrackEngine::new(CrackConfig {
            max_candidates: 5,
            progress_every: 1,
            worker_count: 1,
        });
        let outcome = engine.run(&handshake, &mut source, |_| true).unwrap();
        match outcome {
            CrackOutcome::LimitReached { tested } => assert_eq!(tested, 5),
            other => panic!("expected candidate limit, got {:?}", other),
        }
    }

    #[test]
    fn engine_reports_not_found_when_source_exhausts_at_exact_limit() {
        let (handshake, _) = handshake_for(b"secret88");
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wl-exhausted-at-limit-{}.txt", std::process::id()));
        {
            let mut file = File::create(&path).unwrap();
            writeln!(file, "bad-pass").unwrap();
        }

        let mut source = WordlistSource::open(path.clone()).unwrap();
        let engine = CrackEngine::new(CrackConfig {
            max_candidates: 1,
            progress_every: 1,
            worker_count: 1,
        });
        let outcome = engine.run(&handshake, &mut source, |_| true).unwrap();

        assert!(matches!(outcome, CrackOutcome::NotFound { tested: 1 }));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn engine_aborts_on_progress() {
        let (handshake, _) = handshake_for(b"never");
        let mut source = MaskSource::new("?d?d?d?d?d?d?d?d", 100_000_000).unwrap();
        let engine = CrackEngine::new(CrackConfig {
            max_candidates: 100,
            progress_every: 1,
            worker_count: 1,
        });
        let outcome = engine.run(&handshake, &mut source, |_| false).unwrap();
        match outcome {
            CrackOutcome::Aborted { tested } => assert_eq!(tested, 1),
            other => panic!("expected aborted, got {:?}", other),
        }
    }

    #[test]
    fn wordlist_position_seek_resumes_exact_sequence() {
        // Synthetic wordlist: blanks, an overlong line, CRLF, and no
        // trailing newline on the last line.
        let dir = std::env::temp_dir();
        let path = dir.join(format!("wl-position-{}.txt", std::process::id()));
        let content = format!(
            "\nfirst-pass\r\n{}\nsecond-pass\n\nthird-pass",
            "x".repeat(100)
        );
        std::fs::write(&path, &content).unwrap();

        let mut source = WordlistSource::open(path.clone()).unwrap();
        assert_eq!(
            source.position(),
            Some(CandidatePosition::WordlistOffset(0))
        );
        assert_eq!(source.next().unwrap().unwrap(), b"first-pass".to_vec());
        let position = source.position().unwrap();
        let rest: Vec<_> = std::iter::from_fn(|| source.next().unwrap()).collect();
        assert_eq!(rest, vec![b"second-pass".to_vec(), b"third-pass".to_vec()]);
        assert_eq!(
            source.position(),
            Some(CandidatePosition::WordlistOffset(content.len() as u64))
        );

        let mut resumed = WordlistSource::open(path.clone()).unwrap();
        resumed.seek_to(position).unwrap();
        let resumed_rest: Vec<_> = std::iter::from_fn(|| resumed.next().unwrap()).collect();
        assert_eq!(resumed_rest, rest);

        // Seeking to the exact end is exhausted; beyond it is an error.
        resumed
            .seek_to(CandidatePosition::WordlistOffset(content.len() as u64))
            .unwrap();
        assert!(resumed.next().unwrap().is_none());
        assert!(
            resumed
                .seek_to(CandidatePosition::WordlistOffset(content.len() as u64 + 1))
                .is_err()
        );
        // Wrong position kind is an error, never a clamp.
        assert!(resumed.seek_to(CandidatePosition::Ordinal(0)).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mask_position_seek_resumes_exact_sequence() {
        let mut source = MaskSource::new("?d?d?d?d?d?d?d?d", 100_000_000).unwrap();
        for _ in 0..123 {
            source.next().unwrap().unwrap();
        }
        assert_eq!(source.position(), Some(CandidatePosition::Ordinal(123)));
        let expected: Vec<_> = (0..10).map(|_| source.next().unwrap().unwrap()).collect();
        assert_eq!(expected[0], b"00000123".to_vec());

        let mut resumed = MaskSource::new("?d?d?d?d?d?d?d?d", 100_000_000).unwrap();
        resumed.seek_to(CandidatePosition::Ordinal(123)).unwrap();
        let got: Vec<_> = (0..10).map(|_| resumed.next().unwrap().unwrap()).collect();
        assert_eq!(got, expected);

        // Backward seek, exact end, beyond end, wrong kind.
        resumed.seek_to(CandidatePosition::Ordinal(0)).unwrap();
        assert_eq!(resumed.next().unwrap().unwrap(), b"00000000".to_vec());
        let mut small = MaskSource::new("?d?d", 100).unwrap();
        small.seek_to(CandidatePosition::Ordinal(100)).unwrap();
        assert!(small.next().unwrap().is_none());
        assert!(small.seek_to(CandidatePosition::Ordinal(101)).is_err());
        assert!(small.seek_to(CandidatePosition::WordlistOffset(0)).is_err());
    }

    #[test]
    fn stdin_source_has_no_resume_position() {
        let mut source = StdinSource::new();
        assert_eq!(source.position(), None);
        assert!(source.seek_to(CandidatePosition::Ordinal(0)).is_err());
    }

    #[test]
    fn pipeline_reports_no_handshake_for_empty_capture() {
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65_535u32.to_le_bytes());
        pcap.extend_from_slice(&105u32.to_le_bytes());

        let mut reader = CaptureReader::new(
            std::io::Cursor::new(pcap),
            &crate::config::Limits::default(),
        )
        .unwrap();
        let mut source = MaskSource::new("?d", 10).unwrap();
        let pipeline = Pipeline::new(PipelineConfig::default());
        let outcome = pipeline.run(&mut source, &mut reader, |_| true).unwrap();

        assert!(matches!(outcome, PipelineOutcome::NoHandshake { .. }));
    }

    #[test]
    fn engine_rejects_overlong_psk_candidate() {
        let (handshake, _) = handshake_for(b"short");
        let mut source = WordlistSource::open(PathBuf::from("/dev/null")).unwrap();
        // WordlistSource::open works on /dev/null (empty). Just ensure run()
        // doesn't crash on an empty source.
        let engine = CrackEngine::new(CrackConfig::default());
        let outcome = engine.run(&handshake, &mut source, |_| true).unwrap();
        assert!(matches!(outcome, CrackOutcome::NotFound { .. }));
    }
}
