//! Application lifecycle and orchestration.
//!
//! The application ties together the CLI, configuration, capture reader,
//! protocol layer, domain model, TUI, and reporting. Layers remain decoupled:
//! capture and protocol layers do not depend on the TUI.

use std::fs::File;
use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;

use crate::capture::CaptureReader;
use crate::charset::{CharsetSource, CharsetSpec};
use crate::cli::Cli;
use crate::config::Config;
use crate::domain::classify_link_type;
use crate::domain::{CaptureFormat, CaptureSummary, FrameMetadata};
use crate::engine::{
    BatchedCandidateSource, CaptureIdentity, Checkpoint, CheckpointFile, CheckpointLock,
    CheckpointPosition, CheckpointProgress, CheckpointRead, HandshakeProgress, JobControl,
    JobIdentity, JobSnapshot, LimitsAtWrite, MaskSource, Pipeline, PipelineConfig, PipelineOutcome,
    ResumeState, SourceIdentity, SourceKind, WordlistSource, hash_file, sha256_hex,
    ssid_override_hash,
};
use crate::error::{Error, Result};
use crate::tui;

/// Saved-key actions and first-startup prompt (design #74 §5).
/// Without the `assist` feature this is all a no-op and the tool is
/// fully offline, exactly as before.
#[cfg(feature = "assist")]
mod assist_app {
    use std::io::{BufRead, IsTerminal, Write};
    use std::process::ExitCode;

    use crate::assist::{
        Assist, AssistFailure, CaptureInsightRequest, DiagnosisRequest, FileKeyStore,
        KEY_ENTRY_SENTENCE, KeyDecision, KeyStore, KeyringKeyStore, NimTransport, NotFoundRequest,
        ensure_key,
    };

    pub type Facade = Assist<NimTransport>;

    fn store() -> Option<KeyringKeyStore> {
        FileKeyStore::default_location().map(KeyringKeyStore::new)
    }

    fn interactive() -> bool {
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
    }

    fn ask_choice() -> Option<u8> {
        println!("{KEY_ENTRY_SENTENCE}");
        println!("1) Entrer une clé  2) Continuer sans  3) Quitter");
        print!("Choix (1-3) : ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).ok()?;
        line.trim().parse().ok()
    }

    fn ask_key() -> Option<String> {
        rpassword::prompt_password("Clé d'accès (entrée vide pour continuer sans) : ").ok()
    }

    /// `--replace-saved-key` / `--remove-saved-key`: plain settings
    /// actions, no labelling (design §5).
    pub fn saved_key_action(replace: bool) -> ExitCode {
        let Some(store) = store() else {
            eprintln!("error: no configuration directory available");
            return ExitCode::FAILURE;
        };
        if !replace {
            return match store.delete_key().and_then(|()| store.clear_declined()) {
                Ok(()) => {
                    println!("Clé supprimée. Tout fonctionne comme avant.");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        if !interactive() {
            eprintln!("error: replacing the saved key needs an interactive terminal");
            return ExitCode::FAILURE;
        }
        println!("{KEY_ENTRY_SENTENCE}");
        match ask_key().and_then(crate::assist::ApiKey::new) {
            Some(key) => match store.save_key(&key) {
                Ok(()) => {
                    println!("Clé enregistrée.");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            },
            None => {
                println!("Aucune clé enregistrée. Tout fonctionne comme avant.");
                ExitCode::SUCCESS
            }
        }
    }

    /// First-startup lifecycle. `allow_prompt` is false for
    /// `--output` runs, which never prompt and never call out.
    /// Returns `None` when the user chose to quit.
    pub fn prepare(allow_prompt: bool) -> Option<Option<Facade>> {
        let store = store()?;
        let decision = ensure_key(
            &store,
            allow_prompt && interactive(),
            &mut ask_choice,
            &mut ask_key,
        );
        match decision {
            KeyDecision::Quit => None,
            KeyDecision::Without => Some(None),
            KeyDecision::Available => {
                let key = store.load_key().ok().flatten();
                Some(key.map(|key| Assist::new(NimTransport::new(), Some(key))))
            }
        }
    }

    /// Slice 1 (uses 1-8): prepare a materialized candidate source
    /// before the job. Every remote call degrades independently; if
    /// preparation is impossible (no key, wordlist over the
    /// materialization cap, all calls failed) the caller streams the
    /// wordlist in file order exactly as before. Never used with
    /// --checkpoint: a materialized ordering is not reproducible
    /// across runs, so resumable jobs keep the plain source and its
    /// exact identity (design #49/#74).
    pub fn prepare_candidates(
        facade: &mut Option<Facade>,
        wordlist: &std::path::Path,
        ssid: Option<&str>,
    ) -> Option<crate::engine::MaterializedSource> {
        use crate::candidates::{
            MAX_COMBINED, MAX_GENERATED, MAX_MATERIALIZED, MAX_MUTATED, MaterializeInput,
            WordlistStats, apply_mutations, base_words, cluster_shapes, combine_fragments,
            materialize, read_wordlist_capped, validate_generated,
        };
        let facade = facade.as_mut()?;
        if !facade.has_key() {
            return None;
        }
        let wordlist = read_wordlist_capped(wordlist, MAX_MATERIALIZED).ok()??;
        if wordlist.is_empty() {
            return None;
        }
        eprintln!("Préparation…");
        let stats = WordlistStats::from_candidates(&wordlist);
        let rubric = facade.candidate_strategy(&stats, ssid).unwrap_or_default();
        let generated = facade
            .generate_candidates(ssid, MAX_GENERATED)
            .map(|raw| validate_generated(raw, MAX_GENERATED))
            .unwrap_or_default();
        let (rules, plan) = facade.candidate_rules(&stats).unwrap_or_default();
        let bases = base_words(&wordlist, &rubric);
        let mutated = apply_mutations(&bases, &rules, MAX_MUTATED);
        let combined = combine_fragments(&bases, &plan, MAX_COMBINED);
        let shapes = cluster_shapes(&wordlist, 64);
        let preferred_shapes = facade.adjudicate_dedup(&shapes).unwrap_or_default();
        if let Ok((text, _budget)) = facade.estimate(&stats, 0) {
            println!("Estimation : {text}");
        }
        let candidates = materialize(MaterializeInput {
            wordlist,
            generated,
            mutated,
            combined,
            rubric,
            preferred_shapes,
        });
        if candidates.is_empty() {
            return None;
        }
        eprintln!("Candidats préparés : {}", candidates.len());
        Some(crate::engine::MaterializedSource::new(candidates))
    }

    /// Use 9: print a plain-language explanation when one is
    /// available; print nothing extra otherwise.
    pub fn explain(facade: &mut Option<Facade>, request: &DiagnosisRequest) {
        let Some(facade) = facade.as_mut() else {
            return;
        };
        match facade.diagnose(request) {
            Ok(text) => println!("Explication : {text}"),
            Err(AssistFailure::KeyRefused) => {
                println!(
                    "La clé enregistrée a été refusée. Tu peux la remplacer avec --replace-saved-key, ou continuer sans."
                );
            }
            Err(_) => {}
        }
    }

    /// Uses 10-12: phrase locally computed diagnostics in one call.
    pub fn explain_capture(
        facade: &mut Option<Facade>,
        diagnostics: &crate::diagnostics::CaptureDiagnostics,
        timestamps_are_microseconds: bool,
    ) {
        let Some(facade) = facade.as_mut() else {
            return;
        };
        let request =
            CaptureInsightRequest::from_diagnostics(diagnostics, timestamps_are_microseconds);
        match facade.capture_insight(&request) {
            Ok(text) => println!("Explication : {text}"),
            Err(AssistFailure::KeyRefused) => {
                println!(
                    "La clé enregistrée a été refusée. Tu peux la remplacer avec --replace-saved-key, ou continuer sans."
                );
            }
            Err(_) => {}
        }
    }

    /// Use 13: explain an exhausted search from job statistics.
    pub fn explain_not_found(
        facade: &mut Option<Facade>,
        tested: u64,
        handshakes_tested: usize,
        source_kind: &str,
    ) {
        let Some(facade) = facade.as_mut() else {
            return;
        };
        let request = NotFoundRequest::new(tested, handshakes_tested, source_kind);
        match facade.explain_not_found(&request) {
            Ok(text) => println!("Explication : {text}"),
            Err(AssistFailure::KeyRefused) => {
                println!(
                    "La clé enregistrée a été refusée. Tu peux la remplacer avec --replace-saved-key, ou continuer sans."
                );
            }
            Err(_) => {}
        }
    }
}

#[cfg(not(feature = "assist"))]
mod assist_app {
    use std::process::ExitCode;

    pub struct Facade;

    pub fn saved_key_action(_replace: bool) -> ExitCode {
        eprintln!("error: this build has no saved-key support");
        ExitCode::FAILURE
    }

    pub fn prepare(_allow_prompt: bool) -> Option<Option<Facade>> {
        Some(None)
    }

    pub fn explain(_facade: &mut Option<Facade>, _request: &crate::assist::DiagnosisRequest) {}

    pub fn explain_capture(
        _facade: &mut Option<Facade>,
        _diagnostics: &crate::diagnostics::CaptureDiagnostics,
        _timestamps_are_microseconds: bool,
    ) {
    }

    pub fn explain_not_found(
        _facade: &mut Option<Facade>,
        _tested: u64,
        _handshakes_tested: usize,
        _source_kind: &str,
    ) {
    }

    pub fn prepare_candidates(
        _facade: &mut Option<Facade>,
        _wordlist: &std::path::Path,
        _ssid: Option<&str>,
    ) -> Option<crate::engine::MaterializedSource> {
        None
    }
}

/// Run the application from a parsed `Cli`.
pub fn run(cli: Cli) -> ExitCode {
    if cli.replace_saved_key {
        return assist_app::saved_key_action(true);
    }
    if cli.remove_saved_key {
        return assist_app::saved_key_action(false);
    }
    let want_tui = cli.tui;
    let want_crack = cli.crack;
    let wordlist = cli.wordlist.clone();
    let mask = cli.mask.clone();
    let charset = cli.charset.clone();
    let length = cli.length.clone();
    let mask_file = cli.mask_file.clone();
    let ssid = cli.ssid.clone();
    let checkpoint = cli.checkpoint.clone().map(|path| CheckpointOptions {
        path,
        resume: cli.resume,
        fresh: cli.fresh,
    });
    let config = cli.into_config();
    if let Err(err) = config.validate() {
        eprintln!("configuration error: {err}");
        return ExitCode::FAILURE;
    }

    // First startup may ask for a key once, before any job. Report
    // export (--output) never prompts and never calls out.
    let mut facade = match assist_app::prepare(config.output.is_none()) {
        Some(facade) => facade,
        None => return ExitCode::SUCCESS,
    };

    let source_kind = if wordlist.is_some() {
        "wordlist"
    } else if mask.is_some() || mask_file.is_some() {
        "mask"
    } else if charset.is_some() {
        "charset"
    } else {
        "stdin"
    };
    if want_crack {
        return match run_crack(
            &config,
            wordlist,
            mask,
            charset,
            length,
            mask_file,
            ssid,
            checkpoint,
            &mut facade,
        ) {
            Ok(outcome) => match outcome {
                PipelineOutcome::Found {
                    password, tested, ..
                } => {
                    let text = String::from_utf8_lossy(&password);
                    println!("RESULT: PASSWORD FOUND after {tested} candidates: {text}");
                    ExitCode::SUCCESS
                }
                PipelineOutcome::NotFound {
                    tested,
                    handshakes_tested,
                } => {
                    println!(
                        "RESULT: NOT FOUND — exhausted {tested} candidates across {handshakes_tested} handshake(s)"
                    );
                    assist_app::explain_not_found(
                        &mut facade,
                        tested,
                        handshakes_tested,
                        source_kind,
                    );
                    ExitCode::FAILURE
                }
                PipelineOutcome::LimitReached {
                    tested,
                    handshakes_tested,
                } => {
                    println!(
                        "RESULT: INCOMPLETE — candidate limit reached after {tested} tests across {handshakes_tested} handshake(s); candidates remain"
                    );
                    ExitCode::FAILURE
                }
                PipelineOutcome::NoHandshake { reason } => {
                    assist_app::explain(
                        &mut facade,
                        &crate::assist::DiagnosisRequest::no_usable_handshake(),
                    );
                    match reason {
                        Some(reason) => println!(
                            "RESULT: NO USABLE HANDSHAKE — {reason}; no candidates were tested"
                        ),
                        None => println!("RESULT: NO USABLE HANDSHAKE — no candidates were tested"),
                    }
                    ExitCode::FAILURE
                }
                PipelineOutcome::Aborted { tested } => {
                    println!("RESULT: ABORTED after {tested} candidates");
                    ExitCode::FAILURE
                }
            },
            Err(Error::Io(err)) => {
                eprintln!("I/O error: {err}");
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if want_tui {
        return match inspect(&config) {
            Ok(summary) => {
                if let Err(err) = tui::run(Ok(summary)) {
                    eprintln!("tui error: {err}");
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(err) => match err {
                Error::Io(err) => {
                    eprintln!("I/O error: {err}");
                    ExitCode::FAILURE
                }
                err => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            },
        };
    }

    match inspect_with_diagnostics(&config) {
        Ok((summary, diagnostics)) => {
            if let Some(output) = &config.output {
                if let Err(err) = write_report(&summary, output) {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            } else {
                print!("{summary}");
                let timestamps_are_microseconds = matches!(summary.format, CaptureFormat::Pcap);
                print!("{}", diagnostics.render(timestamps_are_microseconds));
                if !diagnostics.is_empty() {
                    assist_app::explain_capture(
                        &mut facade,
                        &diagnostics,
                        timestamps_are_microseconds,
                    );
                } else if !summary.diagnostics.is_empty() || summary.packet_count == 0 {
                    let request =
                        crate::assist::DiagnosisRequest::from_summary(&summary, "unknown");
                    assist_app::explain(&mut facade, &request);
                }
            }
            ExitCode::SUCCESS
        }
        Err(Error::Io(err)) => {
            eprintln!("I/O error: {err}");
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Inspect a capture file according to `Config`.
pub fn inspect(config: &Config) -> Result<CaptureSummary> {
    inspect_with_diagnostics(config).map(|(summary, _)| summary)
}

/// Inspect plus local slice-2 diagnostics (uses 10-12), computed in
/// the same streaming pass. Detection is local; no network here.
pub fn inspect_with_diagnostics(
    config: &Config,
) -> Result<(CaptureSummary, crate::diagnostics::CaptureDiagnostics)> {
    let metadata = std::fs::metadata(&config.input)?;
    if metadata.len() > config.limits.max_file_size {
        return Err(Error::LimitExceeded {
            message: format!(
                "capture file {} is {} bytes, exceeds max_file_size {}",
                config.input.display(),
                metadata.len(),
                config.limits.max_file_size
            ),
        });
    }

    let file = File::open(&config.input)?;
    let mut reader = CaptureReader::new(file, &config.limits)?;

    let format = match reader.format() {
        crate::capture::CaptureFormat::Pcap => CaptureFormat::Pcap,
        crate::capture::CaptureFormat::Pcapng => CaptureFormat::Pcapng,
    };
    let mut summary = CaptureSummary {
        source: config.input.clone(),
        format,
        // Filled in after reading: PCAPNG interfaces are only known once
        // their Interface Description Blocks have been seen.
        link_types: Vec::new(),
        packet_count: 0,
        captured_bytes: 0,
        offered_bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        diagnostics: Vec::new(),
        frames: Vec::new(),
    };

    let mut analyzer = crate::diagnostics::DiagnosticsAnalyzer::new();
    for record in &mut reader {
        let record = record?;
        if summary.packet_count >= config.limits.max_record_count {
            return Err(Error::LimitExceeded {
                message: format!(
                    "record count exceeds max_record_count {}",
                    config.limits.max_record_count
                ),
            });
        }
        analyzer.feed(record.link_type, &record.payload, record.timestamp);
        summary.packet_count += 1;
        summary.captured_bytes += u64::from(record.caplen);
        summary.offered_bytes += u64::from(record.orig_len);
        summary.first_timestamp = summary.first_timestamp.or(Some(record.timestamp));
        summary.last_timestamp = Some(record.timestamp);
        // Retained per-frame metadata must respect the memory budget too;
        // --max-memory previously only constrained the crack pipeline.
        let retained = summary
            .frames
            .len()
            .saturating_add(1)
            .saturating_mul(std::mem::size_of::<FrameMetadata>());
        if retained > config.limits.max_memory {
            return Err(Error::LimitExceeded {
                message: format!(
                    "retained frame metadata exceeds max_memory {} bytes",
                    config.limits.max_memory
                ),
            });
        }
        summary.frames.push(FrameMetadata {
            index: record.index,
            timestamp: record.timestamp,
            caplen: record.caplen,
            orig_len: record.orig_len,
            link_type: record.link_type,
            classification: classify_link_type(record.link_type),
        });
    }

    summary.link_types = reader.link_types();
    summary.diagnostics = reader.diagnostics().to_vec();
    Ok((summary, analyzer.finish()))
}

/// Write a sanitized JSON report of `summary` to `output`.
fn write_report(summary: &CaptureSummary, output: &std::path::Path) -> Result<()> {
    let mut file = File::create(output)?;
    serde_json::to_writer_pretty(&mut file, summary)?;
    file.write_all(b"\n")?;
    Ok(())
}

fn format_elapsed(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

/// Checkpoint flags for one `--crack` run (design #49, §7). The path is
/// always explicit (decision D1: no default location).
#[derive(Debug, Clone)]
pub struct CheckpointOptions {
    /// Checkpoint file path named by the user.
    pub path: std::path::PathBuf,
    /// Require and resume from an existing valid checkpoint.
    pub resume: bool,
    /// Discard any existing checkpoint and start over.
    pub fresh: bool,
}

/// Graceful/force signal state (design #49, §6).
///
/// Signal handlers only set atomic flags. This latch, polled by the
/// progress monitor thread, turns the first SIGINT or SIGTERM into a
/// graceful stop and a second SIGINT into an immediate exit (130) that
/// keeps the previous checkpoint. A second SIGTERM is ignored.
#[derive(Debug, Default)]
struct SignalLatch {
    graceful: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalAction {
    None,
    Graceful,
    Force,
}

impl SignalLatch {
    fn poll(&mut self, sigint: bool, sigterm: bool) -> SignalAction {
        if sigint && self.graceful {
            SignalAction::Force
        } else if (sigint || sigterm) && !self.graceful {
            self.graceful = true;
            SignalAction::Graceful
        } else {
            SignalAction::None
        }
    }
}

/// What happens to the checkpoint file for each outcome (design §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckpointDisposition {
    /// Job provably complete (`Found`/`NotFound`): delete the file.
    Delete,
    /// Job resumable (`LimitReached`/`Aborted`): keep the file.
    Keep,
    /// No checkpoint was created (`NoHandshake`): nothing to do.
    None,
}

fn checkpoint_disposition(outcome: &PipelineOutcome) -> CheckpointDisposition {
    match outcome {
        PipelineOutcome::Found { .. } | PipelineOutcome::NotFound { .. } => {
            CheckpointDisposition::Delete
        }
        PipelineOutcome::LimitReached { .. } | PipelineOutcome::Aborted { .. } => {
            CheckpointDisposition::Keep
        }
        PipelineOutcome::NoHandshake { .. } => CheckpointDisposition::None,
    }
}

/// Canonical charset-spec identity hash. The spec text itself is never
/// stored; inline `--charset/--length` and an equivalent `--mask-file`
/// produce the same identity.
fn charset_definition_hash(spec: &CharsetSpec) -> String {
    let mut data = b"charset\0".to_vec();
    data.extend_from_slice(&spec.charset);
    data.extend_from_slice(&(spec.min_length as u64).to_le_bytes());
    data.extend_from_slice(&(spec.max_length as u64).to_le_bytes());
    sha256_hex(&data)
}

/// A checkpoint prepared for one run: lock held, lifecycle rules applied,
/// resume state validated against capture/source/SSID identity. The
/// handshake-set part of the identity is validated by the engine after
/// extraction, before any candidate is tested.
struct PreparedCheckpoint {
    file: CheckpointFile,
    _lock: CheckpointLock,
    capture: CaptureIdentity,
    source: SourceIdentity,
    ssid_override_sha256: Option<String>,
    resume: Option<ResumeState>,
    expected_handshakes: Option<(usize, String)>,
    created_unix_ms: u64,
}

fn prepare_checkpoint(
    options: &CheckpointOptions,
    capture: CaptureIdentity,
    source: SourceIdentity,
    ssid_override_sha256: Option<String>,
    source_exact_total: Option<u64>,
) -> Result<PreparedCheckpoint> {
    let file = CheckpointFile::new(options.path.clone());
    // Lock before touching the file: a second job on the same checkpoint
    // fails fast instead of interleaving writes or deletions.
    let lock = file.acquire_lock()?;

    let mut resume = None;
    let mut expected_handshakes = None;
    let mut created_unix_ms = 0;

    if options.fresh {
        // Explicit user act: discard whatever is there, corrupt or not.
        file.delete()?;
    } else if options.resume {
        let identity = JobIdentity {
            capture: capture.clone(),
            source: source.clone(),
            ssid_override_sha256: ssid_override_sha256.clone(),
            // Known only after extraction; the engine validates these.
            handshakes_total: None,
            handshakes_fingerprint_sha256: None,
            source_exact_total,
        };
        match file.read(&identity) {
            CheckpointRead::Valid(checkpoint) => {
                created_unix_ms = checkpoint.created_unix_ms;
                expected_handshakes = Some((
                    checkpoint.handshakes.total as usize,
                    checkpoint.handshakes.fingerprint_sha256.clone(),
                ));
                resume = Some(ResumeState::from_checkpoint(&checkpoint));
            }
            CheckpointRead::Absent => {
                return Err(Error::Configuration {
                    message: format!(
                        "--resume given but no checkpoint exists at {}",
                        options.path.display()
                    ),
                });
            }
            CheckpointRead::Corrupt {
                reason,
                quarantine_path,
            } => {
                let quarantine = match quarantine_path {
                    Some(path) => format!("; damaged file quarantined to {}", path.display()),
                    None => "; damaged file could not be quarantined".to_string(),
                };
                return Err(Error::Configuration {
                    message: format!(
                        "checkpoint {} is corrupt: {reason}{quarantine}; \
                         re-run with --fresh to start over",
                        options.path.display()
                    ),
                });
            }
            CheckpointRead::Incompatible { reason } => {
                return Err(Error::Configuration {
                    message: format!(
                        "checkpoint {} is incompatible with this job: {reason}; \
                         file left untouched",
                        options.path.display()
                    ),
                });
            }
            CheckpointRead::Io(err) => return Err(Error::Io(err)),
        }
    } else if options.path.exists() {
        // Neither silent resume nor silent overwrite (design §7).
        return Err(Error::Configuration {
            message: format!(
                "checkpoint {} already exists; re-run with --resume to continue \
                 from it or --fresh to discard it and start over",
                options.path.display()
            ),
        });
    }

    Ok(PreparedCheckpoint {
        file,
        _lock: lock,
        capture,
        source,
        ssid_override_sha256,
        resume,
        expected_handshakes,
        created_unix_ms,
    })
}

/// Offline WPA2 PSK verification using one configured candidate source.
#[allow(clippy::too_many_arguments)]
fn run_crack(
    config: &Config,
    wordlist: Option<std::path::PathBuf>,
    mask: Option<String>,
    charset: Option<String>,
    length: Option<String>,
    mask_file: Option<std::path::PathBuf>,
    ssid: Option<String>,
    checkpoint: Option<CheckpointOptions>,
    facade: &mut Option<assist_app::Facade>,
) -> Result<PipelineOutcome> {
    let metadata = std::fs::metadata(&config.input)?;
    if metadata.len() > config.limits.max_file_size {
        return Err(Error::LimitExceeded {
            message: format!(
                "capture file {} is {} bytes, exceeds max_file_size {}",
                config.input.display(),
                metadata.len(),
                config.limits.max_file_size
            ),
        });
    }

    let checkpoint_enabled = checkpoint.is_some();
    let ssid_hash = ssid_override_hash(ssid.as_deref().map(str::as_bytes));

    // Source construction also yields the source identity when
    // checkpointing. A wordlist is hashed in full (decision D2) only then;
    // without --checkpoint nothing extra is read.
    let (mut source, source_identity): (Box<dyn BatchedCandidateSource>, Option<SourceIdentity>) =
        match (wordlist, mask, charset, length, mask_file) {
            (Some(path), None, None, None, None) => {
                let identity = if checkpoint_enabled {
                    let (size_bytes, definition_sha256) = hash_file(&path)?;
                    Some(SourceIdentity {
                        kind: SourceKind::Wordlist,
                        definition_sha256,
                        size_bytes,
                    })
                } else {
                    None
                };
                if checkpoint_enabled {
                    (Box::new(WordlistSource::open(path)?), identity)
                } else if let Some(source) =
                    assist_app::prepare_candidates(facade, &path, ssid.as_deref())
                {
                    (Box::new(source), identity)
                } else {
                    (Box::new(WordlistSource::open(path)?), identity)
                }
            }
            (None, Some(pattern), None, None, None) => {
                let identity = checkpoint_enabled.then(|| SourceIdentity {
                    kind: SourceKind::Mask,
                    definition_sha256: sha256_hex(pattern.as_bytes()),
                    size_bytes: 0,
                });
                (Box::new(MaskSource::new(&pattern, u64::MAX)?), identity)
            }
            (None, None, Some(charset), Some(length), None) => {
                let spec = CharsetSpec::from_parts(&charset, &length)?;
                let identity = checkpoint_enabled.then(|| SourceIdentity {
                    kind: SourceKind::Charset,
                    definition_sha256: charset_definition_hash(&spec),
                    size_bytes: 0,
                });
                (Box::new(CharsetSource::new(spec, u64::MAX)?), identity)
            }
            (None, None, None, None, Some(path)) => {
                // A mask config is one short line; never load an
                // unbounded file into memory.
                use std::io::Read as _;
                let mut contents = String::new();
                std::fs::File::open(&path)?
                    .take(64 * 1024 + 1)
                    .read_to_string(&mut contents)?;
                if contents.len() > 64 * 1024 {
                    return Err(Error::Configuration {
                        message: "mask file exceeds 64 KiB".to_string(),
                    });
                }
                let spec = CharsetSpec::parse_config(&contents)?;
                let identity = checkpoint_enabled.then(|| SourceIdentity {
                    kind: SourceKind::Charset,
                    definition_sha256: charset_definition_hash(&spec),
                    size_bytes: 0,
                });
                (Box::new(CharsetSource::new(spec, u64::MAX)?), identity)
            }
            _ => {
                return Err(Error::Configuration {
                    message: "choose exactly one candidate source".to_string(),
                });
            }
        };

    // Checkpoint lifecycle rules apply before the capture is opened for
    // extraction, so an existing-file or resume error fails fast.
    let prepared = match (&checkpoint, source_identity) {
        (Some(options), Some(source_identity)) => {
            let (size_bytes, sha256) = hash_file(&config.input)?;
            Some(prepare_checkpoint(
                options,
                CaptureIdentity { size_bytes, sha256 },
                source_identity,
                ssid_hash,
                source.exact_total(),
            )?)
        }
        _ => None,
    };
    if let Some(prepared) = &prepared
        && let Some(resume) = &prepared.resume
    {
        eprintln!(
            "resuming checkpoint {} after {} tested candidates",
            prepared.file.path().display(),
            resume.candidates_tested_total
        );
    }

    let file = File::open(&config.input)?;
    let mut reader = CaptureReader::new(file, &config.limits)?;

    let max_candidates = 10_000_000u64;
    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates,
        batch_size: 256,
        worker_count: 0,
        max_handshakes: 64,
        max_memory_bytes: config.limits.max_memory,
        max_packet_size: usize::try_from(config.limits.max_packet_size).map_err(|_| {
            Error::Configuration {
                message: "max_packet_size does not fit this platform".to_string(),
            }
        })?,
        extractor_config: Default::default(),
        ssid_override: ssid.map(String::into_bytes),
    });

    // Signal handlers only set atomic flags; the monitor thread polls them
    // and turns the first SIGINT/SIGTERM into the graceful latch the
    // pipeline observes, and a second SIGINT into an immediate exit 130
    // keeping the previous checkpoint (design §6).
    let interrupted = Arc::new(AtomicBool::new(false));
    let sigint_flag = Arc::new(AtomicBool::new(false));
    let sigterm_flag = Arc::new(AtomicBool::new(false));
    let _sigint_registration = flag::register(SIGINT, Arc::clone(&sigint_flag))?;
    let _sigterm_registration = flag::register(SIGTERM, Arc::clone(&sigterm_flag))?;

    let started = Instant::now();
    let started_testing = Arc::new(AtomicBool::new(false));
    let displayed_tested = Arc::new(AtomicU64::new(0));
    let displayed_saved = Arc::new(AtomicU64::new(0));
    let last_progress_ms = Arc::new(AtomicU64::new(0));
    let stop_monitor = Arc::new(AtomicBool::new(false));

    eprint!("PREPARING | reading capture and locating handshakes...");
    let _ = std::io::stderr().flush();

    let monitor_started = started;
    let monitor_started_testing = Arc::clone(&started_testing);
    let monitor_displayed_tested = Arc::clone(&displayed_tested);
    let monitor_displayed_saved = Arc::clone(&displayed_saved);
    let monitor_last_progress_ms = Arc::clone(&last_progress_ms);
    let monitor_stop = Arc::clone(&stop_monitor);
    let monitor_interrupted = Arc::clone(&interrupted);
    let monitor_sigint = Arc::clone(&sigint_flag);
    let monitor_sigterm = Arc::clone(&sigterm_flag);
    let monitor = thread::Builder::new()
        .name("streamcrack-progress".to_string())
        .spawn(move || {
            let mut previous_count = 0u64;
            let mut previous_tick = Instant::now();
            let mut signals = SignalLatch::default();

            loop {
                // Wake in short slices so joining this thread after the
                // pipeline finishes does not add up to a full second to
                // every run, however few candidates were tested, and so
                // signals are observed promptly. Progress is still printed
                // at most once per second.
                let tick_deadline = Instant::now() + Duration::from_secs(1);
                while Instant::now() < tick_deadline {
                    if monitor_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let sigint = monitor_sigint.swap(false, Ordering::Relaxed);
                    let sigterm = monitor_sigterm.swap(false, Ordering::Relaxed);
                    match signals.poll(sigint, sigterm) {
                        SignalAction::Graceful => {
                            monitor_interrupted.store(true, Ordering::Relaxed);
                            eprintln!();
                            eprintln!(
                                "stopping gracefully; press Ctrl+C again to exit immediately"
                            );
                        }
                        SignalAction::Force => {
                            eprintln!("second Ctrl+C: exiting immediately (130)");
                            let _ = std::io::stderr().flush();
                            std::process::exit(130);
                        }
                        SignalAction::None => {}
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                if monitor_stop.load(Ordering::Relaxed) {
                    break;
                }
                if !monitor_started_testing.load(Ordering::Relaxed) {
                    continue;
                }

                let now = Instant::now();
                let count = monitor_displayed_tested.load(Ordering::Relaxed);
                let interval = now
                    .duration_since(previous_tick)
                    .as_secs_f64()
                    .max(f64::EPSILON);
                let speed = count.saturating_sub(previous_count) as f64 / interval;
                let elapsed = monitor_started.elapsed();
                let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
                let last_progress = monitor_last_progress_ms.load(Ordering::Relaxed);
                let state = if elapsed_ms.saturating_sub(last_progress) >= 5_000 {
                    "NO RECENT PROGRESS"
                } else {
                    "RUNNING"
                };

                if checkpoint_enabled {
                    eprint!(
                        "\r{} | tested: {} | saved: {} | speed: {:.0} candidates/s | elapsed: {}",
                        state,
                        count,
                        monitor_displayed_saved.load(Ordering::Relaxed),
                        speed,
                        format_elapsed(elapsed)
                    );
                } else {
                    eprint!(
                        "\r{} | tested: {} | speed: {:.0} candidates/s | elapsed: {}",
                        state,
                        count,
                        speed,
                        format_elapsed(elapsed)
                    );
                }
                let _ = std::io::stderr().flush();

                previous_count = count;
                previous_tick = now;
            }
        })
        .map_err(Error::Io)?;

    let callback_interrupted = Arc::clone(&interrupted);
    let callback_started = started;
    let callback_started_testing = Arc::clone(&started_testing);
    let callback_displayed_tested = Arc::clone(&displayed_tested);
    let callback_displayed_saved = Arc::clone(&displayed_saved);
    let callback_last_progress_ms = Arc::clone(&last_progress_ms);

    // Snapshot sink: the engine emits non-secret state at chunk
    // boundaries; this layer owns the checkpoint file (design §6).
    let sink = prepared.as_ref().map(|prepared| {
        let file = prepared.file.clone();
        let capture = prepared.capture.clone();
        let source = prepared.source.clone();
        let ssid_override_sha256 = prepared.ssid_override_sha256.clone();
        let max_memory_bytes = config.limits.max_memory as u64;
        let mut created_unix_ms = prepared.created_unix_ms;
        move |snapshot: JobSnapshot| -> std::io::Result<()> {
            let source_position =
                CheckpointPosition::from_candidate(source.kind, snapshot.source_position)
                    .map_err(|err| std::io::Error::other(err.to_string()))?;
            let mut checkpoint = Checkpoint {
                version: 0,
                schema: String::new(),
                created_unix_ms,
                updated_unix_ms: 0,
                capture: capture.clone(),
                source: source.clone(),
                ssid_override_sha256: ssid_override_sha256.clone(),
                handshakes: HandshakeProgress {
                    total: snapshot.handshakes_total as u64,
                    fingerprint_sha256: snapshot.handshakes_fingerprint_sha256.clone(),
                    completed: snapshot.handshakes_completed as u64,
                    current_index: snapshot.current_handshake as u64,
                },
                progress: CheckpointProgress {
                    candidates_tested_total: snapshot.candidates_tested_total,
                    candidates_tested_current_handshake: snapshot
                        .candidates_tested_current_handshake,
                    source_position,
                },
                limits_at_write: LimitsAtWrite {
                    max_candidates,
                    max_memory_bytes,
                },
                payload_sha256: String::new(),
            };
            file.write(&mut checkpoint)
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            created_unix_ms = checkpoint.created_unix_ms;
            Ok(())
        }
    });

    let mut job = JobControl {
        snapshot_sink: sink,
        ..JobControl::default()
    };
    if let Some(prepared) = &prepared {
        if let Some(resume) = prepared.resume {
            job = job.with_resume(resume);
        }
        if let Some((total, fingerprint)) = &prepared.expected_handshakes {
            job = job.with_expected_handshakes(*total, fingerprint.clone());
        }
    }

    let outcome_result = pipeline.run_job(
        &mut source,
        &mut reader,
        |progress| {
            if callback_interrupted.load(Ordering::Relaxed) {
                return false;
            }

            // Extraction-phase snapshots only carry the cancellation check;
            // the testing display starts at the first testing snapshot.
            if matches!(
                progress.phase,
                crate::engine::ProgressPhase::Extracting { .. }
            ) {
                return true;
            }
            let now_ms = u64::try_from(callback_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if !callback_started_testing.swap(true, Ordering::Relaxed) {
                callback_last_progress_ms.store(now_ms, Ordering::Relaxed);
            }

            callback_displayed_saved.store(progress.checkpointed_tested, Ordering::Relaxed);
            let previous =
                callback_displayed_tested.swap(progress.candidates_tested, Ordering::Relaxed);
            if progress.candidates_tested > previous {
                callback_last_progress_ms.store(now_ms, Ordering::Relaxed);
            }
            true
        },
        job,
    );

    stop_monitor.store(true, Ordering::Relaxed);
    if monitor.join().is_err() {
        eprintln!();
        eprintln!("warning: progress monitor stopped unexpectedly");
    }
    eprintln!();
    eprintln!("elapsed: {}", format_elapsed(started.elapsed()));

    // Checkpoint lifecycle by outcome (design §7). Messages name the file
    // and the resume shape, never candidate values or the mask.
    if let Some(prepared) = &prepared {
        let path = prepared.file.path();
        match &outcome_result {
            Ok(outcome) => match checkpoint_disposition(outcome) {
                CheckpointDisposition::Delete => match prepared.file.delete() {
                    Ok(()) => eprintln!("checkpoint {} deleted (job complete)", path.display()),
                    Err(err) => {
                        eprintln!(
                            "warning: could not delete checkpoint {}: {err}",
                            path.display()
                        )
                    }
                },
                CheckpointDisposition::Keep => {
                    if path.exists() {
                        eprintln!(
                            "checkpoint saved at {}; resume with the same capture and \
                             source options plus --checkpoint {} --resume",
                            path.display(),
                            path.display()
                        );
                    } else {
                        eprintln!(
                            "no checkpoint saved (stopped before testing); nothing to resume"
                        );
                    }
                }
                CheckpointDisposition::None => {}
            },
            Err(_) => {
                if path.exists() {
                    eprintln!(
                        "checkpoint kept at {}; resume with the same capture and \
                         source options plus --checkpoint {} --resume",
                        path.display(),
                        path.display()
                    );
                }
            }
        }
    }

    outcome_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_latch_graceful_then_force_on_second_sigint() {
        let mut latch = SignalLatch::default();
        assert_eq!(latch.poll(false, false), SignalAction::None);
        assert_eq!(latch.poll(true, false), SignalAction::Graceful);
        assert_eq!(latch.poll(false, false), SignalAction::None);
        assert_eq!(latch.poll(false, true), SignalAction::None);
        assert_eq!(latch.poll(true, false), SignalAction::Force);
    }

    #[test]
    fn signal_latch_sigterm_is_graceful() {
        let mut latch = SignalLatch::default();
        assert_eq!(latch.poll(false, true), SignalAction::Graceful);
        assert_eq!(latch.poll(false, true), SignalAction::None);
    }

    #[test]
    fn checkpoint_disposition_by_outcome() {
        assert_eq!(
            checkpoint_disposition(&PipelineOutcome::Found {
                password: b"synthetic".to_vec(),
                tested: 1,
                handshake_idx: 0,
            }),
            CheckpointDisposition::Delete
        );
        assert_eq!(
            checkpoint_disposition(&PipelineOutcome::NotFound {
                tested: 1,
                handshakes_tested: 1,
            }),
            CheckpointDisposition::Delete
        );
        // Decision D4: the limit keeps the checkpoint for a raised-cap resume.
        assert_eq!(
            checkpoint_disposition(&PipelineOutcome::LimitReached {
                tested: 1,
                handshakes_tested: 1,
            }),
            CheckpointDisposition::Keep
        );
        assert_eq!(
            checkpoint_disposition(&PipelineOutcome::Aborted { tested: 1 }),
            CheckpointDisposition::Keep
        );
        assert_eq!(
            checkpoint_disposition(&PipelineOutcome::NoHandshake { reason: None }),
            CheckpointDisposition::None
        );
    }

    #[test]
    fn charset_identity_is_canonical() {
        let inline = CharsetSpec::from_parts("[a-z,0-9]", "8-12").unwrap();
        let from_file = CharsetSpec::parse_config("charset = [a-z,0-9]; length = 8-12").unwrap();
        assert_eq!(
            charset_definition_hash(&inline),
            charset_definition_hash(&from_file)
        );
        let other_length = CharsetSpec::from_parts("[a-z,0-9]", "8-13").unwrap();
        assert_ne!(
            charset_definition_hash(&inline),
            charset_definition_hash(&other_length)
        );
    }
}
