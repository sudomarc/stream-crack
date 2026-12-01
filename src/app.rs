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

use signal_hook::consts::SIGINT;
use signal_hook::flag;

use crate::capture::CaptureReader;
use crate::charset::{CharsetSource, CharsetSpec};
use crate::cli::Cli;
use crate::config::Config;
use crate::domain::classify_link_type;
use crate::domain::{CaptureFormat, CaptureSummary, FrameMetadata};
use crate::engine::{
    BatchedCandidateSource, MaskSource, Pipeline, PipelineConfig, PipelineOutcome, WordlistSource,
};
use crate::error::{Error, Result};
use crate::tui;

/// Run the application from a parsed `Cli`.
pub fn run(cli: Cli) -> ExitCode {
    let want_tui = cli.tui;
    let want_crack = cli.crack;
    let wordlist = cli.wordlist.clone();
    let mask = cli.mask.clone();
    let charset = cli.charset.clone();
    let length = cli.length.clone();
    let mask_file = cli.mask_file.clone();
    let config = cli.into_config();
    if let Err(err) = config.validate() {
        eprintln!("configuration error: {err}");
        return ExitCode::FAILURE;
    }

    if want_crack {
        return match run_crack(&config, wordlist, mask, charset, length, mask_file) {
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
                PipelineOutcome::NoHandshake => {
                    println!("RESULT: NO USABLE HANDSHAKE — no candidates were tested");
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

    match inspect(&config) {
        Ok(summary) => {
            if let Some(output) = &config.output {
                if let Err(err) = write_report(&summary, output) {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            } else {
                print!("{summary}");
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
    let link_types = reader.link_types();

    let packet_reservation = usize::try_from(
        config
            .limits
            .max_packet_size
            .min(config.limits.max_memory as u64),
    )
    .unwrap_or(config.limits.max_memory);
    let diagnostic_reservation = config.limits.max_memory / 8;
    // Reader-side interface snapshots, fixed PCAPNG fields, and parser
    // scratch space also consume memory while a packet is being inspected.
    let reader_overhead = 16 * 1024usize;
    let frame_budget = config
        .limits
        .max_memory
        .saturating_sub(packet_reservation)
        .saturating_sub(diagnostic_reservation)
        .saturating_sub(reader_overhead);
    let frame_limit = frame_budget / std::mem::size_of::<FrameMetadata>().max(1);

    let mut summary = CaptureSummary {
        source: config.input.clone(),
        format,
        link_types: link_types.clone(),
        packet_count: 0,
        captured_bytes: 0,
        offered_bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        diagnostics: Vec::new(),
        frames: Vec::new(),
    };

    for record in &mut reader {
        let record = record?;
        if summary.frames.len() >= frame_limit {
            return Err(Error::LimitExceeded {
                message: format!(
                    "inspection metadata exceeds max_memory {}; frame retention is capped at {frame_limit} records",
                    config.limits.max_memory
                ),
            });
        }
        summary
            .frames
            .try_reserve_exact(1)
            .map_err(|err| Error::LimitExceeded {
                message: format!("unable to retain inspection frame metadata: {err}"),
            })?;
        let retained_bytes = summary
            .frames
            .capacity()
            .saturating_mul(std::mem::size_of::<FrameMetadata>());
        if retained_bytes > frame_budget {
            return Err(Error::LimitExceeded {
                message: format!(
                    "inspection frame metadata allocation {retained_bytes} exceeds its {frame_budget}-byte budget"
                ),
            });
        }
        summary.packet_count += 1;
        summary.captured_bytes += u64::from(record.caplen);
        summary.offered_bytes += u64::from(record.orig_len);
        summary.first_timestamp = summary.first_timestamp.or(Some(record.timestamp));
        summary.last_timestamp = Some(record.timestamp);
        summary.frames.push(FrameMetadata {
            index: record.index,
            timestamp: record.timestamp,
            caplen: record.caplen,
            orig_len: record.orig_len,
            link_type: record.link_type,
            classification: classify_link_type(record.link_type),
        });
    }

    summary.diagnostics = reader.take_diagnostics();
    Ok(summary)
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

/// Offline WPA2 PSK verification using one configured candidate source.
fn run_crack(
    config: &Config,
    wordlist: Option<std::path::PathBuf>,
    mask: Option<String>,
    charset: Option<String>,
    length: Option<String>,
    mask_file: Option<std::path::PathBuf>,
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

    let file = File::open(&config.input)?;
    let mut reader = CaptureReader::new(file, &config.limits)?;

    let mut source: Box<dyn BatchedCandidateSource> =
        match (wordlist, mask, charset, length, mask_file) {
            (Some(path), None, None, None, None) => Box::new(WordlistSource::open(path)?),
            (None, Some(pattern), None, None, None) => {
                Box::new(MaskSource::new(&pattern, u64::MAX)?)
            }
            (None, None, Some(charset), Some(length), None) => {
                let spec = CharsetSpec::from_parts(&charset, &length)?;
                Box::new(CharsetSource::new(spec, u64::MAX)?)
            }
            (None, None, None, None, Some(path)) => {
                let contents = std::fs::read_to_string(path)?;
                let spec = CharsetSpec::parse_config(&contents)?;
                Box::new(CharsetSource::new(spec, u64::MAX)?)
            }
            _ => {
                return Err(Error::Configuration {
                    message: "choose exactly one candidate source".to_string(),
                });
            }
        };

    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 10_000_000,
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
    });

    // signal-hook changes an atomic flag in the signal handler. The pipeline
    // observes it between candidate verifications and returns a normal outcome.
    let interrupted = Arc::new(AtomicBool::new(false));
    let _sigint_registration = flag::register(SIGINT, Arc::clone(&interrupted))?;

    let started = Instant::now();
    let started_testing = Arc::new(AtomicBool::new(false));
    let displayed_tested = Arc::new(AtomicU64::new(0));
    let last_progress_ms = Arc::new(AtomicU64::new(0));
    let stop_monitor = Arc::new(AtomicBool::new(false));

    eprint!("PREPARING | reading capture and locating handshakes...");
    let _ = std::io::stderr().flush();

    let monitor_started = started;
    let monitor_started_testing = Arc::clone(&started_testing);
    let monitor_displayed_tested = Arc::clone(&displayed_tested);
    let monitor_last_progress_ms = Arc::clone(&last_progress_ms);
    let monitor_stop = Arc::clone(&stop_monitor);
    let monitor = thread::Builder::new()
        .name("streamcrack-progress".to_string())
        .spawn(move || {
            let mut previous_count = 0u64;
            let mut previous_tick = Instant::now();

            loop {
                thread::sleep(Duration::from_secs(1));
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

                eprint!(
                    "\r{} | tested: {} | speed: {:.0} candidates/s | elapsed: {}",
                    state,
                    count,
                    speed,
                    format_elapsed(elapsed)
                );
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
    let callback_last_progress_ms = Arc::clone(&last_progress_ms);

    let outcome_result = pipeline.run(&mut source, &mut reader, |progress| {
        if callback_interrupted.load(Ordering::Relaxed) {
            return false;
        }

        let now_ms = u64::try_from(callback_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if !callback_started_testing.swap(true, Ordering::Relaxed) {
            callback_last_progress_ms.store(now_ms, Ordering::Relaxed);
        }

        let previous =
            callback_displayed_tested.swap(progress.candidates_tested, Ordering::Relaxed);
        if progress.candidates_tested > previous {
            callback_last_progress_ms.store(now_ms, Ordering::Relaxed);
        }
        true
    });

    stop_monitor.store(true, Ordering::Relaxed);
    if monitor.join().is_err() {
        eprintln!();
        eprintln!("warning: progress monitor stopped unexpectedly");
    }
    eprintln!();
    eprintln!("elapsed: {}", format_elapsed(started.elapsed()));

    outcome_result
}
