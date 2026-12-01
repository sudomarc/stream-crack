//! Application lifecycle and orchestration.
//!
//! The application ties together the CLI, configuration, capture reader,
//! protocol layer, domain model, TUI, and reporting. Layers remain decoupled:
//! capture and protocol layers do not depend on the TUI.

use std::fs::File;
use std::io::Write;
use std::process::ExitCode;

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
        if summary.packet_count >= config.limits.max_record_count {
            return Err(Error::LimitExceeded {
                message: format!(
                    "record count exceeds max_record_count {}",
                    config.limits.max_record_count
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

    summary.diagnostics = reader.diagnostics().to_vec();
    Ok(summary)
}

/// Write a sanitized JSON report of `summary` to `output`.
fn write_report(summary: &CaptureSummary, output: &std::path::Path) -> Result<()> {
    let mut file = File::create(output)?;
    serde_json::to_writer_pretty(&mut file, summary)?;
    file.write_all(b"\n")?;
    Ok(())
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
        max_handshakes: 64,
        max_memory_bytes: config.limits.max_memory,
        max_packet_size: usize::try_from(config.limits.max_packet_size).map_err(|_| {
            Error::Configuration {
                message: "max_packet_size does not fit this platform".to_string(),
            }
        })?,
        extractor_config: Default::default(),
    });

    let mut last_reported: u64 = 0;
    let outcome = pipeline.run(&mut source, &mut reader, |progress| {
        if progress.candidates_tested - last_reported >= 10_000 {
            last_reported = progress.candidates_tested;
            eprint!("\rcandidates tested: {}", progress.candidates_tested);
            let _ = std::io::stderr().flush();
        }
        true
    })?;
    if last_reported > 0 {
        eprintln!();
    }

    Ok(outcome)
}
