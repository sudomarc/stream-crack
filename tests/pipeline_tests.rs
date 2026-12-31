//! Synthetic integration tests for the bounded-memory pipeline.
//!
//! Covers memory limits, batch processing, queue behavior, cancellation,
//! and checkpoint resume. All fixtures are synthetic; no real captures.

use std::env;
use std::fs::File;
use std::io::Write;

use streamcrack::capture::{CaptureReader, ExtractorConfig, StreamingExtractor};
use streamcrack::config::Limits;
use streamcrack::engine::{
    BatchedCandidateSource, MaskSource, Pipeline, PipelineConfig, PipelineOutcome, Progress,
    WordlistSource,
};

mod fixtures;
use crate::fixtures::{pcap, write_fixture};

fn default_limits() -> Limits {
    Limits::default()
}

fn handshake_capture(network: u32) -> Vec<u8> {
    // Build a synthetic PCAP with two EAPOL-Key frames forming a minimal handshake
    let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03]; // BSSID
    let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04]; // STA
    let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03]; // AP (same as BSSID)

    fn dot11_data_frame(addr1: &[u8; 6], addr2: &[u8; 6], addr3: &[u8; 6], qos: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if qos { 0x88 } else { 0x08 });
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(addr1);
        out.extend_from_slice(addr2);
        out.extend_from_slice(addr3);
        out.extend_from_slice(&0u16.to_le_bytes());
        if qos {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        out
    }

    fn eapol_key_message(nonce: &[u8; 32], mic: &[u8; 16], key_info: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(2); // RSN descriptor
        body.extend_from_slice(&key_info.to_be_bytes()); // key_info
        body.extend_from_slice(&0u16.to_le_bytes()); // key_length
        body.extend_from_slice(&0u64.to_le_bytes()); // replay_counter
        body.extend_from_slice(nonce); // key_nonce
        body.extend_from_slice(&[0u8; 16]); // key_iv
        body.extend_from_slice(&[0u8; 8]); // key_index
        body.extend_from_slice(&[0u8; 8]); // key_id
        body.extend_from_slice(mic); // key_mic @ body offset 77
        body.extend_from_slice(&0u16.to_be_bytes()); // key_data_length = 0
        let mut eapol = Vec::new();
        eapol.push(2); // version
        eapol.push(3); // EAPOL-Key
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }

    // Frame 1: message 1 (nonce_a, zero MIC)
    let nonce_a = [0x11u8; 32];
    let mut f1 = dot11_data_frame(&a1, &a2, &a3, false);
    f1.extend_from_slice(&eapol_key_message(&nonce_a, &[0x00u8; 16], 0x008A));

    // Frame 2: message 2 (nonce_b, valid MIC)
    let nonce_b = [0x22u8; 32];
    let mic = [0x33u8; 16];
    let mut f2 = dot11_data_frame(&a1, &a2, &a3, false);
    f2.extend_from_slice(&eapol_key_message(&nonce_b, &mic, 0x010A));

    let f1_len = f1.len() as u32;
    let f2_len = f2.len() as u32;
    pcap(network, &[(f1, f1_len), (f2, f2_len)])
}

#[test]
fn pipeline_scans_entire_capture_and_rewinds_sources_per_handshake() {
    // Duplicate a complete synthetic handshake, then add irrelevant trailing
    // packets. The pipeline must inspect the complete file and replay the same
    // wordlist for each discovered handshake.
    let mut capture = handshake_capture(105);
    let first_records = capture[24..].to_vec();
    capture.extend_from_slice(&first_records);
    for index in 0..20u32 {
        let payload = vec![0u8; 24];
        let header = crate::fixtures::pcap_packet_header(
            1_700_000_001 + index,
            0,
            payload.len() as u32,
            payload.len() as u32,
            false,
        );
        capture.extend_from_slice(&header);
        capture.extend_from_slice(&payload);
    }

    let path = write_fixture("pcap", &capture);
    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let wordlist_path = env::temp_dir().join("pipeline-multi-handshake-wl.txt");
    {
        let mut file = File::create(&wordlist_path).unwrap();
        writeln!(file, "wrong-one").unwrap();
        writeln!(file, "wrong-two").unwrap();
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();
    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 100,
        batch_size: 2,
        worker_count: 1,
        max_handshakes: 8,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    });

    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();
    match outcome {
        PipelineOutcome::NotFound {
            tested,
            handshakes_tested,
        } => {
            assert_eq!(tested, 4);
            assert_eq!(handshakes_tested, 2);
        }
        other => panic!("expected NotFound, got {other:?}"),
    }
    assert!(
        reader.next_packet().unwrap().is_none(),
        "pipeline must consume trailing records instead of stopping after a fixed look-ahead"
    );

    let _ = std::fs::remove_file(&wordlist_path);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn pipeline_rejects_a_memory_budget_too_small_for_one_bounded_stage() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);
    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();
    let wordlist_path = write_fixture("txt", b"wrongpass\n");
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 100,
        batch_size: 256,
        worker_count: 1,
        max_handshakes: 8,
        max_memory_bytes: 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    });
    let result = pipeline.run(&mut source, &mut reader, |_: Progress| true);
    assert!(
        result.is_err(),
        "a byte budget smaller than one packet must be rejected"
    );

    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(wordlist_path);
}

#[test]
fn pipeline_streaming_memory_bounded() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 1000,
        batch_size: 256,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig {
            max_concurrent_pairs: 10,
            max_candidates_per_pair: 2,
        },
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        writeln!(f, "wrongpass1").unwrap();
        writeln!(f, "wrongpass2").unwrap();
        writeln!(f, "wrongpass3").unwrap();
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();

    match outcome {
        PipelineOutcome::NotFound {
            tested,
            handshakes_tested,
        } => {
            assert_eq!(tested, 3);
            assert_eq!(handshakes_tested, 1);
        }
        _ => panic!("expected NotFound"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn pipeline_batching_respects_batch_size() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 1000,
        batch_size: 2,
        worker_count: 1, // Small batch size for testing
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    // Wordlist with 5 entries, should produce 3 batches of 2, 2, 1
    let wordlist_path = env::temp_dir().join("pipeline-wl2.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        for i in 1..=5 {
            writeln!(f, "password-{i}").unwrap();
        }
    }

    let mut batch_sizes = Vec::new();
    let mut wrapped = || -> Result<(), std::io::Error> {
        let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();
        // Test BatchedCandidateSource::next_batch directly
        let b1 = source.next_batch(2)?;
        batch_sizes.push(b1.len());
        let b2 = source.next_batch(2)?;
        batch_sizes.push(b2.len());
        let b3 = source.next_batch(2)?;
        batch_sizes.push(b3.len());
        let b4 = source.next_batch(2)?;
        batch_sizes.push(b4.len());
        Ok(())
    };
    wrapped().unwrap();
    assert_eq!(batch_sizes, vec![2, 2, 1, 0]);

    // Full pipeline run
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();
    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();
    match outcome {
        PipelineOutcome::NotFound { tested, .. } => {
            assert_eq!(tested, 5);
        }
        _ => panic!("expected NotFound"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn pipeline_enforces_candidate_cap() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 3, // Cap at 3
        batch_size: 256,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl3.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        for i in 1..=10 {
            writeln!(f, "password-{i}").unwrap();
        }
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();
    match outcome {
        PipelineOutcome::LimitReached { tested, .. } => {
            assert_eq!(tested, 3); // Stopped at cap with candidates remaining
        }
        other => panic!("expected LimitReached at cap, got {other:?}"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn pipeline_limit_counts_only_handshakes_with_verified_candidates() {
    let mut capture = handshake_capture(105);
    let records = capture[24..].to_vec();
    capture.extend_from_slice(&records);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();
    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 3,
        batch_size: 2,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    });

    let wordlist_path = env::temp_dir().join("pipeline-handshake-limit.txt");
    {
        let mut file = File::create(&wordlist_path).unwrap();
        writeln!(file, "password-one").unwrap();
        writeln!(file, "password-two").unwrap();
        writeln!(file, "password-three").unwrap();
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();
    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();

    match outcome {
        PipelineOutcome::LimitReached {
            tested,
            handshakes_tested,
        } => {
            assert_eq!(tested, 3);
            assert_eq!(handshakes_tested, 1);
        }
        other => panic!("expected LimitReached between handshakes, got {other:?}"),
    }

    let _ = std::fs::remove_file(&wordlist_path);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn pipeline_cancellation_via_progress() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 1000,
        batch_size: 2,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl4.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        for i in 1..=10 {
            writeln!(f, "password-{i}").unwrap();
        }
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |progress: Progress| {
            // Abort after 4 candidates tested
            progress.candidates_tested < 4
        })
        .unwrap();

    match outcome {
        PipelineOutcome::Aborted { tested } => {
            assert_eq!(tested, 4);
        }
        _ => panic!("expected Aborted"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn pipeline_parallel_cancellation_counts_in_flight_verifications() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);
    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 16,
        batch_size: 16,
        worker_count: 2,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    });

    let wordlist_path = env::temp_dir().join(format!(
        "pipeline-parallel-cancel-{}.txt",
        std::process::id()
    ));
    {
        let mut file = File::create(&wordlist_path).unwrap();
        for index in 0..16 {
            writeln!(file, "parallel-password-{index:02}").unwrap();
        }
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |progress: Progress| {
            progress.candidates_tested < 1
        })
        .unwrap();

    match outcome {
        PipelineOutcome::Aborted { tested } => {
            assert!((1..=16).contains(&tested));
        }
        other => panic!("expected Aborted after in-flight work drained, got {other:?}"),
    }

    let _ = std::fs::remove_file(&wordlist_path);
    let _ = std::fs::remove_file(path);
}

#[test]
fn pipeline_cancellation_before_first_candidate() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);
    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();
    let wordlist_path = write_fixture("txt", b"password-one\n");
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let pipeline = Pipeline::new(PipelineConfig {
        max_candidates: 10,
        batch_size: 8,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    });

    let outcome = pipeline
        .run(&mut source, &mut reader, |progress: Progress| {
            assert_eq!(progress.candidates_tested, 0);
            false
        })
        .unwrap();

    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 0 }));
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(wordlist_path);
}

#[test]
fn pipeline_progress_reporting() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 100,
        batch_size: 10,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl5.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        for i in 1..=30 {
            writeln!(f, "password-{i}").unwrap();
        }
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let mut progress_calls = 0;
    let mut progress_values = Vec::new();

    let outcome = pipeline
        .run(&mut source, &mut reader, |progress: Progress| {
            progress_calls += 1;
            progress_values.push((
                progress.candidates_tested,
                progress.batches_completed,
                progress.handshakes_ready,
                progress.current_handshake,
                progress.estimated_memory,
            ));
            true
        })
        .unwrap();

    // The pipeline reports its initial state and candidate-level updates,
    // even though the source is consumed in batches of ten.
    assert!(progress_calls > 30);
    assert_eq!(progress_values.first().unwrap().0, 0);
    assert_eq!(progress_values.last().unwrap().0, 30);

    let advanced: Vec<u64> = progress_values
        .windows(2)
        .filter_map(|pair| (pair[1].0 > pair[0].0).then_some(pair[1].0))
        .collect();
    assert_eq!(advanced, (1..=30).collect::<Vec<_>>());
    assert_eq!(progress_values.last().unwrap().3, 0);

    match outcome {
        PipelineOutcome::NotFound { tested, .. } => {
            assert_eq!(tested, 30);
        }
        _ => panic!("expected NotFound"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn mask_source_batching() {
    let mut source = MaskSource::new("?d?d", 100).unwrap(); // 00-99

    let b1 = source.next_batch(10).unwrap();
    assert_eq!(b1.len(), 10);
    assert_eq!(String::from_utf8_lossy(&b1[0]), "00");
    assert_eq!(String::from_utf8_lossy(&b1[9]), "09");

    let b2 = source.next_batch(10).unwrap();
    assert_eq!(b2.len(), 10);
    assert_eq!(String::from_utf8_lossy(&b2[0]), "10");
    assert_eq!(String::from_utf8_lossy(&b2[9]), "19");

    // Exhaust
    let mut total = 20;
    while total < 100 {
        let b = source.next_batch(10).unwrap();
        if b.is_empty() {
            break;
        }
        total += b.len();
    }
    assert_eq!(total, 100);

    let empty = source.next_batch(10).unwrap();
    assert!(empty.is_empty());
}

#[test]
fn extractor_buffered_state() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = ExtractorConfig {
        max_concurrent_pairs: 2,
        max_candidates_per_pair: 2,
    };
    let mut extractor = StreamingExtractor::new(config);

    // Feed first record
    let rec1 = reader.next_packet().unwrap().unwrap();
    let hs = extractor.feed(rec1).unwrap();
    assert!(hs.is_empty());
    assert_eq!(extractor.buffered(), 1);

    // Feed second record - should emit handshake
    let rec2 = reader.next_packet().unwrap().unwrap();
    let hs = extractor.feed(rec2).unwrap();
    assert_eq!(hs.len(), 1);
    assert_eq!(extractor.buffered(), 0); // pair removed after emission
    assert_eq!(extractor.emitted_count(), 1);

    // Finish
    let hs = extractor.finish().unwrap();
    assert!(hs.is_empty());
}

#[test]
fn extractor_pair_limit_enforced_in_pipeline() {
    let capture = handshake_capture(105);
    let path = write_fixture("pcap", &capture);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 100,
        batch_size: 10,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig {
            max_concurrent_pairs: 1, // Very small limit
            max_candidates_per_pair: 2,
        },
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl6.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        writeln!(f, "password1").unwrap();
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();
    // Should still work - just limited concurrent pairs
    match outcome {
        PipelineOutcome::NotFound { tested, .. } => {
            assert_eq!(tested, 1);
        }
        _ => panic!("expected NotFound"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}

#[test]
fn checkpoint_resume_integration() {
    use streamcrack::engine::{
        CaptureIdentity, Checkpoint, CheckpointFile, CheckpointPosition, CheckpointProgress,
        CheckpointRead, HandshakeProgress, JobIdentity, LimitsAtWrite, SourceIdentity, SourceKind,
        handshake_fingerprint, hash_file,
    };

    let dir = env::temp_dir().join(format!("checkpoint-int-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Synthetic capture and wordlist fixtures only.
    let capture_path = write_fixture("pcap", &handshake_capture(105));
    let wordlist_path = dir.join("synthetic-wordlist.txt");
    std::fs::write(&wordlist_path, b"synthetic-one\nsynthetic-two\n").unwrap();

    let (capture_size, capture_sha256) = hash_file(&capture_path).unwrap();
    let (wordlist_size, wordlist_sha256) = hash_file(&wordlist_path).unwrap();
    let identity = JobIdentity {
        capture: CaptureIdentity {
            size_bytes: capture_size,
            sha256: capture_sha256,
        },
        source: SourceIdentity {
            kind: SourceKind::Wordlist,
            definition_sha256: wordlist_sha256,
            size_bytes: wordlist_size,
        },
        ssid_override_sha256: None,
        handshakes_total: 1,
        handshakes_fingerprint_sha256: handshake_fingerprint([(2u8, b"synthetic-mic".as_slice())]),
        source_exact_total: None,
    };

    let file = CheckpointFile::new(dir.join("job.checkpoint.json"));
    let mut checkpoint = Checkpoint {
        version: 2,
        schema: "streamcrack-checkpoint-v2".to_string(),
        created_unix_ms: 0,
        updated_unix_ms: 0,
        capture: identity.capture.clone(),
        source: identity.source.clone(),
        ssid_override_sha256: None,
        handshakes: HandshakeProgress {
            total: 1,
            fingerprint_sha256: identity.handshakes_fingerprint_sha256.clone(),
            completed: 0,
            current_index: 0,
        },
        progress: CheckpointProgress {
            candidates_tested_total: 5,
            candidates_tested_current_handshake: 5,
            source_position: CheckpointPosition::WordlistOffset { offset: 5 },
        },
        limits_at_write: LimitsAtWrite {
            max_candidates: 10_000_000,
            max_memory_bytes: 268_435_456,
        },
        payload_sha256: String::new(),
    };
    file.write(&mut checkpoint).unwrap();

    match file.read(&identity) {
        CheckpointRead::Valid(read) => {
            assert_eq!(read.progress.candidates_tested_total, 5);
            assert_eq!(
                read.progress.source_position,
                CheckpointPosition::WordlistOffset { offset: 5 }
            );
        }
        other => panic!("expected Valid, got {other:?}"),
    }

    // A different source definition is Incompatible, file untouched.
    let mut wrong = identity.clone();
    wrong.source.definition_sha256 = streamcrack::engine::sha256_hex(b"other synthetic wordlist");
    assert!(matches!(
        file.read(&wrong),
        CheckpointRead::Incompatible { .. }
    ));
    assert!(file.path().exists());

    // A modified capture no longer matches the stored identity.
    std::fs::write(&capture_path, b"modified").unwrap();
    let (size, sha256) = hash_file(&capture_path).unwrap();
    let mut changed = identity.clone();
    changed.capture = CaptureIdentity {
        size_bytes: size,
        sha256,
    };
    assert!(matches!(
        file.read(&changed),
        CheckpointRead::Incompatible { .. }
    ));
    assert!(file.path().exists());
}

#[test]
fn pipeline_pcapng_format() {
    // Convert to PCAPNG
    use crate::fixtures::pcapng;
    let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
    let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
    let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

    fn dot11_data_frame(addr1: &[u8; 6], addr2: &[u8; 6], addr3: &[u8; 6], qos: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if qos { 0x88 } else { 0x08 });
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(addr1);
        out.extend_from_slice(addr2);
        out.extend_from_slice(addr3);
        out.extend_from_slice(&0u16.to_le_bytes());
        if qos {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        out
    }
    fn eapol_key_message(nonce: &[u8; 32], mic: &[u8; 16], key_info: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(2);
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(nonce);
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(mic);
        body.extend_from_slice(&0u16.to_be_bytes());
        let mut eapol = Vec::new();
        eapol.push(2);
        eapol.push(3);
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }
    let nonce_a = [0x11u8; 32];
    let mut f1 = dot11_data_frame(&a1, &a2, &a3, false);
    f1.extend_from_slice(&eapol_key_message(&nonce_a, &[0x00u8; 16], 0x008A));
    let nonce_b = [0x22u8; 32];
    let mic = [0x33u8; 16];
    let mut f2 = dot11_data_frame(&a1, &a2, &a3, false);
    f2.extend_from_slice(&eapol_key_message(&nonce_b, &mic, 0x010A));

    let f1_len = f1.len() as u32;
    let f2_len = f2.len() as u32;
    let pcapng_bytes = pcapng(105, &[(f1, f1_len), (f2, f2_len)]);
    let path = write_fixture("pcapng", &pcapng_bytes);

    let file = File::open(&path).unwrap();
    let mut reader = CaptureReader::new(file, &default_limits()).unwrap();

    let config = PipelineConfig {
        max_candidates: 10,
        batch_size: 5,
        worker_count: 1,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    };
    let pipeline = Pipeline::new(config);

    let wordlist_path = env::temp_dir().join("pipeline-wl7.txt");
    {
        let mut f = File::create(&wordlist_path).unwrap();
        writeln!(f, "wrongpass").unwrap();
    }
    let mut source = WordlistSource::open(wordlist_path.clone()).unwrap();

    let outcome = pipeline
        .run(&mut source, &mut reader, |_: Progress| true)
        .unwrap();
    match outcome {
        PipelineOutcome::NotFound {
            tested,
            handshakes_tested,
        } => {
            assert_eq!(tested, 1);
            assert_eq!(handshakes_tested, 1);
        }
        _ => panic!("expected NotFound"),
    }
    let _ = std::fs::remove_file(&wordlist_path);
}
