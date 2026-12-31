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
        handshakes_total: Some(1),
        handshakes_fingerprint_sha256: Some(handshake_fingerprint([(
            2u8,
            b"synthetic-mic".as_slice(),
        )])),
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
            fingerprint_sha256: identity.handshakes_fingerprint_sha256.clone().unwrap(),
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

// ---- Slice 3 (#49): engine wiring, synthetic fixtures only ----

use std::cell::RefCell;
use std::rc::Rc;
use streamcrack::charset::{CharsetSource, CharsetSpec};
use streamcrack::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
use streamcrack::domain::wpa2::{MacAddr, Nonce};
use streamcrack::engine::{CandidatePosition, JobControl, JobSnapshot, ProgressPhase, ResumeState};

const SYNTH_SSID: &[u8] = b"SynthNet";
const SYNTH_PSK: &[u8] = b"12345678";

fn synth_eapol(key_info: u16, nonce: [u8; 32], psk: &[u8], ap: [u8; 6], sta: [u8; 6]) -> Vec<u8> {
    let mut body = vec![2u8];
    body.extend_from_slice(&key_info.to_be_bytes());
    body.extend_from_slice(&16u16.to_be_bytes());
    body.extend_from_slice(&0u64.to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&[0u8; 48]);
    body.extend_from_slice(&0u16.to_be_bytes());
    let mut frame = vec![2u8, 3u8];
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    if key_info == 0x010A {
        let pmk = pmk_from_psk(psk, SYNTH_SSID);
        let ptk = compute_ptk(
            &pmk,
            &MacAddr::from_bytes(ap),
            &MacAddr::from_bytes(sta),
            &Nonce::from_bytes([0x11; 32]),
            &Nonce::from_bytes([0x22; 32]),
        );
        let mic = compute_mic(&kck_for_ptk(&ptk), &frame, frame.len());
        frame[81..97].copy_from_slice(&mic);
    }
    frame
}

fn synth_data(payload: &[u8], ap: [u8; 6], sta: [u8; 6], from_ap: bool) -> Vec<u8> {
    let (fc1, a1, a2) = if from_ap {
        (0x02, sta, ap)
    } else {
        (0x01, ap, sta)
    };
    let mut f = vec![0x08, fc1, 0, 0];
    f.extend_from_slice(&a1);
    f.extend_from_slice(&a2);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    f.extend_from_slice(payload);
    f
}

fn synth_beacon(ap: [u8; 6]) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend_from_slice(&[0xFF; 6]);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0u8; 8]);
    f.extend_from_slice(&100u16.to_le_bytes());
    f.extend_from_slice(&0x0431u16.to_le_bytes());
    f.push(0);
    f.push(SYNTH_SSID.len() as u8);
    f.extend_from_slice(SYNTH_SSID);
    f
}

/// Synthetic capture with one real (synthetic-PSK) handshake per entry.
fn synth_capture(handshakes: &[(&[u8], u8)]) -> Vec<u8> {
    let mut frames = Vec::new();
    for (psk, id) in handshakes {
        let ap = [0x02, 0, 0, 0, 0, *id];
        let sta = [0x02, 0, 0, 0, 0, id + 0x40];
        frames.push(synth_beacon(ap));
        frames.push(synth_data(
            &synth_eapol(0x008A, [0x11; 32], psk, ap, sta),
            ap,
            sta,
            true,
        ));
        frames.push(synth_data(
            &synth_eapol(0x010A, [0x22; 32], psk, ap, sta),
            ap,
            sta,
            false,
        ));
    }
    pcap(
        105,
        &frames
            .iter()
            .map(|f| (f.clone(), f.len() as u32))
            .collect::<Vec<_>>(),
    )
}

fn job_config(max_candidates: u64, batch_size: usize, workers: usize) -> PipelineConfig {
    PipelineConfig {
        max_candidates,
        batch_size,
        worker_count: workers,
        max_handshakes: 64,
        max_memory_bytes: 256 * 1024 * 1024,
        max_packet_size: 64 * 1024,
        extractor_config: ExtractorConfig::default(),
        ssid_override: None,
    }
}

type Snapshots = Rc<RefCell<Vec<JobSnapshot>>>;

fn collecting_control() -> (
    JobControl<impl FnMut(JobSnapshot) -> std::io::Result<()>>,
    Snapshots,
) {
    let snapshots: Snapshots = Rc::new(RefCell::new(Vec::new()));
    let sink_snapshots = Rc::clone(&snapshots);
    let control = JobControl::with_sink(move |snapshot| {
        sink_snapshots.borrow_mut().push(snapshot);
        Ok(())
    });
    (control, snapshots)
}

fn resume_from(snapshot: &JobSnapshot) -> ResumeState {
    ResumeState {
        current_handshake: snapshot.current_handshake,
        candidates_tested_total: snapshot.candidates_tested_total,
        candidates_tested_current_handshake: snapshot.candidates_tested_current_handshake,
        source_position: snapshot.source_position,
    }
}

fn reader_for(capture: &[u8]) -> CaptureReader<std::io::Cursor<Vec<u8>>> {
    CaptureReader::new(std::io::Cursor::new(capture.to_vec()), &default_limits()).unwrap()
}

fn wordlist_source(words: &[&str]) -> (WordlistSource, std::path::PathBuf) {
    let path = write_fixture("txt", words.join("\n").as_bytes());
    (WordlistSource::open(path.clone()).unwrap(), path)
}

#[test]
fn resume_equivalence_wordlist_mask_charset() {
    let capture = synth_capture(&[(SYNTH_PSK, 1)]);

    // Wordlist: PSK at position 15, abort after 5, resume finds it.
    let mut words: Vec<String> = (0..20).map(|i| format!("wrong-{i:02}pass")).collect();
    words[14] = "12345678".to_string();
    let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
    let (mut source, path) = wordlist_source(&word_refs);
    let (control, snapshots) = collecting_control();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| p.phase != ProgressPhase::Testing || p.candidates_tested < 5,
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 5 }));
    let snapshot = snapshots.borrow().last().unwrap().clone();
    assert_eq!(snapshot.candidates_tested_total, 5);

    let (mut source, _) = wordlist_source(&word_refs);
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                .with_resume(resume_from(&snapshot)),
        )
        .unwrap();
    match outcome {
        PipelineOutcome::Found {
            password, tested, ..
        } => {
            assert_eq!(password, SYNTH_PSK.to_vec());
            assert_eq!(tested, 15, "no candidate skipped or retested");
        }
        other => panic!("expected Found, got {other:?}"),
    }
    let _ = std::fs::remove_file(path);

    // Mask: space of 10, PSK at ordinal 8, abort after 3.
    let mut source = MaskSource::new("1234567?d", 100).unwrap();
    let (control, snapshots) = collecting_control();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| p.phase != ProgressPhase::Testing || p.candidates_tested < 3,
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 3 }));
    let snapshot = snapshots.borrow().last().unwrap().clone();
    assert_eq!(snapshot.source_position, CandidatePosition::Ordinal(3));
    assert_eq!(snapshot.exact_total, Some(10));

    let mut source = MaskSource::new("1234567?d", 100).unwrap();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                .with_resume(resume_from(&snapshot)),
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Found { tested: 9, .. }));

    // Charset: PSK 11111118 at ordinal 1 over charset {1,8} length 8.
    let capture = synth_capture(&[(b"11111118", 1)]);
    let spec = || CharsetSpec::from_parts("[1,8]", "8").unwrap();
    let mut source = CharsetSource::new(spec(), 1000).unwrap();
    let (control, snapshots) = collecting_control();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| p.phase != ProgressPhase::Testing || p.candidates_tested < 1,
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 1 }));
    let snapshot = snapshots.borrow().last().unwrap().clone();
    assert_eq!(snapshot.source_position, CandidatePosition::Ordinal(1));

    let mut source = CharsetSource::new(spec(), 1000).unwrap();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                .with_resume(resume_from(&snapshot)),
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Found { tested: 2, .. }));
}

#[test]
fn resume_across_handshake_transition_and_crash_interval() {
    // Handshake 1 has another PSK; the wordlist PSK matches handshake 2.
    let capture = synth_capture(&[(b"other-pass", 1), (SYNTH_PSK, 2)]);
    let mut words: Vec<String> = (0..12).map(|i| format!("wrong-{i:02}pass")).collect();
    words[10] = "12345678".to_string();
    let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();

    // Abort during handshake 2 (after the transition snapshot).
    let (mut source, path) = wordlist_source(&word_refs);
    let (mut control, snapshots) = collecting_control();
    control.checkpoint_every_candidates = 4;
    control.checkpoint_every = std::time::Duration::ZERO;
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| p.phase != ProgressPhase::Testing || p.candidates_tested < 15,
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 15 }));
    {
        let snapshots = snapshots.borrow();
        assert!(
            snapshots
                .iter()
                .any(|s| s.current_handshake == 1 && s.candidates_tested_current_handshake == 0),
            "transition snapshot emitted: {snapshots:?}"
        );
    }
    let snapshot = snapshots.borrow().last().unwrap().clone();
    assert_eq!(snapshot.current_handshake, 1);
    assert_eq!(snapshot.candidates_tested_current_handshake, 3);

    let (mut source, _) = wordlist_source(&word_refs);
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                .with_resume(resume_from(&snapshot)),
        )
        .unwrap();
    match outcome {
        PipelineOutcome::Found {
            tested,
            handshake_idx,
            ..
        } => {
            assert_eq!(handshake_idx, 1);
            assert_eq!(tested, 12 + 11);
        }
        other => panic!("expected Found on handshake 2, got {other:?}"),
    }

    // Crash simulation: only the last interval snapshot survives (the
    // graceful abort snapshot is discarded); resume retests at most the
    // interval and still finds the PSK.
    let capture = synth_capture(&[(SYNTH_PSK, 1)]);
    let (mut source, _) = wordlist_source(&word_refs);
    let (mut control, snapshots) = collecting_control();
    control.checkpoint_every_candidates = 4;
    control.checkpoint_every = std::time::Duration::ZERO;
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| p.phase != ProgressPhase::Testing || p.candidates_tested < 10,
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 10 }));
    let crash_snapshot = snapshots
        .borrow()
        .iter()
        .rev()
        .find(|s| s.candidates_tested_total <= 8)
        .unwrap()
        .clone();
    assert_eq!(crash_snapshot.candidates_tested_total, 8);

    let (mut source, _) = wordlist_source(&word_refs);
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                .with_resume(resume_from(&crash_snapshot)),
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Found { tested: 11, .. }));
    let _ = std::fs::remove_file(path);
}

#[test]
fn resume_identity_and_limit_errors_are_named() {
    let capture = synth_capture(&[(SYNTH_PSK, 1)]);
    let words = ["wrong-one", "12345678"];
    let resume = |idx, total, position| ResumeState {
        current_handshake: idx,
        candidates_tested_total: total,
        candidates_tested_current_handshake: total,
        source_position: position,
    };

    // Handshake index beyond extraction.
    let (mut source, path) = wordlist_source(&words);
    let err =
        Pipeline::new(job_config(1000, 4, 1))
            .run_job(
                &mut source,
                &mut reader_for(&capture),
                |_: Progress| true,
                JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                    .with_resume(resume(5, 0, CandidatePosition::WordlistOffset(0))),
            )
            .unwrap_err();
    assert!(err.to_string().contains("handshake index 5"), "{err}");

    // Position of the wrong kind for the source.
    let (mut source, _) = wordlist_source(&words);
    let err =
        Pipeline::new(job_config(1000, 4, 1))
            .run_job(
                &mut source,
                &mut reader_for(&capture),
                |_: Progress| true,
                JobControl::<fn(JobSnapshot) -> std::io::Result<()>>::default()
                    .with_resume(resume(0, 0, CandidatePosition::Ordinal(0))),
            )
            .unwrap_err();
    assert!(err.to_string().contains("cannot resume"), "{err}");

    // Cap already spent by prior resumes: immediate LimitReached, and the
    // snapshot is still emitted so the checkpoint is kept (D4).
    let (mut source, _) = wordlist_source(&words);
    let (control, snapshots) = collecting_control();
    let outcome = Pipeline::new(job_config(10, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |_: Progress| true,
            control.with_resume(resume(0, 10, CandidatePosition::WordlistOffset(0))),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        PipelineOutcome::LimitReached { tested: 10, .. }
    ));
    assert_eq!(snapshots.borrow().len(), 1);

    // Fingerprint changes when the handshake set changes (engine part of
    // identity mismatch; the caller compares against the checkpoint).
    let fingerprint_of = |capture: &[u8]| {
        let (mut source, _) = wordlist_source(&words);
        let (control, snapshots) = collecting_control();
        Pipeline::new(job_config(1, 4, 1))
            .run_job(
                &mut source,
                &mut reader_for(capture),
                |_: Progress| true,
                control,
            )
            .unwrap();
        snapshots.borrow()[0].handshakes_fingerprint_sha256.clone()
    };
    let one = fingerprint_of(&capture);
    let two = fingerprint_of(&synth_capture(&[(SYNTH_PSK, 1), (SYNTH_PSK, 2)]));
    assert_ne!(one, two);
    let _ = std::fs::remove_file(path);
}

#[test]
fn extraction_cancellation_and_snapshot_determinism() {
    // Cancellation during extraction: no snapshot, nothing to resume.
    let mut capture = synth_capture(&[(SYNTH_PSK, 1)]);
    let junk = vec![0u8; 24];
    for i in 0..3000u32 {
        capture.extend_from_slice(&crate::fixtures::pcap_packet_header(
            1_700_000_000 + i,
            0,
            junk.len() as u32,
            junk.len() as u32,
            false,
        ));
        capture.extend_from_slice(&junk);
    }
    let words = ["12345678"];
    let (mut source, path) = wordlist_source(&words);
    let (control, snapshots) = collecting_control();
    let outcome = Pipeline::new(job_config(1000, 4, 1))
        .run_job(
            &mut source,
            &mut reader_for(&capture),
            |p: Progress| !matches!(p.phase, ProgressPhase::Extracting { .. }),
            control,
        )
        .unwrap();
    assert!(matches!(outcome, PipelineOutcome::Aborted { tested: 0 }));
    assert!(snapshots.borrow().is_empty());

    // Determinism: interval snapshots are identical across worker counts.
    let capture = synth_capture(&[(SYNTH_PSK, 1)]);
    let words: Vec<String> = (0..64).map(|i| format!("wrong-{i:02}pass")).collect();
    let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
    let run = |workers: usize| {
        let (mut source, _) = wordlist_source(&word_refs);
        let (mut control, snapshots) = collecting_control();
        control.checkpoint_every_candidates = 16;
        control.checkpoint_every = std::time::Duration::ZERO;
        let outcome = Pipeline::new(job_config(1000, 16, workers))
            .run_job(
                &mut source,
                &mut reader_for(&capture),
                |_: Progress| true,
                control,
            )
            .unwrap();
        assert!(matches!(
            outcome,
            PipelineOutcome::NotFound { tested: 64, .. }
        ));
        snapshots.borrow().clone()
    };
    assert_eq!(run(1), run(4));
    let _ = std::fs::remove_file(path);
}
