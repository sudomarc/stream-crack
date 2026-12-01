//! Regression tests for the PCAP/PCAPNG capture reader.
//!
//! Fixtures are synthetic and generated in-memory (see tests/fixtures.rs).

use std::fs::File;

use streamcrack::app::inspect;
use streamcrack::capture::{CaptureFormat, CaptureReader};
use streamcrack::config::{Config, Limits};
use streamcrack::domain::DiagnosticKind;
use streamcrack::error::Error;

mod fixtures;
use crate::fixtures::{
    pcap, pcap_be, pcap_packet_header, pcapng, pcapng_be, write_fixture,
};

fn default_limits() -> Limits {
    Limits::default()
}

fn read_all(
    path: &std::path::Path,
    limits: &Limits,
) -> Vec<Result<streamcrack::capture::PacketRecord, Error>> {
    let file = File::open(path).expect("failed to open fixture");
    let mut reader = CaptureReader::new(file, limits).expect("failed to open capture reader");
    reader.by_ref().collect()
}

fn config(path: std::path::PathBuf, limits: Limits) -> Config {
    Config {
        input: path,
        output: None,
        limits,
    }
}

#[test]
fn valid_little_endian_pcap() {
    let path = write_fixture("pcap-le", &pcap(1, &[(vec![0xAAu8; 8], 8)]));
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].index, 0);
    assert_eq!(records[0].caplen, 8);
    assert_eq!(records[0].orig_len, 8);
    assert_eq!(records[0].link_type, 1);
    assert_eq!(records[0].timestamp, 1_700_000_000 * 1_000_000);
    assert_eq!(records[0].payload, vec![0xAAu8; 8]);
}

#[test]
fn valid_big_endian_pcap() {
    let path = write_fixture("pcap-be", &pcap_be(105, &[(vec![0x55u8; 4], 4)]));
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].link_type, 105);
    assert_eq!(records[0].caplen, 4);
}

#[test]
fn valid_pcapng_little_endian_standard_bom() {
    let path = write_fixture("pcapng-le", &pcapng(105, &[(vec![0x01u8; 6], 256)]));
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].link_type, 105);
    assert_eq!(records[0].caplen, 6);
    assert_eq!(records[0].orig_len, 256);
}

#[test]
fn valid_pcapng_big_endian_standard_bom() {
    let path = write_fixture("pcapng-be", &pcapng_be(127, &[(vec![0xA5u8; 9], 12)]));
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].link_type, 127);
    assert_eq!(records[0].caplen, 9);
    assert_eq!(records[0].orig_len, 12);
    assert_eq!(records[0].payload, vec![0xA5u8; 9]);
}

#[test]
fn pcapng_can_switch_byte_order_between_sections() {
    let mut bytes = crate::fixtures::pcapng_shb();
    bytes.extend_from_slice(&crate::fixtures::pcapng_idb(105));
    bytes.extend_from_slice(&crate::fixtures::pcapng_epb(0, 11, &[0x11; 3], 3));
    bytes.extend_from_slice(&crate::fixtures::pcapng_shb_be());
    bytes.extend_from_slice(&crate::fixtures::pcapng_idb_be(127));
    bytes.extend_from_slice(&crate::fixtures::pcapng_epb_be(0, 22, &[0x22; 5], 5));

    let path = write_fixture("pcapng-section-switch", &bytes);
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert_eq!(records.len(), 2);
    assert_eq!((records[0].link_type, records[0].timestamp), (105, 11));
    assert_eq!((records[1].link_type, records[1].timestamp), (127, 22));
    assert_eq!(records[0].payload, vec![0x11; 3]);
    assert_eq!(records[1].payload, vec![0x22; 5]);
}

#[test]
fn empty_pcap_is_valid() {
    let path = write_fixture("pcap-empty", &pcap(1, &[]));
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");
    assert!(records.is_empty());
}

#[test]
fn empty_pcapng_section_is_valid() {
    let path = write_fixture("pcapng-empty", &crate::fixtures::pcapng_shb());
    let records = read_all(&path, &default_limits())
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");
    assert!(records.is_empty());
}

#[test]
fn unknown_magic_is_rejected() {
    let path = write_fixture("bad-magic", &[0xDE, 0xAD, 0xBE, 0xEF]);
    let err = CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap_err();
    assert!(matches!(err, Error::HeaderValidation { .. }));
}

#[test]
fn truncated_file_header_is_rejected() {
    let path = write_fixture("truncated-header", &[0xD4u8, 0xC3, 0xB2, 0xA1, 0x02, 0x00]);
    let err = CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap_err();
    assert!(matches!(err, Error::Io(_) | Error::MalformedCapture { .. }));
}

#[test]
fn truncated_packet_header_is_rejected() {
    let mut bytes = pcap_file_header_fields().to_vec();
    bytes.extend_from_slice(&[0xDEu8; 8]);
    let path = write_fixture("truncated-packet-header", &bytes);
    assert!(
        read_all(&path, &default_limits())
            .into_iter()
            .any(|record| matches!(record, Err(Error::MalformedCapture { .. })))
    );
}

#[test]
fn packet_larger_than_limit_is_rejected() {
    let path = write_fixture("oversized-packet", &pcap(1, &[(vec![0x00u8; 100], 100)]));
    let mut limits = default_limits();
    limits.max_packet_size = 10;
    assert!(
        read_all(&path, &limits)
            .into_iter()
            .any(|record| matches!(record, Err(Error::LimitExceeded { .. })))
    );
}

#[test]
fn pcapng_packet_larger_than_limit_is_rejected() {
    let path = write_fixture("pcapng-oversized-packet", &pcapng(105, &[(vec![0xAA; 32], 32)]));
    let mut limits = default_limits();
    limits.max_packet_size = 16;
    assert!(
        read_all(&path, &limits)
            .into_iter()
            .any(|record| matches!(record, Err(Error::LimitExceeded { .. })))
    );
}

#[test]
fn record_count_limit_is_enforced_without_materializing_an_extra_record() {
    let packets: Vec<(Vec<u8>, u32)> = std::iter::repeat_n((vec![0x00u8; 0], 0), 4).collect();
    let path = write_fixture("many-packets", &pcap(1, &packets));

    let mut limits = default_limits();
    limits.max_record_count = 2;
    let mut reader = CaptureReader::new(File::open(&path).unwrap(), &limits).unwrap();
    assert!(reader.next_packet().unwrap().is_some());
    assert!(reader.next_packet().unwrap().is_some());
    assert!(matches!(
        reader.next_packet(),
        Err(Error::LimitExceeded { .. })
    ));

    limits.max_record_count = 4;
    let summary = inspect(&config(path, limits)).unwrap();
    assert_eq!(summary.packet_count, 4);
}

#[test]
fn record_count_limit_allows_exact_end_of_file() {
    let packets: Vec<(Vec<u8>, u32)> = std::iter::repeat_n((vec![0x00u8; 0], 0), 2).collect();
    let path = write_fixture("exact-record-limit", &pcap(1, &packets));
    let mut limits = default_limits();
    limits.max_record_count = 2;

    let records = read_all(&path, &limits)
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .expect("exact record limit should allow clean EOF");
    assert_eq!(records.len(), 2);
}

#[test]
fn unknown_block_is_skipped_with_diagnostic() {
    let mut out = crate::fixtures::pcapng_shb();
    out.extend_from_slice(&crate::fixtures::pcapng_idb(1));
    out.extend_from_slice(&crate::fixtures::block(0x00000017, &[0x00u8; 8]));
    out.extend_from_slice(&crate::fixtures::pcapng_epb(0, 0, &[0x02u8; 2], 2));
    let path = write_fixture("unknown-block", &out);
    let mut reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    let records: Vec<_> = reader
        .by_ref()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");
    assert_eq!(records.len(), 1);
    assert!(reader.diagnostics().iter().any(|diagnostic| {
        matches!(
            diagnostic.kind,
            DiagnosticKind::UnknownBlock {
                block_type: 0x00000017
            }
        )
    }));
}

#[test]
fn pcapng_unknown_interface_is_rejected() {
    let mut bytes = crate::fixtures::pcapng_shb();
    bytes.extend_from_slice(&crate::fixtures::pcapng_idb(105));
    bytes.extend_from_slice(&crate::fixtures::pcapng_epb(1, 0, &[0x55], 1));
    let path = write_fixture("unknown-interface", &bytes);

    let records = read_all(&path, &default_limits());
    assert!(records.iter().any(|record| {
        matches!(record, Err(Error::MalformedCapture { .. }))
    }));
}

#[test]
fn pcapng_bad_trailer_is_rejected() {
    let mut bytes = pcapng(105, &[(vec![0x44; 4], 4)]);
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    let path = write_fixture("bad-block-trailer", &bytes);

    assert!(
        read_all(&path, &default_limits())
            .into_iter()
            .any(|record| matches!(record, Err(Error::MalformedCapture { .. })))
    );
}

#[test]
fn pcapng_invalid_block_length_is_rejected() {
    let mut bytes = crate::fixtures::pcapng_shb();
    bytes.extend_from_slice(&0x00000001u32.to_le_bytes());
    bytes.extend_from_slice(&10u32.to_le_bytes());
    let path = write_fixture("bad-block-length", &bytes);

    let mut reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Err(Error::MalformedCapture { .. })
    ));
}

#[test]
fn pcapng_max_block_size_is_enforced() {
    let path = write_fixture("pcapng-block-limit", &crate::fixtures::pcapng_shb());
    let mut limits = default_limits();
    limits.max_block_size = 24;
    let err = CaptureReader::new(File::open(path).unwrap(), &limits).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded { .. }));
}

#[test]
fn pcapng_truncated_block_header_is_rejected() {
    let mut bytes = crate::fixtures::pcapng_shb();
    bytes.extend_from_slice(&[0x01, 0x00, 0x00]);
    let path = write_fixture("pcapng-truncated-block", &bytes);

    let mut reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    assert!(matches!(
        reader.next_packet(),
        Err(Error::MalformedCapture { .. })
    ));
}

#[test]
fn pcap_inconsistent_lengths_is_a_diagnostic_not_an_error() {
    let mut bytes = pcap_file_header_fields().to_vec();
    bytes.extend_from_slice(&pcap_packet_header(0, 0, 100, 50, false));
    bytes.extend_from_slice(&[0x00u8; 100]);
    let path = write_fixture("inconsistent-lengths", &bytes);
    let mut reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    let _records: Vec<_> = reader
        .by_ref()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");

    assert!(
        reader
            .diagnostics()
            .iter()
            .any(|diagnostic| matches!(diagnostic.kind, DiagnosticKind::InconsistentLengths))
    );
}

#[test]
fn reader_reports_format_and_link_types() {
    let path = write_fixture("meta", &pcap(105, &[(vec![1u8], 1)]));
    let reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    assert_eq!(reader.format(), CaptureFormat::Pcap);
    assert_eq!(reader.link_types(), vec![105]);

    let path = write_fixture("meta-ng", &pcapng(105, &[(vec![1u8], 1)]));
    let mut reader =
        CaptureReader::new(File::open(path).unwrap(), &default_limits()).unwrap();
    let records: Vec<_> = reader
        .by_ref()
        .collect::<Result<Vec<_>, _>>()
        .expect("reader errored");
    assert_eq!(records.len(), 1);
    assert_eq!(reader.format(), CaptureFormat::Pcapng);
    assert_eq!(reader.link_types(), vec![105]);
}

#[test]
fn reader_rejects_oversized_file_directly() {
    let path = write_fixture("oversized-file", &vec![0x00u8; 500]);
    let mut limits = default_limits();
    limits.max_file_size = 256;

    let err = CaptureReader::new(File::open(path).unwrap(), &limits).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded { .. }));
}

#[test]
fn inspect_rejects_oversized_file() {
    let path = write_fixture("inspect-oversized-file", &vec![0x00u8; 500]);
    let mut limits = default_limits();
    limits.max_file_size = 256;
    let err = inspect(&config(path, limits)).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded { .. }));
}

#[test]
fn reader_rejects_packet_larger_than_memory_budget() {
    let path = write_fixture("packet-over-memory-budget", &pcap(1, &[(vec![0x00; 32], 32)]));
    let mut limits = default_limits();
    limits.max_memory = 16;

    assert!(
        read_all(&path, &limits)
            .into_iter()
            .any(|record| matches!(record, Err(Error::LimitExceeded { .. })))
    );
}

/// Build a minimal valid PCAP file header (little-endian, Ethernet).
fn pcap_file_header_fields() -> [u8; 24] {
    pcap(1, &[])
        .get(..24)
        .expect("PCAP file header is 24 bytes")
        .try_into()
        .expect("PCAP file header is 24 bytes")
}
