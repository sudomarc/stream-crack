//! Synthetic PCAP and PCAPNG fixtures for regression tests.
//!
//! All fixtures are generated in memory. They have documented, synthetic
//! provenance and are never real user captures (see `AGENTS.md` and
//! `docs/FORMATS.md`). Timestamps and byte patterns are fixed so tests are
//! deterministic.

use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn next_id() -> u64 {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Path for a synthetic fixture in the OS temp directory.
pub fn fixture_path(suffix: &str) -> PathBuf {
    env::temp_dir()
        .join(format!(
            "streamcrack-test-{}-{}",
            std::process::id(),
            next_id()
        ))
        .with_extension(suffix)
}

/// Write `bytes` to a uniquely named synthetic fixture and return its path.
pub fn write_fixture(suffix: &str, bytes: &[u8]) -> PathBuf {
    let path = fixture_path(suffix);
    std::fs::write(&path, bytes).expect("failed to write synthetic fixture");
    path
}

/// PCAP file header (24 bytes) in the file's own byte order.
fn pcap_file_header(network: u32, snaplen: u32, big_endian: bool) -> [u8; 24] {
    // The magic is stored in the file's own byte order: little-endian files
    // start with bytes D4 C3 B2 A1, big-endian files with A1 B2 C3 D4.
    let magic = 0xA1B2C3D4u32;
    let magic_bytes = if big_endian {
        magic.to_be_bytes()
    } else {
        magic.to_le_bytes()
    };
    let version = if big_endian {
        2u16.to_be_bytes()
    } else {
        2u16.to_le_bytes()
    };
    let snap = if big_endian {
        snaplen.to_be_bytes()
    } else {
        snaplen.to_le_bytes()
    };
    let net = if big_endian {
        network.to_be_bytes()
    } else {
        network.to_le_bytes()
    };

    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&magic_bytes);
    h[4..6].copy_from_slice(&version);
    h[6..8].copy_from_slice(&version); // minor version equals major in our fixtures
    // thiszone (8..12) and sigfigs (12..16) are not interpreted by the reader.
    h[16..20].copy_from_slice(&snap);
    h[20..24].copy_from_slice(&net);
    h
}

/// PCAP packet header (16 bytes).
pub fn pcap_packet_header(
    ts_sec: u32,
    ts_frac: u32,
    incl_len: u32,
    orig_len: u32,
    big_endian: bool,
) -> [u8; 16] {
    let (ts, frac, incl, orig) = if big_endian {
        (
            ts_sec.to_be_bytes(),
            ts_frac.to_be_bytes(),
            incl_len.to_be_bytes(),
            orig_len.to_be_bytes(),
        )
    } else {
        (
            ts_sec.to_le_bytes(),
            ts_frac.to_le_bytes(),
            incl_len.to_le_bytes(),
            orig_len.to_le_bytes(),
        )
    };
    let mut h = [0u8; 16];
    h[0..4].copy_from_slice(&ts);
    h[4..8].copy_from_slice(&frac);
    h[8..12].copy_from_slice(&incl);
    h[12..16].copy_from_slice(&orig);
    h
}

/// Build a PCAP byte vector with the given link type and packets.
///
/// Each packet is `(payload, original_length)`; `caplen` is `payload.len()`.
pub fn pcap(network: u32, packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    pcap_with_order(network, false, packets)
}

/// Build a big-endian PCAP byte vector.
#[allow(dead_code)]
pub fn pcap_be(network: u32, packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    pcap_with_order(network, true, packets)
}

fn pcap_with_order(network: u32, big_endian: bool, packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    let mut out: Vec<u8> = pcap_file_header(network, 65_535, big_endian).to_vec();
    for (payload, orig_len) in packets {
        out.extend_from_slice(&pcap_packet_header(
            1_700_000_000,
            0,
            payload.len() as u32,
            *orig_len,
            big_endian,
        ));
        out.extend_from_slice(payload);
    }
    out
}

// PCAPNG block helpers. Byte order is selected independently for every section.

fn pad_to4(body: &[u8]) -> Vec<u8> {
    let remainder = body.len() % 4;
    if remainder == 0 {
        return body.to_vec();
    }
    let mut out = body.to_vec();
    out.resize(body.len() + 4 - remainder, 0);
    out
}

fn block_with_order(block_type: u32, body: &[u8], big_endian: bool) -> Vec<u8> {
    let body = pad_to4(body);
    let total = u32::try_from(8 + body.len() + 4).expect("synthetic block fits u32");
    let mut out = Vec::with_capacity(total as usize);
    if big_endian {
        out.extend_from_slice(&block_type.to_be_bytes());
        out.extend_from_slice(&total.to_be_bytes());
    } else {
        out.extend_from_slice(&block_type.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
    }
    out.extend_from_slice(&body);
    if big_endian {
        out.extend_from_slice(&total.to_be_bytes());
    } else {
        out.extend_from_slice(&total.to_le_bytes());
    }
    out
}

/// Little-endian block helper retained for simple synthetic unknown blocks.
pub fn block(block_type: u32, body: &[u8]) -> Vec<u8> {
    block_with_order(block_type, body, false)
}

fn pcapng_shb_with_order(big_endian: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    if big_endian {
        body.extend_from_slice(&0x1A2B3C4Du32.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&(-1i64).to_be_bytes());
    } else {
        body.extend_from_slice(&0x1A2B3C4Du32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&(-1i64).to_le_bytes());
    }
    block_with_order(0x0A0D0D0A, &body, big_endian)
}

/// Standards-compliant little-endian Section Header Block.
pub fn pcapng_shb() -> Vec<u8> {
    pcapng_shb_with_order(false)
}

/// Standards-compliant big-endian Section Header Block.
pub fn pcapng_shb_be() -> Vec<u8> {
    pcapng_shb_with_order(true)
}

fn pcapng_idb_with_order(link_type: u32, big_endian: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    let link_type = u16::try_from(link_type).expect("synthetic link type fits u16");
    if big_endian {
        body.extend_from_slice(&link_type.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&65_535u32.to_be_bytes());
    } else {
        body.extend_from_slice(&link_type.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&65_535u32.to_le_bytes());
    }
    block_with_order(0x00000001, &body, big_endian)
}

/// PCAPNG Interface Description Block advertising link_type.
pub fn pcapng_idb(link_type: u32) -> Vec<u8> {
    pcapng_idb_with_order(link_type, false)
}

/// Big-endian PCAPNG Interface Description Block.
pub fn pcapng_idb_be(link_type: u32) -> Vec<u8> {
    pcapng_idb_with_order(link_type, true)
}

fn pcapng_epb_with_order(
    interface_id: u32,
    ts: u64,
    payload: &[u8],
    orig_len: u32,
    big_endian: bool,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(20 + payload.len());
    let ts_high = (ts >> 32) as u32;
    let ts_low = ts as u32;
    let caplen = u32::try_from(payload.len()).expect("synthetic packet fits u32");
    if big_endian {
        body.extend_from_slice(&interface_id.to_be_bytes());
        body.extend_from_slice(&ts_high.to_be_bytes());
        body.extend_from_slice(&ts_low.to_be_bytes());
        body.extend_from_slice(&caplen.to_be_bytes());
        body.extend_from_slice(&orig_len.to_be_bytes());
    } else {
        body.extend_from_slice(&interface_id.to_le_bytes());
        body.extend_from_slice(&ts_high.to_le_bytes());
        body.extend_from_slice(&ts_low.to_le_bytes());
        body.extend_from_slice(&caplen.to_le_bytes());
        body.extend_from_slice(&orig_len.to_le_bytes());
    }
    body.extend_from_slice(payload);
    block_with_order(0x00000006, &body, big_endian)
}

/// PCAPNG Enhanced Packet Block using little-endian section fields.
pub fn pcapng_epb(interface_id: u32, ts: u64, payload: &[u8], orig_len: u32) -> Vec<u8> {
    pcapng_epb_with_order(interface_id, ts, payload, orig_len, false)
}

/// Big-endian PCAPNG Enhanced Packet Block.
pub fn pcapng_epb_be(interface_id: u32, ts: u64, payload: &[u8], orig_len: u32) -> Vec<u8> {
    pcapng_epb_with_order(interface_id, ts, payload, orig_len, true)
}

/// Build a little-endian PCAPNG file with one interface and zero or more packets.
pub fn pcapng(interface_link_type: u32, packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    pcapng_with_order(interface_link_type, packets, false)
}

/// Build a big-endian PCAPNG file with one interface and zero or more packets.
pub fn pcapng_be(interface_link_type: u32, packets: &[(Vec<u8>, u32)]) -> Vec<u8> {
    pcapng_with_order(interface_link_type, packets, true)
}

fn pcapng_with_order(
    interface_link_type: u32,
    packets: &[(Vec<u8>, u32)],
    big_endian: bool,
) -> Vec<u8> {
    let mut out = pcapng_shb_with_order(big_endian);
    out.extend_from_slice(&pcapng_idb_with_order(interface_link_type, big_endian));
    for (index, (payload, orig_len)) in packets.iter().enumerate() {
        out.extend_from_slice(&pcapng_epb_with_order(
            0,
            index as u64 * 1_000_000,
            payload,
            *orig_len,
            big_endian,
        ));
    }
    out
}
