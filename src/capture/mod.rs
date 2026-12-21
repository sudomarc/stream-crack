//! Streaming capture-file readers for PCAP and PCAPNG.
//!
//! All capture data is treated as untrusted. Lengths and offsets are validated
//! with checked arithmetic before any indexing or allocation, and resource
//! limits are enforced before allocation. Payload bytes are never interpreted
//! beyond the metadata this crate is designed to expose.

mod eapol;
mod extractor;
mod pcap;
mod pcapng;
pub mod reader;

#[cfg(feature = "fuzz")]
pub use eapol::{parse_80211_data, radiotap_header_len};

pub use eapol::{
    EapolCandidate, assemble_handshake, extract_beacon_bssid_ssid, extract_from_packet,
    extract_handshakes,
};
pub use extractor::{ExtractorConfig, StreamingExtractor};
pub use reader::{CaptureFormat, CaptureReader, PacketRecord};
