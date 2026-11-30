//! Fuzz target for EAPOL frame extraction.
//!
//! This fuzz target exercises the EAPOL frame extraction and handshake
//! reassembly logic with arbitrary input data.

#![no_main]

use arbitrary::Arbitrary;
use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use streamcrack::{
    PacketRecord, extract_beacon_bssid_ssid, extract_from_packet, extract_handshakes,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = PacketRecord::arbitrary(&mut Unstructured::new(data)) {
        extract_from_packet(record.link_type, &record.payload);
        extract_beacon_bssid_ssid(record.link_type, &record.payload);
        extract_handshakes(std::slice::from_ref(&record));
    }
});
