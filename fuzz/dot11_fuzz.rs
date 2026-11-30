//! Fuzz target for 802.11 frame decoder.
//!
//! This fuzz target exercises the 802.11 frame parsing logic with arbitrary
//! input data to discover parsing bugs in frame header decoding.

#![no_main]

use libfuzzer_sys::fuzz_target;
use streamcrack::{parse_80211_data, radiotap_header_len};

fuzz_target!(|data: &[u8]| {
    let _ = radiotap_header_len(data);
    parse_80211_data(data);
});
