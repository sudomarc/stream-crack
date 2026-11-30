//! Fuzz target for PCAPNG parser.
//!
//! This fuzz target exercises the PCAPNG reader with arbitrary input data
//! to discover parsing bugs, infinite loops, or resource exhaustion issues.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use streamcrack::{CaptureReader, Limits};

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let cursor = Cursor::new(data);
    if let Ok(mut reader) = CaptureReader::new(cursor, &limits) {
        while let Ok(Some(_)) = reader.next_packet() {}
    }
});

// For direct execution (manual testing)
fn main() {
    use std::io::{self, Read};

    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();

    let limits = Limits::default();
    let cursor = Cursor::new(data);
    if let Ok(mut reader) = CaptureReader::new(cursor, &limits) {
        while let Ok(Some(_)) = reader.next_packet() {}
    }
}
