//! Synthetic WPA2 handshake fixture and wordlist for recovery tests.
//!
//! Provenance (synthetic, not real user data):
//!   * smoke-handshake.pcap: generated programmatically for StreamCrack testing.
//!     Uses raw 802.11 PCAP link type 105 and contains one beacon (SSID
//!     "SC-Test") plus two EAPOL-Key frames
//!     (ANonce = 0x11*32, SNonce = 0x22*32, pairwise M1/M2 Key Information
//!     flags set correctly). The MIC is independently calculated from the
//!     WPA2 PBKDF2-HMAC-SHA1 PMK and IEEE 802.11i counter-based SHA1-PRF PTK
//!     for PSK "test12345". No real capture, password, or network.
//!   * smoke-wordlist.txt: three candidates; "test12345" is the known match.
//!
//! These fixtures exist solely to exercise the --crack path deterministically.
//! Never commit private captures, credentials, or personal traffic.
