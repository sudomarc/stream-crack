//! StreamCrack: WPA2 Wi-Fi password auditing and recovery.
//!
//! StreamCrack implements offline PCAP/PCAPNG capture metadata inspection
//! (bounded parsing, link-type classification, sanitized reports,
//! keyboard-driven TUI), EAPOL handshake extraction, and offline WPA2 PSK
//! verification (PBKDF2-HMAC-SHA1, IEEE 802.11 PTK/KCK, MIC verification),
//! plus dictionary/mask cracking engines. See AGENTS.md for the product scope
//! and authorized-use boundaries.

pub mod app;
pub mod assist;
pub mod candidates;
pub mod capture;
#[path = "engine/charset.rs"]
pub mod charset;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod diagnostics;
pub mod domain;
pub mod engine;
pub mod error;
pub mod tui;

pub use app::{inspect, run};
pub use capture::CaptureReader;
pub use capture::PacketRecord;
pub use capture::extract_beacon_bssid_ssid;
pub use capture::extract_from_packet;
pub use capture::extract_handshakes;
pub use charset::{CharsetSource, CharsetSpec};
pub use cli::Cli;
pub use config::{Config, Limits};

#[cfg(feature = "fuzz")]
pub use capture::{parse_80211_data, radiotap_header_len};
pub use domain::{
    CaptureFormat, CaptureSummary, Diagnostic, DiagnosticKind, FrameClassification, FrameKind,
    FrameMetadata, classify_link_type, link_type_name,
};
pub use engine::{
    CandidatePosition, CandidateSource, CrackConfig, CrackEngine, CrackOutcome, JobControl,
    JobSnapshot, MaskSource, MaterializedSource, ProgressPhase, ResumeState, StdinSource,
    WordlistSource,
};
pub use error::{Error, Result};
