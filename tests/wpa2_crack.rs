//! End-to-end test for the `--crack` recovery path against committed synthetic
//! fixtures (see tests/fixtures/README.md for provenance).
//!
//! Drives the `streamcrack` binary as a subprocess; no real captures or
//! credentials are used.

use std::path::PathBuf;
use std::process::Command;

fn streamcrack_bin() -> String {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_STREAMCRACK") {
        return p;
    }
    let mut path = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    path.push("target");
    path.push("debug");
    path.push("streamcrack");
    path.to_string_lossy().to_string()
}

fn fixture(name: &str) -> String {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
        .to_string_lossy()
        .to_string()
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(streamcrack_bin())
        .args(args)
        .output()
        .expect("streamcrack binary ran")
}

#[test]
fn crack_recovers_psk_from_synthetic_handshake() {
    let capture = fixture("smoke-handshake.pcap");
    let wordlist = fixture("smoke-wordlist.txt");
    let output = run(&["--crack", "--wordlist", &wordlist, &capture]);
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("RESULT: PASSWORD FOUND"),
        "unexpected stdout: {stdout}"
    );
    assert!(stdout.contains("test12345"), "unexpected stdout: {stdout}");
}

#[test]
fn crack_reports_not_found_when_password_absent() {
    // Wordlist that deliberately excludes the fixture password.
    let capture = fixture("smoke-handshake.pcap");
    let wordlist = fixture("smoke-wordlist.txt");
    let content = std::fs::read_to_string(&wordlist).expect("wordlist readable");
    let filtered: String = content
        .lines()
        .filter(|l| *l != "test12345")
        .collect::<Vec<_>>()
        .join("\n");
    let tmp = std::env::temp_dir().join(format!("streamcrack-wl-{}.txt", std::process::id()));
    let tmp_str = tmp.to_string_lossy().to_string();
    std::fs::write(&tmp, &filtered).expect("temp wordlist written");
    let output = run(&["--crack", "--wordlist", &tmp_str, &capture]);
    assert!(
        !output.status.success(),
        "expected failure when password absent"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("RESULT: NOT FOUND"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains("exhausted"),
        "missing exhaustion detail in stdout: {stdout}"
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn crack_requires_wordlist_or_mask() {
    let capture = fixture("smoke-handshake.pcap");
    let output = run(&["--crack", &capture]);
    assert!(!output.status.success());
}

// --- Regression tests: synthetic 12345678 handshake in realistic shapes ---
//
// A correct handshake must be found immediately when the password is in the
// wordlist. These cases previously reported NOT FOUND (or NO USABLE
// HANDSHAKE) even with the right password present: SSID announced only by a
// probe response or after the handshake, M1 missed (M2+M3 only), a stale
// M1 from an earlier attempt preceding the real pair, and captures with no
// SSID announcement at all (Ethernet / trimmed), which need --ssid.
// All data is synthetic: SSID "TestNet", PSK "12345678", locally
// administered MACs. The MIC is computed with the library crypto, whose
// PMK/PTK outputs are pinned by independent known-answer vectors in
// src/crypto.rs tests.

use streamcrack::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
use streamcrack::domain::wpa2::{MacAddr, Nonce};

const TEST_SSID: &[u8] = b"TestNet";
const TEST_PSK: &[u8] = b"12345678";
const AP: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const STA: [u8; 6] = [0x02, 0, 0, 0, 0, 2];
const ANONCE: [u8; 32] = [0x11; 32];
const SNONCE: [u8; 32] = [0x22; 32];

fn eapol(key_info: u16, nonce: [u8; 32], replay: u64, with_mic: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(2u8); // RSN descriptor
    body.extend_from_slice(&key_info.to_be_bytes());
    body.extend_from_slice(&16u16.to_be_bytes()); // key length
    body.extend_from_slice(&replay.to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&[0u8; 16]); // key IV
    body.extend_from_slice(&[0u8; 8]); // key index
    body.extend_from_slice(&[0u8; 8]); // key id
    body.extend_from_slice(&[0u8; 16]); // MIC placeholder at body offset 77
    body.extend_from_slice(&0u16.to_be_bytes()); // key data length
    let mut frame = vec![2u8, 3u8];
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    if with_mic {
        let pmk = pmk_from_psk(TEST_PSK, TEST_SSID);
        let ptk = compute_ptk(
            &pmk,
            &MacAddr::from_bytes(AP),
            &MacAddr::from_bytes(STA),
            &Nonce::from_bytes(ANONCE),
            &Nonce::from_bytes(SNONCE),
        );
        let mic = compute_mic(&kck_for_ptk(&ptk), &frame, frame.len());
        frame[81..97].copy_from_slice(&mic);
    }
    frame
}

fn data_frame(payload: &[u8], from_ap: bool) -> Vec<u8> {
    let (fc1, a1, a2) = if from_ap {
        (0x02, STA, AP)
    } else {
        (0x01, AP, STA)
    };
    let mut f = vec![0x08, fc1, 0, 0];
    f.extend_from_slice(&a1);
    f.extend_from_slice(&a2);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
    f.extend_from_slice(payload);
    f
}

fn mgmt_frame(subtype: u8, ssid: &[u8]) -> Vec<u8> {
    let mut f = vec![subtype << 4, 0, 0, 0];
    f.extend_from_slice(&[0xFF; 6]);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&AP);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(&[0u8; 8]); // timestamp
    f.extend_from_slice(&100u16.to_le_bytes());
    f.extend_from_slice(&0x0431u16.to_le_bytes());
    f.push(0);
    f.push(ssid.len() as u8);
    f.extend_from_slice(ssid);
    f
}

fn pcap(frames: &[Vec<u8>], link_type: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&link_type.to_le_bytes());
    for (i, frame) in frames.iter().enumerate() {
        out.extend_from_slice(&(1_700_000_000u32 + i as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

fn run_synthetic(
    name: &str,
    capture: Vec<u8>,
    extra_args: &[&str],
) -> (bool, String, std::time::Duration) {
    run_synthetic_words(name, capture, extra_args, "aaaaaaaa\n12345678\nzzzzzzzz\n")
}

fn run_synthetic_words(
    name: &str,
    capture: Vec<u8>,
    extra_args: &[&str],
    words: &str,
) -> (bool, String, std::time::Duration) {
    let dir = std::env::temp_dir().join(format!("streamcrack-reg-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cap_path = dir.join("capture.cap");
    let wl_path = dir.join("words.txt");
    std::fs::write(&cap_path, capture).expect("capture written");
    std::fs::write(&wl_path, words).expect("wordlist written");
    let mut args = vec!["--crack", "--wordlist", wl_path.to_str().unwrap()];
    args.extend_from_slice(extra_args);
    args.push(cap_path.to_str().unwrap());
    let started = std::time::Instant::now();
    let output = run(&args);
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let _ = std::fs::remove_dir_all(&dir);
    (output.status.success(), stdout, elapsed)
}

#[test]
fn crack_finds_12345678_in_realistic_synthetic_captures() {
    let beacon = mgmt_frame(8, TEST_SSID);
    let probe_response = mgmt_frame(5, TEST_SSID);
    let hidden_beacon = mgmt_frame(8, b"");
    let m1 = data_frame(&eapol(0x008A, ANONCE, 1, false), true);
    let stale_m1 = data_frame(&eapol(0x008A, [0x99; 32], 0, false), true);
    let m2 = data_frame(&eapol(0x010A, SNONCE, 1, true), false);
    let m3 = data_frame(&eapol(0x13CA, ANONCE, 2, true), true);

    let eth = |payload: &[u8], from_ap: bool| {
        let (dst, src) = if from_ap { (STA, AP) } else { (AP, STA) };
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x88, 0x8E]);
        f.extend_from_slice(payload);
        f
    };

    let cases: Vec<(&str, Vec<u8>, Vec<&str>)> = vec![
        (
            "standard",
            pcap(&[beacon.clone(), m1.clone(), m2.clone()], 105),
            vec![],
        ),
        (
            "beacon-after",
            pcap(&[m1.clone(), m2.clone(), beacon.clone()], 105),
            vec![],
        ),
        (
            "probe-only",
            pcap(&[probe_response, m1.clone(), m2.clone()], 105),
            vec![],
        ),
        (
            "hidden-then-probe",
            pcap(
                &[
                    hidden_beacon,
                    mgmt_frame(5, TEST_SSID),
                    m1.clone(),
                    m2.clone(),
                ],
                105,
            ),
            vec![],
        ),
        (
            "m2-m3",
            pcap(&[beacon.clone(), m2.clone(), m3], 105),
            vec![],
        ),
        (
            "stale-m1",
            pcap(&[beacon, stale_m1, m1.clone(), m2.clone()], 105),
            vec![],
        ),
        (
            "no-beacon-ssid",
            pcap(&[m1, m2], 105),
            vec!["--ssid", "TestNet"],
        ),
        (
            "ethernet-ssid",
            pcap(
                &[
                    eth(&eapol(0x008A, ANONCE, 1, false), true),
                    eth(&eapol(0x010A, SNONCE, 1, true), false),
                ],
                1,
            ),
            vec!["--ssid", "TestNet"],
        ),
    ];

    for (name, capture, extra) in cases {
        let (success, stdout, elapsed) = run_synthetic(name, capture, &extra);
        assert!(success, "case {name}: expected success, stdout={stdout}");
        assert!(
            stdout.contains("RESULT: PASSWORD FOUND") && stdout.contains("12345678"),
            "case {name}: unexpected stdout: {stdout}"
        );
        // A 3-candidate wordlist must finish well under a second; this
        // guards against the progress-monitor join adding a fixed 1 s.
        assert!(
            elapsed < std::time::Duration::from_millis(900),
            "case {name}: took {elapsed:?}, expected < 900ms"
        );
    }
}

// --- Regression tests: key descriptor versions 1 (TKIP) and 3 (AES-CMAC) ---
//
// These captures previously reported NO USABLE HANDSHAKE even with the
// right password in the wordlist: version 1 frames were dropped (WPA
// descriptor type 254 rejected, version bits required to be 2) and
// version 3 needs both AES-128-CMAC and the KDF-SHA256 PTK derivation.
// The library MIC/KDF outputs used to build these fixtures are pinned by
// independent known-answer vectors in src/crypto.rs (RFC 2202 HMAC-MD5,
// RFC 4493 AES-CMAC, Python-generated KDF-SHA256 PTK).

use streamcrack::crypto::{compute_mic_for_version, compute_ptk_sha256};

fn eapol_versioned(
    descriptor_type: u8,
    version: u16,
    key_info_base: u16,
    nonce: [u8; 32],
    replay: u64,
    with_mic: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(descriptor_type);
    body.extend_from_slice(&(key_info_base | version).to_be_bytes());
    body.extend_from_slice(&16u16.to_be_bytes());
    body.extend_from_slice(&replay.to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&[0u8; 16]);
    body.extend_from_slice(&[0u8; 8]);
    body.extend_from_slice(&[0u8; 8]);
    body.extend_from_slice(&[0u8; 16]); // MIC placeholder
    body.extend_from_slice(&0u16.to_be_bytes());
    let mut frame = vec![2u8, 3u8];
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);
    if with_mic {
        let pmk = pmk_from_psk(TEST_PSK, TEST_SSID);
        let kck = if version == 3 {
            let ptk = compute_ptk_sha256(
                &pmk,
                &MacAddr::from_bytes(AP),
                &MacAddr::from_bytes(STA),
                &Nonce::from_bytes(ANONCE),
                &Nonce::from_bytes(SNONCE),
            );
            let mut kck = [0u8; 16];
            kck.copy_from_slice(&ptk[..16]);
            kck
        } else {
            kck_for_ptk(&compute_ptk(
                &pmk,
                &MacAddr::from_bytes(AP),
                &MacAddr::from_bytes(STA),
                &Nonce::from_bytes(ANONCE),
                &Nonce::from_bytes(SNONCE),
            ))
        };
        // Unsupported versions keep a zero MIC: extraction must reject
        // them by name before any verification is attempted.
        if let Some(mic) = compute_mic_for_version(version, &kck, &frame, frame.len()) {
            frame[81..97].copy_from_slice(&mic);
        }
    }
    frame
}

fn versioned_capture(descriptor_type: u8, version: u16) -> Vec<u8> {
    let beacon = mgmt_frame(8, TEST_SSID);
    let m1 = data_frame(
        &eapol_versioned(descriptor_type, version, 0x0088, ANONCE, 1, false),
        true,
    );
    let m2 = data_frame(
        &eapol_versioned(descriptor_type, version, 0x0108, SNONCE, 1, true),
        false,
    );
    pcap(&[beacon, m1, m2], 105)
}

#[test]
fn crack_finds_12345678_in_descriptor_v1_and_v3_captures() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("v1-wpa-tkip", versioned_capture(254, 1)),
        ("v1-rsn-tkip", versioned_capture(2, 1)),
        ("v3-rsn-cmac", versioned_capture(2, 3)),
    ];
    for (name, capture) in cases {
        let (success, stdout, elapsed) = run_synthetic(name, capture, &[]);
        assert!(success, "case {name}: expected success, stdout={stdout}");
        assert!(
            stdout.contains("RESULT: PASSWORD FOUND") && stdout.contains("12345678"),
            "case {name}: unexpected stdout: {stdout}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(900),
            "case {name}: took {elapsed:?}, expected < 900ms"
        );
    }
}

#[test]
fn crack_rejects_wrong_password_in_descriptor_v1_and_v3_captures() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("v1-wrong", versioned_capture(254, 1)),
        ("v3-wrong", versioned_capture(2, 3)),
    ];
    for (name, capture) in cases {
        let (success, stdout, _) = run_synthetic_words(name, capture, &[], "aaaaaaaa\nzzzzzzzz\n");
        assert!(!success, "case {name}: expected failure, stdout={stdout}");
        assert!(
            stdout.contains("RESULT: NOT FOUND"),
            "case {name}: unexpected stdout: {stdout}"
        );
    }
}

#[test]
fn crack_names_unsupported_descriptor_version() {
    // Version 0 is AKM-defined (e.g. SHA384 AKMs): the tool must say so
    // explicitly instead of a generic NO USABLE HANDSHAKE / NOT FOUND.
    let capture = versioned_capture(2, 0);
    let (success, stdout, _) = run_synthetic("v0-unsupported", capture, &[]);
    assert!(!success, "expected failure, stdout={stdout}");
    assert!(
        stdout.contains("unsupported key descriptor version 0"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        !stdout.contains("NOT FOUND"),
        "must not claim exhaustion: {stdout}"
    );
}
