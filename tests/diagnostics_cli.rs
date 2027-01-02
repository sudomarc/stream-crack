//! End-to-end synthetic diagnostics (issue #74 slice 2, uses 10-12):
//! the real binary inspects a synthetic capture with no key and no
//! network, prints the local ranking/anomalies, and never prints a
//! MAC address.

use std::io::Write;
use std::process::{Command, Stdio};

fn streamcrack_bin() -> String {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_STREAMCRACK") {
        return p;
    }
    format!("{}/target/debug/streamcrack", env!("CARGO_MANIFEST_DIR"))
}

fn beacon(bssid: [u8; 6], ssid: &[u8], privacy: bool, ies: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x80, 0x00];
    frame.extend_from_slice(&[0u8; 2]);
    frame.extend_from_slice(&[0xFF; 6]);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&[0u8; 2]);
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&100u16.to_le_bytes());
    let capability: u16 = if privacy { 0x0011 } else { 0x0001 };
    frame.extend_from_slice(&capability.to_le_bytes());
    frame.push(0);
    frame.push(ssid.len() as u8);
    frame.extend_from_slice(ssid);
    frame.extend_from_slice(ies);
    frame
}

fn rsn_ie(akm: u8, cipher: u8) -> Vec<u8> {
    let mut ie = vec![48, 0];
    ie.extend_from_slice(&1u16.to_le_bytes());
    ie.extend_from_slice(&[0x00, 0x0F, 0xAC, cipher]);
    ie.extend_from_slice(&1u16.to_le_bytes());
    ie.extend_from_slice(&[0x00, 0x0F, 0xAC, cipher]);
    ie.extend_from_slice(&1u16.to_le_bytes());
    ie.extend_from_slice(&[0x00, 0x0F, 0xAC, akm]);
    ie.extend_from_slice(&0u16.to_le_bytes());
    ie[1] = (ie.len() - 2) as u8;
    ie
}

fn pcap(frames: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&105u32.to_le_bytes()); // raw 802.11
    for (ts_sec, frame) in frames {
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}

#[test]
fn inspect_prints_local_ranking_without_mac_or_key() {
    let dir = std::env::temp_dir().join(format!(
        "streamcrack-diagnostics-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let capture = dir.join("synthetic.pcap");
    let mut wps_ies = rsn_ie(2, 4);
    wps_ies.extend_from_slice(&[221, 4, 0x00, 0x50, 0xF2, 0x04]);
    let frames = vec![
        (
            1_700_000_000,
            beacon(
                [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01],
                b"CafeOuvert",
                false,
                &[],
            ),
        ),
        (
            1_700_000_001,
            beacon(
                [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02],
                b"Maison",
                true,
                &wps_ies,
            ),
        ),
        (
            1_700_000_002,
            beacon(
                [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x03],
                b"Fort",
                true,
                &rsn_ie(8, 4),
            ),
        ),
    ];
    std::fs::File::create(&capture)
        .unwrap()
        .write_all(&pcap(&frames))
        .unwrap();

    let output = Command::new(streamcrack_bin())
        .arg(&capture)
        .env("HOME", &dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .stdin(Stdio::null())
        .output()
        .expect("run streamcrack");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "stdout: {stdout}");
    assert!(stdout.contains("Réseaux observés"), "{stdout}");
    // Weakest first.
    let open_at = stdout.find("CafeOuvert").unwrap();
    let maison_at = stdout.find("Maison").unwrap();
    let fort_at = stdout.find("Fort").unwrap();
    assert!(open_at < maison_at && maison_at < fort_at, "{stdout}");
    assert!(stdout.contains("WPS annoncé"), "{stdout}");
    assert!(stdout.contains("Points d'attention"), "{stdout}");
    assert!(!stdout.contains("AA:BB"), "MAC leaked: {stdout}");
    assert!(!stdout.contains("02:AA"), "MAC leaked: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}
