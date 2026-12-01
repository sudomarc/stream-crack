use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use streamcrack::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
use streamcrack::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce};
use streamcrack::engine::{CrackConfig, CrackEngine, CrackOutcome, WordlistSource};

const CANDIDATES: usize = 128;
const ROUNDS: usize = 5;

fn synthetic_handshake() -> Handshake {
    let ssid = b"SC-Benchmark".to_vec();
    let password = b"benchmark-correct-passphrase";
    let ap_mac = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x10, 0x01]);
    let sta_mac = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x10, 0x02]);
    let a_nonce = Nonce::from_bytes([0x11; 32]);
    let s_nonce = Nonce::from_bytes([0x22; 32]);

    let pmk = pmk_from_psk(password, &ssid);
    let ptk = compute_ptk(&pmk, &ap_mac, &sta_mac, &a_nonce, &s_nonce);
    let kck = kck_for_ptk(&ptk);

    let mut raw = vec![0x5a; 99];
    raw[81..97].fill(0);
    let key_mic = compute_mic(&kck, &raw, raw.len());

    Handshake {
        ssid,
        ap_mac,
        sta_mac,
        a_nonce,
        s_nonce,
        m2: EapolFrame {
            descriptor_type: 2,
            key_info: 0x010a,
            key_length: 16,
            replay_counter: [0; 8],
            key_nonce: s_nonce,
            key_mic,
            mic_offset_within_raw: 81,
            raw,
        },
    }
}

fn main() {
    let path =
        std::env::temp_dir().join(format!("streamcrack-benchmark-{}.txt", std::process::id()));
    let candidates = (0..CANDIDATES)
        .map(|index| format!("benchmark-wrong-{index:04}\n"))
        .collect::<String>();
    fs::write(&path, candidates).expect("write synthetic benchmark wordlist");

    let handshake = synthetic_handshake();
    let engine = CrackEngine::new(CrackConfig {
        max_candidates: CANDIDATES as u64,
        progress_every: CANDIDATES as u64,
        worker_count: 0,
    });
    let mut timings = Vec::with_capacity(ROUNDS);

    for _ in 0..ROUNDS {
        let mut source =
            WordlistSource::open(PathBuf::from(&path)).expect("open synthetic benchmark wordlist");
        let started = Instant::now();
        let outcome = engine
            .run(&handshake, &mut source, |_| true)
            .expect("run synthetic benchmark");
        let elapsed = started.elapsed();

        assert!(matches!(
            outcome,
            CrackOutcome::NotFound { tested } if tested == CANDIDATES as u64
        ));
        timings.push(elapsed);
    }

    timings.sort_unstable();
    let median = timings[ROUNDS / 2];
    let min = timings[0];
    let max = timings[ROUNDS - 1];
    let candidates_per_second = CANDIDATES as f64 / median.as_secs_f64().max(f64::EPSILON);
    let workers = std::thread::available_parallelism()
        .map_or(1, |count| count.get().min(32).min(CANDIDATES));
    println!(
        "wpa2_verify candidates_per_run={CANDIDATES} rounds={ROUNDS} workers={workers} median_ms={:.3} median_candidates_per_second={candidates_per_second:.1} min_ms={:.3} max_ms={:.3}",
        median.as_secs_f64() * 1000.0,
        min.as_secs_f64() * 1000.0,
        max.as_secs_f64() * 1000.0
    );

    let _ = fs::remove_file(path);
}
