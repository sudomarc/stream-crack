use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use streamcrack::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
use streamcrack::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce};
use streamcrack::engine::{CrackConfig, CrackEngine, CrackOutcome, WordlistSource};

const CANDIDATES: usize = 256;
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

fn run_once(engine: &CrackEngine, handshake: &Handshake, path: &Path) -> Duration {
    let mut source =
        WordlistSource::open(path.to_path_buf()).expect("open synthetic benchmark wordlist");
    let started = Instant::now();
    let outcome = engine
        .run(handshake, &mut source, |_| true)
        .expect("run synthetic benchmark");
    let elapsed = started.elapsed();

    match outcome {
        CrackOutcome::NotFound { tested } if tested == CANDIDATES as u64 => {}
        other => panic!("unexpected benchmark outcome: {other:?}"),
    }
    elapsed
}

fn median(timings: &mut [Duration]) -> Duration {
    timings.sort_unstable();
    timings[timings.len() / 2]
}

fn main() {
    let path =
        std::env::temp_dir().join(format!("streamcrack-benchmark-{}.txt", std::process::id()));
    let mut candidates = String::with_capacity(CANDIDATES * 24);
    for index in 0..CANDIDATES {
        candidates.push_str(&format!("benchmark-wrong-{index:04}"));
        candidates.push('\n');
    }
    fs::write(&path, candidates).expect("write synthetic benchmark wordlist");
    let written = fs::read_to_string(&path).expect("read synthetic benchmark wordlist");
    assert_eq!(
        written.lines().count(),
        CANDIDATES,
        "benchmark must contain one candidate per line"
    );

    let handshake = synthetic_handshake();
    let sequential = CrackEngine::new(CrackConfig {
        max_candidates: CANDIDATES as u64,
        progress_every: CANDIDATES as u64,
        worker_count: 1,
    });
    let automatic = CrackEngine::new(CrackConfig {
        max_candidates: CANDIDATES as u64,
        progress_every: CANDIDATES as u64,
        worker_count: 0,
    });
    let workers =
        std::thread::available_parallelism().map_or(1, |count| count.get().min(32).min(CANDIDATES));

    // Warm both paths, then alternate their order to reduce frequency and
    // scheduler bias between the sequential and automatic-worker measurements.
    let _ = run_once(&sequential, &handshake, &path);
    let _ = run_once(&automatic, &handshake, &path);
    let mut sequential_timings = Vec::with_capacity(ROUNDS);
    let mut automatic_timings = Vec::with_capacity(ROUNDS);

    for round in 0..ROUNDS {
        if round.is_multiple_of(2) {
            sequential_timings.push(run_once(&sequential, &handshake, &path));
            automatic_timings.push(run_once(&automatic, &handshake, &path));
        } else {
            automatic_timings.push(run_once(&automatic, &handshake, &path));
            sequential_timings.push(run_once(&sequential, &handshake, &path));
        }
    }

    let sequential_median = median(&mut sequential_timings);
    let automatic_median = median(&mut automatic_timings);
    let sequential_rate = CANDIDATES as f64 / sequential_median.as_secs_f64().max(f64::EPSILON);
    let automatic_rate = CANDIDATES as f64 / automatic_median.as_secs_f64().max(f64::EPSILON);
    let speedup = automatic_rate / sequential_rate;

    println!(
        "wpa2_verify candidates_per_run={CANDIDATES} rounds={ROUNDS} workers_auto={workers} sequential_median_ms={:.3} sequential_candidates_per_second={sequential_rate:.1} automatic_median_ms={:.3} automatic_candidates_per_second={automatic_rate:.1} speedup={speedup:.2}x",
        sequential_median.as_secs_f64() * 1000.0,
        automatic_median.as_secs_f64() * 1000.0
    );

    let _ = fs::remove_file(path);
}
