//! End-to-end checkpoint lifecycle tests for the CLI flags
//! `--checkpoint` / `--resume` / `--fresh` (issue #49 slice 4, design §7,
//! §9 items 6-CLI, 7, 9).
//!
//! Drives the `streamcrack` binary as a subprocess against the committed
//! synthetic smoke handshake; no real captures or credentials are used.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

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

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("streamcrack-cp-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(streamcrack_bin())
        .args(args)
        .output()
        .expect("streamcrack binary ran")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Wordlist of `wrong` synthetic candidates followed by the fixture PSK.
fn write_wordlist(dir: &Path, wrong: usize) -> PathBuf {
    let path = dir.join("words.txt");
    let mut contents = String::new();
    for i in 0..wrong {
        contents.push_str(&format!("synthetic-wrong-{i:05}\n"));
    }
    contents.push_str("test12345\n");
    std::fs::write(&path, contents).unwrap();
    path
}

fn spawn_crack(wordlist: &Path, checkpoint: &Path, capture: &str) -> Child {
    Command::new(streamcrack_bin())
        .args([
            "--crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            "--checkpoint",
            checkpoint.to_str().unwrap(),
            capture,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("streamcrack spawned")
}

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(Instant::now() < deadline, "checkpoint never appeared");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(unix)]
fn signal(child: &Child, sig: &str) {
    let status = Command::new("kill")
        .args([sig, &child.id().to_string()])
        .status()
        .expect("kill ran");
    assert!(status.success(), "kill {sig} failed");
}

#[test]
fn found_and_not_found_delete_checkpoint() {
    let dir = temp_dir("lifecycle");
    let capture = fixture("smoke-handshake.pcap");
    let checkpoint = dir.join("job.json");
    let checkpoint_s = checkpoint.to_str().unwrap();

    // Found: checkpoint deleted, job complete.
    let wordlist = write_wordlist(&dir, 3);
    let output = run(&[
        "--crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        "--checkpoint",
        checkpoint_s,
        &capture,
    ]);
    assert!(output.status.success(), "stderr={}", stderr(&output));
    assert!(stdout(&output).contains("PASSWORD FOUND"));
    assert!(!checkpoint.exists(), "found job deletes its checkpoint");

    // NotFound: checkpoint deleted, job provably complete.
    let wordlist = dir.join("absent.txt");
    std::fs::write(&wordlist, "synthetic-one\nsynthetic-two\n").unwrap();
    let output = run(&[
        "--crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        "--checkpoint",
        checkpoint_s,
        &capture,
    ]);
    assert!(!output.status.success());
    assert!(stdout(&output).contains("NOT FOUND"));
    assert!(!checkpoint.exists(), "exhausted job deletes its checkpoint");

    // --resume with no checkpoint is a named error, never a silent start.
    let output = run(&[
        "--crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        "--checkpoint",
        checkpoint_s,
        "--resume",
        &capture,
    ]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("no checkpoint exists"),
        "stderr={}",
        stderr(&output)
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn corrupt_checkpoint_is_quarantined_on_resume() {
    let dir = temp_dir("corrupt");
    let capture = fixture("smoke-handshake.pcap");
    let checkpoint = dir.join("job.json");
    std::fs::write(&checkpoint, b"{\"version\": 2, \"schema\": ").unwrap();
    let wordlist = write_wordlist(&dir, 1);

    let output = run(&[
        "--crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        "--checkpoint",
        checkpoint.to_str().unwrap(),
        "--resume",
        &capture,
    ]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("corrupt"),
        "stderr={}",
        stderr(&output)
    );
    assert!(!checkpoint.exists(), "corrupt file moved aside");
    let quarantined: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
        .collect();
    assert_eq!(quarantined.len(), 1, "exactly one quarantine file");

    // --fresh discards even a corrupt checkpoint and runs.
    std::fs::write(&checkpoint, b"garbage").unwrap();
    let output = run(&[
        "--crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        "--checkpoint",
        checkpoint.to_str().unwrap(),
        "--fresh",
        &capture,
    ]);
    assert!(output.status.success(), "stderr={}", stderr(&output));
    assert!(!checkpoint.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn interrupt_then_resume_finds_password() {
    let dir = temp_dir("resume");
    let capture = fixture("smoke-handshake.pcap");
    let checkpoint = dir.join("job.json");
    let checkpoint_s = checkpoint.to_str().unwrap().to_string();
    let wordlist = write_wordlist(&dir, 400);
    let wordlist_s = wordlist.to_str().unwrap().to_string();
    let original_wordlist = std::fs::read(&wordlist).unwrap();

    // Interrupt mid-run: checkpoint kept, ABORTED reported.
    let child = spawn_crack(&wordlist, &checkpoint, &capture);
    wait_for_file(&checkpoint);
    signal(&child, "-INT");
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("ABORTED"),
        "stdout={}",
        stdout(&output)
    );
    assert!(checkpoint.exists(), "aborted job keeps its checkpoint");
    assert!(
        stderr(&output).contains("--resume"),
        "resume hint printed: {}",
        stderr(&output)
    );
    // The checkpoint must not contain the PSK or candidate material.
    let raw = std::fs::read(&checkpoint).unwrap();
    assert!(
        !raw.windows(9).any(|w| w == b"test12345"),
        "checkpoint leaks candidate material"
    );

    // Existing checkpoint without --resume/--fresh is an error.
    let output = run(&[
        "--crack",
        "--wordlist",
        &wordlist_s,
        "--checkpoint",
        &checkpoint_s,
        &capture,
    ]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("--resume") && stderr(&output).contains("--fresh"),
        "stderr={}",
        stderr(&output)
    );
    assert!(checkpoint.exists(), "error leaves the checkpoint untouched");

    // Identity mismatch: one changed wordlist byte refuses the resume and
    // leaves the checkpoint untouched.
    let mut changed = original_wordlist.clone();
    changed[0] = b'S';
    std::fs::write(&wordlist, &changed).unwrap();
    let output = run(&[
        "--crack",
        "--wordlist",
        &wordlist_s,
        "--checkpoint",
        &checkpoint_s,
        "--resume",
        &capture,
    ]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("incompatible"),
        "stderr={}",
        stderr(&output)
    );
    assert!(
        checkpoint.exists(),
        "mismatch leaves the checkpoint untouched"
    );

    // Restore the exact wordlist and resume to completion.
    std::fs::write(&wordlist, &original_wordlist).unwrap();
    let output = run(&[
        "--crack",
        "--wordlist",
        &wordlist_s,
        "--checkpoint",
        &checkpoint_s,
        "--resume",
        &capture,
    ]);
    assert!(output.status.success(), "stderr={}", stderr(&output));
    assert!(stdout(&output).contains("PASSWORD FOUND"));
    assert!(stdout(&output).contains("test12345"));
    assert!(!checkpoint.exists(), "completed job deletes its checkpoint");
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn sigterm_stops_gracefully_and_keeps_checkpoint() {
    let dir = temp_dir("sigterm");
    let capture = fixture("smoke-handshake.pcap");
    let checkpoint = dir.join("job.json");
    let wordlist = write_wordlist(&dir, 400);

    let child = spawn_crack(&wordlist, &checkpoint, &capture);
    wait_for_file(&checkpoint);
    signal(&child, "-TERM");
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("ABORTED"),
        "stdout={}",
        stdout(&output)
    );
    assert!(checkpoint.exists(), "SIGTERM keeps the checkpoint");
    std::fs::remove_dir_all(&dir).ok();
}
