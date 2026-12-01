//! Versioned checkpoint mechanism for pipeline resume.
//!
//! Checkpoints capture pipeline state without recording any secrets:
//! no passwords, keys, nonces, MICs, or packet payloads.
//! Only opaque positions, counters, and configuration hashes are stored.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::capture::ExtractorConfig;
use crate::error::{Error, Result};

/// Current checkpoint schema version.
const CHECKPOINT_VERSION: u32 = 1;

/// Checkpoint schema identifier.
const CHECKPOINT_SCHEMA: &str = "streamcrack-checkpoint-v1";

/// Opaque extractor state for checkpointing (serializable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractorCheckpointState {
    /// Number of tracked MAC pairs.
    pub pair_count: usize,
    /// Total handshakes emitted so far.
    pub emitted_count: usize,
    /// Last record index processed.
    pub last_record_index: u64,
}

/// Checkpoint data structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Schema version.
    pub version: u32,
    /// Schema identifier.
    pub schema: String,
    /// Capture file path (relative).
    pub capture_path: PathBuf,
    /// Capture file modification time at checkpoint creation.
    pub capture_mtime: u64,
    /// Capture file size at checkpoint creation.
    pub capture_size: u64,
    /// SHA-256 hash of the pipeline configuration (for compatibility validation).
    pub config_hash: String,
    /// Pipeline execution state.
    pub state: CheckpointState,
}

/// Pipeline execution state at checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointState {
    /// Index of the handshake currently being tested.
    pub handshake_index: usize,
    /// Total candidates tested so far.
    pub candidates_tested: u64,
    /// Source position (e.g., wordlist line number, mask counter state).
    pub source_position: SourcePosition,
    /// Extractor opaque state.
    pub extractor_state: ExtractorCheckpointState,
}

/// Source position for resume capability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SourcePosition {
    /// Wordlist: byte offset in file.
    Wordlist { offset: u64 },
    /// Mask: odometer counter state.
    Mask { counters: Vec<u64>, emitted: u64 },
    /// Stdin: not resumable.
    Stdin,
}

/// Checkpoint manager for atomic write/read operations.
pub struct CheckpointManager {
    checkpoint_dir: PathBuf,
}

impl CheckpointManager {
    /// Create a new checkpoint manager using the given directory.
    pub fn new(checkpoint_dir: PathBuf) -> Result<Self> {
        fs::create_dir_all(&checkpoint_dir).map_err(Error::Io)?;
        Ok(Self { checkpoint_dir })
    }

    /// Generate a checkpoint filename for the given capture path.
    pub fn checkpoint_path(&self, capture_path: &Path) -> PathBuf {
        let stem = capture_path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "capture".to_string());
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(capture_path.as_os_str().to_string_lossy().as_bytes());
        let path_hash = hex::encode(hasher.finalize());
        self.checkpoint_dir
            .join(format!("{}-{}.checkpoint.json", stem, &path_hash[..16]))
    }

    /// Write a checkpoint atomically (write to temp, fsync, rename).
    pub fn write(&self, checkpoint: &Checkpoint) -> Result<()> {
        let path = self.checkpoint_path(&checkpoint.capture_path);
        let tmp_path = path.with_extension("checkpoint.json.tmp");

        // Serialize to JSON
        let json = serde_json::to_vec_pretty(checkpoint)?;

        // Write to temporary file
        let mut file = File::create(&tmp_path)?;
        file.write_all(&json)?;
        file.flush()?;
        // fsync for durability
        file.sync_all()?;
        drop(file);

        // Atomic rename
        fs::rename(&tmp_path, &path)?;

        Ok(())
    }

    /// Read and validate a checkpoint.
    ///
    /// Returns `None` if checkpoint doesn't exist or is invalid/obsolete.
    /// Validation checks:
    /// - Schema version matches
    /// - Capture file still exists with same size and mtime
    /// - Config hash matches (optional but recommended)
    pub fn read(&self, capture_path: &Path, config_hash: &str) -> Result<Option<Checkpoint>> {
        let path = self.checkpoint_path(capture_path);

        if !path.exists() {
            return Ok(None);
        }

        const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;
        let metadata = fs::metadata(&path)?;
        if metadata.len() > MAX_CHECKPOINT_BYTES {
            return Ok(None);
        }

        let mut file = File::open(&path)?;
        let mut json = String::with_capacity(metadata.len() as usize);
        file.read_to_string(&mut json)?;

        let checkpoint: Checkpoint = serde_json::from_str(&json)?;
        if checkpoint.capture_path != capture_path {
            return Ok(None);
        }

        // Validate version
        if checkpoint.version != CHECKPOINT_VERSION {
            return Ok(None);
        }
        if checkpoint.schema != CHECKPOINT_SCHEMA {
            return Ok(None);
        }

        // Validate capture file still matches
        let meta = fs::metadata(capture_path).map_err(Error::Io)?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if meta.len() != checkpoint.capture_size || mtime != checkpoint.capture_mtime {
            // Capture file changed - checkpoint invalid
            return Ok(None);
        }

        // Validate config hash (allows config changes that don't affect algorithm)
        if checkpoint.config_hash != config_hash {
            return Ok(None);
        }

        Ok(Some(checkpoint))
    }

    /// Delete a checkpoint file.
    pub fn delete(&self, capture_path: &Path) -> Result<()> {
        let path = self.checkpoint_path(capture_path);
        if path.exists() {
            fs::remove_file(path).map_err(Error::Io)?;
        }
        Ok(())
    }
}

/// Compute a SHA-256 hash of the pipeline configuration relevant to checkpointing.
pub fn compute_config_hash(
    max_candidates: u64,
    batch_size: usize,
    extractor_config: &ExtractorConfig,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(max_candidates.to_le_bytes());
    hasher.update((batch_size as u64).to_le_bytes());
    hasher.update(extractor_config.max_concurrent_pairs.to_le_bytes());
    hasher.update(extractor_config.max_candidates_per_pair.to_le_bytes());
    // Also include version to detect schema changes
    hasher.update(CHECKPOINT_VERSION.to_le_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn checkpoint_roundtrip() {
        let dir = std::env::temp_dir().join(format!("cp-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let capture_path = dir.join("test.pcap");
        fs::write(&capture_path, b"dummy capture").unwrap();

        let manager = CheckpointManager::new(dir.clone()).unwrap();

        // Get actual file metadata for the checkpoint
        let meta = fs::metadata(&capture_path).unwrap();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let config_hash = "test-config-hash";
        let checkpoint = Checkpoint {
            version: CHECKPOINT_VERSION,
            schema: CHECKPOINT_SCHEMA.to_string(),
            capture_path: capture_path.clone(),
            capture_mtime: mtime,
            capture_size: meta.len(),
            config_hash: config_hash.to_string(),
            state: CheckpointState {
                handshake_index: 0,
                candidates_tested: 12345,
                source_position: SourcePosition::Wordlist { offset: 67890 },
                extractor_state: ExtractorCheckpointState {
                    pair_count: 2,
                    emitted_count: 1,
                    last_record_index: 100,
                },
            },
        };

        manager.write(&checkpoint).unwrap();

        let read = manager.read(&capture_path, config_hash).unwrap().unwrap();
        assert_eq!(read.version, CHECKPOINT_VERSION);
        assert_eq!(read.state.candidates_tested, 12345);
    }

    #[test]
    fn checkpoint_invalid_after_capture_change() {
        let dir = std::env::temp_dir().join(format!("cp-test2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let capture_path = dir.join("test.pcap");
        fs::write(&capture_path, b"original").unwrap();

        let manager = CheckpointManager::new(dir.clone()).unwrap();

        let meta = fs::metadata(&capture_path).unwrap();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let config_hash = "test-config-hash";
        let checkpoint = Checkpoint {
            version: CHECKPOINT_VERSION,
            schema: CHECKPOINT_SCHEMA.to_string(),
            capture_path: capture_path.clone(),
            capture_mtime: mtime,
            capture_size: meta.len(),
            config_hash: config_hash.to_string(),
            state: CheckpointState {
                handshake_index: 0,
                candidates_tested: 100,
                source_position: SourcePosition::Wordlist { offset: 0 },
                extractor_state: ExtractorCheckpointState {
                    pair_count: 1,
                    emitted_count: 0,
                    last_record_index: 10,
                },
            },
        };
        manager.write(&checkpoint).unwrap();

        // Wait a bit and modify the capture file (ensure mtime changes)
        thread::sleep(Duration::from_millis(1000));
        fs::write(&capture_path, b"modified").unwrap();

        // Re-read metadata to confirm mtime changed
        let new_meta = fs::metadata(&capture_path).unwrap();
        let new_mtime = new_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        assert_ne!(new_mtime, mtime, "file mtime should have changed");

        // Reading should fail validation
        let read = manager.read(&capture_path, config_hash).unwrap();
        assert!(
            read.is_none(),
            "checkpoint should be invalid after capture change"
        );
    }

    #[test]
    fn checkpoint_invalid_after_config_change() {
        let dir = std::env::temp_dir().join(format!("cp-test3-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let capture_path = dir.join("test.pcap");
        fs::write(&capture_path, b"dummy capture").unwrap();

        let manager = CheckpointManager::new(dir.clone()).unwrap();

        let meta = fs::metadata(&capture_path).unwrap();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let checkpoint = Checkpoint {
            version: CHECKPOINT_VERSION,
            schema: CHECKPOINT_SCHEMA.to_string(),
            capture_path: capture_path.clone(),
            capture_mtime: mtime,
            capture_size: meta.len(),
            config_hash: "config-hash-1".to_string(),
            state: CheckpointState {
                handshake_index: 0,
                candidates_tested: 100,
                source_position: SourcePosition::Wordlist { offset: 0 },
                extractor_state: ExtractorCheckpointState {
                    pair_count: 1,
                    emitted_count: 0,
                    last_record_index: 10,
                },
            },
        };
        manager.write(&checkpoint).unwrap();

        // Try to read with different config hash
        let read = manager.read(&capture_path, "config-hash-2").unwrap();
        assert!(read.is_none());
    }

    #[test]
    fn checkpoint_delete() {
        let dir = std::env::temp_dir().join(format!("cp-test4-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let capture_path = dir.join("test.pcap");
        fs::write(&capture_path, b"dummy").unwrap();

        let manager = CheckpointManager::new(dir.clone()).unwrap();

        let meta = fs::metadata(&capture_path).unwrap();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let checkpoint = Checkpoint {
            version: CHECKPOINT_VERSION,
            schema: CHECKPOINT_SCHEMA.to_string(),
            capture_path: capture_path.clone(),
            capture_mtime: mtime,
            capture_size: meta.len(),
            config_hash: "hash".to_string(),
            state: CheckpointState {
                handshake_index: 0,
                candidates_tested: 0,
                source_position: SourcePosition::Wordlist { offset: 0 },
                extractor_state: ExtractorCheckpointState {
                    pair_count: 0,
                    emitted_count: 0,
                    last_record_index: 0,
                },
            },
        };
        manager.write(&checkpoint).unwrap();
        assert!(manager.checkpoint_path(&capture_path).exists());

        manager.delete(&capture_path).unwrap();
        assert!(!manager.checkpoint_path(&capture_path).exists());
    }

    #[test]
    fn config_hash_stable() {
        let config = ExtractorConfig::default();
        let hash1 = compute_config_hash(1_000_000, 256, &config);
        let hash2 = compute_config_hash(1_000_000, 256, &config);
        assert_eq!(hash1, hash2);

        // Changing params changes hash
        let hash3 = compute_config_hash(2_000_000, 256, &config);
        assert_ne!(hash1, hash3);
    }
}
