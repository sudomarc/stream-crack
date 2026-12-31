//! Checkpoint schema v2 for resumable jobs (design #49, §4–§5).
//!
//! A checkpoint contains non-secret state only: counters, byte offsets,
//! sizes, and one-way SHA-256 hashes. It never contains candidate strings,
//! a recovered password, keys, nonces, MICs, SSIDs, MAC addresses, packet
//! payloads, or filesystem paths.
//!
//! This module is the format and file layer only. The engine emits
//! snapshots (slice 3) and the CLI/app layer owns the file lifecycle
//! (slice 4: `--checkpoint`/`--resume`/`--fresh`).
//!
//! Schema v1 was never wired to a user-visible run, so v2 replaces it
//! outright (decision D5): a v1 file reads as
//! [`CheckpointRead::Incompatible`], never migrated, never silently ignored.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::CandidatePosition;
use crate::error::{Error, Result};

/// Current checkpoint schema version.
pub const CHECKPOINT_VERSION: u32 = 2;

/// Checkpoint schema identifier.
pub const CHECKPOINT_SCHEMA: &str = "streamcrack-checkpoint-v2";

/// Hard cap on checkpoint file size when reading (design §4).
pub const MAX_CHECKPOINT_BYTES: u64 = 64 * 1024;

/// Capture identity: size as a cheap pre-check, content hash as identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureIdentity {
    /// Capture file size in bytes.
    pub size_bytes: u64,
    /// Hex SHA-256 of the capture file bytes.
    pub sha256: String,
}

/// Candidate source kind. Stdin is deliberately absent: it is not resumable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    /// Dictionary file; position is a byte offset.
    Wordlist,
    /// Mask; position is an ordinal.
    Mask,
    /// Charset + length range; position is an ordinal.
    Charset,
}

/// Candidate source identity. The definition itself is never stored: a mask
/// can literally contain password fragments, so only its hash is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceIdentity {
    /// Source kind.
    pub kind: SourceKind,
    /// Hex SHA-256 of the wordlist file bytes (decision D2: full hash), or
    /// of the canonical mask/charset spec string.
    pub definition_sha256: String,
    /// Wordlist file size in bytes; 0 for mask/charset.
    pub size_bytes: u64,
}

/// Handshake set identity and progress within it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeProgress {
    /// Total handshakes retained by extraction.
    pub total: u64,
    /// Hex SHA-256 over the ordered per-handshake descriptor version + MIC
    /// bytes (see [`handshake_fingerprint`]). MICs are hashed, not stored.
    pub fingerprint_sha256: String,
    /// Handshakes fully exhausted.
    pub completed: u64,
    /// Handshake to resume at. Invariant: `completed == current_index`.
    pub current_index: u64,
}

/// Serialized source position: the next *unfetched* candidate.
///
/// Mask/charset positions are ordinals, never odometer counters — counters
/// literally encode the current candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckpointPosition {
    /// Wordlist: byte offset of the next unread line.
    WordlistOffset {
        /// Byte offset into the wordlist file.
        offset: u64,
    },
    /// Mask: candidates emitted so far.
    MaskOrdinal {
        /// Ordinal of the next candidate.
        ordinal: u64,
    },
    /// Charset: candidates emitted so far.
    CharsetOrdinal {
        /// Ordinal of the next candidate.
        ordinal: u64,
    },
}

impl CheckpointPosition {
    /// Build from a source kind and a live [`CandidatePosition`], rejecting
    /// a position whose shape does not match the kind.
    pub fn from_candidate(kind: SourceKind, position: CandidatePosition) -> Result<Self> {
        match (kind, position) {
            (SourceKind::Wordlist, CandidatePosition::WordlistOffset(offset)) => {
                Ok(Self::WordlistOffset { offset })
            }
            (SourceKind::Mask, CandidatePosition::Ordinal(ordinal)) => {
                Ok(Self::MaskOrdinal { ordinal })
            }
            (SourceKind::Charset, CandidatePosition::Ordinal(ordinal)) => {
                Ok(Self::CharsetOrdinal { ordinal })
            }
            _ => Err(Error::Configuration {
                message: "candidate position kind does not match source kind".to_string(),
            }),
        }
    }

    /// The live position to seek a fresh identical source to.
    pub fn to_candidate(self) -> CandidatePosition {
        match self {
            Self::WordlistOffset { offset } => CandidatePosition::WordlistOffset(offset),
            Self::MaskOrdinal { ordinal } | Self::CharsetOrdinal { ordinal } => {
                CandidatePosition::Ordinal(ordinal)
            }
        }
    }

    fn matches_kind(self, kind: SourceKind) -> bool {
        matches!(
            (kind, self),
            (SourceKind::Wordlist, Self::WordlistOffset { .. })
                | (SourceKind::Mask, Self::MaskOrdinal { .. })
                | (SourceKind::Charset, Self::CharsetOrdinal { .. })
        )
    }
}

/// Exact completed-verification counts at the checkpoint boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointProgress {
    /// Candidates tested across the whole job, all resumes included. This
    /// is what the candidate cap is charged against (design §8).
    pub candidates_tested_total: u64,
    /// Candidates tested against the current handshake.
    pub candidates_tested_current_handshake: u64,
    /// Next unfetched source position.
    pub source_position: CheckpointPosition,
}

/// Limits in force when the checkpoint was written. Informational only:
/// enforcement values are re-derived on resume, never trusted from file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsAtWrite {
    /// Candidate cap at write time.
    pub max_candidates: u64,
    /// Memory budget at write time, in bytes.
    pub max_memory_bytes: u64,
}

/// A schema-v2 checkpoint (design §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Schema version; always [`CHECKPOINT_VERSION`] when written here.
    pub version: u32,
    /// Schema identifier; always [`CHECKPOINT_SCHEMA`] when written here.
    pub schema: String,
    /// Creation time, Unix milliseconds.
    pub created_unix_ms: u64,
    /// Last write time, Unix milliseconds.
    pub updated_unix_ms: u64,
    /// Capture identity.
    pub capture: CaptureIdentity,
    /// Candidate source identity.
    pub source: SourceIdentity,
    /// Hex SHA-256 of the `--ssid` override, or `None` when none was used.
    pub ssid_override_sha256: Option<String>,
    /// Handshake set identity and progress.
    pub handshakes: HandshakeProgress,
    /// Candidate counters and source position.
    pub progress: CheckpointProgress,
    /// Informational limits at write time.
    pub limits_at_write: LimitsAtWrite,
    /// Hex SHA-256 of the canonical JSON of every field above (this field
    /// serialized as an empty string). Detects bit rot and torn writes as
    /// corruption, distinct from incompatibility.
    pub payload_sha256: String,
}

/// The job identity a checkpoint must match to be resumable (design §3, §5),
/// plus the source-space bound used for invariant validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobIdentity {
    /// Expected capture identity.
    pub capture: CaptureIdentity,
    /// Expected source identity.
    pub source: SourceIdentity,
    /// Expected `--ssid` override hash (`None` = no override).
    pub ssid_override_sha256: Option<String>,
    /// Expected retained handshake count, when known. The CLI reads a
    /// checkpoint before extraction, so it passes `None` here and the
    /// engine validates the stored total/fingerprint against the freshly
    /// extracted set before any candidate is tested.
    pub handshakes_total: Option<u64>,
    /// Expected handshake-set fingerprint, when known (see above).
    pub handshakes_fingerprint_sha256: Option<String>,
    /// Exact mask/charset space size when known, bounding the ordinal.
    pub source_exact_total: Option<u64>,
}

/// Typed outcome of reading a checkpoint (design §5). Never a bare `None`,
/// never a raw serde error, never a silent restart.
#[derive(Debug)]
pub enum CheckpointRead {
    /// No file at the checkpoint path.
    Absent,
    /// Integrity, invariants, and identity all match: resumable.
    Valid(Box<Checkpoint>),
    /// The file is damaged (bad JSON, unknown fields, oversized, payload
    /// hash mismatch, invariant violation). It has been renamed aside to
    /// `quarantine_path` when that rename succeeded.
    Corrupt {
        /// Why the file is corrupt.
        reason: String,
        /// Where the damaged file was moved, if the rename succeeded.
        quarantine_path: Option<PathBuf>,
    },
    /// A well-formed checkpoint for a different job or schema version. The
    /// file is left untouched so the original inputs can be re-run.
    Incompatible {
        /// Which identity part or version differs.
        reason: String,
    },
    /// The file could not be read at all. Left untouched.
    Io(io::Error),
}

/// Hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Stream a file once, returning its size and hex SHA-256. Used for capture
/// and wordlist identity (decision D2: hash the whole wordlist).
pub fn hash_file(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| Error::LimitExceeded {
                message: "file size overflow while hashing".to_string(),
            })?;
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

/// Hash of an SSID override for storage; the SSID itself is never stored.
pub fn ssid_override_hash(ssid: Option<&[u8]>) -> Option<String> {
    ssid.map(sha256_hex)
}

/// Fingerprint of an ordered handshake set: SHA-256 over each handshake's
/// descriptor version byte followed by its MIC bytes, length-prefixed so
/// boundaries are unambiguous. The MICs are hashed, never stored.
pub fn handshake_fingerprint<'a>(handshakes: impl IntoIterator<Item = (u8, &'a [u8])>) -> String {
    let mut hasher = Sha256::new();
    for (descriptor_version, mic) in handshakes {
        hasher.update([descriptor_version]);
        hasher.update((mic.len() as u64).to_le_bytes());
        hasher.update(mic);
    }
    hex::encode(hasher.finalize())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Checkpoint {
    /// Canonical payload bytes: this checkpoint serialized with
    /// `payload_sha256` emptied. Field order is the struct order, so the
    /// encoding is deterministic.
    fn canonical_payload(&self) -> Result<Vec<u8>> {
        let mut canonical = self.clone();
        canonical.payload_sha256 = String::new();
        Ok(serde_json::to_vec(&canonical)?)
    }

    /// Recompute and store `payload_sha256`.
    fn seal(&mut self) -> Result<()> {
        self.payload_sha256 = sha256_hex(&self.canonical_payload()?);
        Ok(())
    }

    /// Field invariants that must hold regardless of job identity
    /// (design §5). Returns the corruption reason on violation.
    fn validate_invariants(
        &self,
        source_exact_total: Option<u64>,
    ) -> std::result::Result<(), String> {
        if self.schema != CHECKPOINT_SCHEMA {
            return Err(format!("unknown checkpoint schema {:?}", self.schema));
        }
        if self.created_unix_ms > self.updated_unix_ms {
            return Err("created_unix_ms is after updated_unix_ms".to_string());
        }
        for (name, hash) in [
            ("capture.sha256", &self.capture.sha256),
            ("source.definition_sha256", &self.source.definition_sha256),
            (
                "handshakes.fingerprint_sha256",
                &self.handshakes.fingerprint_sha256,
            ),
        ] {
            if !is_sha256_hex(hash) {
                return Err(format!("{name} is not a SHA-256 hex digest"));
            }
        }
        if let Some(hash) = &self.ssid_override_sha256
            && !is_sha256_hex(hash)
        {
            return Err("ssid_override_sha256 is not a SHA-256 hex digest".to_string());
        }
        if self.handshakes.total == 0 {
            return Err("handshakes.total is zero".to_string());
        }
        if self.handshakes.completed != self.handshakes.current_index {
            return Err(format!(
                "handshakes.completed ({}) != current_index ({})",
                self.handshakes.completed, self.handshakes.current_index
            ));
        }
        if self.handshakes.current_index >= self.handshakes.total {
            return Err(format!(
                "handshakes.current_index ({}) >= total ({})",
                self.handshakes.current_index, self.handshakes.total
            ));
        }
        if self.limits_at_write.max_candidates == 0 {
            return Err("limits_at_write.max_candidates is zero".to_string());
        }
        if self.progress.candidates_tested_total > self.limits_at_write.max_candidates {
            return Err(format!(
                "candidates_tested_total ({}) exceeds the cap at write time ({})",
                self.progress.candidates_tested_total, self.limits_at_write.max_candidates
            ));
        }
        if self.progress.candidates_tested_current_handshake > self.progress.candidates_tested_total
        {
            return Err(
                "candidates_tested_current_handshake exceeds candidates_tested_total".to_string(),
            );
        }
        if !self.progress.source_position.matches_kind(self.source.kind) {
            return Err("source_position kind does not match source kind".to_string());
        }
        match self.progress.source_position {
            CheckpointPosition::WordlistOffset { offset } => {
                if offset > self.source.size_bytes {
                    return Err(format!(
                        "wordlist offset ({offset}) exceeds wordlist size ({})",
                        self.source.size_bytes
                    ));
                }
            }
            CheckpointPosition::MaskOrdinal { ordinal }
            | CheckpointPosition::CharsetOrdinal { ordinal } => {
                if let Some(total) = source_exact_total
                    && ordinal > total
                {
                    return Err(format!(
                        "source ordinal ({ordinal}) exceeds source space ({total})"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Identity comparison against the expected job; the reason names the
    /// first differing part (design §5).
    fn validate_identity(&self, expected: &JobIdentity) -> std::result::Result<(), String> {
        if self.capture.size_bytes != expected.capture.size_bytes {
            return Err(format!(
                "capture size differs (checkpoint {}, current {})",
                self.capture.size_bytes, expected.capture.size_bytes
            ));
        }
        if self.capture.sha256 != expected.capture.sha256 {
            return Err("capture content differs (SHA-256 mismatch)".to_string());
        }
        if self.source.kind != expected.source.kind {
            return Err("candidate source kind differs".to_string());
        }
        if self.source.definition_sha256 != expected.source.definition_sha256 {
            return Err("candidate source definition differs (SHA-256 mismatch)".to_string());
        }
        if self.source.size_bytes != expected.source.size_bytes {
            return Err(format!(
                "candidate source size differs (checkpoint {}, current {})",
                self.source.size_bytes, expected.source.size_bytes
            ));
        }
        if self.ssid_override_sha256 != expected.ssid_override_sha256 {
            return Err(
                match (&self.ssid_override_sha256, &expected.ssid_override_sha256) {
                    (Some(_), None) => {
                        "checkpoint was written with an --ssid override, none given now".to_string()
                    }
                    (None, Some(_)) => {
                        "checkpoint was written without an --ssid override, one given now"
                            .to_string()
                    }
                    _ => "--ssid override differs from the checkpoint".to_string(),
                },
            );
        }
        if let Some(total) = expected.handshakes_total
            && self.handshakes.total != total
        {
            return Err(format!(
                "handshake count differs (checkpoint {}, current {total})",
                self.handshakes.total
            ));
        }
        if let Some(fingerprint) = &expected.handshakes_fingerprint_sha256
            && &self.handshakes.fingerprint_sha256 != fingerprint
        {
            return Err("handshake set differs (fingerprint mismatch)".to_string());
        }
        Ok(())
    }
}

/// A checkpoint at an explicit path (decision D1: no default location;
/// the user always names the file).
#[derive(Debug, Clone)]
pub struct CheckpointFile {
    path: PathBuf,
}

/// Advisory lock on a checkpoint path; removed on drop. A second job on the
/// same checkpoint fails fast instead of interleaving writes (design §5).
#[derive(Debug)]
pub struct CheckpointLock {
    lock_path: PathBuf,
}

impl Drop for CheckpointLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

impl CheckpointFile {
    /// Checkpoint at `path`. The parent directory must already exist.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// The checkpoint path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        sibling_with_suffix(&self.path, ".lock")
    }

    /// Take the advisory lock for this checkpoint. Fails with a named error
    /// if another job already holds it. A stale lock left by a crash is the
    /// user's to remove; it is never broken silently.
    pub fn acquire_lock(&self) -> Result<CheckpointLock> {
        let lock_path = self.lock_path();
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&lock_path) {
            Ok(mut file) => {
                // Best-effort owner note for the user inspecting a stale lock.
                let _ = writeln!(file, "pid {}", std::process::id());
                Ok(CheckpointLock { lock_path })
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Err(Error::Configuration {
                message: format!(
                    "checkpoint {} is locked by another job (lock file {}); \
                         if no job is running, remove the lock file",
                    self.path.display(),
                    lock_path.display()
                ),
            }),
            Err(err) => Err(Error::Io(err)),
        }
    }

    /// Write a checkpoint atomically: pid-suffixed temp file in the same
    /// directory (mode `0600` on Unix), fsync, rename, fsync directory.
    /// The payload hash and `updated_unix_ms` are refreshed here; field
    /// invariants are validated before anything touches disk.
    pub fn write(&self, checkpoint: &mut Checkpoint) -> Result<()> {
        checkpoint.version = CHECKPOINT_VERSION;
        checkpoint.schema = CHECKPOINT_SCHEMA.to_string();
        checkpoint.updated_unix_ms = now_unix_ms();
        if checkpoint.created_unix_ms == 0 {
            checkpoint.created_unix_ms = checkpoint.updated_unix_ms;
        }
        checkpoint
            .validate_invariants(None)
            .map_err(|reason| Error::Configuration {
                message: format!("refusing to write invalid checkpoint: {reason}"),
            })?;
        checkpoint.seal()?;
        let json = serde_json::to_vec_pretty(checkpoint)?;

        let tmp_path = sibling_with_suffix(&self.path, &format!(".tmp.{}", std::process::id()));
        let write_result = (|| -> Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp_path)?;
            file.write_all(&json)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            sync_parent_dir(&self.path)
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Read and validate the checkpoint against the expected job identity.
    ///
    /// Validation order (design §5): size cap → JSON parse → schema
    /// version → strict shape (`deny_unknown_fields`) → payload hash →
    /// field invariants → identity fingerprints. Corrupt files are
    /// quarantined aside; incompatible and unreadable files are untouched.
    pub fn read(&self, expected: &JobIdentity) -> CheckpointRead {
        let metadata = match fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return CheckpointRead::Absent,
            Err(err) => return CheckpointRead::Io(err),
        };
        if metadata.len() > MAX_CHECKPOINT_BYTES {
            return self.corrupt(format!(
                "checkpoint is {} bytes, over the {MAX_CHECKPOINT_BYTES}-byte cap",
                metadata.len()
            ));
        }
        let bytes = match read_capped(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return CheckpointRead::Absent,
            Err(err) => return CheckpointRead::Io(err),
        };
        if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
            return self.corrupt(format!(
                "checkpoint grew past the {MAX_CHECKPOINT_BYTES}-byte cap while reading"
            ));
        }

        // Peek at the version before strict parsing, so a v1 (or future v3)
        // file is Incompatible with both numbers named, not Corrupt.
        let value: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(value) => value,
            Err(err) => return self.corrupt(format!("checkpoint is not valid JSON: {err}")),
        };
        match value.get("version").and_then(serde_json::Value::as_u64) {
            Some(version) if version != u64::from(CHECKPOINT_VERSION) => {
                return CheckpointRead::Incompatible {
                    reason: format!(
                        "checkpoint schema version {version}, this build reads version \
                         {CHECKPOINT_VERSION} (no migration)"
                    ),
                };
            }
            Some(_) => {}
            None => return self.corrupt("checkpoint has no integer version field".to_string()),
        }

        let checkpoint: Checkpoint = match serde_json::from_value(value) {
            Ok(checkpoint) => checkpoint,
            Err(err) => {
                return self.corrupt(format!("checkpoint shape is invalid: {err}"));
            }
        };
        match checkpoint.canonical_payload() {
            Ok(payload) => {
                if sha256_hex(&payload) != checkpoint.payload_sha256 {
                    return self.corrupt(
                        "payload SHA-256 mismatch (file damaged or tampered)".to_string(),
                    );
                }
            }
            Err(err) => return self.corrupt(format!("checkpoint cannot be re-encoded: {err}")),
        }
        if let Err(reason) = checkpoint.validate_invariants(expected.source_exact_total) {
            return self.corrupt(reason);
        }
        if let Err(reason) = checkpoint.validate_identity(expected) {
            return CheckpointRead::Incompatible { reason };
        }
        CheckpointRead::Valid(Box::new(checkpoint))
    }

    /// Delete the checkpoint file; absent is not an error.
    pub fn delete(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => sync_parent_dir(&self.path),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::Io(err)),
        }
    }

    /// Quarantine a corrupt checkpoint aside and report it. The damaged
    /// file is never silently restarted over (design §5).
    fn corrupt(&self, reason: String) -> CheckpointRead {
        let quarantine_path =
            sibling_with_suffix(&self.path, &format!(".corrupt-{}", now_unix_ms()));
        let quarantine_path = match fs::rename(&self.path, &quarantine_path) {
            Ok(()) => {
                let _ = sync_parent_dir(&self.path);
                Some(quarantine_path)
            }
            Err(_) => None,
        };
        CheckpointRead::Corrupt {
            reason,
            quarantine_path,
        }
    }
}

/// `path` with `suffix` appended to the full file name (not replacing the
/// extension): `job.json` + `.lock` → `job.json.lock`.
fn sibling_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    // Read at most cap+1 so an oversized file is detected, not loaded.
    Read::by_ref(&mut file)
        .take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Fsync the directory holding `path` so a rename/delete survives power
/// loss. No-op where directory fsync is not available.
fn sync_parent_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let dir = File::open(parent.unwrap_or_else(|| Path::new(".")))?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sc-cp2-{name}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // Synthetic identity material only: hashes of made-up byte strings.
    fn identity() -> JobIdentity {
        JobIdentity {
            capture: CaptureIdentity {
                size_bytes: 4096,
                sha256: sha256_hex(b"synthetic capture bytes"),
            },
            source: SourceIdentity {
                kind: SourceKind::Wordlist,
                definition_sha256: sha256_hex(b"synthetic wordlist bytes"),
                size_bytes: 1000,
            },
            ssid_override_sha256: None,
            handshakes_total: Some(2),
            handshakes_fingerprint_sha256: Some(handshake_fingerprint([(
                2u8,
                b"synthetic-mic".as_slice(),
            )])),
            source_exact_total: None,
        }
    }

    fn checkpoint(identity: &JobIdentity) -> Checkpoint {
        Checkpoint {
            version: CHECKPOINT_VERSION,
            schema: CHECKPOINT_SCHEMA.to_string(),
            created_unix_ms: 1_700_000_000_000,
            updated_unix_ms: 1_700_000_000_000,
            capture: identity.capture.clone(),
            source: identity.source.clone(),
            ssid_override_sha256: identity.ssid_override_sha256.clone(),
            handshakes: HandshakeProgress {
                total: identity.handshakes_total.unwrap(),
                fingerprint_sha256: identity.handshakes_fingerprint_sha256.clone().unwrap(),
                completed: 1,
                current_index: 1,
            },
            progress: CheckpointProgress {
                candidates_tested_total: 12_345,
                candidates_tested_current_handshake: 345,
                source_position: CheckpointPosition::WordlistOffset { offset: 678 },
            },
            limits_at_write: LimitsAtWrite {
                max_candidates: 10_000_000,
                max_memory_bytes: 268_435_456,
            },
            payload_sha256: String::new(),
        }
    }

    fn write_valid(dir: &Path) -> (CheckpointFile, JobIdentity, Checkpoint) {
        let identity = identity();
        let file = CheckpointFile::new(dir.join("job.checkpoint.json"));
        let mut cp = checkpoint(&identity);
        file.write(&mut cp).unwrap();
        (file, identity, cp)
    }

    #[test]
    fn roundtrip_and_no_secret_material_on_disk() {
        let dir = temp_dir("roundtrip");
        let (file, identity, written) = write_valid(&dir);

        let raw = fs::read(file.path()).unwrap();
        for canary in [
            b"synthetic capture bytes".as_slice(),
            b"synthetic wordlist bytes".as_slice(),
            b"synthetic-mic".as_slice(),
            b"canary-candidate".as_slice(),
        ] {
            assert!(
                !raw.windows(canary.len()).any(|w| w == canary),
                "checkpoint file must not contain secret material"
            );
        }

        match file.read(&identity) {
            CheckpointRead::Valid(read) => assert_eq!(*read, written),
            other => panic!("expected Valid, got {other:?}"),
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn absent_and_delete() {
        let dir = temp_dir("absent");
        let file = CheckpointFile::new(dir.join("job.json"));
        assert!(matches!(file.read(&identity()), CheckpointRead::Absent));
        file.delete().unwrap(); // absent delete is fine

        let (file, _identity, _cp) = write_valid(&dir);
        file.delete().unwrap();
        assert!(!file.path().exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn written_file_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let (file, _identity, _cp) = write_valid(&dir);
        let mode = fs::metadata(file.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(&dir).ok();
    }

    fn expect_corrupt(file: &CheckpointFile, identity: &JobIdentity) -> String {
        match file.read(identity) {
            CheckpointRead::Corrupt {
                reason,
                quarantine_path,
            } => {
                let quarantine = quarantine_path.expect("corrupt file quarantined");
                assert!(quarantine.exists(), "quarantine file exists");
                assert!(!file.path().exists(), "original path moved aside");
                reason
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn corrupt_truncated_bitflipped_unknown_field_oversized() {
        let dir = temp_dir("corrupt");
        let identity = identity();
        let file = CheckpointFile::new(dir.join("job.json"));

        fs::write(file.path(), b"{\"version\": 2, \"schema\": ").unwrap();
        expect_corrupt(&file, &identity);

        // Bit-flipped counter: still valid JSON, payload hash catches it.
        let (file, identity, _cp) = write_valid(&dir);
        let text = fs::read_to_string(file.path()).unwrap();
        fs::write(file.path(), text.replace("12345", "12346")).unwrap();
        let reason = expect_corrupt(&file, &identity);
        assert!(reason.contains("payload SHA-256"), "{reason}");

        // Unknown field: deny_unknown_fields.
        let (file, identity, mut cp) = write_valid(&dir);
        cp.seal().unwrap();
        let mut value = serde_json::to_value(&cp).unwrap();
        value["surprise"] = serde_json::json!(1);
        fs::write(file.path(), serde_json::to_vec(&value).unwrap()).unwrap();
        expect_corrupt(&file, &identity);

        // Oversized.
        fs::write(file.path(), vec![b' '; (MAX_CHECKPOINT_BYTES + 1) as usize]).unwrap();
        let reason = expect_corrupt(&file, &identity);
        assert!(reason.contains("cap"), "{reason}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_invariant_violations() {
        let dir = temp_dir("invariants");
        let identity = identity();
        let file = CheckpointFile::new(dir.join("job.json"));

        // completed != current_index (sealed, so only the invariant fails).
        let mut cp = checkpoint(&identity);
        cp.handshakes.completed = 0;
        cp.seal().unwrap();
        fs::write(file.path(), serde_json::to_vec(&cp).unwrap()).unwrap();
        assert!(expect_corrupt(&file, &identity).contains("completed"));

        // Counters above the cap at write time (plan item 8, counter part).
        let mut cp = checkpoint(&identity);
        cp.progress.candidates_tested_total = cp.limits_at_write.max_candidates + 1;
        cp.seal().unwrap();
        fs::write(file.path(), serde_json::to_vec(&cp).unwrap()).unwrap();
        assert!(expect_corrupt(&file, &identity).contains("exceeds the cap"));

        // Wordlist offset beyond the wordlist size.
        let mut cp = checkpoint(&identity);
        cp.progress.source_position = CheckpointPosition::WordlistOffset { offset: 1001 };
        cp.seal().unwrap();
        fs::write(file.path(), serde_json::to_vec(&cp).unwrap()).unwrap();
        assert!(expect_corrupt(&file, &identity).contains("offset"));

        // Ordinal beyond the known source space.
        let mut mask_identity = identity.clone();
        mask_identity.source.kind = SourceKind::Mask;
        mask_identity.source.size_bytes = 0;
        mask_identity.source_exact_total = Some(100);
        let mut cp = checkpoint(&mask_identity);
        cp.progress.source_position = CheckpointPosition::MaskOrdinal { ordinal: 101 };
        cp.seal().unwrap();
        fs::write(file.path(), serde_json::to_vec(&cp).unwrap()).unwrap();
        assert!(expect_corrupt(&file, &mask_identity).contains("ordinal"));

        // Position kind mismatching the source kind.
        let mut cp = checkpoint(&identity);
        cp.progress.source_position = CheckpointPosition::MaskOrdinal { ordinal: 1 };
        cp.seal().unwrap();
        fs::write(file.path(), serde_json::to_vec(&cp).unwrap()).unwrap();
        assert!(expect_corrupt(&file, &identity).contains("does not match"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_refuses_invalid_checkpoint() {
        let dir = temp_dir("write-invalid");
        let file = CheckpointFile::new(dir.join("job.json"));
        let mut cp = checkpoint(&identity());
        cp.handshakes.current_index = cp.handshakes.total;
        assert!(file.write(&mut cp).is_err());
        assert!(!file.path().exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn version_mismatch_is_incompatible_and_untouched() {
        let dir = temp_dir("versions");
        let identity = identity();
        let file = CheckpointFile::new(dir.join("job.json"));

        for version in [1u32, 3] {
            fs::write(
                file.path(),
                format!(
                    "{{\"version\": {version}, \"schema\": \"streamcrack-checkpoint-v{version}\"}}"
                ),
            )
            .unwrap();
            match file.read(&identity) {
                CheckpointRead::Incompatible { reason } => {
                    assert!(reason.contains(&version.to_string()), "{reason}");
                    assert!(reason.contains('2'), "{reason}");
                }
                other => panic!("expected Incompatible, got {other:?}"),
            }
            assert!(file.path().exists(), "incompatible file left untouched");
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn identity_mismatches_are_named() {
        let dir = temp_dir("identity");
        let (file, identity, _cp) = write_valid(&dir);

        let mut changed = identity.clone();
        changed.capture.sha256 = sha256_hex(b"other synthetic capture");
        let mut cases = vec![(changed, "capture content")];

        let mut changed = identity.clone();
        changed.source.definition_sha256 = sha256_hex(b"other synthetic wordlist");
        cases.push((changed, "source definition"));

        let mut changed = identity.clone();
        changed.ssid_override_sha256 = ssid_override_hash(Some(b"SyntheticNet"));
        cases.push((changed, "--ssid"));

        let mut changed = identity.clone();
        changed.handshakes_total = Some(3);
        cases.push((changed, "handshake count"));

        let mut changed = identity.clone();
        changed.handshakes_fingerprint_sha256 =
            Some(handshake_fingerprint([(2u8, b"other-mic".as_slice())]));
        cases.push((changed, "handshake set"));

        for (expected, needle) in cases {
            match file.read(&expected) {
                CheckpointRead::Incompatible { reason } => {
                    assert!(reason.contains(needle), "{reason} should name {needle}");
                }
                other => panic!("expected Incompatible ({needle}), got {other:?}"),
            }
            assert!(file.path().exists(), "incompatible file left untouched");
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn lock_contention_fails_fast_and_releases() {
        let dir = temp_dir("lock");
        let file = CheckpointFile::new(dir.join("job.json"));
        let lock = file.acquire_lock().unwrap();
        let err = file.acquire_lock().unwrap_err();
        assert!(err.to_string().contains("locked by another job"), "{err}");
        drop(lock);
        let _lock = file.acquire_lock().unwrap();
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn position_conversion_roundtrip_and_mismatch() {
        for (kind, position, stored) in [
            (
                SourceKind::Wordlist,
                CandidatePosition::WordlistOffset(42),
                CheckpointPosition::WordlistOffset { offset: 42 },
            ),
            (
                SourceKind::Mask,
                CandidatePosition::Ordinal(7),
                CheckpointPosition::MaskOrdinal { ordinal: 7 },
            ),
            (
                SourceKind::Charset,
                CandidatePosition::Ordinal(9),
                CheckpointPosition::CharsetOrdinal { ordinal: 9 },
            ),
        ] {
            assert_eq!(
                CheckpointPosition::from_candidate(kind, position).unwrap(),
                stored
            );
            assert_eq!(stored.to_candidate(), position);
        }
        assert!(
            CheckpointPosition::from_candidate(
                SourceKind::Mask,
                CandidatePosition::WordlistOffset(0)
            )
            .is_err()
        );
    }

    #[test]
    fn identity_hash_helpers() {
        let dir = temp_dir("hash");
        let path = dir.join("synthetic.bin");
        fs::write(&path, b"synthetic bytes").unwrap();
        let (size, hash) = hash_file(&path).unwrap();
        assert_eq!(size, 15);
        assert_eq!(hash, sha256_hex(b"synthetic bytes"));

        assert_eq!(ssid_override_hash(None), None);
        assert_eq!(
            ssid_override_hash(Some(b"SyntheticNet")),
            Some(sha256_hex(b"SyntheticNet"))
        );

        // Fingerprint is order- and boundary-sensitive.
        let a = handshake_fingerprint([(2u8, b"ab".as_slice()), (2, b"c".as_slice())]);
        let b = handshake_fingerprint([(2u8, b"a".as_slice()), (2, b"bc".as_slice())]);
        let c = handshake_fingerprint([(2u8, b"c".as_slice()), (2, b"ab".as_slice())]);
        assert_ne!(a, b);
        assert_ne!(a, c);
        fs::remove_dir_all(&dir).ok();
    }
}
