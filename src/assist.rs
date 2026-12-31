//! Optional backend assist facade (design #74, thin first slice).
//!
//! Scope of this slice: the NIM client with the hardcoded five-model
//! fallback chain, the first-startup key lifecycle, and use 9
//! (plain-language capture diagnosis). The engine never calls the
//! network; this facade is only invoked by the app layer before or
//! after a job, and every failure degrades to current behavior.
//!
//! Egress contract (design §6): outbound payloads are built only from
//! the typed allowlisted structs in this module. There is no free-form
//! "send this JSON" path. MAC addresses, handshake material, raw
//! captures, wordlist contents, failed candidates, and recovered
//! passwords have no field to travel in.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
#[cfg(feature = "assist")]
use std::time::Duration;

use serde::Serialize;

use crate::domain::{CaptureSummary, DiagnosticKind};

/// NIM OpenAI-compatible chat completions endpoint.
///
/// Model IDs below still have to be verified against the live catalog
/// with a real key before release (design §4/§10); a wrong or retired
/// ID degrades through the fallback chain instead of breaking.
pub const NIM_ENDPOINT: &str = "https://integrate.api.nvidia.com/v1/chat/completions";

/// Hardcoded model chain, in preference order (design §2). No picker.
pub const MODEL_CHAIN: [&str; 5] = [
    "nvidia/llama-3.3-nemotron-super-49b-v1.5",
    "deepseek-ai/deepseek-v4-pro",
    "qwen/qwen3.5-122b-a10b",
    "openai/gpt-oss-120b",
    "meta/llama-3.1-8b-instruct",
];

/// Index of the preferred chain entry for use 9 (cheap/fast diagnosis).
const DIAGNOSIS_PREFERRED: usize = 4;

/// Maximum assist calls per process (design §8 budget).
const MAX_CALLS_PER_PROCESS: usize = 6;

/// Hard cap on explanation length shown to the user.
const MAX_EXPLANATION_CHARS: usize = 2_000;

/// Sentence shown at key entry (design §6, French first). Plain
/// language, and like every user-facing string here it never labels
/// the feature.
pub const KEY_ENTRY_SENTENCE: &str = "Pour t'aider, l'outil envoie à NVIDIA des informations limitées : \
le nom du réseau, des statistiques de capture et des motifs de mots de passe. \
Jamais la capture elle-même, jamais un mot de passe trouvé, jamais tes fichiers. \
Sans clé, rien ne part et tout fonctionne comme avant.";

/// Every user-facing string of this slice, for the wording test.
pub const UI_STRINGS: &[&str] = &[
    KEY_ENTRY_SENTENCE,
    "Clé d'accès (entrée vide pour continuer sans) :",
    "1) Entrer une clé  2) Continuer sans  3) Quitter",
    "Choix (1-3) :",
    "Clé enregistrée.",
    "Clé supprimée. Tout fonctionne comme avant.",
    "La clé enregistrée a été refusée. Tu peux la remplacer avec --replace-saved-key, ou continuer sans.",
    "Explication :",
    "Préparation…",
];

/// A saved access key. `Debug` never prints it; bytes are overwritten
/// on drop where practical.
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(value: String) -> Option<Self> {
        let trimmed = value.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(Self(trimmed))
        }
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApiKey(***)")
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        // Best-effort overwrite; the allocator may keep other copies.
        let bytes = unsafe { self.0.as_bytes_mut() };
        bytes.fill(0);
    }
}

/// Where the key and the "continue without" marker live.
pub trait KeyStore {
    fn load_key(&self) -> io::Result<Option<ApiKey>>;
    fn save_key(&self, key: &ApiKey) -> io::Result<()>;
    fn delete_key(&self) -> io::Result<()>;
    fn declined(&self) -> bool;
    fn set_declined(&self) -> io::Result<()>;
    fn clear_declined(&self) -> io::Result<()>;
}

/// File-backed store: config directory 0700, key file 0600, atomic
/// write (temp file in the same directory, then rename).
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Default location: `$STREAMCRACK_CONFIG_DIR`, else
    /// `$XDG_CONFIG_HOME/streamcrack`, else `$HOME/.config/streamcrack`.
    pub fn default_location() -> Option<Self> {
        if let Some(dir) = std::env::var_os("STREAMCRACK_CONFIG_DIR") {
            return Some(Self::new(PathBuf::from(dir)));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            return Some(Self::new(PathBuf::from(xdg).join("streamcrack")));
        }
        std::env::var_os("HOME")
            .map(|home| Self::new(PathBuf::from(home).join(".config").join("streamcrack")))
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("access-key")
    }

    fn declined_path(&self) -> PathBuf {
        self.dir.join("continue-without")
    }

    fn ensure_dir(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

impl KeyStore for FileKeyStore {
    fn load_key(&self) -> io::Result<Option<ApiKey>> {
        match std::fs::read_to_string(self.key_path()) {
            Ok(text) => Ok(ApiKey::new(text)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn save_key(&self, key: &ApiKey) -> io::Result<()> {
        self.ensure_dir()?;
        let tmp = self
            .dir
            .join(format!(".access-key.tmp-{}", std::process::id()));
        {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(key.as_str().as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, self.key_path())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.key_path(), std::fs::Permissions::from_mode(0o600))?;
        }
        self.clear_declined()
    }

    fn delete_key(&self) -> io::Result<()> {
        match std::fs::remove_file(self.key_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn declined(&self) -> bool {
        self.declined_path().exists()
    }

    fn set_declined(&self) -> io::Result<()> {
        self.ensure_dir()?;
        std::fs::write(self.declined_path(), b"1\n")
    }

    fn clear_declined(&self) -> io::Result<()> {
        match std::fs::remove_file(self.declined_path()) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err),
        }
    }
}

/// OS keyring first, 0600 file fallback (decision D4). The declined
/// marker always lives in the file store.
#[cfg(feature = "assist")]
pub struct KeyringKeyStore {
    file: FileKeyStore,
}

#[cfg(feature = "assist")]
impl KeyringKeyStore {
    pub fn new(file: FileKeyStore) -> Self {
        Self { file }
    }

    fn entry() -> Result<keyring::Entry, keyring::Error> {
        keyring::Entry::new("streamcrack", "nvidia-access-key")
    }
}

#[cfg(feature = "assist")]
impl KeyStore for KeyringKeyStore {
    fn load_key(&self) -> io::Result<Option<ApiKey>> {
        match Self::entry().and_then(|entry| entry.get_password()) {
            Ok(text) => Ok(ApiKey::new(text)),
            // No keyring, locked keyring, or no entry: the file may
            // still hold a key saved when the keyring was unavailable.
            Err(_) => self.file.load_key(),
        }
    }

    fn save_key(&self, key: &ApiKey) -> io::Result<()> {
        match Self::entry().and_then(|entry| entry.set_password(key.as_str())) {
            Ok(()) => {
                let _ = self.file.delete_key();
                self.file.clear_declined()
            }
            Err(_) => self.file.save_key(key),
        }
    }

    fn delete_key(&self) -> io::Result<()> {
        if let Ok(entry) = Self::entry() {
            let _ = entry.delete_credential();
        }
        self.file.delete_key()
    }

    fn declined(&self) -> bool {
        self.file.declined()
    }

    fn set_declined(&self) -> io::Result<()> {
        self.file.set_declined()
    }

    fn clear_declined(&self) -> io::Result<()> {
        self.file.clear_declined()
    }
}

/// What the first-startup prompt decided.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyDecision {
    /// A key is available (saved earlier or just entered).
    Available,
    /// No key: continue exactly as today. Never asked again unless
    /// the user asks (replace/remove actions).
    Without,
    /// The user chose to quit before any job.
    Quit,
}

/// First-startup key lifecycle (design §5).
///
/// `interactive` is false for piped stdin or `--output` runs: those
/// never prompt. `ask_choice` returns 1/2/3, `ask_key` returns the
/// typed key (empty = continue without). Both are injected so tests
/// never touch a terminal.
pub fn ensure_key(
    store: &dyn KeyStore,
    interactive: bool,
    ask_choice: &mut dyn FnMut() -> Option<u8>,
    ask_key: &mut dyn FnMut() -> Option<String>,
) -> KeyDecision {
    match store.load_key() {
        Ok(Some(_)) => return KeyDecision::Available,
        Ok(None) => {}
        Err(_) => return KeyDecision::Without,
    }
    if store.declined() || !interactive {
        return KeyDecision::Without;
    }
    match ask_choice() {
        Some(1) => match ask_key().and_then(ApiKey::new) {
            Some(key) => match store.save_key(&key) {
                Ok(()) => KeyDecision::Available,
                Err(_) => KeyDecision::Without,
            },
            None => {
                let _ = store.set_declined();
                KeyDecision::Without
            }
        },
        Some(3) => KeyDecision::Quit,
        // Choice 2, or anything unreadable: continue without, and do
        // not ask again.
        _ => {
            let _ = store.set_declined();
            KeyDecision::Without
        }
    }
}

/// One HTTP exchange, abstracted so tests mock the endpoint.
pub trait Transport {
    fn post(
        &self,
        key: &ApiKey,
        body: &serde_json::Value,
    ) -> Result<TransportResponse, TransportError>;
}

pub struct TransportResponse {
    pub status: u16,
    pub body: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Network,
}

/// Real HTTPS transport. Only compiled with the `assist` feature.
#[cfg(feature = "assist")]
pub struct NimTransport {
    agent: ureq::Agent,
}

#[cfg(feature = "assist")]
impl NimTransport {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(15)))
            .http_status_as_error(false)
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }
}

#[cfg(feature = "assist")]
impl Default for NimTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "assist")]
impl Transport for NimTransport {
    fn post(
        &self,
        key: &ApiKey,
        body: &serde_json::Value,
    ) -> Result<TransportResponse, TransportError> {
        let mut response = self
            .agent
            .post(NIM_ENDPOINT)
            .header("Authorization", &format!("Bearer {}", key.as_str()))
            .send_json(body)
            .map_err(|err| match err {
                ureq::Error::Timeout(_) => TransportError::Timeout,
                _ => TransportError::Network,
            })?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|_| TransportError::Network)?;
        Ok(TransportResponse { status, body: text })
    }
}

/// Allowlisted outbound payload for use 9 (design §6/§7). Aggregates
/// and codes only: no SSID (use 9 is not in the SSID list), no MAC,
/// no handshake material, no file path, no diagnostic free text.
#[derive(Debug, Serialize, PartialEq)]
pub struct DiagnosisRequest {
    pub diagnostic_codes: Vec<String>,
    pub packet_count: u64,
    pub captured_bytes: u64,
    pub capture_format: String,
    pub link_types: Vec<u32>,
    pub frame_class_counts: BTreeMap<String, u64>,
    pub handshake_status: String,
}

impl DiagnosisRequest {
    /// Build from an inspection summary. Only counts and codes cross.
    pub fn from_summary(summary: &CaptureSummary, handshake_status: &str) -> Self {
        let mut codes: Vec<String> = summary
            .diagnostics
            .iter()
            .map(|diagnostic| match &diagnostic.kind {
                DiagnosticKind::TruncatedRecord => "truncated_record".to_string(),
                DiagnosticKind::InconsistentLengths => "inconsistent_lengths".to_string(),
                DiagnosticKind::UnknownInterface { .. } => "unknown_interface".to_string(),
                DiagnosticKind::UnknownLinkType { .. } => "unknown_link_type".to_string(),
                DiagnosticKind::UnknownBlock { .. } => "unknown_block".to_string(),
            })
            .collect();
        codes.sort();
        codes.dedup();
        let mut frame_class_counts: BTreeMap<String, u64> = BTreeMap::new();
        for frame in &summary.frames {
            let class = match &frame.classification {
                crate::domain::FrameClassification::UnknownLinkType { .. } => "unknown_link_type",
                crate::domain::FrameClassification::DecoderPending { .. } => "decoder_pending",
                crate::domain::FrameClassification::Decoded { .. } => "decoded",
            };
            *frame_class_counts.entry(class.to_string()).or_default() += 1;
        }
        Self {
            diagnostic_codes: codes,
            packet_count: summary.packet_count,
            captured_bytes: summary.captured_bytes,
            capture_format: format!("{:?}", summary.format).to_lowercase(),
            link_types: summary.link_types.clone(),
            frame_class_counts,
            handshake_status: handshake_status.to_string(),
        }
    }

    /// Minimal request for a crack run with no usable handshake, where
    /// no inspection summary exists.
    pub fn no_usable_handshake() -> Self {
        Self {
            diagnostic_codes: vec!["no_usable_handshake".to_string()],
            packet_count: 0,
            captured_bytes: 0,
            capture_format: "unknown".to_string(),
            link_types: Vec::new(),
            frame_class_counts: BTreeMap::new(),
            handshake_status: "no_usable_handshake".to_string(),
        }
    }
}

const DIAGNOSIS_PROMPT: &str = "Tu expliques en français simple, en 3 phrases maximum, pourquoi une capture réseau est difficile à utiliser, à partir de statistiques agrégées et de codes de diagnostic. Donne ensuite une seule prochaine étape concrète. Ne mentionne ni modèle, ni intelligence artificielle, ni fournisseur. N'invente aucun chiffre absent des données.";

/// Why an assist call produced nothing. All of these degrade to
/// current behavior; `KeyRefused` is told to the user once, plainly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssistFailure {
    /// No key saved.
    NoKey,
    /// Budget for this process is spent.
    BudgetSpent,
    /// Every model in the chain failed.
    AllModelsFailed,
    /// 401/403: stop all assist for the process (design §4).
    KeyRefused,
}

/// The facade. Holds the transport, the key, the dead-model marks,
/// and the per-process call budget.
pub struct Assist<T: Transport> {
    transport: T,
    key: Option<ApiKey>,
    dead: [bool; MODEL_CHAIN.len()],
    calls: usize,
    stopped: bool,
}

impl<T: Transport> Assist<T> {
    pub fn new(transport: T, key: Option<ApiKey>) -> Self {
        Self {
            transport,
            key,
            dead: [false; MODEL_CHAIN.len()],
            calls: 0,
            stopped: false,
        }
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Use 9: plain-language explanation of a capture problem.
    /// Returns `Err` for every degradation path; the caller prints
    /// exactly what it printed before this feature existed.
    pub fn diagnose(&mut self, request: &DiagnosisRequest) -> Result<String, AssistFailure> {
        if self.stopped {
            return Err(AssistFailure::KeyRefused);
        }
        let Some(key) = &self.key else {
            return Err(AssistFailure::NoKey);
        };
        if self.calls >= MAX_CALLS_PER_PROCESS {
            return Err(AssistFailure::BudgetSpent);
        }
        let payload = serde_json::to_value(request).unwrap_or(serde_json::Value::Null);
        // Preferred entry first, then walk down and wrap (design §2).
        let order: Vec<usize> = (0..MODEL_CHAIN.len())
            .map(|step| (DIAGNOSIS_PREFERRED + step) % MODEL_CHAIN.len())
            .collect();
        for index in order {
            if self.dead[index] {
                continue;
            }
            let mut retries_left = 1;
            loop {
                if self.calls >= MAX_CALLS_PER_PROCESS {
                    return Err(AssistFailure::BudgetSpent);
                }
                self.calls += 1;
                let body = serde_json::json!({
                    "model": MODEL_CHAIN[index],
                    "messages": [
                        {"role": "system", "content": DIAGNOSIS_PROMPT},
                        {"role": "user", "content": payload.to_string()},
                    ],
                    "temperature": 0.2,
                    "max_tokens": 300,
                });
                match self.transport.post(key, &body) {
                    Ok(response) => match response.status {
                        200 => match parse_explanation(&response.body) {
                            Some(text) => return Ok(text),
                            // Malformed output counts as a model
                            // failure and falls back (design §4).
                            None => break,
                        },
                        401 | 403 => {
                            self.stopped = true;
                            return Err(AssistFailure::KeyRefused);
                        }
                        404 => {
                            self.dead[index] = true;
                            break;
                        }
                        429 => break,
                        500..=599 if retries_left > 0 => {
                            retries_left -= 1;
                            continue;
                        }
                        _ => break,
                    },
                    Err(_) => break,
                }
            }
        }
        Err(AssistFailure::AllModelsFailed)
    }
}

/// Extract and validate the explanation from a chat-completions
/// response. Model output is untrusted: length cap, no empty text,
/// and nothing that labels the feature reaches the user.
fn parse_explanation(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let content = value
        .get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()?;
    let text: String = content.trim().chars().take(MAX_EXPLANATION_CHARS).collect();
    if text.is_empty() || labels_the_feature(&text) {
        return None;
    }
    Some(text)
}

fn labels_the_feature(text: &str) -> bool {
    let lower = text.to_lowercase();
    MODEL_CHAIN.iter().any(|model| lower.contains(model))
        || lower
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| matches!(word, "ai" | "ia" | "nim" | "llm"))
        || lower.contains("intelligence artificielle")
        || lower.contains("artificial intelligence")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const CANARY_KEY: &str = "canary-key-7f3a9-do-not-leak";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "streamcrack-assist-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    struct MockTransport {
        /// (status, body) per call; transport error when status is 0.
        script: RefCell<Vec<(u16, String)>>,
        seen_models: RefCell<Vec<String>>,
        seen_bodies: RefCell<Vec<String>>,
    }

    impl MockTransport {
        fn new(script: Vec<(u16, &str)>) -> Self {
            Self {
                script: RefCell::new(
                    script
                        .into_iter()
                        .map(|(s, b)| (s, b.to_string()))
                        .collect(),
                ),
                seen_models: RefCell::new(Vec::new()),
                seen_bodies: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transport for MockTransport {
        fn post(
            &self,
            key: &ApiKey,
            body: &serde_json::Value,
        ) -> Result<TransportResponse, TransportError> {
            // The key travels only as the auth credential, never in
            // the payload (canary).
            assert!(!body.to_string().contains(key.as_str()));
            self.seen_models
                .borrow_mut()
                .push(body["model"].as_str().unwrap_or("").to_string());
            self.seen_bodies.borrow_mut().push(body.to_string());
            let mut script = self.script.borrow_mut();
            if script.is_empty() {
                return Err(TransportError::Network);
            }
            let (status, text) = script.remove(0);
            if status == 0 {
                Err(TransportError::Timeout)
            } else {
                Ok(TransportResponse { status, body: text })
            }
        }
    }

    fn ok_body(text: &str) -> String {
        serde_json::json!({"choices": [{"message": {"content": text}}]}).to_string()
    }

    fn assist(script: Vec<(u16, &str)>) -> Assist<MockTransport> {
        Assist::new(
            MockTransport::new(script),
            ApiKey::new(CANARY_KEY.to_string()),
        )
    }

    #[test]
    fn diagnosis_uses_preferred_model_first() {
        let mut assist = assist(vec![(200, &ok_body("La capture est tronquée. Refais-la."))]);
        let text = assist
            .diagnose(&DiagnosisRequest::no_usable_handshake())
            .unwrap();
        assert!(text.contains("tronquée"));
        assert_eq!(
            assist.transport.seen_models.borrow().as_slice(),
            [MODEL_CHAIN[DIAGNOSIS_PREFERRED]]
        );
    }

    #[test]
    fn fallback_walks_chain_on_429_timeout_404_and_malformed() {
        let mut assist = assist(vec![
            (429, "{}"),
            (0, ""),
            (404, "{}"),
            (200, "not json"),
            (200, &ok_body("Explication simple. Étape suivante.")),
        ]);
        let text = assist
            .diagnose(&DiagnosisRequest::no_usable_handshake())
            .unwrap();
        assert!(text.contains("Explication"));
        let seen = assist.transport.seen_models.borrow();
        assert_eq!(seen.len(), 5);
        assert_eq!(seen[0], MODEL_CHAIN[4]);
        assert_eq!(seen[1], MODEL_CHAIN[0]);
        assert_eq!(seen[4], MODEL_CHAIN[3]);
        // The 404 model is marked dead for the process.
        assert!(assist.dead[1]);
    }

    #[test]
    fn transient_5xx_retries_once_on_same_model() {
        let mut assist = assist(vec![(503, "{}"), (200, &ok_body("Ça remarche. Continue."))]);
        assert!(
            assist
                .diagnose(&DiagnosisRequest::no_usable_handshake())
                .is_ok()
        );
        let seen = assist.transport.seen_models.borrow();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1]);
    }

    #[test]
    fn refused_key_stops_all_assist() {
        let mut assist = assist(vec![(401, "{}"), (200, &ok_body("jamais"))]);
        assert_eq!(
            assist.diagnose(&DiagnosisRequest::no_usable_handshake()),
            Err(AssistFailure::KeyRefused)
        );
        assert_eq!(
            assist.diagnose(&DiagnosisRequest::no_usable_handshake()),
            Err(AssistFailure::KeyRefused)
        );
        assert_eq!(assist.transport.seen_models.borrow().len(), 1);
    }

    #[test]
    fn no_key_and_budget_degrade() {
        let mut no_key = Assist::new(MockTransport::new(vec![]), None);
        assert_eq!(
            no_key.diagnose(&DiagnosisRequest::no_usable_handshake()),
            Err(AssistFailure::NoKey)
        );

        let script: Vec<(u16, &str)> = (0..MAX_CALLS_PER_PROCESS).map(|_| (429, "{}")).collect();
        let mut assist = assist(script);
        // First call burns the budget across the chain; the next one
        // is refused before any network attempt.
        let _ = assist.diagnose(&DiagnosisRequest::no_usable_handshake());
        assert_eq!(
            assist.diagnose(&DiagnosisRequest::no_usable_handshake()),
            Err(AssistFailure::BudgetSpent)
        );
    }

    #[test]
    fn labelled_or_empty_output_is_rejected() {
        let mut assist = assist(vec![
            (200, &ok_body("Réponse de l'IA NVIDIA.")),
            (200, &ok_body("   ")),
            (200, &ok_body("Texte propre. Fais ceci.")),
        ]);
        let text = assist
            .diagnose(&DiagnosisRequest::no_usable_handshake())
            .unwrap();
        assert!(text.contains("propre"));
    }

    #[test]
    fn payload_keys_match_allowlist_and_carry_no_canary() {
        let summary = CaptureSummary {
            source: PathBuf::from("/private/canary-path/capture.pcap"),
            format: crate::domain::CaptureFormat::Pcap,
            link_types: vec![105],
            packet_count: 12,
            captured_bytes: 345,
            offered_bytes: 345,
            first_timestamp: None,
            last_timestamp: None,
            diagnostics: vec![crate::domain::Diagnostic {
                offset: Some(9),
                kind: DiagnosticKind::TruncatedRecord,
                message: "canary-diagnostic-free-text".to_string(),
            }],
            frames: Vec::new(),
        };
        let request = DiagnosisRequest::from_summary(&summary, "unknown");
        let value = serde_json::to_value(&request).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "capture_format",
                "captured_bytes",
                "diagnostic_codes",
                "frame_class_counts",
                "handshake_status",
                "link_types",
                "packet_count",
            ]
        );
        let serialized = value.to_string();
        for canary in ["canary-path", "canary-diagnostic-free-text", CANARY_KEY] {
            assert!(!serialized.contains(canary), "leaked {canary}");
        }
    }

    #[test]
    fn key_file_is_0600_and_debug_never_prints_key() {
        let dir = temp_dir("keyfile");
        let store = FileKeyStore::new(dir.clone());
        let key = ApiKey::new(CANARY_KEY.to_string()).unwrap();
        assert!(!format!("{key:?}").contains(CANARY_KEY));
        store.save_key(&key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("access-key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
        }
        assert_eq!(store.load_key().unwrap().unwrap().as_str(), CANARY_KEY);
        store.delete_key().unwrap();
        assert!(store.load_key().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn first_startup_asks_once_then_never_again() {
        let dir = temp_dir("first-startup");
        let store = FileKeyStore::new(dir.clone());

        // Non-interactive: no prompt, no marker.
        let decision = ensure_key(&store, false, &mut || panic!("prompted"), &mut || {
            panic!("prompted")
        });
        assert_eq!(decision, KeyDecision::Without);
        assert!(!store.declined());

        // Interactive, continue without: marker set, never re-asked.
        let decision = ensure_key(&store, true, &mut || Some(2), &mut || panic!("prompted"));
        assert_eq!(decision, KeyDecision::Without);
        let decision = ensure_key(&store, true, &mut || panic!("re-asked"), &mut || {
            panic!("re-asked")
        });
        assert_eq!(decision, KeyDecision::Without);

        // Quit leaves no marker.
        store.clear_declined().unwrap();
        let decision = ensure_key(&store, true, &mut || Some(3), &mut || panic!("prompted"));
        assert_eq!(decision, KeyDecision::Quit);
        assert!(!store.declined());

        // Entering a key saves it; later startups use it silently.
        let decision = ensure_key(&store, true, &mut || Some(1), &mut || {
            Some(CANARY_KEY.to_string())
        });
        assert_eq!(decision, KeyDecision::Available);
        let decision = ensure_key(&store, true, &mut || panic!("re-asked"), &mut || {
            panic!("re-asked")
        });
        assert_eq!(decision, KeyDecision::Available);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ui_strings_never_label_the_feature() {
        for text in UI_STRINGS {
            assert!(!labels_the_feature(text), "labelled string: {text}");
        }
    }
}
