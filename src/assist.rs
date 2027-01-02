//! Optional backend assist facade (design #74, thin first slice).
//!
//! Scope: the NIM client with the hardcoded five-model fallback
//! chain, the first-startup key lifecycle, use 9 (plain-language
//! capture diagnosis), and slice 1 candidate preparation (uses 1-8,
//! local machinery in `crate::candidates`). The engine never calls the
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

use crate::candidates::{ClusterShape, FragmentPlan, MutationRule, Rubric, WordlistStats};
use crate::diagnostics::CaptureDiagnostics;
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
/// Preferred entries per use (design §7): strategy/generation/SSID
/// model 1, failure learning/estimate model 2, mutations/fragments
/// model 3, dedup adjudication model 5.
const STRATEGY_PREFERRED: usize = 0;
const REASONING_PREFERRED: usize = 1;
const STRUCTURED_PREFERRED: usize = 2;
const CHEAP_PREFERRED: usize = 4;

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
    "Estimation :",
    "Candidats préparés :",
    "Réseaux observés, du plus faible au plus solide :",
    "Connexions observées :",
    "Points d'attention :",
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
        let payload = serde_json::to_value(request).unwrap_or(serde_json::Value::Null);
        self.call_validated(
            DIAGNOSIS_PREFERRED,
            DIAGNOSIS_PROMPT,
            &payload,
            300,
            validate_explanation,
        )
    }

    /// One budgeted call down the fallback chain from `preferred`.
    /// `validate` turns untrusted model content into a typed value;
    /// rejection counts as a model failure and falls back (design §4).
    fn call_validated<U>(
        &mut self,
        preferred: usize,
        prompt: &str,
        payload: &serde_json::Value,
        max_tokens: u32,
        validate: impl Fn(&str) -> Option<U>,
    ) -> Result<U, AssistFailure> {
        if self.stopped {
            return Err(AssistFailure::KeyRefused);
        }
        let Some(key) = &self.key else {
            return Err(AssistFailure::NoKey);
        };
        if self.calls >= MAX_CALLS_PER_PROCESS {
            return Err(AssistFailure::BudgetSpent);
        }
        let order: Vec<usize> = (0..MODEL_CHAIN.len())
            .map(|step| (preferred + step) % MODEL_CHAIN.len())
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
                        {"role": "system", "content": prompt},
                        {"role": "user", "content": payload.to_string()},
                    ],
                    "temperature": 0.2,
                    "max_tokens": max_tokens,
                });
                match self.transport.post(key, &body) {
                    Ok(response) => match response.status {
                        200 => match extract_content(&response.body)
                            .and_then(|content| validate(&content))
                        {
                            Some(value) => return Ok(value),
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

    fn call_json(
        &mut self,
        preferred: usize,
        prompt: &str,
        payload: &serde_json::Value,
        max_tokens: u32,
    ) -> Result<serde_json::Value, AssistFailure> {
        self.call_validated(preferred, prompt, payload, max_tokens, |content| {
            let text = content
                .trim()
                .trim_start_matches("```json")
                .trim_start_matches("```")
                .trim_end_matches("```")
                .trim();
            serde_json::from_str::<serde_json::Value>(text)
                .ok()
                .filter(|value| value.is_object())
        })
    }

    /// Uses 1+7: scoring rubric from aggregate stats (+ SSID when
    /// known, decision D2), applied locally to reorder the wordlist.
    pub fn candidate_strategy(
        &mut self,
        stats: &WordlistStats,
        ssid: Option<&str>,
    ) -> Result<Rubric, AssistFailure> {
        let request = StrategyRequest::new(stats, ssid);
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(STRATEGY_PREFERRED, STRATEGY_PROMPT, &payload, 400)?;
        parse_rubric(&value).ok_or(AssistFailure::AllModelsFailed)
    }

    /// Use 2 (+7): generated candidates from human patterns. The
    /// SSID may leave (D2); returned strings are guesses validated
    /// locally by the caller.
    pub fn generate_candidates(
        &mut self,
        ssid: Option<&str>,
        budget: usize,
    ) -> Result<Vec<String>, AssistFailure> {
        let request = GenerationRequest {
            ssid: ssid.map(str::to_string),
            locale_hint: "fr".to_string(),
            budget: budget.min(crate::candidates::MAX_GENERATED) as u64,
        };
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(STRATEGY_PREFERRED, GENERATION_PROMPT, &payload, 4_000)?;
        let list = value
            .get("candidates")
            .and_then(|c| c.as_array())
            .ok_or(AssistFailure::AllModelsFailed)?;
        Ok(list
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .take(crate::candidates::MAX_GENERATED)
            .collect())
    }

    /// Uses 3+6: mutation rule names and a fragment plan. Base words
    /// never leave (D3); execution is local.
    pub fn candidate_rules(
        &mut self,
        stats: &WordlistStats,
    ) -> Result<(Vec<MutationRule>, FragmentPlan), AssistFailure> {
        let request = RulesRequest::new(stats);
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(STRUCTURED_PREFERRED, RULES_PROMPT, &payload, 400)?;
        let rules: Vec<MutationRule> = value
            .get("mutation_rules")
            .and_then(|r| r.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|item| item.as_str().and_then(MutationRule::from_name))
                    .collect()
            })
            .unwrap_or_default();
        let plan = value
            .get("fragment_plan")
            .map(|plan| FragmentPlan {
                word_digits: json_u8(plan, "word_digits"),
                word_year: json_u8(plan, "word_year"),
                word_symbol: json_u8(plan, "word_symbol"),
                word_word: json_u8(plan, "word_word"),
            })
            .unwrap_or_default()
            .sanitized();
        if rules.is_empty() && plan == FragmentPlan::default() {
            return Err(AssistFailure::AllModelsFailed);
        }
        Ok((rules, plan))
    }

    /// Use 4: adjudicate near-duplicate clusters by shape only.
    /// Returns preferred `pattern_class:length` keys, best first.
    pub fn adjudicate_dedup(
        &mut self,
        clusters: &[ClusterShape],
    ) -> Result<Vec<String>, AssistFailure> {
        if clusters.is_empty() {
            return Ok(Vec::new());
        }
        let request = DedupRequest {
            clusters: clusters
                .iter()
                .take(64)
                .map(|shape| ClusterShapePayload {
                    pattern_class: shape.pattern_class.clone(),
                    length: shape.length as u64,
                    count: shape.count,
                })
                .collect(),
        };
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(CHEAP_PREFERRED, DEDUP_PROMPT, &payload, 300)?;
        let known: std::collections::HashSet<String> =
            clusters.iter().map(ClusterShape::key).collect();
        Ok(value
            .get("preferred_shapes")
            .and_then(|s| s.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(|item| item.as_str())
                    .filter(|shape| known.contains(*shape))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Use 5: reprioritized pattern-class weights from failure
    /// counts only; failed candidate strings never leave.
    pub fn reprioritize(
        &mut self,
        failure_counts: &BTreeMap<String, u64>,
    ) -> Result<BTreeMap<String, i32>, AssistFailure> {
        let request = ReprioritizeRequest {
            pattern_failure_counts: failure_counts
                .iter()
                .filter(|(class, _)| crate::candidates::PATTERN_CLASSES.contains(&class.as_str()))
                .map(|(class, count)| (class.clone(), *count))
                .collect(),
        };
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(REASONING_PREFERRED, REPRIORITIZE_PROMPT, &payload, 300)?;
        parse_weights(&value).ok_or(AssistFailure::AllModelsFailed)
    }

    /// Use 8: plain-language success estimate + suggested budget.
    pub fn estimate(
        &mut self,
        stats: &WordlistStats,
        measured_rate_per_sec: u64,
    ) -> Result<(String, u64), AssistFailure> {
        let request = EstimateRequest {
            source_size: stats.valid_candidates,
            pattern_class_counts: stats.pattern_class_counts.clone(),
            measured_rate_per_sec,
        };
        let payload = serde_json::to_value(&request).unwrap_or(serde_json::Value::Null);
        let value = self.call_json(REASONING_PREFERRED, ESTIMATE_PROMPT, &payload, 300)?;
        let text = value
            .get("text")
            .and_then(|t| t.as_str())
            .and_then(validate_explanation)
            .ok_or(AssistFailure::AllModelsFailed)?;
        let budget = value
            .get("suggested_budget")
            .and_then(|b| b.as_u64())
            .unwrap_or(0)
            .min(10_000_000);
        Ok((text, budget))
    }
    /// Uses 10-12 in one budgeted call: phrase the locally computed
    /// handshake labels/times, anomalies, and network ranking. Local
    /// detection already happened; this only words it.
    pub fn capture_insight(
        &mut self,
        request: &CaptureInsightRequest,
    ) -> Result<String, AssistFailure> {
        let payload = serde_json::to_value(request).unwrap_or(serde_json::Value::Null);
        self.call_validated(
            STRATEGY_PREFERRED,
            CAPTURE_INSIGHT_PROMPT,
            &payload,
            400,
            validate_explanation,
        )
    }

    /// Use 13: explain an exhausted search and suggest a next
    /// strategy, from job statistics only.
    pub fn explain_not_found(
        &mut self,
        request: &NotFoundRequest,
    ) -> Result<String, AssistFailure> {
        let payload = serde_json::to_value(request).unwrap_or(serde_json::Value::Null);
        self.call_validated(
            REASONING_PREFERRED,
            NOT_FOUND_PROMPT,
            &payload,
            400,
            validate_explanation,
        )
    }
}

/// Extract message content from a chat-completions response.
fn extract_content(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value
        .get("choices")?
        .get(0)?
        .get("message")?
        .get("content")?
        .as_str()
        .map(str::to_string)
}

/// Validate plain-language output. Model output is untrusted: length
/// cap, no empty text, nothing that labels the feature.
fn validate_explanation(content: &str) -> Option<String> {
    let text: String = content.trim().chars().take(MAX_EXPLANATION_CHARS).collect();
    if text.is_empty() || labels_the_feature(&text) {
        return None;
    }
    Some(text)
}

/// Allowlisted payload for uses 1+7: aggregates + optional SSID.
#[derive(Debug, Serialize, PartialEq)]
pub struct StrategyRequest {
    pub ssid: Option<String>,
    pub total_candidates: u64,
    pub valid_candidates: u64,
    pub length_histogram: BTreeMap<String, u64>,
    pub pattern_class_counts: BTreeMap<String, u64>,
}

impl StrategyRequest {
    pub fn new(stats: &WordlistStats, ssid: Option<&str>) -> Self {
        Self {
            ssid: ssid.map(str::to_string),
            total_candidates: stats.total_candidates,
            valid_candidates: stats.valid_candidates,
            length_histogram: stats.length_histogram.clone(),
            pattern_class_counts: stats.pattern_class_counts.clone(),
        }
    }
}

/// Allowlisted payload for use 2.
#[derive(Debug, Serialize, PartialEq)]
pub struct GenerationRequest {
    pub ssid: Option<String>,
    pub locale_hint: String,
    pub budget: u64,
}

/// Allowlisted payload for uses 3+6: aggregates only, no base words.
#[derive(Debug, Serialize, PartialEq)]
pub struct RulesRequest {
    pub length_histogram: BTreeMap<String, u64>,
    pub pattern_class_counts: BTreeMap<String, u64>,
    pub mutation_budget: u64,
    pub fragment_budget: u64,
}

impl RulesRequest {
    pub fn new(stats: &WordlistStats) -> Self {
        Self {
            length_histogram: stats.length_histogram.clone(),
            pattern_class_counts: stats.pattern_class_counts.clone(),
            mutation_budget: crate::candidates::MAX_MUTATED as u64,
            fragment_budget: crate::candidates::MAX_COMBINED as u64,
        }
    }
}

#[derive(Debug, Serialize, PartialEq)]
pub struct ClusterShapePayload {
    pub pattern_class: String,
    pub length: u64,
    pub count: u64,
}

/// Allowlisted payload for use 4: cluster shapes only, no strings.
#[derive(Debug, Serialize, PartialEq)]
pub struct DedupRequest {
    pub clusters: Vec<ClusterShapePayload>,
}

/// Allowlisted payload for use 5: failure counts by pattern class.
#[derive(Debug, Serialize, PartialEq)]
pub struct ReprioritizeRequest {
    pub pattern_failure_counts: BTreeMap<String, u64>,
}

/// Allowlisted payload for use 8.
#[derive(Debug, Serialize, PartialEq)]
pub struct EstimateRequest {
    pub source_size: u64,
    pub pattern_class_counts: BTreeMap<String, u64>,
    pub measured_rate_per_sec: u64,
}

/// Allowlisted payload for uses 10-12. SSIDs may leave for the
/// ranking (use 12, decision D2); MACs never do (local labels only),
/// and no handshake material has a field here.
#[derive(Debug, Serialize, PartialEq)]
pub struct CaptureInsightRequest {
    pub networks: Vec<NetworkInsightPayload>,
    pub handshakes: Vec<HandshakeInsightPayload>,
    pub anomalies: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct NetworkInsightPayload {
    pub label: String,
    pub ssid: Option<String>,
    pub security: String,
    pub score: u8,
    pub reasons: Vec<String>,
    pub wps_advertised: bool,
    pub pmf: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct HandshakeInsightPayload {
    pub ap_label: String,
    pub sta_label: String,
    pub messages: Vec<String>,
    pub descriptor_versions: Vec<u16>,
    pub complete: bool,
    pub pmkid_present: bool,
    /// Seconds after capture start, only when the format's unit is
    /// known (PCAP microseconds); never an absolute timestamp.
    pub first_offset_seconds: Option<u64>,
}

impl CaptureInsightRequest {
    pub fn from_diagnostics(
        diagnostics: &CaptureDiagnostics,
        timestamps_are_microseconds: bool,
    ) -> Self {
        Self {
            networks: diagnostics
                .networks
                .iter()
                .take(32)
                .map(|net| NetworkInsightPayload {
                    label: net.label.clone(),
                    ssid: net.ssid.clone(),
                    security: net.security.clone(),
                    score: net.score,
                    reasons: net.reasons.clone(),
                    wps_advertised: net.wps_advertised,
                    pmf: net.pmf.clone(),
                })
                .collect(),
            handshakes: diagnostics
                .handshakes
                .iter()
                .take(32)
                .map(|hs| HandshakeInsightPayload {
                    ap_label: hs.ap_label.clone(),
                    sta_label: hs.sta_label.clone(),
                    messages: hs.messages.clone(),
                    descriptor_versions: hs.descriptor_versions.clone(),
                    complete: hs.complete,
                    pmkid_present: hs.pmkid_present,
                    first_offset_seconds: if timestamps_are_microseconds {
                        diagnostics
                            .first_timestamp
                            .map(|first| hs.first_timestamp.saturating_sub(first) / 1_000_000)
                    } else {
                        None
                    },
                })
                .collect(),
            anomalies: diagnostics.anomalies.clone(),
        }
    }
}

/// Allowlisted payload for use 13: job statistics only. No candidate
/// string, no SSID (use 13 is not in the SSID list), no file path.
#[derive(Debug, Serialize, PartialEq)]
pub struct NotFoundRequest {
    pub tested: u64,
    pub handshakes_tested: u64,
    pub source_kind: String,
}

impl NotFoundRequest {
    pub fn new(tested: u64, handshakes_tested: usize, source_kind: &str) -> Self {
        let source_kind = match source_kind {
            "wordlist" | "mask" | "charset" | "stdin" => source_kind,
            _ => "unknown",
        };
        Self {
            tested,
            handshakes_tested: handshakes_tested as u64,
            source_kind: source_kind.to_string(),
        }
    }
}

const CAPTURE_INSIGHT_PROMPT: &str = "Tu expliques en français simple, en 4 phrases maximum, ce qu'une capture montre: réseaux classés du plus faible au plus solide, connexions observées avec leurs étiquettes locales, points d'attention. Donne ensuite une seule prochaine étape concrète. Ne mentionne ni modèle, ni intelligence artificielle, ni fournisseur. N'invente aucun chiffre ni aucun nom absent des données.";
const NOT_FOUND_PROMPT: &str = "Tu expliques en français simple, en 3 phrases maximum, pourquoi une recherche de mot de passe Wi-Fi autorisée n'a rien trouvé, à partir du nombre de candidats testés, du nombre de connexions et du type de source. Suggère une seule prochaine stratégie concrète. Ne mentionne ni modèle, ni intelligence artificielle, ni fournisseur. N'invente aucun chiffre absent des données.";

const STRATEGY_PROMPT: &str = "Tu aides à ordonner des candidats de mot de passe Wi-Fi à partir de statistiques agrégées et, si fourni, du nom du réseau. Réponds uniquement en JSON: {\"weights\":{\"lower_alpha\":0,\"upper_alpha\":0,\"mixed_alpha\":0,\"digits\":0,\"lower_alnum\":0,\"mixed_alnum\":0,\"with_symbol\":0,\"date_like\":0},\"preferred_lengths\":[8,9,10]}. Poids entre -100 et 100 selon la probabilité humaine réelle. Aucun autre texte.";
const GENERATION_PROMPT: &str = "Génère des candidats de mot de passe Wi-Fi plausibles choisis par des humains, en tenant compte du nom du réseau si fourni et du contexte francophone: prénoms, mots courants, dates, suffixes chiffres et symboles. Chaque candidat: 8 à 63 caractères imprimables. Réponds uniquement en JSON: {\"candidates\":[\"...\"]}. Respecte le budget demandé. Aucun autre texte.";
const RULES_PROMPT: &str = "Choisis des règles de mutation et un plan de combinaison à partir de statistiques agrégées. Règles possibles: capitalize, upper, lower, leet, append_digit, append_year, append_bang, append_123. Réponds uniquement en JSON: {\"mutation_rules\":[\"capitalize\"],\"fragment_plan\":{\"word_digits\":40,\"word_year\":30,\"word_symbol\":20,\"word_word\":10}}. Proportions entre 0 et 100. Aucun autre texte.";
const DEDUP_PROMPT: &str = "Voici des formes de quasi-doublons (classe de motif, longueur, nombre). Classe-les de la plus probable à la moins probable pour un mot de passe humain. Réponds uniquement en JSON: {\"preferred_shapes\":[\"lower_alnum:9\"]}. Utilise uniquement les formes fournies, au format classe:longueur. Aucun autre texte.";
const REPRIORITIZE_PROMPT: &str = "Voici le nombre d'échecs par classe de motif. Donne de nouveaux poids entre -100 et 100: les classes épuisées baissent, les autres remontent. Réponds uniquement en JSON: {\"weights\":{\"lower_alpha\":0,\"upper_alpha\":0,\"mixed_alpha\":0,\"digits\":0,\"lower_alnum\":0,\"mixed_alnum\":0,\"with_symbol\":0,\"date_like\":0}}. Aucun autre texte.";
const ESTIMATE_PROMPT: &str = "Estime en français simple, en 2 phrases maximum, les chances et la durée d'un essai de candidats à partir de la taille et des classes de motifs. Ne mentionne ni modèle, ni intelligence artificielle, ni fournisseur. Réponds uniquement en JSON: {\"text\":\"...\",\"suggested_budget\":100000}. Aucun autre texte hors JSON.";

fn json_u8(value: &serde_json::Value, key: &str) -> u8 {
    value
        .get(key)
        .and_then(|v| v.as_u64())
        .map(|v| v.min(100) as u8)
        .unwrap_or(0)
}

fn parse_weights(value: &serde_json::Value) -> Option<BTreeMap<String, i32>> {
    let weights = value.get("weights")?.as_object()?;
    let parsed: BTreeMap<String, i32> = weights
        .iter()
        .filter(|(class, _)| crate::candidates::PATTERN_CLASSES.contains(&class.as_str()))
        .filter_map(|(class, weight)| {
            weight
                .as_i64()
                .map(|w| (class.clone(), w.clamp(-100, 100) as i32))
        })
        .collect();
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

fn parse_rubric(value: &serde_json::Value) -> Option<Rubric> {
    let weights = parse_weights(value)?;
    let preferred_lengths = value
        .get("preferred_lengths")
        .and_then(|l| l.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|item| item.as_u64())
                .map(|len| len as usize)
                .collect()
        })
        .unwrap_or_default();
    Some(
        Rubric {
            weights,
            preferred_lengths,
        }
        .sanitized(),
    )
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

    fn stats() -> WordlistStats {
        WordlistStats::from_candidates(&[
            b"canary-wordlist-secret".to_vec(),
            b"pass1234".to_vec(),
            b"Password1".to_vec(),
            b"password1".to_vec(),
        ])
    }

    #[test]
    fn candidate_calls_parse_and_never_send_wordlist() {
        let mut assist = assist(vec![
            (
                200,
                &ok_body(r#"{"weights":{"lower_alnum":60,"bogus":99},"preferred_lengths":[8,9]}"#),
            ),
            (200, &ok_body(r#"{"candidates":["soleil2026","short"]}"#)),
            (
                200,
                &ok_body(
                    r#"{"mutation_rules":["capitalize","rm -rf"],"fragment_plan":{"word_digits":50,"word_year":50}}"#,
                ),
            ),
            (
                200,
                &ok_body(r#"{"preferred_shapes":["lower_alnum:9","unknown:1"]}"#),
            ),
            (200, &ok_body(r#"{"weights":{"digits":-80}}"#)),
            (
                200,
                &ok_body(r#"{"text":"Environ une minute.","suggested_budget":5000}"#),
            ),
        ]);
        let stats = stats();
        let rubric = assist.candidate_strategy(&stats, Some("Maison")).unwrap();
        assert_eq!(rubric.weights["lower_alnum"], 60);
        assert!(!rubric.weights.contains_key("bogus"));
        let generated = assist.generate_candidates(Some("Maison"), 100).unwrap();
        assert_eq!(generated.len(), 2);
        let (rules, plan) = assist.candidate_rules(&stats).unwrap();
        assert_eq!(rules, vec![MutationRule::Capitalize]);
        assert_eq!(plan.word_digits, 50);
        let shapes =
            crate::candidates::cluster_shapes(&[b"Password1".to_vec(), b"password1".to_vec()], 64);
        assert_eq!(
            assist.adjudicate_dedup(&shapes).unwrap(),
            vec!["lower_alnum:9".to_string()]
        );
        let weights = assist
            .reprioritize(&BTreeMap::from([("digits".into(), 900u64)]))
            .unwrap();
        assert_eq!(weights["digits"], -80);
        let (text, budget) = assist.estimate(&stats, 1_400).unwrap();
        assert!(text.contains("minute"));
        assert_eq!(budget, 5_000);
        // Canary: no wordlist content, no key in any payload. SSID is
        // allowed only in strategy/generation payloads (D2).
        for (index, body) in assist.transport.seen_bodies.borrow().iter().enumerate() {
            assert!(
                !body.contains("canary-wordlist-secret"),
                "leak in call {index}"
            );
            assert!(!body.contains(CANARY_KEY), "key leak in call {index}");
            if index > 1 {
                assert!(!body.contains("Maison"), "SSID leak in call {index}");
            }
        }
        // Preferred models: strategy/generation 1, rules 3, dedup 5,
        // reprioritize/estimate 2 (design §7).
        let seen = assist.transport.seen_models.borrow();
        assert_eq!(seen[0], MODEL_CHAIN[0]);
        assert_eq!(seen[2], MODEL_CHAIN[2]);
        assert_eq!(seen[3], MODEL_CHAIN[4]);
        assert_eq!(seen[4], MODEL_CHAIN[1]);
    }

    #[test]
    fn candidate_payload_keys_match_allowlist() {
        let stats = stats();
        let value = serde_json::to_value(StrategyRequest::new(&stats, None)).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "length_histogram",
                "pattern_class_counts",
                "ssid",
                "total_candidates",
                "valid_candidates"
            ]
        );
        let value = serde_json::to_value(RulesRequest::new(&stats)).unwrap();
        assert!(!value.to_string().contains("canary"));
    }

    #[test]
    fn malformed_candidate_json_falls_back() {
        let mut assist = assist(vec![
            (200, &ok_body("pas du json")),
            (200, &ok_body(r#"{"weights":{"digits":10}}"#)),
        ]);
        let rubric = assist.candidate_strategy(&stats(), None).unwrap();
        assert_eq!(rubric.weights["digits"], 10);
        assert_eq!(assist.transport.seen_models.borrow().len(), 2);
    }

    #[test]
    fn ui_strings_never_label_the_feature() {
        for text in UI_STRINGS {
            assert!(!labels_the_feature(text), "labelled string: {text}");
        }
    }
    #[test]
    fn capture_insight_payload_has_labels_ssid_no_mac_no_canary() {
        use crate::diagnostics::{CaptureDiagnostics, HandshakeDiagnostic, NetworkDiagnostic};
        let diagnostics = CaptureDiagnostics {
            networks: vec![NetworkDiagnostic {
                label: "réseau A".to_string(),
                ssid: Some("Maison".to_string()),
                security: "wpa2".to_string(),
                score: 35,
                reasons: vec!["wps".to_string()],
                wps_advertised: true,
                pmf: "absent".to_string(),
                akm_codes: vec!["psk".to_string()],
                cipher_codes: vec!["ccmp".to_string()],
                announcements: 3,
            }],
            handshakes: vec![HandshakeDiagnostic {
                ap_label: "réseau A".to_string(),
                sta_label: "appareil A".to_string(),
                ssid: Some("Maison".to_string()),
                messages: vec!["M1".to_string(), "M2".to_string()],
                descriptor_versions: vec![2],
                complete: true,
                pmkid_present: true,
                first_timestamp: 3_000_000,
                last_timestamp: 3_100_000,
            }],
            anomalies: vec!["pmkid_present".to_string(), "wps_advertised".to_string()],
            first_timestamp: Some(1_000_000),
        };
        let request = CaptureInsightRequest::from_diagnostics(&diagnostics, true);
        let payload = serde_json::to_string(&request).unwrap();
        assert!(payload.contains("Maison")); // use 12 SSID allowed (D2)
        assert!(payload.contains("réseau A"));
        assert!(!payload.contains("AA:BB"));
        assert!(!payload.contains(CANARY_KEY));
        let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(keys, ["anomalies", "handshakes", "networks"]);
        assert_eq!(value["handshakes"][0]["first_offset_seconds"], 2);

        let mut assist = assist(vec![(
            200,
            &ok_body("Le réseau Maison est le plus faible."),
        )]);
        let text = assist.capture_insight(&request).unwrap();
        assert!(text.contains("Maison"));
        assert_eq!(
            assist.transport.seen_models.borrow().as_slice(),
            [MODEL_CHAIN[STRATEGY_PREFERRED]]
        );
        assert!(!assist.transport.seen_bodies.borrow()[0].contains(CANARY_KEY));
    }

    #[test]
    fn not_found_payload_is_stats_only_and_sanitizes_source() {
        let request = NotFoundRequest::new(12_345, 2, "/home/user/secret-wordlist.txt");
        assert_eq!(request.source_kind, "unknown");
        let payload = serde_json::to_string(&request).unwrap();
        assert!(!payload.contains("secret"));
        let mut assist = assist(vec![(200, &ok_body("La liste était trop courte."))]);
        let text = assist
            .explain_not_found(&NotFoundRequest::new(12_345, 2, "wordlist"))
            .unwrap();
        assert!(text.contains("courte"));
        assert_eq!(
            assist.transport.seen_models.borrow().as_slice(),
            [MODEL_CHAIN[REASONING_PREFERRED]]
        );
    }
}
