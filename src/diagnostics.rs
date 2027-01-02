//! Local capture diagnostics (issue #74, slice 2, uses 10-12).
//!
//! Detection is entirely local and deterministic: networks announced by
//! beacons/probe responses, their advertised security, anomalies
//! (PMKID presence, WPS, weak AKM/cipher), and EAPOL handshake pairs
//! with local labels instead of MAC addresses. Nothing here calls the
//! network; the assist facade only phrases these facts afterwards.
//! Handshake material (PMKID value, nonces, MIC) is never retained:
//! only presence flags and message classes.

use std::collections::{BTreeSet, HashMap};

use crate::capture::extract_from_packet;

/// Caps against hostile captures (design: bounded everything).
const MAX_NETWORKS: usize = 1_024;
const MAX_PAIRS: usize = 1_024;
const MAX_RENDERED: usize = 20;

/// One announced network, ranked by advertised security.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDiagnostic {
    /// Local label ("réseau A"), never a MAC address.
    pub label: String,
    /// Announced SSID when printable and not hidden.
    pub ssid: Option<String>,
    /// Security code: open/wep/wpa/wpa2/wpa3/wpa2_wpa3/enterprise/unknown.
    pub security: String,
    /// Local strength score 0-100, higher is stronger.
    pub score: u8,
    /// Reason codes explaining the score (weakest factors first).
    pub reasons: Vec<String>,
    pub wps_advertised: bool,
    /// Protected management frames: required/capable/absent/unknown.
    pub pmf: String,
    pub akm_codes: Vec<String>,
    pub cipher_codes: Vec<String>,
    pub announcements: u64,
}

/// One EAPOL pair observed in the capture (use 10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeDiagnostic {
    pub ap_label: String,
    pub sta_label: String,
    pub ssid: Option<String>,
    /// Message classes seen, subset of M1..M4 in order.
    pub messages: Vec<String>,
    pub descriptor_versions: Vec<u16>,
    /// M2 plus M1 or M3: verifiable shape.
    pub complete: bool,
    /// A PMKID was present in key data (value never retained).
    pub pmkid_present: bool,
    pub first_timestamp: u64,
    pub last_timestamp: u64,
}

/// Everything slice 2 computed locally from one capture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CaptureDiagnostics {
    /// Networks weakest-first (use 12).
    pub networks: Vec<NetworkDiagnostic>,
    pub handshakes: Vec<HandshakeDiagnostic>,
    /// Anomaly codes (use 11), sorted and deduplicated.
    pub anomalies: Vec<String>,
    pub first_timestamp: Option<u64>,
}

impl CaptureDiagnostics {
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.handshakes.is_empty() && self.anomalies.is_empty()
    }

    /// Plain-language local rendering. `timestamps_are_microseconds`
    /// is true for PCAP; PCAPNG timestamps are raw ticks whose unit
    /// this reader does not resolve, so offsets stay in ticks there
    /// instead of inventing seconds.
    pub fn render(&self, timestamps_are_microseconds: bool) -> String {
        let mut out = String::new();
        if !self.networks.is_empty() {
            out.push_str("Réseaux observés, du plus faible au plus solide :\n");
            for net in self.networks.iter().take(MAX_RENDERED) {
                let name = net.ssid.as_deref().unwrap_or("(nom masqué)");
                out.push_str(&format!(
                    "  {} « {} » : {} (solidité {}/100)",
                    net.label,
                    name,
                    security_label(&net.security),
                    net.score
                ));
                if net.wps_advertised {
                    out.push_str(", WPS annoncé");
                }
                if !net.reasons.is_empty() {
                    let reasons: Vec<&str> = net.reasons.iter().map(|r| reason_label(r)).collect();
                    out.push_str(&format!(" — {}", reasons.join(", ")));
                }
                out.push('\n');
            }
            if self.networks.len() > MAX_RENDERED {
                out.push_str(&format!(
                    "  … et {} autres réseaux\n",
                    self.networks.len() - MAX_RENDERED
                ));
            }
        }
        if !self.handshakes.is_empty() {
            out.push_str("Connexions observées :\n");
            for hs in self.handshakes.iter().take(MAX_RENDERED) {
                let offset = self
                    .first_timestamp
                    .map(|first| hs.first_timestamp.saturating_sub(first))
                    .unwrap_or(0);
                let when = if timestamps_are_microseconds {
                    format!("à +{} s", offset / 1_000_000)
                } else {
                    format!("au repère +{offset}")
                };
                let name = hs.ssid.as_deref().unwrap_or("(nom inconnu)");
                out.push_str(&format!(
                    "  {} ↔ {} « {} » {} : {} {}",
                    hs.ap_label,
                    hs.sta_label,
                    name,
                    when,
                    hs.messages.join("+"),
                    if hs.complete {
                        "(complet)"
                    } else {
                        "(incomplet)"
                    }
                ));
                if hs.pmkid_present {
                    out.push_str(", PMKID présent");
                }
                out.push('\n');
            }
        }
        if !self.anomalies.is_empty() {
            let labels: Vec<&str> = self.anomalies.iter().map(|a| anomaly_label(a)).collect();
            out.push_str(&format!("Points d'attention : {}\n", labels.join(" ; ")));
        }
        out
    }
}

fn security_label(code: &str) -> &str {
    match code {
        "open" => "ouvert, sans mot de passe",
        "wep" => "WEP, dépassé",
        "wpa" => "WPA première génération",
        "wpa2" => "WPA2",
        "wpa3" => "WPA3",
        "wpa2_wpa3" => "WPA2/WPA3 mixte",
        "enterprise" => "entreprise (802.1X)",
        "owe" => "OWE, chiffré sans mot de passe",
        _ => "sécurité non identifiée",
    }
}

fn reason_label(code: &str) -> &str {
    match code {
        "open_network" => "aucun chiffrement",
        "wep" => "WEP se casse en quelques minutes",
        "tkip" => "chiffrement TKIP dépassé",
        "wpa1" => "ancienne génération WPA",
        "wps" => "WPS annoncé",
        "pmf_absent" => "trames de gestion non protégées",
        "pmf_required" => "trames de gestion protégées",
        "sae" => "SAE (WPA3)",
        "owe" => "chiffrement opportuniste, pas d'authentification",
        "transition_mode" => "mode transition WPA2/WPA3",
        "enterprise_akm" => "authentification entreprise",
        "hidden_ssid" => "nom masqué (ne protège pas)",
        _ => "point à vérifier",
    }
}

fn anomaly_label(code: &str) -> &str {
    match code {
        "pmkid_present" => "un PMKID circule, testable hors ligne sans appareil connecté",
        "wps_advertised" => "WPS annoncé sur au moins un réseau",
        "open_network" => "au moins un réseau ouvert",
        "wep_network" => "au moins un réseau en WEP",
        "tkip_cipher" => "chiffrement TKIP encore proposé",
        "descriptor_v1" => "handshake ancienne génération (TKIP)",
        "fast_transition" => "itinérance rapide 802.11r présente",
        "incomplete_handshake" => "connexion incomplète dans la capture",
        _ => "point à vérifier",
    }
}

#[derive(Default)]
struct NetworkState {
    ssid: Option<String>,
    privacy: bool,
    rsn: Option<SuiteInfo>,
    wpa: Option<SuiteInfo>,
    wps: bool,
    announcements: u64,
}

#[derive(Default, Clone)]
struct SuiteInfo {
    akms: BTreeSet<u8>,
    ciphers: BTreeSet<u8>,
    pmf_capable: bool,
    pmf_required: bool,
}

#[derive(Default)]
struct PairState {
    messages: BTreeSet<&'static str>,
    versions: BTreeSet<u16>,
    pmkid: bool,
    fast_transition: bool,
    first: u64,
    last: u64,
}

/// Streaming local analyzer: feed every record, then finish.
#[derive(Default)]
pub struct DiagnosticsAnalyzer {
    networks: HashMap<[u8; 6], NetworkState>,
    network_order: Vec<[u8; 6]>,
    pairs: HashMap<([u8; 6], [u8; 6]), PairState>,
    pair_order: Vec<([u8; 6], [u8; 6])>,
    first_timestamp: Option<u64>,
}

impl DiagnosticsAnalyzer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, link_type: u32, payload: &[u8], timestamp: u64) {
        if self.first_timestamp.is_none() {
            self.first_timestamp = Some(timestamp);
        }
        if let Some((bssid, state)) = parse_announcement(link_type, payload)
            && (self.networks.len() < MAX_NETWORKS || self.networks.contains_key(&bssid))
        {
            if !self.networks.contains_key(&bssid) {
                self.network_order.push(bssid);
            }
            let entry = self.networks.entry(bssid).or_default();
            entry.announcements += 1;
            if entry.ssid.is_none() {
                entry.ssid = state.ssid;
            }
            entry.privacy |= state.privacy;
            merge_suites(&mut entry.rsn, state.rsn);
            merge_suites(&mut entry.wpa, state.wpa);
            entry.wps |= state.wps;
        }
        if let Some(cand) = extract_from_packet(link_type, payload)
            && message_class(cand.key_info).is_some()
        {
            let pair = if cand.mac_a <= cand.mac_b {
                (cand.mac_a, cand.mac_b)
            } else {
                (cand.mac_b, cand.mac_a)
            };
            if self.pairs.len() < MAX_PAIRS || self.pairs.contains_key(&pair) {
                if !self.pairs.contains_key(&pair) {
                    self.pair_order.push(pair);
                }
                let entry = self.pairs.entry(pair).or_insert_with(|| PairState {
                    first: timestamp,
                    last: timestamp,
                    ..PairState::default()
                });
                entry.first = entry.first.min(timestamp);
                entry.last = entry.last.max(timestamp);
                if let Some(message) = message_class(cand.key_info) {
                    entry.messages.insert(message);
                }
                entry.versions.insert(cand.key_descriptor_version());
                entry.fast_transition |= cand.fast_transition;
                if !entry.pmkid {
                    entry.pmkid = pmkid_present(&cand.eapol);
                }
            }
        }
    }

    pub fn finish(self) -> CaptureDiagnostics {
        let mut anomalies: BTreeSet<String> = BTreeSet::new();
        let mut ap_labels: HashMap<[u8; 6], String> = HashMap::new();
        let mut networks: Vec<NetworkDiagnostic> = Vec::new();
        for (index, bssid) in self.network_order.iter().enumerate() {
            let state = &self.networks[bssid];
            let label = format!("réseau {}", label_suffix(index));
            ap_labels.insert(*bssid, label.clone());
            let (security, score, reasons, akms, ciphers, pmf) = assess(state);
            if state.wps {
                anomalies.insert("wps_advertised".to_string());
            }
            match security.as_str() {
                "open" => {
                    anomalies.insert("open_network".to_string());
                }
                "wep" => {
                    anomalies.insert("wep_network".to_string());
                }
                _ => {}
            }
            if ciphers.iter().any(|c| c == "tkip") {
                anomalies.insert("tkip_cipher".to_string());
            }
            networks.push(NetworkDiagnostic {
                label,
                ssid: state.ssid.clone(),
                security,
                score,
                reasons,
                wps_advertised: state.wps,
                pmf,
                akm_codes: akms,
                cipher_codes: ciphers,
                announcements: state.announcements,
            });
        }
        networks.sort_by(|a, b| {
            a.score
                .cmp(&b.score)
                .then_with(|| a.ssid.cmp(&b.ssid))
                .then_with(|| a.label.cmp(&b.label))
        });

        let mut sta_labels: HashMap<[u8; 6], String> = HashMap::new();
        let mut handshakes = Vec::new();
        for pair in &self.pair_order {
            let state = &self.pairs[pair];
            // The AP is the endpoint that announced a network, when known.
            let (ap, sta) =
                if self.networks.contains_key(&pair.1) && !self.networks.contains_key(&pair.0) {
                    (pair.1, pair.0)
                } else {
                    (pair.0, pair.1)
                };
            let ap_label = ap_labels
                .get(&ap)
                .cloned()
                .unwrap_or_else(|| "réseau inconnu".to_string());
            let sta_index = sta_labels.len();
            let sta_label = sta_labels
                .entry(sta)
                .or_insert_with(|| format!("appareil {}", label_suffix(sta_index)))
                .clone();
            let complete = state.messages.contains("M2")
                && (state.messages.contains("M1") || state.messages.contains("M3"));
            if state.pmkid {
                anomalies.insert("pmkid_present".to_string());
            }
            if state.versions.contains(&1) {
                anomalies.insert("descriptor_v1".to_string());
            }
            if state.fast_transition {
                anomalies.insert("fast_transition".to_string());
            }
            if !complete {
                anomalies.insert("incomplete_handshake".to_string());
            }
            handshakes.push(HandshakeDiagnostic {
                ap_label,
                sta_label,
                ssid: self.networks.get(&ap).and_then(|n| n.ssid.clone()),
                messages: state.messages.iter().map(|m| m.to_string()).collect(),
                descriptor_versions: state.versions.iter().copied().collect(),
                complete,
                pmkid_present: state.pmkid,
                first_timestamp: state.first,
                last_timestamp: state.last,
            });
        }

        CaptureDiagnostics {
            networks,
            handshakes,
            anomalies: anomalies.into_iter().collect(),
            first_timestamp: self.first_timestamp,
        }
    }
}

/// Conservative merge across announcements: union of suites, so a
/// later weak announcement cannot be hidden by an earlier strong one
/// (or the reverse). PMF-required only sticks when every RSN
/// announcement requires it.
fn merge_suites(slot: &mut Option<SuiteInfo>, incoming: Option<SuiteInfo>) {
    match (slot.as_mut(), incoming) {
        (_, None) => {}
        (None, Some(info)) => *slot = Some(info),
        (Some(existing), Some(info)) => {
            existing.akms.extend(info.akms);
            existing.ciphers.extend(info.ciphers);
            existing.pmf_capable |= info.pmf_capable;
            existing.pmf_required &= info.pmf_required;
        }
    }
}

fn label_suffix(index: usize) -> String {
    // A..Z, then A1..Z1, ... local labels only.
    let letter = (b'A' + (index % 26) as u8) as char;
    if index < 26 {
        letter.to_string()
    } else {
        format!("{letter}{}", index / 26)
    }
}

fn message_class(key_info: u16) -> Option<&'static str> {
    if key_info & 0x0008 == 0 {
        return None; // group-key frame
    }
    let ack = key_info & 0x0080 != 0;
    let mic = key_info & 0x0100 != 0;
    let secure = key_info & 0x0200 != 0;
    let install = key_info & 0x0040 != 0;
    match (ack, mic, secure, install) {
        (true, false, _, _) => Some("M1"),
        (false, true, false, _) => Some("M2"),
        (true, true, _, true) => Some("M3"),
        (false, true, true, _) => Some("M4"),
        _ => None,
    }
}

/// PMKID presence in EAPOL key data: PMKID KDE (vendor element
/// 00-0F-AC type 4) or the PMKID list of an RSN element. The value
/// itself is never copied out.
fn pmkid_present(eapol: &[u8]) -> bool {
    // EAPOL header 4 + fixed body 95, key_data_length at body 93..95.
    if eapol.len() < 4 + 95 {
        return false;
    }
    let body = &eapol[4..];
    let key_data_len = u16::from_be_bytes([body[93], body[94]]) as usize;
    let Some(key_data) = body.get(95..95usize.saturating_add(key_data_len)) else {
        return false;
    };
    let mut i = 0;
    while i + 2 <= key_data.len() {
        let (tag, len) = (key_data[i], key_data[i + 1] as usize);
        let Some(end) = i.checked_add(2).and_then(|v| v.checked_add(len)) else {
            return false;
        };
        if end > key_data.len() {
            return false;
        }
        let ie = &key_data[i + 2..end];
        match tag {
            221 if ie.len() >= 4 && ie[..3] == [0x00, 0x0F, 0xAC] && ie[3] == 4 => {
                return ie.len() >= 4 + 16;
            }
            48 => {
                if let Some(info) = parse_rsn(ie)
                    && info.pmkid_count > 0
                {
                    return true;
                }
            }
            _ => {}
        }
        i = end;
    }
    false
}

struct RsnParsed {
    suites: SuiteInfo,
    pmkid_count: usize,
}

fn parse_rsn(ie: &[u8]) -> Option<RsnParsed> {
    // version(2) group cipher(4) pairwise count(2 LE) suites(4 each)
    // AKM count(2 LE) suites(4 each) RSN caps(2) PMKID count(2) list...
    let count_at = |at: usize| -> Option<usize> {
        ie.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
    };
    let mut suites = SuiteInfo::default();
    if let Some(group) = ie.get(2..6)
        && group[..3] == [0x00, 0x0F, 0xAC]
    {
        suites.ciphers.insert(group[3]);
    }
    let pairwise = count_at(6)?;
    for n in 0..pairwise.min(16) {
        if let Some(suite) = ie.get(8 + n * 4..12 + n * 4)
            && suite[..3] == [0x00, 0x0F, 0xAC]
        {
            suites.ciphers.insert(suite[3]);
        }
    }
    let akm_at = 8usize.checked_add(pairwise.checked_mul(4)?)?;
    let akms = count_at(akm_at)?;
    for n in 0..akms.min(16) {
        let at = akm_at + 2 + n * 4;
        if let Some(suite) = ie.get(at..at + 4)
            && suite[..3] == [0x00, 0x0F, 0xAC]
        {
            suites.akms.insert(suite[3]);
        }
    }
    let caps_at = akm_at + 2 + akms * 4;
    if let Some(caps) = ie.get(caps_at..caps_at + 2) {
        let caps = u16::from_le_bytes([caps[0], caps[1]]);
        suites.pmf_capable = caps & 0x0080 != 0;
        suites.pmf_required = caps & 0x0040 != 0;
    }
    let pmkid_count = count_at(caps_at + 2).unwrap_or(0);
    Some(RsnParsed {
        suites,
        pmkid_count,
    })
}

fn parse_announcement(link_type: u32, payload: &[u8]) -> Option<([u8; 6], NetworkState)> {
    let bytes = match link_type {
        127 => {
            if payload.len() < 8 {
                return None;
            }
            let hdr_len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
            if hdr_len < 8 {
                return None;
            }
            payload.get(hdr_len..)?
        }
        105 => payload,
        _ => return None,
    };
    if bytes.len() < 36 {
        return None;
    }
    let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
    if (fc >> 2) & 0x3 != 0 {
        return None;
    }
    let subtype = (fc >> 4) & 0xF;
    if subtype != 8 && subtype != 5 {
        return None;
    }
    let bssid: [u8; 6] = bytes[16..22].try_into().ok()?;
    let capability = u16::from_le_bytes([bytes[34], bytes[35]]);
    let mut state = NetworkState {
        privacy: capability & 0x0010 != 0,
        ..NetworkState::default()
    };
    let ies = &bytes[36..];
    let mut i = 0;
    while i + 2 <= ies.len() {
        let (tag, len) = (ies[i], ies[i + 1] as usize);
        let Some(end) = i.checked_add(2).and_then(|v| v.checked_add(len)) else {
            break;
        };
        if end > ies.len() {
            break;
        }
        let ie = &ies[i + 2..end];
        match tag {
            0 => {
                if !ie.is_empty() && ie.len() <= 32 && !ie.iter().all(|b| *b == 0) {
                    let text = String::from_utf8_lossy(ie).trim().to_string();
                    if !text.is_empty() && text.chars().all(|c| !c.is_control()) {
                        state.ssid = Some(text);
                    }
                }
            }
            48 => {
                if let Some(parsed) = parse_rsn(ie) {
                    state.rsn = Some(parsed.suites);
                }
            }
            221 if ie.len() >= 4 && ie[..3] == [0x00, 0x50, 0xF2] => match ie[3] {
                1 => {
                    // WPA vendor element: same suite layout as RSN
                    // after the 4-byte OUI+type.
                    if let Some(parsed) = parse_rsn(&ie[4..]) {
                        state.wpa = Some(parsed.suites);
                    }
                }
                4 => state.wps = true,
                _ => {}
            },
            _ => {}
        }
        i = end;
    }
    Some((bssid, state))
}

fn akm_code(akm: u8) -> &'static str {
    match akm {
        1 | 5 | 11 | 12 => "enterprise",
        2 => "psk",
        3 | 4 | 9 | 13 => "fast_transition",
        6 => "psk_sha256",
        8 | 24 => "sae",
        18 => "owe",
        _ => "other",
    }
}

fn cipher_code(cipher: u8) -> &'static str {
    match cipher {
        1 | 5 => "wep",
        2 => "tkip",
        4 | 10 => "ccmp",
        6 | 11 | 12 | 13 => "bip",
        8 | 9 => "gcmp",
        _ => "other",
    }
}

/// Local deterministic ranking (use 12). The model only phrases it.
fn assess(state: &NetworkState) -> (String, u8, Vec<String>, Vec<String>, Vec<String>, String) {
    let mut reasons: Vec<String> = Vec::new();
    let suites = state.rsn.as_ref().or(state.wpa.as_ref());
    let akm_codes: Vec<String> = suites
        .map(|s| {
            s.akms
                .iter()
                .map(|a| akm_code(*a).to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();
    let cipher_codes: Vec<String> = suites
        .map(|s| {
            s.ciphers
                .iter()
                .map(|c| cipher_code(*c).to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();
    let pmf = match suites {
        Some(s) if s.pmf_required => "required",
        Some(s) if s.pmf_capable => "capable",
        Some(_) => "absent",
        None => "unknown",
    }
    .to_string();

    let has = |code: &str| akm_codes.iter().any(|a| a == code);
    let (security, mut score): (&str, i32) = if state.rsn.is_none() && state.wpa.is_none() {
        if state.privacy {
            reasons.push("wep".to_string());
            ("wep", 5)
        } else {
            reasons.push("open_network".to_string());
            ("open", 0)
        }
    } else if has("sae") && (has("psk") || has("psk_sha256")) {
        reasons.push("transition_mode".to_string());
        ("wpa2_wpa3", 65)
    } else if has("owe") && !has("sae") {
        reasons.push("owe".to_string());
        ("owe", 60)
    } else if has("sae") {
        reasons.push("sae".to_string());
        ("wpa3", 85)
    } else if has("enterprise") && !has("psk") && !has("psk_sha256") {
        reasons.push("enterprise_akm".to_string());
        ("enterprise", 75)
    } else if state.rsn.is_some() {
        ("wpa2", 55)
    } else {
        reasons.push("wpa1".to_string());
        ("wpa", 25)
    };
    if cipher_codes.iter().any(|c| c == "tkip") {
        reasons.push("tkip".to_string());
        score -= 20;
    }
    if cipher_codes.iter().any(|c| c == "wep") && security != "wep" {
        reasons.push("wep".to_string());
        score -= 25;
    }
    if state.wps {
        reasons.push("wps".to_string());
        score -= 15;
    }
    match pmf.as_str() {
        "required" => {
            reasons.push("pmf_required".to_string());
            score += 10;
        }
        "capable" => score += 5,
        "absent" if state.rsn.is_some() => {
            reasons.push("pmf_absent".to_string());
            score -= 5;
        }
        _ => {}
    }
    if state.ssid.is_none() {
        reasons.push("hidden_ssid".to_string());
    }
    (
        security.to_string(),
        score.clamp(0, 100) as u8,
        reasons,
        akm_codes,
        cipher_codes,
        pmf,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beacon(bssid: [u8; 6], ssid: &[u8], privacy: bool, ies: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x80, 0x00];
        frame.extend_from_slice(&[0u8; 2]); // duration
        frame.extend_from_slice(&[0xFF; 6]); // addr1 broadcast
        frame.extend_from_slice(&bssid); // addr2
        frame.extend_from_slice(&bssid); // addr3
        frame.extend_from_slice(&[0u8; 2]); // seq
        frame.extend_from_slice(&[0u8; 8]); // timestamp
        frame.extend_from_slice(&100u16.to_le_bytes()); // interval
        let capability: u16 = if privacy { 0x0011 } else { 0x0001 };
        frame.extend_from_slice(&capability.to_le_bytes());
        frame.push(0);
        frame.push(ssid.len() as u8);
        frame.extend_from_slice(ssid);
        frame.extend_from_slice(ies);
        frame
    }

    fn rsn_ie(akm: u8, cipher: u8, pmf_required: bool) -> Vec<u8> {
        let mut ie = vec![48, 0];
        ie.extend_from_slice(&1u16.to_le_bytes()); // version
        ie.extend_from_slice(&[0x00, 0x0F, 0xAC, cipher]); // group
        ie.extend_from_slice(&1u16.to_le_bytes());
        ie.extend_from_slice(&[0x00, 0x0F, 0xAC, cipher]); // pairwise
        ie.extend_from_slice(&1u16.to_le_bytes());
        ie.extend_from_slice(&[0x00, 0x0F, 0xAC, akm]);
        let caps: u16 = if pmf_required { 0x00C0 } else { 0 };
        ie.extend_from_slice(&caps.to_le_bytes());
        ie[1] = (ie.len() - 2) as u8;
        ie
    }

    fn wps_ie() -> Vec<u8> {
        vec![221, 4, 0x00, 0x50, 0xF2, 0x04]
    }

    #[test]
    fn ranks_open_and_wps_below_wpa3() {
        let mut analyzer = DiagnosticsAnalyzer::new();
        let ap3 = [0x02, 0, 0, 0, 0, 3];
        let ap_open = [0x02, 0, 0, 0, 0, 1];
        let ap_wps = [0x02, 0, 0, 0, 0, 2];
        analyzer.feed(
            105,
            &beacon(ap3, b"StrongNet", true, &rsn_ie(8, 4, true)),
            0,
        );
        analyzer.feed(105, &beacon(ap_open, b"CafeOuvert", false, &[]), 1);
        let mut ies = rsn_ie(2, 4, false);
        ies.extend(wps_ie());
        analyzer.feed(105, &beacon(ap_wps, b"Maison", true, &ies), 2);
        let diag = analyzer.finish();
        let order: Vec<&str> = diag
            .networks
            .iter()
            .map(|n| n.ssid.as_deref().unwrap())
            .collect();
        assert_eq!(order, ["CafeOuvert", "Maison", "StrongNet"]);
        assert!(diag.anomalies.contains(&"open_network".to_string()));
        assert!(diag.anomalies.contains(&"wps_advertised".to_string()));
        let rendered = diag.render(true);
        assert!(rendered.contains("CafeOuvert"));
        assert!(!rendered.contains("02:00"));
    }

    #[test]
    fn tkip_and_wep_are_named() {
        let mut analyzer = DiagnosticsAnalyzer::new();
        analyzer.feed(
            105,
            &beacon([0x02, 0, 0, 0, 0, 9], b"Vieux", true, &rsn_ie(2, 2, false)),
            0,
        );
        analyzer.feed(105, &beacon([0x02, 0, 0, 0, 0, 8], b"WepNet", true, &[]), 1);
        let diag = analyzer.finish();
        assert!(diag.anomalies.contains(&"tkip_cipher".to_string()));
        assert!(diag.anomalies.contains(&"wep_network".to_string()));
        assert_eq!(diag.networks[0].security, "wep");
    }

    #[test]
    fn malformed_ies_do_not_panic() {
        let mut analyzer = DiagnosticsAnalyzer::new();
        let frame = beacon(
            [0x02, 0, 0, 0, 0, 7],
            b"X",
            true,
            &[48, 200, 1, 2, 221, 3, 0x00, 0x50],
        );
        analyzer.feed(105, &frame, 0);
        analyzer.feed(105, &[0x80], 1);
        analyzer.feed(127, &[0, 0, 0xFF, 0xFF], 2);
        let diag = analyzer.finish();
        assert_eq!(diag.networks.len(), 1);
    }
    fn eapol_data(ap: [u8; 6], sta: [u8; 6], key_info: u16, key_data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x08, 0x01]; // data, ToDS
        frame.extend_from_slice(&[0u8; 2]);
        frame.extend_from_slice(&ap);
        frame.extend_from_slice(&sta);
        frame.extend_from_slice(&ap);
        frame.extend_from_slice(&[0u8; 2]);
        frame.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x88, 0x8E]);
        let mut body = vec![2u8];
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&[0u8; 2 + 8 + 32 + 16 + 8 + 8 + 16]);
        body.extend_from_slice(&(key_data.len() as u16).to_be_bytes());
        body.extend_from_slice(key_data);
        frame.push(2);
        frame.push(3);
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&body);
        frame
    }

    #[test]
    fn handshake_labels_time_and_pmkid_without_mac() {
        let ap = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut analyzer = DiagnosticsAnalyzer::new();
        analyzer.feed(
            105,
            &beacon(ap, b"Maison", true, &rsn_ie(2, 4, false)),
            1_000_000,
        );
        // M1 carrying a PMKID KDE (canary value must never surface).
        let mut kde = vec![221, 20, 0x00, 0x0F, 0xAC, 0x04];
        kde.extend_from_slice(b"PMKIDCANARYVALUE1234");
        analyzer.feed(105, &eapol_data(ap, sta, 0x0088, &kde), 3_000_000);
        analyzer.feed(105, &eapol_data(ap, sta, 0x0108, &[]), 3_100_000);
        let diag = analyzer.finish();
        assert_eq!(diag.handshakes.len(), 1);
        let hs = &diag.handshakes[0];
        assert_eq!(hs.ap_label, "réseau A");
        assert_eq!(hs.sta_label, "appareil A");
        assert_eq!(hs.messages, ["M1", "M2"]);
        assert!(hs.complete);
        assert!(hs.pmkid_present);
        assert!(diag.anomalies.contains(&"pmkid_present".to_string()));
        let rendered = diag.render(true);
        assert!(rendered.contains("à +2 s"), "{rendered}");
        assert!(!rendered.contains("AA:BB"));
        assert!(!rendered.contains("PMKIDCANARY"));
    }
}
