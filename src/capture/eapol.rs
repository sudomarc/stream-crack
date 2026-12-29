//! Extraction of WPA2 EAPOL-Key frames from PCAP/PCAPNG packet payloads.
//!
//! Supported 802.11 encapsulation:
//!   * link type 105: raw IEEE 802.11 frames
//!   * link type 127: radiotap frames (the 802.11 payload begins at the
//!     radiotap header `it_len`, which includes all present fields)
//!
//! Only data frames are inspected; management/control frames cannot carry an
//! EAPOL-Key handshake message. The parser recovers the two unicast MAC
//! addresses and the key nonces; because PTK computation sorts both MACs and
//! nonces internally, address/nonce assignment order does not matter.

use crate::capture::reader::PacketRecord;
use crate::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce};
use std::collections::HashMap;

/// Radiotap header total length, including all present fields and padding.
#[cfg(feature = "fuzz")]
pub fn radiotap_header_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 6 {
        return None;
    }
    let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if len < 6 || len > bytes.len() {
        return None;
    }
    Some(len)
}

#[cfg(not(feature = "fuzz"))]
fn radiotap_header_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 6 {
        return None;
    }
    let len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if len < 6 || len > bytes.len() {
        return None;
    }
    Some(len)
}

/// Parsed enough of an 802.11 data frame to locate its LLC payload.
#[cfg(feature = "fuzz")]
pub struct Dot11Data {
    /// Receiver address.
    addr1: [u8; 6],
    /// Transmitter address.
    addr2: [u8; 6],
    /// BSSID (usually).
    addr3: [u8; 6],
    /// Offset of the LLC SNAP header within the payload.
    llc_offset: usize,
}

#[cfg(not(feature = "fuzz"))]
struct Dot11Data {
    /// Receiver address.
    addr1: [u8; 6],
    /// Transmitter address.
    addr2: [u8; 6],
    /// BSSID (usually).
    addr3: [u8; 6],
    /// Offset of the LLC SNAP header within the payload.
    llc_offset: usize,
}

#[cfg(feature = "fuzz")]
pub fn parse_80211_data(payload: &[u8]) -> Option<Dot11Data> {
    if payload.len() < 24 {
        return None;
    }

    let fc = u16::from_le_bytes([payload[0], payload[1]]);
    let mtype = (fc >> 2) & 0x3;
    if mtype != 2 {
        return None; // not a data frame
    }

    // Byte1 bits: bit0 ToDS, bit1 FromDS, bit7 Order (HT Control present).
    let to_ds = (fc >> 8) & 1 == 1;
    let from_ds = (fc >> 9) & 1 == 1;
    let order = (fc >> 15) & 1 == 1;

    // Subtype: bits 4..7 of byte 0; subtype >= 8 is QoS data (QoS Control present).
    let subtype = (fc >> 4) & 0xF;
    let qos = subtype >= 8;

    let mut off = 24; // past FC(2) Dur(2) Addr1(6) Addr2(6) Addr3(6) SeqCtl(2)
    if to_ds && from_ds {
        if payload.len() < off + 6 {
            return None;
        }
        off += 6; // Addr4
    }
    if qos {
        if payload.len() < off + 2 {
            return None;
        }
        off += 2; // QoS Control
    }
    if order {
        if payload.len() < off + 4 {
            return None;
        }
        off += 4; // HT Control
    }

    // LLC SNAP: aa aa 03 00 00 00, then EtherType.
    if payload.len() < off + 8 {
        return None;
    }
    let snap = &payload[off..off + 6];
    if snap != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
        return None;
    }
    let ethertype = u16::from_be_bytes([payload[off + 6], payload[off + 7]]);
    if ethertype != 0x888E {
        return None;
    }

    let llc_offset = off;
    Some(Dot11Data {
        addr1: payload[4..10].try_into().ok()?,
        addr2: payload[10..16].try_into().ok()?,
        addr3: payload[16..22].try_into().ok()?,
        llc_offset: llc_offset + 8,
    })
}

#[cfg(not(feature = "fuzz"))]
fn parse_80211_data(payload: &[u8]) -> Option<Dot11Data> {
    if payload.len() < 24 {
        return None;
    }

    let fc = u16::from_le_bytes([payload[0], payload[1]]);
    let mtype = (fc >> 2) & 0x3;
    if mtype != 2 {
        return None; // not a data frame
    }

    // Byte1 bits: bit0 ToDS, bit1 FromDS, bit7 Order (HT Control present).
    let to_ds = (fc >> 8) & 1 == 1;
    let from_ds = (fc >> 9) & 1 == 1;
    let order = (fc >> 15) & 1 == 1;

    // Subtype: bits 4..7 of byte 0; subtype >= 8 is QoS data (QoS Control present).
    let subtype = (fc >> 4) & 0xF;
    let qos = subtype >= 8;

    let mut off = 24; // past FC(2) Dur(2) Addr1(6) Addr2(6) Addr3(6) SeqCtl(2)
    if to_ds && from_ds {
        if payload.len() < off + 6 {
            return None;
        }
        off += 6; // Addr4
    }
    if qos {
        if payload.len() < off + 2 {
            return None;
        }
        off += 2; // QoS Control
    }
    if order {
        if payload.len() < off + 4 {
            return None;
        }
        off += 4; // HT Control
    }

    // LLC SNAP: aa aa 03 00 00 00, then EtherType.
    if payload.len() < off + 8 {
        return None;
    }
    let snap = &payload[off..off + 6];
    if snap != [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
        return None;
    }
    let ethertype = u16::from_be_bytes([payload[off + 6], payload[off + 7]]);
    if ethertype != 0x888E {
        return None;
    }

    let llc_offset = off;
    Some(Dot11Data {
        addr1: payload[4..10].try_into().ok()?,
        addr2: payload[10..16].try_into().ok()?,
        addr3: payload[16..22].try_into().ok()?,
        llc_offset: llc_offset + 8,
    })
}

/// Unicast MACs that are neither broadcast nor zero.
fn unicast_macs(a1: &[u8; 6], a2: &[u8; 6], a3: &[u8; 6]) -> Option<([u8; 6], [u8; 6])> {
    let is_bcast = |m: &[u8; 6]| m.iter().all(|b| *b == 0xFF);
    let is_zero = |m: &[u8; 6]| m.iter().all(|b| *b == 0x00);
    let arr: [&[u8; 6]; 3] = [a1, a2, a3];

    let mut first: Option<[u8; 6]> = None;
    let mut second: Option<[u8; 6]> = None;
    for &m in arr.iter() {
        if is_bcast(m) || is_zero(m) {
            continue;
        }
        match (first, second) {
            (None, _) => first = Some(*m),
            (Some(f), None) if f != *m => second = Some(*m),
            _ => {}
        }
        if first.is_some() && second.is_some() {
            break;
        }
    }
    Some((first?, second?))
}

/// One EAPOL-Key candidate recovered from one packet payload.
#[derive(Debug, Clone)]
pub struct EapolCandidate {
    pub mac_a: [u8; 6],
    pub mac_b: [u8; 6],
    /// EAPOL-Key descriptor type byte: 2 = RSN, 254 = WPA. Other values
    /// are retained so the caller can report them instead of dropping the
    /// frame silently.
    pub descriptor_type: u8,
    pub key_info: u16,
    /// EAPOL-Key replay counter: M2 echoes M1's counter, M3 increments it.
    /// Used to pair messages from the same handshake attempt when a capture
    /// also contains retransmissions or an earlier, abandoned attempt.
    pub replay_counter: u64,
    pub key_nonce: Option<[u8; 32]>,
    pub key_mic: Option<[u8; 16]>,
    /// Offset of key_mic within `eapol` (verified against WPA2 fixed layout).
    pub mic_offset: usize,
    /// True when the M2 key data carries an RSN AKM suite for
    /// fast transition (802.11r): the PTK comes from the PMK-R0/R1
    /// hierarchy, which this tool does not derive.
    pub fast_transition: bool,
    pub eapol: Vec<u8>,
}

impl EapolCandidate {
    /// Key descriptor version (Key Information bits 0..2): 1 = HMAC-MD5
    /// (WPA/TKIP), 2 = HMAC-SHA1-128 (WPA2/CCMP), 3 = AES-128-CMAC
    /// (PSK-SHA256). Version 0 is AKM-defined and not supported.
    pub fn key_descriptor_version(&self) -> u16 {
        self.key_info & 0x0007
    }

    /// Supported for verification: RSN (2) or WPA (254) descriptor with
    /// key descriptor version 1, 2, or 3.
    fn is_supported(&self) -> bool {
        !self.fast_transition
            && matches!(self.descriptor_type, 2 | 254)
            && matches!(self.key_descriptor_version(), 1..=3)
    }

    /// Why this pairwise EAPOL-Key frame cannot be verified, when the
    /// reason is identifiable. Lets the CLI name the unsupported
    /// descriptor instead of a generic NO USABLE HANDSHAKE.
    pub fn unsupported_reason(&self) -> Option<String> {
        if self.key_info & 0x0008 == 0 || self.is_supported() {
            return None; // group-key frame, or verifiable
        }
        if self.fast_transition {
            return Some(
                "unsupported fast-transition (802.11r) handshake: PTK derivation via the PMK-R0/R1 hierarchy is not supported"
                    .to_string(),
            );
        }
        if !matches!(self.descriptor_type, 2 | 254) {
            return Some(format!(
                "unsupported EAPOL-Key descriptor type {} (only 2=RSN and 254=WPA are supported)",
                self.descriptor_type
            ));
        }
        Some(format!(
            "unsupported key descriptor version {} (only 1=HMAC-MD5/TKIP, 2=HMAC-SHA1/CCMP and 3=AES-128-CMAC are supported)",
            self.key_descriptor_version()
        ))
    }

    /// True for a pairwise M1 (ACK set, MIC clear).
    pub fn is_message1(&self) -> bool {
        self.is_supported()
            && self.key_info & 0x0008 != 0
            && self.key_info & 0x0080 != 0
            && self.key_info & 0x0100 == 0
    }

    /// True for a pairwise M2 (ACK clear, MIC set, Secure clear). The
    /// Secure bit distinguishes M2 from M4, which also carries a MIC but a
    /// zero nonce and cannot be verified without the SNonce from M2.
    pub fn is_message2(&self) -> bool {
        self.is_supported()
            && self.key_info & 0x0008 != 0
            && self.key_info & 0x0080 == 0
            && self.key_info & 0x0100 != 0
            && self.key_info & 0x0200 == 0
    }

    /// True for a pairwise M3 (ACK, MIC and Install set). M3 carries the
    /// ANonce again, so an M2+M3 pair — common when M1 was missed — is
    /// enough to verify candidates against the M2 MIC.
    pub fn is_message3(&self) -> bool {
        self.is_supported()
            && self.key_info & 0x0008 != 0
            && self.key_info & 0x0080 != 0
            && self.key_info & 0x0100 != 0
            && self.key_info & 0x0040 != 0
    }
}

/// Assemble a verifiable handshake from the EAPOL candidates of one MAC pair.
///
/// Verification needs the M2 frame (SNonce + MIC) and the ANonce, which M1
/// or M3 both carry. Pairing prefers messages from the same attempt, matched
/// by replay counter (M2 echoes M1; M3 is M2 + 1): picking the first M1 in
/// the capture breaks verification when an earlier attempt or a
/// retransmission with a different ANonce precedes the real pair. When no
/// replay match exists (some synthetic generators use a constant counter),
/// any M1/M3 is accepted as a fallback.
pub fn assemble_handshake(
    pair: ([u8; 6], [u8; 6]),
    candidates: &[EapolCandidate],
    ssid: Vec<u8>,
) -> Option<Handshake> {
    assemble_handshake_matching(pair, candidates, ssid, true)
}

/// As [`assemble_handshake`], but `allow_replay_mismatch` controls the
/// fallback pairing. Streaming callers must pass `false` while more
/// packets may still arrive: pairing a stale M2 with the next attempt's
/// M1 on replay mismatch emits a handshake that can never verify and
/// discards the pair before the real M2 arrives. The fallback is only
/// safe once the whole capture has been seen (some synthetic generators
/// do not echo the replay counter).
pub(crate) fn assemble_handshake_matching(
    pair: ([u8; 6], [u8; 6]),
    candidates: &[EapolCandidate],
    ssid: Vec<u8>,
    allow_replay_mismatch: bool,
) -> Option<Handshake> {
    // Every M2 is tried, replay-matched pairings first across all of
    // them: the first M2 in the capture may belong to an abandoned
    // attempt while a later M2 completes a verifiable pair.
    for replay_matched_only in [true, false] {
        if !replay_matched_only && !allow_replay_mismatch {
            break;
        }
        for m2 in candidates.iter().filter(|c| c.is_message2()) {
            // The ANonce source must belong to the same handshake flavour:
            // a version mismatch means a different attempt or AKM, and
            // pairing them would derive the wrong PTK/MIC algorithm.
            let same_version =
                |c: &EapolCandidate| c.key_descriptor_version() == m2.key_descriptor_version();
            let anonce_source = candidates
                .iter()
                .find(|c| {
                    c.is_message1() && same_version(c) && c.replay_counter == m2.replay_counter
                })
                .or_else(|| {
                    candidates.iter().find(|c| {
                        c.is_message3()
                            && same_version(c)
                            && c.replay_counter == m2.replay_counter.wrapping_add(1)
                    })
                })
                .or_else(|| {
                    if replay_matched_only {
                        None
                    } else {
                        candidates
                            .iter()
                            .find(|c| c.is_message1() && same_version(c))
                            .or_else(|| {
                                candidates
                                    .iter()
                                    .find(|c| c.is_message3() && same_version(c))
                            })
                    }
                });
            let Some(anonce_source) = anonce_source else {
                continue;
            };
            let (Some(nonce_a), Some(mic_b), Some(nonce_b)) =
                (anonce_source.key_nonce, m2.key_mic, m2.key_nonce)
            else {
                continue;
            };
            return Some(Handshake {
                ssid,
                ap_mac: MacAddr::from_bytes(pair.0),
                sta_mac: MacAddr::from_bytes(pair.1),
                a_nonce: Nonce::from_bytes(nonce_a),
                s_nonce: Nonce::from_bytes(nonce_b),
                m2: EapolFrame {
                    descriptor_type: m2.descriptor_type,
                    key_info: m2.key_info,
                    key_length: 0,
                    replay_counter: m2.replay_counter.to_be_bytes(),
                    key_nonce: Nonce::from_bytes(nonce_b),
                    key_mic: mic_b,
                    mic_offset_within_raw: m2.mic_offset,
                    raw: m2.eapol.clone(),
                },
            });
        }
    }
    None
}

/// Extract at most one EAPOL-Key message from one packet payload.
///
/// Supported encapsulations: raw 802.11 (105), radiotap (127), and Ethernet
/// (1) — synthetic captures are often generated as Ethernet frames, and a
/// wired-side capture of the handshake looks the same. Ethernet carries no
/// SSID announcement, so such captures need `--ssid` to verify candidates.
/// Returns `None` for non-data, non-EAPOL, or malformed packets.
pub fn extract_from_packet(link_type: u32, payload: &[u8]) -> Option<EapolCandidate> {
    if link_type == 1 {
        // Ethernet II: dst(6) src(6) EtherType(2), then the EAPOL frame.
        if payload.len() < 14 || payload[12..14] != [0x88, 0x8E] {
            return None;
        }
        let dst: [u8; 6] = payload[0..6].try_into().ok()?;
        let src: [u8; 6] = payload[6..12].try_into().ok()?;
        let (mac_a, mac_b) = unicast_macs(&dst, &src, &dst)?;
        return parse_eapol_key(&payload[14..], mac_a, mac_b);
    }
    let bytes = match link_type {
        127 => {
            let hdr_len = radiotap_header_len(payload)?;
            &payload[hdr_len..]
        }
        105 => payload,
        _ => return None,
    };

    let dot11 = parse_80211_data(bytes)?;
    let (mac_a, mac_b) = unicast_macs(&dot11.addr1, &dot11.addr2, &dot11.addr3)?;
    parse_eapol_key(&bytes[dot11.llc_offset..], mac_a, mac_b)
}

/// Parse one EAPOL-Key frame starting at its EAPOL header.
fn parse_eapol_key(bytes: &[u8], mac_a: [u8; 6], mac_b: [u8; 6]) -> Option<EapolCandidate> {
    let eapol_start = 0usize;
    if bytes.len() < eapol_start + 4 {
        return None;
    }
    // EAPOL header: version(1), type(1), length(2 BE). Retain only the
    // declared EAPOL frame; trailing packet bytes may be padding.
    let header_end = eapol_start.checked_add(4)?;
    let header = bytes.get(eapol_start..header_end)?;
    if header[1] != 3 {
        return None;
    }
    let eapol_len = u16::from_be_bytes([header[2], header[3]]) as usize;
    if eapol_len == 0 {
        return None;
    }
    let eapol_end = header_end.checked_add(eapol_len)?;
    let eapol = bytes.get(eapol_start..eapol_end)?.to_vec();
    let body = &eapol[4..];

    // EAPOL-Key fixed layout (same for WPA descriptor 254 and RSN 2):
    // type(1) key_info(2) key_length(2) replay_counter(8) key_nonce(32)
    // key_iv(16) key_index(8) key_id(8) key_mic(16) key_data_length(2) ...
    // Unsupported descriptor types/versions are still returned as
    // candidates so the caller can report them explicitly; classification
    // (is_message1/2/3) is what gates verification.
    if body.len() < 95 {
        return None;
    }
    let descriptor_type = body[0];

    let key_info = u16::from_be_bytes([body[1], body[2]]);
    let replay_counter = u64::from_be_bytes(body[5..13].try_into().ok()?);
    let key_nonce = body[13..45].try_into().ok();
    let key_mic = body[77..93].try_into().ok();
    let mic_offset_in_eapol = 4 + 77usize;
    let key_data_len = u16::from_be_bytes([body[93], body[94]]) as usize;
    let key_data = body
        .get(95..95usize.saturating_add(key_data_len))
        .unwrap_or(&[]);
    let fast_transition = rsn_akm_is_fast_transition(key_data);

    Some(EapolCandidate {
        mac_a,
        mac_b,
        descriptor_type,
        key_info,
        replay_counter,
        key_nonce,
        key_mic,
        mic_offset: mic_offset_in_eapol,
        fast_transition,
        eapol,
    })
}

/// True when EAPOL key data carries an RSN information element whose AKM
/// suite list includes a fast-transition (802.11r) suite: 00-0F-AC types
/// 3 (FT-802.1X), 4 (FT-PSK), 9 (FT-SAE) or 12 (FT-802.1X-SHA384).
/// Key data is plaintext in M2, which is where the RSN IE appears;
/// malformed or encrypted key data simply yields `false`.
fn rsn_akm_is_fast_transition(key_data: &[u8]) -> bool {
    let mut i = 0;
    while i + 2 <= key_data.len() {
        let (tag, len) = (key_data[i], key_data[i + 1] as usize);
        let Some(end) = i.checked_add(2).and_then(|v| v.checked_add(len)) else {
            return false;
        };
        if end > key_data.len() {
            return false;
        }
        if tag == 48 {
            // RSN IE: version(2) group cipher(4) pairwise count(2 LE)
            // pairwise suites(4 each) AKM count(2 LE) AKM suites(4 each).
            let ie = &key_data[i + 2..end];
            let count_at = |at: usize| -> Option<usize> {
                ie.get(at..at + 2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            };
            let Some(pairwise) = count_at(6) else {
                return false;
            };
            let akm_count_at = 8usize.saturating_add(pairwise.saturating_mul(4));
            let Some(akms) = count_at(akm_count_at) else {
                return false;
            };
            for n in 0..akms {
                let at = akm_count_at + 2 + n * 4;
                if let Some(suite) = ie.get(at..at + 4)
                    && suite[..3] == [0x00, 0x0F, 0xAC]
                    && matches!(suite[3], 3 | 4 | 9 | 12)
                {
                    return true;
                }
            }
            return false;
        }
        i = end;
    }
    false
}

/// Extract the (BSSID, SSID) announced by a beacon or probe-response frame.
///
/// Both are management frames (type 0; beacon subtype 8, probe response
/// subtype 5) with the same layout: fixed fields (timestamp, interval,
/// capability) occupy bytes 24..36 and information elements follow. A
/// capture may contain only probe responses (hidden-SSID networks), so
/// beacons alone are not enough to learn the SSID the PMK salt needs.
/// Returns None for anything else, and for a hidden (empty or all-zero)
/// SSID, so a later announcement can still supply the real name.
pub fn extract_beacon_bssid_ssid(link_type: u32, payload: &[u8]) -> Option<([u8; 6], Vec<u8>)> {
    let bytes = match link_type {
        127 => {
            let hdr_len = radiotap_header_len(payload)?;
            &payload[hdr_len..]
        }
        105 => payload,
        _ => return None,
    };

    if bytes.len() < 36 {
        return None;
    }
    let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
    if (fc >> 2) & 0x3 != 0 {
        return None; // not a management frame
    }
    let subtype = (fc >> 4) & 0xF;
    if subtype != 8 && subtype != 5 {
        return None; // not a beacon or probe response
    }
    let bssid = bytes[16..22].try_into().ok()?; // addr3
    let ies = &bytes[36..];

    let mut i = 0;
    while i + 2 <= ies.len() {
        let tag = ies[i];
        let len = ies[i + 1] as usize;
        let end = i.checked_add(2)?.checked_add(len)?;
        if end > ies.len() {
            break;
        }
        if tag == 0 {
            let ssid = &ies[i + 2..end];
            if ssid.is_empty() || ssid.len() > 32 || ssid.iter().all(|b| *b == 0) {
                // Hidden SSID, or an over-long (invalid) one that can
                // never be the PMK salt: keep looking at later frames.
                return None;
            }
            return Some((bssid, ssid.to_vec()));
        }
        i = end;
    }
    None
}

/// Reassemble WPA2 4-way handshakes from packet records.
///
/// Selects pairwise M1 and M2 messages per unicast MAC pair using the
/// descriptor-version, ACK, and MIC Key Information bits. PTK computation
/// sorts both MACs and nonces internally, so endpoint direction does not matter. The SSID is taken from beacons
/// announcing either endpoint, or left empty when no beacon was seen — an
/// empty SSID still derives a valid PMK (PBKDF2 salt can be empty).
pub fn extract_handshakes(records: &[PacketRecord]) -> Vec<Handshake> {
    let mut ssids: HashMap<[u8; 6], Vec<u8>> = HashMap::new();
    for rec in records {
        if let Some((bssid, ssid)) = extract_beacon_bssid_ssid(rec.link_type, &rec.payload)
            .filter(|(bssid, _)| ssids.len() < 1024 || ssids.contains_key(bssid))
        {
            ssids.entry(bssid).or_insert(ssid);
        }
    }

    let mut by_pair: HashMap<([u8; 6], [u8; 6]), Vec<EapolCandidate>> = HashMap::new();
    for rec in records {
        if let Some(cand) = extract_from_packet(rec.link_type, &rec.payload) {
            let pair = if cand.mac_a <= cand.mac_b {
                (cand.mac_a, cand.mac_b)
            } else {
                (cand.mac_b, cand.mac_a)
            };
            if by_pair.len() < 1024 || by_pair.contains_key(&pair) {
                let candidates = by_pair.entry(pair).or_default();
                if candidates.len() < 8 {
                    candidates.push(cand);
                }
            }
        }
    }

    let mut out = Vec::new();
    for ((mac_a, mac_b), cands) in by_pair {
        let ssid = ssids
            .get(&mac_a)
            .cloned()
            .or_else(|| ssids.get(&mac_b).cloned())
            .unwrap_or_default();
        if let Some(handshake) = assemble_handshake((mac_a, mac_b), &cands, ssid) {
            out.push(handshake);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn radiotap(present_bitmap: u32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x00); // version
        out.push(0x00); // pad
        let len = 8u16; // header = version(1)+pad(1)+len(2)+bitmap(4)
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&present_bitmap.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn dot11_data_frame(addr1: &[u8; 6], addr2: &[u8; 6], addr3: &[u8; 6], qos: bool) -> Vec<u8> {
        let mut out = Vec::new();
        // FC: data frame, ToDS=1 (addr1=BSSID, addr2=STA, addr3=AP),
        // subtype = QoS data (0x88) when qos, else data (0x00)
        out.push(if qos { 0x88 } else { 0x08 });
        out.push(0x01); // ToDS
        out.extend_from_slice(&0u16.to_le_bytes()); // duration
        out.extend_from_slice(addr1);
        out.extend_from_slice(addr2);
        out.extend_from_slice(addr3);
        out.extend_from_slice(&0u16.to_le_bytes()); // seq ctl
        if qos {
            out.extend_from_slice(&0u16.to_le_bytes()); // QoS control
        }
        // LLC SNAP + EtherType EAPOL
        out.extend_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8E]);
        out
    }

    fn eapol_key_message(nonce: &[u8; 32], mic: &[u8; 16], key_info: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(2); // RSN descriptor
        body.extend_from_slice(&key_info.to_be_bytes()); // key_info
        body.extend_from_slice(&0u16.to_le_bytes()); // key_length
        body.extend_from_slice(&0u64.to_le_bytes()); // replay counter
        body.extend_from_slice(nonce); // key_nonce
        body.extend_from_slice(&[0u8; 16]); // key_iv
        body.extend_from_slice(&[0u8; 8]); // key_index
        body.extend_from_slice(&[0u8; 8]); // key_id
        body.extend_from_slice(mic); // key_mic @ body offset 77
        body.extend_from_slice(&0u16.to_be_bytes()); // key_data_length = 0
        let mut eapol = Vec::new();
        eapol.push(2); // version
        eapol.push(3); // EAPOL-Key
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }

    #[test]
    fn extracts_wpa2_eapol_from_raw_80211() {
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03]; // BSSID
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04]; // STA
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03]; // AP
        let nonce = [0x5Au8; 32];
        let mic = [0x6Bu8; 16];
        let frame = dot11_data_frame(&a1, &a2, &a3, false);
        let mut payload = frame.clone();
        payload.extend_from_slice(&eapol_key_message(&nonce, &mic, 0x010A));

        let cand = extract_from_packet(105, &payload).expect("raw 802.11 EAPOL extracted");
        assert!((cand.mac_a == a2 && cand.mac_b == a3) || (cand.mac_a == a3 && cand.mac_b == a2));
        assert_eq!(cand.key_nonce, Some(nonce));
        assert_eq!(cand.key_mic, Some(mic));
        assert_eq!(cand.mic_offset, 4 + 77);
        assert_eq!(&cand.eapol, &payload[frame.len()..]);
    }

    #[test]
    fn extracts_wpa2_eapol_from_radiotap() {
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let nonce = [0x9Cu8; 32];
        let mic = [0x7Du8; 16];
        let dot11 = dot11_data_frame(&a1, &a2, &a3, true);
        let mut payload = radiotap(0x00000004, &dot11);
        payload.extend_from_slice(&eapol_key_message(&nonce, &mic, 0x010A));

        let cand = extract_from_packet(127, &payload).expect("radiotap EAPOL extracted");
        assert!((cand.mac_a == a2 && cand.mac_b == a3) || (cand.mac_a == a3 && cand.mac_b == a2));
        assert_eq!(cand.key_nonce, Some(nonce));
        assert_eq!(cand.key_mic, Some(mic));
        assert_eq!(cand.mic_offset, 4 + 77);
    }

    #[test]
    fn ignores_non_data_and_non_eapol_frames() {
        // Management frame (type 0)
        let mut mgmt = vec![
            0x00, 0x00, 0x00, 0x00, // FC, duration
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // addr1
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // addr2
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // addr3
            0x00, 0x00, // seq ctl
        ];
        mgmt.extend_from_slice(&[0xAAu8; 40]);
        assert!(extract_from_packet(105, &mgmt).is_none());

        // Data frame with non-EAPOL ethertype (IPv4)
        let mut ip = dot11_data_frame(
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x04],
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
            false,
        );
        let last = ip.len() - 2;
        ip[last] = 0x00; // break EtherType 0x888E
        ip.extend_from_slice(&[0x00u8; 20]);
        assert!(extract_from_packet(105, &ip).is_none());

        // Unknown link type
        let good = dot11_data_frame(
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x04],
            &[0x02, 0x00, 0x00, 0x00, 0x00, 0x03],
            false,
        );
        assert!(extract_from_packet(1, &good).is_none());
    }

    #[test]
    fn beacon_ssid_extraction_round_trip() {
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ssid = b"SmokeNet";
        let mut frame = Vec::new();
        frame.push(0x80); // management, beacon
        frame.push(0x00);
        frame.extend_from_slice(&0u16.to_le_bytes()); // duration
        frame.extend_from_slice(&[0xFFu8; 6]); // addr1
        frame.extend_from_slice(&bssid); // addr2
        frame.extend_from_slice(&bssid); // addr3 (BSSID)
        frame.extend_from_slice(&0u16.to_le_bytes()); // seq ctl
        frame.extend_from_slice(&0u64.to_le_bytes()); // timestamp
        frame.extend_from_slice(&0u16.to_le_bytes()); // interval
        frame.extend_from_slice(&0u16.to_le_bytes()); // capability
        frame.push(0); // IE: SSID tag
        frame.push(ssid.len() as u8);
        frame.extend_from_slice(ssid);

        let (b, s) = extract_beacon_bssid_ssid(105, &frame).expect("beacon parsed");
        assert_eq!(b, bssid);
        assert_eq!(s, ssid);

        // Not a beacon: data frame.
        let data = dot11_data_frame(&bssid, &[0x03; 6], &bssid, false);
        assert!(extract_beacon_bssid_ssid(105, &data).is_none());
    }

    #[test]
    fn extracts_handshake_from_two_eapol_frames() {
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let nonce = [0x5Au8; 32];
        let mic = [0x6Bu8; 16];
        let m2 = eapol_key_message(&nonce, &mic, 0x010A);

        let mut p1 = dot11_data_frame(&a1, &a2, &a3, false);
        p1.extend_from_slice(&eapol_key_message(&[0x11u8; 32], &[0x22u8; 16], 0x008A));
        let mut p2 = dot11_data_frame(&a1, &a2, &a3, false);
        p2.extend_from_slice(&m2);

        let recs = vec![
            PacketRecord {
                index: 0,
                timestamp: 0,
                caplen: p1.len() as u32,
                orig_len: p1.len() as u32,
                payload: p1,
                link_type: 105,
            },
            PacketRecord {
                index: 1,
                timestamp: 0,
                caplen: p2.len() as u32,
                orig_len: p2.len() as u32,
                payload: p2,
                link_type: 105,
            },
        ];
        let hs = extract_handshakes(&recs);
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].m2.key_mic, mic);
        assert_eq!(hs[0].ap_mac, MacAddr::from_bytes(a3));
        assert_eq!(hs[0].sta_mac, MacAddr::from_bytes(a2));
        assert_eq!(hs[0].ssid, Vec::<u8>::new());
    }

    #[test]
    fn extracted_handshake_verifies_correct_password() {
        use crate::crypto::{compute_mic, compute_ptk, kck_for_ptk, pmk_from_psk};
        let ssid = b"integ-test";
        let password = b"correct-horse-battery-staple";
        let pmk = pmk_from_psk(password, ssid);
        let ap = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sta = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let a_nonce = Nonce::from_bytes([0xAAu8; 32]);
        let s_nonce = Nonce::from_bytes([0xBBu8; 32]);
        let ptk = compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce);
        let kck = kck_for_ptk(&ptk);

        let mut raw = vec![0u8; 99];
        raw[0] = 2;
        raw[1] = 3;
        raw[4] = 2;
        let mic_offset = 81usize;
        let mic = compute_mic(&kck, &raw, raw.len());
        raw[mic_offset..mic_offset + 16].copy_from_slice(&mic);

        let m2 = EapolFrame {
            descriptor_type: 2,
            key_info: 0x010A, // pairwise M2, descriptor version 2
            key_length: 0,
            replay_counter: [0; 8],
            key_nonce: s_nonce,
            key_mic: mic,
            mic_offset_within_raw: mic_offset,
            raw,
        };
        let handshake = Handshake {
            ssid: ssid.to_vec(),
            ap_mac: ap,
            sta_mac: sta,
            a_nonce,
            s_nonce,
            m2,
        };
        let candidate = crate::domain::wpa2::PskCandidate {
            password: password.to_vec(),
        };
        assert!(matches!(
            crate::crypto::verify_handshake(&handshake, &candidate),
            crate::domain::wpa2::CrackResult::Success { .. }
        ));
    }
    #[test]
    fn probe_response_ssid_extraction_and_hidden_beacon_ignored() {
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let build = |subtype: u8, ssid: &[u8]| {
            let mut frame = vec![subtype << 4, 0x00, 0x00, 0x00];
            frame.extend_from_slice(&[0xFFu8; 6]);
            frame.extend_from_slice(&bssid);
            frame.extend_from_slice(&bssid);
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.extend_from_slice(&0u64.to_le_bytes());
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.extend_from_slice(&0u16.to_le_bytes());
            frame.push(0);
            frame.push(ssid.len() as u8);
            frame.extend_from_slice(ssid);
            frame
        };
        assert_eq!(
            extract_beacon_bssid_ssid(105, &build(5, b"ProbeNet")),
            Some((bssid, b"ProbeNet".to_vec()))
        );
        assert_eq!(extract_beacon_bssid_ssid(105, &build(8, b"")), None);
        assert_eq!(extract_beacon_bssid_ssid(105, &build(8, &[0u8; 4])), None);
    }

    #[test]
    fn message_classification_distinguishes_m2_m3_m4() {
        let cand = |key_info: u16| EapolCandidate {
            mac_a: [0x02, 0, 0, 0, 0, 1],
            mac_b: [0x02, 0, 0, 0, 0, 2],
            descriptor_type: 2,
            key_info,
            replay_counter: 1,
            key_nonce: Some([0u8; 32]),
            key_mic: Some([0u8; 16]),
            mic_offset: 81,
            fast_transition: false,
            eapol: Vec::new(),
        };
        assert!(cand(0x008A).is_message1());
        assert!(cand(0x010A).is_message2());
        assert!(cand(0x13CA).is_message3());
        // M4: MIC + Secure set, zero nonce — must not pose as M2.
        assert!(!cand(0x030A).is_message2());
        assert!(!cand(0x030A).is_message3());
        // Descriptor versions 1 (TKIP) and 3 (AES-CMAC) classify too.
        assert!(cand(0x0089).is_message1());
        assert!(cand(0x0109).is_message2());
        assert!(cand(0x008B).is_message1());
        assert!(cand(0x010B).is_message2());
        assert_eq!(cand(0x0109).unsupported_reason(), None);
        // Version 0 is AKM-defined: not classified, but named explicitly.
        assert!(!cand(0x0108).is_message2());
        let reason = cand(0x0108).unsupported_reason().expect("reason named");
        assert!(reason.contains("key descriptor version 0"), "{reason}");
        // Unknown descriptor type: named explicitly as well.
        let mut unknown = cand(0x010A);
        unknown.descriptor_type = 1;
        assert!(!unknown.is_message2());
        let reason = unknown.unsupported_reason().expect("reason named");
        assert!(reason.contains("descriptor type 1"), "{reason}");
    }
    #[test]
    fn fast_transition_akm_is_named_unsupported() {
        // M2 whose key data carries an RSN IE with FT-PSK AKM
        // (00-0F-AC:4): descriptor version 3, but the PTK derivation is
        // the 802.11r hierarchy, so it must be named, not NOT FOUND.
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let mut payload = dot11_data_frame(&a1, &a2, &a1, false);
        let mut body = Vec::new();
        body.push(2); // RSN descriptor
        body.extend_from_slice(&0x010Bu16.to_be_bytes()); // pairwise M2, version 3
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&1u64.to_be_bytes()); // replay
        body.extend_from_slice(&[0x22u8; 32]); // SNonce
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&[0x6Bu8; 16]); // MIC
        // Key data: RSN IE, version 1, group CCMP, 1 pairwise CCMP,
        // 1 AKM FT-PSK.
        let rsn: [u8; 20] = [
            1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 1, 0, 0x00, 0x0F, 0xAC, 4, 0, 0,
        ];
        body.extend_from_slice(&22u16.to_be_bytes()); // key data length
        body.push(48); // RSN IE tag
        body.push(20);
        body.extend_from_slice(&rsn);
        let mut eapol = vec![2u8, 3u8];
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        payload.extend_from_slice(&eapol);

        let cand = extract_from_packet(105, &payload).expect("candidate extracted");
        assert!(cand.fast_transition);
        assert!(!cand.is_message2());
        let reason = cand.unsupported_reason().expect("reason named");
        assert!(reason.contains("802.11r"), "{reason}");
    }

    #[test]
    fn overlong_beacon_ssid_is_ignored() {
        // An SSID longer than 32 bytes is invalid and can never be the
        // PMK salt; accepting it guarantees a misleading NOT FOUND.
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut frame = vec![0x80, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&[0xFFu8; 6]);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.push(0);
        frame.push(33);
        frame.extend_from_slice(&[b'A'; 33]);
        assert_eq!(extract_beacon_bssid_ssid(105, &frame), None);
    }
}
