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
    pub descriptor_type: u8,
    pub key_info: u16,
    pub key_length: u16,
    pub replay_counter: [u8; 8],
    pub key_nonce: Option<[u8; 32]>,
    pub key_mic: Option<[u8; 16]>,
    /// Offset of key_mic within eapol (verified against WPA2 fixed layout).
    pub mic_offset: usize,
    pub eapol: Vec<u8>,
}

impl EapolCandidate {
    /// True for a pairwise WPA2 M1 (ACK set, MIC clear).
    pub fn is_message1(&self) -> bool {
        self.descriptor_type == 2
            && self.key_info & 0x0008 != 0
            && self.key_info & 0x0007 == 0x0002
            && self.key_info & 0x0080 != 0
            && self.key_info & 0x0100 == 0
    }

    /// True for a pairwise WPA2 M2 (ACK clear, MIC set).
    pub fn is_message2(&self) -> bool {
        self.descriptor_type == 2
            && self.key_info & 0x0008 != 0
            && self.key_info & 0x0007 == 0x0002
            && self.key_info & 0x0080 == 0
            && self.key_info & 0x0100 != 0
    }
}

/// Extract at most one EAPOL-Key message from one packet payload.
///
/// Returns None for non-802.11, non-data, non-EAPOL, or malformed packets.
pub fn extract_from_packet(link_type: u32, payload: &[u8]) -> Option<EapolCandidate> {
    let bytes = match link_type {
        127 => {
            let hdr_len = radiotap_header_len(payload)?;
            &payload[hdr_len..]
        }
        105 => payload,
        _ => return None,
    };

    let dot11 = parse_80211_data(bytes)?;
    let eapol_start = dot11.llc_offset;
    let header_end = eapol_start.checked_add(4)?;
    let header = bytes.get(eapol_start..header_end)?;
    if header[1] != 3 {
        return None;
    }

    let eapol_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if eapol_len < 95 {
        return None;
    }
    let eapol_end = header_end.checked_add(eapol_len)?;
    let eapol_body = bytes.get(header_end..eapol_end)?;
    // EAPOL-Key fixed body is 95 bytes, followed by exactly key_data_length
    // bytes. Reject both a short declared body and contradictory inner length.
    if eapol_body.len() < 95 || eapol_body[0] != 2 {
        return None;
    }
    let key_data_len = usize::from(u16::from_be_bytes([
        eapol_body[93],
        eapol_body[94],
    ]));
    if 95usize.checked_add(key_data_len)? != eapol_body.len() {
        return None;
    }

    let descriptor_type = eapol_body[0];
    let key_info = u16::from_be_bytes([eapol_body[1], eapol_body[2]]);
    let key_length = u16::from_be_bytes([eapol_body[3], eapol_body[4]]);
    let replay_counter = eapol_body[5..13].try_into().ok()?;
    let key_nonce = eapol_body[13..45].try_into().ok();
    let key_mic = eapol_body[77..93].try_into().ok();
    let (mac_a, mac_b) = unicast_macs(&dot11.addr1, &dot11.addr2, &dot11.addr3)?;

    Some(EapolCandidate {
        mac_a,
        mac_b,
        descriptor_type,
        key_info,
        key_length,
        replay_counter,
        key_nonce,
        key_mic,
        mic_offset: 4 + 77,
        eapol: bytes[eapol_start..eapol_end].to_vec(),
    })
}

/// Extract an SSID associated with a BSSID from supported management frames.
///
/// Beacon/probe-response SSID elements follow the 12-byte fixed body. An
/// association request carries its requested SSID after 4 fixed bytes, and a
/// reassociation request after 10. Empty or oversized SSID elements are not
/// useful for deriving a WPA2 PMK and are ignored.
pub fn extract_beacon_bssid_ssid(link_type: u32, payload: &[u8]) -> Option<([u8; 6], Vec<u8>)> {
    let bytes = match link_type {
        127 => {
            let hdr_len = radiotap_header_len(payload)?;
            &payload[hdr_len..]
        }
        105 => payload,
        _ => return None,
    };

    if bytes.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([bytes[0], bytes[1]]);
    if (fc >> 2) & 0x3 != 0 {
        return None;
    }

    let subtype = (fc >> 4) & 0x0F;
    let ies_offset = match subtype {
        8 | 5 if bytes.len() >= 36 => 36, // Beacon or Probe Response
        0 if bytes.len() >= 28 => 28,    // Association Request
        2 if bytes.len() >= 34 => 34,    // Reassociation Request
        _ => return None,
    };

    let bssid: [u8; 6] = bytes[16..22].try_into().ok()?;
    let ies = &bytes[ies_offset..];
    let mut offset = 0usize;
    while offset.checked_add(2)? <= ies.len() {
        let tag = ies[offset];
        let len = usize::from(ies[offset + 1]);
        let value_start = offset.checked_add(2)?;
        let value_end = value_start.checked_add(len)?;
        if value_end > ies.len() {
            return None;
        }
        if tag == 0 {
            if (1..=32).contains(&len) {
                return Some((bssid, ies[value_start..value_end].to_vec()));
            }
            if len == 0 {
                return None;
            }
        }
        offset = value_end;
    }
    None
}

/// Assemble all complete, non-contradictory M1/M2 pairs for one MAC pair.
///
/// M1 and M2 must share the same Replay Counter. Retransmissions with identical
/// nonce/MIC values collapse naturally; conflicting values for one counter
/// invalidate that counter rather than being paired arbitrarily. An SSID is
/// mandatory: an empty SSID is not treated as a validated network identity.
pub(crate) fn assemble_pair_handshakes(
    candidates: &[EapolCandidate],
    mac_a: [u8; 6],
    mac_b: [u8; 6],
    ssid: &[u8],
) -> Vec<Handshake> {
    if ssid.is_empty() {
        return Vec::new();
    }

    let mut handled_counters: Vec<[u8; 8]> = Vec::new();
    let mut out = Vec::new();

    for first_m1 in candidates.iter().filter(|candidate| candidate.is_message1()) {
        let replay_counter = first_m1.replay_counter;
        if handled_counters.contains(&replay_counter) {
            continue;
        }
        handled_counters.push(replay_counter);

        let m1s: Vec<_> = candidates
            .iter()
            .filter(|candidate| {
                candidate.is_message1() && candidate.replay_counter == replay_counter
            })
            .collect();
        let Some(m1) = m1s.first().copied() else {
            continue;
        };
        let Some(a_nonce) = m1.key_nonce else {
            continue;
        };
        if a_nonce.iter().all(|byte| *byte == 0)
            || m1s.iter().any(|candidate| {
                candidate.key_nonce != Some(a_nonce)
                    || candidate.key_length != m1.key_length
                    || candidate.eapol != m1.eapol
            })
        {
            continue;
        }

        let m2s: Vec<_> = candidates
            .iter()
            .filter(|candidate| {
                candidate.is_message2() && candidate.replay_counter == replay_counter
            })
            .collect();
        let Some(m2) = m2s.first().copied() else {
            continue;
        };
        let (Some(s_nonce), Some(mic)) = (m2.key_nonce, m2.key_mic) else {
            continue;
        };
        if s_nonce.iter().all(|byte| *byte == 0)
            || mic.iter().all(|byte| *byte == 0)
            || m2s.iter().any(|candidate| {
                candidate.key_nonce != Some(s_nonce)
                    || candidate.key_mic != Some(mic)
                    || candidate.key_length != m2.key_length
                    || candidate.eapol != m2.eapol
            })
        {
            continue;
        }

        let m2_frame = EapolFrame {
            descriptor_type: m2.descriptor_type,
            key_info: m2.key_info,
            key_length: m2.key_length,
            replay_counter,
            key_nonce: Nonce::from_bytes(s_nonce),
            key_mic: mic,
            mic_offset_within_raw: m2.mic_offset,
            raw: m2.eapol.clone(),
        };

        out.push(Handshake {
            ssid: ssid.to_vec(),
            ap_mac: MacAddr::from_bytes(mac_a),
            sta_mac: MacAddr::from_bytes(mac_b),
            a_nonce: Nonce::from_bytes(a_nonce),
            s_nonce: Nonce::from_bytes(s_nonce),
            m2: m2_frame,
        });
    }

    out
}

/// Reassemble WPA2 handshakes from packet records.
///
/// M1/M2 classification uses the descriptor-version, ACK, and MIC bits, and
/// pairing additionally requires a matching Replay Counter and consistent
/// retransmissions. SSID discovery is performed across the complete slice,
/// so a supported management frame may appear before or after EAPOL.
pub fn extract_handshakes(records: &[PacketRecord]) -> Vec<Handshake> {
    let mut ssids: HashMap<[u8; 6], Vec<u8>> = HashMap::new();
    for record in records {
        if let Some((bssid, ssid)) = extract_beacon_bssid_ssid(record.link_type, &record.payload)
            .filter(|(bssid, _)| ssids.len() < 1024 || ssids.contains_key(bssid))
        {
            ssids.entry(bssid).or_insert(ssid);
        }
    }

    let mut by_pair: HashMap<([u8; 6], [u8; 6]), Vec<EapolCandidate>> = HashMap::new();
    for record in records {
        if let Some(candidate) = extract_from_packet(record.link_type, &record.payload) {
            let pair = if candidate.mac_a <= candidate.mac_b {
                (candidate.mac_a, candidate.mac_b)
            } else {
                (candidate.mac_b, candidate.mac_a)
            };
            if by_pair.len() < 1024 || by_pair.contains_key(&pair) {
                let candidates = by_pair.entry(pair).or_default();
                let duplicate = candidates.iter().any(|existing| {
                    existing.key_info == candidate.key_info
                        && existing.replay_counter == candidate.replay_counter
                        && existing.key_nonce == candidate.key_nonce
                        && existing.key_mic == candidate.key_mic
                        && existing.key_length == candidate.key_length
                        && existing.eapol == candidate.eapol
                });
                if !duplicate && candidates.len() < 8 {
                    candidates.push(candidate);
                }
            }
        }
    }

    let mut out = Vec::new();
    for ((mac_a, mac_b), candidates) in by_pair {
        let Some(ssid) = ssids.get(&mac_a).or_else(|| ssids.get(&mac_b)) else {
            continue;
        };
        out.extend(assemble_pair_handshakes(
            &candidates,
            mac_a,
            mac_b,
            ssid,
        ));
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
        eapol_key_message_with_replay(nonce, mic, key_info, [0; 8])
    }

    fn eapol_key_message_with_replay(
        nonce: &[u8; 32],
        mic: &[u8; 16],
        key_info: u16,
        replay_counter: [u8; 8],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(2); // RSN descriptor
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&16u16.to_be_bytes()); // WPA2 pairwise key length
        body.extend_from_slice(&replay_counter);
        body.extend_from_slice(nonce);
        body.extend_from_slice(&[0u8; 16]); // key_iv
        body.extend_from_slice(&[0u8; 8]); // key_index
        body.extend_from_slice(&[0u8; 8]); // key_id
        body.extend_from_slice(mic); // key_mic at body offset 77
        body.extend_from_slice(&0u16.to_be_bytes()); // key_data_length
        let mut eapol = Vec::new();
        eapol.push(2); // version
        eapol.push(3); // EAPOL-Key
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }

    fn beacon_frame(bssid: &[u8; 6], ssid: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x80, 0x00]); // management beacon
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(bssid);
        frame.extend_from_slice(bssid);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&100u16.to_le_bytes());
        frame.extend_from_slice(&0x0411u16.to_le_bytes());
        frame.push(0); // SSID element
        frame.push(ssid.len() as u8);
        frame.extend_from_slice(ssid);
        frame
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
        assert_eq!(cand.key_length, 16);
        assert_eq!(cand.replay_counter, [0; 8]);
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
        assert_eq!(cand.key_length, 16);
        assert_eq!(cand.replay_counter, [0; 8]);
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
            {
                let beacon = beacon_frame(&a3, b"LateNet");
                PacketRecord {
                    index: 2,
                    timestamp: 0,
                    caplen: beacon.len() as u32,
                    orig_len: beacon.len() as u32,
                    payload: beacon,
                    link_type: 105,
                }
            },
        ];
        let hs = extract_handshakes(&recs);
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].m2.key_mic, mic);
        assert_eq!(hs[0].ap_mac, MacAddr::from_bytes(a3));
        assert_eq!(hs[0].sta_mac, MacAddr::from_bytes(a2));
        assert_eq!(hs[0].ssid, b"LateNet");
        assert_eq!(hs[0].m2.replay_counter, [0; 8]);
        assert_eq!(hs[0].m2.key_length, 16);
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
            key_info: 0,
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
    fn mismatched_replay_counters_do_not_form_a_handshake() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
        m1.extend_from_slice(&eapol_key_message_with_replay(
            &[0x11; 32],
            &[0; 16],
            0x008A,
            [1; 8],
        ));
        let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
        m2.extend_from_slice(&eapol_key_message_with_replay(
            &[0x22; 32],
            &[0x33; 16],
            0x010A,
            [2; 8],
        ));
        let beacon = beacon_frame(&ap, b"ReplayNet");
        let records = vec![
            packet_record(0, m1),
            packet_record(1, m2),
            packet_record(2, beacon),
        ];
        assert!(extract_handshakes(&records).is_empty());
    }

    #[test]
    fn out_of_order_messages_and_retransmissions_are_associated_once() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let counter = [7; 8];
        let make = |nonce: &[u8; 32], mic: &[u8; 16], info| {
            let mut frame = dot11_data_frame(&ap, &sta, &ap, false);
            frame.extend_from_slice(&eapol_key_message_with_replay(
                nonce, mic, info, counter,
            ));
            frame
        };
        let records = vec![
            packet_record(0, make(&[0x22; 32], &[0x33; 16], 0x010A)),
            packet_record(1, make(&[0x11; 32], &[0; 16], 0x008A)),
            packet_record(2, make(&[0x11; 32], &[0; 16], 0x008A)),
            packet_record(3, beacon_frame(&ap, b"ReplayNet")),
        ];
        let handshakes = extract_handshakes(&records);
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].m2.replay_counter, counter);
        assert_eq!(handshakes[0].a_nonce.as_bytes(), [0x11; 32]);
        assert_eq!(handshakes[0].s_nonce.as_bytes(), [0x22; 32]);
    }

    #[test]
    fn successive_replay_counters_produce_separate_handshakes() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut records = Vec::new();
        for (index, counter) in [[1; 8], [2; 8]].into_iter().enumerate() {
            let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
            m1.extend_from_slice(&eapol_key_message_with_replay(
                &[0x10 + index as u8; 32],
                &[0; 16],
                0x008A,
                counter,
            ));
            let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
            m2.extend_from_slice(&eapol_key_message_with_replay(
                &[0x20 + index as u8; 32],
                &[0x30 + index as u8; 16],
                0x010A,
                counter,
            ));
            records.push(packet_record((index * 2) as u64, m1));
            records.push(packet_record((index * 2 + 1) as u64, m2));
        }
        records.push(packet_record(4, beacon_frame(&ap, b"ReplayNet")));
        let handshakes = extract_handshakes(&records);
        assert_eq!(handshakes.len(), 2);
        assert_ne!(
            handshakes[0].m2.replay_counter,
            handshakes[1].m2.replay_counter
        );
    }

    #[test]
    fn absent_ssid_does_not_produce_a_usable_handshake() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
        m1.extend_from_slice(&eapol_key_message(&[0x11; 32], &[0; 16], 0x008A));
        let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
        m2.extend_from_slice(&eapol_key_message(&[0x22; 32], &[0x33; 16], 0x010A));
        let records = vec![packet_record(0, m1), packet_record(1, m2)];
        assert!(extract_handshakes(&records).is_empty());
    }

    #[test]
    fn inconsistent_eapol_key_data_length_is_rejected() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut payload = dot11_data_frame(&ap, &sta, &ap, false);
        payload.extend_from_slice(&eapol_key_message(&[0x11; 32], &[0x22; 16], 0x010A));
        let data_len_offset = dot11_data_frame(&ap, &sta, &ap, false).len() + 4 + 93;
        payload[data_len_offset..data_len_offset + 2].copy_from_slice(&1u16.to_be_bytes());
        assert!(extract_from_packet(105, &payload).is_none());
    }

    fn packet_record(index: u64, payload: Vec<u8>) -> PacketRecord {
        PacketRecord {
            index,
            timestamp: 0,
            caplen: payload.len() as u32,
            orig_len: payload.len() as u32,
            payload,
            link_type: 105,
        }
    }

}
