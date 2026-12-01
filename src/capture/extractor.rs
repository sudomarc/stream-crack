//! Streaming WPA2 handshake extractor with bounded memory.
//!
//! Consumes packet records one at a time and emits complete handshakes
//! as soon as both EAPOL-Key messages for a MAC pair are observed.
//! Internal state is bounded by explicit limits on concurrent pairs and
//! stored candidates per pair.

use crate::capture::{EapolCandidate, PacketRecord};
use crate::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce};
use std::collections::{HashMap, VecDeque};

/// Configuration limits for the streaming extractor.
#[derive(Debug, Clone)]
pub struct ExtractorConfig {
    /// Maximum number of concurrent MAC pairs to track.
    /// When exceeded, the least-recently-seen pair is evicted.
    pub max_concurrent_pairs: usize,
    /// Maximum EAPOL candidates to retain per pair (minimum 2).
    pub max_candidates_per_pair: usize,
}

impl Default for ExtractorConfig {
    fn default() -> Self {
        Self {
            max_concurrent_pairs: 128,
            max_candidates_per_pair: 4,
        }
    }
}

/// Per-pair state for handshake assembly.
#[derive(Debug)]
struct PairState {
    candidates: VecDeque<EapolCandidate>,
    last_seen: u64, // record index for LRU
}

/// Streaming handshake extractor.
pub struct StreamingExtractor {
    config: ExtractorConfig,
    ssids: HashMap<[u8; 6], Vec<u8>>,
    pairs: HashMap<([u8; 6], [u8; 6]), PairState>,
    record_index: u64,
    emitted_count: usize,
}

impl StreamingExtractor {
    /// Create a new extractor with the given configuration.
    pub fn new(mut config: ExtractorConfig) -> Self {
        // Bound caller-supplied configuration and retain enough EAPOL messages
        // to tolerate a small number of retransmissions before M1/M2 arrive.
        config.max_concurrent_pairs = config.max_concurrent_pairs.clamp(1, 512);
        config.max_candidates_per_pair = config.max_candidates_per_pair.clamp(4, 8);
        Self {
            config,
            ssids: HashMap::new(),
            pairs: HashMap::new(),
            record_index: 0,
            emitted_count: 0,
        }
    }

    /// Feed one packet record; returns any complete handshakes discovered.
    pub fn feed(&mut self, record: PacketRecord) -> Result<Vec<Handshake>, crate::error::Error> {
        self.record_index = record.index;

        // Extract SSID from beacons
        if let Some((bssid, ssid)) = crate::capture::extract_beacon_bssid_ssid(
            record.link_type,
            &record.payload,
        )
        .filter(|(bssid, _)| {
            self.ssids.len() < self.config.max_concurrent_pairs || self.ssids.contains_key(bssid)
        }) {
            self.ssids.entry(bssid).or_insert(ssid);
        }

        // Extract EAPOL candidate
        if let Some(cand) = crate::capture::extract_from_packet(record.link_type, &record.payload) {
            let pair = if cand.mac_a <= cand.mac_b {
                (cand.mac_a, cand.mac_b)
            } else {
                (cand.mac_b, cand.mac_a)
            };

            let state = self.pairs.entry(pair).or_insert_with(|| PairState {
                candidates: VecDeque::new(),
                last_seen: record.index,
            });
            state.last_seen = record.index;

            // Add candidate, enforce per-pair limit
            state.candidates.push_back(cand);
            while state.candidates.len() > self.config.max_candidates_per_pair {
                state.candidates.pop_front();
            }

            // Enforce global pair limit (LRU eviction)
            if self.pairs.len() > self.config.max_concurrent_pairs {
                self.evict_lru_pair();
            }

            // Check if this pair now has a complete handshake
            if let Some(handshake) = self.try_assemble_handshake(pair)? {
                return Ok(vec![handshake]);
            }
        }

        Ok(Vec::new())
    }

    /// Signal end of stream; flush any pending complete handshakes.
    pub fn finish(&mut self) -> Result<Vec<Handshake>, crate::error::Error> {
        let mut out = Vec::new();
        let pairs: Vec<_> = self.pairs.keys().cloned().collect();
        for pair in pairs {
            if let Some(handshake) = self.try_assemble_handshake(pair)? {
                out.push(handshake);
            }
        }
        Ok(out)
    }

    /// Current number of buffered MAC pairs (for flow control).
    pub fn buffered(&self) -> usize {
        self.pairs.len()
    }

    /// Total handshakes emitted so far.
    pub fn emitted_count(&self) -> usize {
        self.emitted_count
    }

    /// Approximate bytes retained by extractor-owned maps and EAPOL buffers.
    pub fn estimated_buffered_bytes(&self) -> usize {
        let pair_bytes = self.pairs.values().fold(0usize, |total, state| {
            let candidate_bytes = state.candidates.iter().fold(0usize, |sum, candidate| {
                sum.saturating_add(std::mem::size_of::<EapolCandidate>())
                    .saturating_add(candidate.eapol.capacity())
            });
            total
                .saturating_add(std::mem::size_of::<PairState>())
                .saturating_add(candidate_bytes)
        });
        let ssid_bytes = self
            .ssids
            .values()
            .fold(0usize, |total, ssid| total.saturating_add(ssid.capacity()));
        pair_bytes
            .saturating_add(ssid_bytes)
            .saturating_add(
                self.pairs
                    .capacity()
                    .saturating_mul(std::mem::size_of::<([u8; 6], [u8; 6])>()),
            )
            .saturating_add(
                self.ssids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<[u8; 6]>()),
            )
    }

    fn evict_lru_pair(&mut self) {
        if let Some((&lru_pair, _)) = self.pairs.iter().min_by_key(|(_, s)| s.last_seen) {
            self.pairs.remove(&lru_pair);
        }
    }

    fn try_assemble_handshake(
        &mut self,
        pair: ([u8; 6], [u8; 6]),
    ) -> Result<Option<Handshake>, crate::error::Error> {
        let state = match self.pairs.get(&pair) {
            Some(s) if s.candidates.len() >= 2 => s,
            _ => return Ok(None),
        };

        let (Some(m1), Some(m2)) = (
            state
                .candidates
                .iter()
                .find(|candidate| candidate.is_message1()),
            state
                .candidates
                .iter()
                .find(|candidate| candidate.is_message2()),
        ) else {
            return Ok(None);
        };
        let (Some(nonce_a), Some(mic_b), Some(nonce_b)) = (m1.key_nonce, m2.key_mic, m2.key_nonce)
        else {
            return Ok(None);
        };

        let ssid = self
            .ssids
            .get(&pair.0)
            .cloned()
            .or_else(|| self.ssids.get(&pair.1).cloned())
            .unwrap_or_default();

        let m2 = EapolFrame {
            descriptor_type: 2,
            key_info: m2.key_info,
            key_length: 0,
            replay_counter: [0; 8],
            key_nonce: Nonce::from_bytes(nonce_b),
            key_mic: mic_b,
            mic_offset_within_raw: m2.mic_offset,
            raw: m2.eapol.clone(),
        };

        let handshake = Handshake {
            ssid,
            ap_mac: MacAddr::from_bytes(pair.0),
            sta_mac: MacAddr::from_bytes(pair.1),
            a_nonce: Nonce::from_bytes(nonce_a),
            s_nonce: Nonce::from_bytes(nonce_b),
            m2,
        };

        self.emitted_count += 1;
        // Remove this pair after emitting to avoid duplicate emission
        self.pairs.remove(&pair);

        Ok(Some(handshake))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::PacketRecord;

    fn dot11_data_frame(addr1: &[u8; 6], addr2: &[u8; 6], addr3: &[u8; 6], qos: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(if qos { 0x88 } else { 0x08 });
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(addr1);
        out.extend_from_slice(addr2);
        out.extend_from_slice(addr3);
        out.extend_from_slice(&0u16.to_le_bytes());
        if qos {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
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
        body.push(2);
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&16u16.to_be_bytes());
        body.extend_from_slice(&replay_counter);
        body.extend_from_slice(nonce);
        body.extend_from_slice(&[0u8; 16]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(mic);
        body.extend_from_slice(&0u16.to_be_bytes());
        let mut eapol = Vec::new();
        eapol.push(2);
        eapol.push(3);
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }

    fn beacon_frame(bssid: &[u8; 6], ssid: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x80, 0x00]);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(bssid);
        frame.extend_from_slice(bssid);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&100u16.to_le_bytes());
        frame.extend_from_slice(&0x0411u16.to_le_bytes());
        frame.push(0);
        frame.push(ssid.len() as u8);
        frame.extend_from_slice(ssid);
        frame
    }

    fn packet(index: u64, payload: Vec<u8>) -> PacketRecord {
        PacketRecord {
            index,
            timestamp: 0,
            caplen: payload.len() as u32,
            orig_len: payload.len() as u32,
            payload,
            link_type: 105,
        }
    }

    #[test]
    fn extractor_waits_for_eof_and_late_ssid_before_emitting() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());

        // M2 arrives before M1. No handshake is emitted until the SSID is known
        // and finish() closes the capture.
        let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
        m2.extend_from_slice(&eapol_key_message(&[0x22; 32], &[0x33; 16], 0x010A));
        assert!(extractor.feed(packet(0, m2)).unwrap().is_empty());

        let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
        m1.extend_from_slice(&eapol_key_message(&[0x11; 32], &[0; 16], 0x008A));
        assert!(extractor.feed(packet(1, m1)).unwrap().is_empty());

        assert!(extractor.feed(packet(2, beacon_frame(&ap, b"LateNet"))).unwrap().is_empty());
        assert_eq!(extractor.buffered(), 1);

        let handshakes = extractor.finish().unwrap();
        assert_eq!(handshakes.len(), 1);
        assert_eq!(handshakes[0].m2.key_mic, [0x33; 16]);
        assert_eq!(handshakes[0].m2.replay_counter, [0; 8]);
        assert_eq!(handshakes[0].m2.key_length, 16);
        assert_eq!(handshakes[0].ssid, b"LateNet");
        assert_eq!(extractor.emitted_count(), 1);
    }

    #[test]
    fn extractor_rejects_mismatched_replay_counters() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());

        let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
        m1.extend_from_slice(&eapol_key_message_with_replay(
            &[0x11; 32], &[0; 16], 0x008A, [1; 8],
        ));
        let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
        m2.extend_from_slice(&eapol_key_message_with_replay(
            &[0x22; 32], &[0x33; 16], 0x010A, [2; 8],
        ));
        extractor.feed(packet(0, m1)).unwrap();
        extractor.feed(packet(1, m2)).unwrap();
        extractor.feed(packet(2, beacon_frame(&ap, b"LateNet"))).unwrap();

        assert!(extractor.finish().unwrap().is_empty());
        assert_eq!(extractor.emitted_count(), 0);
    }

    #[test]
    fn extractor_retains_two_successive_associations_for_one_pair() {
        let ap = [0x02, 0, 0, 0, 0, 3];
        let sta = [0x02, 0, 0, 0, 0, 4];
        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());

        for (index, replay) in [[1; 8], [2; 8]].into_iter().enumerate() {
            let mut m1 = dot11_data_frame(&ap, &sta, &ap, false);
            m1.extend_from_slice(&eapol_key_message_with_replay(
                &[0x10 + index as u8; 32], &[0; 16], 0x008A, replay,
            ));
            let mut m2 = dot11_data_frame(&ap, &sta, &ap, false);
            m2.extend_from_slice(&eapol_key_message_with_replay(
                &[0x20 + index as u8; 32], &[0x30 + index as u8; 16], 0x010A, replay,
            ));
            extractor.feed(packet((index * 2) as u64, m1)).unwrap();
            extractor.feed(packet((index * 2 + 1) as u64, m2)).unwrap();
        }
        extractor.feed(packet(4, beacon_frame(&ap, b"LateNet"))).unwrap();

        let handshakes = extractor.finish().unwrap();
        assert_eq!(handshakes.len(), 2);
        assert_ne!(
            handshakes[0].m2.replay_counter,
            handshakes[1].m2.replay_counter
        );
    }

    #[test]
    fn extractor_finishes_with_pending() {
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let nonce1 = [0x11u8; 32];

        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());

        // Only first EAPOL
        let mut p1 = dot11_data_frame(&a1, &a2, &a3, false);
        p1.extend_from_slice(&eapol_key_message(&nonce1, &[0x00u8; 16], 0x008A));
        let rec1 = PacketRecord {
            index: 0,
            timestamp: 0,
            caplen: p1.len() as u32,
            orig_len: p1.len() as u32,
            payload: p1,
            link_type: 105,
        };
        extractor.feed(rec1).unwrap();

        // finish() should not emit (incomplete)
        let hs = extractor.finish().unwrap();
        assert!(hs.is_empty());
    }

    #[test]
    fn extractor_enforces_pair_limit() {
        let config = ExtractorConfig {
            max_concurrent_pairs: 2,
            max_candidates_per_pair: 2,
        };
        let mut extractor = StreamingExtractor::new(config);

        // Create 3 distinct pairs, each with 1 frame
        // Pair 0: BSSID=aa:bb:cc:dd:ee:00, STA=aa:bb:cc:dd:ee:01
        // Pair 1: BSSID=aa:bb:cc:dd:ee:02, STA=aa:bb:cc:dd:ee:03
        // Pair 2: BSSID=aa:bb:cc:dd:ee:04, STA=aa:bb:cc:dd:ee:05
        for i in 0..3 {
            let bssid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, (i * 2) as u8];
            let sta = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, (i * 2 + 1) as u8];
            let mut p = dot11_data_frame(&bssid, &sta, &bssid, false);
            p.extend_from_slice(&eapol_key_message(&[0x11u8; 32], &[0x00u8; 16], 0x008A));
            let rec = PacketRecord {
                index: i,
                timestamp: 0,
                caplen: p.len() as u32,
                orig_len: p.len() as u32,
                payload: p,
                link_type: 105,
            };
            extractor.feed(rec).unwrap();
        }
        // Should only have 2 pairs (LRU evicted the first)
        assert_eq!(extractor.buffered(), 2);
    }
}
