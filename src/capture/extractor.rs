//! Streaming WPA2 handshake extractor with bounded memory.
//!
//! Consumes packet records one at a time and emits complete handshakes
//! as soon as both EAPOL-Key messages for a MAC pair are observed.
//! Internal state is bounded by explicit limits on concurrent pairs and
//! stored candidates per pair.

use crate::capture::{EapolCandidate, PacketRecord};
use crate::domain::wpa2::Handshake;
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
    /// Distinct reasons pairwise EAPOL-Key frames could not be verified
    /// (unsupported descriptor type/version), bounded and deduplicated so
    /// a hostile capture cannot grow this without limit.
    unsupported: Vec<String>,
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
            unsupported: Vec::new(),
        }
    }

    /// Reasons identifiable pairwise handshakes in this capture cannot be
    /// verified (unsupported descriptor type/version). Empty when every
    /// pairwise EAPOL-Key frame seen was supported.
    pub fn unsupported_reasons(&self) -> &[String] {
        &self.unsupported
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
            if let Some(reason) = cand.unsupported_reason()
                && self.unsupported.len() < 8
                && !self.unsupported.contains(&reason)
            {
                self.unsupported.push(reason);
            }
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
            if let Some(handshake) = self.try_assemble_handshake(pair, false)? {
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
            if let Some(handshake) = self.try_assemble_handshake(pair, true)? {
                out.push(handshake);
            }
        }
        Ok(out)
    }

    /// Fill in SSIDs learned after a handshake was already emitted.
    ///
    /// A handshake is emitted as soon as its EAPOL pair completes, which can
    /// be before the first beacon/probe response announcing the SSID (for
    /// example in a trimmed capture). Without the real SSID the PMK salt is
    /// wrong and no candidate can ever match, so callers that read the whole
    /// capture before cracking must run this pass first.
    pub fn fill_missing_ssids(&self, handshakes: &mut [Handshake]) {
        for handshake in handshakes.iter_mut() {
            if handshake.ssid.is_empty()
                && let Some(ssid) = self
                    .ssids
                    .get(&handshake.ap_mac.as_bytes())
                    .or_else(|| self.ssids.get(&handshake.sta_mac.as_bytes()))
            {
                handshake.ssid = ssid.clone();
            }
        }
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
        allow_replay_mismatch: bool,
    ) -> Result<Option<Handshake>, crate::error::Error> {
        let state = match self.pairs.get(&pair) {
            Some(s) if s.candidates.len() >= 2 => s,
            _ => return Ok(None),
        };

        let ssid = self
            .ssids
            .get(&pair.0)
            .cloned()
            .or_else(|| self.ssids.get(&pair.1).cloned())
            .unwrap_or_default();
        let candidates: Vec<_> = state.candidates.iter().cloned().collect();
        let Some(handshake) = crate::capture::eapol::assemble_handshake_matching(
            pair,
            &candidates,
            ssid,
            allow_replay_mismatch,
        ) else {
            return Ok(None);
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
        eapol_key_message_replay(nonce, mic, key_info, 0)
    }

    fn eapol_key_message_replay(
        nonce: &[u8; 32],
        mic: &[u8; 16],
        key_info: u16,
        replay: u64,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(2);
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&0u16.to_le_bytes());
        body.extend_from_slice(&replay.to_be_bytes());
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

    #[test]
    fn extractor_emits_on_second_frame() {
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let nonce1 = [0x11u8; 32];
        let nonce2 = [0x22u8; 32];
        let mic = [0x33u8; 16];

        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());

        // First EAPOL (message 1)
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
        let hs = extractor.feed(rec1).unwrap();
        assert!(hs.is_empty());
        assert_eq!(extractor.buffered(), 1);

        // Second EAPOL (message 2) - should emit handshake
        let mut p2 = dot11_data_frame(&a1, &a2, &a3, false);
        p2.extend_from_slice(&eapol_key_message(&nonce2, &mic, 0x010A));
        let rec2 = PacketRecord {
            index: 1,
            timestamp: 0,
            caplen: p2.len() as u32,
            orig_len: p2.len() as u32,
            payload: p2,
            link_type: 105,
        };
        let hs = extractor.feed(rec2).unwrap();
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].m2.key_mic, mic);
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
    #[test]
    fn stale_m2_does_not_shadow_later_complete_pair() {
        // M2 of an abandoned attempt (replay 1), then M1+M2 of a new
        // attempt (replay 2). Pairing the stale M2 with the new M1 on
        // replay mismatch would emit an unverifiable handshake and
        // discard the pair before the real M2 arrives.
        let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let sta = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];
        let mut extractor = StreamingExtractor::new(ExtractorConfig::default());
        let feed = |extractor: &mut StreamingExtractor, index: u64, msg: Vec<u8>| {
            let mut payload = dot11_data_frame(&bssid, &sta, &bssid, false);
            payload.extend_from_slice(&msg);
            extractor
                .feed(PacketRecord {
                    index,
                    timestamp: 0,
                    caplen: payload.len() as u32,
                    orig_len: payload.len() as u32,
                    payload,
                    link_type: 105,
                })
                .unwrap()
        };
        let stale_mic = [0xA1u8; 16];
        let real_mic = [0xB2u8; 16];
        assert!(
            feed(
                &mut extractor,
                0,
                eapol_key_message_replay(&[0x22; 32], &stale_mic, 0x010A, 1)
            )
            .is_empty()
        );
        assert!(
            feed(
                &mut extractor,
                1,
                eapol_key_message_replay(&[0x11; 32], &[0; 16], 0x008A, 2)
            )
            .is_empty()
        );
        let emitted = feed(
            &mut extractor,
            2,
            eapol_key_message_replay(&[0x33; 32], &real_mic, 0x010A, 2),
        );
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].m2.key_mic, real_mic);
        assert_eq!(
            emitted[0].a_nonce,
            crate::domain::wpa2::Nonce::from_bytes([0x11; 32])
        );
    }
}
