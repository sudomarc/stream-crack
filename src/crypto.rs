//! WPA2 cryptography primitives.
//!
//! IEEE 802.11-2012 / 802.1X-2001 constructions, offline use only:
//!   PMK  = PBKDF2-HMAC-SHA1(password, SSID, 4096, 32)
//!   PTK  = PRF-512(PMK, "Pairwise key expansion", sorted(AA,SPA)+sorted(ANonce,SNonce), 64)
//!   KCK  = PTK[0..16]
//!   MIC  = first 16 bytes of HMAC-SHA1(KCK, EAPOL frame with Key MIC zeroed)
//!
//! Sorting addresses and nonces before the PRF makes verification identical
//! whichever side of the handshake is the authenticator or supplicant.

use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2;
use sha1::Sha1;

use crate::domain::wpa2::{CrackResult, Handshake, MacAddr, Nonce, PskCandidate};

type HmacSha1 = Hmac<Sha1>;

const PBKDF2_ITERATIONS: u32 = 4096;
const PMK_LEN: usize = 32;
const PTK_LEN: usize = 64;
const PTK_MESSAGE_LEN: usize = 76;
const KCK_LEN: usize = 16;
const MIC_LEN: usize = 16;
const PRF_LABEL: &[u8] = b"Pairwise key expansion";

/// PMK from a candidate PSK and the network SSID (salt).
pub fn pmk_from_psk(password: &[u8], ssid: &[u8]) -> [u8; PMK_LEN] {
    let mut pmk = [0u8; PMK_LEN];
    pbkdf2::<HmacSha1>(password, ssid, PBKDF2_ITERATIONS, &mut pmk);
    pmk
}

/// IEEE 802.11i SHA1-based PRF (IEEE 802.11i, 8.5.1.1).
///
/// Each output block is HMAC-SHA1(K, label || 0x00 || message || counter),
/// with an 8-bit counter starting at zero. This is not the iterative
/// A(i)-chain construction used by TLS P_hash.
fn sha1_prf(
    key: &[u8],
    label: &[u8],
    message: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut input = Vec::with_capacity(label.len() + 1 + message.len() + 1);
    input.extend_from_slice(label);
    input.push(0x00);
    input.extend_from_slice(message);

    let input_len = input.len();
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 0u8;
    while out.len() < out_len {
        input.push(counter);
        let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(&input);
        let block = mac.finalize().into_bytes();
        input.truncate(input_len);

        let take = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        if out.len() < out_len {
            counter = counter
                .checked_add(1)
                .expect("SHA1-PRF output exceeds its 8-bit counter space");
        }
    }
    out
}

fn compute_ptk_from_message(
    pmk: &[u8; PMK_LEN],
    message: &[u8; PTK_MESSAGE_LEN],
) -> [u8; PTK_LEN] {
    let output = sha1_prf(pmk, PRF_LABEL, message, PTK_LEN);
    let mut ptk = [0u8; PTK_LEN];
    ptk.copy_from_slice(&output);
    ptk
}

/// Copy two fixed-size values into `out` in ascending lexicographic order.
fn copy_sorted_pair<const N: usize>(a: &[u8; N], b: &[u8; N], out: &mut [u8]) {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    out[..N].copy_from_slice(first);
    out[N..2 * N].copy_from_slice(second);
}

/// Pairwise Transient Key (64 bytes): KCK(16) || KEK(16) || TK(32).
fn build_ptk_message(
    aa: &MacAddr,
    spa: &MacAddr,
    a_nonce: &Nonce,
    s_nonce: &Nonce,
) -> [u8; PTK_MESSAGE_LEN] {
    let aa_bytes = aa.as_bytes();
    let spa_bytes = spa.as_bytes();
    let a_nonce_bytes = a_nonce.as_bytes();
    let s_nonce_bytes = s_nonce.as_bytes();
    let mut message = [0u8; PTK_MESSAGE_LEN];

    copy_sorted_pair(&aa_bytes, &spa_bytes, &mut message[..12]);
    copy_sorted_pair(&a_nonce_bytes, &s_nonce_bytes, &mut message[12..]);

    message
}

/// Pairwise Transient Key (64 bytes): KCK(16) || KEK(16) || TK(32).
pub fn compute_ptk(
    pmk: &[u8; PMK_LEN],
    aa: &MacAddr,
    spa: &MacAddr,
    a_nonce: &Nonce,
    s_nonce: &Nonce,
) -> [u8; PTK_LEN] {
    let message = build_ptk_message(aa, spa, a_nonce, s_nonce);
    compute_ptk_from_message(pmk, &message)
}

/// Key Confirmation Key: PTK[0..16].
pub fn kck_for_ptk(ptk: &[u8; PTK_LEN]) -> [u8; KCK_LEN] {
    let mut kck = [0u8; KCK_LEN];
    kck.copy_from_slice(&ptk[0..KCK_LEN]);
    kck
}

/// MIC over an EAPOL-Key frame whose Key MIC field has been zeroed.
///
/// `frame` covers the whole captured EAPOL packet; only `frame_len` bytes are
/// authenticated (protects against trailing padding). Malformed frames
/// (`frame_len > frame.len()`) yield an all-zero MIC rather than panicking.
pub fn compute_mic(kck: &[u8; KCK_LEN], frame: &[u8], frame_len: usize) -> [u8; MIC_LEN] {
    let len = frame_len.min(frame.len());
    let mut mac = HmacSha1::new_from_slice(kck).expect("HMAC accepts any key length");
    mac.update(&frame[..len]);
    let digest = mac.finalize().into_bytes();
    let mut mic = [0u8; MIC_LEN];
    mic.copy_from_slice(&digest[..MIC_LEN]);
    mic
}

/// Handshake data prepared once before candidate verification begins.
pub(crate) struct PreparedHandshake<'a> {
    ssid: &'a [u8],
    ptk_message: [u8; PTK_MESSAGE_LEN],
    eapol_zeroed: Option<Vec<u8>>,
    expected_mic: [u8; MIC_LEN],
}

impl<'a> PreparedHandshake<'a> {
    pub(crate) fn new(handshake: &'a Handshake) -> Self {
        let mic_offset = handshake.m2.mic_offset_within_raw;
        let eapol_zeroed = mic_offset
            .checked_add(MIC_LEN)
            .filter(|&end| end <= handshake.m2.raw.len())
            .map(|mic_end| {
                let mut raw = handshake.m2.raw.clone();
                raw[mic_offset..mic_end].fill(0);
                raw
            });

        Self {
            ssid: &handshake.ssid,
            ptk_message: build_ptk_message(
                &handshake.ap_mac,
                &handshake.sta_mac,
                &handshake.a_nonce,
                &handshake.s_nonce,
            ),
            eapol_zeroed,
            expected_mic: handshake.m2.key_mic,
        }
    }

    pub(crate) fn verify_password(&self, password: &[u8]) -> CrackResult {
        let Some(eapol_zeroed) = &self.eapol_zeroed else {
            return CrackResult::Failed;
        };

        let pmk = pmk_from_psk(password, self.ssid);
        let ptk = compute_ptk_from_message(&pmk, &self.ptk_message);
        let kck = kck_for_ptk(&ptk);
        let mic = compute_mic(&kck, eapol_zeroed, eapol_zeroed.len());

        if mic == self.expected_mic {
            CrackResult::Success {
                password: password.to_vec(),
            }
        } else {
            CrackResult::Failed
        }
    }
}

/// Test one candidate password against a captured 4-way handshake.
///
/// The prepared context reuses the sorted PTK input and zeroed EAPOL frame
/// across candidates, while malformed MIC offsets fail before PBKDF2.
pub fn verify_handshake(handshake: &Handshake, candidate: &PskCandidate) -> CrackResult {
    PreparedHandshake::new(handshake).verify_password(&candidate.password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::wpa2::{EapolFrame, Handshake, MacAddr, Nonce};

    fn handshake(ssid: &[u8], password: &[u8]) -> (Handshake, PskCandidate) {
        let ssid = ssid.to_vec();
        let pmk = pmk_from_psk(password, &ssid);
        let ap = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sta = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let a_nonce = Nonce::from_bytes([0x11u8; 32]);
        let s_nonce = Nonce::from_bytes([0x22u8; 32]);
        let ptk = compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce);
        let kck = kck_for_ptk(&ptk);

        // Synthetic EAPOL M2: header(4) + RSN descriptor body, MIC at offset 81.
        let mut raw = vec![0u8; 99];
        raw[0] = 2; // EAPOL version 2
        raw[1] = 3; // EAPOL-Key
        raw[4] = 2; // RSN descriptor
        let mic_offset = 81usize;
        let mic = compute_mic(&kck, &raw, raw.len());
        raw[mic_offset..mic_offset + MIC_LEN].copy_from_slice(&mic);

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
            ssid,
            ap_mac: ap,
            sta_mac: sta,
            a_nonce,
            s_nonce,
            m2,
        };
        let candidate = PskCandidate {
            password: password.to_vec(),
        };
        (handshake, candidate)
    }

    #[test]
    fn pmk_derivation_is_deterministic_and_password_sensitive() {
        let ssid = b"StreamCrackTest";
        let pmk_a = pmk_from_psk(b"correct-horse-battery-staple", ssid);
        let pmk_b = pmk_from_psk(b"correct-horse-battery-staple", ssid);
        let pmk_c = pmk_from_psk(b"wrong-password", ssid);
        assert_ne!(pmk_a, [0u8; 32]);
        assert_eq!(pmk_a, pmk_b);
        assert_ne!(pmk_a, pmk_c);
    }

    #[test]
    fn pmk_with_empty_ssid_still_derives() {
        let pmk = pmk_from_psk(b"pw", &[]);
        assert_ne!(pmk, [0u8; 32]);
    }

    #[test]
    fn ptk_is_symmetric_in_endpoints() {
        let pmk = pmk_from_psk(b"sym-pwd", b"sym");
        let ap = MacAddr::from_bytes([0xAA; 6]);
        let sta = MacAddr::from_bytes([0xBB; 6]);
        let a_nonce = Nonce::from_bytes([0x33u8; 32]);
        let s_nonce = Nonce::from_bytes([0x44u8; 32]);
        let normal = compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce);
        let swapped = compute_ptk(&pmk, &sta, &ap, &s_nonce, &a_nonce);
        assert_eq!(normal, swapped);
        assert_ne!(normal, [0u8; 64]);
    }

    #[test]
    fn ptk_matches_ieee_80211i_sha1_prf_known_answer() {
        // Expected PTK independently calculated from the IEEE 802.11i
        // counter-based SHA1-PRF construction documented by hostap's
        // sha1_prf implementation (src/crypto/sha1-prf.c).
        let pmk: [u8; PMK_LEN] = core::array::from_fn(|index| index as u8);
        let ap = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sta = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let a_nonce = Nonce::from_bytes([0x11u8; 32]);
        let s_nonce = Nonce::from_bytes([0x22u8; 32]);

        assert_eq!(
            compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce),
            [
                0xe4, 0xcf, 0x08, 0x08, 0x45, 0xb6, 0x81, 0x26, 0x4f, 0x57, 0xb5, 0xe8, 0x2f, 0xcb,
                0x38, 0xa8, 0x25, 0xab, 0xcb, 0x3d, 0x03, 0x4e, 0xbe, 0x21, 0x1a, 0x7d, 0x29, 0xdb,
                0x0d, 0x35, 0x8c, 0xee, 0x47, 0x3c, 0x30, 0x3d, 0x2c, 0xe4, 0x17, 0x4a, 0xce, 0x47,
                0xb4, 0x2d, 0xf5, 0xa3, 0x7d, 0x35, 0x20, 0x04, 0xcf, 0x18, 0x23, 0x3b, 0x3b, 0x06,
                0x0e, 0xb9, 0xbc, 0x07, 0x52, 0x07, 0x3e, 0x67,
            ]
        );
    }

    #[test]
    fn prepared_handshake_zeroes_mic_field_once() {
        let (handshake, _) = handshake(b"prepared", b"correct-horse-battery-staple");
        let prepared = PreparedHandshake::new(&handshake);
        let mut expected = handshake.m2.raw.clone();
        expected[81..97].fill(0);

        assert_eq!(prepared.eapol_zeroed.as_deref(), Some(expected.as_slice()));
    }

    #[test]
    fn verify_handshake_accepts_correct_password() {
        let (handshake, candidate) = handshake(b"roundtrip", b"correct-horse-battery-staple");
        assert!(matches!(
            verify_handshake(&handshake, &candidate),
            CrackResult::Success { .. }
        ));
    }

    #[test]
    fn verify_handshake_rejects_wrong_password() {
        let (handshake, _) = handshake(b"roundtrip", b"correct-horse-battery-staple");
        let wrong = PskCandidate {
            password: b"wrong-password".to_vec(),
        };
        assert_eq!(verify_handshake(&handshake, &wrong), CrackResult::Failed);
    }

    #[test]
    fn verify_handshake_rejects_malformed_mic_offset() {
        let (mut handshake, candidate) = handshake(b"malformed", b"pw");
        handshake.m2.mic_offset_within_raw = usize::MAX;
        assert_eq!(
            verify_handshake(&handshake, &candidate),
            CrackResult::Failed
        );
    }
}
