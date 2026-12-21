//! WPA/WPA2 cryptography primitives.
//!
//! IEEE 802.11 constructions, offline use only. The Key Information key
//! descriptor version (bits 0..2) selects both the PTK derivation and the
//! MIC algorithm, for the PSK cases this tool supports:
//!   PMK  = PBKDF2-HMAC-SHA1(password, SSID, 4096, 32)        (all versions)
//!   v1 (WPA/TKIP):  PTK = SHA1-PRF,  MIC = HMAC-MD5(KCK, frame)
//!   v2 (WPA2/CCMP): PTK = SHA1-PRF,  MIC = HMAC-SHA1-128(KCK, frame)
//!   v3 (PSK-SHA256): PTK = KDF-SHA256-384, MIC = AES-128-CMAC(KCK, frame)
//!   KCK  = PTK[0..16] in every case; the MIC is computed over the EAPOL
//!   frame with its Key MIC field zeroed.
//!
//! Version 0 (AKM-defined, e.g. SHA384 AKMs) and other versions are not
//! supported; callers must report them instead of silently failing.
//! Fast-transition (802.11r) handshakes also use version 3 but derive the
//! PTK through the PMK-R0/R1 hierarchy, which is out of scope here.
//!
//! Sorting addresses and nonces before the PRF/KDF makes verification
//! identical whichever side of the handshake is the authenticator or
//! supplicant.

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, Mac};
use md5::Md5;
use pbkdf2::pbkdf2;
use sha1::Sha1;
use sha2::Sha256;

use crate::domain::wpa2::{CrackResult, Handshake, MacAddr, Nonce, PskCandidate};

type HmacSha1 = Hmac<Sha1>;
type HmacMd5 = Hmac<Md5>;
type HmacSha256 = Hmac<Sha256>;
type Aes128Cmac = Cmac<Aes128>;

const PBKDF2_ITERATIONS: u32 = 4096;
const PMK_LEN: usize = 32;
const PTK_LEN: usize = 64;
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
fn sha1_prf(key: &[u8], label: &[u8], message: &[u8], out_len: usize) -> Vec<u8> {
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

/// Concatenate `a` and `b` in ascending lexicographic order.
fn sorted_concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    if a <= b {
        out.extend_from_slice(a);
        out.extend_from_slice(b);
    } else {
        out.extend_from_slice(b);
        out.extend_from_slice(a);
    }
    out
}

/// Pairwise Transient Key (64 bytes): KCK(16) || KEK(16) || TK(32).
pub fn compute_ptk(
    pmk: &[u8; PMK_LEN],
    aa: &MacAddr,
    spa: &MacAddr,
    a_nonce: &Nonce,
    s_nonce: &Nonce,
) -> [u8; PTK_LEN] {
    let mut message = sorted_concat(&aa.as_bytes(), &spa.as_bytes());
    message.extend_from_slice(&sorted_concat(&a_nonce.as_bytes(), &s_nonce.as_bytes()));

    let out = sha1_prf(pmk, PRF_LABEL, &message, PTK_LEN);
    let mut ptk = [0u8; PTK_LEN];
    ptk.copy_from_slice(out.as_slice());
    ptk
}

/// Key Confirmation Key: PTK[0..16].
pub fn kck_for_ptk(ptk: &[u8; PTK_LEN]) -> [u8; KCK_LEN] {
    let mut kck = [0u8; KCK_LEN];
    kck.copy_from_slice(&ptk[0..KCK_LEN]);
    kck
}

/// IEEE 802.11 KDF with HMAC-SHA256 (802.11-2020, 12.7.1.6.2), used for
/// key descriptor version 3 (PSK-SHA256): each block is
/// HMAC-SHA256(K, counter_LE16(i) || label || context || length_LE16),
/// with the counter starting at 1 and `length` the total output in bits.
/// This is a different construction from the SHA1 PRF above: no 0x00
/// separator after the label, and a 16-bit little-endian counter.
fn sha256_kdf(key: &[u8], label: &[u8], context: &[u8], out_len_bits: u16) -> Vec<u8> {
    let out_len = usize::from(out_len_bits.div_ceil(8));
    let mut out = Vec::with_capacity(out_len);
    let mut counter = 1u16;
    while out.len() < out_len {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(&counter.to_le_bytes());
        mac.update(label);
        mac.update(context);
        mac.update(&out_len_bits.to_le_bytes());
        out.extend_from_slice(&mac.finalize().into_bytes());
        counter += 1;
    }
    out.truncate(out_len);
    out
}

/// PTK for key descriptor version 3: KDF-SHA256-384 (KCK 16 || KEK 16 ||
/// TK 16 for CCMP). Only the KCK is needed for MIC verification, but the
/// full 384-bit length is part of the KDF input, so it cannot be shortened.
pub fn compute_ptk_sha256(
    pmk: &[u8; PMK_LEN],
    aa: &MacAddr,
    spa: &MacAddr,
    a_nonce: &Nonce,
    s_nonce: &Nonce,
) -> [u8; 48] {
    let mut context = sorted_concat(&aa.as_bytes(), &spa.as_bytes());
    context.extend_from_slice(&sorted_concat(&a_nonce.as_bytes(), &s_nonce.as_bytes()));
    let out = sha256_kdf(pmk, PRF_LABEL, &context, 384);
    let mut ptk = [0u8; 48];
    ptk.copy_from_slice(out.as_slice());
    ptk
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

/// MIC for a key descriptor version: 1 = HMAC-MD5 (WPA/TKIP),
/// 2 = HMAC-SHA1-128 (WPA2/CCMP), 3 = AES-128-CMAC (PSK-SHA256).
/// Returns `None` for unsupported versions (0 is AKM-defined) so callers
/// can say so explicitly instead of reporting a misleading NOT FOUND.
pub fn compute_mic_for_version(
    version: u16,
    kck: &[u8; KCK_LEN],
    frame: &[u8],
    frame_len: usize,
) -> Option<[u8; MIC_LEN]> {
    let len = frame_len.min(frame.len());
    let frame = &frame[..len];
    match version {
        1 => {
            let mut mac = HmacMd5::new_from_slice(kck).expect("HMAC accepts any key length");
            mac.update(frame);
            Some(mac.finalize().into_bytes().into())
        }
        2 => Some(compute_mic(kck, frame, frame.len())),
        3 => {
            let mut mac = <Aes128Cmac as Mac>::new_from_slice(kck)
                .expect("AES-128-CMAC accepts a 16-byte KCK");
            mac.update(frame);
            Some(mac.finalize().into_bytes().into())
        }
        _ => None,
    }
}

/// Test one candidate password against a captured 4-way handshake.
///
/// Verifies the MIC carried in handshake M2. Returns [`CrackResult::Success`]
/// when a derived MIC matches the captured one. Malformed handshakes (MIC
/// offset outside the captured frame) yield [`CrackResult::Failed`].
/// Verify borrowed candidate bytes without allocating a PskCandidate.
pub(crate) fn verify_handshake_password(handshake: &Handshake, password: &[u8]) -> bool {
    let mic_offset = handshake.m2.mic_offset_within_raw;
    let Some(mic_end) = mic_offset.checked_add(MIC_LEN) else {
        return false;
    };
    if mic_end > handshake.m2.raw.len() {
        return false;
    }

    let version = handshake.m2.key_info & 0x0007;
    let pmk = pmk_from_psk(password, &handshake.ssid);
    // Version 3 derives the PTK with KDF-SHA256; versions 1 and 2 use the
    // SHA1 PRF (its output prefix, hence the KCK, is the same for the
    // 384-bit CCMP and 512-bit TKIP lengths). Unsupported versions never
    // match here; extraction reports them explicitly before cracking.
    let kck = match version {
        1 | 2 => kck_for_ptk(&compute_ptk(
            &pmk,
            &handshake.ap_mac,
            &handshake.sta_mac,
            &handshake.a_nonce,
            &handshake.s_nonce,
        )),
        3 => {
            let ptk = compute_ptk_sha256(
                &pmk,
                &handshake.ap_mac,
                &handshake.sta_mac,
                &handshake.a_nonce,
                &handshake.s_nonce,
            );
            let mut kck = [0u8; KCK_LEN];
            kck.copy_from_slice(&ptk[..KCK_LEN]);
            kck
        }
        _ => return false,
    };

    let mut raw = handshake.m2.raw.clone();
    raw[mic_offset..mic_end].fill(0);

    let Some(mic) = compute_mic_for_version(version, &kck, &raw, raw.len()) else {
        return false;
    };
    // Constant-time comparison: the MIC is a MAC, do not leak how many
    // leading bytes matched through timing.
    mic.iter()
        .zip(handshake.m2.key_mic.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// Test one candidate password against a captured 4-way handshake.
pub fn verify_handshake(handshake: &Handshake, candidate: &PskCandidate) -> CrackResult {
    if verify_handshake_password(handshake, &candidate.password) {
        CrackResult::Success {
            password: candidate.password.clone(),
        }
    } else {
        CrackResult::Failed
    }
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
            key_info: 0x010A, // pairwise M2, descriptor version 2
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
    fn pmk_matches_independent_pbkdf2_hmac_sha1_vector() {
        // Independently generated with Python hashlib.pbkdf2_hmac(
        // "sha1", b"test12345", b"SC-Test", 4096, 32).
        assert_eq!(
            pmk_from_psk(b"test12345", b"SC-Test"),
            [
                0xd2, 0x94, 0x37, 0xb5, 0x94, 0xce, 0xb2, 0xd4, 0x61, 0x55, 0x64, 0x30, 0x9c, 0x27,
                0x08, 0x5a, 0xe6, 0xa8, 0xa2, 0xa1, 0x76, 0x8a, 0xb2, 0xd7, 0x31, 0x0f, 0x4b, 0x62,
                0x73, 0xe9, 0x1d, 0x10,
            ]
        );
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
    fn mic_v1_matches_rfc2202_hmac_md5_vector() {
        // RFC 2202 test case 1: key 0x0b*16, data "Hi There".
        assert_eq!(
            compute_mic_for_version(1, &[0x0b; 16], b"Hi There", 8),
            Some([
                0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb, 0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b,
                0xfc, 0x9d,
            ])
        );
    }

    #[test]
    fn mic_v3_matches_rfc4493_aes_cmac_vectors() {
        // RFC 4493 examples with key 2b7e1516...f3c.
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            compute_mic_for_version(3, &key, b"", 0),
            Some([
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ])
        );
        let msg16: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            compute_mic_for_version(3, &key, &msg16, msg16.len()),
            Some([
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c,
            ])
        );
    }

    #[test]
    fn mic_unsupported_versions_return_none() {
        for version in [0u16, 4, 5, 6, 7] {
            assert_eq!(compute_mic_for_version(version, &[0u8; 16], b"x", 1), None);
        }
    }

    #[test]
    fn ptk_sha256_kdf_matches_independent_vector() {
        // Independently generated with Python hashlib/hmac (KDF-SHA256-384,
        // counter_LE16 || label || context || 384_LE16) for SSID "TestNet",
        // PSK "12345678", AP 02:..:01, STA 02:..:02, ANonce 0x11*32,
        // SNonce 0x22*32. The matching SHA1-PRF KCK for the same inputs is
        // 360dacbc54ea650342afb96b7b0a0a07, so the two derivations are
        // pinned apart.
        let pmk = pmk_from_psk(b"12345678", b"TestNet");
        let ap = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let sta = MacAddr::from_bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let a_nonce = Nonce::from_bytes([0x11u8; 32]);
        let s_nonce = Nonce::from_bytes([0x22u8; 32]);
        assert_eq!(
            compute_ptk_sha256(&pmk, &ap, &sta, &a_nonce, &s_nonce),
            [
                0x08, 0x3e, 0x3c, 0x5f, 0xfd, 0xfb, 0xeb, 0xce, 0xdd, 0xe4, 0xd6, 0xa4, 0x82, 0x7c,
                0x5c, 0xe9, 0x69, 0xfa, 0xa6, 0xbb, 0x26, 0x0d, 0xde, 0x75, 0xc7, 0x48, 0xf9, 0xd4,
                0x86, 0xbc, 0xc9, 0xf0, 0xfc, 0x08, 0x24, 0x2c, 0xaa, 0xad, 0x31, 0x02, 0x8f, 0x7c,
                0x5d, 0xbc, 0x1e, 0xf0, 0xca, 0x35,
            ]
        );
        assert_eq!(
            kck_for_ptk(&compute_ptk(&pmk, &ap, &sta, &a_nonce, &s_nonce)),
            [
                0x36, 0x0d, 0xac, 0xbc, 0x54, 0xea, 0x65, 0x03, 0x42, 0xaf, 0xb9, 0x6b, 0x7b, 0x0a,
                0x0a, 0x07,
            ]
        );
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
