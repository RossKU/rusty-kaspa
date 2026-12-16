//! SHRINCS stateless signature verification.
//!
//! SHRINCS is BIP 363, a Bitcoin BIP in draft status (<https://github.com/SHRINCS/shrincs-bip>, `SHRINCS.md`
//! and `impl/shrincs.py` at commit `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, 2026-12-15). Its values
//! follow the draft and may change. This module implements the stateless path of `shrincs_verify` of the
//! reference implementation for an empty context string.
//!
//! A SHRINCS public key is `pk_seed || sl_root || sf_root` (48 bytes). The first signature byte, the
//! indicator, selects the component that verifies the rest. A stateless signature has the indicator
//! `0xff` (`FXMSS_HEIGHT`) followed by a 5,776-byte SLH-DSA signature with the [`SHRINCS_STATELESS`]
//! parameters under `pk_seed || sl_root`, verified by [`slh_dsa`](super::slh_dsa). It signs
//! `sf_root || message`, so in pure mode with an empty context the signed message is
//! `0x00 || 0x00 || sf_root || message`, which binds the signature to the whole public key.
//!
//! Every other indicator selects the stateful component of the draft, a one-time signature scheme that
//! is not supported here.

use super::slh_dsa::{self, N, SHRINCS_STATELESS};

/// Length of a SHRINCS public key, `pk_seed || sl_root || sf_root`.
pub const PUBLIC_KEY_LEN: usize = 3 * N;
/// The indicator byte of a stateless signature, `FXMSS_HEIGHT`.
pub const STATELESS_INDICATOR: u8 = 0xff;
/// Length of a stateless signature, the indicator byte and an SLH-DSA signature.
pub const STATELESS_SIGNATURE_LEN: usize = 1 + SHRINCS_STATELESS.signature_len();

/// Verifies a stateless SHRINCS signature over `msg` with an empty context string, as `shrincs_verify`
/// does for the indicator `0xff`.
///
/// Returns `false` for a public key that is not 48 bytes, a signature that is not 5,777 bytes, and a
/// signature with any other indicator, including the stateful signatures `shrincs_verify` accepts.
pub fn verify_stateless(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_LEN || sig.len() != STATELESS_SIGNATURE_LEN {
        return false;
    }
    let Some((&STATELESS_INDICATOR, body)) = sig.split_first() else {
        return false;
    };
    let (pk_seed_and_sl_root, sf_root) = pk.split_at(2 * N);
    slh_dsa::slh_verify_prefixed(&SHRINCS_STATELESS, sf_root, msg, body, pk_seed_and_sl_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha256;
    use sha2::digest::{FixedOutput, Update};

    /// `vectors/signatures_valid.csv` of the SHRINCS repository at commit
    /// `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, regenerated with its `tools/gen_test_vectors.py`. The file
    /// is byte-identical to the one the repository fingerprints in `vectors/signatures_valid.csv.fp`. It holds one
    /// stateless and five stateful signatures.
    const SIGNATURES_VALID: &str = include_str!("test-data/shrincs_signatures_valid.csv");
    const SIGNATURES_VALID_FINGERPRINT: &str = "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279";

    struct Vector {
        pk: Vec<u8>,
        msg: Vec<u8>,
        state_ctr: Option<u64>,
        sig: Vec<u8>,
    }

    /// Parses `SIGNATURES_VALID`. Every vector has an empty context string.
    fn vectors() -> Vec<Vector> {
        let mut lines = SIGNATURES_VALID.lines().map(|line| line.trim_end_matches('\r'));
        assert_eq!(lines.next(), Some("seckey,pubkey,message,ctx,opt_rand,state_ctr,signature"));
        lines
            .filter(|line| !line.is_empty())
            .map(|line| {
                let fields: Vec<&str> = line.split(',').collect();
                assert_eq!(fields.len(), 7, "{line}");
                assert_eq!(fields[3], "", "non-empty context");
                let hex = |field: &str| crate::hex::decode(field).expect("vector hex");
                Vector {
                    pk: hex(fields[1]),
                    msg: hex(fields[2]),
                    state_ctr: (!fields[5].is_empty()).then(|| fields[5].parse().expect("state_ctr")),
                    sig: hex(fields[6]),
                }
            })
            .collect()
    }

    fn stateless_vector() -> Vector {
        vectors().into_iter().find(|v| v.state_ctr.is_none()).expect("stateless vector")
    }

    /// Offsets and lengths of the fields of a stateless signature, in signature order, each paired with
    /// whether it is the first or last of a run of same-type blocks: the indicator, `R`, each FORS tree's
    /// secret and authentication path, and each hypertree layer's WOTS+ chain values and XMSS
    /// authentication path.
    fn signature_blocks() -> Vec<(usize, usize, bool)> {
        let mut blocks = vec![(0, 1, true)];
        let mut run = |count: usize| {
            let start = blocks.last().map_or(0, |&(offset, len, _)| offset + len);
            blocks.extend((0..count).map(|i| (start + i * N, N, i == 0 || i + 1 == count)));
        };
        let p = SHRINCS_STATELESS;
        run(1);
        for _ in 0..p.k {
            run(1);
            run(p.a);
        }
        for _ in 0..p.d {
            run(p.wots_len());
            run(p.hp);
        }
        blocks
    }

    #[test]
    fn test_vectors_match_the_published_fingerprint() {
        let fingerprint: [u8; 32] = Sha256::default().chain(SIGNATURES_VALID.as_bytes()).finalize_fixed().into();
        assert_eq!(faster_hex::hex_string(&fingerprint), SIGNATURES_VALID_FINGERPRINT);
    }

    #[test]
    fn test_signature_length_matches_the_draft() {
        // SHRINCS_SL_SIGNATURE_SIZE.
        assert_eq!(STATELESS_SIGNATURE_LEN, 5_777);
        assert_eq!(PUBLIC_KEY_LEN, 48);
    }

    #[test]
    fn test_stateless_reference_vector() {
        let Vector { pk, msg, sig, .. } = stateless_vector();
        assert!(verify_stateless(&msg, &sig, &pk), "valid signature rejected");

        // One flipped bit in every field and every 16-byte block; debug builds only flip the first and last
        // block of each run.
        let blocks = signature_blocks();
        assert_eq!(blocks.iter().map(|&(_, len, _)| len).sum::<usize>(), sig.len());
        for (i, &(offset, len, edge)) in blocks.iter().enumerate() {
            if cfg!(debug_assertions) && !edge {
                continue;
            }
            let position = offset + i % len;
            let mut tampered = sig.clone();
            tampered[position] ^= 1 << (i % 8);
            assert!(!verify_stateless(&msg, &tampered, &pk), "flipped bit in signature byte {position} accepted");
        }

        // Every other indicator, which in the draft would select the stateful component.
        for indicator in 0..STATELESS_INDICATOR {
            let mut other = sig.clone();
            other[0] = indicator;
            assert!(!verify_stateless(&msg, &other, &pk), "indicator {indicator} accepted");
        }

        // A tampered pk_seed, sl_root or sf_root.
        for offset in [0, N - 1, N, 2 * N - 1, 2 * N, PUBLIC_KEY_LEN - 1] {
            let mut wrong_pk = pk.clone();
            wrong_pk[offset] ^= 0x01;
            assert!(!verify_stateless(&msg, &sig, &wrong_pk), "public key byte {offset} tampered and accepted");
        }

        let mut wrong_msg = msg.clone();
        wrong_msg[0] ^= 0x01;
        assert!(!verify_stateless(&wrong_msg, &sig, &pk), "wrong message accepted");
        assert!(!verify_stateless(&[msg.as_slice(), &[0]].concat(), &sig, &pk), "extended message accepted");

        assert!(!verify_stateless(&msg, &sig[..sig.len() - 1], &pk), "truncated signature accepted");
        assert!(!verify_stateless(&msg, &[sig.as_slice(), &[0]].concat(), &pk), "extended signature accepted");
        assert!(!verify_stateless(&msg, &sig[1..], &pk), "signature without indicator accepted");
        assert!(!verify_stateless(&msg, &sig[..1], &pk), "indicator alone accepted");
        assert!(!verify_stateless(&msg, &[], &pk), "empty signature accepted");
        assert!(!verify_stateless(&msg, &sig, &pk[..PUBLIC_KEY_LEN - 1]), "truncated public key accepted");
        assert!(!verify_stateless(&msg, &sig, &[pk.as_slice(), &[0]].concat()), "extended public key accepted");
        for len in [0, N, 2 * N - 1] {
            assert!(!verify_stateless(&msg, &sig, &pk[..len]), "{len}-byte public key accepted");
        }

        // `sf_root || msg` is signed as one string, so moving the boundary between the public key and the
        // message must not verify.
        let longer_pk = [pk.as_slice(), &msg[..1]].concat();
        assert!(!verify_stateless(&msg[1..], &sig, &longer_pk), "first message byte moved into the public key accepted");
        let (shorter_pk, last_pk_byte) = pk.split_at(PUBLIC_KEY_LEN - 1);
        assert!(
            !verify_stateless(&[last_pk_byte, &msg].concat(), &sig, shorter_pk),
            "last public key byte moved into the message accepted"
        );
    }

    /// The stateful signatures of the reference vectors are valid under `shrincs_verify` but not stateless
    /// signatures, so they are rejected as they are, and with the stateless indicator.
    #[test]
    fn test_stateful_reference_vectors_are_rejected() {
        let stateful: Vec<Vector> = vectors().into_iter().filter(|v| v.state_ctr.is_some()).collect();
        assert_eq!(stateful.len(), 5);
        for vector in stateful {
            assert_ne!(vector.sig[0], STATELESS_INDICATOR);
            assert!(!verify_stateless(&vector.msg, &vector.sig, &vector.pk), "state_ctr {:?} accepted", vector.state_ctr);
            let mut relabelled = vector.sig.clone();
            relabelled[0] = STATELESS_INDICATOR;
            relabelled.resize(STATELESS_SIGNATURE_LEN, 0);
            assert!(!verify_stateless(&vector.msg, &relabelled, &vector.pk), "relabelled state_ctr {:?} accepted", vector.state_ctr);
        }
    }

    #[test]
    fn test_stateless_signature_binds_sf_root() {
        let vector = stateless_vector();
        let (pk_seed_and_sl_root, sf_root) = vector.pk.split_at(2 * N);
        let body = &vector.sig[1..];
        // The body is an SLH-DSA signature over `sf_root || msg`, and over nothing else.
        assert!(slh_dsa::slh_verify(&SHRINCS_STATELESS, &[sf_root, &vector.msg].concat(), body, pk_seed_and_sl_root));
        assert!(!slh_dsa::slh_verify(&SHRINCS_STATELESS, &vector.msg, body, pk_seed_and_sl_root));
    }
}
