//! SHRINCS signature verification.
//!
//! SHRINCS is BIP 363, a Bitcoin BIP in draft status (<https://github.com/SHRINCS/shrincs-bip>, `SHRINCS.md`
//! and `impl/shrincs.py` at commit `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, 2026-12-15). Its values
//! follow the draft and may change. This module implements `shrincs_verify` of the reference
//! implementation for an empty context string.
//!
//! A SHRINCS public key is `pk_seed || sl_root || sf_root` (48 bytes). The first signature byte, the
//! indicator, selects the component that verifies the rest:
//!
//! - `0xff` (`FXMSS_HEIGHT`): the stateless component, a 5,776-byte SLH-DSA signature with the
//!   [`SHRINCS_STATELESS`] parameters over `sf_root || message` under `pk_seed || sl_root`, verified by
//!   [`slh_dsa`](super::slh_dsa).
//! - any other value: the stateful component, a WOTS+C one-time signature at a leaf of the signer's
//!   flexible XMSS (FXMSS) tree, whose root is `sf_root`. The indicator is the height of the leaf.
//!
//! A stateful signature is `indicator || R || leaf_index || counter || chains || auth_path`: the 16-byte
//! randomizer `R`, the leaf index in `ceil(min(depth, 32) / 8)` big-endian bytes, the 2-byte big-endian
//! WOTS+C counter, 32 chain values of 16 bytes and `depth` authentication path nodes of 16 bytes, where
//! `depth = 255 - indicator`. Its length is therefore 548 to 4,615 bytes and fixed by the indicator.
//!
//! The stateful component is a one-time signature scheme: the signer must keep state and never sign
//! twice with the same leaf. Verification cannot detect reuse.

use sha2::Sha256;
use sha2::digest::{FixedOutput, Update};

use super::slh_dsa::{self, Adrs, Instantiation, SHRINCS_STATELESS, Sha2Hashes};

/// Length of a SHRINCS public key, `pk_seed || sl_root || sf_root`.
pub const PUBLIC_KEY_LEN: usize = 3 * N;
/// The indicator byte of a stateless signature, `FXMSS_HEIGHT`.
pub const STATELESS_INDICATOR: u8 = 0xff;
/// Length of a stateless signature, the indicator byte and an SLH-DSA signature.
pub const STATELESS_SIGNATURE_LEN: usize = 1 + SHRINCS_STATELESS.signature_len();
/// Length of the shortest stateful signature (`SHRINCS_SF_SIGNATURE_SIZE_MIN`, a leaf at depth 1).
pub const STATEFUL_SIGNATURE_LEN_MIN: usize = stateful_signature_len(STATELESS_INDICATOR - 1);
/// Length of the longest stateful signature (`SHRINCS_SF_SIGNATURE_SIZE_MAX`, a leaf at depth 255).
pub const STATEFUL_SIGNATURE_LEN_MAX: usize = stateful_signature_len(0);

/// Hash output length in bytes.
const N: usize = 16;
/// `WOTS_C_CHAIN_BITS`: each WOTS+C chain encodes four bits.
const WOTS_C_CHAIN_BITS: usize = 4;
/// `WOTS_C_CHAIN_COUNT`: chains for a 128-bit digest. WOTS+C has no checksum chains.
const WOTS_C_CHAIN_COUNT: usize = 128 / WOTS_C_CHAIN_BITS;
/// `WOTS_C_CONSTANT_SUM`: the sum of chain indexes every valid counter must produce.
const WOTS_C_CONSTANT_SUM: u32 = 240;
/// The last index of a WOTS+C chain, `2^WOTS_C_CHAIN_BITS - 1`.
const WOTS_C_CHAIN_END: u32 = (1 << WOTS_C_CHAIN_BITS) - 1;
/// `FXMSS_INDEX_BITS`: leaf indices are at most 32 bits wide. They are still hashed as 8-byte big-endian
/// integers, in `H_msg_sf` and in the address.
const FXMSS_INDEX_BITS: usize = 32;

// Stateful ADRS types. Stateful addresses use the stateless layout, with the node height in place of the
// layer and the node index in place of the tree address.
const SF_WOTS_C_HASH: u32 = 16;
const SF_WOTS_C_PK: u32 = 17;
const SF_FXMSS_TREE: u32 = 18;
const SF_WOTS_C_GRIND: u32 = 22;

/// Bytes of the leaf index of a stateful signature at the given indicator (leaf height).
const fn leaf_index_len(indicator: u8) -> usize {
    let depth = (STATELESS_INDICATOR - indicator) as usize;
    let bits = if depth < FXMSS_INDEX_BITS { depth } else { FXMSS_INDEX_BITS };
    bits.div_ceil(8)
}

const fn stateful_signature_len(indicator: u8) -> usize {
    let depth = (STATELESS_INDICATOR - indicator) as usize;
    1 + N + leaf_index_len(indicator) + 2 + WOTS_C_CHAIN_COUNT * N + depth * N
}

/// The exact length of a SHRINCS signature whose first byte is `indicator`.
pub const fn signature_len(indicator: u8) -> usize {
    if indicator == STATELESS_INDICATOR { STATELESS_SIGNATURE_LEN } else { stateful_signature_len(indicator) }
}

/// Verifies a SHRINCS signature over `msg` with an empty context string, as `shrincs_verify` does.
///
/// Returns `false` for a public key that is not 48 bytes and for a signature that is empty or not the exact
/// length its indicator byte requires.
pub fn shrincs_verify(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    let Ok(pk) = <&[u8; PUBLIC_KEY_LEN]>::try_from(pk) else {
        return false;
    };
    let Some((&indicator, body)) = sig.split_first() else {
        return false;
    };
    if sig.len() != signature_len(indicator) {
        return false;
    }
    let (pk_seed_and_sl_root, sf_root) = pk.split_at(2 * N);
    if indicator == STATELESS_INDICATOR {
        // Stateless signatures are bound to the stateful key by signing `sf_root || msg`.
        return slh_dsa::slh_verify_prefixed(&SHRINCS_STATELESS, sf_root, msg, body, pk_seed_and_sl_root);
    }
    let (pk_seed, sl_root) = pk_seed_and_sl_root.split_at(N);
    verify_stateful(indicator, body, msg, pk_seed, sl_root, sf_root)
}

/// The stateful path of `shrincs_verify`. `body` is the signature after the indicator, of the length the
/// indicator requires.
fn verify_stateful(leaf_height: u8, body: &[u8], msg: &[u8], pk_seed: &[u8], sl_root: &[u8], sf_root: &[u8]) -> bool {
    let depth = (STATELESS_INDICATOR - leaf_height) as usize;
    let Some((r, rest)) = body.split_at_checked(N) else {
        return false;
    };
    let Some((index_bytes, rest)) = rest.split_at_checked(leaf_index_len(leaf_height)) else {
        return false;
    };
    let Some((counter, rest)) = rest.split_at_checked(2) else {
        return false;
    };
    let Some((chains, auth_path)) = rest.split_at_checked(WOTS_C_CHAIN_COUNT * N) else {
        return false;
    };
    if auth_path.len() != depth * N {
        return false;
    }

    // The index must address a node at this depth; at 32 bits or more every encoded index does.
    let leaf_index = index_bytes.iter().fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte));
    if depth < FXMSS_INDEX_BITS && leaf_index >> depth != 0 {
        return false;
    }

    // H_msg_sf over the bound message `toByte(0, 1) || toByte(0, 1) || sl_root || msg`.
    let mut leaf = [0u8; 9];
    leaf[0] = leaf_height;
    leaf[1..].copy_from_slice(&leaf_index.to_be_bytes());
    let inner =
        Sha256::default().chain(r).chain(pk_seed).chain(sf_root).chain(leaf).chain([0, 0]).chain(sl_root).chain(msg).finalize_fixed();
    let digest = Sha256::default().chain(r).chain(pk_seed).chain(inner).chain(leaf).finalize_fixed();

    let hashes = Sha2Hashes::<Sha256>::new(pk_seed, 64);
    let mut adrs = Adrs::default();
    adrs.set_layer_address(u32::from(leaf_height));
    adrs.set_tree_address(leaf_index);

    // H_grind hashes the first 10 bytes of the address: height, index and type.
    adrs.set_type_and_clear(SF_WOTS_C_GRIND);
    let mut grind = hashes.f_prefix().clone();
    grind.update(&adrs.compressed()[..10]);
    grind.update(&digest);
    grind.update(&[0u8; 8]);
    grind.update(counter);
    let grind = grind.finalize_fixed();

    // The counter is valid only if the 32 four-bit digits of the grind hash sum to the constant.
    let digit = |i: usize| u32::from((grind[i / 2] >> (4 * (1 - i % 2))) & 0x0f);
    if (0..WOTS_C_CHAIN_COUNT).map(digit).sum::<u32>() != WOTS_C_CONSTANT_SUM {
        return false;
    }

    // WOTS+C public key: each chain is completed from its digit to the chain end, then compressed by T_sf.
    let mut pk_adrs = adrs;
    pk_adrs.set_type_and_clear(SF_WOTS_C_PK);
    let mut t_sf = hashes.t_start(&pk_adrs);
    adrs.set_type_and_clear(SF_WOTS_C_HASH);
    for (i, chain) in chains.chunks_exact(N).enumerate() {
        adrs.set_chain_address(i as u32);
        let mut node = [0u8; N];
        node.copy_from_slice(chain);
        for j in digit(i)..WOTS_C_CHAIN_END {
            adrs.set_hash_address(j);
            let next = hashes.f(&adrs, &node);
            node.copy_from_slice(&next[..N]);
        }
        t_sf.update(&node);
    }
    let mut node = [0u8; N];
    node.copy_from_slice(&t_sf.finalize_fixed()[..N]);

    // FXMSS authentication path. Above the 32-bit index width every ancestor index is zero.
    adrs.set_type_and_clear(SF_FXMSS_TREE);
    for (level, sibling) in auth_path.chunks_exact(N).enumerate() {
        let ancestor = leaf_index.checked_shr(level as u32).unwrap_or(0);
        adrs.set_layer_address(u32::from(leaf_height) + level as u32 + 1);
        adrs.set_tree_address(ancestor >> 1);
        let parent = if ancestor & 1 == 0 { hashes.h(&adrs, &node, sibling) } else { hashes.h(&adrs, sibling, &node) };
        node.copy_from_slice(&parent[..N]);
    }
    node == *sf_root
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `vectors/signatures_valid.csv` of the SHRINCS repository at commit
    /// `c0cccc61c02ab0973f7e33aa88db2a12091b5439`, regenerated with its `tools/gen_test_vectors.py`. The file
    /// is byte-identical to the one the repository fingerprints in `vectors/signatures_valid.csv.fp`.
    const SIGNATURES_VALID: &str = include_str!("test-data/shrincs_signatures_valid.csv");
    const SIGNATURES_VALID_FINGERPRINT: &str = "7db1e21015b7bba6b8b70dc9e547038472ef9c86644086ffaf93d5c8154cd279";

    pub(crate) struct Vector {
        pub(crate) pk: Vec<u8>,
        pub(crate) msg: Vec<u8>,
        pub(crate) state_ctr: Option<u64>,
        pub(crate) sig: Vec<u8>,
    }

    /// Parses a `signatures_valid.csv` of the SHRINCS repository. Every vector has an empty context string.
    pub(crate) fn parse_vectors(csv: &str) -> Vec<Vector> {
        let mut lines = csv.lines().map(|line| line.trim_end_matches('\r'));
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

    fn vectors() -> Vec<Vector> {
        parse_vectors(SIGNATURES_VALID)
    }

    /// Offsets and lengths of the fields of a signature, in signature order, each paired with whether it
    /// is the first or last of a run of same-type blocks.
    fn signature_blocks(sig: &[u8]) -> Vec<(usize, usize, bool)> {
        let mut blocks = vec![(0, 1, true)];
        let mut run = |len: usize, count: usize| {
            let start = blocks.last().map_or(0, |&(offset, len, _)| offset + len);
            blocks.extend((0..count).map(|i| (start + i * len, len, i == 0 || i + 1 == count)));
        };
        if sig[0] == STATELESS_INDICATOR {
            let p = SHRINCS_STATELESS;
            run(N, 1);
            for _ in 0..p.k {
                run(N, 1);
                run(N, p.a);
            }
            for _ in 0..p.d {
                run(N, p.wots_len());
                run(N, p.hp);
            }
        } else {
            run(N, 1);
            run(leaf_index_len(sig[0]), 1);
            run(2, 1);
            run(N, WOTS_C_CHAIN_COUNT);
            run(N, (STATELESS_INDICATOR - sig[0]) as usize);
        }
        blocks
    }

    /// Accepts `sig` and rejects every tampered variant of it.
    fn assert_accepts_and_rejects(msg: &[u8], sig: &[u8], pk: &[u8]) {
        assert!(shrincs_verify(msg, sig, pk), "valid signature rejected");
        assert_eq!(sig.len(), signature_len(sig[0]));

        // One flipped bit in every field and every 16-byte block; debug builds only flip the first and last
        // block of each run.
        let blocks = signature_blocks(sig);
        assert_eq!(blocks.iter().map(|&(_, len, _)| len).sum::<usize>(), sig.len());
        for (i, &(offset, len, edge)) in blocks.iter().enumerate() {
            if cfg!(debug_assertions) && !edge {
                continue;
            }
            let position = offset + i % len;
            let mut tampered = sig.to_vec();
            tampered[position] ^= 1 << (i % 8);
            assert!(!shrincs_verify(msg, &tampered, pk), "flipped bit in signature byte {position} accepted");
        }

        // Every other indicator, with the signature body unchanged or cut to the length it requires.
        for indicator in 0..=u8::MAX {
            if indicator == sig[0] {
                continue;
            }
            let mut other = sig.to_vec();
            other[0] = indicator;
            assert!(!shrincs_verify(msg, &other, pk), "indicator {indicator} accepted");
            other.resize(signature_len(indicator), 0);
            assert!(!shrincs_verify(msg, &other, pk), "resized indicator {indicator} accepted");
        }

        // A tampered pk_seed, sl_root or sf_root.
        for offset in [0, N, 2 * N, PUBLIC_KEY_LEN - 1] {
            let mut wrong_pk = pk.to_vec();
            wrong_pk[offset] ^= 0x01;
            assert!(!shrincs_verify(msg, sig, &wrong_pk), "public key byte {offset} tampered and accepted");
        }

        let mut wrong_msg = msg.to_vec();
        wrong_msg[0] ^= 0x01;
        assert!(!shrincs_verify(&wrong_msg, sig, pk), "wrong message accepted");
        assert!(!shrincs_verify(&[msg, &[0]].concat(), sig, pk), "extended message accepted");

        assert!(!shrincs_verify(msg, &sig[..sig.len() - 1], pk), "truncated signature accepted");
        assert!(!shrincs_verify(msg, &[sig, &[0]].concat(), pk), "extended signature accepted");
        assert!(!shrincs_verify(msg, &sig[..1], pk), "indicator alone accepted");
        assert!(!shrincs_verify(msg, &[], pk), "empty signature accepted");
        assert!(!shrincs_verify(msg, sig, &pk[..PUBLIC_KEY_LEN - 1]), "truncated public key accepted");
        assert!(!shrincs_verify(msg, sig, &[pk, &[0]].concat()), "extended public key accepted");
    }

    #[test]
    fn test_vectors_match_the_published_fingerprint() {
        let fingerprint: [u8; 32] = Sha256::default().chain(SIGNATURES_VALID.as_bytes()).finalize_fixed().into();
        assert_eq!(faster_hex::hex_string(&fingerprint), SIGNATURES_VALID_FINGERPRINT);
    }

    #[test]
    fn test_signature_lengths_match_the_draft() {
        assert_eq!(STATELESS_SIGNATURE_LEN, 5_777);
        assert_eq!(STATEFUL_SIGNATURE_LEN_MIN, 548);
        assert_eq!(STATEFUL_SIGNATURE_LEN_MAX, 4_615);
        // The leaf index takes one byte up to depth 8 and four bytes from depth 25.
        assert_eq!(leaf_index_len(254), 1);
        assert_eq!(leaf_index_len(247), 1);
        assert_eq!(leaf_index_len(246), 2);
        assert_eq!(leaf_index_len(255 - 24), 3);
        assert_eq!(leaf_index_len(255 - 25), 4);
        assert_eq!(leaf_index_len(255 - 33), 4);
        assert_eq!(leaf_index_len(0), 4);
        for indicator in 0..STATELESS_INDICATOR {
            let len = signature_len(indicator);
            assert!((STATEFUL_SIGNATURE_LEN_MIN..=STATEFUL_SIGNATURE_LEN_MAX).contains(&len), "{indicator}");
        }
    }

    #[test]
    fn test_reference_vectors() {
        let vectors = vectors();
        let stateful = vectors.iter().filter(|v| v.state_ctr.is_some()).count();
        assert_eq!((stateful, vectors.len() - stateful), (5, 1));
        for vector in vectors {
            assert_eq!(vector.sig[0] == STATELESS_INDICATOR, vector.state_ctr.is_none());
            assert_accepts_and_rejects(&vector.msg, &vector.sig, &vector.pk);
        }
    }

    /// Runs a `signatures_valid.csv` named by `SHRINCS_SIGNATURES_VALID_CSV`, if set.
    #[test]
    fn test_external_vectors() {
        let Ok(path) = std::env::var("SHRINCS_SIGNATURES_VALID_CSV") else {
            return;
        };
        let vectors = parse_vectors(&std::fs::read_to_string(&path).expect("read vectors"));
        for vector in &vectors {
            assert!(shrincs_verify(&vector.msg, &vector.sig, &vector.pk), "{path}: state_ctr {:?}", vector.state_ctr);
        }
        eprintln!("{path}: {} vectors verified", vectors.len());
    }

    /// Stateful signatures that break exactly one rule, the leaf index range or the WOTS+C constant sum, and
    /// controls that break none; the header of the file states how they were made.
    #[test]
    fn test_single_rule_violations() {
        let fixture = include_str!("test-data/shrincs_single_rule_violations.txt");
        let mut counts = std::collections::BTreeMap::new();
        let mut accepted = Vec::new();
        for line in fixture.lines().filter(|line| !line.starts_with('#') && !line.is_empty()) {
            let fields: Vec<&str> = line.split(' ').collect();
            let [kind, pk, msg, sig] = fields[..] else { panic!("malformed line: {line}") };
            let hex = |field: &str| crate::hex::decode(field).expect("fixture hex");
            let (pk, msg, sig) = (hex(pk), hex(msg), hex(sig));
            assert_ne!(sig[0], STATELESS_INDICATOR);
            *counts.entry(kind).or_insert(0) += 1;
            if shrincs_verify(&msg, &sig, &pk) != (kind == "control") {
                accepted.push(format!("{kind} at depth {}", STATELESS_INDICATOR - sig[0]));
            }
        }
        assert!(accepted.is_empty(), "{} verdicts differ from the reference: {accepted:?}", accepted.len());
        assert_eq!(counts, [("control", 7), ("range-only", 13), ("sum-only", 7)].into_iter().collect());
    }

    #[test]
    fn test_wrong_leaf_index_is_rejected() {
        for vector in vectors().iter().filter(|v| v.state_ctr.is_some()) {
            let index_len = leaf_index_len(vector.sig[0]);
            let depth = (STATELESS_INDICATOR - vector.sig[0]) as usize;
            let index_bytes = 1 + N..1 + N + index_len;
            let index = vector.sig[index_bytes.clone()].iter().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
            // The neighbouring leaf, and for depths below 32 the first index past the last leaf.
            let mut candidates = vec![index ^ 1];
            if depth < FXMSS_INDEX_BITS {
                candidates.push(1 << depth);
            }
            for wrong in candidates {
                let mut sig = vector.sig.clone();
                sig[index_bytes.clone()].copy_from_slice(&wrong.to_be_bytes()[8 - index_len..]);
                assert!(!shrincs_verify(&vector.msg, &sig, &vector.pk), "leaf index {wrong} at depth {depth} accepted");
            }
        }
    }

    /// Under the 64-bit index width of earlier drafts, leaves at depth 57 or more carried an 8-byte index.
    /// That encoding of the deep reference vectors, 4 leading zero bytes longer, has the wrong length now.
    #[test]
    fn test_eight_byte_leaf_index_is_rejected() {
        let mut deep = 0;
        for vector in vectors().iter().filter(|v| v.state_ctr.is_some() && (STATELESS_INDICATOR - v.sig[0]) as usize > 32) {
            assert_eq!(leaf_index_len(vector.sig[0]), 4);
            let mut sig = vector.sig.clone();
            sig.splice(1 + N..1 + N, [0u8; 4]);
            assert!(!shrincs_verify(&vector.msg, &sig, &vector.pk), "8-byte index at state_ctr {:?} accepted", vector.state_ctr);
            deep += 1;
        }
        assert_eq!(deep, 2);
    }

    #[test]
    fn test_stateless_signature_binds_sf_root() {
        let vector = vectors().into_iter().find(|v| v.state_ctr.is_none()).unwrap();
        let (pk_seed_and_sl_root, sf_root) = vector.pk.split_at(2 * N);
        let body = &vector.sig[1..];
        // The body is an SLH-DSA signature over `sf_root || msg`, and over nothing else.
        assert!(slh_dsa::slh_verify(&SHRINCS_STATELESS, &[sf_root, &vector.msg].concat(), body, pk_seed_and_sl_root));
        assert!(!slh_dsa::slh_verify(&SHRINCS_STATELESS, &vector.msg, body, pk_seed_and_sl_root));
    }
}
