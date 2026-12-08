//! SLH-DSA signature verification (FIPS 205).
//!
//! Implements `slh_verify` (FIPS 205 Algorithm 24) in its pure form with an empty context string, for
//! the SHA2 instantiation at security category 1 (`n = 16`, FIPS 205 Section 11.2.1), where SHA-256 and
//! MGF1-SHA-256 compute every hash. The parameter sets are SLH-DSA-SHA2-128-24 of the SP 800-230 initial
//! public draft and the stateless component of the SHRINCS draft. Only verification is implemented.
//!
//! All working state lives in fixed-size stack buffers, so verification does not allocate. Public key
//! and signature lengths are checked before any slicing; every other length is a function of the
//! (constant) parameter set.

use sha2::Sha256;
use sha2::digest::{FixedOutput, Update};

/// Security parameter `n`, in bytes.
const N: usize = 16;
/// Largest WOTS+ chain count `len` (SLH-DSA-SHA2-128-24, `lg_w = 2`: `len1 = 64`, `len2 = 4`).
const MAX_LEN: usize = 68;
/// Largest `H_msg` output length `m`, in bytes: one SHA-256 output, so MGF1 takes a single block.
const MAX_M: usize = 32;

/// `toByte(0, 1) || toByte(|ctx|, 1)` for an empty context string (FIPS 205 Algorithm 24, line 4).
const PURE_EMPTY_CONTEXT_PREFIX: [u8; 2] = [0, 0];

// ADRS type constants (FIPS 205 Section 4.2). The two PRF types are only used when signing.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// An SLH-DSA parameter set with `n = 16`. All derived sizes follow FIPS 205 Sections 5 and 9.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaParams {
    pub name: &'static str,
    /// Total hypertree height.
    pub h: usize,
    /// Number of hypertree layers.
    pub d: usize,
    /// Height of each XMSS tree, `h / d`.
    pub hp: usize,
    /// Height of each FORS tree.
    pub a: usize,
    /// Number of FORS trees.
    pub k: usize,
    /// Winternitz parameter as `lg(w)`.
    pub lg_w: usize,
    /// `H_msg` output length, in bytes.
    pub m: usize,
}

impl SlhDsaParams {
    #[allow(clippy::too_many_arguments)]
    const fn new(name: &'static str, h: usize, d: usize, hp: usize, a: usize, k: usize, lg_w: usize, m: usize) -> Self {
        let params = Self { name, h, d, hp, a, k, lg_w, m };
        // The fixed-size buffers hold every set's digest and WOTS+ digits; checked when the constant is built.
        assert!(params.m <= MAX_M && params.wots_len() <= MAX_LEN);
        params
    }

    /// Number of WOTS+ message chains, `ceil(8n / lg_w)` (FIPS 205 Section 5).
    pub const fn len1(&self) -> usize {
        (8 * N).div_ceil(self.lg_w)
    }

    /// Number of WOTS+ checksum chains (FIPS 205 Algorithm 1, gen_len2).
    pub const fn len2(&self) -> usize {
        let w = 1usize << self.lg_w;
        let max_checksum = self.len1() * (w - 1);
        let mut len2 = 1;
        let mut capacity = w;
        while capacity <= max_checksum {
            len2 += 1;
            capacity *= w;
        }
        len2
    }

    /// Total number of WOTS+ chains.
    pub const fn wots_len(&self) -> usize {
        self.len1() + self.len2()
    }

    /// Public key length, `PK.seed || PK.root`.
    pub const fn public_key_len(&self) -> usize {
        2 * N
    }

    /// Signature length, `(1 + k(1 + a) + h + d * len) * n` (FIPS 205 Algorithm 20, line 1).
    pub const fn signature_len(&self) -> usize {
        (1 + self.k * (1 + self.a) + self.h + self.d * self.wots_len()) * N
    }
}

/// SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHA2_128_24: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-128-24", 22, 1, 22, 24, 6, 2, 21);

/// The stateless component of SHRINCS, a draft Bitcoin BIP (see [`super::shrincs`]): FIPS 205 SLH-DSA
/// instantiated with SHA-256 as at security category 1, with `n = 16`, `h = 45`, `d = 5`, `h' = 9`,
/// `a = 13`, `k = 10`, `lg_w = 4`, `m = 24` and a budget of `2^40` signatures. Draft values, subject to
/// change.
pub const SHRINCS_STATELESS: SlhDsaParams = SlhDsaParams::new("SHRINCS-Stateless", 45, 5, 9, 13, 10, 4, 24);

/// Verifies a pure SLH-DSA signature with an empty context string (FIPS 205 Algorithm 24, slh_verify).
///
/// Returns `false` if `pk` or `sig` does not have the exact length the parameter set requires.
pub fn slh_verify(params: &SlhDsaParams, msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    slh_verify_prefixed(params, &[], msg, sig, pk)
}

/// [`slh_verify`] over the message `msg_prefix || msg`, without copying it.
pub(super) fn slh_verify_prefixed(params: &SlhDsaParams, msg_prefix: &[u8], msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if pk.len() != params.public_key_len() || sig.len() != params.signature_len() {
        return false;
    }
    let (pk_seed, pk_root) = pk.split_at(N);
    slh_verify_internal(params, &Sha2Hashes::new(pk_seed), [msg_prefix, msg], sig, pk_seed, pk_root)
}

/// FIPS 205 Algorithm 20, slh_verify_internal, over `M' = toByte(0, 1) || toByte(0, 1) || msg[0] || msg[1]`.
///
/// The caller has checked `sig.len() == p.signature_len()`.
fn slh_verify_internal(p: &SlhDsaParams, hashes: &Sha2Hashes, msg: [&[u8]; 2], sig: &[u8], pk_seed: &[u8], pk_root: &[u8]) -> bool {
    let (r, rest) = sig.split_at(N);
    let (sig_fors, sig_ht) = rest.split_at(p.k * (1 + p.a) * N);

    let digest = hashes.h_msg(r, pk_seed, pk_root, msg);
    let (md, idx_tree, idx_leaf) = split_digest(p, &digest[..p.m]);

    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);
    let pk_fors = fors_pk_from_sig(p, hashes, sig_fors, md, &mut adrs);

    ht_verify(p, hashes, &pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)
}

/// Splits an `H_msg` digest into the FORS message digest, the tree index and the leaf index
/// (FIPS 205 Algorithm 20, lines 9-13).
fn split_digest<'a>(p: &SlhDsaParams, digest: &'a [u8]) -> (&'a [u8], u64, u32) {
    let tree_bits = p.h - p.h / p.d;
    let leaf_bits = p.h / p.d;
    let (md, rest) = digest.split_at((p.k * p.a).div_ceil(8));
    let (tmp_idx_tree, rest) = rest.split_at(tree_bits.div_ceil(8));
    let tmp_idx_leaf = &rest[..leaf_bits.div_ceil(8)];
    let idx_tree = to_int(tmp_idx_tree) & low_bits_mask(tree_bits);
    let idx_leaf = (to_int(tmp_idx_leaf) & low_bits_mask(leaf_bits)) as u32;
    (md, idx_tree, idx_leaf)
}

/// FIPS 205 Algorithm 17, fors_pkFromSig.
fn fors_pk_from_sig(p: &SlhDsaParams, hashes: &Sha2Hashes, sig_fors: &[u8], md: &[u8], adrs: &mut Adrs) -> [u8; N] {
    // The FORS public key address only depends on the key pair address, so the roots can be
    // absorbed into T_k as they are computed (lines 21-24).
    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(FORS_ROOTS);
    fors_pk_adrs.set_key_pair_address(adrs.key_pair_address());
    let mut t_k = hashes.t_start(&fors_pk_adrs);

    for (i, (sig_tree, index)) in sig_fors.chunks_exact((1 + p.a) * N).zip(base_2b(md, p.a)).enumerate() {
        let (sk, auth) = sig_tree.split_at(N);
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << p.a) + index);
        let mut node = hashes.f(adrs, sk);
        root_from_auth_path(hashes, adrs, index, auth, &mut node);
        t_k.update(&node);
    }

    truncate(t_k)
}

/// FIPS 205 Algorithm 13, ht_verify.
fn ht_verify(
    p: &SlhDsaParams,
    hashes: &Sha2Hashes,
    msg: &[u8; N],
    sig_ht: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);

    let mut node = *msg;
    for (layer, sig_xmss) in sig_ht.chunks_exact((p.hp + p.wots_len()) * N).enumerate() {
        if layer > 0 {
            idx_leaf = (idx_tree & low_bits_mask(p.hp)) as u32;
            idx_tree >>= p.hp;
            adrs.set_layer_address(layer as u32);
            adrs.set_tree_address(idx_tree);
        }
        node = xmss_pk_from_sig(p, hashes, idx_leaf, sig_xmss, &node, &mut adrs);
    }
    node == *pk_root
}

/// FIPS 205 Algorithm 11, xmss_pkFromSig.
fn xmss_pk_from_sig(p: &SlhDsaParams, hashes: &Sha2Hashes, idx: u32, sig_xmss: &[u8], msg: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    let (sig, auth) = sig_xmss.split_at(p.wots_len() * N);
    let mut node = wots_pk_from_sig(p, hashes, sig, msg, adrs);

    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    root_from_auth_path(hashes, adrs, idx, auth, &mut node);
    node
}

/// FIPS 205 Algorithm 8, wots_pkFromSig.
fn wots_pk_from_sig(p: &SlhDsaParams, hashes: &Sha2Hashes, sig: &[u8], msg: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    let w_minus_1 = (1u32 << p.lg_w) - 1;
    let mut digits = [0u32; MAX_LEN];
    let digits = &mut digits[..p.wots_len()];
    wots_digits(p, msg, digits);

    // The WOTS+ public key address only depends on the key pair address, so the chain ends can be
    // absorbed into T_len as they are computed (lines 12-15).
    let mut wots_pk_adrs = *adrs;
    wots_pk_adrs.set_type_and_clear(WOTS_PK);
    wots_pk_adrs.set_key_pair_address(adrs.key_pair_address());
    let mut t_len = hashes.t_start(&wots_pk_adrs);

    for (i, (sig_chain, &digit)) in sig.chunks_exact(N).zip(digits.iter()).enumerate() {
        adrs.set_chain_address(i as u32);
        let end = chain(hashes, sig_chain, digit, w_minus_1 - digit, adrs);
        t_len.update(&end);
    }

    truncate(t_len)
}

/// The base-w message and checksum digits a WOTS+ signature signs (FIPS 205 Algorithm 8, lines 1-7).
fn wots_digits(p: &SlhDsaParams, msg: &[u8], digits: &mut [u32]) {
    let (len1, len2) = (p.len1(), p.len2());
    let w_minus_1 = (1u32 << p.lg_w) - 1;
    let (msg_digits, csum_digits) = digits.split_at_mut(len1);
    msg_digits.iter_mut().zip(base_2b(msg, p.lg_w)).for_each(|(digit, value)| *digit = value);
    let mut csum: u32 = msg_digits.iter().map(|digit| w_minus_1 - digit).sum();
    csum <<= (8 - ((len2 * p.lg_w) % 8)) % 8;
    let csum_bytes = csum.to_be_bytes();
    let csum_bytes = &csum_bytes[csum_bytes.len() - (len2 * p.lg_w).div_ceil(8)..];
    csum_digits.iter_mut().zip(base_2b(csum_bytes, p.lg_w)).for_each(|(digit, value)| *digit = value);
}

/// FIPS 205 Algorithm 5, chain.
fn chain(hashes: &Sha2Hashes, x: &[u8], start: u32, steps: u32, adrs: &mut Adrs) -> [u8; N] {
    let mut tmp = [0u8; N];
    tmp.copy_from_slice(x);
    for j in start..start + steps {
        adrs.set_hash_address(j);
        tmp = hashes.f(adrs, &tmp);
    }
    tmp
}

/// Climbs a Merkle authentication path from a leaf to the tree root (FIPS 205 Algorithm 11 lines 8-18,
/// Algorithm 17 lines 8-18). `adrs` holds the leaf's tree index and `node` the leaf on entry, and
/// `node` holds the root on return.
fn root_from_auth_path(hashes: &Sha2Hashes, adrs: &mut Adrs, leaf_idx: u32, auth: &[u8], node: &mut [u8; N]) {
    for (j, sibling) in auth.chunks_exact(N).enumerate() {
        adrs.set_tree_height(j as u32 + 1);
        // For an odd tree index, (index - 1) / 2 equals index / 2.
        adrs.set_tree_index(adrs.tree_index() >> 1);
        *node = if (leaf_idx >> j) & 1 == 0 { hashes.h(adrs, &node[..], sibling) } else { hashes.h(adrs, sibling, &node[..]) };
    }
}

/// FIPS 205 Algorithm 4, base_2b, as an endless iterator over the `b`-bit digits of `x`. The callers take
/// at most `8 * x.len() / b` digits.
fn base_2b(x: &[u8], b: usize) -> impl Iterator<Item = u32> + '_ {
    let mut bytes = x.iter();
    let mut bits = 0usize;
    let mut total = 0u64;
    std::iter::repeat_with(move || {
        while bits < b {
            // Supported parameter sets always provide enough input bytes.
            total = (total << 8) | u64::from(bytes.next().copied().unwrap_or(0));
            bits += 8;
        }
        bits -= b;
        let digit = ((total >> bits) & low_bits_mask(b)) as u32;
        // Keep only the bits not consumed yet, so `total` stays below 2^(b + 7).
        total &= low_bits_mask(bits);
        digit
    })
}

/// FIPS 205 Algorithm 2, toInt, for at most eight bytes.
fn to_int(x: &[u8]) -> u64 {
    x.iter().fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte))
}

fn low_bits_mask(bits: usize) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// `Trunc_n` of a finished SHA-256 state.
fn truncate(state: Sha256) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&state.finalize_fixed()[..N]);
    out
}

/// A hash address (FIPS 205 Section 4.2, Figure 2).
#[derive(Copy, Clone, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    fn set_word(&mut self, offset: usize, value: u32) {
        self.0[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(&self, offset: usize) -> u32 {
        u32::from_be_bytes([self.0[offset], self.0[offset + 1], self.0[offset + 2], self.0[offset + 3]])
    }

    fn set_layer_address(&mut self, layer: u32) {
        self.set_word(0, layer);
    }

    fn set_tree_address(&mut self, tree: u64) {
        // The tree address is 12 bytes; its top four bytes are always zero for supported heights.
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    fn set_type_and_clear(&mut self, typ: u32) {
        self.set_word(16, typ);
        self.0[20..32].fill(0);
    }

    fn set_key_pair_address(&mut self, index: u32) {
        self.set_word(20, index);
    }

    fn key_pair_address(&self) -> u32 {
        self.word(20)
    }

    fn set_chain_address(&mut self, index: u32) {
        self.set_word(24, index);
    }

    fn set_tree_height(&mut self, height: u32) {
        self.set_word(24, height);
    }

    fn set_hash_address(&mut self, index: u32) {
        self.set_word(28, index);
    }

    fn set_tree_index(&mut self, index: u32) {
        self.set_word(28, index);
    }

    fn tree_index(&self) -> u32 {
        self.word(28)
    }

    /// The 22-byte compressed address used by the SHA2 instantiations (FIPS 205 Section 11.2, Figure 18):
    /// `ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]`.
    fn compressed(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0] = self.0[3];
        out[1..9].copy_from_slice(&self.0[8..16]);
        out[9] = self.0[19];
        out[10..22].copy_from_slice(&self.0[20..32]);
        out
    }
}

/// The keyed hash functions of the SHA2 instantiation for `n = 16` (FIPS 205 Section 11.2.1), bound to
/// one `PK.seed`.
///
/// `F`, `H` and `T_l` all are `Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRS^c || M))`, so the state
/// after absorbing the constant `PK.seed || toByte(0, 64 - n)` block is kept and cloned per call.
struct Sha2Hashes {
    prefix: Sha256,
}

impl Sha2Hashes {
    fn new(pk_seed: &[u8]) -> Self {
        let mut prefix = Sha256::default();
        prefix.update(pk_seed);
        prefix.update(&[0u8; 64 - N]);
        Self { prefix }
    }

    /// `F(PK.seed, ADRS, M1)`.
    fn f(&self, adrs: &Adrs, m1: &[u8]) -> [u8; N] {
        let mut state = self.t_start(adrs);
        state.update(m1);
        truncate(state)
    }

    /// `H(PK.seed, ADRS, left || right)`.
    fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; N] {
        let mut state = self.t_start(adrs);
        state.update(left);
        state.update(right);
        truncate(state)
    }

    /// Starts `T_l(PK.seed, ADRS, ...)`; the caller absorbs the `l` inputs and truncates the result.
    fn t_start(&self, adrs: &Adrs) -> Sha256 {
        let mut state = self.prefix.clone();
        state.update(&adrs.compressed());
        state
    }

    /// `H_msg(R, PK.seed, PK.root, M') = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m)`
    /// for `M' = toByte(0, 1) || toByte(0, 1) || msg[0] || msg[1]`, with MGF1 as in RFC 8017 B.2.1. For
    /// `m <= 32` that is the first `m` bytes of the first MGF1 block, which this returns whole.
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: [&[u8]; 2]) -> [u8; MAX_M] {
        let mut inner = Sha256::default();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(&PURE_EMPTY_CONTEXT_PREFIX);
        msg.iter().for_each(|part| inner.update(part));
        let inner = inner.finalize_fixed();

        let mut mgf = Sha256::default();
        mgf.update(r);
        mgf.update(pk_seed);
        mgf.update(&inner);
        mgf.update(&0u32.to_be_bytes());
        mgf.finalize_fixed().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::{KeyGen, SerDes, Signer};

    /// SLH-DSA-SHA2-128s (FIPS 205 Table 2). Not a consensus parameter set: it exercises the shared SLH-DSA
    /// code against the independent `fips205` implementation.
    const SLH_DSA_SHA2_128S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-128s", 63, 7, 9, 12, 14, 4, 30);

    /// Every parameter set of this module.
    const ALL_SETS: [SlhDsaParams; 3] = [SLH_DSA_SHA2_128_24, SHRINCS_STATELESS, SLH_DSA_SHA2_128S];

    #[test]
    fn test_derived_lengths_match_published_tables() {
        // SP 800-230 ipd Table 1, the SHRINCS `SPHX_SIGNATURE_SIZE` (its 5,777-byte stateless signature less
        // the indicator byte), and FIPS 205 Table 2.
        assert_eq!((SLH_DSA_SHA2_128_24.public_key_len(), SLH_DSA_SHA2_128_24.signature_len()), (32, 3_856));
        assert_eq!((SHRINCS_STATELESS.public_key_len(), SHRINCS_STATELESS.signature_len()), (32, 5_776));
        assert_eq!((SLH_DSA_SHA2_128S.public_key_len(), SLH_DSA_SHA2_128S.signature_len()), (32, 7_856));
    }

    #[test]
    fn test_params_fit_fixed_buffers() {
        for p in ALL_SETS {
            assert!(p.wots_len() <= MAX_LEN && p.m <= MAX_M, "{}", p.name);
            assert_eq!(p.hp * p.d, p.h, "{}", p.name);
            // H_msg covers the FORS message digest and both hypertree indices (Algorithm 20, lines 9-11).
            let digest_len = (p.k * p.a).div_ceil(8) + (p.h - p.h / p.d).div_ceil(8) + (p.h / p.d).div_ceil(8);
            assert_eq!(digest_len, p.m, "{}", p.name);
            // base_2b over an n-byte WOTS+ message never reads past its input.
            assert!(p.len1() * p.lg_w <= 8 * N, "{}", p.name);
            // Tree indices fit the 32-bit ADRS words.
            assert!((p.k as u64) << p.a <= u64::from(u32::MAX) && p.hp < 32, "{}", p.name);
        }
    }

    #[test]
    fn test_len2_matches_gen_len2() {
        // FIPS 205 Section 5 gives len2 = 3 for lg_w = 4; SHRINCS WOTS_TW_CHAIN_COUNT1 and WOTS_TW_CHAIN_COUNT2.
        assert_eq!(SLH_DSA_SHA2_128S.wots_len(), 32 + 3);
        assert_eq!(SLH_DSA_SHA2_128_24.wots_len(), 64 + 4);
        assert_eq!(SHRINCS_STATELESS.wots_len(), 32 + 3);
    }

    #[test]
    fn test_base_2b() {
        let x = [0b1011_0011, 0b0101_1100, 0xff];
        let digits = |b: usize, count: usize| base_2b(&x, b).take(count).collect::<Vec<_>>();
        assert_eq!(digits(4, 4), [0b1011, 0b0011, 0b0101, 0b1100]);
        assert_eq!(digits(3, 3), [0b101, 0b100, 0b110]);
        assert_eq!(digits(2, 5), [0b10, 0b11, 0b00, 0b11, 0b01]);
        assert_eq!(digits(20, 1), [0b1011_0011_0101_1100_1111]);
        assert_eq!(digits(24, 1), [0b1011_0011_0101_1100_1111_1111]);
    }

    #[test]
    fn test_compressed_adrs_layout() {
        let mut adrs = Adrs::default();
        adrs.set_layer_address(0x11);
        adrs.set_tree_address(0x2233_4455_6677_8899);
        adrs.set_type_and_clear(0xaa);
        adrs.set_key_pair_address(0xbbcc_ddee);
        adrs.set_chain_address(0x0102_0304);
        adrs.set_hash_address(0x0506_0708);
        let expected: [u8; 22] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08,
        ];
        assert_eq!(adrs.compressed(), expected);
    }

    /// A message the size of a transaction signature hash.
    const MSG: [u8; 32] = [0x5a; 32];

    /// Offsets of the n-byte blocks of a signature in signature order (FIPS 205 Section 9.2): `R`, then each
    /// FORS tree's secret and authentication path, then each hypertree layer's WOTS+ chain values and
    /// XMSS authentication path. Each offset is paired with whether the block is the first or last of
    /// its run, so a sample of every block type is available.
    fn signature_blocks(p: &SlhDsaParams) -> Vec<(usize, bool)> {
        let mut blocks = vec![(0, true)];
        let mut run = |count: usize| {
            let start = blocks.last().map_or(0, |(offset, _)| offset + N);
            blocks.extend((0..count).map(|i| (start + i * N, i == 0 || i + 1 == count)));
        };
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

    /// Runs the accept/reject cases shared by every parameter set against one known-good signature.
    fn assert_accepts_and_rejects(p: &SlhDsaParams, msg: &[u8], pk: &[u8], sig: &[u8]) {
        assert!(slh_verify(p, msg, sig, pk), "{}: valid signature rejected", p.name);

        // One flipped bit in any n-byte block of the signature is rejected. Release builds flip a bit in
        // every block; debug builds flip one in the first and last block of every run, which still covers
        // every block type of every FORS tree and layer.
        let blocks = signature_blocks(p);
        assert_eq!(blocks.len() * N, sig.len(), "{}", p.name);
        for (i, &(offset, edge)) in blocks.iter().enumerate() {
            if cfg!(debug_assertions) && !edge {
                continue;
            }
            let position = offset + i % N;
            let mut tampered = sig.to_vec();
            tampered[position] ^= 1 << (i % 8);
            assert!(!slh_verify(p, msg, &tampered, pk), "{}: flipped bit in signature byte {position} accepted", p.name);
        }

        let mut wrong_pk = pk.to_vec();
        *wrong_pk.last_mut().unwrap() ^= 0x80;
        assert!(!slh_verify(p, msg, sig, &wrong_pk), "{}: wrong PK.root accepted", p.name);
        let mut wrong_seed = pk.to_vec();
        wrong_seed[0] ^= 0x01;
        assert!(!slh_verify(p, msg, sig, &wrong_seed), "{}: wrong PK.seed accepted", p.name);

        let mut wrong_msg = msg.to_vec();
        wrong_msg[0] ^= 0x01;
        assert!(!slh_verify(p, &wrong_msg, sig, pk), "{}: wrong message accepted", p.name);

        assert!(!slh_verify(p, msg, &sig[..sig.len() - 1], pk), "{}: truncated signature accepted", p.name);
        let extended = [sig, &[0u8][..]].concat();
        assert!(!slh_verify(p, msg, &extended, pk), "{}: extended signature accepted", p.name);
        assert!(!slh_verify(p, msg, sig, &pk[..pk.len() - 1]), "{}: truncated public key accepted", p.name);
        assert!(!slh_verify(p, msg, &[], &[]), "{}: empty input accepted", p.name);

        // The same bytes under any other parameter set are rejected.
        for other in ALL_SETS.iter().filter(|other| other.name != p.name) {
            assert!(!slh_verify(other, msg, sig, pk), "{}: accepted under {}", p.name, other.name);
        }
    }

    /// The shared SLH-DSA code (addresses, hashes, FORS, WOTS+ and the hypertree) verifies signatures of
    /// the independent `fips205` implementation, here for SLH-DSA-SHA2-128s.
    #[test]
    fn test_fips205_sha2_128s_cross_check() {
        use fips205::slh_dsa_sha2_128s as oracle;
        let (pk, sk) = oracle::KG::keygen_from_seed(&[0x01; oracle::N], &[0x02; oracle::N], &[0x03; oracle::N]);
        let sig = sk.try_sign(&MSG, &[], false).expect("fips205 signing");
        let pk = pk.into_bytes();
        assert_eq!(pk.len(), SLH_DSA_SHA2_128S.public_key_len());
        assert_eq!(sig.len(), SLH_DSA_SHA2_128S.signature_len());
        assert_accepts_and_rejects(&SLH_DSA_SHA2_128S, &MSG, &pk, &sig);
    }

    /// Checks a signature from a fixture file holding `pk=`, `msg=` and `sig=` hex lines; the header of each
    /// fixture file states its source.
    fn assert_fixture(p: &SlhDsaParams, fixture: &str) {
        let field = |name: &str| {
            let line = fixture.lines().find_map(|line| line.strip_prefix(name)).expect("fixture field");
            crate::hex::decode(line).expect("fixture hex")
        };
        assert_accepts_and_rejects(p, &field("msg="), &field("pk="), &field("sig="));
    }

    /// A signature by an SP 800-230 ipd signer written independently of this verifier.
    #[test]
    fn test_sp800_230_sha2_128_24_kaspa_pqv_vector() {
        assert_fixture(&SLH_DSA_SHA2_128_24, include_str!("test-data/slh_dsa_sha2_128_24_kaspa_pqv.txt"));
    }

    /// A signature of the SHRINCS reference implementation's stateless component alone (`slh_dsa_sign`)
    /// over a 32-byte message with an empty context. Complete SHRINCS signatures are tested in `shrincs`.
    #[test]
    fn test_shrincs_stateless_reference_vector() {
        assert_fixture(&SHRINCS_STATELESS, include_str!("test-data/shrincs_stateless_reference.txt"));
    }
}
