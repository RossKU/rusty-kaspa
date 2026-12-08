//! SLH-DSA signature verification (FIPS 205).
//!
//! Implements `slh_verify` (FIPS 205 Algorithm 24) in its pure form with an empty context string,
//! for the twelve FIPS 205 parameter sets (Table 2), the six limited-signature parameter sets of
//! the SP 800-230 initial public draft (Table 1), and the parameter set of the stateless component
//! of the SHRINCS draft. Only verification is implemented.
//!
//! All working state lives in fixed-size stack buffers sized for the largest supported parameter
//! set, so verification does not allocate. Public key and signature lengths are checked before any
//! slicing; every other length is a function of the (constant) parameter set.

use sha2::digest::{ExtendableOutput, FixedOutput, Update, XofReader};
use sha2::{Sha256, Sha512};
use sha3::Shake256;

/// Largest security parameter `n` among the supported sets, in bytes.
const MAX_N: usize = 32;
/// Largest WOTS+ chain count `len` (SLH-DSA-*-256-24: `len1 = 128`, `len2 = 5`).
const MAX_LEN: usize = 133;
/// Largest FORS tree count `k` (SLH-DSA-*-256f).
const MAX_K: usize = 35;
/// Largest `H_msg` output length `m`, in bytes (SLH-DSA-*-256f).
const MAX_M: usize = 49;

/// `toByte(0, 1) || toByte(|ctx|, 1)` for an empty context string (FIPS 205 Algorithm 24, line 4).
const PURE_EMPTY_CONTEXT_PREFIX: [u8; 2] = [0, 0];

// ADRS type constants (FIPS 205 Section 4.2). The two PRF types are only used when signing.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// The hash function family a parameter set is instantiated with (FIPS 205 Section 11).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HashFamily {
    /// SHA-256, plus SHA-512 for `H`, `T_l` and `H_msg` when `n > 16` (Sections 11.2.1 and 11.2.2).
    Sha2,
    /// SHAKE256 (Section 11.1).
    Shake,
}

/// An SLH-DSA parameter set. All derived sizes follow FIPS 205 Sections 5 and 9.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SlhDsaParams {
    pub name: &'static str,
    pub family: HashFamily,
    /// Security parameter, in bytes.
    pub n: usize,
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
    const fn new(
        name: &'static str,
        family: HashFamily,
        n: usize,
        h: usize,
        d: usize,
        hp: usize,
        a: usize,
        k: usize,
        lg_w: usize,
        m: usize,
    ) -> Self {
        Self { name, family, n, h, d, hp, a, k, lg_w, m }
    }

    /// Number of WOTS+ message chains, `ceil(8n / lg_w)` (FIPS 205 Section 5).
    pub const fn len1(&self) -> usize {
        (8 * self.n).div_ceil(self.lg_w)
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
        2 * self.n
    }

    /// Signature length, `(1 + k(1 + a) + h + d * len) * n` (FIPS 205 Algorithm 20, line 1).
    pub const fn signature_len(&self) -> usize {
        (1 + self.k * (1 + self.a) + self.h + self.d * self.wots_len()) * self.n
    }
}

/// SLH-DSA-SHA2-128s (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_128S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-128s", HashFamily::Sha2, 16, 63, 7, 9, 12, 14, 4, 30);
/// SLH-DSA-SHAKE-128s (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_128S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-128s", HashFamily::Shake, 16, 63, 7, 9, 12, 14, 4, 30);
/// SLH-DSA-SHA2-128f (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_128F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-128f", HashFamily::Sha2, 16, 66, 22, 3, 6, 33, 4, 34);
/// SLH-DSA-SHAKE-128f (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_128F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-128f", HashFamily::Shake, 16, 66, 22, 3, 6, 33, 4, 34);
/// SLH-DSA-SHA2-192s (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_192S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-192s", HashFamily::Sha2, 24, 63, 7, 9, 14, 17, 4, 39);
/// SLH-DSA-SHAKE-192s (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_192S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-192s", HashFamily::Shake, 24, 63, 7, 9, 14, 17, 4, 39);
/// SLH-DSA-SHA2-192f (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_192F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-192f", HashFamily::Sha2, 24, 66, 22, 3, 8, 33, 4, 42);
/// SLH-DSA-SHAKE-192f (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_192F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-192f", HashFamily::Shake, 24, 66, 22, 3, 8, 33, 4, 42);
/// SLH-DSA-SHA2-256s (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_256S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-256s", HashFamily::Sha2, 32, 64, 8, 8, 14, 22, 4, 47);
/// SLH-DSA-SHAKE-256s (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_256S: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-256s", HashFamily::Shake, 32, 64, 8, 8, 14, 22, 4, 47);
/// SLH-DSA-SHA2-256f (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_256F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-256f", HashFamily::Sha2, 32, 68, 17, 4, 9, 35, 4, 49);
/// SLH-DSA-SHAKE-256f (FIPS 205 Table 2).
pub const SLH_DSA_SHAKE_256F: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHAKE-256f", HashFamily::Shake, 32, 68, 17, 4, 9, 35, 4, 49);

/// SLH-DSA-SHA2-128-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHA2_128_24: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-128-24", HashFamily::Sha2, 16, 22, 1, 22, 24, 6, 2, 21);
/// SLH-DSA-SHAKE-128-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHAKE_128_24: SlhDsaParams =
    SlhDsaParams::new("SLH-DSA-SHAKE-128-24", HashFamily::Shake, 16, 22, 1, 22, 24, 6, 2, 21);
/// SLH-DSA-SHA2-192-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHA2_192_24: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-192-24", HashFamily::Sha2, 24, 21, 1, 21, 25, 9, 3, 32);
/// SLH-DSA-SHAKE-192-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHAKE_192_24: SlhDsaParams =
    SlhDsaParams::new("SLH-DSA-SHAKE-192-24", HashFamily::Shake, 24, 21, 1, 21, 25, 9, 3, 32);
/// SLH-DSA-SHA2-256-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHA2_256_24: SlhDsaParams = SlhDsaParams::new("SLH-DSA-SHA2-256-24", HashFamily::Sha2, 32, 21, 1, 21, 25, 12, 2, 41);
/// SLH-DSA-SHAKE-256-24 (NIST SP 800-230 ipd, April 2026, Table 1). Draft values, subject to change.
pub const SLH_DSA_SHAKE_256_24: SlhDsaParams =
    SlhDsaParams::new("SLH-DSA-SHAKE-256-24", HashFamily::Shake, 32, 21, 1, 21, 25, 12, 2, 41);

/// The stateless component of SHRINCS, a draft Bitcoin BIP (https://github.com/SHRINCS/shrincs-bip,
/// `SHRINCS.md` at commit `f6ec72bc`, 2026-12-07): FIPS 205 SLH-DSA instantiated with SHA-256 as at
/// security category 1, with `n = 16`, `h = 45`, `d = 5`, `h' = 9`, `a = 13`, `k = 10`, `lg_w = 4`,
/// `m = 24` and a budget of `2^40` signatures. Draft values, subject to change.
pub const SHRINCS_STATELESS: SlhDsaParams = SlhDsaParams::new("SHRINCS-Stateless", HashFamily::Sha2, 16, 45, 5, 9, 13, 10, 4, 24);

/// Verifies a pure SLH-DSA signature with an empty context string (FIPS 205 Algorithm 24, slh_verify).
///
/// Returns `false` if `pk` or `sig` does not have the exact length the parameter set requires.
pub fn slh_verify(params: &SlhDsaParams, msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if pk.len() != params.public_key_len() || sig.len() != params.signature_len() {
        return false;
    }
    let (pk_seed, pk_root) = pk.split_at(params.n);
    match (params.family, params.n) {
        (HashFamily::Sha2, 16) => slh_verify_internal(params, &Sha2Hashes::<Sha256>::new(pk_seed, 64), msg, sig, pk_seed, pk_root),
        (HashFamily::Sha2, _) => slh_verify_internal(params, &Sha2Hashes::<Sha512>::new(pk_seed, 128), msg, sig, pk_seed, pk_root),
        (HashFamily::Shake, _) => slh_verify_internal(params, &ShakeHashes::new(pk_seed), msg, sig, pk_seed, pk_root),
    }
}

/// FIPS 205 Algorithm 20, slh_verify_internal, over `M' = toByte(0, 1) || toByte(0, 1) || msg`.
///
/// The caller has checked `sig.len() == params.signature_len()`.
fn slh_verify_internal<I: Instantiation>(
    p: &SlhDsaParams,
    hashes: &I,
    msg: &[u8],
    sig: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
) -> bool {
    let n = p.n;
    let (r, rest) = sig.split_at(n);
    let (sig_fors, sig_ht) = rest.split_at(p.k * (1 + p.a) * n);

    let mut digest = [0u8; MAX_M];
    let digest = &mut digest[..p.m];
    hashes.h_msg(r, pk_seed, pk_root, msg, digest);

    let (md, idx_tree, idx_leaf) = split_digest(p, digest);

    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);
    let pk_fors = fors_pk_from_sig(p, hashes, sig_fors, md, &mut adrs);

    ht_verify(p, hashes, &pk_fors[..n], sig_ht, idx_tree, idx_leaf, pk_root)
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
fn fors_pk_from_sig<I: Instantiation>(p: &SlhDsaParams, hashes: &I, sig_fors: &[u8], md: &[u8], adrs: &mut Adrs) -> [u8; MAX_N] {
    let n = p.n;
    let mut indices = [0u32; MAX_K];
    let indices = &mut indices[..p.k];
    base_2b(md, p.a, indices);

    // The FORS public key address only depends on the key pair address, so the roots can be
    // absorbed into T_k as they are computed (lines 21-24).
    let mut fors_pk_adrs = *adrs;
    fors_pk_adrs.set_type_and_clear(FORS_ROOTS);
    fors_pk_adrs.set_key_pair_address(adrs.key_pair_address());
    let mut t_k = hashes.t_start(&fors_pk_adrs);

    for (i, (sig_tree, &index)) in sig_fors.chunks_exact((1 + p.a) * n).zip(indices.iter()).enumerate() {
        let (sk, auth) = sig_tree.split_at(n);
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << p.a) + index);
        let mut node = hashes.f(adrs, sk);
        root_from_auth_path(hashes, adrs, index, auth, &mut node[..n]);
        t_k.update(&node[..n]);
    }

    let mut pk = [0u8; MAX_N];
    t_k.finalize_truncated(&mut pk[..n]);
    pk
}

/// FIPS 205 Algorithm 13, ht_verify.
fn ht_verify<I: Instantiation>(
    p: &SlhDsaParams,
    hashes: &I,
    msg: &[u8],
    sig_ht: &[u8],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    let n = p.n;
    let mut adrs = Adrs::default();
    adrs.set_tree_address(idx_tree);

    let mut node = [0u8; MAX_N];
    node[..n].copy_from_slice(msg);
    for (layer, sig_xmss) in sig_ht.chunks_exact((p.hp + p.wots_len()) * n).enumerate() {
        if layer > 0 {
            idx_leaf = (idx_tree & low_bits_mask(p.hp)) as u32;
            idx_tree >>= p.hp;
            adrs.set_layer_address(layer as u32);
            adrs.set_tree_address(idx_tree);
        }
        node = xmss_pk_from_sig(p, hashes, idx_leaf, sig_xmss, &node[..n], &mut adrs);
    }
    node[..n] == *pk_root
}

/// FIPS 205 Algorithm 11, xmss_pkFromSig.
fn xmss_pk_from_sig<I: Instantiation>(
    p: &SlhDsaParams,
    hashes: &I,
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8],
    adrs: &mut Adrs,
) -> [u8; MAX_N] {
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    let (sig, auth) = sig_xmss.split_at(p.wots_len() * p.n);
    let mut node = wots_pk_from_sig(p, hashes, sig, msg, adrs);

    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    root_from_auth_path(hashes, adrs, idx, auth, &mut node[..p.n]);
    node
}

/// FIPS 205 Algorithm 8, wots_pkFromSig.
fn wots_pk_from_sig<I: Instantiation>(p: &SlhDsaParams, hashes: &I, sig: &[u8], msg: &[u8], adrs: &mut Adrs) -> [u8; MAX_N] {
    let n = p.n;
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

    for (i, (sig_chain, &digit)) in sig.chunks_exact(n).zip(digits.iter()).enumerate() {
        adrs.set_chain_address(i as u32);
        let end = chain(hashes, sig_chain, digit, w_minus_1 - digit, adrs);
        t_len.update(&end[..n]);
    }

    let mut pk = [0u8; MAX_N];
    t_len.finalize_truncated(&mut pk[..n]);
    pk
}

/// The base-w message and checksum digits a WOTS+ signature signs (FIPS 205 Algorithm 8, lines 1-7).
fn wots_digits(p: &SlhDsaParams, msg: &[u8], digits: &mut [u32]) {
    let (len1, len2) = (p.len1(), p.len2());
    let w_minus_1 = (1u32 << p.lg_w) - 1;
    base_2b(msg, p.lg_w, &mut digits[..len1]);
    let mut csum: u32 = digits[..len1].iter().map(|digit| w_minus_1 - digit).sum();
    csum <<= (8 - ((len2 * p.lg_w) % 8)) % 8;
    let csum_bytes = csum.to_be_bytes();
    base_2b(&csum_bytes[csum_bytes.len() - (len2 * p.lg_w).div_ceil(8)..], p.lg_w, &mut digits[len1..]);
}

/// FIPS 205 Algorithm 5, chain.
fn chain<I: Instantiation>(hashes: &I, x: &[u8], start: u32, steps: u32, adrs: &mut Adrs) -> [u8; MAX_N] {
    let n = x.len();
    let mut tmp = [0u8; MAX_N];
    tmp[..n].copy_from_slice(x);
    for j in start..start + steps {
        adrs.set_hash_address(j);
        tmp = hashes.f(adrs, &tmp[..n]);
    }
    tmp
}

/// Climbs a Merkle authentication path from a leaf to the tree root (FIPS 205 Algorithm 11 lines 8-18,
/// Algorithm 17 lines 8-18). `adrs` holds the leaf's tree index and `node` the leaf on entry, and
/// `node` holds the root on return.
fn root_from_auth_path<I: Instantiation>(hashes: &I, adrs: &mut Adrs, leaf_idx: u32, auth: &[u8], node: &mut [u8]) {
    let n = node.len();
    for (j, sibling) in auth.chunks_exact(n).enumerate() {
        adrs.set_tree_height(j as u32 + 1);
        // For an odd tree index, (index - 1) / 2 equals index / 2.
        adrs.set_tree_index(adrs.tree_index() >> 1);
        let parent = if (leaf_idx >> j) & 1 == 0 { hashes.h(adrs, node, sibling) } else { hashes.h(adrs, sibling, node) };
        node.copy_from_slice(&parent[..n]);
    }
}

/// FIPS 205 Algorithm 4, base_2b. Reads `ceil(out.len() * b / 8)` bytes of `x`.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    let mut bytes = x.iter();
    let mut bits = 0usize;
    let mut total = 0u64;
    for digit in out.iter_mut() {
        while bits < b {
            // Supported parameter sets always provide enough input bytes.
            total = (total << 8) | u64::from(bytes.next().copied().unwrap_or(0));
            bits += 8;
        }
        bits -= b;
        *digit = ((total >> bits) & low_bits_mask(b)) as u32;
        // Keep only the bits not consumed yet, so `total` stays below 2^(b + 7).
        total &= low_bits_mask(bits);
    }
}

/// FIPS 205 Algorithm 2, toInt, for at most eight bytes.
fn to_int(x: &[u8]) -> u64 {
    x.iter().fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte))
}

fn low_bits_mask(bits: usize) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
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

/// Finalizes a hash state into an output of at most the state's natural length (`Trunc_n`).
trait FinalizeTruncated {
    fn finalize_truncated(self, out: &mut [u8]);
}

impl FinalizeTruncated for Sha256 {
    fn finalize_truncated(self, out: &mut [u8]) {
        out.copy_from_slice(&self.finalize_fixed()[..out.len()]);
    }
}

impl FinalizeTruncated for Sha512 {
    fn finalize_truncated(self, out: &mut [u8]) {
        out.copy_from_slice(&self.finalize_fixed()[..out.len()]);
    }
}

impl FinalizeTruncated for Shake256 {
    fn finalize_truncated(self, out: &mut [u8]) {
        self.finalize_xof().read(out);
    }
}

/// The keyed hash functions of one instantiation (FIPS 205 Section 11), bound to one `PK.seed`.
///
/// `F`, `H` and `T_l` all have the form `Hash(PK.seed || pad || ADRS || M)`, so each instantiation keeps
/// the state after absorbing the constant `PK.seed || pad` prefix and clones it per call.
trait Instantiation {
    type F: Clone + Update + FinalizeTruncated;
    type T: Clone + Update + FinalizeTruncated;

    fn f_prefix(&self) -> &Self::F;
    fn t_prefix(&self) -> &Self::T;
    fn absorb_adrs(state: &mut impl Update, adrs: &Adrs);

    /// `H_msg(R, PK.seed, PK.root, M')` for `M' = toByte(0, 1) || toByte(0, 1) || msg`.
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]);

    /// `F(PK.seed, ADRS, M1)`. Only the first `n` bytes of the result are meaningful.
    fn f(&self, adrs: &Adrs, m1: &[u8]) -> [u8; MAX_N] {
        let mut state = self.f_prefix().clone();
        Self::absorb_adrs(&mut state, adrs);
        state.update(m1);
        let mut out = [0u8; MAX_N];
        state.finalize_truncated(&mut out[..m1.len()]);
        out
    }

    /// `H(PK.seed, ADRS, left || right)`. Only the first `n` bytes of the result are meaningful.
    fn h(&self, adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; MAX_N] {
        let mut state = self.t_start(adrs);
        state.update(left);
        state.update(right);
        let mut out = [0u8; MAX_N];
        state.finalize_truncated(&mut out[..left.len()]);
        out
    }

    /// Starts `T_l(PK.seed, ADRS, ...)`; the caller absorbs the `l` inputs and finalizes into `n` bytes.
    fn t_start(&self, adrs: &Adrs) -> Self::T {
        let mut state = self.t_prefix().clone();
        Self::absorb_adrs(&mut state, adrs);
        state
    }
}

/// The SHA2 instantiation (FIPS 205 Sections 11.2.1 and 11.2.2). `T` is the hash used for `H`, `T_l`
/// and `H_msg`: SHA-256 when `n = 16` and SHA-512 otherwise. `F` always uses SHA-256.
struct Sha2Hashes<T> {
    f_prefix: Sha256,
    t_prefix: T,
}

impl<T: Default + Update> Sha2Hashes<T> {
    /// `t_block_len` is the block length of `T`, which the `toByte(0, block - n)` padding fills up to.
    fn new(pk_seed: &[u8], t_block_len: usize) -> Self {
        const ZEROS: [u8; 128] = [0; 128];
        let mut f_prefix = Sha256::default();
        f_prefix.update(pk_seed);
        f_prefix.update(&ZEROS[..64 - pk_seed.len()]);
        let mut t_prefix = T::default();
        t_prefix.update(pk_seed);
        t_prefix.update(&ZEROS[..t_block_len - pk_seed.len()]);
        Self { f_prefix, t_prefix }
    }
}

impl<T: Clone + Default + Update + FixedOutput + FinalizeTruncated> Instantiation for Sha2Hashes<T> {
    type F = Sha256;
    type T = T;

    fn f_prefix(&self) -> &Sha256 {
        &self.f_prefix
    }

    fn t_prefix(&self) -> &T {
        &self.t_prefix
    }

    fn absorb_adrs(state: &mut impl Update, adrs: &Adrs) {
        state.update(&adrs.compressed());
    }

    /// `MGF1-Hash(R || PK.seed || Hash(R || PK.seed || PK.root || M'), m)`, with MGF1 as in RFC 8017 B.2.1.
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]) {
        let mut inner = T::default();
        inner.update(r);
        inner.update(pk_seed);
        inner.update(pk_root);
        inner.update(&PURE_EMPTY_CONTEXT_PREFIX);
        inner.update(msg);
        let inner = inner.finalize_fixed();

        let mut mgf_seed = T::default();
        mgf_seed.update(r);
        mgf_seed.update(pk_seed);
        mgf_seed.update(&inner);
        for (counter, block) in out.chunks_mut(inner.len()).enumerate() {
            let mut state = mgf_seed.clone();
            state.update(&(counter as u32).to_be_bytes());
            state.finalize_truncated(block);
        }
    }
}

/// The SHAKE instantiation (FIPS 205 Section 11.1).
struct ShakeHashes {
    prefix: Shake256,
}

impl ShakeHashes {
    fn new(pk_seed: &[u8]) -> Self {
        let mut prefix = Shake256::default();
        prefix.update(pk_seed);
        Self { prefix }
    }
}

impl Instantiation for ShakeHashes {
    type F = Shake256;
    type T = Shake256;

    fn f_prefix(&self) -> &Shake256 {
        &self.prefix
    }

    fn t_prefix(&self) -> &Shake256 {
        &self.prefix
    }

    fn absorb_adrs(state: &mut impl Update, adrs: &Adrs) {
        state.update(&adrs.0);
    }

    /// `SHAKE256(R || PK.seed || PK.root || M', 8m)`.
    fn h_msg(&self, r: &[u8], pk_seed: &[u8], pk_root: &[u8], msg: &[u8], out: &mut [u8]) {
        let mut state = Shake256::default();
        state.update(r);
        state.update(pk_seed);
        state.update(pk_root);
        state.update(&PURE_EMPTY_CONTEXT_PREFIX);
        state.update(msg);
        state.finalize_truncated(out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips205::traits::{SerDes, Signer};

    pub(crate) const FIPS_205_SETS: [SlhDsaParams; 12] = [
        SLH_DSA_SHA2_128S,
        SLH_DSA_SHAKE_128S,
        SLH_DSA_SHA2_128F,
        SLH_DSA_SHAKE_128F,
        SLH_DSA_SHA2_192S,
        SLH_DSA_SHAKE_192S,
        SLH_DSA_SHA2_192F,
        SLH_DSA_SHAKE_192F,
        SLH_DSA_SHA2_256S,
        SLH_DSA_SHAKE_256S,
        SLH_DSA_SHA2_256F,
        SLH_DSA_SHAKE_256F,
    ];

    pub(crate) const SP_800_230_IPD_SETS: [SlhDsaParams; 6] = [
        SLH_DSA_SHA2_128_24,
        SLH_DSA_SHAKE_128_24,
        SLH_DSA_SHA2_192_24,
        SLH_DSA_SHAKE_192_24,
        SLH_DSA_SHA2_256_24,
        SLH_DSA_SHAKE_256_24,
    ];

    /// Every supported parameter set.
    fn all_sets() -> impl Iterator<Item = &'static SlhDsaParams> {
        FIPS_205_SETS.iter().chain(SP_800_230_IPD_SETS.iter()).chain(std::iter::once(&SHRINCS_STATELESS))
    }

    #[test]
    fn test_derived_lengths_match_published_tables() {
        // (public key bytes, signature bytes) from FIPS 205 Table 2, SP 800-230 ipd Table 1 and the
        // SHRINCS `SPHX_SIGNATURE_SIZE` (its 5,777-byte stateless signature less the indicator byte).
        let expected = [
            (32, 7_856),
            (32, 7_856),
            (32, 17_088),
            (32, 17_088),
            (48, 16_224),
            (48, 16_224),
            (48, 35_664),
            (48, 35_664),
            (64, 29_792),
            (64, 29_792),
            (64, 49_856),
            (64, 49_856),
            (32, 3_856),
            (32, 3_856),
            (48, 7_752),
            (48, 7_752),
            (64, 14_944),
            (64, 14_944),
            (32, 5_776),
        ];
        assert_eq!(all_sets().count(), expected.len());
        for (p, (pk_len, sig_len)) in all_sets().zip(expected) {
            assert_eq!(p.public_key_len(), pk_len, "{}", p.name);
            assert_eq!(p.signature_len(), sig_len, "{}", p.name);
        }
    }

    #[test]
    fn test_params_fit_fixed_buffers() {
        for p in all_sets() {
            assert!(p.n <= MAX_N && p.wots_len() <= MAX_LEN && p.k <= MAX_K && p.m <= MAX_M, "{}", p.name);
            assert_eq!(p.hp * p.d, p.h, "{}", p.name);
            // H_msg covers the FORS message digest and both hypertree indices (Algorithm 20, lines 9-11).
            let digest_len = (p.k * p.a).div_ceil(8) + (p.h - p.h / p.d).div_ceil(8) + (p.h / p.d).div_ceil(8);
            assert_eq!(digest_len, p.m, "{}", p.name);
            // base_2b over an n-byte WOTS+ message never reads past its input.
            assert!(p.len1() * p.lg_w <= 8 * p.n, "{}", p.name);
            // Tree indices fit the 32-bit ADRS words.
            assert!((p.k as u64) << p.a <= u64::from(u32::MAX) && p.hp < 32, "{}", p.name);
        }
    }

    #[test]
    fn test_len2_matches_gen_len2() {
        // FIPS 205 Section 5 gives len2 = 3 for all lg_w = 4 sets.
        for p in FIPS_205_SETS {
            assert_eq!(p.len2(), 3, "{}", p.name);
        }
        assert_eq!(SLH_DSA_SHA2_128_24.wots_len(), 64 + 4);
        assert_eq!(SLH_DSA_SHA2_192_24.wots_len(), 64 + 3);
        assert_eq!(SLH_DSA_SHA2_256_24.wots_len(), 128 + 5);
        // SHRINCS WOTS_TW_CHAIN_COUNT1 and WOTS_TW_CHAIN_COUNT2.
        assert_eq!(SHRINCS_STATELESS.wots_len(), 32 + 3);
    }

    #[test]
    fn test_base_2b() {
        let x = [0b1011_0011, 0b0101_1100, 0xff];
        let mut out = [0u32; 4];
        base_2b(&x, 4, &mut out);
        assert_eq!(out, [0b1011, 0b0011, 0b0101, 0b1100]);
        let mut out = [0u32; 3];
        base_2b(&x, 3, &mut out);
        assert_eq!(out, [0b101, 0b100, 0b110]);
        let mut out = [0u32; 1];
        base_2b(&x, 20, &mut out);
        assert_eq!(out, [0b1011_0011_0101_1100_1111]);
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
            let start = blocks.last().map_or(0, |(offset, _)| offset + p.n);
            blocks.extend((0..count).map(|i| (start + i * p.n, i == 0 || i + 1 == count)));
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
    pub(crate) fn assert_accepts_and_rejects(p: &SlhDsaParams, msg: &[u8], pk: &[u8], sig: &[u8]) {
        assert!(slh_verify(p, msg, sig, pk), "{}: valid signature rejected", p.name);

        // One flipped bit in any n-byte block of the signature is rejected. Release builds flip a bit in
        // every block; debug builds, where unoptimized SHAKE makes that slow, flip one in the first and
        // last block of every run, which still covers every block type of every FORS tree and layer.
        let blocks = signature_blocks(p);
        assert_eq!(blocks.len() * p.n, sig.len(), "{}", p.name);
        for (i, &(offset, edge)) in blocks.iter().enumerate() {
            if cfg!(debug_assertions) && !edge {
                continue;
            }
            let position = offset + i % p.n;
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

        // The same bytes under any other parameter set are rejected, whether the lengths happen to
        // match (SHA2 vs SHAKE of the same shape) or not.
        for other in all_sets().filter(|other| other.name != p.name) {
            assert!(!slh_verify(other, msg, sig, pk), "{}: accepted under {}", p.name, other.name);
        }
    }

    macro_rules! fips205_cross_check {
        ($test_name:ident, $module:ident, $params:expr) => {
            #[test]
            fn $test_name() {
                use fips205::traits::KeyGen;
                use fips205::$module as oracle;
                let p = $params;
                let (pk, sk) = oracle::KG::keygen_from_seed(&[0x01; oracle::N], &[0x02; oracle::N], &[0x03; oracle::N]);
                let sig = sk.try_sign(&MSG, &[], false).expect("fips205 signing");
                let pk = pk.into_bytes();
                assert_eq!(pk.len(), p.public_key_len());
                assert_eq!(sig.len(), p.signature_len());
                assert_accepts_and_rejects(&p, &MSG, &pk, &sig);
            }
        };
    }

    fips205_cross_check!(test_fips205_sha2_128s, slh_dsa_sha2_128s, SLH_DSA_SHA2_128S);
    fips205_cross_check!(test_fips205_shake_128s, slh_dsa_shake_128s, SLH_DSA_SHAKE_128S);
    fips205_cross_check!(test_fips205_sha2_128f, slh_dsa_sha2_128f, SLH_DSA_SHA2_128F);
    fips205_cross_check!(test_fips205_shake_128f, slh_dsa_shake_128f, SLH_DSA_SHAKE_128F);
    fips205_cross_check!(test_fips205_sha2_192s, slh_dsa_sha2_192s, SLH_DSA_SHA2_192S);
    fips205_cross_check!(test_fips205_shake_192s, slh_dsa_shake_192s, SLH_DSA_SHAKE_192S);
    fips205_cross_check!(test_fips205_sha2_192f, slh_dsa_sha2_192f, SLH_DSA_SHA2_192F);
    fips205_cross_check!(test_fips205_shake_192f, slh_dsa_shake_192f, SLH_DSA_SHAKE_192F);
    fips205_cross_check!(test_fips205_sha2_256s, slh_dsa_sha2_256s, SLH_DSA_SHA2_256S);
    fips205_cross_check!(test_fips205_shake_256s, slh_dsa_shake_256s, SLH_DSA_SHAKE_256S);
    fips205_cross_check!(test_fips205_sha2_256f, slh_dsa_sha2_256f, SLH_DSA_SHA2_256F);
    fips205_cross_check!(test_fips205_shake_256f, slh_dsa_shake_256f, SLH_DSA_SHAKE_256F);

    /// Checks a signature from a fixture file holding `pk=`, `msg=` and `sig=` hex lines.
    fn assert_fixture(p: &SlhDsaParams, fixture: &str) {
        let (pk, msg, sig) = (fixture_field(fixture, "pk="), fixture_field(fixture, "msg="), fixture_field(fixture, "sig="));
        assert_accepts_and_rejects(p, &msg, &pk, &sig);
    }

    fn fixture_field(fixture: &str, name: &str) -> Vec<u8> {
        let line = fixture.lines().find_map(|line| line.strip_prefix(name)).expect("fixture field");
        crate::hex::decode(line).expect("fixture hex")
    }

    // Signatures produced by independent implementations; the header of each fixture file states its source.
    macro_rules! sp800_230_ipd_vector {
        ($test_name:ident, $params:expr, $file:literal) => {
            #[test]
            fn $test_name() {
                assert_fixture(&$params, include_str!(concat!("test-data/", $file)));
            }
        };
    }

    sp800_230_ipd_vector!(test_sp800_230_sha2_128_24_kaspa_pqv_vector, SLH_DSA_SHA2_128_24, "slh_dsa_sha2_128_24_kaspa_pqv.txt");
    sp800_230_ipd_vector!(test_sp800_230_shake_128_24_python_vector, SLH_DSA_SHAKE_128_24, "slh_dsa_shake_128_24_python.txt");
    sp800_230_ipd_vector!(test_sp800_230_sha2_192_24_python_vector, SLH_DSA_SHA2_192_24, "slh_dsa_sha2_192_24_python.txt");
    sp800_230_ipd_vector!(test_sp800_230_shake_192_24_python_vector, SLH_DSA_SHAKE_192_24, "slh_dsa_shake_192_24_python.txt");
    sp800_230_ipd_vector!(test_sp800_230_sha2_256_24_python_vector, SLH_DSA_SHA2_256_24, "slh_dsa_sha2_256_24_python.txt");
    sp800_230_ipd_vector!(test_sp800_230_shake_256_24_python_vector, SLH_DSA_SHAKE_256_24, "slh_dsa_shake_256_24_python.txt");

    const SHRINCS_FIXTURE: &str = include_str!("test-data/shrincs_stateless_reference.txt");

    /// A signature of the SHRINCS reference implementation's stateless component (`slh_dsa_sign`) over a
    /// 32-byte message with an empty context, which is what `OpCheckSigPq` verifies under tag 0x20.
    #[test]
    fn test_shrincs_stateless_reference_vector() {
        assert_fixture(&SHRINCS_STATELESS, SHRINCS_FIXTURE);
    }

    /// A complete stateless SHRINCS signature (`shrincs_sign` without state) is the indicator byte 0xff
    /// followed by an SLH-DSA signature over `sf_root || message`, under `pk_seed || sl_root`.
    #[test]
    fn test_shrincs_full_stateless_signature_layout() {
        let shrincs_pk = fixture_field(SHRINCS_FIXTURE, "shrincs_pk=");
        let pk = fixture_field(SHRINCS_FIXTURE, "pk=");
        let msg = fixture_field(SHRINCS_FIXTURE, "shrincs_msg=");
        let shrincs_sig = fixture_field(SHRINCS_FIXTURE, "shrincs_sig=");
        let (pk_seed_and_sl_root, sf_root) = shrincs_pk.split_at(32);
        assert_eq!(pk_seed_and_sl_root, pk);
        let (indicator, sig) = shrincs_sig.split_first().unwrap();
        assert_eq!(*indicator, 0xff);
        let bound_msg = [sf_root, &msg].concat();
        assert_accepts_and_rejects(&SHRINCS_STATELESS, &bound_msg, &pk, sig);
        assert!(!slh_verify(&SHRINCS_STATELESS, &msg, sig, &pk));
    }

    /// Deterministic filler bytes for the test signer below.
    fn filler(label: &[u8], index: usize) -> [u8; MAX_N] {
        let mut state = Sha256::default();
        state.update(label);
        state.update(&index.to_le_bytes());
        state.finalize_fixed().into()
    }

    /// Test-only signer for single-layer (`d = 1`) parameter sets, used for the SP 800-230 ipd sets
    /// that no external implementation covers.
    ///
    /// Verification only recomputes the path from the signed leaf to `PK.root`, so instead of deriving
    /// the whole XMSS and FORS trees from `SK.seed` this signer fixes one WOTS+ key at leaf
    /// `TARGET_LEAF`, uses arbitrary authentication paths, and grinds `R` until `H_msg` selects that
    /// leaf (about `2^h'` attempts). The result is a valid signature under the derived public key.
    fn sign_single_layer<I: Instantiation>(p: &SlhDsaParams, hashes: &I, pk_seed: &[u8], msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        const TARGET_LEAF: u32 = 0x2a_5a5a;
        assert_eq!(p.d, 1);
        let n = p.n;
        let w_minus_1 = (1u32 << p.lg_w) - 1;
        let leaf = TARGET_LEAF & low_bits_mask(p.hp) as u32;

        let wots_sk: Vec<[u8; MAX_N]> = (0..p.wots_len()).map(|i| filler(b"wots-sk", i)).collect();
        let xmss_auth: Vec<u8> = (0..p.hp).flat_map(|j| filler(b"xmss-auth", j)[..n].to_vec()).collect();

        // WOTS+ public key at the target leaf, then PK.root through the chosen authentication path.
        let mut wots_adrs = Adrs::default();
        wots_adrs.set_type_and_clear(WOTS_HASH);
        wots_adrs.set_key_pair_address(leaf);
        let mut wots_pk_adrs = wots_adrs;
        wots_pk_adrs.set_type_and_clear(WOTS_PK);
        wots_pk_adrs.set_key_pair_address(leaf);
        let mut t_len = hashes.t_start(&wots_pk_adrs);
        for (i, sk) in wots_sk.iter().enumerate() {
            wots_adrs.set_chain_address(i as u32);
            t_len.update(&chain(hashes, &sk[..n], 0, w_minus_1, &mut wots_adrs)[..n]);
        }
        let mut root = [0u8; MAX_N];
        t_len.finalize_truncated(&mut root[..n]);
        let mut tree_adrs = Adrs::default();
        tree_adrs.set_type_and_clear(TREE);
        tree_adrs.set_tree_index(leaf);
        root_from_auth_path(hashes, &mut tree_adrs, leaf, &xmss_auth, &mut root[..n]);
        let pk_root = &root[..n];

        // Grind the randomizer until the message digest selects the target leaf.
        let mut digest = [0u8; MAX_M];
        let digest = &mut digest[..p.m];
        let mut r = [0u8; MAX_N];
        for attempt in 0u64.. {
            r[..8].copy_from_slice(&attempt.to_le_bytes());
            hashes.h_msg(&r[..n], pk_seed, pk_root, msg, digest);
            if split_digest(p, digest).2 == leaf {
                break;
            }
        }
        let (md, idx_tree, _) = split_digest(p, digest);
        assert_eq!(idx_tree, 0);

        // FORS: one revealed secret and an arbitrary authentication path per tree.
        let mut sig_fors = Vec::with_capacity(p.k * (1 + p.a) * n);
        for i in 0..p.k {
            sig_fors.extend_from_slice(&filler(b"fors-sk", i)[..n]);
            for j in 0..p.a {
                sig_fors.extend_from_slice(&filler(b"fors-auth", i * p.a + j)[..n]);
            }
        }
        let mut fors_adrs = Adrs::default();
        fors_adrs.set_type_and_clear(FORS_TREE);
        fors_adrs.set_key_pair_address(leaf);
        let pk_fors = fors_pk_from_sig(p, hashes, &sig_fors, md, &mut fors_adrs);

        // WOTS+ signature over the FORS public key (FIPS 205 Algorithm 7).
        let mut digits = vec![0u32; p.wots_len()];
        wots_digits(p, &pk_fors[..n], &mut digits);
        let mut sig = [&r[..n], &sig_fors].concat();
        for (i, (sk, &digit)) in wots_sk.iter().zip(digits.iter()).enumerate() {
            wots_adrs.set_chain_address(i as u32);
            sig.extend_from_slice(&chain(hashes, &sk[..n], 0, digit, &mut wots_adrs)[..n]);
        }
        sig.extend_from_slice(&xmss_auth);
        assert_eq!(sig.len(), p.signature_len());
        ([pk_seed, pk_root].concat(), sig)
    }

    fn sign_with_test_signer(p: &SlhDsaParams, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let pk_seed = &filler(b"pk-seed", 0)[..p.n];
        match (p.family, p.n) {
            (HashFamily::Sha2, 16) => sign_single_layer(p, &Sha2Hashes::<Sha256>::new(pk_seed, 64), pk_seed, msg),
            (HashFamily::Sha2, _) => sign_single_layer(p, &Sha2Hashes::<Sha512>::new(pk_seed, 128), pk_seed, msg),
            (HashFamily::Shake, _) => sign_single_layer(p, &ShakeHashes::new(pk_seed), pk_seed, msg),
        }
    }

    macro_rules! sp800_230_ipd_self_check {
        ($test_name:ident, $params:expr) => {
            #[test]
            fn $test_name() {
                let p = $params;
                let (pk, sig) = sign_with_test_signer(&p, &MSG);
                assert_accepts_and_rejects(&p, &MSG, &pk, &sig);
            }
        };
    }

    sp800_230_ipd_self_check!(test_sp800_230_sha2_128_24_test_signer, SLH_DSA_SHA2_128_24);
    sp800_230_ipd_self_check!(test_sp800_230_shake_128_24_test_signer, SLH_DSA_SHAKE_128_24);
    sp800_230_ipd_self_check!(test_sp800_230_sha2_192_24_test_signer, SLH_DSA_SHA2_192_24);
    sp800_230_ipd_self_check!(test_sp800_230_shake_192_24_test_signer, SLH_DSA_SHAKE_192_24);
    sp800_230_ipd_self_check!(test_sp800_230_sha2_256_24_test_signer, SLH_DSA_SHA2_256_24);
    sp800_230_ipd_self_check!(test_sp800_230_shake_256_24_test_signer, SLH_DSA_SHAKE_256_24);
}
