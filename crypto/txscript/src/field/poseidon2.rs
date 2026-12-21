use super::{fail, word::Modulus};
use crate::TxScriptError;

pub const P2_DEFINE_FIXED: u64 = 1500;
pub const P2_DEFINE_PER_BYTE: u64 = 1;
pub const P2_FIXED: u64 = 1500;
pub const P2_PER_SBOX_MUL: u64 = 6;
pub const P2_PER_EXT_CELL: u64 = 16;
pub const P2_PER_INT_CELL: u64 = 8;
const MAX_WIDTH: usize = 24;
const DIGEST_WORDS: usize = 8;

/// A Poseidon2 permutation over the base field of the defined field (2^24 < p < 2^31), with
/// its parameters given by the script: width t (8 to 24, a multiple of 4), S-box x^d (3, 5
/// or 7), rf full and rp partial rounds, the 4x4 block M4 of the external matrix
/// circ(2 M4, M4, ..., M4), the internal matrix c J + diag(v), and the round constants.
pub(crate) struct Poseidon2 {
    md: Modulus,
    t: usize,
    d: u8,
    rf: usize,
    rp: usize,
    m4: [[u64; 4]; 4],
    c: u64,
    v: Vec<u64>,
    rc: Vec<u64>,
}

impl Poseidon2 {
    /// params: t, d, rf, rp (one byte each), then little-endian words below p: M4 by rows
    /// (16), c, v (t), the full rounds' constants (rf · t, in round order) and the partial
    /// rounds' constants (rp, added to cell 0).
    pub(super) fn define(p: u64, params: &[u8]) -> Result<Self, TxScriptError> {
        let Some(&[t, d, rf, rp]) = params.get(..4).map(|h| <&[u8; 4]>::try_from(h).unwrap()) else {
            return fail("Poseidon2 parameters have a malformed length");
        };
        let (t, rf, rp) = (t as usize, rf as usize, rp as usize);
        if !(p > 1 << 24 && p < 1 << 31) || !t.is_multiple_of(4) || !(8..=MAX_WIDTH).contains(&t) {
            return fail("Poseidon2 needs a 31-bit base field and a width of 8 to 24 in steps of 4");
        }
        if !matches!(d, 3 | 5 | 7) || rf == 0 || !rf.is_multiple_of(2) || rf > 16 || rp > 64 {
            return fail("Poseidon2 S-box degree or round counts out of range");
        }
        if params.len() != 4 + 4 * (17 + t + rf * t + rp) {
            return fail("Poseidon2 parameters have a malformed length");
        }
        let w: Vec<u64> = params[4..].chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64).collect();
        if w.iter().any(|x| *x >= p) {
            return fail("Poseidon2 constant is not canonical");
        }
        let m4 = std::array::from_fn(|i| std::array::from_fn(|j| w[4 * i + j]));
        Ok(Self { md: Modulus::new(p), t, d, rf, rp, m4, c: w[16], v: w[17..17 + t].to_vec(), rc: w[17 + t..].to_vec() })
    }

    pub(super) fn define_units(len: usize) -> u64 {
        P2_DEFINE_FIXED.saturating_add((len as u64).saturating_mul(P2_DEFINE_PER_BYTE))
    }

    pub(crate) fn units(&self) -> u64 {
        let sbox = match self.d {
            3 => 2,
            5 => 3,
            _ => 4,
        };
        let (t, rf, rp) = (self.t as u64, self.rf as u64, self.rp as u64);
        P2_FIXED + (rf * t + rp) * sbox * P2_PER_SBOX_MUL + (rf + 1) * t * P2_PER_EXT_CELL + rp * t * P2_PER_INT_CELL
    }

    // x^d for x < 2^32 (a reduced value plus a round constant).
    #[inline(always)]
    fn sbox(&self, x: u64) -> u64 {
        let md = self.md;
        let x2 = md.red(x * x);
        match self.d {
            3 => md.red(x2 * x),
            5 => md.red(md.red(x2 * x2) * x),
            _ => {
                let x3 = md.red(x2 * x);
                md.red(md.red(x3 * x3) * x)
            }
        }
    }

    #[inline(always)]
    fn external(&self, s: &mut [u64; MAX_WIDTH]) {
        let mut sums = [0u64; 4];
        for b in s[..self.t].chunks_exact_mut(4) {
            let x = [b[0], b[1], b[2], b[3]];
            for (i, row) in self.m4.iter().enumerate() {
                b[i] = self.md.red(row[0] * x[0] + row[1] * x[1] + row[2] * x[2] + row[3] * x[3]);
                sums[i] += b[i];
            }
        }
        for (i, x) in s[..self.t].iter_mut().enumerate() {
            *x = self.md.red(*x + sums[i % 4]);
        }
    }

    #[inline(always)]
    fn internal(&self, s: &mut [u64; MAX_WIDTH]) {
        let cs = self.c * self.md.red(s[..self.t].iter().sum());
        for (x, v) in s[..self.t].iter_mut().zip(&self.v) {
            *x = self.md.red(cs + v * *x);
        }
    }

    fn permute(&self, s: &mut [u64; MAX_WIDTH]) {
        let (t, half) = (self.t, self.rf / 2);
        let full = |s: &mut [u64; MAX_WIDTH], r: usize| {
            for (x, c) in s[..t].iter_mut().zip(&self.rc[r * t..(r + 1) * t]) {
                *x = self.sbox(*x + c);
            }
            self.external(s);
        };
        self.external(s);
        (0..half).for_each(|r| full(s, r));
        for c in &self.rc[self.rf * t..] {
            s[0] = self.sbox(s[0] + c);
            self.internal(s);
        }
        (half..self.rf).for_each(|r| full(s, r));
    }

    // Words below p into the state from cell `at`.
    fn load(&self, s: &mut [u64; MAX_WIDTH], at: usize, bytes: &[u8]) -> Result<usize, TxScriptError> {
        if !bytes.len().is_multiple_of(4) || at + bytes.len() / 4 > self.t {
            return fail("Poseidon2 input is not whole words within the width");
        }
        for (x, c) in s[at..].iter_mut().zip(bytes.chunks_exact(4)) {
            *x = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
            if *x >= self.md.p {
                return fail("Poseidon2 input is not canonical");
            }
        }
        Ok(at + bytes.len() / 4)
    }

    fn digest(s: &[u64; MAX_WIDTH]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (o, x) in out.chunks_exact_mut(4).zip(s) {
            o.copy_from_slice(&(*x as u32).to_le_bytes());
        }
        out
    }

    /// The permutation of a whole state (t words).
    pub(crate) fn apply(&self, state: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        if state.len() != 4 * self.t {
            return fail("Poseidon2 state width differs from the parameters");
        }
        let mut s = [0u64; MAX_WIDTH];
        self.load(&mut s, 0, state)?;
        self.permute(&mut s);
        Ok(s[..self.t].iter().flat_map(|x| (*x as u32).to_le_bytes()).collect())
    }

    /// Compression for Merkle nodes and hash chains: the words of the parts, zero-padded to
    /// the width, permuted; the first 8 words.
    pub(crate) fn compress(&self, parts: [&[u8]; 3]) -> Result<[u8; 32], TxScriptError> {
        let mut s = [0u64; MAX_WIDTH];
        let mut at = 0;
        for part in parts {
            at = self.load(&mut s, at, part)?;
        }
        self.permute(&mut s);
        Ok(Self::digest(&s))
    }

    /// Permutations of a leaf hash over `len` bytes.
    pub(crate) fn sponge_perms(&self, len: usize) -> u64 {
        (len / 4).div_ceil(self.t - DIGEST_WORDS).max(1) as u64
    }

    /// A leaf: an overwrite sponge of rate t - 8 over the words of `data`. With `zero_tail`
    /// (RISC Zero) a last partial block is zero-padded and empty data still permutes once;
    /// without it (Plonky3's padding-free sponge) the rest of the rate keeps the state and
    /// empty data hashes to zeros.
    pub(crate) fn sponge(&self, data: &[u8], zero_tail: bool) -> Result<[u8; 32], TxScriptError> {
        let rate = 4 * (self.t - DIGEST_WORDS);
        if !data.len().is_multiple_of(4) {
            return fail("Poseidon2 input is not whole words within the width");
        }
        let mut s = [0u64; MAX_WIDTH];
        for block in data.chunks(rate) {
            if zero_tail {
                s[block.len() / 4..rate / 4].iter_mut().for_each(|x| *x = 0);
            }
            self.load(&mut s, 0, block)?;
            self.permute(&mut s);
        }
        if data.is_empty() && zero_tail {
            self.permute(&mut s);
        }
        Ok(Self::digest(&s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use risc0_core::field::baby_bear::BabyBearElem as Fe;
    use risc0_zkp::core::hash::poseidon2::{CELLS, M_INT_DIAG_HZN, ROUND_CONSTANTS, ROUNDS_PARTIAL, poseidon2_mix, unpadded_hash};

    const BB: u32 = 15 * (1 << 27) + 1;

    fn words(v: &[u32]) -> Vec<u8> {
        v.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    fn hex(s: &serde_json::Value) -> Vec<u8> {
        crate::hex::decode(s.as_str().unwrap()).unwrap()
    }

    /// RISC Zero's Poseidon2 (BabyBear, t = 24, x^7, 8 + 21 rounds) in the parameter form.
    pub(crate) fn risc0_params() -> Vec<u8> {
        let rc = |r: usize, i: usize| ROUND_CONSTANTS[r * CELLS + i].as_u32();
        let mut w = vec![5, 7, 1, 3, 4, 6, 1, 1, 1, 3, 5, 7, 1, 1, 4, 6, 1];
        w.extend(M_INT_DIAG_HZN.iter().map(|x| x.as_u32()));
        for r in (0..4).chain(4 + ROUNDS_PARTIAL..8 + ROUNDS_PARTIAL) {
            w.extend((0..CELLS).map(|i| rc(r, i)));
        }
        w.extend((4..4 + ROUNDS_PARTIAL).map(|r| rc(r, 0)));
        [vec![24, 7, 8, ROUNDS_PARTIAL as u8], words(&w)].concat()
    }

    #[test]
    fn matches_risc0_poseidon2() {
        let p2 = Poseidon2::define(BB as u64, &risc0_params()).unwrap();
        let input: Vec<u32> = (0..24).collect();
        let goal = [
            0x2ed3e23d, 0x12921fb0, 0x0e659e79, 0x61d81dc9, 0x32bae33b, 0x62486ae3, 0x1e681b60, 0x24b91325, 0x2a2ef5b9, 0x50e8593e,
            0x5bc818ec, 0x10691997, 0x35a14520, 0x2ba6a3c5, 0x279d47ec, 0x55014e81, 0x5953a67f, 0x2f403111, 0x6b8828ff, 0x1801301f,
            0x2749207a, 0x3dc9cf21, 0x3c985ba2, 0x57a99864,
        ];
        assert_eq!(p2.apply(&words(&input)).unwrap(), words(&goal), "RISC Zero's own test vector");
        let mut seed = 99u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 33) % BB as u64) as u32
        };
        for k in 0..200 {
            let v: Vec<u32> = (0..24).map(|i| if k == 0 { BB - 1 } else if k == 1 && i % 2 == 0 { 0 } else { next() }).collect();
            let mut cells: [Fe; CELLS] = std::array::from_fn(|i| Fe::new(v[i]));
            poseidon2_mix(&mut cells);
            assert_eq!(p2.apply(&words(&v)).unwrap(), words(&cells.map(|x| x.as_u32())));
        }
        for len in [0usize, 1, 8, 15, 16, 17, 32, 33, 100] {
            let v: Vec<u32> = (0..len).map(|_| next()).collect();
            let elems: Vec<Fe> = v.iter().map(|x| Fe::new(*x)).collect();
            let want = words(&unpadded_hash(elems.iter()).map(|x| x.as_u32()));
            assert_eq!(p2.sponge(&words(&v), true).unwrap().to_vec(), want, "unpadded_hash of {len}");
        }
        let (a, b): (Vec<u32>, Vec<u32>) = ((0..8).map(|_| next()).collect(), (0..8).map(|_| next()).collect());
        let pair: Vec<Fe> = a.iter().chain(&b).map(|x| Fe::new(*x)).collect();
        let want = words(&unpadded_hash(pair.iter()).map(|x| x.as_u32()));
        assert_eq!(p2.compress([&words(&a), &words(&b), &[]]).unwrap().to_vec(), want, "hash_pair");
    }

    #[test]
    fn matches_plonky3_poseidon2() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../../test-data/poseidon2/p3_vectors.json")).unwrap();
        for inst in vectors.as_array().unwrap() {
            let name = inst["name"].as_str().unwrap();
            let p2 = Poseidon2::define(inst["p"].as_u64().unwrap(), &hex(&inst["params"])).unwrap();
            for v in inst["perm"].as_array().unwrap() {
                assert_eq!(p2.apply(&hex(&v["in"])).unwrap(), hex(&v["out"]), "{name} permutation");
            }
            for v in inst["sponge"].as_array().unwrap() {
                assert_eq!(p2.sponge(&hex(&v["in"]), false).unwrap().to_vec(), hex(&v["out"]), "{name} sponge");
            }
            for v in inst["compress"].as_array().unwrap() {
                let out = p2.compress([&hex(&v["left"]), &hex(&v["right"]), &[]]).unwrap();
                assert_eq!(out.to_vec(), hex(&v["out"]), "{name} compression");
            }
        }
        assert_eq!(vectors.as_array().unwrap().len(), 6);
    }

    #[test]
    fn rejects_bad_parameters_and_states() {
        let good = risc0_params();
        let bb = BB as u64;
        assert!(Poseidon2::define(bb, &good).is_ok());
        assert!(Poseidon2::define((1 << 24) + 43, &good).is_err(), "constants at or above a 25-bit modulus");
        assert!(Poseidon2::define(2, &good).is_err(), "not a 31-bit field");
        assert!(Poseidon2::define(bb, &good[..good.len() - 4]).is_err(), "short");
        assert!(Poseidon2::define(bb, &[good.clone(), vec![0; 4]].concat()).is_err(), "long");
        assert!(Poseidon2::define(bb, &good[..3]).is_err(), "no header");
        for (at, bad) in [(0, 20u8), (0, 4), (0, 28), (1, 4), (2, 7), (2, 0), (3, 65)] {
            let mut p = good.clone();
            p[at] = bad;
            assert!(Poseidon2::define(bb, &p).is_err(), "header byte {at} = {bad}");
        }
        let mut p = good.clone();
        p[4..8].copy_from_slice(&BB.to_le_bytes());
        assert!(Poseidon2::define(bb, &p).is_err(), "non-canonical constant");
        let p2 = Poseidon2::define(bb, &good).unwrap();
        assert!(p2.apply(&[0; 92]).is_err());
        assert!(p2.apply(&[0; 100]).is_err());
        assert!(p2.apply(&[words(&[BB]), vec![0; 92]].concat()).is_err(), "non-canonical state");
        assert!(p2.compress([&[0; 64], &[0; 36], &[]]).is_err(), "over the width");
        assert!(p2.compress([&[0; 31], &[0; 32], &[]]).is_err(), "not whole words");
        assert!(p2.sponge(&[0; 7], true).is_err());
        assert_eq!(p2.sponge_perms(0), 1);
        assert_eq!(p2.sponge_perms(64), 1);
        assert_eq!(p2.sponge_perms(68), 2);
        assert_eq!(p2.units(), P2_FIXED + (8 * 24 + 21) * 4 * P2_PER_SBOX_MUL + 9 * 24 * P2_PER_EXT_CELL + 21 * 24 * P2_PER_INT_CELL);
    }
}
