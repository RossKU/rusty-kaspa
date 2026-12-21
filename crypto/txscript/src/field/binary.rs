use super::{Base, SmallP, Tower, VecOp};
use crate::TxScriptError;
use std::borrow::Cow;

/// GF(2^k) for k = 64 or 128 in polynomial basis, x^k = r(x) with deg r < k / 2: one
/// coefficient is one little-endian word, the same bytes as k packed GF(2) coefficients.
#[derive(Clone, Copy)]
pub(super) struct Gf2k {
    k: u32,
    r: u128,
}

// 64 x 64 -> 128 carry-less product: five classes of bit positions (mod 5), so an integer
// product of two classes sums at most 13 terms per position and its carries stay in the gaps.
#[inline(always)]
fn clmul64(a: u64, b: u64) -> u128 {
    const M: [u128; 5] = {
        let mut m = [0u128; 5];
        let mut i = 0;
        while i < 128 {
            m[i % 5] |= 1 << i;
            i += 1;
        }
        m
    };
    let mut z = 0u128;
    for t in 0..5 {
        let mut acc = 0u128;
        for i in 0..5 {
            let j = (t + 5 - i) % 5;
            acc ^= ((a & M[i] as u64) as u128) * ((b & M[j] as u64) as u128);
        }
        z |= acc & M[t];
    }
    z
}

impl Gf2k {
    // The bits of h·x^i, split at x^k: (low k bits, the rest shifted down by k).
    #[inline(always)]
    fn fold(&self, h: u128) -> (u128, u128) {
        let (mut lo, mut hi, mut r) = (0u128, 0u128, self.r);
        while r != 0 {
            let i = r.trailing_zeros();
            match self.k {
                128 => {
                    lo ^= h << i;
                    hi ^= if i == 0 { 0 } else { h >> (128 - i) };
                }
                _ => {
                    let s = h << i;
                    lo ^= s & u64::MAX as u128;
                    hi ^= s >> 64;
                }
            }
            r &= r - 1;
        }
        (lo, hi)
    }
}

impl Base for Gf2k {
    type E = u128;
    fn width(&self) -> usize {
        self.k as usize / 8
    }
    fn prices(&self) -> (u64, u64, u64) {
        match self.k {
            64 => (BIN_ADD, BIN_MUL_64, 0),
            _ => (BIN_ADD, BIN_MUL_128, 0),
        }
    }
    fn decode(&self, bytes: &[u8]) -> Option<u128> {
        let mut b = [0u8; 16];
        b[..bytes.len()].copy_from_slice(bytes);
        Some(u128::from_le_bytes(b))
    }
    fn encode(&self, e: &u128, out: &mut Vec<u8>) {
        out.extend_from_slice(&e.to_le_bytes()[..self.width()]);
    }
    fn zero(&self) -> u128 {
        0
    }
    fn one(&self) -> u128 {
        1
    }
    fn add(&self, a: &u128, b: &u128) -> u128 {
        a ^ b
    }
    fn sub(&self, a: &u128, b: &u128) -> u128 {
        a ^ b
    }
    fn mul(&self, a: &u128, b: &u128) -> u128 {
        let (hi, lo) = match self.k {
            128 => {
                let (a0, a1, b0, b1) = (*a as u64, (*a >> 64) as u64, *b as u64, (*b >> 64) as u64);
                let (l, h) = (clmul64(a0, b0), clmul64(a1, b1));
                let m = clmul64(a0 ^ a1, b0 ^ b1) ^ l ^ h;
                (h ^ (m >> 64), l ^ (m << 64))
            }
            _ => {
                let z = clmul64(*a as u64, *b as u64);
                (z >> 64, z & u64::MAX as u128)
            }
        };
        let (l1, h1) = self.fold(hi);
        let (l2, _) = self.fold(h1);
        lo ^ l1 ^ l2
    }
    // Never reached: inversion and reduction go to the generic path.
    fn inv(&self, _: &u128) -> Option<u128> {
        None
    }
    fn reduce(&self, _: &[u8]) -> u128 {
        0
    }
}

pub const BIN_ADD: u64 = 40;
pub const BIN_MUL_64: u64 = 150;
pub const BIN_MUL_128: u64 = 400;

/// The fast form of a p = 2 tower whose first level is GF(2^64) or GF(2^128) as above; the
/// generic tower stays for GF(2) operands alone, inversion and reduction.
pub(super) fn recognize(slow: &Tower<SmallP>, levels: &[u8]) -> Option<Tower<Gf2k>> {
    let k = *levels.first()? as u32;
    if slow.base.p != 2 || !(k == 64 || k == 128) {
        return None;
    }
    let mut b = [0u8; 16];
    b[..k as usize / 8].copy_from_slice(&levels[1..1 + k as usize / 8]);
    let r = u128::from_le_bytes(b);
    if r >> (k / 2) != 0 {
        return None;
    }
    Tower::new(Gf2k { k, r }, &levels[1 + k as usize / 8..]).ok()
}

pub(super) struct Binary {
    pub(super) slow: Tower<SmallP>,
    pub(super) fast: Tower<Gf2k>,
}

impl Binary {
    // A vector of `count` GF(2) elements (one byte each) as base words; None when a byte is
    // not 0 or 1 (the generic path then gives its error). Other widths pass unchanged.
    fn lift<'a>(&self, v: &'a [u8], count: Option<usize>) -> Option<Cow<'a, [u8]>> {
        match count {
            Some(n) if n > 0 && v.len() == n => {
                let w = self.fast.base.width();
                match v.iter().all(|b| *b <= 1) {
                    true => Some(Cow::Owned(v.iter().flat_map(|b| std::iter::once(*b).chain(std::iter::repeat_n(0, w - 1))).collect())),
                    false => None,
                }
            }
            _ => Some(Cow::Borrowed(v)),
        }
    }

    // The operands lifted, or None when the generic path must run (all GF(2), or a bad byte).
    fn lift_all<'a>(&self, ops: &[(&'a [u8], Option<usize>)]) -> Option<Vec<Cow<'a, [u8]>>> {
        if ops.iter().all(|(v, c)| c.is_some_and(|c| c > 0 && v.len() == c)) {
            return None;
        }
        ops.iter().map(|(v, c)| self.lift(v, *c)).collect()
    }

    fn lens(&self, ops: &[(usize, Option<usize>)]) -> Option<Vec<usize>> {
        let w = self.fast.base.width();
        if ops.iter().all(|(l, c)| c.is_some_and(|c| c > 0 && *l == c)) {
            return None;
        }
        Some(ops.iter().map(|(l, c)| if c.is_some_and(|c| c > 0 && *l == c) { l * w } else { *l }).collect())
    }

    pub(super) fn units(&self, op: super::FieldOp, width: usize) -> Result<u64, TxScriptError> {
        match (op, width) {
            (super::FieldOp::Inv, _) | (_, 1) => self.slow.units(op, width),
            _ => self.fast.units(op, width),
        }
    }

    pub(super) fn apply(&self, op: super::FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        if let super::FieldOp::Inv = op {
            return self.slow.apply(op, a, b);
        }
        match self.lift_all(&[(a, Some(1)), (b, Some(1))]) {
            Some(v) => self.fast.apply(op, &v[0], &v[1]),
            None => self.slow.apply(op, a, b),
        }
    }

    fn vec_ops(&self, op: VecOp, lens: &[usize], counts: &[usize]) -> Vec<(usize, Option<usize>)> {
        let c = |i: usize| counts.get(i).copied();
        match op {
            VecOp::Dot => vec![(lens[0], c(0).and_then(|n| n.checked_mul(counts[1]))), (lens[1], c(0))],
            VecOp::BitProduct => vec![(lens[0], c(1)), (lens[1], c(0).and_then(|n| n.checked_mul(counts[1])))],
            // BatchInv, Fold and Reduce on GF(2) operands stay on the generic path.
            VecOp::BatchInv => vec![(lens[0], c(0)), (lens[1], Some(1))],
            VecOp::Fold => {
                let n = lens[0] / lens[3].max(1);
                vec![(lens[0], Some(n)), (lens[1], n.checked_sub(1)), (lens[2], Some(1)), (lens[3], Some(1))]
            }
            VecOp::Reduce => vec![(lens[0], Some(lens[0]))],
        }
    }

    fn generic_only(&self, op: VecOp, ops: &[(usize, Option<usize>)]) -> bool {
        match op {
            VecOp::Dot | VecOp::BitProduct => false,
            _ => ops.iter().any(|(l, c)| c.is_some_and(|c| c > 0 && *l == c)),
        }
    }

    pub(super) fn vec_units(&self, op: VecOp, lens: &[usize], counts: &[usize]) -> Result<u64, TxScriptError> {
        let ops = self.vec_ops(op, lens, counts);
        match (self.generic_only(op, &ops), self.lens(&ops)) {
            (false, Some(l)) => self.fast.vec_units(op, &l, counts),
            _ => self.slow.vec_units(op, lens, counts),
        }
    }

    pub(super) fn dot(&self, a: &[u8], b: &[u8], n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        match self.lift_all(&[(a, n.checked_mul(m)), (b, Some(n))]) {
            Some(v) => self.fast.dot(&v[0], &v[1], n, m),
            None => self.slow.dot(a, b, n, m),
        }
    }

    pub(super) fn bit_product(&self, init: &[u8], bases: &[u8], q: u64, lo: u32, n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        match self.lift_all(&[(init, Some(m)), (bases, n.checked_mul(m))]) {
            Some(v) => self.fast.bit_product(&v[0], &v[1], q, lo, n, m),
            None => self.slow.bit_product(init, bases, q, lo, n, m),
        }
    }

    pub(super) fn batch_inv(&self, v: &[u8], w: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        let ops = self.vec_ops(VecOp::BatchInv, &[v.len(), w.len()], &[n]);
        match self.generic_only(VecOp::BatchInv, &ops) {
            false => self.fast.batch_inv(v, w, n),
            true => self.slow.batch_inv(v, w, n),
        }
    }

    pub(super) fn fold(&self, values: &[u8], tw: &[u8], alpha: &[u8], expected: &[u8], pos: usize) -> Result<Vec<u8>, TxScriptError> {
        let ops = self.vec_ops(VecOp::Fold, &[values.len(), tw.len(), alpha.len(), expected.len()], &[]);
        match self.generic_only(VecOp::Fold, &ops) {
            false => self.fast.fold(values, tw, alpha, expected, pos),
            true => self.slow.fold(values, tw, alpha, expected, pos),
        }
    }
}
