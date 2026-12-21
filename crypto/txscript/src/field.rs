use crate::TxScriptError;
use num_bigint::BigUint;

mod binary;
mod poseidon2;
mod word;

pub use binary::{BIN_ADD, BIN_MUL_64, BIN_MUL_128};
pub(crate) use poseidon2::Poseidon2;
pub use poseidon2::{P2_DEFINE_FIXED, P2_DEFINE_PER_BYTE, P2_FIXED, P2_PER_EXT_CELL, P2_PER_INT_CELL, P2_PER_SBOX_MUL};

const DEFINE_UNITS_PER_BYTE: u64 = 20;
pub const DEFINE_FIXED: u64 = 10000;

pub const VEC_FIXED: u64 = 3600;
pub const VEC_PER_ELEMENT: u64 = 10;
pub const VEC_PER_BASE_MUL: u64 = 44;
pub const VEC_WORD_PER_ELEMENT: u64 = 120;
pub const VEC_WORD_PER_BASE_MUL: u64 = 2;
pub const VEC_WORD_WIDE_PER_BASE_MUL: u64 = 4;
pub const WORD_INV_PER_BASE_MUL: u64 = 2;
pub const WORD_INV_PER_BASE_INV: u64 = 1350;
pub const FIELD_OP_FIXED: u64 = 2900;
pub const WORD_ADD: u64 = 150;
pub const WORD_MUL: u64 = 80;
pub const FOLD_PER_PAIR: u64 = 200;
pub const FOLD_GENERIC_PER_PAIR: u64 = 350;
pub const FOLD_FIXED: u64 = 1300;
pub const BIT_PRODUCT_FIXED: u64 = 700;
pub const BATCH_INV_PER_ELEMENT: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum VecOp {
    Dot,
    BatchInv,
    Fold,
    Reduce,
    BitProduct,
}

pub const REDUCE_MAX_CHUNK: usize = 64;

#[derive(Clone, Copy)]
pub enum FieldOp {
    Add,
    Sub,
    Mul,
    Inv,
}

pub struct Field(Inner, Option<word::Word>, Option<Poseidon2>);

enum Inner {
    Small(Tower<SmallP>),
    Big(Tower<BigUint>),
    Binary(Box<binary::Binary>),
}

fn fail<T>(reason: &str) -> Result<T, TxScriptError> {
    Err(TxScriptError::InvalidState(reason.to_string()))
}

impl Field {
    #[cfg(test)]
    fn without_word_kernels(mut self) -> Self {
        self.1 = None;
        if let Inner::Small(t) = &mut self.0 {
            t.word = false;
        }
        if let Inner::Binary(b) = self.0 {
            self.0 = Inner::Small(b.slow);
        }
        self
    }

    #[cfg(test)]
    fn has_binary_kernels(&self) -> bool {
        matches!(self.0, Inner::Binary(_))
    }

    #[cfg(test)]
    fn has_word_kernels(&self) -> bool {
        self.1.is_some()
    }

    pub fn define(p: &[u8], levels: &[u8]) -> Result<Self, TxScriptError> {
        let p = BigUint::from_bytes_le(p);
        if p < BigUint::from(2u8) {
            return fail("field modulus must be at least 2");
        }
        let inner = match u64::try_from(&p) {
            Ok(p) => {
                let slow = Tower::new(SmallP::new(p), levels)?;
                match binary::recognize(&slow, levels) {
                    Some(fast) => Inner::Binary(Box::new(binary::Binary { slow, fast })),
                    None => Inner::Small(slow),
                }
            }
            Err(_) => Inner::Big(Tower::new(p, levels)?),
        };
        let word = match &inner {
            Inner::Small(t) => word::Word::recognize(t),
            _ => None,
        };
        let mut field = Self(inner, word, None);
        if field.1.is_some()
            && let Inner::Small(t) = &mut field.0
        {
            t.word = true;
            t.wide = t.levels.len() == 1 && t.levels[0].0 > 4;
        }
        Ok(field)
    }

    pub fn define_units(p: &[u8], levels: usize) -> u64 {
        let per_byte = match p.split_first() {
            Some((&2, rest)) if rest.iter().all(|b| *b == 0) => 8,
            _ => 1,
        };
        DEFINE_UNITS_PER_BYTE
            .saturating_mul((p.len() as u64).saturating_add((levels as u64).saturating_mul(per_byte)))
            .saturating_add(DEFINE_FIXED)
    }

    /// Attaches a Poseidon2 instance over this field's base field (see poseidon2.rs).
    pub fn define_poseidon2(&mut self, params: &[u8]) -> Result<(), TxScriptError> {
        let p = match &self.0 {
            Inner::Small(t) => t.base.p,
            _ => 0,
        };
        self.2 = Some(Poseidon2::define(p, params)?);
        Ok(())
    }

    pub fn poseidon2_define_units(len: usize) -> u64 {
        Poseidon2::define_units(len)
    }

    pub(crate) fn poseidon2(&self) -> Result<&Poseidon2, TxScriptError> {
        self.2.as_ref().ok_or_else(|| TxScriptError::InvalidState("no Poseidon2 instance defined".to_string()))
    }

    pub fn units(&self, op: FieldOp, width: usize) -> Result<u64, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => t.units(op, width),
            Inner::Big(t) => t.units(op, width),
            Inner::Binary(b) => b.units(op, width),
        }
    }

    pub fn apply(&self, op: FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => match &self.1 {
                Some(w) => w.apply(t, op, a, b),
                None => t.apply(op, a, b),
            },
            Inner::Big(t) => t.apply(op, a, b),
            Inner::Binary(k) => k.apply(op, a, b),
        }
    }

    pub fn vec_units(&self, op: VecOp, lens: &[usize], counts: &[usize]) -> Result<u64, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => t.vec_units(op, lens, counts),
            Inner::Big(t) => t.vec_units(op, lens, counts),
            Inner::Binary(k) => k.vec_units(op, lens, counts),
        }
    }

    pub fn dot(&self, a: &[u8], b: &[u8], n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => match &self.1 {
                Some(w) => w.dot(t, a, b, n, m),
                None => t.dot(a, b, n, m),
            },
            Inner::Big(t) => t.dot(a, b, n, m),
            Inner::Binary(k) => k.dot(a, b, n, m),
        }
    }

    pub fn batch_inv(&self, v: &[u8], w: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => match &self.1 {
                Some(k) => k.batch_inv(t, v, w, n),
                None => t.batch_inv(v, w, n),
            },
            Inner::Big(t) => t.batch_inv(v, w, n),
            Inner::Binary(k) => k.batch_inv(v, w, n),
        }
    }

    pub fn reduce(&self, bytes: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => t.reduce(bytes, n),
            Inner::Big(t) => t.reduce(bytes, n),
            Inner::Binary(k) => k.slow.reduce(bytes, n),
        }
    }

    pub fn bit_product(&self, init: &[u8], bases: &[u8], q: u64, lo: u32, n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => match &self.1 {
                Some(w) => w.bit_product(t, init, bases, q, lo, n, m),
                None => t.bit_product(init, bases, q, lo, n, m),
            },
            Inner::Big(t) => t.bit_product(init, bases, q, lo, n, m),
            Inner::Binary(k) => k.bit_product(init, bases, q, lo, n, m),
        }
    }

    pub fn fold(&self, values: &[u8], twiddles: &[u8], alpha: &[u8], expected: &[u8], pos: usize) -> Result<Vec<u8>, TxScriptError> {
        match &self.0 {
            Inner::Small(t) => match &self.1 {
                Some(w) => w.fold(t, values, twiddles, alpha, expected, pos),
                None => t.fold(values, twiddles, alpha, expected, pos),
            },
            Inner::Big(t) => t.fold(values, twiddles, alpha, expected, pos),
            Inner::Binary(k) => k.fold(values, twiddles, alpha, expected, pos),
        }
    }
}

trait Base {
    type E: Clone + PartialEq;
    fn width(&self) -> usize;
    fn packed(&self) -> bool {
        false
    }
    fn prices(&self) -> (u64, u64, u64);
    fn decode(&self, bytes: &[u8]) -> Option<Self::E>;
    fn encode(&self, e: &Self::E, out: &mut Vec<u8>);
    fn zero(&self) -> Self::E;
    fn one(&self) -> Self::E;
    fn add(&self, a: &Self::E, b: &Self::E) -> Self::E;
    fn sub(&self, a: &Self::E, b: &Self::E) -> Self::E;
    fn mul(&self, a: &Self::E, b: &Self::E) -> Self::E;
    fn inv(&self, a: &Self::E) -> Option<Self::E>;
    fn reduce(&self, bytes: &[u8]) -> Self::E;
}

#[derive(Clone, Copy)]
struct SmallP {
    p: u64,
    m: u64,
    w: usize,
}

impl SmallP {
    fn new(p: u64) -> Self {
        let m = if p <= 1 << 32 { ((1u128 << 64) / p as u128) as u64 } else { 0 };
        let w = ((64 - (p - 1).leading_zeros()) as usize).div_ceil(8).max(1);
        Self { p, m, w }
    }
}

impl Base for SmallP {
    type E = u64;
    fn width(&self) -> usize {
        self.w
    }
    fn packed(&self) -> bool {
        self.p == 2
    }
    fn prices(&self) -> (u64, u64, u64) {
        match self.p <= 1 << 32 {
            true => (250, 150, 4500),
            false => (250, 250, 8000),
        }
    }
    fn decode(&self, bytes: &[u8]) -> Option<u64> {
        if let Ok(b4) = <[u8; 4]>::try_from(bytes) {
            let v = u32::from_le_bytes(b4) as u64;
            return (v < self.p).then_some(v);
        }
        let mut buf = [0u8; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        let v = u64::from_le_bytes(buf);
        (v < self.p).then_some(v)
    }
    fn encode(&self, e: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&e.to_le_bytes()[..self.w]);
    }
    fn zero(&self) -> u64 {
        0
    }
    fn one(&self) -> u64 {
        1
    }
    fn add(&self, a: &u64, b: &u64) -> u64 {
        let (s, carry) = a.overflowing_add(*b);
        if carry || s >= self.p { s.wrapping_sub(self.p) } else { s }
    }
    fn sub(&self, a: &u64, b: &u64) -> u64 {
        if a >= b { a - b } else { a + (self.p - b) }
    }
    fn mul(&self, a: &u64, b: &u64) -> u64 {
        match self.m {
            0 => ((*a as u128 * *b as u128) % self.p as u128) as u64,
            m => {
                let x = a.wrapping_mul(*b);
                let q = ((x as u128 * m as u128) >> 64) as u64;
                let r = x.wrapping_sub(q.wrapping_mul(self.p));
                if r >= self.p { r - self.p } else { r }
            }
        }
    }
    fn inv(&self, a: &u64) -> Option<u64> {
        let (mut r0, mut r1, mut t0, mut t1) = (self.p as i128, *a as i128, 0i128, 1i128);
        while r1 != 0 {
            let q = r0 / r1;
            (r0, r1, t0, t1) = (r1, r0 - q * r1, t1, t0 - q * t1);
        }
        (r0 == 1).then(|| t0.rem_euclid(self.p as i128) as u64)
    }
    fn reduce(&self, bytes: &[u8]) -> u64 {
        if bytes.len() <= 16 {
            let mut buf = [0u8; 16];
            buf[..bytes.len()].copy_from_slice(bytes);
            (u128::from_le_bytes(buf) % self.p as u128) as u64
        } else {
            u64::try_from(BigUint::from_bytes_le(bytes) % self.p).unwrap()
        }
    }
}

impl Base for BigUint {
    type E = BigUint;
    fn width(&self) -> usize {
        ((self - 1u8).bits() as usize).div_ceil(8).max(1)
    }
    fn prices(&self) -> (u64, u64, u64) {
        let l = self.bits().div_ceil(64) + 1;
        (5500 + 100 * l, 8000 + 60 * l * l, 8000 * l * l * l)
    }
    fn decode(&self, bytes: &[u8]) -> Option<BigUint> {
        let v = BigUint::from_bytes_le(bytes);
        (v < *self).then_some(v)
    }
    fn encode(&self, e: &BigUint, out: &mut Vec<u8>) {
        let mut bytes = e.to_bytes_le();
        bytes.resize(self.width(), 0);
        out.extend(bytes);
    }
    fn zero(&self) -> BigUint {
        BigUint::ZERO
    }
    fn one(&self) -> BigUint {
        BigUint::from(1u8)
    }
    fn add(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + b) % self
    }
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + self - b) % self
    }
    fn mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a * b % self
    }
    fn inv(&self, a: &BigUint) -> Option<BigUint> {
        a.modinv(self)
    }
    fn reduce(&self, bytes: &[u8]) -> BigUint {
        BigUint::from_bytes_le(bytes) % self
    }
}

type Terms<E> = Vec<(usize, Vec<E>)>;

struct Tower<B: Base> {
    base: B,
    levels: Vec<(usize, Terms<B::E>)>,
    word: bool,
    // one level of degree 5 or 6 on the word kernels (u128 accumulation): dearer vectors
    wide: bool,
}

impl<B: Base> Tower<B> {
    fn new(base: B, mut desc: &[u8]) -> Result<Self, TxScriptError> {
        let mut tower = Self { base, levels: vec![], word: false, wide: false };
        let mut degree = 1usize;
        while let [k, rest @ ..] = desc {
            let next = degree.checked_mul(*k as usize).ok_or(TxScriptError::InvalidState("field degree overflows".to_string()))?;
            let len = tower.bytes(next);
            if *k < 2 || rest.len() < len {
                return fail("malformed field extension level");
            }
            let r = tower.decode(&rest[..len], next)?;
            let terms = r
                .chunks(degree)
                .enumerate()
                .filter(|(_, c)| c.iter().any(|v| *v != tower.base.zero()))
                .map(|(i, c)| (i, c.to_vec()))
                .collect();
            tower.levels.push((*k as usize, terms));
            degree = next;
            desc = &rest[len..];
        }
        Ok(tower)
    }

    fn bytes(&self, degree: usize) -> usize {
        match self.base.packed() {
            true => degree.div_ceil(8),
            false => degree.saturating_mul(self.base.width()),
        }
    }

    fn level(&self, width: usize) -> Result<(usize, usize), TxScriptError> {
        let (mut degree, mut found) = (1usize, None);
        for t in 0..=self.levels.len() {
            if self.bytes(degree) == width {
                found = Some((t, degree));
            }
            degree = degree.saturating_mul(self.levels.get(t).map_or(0, |l| l.0));
        }
        found.map_or_else(|| fail("operand width does not match the defined field"), Ok)
    }

    fn units(&self, op: FieldOp, width: usize) -> Result<u64, TxScriptError> {
        let (t, d) = self.level(width)?;
        let count = self.levels[..t].iter().fold(1u128, |c, (k, terms)| c.saturating_mul((k * k + (k - 1) * terms.len()) as u128));
        let (add, mul, inv) = self.prices();
        let (mul, inv) = match (self.word, op) {
            (true, FieldOp::Inv) => (WORD_INV_PER_BASE_MUL, WORD_INV_PER_BASE_INV),
            _ => (mul, inv),
        };
        let (d, add, mul, inv) = (d as u128, add as u128, mul as u128, inv as u128);
        let units = match op {
            FieldOp::Add | FieldOp::Sub => add.saturating_mul(d),
            FieldOp::Mul => mul.saturating_mul(count),
            FieldOp::Inv => mul
                .saturating_mul(d.saturating_mul(count).saturating_add(d.saturating_mul(d).saturating_mul(d)))
                .saturating_add(inv.saturating_mul(d)),
        };
        Ok(u64::try_from(units).unwrap_or(u64::MAX).saturating_add(FIELD_OP_FIXED))
    }

    fn prices(&self) -> (u64, u64, u64) {
        let (add, mul, inv) = self.base.prices();
        match self.word {
            true => (WORD_ADD, WORD_MUL, inv),
            false => (add, mul, inv),
        }
    }

    fn decode(&self, bytes: &[u8], degree: usize) -> Result<Vec<B::E>, TxScriptError> {
        let coefficients: Option<Vec<B::E>> = match self.base.packed() {
            true => {
                let bit = |i: usize| (bytes[i / 8] >> (i % 8)) & 1 == 1;
                (degree..bytes.len() * 8)
                    .all(|i| !bit(i))
                    .then(|| (0..degree).map(|i| if bit(i) { self.base.one() } else { self.base.zero() }).collect())
            }
            false => bytes.chunks(self.base.width()).map(|c| self.base.decode(c)).collect(),
        };
        coefficients.map_or_else(|| fail("field element is not canonical"), Ok)
    }

    fn encode(&self, e: &[B::E]) -> Vec<u8> {
        let mut bytes = vec![];
        match self.base.packed() {
            true => {
                bytes.resize(e.len().div_ceil(8), 0u8);
                e.iter().enumerate().filter(|(_, v)| **v != self.base.zero()).for_each(|(i, _)| bytes[i / 8] |= 1 << (i % 8));
            }
            false => e.iter().for_each(|v| self.base.encode(v, &mut bytes)),
        }
        bytes
    }

    fn apply(&self, op: FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        let (ta, da) = self.level(a.len())?;
        let x = self.decode(a, da)?;
        let out = match op {
            FieldOp::Inv => self.inv(ta, &x).ok_or(TxScriptError::InvalidState("field element has no inverse".to_string()))?,
            _ => {
                let (tb, db) = self.level(b.len())?;
                let (t, n) = (ta.max(tb), da.max(db));
                let (mut x, mut y) = (x, self.decode(b, db)?);
                x.resize(n, self.base.zero());
                y.resize(n, self.base.zero());
                match op {
                    FieldOp::Add => x.iter().zip(&y).map(|(a, b)| self.base.add(a, b)).collect(),
                    FieldOp::Sub => x.iter().zip(&y).map(|(a, b)| self.base.sub(a, b)).collect(),
                    _ => self.mul(t, &x, &y),
                }
            }
        };
        Ok(self.encode(&out))
    }

    fn mul(&self, t: usize, x: &[B::E], y: &[B::E]) -> Vec<B::E> {
        let mut out = vec![self.base.zero(); x.len()];
        self.mul_into(t, x, y, &mut out, &mut vec![self.base.zero(); 4 * x.len()]);
        out
    }

    fn mul_into(&self, t: usize, x: &[B::E], y: &[B::E], out: &mut [B::E], scratch: &mut [B::E]) {
        if t == 0 {
            out[0] = self.base.mul(&x[0], &y[0]);
            return;
        }
        let (k, terms) = &self.levels[t - 1];
        if t == 1 {
            let r = &mut scratch[..2 * k - 1];
            r.iter_mut().for_each(|v| *v = self.base.zero());
            for i in 0..*k {
                for j in 0..*k {
                    let p = self.base.mul(&x[i], &y[j]);
                    r[i + j] = self.base.add(&r[i + j], &p);
                }
            }
            for m in (*k..2 * k - 1).rev() {
                for (i, c) in terms {
                    let p = self.base.mul(&c[0], &r[m]);
                    r[m - k + i] = self.base.add(&r[m - k + i], &p);
                }
            }
            out.clone_from_slice(&r[..*k]);
            return;
        }
        let s = x.len() / k;
        let (r, rest) = scratch.split_at_mut((2 * k - 1) * s);
        let (tmp, rest) = rest.split_at_mut(s);
        r.iter_mut().for_each(|v| *v = self.base.zero());
        for i in 0..*k {
            for j in 0..*k {
                self.mul_into(t - 1, &x[i * s..(i + 1) * s], &y[j * s..(j + 1) * s], tmp, rest);
                r[(i + j) * s..(i + j + 1) * s].iter_mut().zip(tmp.iter()).for_each(|(a, b)| *a = self.base.add(a, b));
            }
        }
        for m in (*k..2 * k - 1).rev() {
            let (low, high) = r.split_at_mut(m * s);
            for (i, c) in terms {
                self.mul_into(t - 1, c, &high[..s], tmp, rest);
                low[(m - k + i) * s..(m - k + i + 1) * s].iter_mut().zip(tmp.iter()).for_each(|(a, b)| *a = self.base.add(a, b));
            }
        }
        out.clone_from_slice(&r[..k * s]);
    }

    fn inv(&self, t: usize, x: &[B::E]) -> Option<Vec<B::E>> {
        let d = x.len();
        let unit = |j: usize| (0..d).map(|i| if i == j { self.base.one() } else { self.base.zero() }).collect::<Vec<_>>();
        let columns: Vec<Vec<B::E>> = (0..d).map(|j| self.mul(t, x, &unit(j))).collect();
        let mut rows: Vec<Vec<B::E>> =
            (0..d).map(|i| columns.iter().map(|c| c[i].clone()).chain([unit(0)[i].clone()]).collect()).collect();
        for col in 0..d {
            let pivot = (col..d).find(|&r| rows[r][col] != self.base.zero())?;
            rows.swap(col, pivot);
            let inv = self.base.inv(&rows[col][col])?;
            rows[col] = rows[col].iter().map(|v| self.base.mul(v, &inv)).collect();
            for r in 0..d {
                if r != col && rows[r][col] != self.base.zero() {
                    let f = rows[r][col].clone();
                    rows[r] = rows[r].iter().zip(&rows[col]).map(|(a, b)| self.base.sub(a, &self.base.mul(&f, b))).collect();
                }
            }
        }
        Some(rows.into_iter().map(|row| row[d].clone()).collect())
    }
}

impl<B: Base> Tower<B> {
    fn mul_count(&self, t: usize) -> u64 {
        let c = self.levels[..t].iter().fold(1u128, |c, (k, terms)| c.saturating_mul((k * k + (k - 1) * terms.len()) as u128));
        u64::try_from(c).unwrap_or(u64::MAX)
    }

    fn mixed_count(&self, tx: usize, ty: usize) -> u64 {
        let (hi, lo) = if tx >= ty { (tx, ty) } else { (ty, tx) };
        let ratio = (self.degree(hi) / self.degree(lo)) as u64;
        ratio.saturating_mul(self.mul_count(lo))
    }

    fn degree(&self, t: usize) -> usize {
        self.levels[..t].iter().fold(1usize, |d, (k, _)| d.saturating_mul(*k))
    }

    fn elem_units(&self, base_muls: u64) -> u64 {
        match self.word {
            true => {
                let per = if self.wide { VEC_WORD_WIDE_PER_BASE_MUL } else { VEC_WORD_PER_BASE_MUL };
                VEC_WORD_PER_ELEMENT.saturating_add(per.saturating_mul(base_muls))
            }
            false => self.generic_elem_units(base_muls),
        }
    }

    fn generic_elem_units(&self, base_muls: u64) -> u64 {
        let (_, mul, _) = self.prices();
        VEC_PER_ELEMENT.saturating_add(VEC_PER_BASE_MUL.saturating_mul(base_muls).saturating_mul(mul) / 80)
    }

    fn shape(&self, len: usize, count: usize) -> Result<(usize, usize), TxScriptError> {
        if count == 0 || !len.is_multiple_of(count) {
            return fail("vector length is not a multiple of the element count");
        }
        self.level(len / count)
    }

    fn result_fits(&self, t: usize, count: usize) -> Result<(), TxScriptError> {
        match count.saturating_mul(self.bytes(self.degree(t))) <= crate::MAX_SCRIPT_ELEMENT_SIZE {
            true => Ok(()),
            false => fail("vector result exceeds the element size limit"),
        }
    }

    fn vec_units(&self, op: VecOp, lens: &[usize], counts: &[usize]) -> Result<u64, TxScriptError> {
        let elems = |n: usize, per: u64| (n as u64).saturating_mul(per);
        let body = match op {
            VecOp::Dot => {
                let (n, m) = (counts[0], counts[1]);
                let (ta, _) = self.shape(lens[0], n.checked_mul(m).ok_or(TxScriptError::InvalidState("dot size".into()))?)?;
                let (tb, _) = self.shape(lens[1], n)?;
                self.result_fits(ta.max(tb), m)?;
                elems(n.saturating_mul(m), self.elem_units(self.mixed_count(ta, tb)))
            }
            VecOp::BatchInv => {
                let n = counts[0];
                let (t, _) = self.shape(lens[0], n)?;
                if lens[1] != lens[0] / n {
                    return fail("batch inverse witness width differs from the element width");
                }
                let muls = self.mul_count(t);
                elems(n, self.elem_units(muls.saturating_mul(3)).saturating_add(BATCH_INV_PER_ELEMENT))
                    .saturating_add(self.elem_units(muls))
            }
            VecOp::Fold => {
                let (te, _) = self.level(lens[3])?;
                let n = lens[0] / lens[3].max(1);
                if !lens[0].is_multiple_of(lens[3].max(1)) || n < 2 || !n.is_power_of_two() {
                    return fail("fold needs 2^s values of the width of the expected value");
                }
                let (tt, _) = self.shape(lens[1], n - 1)?;
                let (ta, _) = self.level(lens[2])?;
                let t = te.max(tt).max(ta);
                self.result_fits(t, 1)?;
                let per = self.mixed_count(t, tt).saturating_add(self.mixed_count(t, ta));
                let rounds = n.trailing_zeros() as u64;
                let pair = if self.word { FOLD_PER_PAIR } else { FOLD_GENERIC_PER_PAIR };
                elems(n - 1, self.elem_units(per).saturating_add(pair))
                    .saturating_add(rounds.saturating_mul(self.elem_units(self.mul_count(ta))))
                    .saturating_add(FOLD_FIXED)
            }
            VecOp::Reduce => {
                let n = counts[0];
                let chunk = self.reduce_chunk(lens[0], n)?;
                let (_, mul, _) = self.base.prices();
                let words = chunk.div_ceil(self.base.width()) as u64;
                elems(n, VEC_PER_ELEMENT.saturating_add(VEC_PER_BASE_MUL.saturating_mul(words).saturating_mul(mul) / 80))
            }
            VecOp::BitProduct => {
                let (n, m) = (counts[0], counts[1]);
                let (ti, _) = self.shape(lens[0], m)?;
                let (tb, _) = self.shape(lens[1], n.checked_mul(m).ok_or(TxScriptError::InvalidState("bit product size".into()))?)?;
                let t = ti.max(tb);
                self.result_fits(t, m)?;
                elems(n.saturating_mul(m), self.elem_units(self.mixed_count(t, tb))).saturating_add(BIT_PRODUCT_FIXED)
            }
        };
        Ok(VEC_FIXED.saturating_add(body))
    }

    fn decode_flat(&self, bytes: &[u8], count: usize) -> Result<(usize, usize, Vec<B::E>), TxScriptError> {
        let (t, d) = self.shape(bytes.len(), count)?;
        let w = bytes.len() / count;
        let mut out = Vec::with_capacity(d.saturating_mul(count));
        if self.base.packed() {
            for chunk in bytes.chunks(w) {
                out.extend(self.decode(chunk, d)?);
            }
        } else {
            for c in bytes.chunks(self.base.width()) {
                out.push(
                    self.base.decode(c).ok_or_else(|| TxScriptError::InvalidState("field element is not canonical".to_string()))?,
                );
            }
        }
        Ok((t, d, out))
    }

    fn encode_flat(&self, e: &[B::E], d: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(e.len().saturating_mul(self.base.width()));
        if self.base.packed() {
            for c in e.chunks(d) {
                out.extend(self.encode(c));
            }
        } else {
            e.iter().for_each(|v| self.base.encode(v, &mut out));
        }
        out
    }

    fn mul_mixed(&self, (tx, x): (usize, &[B::E]), (ty, y): (usize, &[B::E]), out: &mut [B::E], scratch: &mut [B::E]) {
        let ((th, h), (tl, l)) = if tx >= ty { ((tx, x), (ty, y)) } else { ((ty, y), (tx, x)) };
        if th == tl {
            self.mul_into(th, h, l, out, scratch);
            return;
        }
        let dl = l.len();
        if tl == 0 {
            for (o, c) in out.iter_mut().zip(h) {
                *o = self.base.mul(c, &l[0]);
            }
            return;
        }
        for (o, c) in out.chunks_mut(dl).zip(h.chunks(dl)) {
            self.mul_into(tl, c, l, o, scratch);
        }
    }

    fn add_into(&self, acc: &mut [B::E], x: &[B::E]) {
        acc.iter_mut().zip(x).for_each(|(a, b)| *a = self.base.add(a, b));
    }

    fn sub_into(&self, acc: &mut [B::E], x: &[B::E]) {
        acc.iter_mut().zip(x).for_each(|(a, b)| *a = self.base.sub(a, b));
    }

    fn dot(&self, a: &[u8], b: &[u8], n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        let (ta, da, av) = self.decode_flat(a, n.checked_mul(m).ok_or(TxScriptError::InvalidState("dot size".into()))?)?;
        let (tb, db, bv) = self.decode_flat(b, n)?;
        let (t, d) = if ta >= tb { (ta, da) } else { (tb, db) };
        let zero = self.base.zero();
        if ta == 0 && tb == 0 && !self.base.packed() {
            let out: Vec<B::E> = av
                .chunks(n)
                .map(|row| row.iter().zip(&bv).fold(zero.clone(), |acc, (x, y)| self.base.add(&acc, &self.base.mul(x, y))))
                .collect();
            return Ok(self.encode_flat(&out, 1));
        }
        let mut out = vec![zero.clone(); d * m];
        let mut prod = vec![zero.clone(); d];
        let mut scratch = vec![zero; 4 * d];
        let _ = t;
        for r in 0..m {
            let acc = &mut out[r * d..(r + 1) * d];
            for i in 0..n {
                let x = &av[(r * n + i) * da..(r * n + i + 1) * da];
                let y = &bv[i * db..(i + 1) * db];
                self.mul_mixed((ta, x), (tb, y), &mut prod, &mut scratch);
                self.add_into(acc, &prod);
            }
        }
        Ok(self.encode_flat(&out, d))
    }

    fn batch_inv(&self, v: &[u8], w: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        if w.len().saturating_mul(n) != v.len() {
            return fail("batch inverse witness width differs from the element width");
        }
        let (t, d, x) = self.decode_flat(v, n)?;
        let (_, _, mut inv) = self.decode_flat(w, 1)?;
        let zero = self.base.zero();
        let mut scratch = vec![zero.clone(); 4 * d];
        let mut prefix = vec![zero.clone(); d * n];
        prefix[..d].clone_from_slice(&x[..d]);
        for i in 1..n {
            let (done, rest) = prefix.split_at_mut(i * d);
            self.mul_into(t, &done[(i - 1) * d..], &x[i * d..(i + 1) * d], &mut rest[..d], &mut scratch);
        }
        let mut tmp = vec![zero.clone(); d];
        self.mul_into(t, &prefix[(n - 1) * d..], &inv, &mut tmp, &mut scratch);
        if tmp[0] != self.base.one() || tmp[1..].iter().any(|c| *c != zero) {
            return fail("batch inverse witness does not invert the product");
        }
        let mut out = vec![zero; d * n];
        for i in (1..n).rev() {
            self.mul_into(t, &inv, &prefix[(i - 1) * d..i * d], &mut out[i * d..(i + 1) * d], &mut scratch);
            self.mul_into(t, &inv, &x[i * d..(i + 1) * d], &mut tmp, &mut scratch);
            inv.clone_from_slice(&tmp);
        }
        out[..d].clone_from_slice(&inv);
        Ok(self.encode_flat(&out, d))
    }

    fn reduce_chunk(&self, len: usize, n: usize) -> Result<usize, TxScriptError> {
        if self.base.packed() {
            return fail("reduce needs a non-binary base field");
        }
        if n == 0 || !len.is_multiple_of(n) || len / n == 0 || len / n > REDUCE_MAX_CHUNK {
            return fail("reduce needs n equal chunks of 1..=64 bytes");
        }
        if n.saturating_mul(self.base.width()) > crate::MAX_SCRIPT_ELEMENT_SIZE {
            return fail("reduce output exceeds the element size limit");
        }
        Ok(len / n)
    }

    fn reduce(&self, bytes: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        let chunk = self.reduce_chunk(bytes.len(), n)?;
        let mut out = Vec::with_capacity(n.saturating_mul(self.base.width()));
        for c in bytes.chunks(chunk) {
            self.base.encode(&self.base.reduce(c), &mut out);
        }
        Ok(out)
    }

    fn bit_product(&self, init: &[u8], bases: &[u8], q: u64, lo: u32, n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        if n == 0 || m == 0 || lo as usize + n > 63 || q >> (lo as usize + n) != 0 {
            return fail("bit product needs 1 <= n, lo + n <= 63 and q < 2^(lo + n)");
        }
        let (ti, di, iv) = self.decode_flat(init, m)?;
        let (tb, db, bv) = self.decode_flat(bases, n.checked_mul(m).ok_or(TxScriptError::InvalidState("bit product size".into()))?)?;
        let (t, d) = if ti >= tb { (ti, di) } else { (tb, self.degree(tb)) };
        let zero = self.base.zero();
        let mut out = vec![zero.clone(); d * m];
        let mut tmp = vec![zero.clone(); d];
        let mut scratch = vec![zero; 4 * d];
        for r in 0..m {
            let acc = &mut out[r * d..(r + 1) * d];
            acc[..di].clone_from_slice(&iv[r * di..(r + 1) * di]);
            for i in 0..n {
                if (q >> (lo as usize + i)) & 1 == 1 {
                    self.mul_mixed((t, acc), (tb, &bv[(r * n + i) * db..(r * n + i + 1) * db]), &mut tmp, &mut scratch);
                    acc.clone_from_slice(&tmp);
                }
            }
        }
        Ok(self.encode_flat(&out, d))
    }

    fn fold(&self, values: &[u8], twiddles: &[u8], alpha: &[u8], expected: &[u8], pos: usize) -> Result<Vec<u8>, TxScriptError> {
        let w = expected.len();
        let n = if w == 0 { 0 } else { values.len() / w };
        if w == 0 || !values.len().is_multiple_of(w) || n < 2 || !n.is_power_of_two() {
            return fail("fold needs 2^s values of the width of the expected value");
        }
        if pos >= n {
            return fail("fold position outside the coset");
        }
        let (te, de, vv) = self.decode_flat(values, n)?;
        self.decode(expected, de)?;
        if values[pos * w..(pos + 1) * w] != *expected {
            return fail("fold: the opened value differs from the expected value");
        }
        let (tt, dt, tw) = self.decode_flat(twiddles, n - 1)?;
        let (ta, da, mut a) = self.decode_flat(alpha, 1)?;
        let t = te.max(tt).max(ta);
        let d = self.degree(t);
        let zero = self.base.zero();
        let mut cur = vec![zero.clone(); d * n];
        for i in 0..n {
            cur[i * d..i * d + de].clone_from_slice(&vv[i * de..(i + 1) * de]);
        }
        let mut diff = vec![zero.clone(); d];
        let mut p1 = vec![zero.clone(); d];
        let mut p2 = vec![zero.clone(); d];
        let mut asq = vec![zero.clone(); da];
        let mut scratch = vec![zero; 4 * d];
        let (mut len, mut off) = (n, 0usize);
        while len > 1 {
            for j in 0..len / 2 {
                let (e, o) = (cur[2 * j * d..(2 * j + 1) * d].to_vec(), &cur[(2 * j + 1) * d..(2 * j + 2) * d]);
                diff.clone_from_slice(&e);
                self.sub_into(&mut diff, o);
                self.mul_mixed((t, &diff), (tt, &tw[(off + j) * dt..(off + j + 1) * dt]), &mut p1, &mut scratch);
                self.mul_mixed((t, &p1), (ta, &a), &mut p2, &mut scratch);
                let mut sum = e;
                self.add_into(&mut sum, o);
                self.add_into(&mut sum, &p2);
                cur[j * d..(j + 1) * d].clone_from_slice(&sum);
            }
            off += len / 2;
            len /= 2;
            if len > 1 {
                self.mul_into(ta, &a, &a, &mut asq, &mut scratch);
                a.clone_from_slice(&asq);
            }
        }
        Ok(self.encode_flat(&cur[..d], d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    const P: u32 = (1 << 31) - 1;

    fn m31_levels() -> Vec<u8> {
        [&[2u8][..], &enc(&[P - 1, 0]), &[2], &enc(&[2, 1, 0, 0])].concat()
    }

    fn m31_tower() -> Field {
        Field::define(&P.to_le_bytes(), &m31_levels()).unwrap()
    }

    fn enc(limbs: &[u32]) -> Vec<u8> {
        limbs.iter().flat_map(|l| l.to_le_bytes()).collect()
    }

    #[test]
    fn matches_stwo_field_arithmetic() {
        let f = m31_tower();
        let vectors: serde_json::Value = serde_json::from_str(include_str!("../test-data/stwo/qm31_vectors.json")).unwrap();
        let bytes = |v: &serde_json::Value| crate::hex::decode(v.as_str().unwrap()).unwrap();
        for v in vectors.as_array().unwrap() {
            let (a, b) = (bytes(&v["a"]), bytes(&v["b"]));
            assert_eq!(f.apply(FieldOp::Add, &a, &b).unwrap(), bytes(&v["add"]), "add {v}");
            assert_eq!(f.apply(FieldOp::Sub, &a, &b).unwrap(), bytes(&v["sub"]), "sub {v}");
            assert_eq!(f.apply(FieldOp::Mul, &a, &b).unwrap(), bytes(&v["mul"]), "mul {v}");
            match v["inv"].is_null() {
                true => assert!(f.apply(FieldOp::Inv, &a, &[]).is_err(), "inverse of zero {v}"),
                false => assert_eq!(f.apply(FieldOp::Inv, &a, &[]).unwrap(), bytes(&v["inv"]), "inv {v}"),
            }
        }
        assert_eq!(vectors.as_array().unwrap().len(), 480);
    }

    fn scalar_dot(f: &Field, a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<u8> {
        let w = a[0].len().max(b[0].len());
        let mut acc = vec![0u8; w];
        let zero = f.apply(FieldOp::Sub, &acc, &acc).unwrap();
        acc = zero;
        for (x, y) in a.iter().zip(b) {
            acc = f.apply(FieldOp::Add, &acc, &f.apply(FieldOp::Mul, x, y).unwrap()).unwrap();
        }
        acc
    }

    fn product_inverse(f: &Field, v: &[Vec<u8>]) -> Vec<u8> {
        let prod = v[1..].iter().fold(v[0].clone(), |acc, e| f.apply(FieldOp::Mul, &acc, e).unwrap());
        f.apply(FieldOp::Inv, &prod, &[]).unwrap()
    }

    struct TestField {
        f: Field,
        p: BigUint,
        degrees: Vec<usize>,
    }

    fn test_fields() -> Vec<TestField> {
        let mut out = vec![TestField { f: m31_tower(), p: BigUint::from(P), degrees: vec![1, 2, 4] }];
        let g = BigUint::from(0xffff_ffff_0000_0001u64);
        let gl = Field::define(
            &g.to_bytes_le(),
            &[&[2u8][..], &(0xffff_ffff_0000_0001u64 - 2).to_le_bytes(), &1u64.to_le_bytes()].concat(),
        )
        .unwrap();
        out.push(TestField { f: gl, p: g, degrees: vec![1, 2] });
        let p25519 = (BigUint::from(1u8) << 255u32) - 19u8;
        let f = Field::define(&p25519.to_bytes_le(), &[&[2u8][..], &[2u8; 1], &[0; 63]].concat()).unwrap();
        out.push(TestField { f, p: p25519, degrees: vec![1, 2] });
        let gf2 = Field::define(&[2], &[8, 0x1b]).unwrap();
        out.push(TestField { f: gf2, p: BigUint::from(2u8), degrees: vec![8] });
        out
    }

    #[test]
    fn vector_ops_match_scalar_ops() {
        let mut rng = StdRng::seed_from_u64(1234);
        for tf in test_fields() {
            let (f, p) = (&tf.f, &tf.p);
            for &da in &tf.degrees {
                for &db in &tf.degrees {
                    for (n, m) in [(1usize, 1usize), (3, 1), (7, 2), (16, 3)] {
                        let a: Vec<Vec<u8>> = (0..n * m).map(|_| random_element(&mut rng, p, da)).collect();
                        let b: Vec<Vec<u8>> = (0..n).map(|_| random_element(&mut rng, p, db)).collect();
                        let got = f.dot(&a.concat(), &b.concat(), n, m).unwrap();
                        let want: Vec<u8> = (0..m).flat_map(|r| scalar_dot(f, &a[r * n..(r + 1) * n], &b)).collect();
                        assert_eq!(got, want, "dot p {p} da {da} db {db} n {n} m {m}");
                    }
                }
                let v: Vec<Vec<u8>> =
                    (0..13).map(|_| random_element(&mut rng, p, da)).filter(|e| f.apply(FieldOp::Inv, e, &[]).is_ok()).collect();
                let wit = product_inverse(f, &v);
                let w = wit.len();
                let inv = f.batch_inv(&v.concat(), &wit, v.len()).unwrap();
                for (i, e) in v.iter().enumerate() {
                    assert_eq!(&inv[i * w..(i + 1) * w], f.apply(FieldOp::Inv, e, &[]).unwrap().as_slice(), "batch inv p {p} d {da}");
                }
                if v.len() > 1 {
                    let bad = f.apply(FieldOp::Mul, &wit, &v[0]).unwrap();
                    assert!(f.batch_inv(&v.concat(), &bad, v.len()).is_err(), "wrong witness p {p} d {da}");
                }
            }
            let (dv, dt) = (*tf.degrees.last().unwrap(), tf.degrees[0]);
            for s in 1..=4u32 {
                let n = 1usize << s;
                let values: Vec<Vec<u8>> = (0..n).map(|_| random_element(&mut rng, p, dv)).collect();
                let tw: Vec<Vec<u8>> = (0..n - 1).map(|_| random_element(&mut rng, p, dt)).collect();
                let alpha = random_element(&mut rng, p, dv);
                let (mut cur, mut a, mut off) = (values.clone(), alpha.clone(), 0);
                while cur.len() > 1 {
                    cur = (0..cur.len() / 2)
                        .map(|j| {
                            let (e, o) = (&cur[2 * j], &cur[2 * j + 1]);
                            let t = f.apply(FieldOp::Mul, &f.apply(FieldOp::Sub, e, o).unwrap(), &tw[off + j]).unwrap();
                            f.apply(FieldOp::Add, &f.apply(FieldOp::Add, e, o).unwrap(), &f.apply(FieldOp::Mul, &t, &a).unwrap())
                                .unwrap()
                        })
                        .collect();
                    off += cur.len();
                    a = f.apply(FieldOp::Mul, &a, &a).unwrap();
                }
                let pos = (s as usize * 5) % n;
                let got = f.fold(&values.concat(), &tw.concat(), &alpha, &values[pos], pos).unwrap();
                assert_eq!(got, cur[0], "fold p {p} s {s}");
                let other = (pos + 1) % n;
                if values[other] != values[pos] {
                    assert!(f.fold(&values.concat(), &tw.concat(), &alpha, &values[other], pos).is_err());
                }
            }
        }
    }

    fn word_test_towers() -> Vec<(u32, Vec<u8>, Vec<usize>, bool)> {
        let l = |k: u8, c: &[u32]| [&[k][..], &enc(c)].concat();
        let bb = 2013265921u32;
        let kb = 2130706433u32;
        let composite = (1u32 << 30) + 1;
        vec![
            (P, [l(3, &[5, 0, 0]), l(2, &[P - 1, 0, 0, 0, 0, 0])].concat(), vec![1, 3, 6], true),
            (P, [l(2, &[P - 1, 0]), l(3, &[0, 5, 0, 0, 0, 0])].concat(), vec![1, 2, 6], true),
            (P, m31_levels(), vec![1, 2, 4], true),
            (P, l(2, &[P - 1, 0]), vec![1, 2], true),
            (P, l(3, &[5, 0, 0]), vec![1, 3], true),
            (bb, l(4, &[bb - 11, 0, 0, 0]), vec![1, 4], true),
            (kb, l(4, &[3, 0, 0, 0]), vec![1, 4], true),
            (P, l(4, &[P - 1, 0, 0, 0]), vec![1, 4], true),
            (kb, l(5, &[3, 0, 0, 0, 0]), vec![1, 5], true),
            (P, l(5, &[P - 1, 0, 0, 0, 0]), vec![1, 5], true),
            (bb, l(6, &[bb - 1, 0, 0, 0, 0, 0]), vec![1, 6], true),
            (P, l(6, &[5, 0, 0, 0, 0, 0]), vec![1, 6], true),
            (kb, [l(2, &[3, 0]), l(3, &[1, 1, 0, 0, 0, 0])].concat(), vec![1, 2, 6], true),
            (kb, [l(2, &[kb - 1, 0]), l(3, &[kb - 1, kb - 1, 0, 0, 0, 0])].concat(), vec![1, 2, 6], true),
            (kb, l(5, &[3, 0, kb - 1, 0, 0]), vec![1, 5], false),
            (bb, [l(2, &[11, 0]), l(2, &[3, 7, 0, 0])].concat(), vec![1, 2, 4], true),
            (bb, [l(3, &[2, 0, 0]), l(2, &[5, 1, 0, 0, 0, 0])].concat(), vec![1, 3, 6], true),
            (P, [l(3, &[0, 0, 0]), l(2, &[0, 0, 0, 0, 0, 0])].concat(), vec![1, 3, 6], true),
            (P, [l(2, &[1, 0]), l(2, &[1, 0, 0, 0])].concat(), vec![1, 2, 4], true),
            (composite, [l(3, &[5, 0, 0]), l(2, &[composite - 1, 0, 0, 0, 0, 0])].concat(), vec![1, 3, 6], true),
            (P, [l(3, &[5, 1, 0]), l(2, &[P - 1, 0, 0, 0, 0, 0])].concat(), vec![1, 3, 6], false),
            (P, [l(2, &[P - 1, 0]), l(2, &[2, 1, 0, 0]), l(2, &[0, 0, 1, 0, 0, 0, 0, 0])].concat(), vec![1, 2, 4, 8], false),
        ]
    }

    fn outcome(r: Result<Vec<u8>, TxScriptError>) -> Result<Vec<u8>, String> {
        r.map_err(|e| format!("{e:?}"))
    }

    fn word_element(rng: &mut StdRng, p: u32, d: usize, special: u32) -> Vec<u8> {
        let v: Vec<u32> = (0..d)
            .map(|i| match special {
                1 => 0,
                2 if i == 0 => 1,
                2 => 0,
                3 => p - 1,
                4 if i == 0 => p,
                5 if i + 1 == d => 0,
                _ => rng.gen_range(0..p),
            })
            .collect();
        enc(&v)
    }

    #[test]
    fn word_kernels_match_the_generic_tower() {
        let mut rng = StdRng::seed_from_u64(4242);
        for (p, levels, degrees, recognized) in word_test_towers() {
            let fast = Field::define(&p.to_le_bytes(), &levels).unwrap();
            assert_eq!(fast.has_word_kernels(), recognized, "tower {levels:?}");
            let slow = Field::define(&p.to_le_bytes(), &levels).unwrap().without_word_kernels();
            let mut qrng = StdRng::seed_from_u64(p as u64);
            let mut el = |d: usize| {
                let special = if rng.gen_range(0..6) == 0 { rng.gen_range(1..6) } else { 0 };
                word_element(&mut rng, p, d, special)
            };
            for round in 0..40 {
                for &da in &degrees {
                    for &db in &degrees {
                        let (a, b) = (el(da), el(db));
                        for op in [FieldOp::Add, FieldOp::Sub, FieldOp::Mul] {
                            assert_eq!(
                                outcome(fast.apply(op, &a, &b)),
                                outcome(slow.apply(op, &a, &b)),
                                "p {p} {levels:?} da {da} db {db}"
                            );
                        }
                        assert_eq!(outcome(fast.apply(FieldOp::Inv, &a, &[])), outcome(slow.apply(FieldOp::Inv, &a, &[])));
                        let (n, m) = (1 + round % 9, 1 + round % 4);
                        let av: Vec<u8> = (0..n * m).flat_map(|_| el(da)).collect();
                        let bv: Vec<u8> = (0..n).flat_map(|_| el(db)).collect();
                        assert_eq!(outcome(fast.dot(&av, &bv, n, m)), outcome(slow.dot(&av, &bv, n, m)), "dot p {p} da {da} db {db}");
                        let init: Vec<u8> = (0..m).flat_map(|_| el(da)).collect();
                        let q: u64 = qrng.r#gen::<u64>() >> (64 - 3 - n);
                        assert_eq!(
                            outcome(fast.bit_product(&init, &av, q, 3, n, m)),
                            outcome(slow.bit_product(&init, &av, q, 3, n, m)),
                        );
                        let bases: Vec<u8> = (0..n * m).flat_map(|_| el(db)).collect();
                        assert_eq!(
                            outcome(fast.bit_product(&init, &bases, q, 3, n, m)),
                            outcome(slow.bit_product(&init, &bases, q, 3, n, m))
                        );
                    }
                    let n = 1 + round % 13;
                    let elems: Vec<Vec<u8>> = (0..n).map(|_| el(da)).collect();
                    let v = elems.concat();
                    let prod = elems[1..].iter().try_fold(elems[0].clone(), |acc, e| slow.apply(FieldOp::Mul, &acc, e));
                    let inv = prod.and_then(|x| slow.apply(FieldOp::Inv, &x, &[]));
                    let wit = match (round % 3, &inv) {
                        (0, _) | (_, Err(_)) => el(da),
                        (_, Ok(inv)) => inv.clone(),
                    };
                    assert_eq!(outcome(fast.batch_inv(&v, &wit, n)), outcome(slow.batch_inv(&v, &wit, n)), "batch inv p {p} d {da}");
                    if let Ok(inv) = inv {
                        assert!(slow.batch_inv(&v, &inv, n).is_ok(), "batch inv with the product inverse p {p} d {da}");
                    }
                    for &dt in &degrees {
                        for &dal in &degrees {
                            let s = 1 + round % 4;
                            let cnt = 1usize << s;
                            let values: Vec<Vec<u8>> = (0..cnt).map(|_| el(da)).collect();
                            let tw: Vec<u8> = (0..cnt - 1).flat_map(|_| el(dt)).collect();
                            let alpha = el(dal);
                            let pos = round % cnt;
                            let vals = values.concat();
                            assert_eq!(
                                outcome(fast.fold(&vals, &tw, &alpha, &values[pos], pos)),
                                outcome(slow.fold(&vals, &tw, &alpha, &values[pos], pos)),
                                "fold p {p} d {da} {dt} {dal}"
                            );
                            let other = &values[(pos + 1) % cnt];
                            assert_eq!(
                                outcome(fast.fold(&vals, &tw, &alpha, other, pos)),
                                outcome(slow.fold(&vals, &tw, &alpha, other, pos))
                            );
                        }
                    }
                }
            }
            let bad = enc(&[p, 0, 0, 0, 0, 0, 0, 0]);
            let top = *degrees.last().unwrap();
            assert_eq!(
                outcome(fast.dot(&bad[..4 * top], &bad[..4 * top], 1, 1)),
                outcome(slow.dot(&bad[..4 * top], &bad[..4 * top], 1, 1))
            );
            assert_eq!(outcome(fast.batch_inv(&[0u8; 20], &[0u8; 20], 1)), outcome(slow.batch_inv(&[0u8; 20], &[0u8; 20], 1)));
            let w1 = word_element(&mut rng, p, top, 0);
            assert_eq!(outcome(fast.batch_inv(&w1, &bad[..4 * top], 1)), outcome(slow.batch_inv(&w1, &bad[..4 * top], 1)));
            assert_eq!(
                outcome(fast.bit_product(&enc(&[1]), &enc(&[2]), 4, 2, 1, 1)),
                outcome(slow.bit_product(&enc(&[1]), &enc(&[2]), 4, 2, 1, 1))
            );
        }
    }

    fn binary_test_towers() -> Vec<(Vec<u8>, Vec<usize>, bool)> {
        let w = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let gf64 = [&[64u8][..], &w(&[0x1b])].concat();
        let gf128 = [&[128u8][..], &0x87u128.to_le_bytes()].concat();
        vec![
            (gf64.clone(), vec![1, 64], true),
            ([&gf64[..], &[3], &w(&[1, 1, 0])].concat(), vec![1, 64, 192], true),
            ([&gf64[..], &[2], &w(&[0x1234_5678_9abc_def1, 7])].concat(), vec![1, 64, 128], true),
            (gf128.clone(), vec![1, 128], true),
            ([&gf128[..], &[2], &[5u8], &[0; 15], &[0; 16]].concat(), vec![1, 128, 256], true),
            ([&[64u8][..], &w(&[0])].concat(), vec![1, 64], true),
            ([&[64u8][..], &w(&[0xffff_ffff])].concat(), vec![1, 64], true),
            ([&[64u8][..], &w(&[1 << 32 | 1])].concat(), vec![1, 64], false),
            ([&[128u8][..], &(u64::MAX as u128).to_le_bytes()].concat(), vec![1, 128], true),
            ([&[32u8][..], &[0x8d, 0, 0, 0]].concat(), vec![1, 32], false),
        ]
    }

    fn binary_element(rng: &mut StdRng, d: usize, special: u32) -> Vec<u8> {
        let mut b: Vec<u8> = (0..d.div_ceil(8)).map(|_| rng.r#gen::<u8>()).collect();
        match special {
            1 => b.iter_mut().for_each(|x| *x = 0),
            2 => b.iter_mut().enumerate().for_each(|(i, x)| *x = u8::from(i == 0)),
            3 => b.iter_mut().for_each(|x| *x = 0xff),
            _ => {}
        }
        if d % 8 != 0 {
            *b.last_mut().unwrap() &= (1u8 << (d % 8)) - 1;
            if special == 4 {
                *b.last_mut().unwrap() |= 0x80;
            }
        }
        b
    }

    #[test]
    fn binary_kernels_match_the_generic_tower() {
        let mut rng = StdRng::seed_from_u64(4243);
        for (levels, degrees, recognized) in binary_test_towers() {
            let fast = Field::define(&[2], &levels).unwrap();
            assert_eq!(fast.has_binary_kernels(), recognized, "tower {levels:?}");
            let slow = Field::define(&[2], &levels).unwrap().without_word_kernels();
            let mut qrng = StdRng::seed_from_u64(levels.len() as u64);
            let mut el = |d: usize| {
                let special = if rng.gen_range(0..5) == 0 { rng.gen_range(1..5) } else { 0 };
                binary_element(&mut rng, d, special)
            };
            let units_agree = |a: Result<u64, TxScriptError>, b: Result<u64, TxScriptError>| {
                assert_eq!(a.as_ref().err(), b.as_ref().err(), "units {levels:?}");
            };
            for round in 0..30 {
                for &da in &degrees {
                    for &db in &degrees {
                        let (a, b) = (el(da), el(db));
                        for op in [FieldOp::Add, FieldOp::Sub, FieldOp::Mul] {
                            assert_eq!(outcome(fast.apply(op, &a, &b)), outcome(slow.apply(op, &a, &b)), "{levels:?} da {da} db {db}");
                            units_agree(fast.units(op, a.len().max(b.len())), slow.units(op, a.len().max(b.len())));
                        }
                        if round % 10 == 0 {
                            assert_eq!(outcome(fast.apply(FieldOp::Inv, &a, &[])), outcome(slow.apply(FieldOp::Inv, &a, &[])));
                        }
                        let (n, m) = (1 + round % 7, 1 + round % 3);
                        let av: Vec<u8> = (0..n * m).flat_map(|_| el(da)).collect();
                        let bv: Vec<u8> = (0..n).flat_map(|_| el(db)).collect();
                        assert_eq!(outcome(fast.dot(&av, &bv, n, m)), outcome(slow.dot(&av, &bv, n, m)), "dot {levels:?} da {da} db {db}");
                        units_agree(
                            fast.vec_units(VecOp::Dot, &[av.len(), bv.len()], &[n, m]),
                            slow.vec_units(VecOp::Dot, &[av.len(), bv.len()], &[n, m]),
                        );
                        let init: Vec<u8> = (0..m).flat_map(|_| el(db)).collect();
                        let q: u64 = qrng.r#gen::<u64>() >> (64 - 2 - n);
                        assert_eq!(outcome(fast.bit_product(&init, &av, q, 2, n, m)), outcome(slow.bit_product(&init, &av, q, 2, n, m)));
                        units_agree(
                            fast.vec_units(VecOp::BitProduct, &[init.len(), av.len()], &[n, m]),
                            slow.vec_units(VecOp::BitProduct, &[init.len(), av.len()], &[n, m]),
                        );
                    }
                    let n = 1 + round % 6;
                    let elems: Vec<Vec<u8>> = (0..n).map(|_| el(da)).collect();
                    let v = elems.concat();
                    let prod = elems[1..].iter().try_fold(elems[0].clone(), |acc, e| slow.apply(FieldOp::Mul, &acc, e));
                    let wit = match (round % 3, prod.and_then(|x| slow.apply(FieldOp::Inv, &x, &[]))) {
                        (0, _) | (_, Err(_)) => el(da),
                        (_, Ok(inv)) => inv,
                    };
                    assert_eq!(outcome(fast.batch_inv(&v, &wit, n)), outcome(slow.batch_inv(&v, &wit, n)), "batch inv {levels:?} d {da}");
                    units_agree(
                        fast.vec_units(VecOp::BatchInv, &[v.len(), wit.len()], &[n]),
                        slow.vec_units(VecOp::BatchInv, &[v.len(), wit.len()], &[n]),
                    );
                    for &dt in &degrees {
                        let s = 1 + round % 3;
                        let cnt = 1usize << s;
                        let values: Vec<Vec<u8>> = (0..cnt).map(|_| el(da)).collect();
                        let tw: Vec<u8> = (0..cnt - 1).flat_map(|_| el(dt)).collect();
                        let alpha = el(*degrees.last().unwrap());
                        let pos = round % cnt;
                        let vals = values.concat();
                        for exp in [&values[pos], &values[(pos + 1) % cnt]] {
                            assert_eq!(
                                outcome(fast.fold(&vals, &tw, &alpha, exp, pos)),
                                outcome(slow.fold(&vals, &tw, &alpha, exp, pos)),
                                "fold {levels:?} d {da} {dt}"
                            );
                        }
                        let lens = [vals.len(), tw.len(), alpha.len(), values[pos].len()];
                        units_agree(fast.vec_units(VecOp::Fold, &lens, &[]), slow.vec_units(VecOp::Fold, &lens, &[]));
                    }
                }
                assert_eq!(outcome(fast.reduce(&[1, 2, 3, 4], 1)), outcome(slow.reduce(&[1, 2, 3, 4], 1)));
            }
            for bad in [vec![2u8], vec![0x80], vec![1, 0, 0]] {
                let top = el(*degrees.last().unwrap());
                assert_eq!(outcome(fast.apply(FieldOp::Mul, &bad, &top)), outcome(slow.apply(FieldOp::Mul, &bad, &top)));
                let n = bad.len();
                assert_eq!(outcome(fast.dot(&top.repeat(n), &bad, n, 1)), outcome(slow.dot(&top.repeat(n), &bad, n, 1)));
            }
        }
    }

    #[test]
    fn binary_fields_match_reference_multiplication() {
        let clmul_ref = |a: u128, b: u128, k: u32, r: u128| {
            let (mut acc, mut x) = (0u128, a);
            for i in 0..k {
                if (b >> i) & 1 == 1 {
                    acc ^= x;
                }
                let top = (x >> (k - 1)) & 1 == 1;
                x = if k == 128 { x << 1 } else { (x << 1) & u64::MAX as u128 };
                if top {
                    x ^= r;
                }
            }
            acc
        };
        let mut rng = StdRng::seed_from_u64(64);
        for (k, r) in [(64u32, 0x1bu128), (128, 0x87), (64, 0xffff_ffff), (128, u64::MAX as u128)] {
            let w = k as usize / 8;
            let levels = [&[k as u8][..], &r.to_le_bytes()[..w]].concat();
            let f = Field::define(&[2], &levels).unwrap();
            assert!(f.has_binary_kernels());
            for _ in 0..500 {
                let (mut a, mut b) = (rng.r#gen::<u128>(), rng.r#gen::<u128>());
                if k == 64 {
                    (a, b) = (a & u64::MAX as u128, b & u64::MAX as u128);
                }
                let got = f.apply(FieldOp::Mul, &a.to_le_bytes()[..w], &b.to_le_bytes()[..w]).unwrap();
                assert_eq!(got, clmul_ref(a, b, k, r).to_le_bytes()[..w], "k {k} r {r:#x}");
            }
        }
    }

    #[test]
    #[ignore]
    fn word_kernel_timing_probe() {
        use std::time::Instant;
        let l = |k: u8, c: &[u32]| [&[k][..], &enc(c)].concat();
        let levels = [l(3, &[5, 0, 0]), l(2, &[P - 1, 0, 0, 0, 0, 0])].concat();
        let f = Field::define(&P.to_le_bytes(), &levels).unwrap();
        let mut rng = StdRng::seed_from_u64(5);
        let mut el = |d: usize| word_element(&mut rng, P, d, 0);
        let n = 352;
        let a: Vec<u8> = (0..n).flat_map(|_| el(6)).collect();
        let b: Vec<u8> = (0..n).flat_map(|_| el(1)).collect();
        let c: Vec<u8> = (0..n).flat_map(|_| el(6)).collect();
        let time = |name: &str, reps: usize, g: &mut dyn FnMut()| {
            for _ in 0..reps / 10 {
                g();
            }
            let t = Instant::now();
            for _ in 0..reps {
                g();
            }
            println!("WPROBE {name:32} {:10.1} ns", t.elapsed().as_nanos() as f64 / reps as f64);
        };
        time("dot ext x base n=352", 2000, &mut || {
            std::hint::black_box(f.dot(std::hint::black_box(&a), &b, n, 1).unwrap());
        });
        time("dot ext x ext n=352", 2000, &mut || {
            std::hint::black_box(f.dot(std::hint::black_box(&a), &c, n, 1).unwrap());
        });
        time("mul scalar", 200000, &mut || {
            std::hint::black_box(f.apply(FieldOp::Mul, std::hint::black_box(&a[..24]), &c[..24]).unwrap());
        });
        time("inv scalar", 20000, &mut || {
            std::hint::black_box(f.apply(FieldOp::Inv, std::hint::black_box(&a[..24]), &[]).unwrap());
        });
        let Inner::Small(t) = &f.0 else { panic!() };
        time("decode_flat ext n=352", 2000, &mut || {
            std::hint::black_box(t.decode_flat(std::hint::black_box(&a), n).unwrap());
        });
    }

    #[test]
    fn vector_ops_reject_bad_lengths_and_values() {
        let f = m31_tower();
        let q = |s: u32| enc(&[s, s + 1, s + 2, s + 3]);
        assert!(f.dot(&[q(1), q(2)].concat(), &[0u8; 12], 2, 1).is_err(), "6-byte b elements");
        assert!(f.dot(&[q(1), q(2)].concat(), &q(3), 2, 1).is_ok(), "QM31 x CM31 is a valid mix");
        assert!(f.dot(&[0u8; 20], &enc(&[1, 2]), 2, 1).is_err(), "10-byte element");
        assert!(f.dot(&q(1), &q(2), 1, 3).is_err(), "rows do not fit");
        assert!(f.dot(&enc(&[P, 0, 0, 0]), &q(2), 1, 1).is_err(), "non-canonical");
        assert!(f.vec_units(VecOp::Dot, &[32, 16], &[0, 1]).is_err(), "zero count");
        let w7 = f.apply(FieldOp::Inv, &q(7), &[]).unwrap();
        assert!(f.batch_inv(&[q(1), enc(&[0, 0, 0, 0]), q(5)].concat(), &w7, 3).is_err());
        assert!(f.batch_inv(&[0u8; 12], &[0u8; 6], 2).is_err());
        assert!(f.batch_inv(&q(7), &w7, 1).is_ok());
        assert!(f.batch_inv(&q(7), &q(7), 1).is_err());
        assert!(f.batch_inv(&q(7), &w7[..8], 1).is_err());
        assert!(f.vec_units(VecOp::BatchInv, &[32, 8], &[2]).is_err());
        let vals = [q(1), q(2)].concat();
        assert!(f.fold(&vals, &enc(&[3]), &q(4), &q(1), 0).is_ok());
        assert!(f.fold(&vals, &enc(&[3]), &q(4), &q(1), 2).is_err(), "pos outside");
        assert!(f.fold(&vals, &enc(&[3]), &q(4), &q(2), 0).is_err(), "wrong opened value");
        assert!(f.fold(&vals, &enc(&[3, 4, 5]), &q(4), &q(1), 0).is_err(), "12-byte twiddle");
        assert!(f.fold(&[q(1), q(2), q(3)].concat(), &enc(&[3, 4]), &q(4), &q(1), 0).is_err(), "3 values");
        assert!(f.fold(&q(1), &[], &q(4), &q(1), 0).is_err(), "single value");
        assert!(f.vec_units(VecOp::Fold, &[48, 8, 16, 16], &[]).is_err());
    }

    #[test]
    fn vector_results_are_bounded_before_pricing() {
        let f = Field::define(&P.to_le_bytes(), &[&[250u8][..], &enc(&[3]), &[0; 996]].concat()).unwrap();
        let limit = crate::MAX_SCRIPT_ELEMENT_SIZE;
        let m = limit / 1000;
        assert!(f.vec_units(VecOp::Dot, &[4 * m, 1000], &[1, m]).is_ok());
        assert!(f.vec_units(VecOp::Dot, &[4 * (m + 1), 1000], &[1, m + 1]).is_err());
        assert!(f.vec_units(VecOp::Dot, &[1000 * (m + 1), 4], &[1, m + 1]).is_err());
        assert!(f.vec_units(VecOp::BitProduct, &[4 * (m + 1), 1000 * (m + 1)], &[1, m + 1]).is_err());
        assert!(f.vec_units(VecOp::BitProduct, &[4 * m, 1000 * m], &[1, m]).is_ok());
    }

    #[test]
    fn reduce_matches_big_integer_modulo() {
        let mut rng = StdRng::seed_from_u64(77);
        for tf in test_fields() {
            let (f, p) = (&tf.f, &tf.p);
            if *p == BigUint::from(2u8) {
                assert!(f.reduce(&[1, 2, 3, 4], 1).is_err(), "binary base");
                continue;
            }
            let w = width_of(p);
            for (n, chunk) in [(1usize, 1usize), (8, 4), (3, 16), (2, 32), (5, 64), (1, 33)] {
                let bytes: Vec<u8> = (0..n * chunk).map(|_| rng.r#gen::<u8>()).collect();
                let got = f.reduce(&bytes, n).unwrap();
                let want: Vec<u8> = bytes.chunks(chunk).flat_map(|c| limb(&(BigUint::from_bytes_le(c) % p), w)).collect();
                assert_eq!(got, want, "reduce p {p} n {n} chunk {chunk}");
            }
            let got = f.reduce(&[0xff; 64], 1).unwrap();
            assert_eq!(got, limb(&(BigUint::from_bytes_le(&[0xff; 64]) % p), w));
            assert!(f.reduce(&[0u8; 12], 0).is_err(), "n = 0");
            assert!(f.reduce(&[0u8; 12], 5).is_err(), "uneven chunks");
            assert!(f.reduce(&[0u8; 130], 2).is_err(), "65-byte chunks");
            assert!(f.reduce(&[], 1).is_err(), "empty");
            assert!(f.vec_units(VecOp::Reduce, &[130], &[2]).is_err());
        }
    }

    #[test]
    fn bit_product_matches_chained_multiplication() {
        let mut rng = StdRng::seed_from_u64(99);
        for tf in test_fields() {
            let (f, p) = (&tf.f, &tf.p);
            for &di in &tf.degrees {
                for &db in &tf.degrees {
                    for (n, m, lo) in [(1usize, 1usize, 0u32), (5, 1, 3), (7, 3, 0), (12, 2, 20)] {
                        let init: Vec<Vec<u8>> = (0..m).map(|_| random_element(&mut rng, p, di)).collect();
                        let bases: Vec<Vec<u8>> = (0..n * m).map(|_| random_element(&mut rng, p, db)).collect();
                        let q: u64 = rng.r#gen::<u64>() & ((1u64 << (lo as usize + n)) - 1);
                        let got = f.bit_product(&init.concat(), &bases.concat(), q, lo, n, m).unwrap();
                        let w = init[0].len().max(bases[0].len());
                        let want: Vec<u8> = (0..m)
                            .flat_map(|r| {
                                let mut acc = f.apply(FieldOp::Add, &init[r], &vec![0u8; w]).unwrap();
                                for i in 0..n {
                                    if (q >> (lo as usize + i)) & 1 == 1 {
                                        acc = f.apply(FieldOp::Mul, &acc, &bases[r * n + i]).unwrap();
                                    }
                                }
                                acc
                            })
                            .collect();
                        assert_eq!(got, want, "bit product p {p} di {di} db {db} n {n} m {m} lo {lo} q {q:#x}");
                    }
                }
            }
        }
        let f = m31_tower();
        let c = |s: u32| enc(&[s, s + 1]);
        let (init, bases) = (c(1), [c(2), c(3), c(4)].concat());
        assert!(f.bit_product(&init, &bases, 0b111, 0, 3, 1).is_ok());
        assert_eq!(f.bit_product(&init, &bases, 0, 0, 3, 1).unwrap(), init, "no bit set");
        assert!(f.bit_product(&init, &bases, 0b1000, 0, 3, 1).is_err(), "selector wider than n bits");
        assert!(f.bit_product(&init, &bases, 0, 0, 0, 1).is_err(), "n = 0");
        assert!(f.bit_product(&init, &bases, 0, 0, 3, 0).is_err(), "m = 0");
        assert!(f.bit_product(&init, &bases, 0, 61, 3, 1).is_err(), "lo + n > 63");
        assert!(f.bit_product(&init, &bases[..20], 0, 0, 3, 1).is_err(), "bases length");
        assert!(f.bit_product(&init, &bases, 0, 0, 3, 5).is_err(), "rows do not fit");
        assert!(f.bit_product(&enc(&[P, 0]), &bases, 0, 0, 3, 1).is_err(), "non-canonical init");
        assert!(f.vec_units(VecOp::BitProduct, &[8, 24], &[3, 0]).is_err());
    }

    #[test]
    fn vector_units_follow_the_formula() {
        let f = m31_tower();
        let e = |base_muls: u64| VEC_WORD_PER_ELEMENT + VEC_WORD_PER_BASE_MUL * base_muls;
        let gg = |base_muls: u64| VEC_PER_ELEMENT + VEC_PER_BASE_MUL * base_muls * 150 / 80;
        let generic = m31_tower().without_word_kernels();
        assert_eq!(generic.vec_units(VecOp::Dot, &[16 * 10, 4 * 10], &[10, 1]).unwrap(), VEC_FIXED + 10 * gg(4));
        assert_eq!(generic.vec_units(VecOp::Dot, &[16 * 8, 16], &[1, 8]).unwrap(), VEC_FIXED + 8 * gg(25));
        assert_eq!(
            f.units(FieldOp::Inv, 16).unwrap(),
            FIELD_OP_FIXED + WORD_INV_PER_BASE_MUL * (4 * 25 + 64) + WORD_INV_PER_BASE_INV * 4
        );
        assert_eq!(generic.units(FieldOp::Inv, 16).unwrap(), FIELD_OP_FIXED + 150 * (4 * 25 + 64) + 4500 * 4);
        assert_eq!(f.units(FieldOp::Mul, 16).unwrap(), FIELD_OP_FIXED + 25 * WORD_MUL);
        assert_eq!(generic.units(FieldOp::Mul, 16).unwrap(), FIELD_OP_FIXED + 25 * 150);
        assert_eq!(f.units(FieldOp::Add, 16).unwrap(), FIELD_OP_FIXED + 4 * WORD_ADD);
        assert_eq!(generic.units(FieldOp::Add, 16).unwrap(), FIELD_OP_FIXED + 4 * 250);
        assert_eq!(
            generic.vec_units(VecOp::Fold, &[32, 4, 16, 16], &[]).unwrap(),
            VEC_FIXED + gg(4 + 25) + FOLD_GENERIC_PER_PAIR + gg(25) + FOLD_FIXED
        );
        assert_eq!(f.vec_units(VecOp::Dot, &[16 * 10, 4 * 10], &[10, 1]).unwrap(), VEC_FIXED + 10 * e(4));
        assert_eq!(f.vec_units(VecOp::Dot, &[16 * 6, 16 * 3], &[3, 2]).unwrap(), VEC_FIXED + 6 * e(25));
        assert_eq!(
            f.vec_units(VecOp::BatchInv, &[16 * 13, 16], &[13]).unwrap(),
            VEC_FIXED + 13 * (e(75) + BATCH_INV_PER_ELEMENT) + e(25)
        );
        assert_eq!(
            f.vec_units(VecOp::Fold, &[32, 4, 16, 16], &[]).unwrap(),
            VEC_FIXED + e(4 + 25) + FOLD_PER_PAIR + e(25) + FOLD_FIXED
        );
        assert_eq!(f.vec_units(VecOp::Reduce, &[32], &[8]).unwrap(), VEC_FIXED + 8 * gg(1));
        assert_eq!(f.vec_units(VecOp::Reduce, &[64], &[2]).unwrap(), VEC_FIXED + 2 * gg(8));
        let cm = f.vec_units(VecOp::Dot, &[8, 8], &[1, 1]).unwrap() - VEC_FIXED;
        assert_eq!(f.vec_units(VecOp::BitProduct, &[8 * 2, 8 * 2 * 26], &[26, 2]).unwrap(), VEC_FIXED + 52 * cm + BIT_PRODUCT_FIXED);
        let qc = f.vec_units(VecOp::Dot, &[16, 8], &[1, 1]).unwrap() - VEC_FIXED;
        assert_eq!(f.vec_units(VecOp::BitProduct, &[16, 8 * 5], &[5, 1]).unwrap(), VEC_FIXED + 5 * qc + BIT_PRODUCT_FIXED);
    }

    #[test]
    #[ignore]
    fn native_timing_probe() {
        use std::time::Instant;
        let f = m31_tower();
        let Inner::Small(t) = &f.0 else { panic!() };
        let q = |s: u32| enc(&[s % P, (s * 7) % P, (s * 13) % P, (s * 17) % P]);
        let (a, b) = (q(12345), q(67891));
        let x = t.decode(&a, 4).unwrap();
        let y = t.decode(&b, 4).unwrap();
        let mut out = vec![0u64; 4];
        let mut scratch = vec![0u64; 16];
        let n = 200_000;
        let s0 = Instant::now();
        for _ in 0..n {
            t.mul_into(2, std::hint::black_box(&x), std::hint::black_box(&y), &mut out, &mut scratch);
        }
        println!("PROBE mul_into QM31 {:.1} ns", s0.elapsed().as_nanos() as f64 / n as f64);
        let s0 = Instant::now();
        let mut acc = 1u64;
        for i in 0..n as u64 {
            acc = t.base.mul(std::hint::black_box(&acc), &(i | 1));
        }
        std::hint::black_box(acc);
        println!("PROBE base mul {:.2} ns", s0.elapsed().as_nanos() as f64 / n as f64);
        let s0 = Instant::now();
        for _ in 0..n / 10 {
            std::hint::black_box(t.decode(std::hint::black_box(&a), 4).unwrap());
        }
        println!("PROBE decode QM31 {:.1} ns", s0.elapsed().as_nanos() as f64 / (n / 10) as f64);
        let blob: Vec<u8> = (0..1024u32).flat_map(q).collect();
        let mb: Vec<u8> = (0..1024u32).flat_map(|i| enc(&[i * 31 % P])).collect();
        let s0 = Instant::now();
        for _ in 0..20 {
            std::hint::black_box(f.dot(&blob, &mb, 1024, 1).unwrap());
        }
        println!("PROBE dot QM31xM31 per element {:.1} ns", s0.elapsed().as_nanos() as f64 / 20.0 / 1024.0);
        let s0 = Instant::now();
        for _ in 0..20 {
            std::hint::black_box(t.decode_flat(&blob, 1024).unwrap());
        }
        println!("PROBE decode_flat per element {:.1} ns", s0.elapsed().as_nanos() as f64 / 20.0 / 1024.0);
    }

    #[test]
    fn widths_follow_the_tower() {
        let f = m31_tower();
        assert_eq!(f.apply(FieldOp::Mul, &enc(&[0, 1]), &enc(&[0, 1])).unwrap(), enc(&[P - 1, 0]));
        assert_eq!(f.apply(FieldOp::Mul, &enc(&[3]), &enc(&[1, 2, 3, 4])).unwrap(), enc(&[3, 6, 9, 12]));
        for x in [enc(&[2]), enc(&[3, P - 7]), enc(&[5, 6, 7, 8])] {
            let inv = f.apply(FieldOp::Inv, &x, &[]).unwrap();
            let one = [enc(&[1]), vec![0; x.len() - 4]].concat();
            assert_eq!(f.apply(FieldOp::Mul, &x, &inv).unwrap(), one);
        }
        assert!(f.apply(FieldOp::Add, &enc(&[P]), &enc(&[1])).is_err());
        assert!(f.apply(FieldOp::Add, &[0u8; 12], &enc(&[1])).is_err());
        assert!(f.apply(FieldOp::Inv, &enc(&[0, 0]), &[]).is_err());
        assert!(Field::define(&[1], &[]).is_err());
        assert!(Field::define(&P.to_le_bytes(), &[2, 1, 2]).is_err());
    }

    fn width_of(p: &BigUint) -> usize {
        ((p - 1u8).bits() as usize).div_ceil(8).max(1)
    }

    fn limb(v: &BigUint, w: usize) -> Vec<u8> {
        let mut b = v.to_bytes_le();
        b.resize(w, 0);
        b
    }

    fn encode(p: &BigUint, coefficients: &[BigUint]) -> Vec<u8> {
        if p == &BigUint::from(2u8) {
            let mut b = vec![0u8; coefficients.len().div_ceil(8)];
            for (i, c) in coefficients.iter().enumerate() {
                b[i / 8] |= u8::from(c.bit(0)) << (i % 8);
            }
            return b;
        }
        coefficients.iter().flat_map(|c| limb(c, width_of(p))).collect()
    }

    fn random_coefficients(rng: &mut StdRng, p: &BigUint, d: usize) -> Vec<BigUint> {
        (0..d).map(|_| BigUint::from_bytes_le(&(0..width_of(p) + 8).map(|_| rng.r#gen::<u8>()).collect::<Vec<_>>()) % p).collect()
    }

    fn random_element(rng: &mut StdRng, p: &BigUint, d: usize) -> Vec<u8> {
        encode(p, &random_coefficients(rng, p, d))
    }

    #[test]
    fn random_towers_obey_ring_laws() {
        let two = BigUint::from(2u8);
        let moduli: Vec<BigUint> =
            [2u64, 3, 4, 15, 251, 256, 65537, (1 << 31) - 1, 15 * (1 << 27) + 1, 1 << 32, 0xffff_ffff_0000_0001, u64::MAX - 58]
                .into_iter()
                .map(BigUint::from)
                .chain([
                    two.pow(64),
                    two.pow(64) + 1u8,
                    two.pow(127) - 1u8,
                    two.pow(255) - 19u8,
                    two.pow(100) + 277u32,
                    two.pow(80) * 3u8,
                ])
                .collect();
        let mut rng = StdRng::seed_from_u64(42);
        for p in &moduli {
            for _ in 0..12 {
                let mut levels = vec![];
                let mut degrees = vec![1usize];
                while rng.gen_bool(0.6) {
                    let (s, k) = (*degrees.last().unwrap(), rng.gen_range(2..=3usize));
                    if s * k > 12 {
                        break;
                    }
                    let mut r = random_coefficients(&mut rng, p, s * k);
                    if rng.gen_bool(0.5) {
                        r[s..].iter_mut().for_each(|c| *c = BigUint::ZERO);
                    }
                    levels.push(k as u8);
                    levels.extend(encode(p, &r));
                    degrees.push(s * k);
                }
                let f = Field::define(&p.to_bytes_le(), &levels).unwrap();
                let op = |op: FieldOp, a: &[u8], b: &[u8]| f.apply(op, a, b).unwrap();
                for &d in &degrees {
                    let (a, b, c) = (random_element(&mut rng, p, d), random_element(&mut rng, p, d), random_element(&mut rng, p, d));
                    let lift = |c0: BigUint| encode(p, &[vec![c0], vec![BigUint::ZERO; d - 1]].concat());
                    let one = lift(BigUint::from(1u8));
                    let (add, sub, mul) = (FieldOp::Add, FieldOp::Sub, FieldOp::Mul);
                    assert_eq!(op(add, &a, &b), op(add, &b, &a), "p {p} levels {levels:?}");
                    assert_eq!(op(mul, &a, &b), op(mul, &b, &a), "p {p} levels {levels:?}");
                    assert_eq!(op(add, &op(add, &a, &b), &c), op(add, &a, &op(add, &b, &c)), "p {p} levels {levels:?}");
                    assert_eq!(op(mul, &op(mul, &a, &b), &c), op(mul, &a, &op(mul, &b, &c)), "p {p} levels {levels:?}");
                    assert_eq!(op(mul, &a, &op(add, &b, &c)), op(add, &op(mul, &a, &b), &op(mul, &a, &c)), "p {p} levels {levels:?}");
                    assert_eq!(op(add, &op(sub, &a, &b), &b), a, "p {p} levels {levels:?}");
                    assert_eq!(op(mul, &a, &one), a, "p {p} levels {levels:?}");
                    assert_eq!(op(mul, &a, &b), op(mul, &a, &b), "p {p} levels {levels:?}");
                    if let Ok(inv) = f.apply(FieldOp::Inv, &a, &[]) {
                        assert_eq!(op(mul, &a, &inv), one, "p {p} levels {levels:?}");
                    }
                    let s = random_coefficients(&mut rng, p, 1).remove(0);
                    let (s, padded) = (encode(p, std::slice::from_ref(&s)), lift(s));
                    assert_eq!(op(mul, &s, &a), op(mul, &padded, &a), "p {p} levels {levels:?}");
                    assert_eq!(op(sub, &a, &s), op(sub, &a, &padded), "p {p} levels {levels:?}");
                }
            }
        }
    }

    #[test]
    fn matches_arkworks_bn254_towers() {
        use ark_bn254::{Fq, Fq2, Fq2Config, Fq6, Fq6Config, Fq12, Fq12Config};
        use ark_ff::{BigInteger, Field as _, Fp2Config, Fp6Config, Fp12Config, PrimeField, UniformRand, Zero};
        let fq = |x: &Fq| {
            let mut b = x.into_bigint().to_bytes_le();
            b.resize(32, 0);
            b
        };
        let fq2 = |x: &Fq2| [fq(&x.c0), fq(&x.c1)].concat();
        let fq6 = |x: &Fq6| [fq2(&x.c0), fq2(&x.c1), fq2(&x.c2)].concat();
        let fq12 = |x: &Fq12| [fq6(&x.c0), fq6(&x.c1)].concat();
        let levels = [
            vec![2],
            fq(&Fq2Config::NONRESIDUE),
            vec![0; 32],
            vec![3],
            fq2(&Fq6Config::NONRESIDUE),
            vec![0; 128],
            vec![2],
            fq6(&Fq12Config::NONRESIDUE),
            vec![0; 192],
        ]
        .concat();
        let f = Field::define(&Fq::MODULUS.to_bytes_le(), &levels).unwrap();
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..20 {
            let (a, b, s) = (Fq12::rand(&mut rng), Fq12::rand(&mut rng), Fq::rand(&mut rng));
            assert_eq!(f.apply(FieldOp::Add, &fq12(&a), &fq12(&b)).unwrap(), fq12(&(a + b)));
            assert_eq!(f.apply(FieldOp::Sub, &fq12(&a), &fq12(&b)).unwrap(), fq12(&(a - b)));
            assert_eq!(f.apply(FieldOp::Mul, &fq12(&a), &fq12(&b)).unwrap(), fq12(&(a * b)));
            assert_eq!(f.apply(FieldOp::Inv, &fq12(&a), &[]).unwrap(), fq12(&a.inverse().unwrap()));
            assert_eq!(f.apply(FieldOp::Mul, &fq6(&a.c0), &fq6(&b.c1)).unwrap(), fq6(&(a.c0 * b.c1)));
            assert_eq!(f.apply(FieldOp::Inv, &fq6(&a.c1), &[]).unwrap(), fq6(&a.c1.inverse().unwrap()));
            assert_eq!(f.apply(FieldOp::Mul, &fq2(&a.c0.c2), &fq2(&b.c1.c1)).unwrap(), fq2(&(a.c0.c2 * b.c1.c1)));
            assert_eq!(f.apply(FieldOp::Inv, &fq2(&a.c1.c0), &[]).unwrap(), fq2(&a.c1.c0.inverse().unwrap()));
            assert_eq!(f.apply(FieldOp::Inv, &fq(&s), &[]).unwrap(), fq(&s.inverse().unwrap()));
            let lifted = Fq12::new(Fq6::new(Fq2::new(s, Fq::zero()), Fq2::zero(), Fq2::zero()), Fq6::zero());
            assert_eq!(f.apply(FieldOp::Mul, &fq(&s), &fq12(&a)).unwrap(), fq12(&(lifted * a)));
        }
        assert!(f.apply(FieldOp::Inv, &fq12(&Fq12::zero()), &[]).is_err());
    }

    #[test]
    fn matches_risc0_baby_bear_extension() {
        use risc0_core::field::{
            Elem as _,
            baby_bear::{Elem, ExtElem, P as BP},
        };
        let enc = |x: &ExtElem| x.elems().iter().flat_map(|e| e.as_u32().to_le_bytes()).collect::<Vec<u8>>();
        let f = Field::define(&BP.to_le_bytes(), &[vec![4u8], (BP - 11).to_le_bytes().to_vec(), vec![0; 12]].concat()).unwrap();
        let mut rng = StdRng::seed_from_u64(9);
        let mut random = || {
            ExtElem::new(
                Elem::new(rng.gen_range(0..BP)),
                Elem::new(rng.gen_range(0..BP)),
                Elem::new(rng.gen_range(0..BP)),
                Elem::new(rng.gen_range(0..BP)),
            )
        };
        for _ in 0..200 {
            let (a, b) = (random(), random());
            assert_eq!(f.apply(FieldOp::Add, &enc(&a), &enc(&b)).unwrap(), enc(&(a + b)));
            assert_eq!(f.apply(FieldOp::Sub, &enc(&a), &enc(&b)).unwrap(), enc(&(a - b)));
            assert_eq!(f.apply(FieldOp::Mul, &enc(&a), &enc(&b)).unwrap(), enc(&(a * b)));
            assert_eq!(f.apply(FieldOp::Inv, &enc(&a), &[]).unwrap(), enc(&a.inv()));
        }
    }

    #[test]
    fn big_moduli_agree_with_small_ones() {
        let desc = m31_levels();
        let small = Tower::new(SmallP::new(P as u64), &desc).unwrap();
        let big = Tower::new(BigUint::from(P), &desc).unwrap();
        let mut seed = 7u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            enc(&[(seed >> 33) as u32 % P, (seed >> 2) as u32 % P, (seed >> 17) as u32 % P, (seed >> 40) as u32 % P])
        };
        for _ in 0..200 {
            let (a, b) = (next(), next());
            for op in [FieldOp::Add, FieldOp::Sub, FieldOp::Mul, FieldOp::Inv] {
                assert_eq!(small.apply(op, &a, &b).unwrap(), big.apply(op, &a, &b).unwrap());
            }
        }
        let p = (BigUint::from(1u8) << 255u32) - 19u8;
        let f = Field::define(&p.to_bytes_le(), &[&[2u8][..], &[2u8; 1], &[0; 63]].concat()).unwrap();
        let x = [vec![9u8; 31], vec![0], vec![5u8; 31], vec![0]].concat();
        let inv = f.apply(FieldOp::Inv, &x, &[]).unwrap();
        assert_eq!(f.apply(FieldOp::Mul, &x, &inv).unwrap(), [vec![1u8], vec![0; 63]].concat());
    }

    #[test]
    fn goldilocks_extension_matches_winterfell_formula() {
        const G: u64 = 0xffff_ffff_0000_0001;
        let f = Field::define(&G.to_le_bytes(), &[&[2u8][..], &(G - 2).to_le_bytes(), &1u64.to_le_bytes()].concat()).unwrap();
        let mul = |a: u64, b: u64| (a as u128 * b as u128 % G as u128) as u64;
        let add = |a: u64, b: u64| ((a as u128 + b as u128) % G as u128) as u64;
        let enc = |a: [u64; 2]| [a[0].to_le_bytes(), a[1].to_le_bytes()].concat();
        let mut rng = StdRng::seed_from_u64(5);
        for _ in 0..200 {
            let (a, b) = ([rng.gen_range(0..G), rng.gen_range(0..G)], [rng.gen_range(0..G), rng.gen_range(0..G)]);
            let high = mul(a[1], b[1]);
            let expected = [add(mul(a[0], b[0]), G - mul(2, high)), add(add(mul(a[0], b[1]), mul(a[1], b[0])), high)];
            assert_eq!(f.apply(FieldOp::Mul, &enc(a), &enc(b)).unwrap(), enc(expected));
            let inv = f.apply(FieldOp::Inv, &enc(a), &[]).unwrap();
            assert_eq!(f.apply(FieldOp::Mul, &enc(a), &inv).unwrap(), enc([1, 0]));
        }
    }

    fn binius_mul(a: u128, b: u128, level: u32) -> u128 {
        if level == 0 {
            return a & b;
        }
        let half = 1 << (level - 1);
        let mask = (1u128 << half) - 1;
        let (a0, a1, b0, b1) = (a & mask, a >> half, b & mask, b >> half);
        let high = binius_mul(a1, b1, level - 1);
        let low = binius_mul(a0, b0, level - 1) ^ high;
        let mid = binius_mul(a0, b1, level - 1) ^ binius_mul(a1, b0, level - 1) ^ binius_mul(high, 1 << (half / 2), level - 1);
        low | (mid << half)
    }

    #[test]
    fn binary_fields_match_direct_formulas() {
        let aes = Field::define(&[2], &[8, 0x1b]).unwrap();
        let aes_mul = |mut a: u8, mut b: u8| {
            let mut r = 0;
            while b != 0 {
                if b & 1 == 1 {
                    r ^= a;
                }
                a = (a << 1) ^ if a & 0x80 == 0 { 0 } else { 0x1b };
                b >>= 1;
            }
            r
        };
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(aes.apply(FieldOp::Mul, &[a], &[b]).unwrap(), [aes_mul(a, b)]);
            }
            assert_eq!(aes.apply(FieldOp::Sub, &[a], &[0x5c]).unwrap(), [a ^ 0x5c]);
            if a != 0 {
                assert_eq!(aes_mul(a, aes.apply(FieldOp::Inv, &[a], &[]).unwrap()[0]), 1);
            }
        }
        assert_eq!(aes.apply(FieldOp::Mul, &[0x57], &[0x83]).unwrap(), [0xc1]);
        assert_eq!(aes.apply(FieldOp::Inv, &[0x53], &[]).unwrap(), [0xca]);
        assert!(aes.apply(FieldOp::Inv, &[0], &[]).is_err());
        assert!(Field::define(&[2], &[4, 0x13]).is_err());
        assert!(Field::define(&[2], &[4, 0x03]).unwrap().apply(FieldOp::Add, &[0x10], &[1]).is_err());

        let gf128 = Field::define(&[2], &[&[128u8, 0x87][..], &[0; 15]].concat()).unwrap();
        let gf128_mul = |mut a: u128, b: u128| {
            let mut r = 0;
            for i in 0..128 {
                if (b >> i) & 1 == 1 {
                    r ^= a;
                }
                a = (a << 1) ^ if a >> 127 == 0 { 0 } else { 0x87 };
            }
            r
        };
        let mut rng = StdRng::seed_from_u64(11);
        for _ in 0..20 {
            let (a, b) = (rng.r#gen::<u128>(), rng.r#gen::<u128>());
            assert_eq!(gf128.apply(FieldOp::Mul, &a.to_le_bytes(), &b.to_le_bytes()).unwrap(), gf128_mul(a, b).to_le_bytes());
        }
        let a = rng.r#gen::<u128>();
        let inv = gf128.apply(FieldOp::Inv, &a.to_le_bytes(), &[]).unwrap();
        assert_eq!(gf128_mul(a, u128::from_le_bytes(inv.try_into().unwrap())), 1);

        let mut levels = vec![];
        for i in 0..7 {
            let half = 1usize << i;
            levels.push(2);
            levels.extend(&(1u128 | (1 << (half + half / 2))).to_le_bytes()[..(2 * half).div_ceil(8)]);
        }
        let binius = Field::define(&[2], &levels).unwrap();
        for _ in 0..5 {
            let (a, b, s) = (rng.r#gen::<u128>(), rng.r#gen::<u128>(), rng.r#gen::<u8>());
            assert_eq!(binius.apply(FieldOp::Mul, &a.to_le_bytes(), &b.to_le_bytes()).unwrap(), binius_mul(a, b, 7).to_le_bytes());
            assert_eq!(binius.apply(FieldOp::Mul, &[s], &b.to_le_bytes()).unwrap(), binius_mul(s as u128, b, 7).to_le_bytes());
        }
        for a in 1..=255u8 {
            let inv = binius.apply(FieldOp::Inv, &[a], &[]).unwrap();
            assert_eq!(binius_mul(a as u128, inv[0] as u128, 3), 1);
        }
    }
}
