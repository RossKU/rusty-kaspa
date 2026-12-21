use super::{SmallP, Tower, fail};
use crate::TxScriptError;

const MAX_DEGREE: usize = 6;

#[derive(Clone, Copy)]
pub(super) struct Modulus {
    pub(super) p: u64,
    m: u64,
    r64: u64,
}

impl Modulus {
    pub(super) fn new(p: u64) -> Self {
        Self { p, m: ((1u128 << 64) / p as u128) as u64, r64: ((1u128 << 64) % p as u128) as u64 }
    }

    #[inline(always)]
    pub(super) fn red(self, x: u64) -> u64 {
        let q = ((x as u128).wrapping_mul(self.m as u128) >> 64) as u64;
        let r = x.wrapping_sub(q.wrapping_mul(self.p));
        if r >= self.p { r.wrapping_sub(self.p) } else { r }
    }

    #[inline(always)]
    fn red_wide(self, x: u128) -> u64 {
        let hi = self.red((x >> 64) as u64);
        self.red(hi.wrapping_mul(self.r64).wrapping_add(self.red(x as u64)))
    }

    #[inline(always)]
    fn mul(self, a: u64, b: u64) -> u64 {
        self.red(a.wrapping_mul(b))
    }

    #[inline(always)]
    fn add(self, a: u64, b: u64) -> u64 {
        let s = a.wrapping_add(b);
        if s >= self.p { s.wrapping_sub(self.p) } else { s }
    }

    #[inline(always)]
    fn sub(self, a: u64, b: u64) -> u64 {
        if a >= b { a.wrapping_sub(b) } else { a.wrapping_add(self.p).wrapping_sub(b) }
    }

    fn inv(self, a: u64) -> Option<u64> {
        let (mut r0, mut r1, mut t0, mut t1) = (self.p as i64, a as i64, 0i64, 1i64);
        while r1 != 0 {
            let q = r0.wrapping_div(r1);
            (r0, r1, t0, t1) = (r1, r0.wrapping_sub(q.wrapping_mul(r1)), t1, t0.wrapping_sub(q.wrapping_mul(t1)));
        }
        (r0 == 1).then(|| t0.rem_euclid(self.p as i64) as u64)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Shape<const K1: usize, const K2: usize> {
    md: Modulus,
    c1: u64,
    n2: [u64; K1],
    n2_base: bool,
}

pub(super) enum Word {
    S21(Shape<2, 1>),
    S31(Shape<3, 1>),
    S22(Shape<2, 2>),
    S32(Shape<3, 2>),
    S41(Shape<4, 1>),
    S51(Shape<5, 1>),
    S61(Shape<6, 1>),
    S23(Shape<2, 3>),
}

macro_rules! each_shape {
    ($w:expr, $s:ident => $body:expr) => {
        match $w {
            Word::S21($s) => $body,
            Word::S31($s) => $body,
            Word::S22($s) => $body,
            Word::S32($s) => $body,
            Word::S41($s) => $body,
            Word::S51($s) => $body,
            Word::S61($s) => $body,
            Word::S23($s) => $body,
        }
    };
}

impl Word {
    pub(super) fn recognize(tower: &Tower<SmallP>) -> Option<Self> {
        let p = tower.base.p;
        if !(p > 1 << 24 && p < 1 << 31) || tower.base.w != 4 {
            return None;
        }
        let md = Modulus::new(p);
        let binomial = |terms: &Vec<(usize, Vec<u64>)>| match terms.as_slice() {
            [] => Some(None),
            [(0, c)] => Some(Some(c.clone())),
            _ => None,
        };
        let (k1, c1) = match tower.levels.first() {
            Some((k, terms)) => (*k, binomial(terms)?.map_or(0, |c| c[0])),
            None => return None,
        };
        let (k2, n2) = match tower.levels.get(1) {
            None => (1, vec![0; k1]),
            Some((k, terms)) => (*k, binomial(terms)?.unwrap_or_else(|| vec![0; k1])),
        };
        if tower.levels.len() > 2 {
            return None;
        }
        let n2_base = n2[1..].iter().all(|v| *v == 0);
        fn mk<const A: usize, const B: usize>(md: Modulus, c1: u64, n2: &[u64], n2_base: bool) -> Shape<A, B> {
            Shape { md, c1, n2: n2.try_into().unwrap(), n2_base }
        }
        Some(match (k1, k2) {
            (2, 1) => Word::S21(mk(md, c1, &n2, n2_base)),
            (3, 1) => Word::S31(mk(md, c1, &n2, n2_base)),
            (2, 2) => Word::S22(mk(md, c1, &n2, n2_base)),
            (3, 2) => Word::S32(mk(md, c1, &n2, n2_base)),
            (4, 1) => Word::S41(mk(md, c1, &n2, n2_base)),
            (5, 1) => Word::S51(mk(md, c1, &n2, n2_base)),
            (6, 1) => Word::S61(mk(md, c1, &n2, n2_base)),
            (2, 3) => Word::S23(mk(md, c1, &n2, n2_base)),
            _ => return None,
        })
    }

    pub(super) fn apply(&self, t: &Tower<SmallP>, op: super::FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        each_shape!(self, s => s.apply(t, op, a, b))
    }

    pub(super) fn dot(&self, t: &Tower<SmallP>, a: &[u8], b: &[u8], n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        each_shape!(self, s => s.dot(t, a, b, n, m))
    }

    pub(super) fn batch_inv(&self, t: &Tower<SmallP>, v: &[u8], w: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        each_shape!(self, s => s.batch_inv(t, v, w, n))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn bit_product(
        &self,
        t: &Tower<SmallP>,
        init: &[u8],
        bases: &[u8],
        q: u64,
        lo: u32,
        n: usize,
        m: usize,
    ) -> Result<Vec<u8>, TxScriptError> {
        each_shape!(self, s => s.bit_product(t, init, bases, q, lo, n, m))
    }

    pub(super) fn fold(
        &self,
        t: &Tower<SmallP>,
        values: &[u8],
        twiddles: &[u8],
        alpha: &[u8],
        expected: &[u8],
        pos: usize,
    ) -> Result<Vec<u8>, TxScriptError> {
        each_shape!(self, s => s.fold(t, values, twiddles, alpha, expected, pos))
    }
}

fn not_canonical<T>() -> Result<T, TxScriptError> {
    fail("field element is not canonical")
}

impl<const K1: usize, const K2: usize> Shape<K1, K2> {
    #[inline(always)]
    fn deg(t: usize) -> usize {
        match t {
            0 => 1,
            1 => K1,
            _ => K1 * K2,
        }
    }

    fn decode(&self, bytes: &[u8], out: &mut Vec<u64>) -> Result<(), TxScriptError> {
        let p = self.md.p;
        let start = out.len();
        out.extend(bytes.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64));
        if out[start..].iter().fold(false, |bad, v| bad | (*v >= p)) { not_canonical() } else { Ok(()) }
    }

    fn decode_flat(&self, t: &Tower<SmallP>, bytes: &[u8], count: usize) -> Result<(usize, Vec<u64>), TxScriptError> {
        let (lvl, _) = t.shape(bytes.len(), count)?;
        let mut out = Vec::new();
        self.decode(bytes, &mut out)?;
        Ok((lvl, out))
    }

    fn encode(e: &[u64]) -> Vec<u8> {
        let mut out = vec![0u8; 4 * e.len()];
        for (o, v) in out.chunks_exact_mut(4).zip(e) {
            o.copy_from_slice(&(*v as u32).to_le_bytes());
        }
        out
    }

    #[inline(always)]
    fn l1_mul(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        if K1 > 4 {
            return self.l1_mul_wide(a, b, out);
        }
        let (a, b, out) = (&a[..K1], &b[..K1], &mut out[..K1]);
        let mut r = [0u64; 7];
        for i in 0..K1 {
            for j in 0..K1 {
                r[i + j] = r[i + j].wrapping_add(a[i].wrapping_mul(b[j]));
            }
        }
        for s in 0..K1 {
            let mut v = r[s];
            if s + K1 < 2 * K1 - 1 {
                v = v.wrapping_add(self.c1.wrapping_mul(self.md.red(r[s + K1])));
            }
            out[s] = self.md.red(v);
        }
    }

    // Degrees 5 and 6: a coefficient sums up to 6 products below 2^62, so it is kept in u128.
    #[inline(always)]
    fn l1_mul_wide(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let mut r = [0u128; 11];
        for i in 0..K1 {
            for j in 0..K1 {
                r[i + j] += a[i].wrapping_mul(b[j]) as u128;
            }
        }
        for s in 0..K1 {
            let mut v = r[s];
            if s + K1 < 2 * K1 - 1 {
                v += self.c1.wrapping_mul(self.md.red_wide(r[s + K1])) as u128;
            }
            out[s] = self.md.red_wide(v);
        }
    }

    #[inline(always)]
    fn n2_mul(&self, x: &[u64], out: &mut [u64]) {
        if self.n2_base {
            for i in 0..K1 {
                out[i] = self.md.mul(x[i], self.n2[0]);
            }
        } else {
            self.l1_mul(&self.n2, x, out);
        }
    }

    #[inline(always)]
    fn l2_mul(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let md = self.md;
        if K2 == 2 {
            let (mut t0, mut t1, mut t2, mut sa, mut sb, mut nt) =
                ([0u64; K1], [0u64; K1], [0u64; K1], [0u64; K1], [0u64; K1], [0u64; K1]);
            self.l1_mul(&a[..K1], &b[..K1], &mut t0);
            self.l1_mul(&a[K1..2 * K1], &b[K1..2 * K1], &mut t1);
            for i in 0..K1 {
                sa[i] = md.add(a[i], a[K1 + i]);
                sb[i] = md.add(b[i], b[K1 + i]);
            }
            self.l1_mul(&sa, &sb, &mut t2);
            self.n2_mul(&t1, &mut nt);
            for i in 0..K1 {
                out[i] = md.add(t0[i], nt[i]);
                out[K1 + i] = md.sub(md.sub(t2[i], t0[i]), t1[i]);
            }
        } else {
            let mut r = [[0u64; K1]; 5];
            let mut tmp = [0u64; K1];
            for i in 0..K2 {
                for j in 0..K2 {
                    self.l1_mul(&a[i * K1..(i + 1) * K1], &b[j * K1..(j + 1) * K1], &mut tmp);
                    for c in 0..K1 {
                        r[i + j][c] = md.add(r[i + j][c], tmp[c]);
                    }
                }
            }
            for s in 0..K2 {
                if s + K2 < 2 * K2 - 1 {
                    self.n2_mul(&r[s + K2], &mut tmp);
                    for c in 0..K1 {
                        out[s * K1 + c] = md.add(r[s][c], tmp[c]);
                    }
                } else {
                    out[s * K1..(s + 1) * K1].copy_from_slice(&r[s]);
                }
            }
        }
    }

    #[inline(always)]
    fn mul(&self, tx: usize, x: &[u64], ty: usize, y: &[u64], out: &mut [u64]) {
        let ((th, h), (tl, l)) = if tx >= ty { ((tx, x), (ty, y)) } else { ((ty, y), (tx, x)) };
        match (th, tl) {
            (_, 0) => {
                let s = l[0];
                for (o, v) in out[..Self::deg(th)].iter_mut().zip(h) {
                    *o = self.md.mul(*v, s);
                }
            }
            (1, 1) => self.l1_mul(h, l, out),
            (_, 1) => {
                for c in 0..K2 {
                    self.l1_mul(&h[c * K1..(c + 1) * K1], l, &mut out[c * K1..(c + 1) * K1]);
                }
            }
            _ => self.l2_mul(h, l, out),
        }
    }

    fn inv(&self, t: usize, x: &[u64]) -> Option<[u64; MAX_DEGREE]> {
        let md = self.md;
        let d = Self::deg(t);
        let mut rows = [[0u64; MAX_DEGREE + 1]; MAX_DEGREE];
        let mut unit = [0u64; MAX_DEGREE];
        let mut col = [0u64; MAX_DEGREE];
        for j in 0..d {
            unit[..d].iter_mut().for_each(|v| *v = 0);
            unit[j] = 1;
            self.mul(t, &x[..d], t, &unit[..d], &mut col);
            for i in 0..d {
                rows[i][j] = col[i];
            }
        }
        rows[0][d] = 1;
        for c in 0..d {
            let pivot = (c..d).find(|&r| rows[r][c] != 0)?;
            rows.swap(c, pivot);
            let inv = md.inv(rows[c][c])?;
            for v in rows[c][..=d].iter_mut() {
                *v = md.mul(*v, inv);
            }
            let pr = rows[c];
            for (r, row) in rows[..d].iter_mut().enumerate() {
                if r != c && row[c] != 0 {
                    let f = row[c];
                    for k in 0..=d {
                        row[k] = md.sub(row[k], md.mul(f, pr[k]));
                    }
                }
            }
        }
        let mut out = [0u64; MAX_DEGREE];
        for i in 0..d {
            out[i] = rows[i][d];
        }
        Some(out)
    }

    fn apply(&self, tw: &Tower<SmallP>, op: super::FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TxScriptError> {
        let (ta, da) = tw.level(a.len())?;
        let mut x = Vec::with_capacity(MAX_DEGREE);
        self.decode(a, &mut x)?;
        if let super::FieldOp::Inv = op {
            let out = self.inv(ta, &x).ok_or(TxScriptError::InvalidState("field element has no inverse".to_string()))?;
            return Ok(Self::encode(&out[..da]));
        }
        let (tb, db) = tw.level(b.len())?;
        let mut y = Vec::with_capacity(MAX_DEGREE);
        self.decode(b, &mut y)?;
        let (t, d) = (ta.max(tb), da.max(db));
        x.resize(d, 0);
        y.resize(d, 0);
        let md = self.md;
        let out: Vec<u64> = match op {
            super::FieldOp::Add => x.iter().zip(&y).map(|(a, b)| md.add(*a, *b)).collect(),
            super::FieldOp::Sub => x.iter().zip(&y).map(|(a, b)| md.sub(*a, *b)).collect(),
            _ => {
                let mut o = vec![0u64; d];
                self.mul(t, &x, t, &y, &mut o);
                o
            }
        };
        Ok(Self::encode(&out))
    }

    fn check(&self, bytes: &[u8]) -> Result<(), TxScriptError> {
        let p = self.md.p;
        if bytes.chunks_exact(4).fold(false, |bad, c| bad | (u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64 >= p)) {
            not_canonical()
        } else {
            Ok(())
        }
    }

    fn dot(&self, tw: &Tower<SmallP>, a: &[u8], b: &[u8], n: usize, m: usize) -> Result<Vec<u8>, TxScriptError> {
        let (ta, _) = tw.shape(a.len(), n.checked_mul(m).ok_or(TxScriptError::InvalidState("dot size".into()))?)?;
        self.check(a)?;
        let (tb, _) = tw.shape(b.len(), n)?;
        self.check(b)?;
        let (da, db) = (Self::deg(ta), Self::deg(tb));
        let d = da.max(db);
        let md = self.md;
        let mut out = vec![0u64; d * m];
        if tb == 0 || ta == 0 {
            let word = |c: &[u8]| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
            for (r, orow) in out.chunks_exact_mut(d).enumerate() {
                let mut acc = [0u128; MAX_DEGREE];
                let (wide, narrow, wd) =
                    if tb == 0 { (&a[4 * r * n * da..][..4 * n * da], b, da) } else { (b, &a[4 * r * n..][..4 * n], db) };
                for (w, x) in wide.chunks_exact(4 * wd).zip(narrow.chunks_exact(4)) {
                    let x = word(x);
                    for (acc, v) in acc.iter_mut().zip(w.chunks_exact(4)) {
                        *acc = acc.wrapping_add(word(v).wrapping_mul(x) as u128);
                    }
                }
                for (o, acc) in orow.iter_mut().zip(&acc) {
                    *o = md.red_wide(*acc);
                }
            }
            return Ok(Self::encode(&out));
        }
        let mut av = Vec::new();
        self.decode(a, &mut av)?;
        let mut bv = Vec::new();
        self.decode(b, &mut bv)?;
        let mut prod = [0u64; MAX_DEGREE];
        for (r, orow) in out.chunks_exact_mut(d).enumerate() {
            let mut acc = [0u64; MAX_DEGREE];
            for (x, y) in av[r * n * da..][..n * da].chunks_exact(da).zip(bv.chunks_exact(db)) {
                self.mul(ta, x, tb, y, &mut prod);
                for (a, v) in acc.iter_mut().zip(&prod[..d]) {
                    *a = a.wrapping_add(*v);
                }
            }
            for (o, a) in orow.iter_mut().zip(&acc) {
                *o = md.red(*a);
            }
        }
        Ok(Self::encode(&out))
    }

    fn batch_inv(&self, tw: &Tower<SmallP>, v: &[u8], w: &[u8], n: usize) -> Result<Vec<u8>, TxScriptError> {
        if w.len().saturating_mul(n) != v.len() {
            return fail("batch inverse witness width differs from the element width");
        }
        let (t, x) = self.decode_flat(tw, v, n)?;
        let (_, wv) = self.decode_flat(tw, w, 1)?;
        let d = Self::deg(t);
        let mut prefix = vec![0u64; d * n];
        prefix[..d].copy_from_slice(&x[..d]);
        let mut prev = [0u64; MAX_DEGREE];
        prev[..d].copy_from_slice(&x[..d]);
        for (p, xi) in prefix[d..].chunks_exact_mut(d).zip(x[d..].chunks_exact(d)) {
            self.mul(t, &prev[..d], t, xi, p);
            prev[..d].copy_from_slice(p);
        }
        let mut tmp = [0u64; MAX_DEGREE];
        self.mul(t, &prefix[(n - 1) * d..], t, &wv, &mut tmp);
        if tmp[0] != 1 || tmp[1..d].iter().any(|c| *c != 0) {
            return fail("batch inverse witness does not invert the product");
        }
        let mut inv = [0u64; MAX_DEGREE];
        inv[..d].copy_from_slice(&wv);
        let mut out = vec![0u64; d * n];
        for i in (1..n).rev() {
            self.mul(t, &inv[..d], t, &prefix[(i - 1) * d..i * d], &mut out[i * d..(i + 1) * d]);
            self.mul(t, &inv[..d], t, &x[i * d..(i + 1) * d], &mut tmp);
            inv[..d].copy_from_slice(&tmp[..d]);
        }
        out[..d].copy_from_slice(&inv[..d]);
        Ok(Self::encode(&out))
    }

    #[allow(clippy::too_many_arguments)]
    fn bit_product(
        &self,
        tw: &Tower<SmallP>,
        init: &[u8],
        bases: &[u8],
        q: u64,
        lo: u32,
        n: usize,
        m: usize,
    ) -> Result<Vec<u8>, TxScriptError> {
        if n == 0 || m == 0 || lo as usize + n > 63 || q >> (lo as usize + n) != 0 {
            return fail("bit product needs 1 <= n, lo + n <= 63 and q < 2^(lo + n)");
        }
        let (ti, iv) = self.decode_flat(tw, init, m)?;
        let (tb, bv) = self.decode_flat(tw, bases, n.checked_mul(m).ok_or(TxScriptError::InvalidState("bit product size".into()))?)?;
        let (di, db) = (Self::deg(ti), Self::deg(tb));
        let t = ti.max(tb);
        let d = Self::deg(t);
        let mut out = vec![0u64; d * m];
        let mut acc = [0u64; MAX_DEGREE];
        let mut tmp = [0u64; MAX_DEGREE];
        let sel: Vec<usize> = (0..n).filter(|i| (q >> (lo as usize + i)) & 1 == 1).collect();
        for r in 0..m {
            acc[..d].iter_mut().for_each(|v| *v = 0);
            acc[..di].copy_from_slice(&iv[r * di..(r + 1) * di]);
            for &i in &sel {
                self.mul(t, &acc[..d], tb, &bv[(r * n + i) * db..(r * n + i + 1) * db], &mut tmp);
                acc[..d].copy_from_slice(&tmp[..d]);
            }
            out[r * d..(r + 1) * d].copy_from_slice(&acc[..d]);
        }
        Ok(Self::encode(&out))
    }

    fn fold(
        &self,
        tw: &Tower<SmallP>,
        values: &[u8],
        twiddles: &[u8],
        alpha: &[u8],
        expected: &[u8],
        pos: usize,
    ) -> Result<Vec<u8>, TxScriptError> {
        let w = expected.len();
        let n = if w == 0 { 0 } else { values.len() / w };
        if w == 0 || !values.len().is_multiple_of(w) || n < 2 || !n.is_power_of_two() {
            return fail("fold needs 2^s values of the width of the expected value");
        }
        if pos >= n {
            return fail("fold position outside the coset");
        }
        let (te, vv) = self.decode_flat(tw, values, n)?;
        let de = Self::deg(te);
        let mut ev = Vec::with_capacity(de);
        self.decode(expected, &mut ev)?;
        if values[pos * w..(pos + 1) * w] != *expected {
            return fail("fold: the opened value differs from the expected value");
        }
        let (tt, tv) = self.decode_flat(tw, twiddles, n - 1)?;
        let (ta, mut a) = self.decode_flat(tw, alpha, 1)?;
        let t = te.max(tt).max(ta);
        let (d, dt, da) = (Self::deg(t), Self::deg(tt), Self::deg(ta));
        let md = self.md;
        let mut cur = vec![0u64; d * n];
        for i in 0..n {
            cur[i * d..i * d + de].copy_from_slice(&vv[i * de..(i + 1) * de]);
        }
        let mut diff = [0u64; MAX_DEGREE];
        let mut p1 = [0u64; MAX_DEGREE];
        let mut p2 = [0u64; MAX_DEGREE];
        let mut asq = [0u64; MAX_DEGREE];
        let (mut len, mut off) = (n, 0usize);
        while len > 1 {
            for j in 0..len / 2 {
                for k in 0..d {
                    diff[k] = md.sub(cur[2 * j * d + k], cur[(2 * j + 1) * d + k]);
                }
                self.mul(t, &diff[..d], tt, &tv[(off + j) * dt..(off + j + 1) * dt], &mut p1);
                self.mul(t, &p1[..d], ta, &a, &mut p2);
                for k in 0..d {
                    let s = md.add(md.add(cur[2 * j * d + k], cur[(2 * j + 1) * d + k]), p2[k]);
                    cur[j * d + k] = s;
                }
            }
            off += len / 2;
            len /= 2;
            if len > 1 {
                self.mul(ta, &a, ta, &a, &mut asq);
                a.copy_from_slice(&asq[..da]);
            }
        }
        Ok(Self::encode(&cur[..d]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore]
    fn kernel_timing_probe() {
        use std::hint::black_box;
        use std::time::Instant;
        let p = (1u64 << 31) - 1;
        let md = Modulus { p, m: ((1u128 << 64) / p as u128) as u64, r64: ((1u128 << 64) % p as u128) as u64 };
        let s: Shape<3, 2> = Shape { md, c1: 5, n2: [p - 1, 0, 0], n2_base: true };
        let mut x = [123456789u64, 987654321, 55555, 7777777, 1, 2];
        let y = [3u64, 1 << 30, 99999999, 12345, 2147483000, 42];
        let n = 1_000_000;
        let t = Instant::now();
        for _ in 0..n {
            let mut o = [0u64; 6];
            s.l2_mul(black_box(&x), black_box(&y), &mut o);
            x = o;
        }
        println!("KPROBE l2_mul {:.1} ns {:?}", t.elapsed().as_nanos() as f64 / n as f64, x[0]);
        let t = Instant::now();
        for _ in 0..n {
            let mut o = [0u64; 6];
            s.mul(2, black_box(&x), 2, black_box(&y), &mut o);
            x = o;
        }
        println!("KPROBE mul {:.1} ns {:?}", t.elapsed().as_nanos() as f64 / n as f64, x[0]);
        let t = Instant::now();
        let mut a = [1u64, 2, 3];
        for _ in 0..n {
            let mut o = [0u64; 3];
            s.l1_mul(black_box(&a), black_box(&y[..3]), &mut o);
            a = o;
        }
        println!("KPROBE l1_mul {:.1} ns {:?}", t.elapsed().as_nanos() as f64 / n as f64, a[0]);
        let t = Instant::now();
        let mut v = 5u64;
        for i in 0..n as u64 {
            v = md.mul(black_box(v), i | 1);
        }
        println!("KPROBE base mul {:.2} ns {v}", t.elapsed().as_nanos() as f64 / n as f64);
    }
}
