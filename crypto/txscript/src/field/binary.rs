//! Towers over packed binary fields, with the carryless product of the CPU if it has one.

// Reference tags:
// [SP800-38D]: NIST SP 800-38D, whose GHASH field is F2[x]/(x^128 + x^7 + x^2 + x + 1).
// [FIPS197 (4.2)]: the AES field F2[x]/(x^8 + x^4 + x^3 + x + 1).
// Code references are formatted as `owner/repo@commit path:lines`.

use std::borrow::Cow;

use crate::TxScriptError;
use kaspa_field_tower::{CarrylessMul, FieldOp, Gf2, MAX_DEGREE, Portable, ReduceCounts, Reduction, Tower, TowerError};

/// The kernel of the packed fields. The proofs of [`Gf2`] assume that it returns the product of [`Portable`].
pub(super) struct Clmul;

impl CarrylessMul for Clmul {
    #[inline(always)]
    fn clmul(&self, a: u64, b: u64) -> (u64, u64) {
        clmul64(a, b)
    }
}

/// 64x64 carryless product into 128 bits, using PCLMULQDQ when the CPU
/// provides it. Gated on the `clmul-simd` feature.
#[cfg(all(feature = "clmul-simd", target_arch = "x86_64"))]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    use std::arch::x86_64::{_mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi64x, _mm_unpackhi_epi64};
    use std::sync::OnceLock;
    static PCLMULQDQ: OnceLock<bool> = OnceLock::new();
    if !*PCLMULQDQ.get_or_init(|| std::arch::is_x86_feature_detected!("pclmulqdq")) {
        return Portable.clmul(a, b);
    }
    // Safety: PCLMULQDQ support was detected once above; the SSE2 lane moves
    // used to place the operands and extract the halves predate it.
    let product = unsafe {
        let lhs = _mm_set_epi64x(0, a as i64);
        let rhs = _mm_set_epi64x(0, b as i64);
        _mm_clmulepi64_si128(lhs, rhs, 0)
    };
    // Safety: SSE2 lane moves, implied by any PCLMULQDQ-capable CPU.
    let hi = unsafe { _mm_cvtsi128_si64(_mm_unpackhi_epi64(product, product)) } as u64;
    (unsafe { _mm_cvtsi128_si64(product) } as u64, hi)
}

/// 64x64 carryless product into 128 bits, using PMULL from the AES extension
/// when the CPU provides it. Gated on the `clmul-simd` feature.
#[cfg(all(feature = "clmul-simd", target_arch = "aarch64"))]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    use std::sync::OnceLock;
    static PMULL: OnceLock<bool> = OnceLock::new();
    if !*PMULL.get_or_init(|| std::arch::is_aarch64_feature_detected!("aes")) {
        return Portable.clmul(a, b);
    }
    // Safety: the AES extension, whose availability was detected once above,
    // provides the PMULL instruction the helper below targets.
    let product = unsafe { pmull(a, b) };
    (product as u64, (product >> 64) as u64)
}

// Safety: requires PMULL, part of the AES extension.
#[cfg(all(feature = "clmul-simd", target_arch = "aarch64"))]
#[target_feature(enable = "aes")]
unsafe fn pmull(a: u64, b: u64) -> u128 {
    std::arch::aarch64::vmull_p64(a, b)
}

// Without the feature, or on other architectures, the portable kernel stands.
#[cfg(not(all(feature = "clmul-simd", any(target_arch = "x86_64", target_arch = "aarch64"))))]
#[inline(always)]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    Portable.clmul(a, b)
}

/// A binary tower whose first level is the packed base field. Later levels
/// keep the generic descriptor format over packed coefficients.
pub(super) struct Binary {
    inner: BinaryInner,
    width: usize,
}

enum BinaryInner {
    G1(Box<Tower<Gf2<1, Clmul>, [u64; 1]>>),
    G2(Box<Tower<Gf2<2, Clmul>, [u64; 2]>>),
    G3(Box<Tower<Gf2<3, Clmul>, [u64; 3]>>),
    G4(Box<Tower<Gf2<4, Clmul>, [u64; 4]>>),
}

macro_rules! each {
    ($inner:expr, $tower:ident => $body:expr) => {
        match $inner {
            BinaryInner::G1($tower) => $body,
            BinaryInner::G2($tower) => $body,
            BinaryInner::G3($tower) => $body,
            BinaryInner::G4($tower) => $body,
        }
    };
}

/// The levels of the plan in the tower over the packed field.
fn inner_plan<'a>(plan: &Reduction<'a>) -> Reduction<'a> {
    Reduction { levels: plan.levels.map(|level| level.saturating_sub(1)), ..*plan }
}

// Splits a first level `[k][r packed as ceil(k / 8) bytes]` from a descriptor.
fn split_level(levels: &[u8]) -> Result<(usize, &[u8], &[u8]), TowerError> {
    let (&k, rest) = levels.split_first().ok_or(TowerError::MalformedExtension)?;
    if k < 2 {
        return Err(TowerError::MalformedExtension);
    }
    let width = (k as usize).div_ceil(8);
    if rest.len() < width {
        return Err(TowerError::MalformedExtension);
    }
    let (r, remaining) = rest.split_at(width);
    Ok((k as usize, r, remaining))
}

// Degree of the tower over the base field, mirroring the generic level walk.
fn tower_degree(width: usize, mut desc: &[u8]) -> Result<usize, TowerError> {
    let mut degree = 1usize;
    while let [k, rest @ ..] = desc {
        let next = degree.checked_mul(*k as usize).filter(|&d| d <= MAX_DEGREE).ok_or(TowerError::DegreeOverflow)?;
        let len = next.saturating_mul(width);
        if *k < 2 || rest.len() < len {
            return Err(TowerError::MalformedExtension);
        }
        degree = next;
        desc = &rest[len..];
    }
    Ok(degree)
}

impl Binary {
    pub(super) fn define(levels: &[u8]) -> Result<Self, TxScriptError> {
        let (k, r, remaining) = split_level(levels).map_err(super::field_error)?;
        // The degree over GF(2) keeps the same cap as the generic path.
        let degree = tower_degree(r.len(), remaining).map_err(super::field_error)?;
        k.checked_mul(degree).filter(|&d| d <= MAX_DEGREE).ok_or_else(|| super::field_error(TowerError::DegreeOverflow))?;
        let error = super::field_error;
        let inner = match k.div_ceil(64) {
            1 => BinaryInner::G1(Box::new(Tower::new(Gf2::new(Clmul, k, r).map_err(error)?, remaining).map_err(error)?)),
            2 => BinaryInner::G2(Box::new(Tower::new(Gf2::new(Clmul, k, r).map_err(error)?, remaining).map_err(error)?)),
            3 => BinaryInner::G3(Box::new(Tower::new(Gf2::new(Clmul, k, r).map_err(error)?, remaining).map_err(error)?)),
            4 => BinaryInner::G4(Box::new(Tower::new(Gf2::new(Clmul, k, r).map_err(error)?, remaining).map_err(error)?)),
            _ => return Err(error(TowerError::DegreeOverflow)),
        };
        Ok(Self { inner, width: r.len() })
    }

    pub(super) fn operation_counts(&self, op: FieldOp, width: usize) -> Result<(usize, u128), TowerError> {
        // Charging and execution must agree on what a one-byte operand denotes.
        let width = if self.scalar(width) { self.width } else { width };
        each!(&self.inner, t => t.operation_counts(op, width))
    }

    pub(super) fn apply(&mut self, op: FieldOp, a: &[u8], b: &[u8]) -> Result<Vec<u8>, TowerError> {
        let (a, b) = (self.lift(a)?, self.lift(b)?);
        each!(&mut self.inner, t => t.apply(op, &a, &b))
    }

    pub(super) fn width(&self) -> usize {
        self.width
    }

    /// Level 0 is GF(2), with one byte for each element. The packed field is level 1.
    pub(super) fn width_at_level(&self, level: u8) -> Option<usize> {
        let Some(inner) = level.checked_sub(1) else { return Some(1) };
        each!(&self.inner, t => t.width_at_level(inner))
    }

    pub(super) fn reduce_counts(&self, plan: &Reduction<'_>, zero_seeds: bool, masked: bool, defer: bool) -> Option<ReduceCounts> {
        each!(&self.inner, t => t.reduce_counts(&inner_plan(plan), zero_seeds, masked, defer))
    }

    pub(super) fn reduce(
        &mut self,
        plan: &Reduction<'_>,
        seeds: &[u8],
        a: &[u8],
        b: &[u8],
        mask: &[u8],
        defer: bool,
    ) -> Result<Vec<u8>, TowerError> {
        let [seed_level, a_level, b_level] = plan.levels;
        let (seeds, a, b) = (self.lift_all(seed_level, seeds)?, self.lift_all(a_level, a)?, self.lift_all(b_level, b)?);
        let mut result = each!(&mut self.inner, t => t.reduce(&inner_plan(plan), &seeds, &a, &b, mask, defer))?;
        if seed_level == 0 {
            // Constants are closed under the gates.
            result = result.into_iter().step_by(self.width).collect();
        }
        Ok(result)
    }

    /// Elements of GF(2) become constants of the packed field.
    fn lift_all<'a>(&self, level: u8, elements: &'a [u8]) -> Result<Cow<'a, [u8]>, TowerError> {
        if level != 0 || elements.is_empty() {
            return Ok(Cow::Borrowed(elements));
        }
        let mut lifted = vec![0; elements.len() * self.width];
        for (element, lifted) in elements.iter().zip(lifted.iter_mut().step_by(self.width)) {
            if *element > 1 {
                return Err(TowerError::NonCanonicalElement);
            }
            *lifted = *element;
        }
        Ok(Cow::Owned(lifted))
    }

    // A one-byte operand of a wider field denotes the constant polynomial.
    fn scalar(&self, len: usize) -> bool {
        len == 1 && self.width > 1
    }

    fn lift<'a>(&self, operand: &'a [u8]) -> Result<Cow<'a, [u8]>, TowerError> {
        if !self.scalar(operand.len()) {
            return Ok(Cow::Borrowed(operand));
        }
        if operand[0] > 1 {
            return Err(TowerError::NonCanonicalElement);
        }
        let mut padded = vec![0u8; self.width];
        padded[0] = operand[0];
        Ok(Cow::Owned(padded))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_field_tower::Base;

    // The GHASH field descriptor: degree 128 with reduction x^7 + x^2 + x + 1.
    const GHASH: [u8; 17] = [128, 0x87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    use rand::{Rng, SeedableRng, rngs::StdRng};

    /// Schoolbook bit multiplication and long division by f = x^k + r.
    fn reference_mul(a: &[u64], b: &[u64], modulus: &[u64], k: usize) -> Vec<u64> {
        let bit = |limbs: &[u64], i: usize| (limbs[i / 64] >> (i % 64)) & 1 == 1;
        let mut product = vec![false; 2 * k];
        for i in 0..k {
            if !bit(a, i) {
                continue;
            }
            for j in 0..k {
                if bit(b, j) {
                    product[i + j] ^= true;
                }
            }
        }
        let mut f = vec![false; k + 1];
        for (i, term) in f.iter_mut().enumerate().take(k) {
            *term = bit(modulus, i);
        }
        f[k] = true;
        for j in (k..=2 * k - 2).rev() {
            if product[j] {
                for (i, term) in f.iter().enumerate() {
                    if *term {
                        product[j - k + i] ^= true;
                    }
                }
            }
        }
        let mut out = vec![0u64; k.div_ceil(64)];
        for i in 0..k {
            if product[i] {
                out[i / 64] |= 1 << (i % 64);
            }
        }
        out
    }

    fn clear_bits_above(limbs: &mut [u64], k: usize) {
        for (m, limb) in limbs.iter_mut().enumerate() {
            let low = k.saturating_sub(64 * m);
            *limb &= if low == 0 {
                0
            } else if low >= 64 {
                u64::MAX
            } else {
                (1 << low) - 1
            };
        }
    }

    fn pack(limbs: &[u64], k: usize) -> Vec<u8> {
        let mut bytes: Vec<u8> = limbs.iter().flat_map(|l| l.to_le_bytes()).collect();
        bytes.truncate(k.div_ceil(8));
        bytes
    }

    fn check_mul<const N: usize>(k: usize, r: &[u8], r_limbs: &[u64], a: &[u64], b: &[u64]) {
        let base = Gf2::<N, _>::new(Clmul, k, r).unwrap();
        let (a, b): ([u64; N], [u64; N]) = (a.try_into().unwrap(), b.try_into().unwrap());
        assert_eq!(base.mul(&a, &b).to_vec(), reference_mul(&a, &b, r_limbs, k), "k {k}");
        assert_eq!(base.mul(&b, &a).to_vec(), reference_mul(&a, &b, r_limbs, k), "k {k}");
    }

    #[test]
    fn clmul_matches_known_products() {
        // Carryless squaring spreads bits: (1 + x)^2 = 1 + x^2.
        assert_eq!(clmul64(0b11, 0b11), (0b101, 0));
        // The all-ones polynomial squared keeps every even power.
        assert_eq!(clmul64(u64::MAX, u64::MAX), (0x5555_5555_5555_5555, 0x5555_5555_5555_5555));
        assert_eq!(clmul64(0, u64::MAX), (0, 0));
        assert_eq!(clmul64(1, 1), (1, 0));
    }

    #[test]
    fn mul_matches_bit_reference() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut random = |k: usize| -> Vec<u64> {
            let mut v: Vec<u64> = (0..k.div_ceil(64)).map(|_| rng.r#gen::<u64>()).collect();
            clear_bits_above(&mut v, k);
            v
        };
        for k in [2, 7, 8, 9, 63, 64, 65, 100, 127, 128, 129, 192, 255] {
            for _ in 0..24 {
                let (r, a, b) = (random(k), random(k), random(k));
                let r_bytes = pack(&r, k);
                match k.div_ceil(64) {
                    1 => check_mul::<1>(k, &r_bytes, &r, &a, &b),
                    2 => check_mul::<2>(k, &r_bytes, &r, &a, &b),
                    3 => check_mul::<3>(k, &r_bytes, &r, &a, &b),
                    4 => check_mul::<4>(k, &r_bytes, &r, &a, &b),
                    _ => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn ghash_and_aes_kats() {
        // GHASH field F2[x]/(x^128 + x^7 + x^2 + x + 1), reduction bytes 0x87.
        let ghash = [128u8, 0x87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let base = Gf2::<2, _>::new(Clmul, 128, &ghash[1..]).unwrap();
        let (x, x2, x63, x64, x127) = ([2u64, 0], [4u64, 0], [1u64 << 63, 0], [0u64, 1], [0u64, 1u64 << 63]);
        let reduce = [0x87u64, 0];
        assert_eq!(base.mul(&x, &x127), reduce);
        assert_eq!(base.mul(&x64, &x64), reduce);
        assert_eq!(base.mul(&x, &x63), x64);
        assert_eq!(base.mul(&x, &x), x2);
        assert_eq!(base.add(&x127, &x127), [0u64, 0]);
        assert_eq!(base.sub(&x127, &x127), [0u64, 0]);
        // [FIPS197 (4.2)] 0x57 * 0x83 = 0xc1 in the AES field.
        let aes = Gf2::<1, _>::new(Clmul, 8, &[0x1b]).unwrap();
        assert_eq!(aes.mul(&[0x57], &[0x83]), [0xc1]);
    }

    fn check_codec<const N: usize>(k: usize, r_bytes: &[u8], value: &[u64]) {
        let base = Gf2::<N, _>::new(Clmul, k, r_bytes).unwrap();
        let element: [u64; N] = value.try_into().unwrap();
        let mut bytes = vec![];
        base.encode(&element, &mut bytes);
        assert_eq!(bytes.len(), k.div_ceil(8), "k {k}");
        assert_eq!(base.decode(&bytes), Some(element), "k {k}");
        if !k.is_multiple_of(8) {
            bytes[k / 8] |= 1 << (k % 8);
            assert_eq!(base.decode(&bytes), None, "k {k}");
        }
    }

    #[test]
    fn codec_round_trip_and_canonicality() {
        let mut rng = StdRng::seed_from_u64(7);
        for k in [8usize, 9, 64, 100, 128, 255] {
            let n = k.div_ceil(64);
            let mut r: Vec<u64> = (0..n).map(|_| rng.r#gen::<u64>()).collect();
            clear_bits_above(&mut r, k);
            let r_bytes = pack(&r, k);
            let mut value: Vec<u64> = (0..n).map(|_| rng.r#gen::<u64>()).collect();
            clear_bits_above(&mut value, k);
            match n {
                1 => check_codec::<1>(k, &r_bytes, &value),
                2 => check_codec::<2>(k, &r_bytes, &value),
                3 => check_codec::<3>(k, &r_bytes, &value),
                4 => check_codec::<4>(k, &r_bytes, &value),
                _ => unreachable!(),
            }
        }
    }

    fn ghash() -> Binary {
        Binary::define(&GHASH).unwrap()
    }

    #[test]
    fn define_rejects_malformed_levels() {
        let message = |levels: &[u8]| match Binary::define(levels) {
            Err(TxScriptError::InvalidState(message)) => message,
            _ => panic!("define accepted {levels:?}"),
        };
        assert_eq!(message(&[0]), "malformed field extension level");
        assert_eq!(message(&[1, 1]), "malformed field extension level");
        // The reduction of degree 128 needs 16 bytes.
        assert_eq!(message(&[128, 0x87]), "malformed field extension level");
        // Bit 9 is outside a degree-9 field.
        assert_eq!(message(&[9, 0x00, 0x02]), "field element is not canonical");
        // A degree-3 level on top of degree 128 exceeds the total cap of 256.
        let mut overflow = GHASH.to_vec();
        overflow.push(3);
        overflow.extend([0u8; 48]);
        assert_eq!(message(&overflow), "field extension degree exceeds 256");
        // A quadratic level on top of degree 128 exactly reaches the cap.
        let mut quadratic = GHASH.to_vec();
        quadratic.push(2);
        quadratic.extend([0u8; 32]);
        assert!(Binary::define(&quadratic).is_ok());
    }

    #[test]
    fn scalar_lift_matches_padded_operands() {
        let mut field = ghash();
        let x = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut padded_one = [0u8; 16];
        padded_one[0] = 1;
        for op in [FieldOp::Mul, FieldOp::Sub] {
            assert_eq!(field.apply(op, &[1], &x).unwrap(), field.apply(op, &padded_one, &x).unwrap());
            assert_eq!(field.apply(op, &x, &[1]).unwrap(), field.apply(op, &x, &padded_one).unwrap());
        }
        assert_eq!(field.apply(FieldOp::Add, &[2], &x), Err(TowerError::NonCanonicalElement));
        // Two scalar operands yield the element-width result.
        assert_eq!(field.apply(FieldOp::Add, &[1], &[1]).unwrap(), vec![0u8; 16]);
        assert_eq!(field.apply(FieldOp::Mul, &[1], &[1]).unwrap(), {
            let mut one = vec![0u8; 16];
            one[0] = 1;
            one
        });
    }

    #[test]
    fn counts_normalize_scalar_width() {
        let field = ghash();
        assert_eq!(field.operation_counts(FieldOp::Add, 1).unwrap(), field.operation_counts(FieldOp::Add, 16).unwrap());
    }

    #[test]
    fn hardware_clmul_matches_portable() {
        // With `clmul-simd` on, clmul64 dispatches to PCLMULQDQ/PMULL when the
        // CPU provides the instruction; both kernels must agree either way.
        for (a, b) in [(0, u64::MAX), (u64::MAX, u64::MAX), (0b11, 0b11), (0x57, 0x83)] {
            assert_eq!(clmul64(a, b), Portable.clmul(a, b));
        }
        let mut rng = StdRng::seed_from_u64(9);
        for _ in 0..1000 {
            let (a, b) = (rng.r#gen::<u64>(), rng.r#gen::<u64>());
            assert_eq!(clmul64(a, b), Portable.clmul(a, b));
        }
    }

    fn unpack(bytes: &[u8], k: usize) -> Vec<u8> {
        let element = |bytes: &[u8]| (0..k).map(|i| bytes[i / 8] >> (i % 8) & 1).collect::<Vec<_>>();
        bytes.chunks_exact(k.div_ceil(8)).flat_map(element).collect()
    }

    /// Reductions over packed elements against the same plans over one byte for each bit.
    #[test]
    fn reductions_match_the_byte_encoding() {
        use kaspa_field_tower::{Gate, InputMode, ResidueTower};
        let mut rng = StdRng::seed_from_u64(22);
        let gates = |gates: &[(FieldOp, u8, u8)]| gates.iter().map(|&(op, lhs, rhs)| Gate { op, lhs, rhs }).collect::<Vec<_>>();
        let plans = [
            ([InputMode::Matrix, InputMode::Vector], gates(&[(FieldOp::Mul, 1, 2), (FieldOp::Add, 0, 3)])),
            ([InputMode::Scalar, InputMode::Matrix], gates(&[(FieldOp::Mul, 0, 1), (FieldOp::Add, 3, 2)])),
            ([InputMode::Matrix, InputMode::Vector], gates(&[(FieldOp::Mul, 0, 1), (FieldOp::Mul, 3, 0), (FieldOp::Sub, 4, 2)])),
        ];
        for (k, relation) in [(3usize, 0b011u8), (8, 0x1b), (64, 0x1b), (100, 0x87), (128, 0x87)] {
            let width = k.div_ceil(8);
            let mut first = vec![0; width];
            first[0] = relation;
            let mut packed = Binary::define(&[&[k as u8][..], &first].concat()).unwrap();
            let mut bytes = ResidueTower::define(&[2], &[&[k as u8][..], &unpack(&first, k)].concat()).unwrap();
            for (rows, cols) in [(1u16, 1u16), (3, 5), (1, 20)] {
                for (modes, gates) in &plans {
                    for levels in [[0, 0, 0], [1, 1, 0], [1, 0, 1], [1, 1, 1]] {
                        let mut elements = |mode, level: u8| {
                            let count = match mode {
                                InputMode::Matrix => usize::from(rows * cols),
                                InputMode::Vector => usize::from(cols),
                                _ => 1,
                            };
                            let one = |_| {
                                let mut element: Vec<u8> = (0..width).map(|_| rng.r#gen()).collect();
                                if level == 0 {
                                    return vec![element[0] & 1];
                                }
                                element[width - 1] &= 0xff >> (8 * width - k);
                                element
                            };
                            (0..count).flat_map(one).collect::<Vec<u8>>()
                        };
                        let seeds: Vec<u8> = (0..rows).flat_map(|_| elements(InputMode::Scalar, levels[0])).collect();
                        let (a, b) = (elements(modes[0], levels[1]), elements(modes[1], levels[2]));
                        let plan = Reduction { rows, cols, levels, modes: *modes, reverse: false, gates };
                        let wide = |level: u8, input: &[u8]| if level == 0 { input.to_vec() } else { unpack(input, k) };
                        let expected =
                            bytes.reduce(&plan, &wide(levels[0], &seeds), &wide(levels[1], &a), &wide(levels[2], &b), &[], false);
                        for defer in [false, true] {
                            let result = packed.reduce(&plan, &seeds, &a, &b, &[], defer).unwrap();
                            assert_eq!(wide(levels[0], &result), *expected.as_ref().unwrap(), "{k} {rows} {cols} {levels:?}");
                        }
                    }
                }
            }
        }
    }
}
