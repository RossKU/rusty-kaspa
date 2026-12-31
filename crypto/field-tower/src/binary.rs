//! Packed binary fields over GF(2): elements are u64 limbs with bit i holding
//! the coefficient of x^i, multiplied carryless and reduced by XOR folding.
//! The loops use indices because the extraction to Lean supports them.
#![allow(clippy::needless_range_loop, clippy::manual_memcpy, clippy::manual_range_contains, clippy::manual_is_multiple_of)]

// Reference tags:
// [SP800-38D]: NIST SP 800-38D, whose GHASH field is F2[x]/(x^128 + x^7 + x^2 + x + 1).
// [FIPS197 (4.2)]: the AES field F2[x]/(x^8 + x^4 + x^3 + x + 1).
// Code references are formatted as `owner/repo@commit path:lines`.

use crate::{Base, TowerError, coefficients::word};
use alloc::vec::Vec;

/// The largest field needs four limbs, so eight cover every product.
pub(super) const PRODUCT_LIMBS: usize = 8;

/// 64x64 carryless product into the low and the high 64 bits.
pub trait CarrylessMul {
    fn clmul(&self, a: u64, b: u64) -> (u64, u64);
}

/// Ported from succinctlabs/flock@d5050a6baa crates/flock-field/src/gf2_128/portable.rs.
pub struct Portable;

impl CarrylessMul for Portable {
    fn clmul(&self, a: u64, b: u64) -> (u64, u64) {
        let mut lo = 0u64;
        let mut hi = 0u64;
        for i in 0..64usize {
            if (a >> i) & 1 != 0 {
                lo ^= b << i;
                if i != 0 {
                    hi ^= b >> (64 - i);
                }
            }
        }
        (lo, hi)
    }
}

/// A binary field F2[x]/(x^k + r(x)) with elements packed into N little-endian
/// 64-bit limbs. Bit i of the limbs is the coefficient of x^i.
pub struct Gf2<const N: usize, C> {
    clmul: C,
    k: usize,
    width: usize,
    // table[j - k] holds x^j mod (x^k + r) for j in [k, 2k).
    table: Vec<[u64; N]>,
}

// The bytes of an element span exactly ceil(k / 8) bytes, so only the final
// partial byte can hold a bit at or above x^k.
fn overflows(k: usize, bytes: &[u8]) -> bool {
    k % 8 != 0 && bytes[k / 8] >> (k % 8) != 0
}

fn limbs_from_bytes<const N: usize>(bytes: &[u8]) -> [u64; N] {
    let mut limbs = [0u64; N];
    for m in 0..N {
        limbs[m] = word(&bytes[8 * m..(8 * m + 8).min(bytes.len())]);
    }
    limbs
}

fn add_limbs<const N: usize>(sum: &mut [u64; N], other: &[u64; N]) {
    for m in 0..N {
        sum[m] ^= other[m];
    }
}

fn add_remainder<const N: usize>(product: &mut [u64; PRODUCT_LIMBS], row: &[u64; N]) {
    for m in 0..N {
        product[m] ^= row[m];
    }
}

/// x * current mod (x^k + r).
fn times_x<const N: usize>(k: usize, r: &[u64; N], current: &[u64; N]) -> [u64; N] {
    let mut next = [0u64; N];
    let mut carry = 0u64;
    for m in 0..N {
        next[m] = (current[m] << 1) | carry;
        carry = current[m] >> 63;
    }
    // The bit at x^k is the carry out of the limbs when k fills them exactly.
    if k % 64 != 0 {
        carry = (next[k / 64] >> (k % 64)) & 1;
        next[k / 64] ^= carry << (k % 64);
    }
    if carry == 1 {
        add_limbs(&mut next, r);
    }
    next
}

impl<const N: usize, C: CarrylessMul> Gf2<N, C> {
    /// Builds the field from the packed reduction polynomial r, given as
    /// `ceil(k / 8)` little-endian bytes. Bits at or above x^k are rejected.
    pub fn new(clmul: C, k: usize, r: &[u8]) -> Result<Self, TowerError> {
        if k < 2 || k > 255 || N != k.div_ceil(64) {
            return Err(TowerError::MalformedExtension);
        }
        let width = k.div_ceil(8);
        if r.len() != width {
            return Err(TowerError::MalformedExtension);
        }
        if overflows(k, r) {
            return Err(TowerError::NonCanonicalElement);
        }
        let r = limbs_from_bytes(r);
        let mut table = Vec::with_capacity(k);
        let mut current = r;
        table.push(current);
        for _ in 1..k {
            current = times_x(k, &r, &current);
            table.push(current);
        }
        Ok(Self { clmul, k, width, table })
    }

    /// Adds a * row * x^(64 * shift).
    fn add_row(&self, product: &mut [u64; PRODUCT_LIMBS], shift: usize, a: u64, row: &[u64; N]) {
        for m in 0..N {
            let (lo, hi) = self.clmul.clmul(a, row[m]);
            product[shift + m] ^= lo;
            product[shift + m + 1] ^= hi;
        }
    }

    /// Folds each whole limb above x^k through its precomputed remainder.
    fn fold_limbs(&self, product: &mut [u64; PRODUCT_LIMBS]) {
        for step in 0..N {
            let i = 2 * N - 1 - step;
            let high = product[i];
            if high != 0 {
                product[i] = 0;
                self.add_row(product, 0, high, &self.table[64 * i - self.k]);
            }
        }
    }

    /// Folds the bits above x^k that remain, at most 63, one at a time.
    fn fold_bits(&self, product: &mut [u64; PRODUCT_LIMBS]) {
        for step in 0..63 {
            let j = self.k + 62 - step;
            if (product[j / 64] >> (j % 64)) & 1 == 1 {
                product[j / 64] ^= 1 << (j % 64);
                add_remainder(product, &self.table[j - self.k]);
            }
        }
    }

    /// Adds a * b without reducing it.
    pub(super) fn add_product(&self, product: &mut [u64; PRODUCT_LIMBS], a: &[u64; N], b: &[u64; N]) {
        for i in 0..N {
            if a[i] != 0 {
                self.add_row(product, i, a[i], b);
            }
        }
    }

    pub(super) fn reduce(&self, sum: &[u64; PRODUCT_LIMBS]) -> [u64; N] {
        let mut product = *sum;
        self.fold_limbs(&mut product);
        self.fold_bits(&mut product);
        let mut result = [0u64; N];
        for m in 0..N {
            result[m] = product[m];
        }
        result
    }
}

impl<const N: usize, C: CarrylessMul> Base for Gf2<N, C> {
    type E = [u64; N];

    fn width(&self) -> usize {
        self.width
    }

    fn decode(&self, bytes: &[u8]) -> Option<[u64; N]> {
        if bytes.len() != self.width || overflows(self.k, bytes) { None } else { Some(limbs_from_bytes(bytes)) }
    }

    fn encode(&self, value: &[u64; N], bytes: &mut Vec<u8>) {
        for m in 0..N {
            let take = (self.width - 8 * m).min(8);
            bytes.extend_from_slice(&value[m].to_le_bytes()[..take]);
        }
    }

    fn zero(&self) -> [u64; N] {
        [0; N]
    }

    fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut sum = *a;
        add_limbs(&mut sum, b);
        sum
    }

    fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        self.add(a, b)
    }

    fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut product = [0u64; PRODUCT_LIMBS];
        self.add_product(&mut product, a, b);
        self.reduce(&product)
    }
}
