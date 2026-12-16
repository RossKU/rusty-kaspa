//! Script-level tests of the vector field opcodes and OpMerkleMulti.
#![allow(clippy::arithmetic_side_effects)]

use blake2::{Blake2s256, Digest};
use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::ScriptUnits;
use kaspa_consensus_core::tx::PopulatedTransaction;
use kaspa_txscript::{EngineFlags, TxScriptEngine, caches::Cache, opcodes::codes::*};
use kaspa_txscript_errors::TxScriptError;
use rand::{Rng, SeedableRng, rngs::StdRng};

const P: u32 = (1 << 31) - 1;

fn data(s: &mut Vec<u8>, d: &[u8]) {
    match d.len() {
        0 => s.push(OpFalse),
        n @ 1..=75 => s.push(n as u8),
        n @ 76..=255 => s.extend([OpPushData1, n as u8]),
        n @ 256..=65535 => {
            s.push(OpPushData2);
            s.extend((n as u16).to_le_bytes())
        }
        n => {
            s.push(OpPushData4);
            s.extend((n as u32).to_le_bytes())
        }
    }
    s.extend_from_slice(d);
}

fn num(s: &mut Vec<u8>, n: i64) {
    match n {
        0 => s.push(OpFalse),
        1..=16 => s.push(0x50 + n as u8),
        _ => {
            let mut b: Vec<u8> = n.to_le_bytes().into_iter().rev().skip_while(|&x| x == 0).collect();
            b.reverse();
            if b.last().unwrap() & 0x80 != 0 {
                b.push(0);
            }
            data(s, &b);
        }
    }
}

fn e4(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}

fn define_m31(s: &mut Vec<u8>) {
    data(s, &e4(P));
    data(s, &[&[2u8][..], &e4(P - 1), &e4(0), &[2], &e4(2), &e4(1), &e4(0), &e4(0)].concat());
    s.push(OpFieldDefine);
}

fn run_limit(script: &[u8], limit: u64) -> (Result<(), TxScriptError>, u64) {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm: TxScriptEngine<PopulatedTransaction, _> =
        TxScriptEngine::from_script_with_script_units_limit(script, &reused, &cache, ScriptUnits(limit), EngineFlags::default());
    let r = vm.execute();
    (r, vm.used_script_units().0)
}

fn run(script: &[u8]) -> Result<(), TxScriptError> {
    run_limit(script, u64::MAX).0
}

// ---------------- native QM31 reference ----------------
type Q = [u32; 4];
fn madd(a: u32, b: u32) -> u32 {
    ((a as u64 + b as u64) % P as u64) as u32
}
fn msub(a: u32, b: u32) -> u32 {
    madd(a, P - b % P)
}
fn mmul(a: u32, b: u32) -> u32 {
    (a as u64 * b as u64 % P as u64) as u32
}
fn cmul([a, b]: [u32; 2], [c, d]: [u32; 2]) -> [u32; 2] {
    [msub(mmul(a, c), mmul(b, d)), madd(mmul(a, d), mmul(b, c))]
}
fn qadd(a: Q, b: Q) -> Q {
    std::array::from_fn(|i| madd(a[i], b[i]))
}
fn qmul([a0, a1, a2, a3]: Q, [b0, b1, b2, b3]: Q) -> Q {
    let ac = cmul([a0, a1], [b0, b1]);
    let [e, f] = cmul([a2, a3], [b2, b3]);
    let ad = cmul([a0, a1], [b2, b3]);
    let bc = cmul([a2, a3], [b0, b1]);
    [madd(ac[0], msub(madd(e, e), f)), madd(ac[1], madd(madd(f, f), e)), madd(ad[0], bc[0]), madd(ad[1], bc[1])]
}
fn eq(q: Q) -> Vec<u8> {
    q.iter().flat_map(|l| l.to_le_bytes()).collect()
}
fn rq(rng: &mut StdRng) -> Q {
    std::array::from_fn(|_| rng.gen_range(0..P))
}

#[test]
fn dot_in_script_matches_native_and_charges_before_work() {
    let mut rng = StdRng::seed_from_u64(5);
    let n = 37;
    let w: Vec<Q> = (0..n).map(|_| rq(&mut rng)).collect();
    let s: Vec<u32> = (0..n).map(|_| rng.gen_range(0..P)).collect();
    let want = w.iter().zip(&s).fold([0; 4], |acc, (w, s)| qadd(acc, qmul(*w, [*s, 0, 0, 0])));
    let mut sc = vec![];
    define_m31(&mut sc);
    data(&mut sc, &w.iter().flat_map(|q| eq(*q)).collect::<Vec<_>>());
    data(&mut sc, &s.iter().flat_map(|x| e4(*x)).collect::<Vec<_>>());
    num(&mut sc, n as i64);
    num(&mut sc, 1);
    sc.push(OpFieldDot);
    data(&mut sc, &eq(want));
    sc.push(OpEqual);
    let (r, used) = run_limit(&sc, u64::MAX);
    assert_eq!(r, Ok(()));
    // OpFieldDefine (20 units/byte over 4 + 26 bytes) + dot charge + 16 pushed result bytes + 1 for OpEqual.
    let (define, dot) = (20 * 30, kaspa_txscript_vec_units_dot(n));
    assert_eq!(used, define + dot + 16 + 1);
    // One unit short of the dot charge: the opcode fails at its up-front charge.
    let (r, used_at_fail) = run_limit(&sc, define + dot - 1);
    assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{r:?}");
    assert_eq!(used_at_fail, define, "nothing beyond the field definition was charged");
}

/// QM31 x M31 dot of length n under the published constants.
fn kaspa_txscript_vec_units_dot(n: usize) -> u64 {
    use kaspa_txscript::field_prices::{VEC_FIXED, VEC_PER_BASE_MUL, VEC_PER_ELEMENT};
    VEC_FIXED + n as u64 * (VEC_PER_ELEMENT + VEC_PER_BASE_MUL * 4)
}

#[test]
fn vector_opcodes_reject_bad_operands() {
    let q = |s: u32| eq([s, s + 1, s + 2, s + 3]);
    let script = |body: &dyn Fn(&mut Vec<u8>)| {
        let mut s = vec![];
        define_m31(&mut s);
        body(&mut s);
        s.push(OpDrop);
        s.push(OpTrue);
        s
    };
    // Count of zero, negative, or not matching the operand lengths.
    for (n, m) in [(0i64, 1i64), (-1, 1), (3, 1), (2, 0)] {
        let s = script(&|s| {
            data(s, &[q(1), q(2)].concat());
            data(s, &[e4(3), e4(4)].concat());
            num(s, n);
            num(s, m);
            s.push(OpFieldDot);
        });
        assert!(run(&s).is_err(), "dot n={n} m={m}");
    }
    // Without OpFieldDefine every vector opcode fails.
    let mut s = vec![];
    data(&mut s, &q(1));
    num(&mut s, 3);
    s.push(OpFieldPowers);
    assert!(run(&s).is_err());
    // Batch inverse of a zero element.
    let s = script(&|s| {
        data(s, &[q(1), eq([0; 4])].concat());
        num(s, 2);
        s.push(OpFieldBatchInv);
    });
    assert!(run(&s).is_err());
    // Powers beyond the element size limit are refused before work.
    let s = script(&|s| {
        data(s, &q(1));
        num(s, 70_000);
        s.push(OpFieldPowers);
    });
    assert!(run(&s).is_err());
    // Fold: wrong opened value, negative position.
    for (expected, pos) in [(q(2), 0i64), (q(1), -1)] {
        let s = script(&|s| {
            data(s, &[q(1), q(2)].concat());
            data(s, &e4(9));
            data(s, &q(7));
            data(s, &expected);
            num(s, pos);
            s.push(OpFieldFold);
        });
        assert!(run(&s).is_err(), "fold pos {pos}");
    }
    let s = script(&|s| {
        data(s, &[q(1), q(2)].concat());
        data(s, &e4(9));
        data(s, &q(7));
        data(s, &q(2));
        num(s, 1);
        s.push(OpFieldFold);
    });
    assert_eq!(run(&s), Ok(()));
}

// ---------------- Merkle multi-proofs ----------------

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut st = Blake2s256::new();
    parts.iter().for_each(|p| st.update(p));
    st.finalize().to_vec()
}

/// Full tree, levels[0] = leaf hashes.
fn tree(leaves: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let mut levels = vec![leaves.iter().map(|l| h(&[l])).collect::<Vec<_>>()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        levels.push(prev.chunks(2).map(|c| h(&[&c[0], &c[1]])).collect());
    }
    levels
}

/// Canonical sibling list for openings of 2^log_m leaves at the given starts (independent walk).
fn siblings(levels: &[Vec<Vec<u8>>], starts: &[u64], log_m: u32) -> Vec<u8> {
    let m = 1u64 << log_m;
    let mut set: std::collections::BTreeSet<u64> = starts.iter().flat_map(|p| (0..m).map(move |j| p * m + j)).collect();
    let mut out = vec![];
    for level in levels.iter().take(levels.len() - 1) {
        for &i in &set {
            if !set.contains(&(i ^ 1)) {
                out.extend_from_slice(&level[(i ^ 1) as usize]);
            }
        }
        set = set.iter().map(|i| i >> 1).collect();
    }
    out
}

fn merkle_script(leaves: &[u8], positions: &[u32], sib: &[u8], root: &[u8], depth: i64, shift: i64, log_m: i64) -> Vec<u8> {
    let mut s = vec![];
    data(&mut s, leaves);
    data(&mut s, &positions.iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<_>>());
    data(&mut s, sib);
    data(&mut s, root);
    num(&mut s, depth);
    num(&mut s, shift);
    num(&mut s, log_m);
    num(&mut s, 1);
    s.push(OpMerkleMulti);
    s.push(OpTrue);
    s
}

#[test]
fn merkle_multi_verifies_openings_and_rejects_tampering() {
    let mut rng = StdRng::seed_from_u64(77);
    for (depth, log_m, leaf_len, k, shift) in [(6u32, 0u32, 16usize, 1usize, 0u32), (6, 1, 16, 3, 2), (10, 2, 64, 9, 0), (12, 0, 1276, 5, 3)] {
        let all: Vec<Vec<u8>> = (0..1usize << depth).map(|_| (0..leaf_len).map(|_| rng.r#gen()).collect()).collect();
        let levels = tree(&all);
        let root = levels.last().unwrap()[0].clone();
        let mut positions: Vec<u32> = (0..k).map(|_| rng.gen_range(0..1u32 << (depth - log_m + shift))).collect();
        if k > 2 {
            positions[2] = positions[0]; // a repeated query
        }
        let starts: Vec<u64> = positions.iter().map(|p| (p >> shift) as u64).collect();
        let m = 1usize << log_m;
        let leaves: Vec<u8> = starts.iter().flat_map(|&p| (0..m).map(|j| all[p as usize * m + j].clone()).collect::<Vec<_>>()).flatten().collect();
        let sib = siblings(&levels, &starts, log_m);
        let ok = merkle_script(&leaves, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64);
        assert_eq!(run(&ok), Ok(()), "depth {depth} log_m {log_m} k {k}");

        let mut bad_leaf = leaves.clone();
        let victim = if k > 1 { 1 } else { 0 }; // opening 1 is never a repeat
        bad_leaf[victim * m * leaf_len + leaf_len / 2] ^= 1;
        assert_eq!(run(&merkle_script(&bad_leaf, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64)), Err(TxScriptError::VerifyError));
        if !sib.is_empty() {
            let mut bad_sib = sib.clone();
            bad_sib[5] ^= 1;
            assert_eq!(run(&merkle_script(&leaves, &positions, &bad_sib, &root, depth as i64, shift as i64, log_m as i64)), Err(TxScriptError::VerifyError));
            assert!(run(&merkle_script(&leaves, &positions, &sib[32..], &root, depth as i64, shift as i64, log_m as i64)).is_err(), "short");
        }
        let extra = [sib.clone(), vec![0; 32]].concat();
        assert!(run(&merkle_script(&leaves, &positions, &extra, &root, depth as i64, shift as i64, log_m as i64)).is_err(), "long");
        let mut bad_pos = positions.clone();
        bad_pos[0] ^= 1 << shift;
        if (bad_pos[0] >> shift) as u64 != starts[0] && !starts.contains(&((bad_pos[0] >> shift) as u64)) {
            assert!(run(&merkle_script(&leaves, &bad_pos, &sib, &root, depth as i64, shift as i64, log_m as i64)).is_err(), "moved");
        }
        if k > 2 {
            // The repeated query must carry identical leaves.
            let mut diff = leaves.clone();
            diff[2 * m * leaf_len] ^= 1;
            assert!(run(&merkle_script(&diff, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64)).is_err(), "dup differs");
        }
    }
    // Malformed parameters.
    let leaves = vec![0u8; 32];
    let root = vec![0u8; 32];
    assert!(run(&merkle_script(&leaves, &[1 << 7], &[], &root, 6, 0, 0)).is_err(), "position outside tree");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root, 0, 0, 0)).is_err(), "depth 0");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root, 6, 0, 7)).is_err(), "coset larger than the tree");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root[..31], 6, 0, 0)).is_err(), "short root");
    assert!(run(&merkle_script(&leaves[..31], &[0, 1], &[], &root, 6, 0, 0)).is_err(), "leaves do not split");
}

#[test]
fn merkle_multi_single_opening_matches_hash_chain() {
    let mut rng = StdRng::seed_from_u64(3);
    let depth = 9u32;
    let all: Vec<Vec<u8>> = (0..1usize << depth).map(|_| (0..48).map(|_| rng.r#gen()).collect()).collect();
    let levels = tree(&all);
    let root = levels.last().unwrap()[0].clone();
    let q = 317u32;
    let sib = siblings(&levels, &[q as u64], 0);
    // OpHashChain from the leaf hash, Merkle mode.
    let mut s = vec![];
    s.push(OpFalse);
    data(&mut s, &h(&[&all[q as usize]]));
    data(&mut s, &sib);
    num(&mut s, q as i64);
    num(&mut s, depth as i64);
    num(&mut s, 1);
    s.push(OpHashChain);
    data(&mut s, &root);
    s.push(OpEqual);
    assert_eq!(run(&s), Ok(()));
    assert_eq!(run(&merkle_script(&all[q as usize], &[q], &sib, &root, depth as i64, 0, 0)), Ok(()));
}

#[test]
fn gather_selects_and_zero_fills() {
    let src: Vec<u8> = (0..40u8).collect(); // ten 4-byte elements
    let idx: Vec<u8> = [3u16, 0, u16::MAX, 9, 3].iter().flat_map(|i| i.to_le_bytes()).collect();
    let want: Vec<u8> = [&src[12..16], &src[0..4], &[0u8; 4][..], &src[36..40], &src[12..16]].concat();
    let mut s = vec![];
    data(&mut s, &src);
    data(&mut s, &idx);
    num(&mut s, 4);
    s.push(OpGather);
    data(&mut s, &want);
    s.push(OpEqual);
    assert_eq!(run(&s), Ok(()));
    for (src_len, idx, w) in [(40usize, vec![10u8, 0], 4i64), (40, vec![1u8], 4), (40, vec![], 4), (38, vec![0, 0], 4), (40, vec![0, 0], 0)] {
        let mut s = vec![];
        data(&mut s, &vec![1u8; src_len]);
        data(&mut s, &idx);
        num(&mut s, w);
        s.push(OpGather);
        s.push(OpDrop);
        s.push(OpTrue);
        assert!(run(&s).is_err(), "src {src_len} idx {idx:?} w {w}");
    }
}
