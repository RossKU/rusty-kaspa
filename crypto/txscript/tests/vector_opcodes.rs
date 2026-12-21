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
    let (define, dot) = (kaspa_txscript::field_prices::DEFINE_FIXED + 20 * 30, kaspa_txscript_vec_units_dot(n));
    assert_eq!(used, define + dot + 16 + 1);
    let (r, used_at_fail) = run_limit(&sc, define + dot - 1);
    assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{r:?}");
    assert_eq!(used_at_fail, define, "nothing beyond the field definition was charged");
}

fn kaspa_txscript_vec_units_dot(n: usize) -> u64 {
    use kaspa_txscript::field_prices::{VEC_FIXED, VEC_WORD_PER_BASE_MUL, VEC_WORD_PER_ELEMENT};
    VEC_FIXED + n as u64 * (VEC_WORD_PER_ELEMENT + VEC_WORD_PER_BASE_MUL * 4)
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
    let mut s = vec![];
    data(&mut s, &q(1));
    data(&mut s, &q(1));
    num(&mut s, 1);
    num(&mut s, 1);
    s.push(OpFieldDot);
    assert!(run(&s).is_err());
    let s = script(&|s| {
        data(s, &[q(1), eq([0; 4])].concat());
        data(s, &q(1));
        num(s, 2);
        s.push(OpFieldBatchInv);
    });
    assert!(run(&s).is_err());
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

fn push_with_product_inverse(s: &mut Vec<u8>, v: &[Q]) {
    data(s, &v.iter().flat_map(|q| eq(*q)).collect::<Vec<_>>());
    for (i, q) in v.iter().enumerate() {
        data(s, &eq(*q));
        if i > 0 {
            s.push(OpFieldMul);
        }
    }
    s.push(OpFieldInv);
}

#[test]
fn batch_inverse_checks_the_witness_and_matches_scalar_inverses() {
    let mut rng = StdRng::seed_from_u64(8);
    let v: Vec<Q> = (0..9).map(|_| rq(&mut rng)).collect();
    let mut sc = vec![];
    define_m31(&mut sc);
    push_with_product_inverse(&mut sc, &v);
    num(&mut sc, v.len() as i64);
    sc.push(OpFieldBatchInv);
    for (i, q) in v.iter().enumerate() {
        sc.push(OpDup);
        num(&mut sc, 16 * i as i64);
        num(&mut sc, 16 * (i + 1) as i64);
        sc.push(OpSubstr);
        data(&mut sc, &eq(*q));
        sc.push(OpFieldMul);
        data(&mut sc, &eq([1, 0, 0, 0]));
        sc.push(OpEqualVerify);
    }
    sc.push(OpDrop);
    sc.push(OpTrue);
    assert_eq!(run(&sc), Ok(()));

    let mut bad = vec![];
    define_m31(&mut bad);
    push_with_product_inverse(&mut bad, &v);
    data(&mut bad, &eq(v[0]));
    bad.push(OpFieldMul);
    num(&mut bad, v.len() as i64);
    bad.push(OpFieldBatchInv);
    bad.push(OpDrop);
    bad.push(OpTrue);
    assert!(run(&bad).is_err(), "a witness that is not the product inverse");

    let mut narrow = vec![];
    define_m31(&mut narrow);
    data(&mut narrow, &v.iter().flat_map(|q| eq(*q)).collect::<Vec<_>>());
    data(&mut narrow, &e4(1));
    num(&mut narrow, v.len() as i64);
    narrow.push(OpFieldBatchInv);
    narrow.push(OpDrop);
    narrow.push(OpTrue);
    assert!(run(&narrow).is_err(), "witness narrower than the elements");
}

#[test]
fn dot_result_size_is_checked_before_any_charge() {
    let mut define = vec![];
    data(&mut define, &e4(P));
    data(&mut define, &[&[250u8][..], &e4(3), &[0; 996]].concat());
    define.push(OpFieldDefine);
    let (_, define_units) = run_limit(&define, u64::MAX);
    let rows = 1_001usize;
    let mut s = define.clone();
    data(&mut s, &vec![1u8; 4 * rows]);
    data(&mut s, &[e4(1), vec![0; 996]].concat());
    num(&mut s, 1);
    num(&mut s, rows as i64);
    s.push(OpFieldDot);
    s.push(OpDrop);
    s.push(OpTrue);
    let (r, used) = run_limit(&s, u64::MAX);
    assert!(r.is_err(), "a 1,001,000-byte dot result");
    assert_eq!(used, define_units, "nothing beyond the field definition was charged");
}

fn scalar_reduce_word(s: &mut Vec<u8>) {
    data(s, &[0]);
    s.push(OpCat);
    num(s, P as i64);
    s.push(OpMod);
    num(s, 4);
    s.push(OpNum2Bin);
}

#[test]
fn reduce_in_script_matches_scalar_path_and_charges_before_work() {
    use kaspa_txscript::field_prices::{VEC_FIXED, VEC_PER_BASE_MUL, VEC_PER_ELEMENT};
    let mut rng = StdRng::seed_from_u64(11);
    let mut digests: Vec<Vec<u8>> = (0..20).map(|_| (0..32).map(|_| rng.r#gen::<u8>()).collect()).collect();
    digests.push([P, 2 * P, u32::MAX, 0, P - 1, 1 << 31, 1, P + 1].iter().flat_map(|w| w.to_le_bytes()).collect());
    for d in &digests {
        let want: Vec<u8> = d.chunks(4).flat_map(|c| (u32::from_le_bytes(c.try_into().unwrap()) % P).to_le_bytes()).collect();
        let mut sc = vec![];
        define_m31(&mut sc);
        data(&mut sc, d);
        num(&mut sc, 8);
        sc.push(OpFieldReduce);
        for i in 0..8 {
            data(&mut sc, d);
            num(&mut sc, 4 * i);
            num(&mut sc, 4 * i + 4);
            sc.push(OpSubstr);
            scalar_reduce_word(&mut sc);
            if i > 0 {
                sc.push(OpCat);
            }
        }
        sc.push(OpOver);
        sc.push(OpEqualVerify);
        data(&mut sc, &want);
        sc.push(OpEqual);
        assert_eq!(run(&sc), Ok(()), "digest {d:02x?}");
    }
    let mut sc = vec![];
    define_m31(&mut sc);
    data(&mut sc, &digests[0]);
    num(&mut sc, 8);
    sc.push(OpFieldReduce);
    sc.push(OpDrop);
    sc.push(OpTrue);
    let charge = VEC_FIXED + 8 * (VEC_PER_ELEMENT + VEC_PER_BASE_MUL * 150 / 80);
    let (r, used) = run_limit(&sc, u64::MAX);
    assert_eq!(r, Ok(()));
    let define = kaspa_txscript::field_prices::DEFINE_FIXED + 20 * 30;
    assert_eq!(used, define + charge + 32);
    let (r, used_at_fail) = run_limit(&sc, define + charge - 1);
    assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{r:?}");
    assert_eq!(used_at_fail, define);
}

#[test]
fn bit_product_in_script_matches_scalar_walk_and_charges_before_work() {
    let mut rng = StdRng::seed_from_u64(12);
    let rc = |rng: &mut StdRng| -> [u32; 2] { [rng.gen_range(0..P), rng.gen_range(0..P)] };
    let ec = |c: [u32; 2]| [e4(c[0]), e4(c[1])].concat();
    for (n, m, lo) in [(1usize, 1usize, 0u32), (26, 1, 1), (23, 3, 4), (7, 4, 20), (40, 2, 23)] {
        let init: Vec<[u32; 2]> = (0..m).map(|_| rc(&mut rng)).collect();
        let bases: Vec<[u32; 2]> = (0..n * m).map(|_| rc(&mut rng)).collect();
        for q in [0u64, (1u64 << (lo as usize + n)) - 1, rng.r#gen::<u64>() & ((1u64 << (lo as usize + n)) - 1)] {
            let mut sc = vec![];
            define_m31(&mut sc);
            data(&mut sc, &init.iter().flat_map(|c| ec(*c)).collect::<Vec<_>>());
            data(&mut sc, &bases.iter().flat_map(|c| ec(*c)).collect::<Vec<_>>());
            num(&mut sc, q as i64);
            num(&mut sc, lo as i64);
            num(&mut sc, n as i64);
            num(&mut sc, m as i64);
            sc.push(OpFieldBitProduct);
            let mut native = vec![];
            for r in 0..m {
                data(&mut sc, &ec(init[r]));
                let mut acc = init[r];
                for i in 0..n {
                    num(&mut sc, q as i64);
                    num(&mut sc, 1i64 << (lo as usize + i));
                    sc.push(OpDiv);
                    num(&mut sc, 2);
                    sc.push(OpMod);
                    sc.push(OpIf);
                    data(&mut sc, &ec(bases[r * n + i]));
                    sc.push(OpFieldMul);
                    sc.push(OpEndIf);
                    if (q >> (lo as usize + i)) & 1 == 1 {
                        acc = cmul(acc, bases[r * n + i]);
                    }
                }
                if r > 0 {
                    sc.push(OpCat);
                }
                native.extend(ec(acc));
            }
            sc.push(OpOver);
            sc.push(OpEqualVerify);
            data(&mut sc, &native);
            sc.push(OpEqual);
            assert_eq!(run(&sc), Ok(()), "n {n} m {m} lo {lo} q {q:#x}");
        }
    }
    let script = |q: i64| {
        let mut sc = vec![];
        define_m31(&mut sc);
        data(&mut sc, &ec([3, 4]));
        data(&mut sc, &(0..26).flat_map(|i| ec([i + 5, i + 9])).collect::<Vec<_>>());
        num(&mut sc, q);
        num(&mut sc, 1);
        num(&mut sc, 26);
        num(&mut sc, 1);
        sc.push(OpFieldBitProduct);
        sc.push(OpDrop);
        sc.push(OpTrue);
        sc
    };
    let (r0, u0) = run_limit(&script(0), u64::MAX);
    let (r1, u1) = run_limit(&script((1 << 27) - 2), u64::MAX);
    assert_eq!((r0, r1), (Ok(()), Ok(())));
    assert_eq!(u0, u1, "price does not depend on the selector");
    let define = kaspa_txscript::field_prices::DEFINE_FIXED + 20 * 30;
    let charge = u0 - define - 8;
    let (r, used_at_fail) = run_limit(&script((1 << 27) - 2), define + charge - 1);
    assert!(matches!(r, Err(TxScriptError::ExceededCommittedScriptUnits { .. })), "{r:?}");
    assert_eq!(used_at_fail, define);
}

#[test]
fn reduce_and_bit_product_reject_bad_operands() {
    let script = |body: &dyn Fn(&mut Vec<u8>)| {
        let mut s = vec![];
        define_m31(&mut s);
        body(&mut s);
        s.push(OpDrop);
        s.push(OpTrue);
        s
    };
    for (len, n) in [(32usize, 0i64), (32, -1), (32, 3), (130, 2), (0, 1)] {
        let s = script(&|s| {
            data(s, &vec![7u8; len]);
            num(s, n);
            s.push(OpFieldReduce);
        });
        assert!(run(&s).is_err(), "reduce len {len} n {n}");
    }
    let ok = script(&|s| {
        data(s, &[7u8; 128]);
        num(s, 2);
        s.push(OpFieldReduce);
    });
    assert_eq!(run(&ok), Ok(()), "64-byte chunks are allowed");
    let mut s = vec![];
    data(&mut s, &[1u8; 8]);
    num(&mut s, 2);
    s.push(OpFieldReduce);
    assert!(run(&s).is_err());
    let mut s = vec![];
    data(&mut s, &[2]);
    data(&mut s, &[8, 0x1b]);
    s.push(OpFieldDefine);
    data(&mut s, &[1u8; 8]);
    num(&mut s, 2);
    s.push(OpFieldReduce);
    s.push(OpDrop);
    s.push(OpTrue);
    assert!(run(&s).is_err(), "binary base");
    let c = |a: u32, b: u32| [e4(a), e4(b)].concat();
    let bases = [c(2, 3), c(4, 5), c(6, 7)].concat();
    for (init, bases, q, lo, n, m, why) in [
        (c(1, 1), bases.clone(), -1i64, 0i64, 3i64, 1i64, "negative selector"),
        (c(1, 1), bases.clone(), 8, 0, 3, 1, "selector wider than lo + n bits"),
        (c(1, 1), bases.clone(), 0, 63, 3, 1, "offset >= 63"),
        (c(1, 1), bases.clone(), 0, 61, 3, 1, "lo + n > 63"),
        (c(1, 1), bases.clone(), 0, -1, 3, 1, "negative offset"),
        (c(1, 1), bases.clone(), 0, 0, 0, 1, "n = 0"),
        (c(1, 1), bases.clone(), 0, 0, 3, 0, "m = 0"),
        (c(1, 1), bases.clone(), 0, 0, 4, 1, "bases length"),
        (c(1, 1), bases[..20].to_vec(), 0, 0, 3, 1, "ragged bases"),
        (c(P, 1), bases.clone(), 0, 0, 3, 1, "non-canonical init"),
        (vec![], bases.clone(), 0, 0, 3, 1, "empty init"),
    ] {
        let s = script(&|s| {
            data(s, &init);
            data(s, &bases);
            num(s, q);
            num(s, lo);
            num(s, n);
            num(s, m);
            s.push(OpFieldBitProduct);
        });
        assert!(run(&s).is_err(), "{why}");
    }
    let ok = script(&|s| {
        data(s, &c(1, 1));
        data(s, &bases);
        num(s, 7);
        num(s, 0);
        num(s, 3);
        num(s, 1);
        s.push(OpFieldBitProduct);
    });
    assert_eq!(run(&ok), Ok(()));
}

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut st = Blake2s256::new();
    parts.iter().for_each(|p| st.update(p));
    st.finalize().to_vec()
}

fn tree(leaves: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let mut levels = vec![leaves.iter().map(|l| h(&[l])).collect::<Vec<_>>()];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        levels.push(prev.chunks(2).map(|c| h(&[&c[0], &c[1]])).collect());
    }
    levels
}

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
    s.push(OpMerkleMultiVerify);
    s.push(OpTrue);
    s
}

#[test]
fn merkle_multi_verifies_openings_and_rejects_tampering() {
    let mut rng = StdRng::seed_from_u64(77);
    for (depth, log_m, leaf_len, k, shift) in
        [(6u32, 0u32, 16usize, 1usize, 0u32), (6, 1, 16, 3, 2), (10, 2, 64, 9, 0), (12, 0, 1276, 5, 3)]
    {
        let all: Vec<Vec<u8>> = (0..1usize << depth).map(|_| (0..leaf_len).map(|_| rng.r#gen::<u8>()).collect()).collect();
        let levels = tree(&all);
        let root = levels.last().unwrap()[0].clone();
        let mut positions: Vec<u32> = (0..k).map(|_| rng.gen_range(0..1u32 << (depth - log_m + shift))).collect();
        if k > 2 {
            positions[2] = positions[0];
        }
        let starts: Vec<u64> = positions.iter().map(|p| (p >> shift) as u64).collect();
        let m = 1usize << log_m;
        let leaves: Vec<u8> =
            starts.iter().flat_map(|&p| (0..m).map(|j| all[p as usize * m + j].clone()).collect::<Vec<_>>()).flatten().collect();
        let sib = siblings(&levels, &starts, log_m);
        let ok = merkle_script(&leaves, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64);
        assert_eq!(run(&ok), Ok(()), "depth {depth} log_m {log_m} k {k}");

        let mut bad_leaf = leaves.clone();
        let victim = if k > 1 { 1 } else { 0 };
        bad_leaf[victim * m * leaf_len + leaf_len / 2] ^= 1;
        assert_eq!(
            run(&merkle_script(&bad_leaf, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64)),
            Err(TxScriptError::VerifyError)
        );
        if !sib.is_empty() {
            let mut bad_sib = sib.clone();
            bad_sib[5] ^= 1;
            assert_eq!(
                run(&merkle_script(&leaves, &positions, &bad_sib, &root, depth as i64, shift as i64, log_m as i64)),
                Err(TxScriptError::VerifyError)
            );
            assert!(
                run(&merkle_script(&leaves, &positions, &sib[32..], &root, depth as i64, shift as i64, log_m as i64)).is_err(),
                "short"
            );
        }
        let extra = [sib.clone(), vec![0; 32]].concat();
        assert!(run(&merkle_script(&leaves, &positions, &extra, &root, depth as i64, shift as i64, log_m as i64)).is_err(), "long");
        let mut bad_pos = positions.clone();
        bad_pos[0] ^= 1 << shift;
        if (bad_pos[0] >> shift) as u64 != starts[0] && !starts.contains(&((bad_pos[0] >> shift) as u64)) {
            assert!(run(&merkle_script(&leaves, &bad_pos, &sib, &root, depth as i64, shift as i64, log_m as i64)).is_err(), "moved");
        }
        if k > 2 {
            let mut diff = leaves.clone();
            diff[2 * m * leaf_len] ^= 1;
            assert!(
                run(&merkle_script(&diff, &positions, &sib, &root, depth as i64, shift as i64, log_m as i64)).is_err(),
                "dup differs"
            );
        }
    }
    let leaves = vec![0u8; 32];
    let root = vec![0u8; 32];
    assert!(run(&merkle_script(&leaves, &[1 << 7], &[], &root, 6, 0, 0)).is_err(), "position outside tree");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root, 0, 0, 0)).is_err(), "depth 0");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root, 6, 0, 7)).is_err(), "coset larger than the tree");
    assert!(run(&merkle_script(&leaves, &[0], &[], &root[..31], 6, 0, 0)).is_err(), "short root");
    assert!(run(&merkle_script(&leaves[..31], &[0, 1], &[], &root, 6, 0, 0)).is_err(), "leaves do not split");
}

#[test]
fn merkle_multi_price_depends_on_sizes_only() {
    let mut rng = StdRng::seed_from_u64(21);
    let depth = 10u32;
    let all: Vec<Vec<u8>> = (0..1usize << depth).map(|_| (0..32).map(|_| rng.r#gen::<u8>()).collect()).collect();
    let levels = tree(&all);
    let root = levels.last().unwrap()[0].clone();
    let mut units = vec![];
    for positions in [vec![0u32, 1, 2, 3], vec![3, 300, 600, 1000], vec![7, 7, 7, 7]] {
        let starts: Vec<u64> = positions.iter().map(|&p| p as u64).collect();
        let leaves: Vec<u8> = positions.iter().flat_map(|&p| all[p as usize].clone()).collect();
        let sib = siblings(&levels, &starts, 0);
        let s = merkle_script(&leaves, &positions, &sib, &root, depth as i64, 0, 0);
        let (r, used) = run_limit(&s, u64::MAX);
        assert_eq!(r, Ok(()), "{positions:?}");
        units.push(used);
    }
    assert!(units.windows(2).all(|w| w[0] == w[1]), "{units:?}");
}

#[test]
fn merkle_multi_single_opening_matches_hash_chain() {
    let mut rng = StdRng::seed_from_u64(3);
    let depth = 9u32;
    let all: Vec<Vec<u8>> = (0..1usize << depth).map(|_| (0..48).map(|_| rng.r#gen::<u8>()).collect()).collect();
    let levels = tree(&all);
    let root = levels.last().unwrap()[0].clone();
    let q = 317u32;
    let sib = siblings(&levels, &[q as u64], 0);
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
    let src: Vec<u8> = (0..40u8).collect();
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
    for (src_len, idx, w) in
        [(40usize, vec![10u8, 0], 4i64), (40, vec![1u8], 4), (40, vec![], 4), (38, vec![0, 0], 4), (40, vec![0, 0], 0)]
    {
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
