//! Price-vs-time microbenchmarks (phase 2, task 1). Run in release:
//!   cargo test --release -p kaspa-txscript --test price_bench -- --ignored --nocapture --test-threads=1
//! Every figure is the median of REPS timed repetitions after WARM untimed ones.
#![allow(clippy::arithmetic_side_effects)]

use std::hint::black_box;
use std::time::Instant;

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::PopulatedTransaction;
use kaspa_txscript::{EngineFlags, TxScriptEngine, caches::Cache, opcodes::codes::*};

const WARM: usize = 5;
const REPS: usize = 25;

pub struct Stat {
    pub median: f64,
    pub p10: f64,
    pub p90: f64,
    pub min: f64,
    pub max: f64,
}

pub fn stats(mut v: Vec<f64>) -> Stat {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let q = |f: f64| v[((v.len() - 1) as f64 * f).round() as usize];
    Stat { median: q(0.5), p10: q(0.1), p90: q(0.9), min: v[0], max: v[v.len() - 1] }
}

/// Time `f` (which performs `inner` operations) and return per-operation nanoseconds.
pub fn time_ns(inner: usize, mut f: impl FnMut()) -> Stat {
    for _ in 0..WARM {
        f();
    }
    let mut out = vec![];
    for _ in 0..REPS {
        let t = Instant::now();
        f();
        out.push(t.elapsed().as_nanos() as f64 / inner as f64);
    }
    stats(out)
}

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

pub const P: u32 = (1 << 31) - 1;

pub fn e4(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}

/// OpFieldDefine for the stwo QM31 tower (same bytes as the verifier generator).
pub fn define_m31(s: &mut Vec<u8>) {
    data(s, &e4(P));
    data(s, &[&[2u8][..], &e4(P - 1), &e4(0), &[2], &e4(2), &e4(1), &e4(0), &e4(0)].concat());
    s.push(OpFieldDefine);
}

/// Run a standalone script, returning (ok, units).
pub fn run(script: &[u8]) -> (bool, u64) {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm: TxScriptEngine<PopulatedTransaction, _> = TxScriptEngine::from_script(script, &reused, &cache, EngineFlags::default());
    let r = vm.execute();
    (r.is_ok(), vm.used_script_units().0)
}

fn run_quiet(script: &[u8]) {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm: TxScriptEngine<PopulatedTransaction, _> =
        TxScriptEngine::from_script(black_box(script), &reused, &cache, EngineFlags::default());
    black_box(vm.execute()).unwrap();
}

/// One microbenchmark: `prelude` leaves `depth` items; each iteration runs `body` (stack-neutral);
/// the baseline runs `base` (also stack-neutral, same operand copies, no measured op).
pub struct Case {
    pub name: String,
    pub prelude: Vec<u8>,
    pub depth: usize,
    pub body: Vec<u8>,
    pub base: Vec<u8>,
    pub n: usize,
}

pub struct Row {
    pub name: String,
    pub units: f64,
    pub ns: Stat,
    pub ns_per_unit: f64,
}

fn assemble(prelude: &[u8], depth: usize, unit: &[u8], n: usize) -> Vec<u8> {
    let mut s = prelude.to_vec();
    for _ in 0..n {
        s.extend_from_slice(unit);
    }
    for _ in 0..depth {
        s.push(OpDrop);
    }
    s.push(OpTrue);
    s
}

pub fn measure(c: &Case) -> Row {
    let a = assemble(&c.prelude, c.depth, &c.body, c.n);
    let b = assemble(&c.prelude, c.depth, &c.base, c.n);
    let (oka, ua) = run(&a);
    let (okb, ub) = run(&b);
    assert!(oka && okb, "{}: script failed", c.name);
    let units = (ua - ub) as f64 / c.n as f64;
    // Interleave A and B repetitions so thermal drift hits both alike.
    for _ in 0..WARM {
        run_quiet(&a);
        run_quiet(&b);
    }
    let mut d = vec![];
    for _ in 0..REPS {
        let t = Instant::now();
        run_quiet(&a);
        let ta = t.elapsed().as_nanos() as f64;
        let t = Instant::now();
        run_quiet(&b);
        let tb = t.elapsed().as_nanos() as f64;
        d.push((ta - tb) / c.n as f64);
    }
    let ns = stats(d);
    let ns_per_unit = if units > 0.0 { ns.median / units } else { f64::INFINITY };
    Row { name: c.name.clone(), units, ns, ns_per_unit }
}

pub fn qm31(seed: u32) -> Vec<u8> {
    (0..4).flat_map(|i| e4((seed.wrapping_mul(2654435761).wrapping_add(i * 97_531)) % P)).collect()
}

pub fn schnorr_ns() -> Stat {
    use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let kp = Keypair::from_secret_key(&secp, &sk);
    let (pk, _) = kp.x_only_public_key();
    let msg = Message::from_digest([7u8; 32]);
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
    // Same call as TxScriptEngine::check_schnorr_signature_with_msg_hash (global context).
    let n = 200;
    time_ns(n, || {
        for _ in 0..n {
            black_box(black_box(&sig).verify(black_box(&msg), black_box(&pk)).is_ok());
        }
    })
}

pub fn scalar_cases() -> Vec<Case> {
    let mut cases = vec![];
    let mut field_case = |name: &str, a: Vec<u8>, b: Option<Vec<u8>>, op: u8, n: usize| {
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &a);
        let (body, base, depth) = match b {
            Some(b) => {
                data(&mut prelude, &b);
                (vec![Op2Dup, op, OpDrop], vec![Op2Dup, Op2Drop], 2)
            }
            None => (vec![OpDup, op, OpDrop], vec![OpDup, OpDrop], 1),
        };
        cases.push(Case { name: name.to_string(), prelude, depth, body, base, n });
    };
    field_case("M31 add", e4(123_456_789), Some(e4(987_654_321)), OpFieldAdd, 4000);
    field_case("M31 mul", e4(123_456_789), Some(e4(987_654_321)), OpFieldMul, 4000);
    field_case("M31 inv", e4(123_456_789), None, OpFieldInv, 2000);
    field_case("CM31 mul", [e4(5), e4(7)].concat(), Some([e4(11), e4(13)].concat()), OpFieldMul, 4000);
    field_case("QM31 add", qm31(1), Some(qm31(2)), OpFieldAdd, 4000);
    field_case("QM31 sub", qm31(1), Some(qm31(2)), OpFieldSub, 4000);
    field_case("QM31 mul", qm31(1), Some(qm31(2)), OpFieldMul, 4000);
    field_case("QM31 x M31 mul", qm31(1), Some(e4(77)), OpFieldMul, 4000);
    field_case("QM31 inv", qm31(3), None, OpFieldInv, 1000);

    for len in [32usize, 64, 1276, 8192] {
        let mut prelude = vec![];
        data(&mut prelude, &vec![0x5a; len]);
        cases.push(Case {
            name: format!("Blake2s {len} B"),
            prelude,
            depth: 1,
            body: vec![OpDup, OpBlake2s, OpDrop],
            base: vec![OpDup, OpDrop],
            n: if len > 2000 { 300 } else { 2000 },
        });
    }
    // OpHashChain, Merkle mode: prefix (empty), x (32 B), siblings, then index, steps, tag=1 (BLAKE2s).
    for depth in [1usize, 22] {
        let mut prelude = vec![];
        prelude.push(OpFalse);
        data(&mut prelude, &[0x11; 32]);
        data(&mut prelude, &vec![0x22; 32 * depth]);
        let mut args = vec![];
        num(&mut args, 0x2a_5a5a);
        num(&mut args, depth as i64);
        num(&mut args, 1);
        let picks = vec![0x52, OpPick, 0x52, OpPick, 0x52, OpPick];
        let body = [picks.clone(), args.clone(), vec![OpHashChain, OpDrop]].concat();
        let base = [picks, args, vec![Op2Drop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("HashChain blake2s depth {depth}"), prelude, depth: 3, body, base, n: 400 });
    }
    // Unpriced stack shuffles and the 1 unit/byte push charge.
    {
        let mut prelude = vec![];
        data(&mut prelude, &qm31(9));
        data(&mut prelude, &qm31(8));
        cases.push(Case {
            name: "OpSwap (0 units)".into(),
            prelude,
            depth: 2,
            body: vec![OpSwap, OpSwap],
            base: vec![],
            n: 20_000,
        });
    }
    for len in [16usize, 1024] {
        let mut prelude = vec![];
        data(&mut prelude, &vec![1; len]);
        cases.push(Case {
            name: format!("OpDup+OpDrop {len} B (push charge)"),
            prelude,
            depth: 1,
            body: vec![OpDup, OpDrop],
            base: vec![],
            n: 10_000,
        });
    }
    cases
}

pub fn print_row(r: &Row, schnorr_ns_per_unit: f64) {
    println!(
        "BENCH {:40} units/op={:>9.1} ns/op median={:>10.1} p10={:>10.1} p90={:>10.1} ns/unit={:>8.4} price_ratio(schnorr_rate/charged)={:>8.3}",
        r.name,
        r.units,
        r.ns.median,
        r.ns.p10,
        r.ns.p90,
        r.ns_per_unit,
        // >1: the op takes longer than its charge implies at the Schnorr rate (under-priced).
        r.ns.median / (r.units * schnorr_ns_per_unit)
    );
}

#[test]
#[ignore]
fn price_vs_time() {
    let s = schnorr_ns();
    let sigop_units = EngineFlags::default().sigop_script_units.0 as f64;
    let rate = s.median / sigop_units;
    println!(
        "SCHNORR verify ns median={:.1} p10={:.1} p90={:.1} min={:.1} max={:.1} sigop_units={} => {:.4} ns/unit",
        s.median, s.p10, s.p90, s.min, s.max, sigop_units, rate
    );
    for c in scalar_cases() {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let s2 = schnorr_ns();
    println!("SCHNORR (after) verify ns median={:.1} p10={:.1} p90={:.1}", s2.median, s2.p10, s2.p90);
}

fn blake2s(parts: &[&[u8]]) -> Vec<u8> {
    use blake2::Digest;
    let mut st = blake2::Blake2s256::new();
    parts.iter().for_each(|p| st.update(p));
    st.finalize().to_vec()
}

/// Root implied by a multi-opening (same walk as OpMerkleMulti) plus the sibling blob, with random siblings.
fn multi_root(leaves: &[Vec<u8>], starts: &[u64], log_m: u32, depth: u32, seed: u8) -> (Vec<u8>, Vec<u8>) {
    let m = 1u64 << log_m;
    let mut level: Vec<(u64, Vec<u8>)> = vec![];
    let mut order: Vec<usize> = (0..starts.len()).collect();
    order.sort_by_key(|&i| starts[i]);
    order.dedup_by_key(|i| starts[*i]);
    for &i in &order {
        for j in 0..m as usize {
            level.push((starts[i] * m + j as u64, blake2s(&[&leaves[i * m as usize + j]])));
        }
    }
    let mut sib = vec![];
    let mut ctr = 0u32;
    for _ in 0..depth {
        let mut next = vec![];
        let mut i = 0;
        while i < level.len() {
            let (idx, h) = level[i].clone();
            let p = if idx & 1 == 0 && i + 1 < level.len() && level[i + 1].0 == idx + 1 {
                i += 2;
                blake2s(&[&h, &level[i - 1].1])
            } else {
                i += 1;
                ctr += 1;
                let s = blake2s(&[&[seed], &ctr.to_le_bytes()]);
                sib.extend_from_slice(&s);
                if idx & 1 == 0 { blake2s(&[&h, &s]) } else { blake2s(&[&s, &h]) }
            };
            next.push((idx >> 1, p));
        }
        level = next;
    }
    (level[0].1.clone(), sib)
}

pub fn vector_cases() -> Vec<Case> {
    let mut cases = vec![];
    let qblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| qm31(seed + i)).collect::<Vec<u8>>();
    let mblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| e4((seed + i) * 7919 % P)).collect::<Vec<u8>>();
    // OpGather: src idx width -> selected elements.
    for n in [16usize, 152, 515] {
        let mut prelude = vec![];
        data(&mut prelude, &qblob(407, 1));
        let idx: Vec<u8> = (0..n as u16).flat_map(|i| (i * 7 % 407).to_le_bytes()).collect();
        data(&mut prelude, &idx);
        let mut args = vec![];
        num(&mut args, 16);
        let body = [vec![Op2Dup], args.clone(), vec![OpGather, OpDrop]].concat();
        let base = [vec![Op2Dup], args, vec![Op2Drop, OpDrop]].concat();
        cases.push(Case { name: format!("Gather 16B n={n}"), prelude, depth: 2, body, base, n: 500 });
    }
    // OpFieldDot: a b n m (two operands copied by Op2Dup each iteration).
    let mut dot = |name: String, a: Vec<u8>, b: Vec<u8>, n: usize, m: usize, iters: usize| {
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &a);
        data(&mut prelude, &b);
        let mut args = vec![];
        num(&mut args, n as i64);
        num(&mut args, m as i64);
        let body = [vec![Op2Dup], args.clone(), vec![OpFieldDot, OpDrop]].concat();
        let base = [vec![Op2Dup], args, vec![Op2Drop, Op2Drop]].concat();
        cases.push(Case { name, prelude, depth: 2, body, base, n: iters });
    };
    for n in [4usize, 64, 319, 1024] {
        dot(format!("Dot QM31xM31 n={n}"), qblob(n, 1), mblob(n, 3), n, 1, if n > 300 { 200 } else { 1000 });
    }
    for n in [4usize, 64, 256] {
        dot(format!("Dot QM31xQM31 n={n}"), qblob(n, 1), qblob(n, 9), n, 1, if n > 100 { 200 } else { 1000 });
    }
    dot("MatVec QM31xM31 13x3".into(), qblob(39, 1), mblob(3, 5), 3, 13, 1000);
    dot("MatVec QM31xQM31 3x13".into(), qblob(39, 1), qblob(13, 5), 13, 3, 1000);
    // Twiddle matrix: constant M31 matrix x CM31-point coordinates (15 x 8).
    dot("Dot M31xM31 8x15".into(), mblob(120, 1), mblob(8, 3), 8, 15, 1000);
    dot("Dot M31xM31 120x1".into(), mblob(120, 1), mblob(120, 3), 120, 1, 1000);
    dot("Dot M31xM31 4x1".into(), mblob(4, 1), mblob(4, 3), 4, 1, 1000);
    // Single-operand vector ops: v n -> result.
    let mut unary = |name: String, op: u8, v: Vec<u8>, n: usize, iters: usize| {
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &v);
        let mut args = vec![];
        num(&mut args, n as i64);
        let body = [vec![OpDup], args.clone(), vec![op, OpDrop]].concat();
        let base = [vec![OpDup], args, vec![Op2Drop]].concat();
        cases.push(Case { name, prelude, depth: 1, body, base, n: iters });
    };
    for n in [1usize, 13, 64, 256] {
        unary(format!("BatchInv QM31 n={n}"), OpFieldBatchInv, qblob(n, 21), n, if n > 100 { 200 } else { 500 });
    }
    for n in [16usize, 407] {
        unary(format!("Powers QM31 n={n}"), OpFieldPowers, qm31(5), n, if n > 100 { 200 } else { 1000 });
    }
    for n in [8usize, 128] {
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &qblob(n, 2));
        data(&mut prelude, &qm31(77));
        let mut args = vec![];
        num(&mut args, n as i64);
        let body = [vec![Op2Dup], args.clone(), vec![OpFieldHorner, OpDrop]].concat();
        let base = [vec![Op2Dup], args, vec![Op2Drop, OpDrop]].concat();
        cases.push(Case { name: format!("Horner QM31 n={n}"), prelude, depth: 2, body, base, n: 500 });
    }
    // Fold: values twiddles alpha expected pos (2^s QM31 values, M31 twiddles).
    for s in [1u32, 2, 4] {
        let n = 1usize << s;
        let mut prelude = vec![];
        define_m31(&mut prelude);
        let values = qblob(n, 40);
        data(&mut prelude, &values);
        data(&mut prelude, &mblob(n - 1, 11));
        data(&mut prelude, &qm31(99));
        data(&mut prelude, &values[16..32]);
        let mut pos = vec![];
        num(&mut pos, 1);
        // Copy the four operands: 4 x (3 OpPick).
        let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
        let body = [copies.clone(), pos.clone(), vec![OpFieldFold, OpDrop]].concat();
        let base = [copies, pos, vec![OpDrop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("Fold QM31 s={s}"), prelude, depth: 4, body, base, n: 1000 });
    }
    // OpFieldReduce: bytes n -> n canonical base elements (hash-to-field).
    for (n, chunk) in [(1usize, 4usize), (8, 4), (16, 4), (2, 32), (64, 16)] {
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &(0..n * chunk).map(|i| (i * 37 + 11) as u8 | 0x80).collect::<Vec<u8>>());
        let mut args = vec![];
        num(&mut args, n as i64);
        let body = [vec![OpDup], args.clone(), vec![OpFieldReduce, OpDrop]].concat();
        let base = [vec![OpDup], args, vec![Op2Drop]].concat();
        cases.push(Case { name: format!("Reduce {chunk}B n={n}"), prelude, depth: 1, body, base, n: 1000 });
    }
    // OpFieldBitProduct: init bases q lo n m (CM31 points, all selector bits set = priced case).
    let cblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| [e4((seed + i) * 7919 % P), e4((seed + 3 * i) * 104_729 % P)].concat()).collect::<Vec<u8>>();
    for (n, m, q) in [(26usize, 1usize, (1i64 << 27) - 2), (23, 3, (1i64 << 27) - 1), (7, 4, (1i64 << 27) - 1), (26, 4, 0x2aa_aaaa)] {
        let lo = 27 - n as i64;
        let mut prelude = vec![];
        define_m31(&mut prelude);
        data(&mut prelude, &cblob(m, 5));
        data(&mut prelude, &cblob(n * m, 9));
        let mut args = vec![];
        num(&mut args, q);
        num(&mut args, lo);
        num(&mut args, n as i64);
        num(&mut args, m as i64);
        let body = [vec![Op2Dup], args.clone(), vec![OpFieldBitProduct, OpDrop]].concat();
        let base = [vec![Op2Dup], args, vec![Op2Drop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("BitProduct CM31 n={n} m={m} q={q:#x}"), prelude, depth: 2, body, base, n: 1000 });
    }

    // OpMerkleMulti (BLAKE2s): leaves positions siblings root depth shift log_m tag.
    let mut merkle = |name: String, depth: u32, log_m: u32, leaf_len: usize, positions: Vec<u32>, iters: usize| {
        let m = 1usize << log_m;
        let starts: Vec<u64> = positions.iter().map(|&p| p as u64).collect();
        let leaves: Vec<Vec<u8>> = (0..positions.len() * m).map(|i| vec![(i % 251) as u8; leaf_len]).collect();
        let (root, sib) = multi_root(&leaves, &starts, log_m, depth, 1);
        let mut prelude = vec![];
        data(&mut prelude, &leaves.concat());
        data(&mut prelude, &positions.iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<_>>());
        data(&mut prelude, &sib);
        data(&mut prelude, &root);
        let mut args = vec![];
        num(&mut args, depth as i64);
        num(&mut args, 0);
        num(&mut args, log_m as i64);
        num(&mut args, 1);
        let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
        let body = [copies.clone(), args.clone(), vec![OpMerkleMulti]].concat();
        let base = [copies, args, vec![Op2Drop, Op2Drop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name, prelude, depth: 4, body, base, n: iters });
    };
    merkle("MerkleMulti d22 k1 m1 L1276".into(), 22, 0, 1276, vec![1_234_567], 300);
    merkle("MerkleMulti d22 k1 m1 L16".into(), 22, 0, 16, vec![1_234_567], 300);
    let mut s = 12345u32;
    let mut rnd = |bits: u32| {
        s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (s >> 3) & ((1 << bits) - 1)
    };
    let p16: Vec<u32> = (0..16).map(|_| rnd(21)).collect();
    merkle("MerkleMulti d22 k16 m1 L1276".into(), 22, 0, 1276, p16.clone(), 40);
    merkle("MerkleMulti d21 k16 m2 L16".into(), 21, 1, 16, p16.iter().map(|p| p >> 1).collect(), 100);
    cases
}

#[test]
#[ignore]
fn vector_price_vs_time() {
    let rate = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate {rate:.4} ns/unit");
    for c in vector_cases() {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let rate2 = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate (after) {rate2:.4} ns/unit");
}

/// OpFieldDefine for M31^6 = CM31[y]/(y^3 - 5i) (phase 6).
pub fn define_m31_6(s: &mut Vec<u8>) {
    data(s, &e4(P));
    data(s, &[&[2u8][..], &e4(P - 1), &e4(0), &[3], &e4(0), &e4(5), &e4(0), &e4(0), &e4(0), &e4(0)].concat());
    s.push(OpFieldDefine);
}

/// Phase 6: the composition-check shapes (QM31) and every field opcode over M31^6, with QM31
/// references interleaved in the same run.
pub fn phase6_cases() -> Vec<Case> {
    let mut cases = vec![];
    let ext = |deg: usize, n: usize, seed: u32| {
        (0..n as u32).flat_map(|i| (0..deg as u32).flat_map(move |j| e4((seed + 31 * i + j).wrapping_mul(2654435761) % P))).collect::<Vec<u8>>()
    };
    let mblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| e4((seed + i) * 7919 % P)).collect::<Vec<u8>>();
    type Def = fn(&mut Vec<u8>);
    let fields: [(&str, usize, Def); 2] = [("QM31", 4, define_m31), ("M31^6", 6, define_m31_6)];
    for (fname, deg, def) in fields {
        // Scalar ops.
        let mut field_case = |name: String, a: Vec<u8>, b: Option<Vec<u8>>, op: u8, n: usize| {
            let mut prelude = vec![];
            def(&mut prelude);
            data(&mut prelude, &a);
            let (body, base, depth) = match b {
                Some(b) => {
                    data(&mut prelude, &b);
                    (vec![Op2Dup, op, OpDrop], vec![Op2Dup, Op2Drop], 2)
                }
                None => (vec![OpDup, op, OpDrop], vec![OpDup, OpDrop], 1),
            };
            cases.push(Case { name, prelude, depth, body, base, n });
        };
        field_case(format!("{fname} add"), ext(deg, 1, 1), Some(ext(deg, 1, 2)), OpFieldAdd, 4000);
        field_case(format!("{fname} mul"), ext(deg, 1, 1), Some(ext(deg, 1, 2)), OpFieldMul, 4000);
        field_case(format!("{fname} x M31 mul"), ext(deg, 1, 1), Some(e4(77)), OpFieldMul, 4000);
        field_case(format!("{fname} inv"), ext(deg, 1, 3), None, OpFieldInv, 1000);
        let mut two = |name: String, a: Vec<u8>, b: Vec<u8>, args: Vec<i64>, op: u8, iters: usize| {
            let mut prelude = vec![];
            def(&mut prelude);
            data(&mut prelude, &a);
            data(&mut prelude, &b);
            let mut av = vec![];
            for x in &args {
                num(&mut av, *x);
            }
            let drops: Vec<u8> = std::iter::repeat_n(OpDrop, args.len()).collect();
            let body = [vec![Op2Dup], av.clone(), vec![op, OpDrop]].concat();
            let base = [vec![Op2Dup], av, drops, vec![Op2Drop]].concat();
            cases.push(Case { name, prelude, depth: 2, body, base, n: iters });
        };
        for n in [64usize, 399] {
            two(format!("Dot {fname}xM31 n={n}"), ext(deg, n, 1), mblob(n, 3), vec![n as i64, 1], OpFieldDot, 300);
        }
        for n in [4usize, 64] {
            two(format!("Dot {fname}x{fname} n={n}"), ext(deg, n, 1), ext(deg, n, 9), vec![n as i64, 1], OpFieldDot, 500);
        }
        // Composition-check shapes: row sums (n=2) and elementwise products (BitProduct n=1, q=1).
        for m in [16usize, 64, 256] {
            two(format!("Dot {fname}xM31 rows n=2 m={m}"), ext(deg, 2 * m, 1), mblob(2, 3), vec![2, m as i64], OpFieldDot, 300);
            two(format!("BitProduct {fname} n=1 m={m}"), ext(deg, m, 1), ext(deg, m, 5), vec![1, 0, 1, m as i64], OpFieldBitProduct, 300);
        }
        two(format!("BitProduct {fname} n=12 m=2"), ext(deg, 2, 1), ext(deg, 24, 5), vec![(1 << 12) - 1, 0, 12, 2], OpFieldBitProduct, 500);
        for n in [8usize, 56, 128] {
            two(format!("Horner {fname} n={n}"), ext(deg, n, 2), ext(deg, 1, 77), vec![n as i64], OpFieldHorner, 500);
        }
        let mut unary = |name: String, op: u8, v: Vec<u8>, n: usize, iters: usize| {
            let mut prelude = vec![];
            def(&mut prelude);
            data(&mut prelude, &v);
            let mut args = vec![];
            num(&mut args, n as i64);
            let body = [vec![OpDup], args.clone(), vec![op, OpDrop]].concat();
            let base = [vec![OpDup], args, vec![Op2Drop]].concat();
            cases.push(Case { name, prelude, depth: 1, body, base, n: iters });
        };
        for n in [1usize, 13, 64] {
            unary(format!("BatchInv {fname} n={n}"), OpFieldBatchInv, ext(deg, n, 21), n, 300);
        }
        for n in [16usize, 407] {
            unary(format!("Powers {fname} n={n}"), OpFieldPowers, ext(deg, 1, 5), n, 300);
        }
        for s in [1u32, 2, 4] {
            let n = 1usize << s;
            let mut prelude = vec![];
            def(&mut prelude);
            let values = ext(deg, n, 40);
            data(&mut prelude, &values);
            data(&mut prelude, &mblob(n - 1, 11));
            data(&mut prelude, &ext(deg, 1, 99));
            data(&mut prelude, &values[4 * deg..8 * deg]);
            let mut pos = vec![];
            num(&mut pos, 1);
            let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
            let body = [copies.clone(), pos.clone(), vec![OpFieldFold, OpDrop]].concat();
            let base = [copies, pos, vec![OpDrop, Op2Drop, Op2Drop]].concat();
            cases.push(Case { name: format!("Fold {fname} s={s}"), prelude, depth: 4, body, base, n: 500 });
        }
    }
    // Gather from the composition value vector (1749 x 16 B) and its tail list.
    for n in [64usize, 300] {
        let mut prelude = vec![];
        data(&mut prelude, &ext(4, 1749, 1));
        let idx: Vec<u8> = (0..n as u16).flat_map(|i| (i * 37 % 1749).to_le_bytes()).collect();
        data(&mut prelude, &idx);
        let mut args = vec![];
        num(&mut args, 16);
        let body = [vec![Op2Dup], args.clone(), vec![OpGather, OpDrop]].concat();
        let base = [vec![Op2Dup], args, vec![Op2Drop, OpDrop]].concat();
        cases.push(Case { name: format!("Gather 16B src=1749 n={n}"), prelude, depth: 2, body, base, n: 500 });
    }
    cases
}

#[test]
#[ignore]
fn phase6_price_vs_time() {
    let rate = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate {rate:.4} ns/unit");
    for c in phase6_cases() {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let rate2 = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate (after) {rate2:.4} ns/unit");
}
