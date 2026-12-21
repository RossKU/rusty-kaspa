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

pub fn define_m31(s: &mut Vec<u8>) {
    data(s, &e4(P));
    data(s, &[&[2u8][..], &e4(P - 1), &e4(0), &[2], &e4(2), &e4(1), &e4(0), &e4(0)].concat());
    s.push(OpFieldDefine);
}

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
    s.extend(std::iter::repeat_n(OpDrop, depth));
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

pub fn eval_top(script: &[u8]) -> Vec<u8> {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let vm: TxScriptEngine<PopulatedTransaction, _> = TxScriptEngine::from_script(script, &reused, &cache, EngineFlags::default());
    vm.execute_and_return_stacks().unwrap().dstack.last().unwrap().to_vec()
}

pub fn batch_inv_case(name: String, def: &dyn Fn(&mut Vec<u8>), v: Vec<u8>, n: usize, iters: usize) -> Case {
    let mut wit = vec![];
    def(&mut wit);
    for (i, e) in v.chunks(v.len() / n).enumerate() {
        data(&mut wit, e);
        if i > 0 {
            wit.push(OpFieldMul);
        }
    }
    wit.push(OpFieldInv);
    let w = eval_top(&wit);
    let mut prelude = vec![];
    def(&mut prelude);
    data(&mut prelude, &v);
    data(&mut prelude, &w);
    let mut args = vec![];
    num(&mut args, n as i64);
    let body = [vec![Op2Dup], args.clone(), vec![OpFieldBatchInv, OpDrop]].concat();
    let base = [vec![Op2Dup], args, vec![Op2Drop, OpDrop]].concat();
    Case { name, prelude, depth: 2, body, base, n: iters }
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
    {
        let mut prelude = vec![];
        data(&mut prelude, &qm31(9));
        data(&mut prelude, &qm31(8));
        cases.push(Case { name: "OpSwap (0 units)".into(), prelude, depth: 2, body: vec![OpSwap, OpSwap], base: vec![], n: 20_000 });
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
    dot("Dot M31xM31 8x15".into(), mblob(120, 1), mblob(8, 3), 8, 15, 1000);
    dot("Dot M31xM31 120x1".into(), mblob(120, 1), mblob(120, 3), 120, 1, 1000);
    dot("Dot M31xM31 4x1".into(), mblob(4, 1), mblob(4, 3), 4, 1, 1000);
    for n in [1usize, 13, 64, 256] {
        cases.push(batch_inv_case(format!("BatchInv QM31 n={n}"), &define_m31, qblob(n, 21), n, if n > 100 { 200 } else { 500 }));
    }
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
        let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
        let body = [copies.clone(), pos.clone(), vec![OpFieldFold, OpDrop]].concat();
        let base = [copies, pos, vec![OpDrop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("Fold QM31 s={s}"), prelude, depth: 4, body, base, n: 1000 });
    }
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
    let cblob = |n: usize, seed: u32| {
        (0..n as u32).flat_map(|i| [e4((seed + i) * 7919 % P), e4((seed + 3 * i) * 104_729 % P)].concat()).collect::<Vec<u8>>()
    };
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
        let body = [copies.clone(), args.clone(), vec![OpMerkleMultiVerify]].concat();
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

pub fn define_m31_6(s: &mut Vec<u8>) {
    data(s, &e4(P));
    data(s, &[&[2u8][..], &e4(P - 1), &e4(0), &[3], &e4(0), &e4(5), &e4(0), &e4(0), &e4(0), &e4(0)].concat());
    s.push(OpFieldDefine);
}

pub fn price_cases() -> Vec<Case> {
    let mut cases = vec![];
    let ext = |deg: usize, n: usize, seed: u32| {
        (0..n as u32)
            .flat_map(|i| (0..deg as u32).flat_map(move |j| e4((seed + 31 * i + j).wrapping_mul(2654435761) % P)))
            .collect::<Vec<u8>>()
    };
    let mblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| e4((seed + i) * 7919 % P)).collect::<Vec<u8>>();
    type Def = fn(&mut Vec<u8>);
    let fields: [(&str, usize, Def); 2] = [("QM31", 4, define_m31), ("M31^6", 6, define_m31_6)];
    for (fname, deg, def) in fields {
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
        for m in [16usize, 64, 256] {
            two(format!("Dot {fname}xM31 rows n=2 m={m}"), ext(deg, 2 * m, 1), mblob(2, 3), vec![2, m as i64], OpFieldDot, 300);
            two(
                format!("BitProduct {fname} n=1 m={m}"),
                ext(deg, m, 1),
                ext(deg, m, 5),
                vec![1, 0, 1, m as i64],
                OpFieldBitProduct,
                300,
            );
        }
        two(
            format!("BitProduct {fname} n=12 m=2"),
            ext(deg, 2, 1),
            ext(deg, 24, 5),
            vec![(1 << 12) - 1, 0, 12, 2],
            OpFieldBitProduct,
            500,
        );
        for n in [1usize, 13, 64] {
            cases.push(batch_inv_case(format!("BatchInv {fname} n={n}"), &def, ext(deg, n, 21), n, 300));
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
fn field_price_vs_time() {
    let rate = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate {rate:.4} ns/unit");
    for c in price_cases() {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let rate2 = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate (after) {rate2:.4} ns/unit");
}

pub fn define_case(name: String, p: &[u8], levels: &[u8]) -> Case {
    let mut push = vec![];
    data(&mut push, p);
    data(&mut push, levels);
    let body = [push.clone(), vec![OpFieldDefine]].concat();
    let base = [push, vec![Op2Drop]].concat();
    Case { name, prelude: vec![], depth: 0, body, base, n: 500 }
}

pub fn define_levels(s: &mut Vec<u8>, levels: &[u8]) {
    data(s, &e4(P));
    data(s, levels);
    s.push(OpFieldDefine);
}

fn level(k: u8, c: &[u32]) -> Vec<u8> {
    [&[k][..], &c.iter().flat_map(|v| e4(*v)).collect::<Vec<u8>>()].concat()
}

pub fn secure_field_towers() -> Vec<(&'static str, usize, Vec<u8>)> {
    vec![
        ("M31^6", 6, [level(3, &[5, 0, 0]), level(2, &[P - 1, 0, 0, 0, 0, 0])].concat()),
        ("QM31", 4, [level(2, &[P - 1, 0]), level(2, &[2, 1, 0, 0])].concat()),
        ("CM31", 2, level(2, &[P - 1, 0])),
        ("K3", 3, level(3, &[5, 0, 0])),
        ("M31^6/5i", 6, [level(2, &[P - 1, 0]), level(3, &[0, 5, 0, 0, 0, 0])].concat()),
        ("M31^8", 8, [level(2, &[P - 1, 0]), level(2, &[2, 1, 0, 0]), level(2, &[0, 0, 1, 0, 0, 0, 0, 0])].concat()),
    ]
}

pub fn secure_field_cases(only: Option<&str>) -> Vec<Case> {
    let mut cases = vec![];
    let ext = |deg: usize, n: usize, seed: u32| {
        (0..n as u32)
            .flat_map(|i| (0..deg as u32).flat_map(move |j| e4((seed + 31 * i + j).wrapping_mul(2654435761) % P)))
            .collect::<Vec<u8>>()
    };
    let mblob = |n: usize, seed: u32| (0..n as u32).flat_map(|i| e4((seed + i) * 7919 % P)).collect::<Vec<u8>>();
    for (fname, deg, levels) in secure_field_towers() {
        if only.is_some_and(|o| !o.split(',').any(|x| x == fname)) {
            continue;
        }
        let def = |s: &mut Vec<u8>| define_levels(s, &levels);
        cases.push(define_case(format!("Define {fname}"), &e4(P), &levels));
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
        for n in [16usize, 64, 352] {
            two(format!("Dot {fname}xM31 n={n}"), ext(deg, n, 1), mblob(n, 3), vec![n as i64, 1], OpFieldDot, 300);
        }
        for n in [4usize, 12, 64] {
            two(format!("Dot {fname}x{fname} n={n}"), ext(deg, n, 1), ext(deg, n, 9), vec![n as i64, 1], OpFieldDot, 500);
        }
        two(format!("MatVec {fname}xM31 n=3 m=12"), ext(deg, 36, 1), mblob(3, 5), vec![3, 12], OpFieldDot, 500);
        two(format!("MatVec {fname}x{fname} n=12 m=3"), ext(deg, 36, 1), ext(deg, 12, 5), vec![12, 3], OpFieldDot, 500);
        for m in [16usize, 64, 256] {
            two(format!("Dot {fname}xM31 rows n=2 m={m}"), ext(deg, 2 * m, 1), mblob(2, 3), vec![2, m as i64], OpFieldDot, 300);
            two(
                format!("BitProduct {fname} n=1 m={m}"),
                ext(deg, m, 1),
                ext(deg, m, 5),
                vec![1, 0, 1, m as i64],
                OpFieldBitProduct,
                300,
            );
        }
        two(
            format!("BitProduct {fname} n=12 m=2"),
            ext(deg, 2, 1),
            ext(deg, 24, 5),
            vec![(1 << 12) - 1, 0, 12, 2],
            OpFieldBitProduct,
            500,
        );
        for n in [1usize, 12, 64] {
            cases.push(batch_inv_case(format!("BatchInv {fname} n={n}"), &def, ext(deg, n, 21), n, 300));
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
    cases
}

#[test]
#[ignore]
fn secure_field_price_vs_time() {
    let only = std::env::var("BENCH_FIELDS").ok();
    let rate = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate {rate:.4} ns/unit");
    for c in secure_field_cases(only.as_deref()) {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let rate2 = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate (after) {rate2:.4} ns/unit");
}

pub struct ClassTower {
    pub name: &'static str,
    pub p: num_bigint::BigUint,
    pub levels: Vec<u8>,
    pub degree: usize,
}

impl ClassTower {
    pub fn packed(&self) -> bool {
        self.p == num_bigint::BigUint::from(2u8)
    }
    pub fn width(&self) -> usize {
        ((&self.p - 1u8).bits() as usize).div_ceil(8).max(1)
    }
    pub fn define(&self, s: &mut Vec<u8>) {
        data(s, &self.p.to_bytes_le());
        data(s, &self.levels);
        s.push(OpFieldDefine);
    }
    pub fn elems(&self, d: usize, n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut out = vec![];
        for _ in 0..n {
            if self.packed() {
                let mut b: Vec<u8> = (0..d.div_ceil(8)).map(|_| next() as u8).collect();
                if !d.is_multiple_of(8) {
                    *b.last_mut().unwrap() &= (1u8 << (d % 8)) - 1;
                }
                out.extend(b);
            } else {
                for _ in 0..d {
                    let raw: Vec<u8> = (0..self.width() + 8).map(|_| next() as u8).collect();
                    let mut c = (num_bigint::BigUint::from_bytes_le(&raw) % &self.p).to_bytes_le();
                    c.resize(self.width(), 0);
                    out.extend(c);
                }
            }
        }
        out
    }
}

pub fn class_towers() -> Vec<ClassTower> {
    use num_bigint::BigUint;
    let b = |x: u64| BigUint::from(x);
    let lvl = |k: u8, c: &[u64], w: usize| [vec![k], c.iter().flat_map(|v| v.to_le_bytes()[..w].to_vec()).collect()].concat();
    let m31 = (1u64 << 31) - 1;
    let bb = 2_013_265_921u64;
    let kb = 2_130_706_433u64;
    let gl = 0xffff_ffff_0000_0001u64;
    let mut binius = vec![];
    for i in 0..7 {
        let half = 1usize << i;
        binius.push(2);
        binius.extend(&(1u128 | (1 << (half + half / 2))).to_le_bytes()[..(2 * half).div_ceil(8)]);
    }
    let big = |h: &str| BigUint::parse_bytes(h.as_bytes(), 16).unwrap();
    let minus_one = |p: &BigUint| {
        let w = ((p - 1u8).bits() as usize).div_ceil(8);
        let mut c = (p - 1u8).to_bytes_le();
        c.resize(w, 0);
        [vec![2u8], c, vec![0; w]].concat()
    };
    let bn = big("30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47");
    let bls = big("1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab");
    let secp = big("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let m127 = (BigUint::from(1u8) << 127u32) - 1u8;
    vec![
        ClassTower { name: "P127", p: m127.clone(), levels: vec![], degree: 1 },
        ClassTower { name: "P127^2", levels: minus_one(&m127), p: m127, degree: 2 },
        ClassTower { name: "secp256k1-p", p: secp, levels: vec![], degree: 1 },
        ClassTower { name: "BN254-p", p: bn.clone(), levels: vec![], degree: 1 },
        ClassTower { name: "BN254-p^2", levels: minus_one(&bn), p: bn, degree: 2 },
        ClassTower { name: "BLS381-p", p: bls.clone(), levels: vec![], degree: 1 },
        ClassTower { name: "BLS381-p^2", levels: minus_one(&bls), p: bls, degree: 2 },
        ClassTower { name: "P521", p: (BigUint::from(1u8) << 521u32) - 1u8, levels: vec![], degree: 1 },
        ClassTower { name: "P1279", p: (BigUint::from(1u8) << 1279u32) - 1u8, levels: vec![], degree: 1 },
        ClassTower { name: "M31", p: b(m31), levels: vec![], degree: 1 },
        ClassTower { name: "CM31", p: b(m31), levels: lvl(2, &[m31 - 1, 0], 4), degree: 2 },
        ClassTower { name: "BabyBear^4", p: b(bb), levels: lvl(4, &[11, 0, 0, 0], 4), degree: 4 },
        ClassTower { name: "KoalaBear^4", p: b(kb), levels: lvl(4, &[3, 0, 0, 0], 4), degree: 4 },
        ClassTower { name: "Goldilocks^2", p: b(gl), levels: lvl(2, &[7, 0], 8), degree: 2 },
        ClassTower { name: "Goldilocks^3", p: b(gl), levels: lvl(3, &[3, 0, 0], 8), degree: 3 },
        ClassTower { name: "GF(2^8)", p: b(2), levels: vec![8, 0x1b], degree: 8 },
        ClassTower { name: "GF(2^128)", p: b(2), levels: [vec![128u8, 0x87], vec![0; 15]].concat(), degree: 128 },
        ClassTower { name: "Binius128", p: b(2), levels: binius, degree: 128 },
    ]
}

pub fn class_cases(only: Option<&str>) -> Vec<Case> {
    class_cases_of(class_towers(), only)
}

pub fn class_cases_of(towers: Vec<ClassTower>, only: Option<&str>) -> Vec<Case> {
    let mut cases = vec![];
    for tw in towers {
        if only.is_some_and(|o| !o.split(',').any(|x| x == tw.name)) {
            continue;
        }
        let (d, fname) = (tw.degree, tw.name);
        let def = |s: &mut Vec<u8>| tw.define(s);
        cases.push(define_case(format!("Define {fname}"), &tw.p.to_bytes_le(), &tw.levels));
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
        field_case(format!("{fname} add"), tw.elems(d, 1, 1), Some(tw.elems(d, 1, 2)), OpFieldAdd, 4000);
        field_case(format!("{fname} sub"), tw.elems(d, 1, 1), Some(tw.elems(d, 1, 2)), OpFieldSub, 4000);
        field_case(format!("{fname} mul"), tw.elems(d, 1, 1), Some(tw.elems(d, 1, 2)), OpFieldMul, 4000);
        field_case(format!("{fname} inv"), tw.elems(d, 1, 3), None, OpFieldInv, 500);
        if d > 1 && !tw.packed() {
            field_case(format!("{fname} x base mul"), tw.elems(d, 1, 1), Some(tw.elems(1, 1, 7)), OpFieldMul, 4000);
            field_case(format!("{fname} base add"), tw.elems(1, 1, 1), Some(tw.elems(1, 1, 2)), OpFieldAdd, 4000);
            field_case(format!("{fname} base mul"), tw.elems(1, 1, 1), Some(tw.elems(1, 1, 2)), OpFieldMul, 4000);
            field_case(format!("{fname} base inv"), tw.elems(1, 1, 3), None, OpFieldInv, 1000);
        }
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
        let n = 64usize;
        two(format!("Dot {fname} top x top n={n}"), tw.elems(d, n, 1), tw.elems(d, n, 9), vec![n as i64, 1], OpFieldDot, 200);
        if !tw.packed() {
            two(format!("Dot {fname} top x base n={n}"), tw.elems(d, n, 1), tw.elems(1, n, 3), vec![n as i64, 1], OpFieldDot, 200);
            if d > 1 {
                two(
                    format!("Dot {fname} base x base n={n}"),
                    tw.elems(1, n, 1),
                    tw.elems(1, n, 3),
                    vec![n as i64, 1],
                    OpFieldDot,
                    200,
                );
            }
        }
        two(
            format!("BitProduct {fname} n=1 m={n}"),
            tw.elems(d, n, 1),
            tw.elems(d, n, 5),
            vec![1, 0, 1, n as i64],
            OpFieldBitProduct,
            200,
        );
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
        if !tw.packed() {
            unary(format!("Reduce {fname} 16B n=16"), OpFieldReduce, tw.elems(1, 64, 5)[..256].to_vec(), 16, 500);
            unary(format!("Reduce {fname} 64B n=4"), OpFieldReduce, vec![0xa5; 256], 4, 500);
        }
        let mut v = tw.elems(d, n, 21);
        let w = v.len() / n;
        for (i, c) in v.chunks_mut(w).enumerate() {
            if c.iter().all(|x| *x == 0) {
                c[0] = 1 + i as u8 % 2;
            }
        }
        cases.push(batch_inv_case(format!("BatchInv {fname} n={n}"), &def, v, n, 200));
        if !tw.packed() {
            let s = 4u32;
            let nv = 1usize << s;
            let mut prelude = vec![];
            def(&mut prelude);
            let values = tw.elems(d, nv, 40);
            let ew = values.len() / nv;
            data(&mut prelude, &values);
            data(&mut prelude, &tw.elems(1, nv - 1, 11));
            data(&mut prelude, &tw.elems(d, 1, 99));
            data(&mut prelude, &values[ew..2 * ew]);
            let mut pos = vec![];
            num(&mut pos, 1);
            let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
            let body = [copies.clone(), pos.clone(), vec![OpFieldFold, OpDrop]].concat();
            let base = [copies, pos, vec![OpDrop, Op2Drop, Op2Drop]].concat();
            cases.push(Case { name: format!("Fold {fname} s={s}"), prelude, depth: 4, body, base, n: 300 });
        }
    }
    cases
}

#[test]
#[ignore]
fn class_price_vs_time() {
    let only = std::env::var("BENCH_FIELDS").ok();
    let rate = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate {rate:.4} ns/unit");
    for c in class_cases(only.as_deref()) {
        let r = measure(&c);
        print_row(&r, rate);
    }
    let rate2 = schnorr_ns().median / EngineFlags::default().sigop_script_units.0 as f64;
    println!("SCHNORR rate (after) {rate2:.4} ns/unit");
}

#[test]
fn class_cases_run() {
    for c in class_cases(None) {
        let s = assemble(&c.prelude, c.depth, &c.body, 1);
        assert!(run(&s).0, "{}", c.name);
    }
}

pub fn measure_relative(c: &Case) -> (Row, f64) {
    use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x42; 32]).unwrap());
    let (pk, _) = kp.x_only_public_key();
    let msg = Message::from_digest([7u8; 32]);
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
    let sigs = 20;
    let sigop_units = EngineFlags::default().sigop_script_units.0 as f64;
    let a = assemble(&c.prelude, c.depth, &c.body, c.n);
    let b = assemble(&c.prelude, c.depth, &c.base, c.n);
    let (oka, ua) = run(&a);
    let (okb, ub) = run(&b);
    assert!(oka && okb, "{}: script failed", c.name);
    let units = (ua - ub) as f64 / c.n as f64;
    for _ in 0..WARM {
        run_quiet(&a);
        run_quiet(&b);
    }
    let (mut d, mut ratios) = (vec![], vec![]);
    for _ in 0..REPS {
        let t = Instant::now();
        run_quiet(&a);
        let ta = t.elapsed().as_nanos() as f64;
        let t = Instant::now();
        run_quiet(&b);
        let tb = t.elapsed().as_nanos() as f64;
        let t = Instant::now();
        for _ in 0..sigs {
            black_box(black_box(&sig).verify(black_box(&msg), black_box(&pk)).is_ok());
        }
        let rate = t.elapsed().as_nanos() as f64 / sigs as f64 / sigop_units;
        let op = (ta - tb) / c.n as f64;
        d.push(op);
        ratios.push(op / (units * rate));
    }
    let ns = stats(d);
    let ratio = stats(ratios).median;
    let ns_per_unit = if units > 0.0 { ns.median / units } else { f64::INFINITY };
    (Row { name: c.name.clone(), units, ns, ns_per_unit }, ratio)
}

#[test]
#[ignore]
fn relative_price_vs_time() {
    let only = std::env::var("BENCH_FIELDS").ok();
    let sets = std::env::var("BENCH_SETS").unwrap_or_else(|_| "scalar,vector,small,secure,class".into());
    let mut cases = vec![];
    for set in sets.split(',') {
        cases.extend(match set {
            "scalar" => scalar_cases(),
            "vector" => vector_cases(),
            "small" => price_cases(),
            "secure" => secure_field_cases(only.as_deref()),
            "class" => class_cases(only.as_deref()),
            other => panic!("unknown set {other}"),
        });
    }
    for c in cases {
        let (r, ratio) = measure_relative(&c);
        println!("REL {:44} units/op={:>11.1} ns/op={:>12.1} need/charged={:>7.3}", r.name, r.units, r.ns.median, 1.5 * ratio);
    }
}

// ---------------------------------------------------------------- prototype: Poseidon2, Keccak, fast-path shapes, binary fields

pub fn p3_instances() -> Vec<(String, u32, Vec<u8>)> {
    let v: serde_json::Value = serde_json::from_str(include_str!("../test-data/poseidon2/p3_vectors.json")).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let p = i["p"].as_u64().unwrap() as u32;
            (i["name"].as_str().unwrap().to_string(), p, kaspa_txscript::hex::decode(i["params"].as_str().unwrap()).unwrap())
        })
        .collect()
}

fn define_p2(s: &mut Vec<u8>, p: u32, levels: &[u8], params: &[u8]) {
    data(s, &e4(p));
    data(s, levels);
    s.push(OpFieldDefine);
    data(s, params);
    s.push(OpPoseidon2Define);
}

pub fn poseidon2_cases(only: Option<&str>) -> Vec<Case> {
    let mut cases = vec![];
    for (name, p, params) in p3_instances() {
        if only.is_some_and(|o| !name.contains(o)) {
            continue;
        }
        let t = params[0] as usize;
        let state: Vec<u8> = (0..t as u32).flat_map(|i| e4(i.wrapping_mul(2654435761) % p)).collect();
        let mut prelude = vec![];
        define_p2(&mut prelude, p, &[], &params);
        data(&mut prelude, &state);
        cases.push(Case {
            name: format!("Poseidon2 {name}"),
            prelude,
            depth: 1,
            body: vec![OpDup, OpPoseidon2, OpDrop],
            base: vec![OpDup, OpDrop],
            n: 2000,
        });
        let mut push = vec![];
        data(&mut push, &params);
        let mut prelude = vec![];
        data(&mut prelude, &e4(p));
        data(&mut prelude, &[]);
        prelude.push(OpFieldDefine);
        cases.push(Case {
            name: format!("Poseidon2Define {name}"),
            prelude,
            depth: 0,
            body: [push.clone(), vec![OpPoseidon2Define]].concat(),
            base: [push, vec![OpDrop]].concat(),
            n: 200,
        });
        // Merkle paths: 22 compressions (tag 5) in one OpHashChain, and one opening by
        // OpMerkleMultiVerify with a one-block leaf (its sponge is the same compression).
        let leaf: Vec<u8> = (0..8u32).flat_map(|i| e4((i * 7919 + 5) % p)).collect();
        let sib: Vec<u8> = (0..22 * 8u32).flat_map(|i| e4((i * 104_729 + 1) % p)).collect();
        for depth in [1usize, 22] {
            let mut prelude = vec![];
            define_p2(&mut prelude, p, &[], &params);
            prelude.push(OpFalse);
            data(&mut prelude, &leaf);
            data(&mut prelude, &sib[..32 * depth]);
            let mut args = vec![];
            num(&mut args, 0x2a_5a5a & ((1 << depth) - 1));
            num(&mut args, depth as i64);
            num(&mut args, 5);
            let picks = vec![0x52, OpPick, 0x52, OpPick, 0x52, OpPick];
            let body = [picks.clone(), args.clone(), vec![OpHashChain, OpDrop]].concat();
            let base = [picks, args, vec![Op2Drop, Op2Drop, Op2Drop]].concat();
            cases.push(Case { name: format!("HashChain Poseidon2 {name} depth {depth}"), prelude, depth: 3, body, base, n: 400 });
        }
        let mut pre = vec![];
        define_p2(&mut pre, p, &[], &params);
        let mut s = pre.clone();
        s.push(OpFalse);
        data(&mut s, &leaf);
        data(&mut s, &[]);
        num(&mut s, 0);
        num(&mut s, 1);
        num(&mut s, 5);
        s.push(OpHashChain);
        let leaf_digest = eval_top(&s);
        let mut s = pre.clone();
        s.push(OpFalse);
        data(&mut s, &leaf_digest);
        data(&mut s, &sib);
        num(&mut s, 0x2a_5a5a);
        num(&mut s, 22);
        num(&mut s, 5);
        s.push(OpHashChain);
        let root = eval_top(&s);
        let mut prelude = pre;
        data(&mut prelude, &leaf);
        data(&mut prelude, &0x2a_5a5au32.to_le_bytes());
        data(&mut prelude, &sib);
        data(&mut prelude, &root);
        let mut args = vec![];
        num(&mut args, 22);
        num(&mut args, 0);
        num(&mut args, 0);
        num(&mut args, 5);
        let copies = vec![0x53, OpPick, 0x53, OpPick, 0x53, OpPick, 0x53, OpPick];
        let body = [copies.clone(), args.clone(), vec![OpMerkleMultiVerify]].concat();
        let base = [copies, args, vec![Op2Drop, Op2Drop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("MerkleMulti Poseidon2 {name} d22 k1"), prelude, depth: 4, body, base, n: 300 });
    }
    cases
}

/// The new fast-path shapes (degree 4, 5 and 6 in one level, 2x3) and the binary path.
pub fn proto_towers() -> Vec<ClassTower> {
    use num_bigint::BigUint;
    let b = |x: u64| BigUint::from(x);
    let lvl = |k: u8, c: &[u64], w: usize| [vec![k], c.iter().flat_map(|v| v.to_le_bytes()[..w].to_vec()).collect()].concat();
    let m31 = (1u64 << 31) - 1;
    let bb = 2_013_265_921u64;
    let kb = 2_130_706_433u64;
    vec![
        ClassTower { name: "BabyBear^4 x^4=11", p: b(bb), levels: lvl(4, &[11, 0, 0, 0], 4), degree: 4 },
        ClassTower { name: "KoalaBear^4 x^4=3", p: b(kb), levels: lvl(4, &[3, 0, 0, 0], 4), degree: 4 },
        ClassTower { name: "BabyBear^5 x^5=2", p: b(bb), levels: lvl(5, &[2, 0, 0, 0, 0], 4), degree: 5 },
        ClassTower { name: "BabyBear^6 x^6=31", p: b(bb), levels: lvl(6, &[31, 0, 0, 0, 0, 0], 4), degree: 6 },
        ClassTower { name: "M31^6 x^6=5", p: b(m31), levels: lvl(6, &[5, 0, 0, 0, 0, 0], 4), degree: 6 },
        ClassTower {
            name: "KoalaBear^6 2x3",
            p: b(kb),
            levels: [lvl(2, &[3, 0], 4), lvl(3, &[1, 1, 0, 0, 0, 0], 4)].concat(),
            degree: 6,
        },
        ClassTower { name: "GF(2^64)", p: b(2), levels: [vec![64u8, 0x1b], vec![0; 7]].concat(), degree: 64 },
        ClassTower {
            name: "GF(2^64)^3",
            p: b(2),
            levels: [&[64u8, 0x1b][..], &[0; 7], &[3], &1u64.to_le_bytes(), &1u64.to_le_bytes(), &0u64.to_le_bytes()].concat(),
            degree: 192,
        },
        ClassTower { name: "GF(2^128)", p: b(2), levels: [vec![128u8, 0x87], vec![0; 15]].concat(), degree: 128 },
    ]
}

/// Binary towers: the top level times the first level (GF(2^64)^3 x GF(2^64)) and times GF(2).
pub fn binary_mixed_cases() -> Vec<Case> {
    let mut cases = vec![];
    for tw in proto_towers().into_iter().filter(|t| t.packed()) {
        let sub = tw.levels[0] as usize;
        let n = 64usize;
        for (what, d2) in [("first level", sub), ("GF(2)", 1)] {
            if d2 == tw.degree {
                continue;
            }
            let mut prelude = vec![];
            tw.define(&mut prelude);
            data(&mut prelude, &tw.elems(tw.degree, n, 1));
            data(&mut prelude, &tw.elems(d2, n, 3));
            let mut args = vec![];
            num(&mut args, n as i64);
            num(&mut args, 1);
            let body = [vec![Op2Dup], args.clone(), vec![OpFieldDot, OpDrop]].concat();
            let base = [vec![Op2Dup], args, vec![OpDrop, OpDrop, Op2Drop]].concat();
            cases.push(Case { name: format!("Dot {} top x {what} n={n}", tw.name), prelude, depth: 2, body, base, n: 200 });
        }
    }
    cases
}

pub fn keccak_cases() -> Vec<Case> {
    let mut cases = vec![];
    let mut prelude = vec![];
    data(&mut prelude, &(0..200u32).map(|i| (i * 37 + 11) as u8).collect::<Vec<u8>>());
    cases.push(Case {
        name: "KeccakF1600 permutation".into(),
        prelude,
        depth: 1,
        body: vec![OpDup, OpKeccakF1600, OpDrop],
        base: vec![OpDup, OpDrop],
        n: 2000,
    });
    for len in [32usize, 64, 135, 136, 512, 4096] {
        let mut prelude = vec![];
        data(&mut prelude, &vec![0x5a; len]);
        cases.push(Case {
            name: format!("Keccak256 {len} B"),
            prelude,
            depth: 1,
            body: vec![OpDup, OpKeccak256, OpDrop],
            base: vec![OpDup, OpDrop],
            n: if len > 2000 { 300 } else { 2000 },
        });
    }
    for depth in [1usize, 22] {
        let mut prelude = vec![];
        prelude.push(OpFalse);
        data(&mut prelude, &[0x11; 32]);
        data(&mut prelude, &vec![0x22; 32 * depth]);
        let mut args = vec![];
        num(&mut args, 0x2a_5a5a & ((1 << depth) - 1));
        num(&mut args, depth as i64);
        num(&mut args, 4);
        let picks = vec![0x52, OpPick, 0x52, OpPick, 0x52, OpPick];
        let body = [picks.clone(), args.clone(), vec![OpHashChain, OpDrop]].concat();
        let base = [picks, args, vec![Op2Drop, Op2Drop, Op2Drop]].concat();
        cases.push(Case { name: format!("HashChain keccak depth {depth}"), prelude, depth: 3, body, base, n: 400 });
    }
    cases
}

#[test]
fn proto_cases_run() {
    for c in [class_cases_of(proto_towers(), None), binary_mixed_cases(), keccak_cases()].into_iter().flatten() {
        let s = assemble(&c.prelude, c.depth, &c.body, 1);
        assert!(run(&s).0, "{}", c.name);
    }
}

#[test]
fn poseidon2_cases_run() {
    for c in poseidon2_cases(None) {
        let s = assemble(&c.prelude, c.depth, &c.body, 1);
        assert!(run(&s).0, "{}", c.name);
    }
}

#[test]
#[ignore]
fn proto_price_vs_time() {
    let only = std::env::var("BENCH_FIELDS").ok();
    let sets = std::env::var("BENCH_SETS").unwrap_or_else(|_| "poseidon2".into());
    let mut cases = vec![];
    for set in sets.split(',') {
        cases.extend(match set {
            "poseidon2" => poseidon2_cases(only.as_deref()),
            "keccak" => keccak_cases(),
            "fields" => class_cases_of(proto_towers(), only.as_deref()),
            "binary" => binary_mixed_cases(),
            other => panic!("unknown set {other}"),
        });
    }
    for c in cases {
        let (r, ratio) = measure_relative(&c);
        println!("REL {:52} units/op={:>11.1} ns/op={:>12.1} need/charged={:>7.3}", r.name, r.units, r.ns.median, 1.5 * ratio);
    }
}
