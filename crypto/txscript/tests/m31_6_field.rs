#![allow(clippy::arithmetic_side_effects)]

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::mass::ScriptUnits;
use kaspa_consensus_core::tx::PopulatedTransaction;
use kaspa_txscript::{EngineFlags, TxScriptEngine, caches::Cache, opcodes::codes::*};
use kaspa_txscript_errors::TxScriptError;
use serde_json::Value;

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

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

fn run(script: &[u8]) -> (Result<(), TxScriptError>, u64) {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let mut vm: TxScriptEngine<PopulatedTransaction, _> =
        TxScriptEngine::from_script_with_script_units_limit(script, &reused, &cache, ScriptUnits(u64::MAX), EngineFlags::default());
    let r = vm.execute();
    (r, vm.used_script_units().0)
}

fn vectors(file: &str) -> Value {
    let path = format!("{}/test-data/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn define(s: &mut Vec<u8>, v: &Value) {
    data(s, &(v["p"].as_u64().unwrap() as u32).to_le_bytes());
    data(s, &unhex(v["levels_hex"].as_str().unwrap()));
    s.push(OpFieldDefine);
}

fn powers(s: &mut Vec<u8>, x: &[u8], n: i64) {
    data(s, x);
    let mut one = vec![0u8; x.len()];
    one[0] = 1;
    data(s, &one);
    s.push(OpDup);
    for _ in 1..n {
        s.extend([OpSwap, 0x52, OpPick, OpFieldMul, OpDup, OpRot, OpSwap, OpCat]);
    }
    s.extend([OpNip, OpNip]);
}

fn case_body(s: &mut Vec<u8>, c: &Value) {
    let h = |k: &str| unhex(c[k].as_str().unwrap());
    let n = |k: &str| c[k].as_i64().unwrap();
    match c["op"].as_str().unwrap() {
        op @ ("add" | "sub" | "mul") => {
            data(s, &h("a"));
            data(s, &h("b"));
            s.push(match op {
                "add" => OpFieldAdd,
                "sub" => OpFieldSub,
                _ => OpFieldMul,
            });
        }
        "inv" => {
            data(s, &h("a"));
            s.push(OpFieldInv);
        }
        "dot" => {
            data(s, &h("a"));
            data(s, &h("b"));
            num(s, n("n"));
            num(s, n("m"));
            s.push(OpFieldDot);
        }
        "powers" => powers(s, &h("a"), n("n")),
        "horner" => {
            data(s, &h("a"));
            powers(s, &h("b"), n("n"));
            num(s, n("n"));
            num(s, 1);
            s.push(OpFieldDot);
        }
        "batchinv" => {
            let a = h("a");
            data(s, &a);
            let w = a.len() / n("n") as usize;
            for (i, e) in a.chunks(w).enumerate() {
                data(s, e);
                if i > 0 {
                    s.push(OpFieldMul);
                }
            }
            s.push(OpFieldInv);
            num(s, n("n"));
            s.push(OpFieldBatchInv);
        }
        "bitproduct" => {
            data(s, &h("a"));
            data(s, &h("b"));
            num(s, n("q"));
            num(s, n("lo"));
            num(s, n("n"));
            num(s, n("m"));
            s.push(OpFieldBitProduct);
        }
        "fold" => {
            data(s, &h("a"));
            data(s, &h("b"));
            data(s, &h("c"));
            data(s, &h("d"));
            num(s, n("pos"));
            s.push(OpFieldFold);
        }
        other => panic!("unknown case {other}"),
    }
}

fn tower_matches_independent_reference(file: &str) {
    let v = vectors(file);
    let mut counts = std::collections::BTreeMap::new();
    for c in v["cases"].as_array().unwrap() {
        let want = unhex(c["want"].as_str().unwrap());
        let mut s = vec![];
        define(&mut s, &v);
        case_body(&mut s, c);
        data(&mut s, &want);
        s.push(OpEqual);
        let (r, units) = run(&s);
        assert_eq!(r, Ok(()), "case {c}");
        let mut bad = want.clone();
        bad[0] ^= 1;
        let mut s = vec![];
        define(&mut s, &v);
        case_body(&mut s, c);
        data(&mut s, &bad);
        s.push(OpEqual);
        assert!(run(&s).0.is_err(), "tampered result accepted: {c}");
        let e = counts.entry(c["op"].as_str().unwrap().to_string()).or_insert((0, 0u64));
        e.0 += 1;
        e.1 = e.1.max(units);
    }
    eprintln!("{file} cases (op: count, max units incl. definition): {counts:?}");
}

fn rejects_non_canonical_and_zero_inverse(file: &str, degree: usize, bad_widths: &[usize]) {
    let v = vectors(file);
    let p = v["p"].as_u64().unwrap() as u32;
    for k in 0..degree {
        let mut a = vec![0u8; 4 * degree];
        a[4 * k..4 * k + 4].copy_from_slice(&p.to_le_bytes());
        let mut s = vec![];
        define(&mut s, &v);
        data(&mut s, &a);
        data(&mut s, &[1, 0, 0, 0]);
        s.push(OpFieldMul);
        s.push(OpDrop);
        s.push(OpTrue);
        assert!(run(&s).0.is_err(), "non-canonical coefficient {k} accepted");
    }
    let mut s = vec![];
    define(&mut s, &v);
    data(&mut s, &vec![0u8; 4 * degree]);
    s.push(OpFieldInv);
    s.push(OpDrop);
    s.push(OpTrue);
    assert!(run(&s).0.is_err(), "inverse of zero accepted");
    for &w in bad_widths {
        for other in [w, 4 * degree] {
            let mut s = vec![];
            define(&mut s, &v);
            data(&mut s, &vec![1u8; w]);
            data(&mut s, &vec![1u8; other]);
            s.push(OpFieldAdd);
            s.push(OpDrop);
            s.push(OpTrue);
            assert!(run(&s).0.is_err(), "{file}: {w}-byte operand accepted (other operand {other} bytes)");
        }
    }
    let mut s = vec![];
    define(&mut s, &v);
    data(&mut s, &vec![1u8; 4 * degree]);
    data(&mut s, &[1u8, 0, 0, 0]);
    s.push(OpFieldAdd);
    s.push(OpDrop);
    s.push(OpTrue);
    assert_eq!(run(&s).0, Ok(()), "{file}: valid operands refused");
}

#[test]
fn m31_6_tower_matches_independent_reference() {
    tower_matches_independent_reference("m31_6_vectors.json");
}

#[test]
fn m31_6_rejects_non_canonical_and_zero_inverse() {
    rejects_non_canonical_and_zero_inverse("m31_6_vectors.json", 6, &[12, 16, 20]);
}

#[test]
fn m31_6_ki_tower_matches_independent_reference() {
    tower_matches_independent_reference("m31_6_ki_vectors.json");
}

#[test]
fn m31_6_ki_rejects_non_canonical_and_zero_inverse() {
    rejects_non_canonical_and_zero_inverse("m31_6_ki_vectors.json", 6, &[8, 16, 20]);
}

#[test]
fn km31_tower_matches_independent_reference() {
    tower_matches_independent_reference("km31_vectors.json");
}

#[test]
fn km31_rejects_non_canonical_and_zero_inverse() {
    rejects_non_canonical_and_zero_inverse("km31_vectors.json", 3, &[8, 16, 24]);
}
