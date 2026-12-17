//! M31^6 = CM31[y]/(y^3 - 5i) through the existing OpFieldDefine tower: every scalar and vector field
//! opcode against an independent reference (phase6/scripts/m31_6_vectors.py: Python, inverse via the
//! norm to CM31), plus rejection of tampered results and non-canonical elements.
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

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/test-data/m31_6_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn define(s: &mut Vec<u8>, v: &Value) {
    data(s, &(v["p"].as_u64().unwrap() as u32).to_le_bytes());
    data(s, &unhex(v["levels_hex"].as_str().unwrap()));
    s.push(OpFieldDefine);
}

/// The script of one case without its final comparison: leaves the opcode result on the stack.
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
        "powers" => {
            data(s, &h("a"));
            num(s, n("n"));
            s.push(OpFieldPowers);
        }
        "horner" => {
            data(s, &h("a"));
            data(s, &h("b"));
            num(s, n("n"));
            s.push(OpFieldHorner);
        }
        "batchinv" => {
            data(s, &h("a"));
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

#[test]
fn m31_6_tower_matches_independent_reference() {
    let v = vectors();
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
        // A tampered expected value must not compare equal.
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
    eprintln!("M31^6 cases (op: count, max units incl. definition): {counts:?}");
}

#[test]
fn m31_6_rejects_non_canonical_and_zero_inverse() {
    let v = vectors();
    let p = v["p"].as_u64().unwrap() as u32;
    // A coefficient equal to p is not canonical.
    for k in 0..6 {
        let mut a = vec![0u8; 24];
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
    data(&mut s, &[0u8; 24]);
    s.push(OpFieldInv);
    s.push(OpDrop);
    s.push(OpTrue);
    assert!(run(&s).0.is_err(), "inverse of zero accepted");
    // Widths that match no tower level are refused (20 bytes).
    let mut s = vec![];
    define(&mut s, &v);
    data(&mut s, &[1u8; 20]);
    data(&mut s, &[1u8; 20]);
    s.push(OpFieldAdd);
    s.push(OpDrop);
    s.push(OpTrue);
    assert!(run(&s).0.is_err(), "20-byte operand accepted");
}
