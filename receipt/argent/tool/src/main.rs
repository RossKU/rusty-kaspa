//! Compiles the .ag sources with the pinned Argent compiler and encodes scripts and signature scripts with Argent's
//! own runtime. usage: agx SERVICE.ag CONSUMER.ag, a JSON array of requests on stdin, a JSON array of hex on stdout.
//!
//! redeem: P2SH script of an actor with a state.
//! serve / verify / claim: signature-script pushes in front of the redeem script. Each comes from a transaction that
//! `TxBuilder::build` composed and ran in the pinned Kaspa VM, with an OpTrue script standing in for the Stwo verifier
//! (that VM does not have the field opcodes); the pushes do not depend on the stand-in.

use argent::artifact::{Artifact, dispatch::DispatchStatement};
use argent::builder::{ArtifactBundle, EntryCall, TxBuilder, TxContext};
use argent_runtime::{ArtifactValue, args, materialize_redeem_script, state};
use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::{
    Hash,
    tx::{CovenantBinding, PopulatedTransaction, TransactionOutpoint, UtxoEntry},
};
use kaspa_txscript::{opcodes::codes::OpTrue, parse_script, pay_to_script_hash_script};
use serde_json::Value;
use std::collections::BTreeMap;

type State = BTreeMap<String, ArtifactValue>;

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn state_of(v: &Value) -> State {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_i64().map_or_else(|| ArtifactValue::Bytes(bytes(v)), ArtifactValue::Int)))
        .collect()
}

fn id(b: u8) -> Hash {
    Hash::from_bytes([b; 32])
}

fn at(b: u8) -> TransactionOutpoint {
    TransactionOutpoint::new(id(b), 0)
}

/// Pushes before the final redeem-script push.
fn without_redeem(sig: &[u8], redeem: &[u8]) -> Vec<u8> {
    let last = parse_script::<PopulatedTransaction, SigHashReusedValuesUnsync>(sig).last().unwrap().unwrap();
    assert_eq!(last.get_data(), redeem);
    sig[..sig.len() - last.serialize().len()].to_vec()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let out = std::env::temp_dir().join(format!("agx-{}", std::process::id()));
    let svc: Artifact = argent::build_file(&a[1], out.join("svc")).unwrap();
    let app: Artifact = argent::build_file(&a[2], out.join("app")).unwrap();
    std::fs::remove_dir_all(&out).unwrap();
    let bundle = ArtifactBundle::new(&app).unwrap().with_artifact(&svc).unwrap();
    let (b, sb) = (TxBuilder::from_bundle(&bundle).unwrap(), TxBuilder::new(&svc).unwrap());
    let redeem = |actor: &str, s: &State| -> Vec<u8> {
        let (art, tb) = if matches!(actor, "Slot" | "Receipt") { (&svc, &sb) } else { (&app, &b) };
        let full = tb.materialize_actor_state(actor, s.clone()).unwrap();
        let r = materialize_redeem_script(&art.sil_abi, &art.sil_abi.contracts[actor], &full).unwrap();
        assert_eq!(pay_to_script_hash_script(&r), tb.script_public_key_for_actor(actor, s.clone()).unwrap());
        r
    };
    let stand_in = pay_to_script_hash_script(&[OpTrue]);
    let coin = UtxoEntry::new(1 << 30, stand_in.clone(), 0, false, None);
    let (sid, value) = (id(0x51), 1u64 << 30);
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
    let requests: Value = serde_json::from_str(&input).unwrap();
    let out: Vec<String> = requests
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let s = state_of(&r["state"]);
            let done = match r["op"].as_str().unwrap() {
                "redeem" => redeem(r["actor"].as_str().unwrap(), &s),
                "serve" => {
                    let mut slot = s;
                    if let Some(h) = slot.get_mut("verifier_hash") {
                        *h = ArtifactValue::Bytes(stand_in.script()[2..34].to_vec());
                    }
                    let receipt = state_of(&r["receipt"]);
                    let field = |k: &str| match &receipt[k] {
                        ArtifactValue::Bytes(b) => b.clone(),
                        _ => unreachable!(),
                    };
                    let payload = [field("output_digest"), field("target")].concat();
                    let utxo = sb.covenant_utxo("Slot", slot.clone(), value, 0, false, Some(sid)).unwrap();
                    let binding = CovenantBinding::new(0, sid);
                    let tx = sb
                        .build(
                            &TxContext::new()
                                .payload(payload)
                                .actor_input("Slot", slot.clone(), EntryCall::new("serve_request"), at(1), utxo, 0)
                                .input(at(2), coin.clone(), vec![1, OpTrue], 0)
                                .actor_output("Slot", slot.clone(), binding, value)
                                .actor_output("Receipt", receipt, binding, value / 2),
                        )
                        .expect("serve");
                    without_redeem(&tx.inputs[0].signature_script, &redeem("Slot", &slot))
                }
                op @ ("verify" | "claim") => {
                    // state: receipt state; the application is `actor`.
                    let digest = match &s["output_digest"] {
                        ArtifactValue::Bytes(b) => b.clone(),
                        _ => unreachable!(),
                    };
                    let mut receipt = s;
                    let aid = id(0xa9);
                    receipt.insert("target".into(), ArtifactValue::Bytes(aid.as_bytes().to_vec()));
                    let log = r["actor"] == "OutputLog";
                    let next = match log {
                        true => state! { zk_service: sid, output_digest: digest.clone() },
                        false => state! { tag: 0, zk_service: sid, output_digest: digest.clone() },
                    };
                    let before = if log {
                        state! { zk_service: sid, output_digest: [0u8; 32] }
                    } else {
                        next.clone()
                    };
                    let (actor, call) = match log {
                        true => ("OutputLog", EntryCall::new("record").args(args![digest.clone()])),
                        false => ("Expecting", EntryCall::new("claim")),
                    };
                    let statement = DispatchStatement::new(vec![b"cairo".to_vec().into(), digest.into()], true);
                    let rcpt = "zk_service::Receipt";
                    let ru = b.covenant_utxo(rcpt, receipt.clone(), value, 0, false, Some(sid)).unwrap();
                    let au = b.covenant_utxo(actor, before.clone(), value, 0, false, Some(aid)).unwrap();
                    let tx = b
                        .build(
                            &TxContext::new()
                                .actor_input(rcpt, receipt.clone(), EntryCall::new("verify").statement(statement), at(3), ru, 0)
                                .actor_input(actor, before.clone(), call, at(4), au, 0)
                                .output(stand_in.clone(), None, value / 2)
                                .actor_output(actor, next, CovenantBinding::new(1, aid), value),
                        )
                        .expect("consume");
                    match op {
                        "verify" => without_redeem(&tx.inputs[0].signature_script, &redeem("Receipt", &receipt)),
                        _ => without_redeem(&tx.inputs[1].signature_script, &redeem(actor, &before)),
                    }
                }
                op => panic!("{op}"),
            };
            hex::encode(done)
        })
        .collect();
    println!("{}", serde_json::to_string(&out).unwrap());
}
