//! `receipt_measure` with the slot, the receipt and the application compiled from Argent (receipt/argent/*.ag).
//! Scripts and signature-script pushes come from Argent's compiler and runtime through the `agx` tool; the Stwo
//! verifier is the generated raw script, either in a second input that the slot pins (B) or in front of the
//! compiled slot script (A).
//!
//! Env: AGX (tool binary), AGX_SRC (receipt/argent), ONETX_KS, STWO_PROOF_JSON, ARG_LAYOUTS (default all).

use super::*;
use serde_json::json;

const VERIFIES: [u8; 5] = [OpVerify, OpEqualVerify, OpNumEqualVerify, OpCheckSigVerify, OpCheckMultiSigVerify];

struct Agx {
    service: String,
}

impl Agx {
    fn ask(&self, requests: Value) -> Vec<Vec<u8>> {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("{k}"));
        let src = env("AGX_SRC");
        let mut child = std::process::Command::new(env("AGX"))
            .args([format!("{src}/{}.ag", self.service), format!("{src}/consumer.ag")])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), requests.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "agx");
        let v: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
        v.iter().map(|h| (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()).collect()
    }
}

fn hx(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// Names every VERIFY of a compiled script, in the order of the `require`s in the generated Silverscript.
fn verify_labels(script: &[u8], base: usize, names: &[&str]) -> Vec<(usize, String)> {
    let (mut at, mut found) = (0, vec![]);
    for op in kaspa_txscript::parse_script::<kaspa_consensus_core::tx::PopulatedTransaction, SigHashReusedValuesUnsync>(script) {
        let bytes = op.unwrap().serialize();
        if VERIFIES.contains(&bytes[0]) {
            found.push(base + at);
        }
        at += bytes.len();
    }
    assert_eq!(found.len(), names.len(), "{names:?}");
    found.into_iter().zip(names.iter().map(|n| n.to_string())).collect()
}

fn slot_names(companion: bool) -> Vec<&'static str> {
    let mut n = vec!["argument width"; 3];
    n.extend(["empty statement", "signature script length", "leading push is the statement", "two outputs authorized by the slot"]);
    if companion {
        n.extend(["verifier is another input", "verifier script length", "verifier script"]);
    }
    n.extend([
        "target is not the service",
        "exactly two service outputs",
        "slot value",
        "slot script",
        "receipt template",
        "receipt script",
    ]);
    n
}

const RECEIPT_TAIL: [&str; 10] = [
    "statement length",
    "signature script length",
    "leading push is the statement",
    "first input of the service",
    "statement method",
    "no outputs",
    "target co-spent",
    "statement profile",
    "certified digest",
    "statement result",
];
const LOG_NAMES: [&str; 12] = [
    "digest width",
    "one app successor",
    "one service input",
    "service is another input",
    "statement length",
    "profile width",
    "digest width",
    "service statement",
    "statement result",
    "statement true",
    "app value",
    "app script",
];

#[test]
fn argent_measure() {
    if std::env::var_os("AGX").is_none() {
        return println!("skipped: run receipt/argent.sh");
    }
    let pf = load_proof();
    let nq = pf.c("n_queries") as usize;
    let k = env_list("ONETX_KS", &nq.to_string())[0];
    assert_eq!(k, nq, "full proofs only");
    let digest = hv(&pf.j["statement"]["output_digest"]);
    let root = hv(&pf.j["statement"]["preprocessed_root"]);
    for layout in std::env::var("ARG_LAYOUTS").unwrap_or_else(|_| "B,Bt,A,At,B-lean,Bt-lean,A-lean,At-lean".into()).split(',') {
        measure_layout(&pf, k, layout, &digest, &root);
    }
}

fn measure_layout(pf: &Proof, k: usize, layout: &str, digest: &[u8], root: &[u8]) {
    let (shape, lean) = layout.strip_suffix("-lean").map_or((layout, false), |s| (s, true));
    let companion = shape.starts_with('B');
    let svc = Svc { trim: shape.ends_with('t'), companion, open_end: !companion, ..Default::default() };
    let opts = |svc| Opts { vector: true, onetx: vec![k], svc: Some(svc), ..Default::default() };
    let b = build_opts(pf, &opts(svc));
    let built = &b.onetx[0].1;
    {
        let s = build_opts(&scrambled(pf, 1), &opts(Svc { scramble: true, target: [1; 32], ..svc }));
        assert!(s.onetx[0].1.redeem == built.redeem, "the script depends on the proof");
    }
    let verifier = built.redeem.clone();
    let vhash = pay_to_script_hash_script(&verifier).script()[2..34].to_vec();
    let agx = Agx { service: format!("service{}{}", if companion { "" } else { "_a" }, if lean { "_lean" } else { "" }) };

    let meta = |mut v: Value| {
        if !lean {
            v["version"] = json!(1);
            v["preprocessed_root"] = json!(hx(root));
        }
        v
    };
    let slot_state = meta(if companion { json!({ "verifier_hash": hx(&vhash) }) } else { json!({}) });
    let receipt_state = |d: &[u8], t: &[u8]| meta(json!({ "target": hx(t), "output_digest": hx(d) }));
    let other_digest = b2s(&[digest]);
    let r = agx.ask(json!([
        { "op": "redeem", "actor": "Slot", "state": slot_state },
        { "op": "serve", "state": slot_state, "receipt": receipt_state(digest, &[7; 32]) },
        { "op": "verify", "state": receipt_state(digest, &[7; 32]), "actor": "OutputLog" },
        { "op": "claim", "state": receipt_state(digest, &[7; 32]), "actor": "OutputLog" },
        { "op": "claim", "state": receipt_state(&other_digest, &[7; 32]), "actor": "OutputLog" },
        { "op": "claim", "state": receipt_state(digest, &[7; 32]), "actor": "Expecting" },
    ]));
    let [slot_code, serve_pushes, stmt, record, record_other, claim] = <[Vec<u8>; 6]>::try_from(r).unwrap();
    let digest_at = 38;
    assert_eq!((stmt[0], &stmt[digest_at..digest_at + 32]), (70, digest));
    let mut forged = stmt.clone();
    forged[digest_at..digest_at + 32].copy_from_slice(&other_digest);

    let mut w = World { l: Ledger::default(), labels: HashMap::new() };
    w.labels.insert(verifier.clone(), built.labels.clone());
    // One-input layout: the generated verifier runs first and leaves the entry's arguments untouched below it.
    let slot = if companion { slot_code.clone() } else { [&verifier[..], &slot_code].concat() };
    let base = slot.len() - slot_code.len();
    let mut l = if companion { vec![] } else { built.labels.clone() };
    l.extend(verify_labels(&slot_code, base, &slot_names(companion)));
    w.labels.insert(slot.clone(), l);
    let (slot_at, sid) = w.covenant(1, &slot, VALUE);

    let log_state = |d: &[u8]| json!({ "zk_service": hx(&sid.as_bytes()), "output_digest": hx(d) });
    let r = agx.ask(json!([
        { "op": "redeem", "actor": "OutputLog", "state": log_state(&[0; 32]) },
        { "op": "redeem", "actor": "OutputLog", "state": log_state(digest) },
        { "op": "redeem", "actor": "OutputLog", "state": log_state(&other_digest) },
        { "op": "redeem", "actor": "Expecting", "state": { "tag": 0, "zk_service": hx(&sid.as_bytes()), "output_digest": hx(digest) } },
    ]));
    let [app0, app_done, app_other, pinned] = <[Vec<u8>; 4]>::try_from(r).unwrap();
    for a in [&app0, &app_done, &app_other] {
        w.labels.insert(a.clone(), verify_labels(a, 0, &LOG_NAMES));
    }
    // (redeem, successor, pushes, outpoint, id): two applications that expect the digest, one that expects another.
    let mut apps: Vec<(Vec<u8>, Vec<u8>, Vec<u8>, TransactionOutpoint, Hash)> = vec![];
    for (i, (redeem, next, pushes)) in
        [(&app0, &app_done, &record), (&app0, &app_done, &record), (&app0, &app_other, &record_other), (&pinned, &pinned, &claim)]
            .into_iter()
            .enumerate()
    {
        let (at, id) = w.covenant(10 + i as u16, redeem, APP_VALUE);
        apps.push((redeem.clone(), next.clone(), pushes.clone(), at, id));
    }
    let target = apps[0].4;
    let mut wrong_meta = receipt_state(digest, &target.as_bytes());
    if !lean {
        wrong_meta["version"] = json!(2);
    }
    let of = |d: &[u8], t: Hash| json!({ "op": "redeem", "actor": "Receipt", "state": receipt_state(d, &t.as_bytes()) });
    let r = agx.ask(json!([
        of(digest, target),
        of(digest, apps[1].4),
        of(&other_digest, target),
        of(digest, sid),
        of(digest, apps[3].4),
        { "op": "redeem", "actor": "Receipt", "state": wrong_meta },
    ]));
    let [receipt, receipt2, receipt_other, receipt_self, receipt_pinned, receipt_meta] = <[Vec<u8>; 6]>::try_from(r).unwrap();
    for r in [&receipt, &receipt2, &receipt_pinned] {
        let n: Vec<&str> = std::iter::once("argument width").chain(RECEIPT_TAIL).collect();
        w.labels.insert(r.clone(), verify_labels(r, 0, &n));
    }

    let payload_for = |digest: &[u8], target: Hash, from: &[u8]| {
        let mut p = from.to_vec();
        p[..32].copy_from_slice(digest);
        p[32..64].copy_from_slice(&target.as_bytes());
        p
    };
    let payload = payload_for(digest, target, &built.payload);
    let pays = RECEIPT_VALUE + FEE;
    let payer = if companion { pay_to_script_hash_script(&verifier) } else { wallet_spk() };
    let (coin, coin2, coin3) = (w.coin(2, pays, payer.clone()), w.coin(3, pays, payer.clone()), w.coin(4, pays, payer));
    let serve_at =
        |slot_at: TransactionOutpoint, coin: TransactionOutpoint, pushes: &[u8], payload: &[u8], outputs: Vec<TransactionOutput>| {
            let inputs = match companion {
                true => vec![input_with(slot_at, pushes, &slot), input_with(coin, &built.sig, &verifier)],
                false => vec![
                    input_with(slot_at, &[pushes, &built.sig].concat(), &slot),
                    TransactionInput::new_with_compute_budget(coin, vec![], u64::MAX, 0),
                ],
            };
            new_tx(inputs, outputs, payload.to_vec())
        };
    let serve = |payload: &[u8], outputs: Vec<TransactionOutput>| serve_at(slot_at, coin, &serve_pushes, payload, outputs);
    let slot_out = || covenant_output(VALUE, &slot, 0, sid);
    let rcpt_out = |r: &[u8]| covenant_output(RECEIPT_VALUE, r, 0, sid);
    let good = || vec![slot_out(), rcpt_out(&receipt)];

    println!(
        "ARG {layout}: slot script {} B ({} B compiled from Argent), verifier script {} B, payload {} B, receipt script {} B, application script {} B / {} B, slot pushes {} B, sibling-length pushes {} B",
        slot.len(),
        slot_code.len(),
        verifier.len(),
        payload.len(),
        receipt.len(),
        app0.len(),
        pinned.len(),
        serve_pushes.len(),
        built.sig.len()
    );
    println!("ARG {layout}: compiled slot {}", hx(&slot_code));
    let mut tx = serve(&payload, good());
    let o = w.run(&mut tx);
    assert!(o.context.is_none() && o.inputs.iter().all(|r| r.is_ok()), "{layout}: {:?} {:?}", o.context, o.inputs);
    w.within_budgets(&tx);
    show(&format!("argent {layout} verify + receipt"), &o.mass);
    parts(layout, "serve", &tx, &o);
    assert!(tx.inputs.iter().all(|i| i.signature_script.len() <= MAINNET_PARAMS.max_signature_script_len));

    let mut after = World { l: w.l.clone(), labels: w.labels.clone() };
    after.accept(&tx);
    let receipt_at = TransactionOutpoint::new(tx.id(), 1);
    {
        let p = payload_for(digest, apps[1].4, &payload);
        let mut again =
            serve_at(TransactionOutpoint::new(tx.id(), 0), coin2, &serve_pushes, &p, vec![slot_out(), rcpt_out(&receipt2)]);
        let o = after.run(&mut again);
        assert!(o.inputs.iter().all(|r| r.is_ok()), "{:?}", o.inputs);
        after.within_budgets(&again);
        println!("ARG {layout}: the recreated slot served a second request for another target");
        show(&format!("argent {layout} second request"), &o.mass);
    }
    type App = (Vec<u8>, Vec<u8>, Vec<u8>, TransactionOutpoint, Hash);
    let consume = |at: TransactionOutpoint, redeem: &[u8], stmt: &[u8], apps: &[&App]| {
        let mut inputs = vec![input_with(at, stmt, redeem)];
        let mut outputs = vec![TransactionOutput::new(RECEIPT_VALUE - FEE, wallet_spk())];
        for (i, (r, next, pushes, at, id)) in apps.iter().enumerate() {
            inputs.push(input_with(*at, pushes, r));
            outputs.push(covenant_output(APP_VALUE, next, i as u16 + 1, *id));
        }
        new_tx(inputs, outputs, vec![])
    };
    let mut c = consume(receipt_at, &receipt, &stmt, &[&apps[0]]);
    let o = after.run(&mut c);
    assert!(o.inputs.iter().all(|r| r.is_ok()), "{:?}", o.inputs);
    after.within_budgets(&c);
    show(&format!("argent {layout} consume"), &o.mass);
    parts(layout, "consume", &c, &o);
    {
        let mut world = World { l: w.l.clone(), labels: w.labels.clone() };
        let mut t = serve(&payload_for(digest, apps[3].4, &payload), vec![slot_out(), rcpt_out(&receipt_pinned)]);
        assert!(world.run(&mut t).inputs.iter().all(|r| r.is_ok()));
        world.accept(&t);
        let mut c = consume(TransactionOutpoint::new(t.id(), 1), &receipt_pinned, &stmt, &[&apps[3]]);
        let o = world.run(&mut c);
        assert!(o.inputs.iter().all(|r| r.is_ok()), "{:?}", o.inputs);
        show(&format!("argent {layout} consume, digest pinned in the application"), &o.mass);
    }
    if std::env::var("RCPT_NEG").is_ok_and(|v| v == "0") {
        return;
    }

    // --- rejections: (input that must refuse, where); every other input must accept.
    let mut n = 0;
    let names = slot_names(companion);
    let mut reject = |w: &World, name: &str, mut tx: Transaction, input: usize, want: &str| {
        let o = w.run(&mut tx);
        assert!(o.context.is_none(), "{name}: {:?}", o.context);
        let (err, at) = o.inputs[input].clone().expect_err(&format!("{layout} {name}: accepted"));
        println!("ARG-NEG {layout} | {name} | input {input} | {at} | {err}");
        match want {
            "verifier" => assert!(at != "final stack" && !names.contains(&at.as_str()), "{name}: stopped at {at}"),
            _ => assert_eq!(at, want, "{name}"),
        }
        for (i, r) in o.inputs.iter().enumerate().filter(|(i, _)| *i != input) {
            assert!(r.is_ok(), "{name}: input {i} also failed: {r:?}");
        }
        n += 1;
    };
    let v_in = companion as usize;
    let (len, q0) = (payload.len(), b.onetx_layout.0);
    let mut spots = vec![
        ("setup data", 64 + 40),
        ("first query data", q0 + 40),
        ("middle", q0 + (len - q0) / 2),
        ("three quarters", q0 + (len - q0) / 4 * 3),
        ("last bytes", len - 40),
    ];
    spots.extend(b.pow_offsets.iter().map(|&(n, o)| (n, o)));
    spots.extend(b.round_pow_offsets.iter().map(|&o| ("round proof-of-work nonce", o)));
    for (what, at) in spots {
        let mut p = payload.clone();
        p[at] ^= 1;
        reject(&w, &format!("tampered proof: {what}"), serve(&p, good()), v_in, "verifier");
    }
    let two = "two outputs authorized by the slot";
    reject(&w, "receipt with a different digest", serve(&payload, vec![slot_out(), rcpt_out(&receipt_other)]), 0, "receipt script");
    reject(
        &w,
        "different digest in payload and receipt",
        serve(&payload_for(&other_digest, target, &payload), vec![slot_out(), rcpt_out(&receipt_other)]),
        v_in,
        "verifier",
    );
    reject(&w, "receipt for another target", serve(&payload, vec![slot_out(), rcpt_out(&receipt2)]), 0, "receipt script");
    if !lean {
        reject(&w, "receipt with another version", serve(&payload, vec![slot_out(), rcpt_out(&receipt_meta)]), 0, "receipt script");
    }
    reject(
        &w,
        "target is the service itself",
        serve(&payload_for(digest, sid, &payload), vec![slot_out(), rcpt_out(&receipt_self)]),
        0,
        "target is not the service",
    );
    reject(&w, "slot not recreated (one service output)", serve(&payload, vec![rcpt_out(&receipt)]), 0, two);
    reject(
        &w,
        "slot not recreated (two receipts)",
        serve(&payload, vec![covenant_output(VALUE, &receipt, 0, sid), rcpt_out(&receipt)]),
        0,
        "slot script",
    );
    reject(
        &w,
        "slot recreated with another script",
        serve(&payload, vec![covenant_output(VALUE, &[OpTrue], 0, sid), rcpt_out(&receipt)]),
        0,
        "slot script",
    );
    for (what, v) in [("lower", VALUE - 1), ("higher", VALUE + 1)] {
        let out = vec![covenant_output(v, &slot, 0, sid), rcpt_out(&receipt)];
        reject(&w, &format!("slot value 1 sompi {what}"), serve(&payload, out), 0, "slot value");
    }
    let half = |r: &[u8]| covenant_output(RECEIPT_VALUE / 2, r, 0, sid);
    reject(&w, "second receipt", serve(&payload, vec![slot_out(), half(&receipt), half(&receipt)]), 0, two);
    let (foreign_at, foreign_id) = w.covenant(30, &[OpTrue], VALUE);
    let mut t = serve(&payload, vec![slot_out(), covenant_output(RECEIPT_VALUE, &receipt, 2, foreign_id)]);
    t.inputs.push(spend(foreign_at, &[OpTrue]));
    reject(&w, "receipt under another covenant id", t, 0, two);
    let mut plain = rcpt_out(&receipt);
    plain.covenant = None;
    reject(&w, "receipt without a covenant", serve(&payload, vec![slot_out(), plain]), 0, two);
    // A second slot of the same service beside the first: one proof would yield two receipts.
    {
        let mut two_slots = World { l: w.l.clone(), labels: w.labels.clone() };
        let twin = two_slots.coin(33, VALUE, pay_to_script_hash_script(&slot));
        two_slots.l.utxos.get_mut(&twin).unwrap().covenant_id = Some(sid);
        let mut t = serve(&payload, good());
        let extra = serve_at(twin, coin3, &serve_pushes, &payload, vec![]);
        t.inputs.extend(extra.inputs);
        t.outputs.extend([covenant_output(VALUE, &slot, 2, sid), covenant_output(RECEIPT_VALUE, &receipt, 2, sid)]);
        let o = two_slots.run(&mut t);
        for i in [0, 2] {
            assert_eq!(o.inputs[i].clone().unwrap_err().1, "exactly two service outputs");
        }
        assert!(o.inputs[1].is_ok() && o.inputs[3].is_ok());
        println!("ARG-NEG {layout} | two slots of the service on one proof | inputs 0 and 2 | exactly two service outputs");
    }
    // The receipt code is a witness that the slot checks against the template hash in its state.
    {
        let code = &receipt[receipt.len() - 20..];
        let at = serve_pushes.windows(20).position(|w| w == code).unwrap();
        let mut pushes = serve_pushes.clone();
        pushes[at + 18] ^= 1;
        let mut other = receipt.clone();
        let end = other.len() - 2;
        other[end] ^= 1;
        reject(
            &w,
            "receipt with other code, in the witness and the output",
            serve_at(slot_at, coin, &pushes, &payload, vec![slot_out(), rcpt_out(&other)]),
            0,
            "receipt template",
        );
    }
    let app = &apps[2];
    assert_eq!(serve_pushes[0], OpFalse);
    for (what, first, want) in [
        ("forged statement on the slot entry", [&forged[..71], &serve_pushes[1..]].concat(), "empty statement"),
        ("forged statement before the empty push", [&forged[..71], &serve_pushes].concat(), "leading push is the statement"),
    ] {
        let mut t = serve_at(slot_at, coin, &first, &payload, good());
        t.outputs.push(covenant_output(APP_VALUE, &app.1, t.inputs.len() as u16, app.4));
        t.inputs.push(input_with(app.3, &app.2, &app.0));
        reject(&w, what, t, 0, want);
    }
    if companion {
        let fake = w.coin(31, pays, pay_to_script_hash_script(&[OpTrue]));
        let mut t = serve(&payload, good());
        t.inputs[1] = spend(fake, &[OpTrue]);
        reject(&w, "another script in the verifier input", t, 0, "verifier script");
    }

    // Consumer side.
    let a = &after;
    reject(a, "consumer with a different digest", consume(receipt_at, &receipt, &stmt, &[&apps[0], &apps[2]]), 2, "service statement");
    {
        let mut t = consume(receipt_at, &receipt, &forged, &[&apps[0], &apps[2]]);
        let o = a.run(&mut t);
        let at = |i: usize| o.inputs[i].clone().map_err(|e| e.1);
        assert_eq!(at(0).unwrap_err(), "certified digest");
        assert_eq!(at(1).unwrap_err(), "service statement");
        assert!(at(2).is_ok());
        println!(
            "ARG-NEG {layout} | receipt spent with a forged statement | input 0 | certified digest | the deceived application input accepts, the receipt refuses"
        );
    }
    reject(a, "receipt spent with another application only", consume(receipt_at, &receipt, &stmt, &[&apps[1]]), 0, "target co-spent");
    reject(a, "receipt spent alone", consume(receipt_at, &receipt, &stmt, &[]), 0, "target co-spent");
    let mut t = consume(receipt_at, &receipt, &stmt, &[&apps[0]]);
    t.outputs[0] = covenant_output(RECEIPT_VALUE - FEE, &receipt, 0, sid);
    reject(a, "receipt authorizes a new service output", t, 0, "no outputs");
    let mut fake_world = World { l: after.l.clone(), labels: after.labels.clone() };
    let (fake_at, _) = fake_world.covenant(32, &receipt, RECEIPT_VALUE);
    reject(&fake_world, "receipt issued by another covenant", consume(fake_at, &receipt, &stmt, &[&apps[0]]), 1, "one service input");
    println!("ARG {layout}: {} rejections, each at the intended check", n + 2);
}
