use kaspa_consensus_core::{
    hashing::{
        sighash::{SigHashReusedValuesUnsync, calc_schnorr_signature_hash},
        sighash_type::SIG_HASH_ALL,
    },
    mass::ScriptUnits,
    tx::{
        MutableTransaction, PopulatedTransaction, ScriptPublicKey, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
        TransactionOutput, UtxoEntry, VerifiableTransaction,
    },
};
use kaspa_txscript_errors::TxScriptError;
use std::time::{Duration, Instant};

use crate::{
    EngineCtx, EngineFlags, TxScriptEngine,
    caches::Cache,
    covenants::CovenantsContext,
    estimate_script_units_upper_bound, estimate_script_units_upper_bound_with_flags, get_pq_sig_script_units_upper_bound,
    get_sig_op_count, get_sig_op_count_with_flags,
    opcodes::codes::{
        Op1, Op2, Op16, OpAdd, OpCheckSigPq, OpCheckSigPqVerify, OpData1, OpDup, OpEndIf, OpFalse, OpIf, OpNot, OpNumEqual, OpSwap,
        OpTrue,
    },
    pay_to_script_hash_script, pay_to_script_hash_signature_script,
    pq_signatures::{PqSignatureError, compute_pq_sig_cost, tags::PqSigTag},
    script_builder::ScriptBuilder,
};

const SHRINCS: PqSigTag = PqSigTag::ShrincsStateless;
const SLH_DSA: PqSigTag = PqSigTag::SlhDsaSha2_128_24;

/// Stateless SHRINCS signatures by the SHRINCS reference implementation over the signature hashes of the
/// transactions below; the header of the fixture file states their source.
const SHRINCS_FIXTURE: &str = include_str!("test-data/shrincs_opcode_signatures.txt");

/// SLH-DSA-SHA2-128-24 signatures by the kaspa-pqv signer over the signature hashes of the transactions
/// below; the header of the fixture file states their source.
const SLH_DSA_FIXTURE: &str = include_str!("test-data/slh_dsa_sha2_128_24_opcode_signatures.txt");

fn fixture_field(fixture: &str, name: &str) -> Vec<u8> {
    let line = fixture.lines().find_map(|line| line.strip_prefix(name).and_then(|rest| rest.strip_prefix('='))).expect(name);
    crate::hex::decode(line).expect("fixture hex")
}

/// The fixture signature `name` with the SIG_HASH_ALL type byte appended, checked to sign the signature
/// hash of `tx`.
fn fixture_sig(fixture: &str, name: &str, tx: &MutableTransaction<Transaction>) -> Vec<u8> {
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_hash = calc_schnorr_signature_hash(&tx.as_verifiable(), 0, SIG_HASH_ALL, &reused_values);
    assert_eq!(
        sig_hash.as_bytes().to_vec(),
        fixture_field(fixture, &format!("{name}_sighash")),
        "{name}: the fixture signs another signature hash"
    );
    [fixture_field(fixture, &format!("{name}_sig")), vec![SIG_HASH_ALL.to_u8()]].concat()
}

fn shrincs_field(name: &str) -> Vec<u8> {
    fixture_field(SHRINCS_FIXTURE, name)
}

fn shrincs_sig(name: &str, tx: &MutableTransaction<Transaction>) -> Vec<u8> {
    fixture_sig(SHRINCS_FIXTURE, name, tx)
}

fn slh_dsa_pk() -> Vec<u8> {
    fixture_field(SLH_DSA_FIXTURE, "pk")
}

fn slh_dsa_sig(name: &str, tx: &MutableTransaction<Transaction>) -> Vec<u8> {
    fixture_sig(SLH_DSA_FIXTURE, name, tx)
}

/// The SLH-DSA-SHA2-128-24 kaspa-pqv vector: a well-formed signature over a message that is not a
/// transaction signature hash.
fn slh_dsa_vector() -> (Vec<u8>, Vec<u8>) {
    let fixture = include_str!("test-data/slh_dsa_sha2_128_24_kaspa_pqv.txt");
    let field = |name: &str| crate::hex::decode(fixture.lines().find_map(|line| line.strip_prefix(name)).expect(name)).unwrap();
    (field("pk="), [field("sig="), vec![SIG_HASH_ALL.to_u8()]].concat())
}

fn pq_flags() -> EngineFlags {
    EngineFlags { pq_signatures_enabled: true, ..Default::default() }
}

fn spending_tx(lock_time: u64, entry: &UtxoEntry) -> MutableTransaction<Transaction> {
    let input = TransactionInput::new_with_compute_budget(TransactionOutpoint::new(TransactionId::default(), 0), vec![], 0, u16::MAX);
    let output = TransactionOutput::new(entry.amount - 1_000, ScriptPublicKey::from_vec(0, vec![OpTrue]));
    let mut tx = MutableTransaction::new(Transaction::new(1, vec![input], vec![output], lock_time, Default::default(), 0, vec![]));
    tx.entries = vec![Some(entry.clone())];
    tx
}

fn execute_input(
    tx: &MutableTransaction<Transaction>,
    flags: EngineFlags,
    script_units_limit: ScriptUnits,
) -> Result<ScriptUnits, TxScriptError> {
    let tx = tx.as_verifiable();
    let entry = tx.utxo(0).expect("populated entry");
    let sig_cache = Cache::new(10_000);
    let reused_values = SigHashReusedValuesUnsync::new();
    let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
        &tx,
        &tx.inputs()[0],
        0,
        entry,
        EngineCtx::new(&sig_cache).with_reused(&reused_values),
        flags,
        script_units_limit,
    );
    vm.execute()?;
    Ok(vm.used_script_units())
}

/// Executes `tx` with the signature script `sig_script`, PQ signatures enabled and no script unit limit.
fn spend(tx: &MutableTransaction<Transaction>, sig_script: Vec<u8>) -> Result<ScriptUnits, TxScriptError> {
    let mut tx = tx.clone();
    tx.tx.inputs[0].signature_script = sig_script;
    execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX))
}

fn checksig_script(pk: &[u8], tag: u8, verify: bool) -> Vec<u8> {
    let mut builder = ScriptBuilder::new();
    builder.add_data(pk).unwrap().add_data(&[tag]).unwrap();
    if verify {
        builder.add_op(OpCheckSigPqVerify).unwrap().add_op(OpTrue).unwrap();
    } else {
        builder.add_op(OpCheckSigPq).unwrap();
    }
    builder.drain()
}

fn sig_push(sig: &[u8]) -> Vec<u8> {
    ScriptBuilder::new().add_data(sig).unwrap().drain()
}

/// A plain script-public-key input spending `<pk> <tag> OpCheckSigPq` (or `OpCheckSigPqVerify OpTrue`).
fn plain_input(pk: &[u8], tag: u8, verify: bool, lock_time: u64) -> MutableTransaction<Transaction> {
    let spk = ScriptPublicKey::new(0, checksig_script(pk, tag, verify).into());
    spending_tx(lock_time, &UtxoEntry::new(100_000, spk, 0, false, None))
}

/// A 2-of-3 redeem script composed from OpCheckSigPq, over keys given as `(public key, tag)`. Each check
/// consumes the signature on top of the stack, OpSwap brings the next signature up, and the results are
/// summed. A key holder who does not sign leaves an empty push, which yields false without a signature check.
fn multisig_2_of_3_script(keys: [(&[u8], u8); 3]) -> Vec<u8> {
    let mut builder = ScriptBuilder::new();
    for (i, (pk, tag)) in keys.iter().rev().enumerate() {
        if i > 0 {
            builder.add_op(OpSwap).unwrap();
        }
        builder.add_data(pk).unwrap().add_data(&[*tag]).unwrap().add_op(OpCheckSigPq).unwrap();
        if i > 0 {
            builder.add_op(OpAdd).unwrap();
        }
    }
    builder.add_op(Op2).unwrap().add_op(OpNumEqual).unwrap();
    builder.drain()
}

/// A signature script for a [`multisig_2_of_3_script`] redeem script: signature pushes in key order, with an
/// empty push for a key that does not sign. The last push is checked against the last key.
fn multisig_sig_script(redeem_script: &[u8], slots: [Option<&Vec<u8>>; 3]) -> Vec<u8> {
    let mut builder = ScriptBuilder::new();
    for slot in slots {
        builder.add_data(slot.map_or(&[][..], |sig| sig.as_slice())).unwrap();
    }
    pay_to_script_hash_signature_script(redeem_script.to_vec(), builder.drain()).unwrap()
}

#[test]
fn test_checksigpq_plain_script() {
    let pk = shrincs_field("pk_a");
    for (verify, name) in [(false, "plain"), (true, "plain_verify")] {
        let tx = plain_input(&pk, SHRINCS as u8, verify, 0);
        let sig = shrincs_sig(name, &tx);
        assert_eq!(spend(&tx, sig_push(&sig)).map(|_| ()), Ok(()), "{name}");

        // The same signature on a transaction with a different signature hash fails.
        let other = plain_input(&pk, SHRINCS as u8, verify, 1);
        let expected = if verify { TxScriptError::VerifyError } else { TxScriptError::EvalFalse };
        assert_eq!(spend(&other, sig_push(&sig)), Err(expected), "{name}");
    }
}

#[test]
fn test_checksigpq_p2sh() {
    let redeem_script = checksig_script(&shrincs_field("pk_a"), SHRINCS as u8, false);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);
    let tx = spending_tx(0, &entry);
    let sig = shrincs_sig("p2sh", &tx);
    let sig_script = pay_to_script_hash_signature_script(redeem_script, sig_push(&sig)).unwrap();
    assert_eq!(spend(&tx, sig_script.clone()).map(|_| ()), Ok(()));
    assert_eq!(spend(&spending_tx(1, &entry), sig_script), Err(TxScriptError::EvalFalse));
}

#[test]
fn test_checksigpq_multisig_2_of_3() {
    let pks = [shrincs_field("pk_a"), shrincs_field("pk_b"), shrincs_field("pk_c")];
    let redeem_script = multisig_2_of_3_script([(&pks[0], SHRINCS as u8), (&pks[1], SHRINCS as u8), (&pks[2], SHRINCS as u8)]);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);
    let tx = spending_tx(0, &entry);
    let sigs = ["multisig_a", "multisig_b", "multisig_c"].map(|name| shrincs_sig(name, &tx));

    let spend_with = |slots: [Option<&Vec<u8>>; 3]| spend(&tx, multisig_sig_script(&redeem_script, slots));

    // Any two of the three keys spend, and an empty slot is not charged a signature check.
    for slots in
        [[Some(&sigs[0]), Some(&sigs[1]), None], [Some(&sigs[0]), None, Some(&sigs[2])], [None, Some(&sigs[1]), Some(&sigs[2])]]
    {
        let used = spend_with(slots).unwrap();
        assert!(used >= ScriptUnits(2 * SHRINCS.cost().0), "used {used:?}");
        assert!(used < ScriptUnits(3 * SHRINCS.cost().0), "used {used:?}");
    }

    // One signature, or a valid signature in the wrong key's slot, does not reach the threshold.
    assert_eq!(spend_with([Some(&sigs[0]), None, None]), Err(TxScriptError::EvalFalse));
    assert_eq!(spend_with([Some(&sigs[0]), Some(&sigs[0]), None]), Err(TxScriptError::EvalFalse));

    // The static estimate charges every OpCheckSigPq in the redeem script, signed or not.
    let sig_script = pay_to_script_hash_signature_script(redeem_script.clone(), vec![]).unwrap();
    let estimate =
        get_pq_sig_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &entry.script_public_key);
    assert_eq!(estimate, ScriptUnits(3 * SHRINCS.cost().0));
}

#[test]
fn test_checksigpq_disabled_behaves_as_unassigned_opcode() {
    let pk = shrincs_field("pk_a");
    let disabled = EngineFlags::default();
    // The error string is the one the unassigned opcodes 0xdb and 0xdc have always produced.
    for (verify, name, opcode) in [(false, "plain", "0xdb"), (true, "plain_verify", "0xdc")] {
        let mut tx = plain_input(&pk, SHRINCS as u8, verify, 0);
        tx.tx.inputs[0].signature_script = sig_push(&shrincs_sig(name, &tx));
        let expected = TxScriptError::InvalidOpcode(format!("Opcode<{opcode}>{{ data:[] }}"));
        assert_eq!(execute_input(&tx, disabled, ScriptUnits(u64::MAX)), Err(expected));
    }

    // In a branch that is not executed, the opcodes are skipped like any other unassigned opcode.
    for flags in [disabled, pq_flags()] {
        let spk = ScriptPublicKey::new(0, vec![OpFalse, OpIf, OpCheckSigPq, OpCheckSigPqVerify, OpEndIf, OpTrue].into());
        let tx = spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None));
        assert_eq!(execute_input(&tx, flags, ScriptUnits(u64::MAX)).map(|_| ()), Ok(()));
    }
}

#[test]
fn test_checksigpq_tag_errors() {
    let pk = shrincs_field("pk_a");
    let run = |script: Vec<u8>| {
        let spk = ScriptPublicKey::new(0, script.into());
        spend(&spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None)), sig_push(&[1; 8]))
    };

    // Every tag other than 0x10 and 0x20 is unknown.
    for unknown in [0x01, 0x0c, 0x11, 0x15, 0x1f, 0x21, 0x7f, 0xff] {
        assert_eq!(run(checksig_script(&pk, unknown, false)), Err(PqSignatureError::UnknownTag(unknown).into()), "{unknown:#04x}");
    }

    let mut missing_tag = ScriptBuilder::new();
    missing_tag.add_data(&pk).unwrap().add_op(OpFalse).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(missing_tag.drain()), Err(PqSignatureError::MissingTag.into()));

    let mut long_tag = ScriptBuilder::new();
    long_tag.add_data(&pk).unwrap().add_data(&[0x20, 0x00]).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(long_tag.drain()), Err(PqSignatureError::InvalidTagLength(2).into()));

    // A small-integer opcode pushes the same single byte as a one-byte data push: Op16 selects tag 0x10.
    let mut small_int_tag = ScriptBuilder::new();
    small_int_tag.add_data(&pk[..32]).unwrap().add_op(Op16).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(small_int_tag.drain()), Err(PqSignatureError::InvalidSignatureLength(7, SLH_DSA.signature_len()).into()));
}

#[test]
fn test_checksigpq_malformed_inputs() {
    let pk = shrincs_field("pk_a");
    let tx = plain_input(&pk, SHRINCS as u8, false, 0);
    let sig = shrincs_sig("plain", &tx);
    let (body, hash_type) = sig.split_at(sig.len() - 1);
    let with_hash_type = |body: &[u8]| sig_push(&[body, hash_type].concat());

    // An empty signature pushes false, like OpCheckSig.
    let spk = ScriptPublicKey::new(0, [checksig_script(&pk, SHRINCS as u8, false), vec![OpNot]].concat().into());
    let empty_sig = spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None));
    assert_eq!(spend(&empty_sig, vec![OpFalse]).map(|_| ()), Ok(()));

    // Signature lengths other than 5,777 bytes (plus the hash type byte) are errors.
    for body_len in [0, 1, body.len() - 1, body.len() + 1] {
        let mut malformed = body.to_vec();
        malformed.resize(body_len, 0);
        assert_eq!(
            spend(&tx, with_hash_type(&malformed)),
            Err(PqSignatureError::InvalidSignatureLength(body_len, 5_777).into()),
            "{body_len}"
        );
    }

    // Any indicator other than the stateless one is an error, and so is a stateful signature of the SHRINCS
    // reference vectors, which does not have the stateless length.
    for indicator in [0x00, 0x01, 0xfd, 0xfe] {
        let mut wrong_indicator = body.to_vec();
        wrong_indicator[0] = indicator;
        assert_eq!(
            spend(&tx, with_hash_type(&wrong_indicator)),
            Err(PqSignatureError::UnsupportedSignatureIndicator(indicator).into())
        );
    }
    let stateful = shrincs_field("stateful_sig");
    assert_ne!(stateful[0], 0xff);
    assert_eq!(spend(&tx, with_hash_type(&stateful)), Err(PqSignatureError::InvalidSignatureLength(stateful.len(), 5_777).into()));

    // A tampered pk_seed, sl_root or sf_root fails; a public key of another length is an error.
    for offset in [0, 16, 32, 47] {
        let mut wrong_pk = pk.clone();
        wrong_pk[offset] ^= 0x01;
        assert_eq!(spend(&plain_input(&wrong_pk, SHRINCS as u8, false, 0), sig_push(&sig)), Err(TxScriptError::EvalFalse));
    }
    for pk_len in [32, 47, 49] {
        let mut bad_pk = pk.clone();
        bad_pk.resize(pk_len, 0);
        assert_eq!(
            spend(&plain_input(&bad_pk, SHRINCS as u8, false, 0), sig_push(&sig)),
            Err(PqSignatureError::InvalidPublicKeyLength(pk_len, 48).into())
        );
    }

    // An invalid hash type byte is an error, as for OpCheckSig.
    let mut bad_hash_type = sig.clone();
    *bad_hash_type.last_mut().unwrap() = 0x55;
    assert_eq!(spend(&tx, sig_push(&bad_hash_type)), Err(TxScriptError::InvalidSigHashType(0x55)));
}

#[test]
fn test_checksigpq_slh_dsa_sha2_128_24() {
    // The kaspa-pqv signature is well formed under tag 0x10 but signs another message, so it fails.
    let (pk, sig) = slh_dsa_vector();
    let tx = plain_input(&pk, SLH_DSA as u8, false, 0);
    assert_eq!(spend(&tx, sig_push(&sig)), Err(TxScriptError::EvalFalse));
    let tx_verify = plain_input(&pk, SLH_DSA as u8, true, 0);
    assert_eq!(spend(&tx_verify, sig_push(&sig)), Err(TxScriptError::VerifyError));

    // Lengths are checked against the tag: other lengths, or the key and signature of the other tag.
    let (body, hash_type) = sig.split_at(sig.len() - 1);
    for body_len in [body.len() - 1, body.len() + 1] {
        let mut malformed = body.to_vec();
        malformed.resize(body_len, 0);
        malformed.extend_from_slice(hash_type);
        assert_eq!(spend(&tx, sig_push(&malformed)), Err(PqSignatureError::InvalidSignatureLength(body_len, 3_856).into()));
    }
    assert_eq!(
        spend(&plain_input(&pk, SHRINCS as u8, false, 0), sig_push(&sig)),
        Err(PqSignatureError::InvalidPublicKeyLength(32, 48).into())
    );
    let shrincs_pk = shrincs_field("pk_a");
    let shrincs_sig = shrincs_sig("plain", &plain_input(&shrincs_pk, SHRINCS as u8, false, 0));
    assert_eq!(
        spend(&plain_input(&shrincs_pk, SLH_DSA as u8, false, 0), sig_push(&shrincs_sig)),
        Err(PqSignatureError::InvalidPublicKeyLength(48, 32).into())
    );
    let mut pk_and_sig_of_0x10_under_0x20 = plain_input(&[pk.as_slice(), &[0; 16]].concat(), SHRINCS as u8, false, 0);
    pk_and_sig_of_0x10_under_0x20.tx.inputs[0].signature_script = sig_push(&sig);
    assert_eq!(
        execute_input(&pk_and_sig_of_0x10_under_0x20, pq_flags(), ScriptUnits(u64::MAX)),
        Err(PqSignatureError::InvalidSignatureLength(3_856, 5_777).into())
    );
}

#[test]
fn test_checksigpq_slh_dsa_sha2_128_24_plain_script() {
    let pk = slh_dsa_pk();
    for (verify, name) in [(false, "plain"), (true, "plain_verify")] {
        let tx = plain_input(&pk, SLH_DSA as u8, verify, 0);
        let sig = slh_dsa_sig(name, &tx);
        let used = spend(&tx, sig_push(&sig)).unwrap();
        assert!(used >= SLH_DSA.cost() && used.0 - SLH_DSA.cost().0 < SLH_DSA.cost().0, "{name}: used {used:?}");

        // The same signature on a transaction with a different signature hash fails.
        let other = plain_input(&pk, SLH_DSA as u8, verify, 1);
        let expected = if verify { TxScriptError::VerifyError } else { TxScriptError::EvalFalse };
        assert_eq!(spend(&other, sig_push(&sig)), Err(expected), "{name}");
    }
}

#[test]
fn test_checksigpq_slh_dsa_sha2_128_24_p2sh() {
    let redeem_script = checksig_script(&slh_dsa_pk(), SLH_DSA as u8, false);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);
    let tx = spending_tx(0, &entry);
    let sig = slh_dsa_sig("p2sh", &tx);
    let sig_script = pay_to_script_hash_signature_script(redeem_script, sig_push(&sig)).unwrap();
    assert_eq!(spend(&tx, sig_script.clone()).map(|_| ()), Ok(()));
    assert_eq!(spend(&spending_tx(1, &entry), sig_script), Err(TxScriptError::EvalFalse));
}

/// A 2-of-3 multisig over one SLH-DSA-SHA2-128-24 key and SHRINCS keys A and B.
#[test]
fn test_checksigpq_multisig_2_of_3_mixed_tags() {
    let (slh_dsa_pk, pk_a, pk_b) = (slh_dsa_pk(), shrincs_field("pk_a"), shrincs_field("pk_b"));
    let redeem_script = multisig_2_of_3_script([(&slh_dsa_pk, SLH_DSA as u8), (&pk_a, SHRINCS as u8), (&pk_b, SHRINCS as u8)]);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);
    let tx = spending_tx(0, &entry);
    let sigs = [slh_dsa_sig("multisig", &tx), shrincs_sig("mixed_multisig_a", &tx), shrincs_sig("mixed_multisig_b", &tx)];
    let costs = [SLH_DSA.cost(), SHRINCS.cost(), SHRINCS.cost()];

    // Any two of the three keys spend, and only the two signed slots are charged a signature check.
    for signers in [[0, 1], [0, 2], [1, 2]] {
        let slots: [Option<&Vec<u8>>; 3] = std::array::from_fn(|i| signers.contains(&i).then_some(&sigs[i]));
        let used = spend(&tx, multisig_sig_script(&redeem_script, slots)).unwrap();
        let charged = costs[signers[0]].0 + costs[signers[1]].0;
        assert!(used.0 >= charged && used.0 - charged < SLH_DSA.cost().0, "{signers:?}: used {used:?}");

        // The same signatures on a transaction with a different signature hash fail.
        assert_eq!(spend(&spending_tx(1, &entry), multisig_sig_script(&redeem_script, slots)), Err(TxScriptError::EvalFalse));
    }

    // One signature does not reach the threshold, and neither does a valid signature in another key's slot.
    for (i, sig) in sigs.iter().enumerate() {
        let slots: [Option<&Vec<u8>>; 3] = std::array::from_fn(|j| (i == j).then_some(sig));
        assert_eq!(spend(&tx, multisig_sig_script(&redeem_script, slots)), Err(TxScriptError::EvalFalse), "{i}");
    }
    assert_eq!(spend(&tx, multisig_sig_script(&redeem_script, [Some(&sigs[0]), Some(&sigs[2]), None])), Err(TxScriptError::EvalFalse));
    // The SLH-DSA signature in a SHRINCS slot has the wrong length for that tag.
    assert_eq!(
        spend(&tx, multisig_sig_script(&redeem_script, [None, Some(&sigs[1]), Some(&sigs[0])])),
        Err(PqSignatureError::InvalidSignatureLength(SLH_DSA.signature_len(), SHRINCS.signature_len()).into())
    );

    // The static estimate charges every OpCheckSigPq in the redeem script at its own tag's cost.
    let sig_script = pay_to_script_hash_signature_script(redeem_script.clone(), vec![]).unwrap();
    let estimate =
        get_pq_sig_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &entry.script_public_key);
    assert_eq!(estimate, ScriptUnits(costs.iter().map(|cost| cost.0).sum()));
}

#[test]
fn test_checksigpq_consumes_tag_cost() {
    let pk = shrincs_field("pk_a");
    let mut tx = plain_input(&pk, SHRINCS as u8, false, 0);
    tx.tx.inputs[0].signature_script = sig_push(&shrincs_sig("plain", &tx));

    let used = execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)).unwrap();
    // The rest is the ordinary cost of the pushes, far below the signature check.
    assert!(used >= SHRINCS.cost() && used.0 - SHRINCS.cost().0 < SHRINCS.cost().0, "used {used:?}, tag cost {:?}", SHRINCS.cost());
    let short = ScriptUnits(SHRINCS.cost().0 - 1);
    assert!(matches!(execute_input(&tx, pq_flags(), short), Err(TxScriptError::ExceededCommittedScriptUnits { .. })));
    assert_eq!(execute_input(&tx, pq_flags(), used).map(|_| ()), Ok(()));

    // An input that runs out of units does not reach verification, which is the only work it skips, so it
    // takes a fraction of the time of one that is verified. The fastest of several interleaved runs is compared.
    let (mut out_of_units, mut verified) = (Duration::MAX, Duration::MAX);
    for _ in 0..10 {
        for (limit, fastest) in [(short, &mut out_of_units), (used, &mut verified)] {
            let start = Instant::now();
            let _ = execute_input(&tx, pq_flags(), limit);
            *fastest = (*fastest).min(start.elapsed());
        }
    }
    assert!(out_of_units * 4 < verified, "out of units after {out_of_units:?}, verified after {verified:?}");

    // The cost is charged before verification: a signature that would fail runs out of units first.
    let (pk, sig) = slh_dsa_vector();
    let mut tx = plain_input(&pk, SLH_DSA as u8, false, 0);
    tx.tx.inputs[0].signature_script = sig_push(&sig);
    assert!(matches!(
        execute_input(&tx, pq_flags(), ScriptUnits(SLH_DSA.cost().0 - 1)),
        Err(TxScriptError::ExceededCommittedScriptUnits { .. })
    ));
    assert_eq!(execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)), Err(TxScriptError::EvalFalse));
}

#[test]
fn test_pq_sig_script_units_upper_bound() {
    let pk = shrincs_field("pk_a");
    let estimate = |spk: &ScriptPublicKey, sig_script: &[u8]| {
        get_pq_sig_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(sig_script, spk)
    };

    for tag in PqSigTag::ALL {
        for verify in [false, true] {
            let spk = ScriptPublicKey::new(0, checksig_script(&pk, tag as u8, verify).into());
            assert_eq!(estimate(&spk, &[]), tag.cost(), "{tag:?}");
        }
    }

    // Tags pushed by small-integer opcodes are read as well.
    let spk = ScriptPublicKey::new(0, vec![Op16, OpCheckSigPq, Op1, OpCheckSigPqVerify].into());
    assert_eq!(estimate(&spk, &[]), SLH_DSA.cost().saturating_add(compute_pq_sig_cost(0x01)));
    assert_eq!(compute_pq_sig_cost(0x01), PqSigTag::max_cost());

    // A tag the estimator cannot see statically is charged at the highest supported cost.
    for script in [vec![OpDup, OpCheckSigPq], vec![OpCheckSigPq], vec![OpData1, 0x7f, OpCheckSigPq], vec![OpFalse, OpCheckSigPq]] {
        assert_eq!(estimate(&ScriptPublicKey::new(0, script.into()), &[]), PqSigTag::max_cost());
    }

    // P2SH redeem scripts are scanned, and the flag-aware total estimate includes the signature checks.
    let redeem_script = checksig_script(&pk, SHRINCS as u8, true);
    let spk = pay_to_script_hash_script(&redeem_script);
    let sig_script = pay_to_script_hash_signature_script(redeem_script, vec![]).unwrap();
    assert_eq!(estimate(&spk, &sig_script), SHRINCS.cost());
    let flags = EngineFlags { sigop_script_units: ScriptUnits(100_000), pq_signatures_enabled: true };
    let base = estimate_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &spk, 100_000);
    let total =
        estimate_script_units_upper_bound_with_flags::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &spk, flags);
    assert_eq!(total, base.saturating_add(SHRINCS.cost()));
}

#[test]
fn test_script_units_estimate_without_pq_signatures_is_unchanged() {
    let pk = shrincs_field("pk_a");
    // The opcode bytes 0xdb..=0xde, as opcodes, after a tag, and as data.
    let pq_opcodes = [0xdb, 0xdc, 0xdd, 0xde];
    let flags = EngineFlags { sigop_script_units: ScriptUnits(100_000), pq_signatures_enabled: false };

    let scripts = [
        pq_opcodes.to_vec(),
        checksig_script(&pk, SHRINCS as u8, false),
        checksig_script(&pk[..32], SLH_DSA as u8, true),
        multisig_2_of_3_script([(&pk, SHRINCS as u8), (&pk, SHRINCS as u8), (&pk, SHRINCS as u8)]),
        ScriptBuilder::new().add_data(&pq_opcodes).unwrap().add_op(0xdb).unwrap().drain(),
    ];
    for script in scripts {
        let plain = ScriptPublicKey::new(0, script.clone().into());
        let p2sh = pay_to_script_hash_script(&script);
        let p2sh_sig_script = pay_to_script_hash_signature_script(script, vec![]).unwrap();
        for (spk, sig_script) in [(&plain, &[][..]), (&p2sh, &p2sh_sig_script[..])] {
            // None of these scripts has other signature operations, so the upstream estimate is the script length heuristic.
            let upstream = ScriptUnits((sig_script.len() + spk.script().len()) as u64 * 100);
            let estimate =
                estimate_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(sig_script, spk, 100_000);
            let with_flags = estimate_script_units_upper_bound_with_flags::<PopulatedTransaction, SigHashReusedValuesUnsync>(
                sig_script, spk, flags,
            );
            assert_eq!(estimate, upstream);
            assert_eq!(with_flags, upstream);
        }
    }
}

#[test]
fn test_get_sig_op_count_with_pq_signatures() {
    // An empty signature makes OpCheckSigPq push false without a check; no signature operation is counted.
    let pk = shrincs_field("pk_a");
    let spk = ScriptPublicKey::new(0, [checksig_script(&pk, SHRINCS as u8, false), vec![OpNot]].concat().into());
    let mut tx = spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None));
    tx.tx.inputs[0].signature_script = vec![OpFalse];
    let tx = tx.as_verifiable();
    let covenants_ctx = CovenantsContext::default();

    assert_eq!(
        get_sig_op_count(&tx, 0, &covenants_ctx, None),
        Err(TxScriptError::InvalidOpcode("Opcode<0xdb>{ data:[] }".to_string()))
    );
    assert_eq!(get_sig_op_count_with_flags(&tx, 0, &covenants_ctx, None, pq_flags()), Ok(0));
}
