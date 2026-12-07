use fips205::slh_dsa_sha2_128f as oracle;
use fips205::traits::{KeyGen, SerDes, Signer};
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

use crate::{
    EngineCtx, EngineFlags, TxScriptEngine,
    caches::Cache,
    covenants::CovenantsContext,
    estimate_script_units_upper_bound, estimate_script_units_upper_bound_with_flags, get_pq_sig_script_units_upper_bound,
    get_sig_op_count, get_sig_op_count_with_flags,
    opcodes::codes::{
        Op1, Op2, Op3, OpAdd, OpCheckSigPq, OpCheckSigPqVerify, OpData1, OpDup, OpEndIf, OpFalse, OpIf, OpNot, OpNumEqual, OpSwap,
        OpTrue,
    },
    pay_to_script_hash_script, pay_to_script_hash_signature_script,
    pq_signatures::{compute_pq_sig_cost, error::PqSignatureError, tags::PqSigTag},
    script_builder::ScriptBuilder,
};

/// Tag 0x03, SLH-DSA-SHA2-128f: the fastest FIPS 205 set to sign, which keeps these tests quick in debug builds.
const TAG: PqSigTag = PqSigTag::SlhDsaSha2_128f;

fn pq_flags() -> EngineFlags {
    EngineFlags { pq_signatures_enabled: true, ..Default::default() }
}

fn keypair() -> (Vec<u8>, oracle::PrivateKey) {
    keypair_from(0x0a)
}

fn keypair_from(seed: u8) -> (Vec<u8>, oracle::PrivateKey) {
    let (pk, sk) = oracle::KG::keygen_from_seed(&[seed; oracle::N], &[seed + 1; oracle::N], &[seed + 2; oracle::N]);
    (pk.into_bytes().to_vec(), sk)
}

fn spending_tx(lock_time: u64, entry: &UtxoEntry) -> MutableTransaction<Transaction> {
    let input = TransactionInput::new_with_compute_budget(TransactionOutpoint::new(TransactionId::default(), 0), vec![], 0, u16::MAX);
    let output = TransactionOutput::new(entry.amount - 1_000, ScriptPublicKey::from_vec(0, vec![OpTrue]));
    let mut tx = MutableTransaction::new(Transaction::new(1, vec![input], vec![output], lock_time, Default::default(), 0, vec![]));
    tx.entries = vec![Some(entry.clone())];
    tx
}

/// Signs the SIG_HASH_ALL signature hash of input 0 and appends the hash type byte, as for Schnorr signatures.
fn sign_input(tx: &MutableTransaction<Transaction>, sk: &oracle::PrivateKey) -> Vec<u8> {
    let reused_values = SigHashReusedValuesUnsync::new();
    let sig_hash = calc_schnorr_signature_hash(&tx.as_verifiable(), 0, SIG_HASH_ALL, &reused_values);
    let mut sig = sk.try_sign(&sig_hash.as_bytes(), &[], false).expect("fips205 signing").to_vec();
    sig.push(SIG_HASH_ALL.to_u8());
    sig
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

/// A plain script-public-key input spending `<pk> <tag> OpCheckSigPq` with the given signature push.
fn plain_input(pk: &[u8], tag: u8, verify: bool, lock_time: u64) -> MutableTransaction<Transaction> {
    let spk = ScriptPublicKey::new(0, checksig_script(pk, tag, verify).into());
    spending_tx(lock_time, &UtxoEntry::new(100_000, spk, 0, false, None))
}

#[test]
fn test_checksigpq_plain_script() {
    let (pk, sk) = keypair();
    for verify in [false, true] {
        let mut tx = plain_input(&pk, TAG as u8, verify, 0);
        let sig = sign_input(&tx, &sk);
        tx.tx.inputs[0].signature_script = sig_push(&sig);
        assert_eq!(execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)).map(|_| ()), Ok(()), "verify: {verify}");

        // The same signature on a transaction with a different signature hash fails.
        let mut other = plain_input(&pk, TAG as u8, verify, 1);
        other.tx.inputs[0].signature_script = sig_push(&sig);
        let expected = if verify { TxScriptError::VerifyError } else { TxScriptError::EvalFalse };
        assert_eq!(execute_input(&other, pq_flags(), ScriptUnits(u64::MAX)), Err(expected), "verify: {verify}");
    }
}

#[test]
fn test_checksigpq_p2sh() {
    let (pk, sk) = keypair();
    let redeem_script = checksig_script(&pk, TAG as u8, false);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);

    let mut tx = spending_tx(0, &entry);
    let sig = sign_input(&tx, &sk);
    tx.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(redeem_script.clone(), sig_push(&sig)).unwrap();
    assert_eq!(execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)).map(|_| ()), Ok(()));

    let mut other = spending_tx(1, &entry);
    other.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(redeem_script, sig_push(&sig)).unwrap();
    assert_eq!(execute_input(&other, pq_flags(), ScriptUnits(u64::MAX)), Err(TxScriptError::EvalFalse));
}

/// A 2-of-3 redeem script composed from OpCheckSigPq. Each check consumes the signature on top of the stack,
/// OpSwap brings the next signature up, and the results are summed. A key holder who does not sign leaves an
/// empty push, which yields false without a signature check.
fn multisig_2_of_3_script(pks: [&[u8]; 3], tag: u8) -> Vec<u8> {
    let mut builder = ScriptBuilder::new();
    for (i, pk) in pks.iter().rev().enumerate() {
        if i > 0 {
            builder.add_op(OpSwap).unwrap();
        }
        builder.add_data(pk).unwrap().add_data(&[tag]).unwrap().add_op(OpCheckSigPq).unwrap();
        if i > 0 {
            builder.add_op(OpAdd).unwrap();
        }
    }
    builder.add_op(Op2).unwrap().add_op(OpNumEqual).unwrap();
    builder.drain()
}

#[test]
fn test_checksigpq_multisig_2_of_3() {
    let keys = [keypair_from(0x10), keypair_from(0x20), keypair_from(0x30)];
    let redeem_script = multisig_2_of_3_script([&keys[0].0, &keys[1].0, &keys[2].0], TAG as u8);
    let entry = UtxoEntry::new(100_000, pay_to_script_hash_script(&redeem_script), 0, false, None);
    let mut tx = spending_tx(0, &entry);
    let sigs: Vec<Vec<u8>> = keys.iter().map(|(_, sk)| sign_input(&tx, sk)).collect();

    // Signature pushes in key order; the last push is checked against the last key.
    let spend = |tx: &mut MutableTransaction<Transaction>, slots: [Option<&Vec<u8>>; 3]| {
        let mut builder = ScriptBuilder::new();
        for slot in slots {
            builder.add_data(slot.map_or(&[][..], |sig| sig.as_slice())).unwrap();
        }
        tx.tx.inputs[0].signature_script = pay_to_script_hash_signature_script(redeem_script.clone(), builder.drain()).unwrap();
        execute_input(tx, pq_flags(), ScriptUnits(u64::MAX))
    };

    // Any two of the three keys spend, and an empty slot is not charged a signature check.
    for slots in
        [[Some(&sigs[0]), Some(&sigs[1]), None], [Some(&sigs[0]), None, Some(&sigs[2])], [None, Some(&sigs[1]), Some(&sigs[2])]]
    {
        let used = spend(&mut tx, slots).unwrap();
        assert!(used >= ScriptUnits(2 * TAG.cost().0), "used {used:?}");
        assert!(used < ScriptUnits(3 * TAG.cost().0), "used {used:?}");
    }

    // One signature, or a valid signature in the wrong key's slot, does not reach the threshold.
    assert_eq!(spend(&mut tx, [Some(&sigs[0]), None, None]), Err(TxScriptError::EvalFalse));
    assert_eq!(spend(&mut tx, [Some(&sigs[0]), Some(&sigs[0]), None]), Err(TxScriptError::EvalFalse));

    // The static estimate charges every OpCheckSigPq in the redeem script, signed or not.
    let sig_script = tx.tx.inputs[0].signature_script.clone();
    let estimate =
        get_pq_sig_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &entry.script_public_key);
    assert_eq!(estimate, ScriptUnits(3 * TAG.cost().0));
}

#[test]
fn test_checksigpq_disabled_behaves_as_unassigned_opcode() {
    let (pk, sk) = keypair();
    let mut tx = plain_input(&pk, TAG as u8, false, 0);
    let sig = sign_input(&tx, &sk);
    tx.tx.inputs[0].signature_script = sig_push(&sig);

    // The error string is the one the unassigned opcodes 0xdb and 0xdc have always produced.
    let disabled = EngineFlags::default();
    assert_eq!(
        execute_input(&tx, disabled, ScriptUnits(u64::MAX)),
        Err(TxScriptError::InvalidOpcode("Opcode<0xdb>{ data:[] }".to_string()))
    );
    let mut tx = plain_input(&pk, TAG as u8, true, 0);
    tx.tx.inputs[0].signature_script = sig_push(&sig);
    assert_eq!(
        execute_input(&tx, disabled, ScriptUnits(u64::MAX)),
        Err(TxScriptError::InvalidOpcode("Opcode<0xdc>{ data:[] }".to_string()))
    );

    // In a branch that is not executed, the opcodes are skipped like any other unassigned opcode.
    for flags in [disabled, pq_flags()] {
        let spk = ScriptPublicKey::new(0, vec![OpFalse, OpIf, OpCheckSigPq, OpCheckSigPqVerify, OpEndIf, OpTrue].into());
        let tx = spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None));
        assert_eq!(execute_input(&tx, flags, ScriptUnits(u64::MAX)).map(|_| ()), Ok(()));
    }
}

#[test]
fn test_checksigpq_tag_errors() {
    let (pk, _) = keypair();
    let run = |spk_script: Vec<u8>| {
        let mut tx = spending_tx(0, &UtxoEntry::new(100_000, ScriptPublicKey::new(0, spk_script.into()), 0, false, None));
        tx.tx.inputs[0].signature_script = sig_push(&[0x01; 8]);
        execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX))
    };

    for unknown in [0x0d, 0x0f, 0x16, 0x20, 0x7f, 0xff] {
        assert_eq!(run(checksig_script(&pk, unknown, false)), Err(PqSignatureError::UnknownTag(unknown).into()), "{unknown:#04x}");
    }

    let mut missing_tag = ScriptBuilder::new();
    missing_tag.add_data(&pk).unwrap().add_op(OpFalse).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(missing_tag.drain()), Err(PqSignatureError::MissingTag.into()));

    let mut long_tag = ScriptBuilder::new();
    long_tag.add_data(&pk).unwrap().add_data(&[0x03, 0x00]).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(long_tag.drain()), Err(PqSignatureError::InvalidTagLength(2).into()));

    // A small-integer opcode pushes the same single byte as a one-byte data push.
    let mut small_int_tag = ScriptBuilder::new();
    small_int_tag.add_data(&pk).unwrap().add_op(Op3).unwrap().add_op(OpCheckSigPq).unwrap();
    assert_eq!(run(small_int_tag.drain()), Err(PqSignatureError::InvalidSignatureLength(7, TAG.params().signature_len()).into()));
}

#[test]
fn test_checksigpq_malformed_inputs() {
    let (pk, sk) = keypair();
    let mut tx = plain_input(&pk, TAG as u8, false, 0);
    let sig = sign_input(&tx, &sk);

    // An empty signature pushes false, like OpCheckSig.
    let spk = ScriptPublicKey::new(0, [checksig_script(&pk, TAG as u8, false), vec![OpNot]].concat().into());
    let mut empty_sig = spending_tx(0, &UtxoEntry::new(100_000, spk, 0, false, None));
    empty_sig.tx.inputs[0].signature_script = vec![OpFalse];
    assert_eq!(execute_input(&empty_sig, pq_flags(), ScriptUnits(u64::MAX)).map(|_| ()), Ok(()));

    // Signature lengths other than the parameter set's (plus the hash type byte) are errors.
    let (body, hash_type) = sig.split_at(sig.len() - 1);
    for body_len in [body.len() - 1, body.len() + 1] {
        let mut malformed = body.to_vec();
        malformed.resize(body_len, 0);
        malformed.extend_from_slice(hash_type);
        tx.tx.inputs[0].signature_script = sig_push(&malformed);
        assert_eq!(
            execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)),
            Err(PqSignatureError::InvalidSignatureLength(body_len, TAG.params().signature_len()).into())
        );
    }

    // So are public key lengths other than 2n.
    let mut bad_pk = plain_input(&pk[1..], TAG as u8, false, 0);
    bad_pk.tx.inputs[0].signature_script = sig_push(&sig);
    assert_eq!(
        execute_input(&bad_pk, pq_flags(), ScriptUnits(u64::MAX)),
        Err(PqSignatureError::InvalidPublicKeyLength(pk.len() - 1, pk.len()).into())
    );

    // An invalid hash type byte is an error, as for OpCheckSig.
    let mut bad_hash_type = sig.clone();
    *bad_hash_type.last_mut().unwrap() = 0x55;
    tx.tx.inputs[0].signature_script = sig_push(&bad_hash_type);
    assert_eq!(execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)), Err(TxScriptError::InvalidSigHashType(0x55)));
}

#[test]
fn test_checksigpq_consumes_tag_cost() {
    let (pk, sk) = keypair();
    let mut tx = plain_input(&pk, TAG as u8, false, 0);
    let sig = sign_input(&tx, &sk);
    tx.tx.inputs[0].signature_script = sig_push(&sig);

    let used = execute_input(&tx, pq_flags(), ScriptUnits(u64::MAX)).unwrap();
    assert!(used >= TAG.cost(), "used {used:?} < tag cost {:?}", TAG.cost());
    assert!(matches!(
        execute_input(&tx, pq_flags(), ScriptUnits(TAG.cost().0 - 1)),
        Err(TxScriptError::ExceededCommittedScriptUnits { .. })
    ));
    assert_eq!(execute_input(&tx, pq_flags(), used).map(|_| ()), Ok(()));
}

#[test]
fn test_pq_sig_script_units_upper_bound() {
    let (pk, _) = keypair();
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
    let spk = ScriptPublicKey::new(0, vec![Op3, OpCheckSigPq, Op1, OpCheckSigPqVerify].into());
    assert_eq!(estimate(&spk, &[]), compute_pq_sig_cost(0x03).saturating_add(compute_pq_sig_cost(0x01)));

    // A tag the estimator cannot see statically is charged at the highest supported cost.
    let spk = ScriptPublicKey::new(0, vec![OpDup, OpCheckSigPq].into());
    assert_eq!(estimate(&spk, &[]), PqSigTag::max_cost());
    let spk = ScriptPublicKey::new(0, vec![OpCheckSigPq].into());
    assert_eq!(estimate(&spk, &[]), PqSigTag::max_cost());
    let spk = ScriptPublicKey::new(0, vec![OpData1, 0x7f, OpCheckSigPq].into());
    assert_eq!(estimate(&spk, &[]), PqSigTag::max_cost());

    // P2SH redeem scripts are scanned, and the flag-aware total estimate includes the signature checks.
    let redeem_script = checksig_script(&pk, TAG as u8, true);
    let spk = pay_to_script_hash_script(&redeem_script);
    let sig_script = pay_to_script_hash_signature_script(redeem_script, vec![]).unwrap();
    assert_eq!(estimate(&spk, &sig_script), TAG.cost());
    let flags = EngineFlags { sigop_script_units: ScriptUnits(100_000), pq_signatures_enabled: true };
    let base = estimate_script_units_upper_bound::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &spk, 100_000);
    let total =
        estimate_script_units_upper_bound_with_flags::<PopulatedTransaction, SigHashReusedValuesUnsync>(&sig_script, &spk, flags);
    assert_eq!(total, base.saturating_add(TAG.cost()));
}

#[test]
fn test_script_units_estimate_without_pq_signatures_is_unchanged() {
    let (pk, _) = keypair();
    // The opcode bytes 0xdb..=0xde, as opcodes, after a tag, after a key count and a tag, and as data.
    let pq_opcodes = [0xdb, 0xdc, 0xdd, 0xde];
    let flags = EngineFlags { sigop_script_units: ScriptUnits(100_000), pq_signatures_enabled: false };

    let mut scripts = vec![pq_opcodes.to_vec(), checksig_script(&pk, TAG as u8, false)];
    let mut multisig = ScriptBuilder::new();
    multisig.add_op(Op1).unwrap().add_data(&pk).unwrap().add_data(&pk).unwrap().add_op(Op2).unwrap().add_data(&[TAG as u8]).unwrap();
    scripts.push(multisig.add_op(0xdd).unwrap().drain());
    scripts.push(ScriptBuilder::new().add_data(&pq_opcodes).unwrap().add_op(0xdb).unwrap().drain());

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
    let (pk, _) = keypair();
    let spk = ScriptPublicKey::new(0, [checksig_script(&pk, TAG as u8, false), vec![OpNot]].concat().into());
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
