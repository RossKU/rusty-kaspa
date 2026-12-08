use std::time::Duration;

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use fips205::traits::{KeyGen, SerDes, Signer};
use kaspa_txscript::pq_signatures::{shrincs::shrincs_verify, slh_dsa::slh_verify, tags::PqSigTag};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use secp256k1::{Keypair, Message, Secp256k1};

const MSG: [u8; 32] = [0x5a; 32];

macro_rules! fips205_signature {
    ($module:ident) => {{
        use fips205::$module as oracle;
        let (pk, sk) = oracle::KG::keygen_from_seed(&[0x01; oracle::N], &[0x02; oracle::N], &[0x03; oracle::N]);
        let sig = sk.try_sign(&MSG, &[], false).expect("fips205 signing");
        (pk.into_bytes().to_vec(), sig.to_vec())
    }};
}

/// A public key and signature for each tag. The FIPS 205 sets use `fips205` signatures. No external signer
/// covers the SP 800-230 ipd sets, so those use random bytes of the right lengths: verification performs the
/// same work whether or not the signature is valid (the root comparison is the last step).
fn fixture(tag: PqSigTag, rng: &mut StdRng) -> (Vec<u8>, Vec<u8>) {
    match tag {
        PqSigTag::SlhDsaSha2_128s => fips205_signature!(slh_dsa_sha2_128s),
        PqSigTag::SlhDsaShake128s => fips205_signature!(slh_dsa_shake_128s),
        PqSigTag::SlhDsaSha2_128f => fips205_signature!(slh_dsa_sha2_128f),
        PqSigTag::SlhDsaShake128f => fips205_signature!(slh_dsa_shake_128f),
        PqSigTag::SlhDsaSha2_192s => fips205_signature!(slh_dsa_sha2_192s),
        PqSigTag::SlhDsaShake192s => fips205_signature!(slh_dsa_shake_192s),
        PqSigTag::SlhDsaSha2_192f => fips205_signature!(slh_dsa_sha2_192f),
        PqSigTag::SlhDsaShake192f => fips205_signature!(slh_dsa_shake_192f),
        PqSigTag::SlhDsaSha2_256s => fips205_signature!(slh_dsa_sha2_256s),
        PqSigTag::SlhDsaShake256s => fips205_signature!(slh_dsa_shake_256s),
        PqSigTag::SlhDsaSha2_256f => fips205_signature!(slh_dsa_sha2_256f),
        PqSigTag::SlhDsaShake256f => fips205_signature!(slh_dsa_shake_256f),
        _ => {
            let mut pk = vec![0u8; tag.params().public_key_len()];
            let mut sig = vec![0u8; tag.params().signature_len()];
            rng.fill_bytes(&mut pk);
            rng.fill_bytes(&mut sig);
            (pk, sig)
        }
    }
}

fn benchmark_pq_signatures(c: &mut Criterion) {
    let mut rng = StdRng::seed_from_u64(42);
    let mut group = c.benchmark_group("pq_signature_verification");
    group.measurement_time(Duration::from_secs(5));

    // The baseline: one Schnorr verification, as performed by OpCheckSig on a sig cache miss.
    let secp = Secp256k1::new();
    let keypair = Keypair::new(&secp, &mut rng);
    let msg = Message::from_digest(MSG);
    let schnorr_sig = secp.sign_schnorr(&msg, &keypair);
    let (xonly, _) = keypair.x_only_public_key();
    group.bench_function("schnorr", |b| b.iter(|| secp.verify_schnorr(black_box(&schnorr_sig), &msg, &xonly).unwrap()));

    for tag in PqSigTag::ALL.into_iter().filter(|tag| *tag != PqSigTag::Shrincs) {
        let (pk, sig) = fixture(tag, &mut rng);
        let expected = (tag as u8) < 0x10;
        assert_eq!(slh_verify(tag.params(), &MSG, &sig, &pk), expected, "{}", tag.params().name);
        group.bench_function(format!("{:#04x} {}", tag as u8, tag.params().name), |b| {
            b.iter(|| slh_verify(tag.params(), black_box(&MSG), black_box(&sig), black_box(&pk)))
        });
    }

    // SHRINCS, with reference test vectors: the stateless path and the stateful path at the shallowest and
    // the deepest leaf. Stateful verification cost depends only on the leaf depth.
    for (pk, msg, sig) in shrincs_vectors() {
        let path = match sig[0] {
            0xff => "stateless".to_string(),
            height => format!("stateful depth {}", u8::MAX.saturating_sub(height)),
        };
        if !matches!(sig.len(), 5_777 | 548 | 4_619) {
            continue;
        }
        assert!(shrincs_verify(&msg, &sig, &pk), "{path}");
        group.bench_function(format!("{:#04x} SHRINCS {path}", PqSigTag::Shrincs as u8), |b| {
            b.iter(|| shrincs_verify(black_box(&msg), black_box(&sig), black_box(&pk)))
        });
    }
    group.finish();
}

/// `(public key, message, signature)` of each SHRINCS reference test vector.
fn shrincs_vectors() -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let csv = include_str!("../src/pq_signatures/test-data/shrincs_signatures_valid.csv");
    let hex = |field: &str| kaspa_txscript::hex::decode(field).expect("vector hex");
    csv.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let fields: Vec<&str> = line.trim_end().split(',').collect();
            (hex(fields[1]), hex(fields[2]), hex(fields[6]))
        })
        .collect()
}

criterion_group!(benches, benchmark_pq_signatures);
criterion_main!(benches);
