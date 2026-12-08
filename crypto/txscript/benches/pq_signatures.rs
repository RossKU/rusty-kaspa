use std::time::Duration;

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use kaspa_txscript::pq_signatures::{
    shrincs::verify_stateless,
    slh_dsa::{SLH_DSA_SHA2_128_24, slh_verify},
};
use rand::{SeedableRng, rngs::StdRng};
use secp256k1::{Keypair, Message, Secp256k1};

fn benchmark_pq_signatures(c: &mut Criterion) {
    let mut rng = StdRng::seed_from_u64(42);
    let mut group = c.benchmark_group("pq_signature_verification");
    group.measurement_time(Duration::from_secs(5));

    // The baseline: one Schnorr verification, as performed by OpCheckSig on a sig cache miss.
    let secp = Secp256k1::new();
    let keypair = Keypair::new(&secp, &mut rng);
    let msg = Message::from_digest([0x5a; 32]);
    let schnorr_sig = secp.sign_schnorr(&msg, &keypair);
    let (xonly, _) = keypair.x_only_public_key();
    group.bench_function("schnorr", |b| b.iter(|| secp.verify_schnorr(black_box(&schnorr_sig), &msg, &xonly).unwrap()));

    // Tag 0x10, with the kaspa-pqv test vector.
    let fixture = include_str!("../src/pq_signatures/test-data/slh_dsa_sha2_128_24_kaspa_pqv.txt");
    let (pk, msg, sig) = (fixture_field(fixture, "pk="), fixture_field(fixture, "msg="), fixture_field(fixture, "sig="));
    assert!(slh_verify(&SLH_DSA_SHA2_128_24, &msg, &sig, &pk));
    group.bench_function("0x10 SLH-DSA-SHA2-128-24", |b| {
        b.iter(|| slh_verify(&SLH_DSA_SHA2_128_24, black_box(&msg), black_box(&sig), black_box(&pk)))
    });

    // Tag 0x20, with the stateless SHRINCS reference test vector.
    let csv = include_str!("../src/pq_signatures/test-data/shrincs_signatures_valid.csv");
    let hex = |field: &str| kaspa_txscript::hex::decode(field).expect("vector hex");
    // The stateless vector is the one with an empty state_ctr, before its 0xff indicator.
    let line = csv.lines().map(str::trim_end).find(|line| line.contains(",,,,ff")).expect("stateless vector");
    let fields: Vec<&str> = line.split(',').collect();
    let (pk, msg, sig) = (hex(fields[1]), hex(fields[2]), hex(fields[6]));
    assert!(verify_stateless(&msg, &sig, &pk));
    group.bench_function("0x20 SHRINCS stateless", |b| b.iter(|| verify_stateless(black_box(&msg), black_box(&sig), black_box(&pk))));
    group.finish();
}

fn fixture_field(fixture: &str, name: &str) -> Vec<u8> {
    let line = fixture.lines().find_map(|line| line.strip_prefix(name)).expect("fixture field");
    kaspa_txscript::hex::decode(line).expect("fixture hex")
}

criterion_group!(benches, benchmark_pq_signatures);
criterion_main!(benches);
