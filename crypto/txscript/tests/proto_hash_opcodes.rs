//! OpKeccak256, OpPoseidon2Define and OpPoseidon2 in scripts, and Keccak-256 and Poseidon2
//! as hash choices of OpHashChain and OpMerkleMultiVerify (tags 4, 5 and 6), against
//! independent references: a Keccak-f[1600] written from the specification, the standard
//! Keccak-256 vectors and RISC Zero's Poseidon2 (risc0-zkp).
#![allow(clippy::arithmetic_side_effects)]

use kaspa_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
use kaspa_consensus_core::tx::PopulatedTransaction;
use kaspa_txscript::{EngineFlags, TxScriptEngine, caches::Cache, opcodes::codes::*};
use risc0_core::field::baby_bear::BabyBearElem as Fe;
use risc0_zkp::core::hash::poseidon2::{CELLS, M_INT_DIAG_HZN, ROUND_CONSTANTS, ROUNDS_PARTIAL, poseidon2_mix, unpadded_hash};

const BB: u32 = 15 * (1 << 27) + 1;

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

/// Runs the script; the top of the stack, or the error.
fn eval(script: &[u8]) -> Result<Vec<u8>, String> {
    let cache = Cache::new(10);
    let reused = SigHashReusedValuesUnsync::new();
    let vm: TxScriptEngine<PopulatedTransaction, _> = TxScriptEngine::from_script(script, &reused, &cache, EngineFlags::default());
    let stacks = vm.execute_and_return_stacks().map_err(|e| format!("{e:?}"))?;
    Ok(stacks.dstack.last().map(|x| x.to_vec()).unwrap_or_default())
}

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

// ---------------------------------------------------------------- Keccak

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
const RHO: [u32; 25] = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];

fn keccak_f(a: &mut [u64; 25]) {
    for rc in RC {
        let c: [u64; 5] = std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
        let d: [u64; 5] = std::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
        for i in 0..25 {
            a[i] ^= d[i % 5];
        }
        let mut b = [0u64; 25];
        for i in 0..25 {
            b[i / 5 + 5 * ((2 * (i % 5) + 3 * (i / 5)) % 5)] = a[i].rotate_left(RHO[i]);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> Vec<u8> {
    let mut st = [0u64; 25];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while padded.len() % 136 != 0 {
        padded.push(0);
    }
    *padded.last_mut().unwrap() ^= 0x80;
    for block in padded.chunks(136) {
        for (i, w) in block.chunks(8).enumerate() {
            st[i] ^= u64::from_le_bytes(w.try_into().unwrap());
        }
        keccak_f(&mut st);
    }
    st[..4].iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn op_keccak(d: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = vec![];
    data(&mut s, d);
    s.push(OpKeccak256);
    eval(&s)
}

#[test]
fn keccak256_matches_the_standard() {
    let hex = |s: &str| kaspa_txscript::hex::decode(s).unwrap();
    assert_eq!(op_keccak(b"").unwrap(), hex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"));
    assert_eq!(op_keccak(b"abc").unwrap(), hex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"));
    for len in (0..300).chain([543, 1000, 4096]) {
        let d: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        assert_eq!(op_keccak(&d).unwrap(), keccak256(&d), "length {len}");
    }
}

fn op_keccak_f(state: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = vec![];
    data(&mut s, state);
    s.push(OpKeccakF1600);
    eval(&s)
}

#[test]
fn keccak_f1600_matches_the_standard() {
    // The Keccak team's intermediate values: Keccak-f[1600] of the zero state, and of that.
    let lanes = |v: &[u64]| v.iter().flat_map(|l| l.to_le_bytes()).collect::<Vec<u8>>();
    let once = [
        0xF1258F7940E1DDE7, 0x84D5CCF933C0478A, 0xD598261EA65AA9EE, 0xBD1547306F80494D, 0x8B284E056253D057, 0xFF97A42D7F8E6FD4,
        0x90FEE5A0A44647C4, 0x8C5BDA0CD6192E76, 0xAD30A6F71B19059C, 0x30935AB7D08FFC64, 0xEB5AA93F2317D635, 0xA9A6E6260D712103,
        0x81A57C16DBCF555F, 0x43B831CD0347C826, 0x01F22F1A11A5569F, 0x05E5635A21D9AE61, 0x64BEFEF28CC970F2, 0x613670957BC46611,
        0xB87C5A554FD00ECB, 0x8C3EE88A1CCF32C8, 0x940C7922AE3A2614, 0x1841F924A2C509E4, 0x16F53526E70465C2, 0x75F644E97F30A13B,
        0xEAF1FF7B5CECA249,
    ];
    let got = op_keccak_f(&[0; 200]).unwrap();
    assert_eq!(got, lanes(&once));
    let mut a = once;
    keccak_f(&mut a);
    assert_eq!(op_keccak_f(&got).unwrap(), lanes(&a));
    let mut st = [0u64; 25];
    for i in 0..25 {
        st[i] = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    let input = lanes(&st);
    keccak_f(&mut st);
    assert_eq!(op_keccak_f(&input).unwrap(), lanes(&st));
    assert!(op_keccak_f(&[0; 199]).is_err());
    assert!(op_keccak_f(&[0; 201]).is_err());
}

// ---------------------------------------------------------------- Poseidon2

fn risc0_params() -> Vec<u8> {
    let rc = |r: usize, i: usize| ROUND_CONSTANTS[r * CELLS + i].as_u32();
    let mut w = vec![5, 7, 1, 3, 4, 6, 1, 1, 1, 3, 5, 7, 1, 1, 4, 6, 1];
    w.extend(M_INT_DIAG_HZN.iter().map(|x| x.as_u32()));
    for r in (0..4).chain(4 + ROUNDS_PARTIAL..8 + ROUNDS_PARTIAL) {
        w.extend((0..CELLS).map(|i| rc(r, i)));
    }
    w.extend((4..4 + ROUNDS_PARTIAL).map(|r| rc(r, 0)));
    [vec![24, 7, 8, ROUNDS_PARTIAL as u8], words(&w)].concat()
}

/// A script that defines BabyBear (with the given extension levels) and RISC Zero's Poseidon2.
fn defined(levels: &[u8]) -> Vec<u8> {
    let mut s = vec![];
    data(&mut s, &BB.to_le_bytes());
    data(&mut s, levels);
    s.push(OpFieldDefine);
    data(&mut s, &risc0_params());
    s.push(OpPoseidon2Define);
    s
}

fn mix(v: &[u32]) -> Vec<u8> {
    let mut cells: [Fe; CELLS] = std::array::from_fn(|i| Fe::new(v[i]));
    poseidon2_mix(&mut cells);
    words(&cells.map(|x| x.as_u32()))
}

fn digest(v: &[Fe]) -> Vec<u8> {
    words(&unpadded_hash(v.iter()).map(|x| x.as_u32()))
}

fn fes(b: &[u8]) -> Vec<Fe> {
    b.chunks(4).map(|c| Fe::new(u32::from_le_bytes(c.try_into().unwrap()))).collect()
}

#[test]
fn poseidon2_opcodes_match_risc0() {
    let state: Vec<u32> = (0..24).map(|i| ((i as u64 * 0x0123_4567 + 89) % BB as u64) as u32).collect();
    for levels in [vec![], [vec![4u8], (BB - 11).to_le_bytes().to_vec(), vec![0; 12]].concat()] {
        let mut s = defined(&levels);
        data(&mut s, &words(&state));
        s.push(OpPoseidon2);
        assert_eq!(eval(&s).unwrap(), mix(&state));
        s.push(OpPoseidon2);
        let once: Vec<u32> = mix(&state).chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
        assert_eq!(eval(&s).unwrap(), mix(&once), "the instance stays for the next call");
    }
    let mut s = vec![];
    data(&mut s, &words(&state));
    s.push(OpPoseidon2);
    assert!(eval(&s).unwrap_err().contains("no field defined"));
    let mut s = vec![];
    data(&mut s, &BB.to_le_bytes());
    data(&mut s, &[]);
    s.push(OpFieldDefine);
    data(&mut s, &words(&state));
    s.push(OpPoseidon2);
    assert!(eval(&s).unwrap_err().contains("no Poseidon2 instance defined"));
    let mut s = vec![];
    data(&mut s, &risc0_params());
    s.push(OpPoseidon2Define);
    assert!(eval(&s).unwrap_err().contains("no field defined"));
    let mut s = defined(&[]);
    data(&mut s, &words(&state[..16]));
    s.push(OpPoseidon2);
    assert!(eval(&s).is_err(), "a 16-word state for a width-24 instance");
    let mut s = vec![];
    data(&mut s, &((1u32 << 31) - 1).to_le_bytes());
    data(&mut s, &[]);
    s.push(OpFieldDefine);
    data(&mut s, &[risc0_params(), vec![0]].concat());
    s.push(OpPoseidon2Define);
    assert!(eval(&s).is_err(), "malformed parameters");
}

// ---------------------------------------------------------------- hash choices

/// A Merkle path natively: the root from `leaf_digest` at `index` with `siblings` (32 bytes each).
fn native_root(leaf_digest: &[u8], index: u64, siblings: &[u8], pair: &dyn Fn(&[u8], &[u8]) -> Vec<u8>) -> Vec<u8> {
    let mut cur = leaf_digest.to_vec();
    for (k, s) in siblings.chunks(32).enumerate() {
        cur = match (index >> k) & 1 {
            0 => pair(&cur, s),
            _ => pair(s, &cur),
        };
    }
    cur
}

fn chain_script(prefix: &[u8], x: &[u8], siblings: &[u8], index: i64, steps: i64, tag: i64) -> Vec<u8> {
    let mut s = vec![];
    data(&mut s, prefix);
    data(&mut s, x);
    data(&mut s, siblings);
    num(&mut s, index);
    num(&mut s, steps);
    num(&mut s, tag);
    s.push(OpHashChain);
    s
}

fn merkle_script(leaves: &[u8], positions: &[u32], siblings: &[u8], root: &[u8], depth: i64, log_m: i64, tag: i64) -> Vec<u8> {
    let mut s = vec![];
    data(&mut s, leaves);
    data(&mut s, &words(positions));
    data(&mut s, siblings);
    data(&mut s, root);
    num(&mut s, depth);
    num(&mut s, 0);
    num(&mut s, log_m);
    num(&mut s, tag);
    s.push(OpMerkleMultiVerify);
    s.push(OpTrue);
    s
}

#[test]
fn keccak_and_poseidon2_as_hash_choices() {
    let depth = 5usize;
    let index = 0b10110u64;
    // Keccak-256 (tag 4): byte leaves and siblings.
    let leaf: Vec<u8> = (0..200u32).map(|i| (i * 13) as u8).collect();
    let sib: Vec<u8> = (0..32 * depth as u32).map(|i| (i * 7 + 1) as u8).collect();
    let kpair = |a: &[u8], b: &[u8]| keccak256(&[a, b].concat());
    let root = native_root(&keccak256(&leaf), index, &sib, &kpair);
    assert_eq!(eval(&chain_script(&[], &keccak256(&leaf), &sib, index as i64, depth as i64, 4)).unwrap(), root);
    assert!(eval(&merkle_script(&leaf, &[index as u32], &sib, &root, depth as i64, 0, 4)).is_ok());
    let mut bad = root.clone();
    bad[0] ^= 1;
    assert!(eval(&merkle_script(&leaf, &[index as u32], &sib, &bad, depth as i64, 0, 4)).is_err());
    let one = eval(&chain_script(&[], &leaf[..32], &[], 0, 1, 4)).unwrap();
    assert_eq!(one, keccak256(&leaf[..32]), "a chain step without siblings is a plain hash");

    // Poseidon2, RISC Zero's sponge (tag 6): word leaves and siblings, against risc0-zkp.
    let wl: Vec<u8> = words(&(0..37u32).map(|i| ((i as u64 * 0x0101_0101 + 3) % BB as u64) as u32).collect::<Vec<_>>());
    let ws: Vec<u8> = words(&(0..8 * depth as u32).map(|i| ((i as u64 * 0x0765_4321 + 5) % BB as u64) as u32).collect::<Vec<_>>());
    let ppair = |a: &[u8], b: &[u8]| digest(&fes(&[a, b].concat()));
    let leaf_digest = digest(&fes(&wl));
    let root = native_root(&leaf_digest, index, &ws, &ppair);
    let with = |s: Vec<u8>| [defined(&[]), s].concat();
    assert_eq!(eval(&with(chain_script(&[], &leaf_digest, &ws, index as i64, depth as i64, 6))).unwrap(), root);
    assert_eq!(eval(&with(chain_script(&[], &leaf_digest, &ws, index as i64, depth as i64, 5))).unwrap(), root, "same compression");
    assert!(eval(&with(merkle_script(&wl, &[index as u32], &ws, &root, depth as i64, 0, 6))).is_ok());
    let mut bad = root.clone();
    bad[5] ^= 1;
    assert!(eval(&with(merkle_script(&wl, &[index as u32], &ws, &bad, depth as i64, 0, 6))).is_err());
    assert!(eval(&with(merkle_script(&wl, &[index as u32], &ws, &root, depth as i64, 0, 5))).is_err(), "Plonky3's tail differs");
    // Two openings sharing nodes, two leaves per position.
    let leaves: Vec<Vec<u8>> = (0..4u32).map(|j| words(&(0..20u32).map(|i| (i * 977 + j * 31) % BB).collect::<Vec<_>>())).collect();
    let d: Vec<Vec<u8>> = leaves.iter().map(|l| digest(&fes(l))).collect();
    let (n01, n23) = (ppair(&d[0], &d[1]), ppair(&d[2], &d[3]));
    let up = words(&(0..8 * 3u32).map(|i| (i * 4099 + 11) % BB).collect::<Vec<_>>());
    let top = native_root(&ppair(&n01, &n23), 0b000, &up, &ppair);
    assert!(eval(&with(merkle_script(&leaves.concat(), &[0, 1], &up, &top, 5, 1, 6))).is_ok());
    // Without an instance, or with a byte length that is not whole words.
    assert!(eval(&chain_script(&[], &leaf_digest, &ws, index as i64, depth as i64, 5)).is_err());
    assert!(eval(&with(chain_script(&[], &leaf_digest[..31], &ws[..31 * depth], index as i64, depth as i64, 6))).is_err());
    assert!(eval(&chain_script(&[], &leaf_digest, &ws, index as i64, depth as i64, 7)).unwrap_err().contains("unknown hash tag 7"));
}
