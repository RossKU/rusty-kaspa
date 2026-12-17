#![allow(clippy::arithmetic_side_effects, clippy::needless_range_loop)]

use std::{collections::HashMap, ops::Range};

use blake2::{Blake2s256, Digest};
use kaspa_consensus_core::{
    Hash,
    config::params::MAINNET_PARAMS,
    hashing::sighash::SigHashReusedValuesUnsync,
    mass::{ComputeBudget, MassCalculator, ScriptUnits, transaction_estimated_serialized_size},
    subnets::SUBNETWORK_ID_NATIVE,
    tx::{
        ComputeCommit, CovenantBinding, GenesisCovenantGroup, MutableTransaction, ScriptPublicKey, Transaction, TransactionId,
        TransactionInput, TransactionOutpoint, TransactionOutput, UtxoEntry,
    },
};
use kaspa_txscript::{
    EngineCtx, TxScriptEngine, caches::Cache, covenants::CovenantsContext, opcodes::codes::*, pay_to_script_hash_script,
};
use kaspa_txscript_errors::TxScriptError;
use serde_json::Value;

const WIDTH: usize = 5;
pub const VALUE: u64 = 1_000_000_000;
pub const FEE: u64 = 50_000_000;
const GROUP_FIELDS: [&str; 5] = ["d", "e", "f", "a", "b"];

const P: u32 = (1 << 31) - 1;
type Q = [u32; 4];
type Pt = [u32; 2];
const ZERO: Q = [0; 4];
const ONE: Q = [1, 0, 0, 0];

fn madd(a: u32, b: u32) -> u32 {
    let r = a + b;
    if r >= P { r - P } else { r }
}
fn msub(a: u32, b: u32) -> u32 {
    madd(a, (P - b) % P)
}
fn mmul(a: u32, b: u32) -> u32 {
    (a as u64 * b as u64 % P as u64) as u32
}
fn mpow(mut b: u32, mut e: u64) -> u32 {
    let mut r = 1;
    while e > 0 {
        if e & 1 == 1 {
            r = mmul(r, b);
        }
        b = mmul(b, b);
        e >>= 1;
    }
    r
}
fn minv(a: u32) -> u32 {
    assert_ne!(a, 0, "inverse of zero");
    mpow(a, P as u64 - 2)
}
fn cmul([a, b]: Pt, [c, d]: Pt) -> Pt {
    [msub(mmul(a, c), mmul(b, d)), madd(mmul(a, d), mmul(b, c))]
}
fn qadd(a: Q, b: Q) -> Q {
    std::array::from_fn(|i| madd(a[i], b[i]))
}
fn qsub(a: Q, b: Q) -> Q {
    std::array::from_fn(|i| msub(a[i], b[i]))
}
fn qmul([a0, a1, a2, a3]: Q, [b0, b1, b2, b3]: Q) -> Q {
    let ac = cmul([a0, a1], [b0, b1]);
    let [e, f] = cmul([a2, a3], [b2, b3]);
    let ad = cmul([a0, a1], [b2, b3]);
    let bc = cmul([a2, a3], [b0, b1]);
    [madd(ac[0], msub(madd(e, e), f)), madd(ac[1], madd(madd(f, f), e)), madd(ad[0], bc[0]), madd(ad[1], bc[1])]
}
fn qinv(a: Q) -> Q {
    assert_ne!(a, ZERO, "inverse of zero");
    let (mut r, mut b, mut e) = (ONE, a, (P as u128).pow(4) - 2);
    while e > 0 {
        if e & 1 == 1 {
            r = qmul(r, b);
        }
        b = qmul(b, b);
        e >>= 1;
    }
    r
}
fn m(x: u32) -> Q {
    [x, 0, 0, 0]
}
fn im(a: Q) -> Q {
    [0, 0, a[2], a[3]]
}
fn conj([x, y]: Pt) -> Pt {
    [x, msub(0, y)]
}
fn double_x(x: u32) -> u32 {
    msub(madd(mmul(x, x), mmul(x, x)), 1)
}
fn gen_pt(log: u32) -> Pt {
    let mut g = [2, 1268011823];
    for _ in log..31 {
        g = cmul(g, g);
    }
    g
}
fn e4(x: u32) -> Vec<u8> {
    x.to_le_bytes().to_vec()
}
fn eq_(q: Q) -> Vec<u8> {
    q.iter().flat_map(|l| l.to_le_bytes()).collect()
}
fn ept(p: Pt) -> Vec<u8> {
    p.iter().flat_map(|l| l.to_le_bytes()).collect()
}

fn arr(v: &Value) -> &Vec<Value> {
    v.as_array().expect("array")
}
fn u(v: &Value) -> u32 {
    v.as_u64().expect("u32") as u32
}
fn us(v: &Value) -> Vec<u32> {
    arr(v).iter().map(u).collect()
}
fn qv(v: &Value) -> Q {
    us(v).try_into().expect("QM31")
}
fn hv(v: &Value) -> Vec<u8> {
    us(v).iter().flat_map(|w| w.to_le_bytes()).collect()
}

pub struct Proof {
    j: Value,
}
impl Proof {
    fn c(&self, k: &str) -> u32 {
        u(&self.j["config"][k])
    }
    fn p(&self, k: &str) -> &Value {
        &self.j["proof"][k]
    }
    fn dbg(&self, k: &str) -> &Value {
        &self.j["debug"][k]
    }
    fn n_cols(&self) -> [usize; 4] {
        us(&self.j["config"]["n_columns"]).iter().map(|&x| x as usize).collect::<Vec<_>>().try_into().unwrap()
    }
    fn fri_steps(&self) -> Vec<u32> {
        let (mut left, step) = (self.c("log_trace_size"), self.c("fold_step"));
        let mut steps = vec![];
        while left > 0 {
            steps.push(step.min(left));
            left -= step.min(left);
        }
        steps
    }
    fn leaf_order(&self, t: usize) -> Vec<usize> {
        let n = self.n_cols()[t];
        if t == 0 || t == 3 {
            return (0..n).collect();
        }
        let key = if t == 1 { "component_trace_columns" } else { "component_interaction_columns" };
        let sizes: Vec<u32> = us(&self.j["config"]["component_log_sizes"])
            .into_iter()
            .zip(us(&self.j["config"][key]))
            .flat_map(|(log, n)| std::iter::repeat_n(log, n as usize))
            .collect();
        assert_eq!(sizes.len(), n);
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&c| (sizes[c], c));
        order
    }
    fn sample(&self, t: usize, col: usize, query: usize) -> u32 {
        u(&self.p("samples")[t][col][query])
    }
}

struct Response {
    group: usize,
    oods_value: Q,
    oods_offset: usize,
    trace: usize,
    col: usize,
}

struct Group {
    offset: Option<Pt>,
    a: Q,
    b: Q,
    d: Q,
    e: Q,
    f: Q,
}

#[derive(Clone, PartialEq, Debug)]
struct Slot {
    name: Option<String>,
    width: usize,
}

const FAIL_BASE: i64 = 1_000_000_000;

#[derive(Clone)]
struct G {
    s: Vec<u8>,
    st: Vec<Slot>,
    debug: bool,
    checks: Vec<String>,
    sections: Vec<(&'static str, usize)>,
    /// Added to every payload offset emitted by `read` (one-transaction layout).
    base: usize,
    /// Profiling markers (label, script offset) inside the query kernel.
    marks: Vec<(String, usize)>,
}

impl G {
    fn new(debug: bool, inputs: &[(&str, usize)]) -> Self {
        let st = inputs.iter().map(|(n, w)| Slot { name: Some(n.to_string()), width: *w }).collect();
        Self { s: vec![], st, debug, checks: vec![], sections: vec![], base: 0, marks: vec![] }
    }
    fn mark(&mut self, label: &str) {
        self.marks.push((label.to_string(), self.s.len()));
    }
    fn section(&mut self, name: &'static str) {
        self.sections.push((name, self.s.len()));
        self.marks.push((format!("setup: {name}"), self.s.len()));
    }
    fn raw_num(s: &mut Vec<u8>, n: i64) {
        match n {
            0 => s.push(OpFalse),
            1..=16 => s.push(0x50 + n as u8),
            _ => {
                let mut b: Vec<u8> = n.to_le_bytes().into_iter().rev().skip_while(|&x| x == 0).collect();
                b.reverse();
                if b.last().unwrap() & 0x80 != 0 {
                    b.push(0);
                }
                Self::raw_data(s, &b);
            }
        }
    }
    fn raw_data(s: &mut Vec<u8>, d: &[u8]) {
        match d.len() {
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
    fn push(&mut self, width: usize) {
        self.st.push(Slot { name: None, width });
    }
    fn data(&mut self, d: &[u8]) {
        Self::raw_data(&mut self.s, d);
        self.push(d.len());
    }
    fn num(&mut self, n: i64) {
        Self::raw_num(&mut self.s, n);
        self.push(0);
    }
    fn op(&mut self, code: u8, pops: usize, push: Option<usize>) {
        self.s.push(code);
        assert!(self.st.len() >= pops, "stack underflow at {code:#x}");
        self.st.truncate(self.st.len() - pops);
        if let Some(w) = push {
            self.push(w);
        }
    }
    fn top(&self) -> &Slot {
        self.st.last().unwrap()
    }
    fn name(&mut self, n: &str) {
        assert!(self.st.iter().all(|s| s.name.as_deref() != Some(n)), "duplicate slot {n}");
        self.st.last_mut().unwrap().name = Some(n.to_string());
    }
    fn depth(&self, n: &str) -> usize {
        self.st.iter().rev().position(|s| s.name.as_deref() == Some(n)).unwrap_or_else(|| panic!("no slot {n} in {:?}", self.st.iter().map(|s| s.name.clone()).collect::<Vec<_>>()))
    }
    fn pick(&mut self, n: &str) {
        let (d, w) = (self.depth(n), self.st[self.st.len() - 1 - self.depth(n)].width);
        match d {
            0 => self.op(OpDup, 0, Some(w)),
            1 => self.op(OpOver, 0, Some(w)),
            _ => {
                self.num(d as i64);
                self.op(OpPick, 1, Some(w));
            }
        }
    }
    fn take(&mut self, n: &str) {
        let d = self.depth(n);
        let idx = self.st.len() - 1 - d;
        let slot = self.st.remove(idx);
        match d {
            0 => {}
            1 => self.s.push(OpSwap),
            2 => self.s.push(OpRot),
            _ => {
                Self::raw_num(&mut self.s, d as i64);
                self.s.push(OpRoll);
            }
        }
        self.st.push(Slot { name: None, width: slot.width });
    }
    fn drop_slot(&mut self, n: &str) {
        self.take(n);
        self.op(OpDrop, 1, None);
    }
    fn roll(&mut self, depth: usize) {
        Self::raw_num(&mut self.s, depth as i64);
        self.s.push(OpRoll);
        let slot = self.st.remove(self.st.len() - 1 - depth);
        self.st.push(slot);
    }
    fn swap(&mut self) {
        self.s.push(OpSwap);
        let n = self.st.len();
        self.st.swap(n - 1, n - 2);
    }
    fn f(&mut self, code: u8) {
        let n = self.st.len();
        let w = self.st[n - 1].width.max(self.st[n - 2].width);
        self.op(code, 2, Some(w));
    }
    fn inv(&mut self) {
        let w = self.top().width;
        self.op(OpFieldInv, 1, Some(w));
    }
    fn cat(&mut self) {
        let n = self.st.len();
        let w = self.st[n - 1].width + self.st[n - 2].width;
        self.op(OpCat, 2, Some(w));
    }
    fn blake(&mut self) {
        self.op(OpBlake2s, 1, Some(32));
    }
    fn substr(&mut self, from: usize, to: usize) {
        self.num(from as i64);
        self.num(to as i64);
        self.op(OpSubstr, 3, Some(to - from));
    }
    fn read(&mut self, at: usize, len: usize) {
        self.num((self.base + at) as i64);
        self.num((self.base + at + len) as i64);
        self.op(OpTxPayloadSubstr, 2, Some(len));
    }
    fn read_dyn(&mut self, len: usize) {
        self.op(OpDup, 0, Some(0));
        self.num(len as i64);
        self.op(OpAdd, 2, Some(0));
        self.op(OpTxPayloadSubstr, 2, Some(len));
    }
    fn widen(&mut self) {
        if self.top().width != 16 {
            self.data(&eq_(ZERO));
            self.f(OpFieldAdd);
        }
    }
    fn fail_branch(&mut self, label: String) {
        let id = self.checks.len() as i64;
        self.checks.push(label);
        Self::raw_num(&mut self.s, FAIL_BASE + 2 * id);
        Self::raw_num(&mut self.s, FAIL_BASE + 2 * id + 1);
        self.s.push(OpTxPayloadSubstr);
    }
    fn check(&mut self, label: &str) {
        if self.debug {
            self.op(OpEqual, 2, Some(0));
            self.op(OpNotIf, 1, None);
            self.fail_branch(label.to_string());
            self.s.push(OpEndIf);
        } else {
            self.op(OpEqualVerify, 2, None);
        }
    }
    fn check_num(&mut self, label: &str) {
        if self.debug {
            self.op(OpNumEqual, 2, Some(0));
            self.op(OpNotIf, 1, None);
            self.fail_branch(label.to_string());
            self.s.push(OpEndIf);
        } else {
            self.op(OpNumEqualVerify, 2, None);
        }
    }
    fn expect(&mut self, n: &str, bytes: &[u8]) {
        if self.debug {
            self.pick(n);
            self.data(bytes);
            self.check(&format!("expect {n}"));
        }
    }
    fn iff(&mut self, body: impl FnOnce(&mut G)) {
        self.op(OpIf, 1, None);
        let before = self.st.clone();
        body(self);
        assert_eq!(self.st, before, "branch must be stack-neutral");
        self.s.push(OpEndIf);
    }
    fn bit(&mut self, n: &str, i: u32) {
        self.pick(n);
        if i > 0 {
            self.num(1i64 << i);
            self.op(OpDiv, 2, Some(0));
        }
        self.num(2);
        self.op(OpMod, 2, Some(0));
    }
}

#[derive(Default)]
struct Payload {
    b: Vec<u8>,
}
impl Payload {
    fn put(&mut self, bytes: &[u8]) -> usize {
        self.b.extend_from_slice(bytes);
        self.b.len() - bytes.len()
    }
}

const GATE_RELATION_ID: u32 = 378353459;
const OUTPUT_START: u32 = 3;
const U_VAR_IDX: u32 = 2;
const POW_PREFIX: u32 = 0x12345678;

#[derive(Default, Clone, PartialEq, Debug)]
struct QueryLayout {
    leaf: [usize; 4],
    path: [usize; 4],
    fri_witness: Vec<usize>,
    fri_path: Vec<usize>,
}

pub struct Built {
    pub redeem: Vec<u8>,
    pub payload: Vec<u8>,
    pub checks: Vec<String>,
}

pub struct Parts {
    digest: Vec<u8>,
    pub setup: Built,
    pub queries: Vec<Built>,
    batches: Vec<Range<usize>>,
    pub join: Vec<u8>,
    pub accepted: Vec<u8>,
    sections: Vec<(&'static str, usize)>,
    at: HashMap<&'static str, (usize, usize)>,
    /// One-transaction verifiers: (k, setup + the first k queries in one script/payload).
    pub onetx: Vec<(usize, Built)>,
    /// Payload layout of the one-transaction form: setup payload length, context length, record stride.
    pub onetx_layout: (usize, usize, usize),
    pub onetx_marks: Vec<Vec<(String, usize)>>,
    /// Payload offsets of the per-round proof-of-work nonces (phase 6), in transcript order.
    pub round_pow_offsets: Vec<usize>,
}

#[derive(Clone, Default)]
pub struct Opts {
    pub debug: bool,
    pub vector: bool,
    pub onetx: Vec<usize>,
    /// One-transaction verifier ends with the covenant successor check (receipt output) instead of `1`.
    pub onetx_receipt: bool,
    /// Phase-4 glue opcodes: OpFieldReduce in the transcript, vectorized DEEP coefficients in the
    /// setup, OpFieldBitProduct + OpFieldDot for query points and FRI twiddles.
    pub v2: bool,
    /// Phase-6 composition check: gates evaluated level by level with OpGather / OpFieldDot /
    /// OpFieldBitProduct / OpFieldBatchInv over one value vector (scalar only for thin serial tails).
    pub v3: bool,
}

impl Parts {
    pub fn part(&self, k: usize) -> &Built {
        if k == 0 { &self.setup } else { &self.queries[k - 1] }
    }
    pub fn n_parts(&self) -> usize {
        1 + self.queries.len()
    }
}

pub fn build(pf: &Proof, debug: bool) -> Parts {
    build_opts(pf, &Opts { debug, ..Default::default() })
}

pub fn build_opts(pf: &Proof, opts: &Opts) -> Parts {
    let debug = opts.debug;
    let v2 = opts.v2 || std::env::var("STWO_V2").is_ok_and(|v| v == "1");
    USE_REDUCE_OP.with(|c| c.set(v2));
    let v3 = opts.v3 || std::env::var("STWO_V3").is_ok_and(|v| v == "1");
    let n_queries = pf.c("n_queries") as usize;
    let log_n = pf.c("log_eval_size");
    let log_blowup = pf.c("log_blowup");
    let n_cols = pf.n_cols();
    let steps = pf.fri_steps();
    let cumulative: Vec<bool> = arr(&pf.j["config"]["cumulative"]).iter().map(|b| b.as_bool().unwrap()).collect();

    let z = qv(pf.dbg("z"));
    let alpha = qv(pf.dbg("alpha"));
    let oods_x = qv(pf.dbg("oods_x"));
    let oods_y = qv(pf.dbg("oods_y"));
    let oqc = qv(pf.dbg("oods_quotient_coef"));
    let fri_alphas: Vec<Q> = arr(pf.dbg("fri_alphas")).iter().map(qv).collect();
    let query_bits: Vec<Vec<u32>> = arr(pf.dbg("query_bits")).iter().map(us).collect();
    let queries: Vec<usize> = (0..n_queries).map(|k| (0..log_n as usize).map(|b| (query_bits[b][k] as usize) << b).sum()).collect();

    let mut pl = Payload::default();

    let salt = pl.put(&eq_(qv(pf.p("channel_salt"))));
    let trace_root = pl.put(&hv(pf.p("trace_root")));
    let interaction_root = pl.put(&hv(pf.p("interaction_root")));
    let composition_root = pl.put(&hv(pf.p("composition_root")));
    let nonce = |k: &str| us(pf.p(k)).iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let interaction_nonce = pl.put(&nonce("interaction_pow_nonce"));
    // stwo-circuits 4d8a7a0 transcript: reduced (mod P) channel digest, draw_two_qm31s, no OODS
    // proof of work, PoW over a 52-byte prefixed digest, queries from reduced words.
    let sc = pf.j["config"]["transcript"].as_str() == Some("sc-4d8a7a0");
    let oods_nonce = if sc { usize::MAX } else { pl.put(&nonce("oods_pow_nonce")) };
    // Optional per-round proof of work (phase 6, local stwo fork): bits in transcript order
    // [OODS point, FRI batching coefficient, FRI fold 0, fold 1, ...]; nonces for the nonzero rounds.
    let round_pow_bits: Vec<u32> =
        pf.j["config"]["round_pow_bits"].as_array().map(|a| a.iter().map(u).collect()).unwrap_or_default();
    let round_pow_nonces: Vec<usize> = pf.j["proof"]["round_pow_nonces"]
        .as_array()
        .map(|a| a.iter().map(|n| pl.put(&us(n).iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>())).collect())
        .unwrap_or_default();
    assert_eq!(round_pow_nonces.len(), round_pow_bits.iter().filter(|b| **b > 0).count());
    // (bits, nonce offset) for transcript round r, if that round grinds.
    let round_pow = |r: usize| -> Option<(u32, usize)> {
        let bits = round_pow_bits.get(r).copied().unwrap_or(0);
        (bits > 0).then(|| (bits, round_pow_nonces[round_pow_bits[..r].iter().filter(|b| **b > 0).count()]))
    };
    let claimed: Vec<Q> = arr(pf.p("claimed_sums")).iter().map(qv).collect();
    let claimed_off = pl.put(&claimed.iter().flat_map(|q| eq_(*q)).collect::<Vec<_>>());

    let oods_block = pl.b.len();
    let mut oods_offset: HashMap<(&str, usize), usize> = HashMap::new();
    for (key, name) in [("pre_at_oods", "pre"), ("trace_at_oods", "trace")] {
        for (k, v) in arr(pf.p(key)).iter().enumerate() {
            oods_offset.insert((name, k), pl.put(&eq_(qv(v))));
        }
    }
    for k in 0..n_cols[2] {
        if !pf.p("int_at_prev")[k].is_null() {
            oods_offset.insert(("intp", k), pl.put(&eq_(qv(&pf.p("int_at_prev")[k]))));
        }
        oods_offset.insert(("int", k), pl.put(&eq_(qv(&pf.p("int_at_oods")[k]))));
    }
    for (k, v) in arr(pf.p("comp_at_oods")).iter().enumerate() {
        oods_offset.insert(("comp", k), pl.put(&eq_(qv(v))));
    }
    let oods_len = pl.b.len() - oods_block;
    let oods_val = |name: &str, k: usize, pl: &Payload| -> Q {
        let o = oods_offset[&(name, k)];
        std::array::from_fn(|i| u32::from_le_bytes(pl.b[o + 4 * i..o + 4 * i + 4].try_into().unwrap()))
    };

    let output = hv(&pf.j["statement"]["output_digest"]);
    let alpha2 = qmul(alpha, alpha);
    let alpha3 = qmul(alpha2, alpha);
    let alpha4 = qmul(alpha3, alpha);
    let mut logup_terms = vec![];
    for i in 0..8 {
        let lo = u16::from_le_bytes(output[4 * i..4 * i + 2].try_into().unwrap()) as u32;
        let hi = u16::from_le_bytes(output[4 * i + 2..4 * i + 4].try_into().unwrap()) as u32;
        let c = qsub(
            qadd(qadd(qadd(m(GATE_RELATION_ID), qmul(m(OUTPUT_START + i as u32), alpha)), qmul(m(lo), alpha2)), qmul(m(hi), alpha3)),
            z,
        );
        logup_terms.push(qinv(c));
    }
    logup_terms.push(qinv(qsub(qadd(qadd(m(GATE_RELATION_ID), qmul(m(U_VAR_IDX), alpha)), alpha4), z)));
    let logup_total = claimed.iter().chain(&logup_terms).fold(ZERO, |acc, x| qadd(acc, *x));
    assert_eq!(logup_total, ZERO, "native LogUp sum");

    let ir = arr(&pf.j["composition_ir"]).clone();

    let exported: &Vec<Value> = arr(pf.dbg("oods_responses"));
    let mut group_keys: Vec<(u64, u64)> = vec![];
    let mut group_pts: Vec<(Q, Q)> = vec![];
    let mut responses: Vec<Response> = vec![];
    {
        let mut spec: Vec<(usize, usize, &str)> = vec![];
        spec.extend((0..n_cols[0]).map(|c| (0, c, "pre")));
        spec.extend((0..n_cols[1]).map(|c| (1, c, "trace")));
        for c in 0..n_cols[2] {
            if cumulative[c] {
                spec.extend([(2, c, "int"), (2, c, "intp"), (2, c, "int")]);
            } else {
                spec.push((2, c, "int"));
            }
        }
        spec.extend((0..n_cols[3]).map(|c| (3, c, "comp")));
        assert_eq!(spec.len(), exported.len(), "OODS response count");
        for ((t, c, name), e) in spec.into_iter().zip(exported) {
            assert_eq!((u(&e["trace"]) as usize, u(&e["col"]) as usize), (t, c));
            let key = (e["pt"][0].as_u64().unwrap(), e["pt"][1].as_u64().unwrap());
            let group = group_keys.iter().position(|k| *k == key).unwrap_or_else(|| {
                group_keys.push(key);
                group_pts.push((qv(&e["ptv"][0]), qv(&e["ptv"][1])));
                group_keys.len() - 1
            });
            responses.push(Response {
                group,
                oods_value: oods_val(name, c, &pl),
                oods_offset: oods_offset[&(name, c)],
                trace: t,
                col: c,
            });
        }
    }
    let mut groups: Vec<Group> = group_pts
        .iter()
        .map(|&(gx, gy)| {
            let offset = if (gx, gy) == (oods_x, oods_y) {
                None
            } else {
                let ox = qadd(qmul(gx, oods_x), qmul(gy, oods_y));
                let oy = qsub(qmul(gy, oods_x), qmul(gx, oods_y));
                assert!(ox[1..] == [0; 3] && oy[1..] == [0; 3], "sample point offset must be an M31 point");
                Some([ox[0], oy[0]])
            };
            let (d, e) = (im(gy), im(gx));
            Group { offset, a: ZERO, b: ZERO, d, e, f: qsub(qmul(d, gx), qmul(e, gy)) }
        })
        .collect();
    let mut mul_v = vec![ZERO; groups.len()];
    let mut p = [0, 0, P - 2, 0];
    for (i, r) in responses.iter().enumerate() {
        if i > 0 {
            p = qmul(p, oqc);
        }
        groups[r.group].a = qadd(groups[r.group].a, qmul(p, im(r.oods_value)));
        mul_v[r.group] = qadd(mul_v[r.group], qmul(p, r.oods_value));
    }
    for (gi, g) in groups.iter_mut().enumerate() {
        g.b = qsub(qmul(g.d, mul_v[gi]), qmul(g.a, group_pts[gi].1));
    }
    assert_ne!(groups.iter().fold(ONE, |acc, g| qmul(acc, g.d)), ZERO);

    let fri_roots: Vec<usize> = arr(pf.p("fri_roots")).iter().map(|r| pl.put(&hv(r))).collect();
    let last_layer = qv(&pf.p("fri_last_layer")[0]);
    let last_layer_off = pl.put(&eq_(last_layer));
    let fri_nonce = pl.put(&nonce("fri_pow_nonce"));

    let q_base = pl.b.len();
    let mut layout: Option<QueryLayout> = None;
    let mut stride = 0;
    let fri_input_expected: Vec<Q> = arr(pf.dbg("fri_input")).iter().map(qv).collect();
    for k in 0..n_queries {
        let start = pl.b.len();
        let rel = |o: usize| o - start;
        let mut ql = QueryLayout::default();
        let q = queries[k];
        let qx = u(&pf.dbg("query_x")[k]);
        let qy = u(&pf.dbg("query_y")[k]);
        for t in 0..4 {
            let leaf: Vec<u8> = pf.leaf_order(t).iter().flat_map(|&c| e4(pf.sample(t, c, k))).collect();
            ql.leaf[t] = rel(pl.put(&leaf));
            let path: Vec<u8> = arr(&pf.p("auth_paths")[t][k]).iter().flat_map(hv).collect();
            ql.path[t] = rel(pl.put(&path));
        }

        let mut s_acc = vec![ZERO; groups.len()];
        let mut p = [0, 0, P - 2, 0];
        for (i, r) in responses.iter().enumerate() {
            if i > 0 {
                p = qmul(p, oqc);
            }
            s_acc[r.group] = qadd(s_acc[r.group], qmul(p, m(pf.sample(r.trace, r.col, k))));
        }
        let mut fri_input = ZERO;
        for (g, s) in groups.iter().zip(&s_acc) {
            let num = qsub(qadd(qmul(g.a, m(qy)), g.b), qmul(g.d, *s));
            let den = qsub(qmul(g.d, m(qx)), qadd(qmul(g.e, m(qy)), g.f));
            fri_input = qadd(fri_input, qmul(num, qinv(den)));
        }
        assert_eq!(fri_input, fri_input_expected[k], "native DEEP quotient, query {k}");

        let mut cur = fri_input;
        let mut shift = 0u32;
        let mut base: Pt = [qx, qy];
        let mut n_doubles = 0;
        for (l, &step) in steps.iter().enumerate() {
            let bits_l: Vec<u32> = (0..step).map(|i| ((q >> (shift + i)) & 1) as u32).collect();
            if l == 0 {
                if bits_l[0] == 1 {
                    base = conj(base);
                }
                for (i, &b) in bits_l.iter().enumerate().skip(1) {
                    if b == 1 {
                        base = cmul(base, conj(gen_pt(i as u32)));
                    }
                }
            } else {
                for _ in 0..n_doubles {
                    base = cmul(base, base);
                }
                for (i, &b) in bits_l.iter().enumerate() {
                    if b == 1 {
                        base = cmul(base, conj(gen_pt(i as u32 + 1)));
                    }
                }
            }
            let twiddles = fri_twiddles(base, step, l == 0);
            n_doubles = if l == 0 { step - 1 } else { step };

            let witness: Vec<Q> = arr(&pf.p("fri_witness")[l][k]).iter().map(qv).collect();
            let pos = (q >> shift) & ((1 << step) - 1);
            assert_eq!(witness[pos], cur, "native FRI coset check, query {k} layer {l}");
            ql.fri_witness.push(rel(pl.put(&witness.iter().flat_map(|q| eq_(*q)).collect::<Vec<_>>())));
            ql.fri_path.push(rel(pl.put(&arr(&pf.p("fri_auth_paths")[l][k]).iter().flat_map(hv).collect::<Vec<_>>())));

            let mut values = witness;
            let mut a = fri_alphas[l];
            for tws in &twiddles {
                values = (0..tws.len())
                    .map(|j| {
                        let (even, odd) = (values[2 * j], values[2 * j + 1]);
                        qadd(qadd(even, odd), qmul(a, qmul(qsub(even, odd), m(tws[j]))))
                    })
                    .collect();
                a = qmul(a, a);
            }
            cur = values[0];
            shift += step;
        }
        assert_eq!(cur, last_layer, "native FRI last layer, query {k}");

        let size = pl.b.len() - start;
        match &layout {
            None => {
                layout = Some(ql);
                stride = size;
            }
            Some(first) => assert!(*first == ql && stride == size, "query blocks must share one layout"),
        }
    }
    let ql = layout.unwrap();

    let config12: Vec<u8> = match pf.j["config"].get("circuit_config_words") {
        Some(words) => us(words).iter().flat_map(|w| w.to_le_bytes()).collect(),
        None => std::iter::once(log_blowup as u8)
            .chain(us(&pf.j["config"]["component_log_sizes"]).iter().map(|&x| x as u8))
            .collect(),
    };
    assert_eq!(config12.len(), 12);
    let root_bytes = hv(&pf.j["statement"]["preprocessed_root"]);

    assert!(interaction_root == trace_root + 32 && composition_root == trace_root + 64, "commitment roots must be adjacent");
    assert!(fri_roots.iter().enumerate().all(|(l, &o)| o == fri_roots[0] + 32 * l), "FRI roots must be adjacent");
    let n_layers = fri_roots.len();
    let mut alphas: Vec<(String, Q)> = vec![];
    for (l, &step) in steps.iter().enumerate() {
        let mut a = fri_alphas[l];
        for f in 0..step {
            alphas.push((format!("fa{l}_{f}"), a));
            a = qmul(a, a);
        }
    }
    let mut ctx = root_bytes.clone();
    ctx.extend_from_slice(&pl.b[trace_root..trace_root + 96]);
    ctx.extend_from_slice(&pl.b[fri_roots[0]..fri_roots[0] + 32 * n_layers]);
    let c_last = ctx.len();
    ctx.extend(eq_(last_layer));
    let c_oqc = ctx.len();
    ctx.extend(eq_(oqc));
    let c_alpha = ctx.len();
    for (_, a) in &alphas {
        ctx.extend(eq_(*a));
    }
    let c_groups = ctx.len();
    for grp in &groups {
        for v in [grp.d, grp.e, grp.f, grp.a, grp.b] {
            ctx.extend(eq_(v));
        }
    }
    let c_pos = ctx.len();
    for &q in &queries {
        ctx.extend((q as u32).to_le_bytes());
    }
    let (c_trace, c_fri) = (32, 128);
    let digest = Blake2s256::digest(&ctx).to_vec();

    let batches: Vec<Range<usize>> = (0..n_queries).step_by(WIDTH).map(|s| s..(s + WIDTH).min(n_queries)).collect();
    let accepted = accepted_redeem(&root_bytes, &output);
    let join = join_redeem(&spk_bytes(&pay_to_script_hash_script(&accepted)), 1 + batches.len());
    let successor_spk = spk_bytes(&pay_to_script_hash_script(&join));

    let mut g = G::new(debug, &[]);
    define_m31_tower(&mut g);
    g.data(&root_bytes);
    g.name("root");
    g.data(&output);
    g.name("output");
    g.data(&digest);
    g.name("T");
    let mut n_draws = 0u32;

    g.data(&[0; 32]);
    g.name("D");
    let mix = |g: &mut G, n_draws: &mut u32| {
        g.take("D");
        g.swap();
        g.cat();
        g.blake();
        if sc {
            reduce_words(g, 8);
        }
        g.name("D");
        *n_draws = 0;
    };
    let draw_u32s = |g: &mut G, n_draws: &mut u32| {
        g.pick("D");
        let mut d = n_draws.to_le_bytes().to_vec();
        d.push(0);
        g.data(&d);
        g.cat();
        g.blake();
        if sc {
            reduce_words(g, 8);
        }
        *n_draws += 1;
    };
    let draw_qm31 = |g: &mut G, n_draws: &mut u32| {
        draw_u32s(g, n_draws);
        if sc {
            g.substr(0, 16);
            return;
        }
        g.name("H");
        for i in 0..4 {
            for (word, double) in [(2 * i, false), (2 * i + 1, true)] {
                g.pick("H");
                g.substr(4 * word, 4 * word + 4);
                g.data(&[0]);
                g.cat();
                if double {
                    g.op(OpDup, 0, Some(0));
                    g.op(OpAdd, 2, Some(0));
                    g.op(OpAdd, 2, Some(0));
                }
            }
            g.num(P as i64);
            g.op(OpMod, 2, Some(0));
            g.num(4);
            g.op(OpNum2Bin, 2, Some(4));
            if i > 0 {
                g.cat();
            }
        }
        g.drop_slot("H");
    };
    let pow = |g: &mut G, n_draws: &mut u32, bits: u32, nonce_off: usize| {
        if sc {
            // H(POW_PREFIX, [0; 12], digest, n_bits) reduced; H(that, nonce) reduced; low bits of word 0.
            g.data(&[POW_PREFIX.to_le_bytes().to_vec(), vec![0; 12]].concat());
            g.pick("D");
            g.cat();
            g.data(&bits.to_le_bytes());
            g.cat();
            g.blake();
            reduce_words(g, 8);
            g.read(nonce_off, 8);
            g.cat();
            g.blake();
            g.substr(0, 4);
            reduce_words(g, 1);
            g.data(&[0]);
            g.cat();
            g.num(1i64 << bits);
            g.op(OpMod, 2, Some(0));
            g.num(0);
            g.check_num("proof of work");
            g.read(nonce_off, 8);
            mix(g, n_draws);
            return;
        }
        g.data(&POW_PREFIX.to_le_bytes());
        g.pick("D");
        g.cat();
        g.data(&bits.to_le_bytes());
        g.cat();
        g.blake();
        g.read(nonce_off, 8);
        g.cat();
        g.blake();
        g.substr(0, 4);
        g.data(&[0]);
        g.cat();
        g.num(1i64 << bits);
        g.op(OpMod, 2, Some(0));
        g.num(0);
        g.check_num("proof of work");
        g.read(nonce_off, 8);
        mix(g, n_draws);
    };

    g.read(salt, 16);
    mix(&mut g, &mut n_draws);
    let fri_words: Vec<u8> = if sc {
        [pf.c("pow_bits"), log_blowup, n_queries as u32, 0, pf.c("fold_step"), pf.c("lifting_log_size"), 0, 0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    } else {
        [pf.c("pow_bits"), log_blowup, n_queries as u32, 0, pf.c("fold_step")].iter().flat_map(|w| w.to_le_bytes()).collect()
    };
    g.data(&fri_words);
    mix(&mut g, &mut n_draws);
    g.pick("root");
    mix(&mut g, &mut n_draws);
    g.data(&config12);
    g.pick("root");
    g.cat();
    g.blake();
    if debug {
        g.op(OpDup, 0, Some(32));
        g.data(&hv(&pf.j["statement"]["circuit_hash"]));
        g.check("circuit hash");
    }
    mix(&mut g, &mut n_draws);
    if sc {
        // mix_u32s of the output QM31s as 4 limbs each: (lo16, hi16, 0, 0) per output word.
        let limbs: Vec<u8> = output
            .chunks(4)
            .flat_map(|w| [u16::from_le_bytes([w[0], w[1]]) as u32, u16::from_le_bytes([w[2], w[3]]) as u32, 0, 0])
            .flat_map(|x| x.to_le_bytes())
            .collect();
        g.data(&limbs);
    } else {
        g.pick("output");
    }
    mix(&mut g, &mut n_draws);
    g.read(trace_root, 32);
    mix(&mut g, &mut n_draws);
    pow(&mut g, &mut n_draws, pf.c("interaction_pow_bits"), interaction_nonce);
    if sc {
        draw_u32s(&mut g, &mut n_draws);
        g.name("ZA");
        g.pick("ZA");
        g.substr(0, 16);
        g.name("z");
        g.take("ZA");
        g.substr(16, 32);
        g.name("alpha");
    } else {
        draw_qm31(&mut g, &mut n_draws);
        g.name("z");
        draw_qm31(&mut g, &mut n_draws);
        g.name("alpha");
    }
    g.expect("z", &eq_(z));
    g.expect("alpha", &eq_(alpha));

    g.pick("alpha");
    g.pick("alpha");
    g.f(OpFieldMul);
    g.name("a2");
    g.pick("a2");
    g.pick("alpha");
    g.f(OpFieldMul);
    g.name("a3");
    g.data(&eq_(ZERO));
    g.name("sum");
    for i in 0..9usize {
        g.data(&e4(GATE_RELATION_ID));
        g.pick("alpha");
        g.data(&e4(if i < 8 { OUTPUT_START + i as u32 } else { U_VAR_IDX }));
        g.f(OpFieldMul);
        g.f(OpFieldAdd);
        if i < 8 {
            for (half, power) in [(0, "a2"), (2, "a3")] {
                g.pick("output");
                g.substr(4 * i + half, 4 * i + half + 2);
                g.data(&[0, 0]);
                g.cat();
                g.pick(power);
                g.f(OpFieldMul);
                g.f(OpFieldAdd);
            }
        } else {
            g.pick("a3");
            g.pick("alpha");
            g.f(OpFieldMul);
            g.f(OpFieldAdd);
        }
        g.pick("z");
        g.f(OpFieldSub);
        g.inv();
        g.take("sum");
        g.f(OpFieldAdd);
        g.name("sum");
    }
    for c in 0..claimed.len() {
        g.take("sum");
        g.read(claimed_off + 16 * c, 16);
        g.f(OpFieldAdd);
        g.name("sum");
    }
    g.take("sum");
    g.data(&eq_(ZERO));
    g.check("logup sum");
    g.drop_slot("a2");
    g.drop_slot("a3");

    g.read(claimed_off, 16 * claimed.len());
    mix(&mut g, &mut n_draws);
    g.read(interaction_root, 32);
    mix(&mut g, &mut n_draws);
    draw_qm31(&mut g, &mut n_draws);
    g.name("coeff");
    g.read(composition_root, 32);
    mix(&mut g, &mut n_draws);
    if !sc {
        pow(&mut g, &mut n_draws, pf.c("oods_pow_bits"), oods_nonce);
    }
    if let Some((bits, off)) = round_pow(0) {
        pow(&mut g, &mut n_draws, bits, off);
    }

    draw_qm31(&mut g, &mut n_draws);
    g.name("t");
    g.pick("t");
    g.pick("t");
    g.f(OpFieldMul);
    g.name("t2");
    g.pick("t2");
    g.data(&eq_(ONE));
    g.f(OpFieldAdd);
    g.inv();
    g.name("den_inv");
    g.data(&eq_(ONE));
    g.take("t2");
    g.f(OpFieldSub);
    g.pick("den_inv");
    g.f(OpFieldMul);
    g.name("px");
    g.pick("t");
    g.take("t");
    g.f(OpFieldAdd);
    g.take("den_inv");
    g.f(OpFieldMul);
    g.name("py");
    g.expect("px", &eq_(oods_x));
    g.expect("py", &eq_(oods_y));
    g.read(oods_block, oods_len);
    mix(&mut g, &mut n_draws);

    g.section("transcript, proof-of-work, LogUp, OODS point");
    if v3 {
        assert_eq!(oods_block, claimed_off + 16 * claimed.len(), "claimed sums must precede the OODS block");
        emit_ir_vec(&mut g, &ir, &oods_offset, claimed_off, oods_block + oods_len - claimed_off);
    } else {
        emit_ir(&mut g, &ir, &oods_offset, claimed_off);
    }

    g.section("composition check (translated circuit gates)");
    if let Some((bits, off)) = round_pow(1) {
        pow(&mut g, &mut n_draws, bits, off);
    }
    draw_qm31(&mut g, &mut n_draws);
    g.name("oqc");
    g.expect("oqc", &eq_(oqc));
    for (l, &root) in fri_roots.iter().enumerate() {
        g.read(root, 32);
        mix(&mut g, &mut n_draws);
        if let Some((bits, off)) = round_pow(2 + l) {
            pow(&mut g, &mut n_draws, bits, off);
        }
        draw_qm31(&mut g, &mut n_draws);
        g.name(&format!("fa{l}_0"));
        g.expect(&format!("fa{l}_0"), &eq_(fri_alphas[l]));
        for f in 1..steps[l] {
            g.pick(&format!("fa{l}_{}", f - 1));
            g.op(OpDup, 0, Some(16));
            g.f(OpFieldMul);
            g.name(&format!("fa{l}_{f}"));
        }
    }
    g.read(last_layer_off, 16);
    mix(&mut g, &mut n_draws);
    pow(&mut g, &mut n_draws, pf.c("pow_bits"), fri_nonce);
    for i in 0..n_queries.div_ceil(8) {
        draw_u32s(&mut g, &mut n_draws);
        if i > 0 {
            g.cat();
        }
    }
    g.name("QW");
    g.drop_slot("D");
    for k in 0..n_queries {
        g.pick("QW");
        g.substr(4 * k, 4 * k + 4);
        g.data(&[0]);
        g.cat();
        g.num(1i64 << log_n);
        g.op(OpMod, 2, Some(0));
        g.num(4);
        g.op(OpNum2Bin, 2, Some(4));
        if k > 0 {
            g.cat();
        }
    }
    g.name("pos");
    g.drop_slot("QW");

    g.section("FRI commitments, query draws");
    for (gi, grp) in groups.iter().enumerate() {
        match grp.offset {
            None => {
                g.pick("px");
                g.name(&format!("gx{gi}"));
                g.pick("py");
                g.name(&format!("gy{gi}"));
            }
            Some([cx, cy]) => {
                g.pick("px");
                g.data(&e4(cx));
                g.f(OpFieldMul);
                g.pick("py");
                g.data(&e4(cy));
                g.f(OpFieldMul);
                g.f(OpFieldSub);
                g.name(&format!("gx{gi}"));
                g.pick("px");
                g.data(&e4(cy));
                g.f(OpFieldMul);
                g.pick("py");
                g.data(&e4(cx));
                g.f(OpFieldMul);
                g.f(OpFieldAdd);
                g.name(&format!("gy{gi}"));
            }
        }
        for (src, dst) in [("gy", "d"), ("gx", "e")] {
            g.data(&[0; 8]);
            g.pick(&format!("{src}{gi}"));
            g.substr(8, 16);
            g.cat();
            g.name(&format!("{dst}{gi}"));
        }
        g.pick(&format!("d{gi}"));
        g.pick(&format!("gx{gi}"));
        g.f(OpFieldMul);
        g.pick(&format!("e{gi}"));
        g.pick(&format!("gy{gi}"));
        g.f(OpFieldMul);
        g.f(OpFieldSub);
        g.name(&format!("f{gi}"));
        if !v2 {
            g.data(&eq_(ZERO));
            g.name(&format!("a{gi}"));
            g.data(&eq_(ZERO));
            g.name(&format!("mv{gi}"));
        }
    }
    if v2 {
        // PW = p0 * oqc^i for all responses; per sample point: gather the point's weights and the limb
        // rows of its OODS values, one 4-row dot gives sum p v limb by limb, then mv = R . (1, i, u, iu)
        // and a = sum p im(v) = R[2] u + R[3] iu.
        let n_resp = responses.len();
        g.pick("oqc");
        g.num(n_resp as i64);
        g.op(OpFieldPowers, 2, Some(16 * n_resp));
        g.data(&eq_([0, 0, P - 2, 0]));
        g.num(1);
        g.num(n_resp as i64);
        g.op(OpFieldDot, 4, Some(16 * n_resp));
        g.name("PW");
        g.read(oods_block, oods_len);
        g.name("OB");
        g.data(&[eq_([1, 0, 0, 0]), eq_([0, 1, 0, 0]), eq_([0, 0, 1, 0]), eq_([0, 0, 0, 1])].concat());
        g.name("BASIS");
        for gi in 0..groups.len() {
            let members: Vec<(usize, usize)> = responses
                .iter()
                .enumerate()
                .filter(|(_, r)| r.group == gi)
                .map(|(i, r)| (i, (r.oods_offset - oods_block) / 16))
                .collect();
            let n = members.len();
            g.pick("OB");
            let idx: Vec<u8> =
                (0..4).flat_map(|l| members.iter().map(move |(_, k)| (4 * k + l) as u16)).flat_map(|x| x.to_le_bytes()).collect();
            g.data(&idx);
            g.num(4);
            g.op(OpGather, 3, Some(16 * n));
            g.pick("PW");
            g.data(&members.iter().flat_map(|(i, _)| (*i as u16).to_le_bytes()).collect::<Vec<u8>>());
            g.num(16);
            g.op(OpGather, 3, Some(16 * n));
            g.num(n as i64);
            g.num(4);
            g.op(OpFieldDot, 4, Some(64));
            g.name("R");
            g.pick("R");
            g.pick("BASIS");
            g.num(4);
            g.num(1);
            g.op(OpFieldDot, 4, Some(16));
            g.name(&format!("mv{gi}"));
            g.take("R");
            g.substr(32, 64);
            g.pick("BASIS");
            g.substr(32, 64);
            g.num(2);
            g.num(1);
            g.op(OpFieldDot, 4, Some(16));
            g.name(&format!("a{gi}"));
        }
        g.drop_slot("OB");
        g.drop_slot("BASIS");
    }
    if !v2 {
    g.data(&eq_([0, 0, P - 2, 0]));
    g.name("p");
    for (i, r) in responses.iter().enumerate() {
        if i > 0 {
            g.take("p");
            g.pick("oqc");
            g.f(OpFieldMul);
            g.name("p");
        }
        g.read(oods_block + (r.oods_offset - oods_block), 16);
        g.name("v");
        g.take(&format!("a{}", r.group));
        g.data(&[0; 8]);
        g.pick("v");
        g.substr(8, 16);
        g.cat();
        g.pick("p");
        g.f(OpFieldMul);
        g.f(OpFieldAdd);
        g.name(&format!("a{}", r.group));
        g.take(&format!("mv{}", r.group));
        g.take("v");
        g.pick("p");
        g.f(OpFieldMul);
        g.f(OpFieldAdd);
        g.name(&format!("mv{}", r.group));
    }
    g.drop_slot("p");
    }
    for gi in 0..groups.len() {
        g.pick(&format!("d{gi}"));
        g.take(&format!("mv{gi}"));
        g.f(OpFieldMul);
        g.pick(&format!("a{gi}"));
        g.take(&format!("gy{gi}"));
        g.f(OpFieldMul);
        g.f(OpFieldSub);
        g.name(&format!("b{gi}"));
        g.drop_slot(&format!("gx{gi}"));
    }
    g.data(&eq_(ONE));
    for gi in 0..groups.len() {
        g.pick(&format!("d{gi}"));
        g.f(OpFieldMul);
    }
    g.inv();
    g.op(OpDrop, 1, None);
    for n in ["px", "py", "coeff", "z", "alpha"] {
        g.drop_slot(n);
    }

    g.section("DEEP coefficients per sample point");
    g.pick("root");
    g.read(trace_root, 96);
    g.cat();
    g.read(fri_roots[0], 32 * n_layers);
    g.cat();
    g.read(last_layer_off, 16);
    g.cat();
    g.pick("oqc");
    g.cat();
    for (n, _) in &alphas {
        g.pick(n);
        g.cat();
    }
    for gi in 0..groups.len() {
        for v in GROUP_FIELDS {
            g.pick(&format!("{v}{gi}"));
            g.cat();
        }
    }
    g.take("pos");
    g.cat();
    g.blake();
    g.take("T");
    g.check("context digest");
    if v2 {
        // Keep the response weights for the one-transaction query prologue.
        let names: Vec<String> = g.st.iter().filter_map(|s| s.name.clone()).filter(|n| n != "PW").collect();
        for n in names {
            g.drop_slot(&n);
        }
    } else {
        drop_all(&mut g);
    }
    let g_setup_body = g.clone();
    if v2 {
        g.drop_slot("PW");
    }
    successor(&mut g, &successor_spk);
    g.section("context digest and successor");
    let setup = Built { redeem: g.s, payload: pl.b[..q_base].to_vec(), checks: g.checks };
    let sections = g.sections;

    let n_groups = groups.len();
    let leaf_pos: Vec<Vec<usize>> = (0..4)
        .map(|t| {
            let order = pf.leaf_order(t);
            let mut pos = vec![0; order.len()];
            for (i, &c) in order.iter().enumerate() {
                pos[c] = i;
            }
            pos
        })
        .collect();
    let mut group_samples: Vec<Vec<(usize, usize)>> = vec![vec![]; n_groups];
    for (i, r) in responses.iter().enumerate() {
        group_samples[r.group].push((i, ql.leaf[r.trace] + 4 * leaf_pos[r.trace][r.col]));
    }
    let mut exps = std::collections::BTreeSet::new();
    for s in &group_samples {
        exps.insert(s[0].0);
        exps.extend(s.windows(2).map(|w| w[1].0 - w[0].0));
    }
    exps.remove(&0);
    let pw = |e: usize| format!("oqc^{e}");
    let emit_query = |g: &mut G, k: usize, qb: usize| {
        g.read(c_pos + 4 * k, 4);
        g.name("q");
        g.data(&ept(gen_pt(log_n + 1)));
        g.name("P");
        for i in 1..log_n {
            g.bit("q", i);
            g.iff(|g| {
                g.take("P");
                g.data(&ept(gen_pt(i)));
                g.f(OpFieldMul);
                g.name("P");
            });
        }
        g.bit("q", 0);
        g.iff(|g| conj_top(g, "P"));
        if debug {
            g.pick("P");
            g.data(&ept([u(&pf.dbg("query_x")[k]), u(&pf.dbg("query_y")[k])]));
            g.check("query point");
        }
        g.mark("query point");

        for t in 0..4 {
            g.num(0);
            g.read(qb + ql.leaf[t], 4 * n_cols[t]);
            g.blake();
            g.pick("q");
            merkle_path(g, qb + ql.path[t], log_n);
            match t {
                0 => g.pick("root"),
                _ => g.read(c_trace + 32 * (t - 1), 32),
            }
            g.check(&format!("trace tree {t} root"));
        }
        g.mark("trace leaves + Merkle (4 trees)");

        g.pick("P");
        g.substr(0, 4);
        g.name("qx");
        g.pick("P");
        g.substr(4, 8);
        g.name("qy");
        g.data(&eq_(ZERO));
        g.name("cur");
        for (gi, samples) in group_samples.iter().enumerate() {
            let &(mut e, off) = samples.last().unwrap();
            g.read(qb + off, 4);
            for &(next, off) in samples.iter().rev().skip(1) {
                g.pick(&pw(e - next));
                g.f(OpFieldMul);
                g.read(qb + off, 4);
                g.f(OpFieldAdd);
                e = next;
            }
            if e != 0 {
                g.pick(&pw(e));
                g.f(OpFieldMul);
            }
            g.pick("p0");
            g.f(OpFieldMul);
            g.name(&format!("S{gi}"));
            g.pick(&format!("d{gi}"));
            g.pick("qx");
            g.f(OpFieldMul);
            g.pick(&format!("e{gi}"));
            g.pick("qy");
            g.f(OpFieldMul);
            g.pick(&format!("f{gi}"));
            g.f(OpFieldAdd);
            g.f(OpFieldSub);
            g.inv();
            g.pick(&format!("a{gi}"));
            g.pick("qy");
            g.f(OpFieldMul);
            g.pick(&format!("b{gi}"));
            g.f(OpFieldAdd);
            g.pick(&format!("d{gi}"));
            g.take(&format!("S{gi}"));
            g.f(OpFieldMul);
            g.f(OpFieldSub);
            g.f(OpFieldMul);
            g.take("cur");
            g.f(OpFieldAdd);
            g.name("cur");
        }
        g.drop_slot("qx");
        g.drop_slot("qy");
        if debug {
            g.pick("cur");
            g.data(&eq_(fri_input_expected[k]));
            g.check("FRI input");
        }
        g.mark("DEEP quotient");

        g.take("P");
        g.name("B");
        let mut shift = 0u32;
        let mut n_doubles = 0;
        for (l, &step) in steps.iter().enumerate() {
            if l == 0 {
                g.bit("q", 0);
                g.iff(|g| conj_top(g, "B"));
                for i in 1..step {
                    g.bit("q", i);
                    g.iff(|g| {
                        g.take("B");
                        g.data(&ept(conj(gen_pt(i))));
                        g.f(OpFieldMul);
                        g.name("B");
                    });
                }
            } else {
                if n_doubles == 0 {
                    g.take("B");
                    g.name("B");
                }
                for _ in 0..n_doubles {
                    g.take("B");
                    g.op(OpDup, 0, Some(8));
                    g.f(OpFieldMul);
                    g.name("B");
                }
                for i in 0..step {
                    g.bit("q", shift + i);
                    g.iff(|g| {
                        g.take("B");
                        g.data(&ept(conj(gen_pt(i + 1))));
                        g.f(OpFieldMul);
                        g.name("B");
                    });
                }
            }
            n_doubles = if l == 0 { step - 1 } else { step };
            emit_twiddles(g, step, l == 0);
            g.mark("FRI point + twiddles");

            g.pick("q");
            if shift > 0 {
                g.num(1i64 << shift);
                g.op(OpDiv, 2, Some(0));
            }
            g.num(1i64 << step);
            g.op(OpMod, 2, Some(0));
            g.num(16);
            g.op(OpMul, 2, Some(0));
            g.num((g.base + qb + ql.fri_witness[l]) as i64);
            g.op(OpAdd, 2, Some(0));
            g.read_dyn(16);
            g.take("cur");
            g.check("FRI coset value");
            g.mark("FRI coset check");

            let n = 1usize << step;
            let packed = step > 1 && log_n - shift >= 2;
            let leaves = if packed { n / 4 } else { n };
            g.num(0);
            for c in 0..leaves {
                g.read(qb + ql.fri_witness[l] + 16 * (n / leaves) * c, 16 * (n / leaves));
                g.blake();
            }
            let mut width = leaves;
            while width > 1 {
                for pair in 0..width / 2 {
                    g.roll(width - 1 - pair);
                    g.roll(width - 1 - pair);
                    g.cat();
                    g.blake();
                }
                width /= 2;
            }
            g.pick("q");
            g.num(1i64 << (shift + step));
            g.op(OpDiv, 2, Some(0));
            merkle_path(g, qb + ql.fri_path[l], log_n - shift - step);
            g.read(c_fri + 32 * l, 32);
            g.check(&format!("FRI layer {l} root"));
            g.mark("FRI leaf hash + Merkle");

            for j in 0..n {
                g.read(qb + ql.fri_witness[l] + 16 * j, 16);
            }
            let mut len = n;
            for f in 0..step as usize {
                for j in (0..len / 2).rev() {
                    g.op(OpOver, 0, Some(16));
                    g.op(OpOver, 0, Some(16));
                    g.f(OpFieldAdd);
                    g.op(OpRot, 0, None);
                    g.op(OpRot, 0, None);
                    let n_st = g.st.len();
                    g.st[n_st - 3..].rotate_left(1);
                    g.st[n_st - 3..].rotate_left(1);
                    g.f(OpFieldSub);
                    g.pick(&format!("tw{f}_{j}"));
                    g.f(OpFieldMul);
                    g.pick(&format!("fa{l}_{f}"));
                    g.f(OpFieldMul);
                    g.f(OpFieldAdd);
                    g.op(OpToAltStack, 1, None);
                }
                for _ in 0..len / 2 {
                    g.s.push(OpFromAltStack);
                    g.push(16);
                }
                len /= 2;
            }
            g.name("cur");
            drop_twiddles(g);
            g.mark("FRI fold");
            shift += step;
        }
        g.read(c_last, 16);
        g.take("cur");
        g.check("FRI last layer");
        g.drop_slot("B");
        g.drop_slot("q");
        g.mark("FRI last layer");
    };

    let prologue = |g: &mut G| {
            define_m31_tower(g);
            g.data(&digest);
            g.name("T");
            g.read(0, ctx.len());
            g.blake();
            g.take("T");
            g.check("context digest");
            g.read(0, 32);
            g.name("root");
            g.read(c_oqc, 16);
            g.name(&pw(1));
            let top_bit = exps.last().unwrap().ilog2();
            for b in 1..=top_bit {
                g.pick(&pw(1 << (b - 1)));
                g.op(OpDup, 0, Some(16));
                g.f(OpFieldMul);
                g.name(&pw(1 << b));
            }
            for &e in exps.iter().filter(|e| !e.is_power_of_two()) {
                let mut bits = (0..=top_bit).map(|b| 1usize << b).filter(|b| e & b != 0);
                g.pick(&pw(bits.next().unwrap()));
                for b in bits {
                    g.pick(&pw(b));
                    g.f(OpFieldMul);
                }
                g.name(&pw(e));
            }
            for b in 0..=top_bit {
                if !exps.contains(&(1 << b)) {
                    g.drop_slot(&pw(1 << b));
                }
            }
            g.data(&eq_([0, 0, P - 2, 0]));
            g.name("p0");
            for (i, (n, _)) in alphas.iter().enumerate() {
                g.read(c_alpha + 16 * i, 16);
                g.name(n);
            }
            for gi in 0..n_groups {
                for (j, v) in GROUP_FIELDS.iter().enumerate() {
                    g.read(c_groups + 80 * gi + 16 * j, 16);
                    g.name(&format!("{v}{gi}"));
                }
            }
    };
    let query_parts: Vec<Built> = batches
        .iter()
        .map(|batch| {
            let mut g = G::new(debug, &[]);
            prologue(&mut g);
            let mut payload = ctx.clone();
            for k in batch.clone() {
                let qb = payload.len();
                payload.extend_from_slice(&pl.b[q_base + k * stride..q_base + (k + 1) * stride]);
                emit_query(&mut g, k, qb);
            }
            drop_all(&mut g);
            successor(&mut g, &successor_spk);
            Built { redeem: g.s, payload, checks: g.checks }
        })
        .collect();

    let mut onetx = vec![];
    let mut onetx_marks = vec![];
    for &k in &opts.onetx {
        if opts.vector {
            let (built, marks) = vector_onetx(&VecCtx {
                pf,
                k,
                g_setup: &g_setup_body,
                q_base,
                ctx: &ctx,
                pl: &pl.b,
                stride,
                ql: &ql,
                digest: &digest,
                responses: &responses,
                n_groups: groups.len(),
                leaf_pos: &leaf_pos,
                queries: &queries,
                steps: &steps,
                log_n,
                n_cols,
                c_pos,
                c_oqc,
                c_alpha,
                c_groups,
                c_trace,
                c_fri,
                c_last,
                alpha_index: &alphas.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
                receipt_spk: opts.onetx_receipt.then(|| spk_bytes(&pay_to_script_hash_script(&accepted))),
                v2,
            });
            onetx_marks.push(marks);
            onetx.push((k, built));
            continue;
        }
        let mut g = g_setup_body.clone();
        g.base = q_base;
        g.mark("setup");
        prologue(&mut g);
        g.mark("query prologue");
        let mut payload = pl.b[..q_base].to_vec();
        payload.extend_from_slice(&ctx);
        for j in 0..k {
            let qb = ctx.len() + j * stride;
            payload.extend_from_slice(&pl.b[q_base + j * stride..q_base + (j + 1) * stride]);
            emit_query(&mut g, j, qb);
        }
        g.base = 0;
        drop_all(&mut g);
        g.num(1);
        g.mark("end");
        onetx_marks.push(g.marks.clone());
        onetx.push((k, Built { redeem: g.s, payload, checks: g.checks }));
    }

    let qb0 = ctx.len();
    let fri_sibling = ql.fri_witness[1] + 16 * (((queries[0] >> steps[0]) & ((1 << steps[1]) - 1)) ^ 1);
    let at = HashMap::from([
        ("interaction pow nonce", (0, interaction_nonce)),
        ("claimed sum", (0, claimed_off)),
        ("trace value at OODS", (0, oods_offset[&("trace", 0)])),
        ("last layer", (0, last_layer_off)),
        ("context", (1, c_oqc)),
        ("trace leaf", (1, qb0 + ql.leaf[1])),
        ("trace path", (1, qb0 + ql.path[2])),
        ("interaction leaf", (1, qb0 + ql.leaf[2])),
        ("FRI witness", (1, qb0 + fri_sibling)),
        ("FRI path", (1, qb0 + ql.fri_path[0])),
        ("composition leaf", (1, qb0 + ql.leaf[3])),
    ]);
    Parts {
        digest,
        setup,
        queries: query_parts,
        batches,
        join,
        accepted,
        sections,
        at,
        onetx,
        onetx_layout: (q_base, ctx.len(), stride),
        onetx_marks,
        round_pow_offsets: round_pow_nonces.clone(),
    }
}


// ---------------------------------------------------------------------------------------------
// Vector one-transaction verifier (phase 2): OpFieldDot / OpFieldBatchInv / OpFieldPowers /
// OpFieldFold / OpGather / OpMerkleMulti.
// Payload: setup payload | context | for each trace tree t: k leaves, multi-proof siblings |
//          for each FRI layer l: k cosets, multi-proof siblings.
// ---------------------------------------------------------------------------------------------

struct VecCtx<'a> {
    pf: &'a Proof,
    k: usize,
    g_setup: &'a G,
    q_base: usize,
    ctx: &'a [u8],
    pl: &'a [u8],
    stride: usize,
    ql: &'a QueryLayout,
    digest: &'a [u8],
    responses: &'a [Response],
    n_groups: usize,
    leaf_pos: &'a [Vec<usize>],
    queries: &'a [usize],
    steps: &'a [u32],
    log_n: u32,
    n_cols: [usize; 4],
    c_pos: usize,
    c_oqc: usize,
    c_alpha: usize,
    c_groups: usize,
    c_trace: usize,
    c_fri: usize,
    c_last: usize,
    alpha_index: &'a [String],
    receipt_spk: Option<Vec<u8>>,
    v2: bool,
}

fn cpow(p: Pt, mut e: usize) -> Pt {
    let (mut acc, mut b) = ([1, 0], p);
    while e > 0 {
        if e & 1 == 1 {
            acc = cmul(acc, b);
        }
        b = cmul(b, b);
        e >>= 1;
    }
    acc
}

/// Twiddle denominators of one FRI layer as linear forms in the coordinates (X_f, Y_f) of B^(2^f),
/// B the layer's base point: entries (f, is_y, C, negate) meaning +-x(B^(2^f) C) or +-y(B^(2^f) C),
/// in the order the scalar walk (emit_twiddle_denominators) produces them.
fn twiddle_forms(step: u32, circle: bool) -> (usize, Vec<(usize, bool, Pt, bool)>) {
    if circle && step == 1 {
        return (1, vec![(0, true, [1, 0], false)]);
    }
    let log = if circle { step - 1 } else { step };
    let n_pts = 1usize << (log - 1);
    let c = gen_pt(log);
    let bits = log - 1;
    let mut out = vec![];
    if circle {
        for m in 0..n_pts {
            let cm = cpow(c, rev_inv(m, bits));
            out.push((0, true, cm, false));
            out.push((0, true, cm, true));
        }
    }
    for f in 0..log as usize {
        for j in 0..(n_pts >> f) {
            out.push((f, false, cpow(cpow(c, rev_inv(j << f, bits)), 1 << f), false));
        }
    }
    (log as usize, out)
}

/// Per FRI layer: (init rows, bases, lo, n, m, twiddle matrix). Layer l's point squared f times is
/// gen(log_n + 1 - D - f) * prod_{i >= T, bit i of q} gen(i - D - f), with T = shift + step and
/// D = 0 for the first (circle) layer, shift - 1 after it.
fn fri_layer_plan(steps: &[u32], log_n: u32) -> Vec<(Vec<u8>, Vec<u8>, u32, usize, usize, Vec<u8>)> {
    let mut plan = vec![];
    let mut shift = 0u32;
    for (l, &step) in steps.iter().enumerate() {
        let (n_pow, forms) = twiddle_forms(step, l == 0);
        let d = if l == 0 { 0 } else { shift - 1 };
        let t = shift + step;
        let n = log_n.saturating_sub(t) as usize;
        let mut init = vec![];
        let mut bases = vec![];
        for f in 0..n_pow as u32 {
            let mut pt = gen_pt(log_n + 1 - d - f);
            if n == 0 {
                // no selector bits left: the point is a constant
                pt = cmul(pt, [1, 0]);
            }
            init.extend(ept(pt));
            for i in t..log_n {
                bases.extend(ept(gen_pt(i - d - f)));
            }
        }
        let mut mat = vec![];
        for (f, is_y, [cx, cy], neg) in &forms {
            let mut row = vec![0u32; 2 * n_pow];
            if *is_y {
                row[2 * f] = *cy;
                row[2 * f + 1] = *cx;
            } else {
                row[2 * f] = *cx;
                row[2 * f + 1] = msub(0, *cy);
            }
            if *neg {
                row.iter_mut().for_each(|x| *x = msub(0, *x));
            }
            mat.extend(row.iter().flat_map(|x| x.to_le_bytes()));
        }
        plan.push((init, bases, t, n, n_pow, mat));
        shift += step;
    }
    plan
}

fn b2s(parts: &[&[u8]]) -> Vec<u8> {
    let mut st = Blake2s256::new();
    parts.iter().for_each(|p| st.update(p));
    st.finalize().to_vec()
}

/// Canonical multi-proof siblings (level by level, ascending index) for openings of 2^log_m leaves,
/// derived from the per-query authentication paths above each opening.
fn multi_siblings(openings: &[(u64, Vec<Vec<u8>>, Vec<Vec<u8>>)], log_m: u32, depth: u32) -> Vec<u8> {
    let m = 1u64 << log_m;
    let mut known: HashMap<(u32, u64), Vec<u8>> = HashMap::new();
    let mut set = std::collections::BTreeSet::new();
    for (start, leaves, path) in openings {
        let mut level: Vec<Vec<u8>> = leaves.iter().map(|l| b2s(&[l])).collect();
        for (j, h) in level.iter().enumerate() {
            known.insert((0, start * m + j as u64), h.clone());
            set.insert(start * m + j as u64);
        }
        for lv in 0..log_m {
            level = level.chunks(2).map(|c| b2s(&[&c[0], &c[1]])).collect();
            for (j, h) in level.iter().enumerate() {
                known.insert((lv + 1, (start * m >> (lv + 1)) + j as u64), h.clone());
            }
        }
        let (mut idx, mut h) = (*start, level[0].clone());
        for (o, sib) in path.iter().enumerate() {
            let lv = log_m + o as u32;
            known.insert((lv, idx ^ 1), sib.clone());
            h = if idx & 1 == 0 { b2s(&[&h, sib]) } else { b2s(&[sib, &h]) };
            idx >>= 1;
            known.insert((lv + 1, idx), h.clone());
        }
    }
    let mut out = vec![];
    for lv in 0..depth {
        for &i in &set {
            if !set.contains(&(i ^ 1)) {
                out.extend_from_slice(&known[&(lv, i ^ 1)]);
            }
        }
        set = set.iter().map(|i| i >> 1).collect();
    }
    out
}

fn vector_onetx(v: &VecCtx) -> (Built, Vec<(String, usize)>) {
    let (pf, k, log_n) = (v.pf, v.k, v.log_n);
    let n_resp = v.responses.len();
    let rec = |j: usize, off: usize, len: usize| &v.pl[v.q_base + j * v.stride + off..v.q_base + j * v.stride + off + len];

    // ---- payload sections ----
    let mut payload = v.pl[..v.q_base].to_vec();
    payload.extend_from_slice(v.ctx);
    let rel = |payload: &Vec<u8>| payload.len() - v.q_base; // offsets as seen by g.read (base = q_base)
    let mut leaf_sec = [0usize; 4];
    let mut tree_sib = vec![];
    for t in 0..4 {
        let len = 4 * v.n_cols[t];
        leaf_sec[t] = rel(&payload);
        let mut openings = vec![];
        for j in 0..k {
            let leaf = rec(j, v.ql.leaf[t], len).to_vec();
            payload.extend_from_slice(&leaf);
            let path: Vec<Vec<u8>> = rec(j, v.ql.path[t], 32 * log_n as usize).chunks(32).map(|c| c.to_vec()).collect();
            openings.push((v.queries[j] as u64, vec![leaf], path));
        }
        let sib = multi_siblings(&openings, 0, log_n);
        tree_sib.push((rel(&payload), sib.len()));
        payload.extend_from_slice(&sib);
    }
    let mut coset_sec = vec![];
    let mut fri_tree = vec![]; // (siblings offset, len, depth, shift param, log_m, leaf_len)
    let mut shift = 0u32;
    for (l, &step) in v.steps.iter().enumerate() {
        let n = 1usize << step;
        let packed = step > 1 && log_n - shift >= 2;
        let (leaf_len, log_m, depth) = if packed { (64, step - 2, log_n - shift - 2) } else { (16, step, log_n - shift) };
        coset_sec.push(rel(&payload));
        let mut openings = vec![];
        for j in 0..k {
            let coset = rec(j, v.ql.fri_witness[l], 16 * n).to_vec();
            payload.extend_from_slice(&coset);
            let plen = 32 * (log_n - shift - step) as usize;
            let path: Vec<Vec<u8>> = rec(j, v.ql.fri_path[l], plen).chunks(32).map(|c| c.to_vec()).collect();
            let leaves: Vec<Vec<u8>> = coset.chunks(leaf_len).map(|c| c.to_vec()).collect();
            openings.push(((v.queries[j] >> (shift + step)) as u64, leaves, path));
        }
        let sib = multi_siblings(&openings, log_m, depth);
        fri_tree.push((rel(&payload), sib.len(), depth, shift + step, log_m, leaf_len));
        payload.extend_from_slice(&sib);
        shift += step;
    }

    // ---- DEEP weight layout: for each group, contiguous leaf-position spans per tree ----
    // parts: (group, tree, lo, span, gather indices into the response-power vector)
    let mut parts: Vec<(usize, usize, usize, usize, Vec<u8>)> = vec![];
    for gi in 0..v.n_groups {
        for t in 0..4 {
            let members: Vec<(usize, usize)> = v
                .responses
                .iter()
                .enumerate()
                .filter(|(_, r)| r.group == gi && r.trace == t)
                .map(|(i, r)| (v.leaf_pos[t][r.col], i))
                .collect();
            if members.is_empty() {
                continue;
            }
            let lo = members.iter().map(|m| m.0).min().unwrap();
            let hi = members.iter().map(|m| m.0).max().unwrap();
            let mut idx = vec![u16::MAX; hi - lo + 1];
            for (p, i) in &members {
                assert_eq!(idx[p - lo], u16::MAX, "column sampled twice at one point");
                idx[p - lo] = *i as u16;
            }
            parts.push((gi, t, lo, hi - lo + 1, idx.iter().flat_map(|i| i.to_le_bytes()).collect()));
        }
    }

    // ---- script ----
    let mut g = v.g_setup.clone();
    g.base = v.q_base;
    g.mark("setup");
    define_m31_tower(&mut g);
    g.data(v.digest);
    g.name("T");
    g.read(0, v.ctx.len());
    g.blake();
    g.take("T");
    g.check("context digest");
    g.read(0, 32);
    g.name("root");
    // Response weights p0 * oqc^i, then per part: gather into leaf order and scale by d_g.
    if !g.st.iter().any(|s| s.name.as_deref() == Some("PW")) {
        g.read(v.c_oqc, 16);
        g.num(n_resp as i64);
        g.op(OpFieldPowers, 2, Some(16 * n_resp));
        g.data(&eq_([0, 0, P - 2, 0]));
        g.num(1);
        g.num(n_resp as i64);
        g.op(OpFieldDot, 4, Some(16 * n_resp));
        g.name("PW");
    }
    for (gi, t, _, span, idx) in &parts {
        g.pick("PW");
        g.data(idx);
        g.num(16);
        g.op(OpGather, 3, Some(16 * span));
        g.read(v.c_groups + 80 * gi, 16);
        g.num(1);
        g.num(*span as i64);
        g.op(OpFieldDot, 4, Some(16 * span));
        g.name(&format!("W{gi}_{t}"));
    }
    g.drop_slot("PW");
    for gi in 0..v.n_groups {
        g.read(v.c_groups + 80 * gi, 48);
        if gi > 0 {
            g.cat();
        }
    }
    g.name("DEF");
    for field in [48, 64] {
        for gi in 0..v.n_groups {
            g.read(v.c_groups + 80 * gi + field, 16);
            if gi > 0 || field == 64 {
                g.cat();
            }
        }
    }
    g.name("AB");
    for l in 0..v.steps.len() {
        let name = format!("fa{l}_0");
        let i = v.alpha_index.iter().position(|n| *n == name).unwrap();
        g.read(v.c_alpha + 16 * i, 16);
        g.name(&name);
    }
    g.mark("query prologue");

    let n_tw: usize = v.steps.iter().map(|s| (1usize << s) - 1).sum();
    // With fold step 1 everywhere, layer l needs bit l of the query: keep the bits from the point walk.
    let cache = !v.v2 && v.steps.iter().all(|&s| s == 1);
    // v2: every FRI layer point and its squarings are selected products of constant generators
    // (one OpFieldBitProduct per layer), and every twiddle denominator is a constant linear form in
    // their coordinates (one OpFieldDot per layer).
    let layer_plan: Vec<(Vec<u8>, Vec<u8>, u32, usize, usize, Vec<u8>)> = if v.v2 { fri_layer_plan(&v.steps, log_n) } else { vec![] };
    if v.v2 && k > 0 {
        // Constant tables once; each query picks them.
        g.data(&(1..log_n).flat_map(|i| ept(gen_pt(i))).collect::<Vec<u8>>());
        g.name("PBASES");
        for (l, (init, bases, _, n, _, mat)) in layer_plan.iter().enumerate() {
            g.data(init);
            g.name(&format!("LI{l}"));
            if *n > 0 {
                g.data(bases);
                g.name(&format!("LB{l}"));
            }
            g.data(mat);
            g.name(&format!("LM{l}"));
        }
    }
    let n_layers = v.steps.len() as u32;
    let cond_bit = |g: &mut G, i: u32, keep: bool| {
        g.bit("q", i);
        if keep {
            g.name(&format!("b{i}"));
            g.take("P");
            g.name("P");
            g.pick(&format!("b{i}"));
        }
    };
    for j in 0..k {
        g.read(v.c_pos + 4 * j, 4);
        g.name("q");
        if v.v2 {
            g.data(&ept(gen_pt(log_n + 1)));
            g.pick("PBASES");
            g.pick("q");
            g.num(1);
            g.num(log_n as i64 - 1);
            g.num(1);
            g.op(OpFieldBitProduct, 6, Some(8));
            g.name("P");
        } else {
            g.data(&ept(gen_pt(log_n + 1)));
            g.name("P");
            for i in 1..log_n {
                cond_bit(&mut g, i, cache && i < n_layers);
                g.iff(|g| {
                    g.take("P");
                    g.data(&ept(gen_pt(i)));
                    g.f(OpFieldMul);
                    g.name("P");
                });
            }
        }
        cond_bit(&mut g, 0, cache);
        g.iff(|g| conj_top(g, "P"));
        g.mark("query point");

        // DEEP: den_g = d qx - e qy - f; r = 1/den; S'_g = d_g * sum p0 oqc^i s_i;
        // fri_input = qy * sum a r + sum b r - sum S' r.
        g.pick("P");
        g.substr(0, 4);
        g.data(&e4(0));
        g.pick("P");
        g.substr(4, 8);
        g.f(OpFieldSub);
        g.cat();
        g.data(&e4(P - 1));
        g.cat();
        g.name("v3");
        g.pick("DEF");
        g.take("v3");
        g.num(3);
        g.num(v.n_groups as i64);
        g.op(OpFieldDot, 4, Some(16 * v.n_groups));
        g.num(v.n_groups as i64);
        g.op(OpFieldBatchInv, 2, Some(16 * v.n_groups));
        g.name("R");
        for gi in 0..v.n_groups {
            let mine: Vec<_> = parts.iter().filter(|p| p.0 == gi).collect();
            for (n, (_, t, lo, span, _)) in mine.iter().enumerate() {
                g.pick(&format!("W{gi}_{t}"));
                g.read(leaf_sec[*t] + j * 4 * v.n_cols[*t] + 4 * lo, 4 * span);
                g.num(*span as i64);
                g.num(1);
                g.op(OpFieldDot, 4, Some(16));
                if n > 0 {
                    g.f(OpFieldAdd);
                }
            }
            if gi > 0 {
                g.cat();
            }
        }
        g.name("S");
        g.pick("AB");
        g.take("S");
        g.cat();
        g.pick("R");
        g.num(v.n_groups as i64);
        g.num(3);
        g.op(OpFieldDot, 4, Some(48));
        g.pick("P");
        g.substr(4, 8);
        g.data(&[e4(1), e4(P - 1)].concat());
        g.cat();
        g.num(3);
        g.num(1);
        g.op(OpFieldDot, 4, Some(16));
        g.name("cur");
        g.drop_slot("R");
        g.mark("DEEP quotient");

        // FRI pass 1: walk the folding points, collect every twiddle denominator, invert once.
        if v.v2 {
            g.drop_slot("P");
            for (l, (_, _, lo, n, m, mat)) in layer_plan.iter().enumerate() {
                g.pick(&format!("LI{l}"));
                if *n > 0 {
                    g.pick(&format!("LB{l}"));
                    g.pick("q");
                    g.num(*lo as i64);
                    g.num(*n as i64);
                    g.num(*m as i64);
                    g.op(OpFieldBitProduct, 6, Some(8 * m));
                }
                g.pick(&format!("LM{l}"));
                g.swap();
                let rows = mat.len() / (4 * 2 * m);
                g.num(2 * *m as i64);
                g.num(rows as i64);
                g.op(OpFieldDot, 4, Some(4 * rows));
                if l > 0 {
                    g.cat();
                }
            }
            g.name("TD");
        } else {
        g.num(0);
        g.name("TD");
        g.take("P");
        g.name("B");
        let (mut shift, mut n_doubles) = (0u32, 0u32);
        for (l, &step) in v.steps.iter().enumerate() {
            if l == 0 {
                match cache {
                    true => g.pick("b0"),
                    false => g.bit("q", 0),
                }
                g.iff(|g| conj_top(g, "B"));
                for i in 1..step {
                    g.bit("q", i);
                    g.iff(|g| {
                        g.take("B");
                        g.data(&ept(conj(gen_pt(i))));
                        g.f(OpFieldMul);
                        g.name("B");
                    });
                }
            } else {
                for _ in 0..n_doubles {
                    g.take("B");
                    g.op(OpDup, 0, Some(8));
                    g.f(OpFieldMul);
                    g.name("B");
                }
                for i in 0..step {
                    match cache {
                        true => g.pick(&format!("b{}", shift + i)),
                        false => g.bit("q", shift + i),
                    }
                    g.iff(|g| {
                        g.take("B");
                        g.data(&ept(conj(gen_pt(i + 1))));
                        g.f(OpFieldMul);
                        g.name("B");
                    });
                }
            }
            n_doubles = if l == 0 { step - 1 } else { step };
            emit_twiddle_denominators(&mut g, step, l == 0);
            g.take("TD");
            g.swap();
            g.cat();
            g.name("TD");
            g.swap(); // keep B on top for the branch-neutral point updates
            shift += step;
        }
        g.drop_slot("B");
        }
        g.take("TD");
        g.num(n_tw as i64);
        g.op(OpFieldBatchInv, 2, Some(4 * n_tw));
        g.name("TWI");
        g.mark("FRI points + batch-inverted twiddles");

        // FRI pass 2: one OpFieldFold per layer (checks the opened value, folds the coset).
        let (mut shift, mut off) = (0u32, 0usize);
        for (l, &step) in v.steps.iter().enumerate() {
            let n = 1usize << step;
            g.read(coset_sec[l] + j * 16 * n, 16 * n);
            g.pick("TWI");
            if !(off == 0 && n - 1 == n_tw) {
                g.substr(4 * off, 4 * (off + n - 1));
            }
            g.pick(&format!("fa{l}_0"));
            g.take("cur");
            if cache {
                g.take(&format!("b{shift}"));
            } else {
                g.pick("q");
                if shift > 0 {
                    g.num(1i64 << shift);
                    g.op(OpDiv, 2, Some(0));
                }
                g.num(1i64 << step);
                g.op(OpMod, 2, Some(0));
            }
            g.op(OpFieldFold, 5, Some(16));
            g.name("cur");
            off += n - 1;
            shift += step;
        }
        g.read(v.c_last, 16);
        g.take("cur");
        g.check("FRI last layer");
        g.drop_slot("TWI");
        g.drop_slot("q");
        g.mark("FRI folds");
    }

    // Merkle multi-proofs: one opcode per tree for all k queries.
    if k > 0 {
        for t in 0..4 {
            g.read(leaf_sec[t], k * 4 * v.n_cols[t]);
            g.read(v.c_pos, 4 * k);
            g.read(tree_sib[t].0, tree_sib[t].1);
            match t {
                0 => g.pick("root"),
                _ => g.read(v.c_trace + 32 * (t - 1), 32),
            }
            g.num(log_n as i64);
            g.num(0);
            g.num(0);
            g.num(1);
            g.op(OpMerkleMulti, 8, None);
        }
        for (l, &(sib_off, sib_len, depth, shift_param, log_m, _)) in fri_tree.iter().enumerate() {
            let n = 1usize << v.steps[l];
            g.read(coset_sec[l], k * 16 * n);
            g.read(v.c_pos, 4 * k);
            g.read(sib_off, sib_len);
            g.read(v.c_fri + 32 * l, 32);
            g.num(depth as i64);
            g.num(shift_param as i64);
            g.num(log_m as i64);
            g.num(1);
            g.op(OpMerkleMulti, 8, None);
        }
    }
    g.mark("Merkle multi-proofs (all queries)");
    g.base = 0;
    drop_all(&mut g);
    match &v.receipt_spk {
        Some(spk) => successor(&mut g, spk),
        None => g.num(1),
    }
    g.mark("end");
    let _ = pf;
    let marks = g.marks.clone();
    (Built { redeem: g.s, payload, checks: g.checks }, marks)
}

/// Same points as `emit_twiddles`, but leaves the (not yet inverted) denominators concatenated in
/// fold order (round by round, ascending index) as one blob on top of the stack.
fn emit_twiddle_denominators(g: &mut G, step: u32, circle: bool) {
    if circle && step == 1 {
        g.pick("B");
        g.substr(4, 8);
        return;
    }
    let log = if circle { step - 1 } else { step };
    let n_pts = 1usize << (log - 1);
    let generator = gen_pt(log);
    g.pick("B");
    g.name("hc0");
    for i in 1..n_pts {
        g.pick(&format!("hc{}", i - 1));
        g.data(&ept(generator));
        g.f(OpFieldMul);
        g.name(&format!("hc{i}"));
    }
    let bits = log - 1;
    let mut order: Vec<String> = vec![];
    let mut fold = 0;
    if circle {
        for m in 0..n_pts {
            g.pick(&format!("hc{}", rev_inv(m, bits)));
            g.substr(4, 8);
            g.name(&format!("tw0_{}", 2 * m));
            g.data(&e4(0));
            g.pick(&format!("tw0_{}", 2 * m));
            g.f(OpFieldSub);
            g.name(&format!("tw0_{}", 2 * m + 1));
            order.push(format!("tw0_{}", 2 * m));
            order.push(format!("tw0_{}", 2 * m + 1));
        }
        fold = 1;
    }
    for m in 0..n_pts {
        g.pick(&format!("hc{}", rev_inv(m, bits)));
        g.substr(0, 4);
        g.name(&format!("x{m}"));
    }
    let mut xs: Vec<String> = (0..n_pts).map(|m| format!("x{m}")).collect();
    let folds = if circle { step - 1 } else { step };
    for f in 0..folds {
        for (j, x) in xs.iter().enumerate() {
            g.pick(x);
            let name = format!("tw{}_{j}", fold + f as usize);
            g.name(&name);
            order.push(name);
        }
        if f != folds - 1 {
            let next: Vec<String> = xs.iter().step_by(2).map(|x| format!("{x}d")).collect();
            for (x, nx) in xs.iter().step_by(2).zip(&next) {
                g.pick(x);
                g.op(OpDup, 0, Some(4));
                g.f(OpFieldMul);
                g.op(OpDup, 0, Some(4));
                g.f(OpFieldAdd);
                g.data(&e4(1));
                g.f(OpFieldSub);
                g.name(nx);
            }
            for x in &xs {
                g.drop_slot(x);
            }
            xs = next;
        }
    }
    for x in &xs {
        g.drop_slot(x);
    }
    for i in 0..n_pts {
        g.drop_slot(&format!("hc{i}"));
    }
    for (i, name) in order.iter().enumerate() {
        g.take(name);
        if i > 0 {
            g.cat();
        }
    }
}

fn conj_top(g: &mut G, n: &str) {
    g.take(n);
    g.op(OpDup, 0, Some(8));
    g.substr(0, 4);
    g.swap();
    g.substr(4, 8);
    g.data(&e4(0));
    g.swap();
    g.f(OpFieldSub);
    g.cat();
    g.name(n);
}

fn merkle_path(g: &mut G, at: usize, depth: u32) {
    if depth == 0 {
        g.op(OpDrop, 1, None);
        g.op(OpNip, 2, Some(32));
        return;
    }
    g.read(at, 32 * depth as usize);
    g.swap();
    g.num(depth as i64);
    g.num(1);
    g.op(OpHashChain, 6, Some(32));
}

fn fri_twiddles(base: Pt, step: u32, circle: bool) -> Vec<Vec<u32>> {
    if circle && step == 1 {
        return vec![vec![minv(base[1])]];
    }
    let log = if circle { step - 1 } else { step };
    let coset = half_coset(base, log);
    let mut twiddles = vec![];
    let mut xs: Vec<u32> = coset.iter().map(|p| p[0]).collect();
    if circle {
        let ys: Vec<u32> = coset.iter().map(|p| minv(p[1])).collect();
        twiddles.push(ys.iter().flat_map(|y| [*y, msub(0, *y)]).collect());
    }
    let folds = if circle { step - 1 } else { step };
    for f in 0..folds {
        let inv: Vec<u32> = xs.iter().map(|x| minv(*x)).collect();
        twiddles.push(inv);
        if f != folds - 1 {
            xs = xs.iter().step_by(2).map(|x| double_x(*x)).collect();
        }
    }
    twiddles
}

fn half_coset(base: Pt, log_size: u32) -> Vec<Pt> {
    let g = gen_pt(log_size);
    let mut pts = vec![base];
    for _ in 1..(1usize << (log_size - 1)) {
        let last = *pts.last().unwrap();
        pts.push(cmul(last, g));
    }
    let bits = log_size - 1;
    let mut out = pts.clone();
    for (i, p) in pts.iter().enumerate() {
        let r = if bits == 0 { 0 } else { i.reverse_bits() >> (usize::BITS - bits) };
        out[r] = *p;
    }
    out
}

fn emit_twiddles(g: &mut G, step: u32, circle: bool) {
    if circle && step == 1 {
        g.pick("B");
        g.substr(4, 8);
        g.inv();
        g.name("tw0_0");
        return;
    }
    let log = if circle { step - 1 } else { step };
    let n_pts = 1usize << (log - 1);
    let generator = gen_pt(log);
    g.pick("B");
    g.name("hc0");
    for i in 1..n_pts {
        g.pick(&format!("hc{}", i - 1));
        g.data(&ept(generator));
        g.f(OpFieldMul);
        g.name(&format!("hc{i}"));
    }
    let bits = log - 1;
    let inverse = |g: &mut G, name: &str| {
        g.inv();
        g.name(name);
    };
    let mut fold = 0;
    if circle {
        for m in 0..n_pts {
            g.pick(&format!("hc{}", rev_inv(m, bits)));
            g.substr(4, 8);
            inverse(g, &format!("tw0_{}", 2 * m));
            g.data(&e4(0));
            g.pick(&format!("tw0_{}", 2 * m));
            g.f(OpFieldSub);
            g.name(&format!("tw0_{}", 2 * m + 1));
        }
        fold = 1;
    }
    for m in 0..n_pts {
        g.pick(&format!("hc{}", rev_inv(m, bits)));
        g.substr(0, 4);
        g.name(&format!("x{m}"));
    }
    let mut xs: Vec<String> = (0..n_pts).map(|m| format!("x{m}")).collect();
    let folds = if circle { step - 1 } else { step };
    for f in 0..folds {
        for (j, x) in xs.iter().enumerate() {
            g.pick(x);
            inverse(g, &format!("tw{}_{j}", fold + f as usize));
        }
        if f != folds - 1 {
            let next: Vec<String> = xs.iter().step_by(2).map(|x| format!("{x}d")).collect();
            for (x, nx) in xs.iter().step_by(2).zip(&next) {
                g.pick(x);
                g.op(OpDup, 0, Some(4));
                g.f(OpFieldMul);
                g.op(OpDup, 0, Some(4));
                g.f(OpFieldAdd);
                g.data(&e4(1));
                g.f(OpFieldSub);
                g.name(nx);
            }
            for x in &xs {
                g.drop_slot(x);
            }
            xs = next;
        }
    }
    for x in &xs {
        g.drop_slot(x);
    }
    for i in 0..n_pts {
        g.drop_slot(&format!("hc{i}"));
    }
}

fn rev_inv(m: usize, bits: u32) -> usize {
    if bits == 0 { 0 } else { m.reverse_bits() >> (usize::BITS - bits) }
}

fn drop_twiddles(g: &mut G) {
    let names: Vec<String> = g.st.iter().filter_map(|s| s.name.clone()).filter(|n| n.starts_with("tw")).collect();
    for n in names {
        g.drop_slot(&n);
    }
}

fn emit_ir(g: &mut G, ir: &[Value], oods_offset: &HashMap<(&str, usize), usize>, claimed_off: usize) {
    let mut last_use: HashMap<u64, usize> = HashMap::new();
    for (i, op) in ir.iter().enumerate() {
        for side in ["a", "b"] {
            if let Some(v) = op[side]["d"].as_u64() {
                last_use.insert(v, i);
            }
        }
    }
    let operand = |g: &mut G, r: &Value, i: usize, keep: bool| {
        if let Some(v) = r["d"].as_u64() {
            let name = format!("v{v}");
            if last_use[&v] == i && !keep { g.take(&name) } else { g.pick(&name) }
        } else if let Some(c) = r.get("c") {
            let c = qv(c);
            if c[1..] == [0; 3] {
                g.data(&e4(c[0]));
            } else if c[2..] == [0; 2] {
                g.data(&ept([c[0], c[1]]));
            } else {
                g.data(&eq_(c));
            }
        } else {
            let name = r["i"].as_str().unwrap();
            let k = r["k"].as_u64().unwrap() as usize;
            match name {
                "pre" | "trace" | "int" | "intp" | "comp" => g.read(oods_offset[&(name, k)], 16),
                "cs" => g.read(claimed_off + 16 * k, 16),
                _ => g.pick(name),
            }
        }
    };
    let mut max_live = 0;
    for (i, op) in ir.iter().enumerate() {
        match op["op"].as_str().unwrap() {
            "hint" => {
                let o = &op["o"];
                let (x, product) = ir[i..]
                    .iter()
                    .find_map(|m| {
                        (m["op"] == "mul" && (m["a"]["d"] == *o || m["b"]["d"] == *o))
                            .then(|| (if m["a"]["d"] == *o { m["b"].clone() } else { m["a"].clone() }, m["o"].clone()))
                    })
                    .expect("hint without its inverse constraint");
                let one = serde_json::json!({"c": [1, 0, 0, 0]});
                assert!(
                    ir.iter().any(|e| e["op"] == "eq"
                        && ((e["a"]["d"] == product && e["b"] == one) || (e["b"]["d"] == product && e["a"] == one))),
                    "hint {o} is not an inverse"
                );
                operand(g, &x, i, true);
                g.inv();
                g.name(&format!("v{o}"));
            }
            "eq" => {
                let same = op["a"]["d"].is_u64() && op["a"]["d"] == op["b"]["d"];
                operand(g, &op["a"], i, same);
                g.widen();
                operand(g, &op["b"], i, false);
                g.widen();
                g.check("composition gate equality");
            }
            kind => {
                let same = op["a"]["d"].is_u64() && op["a"]["d"] == op["b"]["d"];
                operand(g, &op["a"], i, same);
                operand(g, &op["b"], i, false);
                match kind {
                    "add" => g.f(OpFieldAdd),
                    "sub" => g.f(OpFieldSub),
                    "mul" => g.f(OpFieldMul),
                    "pmul" => pointwise_mul(g),
                    other => panic!("unknown gate {other}"),
                }
                g.name(&format!("v{}", op["o"]));
            }
        }
        max_live = max_live.max(g.st.len());
    }
    let dead: Vec<String> = g.st.iter().filter_map(|s| s.name.clone()).filter(|n| n.starts_with('v')).collect();
    for n in dead {
        g.drop_slot(&n);
    }
    eprintln!("composition IR: {} ops, peak stack {max_live}", ir.len());
}

/// Operand of a composition-IR gate after constant folding.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Src {
    C(Q),
    /// Index into the initial value vector (claimed sums + OODS block + named transcript values).
    In(usize),
    /// IR value id.
    Val(u64),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Gate {
    Add,
    Sub,
    Mul,
    Pmul,
    Inv,
}

/// Phase-6 composition check: gates are evaluated level by level over one value vector V
/// (OpGather of the operands, OpFieldDot for additions/subtractions, OpFieldBitProduct for
/// products, OpFieldBatchInv for inverse hints); levels with fewer than VEC_LEVEL_MIN gates (the
/// serial tails: circle-doubling chains and the random-coefficient accumulation) stay scalar.
const VEC_LEVEL_MIN: usize = 6;

fn emit_ir_vec(g: &mut G, ir: &[Value], oods_offset: &HashMap<(&str, usize), usize>, claimed_off: usize, region_len: usize) {
    const NAMED: [&str; 4] = ["alpha", "z", "coeff", "px"];
    let n_region = region_len / 16;
    let mut consts: HashMap<u64, Q> = HashMap::new();
    let resolve = |r: &Value, consts: &HashMap<u64, Q>| -> Src {
        if let Some(v) = r["d"].as_u64() {
            consts.get(&v).map_or(Src::Val(v), |c| Src::C(*c))
        } else if let Some(c) = r.get("c") {
            Src::C(qv(c))
        } else {
            let name = r["i"].as_str().unwrap();
            let k = r["k"].as_u64().unwrap() as usize;
            match name {
                "pre" | "trace" | "int" | "intp" | "comp" => {
                    let off = oods_offset[&(name, k)] - claimed_off;
                    assert!(off % 16 == 0 && off < region_len);
                    Src::In(off / 16)
                }
                "cs" => Src::In(k),
                other => {
                    assert_eq!(k, 0, "named IR input {other} with index {k}");
                    Src::In(n_region + NAMED.iter().position(|n| *n == other).unwrap_or_else(|| panic!("unknown IR input {other}")))
                }
            }
        }
    };
    // (id, gate, a, b) in IR order; eqs as (position in node order, a, b).
    let mut nodes: Vec<(u64, Gate, Src, Src)> = vec![];
    let mut eqs: Vec<(Src, Src)> = vec![];
    let mut eq_after: Vec<usize> = vec![];
    for (i, op) in ir.iter().enumerate() {
        let kind = op["op"].as_str().unwrap();
        if kind == "hint" {
            let o = &op["o"];
            let (x, product) = ir[i..]
                .iter()
                .find_map(|m| {
                    (m["op"] == "mul" && (m["a"]["d"] == *o || m["b"]["d"] == *o))
                        .then(|| (if m["a"]["d"] == *o { m["b"].clone() } else { m["a"].clone() }, m["o"].clone()))
                })
                .expect("hint without its inverse constraint");
            let one = serde_json::json!({"c": [1, 0, 0, 0]});
            assert!(
                ir.iter().any(|e| e["op"] == "eq"
                    && ((e["a"]["d"] == product && e["b"] == one) || (e["b"]["d"] == product && e["a"] == one))),
                "hint {o} is not an inverse"
            );
            let x = resolve(&x, &consts);
            let id = o.as_u64().unwrap();
            match x {
                Src::C(c) => {
                    consts.insert(id, qinv(c));
                }
                _ => nodes.push((id, Gate::Inv, x, x)),
            }
            continue;
        }
        let (a, b) = (resolve(&op["a"], &consts), resolve(&op["b"], &consts));
        if kind == "eq" {
            if let (Src::C(x), Src::C(y)) = (a, b) {
                assert_eq!(x, y, "constant composition gate equality fails");
            } else {
                eqs.push((a, b));
                eq_after.push(nodes.len());
            }
            continue;
        }
        let gate = match kind {
            "add" => Gate::Add,
            "sub" => Gate::Sub,
            "mul" => Gate::Mul,
            "pmul" => Gate::Pmul,
            other => panic!("unknown gate {other}"),
        };
        let id = op["o"].as_u64().unwrap();
        if let (Src::C(x), Src::C(y)) = (a, b) {
            let c = match gate {
                Gate::Add => qadd(x, y),
                Gate::Sub => qsub(x, y),
                Gate::Mul => qmul(x, y),
                _ => std::array::from_fn(|i| mmul(x[i], y[i])),
            };
            consts.insert(id, c);
            continue;
        }
        nodes.push((id, gate, a, b));
    }
    // Levels (inputs and constants at 0).
    let mut level: HashMap<u64, usize> = HashMap::new();
    let lv = |s: &Src, level: &HashMap<u64, usize>| match s {
        Src::Val(v) => level[v],
        _ => 0,
    };
    let mut per_level: Vec<usize> = vec![0];
    for &(id, _, a, b) in &nodes {
        let l = 1 + lv(&a, &level).max(lv(&b, &level));
        level.insert(id, l);
        if per_level.len() <= l {
            per_level.resize(l + 1, 0);
        }
        per_level[l] += 1;
    }
    let lb = (1..per_level.len()).take_while(|&l| per_level[l] >= VEC_LEVEL_MIN).last().unwrap_or(0);
    let bulk = |s: &Src, level: &HashMap<u64, usize>| match s {
        Src::Val(v) => level[v] <= lb,
        _ => true,
    };
    // V layout: region, named values, constants used by the vector part, then level outputs.
    let mut vidx: HashMap<u64, usize> = HashMap::new();
    let mut cidx: Vec<Q> = vec![];
    let n_head = n_region + NAMED.len();
    let cpos = |c: Q, cidx: &mut Vec<Q>| -> usize {
        n_head + cidx.iter().position(|x| *x == c).unwrap_or_else(|| {
            cidx.push(c);
            cidx.len() - 1
        })
    };
    for &(id, _, a, b) in &nodes {
        if level[&id] <= lb {
            for s in [a, b] {
                if let Src::C(c) = s {
                    cpos(c, &mut cidx);
                }
            }
        }
    }
    let bulk_eqs: Vec<usize> = (0..eqs.len()).filter(|&e| bulk(&eqs[e].0, &level) && bulk(&eqs[e].1, &level)).collect();
    for &e in &bulk_eqs {
        for s in [eqs[e].0, eqs[e].1] {
            if let Src::C(c) = s {
                cpos(c, &mut cidx);
            }
        }
    }
    let mut next = n_head + cidx.len();
    let mut by_level: Vec<Vec<usize>> = vec![vec![]; lb + 1];
    for (n, &(id, ..)) in nodes.iter().enumerate() {
        if level[&id] <= lb {
            by_level[level[&id]].push(n);
        }
    }
    let gate_order = [Gate::Add, Gate::Sub, Gate::Mul, Gate::Inv];
    for l in 1..=lb {
        for gt in gate_order {
            for &n in &by_level[l] {
                let (id, gate, ..) = nodes[n];
                assert!(gate != Gate::Pmul, "non-constant pointwise product in the vector part");
                if gate == gt {
                    vidx.insert(id, next);
                    next += 1;
                }
            }
        }
    }
    assert!(next < u16::MAX as usize, "value vector too long for OpGather indices");
    let at = |s: &Src, cidx: &Vec<Q>, vidx: &HashMap<u64, usize>| -> u16 {
        (match s {
            Src::C(c) => n_head + cidx.iter().position(|x| x == c).unwrap(),
            Src::In(i) => *i,
            Src::Val(v) => vidx[v],
        }) as u16
    };
    let idx_bytes = |v: &[u16]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();

    // V0
    g.read(claimed_off, region_len);
    for n in NAMED {
        g.pick(n);
        g.widen();
        g.cat();
    }
    if !cidx.is_empty() {
        g.data(&cidx.iter().flat_map(|c| eq_(*c)).collect::<Vec<u8>>());
        g.cat();
    }
    g.name("IRV");
    let mut n_vec_ops = 0;
    for l in 1..=lb {
        let pick = |gt: Gate| by_level[l].iter().copied().filter(|&n| nodes[n].1 == gt).collect::<Vec<usize>>();
        let (adds, subs, muls, invs) = (pick(Gate::Add), pick(Gate::Sub), pick(Gate::Mul), pick(Gate::Inv));
        let mut idx: Vec<u16> = vec![];
        for &n in adds.iter().chain(&subs) {
            idx.push(at(&nodes[n].2, &cidx, &vidx));
            idx.push(at(&nodes[n].3, &cidx, &vidx));
        }
        for &n in &muls {
            idx.push(at(&nodes[n].2, &cidx, &vidx));
        }
        for &n in &muls {
            idx.push(at(&nodes[n].3, &cidx, &vidx));
        }
        for &n in &invs {
            idx.push(at(&nodes[n].2, &cidx, &vidx));
        }
        g.pick("IRV");
        g.data(&idx_bytes(&idx));
        g.num(16);
        g.op(OpGather, 3, Some(16 * idx.len()));
        g.name("IRW");
        let groups = [!adds.is_empty(), !subs.is_empty(), !muls.is_empty(), !invs.is_empty()].iter().filter(|x| **x).count();
        // Number of slices still to cut from W; the last one consumes W.
        let mut left = groups + usize::from(!muls.is_empty());
        let get = |g: &mut G, from: usize, to: usize, left: &mut usize| {
            *left -= 1;
            if *left == 0 {
                g.take("IRW");
                if from > 0 || to < g.top().width {
                    g.substr(from, to);
                }
            } else {
                g.pick("IRW");
                g.substr(from, to);
            }
        };
        let mut off = 0;
        for (list, w) in [(&adds, 1u32), (&subs, P - 1)] {
            if !list.is_empty() {
                let k = list.len();
                get(g, off, off + 32 * k, &mut left);
                off += 32 * k;
                g.data(&[e4(1), e4(w)].concat());
                g.num(2);
                g.num(k as i64);
                g.op(OpFieldDot, 4, Some(16 * k));
                n_vec_ops += 1;
            }
        }
        if !muls.is_empty() {
            let k = muls.len();
            get(g, off, off + 16 * k, &mut left);
            get(g, off + 16 * k, off + 32 * k, &mut left);
            off += 32 * k;
            g.num(1);
            g.num(0);
            g.num(1);
            g.num(k as i64);
            g.op(OpFieldBitProduct, 6, Some(16 * k));
            n_vec_ops += 1;
        }
        if !invs.is_empty() {
            let k = invs.len();
            get(g, off, off + 16 * k, &mut left);
            g.num(k as i64);
            g.op(OpFieldBatchInv, 2, Some(16 * k));
            n_vec_ops += 1;
        }
        for _ in 1..groups {
            g.cat();
        }
        g.take("IRV");
        g.swap();
        g.cat();
        g.name("IRV");
    }
    if !bulk_eqs.is_empty() {
        for side in 0..2 {
            let idx: Vec<u16> = bulk_eqs.iter().map(|&e| at(if side == 0 { &eqs[e].0 } else { &eqs[e].1 }, &cidx, &vidx)).collect();
            g.pick("IRV");
            g.data(&idx_bytes(&idx));
            g.num(16);
            g.op(OpGather, 3, Some(16 * idx.len()));
        }
        g.check("composition gate equality");
    }

    // Scalar tail.
    g.mark("setup: composition scalar tail");
    let tail: Vec<usize> = (0..nodes.len()).filter(|&n| level[&nodes[n].0] > lb).collect();
    let tail_eqs: Vec<usize> = (0..eqs.len()).filter(|e| !bulk_eqs.contains(e)).collect();
    // Accumulation chains acc' = acc * X + y (each link used once) become one OpFieldHorner at the
    // chain end: coefficients [y_n, ..., y_1, acc_0].
    let mut cons: HashMap<u64, Vec<usize>> = HashMap::new();
    for &n in &tail {
        let (_, gate, a, b) = nodes[n];
        for s in if gate == Gate::Inv { vec![a] } else { vec![a, b] } {
            if let Src::Val(v) = s {
                cons.entry(v).or_default().push(n);
            }
        }
    }
    for &e in &tail_eqs {
        for s in [eqs[e].0, eqs[e].1] {
            if let Src::Val(v) = s {
                cons.entry(v).or_default().push(usize::MAX);
            }
        }
    }
    let only = |v: u64, cons: &HashMap<u64, Vec<usize>>| -> Option<usize> {
        match cons.get(&v).map(|c| c.as_slice()) {
            Some([k]) if *k != usize::MAX => Some(*k),
            _ => None,
        }
    };
    let mut skip: Vec<bool> = vec![false; nodes.len()];
    let mut horner_at: HashMap<usize, (Vec<Src>, Src)> = HashMap::new();
    for &n in &tail {
        if skip[n] || nodes[n].1 != Gate::Mul {
            continue;
        }
        for (acc, x) in [(nodes[n].2, nodes[n].3), (nodes[n].3, nodes[n].2)] {
            if acc == x {
                continue;
            }
            let (mut cur, mut ys, mut members) = (n, vec![], vec![]);
            loop {
                let Some(k) = only(nodes[cur].0, &cons) else { break };
                if nodes[k].1 != Gate::Add {
                    break;
                }
                let y = if nodes[k].2 == Src::Val(nodes[cur].0) { nodes[k].3 } else { nodes[k].2 };
                members.extend([cur, k]);
                ys.push(y);
                match only(nodes[k].0, &cons) {
                    Some(k2)
                        if nodes[k2].1 == Gate::Mul
                            && ((nodes[k2].2 == Src::Val(nodes[k].0) && nodes[k2].3 == x)
                                || (nodes[k2].3 == Src::Val(nodes[k].0) && nodes[k2].2 == x)) =>
                    {
                        cur = k2
                    }
                    _ => break,
                }
            }
            if ys.len() >= 4 {
                let last = *members.last().unwrap();
                for &mbr in &members {
                    skip[mbr] = mbr != last;
                }
                let mut c: Vec<Src> = ys.into_iter().rev().collect();
                c.push(acc);
                horner_at.insert(last, (c, x));
                break;
            }
        }
    }
    let n_horner = horner_at.len();
    let n_horner_gates = skip.iter().filter(|s| **s).count() + n_horner;
    let n_vector_gates = nodes.len() - tail.len();
    let tail: Vec<usize> = tail.into_iter().filter(|&n| !skip[n]).collect();
    let mut t_list: Vec<u16> = vec![];
    let mut uses: HashMap<u64, usize> = HashMap::new();
    {
        let mut note = |s: &Src, t_list: &mut Vec<u16>| match s {
            Src::C(_) => {}
            Src::Val(v) if level[v] > lb => *uses.entry(*v).or_default() += 1,
            s => {
                let i = at(s, &cidx, &vidx);
                if !t_list.contains(&i) {
                    t_list.push(i);
                }
            }
        };
        for &n in &tail {
            if let Some((c, x)) = horner_at.get(&n) {
                for s in c.iter().chain([x]) {
                    note(s, &mut t_list);
                }
                continue;
            }
            note(&nodes[n].2, &mut t_list);
            if nodes[n].1 != Gate::Inv {
                note(&nodes[n].3, &mut t_list);
            }
        }
        for &e in &tail_eqs {
            note(&eqs[e].0, &mut t_list);
            note(&eqs[e].1, &mut t_list);
        }
    }
    if t_list.is_empty() {
        g.drop_slot("IRV");
    } else {
        g.take("IRV");
        g.data(&idx_bytes(&t_list));
        g.num(16);
        g.op(OpGather, 3, Some(16 * t_list.len()));
        g.name("IRT");
    }
    let operand = |g: &mut G, s: &Src, uses: &mut HashMap<u64, usize>| match s {
        Src::C(c) => {
            if c[1..] == [0; 3] {
                g.data(&e4(c[0]));
            } else if c[2..] == [0; 2] {
                g.data(&ept([c[0], c[1]]));
            } else {
                g.data(&eq_(*c));
            }
        }
        Src::Val(v) if level[v] > lb => {
            let u = uses.get_mut(v).unwrap();
            *u -= 1;
            if *u == 0 { g.take(&format!("v{v}")) } else { g.pick(&format!("v{v}")) }
        }
        s => {
            let i = at(s, &cidx, &vidx);
            let j = t_list.iter().position(|x| *x == i).unwrap();
            g.pick("IRT");
            g.substr(16 * j, 16 * j + 16);
        }
    };
    let mut e_next = 0;
    let emit_eqs_upto = |g: &mut G, upto: usize, uses: &mut HashMap<u64, usize>, e_next: &mut usize| {
        while *e_next < tail_eqs.len() && eq_after[tail_eqs[*e_next]] <= upto {
            let (a, b) = eqs[tail_eqs[*e_next]];
            operand(g, &a, uses);
            g.widen();
            operand(g, &b, uses);
            g.widen();
            g.check("composition gate equality");
            *e_next += 1;
        }
    };
    for &n in &tail {
        emit_eqs_upto(g, n, &mut uses, &mut e_next);
        let (id, gate, a, b) = nodes[n];
        if let Some((c, x)) = horner_at.get(&n) {
            for (i, s) in c.iter().enumerate() {
                operand(g, s, &mut uses);
                g.widen();
                if i > 0 {
                    g.cat();
                }
            }
            operand(g, x, &mut uses);
            g.widen();
            g.num(c.len() as i64);
            g.op(OpFieldHorner, 3, Some(16));
            g.name(&format!("v{id}"));
            continue;
        }
        operand(g, &a, &mut uses);
        if gate == Gate::Inv {
            g.inv();
        } else {
            operand(g, &b, &mut uses);
            match gate {
                Gate::Add => g.f(OpFieldAdd),
                Gate::Sub => g.f(OpFieldSub),
                Gate::Mul => g.f(OpFieldMul),
                Gate::Pmul => pointwise_mul(g),
                Gate::Inv => unreachable!(),
            }
        }
        g.name(&format!("v{id}"));
    }
    emit_eqs_upto(g, usize::MAX, &mut uses, &mut e_next);
    if !t_list.is_empty() {
        g.drop_slot("IRT");
    }
    let dead: Vec<String> = g.st.iter().filter_map(|s| s.name.clone()).filter(|n| n.starts_with('v')).collect();
    for n in dead {
        g.drop_slot(&n);
    }
    eprintln!(
        "composition IR (vector): {} gates -> {} after folding ({} folded constants), {} vector levels ({} vector ops, {} gates), {} scalar tail gates ({} Horner chains replacing {} gates), {} vector eqs, {} scalar eqs, V {} elements",
        ir.len(),
        nodes.len(),
        consts.len(),
        lb,
        n_vec_ops,
        n_vector_gates,
        tail.len(),
        n_horner,
        n_horner_gates,
        bulk_eqs.len(),
        tail_eqs.len(),
        next
    );
}

fn pointwise_mul(g: &mut G) {
    g.widen();
    g.name("pb");
    g.swap();
    g.widen();
    g.name("pa");
    for c in 0..4 {
        g.pick("pa");
        g.substr(4 * c, 4 * c + 4);
        g.pick("pb");
        g.substr(4 * c, 4 * c + 4);
        g.f(OpFieldMul);
        if c > 0 {
            g.cat();
        }
    }
    g.drop_slot("pa");
    g.drop_slot("pb");
}

thread_local! {
    static USE_REDUCE_OP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Reduces the n little-endian u32 words on top of the stack modulo P (canonical M31 words).
fn reduce_words(g: &mut G, n: usize) {
    if USE_REDUCE_OP.with(|c| c.get()) {
        g.num(n as i64);
        g.op(OpFieldReduce, 2, Some(4 * n));
        return;
    }
    if n == 1 {
        g.data(&[0]);
        g.cat();
        g.num(P as i64);
        g.op(OpMod, 2, Some(0));
        g.num(4);
        g.op(OpNum2Bin, 2, Some(4));
        return;
    }
    g.name("RH");
    for i in 0..n {
        g.pick("RH");
        g.substr(4 * i, 4 * i + 4);
        g.data(&[0]);
        g.cat();
        g.num(P as i64);
        g.op(OpMod, 2, Some(0));
        g.num(4);
        g.op(OpNum2Bin, 2, Some(4));
        if i > 0 {
            g.cat();
        }
    }
    g.drop_slot("RH");
}

fn define_m31_tower(g: &mut G) {
    g.data(&e4(P));
    g.data(&[&[2u8][..], &e4(P - 1), &e4(0), &[2], &e4(2), &e4(1), &e4(0), &e4(0)].concat());
    g.op(OpFieldDefine, 2, None);
}

fn spk_bytes(spk: &ScriptPublicKey) -> Vec<u8> {
    spk.version().to_be_bytes().into_iter().chain(spk.script().iter().copied()).collect()
}

fn successor(g: &mut G, spk: &[u8]) {
    g.op(OpTxInputIndex, 0, Some(0));
    g.op(OpAuthOutputCount, 1, Some(0));
    g.num(1);
    g.check_num("one successor");
    g.op(OpTxInputIndex, 0, Some(0));
    g.num(0);
    g.op(OpAuthOutputIdx, 2, Some(0));
    g.op(OpTxOutputSpk, 1, Some(spk.len()));
    g.data(spk);
    g.check("successor script");
    assert!(g.st.is_empty(), "successor check must end on an empty stack");
    g.num(1);
}

fn drop_all(g: &mut G) {
    assert!(g.st.iter().all(|s| s.name.is_some()), "unnamed leftovers on the stack: {:?}", g.st);
    while g.st.len() >= 2 {
        g.op(Op2Drop, 2, None);
    }
    if !g.st.is_empty() {
        g.op(OpDrop, 1, None);
    }
}

fn join_redeem(accepted_spk: &[u8], n: usize) -> Vec<u8> {
    let mut g = G::new(false, &[]);
    g.op(OpTxInputCount, 0, Some(0));
    g.num(n as i64);
    g.op(OpNumEqualVerify, 2, None);
    g.op(OpTxInputIndex, 0, Some(0));
    g.op(OpInputCovenantId, 1, Some(32));
    g.op(OpCovInputCount, 1, Some(0));
    g.num(n as i64);
    g.op(OpNumEqualVerify, 2, None);
    g.op(OpTxOutputCount, 0, Some(0));
    g.num(1);
    g.op(OpNumEqualVerify, 2, None);
    g.num(0);
    g.op(OpTxOutputSpk, 1, Some(accepted_spk.len()));
    g.data(accepted_spk);
    g.op(OpEqualVerify, 2, None);
    g.num(0);
    g.op(OpOutputCovenantId, 1, Some(32));
    g.op(OpTxInputIndex, 0, Some(0));
    g.op(OpInputCovenantId, 1, Some(32));
    g.op(OpEqual, 2, Some(0));
    g.s
}

fn accepted_redeem(root: &[u8], output: &[u8]) -> Vec<u8> {
    let mut g = G::new(false, &[]);
    g.data(root);
    g.data(output);
    g.op(Op2Drop, 2, None);
    g.op(OpTxInputIndex, 0, Some(0));
    g.op(OpAuthOutputCount, 1, Some(0));
    g.num(1);
    g.op(OpNumEqualVerify, 2, None);
    g.op(OpTxInputIndex, 0, Some(0));
    g.num(0);
    g.op(OpAuthOutputIdx, 2, Some(0));
    g.op(OpTxOutputSpk, 1, Some(0));
    g.op(OpTxInputIndex, 0, Some(0));
    g.op(OpTxInputSpk, 1, Some(0));
    g.op(OpEqual, 2, Some(0));
    g.s
}

pub fn spend(outpoint: TransactionOutpoint, redeem: &[u8]) -> TransactionInput {
    let mut sig = vec![];
    G::raw_data(&mut sig, redeem);
    TransactionInput::new_with_compute_budget(outpoint, sig, u64::MAX, 0)
}

pub fn bound(value: u64, redeem: &[u8], covenant_id: Hash) -> TransactionOutput {
    TransactionOutput {
        value,
        script_public_key: pay_to_script_hash_script(redeem),
        covenant: Some(CovenantBinding::new(0, covenant_id)),
    }
}

pub fn new_tx(inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>, payload: Vec<u8>) -> Transaction {
    Transaction::new(1, inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, payload)
}

pub fn start_tx(redeems: &[&[u8]], funding: TransactionOutpoint) -> Transaction {
    let outputs = redeems.iter().map(|r| TransactionOutput::new(VALUE, pay_to_script_hash_script(r))).collect();
    let mut tx = new_tx(vec![spend(funding, &[OpTrue])], outputs, vec![]);
    tx.populate_genesis_covenants(&[GenesisCovenantGroup::new(0, (0..redeems.len() as u32).collect())]).unwrap();
    tx.finalize();
    tx
}

pub fn part_tx(start: &Transaction, k: usize, redeem: &[u8], payload: &[u8], successors: &[&[u8]]) -> Transaction {
    let x = start.outputs[k].covenant.unwrap().covenant_id;
    let value = (VALUE - FEE) / successors.len() as u64;
    let outputs = successors.iter().map(|s| bound(value, s, x)).collect();
    new_tx(vec![spend(TransactionOutpoint::new(start.id(), k as u32), redeem)], outputs, payload.to_vec())
}

#[derive(Debug)]
pub struct Mass {
    bytes: u64,
    compute: u64,
    transient: u64,
    storage: u64,
}

#[derive(Clone, Default)]
pub struct Ledger {
    pub utxos: HashMap<TransactionOutpoint, UtxoEntry>,
}

impl Ledger {
    fn fund(&mut self, seed: u8, value: u64) -> TransactionOutpoint {
        let outpoint = TransactionOutpoint::new(TransactionId::from_bytes([seed; 32]), 0);
        self.utxos.insert(outpoint, UtxoEntry::new(value, pay_to_script_hash_script(&[OpTrue]), 0, false, None));
        outpoint
    }

    fn start(&mut self, p: &Parts, seed: u8) -> (Transaction, Mass) {
        let funding = self.fund(seed, p.n_parts() as u64 * VALUE + FEE);
        let redeems: Vec<&[u8]> = (0..p.n_parts()).map(|k| p.part(k).redeem.as_slice()).collect();
        self.accept(start_tx(&redeems, funding), &[]).expect("start")
    }

    pub fn accept(&mut self, mut tx: Transaction, checks: &[String]) -> Result<(Transaction, Mass), String> {
        let entries = tx
            .inputs
            .iter()
            .map(|i| self.utxos.get(&i.previous_outpoint).cloned().ok_or_else(|| "spends a missing output".to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        if tx.outputs.iter().map(|o| o.value).sum::<u64>() > entries.iter().map(|e| e.amount).sum::<u64>() {
            return Err("outputs exceed inputs".to_string());
        }
        let populated = MutableTransaction::with_entries(tx.clone(), entries.clone());
        let verifiable = populated.as_verifiable();
        let covenants = CovenantsContext::from_tx(&verifiable).map_err(|e| format!("{e:?}"))?;
        let cache = Cache::new(10_000);
        let reused = SigHashReusedValuesUnsync::new();
        let mut units = vec![];
        for (i, (input, entry)) in tx.inputs.iter().zip(&entries).enumerate() {
            let ctx = EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&covenants);
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &verifiable,
                input,
                i,
                entry,
                ctx,
                Default::default(),
                ScriptUnits(u64::MAX),
            );
            vm.execute().map_err(|e| format!("input {i}: {}", explain(checks, &e)))?;
            units.push(vm.used_script_units());
        }
        for (input, units) in tx.inputs.iter_mut().zip(units) {
            let budget = ComputeBudget::checked_covering_script_units(units).ok_or("compute budget exceeds u16")?;
            input.compute_commit = ComputeCommit::ComputeBudget(budget);
        }
        tx.finalize();

        let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        let masses = calc.calc_non_contextual_masses(&tx);
        let storage = calc
            .calc_contextual_masses(&MutableTransaction::with_entries(tx.clone(), entries).as_verifiable())
            .ok_or("storage mass overflow")?
            .storage_mass;
        let limits = MAINNET_PARAMS.block_mass_limits;
        let sig_limit = MAINNET_PARAMS.max_signature_script_len;
        if let Some(sig) = tx.inputs.iter().map(|i| i.signature_script.len()).find(|&n| n > sig_limit) {
            return Err(format!("signature script {sig} exceeds {sig_limit}"));
        }
        for (what, mass, limit) in [
            ("compute", masses.compute_mass, limits.compute),
            ("transient", masses.transient_mass, limits.transient),
            ("storage", storage, limits.storage),
        ] {
            if mass > limit {
                return Err(format!("{what} mass {mass} exceeds the block limit {limit}"));
            }
        }

        for input in &tx.inputs {
            self.utxos.remove(&input.previous_outpoint);
        }
        for (i, out) in tx.outputs.iter().enumerate() {
            let entry = UtxoEntry::new(out.value, out.script_public_key.clone(), 0, false, out.covenant.map(|c| c.covenant_id));
            self.utxos.insert(TransactionOutpoint::new(tx.id(), i as u32), entry);
        }
        let bytes = transaction_estimated_serialized_size(&tx);
        Ok((tx, Mass { bytes, compute: masses.compute_mass, transient: masses.transient_mass, storage }))
    }
}

fn explain(checks: &[String], e: &TxScriptError) -> String {
    match e {
        TxScriptError::OutOfBoundsSubstring(start, _, _) if *start as i64 >= FAIL_BASE => {
            let id = ((*start as i64 - FAIL_BASE) / 2) as usize;
            format!("debug check #{id} failed: {}", checks[id])
        }
        other => format!("{other:?}"),
    }
}

pub fn load_proof() -> Proof {
    let json = match std::env::var("STWO_PROOF_JSON").ok().filter(|p| !p.is_empty()) {
        Some(path) => std::fs::read_to_string(path).unwrap(),
        None => include_str!("../test-data/stwo/recursion_proof_b1_q70.json").to_string(),
    };
    Proof { j: serde_json::from_str(&json).unwrap() }
}

/// A real stwo-circuits (4d8a7a0) recursive circuit proof, log blowup 7, 15 queries, pow 26 (exported by
/// the phase-4 exporter from a cached prover run), unless STWO_PROOF_JSON names another export.
pub fn load_circuit_proof() -> Proof {
    let json = match std::env::var("STWO_PROOF_JSON").ok().filter(|p| !p.is_empty()) {
        Some(path) => std::fs::read_to_string(path).unwrap(),
        None => include_str!("../test-data/stwo/circuit_proof_b7_q15_sc4d8a7a0.json").to_string(),
    };
    Proof { j: serde_json::from_str(&json).unwrap() }
}

#[test]
fn stwo_cairo_proof_verifies_across_parallel_transactions() {
    let pf = load_proof();
    if pf.j["config"]["transcript"].as_str() == Some("sc-4d8a7a0") {
        return; // the parallel-transaction form is only wired for the fixture transcript
    }

    let dbg = build(&pf, true);
    let mut l = Ledger::default();
    let (start, _) = l.start(&dbg, 1);
    for (what, expected_check) in [
        ("interaction pow nonce", "proof of work"),
        ("claimed sum", "logup sum"),
        ("trace value at OODS", "composition gate equality"),
        ("last layer", "proof of work"),
        ("context", "context digest"),
        ("trace leaf", "trace tree 1 root"),
        ("trace path", "trace tree 2 root"),
        ("interaction leaf", "trace tree 2 root"),
        ("FRI witness", "FRI layer 1 root"),
        ("FRI path", "FRI layer 0 root"),
        ("composition leaf", "trace tree 3 root"),
    ] {
        let (k, at) = dbg.at[what];
        let mut payload = dbg.part(k).payload.clone();
        payload[at] ^= 1;
        let tx = part_tx(&start, k, &dbg.part(k).redeem, &payload, &[&dbg.join]);
        let err = l.clone().accept(tx, &dbg.part(k).checks).unwrap_err();
        assert!(err.ends_with(expected_check), "tampered {what}: expected `{expected_check}` to fail, got {err}");
    }
    let mut wrong_digest = dbg.setup.redeem.clone();
    let at = wrong_digest.windows(32).position(|w| w == dbg.digest).unwrap();
    wrong_digest[at] ^= 1;
    let mut redeems: Vec<&[u8]> = (0..dbg.n_parts()).map(|k| dbg.part(k).redeem.as_slice()).collect();
    redeems[0] = &wrong_digest;
    let funding = l.fund(2, dbg.n_parts() as u64 * VALUE + FEE);
    let (other, _) = l.accept(start_tx(&redeems, funding), &[]).unwrap();
    let err = l.clone().accept(part_tx(&other, 0, &wrong_digest, &dbg.setup.payload, &[&dbg.join]), &dbg.setup.checks).unwrap_err();
    assert!(err.ends_with("context digest"), "setup bound to another context digest: {err}");
    for k in 0..dbg.n_parts() {
        let tx = part_tx(&start, k, &dbg.part(k).redeem, &dbg.part(k).payload, &[&dbg.join]);
        l.accept(tx, &dbg.part(k).checks).unwrap_or_else(|e| panic!("debug part {k}: {e}"));
    }

    let b = build(&pf, false);
    let n = b.n_parts();
    let mut l = Ledger::default();
    let mut report: Vec<(String, Mass)> = vec![];
    let (start, mass) = l.start(&b, 1);
    report.push(("start".to_string(), mass));
    let x = start.outputs[0].covenant.unwrap().covenant_id;
    let q1 = b.part(1);
    let tx = part_tx(&start, 1, &q1.redeem, &q1.payload, &[&b.accepted]);
    assert!(l.clone().accept(tx, &[]).is_err(), "a verifier must pay only to the join script");
    let tx = part_tx(&start, 1, &q1.redeem, &q1.payload, &[&b.join, &b.join]);
    assert!(l.clone().accept(tx, &[]).is_err(), "a verifier must have exactly one successor");

    let receipt = |inputs: usize| bound(inputs as u64 * (VALUE - FEE) - FEE, &b.accepted, x);
    let mut joins = vec![];
    for k in 0..n {
        if k == n - 1 {
            let mut inputs = joins.clone();
            inputs.push(spend(TransactionOutpoint::new(start.id(), k as u32), &b.part(k).redeem));
            assert!(l.clone().accept(new_tx(inputs, vec![receipt(n)], vec![]), &[]).is_err(), "join must not take an unverified part");
        }
        let tx = part_tx(&start, k, &b.part(k).redeem, &b.part(k).payload, &[&b.join]);
        let (tx, mass) = l.accept(tx, &[]).unwrap_or_else(|e| panic!("part {k}: {e}"));
        assert!(tx.inputs.iter().all(|i| i.previous_outpoint.transaction_id == start.id()), "parts must spend only the start");
        let name = match k {
            0 => "setup".to_string(),
            _ => format!("queries {}-{}", b.batches[k - 1].start, b.batches[k - 1].end - 1),
        };
        report.push((name, mass));
        joins.push(spend(TransactionOutpoint::new(tx.id(), 0), &b.join));
    }

    assert!(l.clone().accept(new_tx(joins[1..].to_vec(), vec![receipt(n - 1)], vec![]), &[]).is_err(), "join must see every part");
    let (other, _) = l.start(&b, 2);
    let (foreign, _) = l.accept(part_tx(&other, 1, &q1.redeem, &q1.payload, &[&b.join]), &[]).unwrap();
    let mut mixed = joins.clone();
    mixed[1] = spend(TransactionOutpoint::new(foreign.id(), 0), &b.join);
    assert!(l.clone().accept(new_tx(mixed, vec![receipt(n)], vec![]), &[]).is_err(), "join must reject a part of another run");

    let (join, mass) = l.accept(new_tx(joins, vec![receipt(n)], vec![]), &[]).expect("join");
    report.push(("join".to_string(), mass));
    assert_eq!(join.outputs[0].covenant.unwrap().covenant_id, x);
    assert_eq!(join.outputs[0].script_public_key, pay_to_script_hash_script(&b.accepted));
    let held = spend(TransactionOutpoint::new(join.id(), 0), &b.accepted);
    let value = join.outputs[0].value - FEE;
    let moved = new_tx(vec![held.clone()], vec![bound(value, &b.join, x)], vec![]);
    assert!(l.clone().accept(moved, &[]).is_err(), "the receipt must keep its script");
    l.accept(new_tx(vec![held], vec![bound(value, &b.accepted, x)], vec![]), &[]).expect("receipt carried forward");

    let limits = MAINNET_PARAMS.block_mass_limits;
    println!(
        "blowup 2^{}, {} queries, {} pow bits, {WIDTH} queries per transaction",
        pf.c("log_blowup"),
        pf.c("n_queries"),
        pf.c("pow_bits")
    );
    for (name, m) in &report {
        println!("{name}: {} bytes, compute mass {}, transient mass {}, storage mass {}", m.bytes, m.compute, m.transient, m.storage);
    }
    let total = |f: fn(&Mass) -> u64| report.iter().map(|(_, m)| f(m)).sum::<u64>();
    let transient = total(|m| m.transient);
    println!(
        "total: {} transactions, {} bytes, compute mass {}, transient mass {}",
        report.len(),
        total(|m| m.bytes),
        total(|m| m.compute),
        transient
    );
    println!("dependency levels: start, then {n} parallel transactions, then join");
    let largest = report[1..=n].iter().map(|(_, m)| m.transient).max().unwrap();
    println!("largest parallel transaction: {:.1}% of the block transient limit", 100.0 * largest as f64 / limits.transient as f64);
    println!("block space: at least {} blocks by transient mass", transient.div_ceil(limits.transient));
    println!("setup script: {} bytes", b.setup.redeem.len());
    let mut prev = 0;
    for (name, end) in &b.sections {
        println!("{name}: {} bytes", end - prev);
        prev = *end;
    }
    println!("query script: {} bytes for {WIDTH} queries", b.queries[0].redeem.len());
    println!("join script: {} bytes, receipt script: {} bytes", b.join.len(), b.accepted.len());
}

// ---------------------------------------------------------------------------------------------
// Phase-2 measurement harness: one-transaction form, release timing, per-section profile.
// ---------------------------------------------------------------------------------------------

mod measure {
    use super::*;
    use kaspa_consensus_core::{constants::MAX_TX_IN_SEQUENCE_NUM, hashing::sighash::SigHashReusedValuesUnsync};
    use kaspa_txscript::parse_script;
    use std::{hint::black_box, time::Instant};

    pub const WARM: usize = 3;
    pub const REPS: usize = 21;

    pub fn median(mut v: Vec<f64>) -> (f64, f64, f64) {
        if v.is_empty() {
            return (0.0, 0.0, 0.0);
        }
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let q = |f: f64| v[((v.len() - 1) as f64 * f).round() as usize];
        (q(0.5), q(0.1), q(0.9))
    }

    /// A standalone P2SH spend of `redeem` carrying `payload` (one output, no covenant).
    pub fn standalone(redeem: &[u8], payload: &[u8]) -> (Transaction, UtxoEntry) {
        let input = spend(TransactionOutpoint::new(TransactionId::from_bytes([9; 32]), 0), redeem);
        let mut input = input;
        input.sequence = MAX_TX_IN_SEQUENCE_NUM;
        let utxo = UtxoEntry::new(VALUE, pay_to_script_hash_script(redeem), 0, false, None);
        let out = TransactionOutput::new(VALUE - FEE, pay_to_script_hash_script(&[OpTrue]));
        (new_tx(vec![input], vec![out], payload.to_vec()), utxo)
    }

    pub struct Run {
        pub ok: Result<(), TxScriptError>,
        pub units: u64,
        pub ns: f64,
    }

    /// Nanoseconds of one Schnorr verification (same call as the engine), averaged over a batch.
    pub fn schnorr_once() -> f64 {
        use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        thread_local! {
            static KEY: (secp256k1::schnorr::Signature, Message, secp256k1::XOnlyPublicKey) = {
                let secp = Secp256k1::new();
                let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x42; 32]).unwrap());
                let msg = Message::from_digest([7u8; 32]);
                (secp.sign_schnorr_no_aux_rand(&msg, &kp), msg, kp.x_only_public_key().0)
            };
        }
        KEY.with(|(sig, msg, pk)| {
            let n = 40;
            let t = Instant::now();
            for _ in 0..n {
                black_box(black_box(sig).verify(black_box(msg), black_box(pk)).is_ok());
            }
            t.elapsed().as_nanos() as f64 / n as f64
        })
    }

    /// Execute input 0 of `tx` once (untimed) for the result and units, then time REPS executions.
    pub fn time_input(tx: &Transaction, entry: &UtxoEntry, reps: usize) -> (Run, (f64, f64, f64)) {
        let populated = MutableTransaction::with_entries(tx.clone(), vec![entry.clone()]);
        let verifiable = populated.as_verifiable();
        let covenants = CovenantsContext::from_tx(&verifiable).unwrap();
        let exec = || {
            let cache = Cache::new(10);
            let reused = SigHashReusedValuesUnsync::new();
            let ctx = EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&covenants);
            let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
                &verifiable,
                &tx.inputs[0],
                0,
                entry,
                ctx,
                Default::default(),
                ScriptUnits(u64::MAX),
            );
            let t = Instant::now();
            let ok = black_box(vm.execute());
            let ns = t.elapsed().as_nanos() as f64;
            Run { ok, units: vm.used_script_units().0, ns }
        };
        let first = exec();
        for _ in 0..WARM {
            exec();
        }
        let mut times = vec![];
        let mut ratios = vec![];
        for _ in 0..reps {
            let s = schnorr_once();
            let v = exec().ns;
            times.push(v);
            ratios.push(v / s);
        }
        LAST_RATIO.with(|r| *r.borrow_mut() = median(ratios.clone()));
        (first, median(times))
    }

    thread_local! {
        /// (median, p10, p90) of verifier time / Schnorr time of the last `time_input`.
        pub static LAST_RATIO: std::cell::RefCell<(f64, f64, f64)> = const { std::cell::RefCell::new((0.0, 0.0, 0.0)) };
    }

    pub fn last_ratio() -> (f64, f64, f64) {
        LAST_RATIO.with(|r| *r.borrow())
    }

    pub fn masses(tx: &Transaction, units: u64) -> (u64, u64, u64) {
        let mut tx = tx.clone();
        let budget = ComputeBudget::checked_covering_script_units(ScriptUnits(units)).unwrap();
        tx.inputs[0].compute_commit = ComputeCommit::ComputeBudget(budget);
        tx.finalize();
        let calc = MassCalculator::new_with_consensus_params(&MAINNET_PARAMS);
        let m = calc.calc_non_contextual_masses(&tx);
        (transaction_estimated_serialized_size(&tx), m.compute_mass, m.transient_mass)
    }

    pub struct Seg {
        pub bytes: usize,
        pub units: u64,
        pub ns: f64,
        pub ops: usize,
    }

    /// Execute `redeem` opcode by opcode inside the spending context, attributing script bytes,
    /// units and wall time to the segment that ends at the next marker. Also aggregates by opcode.
    pub fn profile(
        tx: &Transaction,
        entry: &UtxoEntry,
        redeem: &[u8],
        marks: &[(String, usize)],
    ) -> (Vec<(String, Seg)>, Vec<(String, usize, u64, f64)>, f64) {
        let populated = MutableTransaction::with_entries(tx.clone(), vec![entry.clone()]);
        let verifiable = populated.as_verifiable();
        let covenants = CovenantsContext::from_tx(&verifiable).unwrap();
        let cache = Cache::new(10);
        let reused = SigHashReusedValuesUnsync::new();
        let ctx = EngineCtx::new(&cache).with_reused(&reused).with_covenants_ctx(&covenants);
        let mut vm = TxScriptEngine::from_transaction_input_with_script_units_limit(
            &verifiable,
            &tx.inputs[0],
            0,
            entry,
            ctx,
            Default::default(),
            ScriptUnits(u64::MAX),
        );
        // Timer overhead (two Instant reads).
        let overhead = {
            let v: Vec<f64> = (0..2001)
                .map(|_| {
                    let t = Instant::now();
                    black_box(());
                    t.elapsed().as_nanos() as f64
                })
                .collect();
            median(v).0
        };
        let mut segs: Vec<(String, Seg)> = marks.iter().map(|(l, _)| (l.clone(), Seg { bytes: 0, units: 0, ns: 0.0, ops: 0 })).collect();
        let mut by_op: HashMap<String, (usize, u64, f64)> = HashMap::new();
        let mut at = 0usize;
        let mut m = 0usize;
        for op in parse_script::<_, SigHashReusedValuesUnsync>(redeem) {
            let op = op.unwrap();
            let len = op.serialize().len();
            while m < marks.len() && marks[m].1 <= at {
                m += 1;
            }
            let name = if op.is_push_opcode() { "(push)".to_string() } else { format!("{op}").split(' ').next().unwrap().to_string() };
            let before = vm.used_script_units().0;
            let t = Instant::now();
            vm.execute_opcode(op).unwrap();
            let ns = (t.elapsed().as_nanos() as f64 - overhead).max(0.0);
            let units = vm.used_script_units().0 - before;
            let seg = &mut segs[m.min(marks.len() - 1)].1;
            seg.bytes += len;
            seg.units += units;
            seg.ns += ns;
            seg.ops += 1;
            let e = by_op.entry(name).or_default();
            e.0 += 1;
            e.1 += units;
            e.2 += ns;
            at += len;
        }
        let mut by_op: Vec<(String, usize, u64, f64)> = by_op.into_iter().map(|(k, (c, u, t))| (k, c, u, t)).collect();
        by_op.sort_by(|a, b| b.3.partial_cmp(&a.3).unwrap());
        (segs, by_op, overhead)
    }
}

fn env_list(var: &str, default: &str) -> Vec<usize> {
    std::env::var(var).unwrap_or_else(|_| default.into()).split(',').map(|s| s.trim().parse().unwrap()).collect()
}

fn vector_mode() -> bool {
    std::env::var("STWO_VECTOR").map(|v| v == "1").unwrap_or(false)
}

/// One-transaction verifier (setup + first k queries): valid proof accepted, tampering rejected,
/// sizes and masses reported.
#[test]
fn onetx_measure() {
    use measure::*;
    let pf = load_proof();
    let ks = env_list("ONETX_KS", "0,1,2,4,8,12,16");
    let vector = vector_mode();
    let debug = std::env::var("STWO_DEBUG").is_ok();
    let b = build_opts(&pf, &Opts { debug, vector, onetx: ks.clone(), ..Default::default() });
    let (q_base, ctx_len, stride) = b.onetx_layout;
    println!("ONETX layout: setup payload {q_base} B, context {ctx_len} B, record {stride} B, vector={vector}");
    let mut prev: Option<(usize, usize, u64)> = None;
    for (k, built) in &b.onetx {
        let (tx, entry) = standalone(&built.redeem, &built.payload);
        let (run, _) = time_input(&tx, &entry, 0);
        let (bytes, compute, transient) = masses(&tx, run.units);
        let limits = MAINNET_PARAMS.block_mass_limits;
        let verdict = match (compute <= limits.compute, transient <= limits.transient, tx.inputs[0].signature_script.len() <= 250_000) {
            (true, true, true) => "FITS".to_string(),
            (c, t, s) => format!("OVER{}{}{}", if c { "" } else { " compute" }, if t { "" } else { " transient" }, if s { "" } else { " sigscript" }),
        };
        let delta = prev.map(|(pk, pr, pu)| {
            let dk = (k - pk) as f64;
            format!(" | per query: script {:.0} B, units {:.0}", (built.redeem.len() - pr) as f64 / dk, (run.units - pu) as f64 / dk)
        });
        println!(
            "ONETX k={k:>3} redeem={:>7} payload={:>7} tx_bytes={:>7} units={:>9} compute={:>7} transient={:>8} result={:?} {verdict}{}",
            built.redeem.len(),
            built.payload.len(),
            bytes,
            run.units,
            compute,
            transient,
            run.ok,
            delta.unwrap_or_default()
        );
        if let Err(e) = &run.ok {
            println!("ONETX k={k} error: {}", explain(&built.checks, e));
        }
        assert_eq!(run.ok, Ok(()), "one-tx k={k} must verify");
        prev = Some((*k, built.redeem.len(), run.units));
    }
    // Negative controls on the largest k: a record byte, a context byte, a setup-payload byte.
    let (k, built) = b.onetx.last().unwrap();
    if *k > 0 {
        let n = built.payload.len();
        for (what, at) in [
            ("end of payload (last FRI siblings or record)", n - 40),
            ("first record / first trace leaf", q_base + ctx_len + 3),
            ("middle of the query data", q_base + ctx_len + (n - q_base - ctx_len) / 2),
            ("query data at 3/4", q_base + ctx_len + 3 * (n - q_base - ctx_len) / 4),
            ("context", q_base + 40),
            ("setup payload", 20),
        ] {
            let mut payload = built.payload.clone();
            payload[at] ^= 1;
            let (tx, entry) = standalone(&built.redeem, &payload);
            let (run, _) = time_input(&tx, &entry, 0);
            println!("ONETX tamper {what}: {:?}", run.ok);
            assert!(run.ok.is_err(), "tampered {what} accepted");
        }
        // Per-round proof-of-work nonces (phase 6): each one, low byte and high byte.
        for (r, &off) in b.round_pow_offsets.iter().enumerate() {
            for byte in [0, 7] {
                let mut payload = built.payload.clone();
                payload[off + byte] ^= 1;
                let (tx, entry) = standalone(&built.redeem, &payload);
                let (run, _) = time_input(&tx, &entry, 0);
                println!("ONETX tamper round-pow nonce {r} byte {byte}: {:?}", run.ok);
                assert!(run.ok.is_err(), "tampered round-pow nonce {r} accepted");
            }
        }
    }
}

/// The full proof verified in ONE covenant transaction: input 0 spends the verifier covenant
/// (setup + all queries), input 1 is the actor's own input, output 0 is the covenant-bound receipt
/// (`accepted`). Masses are computed by consensus rules on the real transaction.
#[test]
fn onetx_covenant() {
    let pf = load_circuit_proof();
    for v2 in [false, true] {
        onetx_covenant_with(&pf, v2);
    }
}

fn onetx_covenant_with(pf: &Proof, v2: bool) {
    let n_queries = pf.c("n_queries") as usize;
    let b = build_opts(pf, &Opts { debug: false, vector: true, onetx: vec![n_queries], onetx_receipt: true, v2, v3: false });
    let built = &b.onetx[0].1;
    let mut l = Ledger::default();
    let funding = l.fund(1, VALUE + FEE);
    let (start, _) = l.accept(start_tx(&[&built.redeem], funding), &[]).expect("start");
    let x = start.outputs[0].covenant.unwrap().covenant_id;
    let actor = l.fund(2, VALUE);
    let verify_tx = |payload: &[u8], receipt: &[u8]| {
        new_tx(
            vec![spend(TransactionOutpoint::new(start.id(), 0), &built.redeem), spend(actor, &[OpTrue])],
            vec![bound(2 * VALUE - 2 * FEE, receipt, x)],
            payload.to_vec(),
        )
    };
    for (what, at) in [("record", built.payload.len() / 2), ("context", b.onetx_layout.0 + 40), ("setup payload", 20)] {
        let mut payload = built.payload.clone();
        payload[at] ^= 1;
        let r = l.clone().accept(verify_tx(&payload, &b.accepted), &built.checks);
        println!("COVENANT tamper {what}: {:?}", r.as_ref().map(|_| ()));
        assert!(r.is_err(), "tampered {what} accepted");
    }
    let r = l.clone().accept(verify_tx(&built.payload, &b.join), &built.checks);
    println!("COVENANT wrong receipt script: {:?}", r.as_ref().map(|_| ()));
    assert!(r.is_err(), "receipt with a foreign script accepted");
    let (tx, mass) = l.accept(verify_tx(&built.payload, &b.accepted), &built.checks).expect("valid proof must be accepted");
    let units = match tx.inputs[0].compute_commit {
        ComputeCommit::ComputeBudget(b) => b,
        _ => unreachable!(),
    };
    println!(
        "COVENANT v2={v2} k={n_queries} redeem={} payload={} sigscript={} tx_bytes={} compute={} transient={} storage={} budget={:?} limits compute {} transient {}",
        built.redeem.len(),
        built.payload.len(),
        tx.inputs[0].signature_script.len(),
        mass.bytes,
        mass.compute,
        mass.transient,
        mass.storage,
        units,
        MAINNET_PARAMS.block_mass_limits.compute,
        MAINNET_PARAMS.block_mass_limits.transient
    );
}

/// Release timing of the full 70-query verification (setup + 14 query transactions) and of
/// one-transaction forms, plus a per-section profile of the query kernel.
#[test]
#[ignore]
fn timing_and_profile() {
    use measure::*;
    let pf = load_proof();
    let vector = vector_mode();
    let pk = env_list("PROFILE_K", "3")[0];
    let ks = env_list("ONETX_KS", "0,4");
    let mut want = ks.clone();
    want.push(pk);
    let b = build_opts(&pf, &Opts { debug: false, vector, onetx: want, ..Default::default() });
    let mut l = Ledger::default();
    let (start, _) = l.start(&b, 1);
    let (mut tot_ns, mut tot_units, mut tot_ratio) = (0.0, 0u64, 0.0);
    let parts = if std::env::var("TIMING_PARTS").map(|v| v == "0").unwrap_or(false) { 0 } else { b.n_parts() };
    for k in 0..parts {
        let tx = part_tx(&start, k, &b.part(k).redeem, &b.part(k).payload, &[&b.join]);
        let entry = l.utxos[&tx.inputs[0].previous_outpoint].clone();
        let (run, (med, p10, p90)) = time_input(&tx, &entry, REPS);
        assert_eq!(run.ok, Ok(()));
        let (r, r10, r90) = last_ratio();
        println!(
            "TIME part {k:>2} units={:>9} ns median={:>12.0} p10={:>12.0} p90={:>12.0} ns/unit={:.4} schnorr_equiv={r:.1} [{r10:.1},{r90:.1}] fair_units={:.0} under_priced_x={:.2}",
            run.units,
            med,
            p10,
            p90,
            med / run.units as f64,
            r * 100_000.0,
            r * 100_000.0 / run.units as f64
        );
        tot_ns += med;
        tot_units += run.units;
        tot_ratio += r;
    }
    println!(
        "TIME full 70-query verification (vector={vector}): units={tot_units} ns={tot_ns:.0} ns/unit={:.4} schnorr_equiv={tot_ratio:.1} fair_units={:.0} under_priced_x={:.2}",
        tot_ns / tot_units as f64,
        tot_ratio * 100_000.0,
        tot_ratio * 100_000.0 / tot_units as f64
    );
    for (k, built) in &b.onetx {
        let (tx, entry) = standalone(&built.redeem, &built.payload);
        let (run, (med, p10, p90)) = time_input(&tx, &entry, REPS);
        assert_eq!(run.ok, Ok(()));
        let (r, r10, r90) = last_ratio();
        println!(
            "TIME onetx k={k:>2} units={:>9} ns median={:>12.0} p10={:>12.0} p90={:>12.0} ns/unit={:.4} schnorr_equiv={r:.1} [{r10:.1},{r90:.1}] fair_units={:.0} under_priced_x={:.2}",
            run.units,
            med,
            p10,
            p90,
            med / run.units as f64,
            r * 100_000.0,
            r * 100_000.0 / run.units as f64
        );
    }
    // Profile: aggregate segments by label; per query = (sum over queries) / k.
    let idx = b.onetx.iter().position(|(k, _)| *k == pk).unwrap();
    let built = &b.onetx[idx].1;
    let marks = &b.onetx_marks[idx];
    let (tx, entry) = standalone(&built.redeem, &built.payload);
    let mut agg: Vec<(String, usize, u64, f64, usize)> = vec![];
    let mut op_rows = vec![];
    for rep in 0..5 {
        let (segs, by_op, overhead) = profile(&tx, &entry, &built.redeem, marks);
        if rep == 0 {
            println!("PROFILE timer overhead {overhead:.0} ns (subtracted per opcode)");
            for (label, s) in &segs {
                match agg.iter_mut().find(|a| a.0 == *label) {
                    Some(a) => {
                        a.1 += s.bytes;
                        a.2 += s.units;
                        a.3 += s.ns;
                        a.4 += s.ops;
                    }
                    None => agg.push((label.clone(), s.bytes, s.units, s.ns, s.ops)),
                }
            }
        }
        op_rows = by_op;
    }
    println!("PROFILE k={pk} (setup and prologue once; query rows are per query = total / k)");
    let fixed = ["setup", "query prologue", "end"];
    for (label, bytes, units, ns, ops) in &agg {
        let d = if fixed.contains(&label.as_str()) || label.starts_with("setup") { 1.0 } else { pk as f64 };
        println!(
            "PROFILE {label:34} bytes={:>8.0} units={:>9.0} ns={:>10.0} ops={:>7.0} ns/unit={:.3}",
            *bytes as f64 / d,
            *units as f64 / d,
            ns / d,
            *ops as f64 / d,
            ns / (*units).max(1) as f64
        );
    }
    println!("PROFILE by opcode (whole script, last of 5 runs): name count units ns ns/unit");
    for (name, c, u, t) in op_rows.iter().take(30) {
        println!("OPROW {name:22} count={c:>7} units={u:>10} ns={t:>12.0} ns/op={:>8.1} ns/unit={:.3}", t / *c as f64, t / (*u).max(1) as f64);
    }
}
