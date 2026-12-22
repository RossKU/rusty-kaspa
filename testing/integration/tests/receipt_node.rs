//! Drives two already running private simnet nodes over gRPC: verify a Stwo proof and issue the receipt in one
//! transaction, spend the receipt, and check refusals. Run by receipt/nodes.sh.
#![allow(clippy::arithmetic_side_effects, dead_code)]

#[path = "../../../crypto/txscript/tests/stwo_cairo_verifier.rs"]
mod stwo;

use kaspa_addresses::{Address, Prefix, Version};
use kaspa_consensus_core::{
    Hash,
    block::Block,
    mass::ComputeBudget,
    merkle::calc_hash_merkle_root,
    tx::{ComputeCommit, Transaction, TransactionOutpoint, UtxoEntry},
};
use kaspa_grpc_client::GrpcClient;
use kaspa_rpc_core::{RpcRawBlock, RpcTransaction, SubmitBlockReport, api::rpc::RpcApi, notify::mode::NotificationMode};
use std::time::{Duration, Instant};
use stwo::node_kit::*;

struct Net {
    a: GrpcClient,
    b: GrpcClient,
    pay: Address,
    start: Hash,
}

async fn connect(var: &str) -> GrpcClient {
    let port: u16 = std::env::var(var).expect(var).parse().unwrap();
    let url = format!("grpc://127.0.0.1:{port}");
    GrpcClient::connect_with_args(NotificationMode::Direct, url, None, false, None, false, Some(500_000), Default::default())
        .await
        .unwrap()
}

async fn nap(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await
}

fn at(tx: &Transaction, index: u32) -> TransactionOutpoint {
    TransactionOutpoint::new(tx.id(), index)
}

fn show(name: &str, b: &Built, fee: u64) {
    let budgets: Vec<u16> = b.tx.inputs.iter().map(|i| i.compute_commit.compute_budget().unwrap()).collect();
    println!(
        "RN TX {name}: id={} bytes={} calc_compute={} calc_transient={} calc_storage={} fee={fee} budgets={budgets:?} engine={:?}",
        b.tx.id(),
        b.bytes,
        b.compute,
        b.transient,
        b.storage,
        b.engine
    );
}

impl Net {
    async fn template(&self, c: &GrpcClient) -> Block {
        c.get_block_template(self.pay.clone(), vec![]).await.expect("template").block.try_into().unwrap()
    }

    async fn submit(&self, c: &GrpcClient, block: &Block) -> SubmitBlockReport {
        c.submit_block(RpcRawBlock::from(block), false).await.expect("submit_block rpc").report
    }

    /// Mines the node's own template unchanged; returns it.
    async fn mine(&self, c: &GrpcClient) -> Block {
        let block = self.template(c).await;
        assert_eq!(self.submit(c, &block).await, SubmitBlockReport::Success);
        block
    }

    async fn synced(&self) {
        for _ in 0..1200 {
            if self.a.get_sink().await.unwrap().sink == self.b.get_sink().await.unwrap().sink {
                return;
            }
            nap(50).await;
        }
        panic!("nodes did not converge on one sink");
    }

    /// The chain block whose acceptance data lists the transaction.
    async fn accepted_by(&self, c: &GrpcClient, id: Hash) -> Option<Hash> {
        let r = c.get_virtual_chain_from_block(self.start, true, None).await.unwrap();
        r.accepted_transaction_ids.iter().find(|x| x.accepted_transaction_ids.contains(&id)).map(|x| x.accepting_block_hash)
    }

    async fn in_mempool(&self, c: &GrpcClient, id: Hash) -> bool {
        c.get_mempool_entry(id, false, false).await.is_ok()
    }

    async fn wait_mempool(&self, c: &GrpcClient, id: Hash) -> bool {
        for _ in 0..600 {
            if self.in_mempool(c, id).await {
                return true;
            }
            nap(50).await;
        }
        false
    }

    async fn unspent(&self, c: &GrpcClient, redeem: &[u8]) -> Vec<(TransactionOutpoint, u64, Option<Hash>)> {
        let address = Address::new(Prefix::Simnet, Version::ScriptHash, &p2sh_hash(redeem));
        let r = c.get_utxos_by_addresses(vec![address]).await.unwrap();
        r.into_iter().map(|e| (e.outpoint.into(), e.utxo_entry.amount, e.utxo_entry.covenant_id)).collect()
    }

    async fn report_entry(&self, node: &str, c: &GrpcClient, name: &str, id: Hash) {
        let e = c.get_mempool_entry(id, false, false).await.unwrap();
        println!(
            "RN {name}: mempool {node}: fee={} is_orphan={} node_storage_mass={} node_compute_mass={:?}",
            e.fee,
            e.is_orphan,
            e.transaction.storage_mass,
            e.transaction.verbose_data.map(|v| v.compute_mass)
        );
    }

    /// Mines on `c` until the template holds the transaction, then checks acceptance on both nodes.
    async fn include(&self, c: &GrpcClient, name: &str, id: Hash) {
        let mut polls = 0;
        let block = loop {
            let t = self.template(c).await;
            polls += 1;
            if t.transactions.iter().any(|x| x.id() == id) {
                break t;
            }
            assert!(polls < 200, "{name}: never selected into a template");
            nap(50).await;
        };
        let report = self.submit(c, &block).await;
        println!(
            "RN {name}: template: selected at poll {polls}, {} txs including the coinbase; submitBlock {:?} block={}",
            block.transactions.len(),
            report,
            block.hash()
        );
        assert_eq!(report, SubmitBlockReport::Success);
        self.settle().await;
        self.check_accepted(name, id, block.hash()).await;
    }

    /// Two blocks on top, both nodes on one sink.
    async fn settle(&self) {
        for _ in 0..2 {
            self.mine(&self.a).await;
            nap(60).await;
        }
        self.synced().await;
    }

    async fn check_accepted(&self, name: &str, id: Hash, block: Hash) {
        for (node, c) in [("A", &self.a), ("B", &self.b)] {
            let chain = c.get_block(block, false).await.unwrap().verbose_data.unwrap().is_chain_block;
            let by = self.accepted_by(c, id).await;
            println!("RN {name}: node {node}: block on selected chain={chain} accepted_by={by:?} still in mempool={}", self.in_mempool(c, id).await);
            assert!(by.is_some(), "{name}: not accepted on {node}");
        }
        let b = self.b.get_block(block, true).await.unwrap();
        let t = b.transactions.iter().find(|t| t.verbose_data.as_ref().is_some_and(|v| v.transaction_id == id)).unwrap();
        println!(
            "RN {name}: in B's copy of the block: node_storage_mass={} node_compute_mass={}",
            t.storage_mass,
            t.verbose_data.as_ref().unwrap().compute_mass
        );
    }

    async fn submit_tx(&self, c: &GrpcClient, tx: &Transaction, orphan: bool) -> Result<Hash, String> {
        c.submit_transaction(RpcTransaction::from(tx), orphan).await.map_err(|e| e.to_string())
    }

    /// Normal path: RPC on A, relay to B, template of `miner`, block, acceptance on both.
    async fn full_path(&self, name: &str, b: &Built, fee: u64, miner: &GrpcClient) {
        show(name, b, fee);
        assert!(b.engine.iter().all(|e| e == "ok"), "{name}: {:?}", b.engine);
        // Announcements within 500 ms of the previous one wait in A's queue for the next block; nobody mines here.
        nap(700).await;
        let t = Instant::now();
        let r = self.submit_tx(&self.a, &b.tx, false).await;
        println!("RN {name}: submitTransaction on A -> {r:?} (round trip {} ms, indicative)", t.elapsed().as_millis());
        r.expect("mempool");
        let t = Instant::now();
        let relayed = self.wait_mempool(&self.b, b.tx.id()).await;
        println!("RN {name}: relayed to B's mempool={relayed} ({} ms, indicative)", t.elapsed().as_millis());
        assert!(relayed);
        self.report_entry("A", &self.a, name, b.tx.id()).await;
        self.report_entry("B", &self.b, name, b.tx.id()).await;
        self.include(miner, name, b.tx.id()).await;
    }

    /// Adds the transaction to A's template by hand and submits the block; the mempool is not involved.
    async fn force(&self, name: &str, tx: &Transaction) -> Hash {
        let t = self.template(&self.a).await;
        assert_eq!(t.transactions.len(), 1, "mempool should be empty");
        let mut txs = (*t.transactions).clone();
        txs.push(tx.clone());
        let mut header = (*t.header).clone();
        header.hash_merkle_root = calc_hash_merkle_root(txs.iter());
        header.finalize();
        let block = Block::new(header, txs);
        let report = self.submit(&self.a, &block).await;
        println!("RN {name}: forced into block {}: submitBlock {report:?}", block.hash());
        block.hash()
    }

    async fn reject(&self, name: &str, b: &Built, must_fail_locally: bool) {
        show(name, b, 0);
        if must_fail_locally {
            assert!(b.engine.iter().any(|e| e != "ok"), "{name}: the local engine accepts it");
        }
        for (node, c) in [("A", &self.a), ("B", &self.b)] {
            let r = self.submit_tx(c, &b.tx, false).await;
            println!("RN NEG {name}: mempool {node} -> {r:?}");
            assert!(r.is_err(), "{name}: mempool accepted");
        }
        let block = self.force(&format!("NEG {name}"), &b.tx).await;
        self.settle().await;
        for (node, c) in [("A", &self.a), ("B", &self.b)] {
            let known = c.get_block(block, false).await.map(|b| b.verbose_data.unwrap().is_chain_block);
            let by = self.accepted_by(c, b.tx.id()).await;
            println!("RN NEG {name}: node {node}: block on selected chain={known:?} transaction accepted_by={by:?}");
            assert!(by.is_none() && !matches!(known, Ok(true)), "{name}: consensus accepted on {node}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs two running private nodes, see receipt/nodes.sh"]
async fn receipt_on_nodes() {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    set_wallet(rand::random());
    let mut kit = NodeKit::new(env("RN_K").parse().unwrap(), env("RN_TRIM") == "1");
    let fee = stwo::FEE;
    println!("RN case {}: slot script {} B, payload {} B", env("RN_CASE"), kit.slot().len(), kit.payload_len());

    let (a, b) = (connect("RN_A").await, connect("RN_B").await);
    let start = a.get_sink().await.unwrap().sink;
    let net = Net { a, b, pay: Address::new(Prefix::Simnet, Version::PubKey, &wallet_xonly()), start };
    for (node, c) in [("A", &net.a), ("B", &net.b)] {
        let i = c.get_server_info().await.unwrap();
        let peers = c.get_connected_peer_info().await.unwrap().peer_info;
        println!("RN node {node}: network {} version {} peers {:?}", i.network_id, i.server_version, peers.iter().map(|p| p.address.to_string()).collect::<Vec<_>>());
        assert!(peers.iter().all(|p| p.address.to_string().starts_with("127.0.0.1")), "unexpected peer");
        assert_eq!(peers.len(), 1);
    }

    // Coins: mine past coinbase maturity.
    let t = Instant::now();
    let want: u64 = 40 * stwo::VALUE;
    let mature = loop {
        for _ in 0..100 {
            net.mine(&net.a).await;
        }
        let now = net.a.get_block_dag_info().await.unwrap().virtual_daa_score;
        let all = net.a.get_utxos_by_addresses(vec![net.pay.clone()]).await.unwrap();
        let ok: Vec<_> = all.into_iter().filter(|e| e.utxo_entry.block_daa_score + 1100 < now).take(12).collect();
        if ok.iter().map(|e| e.utxo_entry.amount).sum::<u64>() >= want {
            break ok;
        }
        assert!(t.elapsed().as_secs() < 1500, "no mature coins at DAA {now}");
    };
    net.synced().await;
    println!("RN mined and matured {} coinbase outputs in {} s", mature.len(), t.elapsed().as_secs());
    let from: Vec<TransactionOutpoint> = mature.iter().map(|e| e.outpoint.into()).collect();
    for e in mature {
        kit.add_utxo(e.outpoint.into(), UtxoEntry::from(e.utxo_entry));
    }

    // Slot (covenant id by genesis) and wallet coins, then the applications bound to that slot.
    const COINS: usize = 7;
    let slot = kit.slot().to_vec();
    let g1 = kit.genesis(&from, &[(&slot, stwo::VALUE)], &[&[COIN; COINS][..], &[10 * APP]].concat(), fee);
    net.full_path("slot genesis", &g1, fee, &net.a).await;
    kit.accept(&g1.tx);
    let sid = g1.tx.outputs[0].covenant.unwrap().covenant_id;
    kit.sid = Some(sid);
    let coins: Vec<_> = (0..COINS as u32).map(|i| at(&g1.tx, 1 + i)).collect();
    let (good, other) = (kit.digest.clone(), kit.other_digest.clone());
    let redeems: Vec<Vec<u8>> = (0..5u8).map(|i| kit.app(if i == 4 { &other } else { &good }, i)).collect();
    let outs: Vec<_> = redeems.iter().map(|r| (r.as_slice(), APP)).collect();
    let g2 = kit.genesis(&[at(&g1.tx, 1 + COINS as u32)], &outs, &[], fee);
    net.full_path("application genesis", &g2, fee, &net.a).await;
    kit.accept(&g2.tx);
    let app = |i: usize| (redeems[i].as_slice(), at(&g2.tx, i as u32), g2.tx.outputs[i].covenant.unwrap().covenant_id);
    println!("RN slot covenant id {sid}, target {}", app(0).2);

    // Fee floor: read it from the node's refusal, then try one sompi less.
    let mut slot_at = at(&g1.tx, 0);
    let low = kit.serve(slot_at, coins[0], app(0).2, 1000, Serve::Good, None);
    let e = net.submit_tx(&net.a, &low.tx, false).await.expect_err("fee of 1000 sompi accepted");
    println!("RN fee probe 1000 sompi -> {e}");
    let floor: u64 = e.split("required amount of ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    let low = kit.serve(slot_at, coins[0], app(0).2, floor - 1, Serve::Good, None);
    println!("RN fee probe {} sompi -> {:?}", floor - 1, net.submit_tx(&net.a, &low.tx, false).await);

    // Request 1, published layout and fee; its receipt.
    let s1 = kit.serve(slot_at, coins[0], app(0).2, fee, Serve::Good, None);
    net.full_path("serve 1", &s1, fee, &net.a).await;
    kit.accept(&s1.tx);
    println!("RN serve 1: slot on B {:?}", net.unspent(&net.b, &slot).await);
    println!("RN serve 1: receipt on B {:?}", net.unspent(&net.b, &kit.receipt(&good, app(0).2)).await);
    let c1 = kit.consume(at(&s1.tx, 1), app(0).2, &[app(0)], fee, None);
    net.full_path("consume 1", &c1, fee, &net.a).await;
    kit.accept(&c1.tx);
    println!("RN consume 1: receipt left on B {:?}", net.unspent(&net.b, &kit.receipt(&good, app(0).2)).await);

    // Request 2 from the recreated slot: other target, exactly the minimum fee, block mined by B.
    slot_at = at(&s1.tx, 0);
    let s2 = kit.serve(slot_at, coins[1], app(1).2, floor, Serve::Good, None);
    net.full_path("serve 2 (minimum fee)", &s2, floor, &net.b).await;
    kit.accept(&s2.tx);
    let c2 = kit.consume(at(&s2.tx, 1), app(1).2, &[app(1)], fee, None);
    net.full_path("consume 2", &c2, fee, &net.b).await;
    kit.accept(&c2.tx);
    slot_at = at(&s2.tx, 0);

    // Request 4 reaches B before its parent, request 3.
    let s3 = kit.serve(slot_at, coins[2], app(2).2, fee, Serve::Good, None);
    kit.accept(&s3.tx);
    let s4 = kit.serve(at(&s3.tx, 0), coins[3], app(3).2, fee, Serve::Good, None);
    println!("RN orphan: child to B, orphans forbidden -> {:?}", net.submit_tx(&net.b, &s4.tx, false).await);
    println!("RN orphan: child to B, orphans allowed -> {:?}", net.submit_tx(&net.b, &s4.tx, true).await);
    let e = net.b.get_mempool_entry(s4.tx.id(), true, false).await.map(|e| e.is_orphan);
    println!("RN orphan: child in B's pool, is_orphan={e:?}");
    nap(700).await;
    println!("RN orphan: parent to A -> {:?}", net.submit_tx(&net.a, &s3.tx, false).await);
    let p = net.wait_mempool(&net.b, s3.tx.id()).await;
    let c = net.wait_mempool(&net.b, s4.tx.id()).await;
    let back = net.wait_mempool(&net.a, s4.tx.id()).await;
    println!("RN orphan: parent relayed to B={p}, child promoted on B={c}, child relayed to A={back}");
    if !back {
        println!("RN orphan: child to A by RPC -> {:?}", net.submit_tx(&net.a, &s4.tx, false).await);
    }
    let t = net.template(&net.a).await;
    println!("RN orphan: template with both pending: parent={} child={}", t.transactions.iter().any(|x| x.id() == s3.tx.id()), t.transactions.iter().any(|x| x.id() == s4.tx.id()));
    net.include(&net.a, "serve 3 (parent)", s3.tx.id()).await;
    if net.accepted_by(&net.a, s4.tx.id()).await.is_none() {
        net.include(&net.a, "serve 4 (child)", s4.tx.id()).await;
    } else {
        println!("RN serve 4 (child): already accepted while settling");
    }
    kit.accept(&s4.tx);
    slot_at = at(&s4.tx, 0);
    println!("RN positive part done");

    // Refusals, on the slot recreated four times. Each one goes to both mempools, then into a block.
    let target = app(2).2;
    let ok = kit.serve(slot_at, coins[4], target, fee, Serve::Good, None);
    let query = kit.first_query_at + (kit.payload_len() - kit.first_query_at) / 2;
    for (name, kind) in [
        ("tampered proof (query data)", Serve::TamperedProof(query)),
        ("tampered proof (setup data)", Serve::TamperedProof(64 + 40)),
        ("receipt with a wrong digest", Serve::WrongDigestReceipt),
        ("slot not recreated", Serve::SlotNotRecreated),
    ] {
        let x = kit.serve(slot_at, coins[4], target, fee, kind, Some(&ok.tx));
        net.reject(name, &x, true).await;
    }
    let mut short = ok.clone();
    let budget = short.tx.inputs[0].compute_commit.compute_budget().unwrap();
    short.tx.inputs[0].compute_commit = ComputeCommit::ComputeBudget(ComputeBudget(budget - 1));
    short.tx.finalize();
    net.reject("compute budget one unit short", &short, false).await;

    // The receipt of request 3 names the right digest; application 4 expects another one.
    let receipt = at(&s3.tx, 1);
    let good_consume = kit.consume(receipt, target, &[app(2), app(3)], fee, None);
    let wrong = kit.consume(receipt, target, &[app(2), app(4)], fee, Some(&good_consume.tx));
    net.reject("consumer with a wrong digest", &wrong, true).await;

    // Control for the forced blocks: the same route with the valid transaction is accepted.
    show("control", &ok, fee);
    let block = net.force("control: valid serve", &ok.tx).await;
    net.settle().await;
    net.check_accepted("control: valid serve", ok.tx.id(), block).await;
    println!("RN slot at the end, A {:?}", net.unspent(&net.a, &slot).await);
    println!("RN slot at the end, B {:?}", net.unspent(&net.b, &slot).await);
    println!("RN CASE {} ALL PASSED", env("RN_CASE"));
}
