//! Extends, rewinds and switches chains with `QueueView`, `QueueDiff` and the stores, and prints what a candidate sees.
//! `Vectors/Store.lean` does the same with the Lean definitions. Uses RocksDB, or the memory stores with the argument `mem`.

use kaspa_database::{
    create_temp_db,
    prelude::{CachePolicy, ConnBuilder, DB},
};
use kaspa_hashes::Hash;
use kaspa_quhash::{Cursor, Event, Hash384, Queue, QueueReader, QueueUpdate, link_frame};
use kaspa_quhash_store::{memory::*, *};
use rocksdb::WriteBatch;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn digest(&mut self) -> Hash384 {
        let mut b = [0u8; 48];
        for i in 0..6 {
            b[i * 8..i * 8 + 8].copy_from_slice(&self.next().to_le_bytes());
        }
        Hash384::from_bytes(b)
    }
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn d(h: &Hash384) -> String {
    hex(&h.as_bytes()[..12])
}
fn s4(h: &Hash384) -> String {
    hex(&h.as_bytes()[..4])
}
fn ev(b: u8, create: bool, x: Hash384) -> Event {
    let id = Hash::from_bytes([b; 32]);
    if create { Event::create(id, x) } else { Event::spend(id, x) }
}
fn cur(c: &Cursor) -> String {
    format!("{} {} {} {} {} {}", d(&c.head_hash), d(&c.tail_hash), c.length, c.frame_count, c.skip, c.next_seq)
}

struct Block {
    parent: usize,
    cursor: Cursor,
    live: Vec<(u8, Hash384)>,
    kids: Vec<usize>,
}

/// What the candidate sees: every frame ordinal and every digest, then the sink's own stores.
fn observe<F, A, S>(f: &F, a: &A, s: &S, diff: &QueueDiff, top: u64, all: &[Hash384]) -> String
where
    F: FrameDataStore,
    A: ActiveFrameStoreReader<Error = F::Error>,
    S: SpendSetStore<Error = F::Error>,
{
    let v = QueueView::new(f, a, s, diff);
    let fr: Vec<String> = (0..top + 2)
        .map(|q| match v.frame(q) {
            Ok(x) => s4(&link_frame(&x.prev_tail(), x.events().len(), &x.frame_root())),
            Err(_) => "-".into(),
        })
        .collect();
    let sp: Vec<String> = all.iter().filter(|x| v.is_spent(x).ok().unwrap()).map(s4).collect();
    let af: Vec<String> = (0..top + 2).map(|q| a.active_tail(q).map_or("-".into(), |t| s4(&t))).collect();
    let ss: Vec<String> = all.iter().filter(|x| s.is_spent(x).ok().unwrap()).map(s4).collect();
    format!("{} | {} | {} | {}", fr.join(","), sp.join(","), af.join(","), ss.join(","))
}

fn walk<F, A, S>(id: u64, steps: u64, mc: u64, ms: u64, f: &F, a: &mut A, s: &mut S, commit: &dyn Fn(WriteBatch))
where
    F: FrameDataStore,
    A: ActiveFrameStore<Error = F::Error>,
    S: SpendSetStore<Error = F::Error>,
{
    let mut r = Rng(77 + id);
    let genesis = QueueUpdate::seeded(std::iter::empty()).cursor;
    let mut t = vec![Block { parent: 0, cursor: genesis, live: vec![], kids: vec![] }];
    let mut all: Vec<Hash384> = vec![];
    let mut diff = QueueDiff::new(0);
    let (mut cand, mut top) = (0usize, 0u64);
    for n in 0..steps {
        let op = r.below(12);
        if op < 6 {
            let mut live = t[cand].live.clone();
            let k = r.below(mc + 1);
            let mut m = r.below(ms + 1).min(live.len() as u64);
            if r.below(8) == 0 {
                m = live.len() as u64;
            }
            let mut es = vec![];
            for _ in 0..m {
                let i = r.below(live.len() as u64) as usize;
                let (b, x) = live.swap_remove(i);
                es.push(ev(b, false, x));
            }
            for _ in 0..k {
                let b = r.next() as u8;
                let x = r.digest();
                live.push((b, x));
                all.push(x);
                es.push(ev(b, true, x));
            }
            let p = t[cand].cursor;
            let u = {
                let v = QueueView::new(f, &*a, &*s, &diff).prefetch(&p, &es).ok().expect("prefetch");
                Queue::new(p, &v).apply(&es).ok().expect("apply")
            };
            diff.attach(&u.cursor, &u.spends);
            if let Some(x) = u.frame {
                let mut b = WriteBatch::default();
                f.insert_batch(&mut b, u.cursor.next_seq - 1, u.cursor.tail_hash, x).ok().expect("insert");
                commit(b);
            }
            top = top.max(u.cursor.next_seq);
            let i = t.len();
            t.push(Block { parent: cand, cursor: u.cursor, live, kids: vec![] });
            t[cand].kids.push(i);
            cand = i;
            println!("store {id} {n} extend {cand} {}", cur(&t[cand].cursor));
        } else if op < 9 {
            if cand == 0 {
                continue;
            }
            let p = t[cand].parent;
            diff.detach(f, &*a, &t[p].cursor, &t[cand].cursor).ok().expect("detach");
            cand = p;
            println!("store {id} {n} detach {cand}");
        } else if op < 11 {
            if t[cand].kids.is_empty() {
                continue;
            }
            let j = r.below(t[cand].kids.len() as u64) as usize;
            let c = t[cand].kids[j];
            diff.attach_cached(f, &*a, &t[cand].cursor, &t[c].cursor).ok().expect("attach_cached");
            cand = c;
            println!("store {id} {n} attach {cand}");
        } else {
            let mut b = WriteBatch::default();
            std::mem::replace(&mut diff, QueueDiff::new(t[cand].cursor.next_seq)).write_batch(a, s, &mut b).ok().expect("write");
            commit(b);
            println!("store {id} {n} commit {cand}");
        }
        println!("store {id} {n} {}", observe(f, &*a, &*s, &diff, top, &all));
    }
    // misuse: rewind to a cursor that is not the parent
    for i in 0..t.len().min(40) {
        let j = r.below(t.len() as u64) as usize;
        let mut q = QueueDiff::new(t[i].cursor.next_seq);
        let o = match catch_unwind(AssertUnwindSafe(|| q.detach(f, &*a, &t[j].cursor, &t[i].cursor).is_ok())) {
            Ok(true) => "ok",
            Ok(false) => "error",
            Err(_) => "panic",
        };
        println!("store {id} misuse {i} {j} {o}");
    }
}

fn db() -> (impl Sized, Arc<DB>) {
    create_temp_db!(
        ConnBuilder::default()
            .with_files_limit(64)
            .with_column_family(DbSpendSetStore::CF_NAME, DbSpendSetStore::configure_cf)
            .with_create_missing_column_families(true)
    )
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mem = std::env::args().nth(1).as_deref() == Some("mem");
    for (id, steps, mc, ms) in [(1, 300, 4, 4), (2, 300, 1, 2), (3, 250, 12, 8), (4, 200, 40, 30), (5, 400, 2, 3)] {
        if mem {
            let (f, mut a, mut s) =
                (MemoryFrameDataStore::default(), MemoryActiveFrameStore::default(), MemorySpendSetStore::default());
            walk(id, steps, mc, ms, &f, &mut a, &mut s, &|_| {});
        } else {
            let (_life, db) = db();
            let (f, mut a, mut s) = (
                DbFrameDataStore::new(db.clone(), CachePolicy::Count(8)),
                DbActiveFrameStore::new(db.clone(), CachePolicy::Count(8)),
                DbSpendSetStore::new(db.clone()),
            );
            walk(id, steps, mc, ms, &f, &mut a, &mut s, &|b| db.write(b).unwrap());
        }
    }
}
