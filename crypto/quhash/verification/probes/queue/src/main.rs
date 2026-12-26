//! Runs `Queue::apply`, the hashes, `open_cursor` and the frame decoder on generated data and prints the results.
//! `Vectors/Queue.lean` generates the same data and prints what the Lean definitions return.

use kaspa_hashes::Hash;
use kaspa_quhash::wire::{FrameDecoder, LINK_SIZE, METADATA_SIZE, Position, encode_link, encode_metadata, open_cursor, open_link};
use kaspa_quhash::{
    Bucket, BucketHistogram, Cursor, Event, EventKind, Frame, Hash384, Queue, QueueReader, QueueUpdate, frame_root, link_frame,
};
use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use zerocopy::FromBytes;

// The two sizes that the extraction assumes. The offsets are checked by `layouts`.
const _: () = assert!(LINK_SIZE == 104 && size_of::<Event>() == 49);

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
fn ev(b: u8, create: bool, x: Hash384) -> Event {
    let id = Hash::from_bytes([b; 32]);
    if create { Event::create(id, x) } else { Event::spend(id, x) }
}
fn cur(c: &Cursor) -> String {
    format!(
        "{} {} {} {} {} {} {}",
        d(&c.head_hash),
        d(&c.tail_hash),
        c.length,
        c.frame_count,
        c.skip,
        c.next_seq,
        hex(&c.commitment().as_bytes())
    )
}

#[derive(Default)]
struct Store {
    frames: HashMap<u64, Arc<Frame>>,
    spent: HashSet<Hash384>,
}
impl QueueReader for Store {
    type Error = String;
    fn frame(&self, seq: u64) -> Result<Arc<Frame>, String> {
        self.frames.get(&seq).cloned().ok_or(format!("missing {seq}"))
    }
    fn is_spent(&self, x: &Hash384) -> Result<bool, String> {
        Ok(self.spent.contains(x))
    }
}
fn show(u: &QueueUpdate) -> String {
    let mut a: Vec<String> = u.spends.added.iter().map(d).collect();
    a.sort();
    let r: Vec<String> = u.spends.removed.iter().map(d).collect();
    let f = u.frame.as_ref().map_or("-".into(), |f| format!("{} {} {}", d(&f.prev_tail()), d(&f.frame_root()), f.events().len()));
    format!("{} | {} | +{} | -{}", cur(&u.cursor), f, a.join(","), r.join(","))
}
fn shuffle(r: &mut Rng, v: &mut Vec<Event>) {
    for i in (1..v.len()).rev() {
        let j = r.below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
}
fn run(st: &Store, c: Cursor, es: &[Event]) -> Result<QueueUpdate, String> {
    match catch_unwind(AssertUnwindSafe(|| Queue::new(c, st).apply(es))) {
        Ok(Ok(u)) => Ok(u),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("panic".into()),
    }
}

fn stream(st: &Store, c: &Cursor) -> Vec<u8> {
    let mut out = vec![];
    for seq in (c.next_seq - c.frame_count..c.next_seq).rev() {
        let f = &st.frames[&seq];
        out.extend_from_slice(&encode_link(f));
        out.extend_from_slice(f.event_bytes());
    }
    out
}
fn feed(name: &str, r: &mut Rng, c: Cursor, bytes: &[u8], max: u64, step: u64) {
    let mut pos = Position::new(c);
    let mut dec = FrameDecoder::default();
    let mut at = 0;
    println!("{name} start {:?}", pos.remaining_bytes());
    while at < bytes.len() {
        let n = (1 + r.below(step) as usize).min(bytes.len() - at);
        let mut chunk = &bytes[at..at + n];
        at += n;
        while !chunk.is_empty() {
            match dec.read(&mut chunk, &mut pos, max) {
                Err(e) => {
                    println!("{name} error {e}");
                    return;
                }
                Ok(None) => {}
                Ok(Some(f)) => {
                    let root = frame_root(f.frame.events()).unwrap();
                    println!(
                        "{name} frame {} {} {} {} {} | {:?} {}",
                        f.seq,
                        d(&f.tail),
                        f.skip,
                        f.frame.events().len(),
                        d(&root),
                        pos.remaining_bytes(),
                        pos.complete()
                    );
                }
            }
        }
    }
    println!("{name} end {:?} {}", pos.remaining_bytes(), pos.complete());
}

fn walk(id: u64, seeded: u64, blocks: u64, mc: u64, ms: u64) {
    let mut r = Rng(1000 + id);
    let mut live: Vec<(u8, Hash384)> = vec![];
    let mut st = Store::default();
    let mut c = Cursor::initial_or_seed();
    if seeded > 0 {
        let recs: Vec<(u8, Hash384)> = (0..seeded)
            .map(|_| {
                let b = r.next() as u8;
                (b, r.digest())
            })
            .collect();
        let u = QueueUpdate::seeded(recs.iter().map(|(b, x)| (Hash::from_bytes([*b; 32]), *x)));
        println!("walk {id} seed {}", show(&u));
        c = u.cursor;
        st.frames.insert(c.next_seq - 1, Arc::new(u.frame.unwrap()));
        live = recs;
    }
    for n in 0..blocks {
        let style = r.below(10);
        let mut k = r.below(mc + 1);
        let mut s = r.below(ms + 1).min(live.len() as u64);
        if style == 0 {
            k = 0;
        }
        if style == 1 {
            s = 0;
        }
        if style == 2 {
            k = 0;
            s = live.len() as u64;
        }
        let mut es = vec![];
        for _ in 0..s {
            let i = r.below(live.len() as u64) as usize;
            let (b, x) = live.swap_remove(i);
            es.push(ev(b, false, x));
        }
        for _ in 0..k {
            let b = r.next() as u8;
            let x = r.digest();
            live.push((b, x));
            es.push(ev(b, true, x));
        }
        shuffle(&mut r, &mut es);
        // an invalid batch on the same parent
        if n % 4 == 3 {
            let mut bad = es.clone();
            for _ in 0..1 + r.below(4) {
                let what = r.below(4);
                let b = r.next() as u8;
                if what == 0 || bad.is_empty() {
                    let x = r.digest();
                    bad.push(ev(b, false, x));
                } else if what == 1 {
                    let i = r.below(bad.len() as u64) as usize;
                    let e = bad[i];
                    bad.push(e);
                } else if what == 2 {
                    let i = r.below(bad.len() as u64) as usize;
                    let e = bad[i];
                    bad.push(ev(b, true, e.digest()));
                } else {
                    let i = r.below(bad.len() as u64) as usize;
                    let e = bad[i];
                    bad.push(ev(b, false, e.digest()));
                }
            }
            match run(&st, c, &bad) {
                Ok(u) => println!("walk {id} {n} bad {}", show(&u)),
                Err(e) => println!("walk {id} {n} bad error {e}"),
            }
        }
        let u = run(&st, c, &es).expect("valid batch");
        println!("walk {id} {n} {}", show(&u));
        c = u.cursor;
        for x in &u.spends.removed {
            assert!(st.spent.remove(x));
        }
        for x in &u.spends.added {
            assert!(st.spent.insert(*x));
        }
        if let Some(f) = u.frame {
            st.frames.insert(c.next_seq - 1, Arc::new(f));
        }
        // a cursor with wrong fields
        if n % 16 == 5 {
            let mut w = c;
            match r.below(5) {
                0 => w.skip = 1000000,
                1 => w.length = u64::MAX,
                2 => w.frame_count = c.next_seq + 1,
                3 => w.head_hash = r.digest(),
                _ => w.next_seq = u64::MAX,
            }
            match run(&st, w, &es) {
                Ok(u) => println!("walk {id} {n} cursor {}", show(&u)),
                Err(e) => println!("walk {id} {n} cursor error {e}"),
            }
        }
        // the wire format
        if n % 8 == 7 {
            let meta = encode_metadata(&c);
            let o = open_cursor(&meta, c.commitment()).unwrap();
            println!("walk {id} {n} meta {} {}", hex(&meta[96..]), cur(&o));
            let bytes = stream(&st, &c);
            feed(&format!("wire {id} {n}"), &mut r, o, &bytes, 1 << 20, 200);
            for v in 0..9u64 {
                let mut b = bytes.clone();
                let mut max = 1 << 20;
                let mut oc = o;
                if v < 3 && !b.is_empty() {
                    let i = r.below(b.len() as u64) as usize;
                    b[i] ^= 1 << r.below(8);
                }
                if v == 3 {
                    b.push(7);
                }
                if v == 4 {
                    max = r.below(8);
                }
                if v == 5 {
                    match r.below(4) {
                        0 => oc.skip += 1,
                        1 => oc.length += 1,
                        2 => oc.frame_count += 1,
                        _ => oc.length = oc.length.saturating_sub(1),
                    };
                    oc.next_seq = oc.frame_count;
                }
                // same total, larger skip: only the lower bound on the older frames can reject early
                if v == 6 {
                    let k = r.below(oc.length + 1);
                    oc.length -= k;
                    oc.skip += k;
                }
                if v == 7 {
                    oc.head_hash = r.digest();
                }
                if v == 8 {
                    let k = oc.length - r.below(oc.length.min(2) + 1);
                    oc.length -= k;
                    oc.skip += k;
                }
                feed(&format!("wire {id} {n} v{v}"), &mut r, oc, &b, max, 4000);
            }
        }
    }
}
/// Field order, widths, little-endian integers and exact lengths of the zerocopy layouts, with integers of all sizes.
fn layouts() {
    let mut r = Rng(2);
    println!("size {METADATA_SIZE} {LINK_SIZE} {}", size_of::<Event>());
    for i in 0..60 {
        let length = r.next() >> (1 + r.below(63));
        let frame_count = 1 + r.below(length.max(1));
        let skip = r.next() >> (1 + r.below(63));
        let c = Cursor { head_hash: r.digest(), tail_hash: r.digest(), length, frame_count, skip, next_seq: r.next() };
        let mut m = encode_metadata(&c).to_vec();
        println!("metadata {i} {}", hex(&m));
        m.extend([0; 120]);
        for n in [0, 48, 119, 120, 121, 128, 240] {
            println!("metadata {i} {n} {}", open_cursor(&m[..n], c.commitment()).map_or("-".into(), |c| cur(&c)));
        }
        let (prev, root) = (r.digest(), r.digest());
        let count = [0, 1, 255, 256, 70000][r.below(5) as usize];
        let event = Event::create(Hash::from_bytes([0; 32]), root);
        println!("link {i} {}", hex(&encode_link(&Frame::from_storage(prev, root, &vec![event; count]))));
        let count = if r.below(8) == 0 { 0 } else { r.next() >> r.below(64) };
        let mut l = [prev.as_bytes().as_slice(), &count.to_le_bytes(), root.as_bytes()].concat();
        l.extend([0; 104]);
        let tail = link_frame(&prev, count as usize, &root);
        for n in [0, 48, 103, 104, 105, 112, 208] {
            let o = open_link(&l[..n], tail);
            println!("link {i} {n} {}", o.map_or("-".into(), |(p, n, r)| format!("{} {n} {}", hex(p.as_bytes()), hex(r.as_bytes()))));
        }
    }
    // The decoder only passes multiples of 49 to `ref_from_bytes`, so call it here with every length.
    let b: Vec<u8> = (0..200).map(|_| r.next() as u8).collect();
    for n in 0..=b.len() {
        let es = <[Event]>::ref_from_bytes(&b[..n]).ok().map(|es| {
            es.iter().map(|e| format!(" {}:{}", e.bucket().tag(e.kind()), hex(e.digest().as_bytes()))).collect::<String>()
        });
        println!("events {n}{}", es.unwrap_or(" -".into()));
    }
}
trait Init {
    fn initial_or_seed() -> Cursor;
}
impl Init for Cursor {
    fn initial_or_seed() -> Cursor {
        // `Cursor::initial` is `cfg(test)`-free but not on `Default`; an empty seed gives the same cursor
        QueueUpdate::seeded(std::iter::empty()).cursor
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let mut r = Rng(1);
    println!("init {}", cur(&Cursor::initial_or_seed()));
    let mut sizes: Vec<u64> = (0..200).collect();
    sizes.extend([255, 256, 257, 319, 320, 321, 511, 512, 513, 1000, 1025]);
    for n in sizes {
        let es: Vec<Event> = (0..n)
            .map(|_| {
                let b = r.next() as u8;
                let k = r.next() & 1 == 1;
                let x = r.digest();
                ev(b, k, x)
            })
            .collect();
        println!("root {n} {}", frame_root(&es).map_or("-".into(), |h| hex(h.as_bytes())));
    }
    for i in 0..400 {
        let a = r.digest();
        let b = if r.below(2) == 0 { a } else { r.digest() };
        let c = Cursor {
            head_hash: a,
            tail_hash: b,
            length: r.below(4),
            frame_count: r.below(3),
            skip: if r.below(8) == 0 { u64::MAX - r.below(3) } else { r.below(3) },
            next_seq: 9,
        };
        let mut m = encode_metadata(&c).to_vec();
        let cm = c.commitment();
        match r.below(6) {
            0 => {
                let j = r.below(120) as usize;
                m[j] ^= 1;
            }
            1 => {
                m.pop();
            }
            _ => {}
        }
        println!("open {i} {}", open_cursor(&m, cm).map_or("-".into(), |c| cur(&c)));
    }
    let mut h = BucketHistogram::default();
    for i in 0..300 {
        let b = Bucket::from_byte(r.next() as u8);
        if r.below(3) == 0 {
            h.increment(b);
            println!("hist {i} inc {} {}", b.index(), b.tag(EventKind::Create));
        } else {
            println!("hist {i} dec {} {} {}", b.index(), b.tag(EventKind::Spend), h.try_decrement(b));
        }
        let (x, y) = (r.below(129) as usize, r.below(129) as usize);
        let (x, y) = (x.min(y), x.max(y));
        println!("hist {i} {:?} {} {}", h.first_nonempty_bucket(), h.is_range_empty(x..y), h.is_empty());
    }
    layouts();
    walk(1, 0, 200, 6, 6);
    walk(2, 0, 120, 30, 20);
    walk(3, 150, 80, 3, 12);
    walk(4, 5, 200, 2, 2);
    walk(5, 300, 40, 90, 70);
    walk(6, 1, 150, 1, 3);
}
