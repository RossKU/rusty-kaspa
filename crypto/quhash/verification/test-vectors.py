#!/usr/bin/env python3
"""Reads test-vectors.json and recomputes every value, with hashlib only.

blocks        Mergesets in processing order. A parent other than the previous block is a reorg.
              ops: created (+) and spent (-) records in consensus order. marked, unmarked: changes to the spend set.
sync          What a node imports at the pruning point `block`, and the records in key order.
rejected      One change to the import of `block`. stream_xor: [offset, value]. stream_length: cut to this length.
inconsistent  The header commits to this changed queue of `block`, which is invalid.

An event is 49 bytes: a tag (high 7 bits of the first transaction ID byte, low bit 1 for a creation) and the record
digest. `error` is the message of rusty-kaspa. Any refusal will do.
"""
import json
from hashlib import blake2b
from pathlib import Path


class Refused(Exception):
    pass


def check(ok, why):
    if not ok:
        raise Refused(why)


def h(domain, *parts):
    return blake2b(b"".join(parts), digest_size=48, person=domain).digest()


def u64(n):
    return n.to_bytes(8, "little")


def commitment(head, tail, length, frames, skip):
    return blake2b(head + tail + u64(length) + u64(frames) + u64(skip), digest_size=32, key=b"QuHashRoot").digest()


def link(before, count, root):
    return h(b"QuHashLinkFrame", before, u64(count), root)


def page_tree(events):
    if len(events) <= 64:
        return h(b"QuHashPage", u64(len(events)), *events)
    left = 64
    while 2 * left < len(events):
        left *= 2
    return h(b"QuHashNode", page_tree(events[:left]), page_tree(events[left:]))


def split(data):
    return [data[i : i + 49] for i in range(0, len(data), 49)]


class Record:
    def __init__(self, r):
        txid, script = bytes.fromhex(r["txid"]), bytes.fromhex(r["script"])
        index = r["index"].to_bytes(4, "little")
        covenant = b"\0" if r["covenant_id"] is None else b"\1" + bytes.fromhex(r["covenant_id"])
        self.key = txid + index
        self.digest = h(
            b"QuHashRecord", txid, index, u64(r["daa_score"]), u64(r["amount"]), bytes([r["coinbase"]]),
            r["script_version"].to_bytes(2, "little"), u64(len(script)), script, covenant,
        )

    def event(self, create):
        return bytes([self.key[0] & 0xFE | create]) + self.digest


class Queue:
    """The retained frames, each with the link hash before it, and the spend set."""

    def __init__(self):
        self.head = self.tail = h(b"QuHashInit")
        self.frames, self.skip, self.length, self.marked = [], 0, 0, frozenset()

    def commitment(self):
        return commitment(self.head, self.tail, self.length, len(self.frames), self.skip)

    def apply(self, events):
        """One mergeset. Returns the new queue and the events of its frame."""
        q = Queue()
        q.head, q.tail, q.frames, q.skip, q.length = self.head, self.tail, list(self.frames), self.skip, self.length
        marked = set(self.marked) | {e[1:] for e in events if not e[0] & 1}
        new = []
        for event in events:
            new.append(event)
            if event[0] & 1:
                continue
            for _ in range(min(6, q.length)):
                oldest = q.frames[0]
                e = oldest[q.skip]
                q.skip += 1
                q.length -= 1
                if q.skip == len(oldest):
                    q.head = link(q.head, len(oldest), page_tree(oldest))
                    q.frames.pop(0)
                    q.skip = 0
                if e[0] & 1:
                    if e[1:] in marked:
                        marked.remove(e[1:])
                    else:
                        new.append(e)
        if q.length == 0:
            new = [e for e in new if e[0] & 1]
        if new:
            q.tail = link(q.tail, len(new), page_tree(new))
            q.frames.append(new)
            q.length += len(new)
        q.marked = frozenset(marked)
        return q, new


def receive(header, metadata, stream):
    """The active events, newest first, of a queue received from a peer."""
    check(len(metadata) == 120, "metadata size")
    head, tail = metadata[:48], metadata[48:96]
    length, count, skip = (int.from_bytes(metadata[i : i + 8], "little") for i in (96, 104, 112))
    check(commitment(head, tail, length, count, skip) == header, "commitment")
    active, left = [], length + skip
    for i in reversed(range(count)):
        check(len(stream) >= 104, "stream too short")
        prev, size, root = stream[:48], int.from_bytes(stream[48:56], "little"), stream[56:104]
        check(link(prev, size, root) == tail, "link")
        check(0 < size <= left and len(stream) >= 104 + 49 * size, "event count")
        events = split(stream[104 : 104 + 49 * size])
        check(page_tree(events) == root, "root")
        if i == 0:
            check(skip < size, "skip")
            events = events[skip:]
        active += reversed(events)
        stream, tail, left = stream[104 + 49 * size :], prev, left - size
    check(tail == head and left == 0 and not stream, "end of the queue")
    return active


def match(active, records):
    """Matches the active events with the records. Returns the spend set."""
    seen = {}
    for e in active:
        create, tag, digest = e[0] & 1, e[0] & 0xFE, e[1:]
        if digest not in seen:
            seen[digest] = (create, tag)
        else:
            check(create and seen[digest] == (0, tag), "invalid pair")
            seen[digest] = "pair"
    live = {digest: x[1] for digest, x in seen.items() if x != "pair" and x[0]}
    last = b""
    for r in records:
        check(r.key > last, "record order")
        check(live.pop(r.digest, None) == r.key[0] & 0xFE, "unexpected record")
        last = r.key
    check(not live, "missing record")
    return frozenset(digest for digest, x in seen.items() if x == "pair")


def main():
    data = json.loads(Path(__file__).with_suffix(".json").read_text())
    raw = bytes.fromhex
    start = Queue()
    assert (start.tail, start.commitment()) == (raw(data["initial"]["tail"]), raw(data["initial"]["commitment"]))

    pool = split(raw(data["events"]))
    for f in data["frames"]:
        root = page_tree(pool[: f["events"]])
        assert (root, link(start.tail, f["events"], root)) == (raw(f["root"]), raw(f["tail"]))

    records = [Record(r) for r in data["records"]]
    assert [r.digest for r in records] == [raw(r["digest"]) for r in data["records"]]

    queues, sets = [], []
    for b in data["blocks"]:
        parent, live = (start, set()) if b["parent"] < 0 else (queues[b["parent"]], set(sets[b["parent"]]))
        ops = b["ops"]
        # outputs created and spent in one mergeset leave no event
        net = [op for op in ops if ("-" if op[0] == "+" else "+") + op[1:] not in ops]
        events = [records[int(op[1:])].event(op[0] == "+") for op in net]
        for op in ops:
            (live.add if op[0] == "+" else live.remove)(int(op[1:]))
        q, new = parent.apply(events)
        marks = [[i for i, r in enumerate(records[:-1]) if r.digest in s] for s in (q.marked - parent.marked, parent.marked - q.marked)]
        assert b"".join(events) == raw(b["events"]) and b"".join(new) == raw(b["frame"] or "")
        assert (page_tree(new) if new else None) == (raw(b["root"]) if b["root"] else None)
        assert marks == [b["marked"], b["unmarked"]] and sorted(live) == b["utxos"]
        assert (q.head, q.tail, q.length, len(q.frames), q.skip) == (raw(b["head"]), raw(b["tail"]), b["length"], b["frames"], b["skip"])
        assert q.commitment() == raw(b["commitment"])
        queues.append(q)
        sets.append(live)

    sync = {s["block"]: s for s in data["sync"]}
    for n, s in sync.items():
        assert s["error"] is None and set(s["utxos"]) == sets[n]
        active = receive(queues[n].commitment(), raw(s["metadata"]), raw(s["stream"]))
        assert match(active, [records[i] for i in s["utxos"]]) == queues[n].marked

    def refused(case, active, utxos):
        try:
            match(active(), [records[i] for i in utxos])
        except Refused:
            return case["error"] is not None
        return False

    for case in data["rejected"]:
        s = sync[case["block"]]
        stream = bytearray(raw(s["stream"]) + raw(case.get("stream_append", "")))
        if "stream_xor" in case:
            stream[case["stream_xor"][0]] ^= case["stream_xor"][1]
        stream = bytes(stream[: case.get("stream_length")])
        header, metadata = queues[case["block"]].commitment(), raw(case.get("metadata", s["metadata"]))
        assert refused(case, lambda: receive(header, metadata, stream), case.get("utxos", s["utxos"])), case["case"]

    for case in data["inconsistent"]:
        # the queue is what the header commits to: only the matching can refuse it
        active = receive(raw(case["commitment"]), raw(case["metadata"]), raw(case["stream"]))
        assert refused(case, lambda: active, sync[case["block"]]["utxos"]), case["case"]
    print(f"test-vectors.json: {', '.join(f'{len(data[k])} {k}' for k in ('frames', 'records', 'blocks', 'sync', 'rejected', 'inconsistent'))}, all as recomputed")


main()
