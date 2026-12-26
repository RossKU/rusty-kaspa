#!/usr/bin/env python3
"""Puts one error at a time into the Lean definitions and records whether the proofs and the vectors notice it.

Usage: mutate.py WORK_DIR [ID ...]

Works on copies in WORK_DIR. One copy is built with all proofs. In the other the theorems are removed, so that the
vector programs can run with the wrong definitions. Prints one table row per change.
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

# id, file, [(old, new), ...], what the change means
MUTANTS = [
    ("Q1", "Queue", [("abbrev K : Nat := 6","abbrev K : Nat := 5")], "5 inspections per spend"),
    ("Q2", "Queue", [("abbrev K : Nat := 6","abbrev K : Nat := 7")], "7 inspections per spend"),
    ("Q3", "Queue", [("frameCount, skip := 0 }","frameCount, skip := stop }")], "skip not reset at the end of a frame"),
    ("Q4", "Queue", [("headHash := h.link c.headHash f.events.length f.frameRoot, frameCount","headHash := c.headHash, frameCount")], "head hash not advanced"),
    ("Q5", "Queue", [("removed := q.removed ++ [x]","removed := q.removed")], "consumed marker not reported as removed"),
    ("Q6", "Queue", [("added := q.added.erase x","added := q.added")], "mark of the same batch not consumed"),
    ("Q7", "Queue", [("pure { q with pending := q.pending ++ [e] }\n  else pure q","pure { q with pending := e :: q.pending }\n  else pure q")], "rotated event put in front"),
    ("Q8", "Queue", [("Queue.inspectN h r (min q.cursor.length K) q","Queue.inspectN h r K q")], "no bound on inspections at the end of the queue"),
    ("Q9", "Queue", [("⟨parent, none, [], markAll es [], []⟩","⟨parent, none, [], [], []⟩"),("  let q := { q with pending := q.pending ++ [e] }\n  if e.isCreate then pure q","  let q := { q with pending := q.pending ++ [e], added := if e.isCreate then q.added else q.added.insert e.digest }\n  if e.isCreate then pure q")], "spends marked one at a time, not all first"),
    ("Q10", "Queue", [("let pending := if q.cursor.length = 0 then q.pending.filter Event.isCreate else q.pending","let pending := q.pending")], "no final drain pass"),
    ("Q11", "Queue", [("let nextSeq ← strictAdd c.nextSeq 1","let nextSeq ← strictAdd c.nextSeq 2")], "ordinal skips one"),
    ("T1", "Tree", [("abbrev PAGE : Nat := 64","abbrev PAGE : Nat := 32")], "32 events per page"),
    ("T2", "Tree", [("fun b n r => H (.link b n r)","fun b _ r => H (.link b 0 r)")], "link without the event count"),
    ("T3", "Tree", [("c.length, c.frameCount, c.skip)","c.length, c.frameCount, 0)")], "header does not commit to skip"),
    ("W1", "Wire", [("≠ com ∨ c.frameCount > c.length then none","≠ com then none")], "open_cursor: no count check"),
    ("W2", "Wire", [("if H32 (encMeta c.pre) ≠ com ∨ c.frameCount","if (H32 (encMeta c.pre) ≠ com ∧ False) ∨ c.frameCount")], "open_cursor: no commitment check"),
    ("W3", "Wire", [("if count = 0 ∨ (Hs H48).link prev count root ≠ expected then","if count = 0 ∨ ((Hs H48).link prev count root ≠ expected ∧ False) then")], "open_link: no hash check"),
    ("W4", "Wire", [("if n > maxEvents then .error (.read \"frame exceeds the event limit\") else do","if False then .error (.read \"frame exceeds the event limit\") else do")], "decoder: no event limit"),
    ("W5", "Wire", [("∨ prev ≠ pos.cursor.headHash then","then")], "decoder: oldest frame not checked against the head"),
    ("W6", "Wire", [("n ≠ pos.remaining ∨ n ≤ pos.cursor.skip ∨","n ≠ pos.remaining ∨")], "decoder: skip may pass the oldest frame"),
    ("W7", "Wire", [("if pos.remaining - n < bound then","if pos.remaining - n < older then")], "decoder: skip left out of the lower bound"),
    ("W8", "Wire", [("if frameRoot (Hs H48) es ≠ some link.root then .error (.read \"frame root mismatch\") else do","if frameRoot (Hs H48) es = none then .error (.read \"frame root mismatch\") else do")], "decoder: events not checked against the root"),
    ("W9", "Wire", [("  if pos.complete then .error (.read \"surplus frame data\") else\n  match d.pending","  match d.pending")], "decoder: no surplus check"),
    ("S1", "Store", [("else if z && decide (e.digest ∈ s.1)","else if decide (e.digest ∈ s.1)")], "transition_spends: pairs reported when frames remain"),
    ("S2", "Store", [("pure (added, removed ++ creations)","pure (added, removed)")], "transition_spends: consumed markers missing"),
    ("S3", "Store", [("(s.1.erase e.digest, s.2) else (s.1, s.2.insert e.digest)","(s.1.erase e.digest, s.2) else (s.1, s.2)")], "transition_spends: new markers missing"),
    ("S4", "Store", [("d.attached = [] ∧ d.detached.getLast? = some child.tailHash then","d.attached = [] ∧ d.detached ≠ [] then")], "attach: any child cancels a detached frame"),
    ("S5", "Store", [("let m ← setAll false added d.spends","let m ← setAll true added d.spends")], "detach: added markers not undone"),
    ("V1", "View", [(" && (d.spends e.digest).isNone)",")")], "prefetch also loads digests that the diff decides"),
    ("V2", "View", [("(d.spends x).or (k.spends x)","(k.spends x).or (d.spends x)"),(" && (d.spends e.digest).isNone)",")")], "prefetched store value wins over the diff"),
    ("V3", "View", [("if start + tails.length ≤ i ∧ i < stop then none else","")], "old suffix of the active index not deleted"),
    ("V4", "View", [("(min parent.length (min (K * newSpends.length) (U64 - 1)))","(min parent.length newSpends.length)")], "prefetch covers one inspection per spend"),
    ("I1", "Index", [("| some .paired => .error (.read \"digest repeated after a spend pair\")","| some .paired => pure s")], "record index accepts a digest a third time"),
    ("I2", "Index", [("if e.isCreate ∧ t = tagOf e.bucket false then","if e.isCreate then")], "record index accepts pairs in different buckets"),
    ("I3", "Index", [("fun b => if b = e.bucket.toNat then n else s.2 b)","s.2)")], "bucket counts not kept"),
    ("P1", "Import", [("⟨db.cp, ⟨[], none⟩, 0, none, none, db.cp.bind Ckpt.firstIncomplete⟩","⟨db.cp, ⟨[], none⟩, 0, none, none, none⟩")], "resume bucket forgotten after a restart"),
    ("P2", "Import", [("decide (pending x = some .paired) || db.spent x","db.spent x")], "spend markers not written"),
    ("P3", "Import", [("active := out.foldl insTail db.active, cp := some ⟨cp.pos, hist⟩ }","active := out.foldl insTail db.active }")], "checkpoint missing from the frame batch"),
    ("P4", "Import", [(" ∨ s.last.any (fun p => !E.lt p r.1) then"," then")], "records accepted out of order"),
    ("P5", "Import", [("if ¬ rangeEmpty s.hist s.cur b then .error (.read \"omitted UTXO in an earlier bucket\") else","if False then .error (.read \"omitted UTXO in an earlier bucket\") else")], "omitted record found later, not at once"),
    ("P6", "Import", [("if v ≠ r.2 then .error (.read \"conflicting UTXO on retry\") else .ok","if False then .error (.read \"conflicting UTXO on retry\") else .ok")], "retry accepts a different record"),
    ("P7", "Import", [("if db.idx (E.dg r.1 r.2) ≠ some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) then","if False then")], "record not checked against the queue"),
    ("P8", "Import", [("if rangeEmpty cp.hist start 128 then .ok { im with range := none } else .error (.read \"incomplete UTXO range\")",".ok { im with range := none }")], "end_utxo_range without its check"),
    ("P9", "Import", [("∨ rangeEmpty cp.hist 0 128 = false then","then")], "finish accepts missing records"),
    ("P10", "Import", [("utxo := fun _ => none, cursor := none","utxo := db.utxo, cursor := none")], "old UTXO set not cleared at the start"),
    ("P11", "Import", [("{ db with idx := fun _ => none, cp := some cp, spent","{ db with cp := some cp, spent")], "old record index not cleared at the start"),
    ("P12", "Import", [("if x ∈ s.acc.map (fun r => E.dg r.1 r.2) then none else db.idx x","db.idx x")], "index entry kept after its record"),
    ("P13", "Import", [("virt := db.utxo, idx := fun _ => none","virt := db.virt, idx := fun _ => none")], "finish does not install the UTXO set"),
    ("P14", "Import", [("cp := none, stable := true","stable := true")], "checkpoint kept after finish"),
    ("N1", "Chain", [("(H.filter (fun r => if r.1 then add r.2.1 else rem r.2.1))","(H.filter (fun r => if r.1 then add r.2.1 else true))")], "net_events keeps spends of outputs of the same block"),
    ("N2", "Chain", [("if H.length = len then H.map","if len ≤ H.length then H.map")], "net_events shortcut taken too often"),
]

# the theorems that a definition uses
KEEP = {"half_bounds", "level_length", "half_nextPow2"}
NO_DEFINITIONS = {"ImportSafe", "ImportMain", "Live"}
VECTORS = ["queue", "store", "import"]
HERE = Path(__file__).resolve().parent


def run(command, cwd, timeout):
    try:
        p = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        return None, out.decode(errors="ignore") if isinstance(out, bytes) else out


def definitions_only(text):
    """Drops every theorem that is not in KEEP."""
    text = re.sub(r"^import QuHash\.(%s)$" % "|".join(NO_DEFINITIONS), "import QuHash.Import", text, flags=re.M)
    blocks, current = [], []
    for line in text.split("\n"):
        in_comment = sum(x.count("/-") - x.count("-/") for x in current) > 0
        # comments, attributes and `omit ... in` belong to the declaration after them
        prefix = re.fullmatch(r"\s*((/--.*?-/|@\[[^\n]*\]|omit [^\n]* in)\s*)+", "\n".join(current), re.S)
        if re.match(r"\S", line) and not in_comment and not prefix:
            blocks.append(current)
            current = []
        current.append(line)
    blocks.append(current)
    out = []
    for block in map("\n".join, blocks):
        m = re.search(r"^(?:@\[[^\]]*\] )?(?:private )?theorem\s+(\S+)", block, re.M)
        if m is None or m[1] in KEEP:
            out.append(block)
    return "\n".join(out)


def enclosing(text, line):
    """The declaration that contains a line."""
    for l in reversed(text.split("\n")[:line]):
        m = re.match(r"(?:@\[[^\]]*\] )?(?:private )?(?:theorem|def|instance|structure|abbrev)\s+([^\s:({\[]+)", l)
        if m:
            return m[1]
    return "?"


def vectors(defs):
    """Output of the vector programs, one list of lines per program. None: the definitions do not compile."""
    code, _ = run(["lake", "build"] + [f"{v}-vectors" for v in VECTORS], defs, 900)
    if code != 0:
        return None
    return [run([f".lake/build/bin/{v}-vectors"], defs, 60)[1].split("\n") for v in VECTORS]


def main():
    work = Path(sys.argv[1]).resolve()
    only = set(sys.argv[2:])
    full, defs = work / "full", work / "defs"
    for d in (full, defs):
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        for name in ["QuHash", "Vectors", "QuHash.lean", "lakefile.toml", "lean-toolchain"]:
            src = HERE / name
            (shutil.copytree if src.is_dir() else shutil.copy)(src, d / name)
    for f in (defs / "QuHash").glob("*.lean"):
        if f.stem in NO_DEFINITIONS:
            f.unlink()
        else:
            f.write_text(definitions_only(f.read_text()))
    code, log = run(["lake", "build"], full, 3600)
    assert code == 0, log[-2000:]
    reference = vectors(defs)
    assert reference, "the definitions do not compile without the proofs"
    for name, lines in zip(VECTORS, reference):
        # what check.sh compared with the Rust output
        checked = work.parent / f"{name}-lean.txt"
        assert not checked.exists() or checked.read_text().split("\n") == lines, f"{name}: reference differs"

    print("| | Change | First proof that fails | Differing lines: queue, store, import |")
    print("|---|---|---|---|", flush=True)
    for ident, module, edits, why in MUTANTS:
        if only and ident not in only:
            continue
        saved = []
        for d in (full, defs):
            path = d / "QuHash" / f"{module}.lean"
            text = original = path.read_text()
            for old, new in edits:
                assert text.count(old) == 1, (ident, old)
                text = text.replace(old, new)
            saved.append((path, original))
            path.write_text(text)
        code, log = run(["lake", "build"], full, 1800)
        error = re.search(r"error: (QuHash/\w+\.lean):(\d+)", log)
        if code == 0:
            proof = "none"
        else:
            proof = f"`{enclosing((full / error[1]).read_text(), int(error[2]))}`" if error else "?"
        result = vectors(defs)
        if result is None:
            differ = "definitions do not compile"
        else:
            differ = ", ".join(
                str(sum(x != y for x, y in zip(a, b)) + abs(len(a) - len(b))) for a, b in zip(reference, result)
            )
        for path, original in saved:
            path.write_text(original)
        print(f"| {ident} | {why} | {proof} | {differ} |", flush=True)


main()
