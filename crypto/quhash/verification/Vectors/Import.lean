import Vectors.Common
import QuHash.Record
import QuHash.Chain
/-! Recomputes the trace written by the test in `probes/import-trace.patch` with the Lean definitions. Test code only. -/
open QuHash

deriving instance DecidableEq for UtxoVal
abbrev Rw := UtxoKey × UtxoVal
def mkKey (txid : Bytes) (index : Nat) : UtxoKey :=
  if h : (txid ++ leEnc 4 index).length = 36 then ⟨txid ++ leEnc 4 index, h⟩ else ⟨List.replicate 36 0, by simp⟩
def mkVal (amount version : Nat) (script : Bytes) (daa : Nat) (cb : Bool) (cov : Option Bytes) : UtxoVal :=
  if h : amount < U64 ∧ version < 256 ^ 2 ∧ script.length < U64 ∧ daa < U64 ∧ (∀ c ∈ cov, c.length = 32) then
    ⟨amount, version, script, daa, cb, cov, h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2⟩
  else ⟨0, 0, [], 0, false, none, by decide, by decide, by decide, by decide, by simp⟩
instance : Inhabited Rw := ⟨mkKey [] 0, mkVal 0 0 [] 0 false none⟩
def R48 (b : Bytes) : Hash48 := mk48 (blake 48 [] (str "QuHashRecord") b)
def dg (k : UtxoKey) (v : UtxoVal) : Hash48 := hashUtxo R48 (recOf k v)
def env (com : Bytes) : Env Bytes UtxoKey UtxoVal :=
  { H48, H32, dg, kb := UtxoKey.first, lt := UtxoKey.lt, com, maxEv := 2 ^ 30 / 49 }

def b32 : M Bytes := do
  let mut l : Bytes := []
  for _ in [0:4] do l := l ++ u64le (← next).toNat
  return l
def record (all : Array Rw) : M Rw := do
  let mut key : UtxoKey := mkKey [] 0
  if all.size > 0 then
    if (← below 2) = 0 then
      let p := all.back!.1
      key := mkKey (p.1.take 32) (leDec (p.1.drop 32) + (← below 300) + 1)
    else
      let id ← b32
      key := mkKey id (← below 3)
  else
    let id ← b32
    key := mkKey id (← below 3)
  let amount ← below 1000
  let daa ← below 1000
  let cb := (← below 2) = 1
  let version ← below 3
  let n ← below 45
  let mut script : Bytes := []
  for _ in [0:n] do script := script ++ [(← next).toUInt8]
  let mut cov : Option Bytes := none
  if (← below 2) = 1 then cov := some (← b32)
  return (key, mkVal amount version script daa cb cov)

abbrev IDB := DB UtxoKey UtxoVal
abbrev II := Imp UtxoKey
instance : Inhabited II := ⟨⟨none, ⟨[], none⟩, 0, none, none, none⟩⟩
def errS : Err String → String | .panic => "panic" | .read e => e
def qstart (im : II) : Option Nat := match im.cp with | none => some 0 | some cp => if cp.pos.complete then none else some cp.pos.verified

/-- the same maps, tabulated on every key that occurs in the test -/
def tab (all : Array Rw) (dgs : Array Hash48) (top : Nat) (db : IDB) : IDB :=
  let idx := dgs.map db.idx
  let sp := dgs.map db.spent
  let act := (Array.range (top + 2)).map db.active
  let ut := all.map fun r => db.utxo r.1
  let hist := db.cp.map fun cp => (Array.range 128).map cp.hist
  { db with
    idx := fun x => match dgs.findIdx? (· = x) with | some i => (idx[i]?).join | none => none
    spent := fun x => match dgs.findIdx? (· = x) with | some i => (sp[i]?).getD false | none => false
    active := fun s => (act[s]?).join
    utxo := fun k => match all.findIdx? (fun r => decide (r.1 = k)) with | some i => (ut[i]?).join | none => none
    frames := fun _ _ => none
    cp := match db.cp, hist with | some cp, some h => some ⟨cp.pos, fun i => (h[i]?).getD 0⟩ | _, _ => none }

/-- the import index, spend marks, active frames and UTXO set -/
def stores (db : IDB) (all : Array Rw) (dgs : Array Hash48) (top : Nat) : String :=
  let idx := dgs.toList.map fun x => match db.idx x with | none => "-" | some .paired => "P" | some (.unmatched t) => hex [t]
  let spent := String.join (dgs.toList.map fun x => if db.spent x then "1" else "0")
  let tails := (List.range (top + 1)).map fun s => match db.active s with | none => "-" | some t => hex (t.bytes.take 4)
  s!"{String.join idx} | {spent} | {join tails} | {utxos db.utxo all}"
where utxos (set : UtxoKey → Option UtxoVal) (all : Array Rw) : String :=
  String.join (all.toList.map fun r => match set r.1 with | none => "0" | some v => if v = r.2 then "1" else "?")
/-- What `finish` adds: the block's cursor, the UTXO set and commitment of virtual, the flag; and what it removes.
`com`: the commitment of virtual, which `DB` does not contain. It is the initial one until virtual is installed. -/
def installed (db : IDB) (all : Array Rw) (com : Bytes) : String :=
  let queue := match db.cursor with
    | none => "-" | some c => s!"{hex (H32 (encodeMetadata c))} {c.length} {c.frameCount} {c.skip} {c.nextSeq}"
  let virt := all.toList.filterMap fun r => db.virt r.1
  s!"checkpoint {db.cp.isSome} stable {db.stable} queue {queue} virtual {stores.utxos db.virt all} {virt.length} {hex com}"

def scenario (id : Nat) : IO Unit := (do
  let mut all : Array Rw := #[]
  let mut live : Array Nat := #[]
  let mut cursor := Cursor.initial hs
  let mut mem : Store := {}
  let blocks := 1 + (← below 9)
  for _ in [0:blocks] do
    let mut raw : Array (Raw UtxoKey UtxoVal) := #[]
    let mut add : List UtxoKey := []
    let mut rem : List UtxoKey := []
    let txs := 1 + (← below 3)
    for _ in [0:txs] do
      let k ← below 5
      let m := min (← below 4) live.size
      for _ in [0:m] do
        let (i, l) := swapRemove live (← below live.size)
        live := l
        let x := all[i]!
        raw := raw.push (false, x.1, x.2)
        if x.1 ∈ add then add := add.filter (· ≠ x.1) else rem := x.1 :: rem
      for _ in [0:k] do
        let x ← record all
        raw := raw.push (true, x.1, x.2)
        add := x.1 :: add
        live := live.push all.size
        all := all.push x
    let (a, r) := (add, rem)
    let es := netEvents (env []) raw.toList (fun k => decide (k ∈ a)) (fun k => decide (k ∈ r)) (a.length + r.length)
    match run mem cursor es with
    | .error e => IO.println s!"apply {e}"
    | .ok u =>
      let removed := u.removed
      let added := u.added
      mem := { mem with spent := mem.spent.filter (· ∉ removed) ++ added }
      cursor := u.cursor
      if let some f := u.frame then mem := { mem with frames := mem.frames.push f }
  let first := cursor.nextSeq - cursor.frameCount
  if id % 2 = 1 ∧ cursor.frameCount > 0 then
    let mut fs : Array (Array (Event Hash48)) := ((mem.frames.toList.drop first).map fun f => f.events.toArray).toArray
    for _ in [0:1 + (← below 2)] do
      let j ← below fs.size
      let i ← below fs[j]!.size
      let j2 ← below fs.size
      let v ← below 6
      let i2 ← below fs[j2]!.size
      if v ≥ 4 then
        let act := (fs.toList.flatMap Array.toList).drop (cursor.skip + 1)
        if let some e := act.find? (fun e => !e.isCreate && act.any (fun c => c.isCreate && decide (c.digest = e.digest))) then
          fs := fs.set! 0 (fs[0]!.set! cursor.skip ⟨tagOf e.bucket true, e.digest⟩)
        continue
      let e := fs[j]![i]!
      let e2 := fs[j2]![i2]!
      let e' : Event Hash48 := match v with
        | 0 => ⟨e.tag, e2.digest⟩ | 1 => ⟨e.tag ^^^ 2, e.digest⟩ | 2 => ⟨e.tag ^^^ 1, e.digest⟩ | _ => e2
      fs := fs.set! j (fs[j]!.set! i e')
    let mut prev := cursor.headHash
    for j in [0:fs.size] do
      let es := fs[j]!.toList
      let root := pageTree (liftH H48) es
      mem := { mem with frames := mem.frames.set! (first + j) ⟨prev, root, es⟩ }
      prev := hs.link prev es.length root
    cursor := { cursor with tailHash := prev }
  let stream : Array UInt8 := (((mem.frames.toList.drop first).reverse.map fun f => encodeLink f ++ encEvents f.events).flatten).toArray
  let recs : Array Rw := ((live.toList.map fun i => all[i]!).mergeSort (fun a b => !UtxoKey.lt b.1 a.1)).toArray
  let dgs := all.map fun r => dg r.1 r.2
  let md := encodeMetadata cursor
  let E := env (H32 md)
  let top := cursor.frameCount
  IO.println s!"import {id} {hex (H32 md)} length {cursor.length} frames {cursor.frameCount} skip {cursor.skip} live {recs.size}"
  let mut db : IDB := ⟨fun _ => none, none, fun _ => false, fun _ _ => none, fun _ => none, fun _ => none, none, fun _ => none, false⟩
  if id % 3 = 0 ∧ all.size > 0 then
    let a := dgs[0]!
    let z := dgs.back!
    db := { db with
      idx := fun x => if x = z then some (.unmatched 1) else if x = a then some .paired else none
      spent := fun x => decide (x = a ∨ x = z)
      active := fun s => if s = 0 then some a else if s = 1 then some z else none
      utxo := fun k => if k = all[0]!.1 then some all[0]!.2 else none }
  let mut im? : Option II := none
  let mut began := false
  let mut started := false
  let mut off := 0
  let mut pos := 0
  for n in [0:90] do
    let mut res := ""
    let mut done := false
    match im? with
    | none =>
      let im := openImp db
      res := s!"open {opt (qstart im)}"
      began := false
      im? := some im
    | some im =>
      if (qstart im).isSome then
        if !began then
          let mut m := md
          let v ← below 8
          if v = 0 then
            let i ← below 120
            m := m.set i (m[i]! ^^^ 1)
          if v = 1 then m := m.take 96
          if v = 2 then
            let (_, r) := finishA E db im
            IO.println s!"import {id} {n} {match r with | .ok _ => "finish" | .error e => s!"finish error {errS e}"}"
            im? := none
            continue
          let (db', r) := beginQueue E m db im
          db := db'
          match r with
          | .ok im' =>
            res := s!"begin {im'.left}"
            off := stream.size - im'.left
            began := true
            started := true
            im? := some im'
          | .error e => res := s!"begin error {errS e}"; im? := none
        else
          let rest := stream.size - off
          let v ← below 12
          let mut size := 1 + (← below (min rest 700))
          if v = 0 then
            res := "crash"
            im? := none
          else
            if v = 3 then size := rest
            let mut chunk := cutAt stream off size
            if v = 1 then
              let i ← below size
              chunk := chunk.set i (chunk[i]! ^^^ 1)
            if v = 2 then chunk := cutAt stream off rest ++ [0]
            let (db', r) := appendQueue E chunk db im
            db := db'
            res := s!"append {chunk.length}"
            match r with
            | .ok im' => off := off + size; res := res ++ " ok"; im? := some im'
            | .error e => res := s!"{res} error {errS e}"; im? := none
      else if im.range.isNone then
        let v ← below 9
        if v = 0 then
          res := "crash"
          im? := none
        else if v = 1 then
          match endRange im with
          | .ok im' => res := "end ok"; im? := some im'
          | .error e => res := s!"end error {errS e}"; im? := none
        else if v = 2 then
          let (db', r) := appendUtxos E [] db im
          db := db'
          match r with
          | .ok im' => res := "utxos 0 ok"; im? := some im'
          | .error e => res := s!"utxos 0 error {errS e}"; im? := none
        else if v = 3 ∧ (beginRange im).isSome then
          match beginRange im with
          | none => pure ()
          | some im' =>
            let (_, r) := finishA E db (if n % 2 = 1 then im' else im)
            res := match r with | .ok _ => "finish" | .error e => s!"finish error {errS e}"
            im? := none
        else
          match beginRange im with
          | some im' =>
            let start := im'.range.getD 0
            res := s!"range {start}..128"
            pos := (recs.findIdx? (fun x => decide (E.bk x.1 ≥ start))).getD recs.size
            im? := some im'
          | none => res := "range none"; done := true
      else
        let v ← below 16
        let size := min (← below 6) (recs.size - pos)
        if v = 0 then
          res := "crash"
          im? := none
        else if v = 1 ∨ pos = recs.size then
          match endRange im with
          | .ok im' => res := "end ok"; im? := some im'
          | .error e => res := s!"end error {errS e}"; im? := none
        else
          let mut batch := (recs.toList.drop pos).take size
          if v = 2 ∧ size > 0 then batch := batch.eraseIdx (← below size)
          if v = 3 ∧ size > 0 then
            let i ← below size
            let r := batch[i]!
            batch := batch.set i (r.1, mkVal (r.2.amount + 1) r.2.version r.2.script r.2.daa r.2.coinbase r.2.covenant)
          if v = 4 ∧ size > 0 then
            let i ← below size
            batch := batch.take i ++ [batch[i]!] ++ batch.drop i
          if v = 5 then batch := batch ++ [all[← below all.size]!]
          if v = 6 ∧ pos > 0 then batch := recs[← below pos]! :: batch
          let (db', r) := appendUtxos E batch db im
          db := db'
          res := s!"utxos {batch.length}"
          match r with
          | .ok im' => pos := pos + size; res := res ++ " ok"; im? := some im'
          | .error e => res := s!"{res} error {errS e}"; im? := none
    IO.println s!"import {id} {n} {res}"
    db := tab all dgs top db
    let dbn := db
    if let some im := im? then
      im? := some { im with cp := im.cp.map fun cp =>
        let h := (Array.range 128).map cp.hist
        ⟨cp.pos, fun i => (h[i]?).getD 0⟩ }
    if started then
      match db.cp with
      | none => IO.println "no checkpoint"
      | some cp =>
        let hist := (List.range 128).filterMap fun b => if cp.hist b = 0 then none else some s!"{b}:{cp.hist b}"
        IO.println s!"  {cp.pos.verified} [{join hist}] {stores dbn all dgs top}"
    if done then
      let v ← below 3
      let mut im := im?.getD default
      if v < 2 then
        -- `Step.finishCrash`: after the first batch, or after installing virtual
        let (db', _) := finishA E db im
        db := { db' with virt := if v = 0 then db'.virt else db'.utxo }
        IO.println s!"import {id} crash {v}\n  {stores db all dgs top}\n  {installed db all (if v = 0 then H32 (encodeMetadata (Cursor.initial hs)) else E.com)}"
        im := openImp db
        IO.println s!"import {id} open {opt (qstart im)} range {opt (beginRange im >>= (·.range))}"
      let (db', r) := finishA E db im
      res := match r with | .ok _ => "finish" | .error e => s!"finish error {errS e}"
      db := if r matches .ok _ then finishB db' else db'
      IO.println s!"import {id} {res}\n  {stores db all dgs top}\n  {installed db all E.com}"
      IO.println s!"import {id} open{if db.stable then " error expected unstable UTXOs and a stable SMT" else ""}"
      break : M Unit).run' ⟨(900 + id).toUInt64⟩

/-! `test-vectors.json` -/

/-- The parent of each block, in processing order. Any other parent than the previous block is a reorg. -/
def parents : List Int := [-1, 0, 1, 2, 3, 2, 5, 6, 4, 8, 9, 7, 11, 12, 13, 14]
structure State where
  cursor : Cursor Hash48 := Cursor.initial hs
  mem : Store := {}
  live : Array Nat := #[]
instance : Inhabited State := ⟨{}⟩

def list {α} [ToString α] (l : List α) : String := s!"[{String.intercalate ", " (l.map toString)}]"
def lines (l : Array String) : String := s!"[\n    {String.intercalate ",\n    " l.toList}\n  ]"
def obj (l : List (String × String)) : String := "{" ++ String.intercalate ", " (l.map fun (k, v) => s!"\"{k}\": {v}") ++ "}"
def quote (s : String) : String := s!"\"{s}\""
def evHex (es : List (Event Hash48)) : String := quote (hex (encEvents es))
def h48 (h : Hash48) : String := quote (hex h.bytes)
def retained (s : State) : List (Frame Hash48) := s.mem.frames.toList.drop (s.cursor.nextSeq - s.cursor.frameCount)
def streamOf (fs : List (Frame Hash48)) : Bytes := (fs.reverse.map fun f => encodeLink f ++ encEvents f.events).flatten

/-- a whole import, as the sync flow does it -/
def importAll (com : Bytes) (md : Bytes) (stream : Array UInt8) (recs : List Rw) : Except (Err String) Unit := do
  let E := env com
  let mut db : IDB := ⟨fun _ => none, none, fun _ => false, fun _ _ => none, fun _ => none, fun _ => none, none, fun _ => none, false⟩
  let r := beginQueue E md db (openImp db)
  db := r.1
  let mut im ← r.2
  for i in [0:(stream.size + 776) / 777] do
    let r := appendQueue E (cutAt stream (777 * i) 777) db im
    db := r.1
    im ← r.2
  if let some im' := beginRange im then
    let r := appendUtxos E recs db im'
    db := r.1
    im ← r.2
    im ← endRange im
  let r := finishA E db im
  let _ ← r.2
def result : Except (Err String) Unit → String | .ok _ => "null" | .error e => quote (errS e)

def testVectors : IO Unit := (do
  let mut pool : List (Event Hash48) := []
  for _ in [0:321] do
    let t := (← next).toUInt8
    let a ← b32
    let b ← b32
    pool := ⟨t, mk48 (a ++ b.take 16)⟩ :: pool
  pool := pool.reverse
  let start := Cursor.initial hs
  let frames := #[1, 2, 63, 64, 65, 128, 129, 192, 193, 257, 321].map fun n =>
    let root := pageTree (liftH H48) (pool.take n)
    obj [("events", toString n), ("root", h48 root), ("tail", h48 (hs.link start.tailHash n root))]
  let mut all : Array Rw := #[]
  let mut states : Array State := #[]
  let mut blocks : Array String := #[]
  let mut n := 0
  for parent in parents do
    let s := if parent < 0 then {} else states[parent.toNat]!
    let mut mem := s.mem
    let mut live := s.live
    let mut ops : Array String := #[]
    let mut raw : Array (Raw UtxoKey UtxoVal) := #[]
    let mut add : List UtxoKey := []
    let mut rem : List UtxoKey := []
    for t in [0:if n = 14 then 0 else if n = 15 then 1 else 3] do
      let m ← if n = 15 then pure live.size else (fun v => min (if n < 11 then v else v + t) live.size) <$> below 2
      for _ in [0:m] do
        let (i, l) := swapRemove live (← below live.size)
        live := l
        let x := all[i]!
        raw := raw.push (false, x.1, x.2)
        if x.1 ∈ add then add := add.filter (· ≠ x.1) else rem := x.1 :: rem
        ops := ops.push s!"\"-{i}\""
      let k ← if n = 15 then pure 0 else ((if n = 0 then 6 else 1) + ·) <$> below 3
      for _ in [0:k] do
        let x ← record all
        raw := raw.push (true, x.1, x.2)
        add := x.1 :: add
        ops := ops.push s!"\"+{all.size}\""
        live := live.push all.size
        all := all.push x
    let (a, r) := (add, rem)
    let es := netEvents (env []) raw.toList (fun k => decide (k ∈ a)) (fun k => decide (k ∈ r)) (a.length + r.length)
    match run mem s.cursor es with
    | .error e => IO.println s!"apply {e}"
    | .ok u =>
      let marks := fun (l : List Hash48) => list ((List.range all.size).filter fun i => dg all[i]!.1 all[i]!.2 ∈ l)
      let (added, removed) := (u.added, u.removed)
      mem := { mem with spent := mem.spent.filter (· ∉ removed) ++ added }
      let c := u.cursor
      let (frame, root) := match u.frame with | none => ("null", "null") | some f => (evHex f.events, h48 f.frameRoot)
      if let some f := u.frame then mem := { mem with frames := mem.frames.push f }
      blocks := blocks.push (obj [("parent", toString parent), ("ops", list ops.toList), ("events", evHex es), ("frame", frame), ("root", root),
        ("marked", marks added), ("unmarked", marks removed), ("head", h48 c.headHash), ("tail", h48 c.tailHash), ("length", toString c.length),
        ("frames", toString c.frameCount), ("skip", toString c.skip), ("commitment", quote (hex (H32 (encodeMetadata c)))),
        ("utxos", list (live.toList.mergeSort (· ≤ ·)))])
      states := states.push ⟨c, mem, live⟩
    n := n + 1
  let target := 10
  let t := states[target]!
  let recs := all
  let sorted := fun (s : State) => s.live.toList.mergeSort fun a b => !UtxoKey.lt recs[b]!.1 recs[a]!.1
  let live := sorted t
  let changed := all.size
  let x := all[live[1]!]!
  all := all.push (x.1, mkVal (x.2.amount + 1) x.2.version x.2.script x.2.daa x.2.coinbase x.2.covenant)
  let recs := all
  let get := fun (l : List Nat) => l.map (recs[·]!)
  let mut sync : Array String := #[]
  for b in [0, 4, 10, 13, 15] do
    let s := states[b]!
    let md := encodeMetadata s.cursor
    let bytes := streamOf (retained s)
    let utxos := sorted s
    sync := sync.push (obj [("block", toString b), ("metadata", quote (hex md)), ("stream", quote (hex bytes)), ("utxos", list utxos),
      ("error", result (importAll (H32 md) md bytes.toArray (get utxos)))])
  let md := encodeMetadata t.cursor
  let good := streamOf (retained t)
  let reject := fun (what : String) (change : String × String) (m stream : Bytes) (utxos : List Nat) =>
    obj [("block", toString target), ("case", quote what), change, ("error", result (importAll (H32 md) m stream.toArray (get utxos)))]
  let flip := fun (b : Bytes) (i : Nat) (v : UInt8) => b.set i (b[i]! ^^^ v)
  let mut rejected : Array String := #[]
  for (what, m) in [("head hash changed", flip md 0 1), ("length changed", flip md 96 1), ("metadata cut", md.take 96)] do
    rejected := rejected.push (reject what ("metadata", quote (hex m)) m good live)
  for (what, i, v) in [("tail of the previous frame changed", 0, 1), ("event count changed", 48, 1), ("frame root changed", 56, 1),
      ("event tag changed", 104, 2), ("last digest changed", good.length - 1, 1)] do
    rejected := rejected.push (reject what ("stream_xor", s!"[{i}, {v}]") md (flip good i v) live)
  rejected := rejected.push (reject "stream too long" ("stream_append", "\"00\"") md (good ++ [0]) live)
  rejected := rejected.push (reject "stream too short" ("stream_length", toString (good.length - 1)) md (good.take (good.length - 1)) live)
  let spent := ((List.range changed).find? fun i => dg recs[i]!.1 recs[i]!.2 ∈ t.mem.spent).getD 999
  let at' := (live.findIdx? fun i => UtxoKey.lt recs[spent]!.1 recs[i]!.1).getD live.length
  for (what, l) in [("first record missing", live.drop 1), ("last record missing", live.dropLast),
      ("records out of order", live[1]! :: live[0]! :: live.drop 2), ("record sent twice", live[0]! :: live),
      ("amount changed", live.set 1 changed), ("spent record added", live.take at' ++ spent :: live.drop at')] do
    rejected := rejected.push (reject what ("utxos", list l) md good l)
  let old := retained t
  let skip := t.cursor.skip
  let active := (old.flatMap (·.events)).drop (skip + 1)
  let pair := (active.find? fun e => !e.isCreate && active.any fun c => c.isCreate && decide (c.digest = e.digest)).getD default
  let newest := (active.reverse.find? (·.isCreate)).getD default
  let mut inconsistent : Array String := #[]
  for (what, change, to) in [("created again before a spent pair", false, (⟨pair.tag ||| 1, pair.digest⟩ : Event Hash48)),
      ("created twice", false, newest), ("spend in another bucket", true, ⟨pair.tag ^^^ 2, pair.digest⟩)] do
    let mut prev := t.cursor.headHash
    let mut fs : List (Frame Hash48) := []
    for (f, j) in old.zipIdx do
      let es := if change then f.events.map fun e => if e = pair then to else e else if j = 0 then f.events.set skip to else f.events
      let root := pageTree (liftH H48) es
      fs := fs ++ [⟨prev, root, es⟩]
      prev := hs.link prev es.length root
    let md := encodeMetadata { t.cursor with tailHash := prev }
    let bytes := streamOf fs
    inconsistent := inconsistent.push (obj [("block", toString target), ("case", quote what), ("commitment", quote (hex (H32 md))), ("metadata", quote (hex md)),
      ("stream", quote (hex bytes)), ("error", result (importAll (H32 md) md bytes.toArray (get live)))])
  let records := all.map fun (k, v) => obj [("txid", quote (hex (k.1.take 32))), ("index", toString (leDec (k.1.drop 32))),
    ("amount", toString v.amount), ("script_version", toString v.version), ("script", quote (hex v.script)), ("daa_score", toString v.daa),
    ("coinbase", toString v.coinbase), ("covenant_id", match v.covenant with | none => "null" | some c => quote (hex c)), ("digest", h48 (dg k v))]
  IO.print ("{\n  " ++ String.intercalate ",\n  " [
    "\"about\": \"QuHash test vectors. test-vectors.py reads this file and recomputes every value.\"",
    s!"\"initial\": \{\"tail\": {h48 start.tailHash}, \"commitment\": {quote (hex (H32 (encodeMetadata start)))}}",
    s!"\"events\": {evHex pool}", s!"\"frames\": {lines frames}", s!"\"records\": {lines records}", s!"\"blocks\": {lines blocks}",
    s!"\"sync\": {lines sync}", s!"\"rejected\": {lines rejected}", s!"\"inconsistent\": {lines inconsistent}"] ++ "\n}\n") : M Unit).run' ⟨1⟩

/-- Prints the import trace, or `test-vectors.json` if the argument is `json`. -/
def main (args : List String) : IO Unit := do
  if args = ["json"] then testVectors
  else for id in [0:160] do scenario id
