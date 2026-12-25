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
        let idx := dgs.toList.map fun x => match dbn.idx x with | none => "-" | some .paired => "P" | some (.unmatched t) => hex [t]
        let spent := String.join (dgs.toList.map fun x => if dbn.spent x then "1" else "0")
        let tails := (List.range (top + 1)).map fun s => match dbn.active s with | none => "-" | some t => hex (t.bytes.take 4)
        let ut := String.join (all.toList.map fun r => match dbn.utxo r.1 with | none => "0" | some v => if v = r.2 then "1" else "?")
        IO.println s!"  {cp.pos.verified} [{join hist}] {String.join idx} | {spent} | {join tails} | {ut}"
    if done then break : M Unit).run' ⟨(900 + id).toUInt64⟩

def main : IO Unit := do
  for id in [0:160] do scenario id
