import Vectors.Common
/-! Recomputes the output of `probes/store` with the Lean definitions. Test code only. -/
open QuHash

def s4 (h : Hash48) : String := hex (h.bytes.take 4)
def curS (c : Cursor Hash48) : String :=
  s!"{d c.headHash} {d c.tailHash} {c.length} {c.frameCount} {c.skip} {c.nextSeq}"

structure Block where
  parent : Nat
  cursor : Cursor Hash48
  live : Array (UInt8 × Hash48)
  kids : Array Nat
instance : Inhabited Block := ⟨⟨0, Cursor.initial hs, #[], #[]⟩⟩

structure SM where
  frames : List (Nat × Hash48 × Frame Hash48) := []
  active : Array (Option Hash48) := #[]
  spent : List Hash48 := []
def SM.st (s : SM) : Stores Hash48 String where
  frame q t := match s.frames.find? (fun x => x.1 = q ∧ x.2.1 = t) with | some x => .ok x.2.2 | none => .error "frame"
  active q := match s.active[q]?.join with | some t => .ok t | none => .error "active"
  isSpent x := .ok (decide (x ∈ s.spent))
  missing _ := "active"

def observe (s : SM) (diff : QueueDiff Hash48) (top : Nat) (all : Array Hash48) : String :=
  let v := viewReader s.st diff ⟨fun _ => none, fun _ => none⟩
  let q := List.range (top + 2)
  let fr := q.map fun i => match v.frame i with | .ok f => s4 (hs.link f.prevTail f.events.length f.frameRoot) | .error _ => "-"
  let sp (r : Reader Hash48 String) := (all.toList.filter fun x => match r.isSpent x with | .ok b => b | .error _ => false).map s4
  let af := q.map fun i => match s.active[i]?.join with | some t => s4 t | none => "-"
  s!"{join fr} | {join (sp v)} | {join af} | {join ((all.toList.filter (fun x => x ∈ s.spent)).map s4)}"

def get {α} [Inhabited α] (what : String) (r : Res String α) : M α := do
  match r with | .ok a => pure a | .error e => IO.println s!"{what} failed {repr e}"; pure default
instance : Inhabited (QueueDiff Hash48) := ⟨QueueDiff.new 0⟩
instance : Inhabited (Update Hash48) := ⟨⟨Cursor.initial hs, none, [], []⟩⟩
instance : Inhabited (Cache Hash48) := ⟨⟨fun _ => none, fun _ => none⟩⟩

def walk (id steps mc ms : Nat) : IO Unit := (do
  let mut t : Array Block := #[default]
  let mut all : Array Hash48 := #[]
  let mut diff : QueueDiff Hash48 := QueueDiff.new 0
  let mut s : SM := {}
  let mut cand := 0
  let mut top := 0
  for n in [0:steps] do
    let op ← below 12
    if op < 6 then
      let mut live := t[cand]!.live
      let k ← below (mc + 1)
      let mut m := min (← below (ms + 1)) live.size
      if (← below 8) = 0 then m := live.size
      let mut es : Array (Event Hash48) := #[]
      for _ in [0:m] do
        let (r, l) := swapRemove live (← below live.size)
        live := l; es := es.push (ev r.1 false r.2)
      for _ in [0:k] do
        let b := (← next).toUInt8
        let x ← digest
        live := live.push (b, x); all := all.push x; es := es.push (ev b true x)
      let p := t[cand]!.cursor
      let c ← get "prefetch" (prefetch s.st diff p es.toList)
      let u ← get "apply" (apply hs (viewReader s.st diff c) p es.toList)
      diff ← get "attach" (diff.attach u.cursor u.added u.removed)
      if let some f := u.frame then
        s := { s with frames := (u.cursor.nextSeq - 1, u.cursor.tailHash, f) :: s.frames }
      top := max top u.cursor.nextSeq
      let i := t.size
      t := t.push ⟨cand, u.cursor, live, #[]⟩
      t := t.set! cand { t[cand]! with kids := t[cand]!.kids.push i }
      cand := i
      IO.println s!"store {id} {n} extend {cand} {curS t[cand]!.cursor}"
    else if op < 9 then
      if cand = 0 then continue
      let p := t[cand]!.parent
      diff ← get "detach" (diff.detach s.st t[p]!.cursor t[cand]!.cursor)
      cand := p
      IO.println s!"store {id} {n} detach {cand}"
    else if op < 11 then
      if t[cand]!.kids.isEmpty then continue
      let c := t[cand]!.kids[← below t[cand]!.kids.size]!
      diff ← get "attach_cached" (diff.attachCached s.st t[cand]!.cursor t[c]!.cursor)
      cand := c
      IO.println s!"store {id} {n} attach {cand}"
    else
      let act := applyChanges (fun i => s.active[i]?.join) diff.split (diff.split + diff.detached.length) diff.attached
      let dd := diff
      s := { s with active := (Array.range (top + 1)).map act, spent := all.toList.filter fun x => (dd.spends x).getD (decide (x ∈ s.spent)) }
      diff := QueueDiff.new t[cand]!.cursor.nextSeq
      IO.println s!"store {id} {n} commit {cand}"
    IO.println s!"store {id} {n} {observe s diff top all}"
  for i in [0:min t.size 40] do
    let j ← below t.size
    let o := match (QueueDiff.new t[i]!.cursor.nextSeq).detach s.st t[j]!.cursor t[i]!.cursor with
      | .ok _ => "ok" | .error (.read _) => "error" | .error .panic => "panic"
    IO.println s!"store {id} misuse {i} {j} {o}" : M Unit).run' ⟨(77 + id).toUInt64⟩

def main : IO Unit := do
  walk 1 300 4 4
  walk 2 300 1 2
  walk 3 250 12 8
  walk 4 200 40 30
  walk 5 400 2 3
