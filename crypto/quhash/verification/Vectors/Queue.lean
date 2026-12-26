import Vectors.Common
/-! Recomputes the output of `probes/queue` with the Lean definitions. Test code only. -/
open QuHash

def walk (id seed blocks mc ms : Nat) : IO Unit := (do
  let mut live : Array (UInt8 × Hash48) := #[]
  let mut st : Store := {}
  let mut c := Cursor.initial hs
  if seed > 0 then
    for _ in [0:seed] do
      let b := (← next).toUInt8
      live := live.push (b, ← digest)
    match (seeded hs (live.toList.map fun r => ev r.1 true r.2) : Res String _) with
    | .ok u => IO.println s!"walk {id} seed {show' u}"; c := u.cursor; st := { st with frames := u.frame.toList.toArray }
    | .error _ => IO.println "seed error"
  for n in [0:blocks] do
    let style ← below 10
    let mut k ← below (mc + 1)
    let mut s := min (← below (ms + 1)) live.size
    if style = 0 then k := 0
    if style = 1 then s := 0
    if style = 2 then k := 0; s := live.size
    let mut es : Array (Event Hash48) := #[]
    for _ in [0:s] do
      let i ← below live.size
      let (r, l) := swapRemove live i
      live := l; es := es.push (ev r.1 false r.2)
    for _ in [0:k] do
      let b := (← next).toUInt8
      let x ← digest
      live := live.push (b, x); es := es.push (ev b true x)
    for t in [0:es.size - 1] do
      let i := es.size - 1 - t
      let j ← below (i + 1)
      let x := es[i]!; es := (es.set! i es[j]!).set! j x
    if n % 4 = 3 then
      let mut bad := es
      for _ in [0:1 + (← below 4)] do
        let what ← below 4
        let b := (← next).toUInt8
        if what = 0 ∨ bad.isEmpty then bad := bad.push (ev b false (← digest))
        else
          let e := bad[← below bad.size]!
          bad := bad.push (if what = 1 then e else ev b (what = 2) e.digest)
      match run st c bad.toList with
      | .ok u => IO.println s!"walk {id} {n} bad {show' u}"
      | .error e => IO.println s!"walk {id} {n} bad error {e}"
    match run st c es.toList with
    | .error e => IO.println s!"walk {id} {n} error {e}"
    | .ok u =>
      IO.println s!"walk {id} {n} {show' u}"
      c := u.cursor
      st := { frames := st.frames ++ u.frame.toList.toArray, spent := (st.spent.filter (fun x => decide (x ∉ u.removed))) ++ u.added }
    if n % 16 = 5 then
      let w ← (do match ← below 5 with
        | 0 => pure { c with skip := 1000000 } | 1 => pure { c with length := U64 - 1 } | 2 => pure { c with frameCount := c.nextSeq + 1 }
        | 3 => pure { c with headHash := ← digest } | _ => pure { c with nextSeq := U64 - 1 })
      match run st w es.toList with
      | .ok u => IO.println s!"walk {id} {n} cursor {show' u}"
      | .error e => IO.println s!"walk {id} {n} cursor error {e}"
    if n % 8 = 7 then
      let meta' := encodeMetadata c
      match openCursor H32 meta' (H32 (encodeMetadata c)) with
      | none => IO.println "open failed"
      | some o =>
        IO.println s!"walk {id} {n} meta {hex (meta'.drop 96)} {cur o}"
        let bytes := (encStream (st.frames.extract (c.nextSeq - c.frameCount) c.nextSeq).toList).toArray
        feedAll s!"wire {id} {n}" o bytes 1048576 200
        for v in [0:9] do
          let mut b := bytes
          let mut max := 1048576
          let mut oc := o
          if v < 3 ∧ !b.isEmpty then
            let i ← below b.size
            b := b.set! i (b[i]! ^^^ ((1 : UInt8) <<< (← below 8).toUInt8))
          if v = 3 then b := b.push 7
          if v = 4 then max := ← below 8
          if v = 5 then
            match ← below 4 with
            | 0 => oc := { oc with skip := oc.skip + 1 } | 1 => oc := { oc with length := oc.length + 1 }
            | 2 => oc := { oc with frameCount := oc.frameCount + 1 } | _ => oc := { oc with length := oc.length - 1 }
            oc := { oc with nextSeq := oc.frameCount }
          if v = 6 then
            let j ← below (oc.length + 1)
            oc := { oc with length := oc.length - j, skip := oc.skip + j }
          if v = 7 then oc := { oc with headHash := ← digest }
          if v = 8 then
            let j := oc.length - (← below (min oc.length 2 + 1))
            oc := { oc with length := oc.length - j, skip := oc.skip + j }
          feedAll s!"wire {id} {n} v{v}" oc b max 4000 : M Unit).run' ⟨(1000 + id).toUInt64⟩

/-- `layouts` of the probe. -/
def layouts : M Unit := do
  IO.println "size 120 104 49"
  for i in [0:60] do
    let x := (← next).toNat
    let length := x >>> (1 + (← below 63))
    let frameCount := 1 + (← below (max length 1))
    let x := (← next).toNat
    let skip := x >>> (1 + (← below 63))
    let c : Cursor Hash48 := ⟨← digest, ← digest, length, frameCount, skip, (← next).toNat⟩
    let m := encodeMetadata c
    IO.println s!"metadata {i} {hex m}"
    for n in [0, 48, 119, 120, 121, 128, 240] do
      let o := openCursor H32 ((m ++ List.replicate 120 0).take n) (H32 m)
      IO.println s!"metadata {i} {n} {match o with | none => "-" | some c => cur c}"
    let prev ← digest
    let root ← digest
    let count := #[0, 1, 255, 256, 70000][← below 5]!
    IO.println s!"link {i} {hex (encodeLink ⟨prev, root, List.replicate count ⟨1, root⟩⟩)}"
    let count ← if (← below 8) = 0 then pure 0 else (do let x := (← next).toNat; pure (x >>> (← below 64)))
    let l := prev.bytes ++ u64le count ++ root.bytes ++ List.replicate 104 0
    for n in [0, 48, 103, 104, 105, 112, 208] do
      let o := openLink H48 (l.take n) (hs.link prev count root)
      IO.println s!"link {i} {n} {match o with | none => "-" | some (p, n, r) => s!"{hex p.bytes} {n} {hex r.bytes}"}"
  let mut b : Bytes := []
  for _ in [0:200] do b := b ++ [(← next).toUInt8]
  for n in [0:201] do
    let es := match decEvents (b.take n) with
      | none => " -"
      | some es => String.join (es.map fun (e : Event Hash48) => s!" {e.tag}:{hex e.digest.bytes}")
    IO.println s!"events {n}{es}"

def main : IO Unit := do
  (do
    IO.println s!"init {cur (Cursor.initial hs)}"
    for n in List.range 200 ++ [255, 256, 257, 319, 320, 321, 511, 512, 513, 1000, 1025] do
      let mut es : Array (Event Hash48) := #[]
      for _ in [0:n] do
        let b := (← next).toUInt8
        let k := (← next) &&& 1 == 1
        es := es.push (ev b k (← digest))
      IO.println s!"root {n} {match frameRoot hs es.toList with | none => "-" | some h => hex h.bytes}"
    for i in [0:400] do
      let a ← digest
      let b ← if (← below 2) = 0 then pure a else digest
      let length ← below 4
      let frameCount ← below 3
      let skip ← if (← below 8) = 0 then (do pure (U64 - 1 - (← below 3))) else below 3
      let c : Cursor Hash48 := ⟨a, b, length, frameCount, skip, 9⟩
      let mut m := (encodeMetadata c).toArray
      let cm := H32 (encodeMetadata c)
      match ← below 6 with
      | 0 => let j ← below 120; m := m.set! j (m[j]! ^^^ 1)
      | 1 => m := m.pop
      | _ => pure ()
      IO.println s!"open {i} {match openCursor H32 m.toList cm with | none => "-" | some c => cur c}"
    let mut h : Hist := fun _ => 0
    for i in [0:300] do
      let b := (← next).toUInt8 >>> 1
      let n := b.toNat
      let old := h
      if (← below 3) = 0 then
        IO.println s!"hist {i} inc {n} {tagOf b true}"
        h := fun x => if x = n then old x + 1 else old x
      else
        IO.println s!"hist {i} dec {n} {tagOf b false} {decide (h n ≠ 0)}"
        h := fun x => if x = n then old x - 1 else old x
      let x ← below 129
      let y ← below 129
      let g := h
      let tab := (Array.range 129).map g
      h := fun x => tab.getD x 0
      IO.println s!"hist {i} {opt (firstNonempty h)} {rangeEmpty h (min x y) (max x y)} {rangeEmpty h 0 128}" : M Unit).run' ⟨1⟩
  layouts.run' ⟨2⟩
  walk 1 0 200 6 6
  walk 2 0 120 30 20
  walk 3 150 80 3 12
  walk 4 5 200 2 2
  walk 5 300 40 90 70
  walk 6 1 150 1 3
