import QuHash
/-! Test code only: BLAKE2b, the shared generator, printing. -/
open QuHash

def iv : Array UInt64 := #[0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
def sigma : Array (Array Nat) := #[
  #[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15], #[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3], #[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  #[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8], #[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13], #[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  #[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11], #[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10], #[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  #[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0], #[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15], #[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3]]
def rotr (x : UInt64) (n : UInt64) : UInt64 := (x >>> n) ||| (x <<< (64 - n))
def word (b : ByteArray) (i : Nat) : UInt64 := Id.run do
  let mut w : UInt64 := 0
  for j in [0:8] do w := w ||| ((b.get! (i + j)).toUInt64 <<< (8 * j).toUInt64)
  return w
def compress (h : Array UInt64) (b : ByteArray) (off t : Nat) (last : Bool) : Array UInt64 := Id.run do
  let m := (Array.range 16).map fun i => word b (off + 8 * i)
  let mut v := h ++ iv
  v := v.set! 12 (v[12]! ^^^ t.toUInt64)
  if last then v := v.set! 14 (v[14]! ^^^ 0xffffffffffffffff)
  let g := fun (v : Array UInt64) (a b c d : Nat) (x y : UInt64) => Id.run do
    let mut v := v
    v := v.set! a (v[a]! + v[b]! + x); v := v.set! d (rotr (v[d]! ^^^ v[a]!) 32)
    v := v.set! c (v[c]! + v[d]!); v := v.set! b (rotr (v[b]! ^^^ v[c]!) 24)
    v := v.set! a (v[a]! + v[b]! + y); v := v.set! d (rotr (v[d]! ^^^ v[a]!) 16)
    v := v.set! c (v[c]! + v[d]!); v := v.set! b (rotr (v[b]! ^^^ v[c]!) 63)
    return v
  for r in [0:12] do
    let s := sigma[r]!
    v := g v 0 4 8 12 m[s[0]!]! m[s[1]!]!; v := g v 1 5 9 13 m[s[2]!]! m[s[3]!]!
    v := g v 2 6 10 14 m[s[4]!]! m[s[5]!]!; v := g v 3 7 11 15 m[s[6]!]! m[s[7]!]!
    v := g v 0 5 10 15 m[s[8]!]! m[s[9]!]!; v := g v 1 6 11 12 m[s[10]!]! m[s[11]!]!
    v := g v 2 7 8 13 m[s[12]!]! m[s[13]!]!; v := g v 3 4 9 14 m[s[14]!]! m[s[15]!]!
  return (Array.range 8).map fun i => h[i]! ^^^ v[i]! ^^^ v[i + 8]!
def pad (l : List UInt8) (n : Nat) : List UInt8 := l ++ List.replicate (n - l.length) 0
def blake (out : Nat) (key personal : List UInt8) (msg : List UInt8) : List UInt8 := Id.run do
  let p : ByteArray := ⟨(pad personal 16).toArray⟩
  let mut h := iv
  h := h.set! 0 (h[0]! ^^^ ((0x01010000 : UInt64) ||| (key.length.toUInt64 <<< 8) ||| out.toUInt64))
  h := h.set! 6 (h[6]! ^^^ word p 0); h := h.set! 7 (h[7]! ^^^ word p 8)
  let data := if key = [] then msg else pad key 128 ++ msg
  let len := data.length
  let blocks := if len = 0 then 1 else (len + 127) / 128
  let b : ByteArray := ⟨(pad data (128 * blocks)).toArray⟩
  for i in [0:blocks] do
    let last := i + 1 = blocks
    h := compress h b (128 * i) (if last then len else 128 * (i + 1)) last
  return (h.toList.flatMap fun w => (List.range 8).map fun j => (w >>> (8 * j).toUInt64).toUInt8).take out

def str (s : String) : List UInt8 := s.toUTF8.toList
def mk48 (l : List UInt8) : Hash48 := if h : l.length = 48 then ⟨l, h⟩ else ⟨List.replicate 48 0, by simp⟩
instance : Inhabited Hash48 := ⟨mk48 []⟩
instance : Inhabited (Event Hash48) := ⟨⟨0, default⟩⟩
def H48 (dom : Dom) (b : Bytes) : Hash48 :=
  let p := match dom with | .init => "QuHashInit" | .page => "QuHashPage" | .node => "QuHashNode" | .link => "QuHashLinkFrame"
  mk48 (blake 48 [] (str p) b)
def H32 (b : Bytes) : Bytes := blake 32 (str "QuHashRoot") [] b
def hs : Hashes Hash48 := Hs H48

structure Rng where
  s : UInt64
abbrev M := StateT Rng IO
def next : M UInt64 := do
  let s := (← get).s + 0x9E3779B97F4A7C15
  set (⟨s⟩ : Rng)
  let z := (s ^^^ (s >>> 30)) * 0xBF58476D1CE4E5B9
  let z := (z ^^^ (z >>> 27)) * 0x94D049BB133111EB
  return z ^^^ (z >>> 31)
def below (n : Nat) : M Nat := return (← next).toNat % n
def digest : M Hash48 := do
  let mut l : Bytes := []
  for _ in [0:6] do l := l ++ u64le (← next).toNat
  return mk48 l

def hexd (n : Nat) : Char := if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)
def hex (b : Bytes) : String := String.ofList (b.flatMap fun x => [hexd (x.toNat / 16), hexd (x.toNat % 16)])
def d (h : Hash48) : String := hex (h.bytes.take 12)
def ev (b : UInt8) (create : Bool) (x : Hash48) : Event Hash48 := ⟨tagOf (b >>> 1) create, x⟩
def cur (c : Cursor Hash48) : String :=
  s!"{d c.headHash} {d c.tailHash} {c.length} {c.frameCount} {c.skip} {c.nextSeq} {hex (H32 (encodeMetadata c))}"
def join (l : List String) : String := String.intercalate "," l
def show' (u : Update Hash48) : String :=
  let f := match u.frame with | none => "-" | some f => s!"{d f.prevTail} {d f.frameRoot} {f.events.length}"
  s!"{cur u.cursor} | {f} | +{join ((u.added.map d).mergeSort (fun a b => decide (a ≤ b)))} | -{join (u.removed.map d)}"

structure Store where
  frames : Array (Frame Hash48) := #[]
  spent : List Hash48 := []
def Store.reader (s : Store) : Reader Hash48 String where
  frame i := match s.frames[i]? with | some f => .ok f | none => .error s!"missing {i}"
  isSpent x := .ok (decide (x ∈ s.spent))
def run (s : Store) (c : Cursor Hash48) (es : List (Event Hash48)) : Except String (Update Hash48) :=
  match apply hs s.reader c es with
  | .ok u => .ok u | .error .panic => .error "panic" | .error (.read e) => .error e

def opt (o : Option Nat) : String := match o with | none => "None" | some n => s!"Some({n})"
def cutAt (b : Array UInt8) (i n : Nat) : Bytes := (b.extract i (i + n)).toList

/-- the loop of `append_queue`, one read at a time -/
partial def reads (name : String) (max : Nat) (dec : Decoder) (pos : Position) (chunk : Bytes) : IO (Option (Decoder × Position)) := do
  if chunk.isEmpty then return some (dec, pos)
  match Decoder.read H48 max dec chunk pos with
  | .error .panic => IO.println s!"{name} error panic"; return none
  | .error (.read e) => IO.println s!"{name} error {e}"; return none
  | .ok (v, dec, rest, pos) =>
    if let some f := v then
      IO.println s!"{name} frame {f.seq} {d f.tail} {f.skip} {f.frame.events.length} {d (pageTree (liftH H48) f.frame.events)} | {opt pos.remainingBytes} {pos.complete}"
    reads name max dec pos rest
def feedAll (name : String) (c : Cursor Hash48) (bytes : Array UInt8) (max step : Nat) : M Unit := do
  match (Position.new c : R Position) with
  | .error _ => IO.println s!"{name} start panic"
  | .ok p =>
    let mut pos := p
    let mut dec : Decoder := ⟨[], none⟩
    let mut i := 0
    IO.println s!"{name} start {opt pos.remainingBytes}"
    while i < bytes.size do
      let n := min (1 + (← below step)) (bytes.size - i)
      match ← reads name max dec pos (cutAt bytes i n) with
      | none => return
      | some (a, b) => dec := a; pos := b
      i := i + n
    IO.println s!"{name} end {opt pos.remainingBytes} {pos.complete}"

def swapRemove {α} [Inhabited α] (a : Array α) (i : Nat) : α × Array α := (a[i]!, (a.set! i a.back!).pop)

