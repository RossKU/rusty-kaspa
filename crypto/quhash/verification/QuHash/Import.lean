import QuHash.Index
/-!
The import state machine, consensus/src/consensus/quhash_import.rs.

The database is a record of maps. Every operation performs at most one atomic batch, except `finish`, whose two batches
and the multi-write installation between them are separate steps. A crash, a disconnect or an error drops the in-memory
import and keeps the database, exactly as `protocol/flows/src/ibd/quhash.rs` does by moving the import into each worker.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

/-- What the import is parameterised by. `dg` is `hash_utxo`; `lt` compares `UtxoKey::as_ref` slices; `kb` is their first byte. -/
structure Env (Q K V : Type) where
  H48 : Dom → Bytes → Hash48
  H32 : Bytes → Q
  dg : K → V → Hash48
  kb : K → UInt8
  lt : K → K → Bool
  com : Q
  maxEv : Nat

def Env.bk (E : Env Q K V) (k : K) : Nat := (E.kb k >>> 1).toNat

/-- `lt` is a strict total order whose most significant part is the first byte. -/
structure KeyOrder (E : Env Q K V) : Prop where
  irrefl : ∀ a, E.lt a a = false
  trans : ∀ a b c, E.lt a b = true → E.lt b c = true → E.lt a c = true
  total : ∀ a b, a = b ∨ E.lt a b = true ∨ E.lt b a = true
  mono : ∀ a b, E.lt a b = true → E.bk a ≤ E.bk b

/-- quhash_import.rs:42 `Checkpoint`. `point` is the pruning point in question: `open` ignores any other checkpoint. -/
structure Ckpt where
  pos : Position
  hist : Hist

structure DB (K V : Type) where
  idx : Hash48 → Option Entry
  cp : Option Ckpt
  spent : Hash48 → Bool
  frames : Nat → Hash48 → Option (Frame Hash48)
  active : Nat → Option Hash48
  utxo : K → Option V
  cursor : Option (Cursor Hash48)
  virt : K → Option V
  stable : Bool

/-- quhash_import.rs:174 `Import`, the fields that change -/
structure Imp (K : Type) where
  cp : Option Ckpt
  dec : Decoder
  left : Nat
  range : Option Nat
  last : Option K
  resume : Option Nat

def firstNonempty (h : Hist) : Option Nat := (List.range 128).find? (fun b => decide (h b ≠ 0))
/-- lib.rs `is_range_empty` for `b ≤ 128` -/
def rangeEmpty (h : Hist) (a b : Nat) : Bool := (List.range b).all (fun i => decide (i < a) || decide (h i = 0))

theorem rangeEmpty_iff {h : Hist} {a b} : rangeEmpty h a b = true ↔ ∀ i, a ≤ i → i < b → h i = 0 := by
  simp only [rangeEmpty, List.all_eq_true, List.mem_range, Bool.or_eq_true, decide_eq_true_eq]
  constructor
  · intro H i h1 h2; rcases H i h2 with h | h <;> omega
  · intro H i h2; by_cases h : i < a
    · exact .inl h
    · exact .inr (H i (by omega) h2)

theorem firstNonempty_none {h : Hist} : firstNonempty h = none ↔ ∀ i, i < 128 → h i = 0 := by
  simp [firstNonempty, List.find?_eq_none]
theorem firstNonempty_some {h : Hist} {b} (hb : firstNonempty h = some b) : b < 128 ∧ h b ≠ 0 ∧ ∀ i, i < b → h i = 0 := by
  unfold firstNonempty at hb
  rw [List.find?_range_eq_some] at hb
  obtain ⟨h1, h2, h3⟩ := hb
  exact ⟨by simpa using h2, by simpa using h1, fun i hi => by simpa using h3 i hi⟩

/-- quhash_import.rs:49 -/
def Ckpt.firstIncomplete (cp : Ckpt) : Option Nat := if cp.pos.complete then firstNonempty cp.hist else none

/-- quhash_import.rs:189 `open`: requires an unstable flag; a fresh decoder, no range. -/
def openImp (db : DB K V) : Imp K := ⟨db.cp, ⟨[], none⟩, 0, none, none, db.cp.bind Ckpt.firstIncomplete⟩

/-- quhash_import.rs:228 the batch of `start` -/
def startDB (db : DB K V) (cp : Ckpt) : DB K V :=
  { db with idx := fun _ => none, cp := some cp, spent := fun _ => false, frames := fun _ _ => none, active := fun _ => none,
            utxo := fun _ => none, cursor := none }

/-- quhash_import.rs:281 `begin_queue` -/
def beginQueue (E : Env Q K V) (md : Bytes) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match openCursor E.H32 md E.com with
  | none => (db, .error (.read "cursor does not open the pruning-point commitment"))
  | some c =>
    let r : DB K V × R (Imp K) := match im.cp with
      | some _ => (db, .ok im)
      | none => match (Position.new c : R Position) with
        | .error e => (db, .error e)
        | .ok p => match p.remainingBytes with
          | none => (db, .error (.read "queue length overflow"))
          | some _ => (startDB db ⟨p, fun _ => 0⟩, .ok { im with cp := some ⟨p, fun _ => 0⟩ })
    match r with
    | (db, .error e) => (db, .error e)
    | (db, .ok im) => match im.cp with
      | none => (db, .error .panic)
      | some cp => match cp.pos.remainingBytes with
        | none => (db, .error (.read "queue length overflow"))
        | some n => (db, .ok { im with dec := ⟨[], none⟩, left := n })

/-- `insert_batch(..).idempotent()`: an existing row is kept -/
def insFrame (fr : Nat → Hash48 → Option (Frame Hash48)) (v : VFrame) : Nat → Hash48 → Option (Frame Hash48) :=
  fun s t => if s = v.seq ∧ t = v.tail then (fr s t).or (some v.frame) else fr s t
def insTail (a : Nat → Option Hash48) (v : VFrame) : Nat → Option Hash48 := fun s => if s = v.seq then some v.tail else a s

/-- quhash_import.rs:241 `commit_frames` -/
def commitFrames (db : DB K V) (cp : Ckpt) (out : List VFrame) : R (DB K V × Ckpt) :=
  if out.any (fun v => decide (v.skip > v.frame.events.length)) then .error .panic else
  match recordEvents db.idx cp.hist (out.map fun v => v.frame.events.drop v.skip) with
  | .error e => .error e
  | .ok (pending, hist) =>
    .ok ({ db with idx := fun x => (pending x).or (db.idx x), spent := fun x => decide (pending x = some .paired) || db.spent x,
                   frames := out.foldl insFrame db.frames, active := out.foldl insTail db.active, cp := some ⟨cp.pos, hist⟩ }, ⟨cp.pos, hist⟩)

/-- quhash_import.rs:293 `append_queue` -/
def appendQueue (E : Env Q K V) (chunk : Bytes) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  if im.left < chunk.length then (db, .error (.read "queue exceeds expected length")) else
  match im.cp with
  | none => (db, .error (.read "missing cursor"))
  | some cp =>
    match feed E.H48 E.maxEv chunk.length ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ chunk with
    | .error e => (db, .error e)
    | .ok s =>
      if s.pos.complete ≠ decide (im.left - chunk.length = 0) then (db, .error (.read "queue ended at the wrong byte offset")) else
      if s.out = [] then (db, .ok { im with dec := ⟨s.bytes, s.pending⟩, left := im.left - chunk.length }) else
      match commitFrames db ⟨s.pos, cp.hist⟩ s.out with
      | .error e => (db, .error e)
      | .ok (db', cp') => (db', .ok { im with dec := ⟨s.bytes, s.pending⟩, left := im.left - chunk.length, cp := some cp' })

/-- quhash_import.rs:317 `begin_utxo_range`; `none` ends the loop of the flow -/
def beginRange (im : Imp K) : Option (Imp K) :=
  match im.cp.bind Ckpt.firstIncomplete with
  | none => none
  | some _ => some { im with last := none, range := some (im.resume.getD 0) }

structure US (K V : Type) where
  hist : Hist
  last : Option K
  cur : Nat
  acc : List (K × V)

/-- One iteration of the loop of `append_utxos`. All reads go to the database, not to the batch. -/
def ustep (E : Env Q K V) (db : DB K V) (start : Nat) (resume : Option Nat) (s : US K V) (r : K × V) : R (US K V) :=
  let b := E.bk r.1
  if ¬(start ≤ b ∧ b < 128) ∨ s.last.any (fun p => !E.lt p r.1) then .error (.read "UTXO out of range or out of order") else
  if b < s.cur then .error .panic else -- slice `current..b`
  if ¬ rangeEmpty s.hist s.cur b then .error (.read "omitted UTXO in an earlier bucket") else
  let fresh : R (US K V) :=
    if db.idx (E.dg r.1 r.2) ≠ some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) then .error (.read "unexpected UTXO") else
    if s.hist b = 0 then .error (.read "too many UTXOs in bucket") else
    .ok ⟨fun i => if i = b then s.hist i - 1 else s.hist i, some r.1, b, s.acc ++ [r]⟩
  if resume = some b then
    match db.utxo r.1 with
    | some v => if v ≠ r.2 then .error (.read "conflicting UTXO on retry") else .ok ⟨s.hist, some r.1, b, s.acc⟩
    | none => fresh
  else fresh

def putAll (u : K → Option V) (acc : List (K × V)) : K → Option V :=
  acc.foldl (fun u r k => if k = r.1 then some r.2 else u k) u

/-- quhash_import.rs:327 `append_utxos` -/
def appendUtxos (E : Env Q K V) (records : List (K × V)) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match im.range with
  | none => (db, .error (.read "no active UTXO range"))
  | some start => match im.cp with
    | none => (db, .error .panic)
    | some cp => match records.foldlM (ustep E db start im.resume) ⟨cp.hist, im.last, (im.last.map E.bk).getD start, []⟩ with
      | .error e => (db, .error e)
      | .ok s =>
        ({ db with idx := fun x => if x ∈ s.acc.map (fun r => E.dg r.1 r.2) then none else db.idx x, utxo := putAll db.utxo s.acc,
                   cp := some ⟨cp.pos, s.hist⟩ }, .ok { im with last := s.last, cp := some ⟨cp.pos, s.hist⟩ })

/-- quhash_import.rs:373 `end_utxo_range` -/
def endRange (im : Imp K) : R (Imp K) :=
  match im.range with
  | none => .error (.read "no active UTXO range")
  | some start => match im.cp with
    | none => .error .panic
    | some cp => if rangeEmpty cp.hist start 128 then .ok { im with range := none } else .error (.read "incomplete UTXO range")

/-- quhash_import.rs:382 `finish`, its checks and first batch -/
def finishA (E : Env Q K V) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match im.cp with
  | none => (db, .error (.read "missing cursor"))
  | some cp =>
    if cp.pos.complete = false ∨ im.range ≠ none ∨ rangeEmpty cp.hist 0 128 = false then (db, .error (.read "incomplete snapshot")) else
    let cur := db.cursor.or (some cp.pos.cursor)
    -- processor.rs:1691: the installed cursor must match the header
    if cur.any (fun c => decide (E.H32 (encodeMetadata c) = E.com)) then ({ db with cursor := cur }, .ok im)
    else ({ db with cursor := cur }, .error (.read "pruning-point queue does not match its header"))

/-- `import_quhash_pruning_point` copies the set to virtual; then the last batch of `finish`. -/
def finishB (db : DB K V) : DB K V := { db with virt := db.utxo, idx := fun _ => none, cp := none, stable := true }

/-- The database and the import in progress. -/
structure Sys (K V : Type) where
  db : DB K V
  im : Option (Imp K)

/-- What an operation leaves behind: on an error the import is dropped. -/
def after (r : DB K V × R (Imp K)) : Sys K V := ⟨r.1, match r.2 with | .ok im => some im | .error _ => none⟩

inductive Step (E : Env Q K V) : Sys K V → Sys K V → Prop
  /-- a crash, a disconnect or a failed operation, at any batch boundary -/
  | crash {db im} : Step E ⟨db, im⟩ ⟨db, none⟩
  | open {db} : db.stable = false → Step E ⟨db, none⟩ ⟨db, some (openImp db)⟩
  | beginQueue {db im} (md) : Step E ⟨db, some im⟩ (after (beginQueue E md db im))
  | appendQueue {db im} (chunk) : Step E ⟨db, some im⟩ (after (appendQueue E chunk db im))
  /-- the flow opens a range only when none is open -/
  | beginRange {db im im'} : im.range = none → beginRange im = some im' → Step E ⟨db, some im⟩ ⟨db, some im'⟩
  | appendUtxos {db im} (records) : Step E ⟨db, some im⟩ (after (appendUtxos E records db im))
  | endRange {db im} : Step E ⟨db, some im⟩ (after (db, endRange im))
  /-- a crash inside `finish` after its first batch: virtual's copy may be in any state -/
  | finishCrash {db im} (g : K → Option V) : Step E ⟨db, some im⟩ ⟨{ (finishA E db im).1 with virt := g }, none⟩
  | finish {db im im'} : (finishA E db im).2 = .ok im' → Step E ⟨db, some im⟩ ⟨finishB (finishA E db im).1, none⟩

inductive Reach (E : Env Q K V) (db0 : DB K V) : Sys K V → Prop
  | start : Reach E db0 ⟨db0, none⟩
  | step {s s'} : Reach E db0 s → Step E s s' → Reach E db0 s'

/-! ## The invariant -/

/-- Two different UTXO records with one digest. -/
def RecCollision (E : Env Q K V) : Prop := ∃ a b : K × V, a ≠ b ∧ E.dg a.1 a.2 = E.dg b.1 b.2

/-- The active events of the frames verified so far. -/
def acts (c : Cursor Hash48) (got : List (Frame Hash48)) : List (Event Hash48) := if got.length = c.frameCount then active c got else flat got

/-- Frames `got` (oldest first) are stored, ending at ordinal `c.frameCount`. -/
structure Stored (E : Env Q K V) (db : DB K V) (c : Cursor Hash48) (got : List (Frame Hash48)) : Prop where
  row : ∀ i f, got[i]? = some f → db.active (c.frameCount - got.length + i) = some ((Hs E.H48).link f.prevTail f.events.length f.frameRoot) ∧
    db.frames (c.frameCount - got.length + i) ((Hs E.H48).link f.prevTail f.events.length f.frameRoot) = some f
  lowF : ∀ s t, s < c.frameCount - got.length → db.frames s t = none
  low : ∀ s, s < c.frameCount - got.length → db.active s = none
  high : ∀ s, c.frameCount ≤ s → db.active s = none

/-- The consumed records `W`. -/
structure Used (E : Env Q K V) (db : DB K V) (hist : Hist) (A : List (Event Hash48)) (W : List (K × V)) : Prop where
  utxo : ∀ k v, db.utxo k = some v ↔ (k, v) ∈ W
  keys : (W.map Prod.fst).Nodup
  dn : (W.map (fun r => E.dg r.1 r.2)).Nodup
  live : ∀ r ∈ W, idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true))
  idx : ∀ x, db.idx x = if x ∈ W.map (fun r => E.dg r.1 r.2) then none else idxOf A x
  cntEq : ∀ b, hist b = cnt A (W.map (fun r => E.dg r.1 r.2)) b
  scan : ∀ r ∈ W, ∀ b, b < E.bk r.1 → hist b = 0

/-- The durable state under a checkpoint. -/
structure Inv (E : Env Q K V) (db : DB K V) (cp : Ckpt) (c : Cursor Hash48) (got : List (Frame Hash48)) (W : List (K × V)) : Prop where
  com : E.H32 (encodeMetadata c) = E.com
  opened : Opened c
  pos : PosInv E.H48 c cp.pos got
  stored : Stored E db c got
  good : Good (acts c got)
  bucket : SameBucket (acts c got)
  spent : ∀ x, db.spent x = true ↔ idxOf (acts c got) x = some .paired
  cursor : db.cursor = none ∨ db.cursor = some c
  used : Used E db cp.hist (acts c got) W
  early : cp.pos.complete = false → W = []

/-- The import in memory against the checkpoint. -/
structure Mem (E : Env Q K V) (im : Imp K) (cp : Ckpt) (c : Cursor Hash48) (got : List (Frame Hash48)) (W : List (K × V)) : Prop where
  hcp : im.cp = some cp
  dec : SInv E.H48 c ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ got
  left : im.left + partialBytes ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ = restBytes c cp.pos ∨ (im.left = 0 ∧ im.dec = ⟨[], none⟩)
  /-- the resume bucket is fixed; everything below it is done -/
  resume : ∀ b0 ∈ im.resume, b0 < 128 ∧ (∀ i, i < b0 → cp.hist i = 0) ∧ cp.pos.complete = true
  /-- no range was opened yet, or the only one has been closed -/
  idle : im.range = none → (∀ i, i < 128 → cp.hist i = 0) ∧ cp.pos.complete = true ∨ (im.last = none ∧ ∀ r ∈ W, ∃ b0 ∈ im.resume, E.bk r.1 ≤ b0)
  run : ∀ start ∈ im.range, cp.pos.complete = true ∧ start = im.resume.getD 0 ∧ (∀ i, i < (im.last.map E.bk).getD start → cp.hist i = 0) ∧
    (∀ l ∈ im.last, start ≤ E.bk l) ∧
    ∀ r ∈ W, (∃ b0 ∈ im.resume, E.bk r.1 ≤ b0) ∨ ∃ l ∈ im.last, r.1 = l ∨ E.lt r.1 l = true

/-- A finished import. -/
structure Done (E : Env Q K V) (db : DB K V) (c : Cursor Hash48) (got : List (Frame Hash48)) : Prop where
  com : E.H32 (encodeMetadata c) = E.com
  cwf : CWF (Hs E.H48) c got
  seq : c.nextSeq = c.frameCount
  stored : Stored E db c got
  good : Good (active c got)
  bucket : SameBucket (active c got)
  spent : SpentSet db.spent (active c got)
  cursor : db.cursor = some c
  live : ∀ k v, db.utxo k = some v → E.dg k v ∈ QuHash.live (active c got)
  all : ∀ x, x ∈ QuHash.live (active c got) → ∃ k v, db.utxo k = some v ∧ E.dg k v = x
  virt : db.virt = db.utxo

def SysInv (E : Env Q K V) (s : Sys K V) : Prop :=
  RecCollision E ∨
  (s.db.stable = true ∧ s.im = none ∧ ∃ c got, Done E s.db c got) ∨
  (s.db.stable = false ∧ s.db.cp = none ∧ ∀ im ∈ s.im, im = ⟨none, ⟨[], none⟩, 0, none, none, none⟩) ∨
  (s.db.stable = false ∧ ∃ cp c got W, s.db.cp = some cp ∧ Inv E s.db cp c got W ∧ ∀ im ∈ s.im, Mem E im cp c got W)

/-! ## Queue frames -/

theorem PosInv.unique {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {p q got} (h : PosInv H48 c p got) (h' : PosInv H48 c q got) : p = q := by
  have e1 : p.expectedTail = q.expectedTail := by
    have a := h.chain; have b := h'.chain
    cases got with
    | nil => exact Eq.trans a (Eq.symm b)
    | cons f fs => exact a.1.symm.trans b.1
  have h1 := h.cur; have h2 := h'.cur; have h3 := h.ver; have h4 := h'.ver; have h5 := h.cnt; have h6 := h'.cnt
  have e2 : p.remaining = q.remaining := by omega
  cases p; cases q; simp_all

theorem PosInv.complete_iff {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {p got} (h : PosInv H48 c p got) :
    p.complete = true ↔ got.length = c.frameCount := by simp [Position.complete, h.ver, h.cur]

theorem acts_cons {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {got p} {v : VFrame} (o : VOk H48 c got v)
    (h : PosInv H48 c p (v.frame :: got)) : v.skip ≤ v.frame.events.length ∧
    acts c (v.frame :: got) = v.frame.events.drop v.skip ++ acts c got := by
  have h1 := o.lt; have h2 := o.skip
  unfold acts
  rw [ite_eq_right (by omega : ¬ got.length = c.frameCount)]
  by_cases h3 : got.length + 1 = c.frameCount
  · rw [ite_eq_left h3] at h2
    have h4 := (h.done (by simpa using h3)).2.2 v.frame (by simp)
    rw [ite_eq_left (by simpa using h3)]
    refine ⟨by omega, ?_⟩
    simp only [active, flat, List.map_cons, List.flatten_cons, h2]
    rw [List.drop_append_of_le_length (by omega)]
  · rw [ite_eq_right h3] at h2
    rw [ite_eq_right (by simpa using h3), h2]
    exact ⟨by omega, by simp [flat]⟩

/-- Every prefix of a verified sequence has its own position. -/
theorem VSeq.acts {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {got vs got'} (h : VSeq H48 c got vs got') {p'} (hp' : PosInv H48 c p' got') :
    (∀ v ∈ vs, v.skip ≤ v.frame.events.length) ∧
    QuHash.acts c got' = ((vs.map fun v => v.frame.events.drop v.skip).reverse).flatten ++ QuHash.acts c got ∧
    got' = (vs.map VFrame.frame).reverse ++ got := by
  induction h with
  | nil => simp
  | @cons got v vs got' o h ih =>
    obtain ⟨h1, h2, h3⟩ := ih hp'
    -- the skip bound of `v` follows from the final position: only the oldest frame has a skip
    have hv : v.skip ≤ v.frame.events.length ∧ QuHash.acts c (v.frame :: got) = v.frame.events.drop v.skip ++ QuHash.acts c got := by
      by_cases hlast : got.length + 1 = c.frameCount
      · cases h with
        | nil => exact acts_cons o hp'
        | cons o' _ => have := o'.lt; simp at this; omega
      · have hs := o.skip; rw [ite_eq_right hlast] at hs
        have hlt := o.lt
        refine ⟨by omega, ?_⟩
        unfold QuHash.acts
        rw [ite_eq_right (by simpa using hlast), ite_eq_right (by omega), hs]; simp [flat]
    refine ⟨?_, ?_, ?_⟩
    · intro w hw; rcases List.mem_cons.1 hw with rfl | hw
      · exact hv.1
      · exact h1 w hw
    · rw [h2, hv.2]; simp
    · rw [h3]; simp

theorem recordEvents_eq (idx : Hash48 → Option Entry) (hist : Hist) (frames : List (List (Event Hash48))) :
    recordEvents idx hist frames = (frames.reverse.flatten).reverse.foldlM (recStep idx) (fun _ => none, hist) := by
  unfold recordEvents
  generalize ((fun _ => none, hist) : (Hash48 → Option Entry) × Hist) = s
  induction frames generalizing s with
  | nil => rfl
  | cons f fs ih =>
    simp only [List.foldlM_cons, List.reverse_cons, List.flatten_append, List.flatten_cons, List.flatten_nil, List.append_nil,
      List.reverse_append, List.foldlM_append]
    congr 1; funext s'; exact ih s'

/-- Storing a verified run of frames. -/
theorem stored_foldl {E : Env Q K V} {db : DB K V} {c : Cursor Hash48} {got vs got'} (h : VSeq E.H48 c got vs got') (s : Stored E db c got)
    (hle : got'.length ≤ c.frameCount) (db' : DB K V) (h1 : db'.frames = vs.foldl insFrame db.frames) (h2 : db'.active = vs.foldl insTail db.active) :
    Stored E db' c got' := by
  induction h generalizing db with
  | nil => exact ⟨by rw [h1, h2]; exact s.row, by rw [h1]; exact s.lowF, by rw [h2]; exact s.low, by rw [h2]; exact s.high⟩
  | @cons got v vs got' o h ih =>
    refine ih (db := { db with frames := insFrame db.frames v, active := insTail db.active v }) ?_ hle h1 h2
    have hs := o.seq; have hlt := o.lt
    have hlow := s.lowF v.seq v.tail (by omega)
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro i f hi
      simp only [List.length_cons]
      cases i with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at hi; subst hi
        have : c.frameCount - (got.length + 1) + 0 = v.seq := by omega
        rw [this, ← o.tail]
        simp [insTail, insFrame, hlow]
      | succ i =>
        simp only [List.getElem?_cons_succ] at hi
        have hr := s.row i f hi
        have hidx : c.frameCount - (got.length + 1) + (i + 1) = c.frameCount - got.length + i := by omega
        rw [hidx]
        have hne : c.frameCount - got.length + i ≠ v.seq := by omega
        simpa [insTail, insFrame, hne] using hr
    · intro s' t hs'; simp only [List.length_cons] at hs'
      have hne : s' ≠ v.seq := by omega
      simpa [insFrame, hne] using s.lowF s' t (by omega)
    · intro s' hs'; simp only [List.length_cons] at hs'
      have hne : s' ≠ v.seq := by omega
      simpa [insTail, hne] using s.low s' (by omega)
    · intro s' hs'
      have hne : s' ≠ v.seq := by omega
      simpa [insTail, hne] using s.high s' hs'

theorem acts_length {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {p got} (h : PosInv H48 c p got) (o : Opened c) : (acts c got).length < U64 := by
  have h1 := h.cnt; have h2 := o.sum
  unfold acts; split
  · simp only [active, List.length_drop]; omega
  · omega

/-- `commit_frames`: never panics; if it succeeds, the invariant moves on; on the honest queue it succeeds. -/
theorem commitFrames_spec {E : Env Q K V} {db : DB K V} {cp : Ckpt} {c got} (i : Inv E db cp c got []) {vs got' pos'}
    (h : VSeq E.H48 c got vs got') (hp : PosInv E.H48 c pos' got') :
    commitFrames db ⟨pos', cp.hist⟩ vs ≠ .error .panic ∧
    (∀ db' cp', commitFrames db ⟨pos', cp.hist⟩ vs = .ok (db', cp') → db'.cp = some cp' ∧ cp'.pos = pos' ∧ Inv E db' cp' c got' [] ∧ db'.stable = db.stable) ∧
    (Good (acts c got') → SameBucket (acts c got') → ∃ r, commitFrames db ⟨pos', cp.hist⟩ vs = .ok r) := by
  obtain ⟨h1, h2, h3⟩ := h.acts hp
  have hlen := acts_length hp i.opened
  have hidx : ∀ x, db.idx x = idxOf (acts c got) x := fun x => by have := i.used.idx x; simpa using this
  have hh : ∀ b, cp.hist b = cnt (acts c got) [] b := fun b => by have := i.used.cntEq b; simpa using this
  have hsi : SI (acts c got) (fun x => (((fun _ => none, cp.hist) : (Hash48 → Option Entry) × Hist).1 x).or (db.idx x)) ((fun _ => none, cp.hist) : (Hash48 → Option Entry) × Hist).2 :=
    ⟨i.good, i.bucket, fun x => by simpa using hidx x, hh⟩
  obtain ⟨r1, r2, r3⟩ := recFold_spec ((vs.map fun v => v.frame.events.drop v.skip).reverse).flatten hsi (by rw [h2, List.length_append] at hlen; exact hlen)
  rw [← recordEvents_eq] at r1
  simp only [← recordEvents_eq] at r2 r3
  rw [← h2] at r2 r3
  have hany : vs.any (fun v => decide (v.skip > v.frame.events.length)) = false := by
    rw [List.any_eq_false]; intro v hv; have := h1 v hv; simp; omega
  unfold commitFrames
  simp only [hany, Bool.false_eq_true, ite_false]
  cases hr : recordEvents db.idx cp.hist (vs.map fun v => v.frame.events.drop v.skip) with
  | error e =>
    refine ⟨?_, by simp, ?_⟩
    · intro h; simp only [Except.error.injEq] at h; subst h; exact r1 hr
    · intro g b; obtain ⟨s, hs⟩ := r3 g b; rw [hr] at hs; simp at hs
  | ok s =>
    obtain ⟨pending, hist⟩ := s
    obtain ⟨si, sp⟩ := r2 _ hr
    refine ⟨by simp, ?_, fun _ _ => ⟨_, rfl⟩⟩
    intro db' cp' he
    simp only [Except.ok.injEq, Prod.mk.injEq] at he
    obtain ⟨rfl, rfl⟩ := he
    refine ⟨rfl, rfl, ?_, rfl⟩
    refine ⟨i.com, i.opened, hp, stored_foldl h i.stored hp.le _ rfl rfl, si.good, si.bucket, ?_, i.cursor, ?_, fun _ => rfl⟩
    · intro x
      simp only [Bool.or_eq_true, decide_eq_true_eq, i.spent, sp]
      constructor
      · rintro ((h | h) | h)
        · simp at h
        · exact h.1
        · obtain ⟨a1, a2⟩ := (idxOf_paired i.good).1 h
          refine (idxOf_paired si.good).2 ⟨?_, ?_⟩
          · rw [h2, cr_append]; exact List.mem_append.2 (.inr a1)
          · rw [h2, ss_append]; exact List.mem_append.2 (.inr a2)
      · intro h
        by_cases h' : idxOf (acts c got) x = some .paired
        · exact .inr h'
        · exact .inl (.inr ⟨h, h'⟩)
    · refine ⟨?_, by simp, by simp, by simp, ?_, ?_, by simp⟩
      · intro k v; exact i.used.utxo k v
      · intro x; simpa using si.idx x
      · intro b; simpa using si.hist b

end QuHash
