import QuHash.Basic
/-!
Transcription of `crypto/quhash/src/queue.rs` and of `Cursor`, `Frame`, `Event` in
`crypto/quhash/src/lib.rs` (rusty-kaspa `pq`, commit 08c6862).

The digest type `D` is arbitrary. A `HashSet<Hash384>` is a duplicate-free list.
`debug_assert!` is an explicit panic.
-/
namespace QuHash
set_option linter.unusedSectionVars false
variable {D ε : Type} [DecidableEq D]

/-- lib.rs:187. `kind()` (lib.rs:207): low bit 0 is a spend, 1 a creation. -/
structure Event (D : Type) where
  tag : UInt8
  digest : D
  deriving DecidableEq, Repr

def Event.isCreate (e : Event D) : Bool := !(e.tag &&& 1 == 0)
/-- `bucket()` lib.rs:211 -/
def Event.bucket (e : Event D) : UInt8 := e.tag >>> 1

/-- Hash functions used by the queue: `INIT`, `page_tree`, `link_frame`. -/
structure Hashes (D : Type) where
  init : D
  root : List (Event D) → D
  link : D → Nat → D → D

/-- lib.rs:275 -/
structure Frame (D : Type) where
  prevTail : D
  frameRoot : D
  events : List (Event D)
  deriving DecidableEq, Repr

/-- lib.rs:317 -/
structure Cursor (D : Type) where
  headHash : D
  tailHash : D
  length : Nat
  frameCount : Nat
  skip : Nat
  nextSeq : Nat
  deriving DecidableEq, Repr

/-- lib.rs:335 -/
def Cursor.initial (h : Hashes D) : Cursor D := ⟨h.init, h.init, 0, 0, 0, 0⟩

/-- lib.rs:341 -/
def Cursor.firstSeq (c : Cursor D) : Res ε Nat := strictSub c.nextSeq c.frameCount

/-- lib.rs:262 `frame_root` -/
def frameRoot (h : Hashes D) (es : List (Event D)) : Option D := if es = [] then none else some (h.root es)

/-- lib.rs:346 `append_frame` -/
def Cursor.append (h : Hashes D) (c : Cursor D) (es : List (Event D)) : Res ε (Cursor D × Option (Frame D)) :=
  match frameRoot h es with
  | none => .ok (c, none)
  | some root => do
    let length ← strictAdd c.length es.length
    let frameCount ← strictAdd c.frameCount 1
    let nextSeq ← strictAdd c.nextSeq 1
    pure ({ c with tailHash := h.link c.tailHash es.length root, length, frameCount, nextSeq },
      some ⟨c.tailHash, root, es⟩)

/-- lib.rs:358 `consume_head` -/
def Cursor.consumeHead (h : Hashes D) (c : Cursor D) (f : Frame D) (count : Nat) : Res ε (Cursor D) := do
  let stop ← strictAdd c.skip count
  rassert (c.frameCount > 0 ∧ count > 0 ∧ stop ≤ f.events.length)
  rassert (c.headHash = f.prevTail)
  let length ← strictSub c.length count
  if stop = f.events.length then
    let frameCount ← strictSub c.frameCount 1
    pure { c with length, headHash := h.link c.headHash f.events.length f.frameRoot, frameCount, skip := 0 }
  else
    pure { c with length, skip := stop }

/-- queue.rs:15 `QueueReader` -/
structure Reader (D ε : Type) where
  frame : Nat → Except ε (Frame D)
  isSpent : D → Except ε Bool

def liftR {α : Type} : Except ε α → Res ε α
  | .ok a => .ok a
  | .error e => .error (.read e)

/-- queue.rs:80 `Queue`, with `SpendDiff` (queue.rs:31) flattened. -/
structure Queue (D : Type) where
  cursor : Cursor D
  head : Option (Frame D)
  pending : List (Event D)
  added : List D
  removed : List D

/-- queue.rs:61 `QueueUpdate` -/
structure Update (D : Type) where
  cursor : Cursor D
  frame : Option (Frame D)
  added : List D
  removed : List D
  deriving DecidableEq, Repr

/-- queue.rs:42 `SpendDiff::consume` -/
def Queue.consume (r : Reader D ε) (q : Queue D) (x : D) : Res ε (Bool × Queue D) :=
  if x ∈ q.added then .ok (true, { q with added := q.added.erase x })
  else do
    if ← liftR (r.isSpent x) then pure (true, { q with removed := q.removed ++ [x] })
    else pure (false, q)

/-- queue.rs:148 `pop_stored` -/
def Queue.headFrame (r : Reader D ε) (q : Queue D) : Res ε (Frame D) :=
  match q.head with
  | some f => pure f
  | none => do liftR (r.frame (← q.cursor.firstSeq))

@[inherit_doc Queue.headFrame]
def Queue.pop (h : Hashes D) (r : Reader D ε) (q : Queue D) : Res ε (Event D × Queue D) := do
  let f ← q.headFrame r
  match f.events[q.cursor.skip]? with
  | none => .error .panic
  | some e => do
    let c ← q.cursor.consumeHead h f 1
    pure (e, { q with cursor := c, head := if c.skip = 0 then none else some f })

/-- Body of the loop at queue.rs:139 -/
def Queue.inspect (h : Hashes D) (r : Reader D ε) (q : Queue D) : Res ε (Queue D) := do
  let (e, q) ← q.pop h r
  if e.isCreate then
    let (b, q) ← q.consume r e.digest
    if b then pure q else pure { q with pending := q.pending ++ [e] }
  else pure q

def Queue.inspectN (h : Hashes D) (r : Reader D ε) : Nat → Queue D → Res ε (Queue D)
  | 0, q => pure q
  | n + 1, q => do Queue.inspectN h r n (← q.inspect h r)

/-- `INSPECTIONS_PER_SPEND`, queue.rs:10 -/
abbrev K : Nat := 6

/-- queue.rs:133 `push` -/
def Queue.push (h : Hashes D) (r : Reader D ε) (q : Queue D) (e : Event D) : Res ε (Queue D) :=
  let q := { q with pending := q.pending ++ [e] }
  if e.isCreate then pure q else Queue.inspectN h r (min q.cursor.length K) q

/-- queue.rs:109 first loop of `apply` -/
def markAll (es : List (Event D)) (s : List D) : List D :=
  es.foldl (fun s e => if e.isCreate then s else s.insert e.digest) s

/-- queue.rs:104 `apply` (including `new`) -/
def apply (h : Hashes D) (r : Reader D ε) (parent : Cursor D) (es : List (Event D)) : Res ε (Update D) := do
  let q : Queue D := ⟨parent, none, [], markAll es [], []⟩
  let q ← es.foldlM (Queue.push h r) q
  let pending := if q.cursor.length = 0 then q.pending.filter Event.isCreate else q.pending
  let (cursor, frame) ← q.cursor.append h pending
  pure ⟨cursor, frame, q.added, q.removed⟩

/-! ## The same transition on plain lists -/

structure PS (D : Type) where
  R : List (Event D)
  P : List (Event D)
  add : List D
  rem : List D

def PS.inspect (sp : D → Bool) (s : PS D) : PS D :=
  match s.R with
  | [] => s
  | e :: R =>
    if e.isCreate then
      if e.digest ∈ s.add then { s with R, add := s.add.erase e.digest }
      else if sp e.digest then { s with R, rem := s.rem ++ [e.digest] }
      else { s with R, P := s.P ++ [e] }
    else { s with R }

def PS.inspectN (sp : D → Bool) : Nat → PS D → PS D
  | 0, s => s
  | n + 1, s => PS.inspectN sp n (s.inspect sp)

def PS.push (sp : D → Bool) (s : PS D) (e : Event D) : PS D :=
  let s := { s with P := s.P ++ [e] }
  if e.isCreate then s else PS.inspectN sp (min s.R.length K) s

/-- Result: retained suffix, appended events, spend changes. -/
def papply (sp : D → Bool) (A es : List (Event D)) : PS D :=
  let s := es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩
  if s.R = [] then { s with P := s.P.filter Event.isCreate } else s

/-! ## Well-formed cursor over retained frames -/

/-- `Chain h a fs b`: the frames link from hash `a` to hash `b`, each nonempty with its true root. -/
def Chain (h : Hashes D) : D → List (Frame D) → D → Prop
  | a, [], b => a = b
  | a, f :: fs, b => f.prevTail = a ∧ f.frameRoot = h.root f.events ∧ f.events ≠ [] ∧
      Chain h (h.link a f.events.length f.frameRoot) fs b

def flat (fs : List (Frame D)) : List (Event D) := (fs.map Frame.events).flatten

structure CWF (h : Hashes D) (c : Cursor D) (fs : List (Frame D)) : Prop where
  chain : Chain h c.headHash fs c.tailHash
  count : c.frameCount = fs.length
  len : c.length + c.skip = (flat fs).length
  skip0 : fs = [] → c.skip = 0
  skip : ∀ f ∈ fs.head?, c.skip < f.events.length
  seq : c.frameCount ≤ c.nextSeq
  seqB : c.nextSeq < U64
  lenB : c.length + c.skip < U64

def active (c : Cursor D) (fs : List (Frame D)) : List (Event D) := (flat fs).drop c.skip

/-- The reader returns the retained frames under their ordinals. -/
def FramesAgree (r : Reader D ε) (nextSeq : Nat) (fs : List (Frame D)) : Prop :=
  ∀ i f, fs[i]? = some f → r.frame (nextSeq - fs.length + i) = .ok f

structure Rel (h : Hashes D) (r : Reader D ε) (n : Nat) (tl : D) (q : Queue D) (s : PS D) (fs : List (Frame D)) : Prop where
  wf : CWF h q.cursor fs
  nseq : q.cursor.nextSeq = n
  tl : q.cursor.tailHash = tl
  fr : FramesAgree r n fs
  R : s.R = active q.cursor fs
  P : q.pending = s.P
  A : q.added = s.add
  M : q.removed = s.rem
  head : ∀ f ∈ q.head, fs.head? = some f

theorem active_length {h : Hashes D} {c : Cursor D} {fs : List (Frame D)} (w : CWF h c fs) :
    (active c fs).length = c.length := by
  have := w.len; simp [active]; omega

theorem pop_ok {h : Hashes D} {r : Reader D ε} {n tl} {q : Queue D} {s : PS D} {fs} (w : Rel h r n tl q s fs)
    {e R'} (hR : s.R = e :: R') :
    ∃ q' fs', q.pop h r = .ok (e, q') ∧ Rel h r n tl q' { s with R := R' } fs' ∧
      (∃ pre, fs = pre ++ fs') := by
  obtain ⟨c, hd, pend, add, rem⟩ := q
  obtain ⟨⟨chain, count, len, skip0, skip, seq, seqB, lenB⟩, nseq, tl', fr, wR, wP, wA, wM, whead⟩ := w
  simp only at *
  cases fs with
  | nil => simp [hR, active, flat] at wR
  | cons f fs =>
    have hs := skip f (by simp)
    have hget : Queue.headFrame r ⟨c, hd, pend, add, rem⟩ = .ok f := by
      cases hd with
      | some g => have := whead g (by simp); simp at this; subst this; rfl
      | none =>
        have := fr 0 f (by simp)
        simp only [Queue.headFrame, Cursor.firstSeq, strictSub_ok seq, bind, Except.bind]
        simp [nseq, count] at this ⊢
        show liftR _ = _
        rw [this]; rfl
    obtain ⟨hp, hroot, hne, hch⟩ := chain
    have hflat : flat (f :: fs) = f.events ++ flat fs := by simp [flat]
    have hact : active c (f :: fs) = f.events.drop c.skip ++ flat fs := by
      simp [active, hflat, List.drop_append_of_le_length (Nat.le_of_lt hs)]
    rw [hR, hact, List.drop_eq_getElem_cons hs] at wR
    simp only [List.cons_append, List.cons.injEq] at wR
    obtain ⟨he, hR'⟩ := wR
    have hlen : c.length + c.skip = f.events.length + (flat fs).length := by rw [len, hflat]; simp
    have hc1 : c.skip + 1 < U64 := by omega
    simp only [Queue.pop]
    rw [hget]
    simp only [bind, Except.bind, List.getElem?_eq_getElem hs]
    by_cases hend : c.skip + 1 = f.events.length
    · refine ⟨⟨⟨h.link c.headHash f.events.length f.frameRoot, c.tailHash, c.length - 1, c.frameCount - 1, 0, c.nextSeq⟩,
        none, pend, add, rem⟩, fs, ?_, ?_, ⟨[f], rfl⟩⟩
      · simp only [Cursor.consumeHead, bind, Except.bind, strictAdd_ok hc1]
        rw [rassert_ok (by simp at count; omega), rassert_ok hp.symm, strictSub_ok (by omega)]
        simp only [hend, ite_true]
        rw [strictSub_ok (by simp at count; omega)]
        simp only [pure, Except.pure, he]
        rfl
      · refine ⟨⟨hch, by simp at count ⊢; omega, by simp; omega, by simp, ?_, by simp; omega, seqB, by simp; omega⟩,
          nseq, tl', ?_, ?_, wP, wA, wM, by simp⟩
        · intro g hg
          cases fs with
          | nil => simp at hg
          | cons g' fs => simp at hg; subst hg; exact List.length_pos_iff.2 hch.2.2.1
        · intro i g hg
          have := fr (i + 1) g (by simpa using hg)
          rw [← this]; congr 1; simp at count ⊢; omega
        · simp [active, hR', hend]
    · refine ⟨⟨⟨c.headHash, c.tailHash, c.length - 1, c.frameCount, c.skip + 1, c.nextSeq⟩,
        some f, pend, add, rem⟩, f :: fs, ?_, ?_, ⟨[], rfl⟩⟩
      · simp only [Cursor.consumeHead, bind, Except.bind, strictAdd_ok hc1]
        rw [rassert_ok (by simp at count; omega), rassert_ok hp.symm, strictSub_ok (by omega)]
        simp only [hend, ite_false, pure, Except.pure, he]
        rfl
      · refine ⟨⟨⟨hp, hroot, hne, hch⟩, count, by simp [hflat]; omega, by simp, by simp; omega, seq, seqB, by simp; omega⟩,
          nseq, tl', fr, ?_, wP, wA, wM, by simp⟩
        simp [active, hflat, hR', List.drop_append_of_le_length (Nat.succ_le_of_lt hs)]

theorem inspect_ok {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {n tl} {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)) (hR : s.R ≠ []) :
    ∃ q' fs', q.inspect h r = .ok q' ∧ Rel h r n tl q' (s.inspect sp) fs' ∧ (∃ pre, fs = pre ++ fs') := by
  obtain ⟨e, R', hR⟩ := List.exists_cons_of_ne_nil hR
  obtain ⟨q', fs', hp, w', hpre⟩ := pop_ok w hR
  have hsp := hs e (by simp [hR])
  obtain ⟨wf, nseq, tl', fr, wR, wP, wA, wM, whead⟩ := w'
  simp only at wR wP wA wM
  simp only [Queue.inspect, hp, bind, Except.bind, PS.inspect, hR]
  by_cases hc : e.isCreate
  · simp only [hc, ite_true, Queue.consume, wA]
    by_cases ha : e.digest ∈ s.add
    · simp only [ha, ite_true]
      exact ⟨_, fs', rfl, ⟨wf, nseq, tl', fr, wR, wP, rfl, wM, whead⟩, hpre⟩
    · simp only [ha, ite_false, hsp hc, liftR, bind, Except.bind]
      cases hb : sp e.digest
      · exact ⟨_, fs', rfl, ⟨wf, nseq, tl', fr, by simpa using wR, by simp [wP], by simp [wA], by simpa using wM, whead⟩, hpre⟩
      · exact ⟨_, fs', rfl, ⟨wf, nseq, tl', fr, by simpa using wR, by simpa using wP, by simp, by simp [wM], whead⟩, hpre⟩
  · simp only [hc, Bool.false_eq_true, ite_false]
    exact ⟨_, fs', rfl, ⟨wf, nseq, tl', fr, wR, wP, wA, wM, whead⟩, hpre⟩

theorem PS.inspect_R (sp : D → Bool) (s : PS D) : (s.inspect sp).R = s.R.drop 1 := by
  unfold PS.inspect; split <;> simp_all; split <;> (try split) <;> (try split) <;> rfl

theorem PS.inspectN_R (sp : D → Bool) (k : Nat) (s : PS D) : (PS.inspectN sp k s).R = s.R.drop k := by
  induction k generalizing s with
  | zero => rfl
  | succ k ih => simp [PS.inspectN, ih, PS.inspect_R]

theorem inspectN_ok {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {n tl} (k : Nat) {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)) (hk : k ≤ s.R.length) :
    ∃ q' fs', Queue.inspectN h r k q = .ok q' ∧ Rel h r n tl q' (PS.inspectN sp k s) fs' ∧ (∃ pre, fs = pre ++ fs') := by
  induction k generalizing q s fs with
  | zero => exact ⟨q, fs, rfl, w, [], rfl⟩
  | succ k ih =>
    obtain ⟨q1, fs1, h1, w1, pre1, hp1⟩ := inspect_ok w hs (by intro h; simp [h] at hk)
    obtain ⟨q2, fs2, h2, w2, pre2, hp2⟩ := ih w1 (by
      rw [PS.inspect_R]; intro e he; exact hs e (List.mem_of_mem_drop he)) (by rw [PS.inspect_R]; simp; omega)
    exact ⟨q2, fs2, by simp [Queue.inspectN, h1, h2, bind, Except.bind], w2, pre1 ++ pre2, by simp [hp1, hp2]⟩

theorem push_ok {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {n tl} {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)) (e : Event D) :
    ∃ q' fs', q.push h r e = .ok q' ∧ Rel h r n tl q' (s.push sp e) fs' ∧ (∃ pre, fs = pre ++ fs') := by
  have w1 : Rel h r n tl { q with pending := q.pending ++ [e] } { s with P := s.P ++ [e] } fs :=
    ⟨w.wf, w.nseq, w.tl, w.fr, w.R, by simp [w.P], w.A, w.M, w.head⟩
  have hl : q.cursor.length = s.R.length := by rw [w.R, active_length w.wf]
  simp only [Queue.push, PS.push, hl]
  by_cases hc : e.isCreate
  · simp only [hc, ite_true]; exact ⟨_, fs, rfl, w1, [], rfl⟩
  · simp only [hc]
    exact inspectN_ok _ w1 hs (Nat.min_le_left _ _)

theorem PS.push_R (sp : D → Bool) (s : PS D) (e : Event D) : ∃ k, (s.push sp e).R = s.R.drop k := by
  unfold PS.push; by_cases hc : e.isCreate
  · exact ⟨0, by simp [hc]⟩
  · simp only [hc]; exact ⟨_, PS.inspectN_R _ _ _⟩

theorem foldlM_ok {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {n tl} (es : List (Event D)) {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)) :
    ∃ q' fs', es.foldlM (Queue.push h r) q = .ok q' ∧ Rel h r n tl q' (es.foldl (PS.push sp) s) fs' ∧ (∃ pre, fs = pre ++ fs') := by
  induction es generalizing q s fs with
  | nil => exact ⟨q, fs, rfl, w, [], rfl⟩
  | cons e es ih =>
    obtain ⟨q1, fs1, h1, w1, pre1, hp1⟩ := push_ok w hs e
    obtain ⟨k, hk⟩ := PS.push_R sp s e
    obtain ⟨q2, fs2, h2, w2, pre2, hp2⟩ := ih w1 (by rw [hk]; intro e he; exact hs e (List.mem_of_mem_drop he))
    exact ⟨q2, fs2, by simp [List.foldlM_cons, h1, h2, bind, Except.bind], w2, pre1 ++ pre2, by simp [hp1, hp2]⟩

theorem chain_append {h : Hashes D} {a b : D} {fs : List (Frame D)} (hc : Chain h a fs b) {es : List (Event D)} (hne : es ≠ []) :
    Chain h a (fs ++ [⟨b, h.root es, es⟩]) (h.link b es.length (h.root es)) := by
  induction fs generalizing a with
  | nil => cases hc; exact ⟨rfl, rfl, hne, rfl⟩
  | cons f fs ih => exact ⟨hc.1, hc.2.1, hc.2.2.1, ih hc.2.2.2⟩

theorem append_ok {h : Hashes D} {c : Cursor D} {fs} (w : CWF h c fs) (es : List (Event D))
    (hl : c.length + c.skip + es.length < U64) (hn : c.nextSeq + 1 < U64) :
    ∃ c' f', (c.append h es : Res ε _) = .ok (c', f') ∧ CWF h c' (fs ++ f'.toList) ∧
      active c' (fs ++ f'.toList) = active c fs ++ es ∧ (f'.toList = if es = [] then [] else [⟨c.tailHash, h.root es, es⟩]) ∧
      c'.nextSeq = c.nextSeq + f'.toList.length ∧ c'.headHash = c.headHash ∧ c'.skip = c.skip ∧
      c'.length = c.length + es.length := by
  obtain ⟨chain, count, len, skip0, skip, seq, seqB, lenB⟩ := w
  by_cases hes : es = []
  · subst hes
    exact ⟨c, none, by simp [Cursor.append, frameRoot], by simpa using ⟨chain, count, len, skip0, skip, seq, seqB, lenB⟩, by simp, by simp, by simp, rfl, rfl, by simp⟩
  · refine ⟨⟨c.headHash, h.link c.tailHash es.length (h.root es), c.length + es.length,
        c.frameCount + 1, c.skip, c.nextSeq + 1⟩, some ⟨c.tailHash, h.root es, es⟩, ?_, ?_, ?_,
        by simp [hes], rfl, rfl, rfl, rfl⟩
    · simp only [Cursor.append, frameRoot, hes, ite_false, bind, Except.bind]
      rw [strictAdd_ok (by omega), strictAdd_ok (by omega), strictAdd_ok hn]
      rfl
    · refine ⟨chain_append chain hes, by simp [count], ?_, by simp, ?_, by simp; omega, hn, by simp; omega⟩
      · simp [flat] at len ⊢; omega
      · cases fs with
        | nil => simp [skip0 rfl]; exact List.length_pos_iff.2 hes
        | cons f fs => simpa using skip
    · have : c.skip ≤ (flat fs).length := by omega
      simp [active, flat] at this ⊢
      rw [List.drop_append_of_le_length (by simpa using this)]

/-- **The Rust transition computes the list transition and never panics.**
`hl`, `hn` are the only counter bounds needed. -/
theorem apply_refines {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {c : Cursor D} {fs} (w : CWF h c fs)
    (hf : FramesAgree r c.nextSeq fs)
    (hs : ∀ e ∈ active c fs, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)) (es : List (Event D))
    (hl : c.length + c.skip + (papply sp (active c fs) es).P.length < U64) (hn : c.nextSeq + 1 < U64) :
    ∃ u pre fs1, apply h r c es = .ok u ∧ fs = pre ++ fs1 ∧ CWF h u.cursor (fs1 ++ u.frame.toList) ∧
      active u.cursor (fs1 ++ u.frame.toList) = (papply sp (active c fs) es).R ++ (papply sp (active c fs) es).P ∧
      flat u.frame.toList = (papply sp (active c fs) es).P ∧
      u.added = (papply sp (active c fs) es).add ∧ u.removed = (papply sp (active c fs) es).rem ∧
      u.cursor.nextSeq = c.nextSeq + u.frame.toList.length ∧
      (∀ f ∈ u.frame, f.prevTail = c.tailHash ∧ f.frameRoot = h.root f.events ∧ f.events ≠ [] ∧
        u.cursor.tailHash = h.link c.tailHash f.events.length f.frameRoot) := by
  have w0 : Rel h r c.nextSeq c.tailHash ⟨c, none, [], markAll es [], []⟩ ⟨active c fs, [], markAll es [], []⟩ fs :=
    ⟨w, rfl, rfl, hf, rfl, rfl, rfl, rfl, by simp⟩
  obtain ⟨q, fs1, h1, w1, pre, hpre⟩ := foldlM_ok (sp := sp) es w0 hs
  have hP : (if q.cursor.length = 0 then q.pending.filter Event.isCreate else q.pending) = (papply sp (active c fs) es).P := by
    have : q.cursor.length = 0 ↔ (es.foldl (PS.push sp) ⟨active c fs, [], markAll es [], []⟩).R = [] := by
      rw [w1.R, ← active_length w1.wf]; exact List.length_eq_zero_iff
    simp only [papply, this, w1.P]; split <;> rfl
  have hRe : (papply sp (active c fs) es).R = active q.cursor fs1 := by
    rw [← w1.R]; simp only [papply]; split <;> rfl
  have hA : (papply sp (active c fs) es).add = q.added := by
    rw [w1.A]; simp only [papply]; split <;> rfl
  have hM : (papply sp (active c fs) es).rem = q.removed := by
    rw [w1.M]; simp only [papply]; split <;> rfl
  have hle : q.cursor.length + q.cursor.skip ≤ c.length + c.skip := by
    rw [w.len, w1.wf.len, hpre]; simp [flat]
  obtain ⟨c', f', ha, wf', hact, hf', hns, hhd, hsk, hlen⟩ := append_ok (ε := ε) w1.wf (papply sp (active c fs) es).P
    (by omega) (by rw [w1.nseq]; exact hn)
  refine ⟨⟨c', f', q.added, q.removed⟩, pre, fs1, ?_, hpre, wf', by rw [hact, hRe], ?_, hA.symm, hM.symm,
    by simp [hns, w1.nseq], ?_⟩
  · simp only [apply, h1, bind, Except.bind, hP, ha]; rfl
  · simp only [hf']; split <;> simp_all [flat]
  · intro f hf
    simp only at hf
    subst hf
    simp only [Option.toList_some] at hf' ha
    split at hf'
    · simp at hf'
    · rename_i hne
      simp only [List.cons.injEq, and_true] at hf'
      subst hf'
      refine ⟨w1.tl, rfl, hne, ?_⟩
      simp only [Cursor.append, frameRoot, hne, ite_false, bind, Except.bind, strictAdd] at ha
      split at ha <;> try contradiction
      split at ha <;> try contradiction
      split at ha <;> try contradiction
      simp only [pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at ha
      rw [← ha.1, w1.tl]

end QuHash
