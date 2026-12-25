import QuHash.QueueMain
/-!
`consensus/quhash-store/src/view.rs`.

Stores are functions: `FrameData : (seq, tail) → frame`, `ActiveFrame : seq → tail`, `SpendSet : digest → bool`.
A `HashMap<Hash384, bool>` is a function to `Option Bool`; a `HashSet` is a duplicate-free list.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D ε : Type} [DecidableEq D]

/-- Read access to the stores. -/
structure Stores (D ε : Type) where
  frame : Nat → D → Except ε (Frame D)
  active : Nat → Except ε D
  isSpent : D → Except ε Bool
  /-- `MissingKey::ActiveFrame` -/
  missing : Nat → ε

/-- view.rs:17 -/
structure QueueDiff (D : Type) where
  split : Nat
  detached : List D
  attached : List D
  spends : D → Option Bool

/-- view.rs:28 -/
def QueueDiff.new (sinkNext : Nat) : QueueDiff D := ⟨sinkNext, [], [], fun _ => none⟩
/-- view.rs:32 -/
def QueueDiff.nextSeq (d : QueueDiff D) : Res ε Nat := strictAdd d.split d.attached.length

def upd (f : D → Option Bool) (x : D) (v : Option Bool) : D → Option Bool := fun y => if y = x then v else f y

/-- view.rs:37 `set_spent` -/
def setSpent (m : D → Option Bool) (x : D) (b : Bool) : Res ε (D → Option Bool) :=
  match m x with
  | none => .ok (upd m x (some b))
  | some y => do rassert (y ≠ b); pure (upd m x none)

def setAll (b : Bool) (l : List D) (m : D → Option Bool) : Res ε (D → Option Bool) := l.foldlM (fun m x => setSpent m x b) m

/-- view.rs:50 `attach` -/
def QueueDiff.attach (d : QueueDiff D) (child : Cursor D) (added removed : List D) : Res ε (QueueDiff D) := do
  let n ← d.nextSeq
  let d ← (if child.nextSeq ≠ n then do
      let n1 ← strictAdd n 1
      rassert (child.nextSeq = n1)
      if d.attached = [] ∧ d.detached.getLast? = some child.tailHash then
        pure { d with detached := d.detached.dropLast, split := child.nextSeq }
      else pure { d with attached := d.attached ++ [child.tailHash] }
    else pure d : Res ε (QueueDiff D))
  let m ← setAll false removed d.spends
  let m ← setAll true added m
  pure { d with spends := m }

/-- view.rs:135 `frame` (its `strict_sub` is guarded by the test above it) -/
def QueueDiff.frameE (st : Stores D ε) (d : QueueDiff D) (seq : Nat) : Except ε (Frame D) := do
  let tail ← (if seq < d.split then st.active seq else
    match d.attached[seq - d.split]? with
    | some t => pure t
    | none => .error (st.missing seq) : Except ε D)
  st.frame seq tail
def QueueDiff.frame (st : Stores D ε) (d : QueueDiff D) (seq : Nat) : Res ε (Frame D) := liftR (d.frameE st seq)

/-- view.rs:183-196: one consumed event. `z` is `retained == 0`. -/
def scanStep (z : Bool) (s : List D × List D) (e : Event D) : List D × List D :=
  if e.isCreate then (s.1.insert e.digest, s.2)
  else if z && decide (e.digest ∈ s.1) then (s.1, s.2 ++ [e.digest]) else s

/-- view.rs:178-203: the loop over the parent's frames `seq, …, seq + k - 1`. -/
def scan (st : Stores D ε) (d : QueueDiff D) (z : Bool) : Nat → Nat → Nat → Nat → List D × List D → Res ε (List D × List D)
  | 0, _, _, remaining, s => do rassert (remaining = 0); pure s
  | k + 1, seq, skip, remaining, s => do
    let f ← d.frame st seq
    if skip > f.events.length then .error .panic else
    let events := f.events.drop skip
    let count := min remaining events.length
    let s := (events.take count).foldl (scanStep z) s
    if remaining - count = 0 then pure s else scan st d z k (seq + 1) 0 (remaining - count) s

/-- view.rs:211-224: one appended event. State: creations left, added markers. -/
def matchStep (s : List D × List D) (e : Event D) : List D × List D :=
  if e.isCreate then (s.1.erase e.digest, s.2)
  else if e.digest ∈ s.1 then (s.1.erase e.digest, s.2) else (s.1, s.2.insert e.digest)

/-- view.rs:152 `transition_spends`. Result: (added, removed). -/
def transitionSpends (st : Stores D ε) (d : QueueDiff D) (parent child : Cursor D) : Res ε (List D × List D) := do
  let appended ← (if child.nextSeq ≠ parent.nextSeq then do
      let n ← strictAdd parent.nextSeq 1
      rassert (child.nextSeq = n)
      let f ← liftR (st.frame parent.nextSeq child.tailHash)
      pure f.events
    else pure [] : Res ε (List (Event D)))
  let retained ← strictSub child.length appended.length
  let remaining ← strictSub parent.length retained
  if remaining = 0 then pure ([], []) else do
  let first ← parent.firstSeq
  let (creations, removed) ← scan st d (retained = 0) (parent.nextSeq - first) first parent.skip remaining ([], [])
  if retained = 0 then pure ([], removed) else
    let (creations, added) := appended.foldl matchStep (creations, [])
    pure (added, removed ++ creations)

/-- view.rs:75 `detach` -/
def QueueDiff.detach (st : Stores D ε) (d : QueueDiff D) (parent child : Cursor D) : Res ε (QueueDiff D) := do
  let n ← d.nextSeq
  rassert (child.nextSeq = n)
  let (added, removed) ← transitionSpends st d parent child
  let d ← (if child.nextSeq ≠ parent.nextSeq then
      match d.attached.getLast? with
      | some t => do rassert (t = child.tailHash); pure { d with attached := d.attached.dropLast }
      | none => pure { d with detached := d.detached ++ [child.tailHash], split := parent.nextSeq }
    else pure d : Res ε (QueueDiff D))
  let m ← setAll false added d.spends
  let m ← setAll true removed m
  pure { d with spends := m }

/-- view.rs:105 `attach_cached` -/
def QueueDiff.attachCached (st : Stores D ε) (d : QueueDiff D) (parent child : Cursor D) : Res ε (QueueDiff D) := do
  let n ← d.nextSeq
  rassert (parent.nextSeq = n)
  let (added, removed) ← transitionSpends st d parent child
  d.attach child added removed

/-! ## What a diff means -/

/-- The history of a branch: the tail hash at each ordinal below `next`, and its spend set. -/
structure Branch (D : Type) where
  tail : Nat → D
  next : Nat
  spent : D → Bool

/-- `d` is the difference from the sink's branch to the candidate's. -/
structure Rep (d : QueueDiff D) (sink cand : Branch D) : Prop where
  splitS : d.split + d.detached.length = sink.next
  splitC : d.split + d.attached.length = cand.next
  common : ∀ i, i < d.split → cand.tail i = sink.tail i
  det : ∀ i, i < d.detached.length → d.detached.reverse[i]? = some (sink.tail (d.split + i))
  att : ∀ i, i < d.attached.length → d.attached[i]? = some (cand.tail (d.split + i))
  /-- the split is the first difference -/
  canon : ∀ a ∈ d.attached.head?, d.detached.getLast? ≠ some a
  spends : ∀ x, d.spends x = if cand.spent x = sink.spent x then none else some (cand.spent x)

theorem Rep.new (sink : Branch D) : Rep (QueueDiff.new sink.next) sink sink :=
  ⟨rfl, rfl, fun _ _ => rfl, by simp [QueueDiff.new], by simp [QueueDiff.new], by simp [QueueDiff.new], by simp [QueueDiff.new]⟩

/-- A diff is determined by the two branches. In particular, going back to the sink gives the empty diff. -/
theorem Rep.unique {d d' : QueueDiff D} {sink cand : Branch D} (r : Rep d sink cand) (r' : Rep d' sink cand) : d = d' := by
  have aux : ∀ {d d' : QueueDiff D}, Rep d sink cand → Rep d' sink cand → ¬ d.split < d'.split := by
    intro d d' r r' hlt
    have h1 := r'.splitS; have h2 := r'.splitC; have h3 := r.splitS; have h4 := r.splitC
    have ha := r.att 0 (by omega)
    have hd := r.det 0 (by omega)
    have hc := r'.common d.split hlt
    simp only [Nat.add_zero] at ha hd
    refine r.canon (cand.tail d.split) (by simpa [List.head?_eq_getElem?] using ha) ?_
    rw [← List.head?_reverse, List.head?_eq_getElem?, hd, hc]
  have hs : d.split = d'.split := by
    have := aux r r'; have := aux r' r; omega
  have h1 := r'.splitS; have h2 := r'.splitC; have h3 := r.splitS; have h4 := r.splitC
  have hdet : d.detached = d'.detached := by
    rw [← List.reverse_reverse d.detached, ← List.reverse_reverse d'.detached]
    congr 1
    apply List.ext_getElem?
    intro i
    by_cases hi : i < d.detached.length
    · rw [r.det i hi, r'.det i (by omega), hs]
    · rw [List.getElem?_eq_none (by simp; omega), List.getElem?_eq_none (by simp; omega)]
  have hatt : d.attached = d'.attached := by
    apply List.ext_getElem?
    intro i
    by_cases hi : i < d.attached.length
    · rw [r.att i hi, r'.att i (by omega), hs]
    · rw [List.getElem?_eq_none (by omega), List.getElem?_eq_none (by omega)]
  have hsp : d.spends = d'.spends := by funext x; rw [r.spends, r'.spends]
  cases d; cases d'; simp_all

/-- Spend part of `Rep`. -/
def SpRep (m : D → Option Bool) (sink cand : D → Bool) : Prop := ∀ x, m x = if cand x = sink x then none else some (cand x)

theorem setSpent_rep {m : D → Option Bool} {sink cand : D → Bool} (r : SpRep m sink cand) {x : D} {b : Bool} (h : cand x ≠ b) :
    ∃ m', (setSpent m x b : Res ε _) = .ok m' ∧ SpRep m' sink (fun y => if y = x then b else cand y) := by
  have hx := r x
  unfold setSpent
  by_cases hc : cand x = sink x
  · rw [ite_eq_left hc] at hx
    simp only [hx]
    refine ⟨_, rfl, ?_⟩
    intro y; unfold upd
    by_cases hy : y = x
    · subst hy; simp only [ite_true]; rw [ite_eq_right]; intro h'; exact h (hc.trans h'.symm)
    · simp only [hy, ite_false]; exact r y
  · rw [ite_eq_right hc] at hx
    simp only [hx, rassert_ok h, bind, Except.bind]
    refine ⟨_, rfl, ?_⟩
    intro y; unfold upd
    by_cases hy : y = x
    · subst hy; simp only [ite_true]; rw [ite_eq_left]; revert h hc; cases b <;> cases cand y <;> cases sink y <;> simp
    · simp only [hy, ite_false]; exact r y

theorem setAll_rep {sink : D → Bool} {b : Bool} (l : List D) {m : D → Option Bool} {cand : D → Bool} (r : SpRep m sink cand)
    (hn : l.Nodup) (h : ∀ x ∈ l, cand x ≠ b) :
    ∃ m', (setAll b l m : Res ε _) = .ok m' ∧ SpRep m' sink (fun y => if y ∈ l then b else cand y) := by
  induction l generalizing m cand with
  | nil => exact ⟨m, rfl, by simpa using r⟩
  | cons x l ih =>
    obtain ⟨m1, h1, r1⟩ := setSpent_rep (ε := ε) r (h x (by simp))
    obtain ⟨hx, hn⟩ := List.nodup_cons.1 hn
    obtain ⟨m2, h2, r2⟩ := ih r1 hn (by
      intro y hy
      have : y ≠ x := by rintro rfl; exact hx hy
      simpa [this] using h y (by simp [hy]))
    refine ⟨m2, by simp only [setAll, List.foldlM_cons, h1, bind, Except.bind]; exact h2, ?_⟩
    intro y; have := r2 y; rw [this]
    by_cases h3 : y ∈ l <;> by_cases h4 : y = x <;> simp [h3, h4]

/-- The edits describe actual changes. -/
structure Edits (sp : D → Bool) (added removed : List D) : Prop where
  addN : added.Nodup
  remN : removed.Nodup
  add : ∀ x ∈ added, sp x = false
  rem : ∀ x ∈ removed, sp x = true

/-- The child of a branch: one more tail if a frame was appended (`app`), and edited spends. -/
def Branch.child (b : Branch D) (app : Bool) (tail : D) (added removed : List D) : Branch D :=
  ⟨fun i => if app ∧ i = b.next then tail else b.tail i, if app then b.next + 1 else b.next, edit b.spent added removed⟩

/-- **`attach` moves the diff to the child.** No `debug_assert` fails. -/
theorem attach_rep {d : QueueDiff D} {sink cand : Branch D} (r : Rep d sink cand) {child : Cursor D} {app : Bool}
    {added removed : List D} (e : Edits cand.spent added removed) (hn : child.nextSeq = if app then cand.next + 1 else cand.next)
    (hb : child.nextSeq < U64) :
    ∃ d', (d.attach child added removed : Res ε _) = .ok d' ∧ Rep d' sink (cand.child app child.tailHash added removed) := by
  have hsC := r.splitC; have hsS := r.splitS
  have hnext : (d.nextSeq : Res ε Nat) = .ok cand.next := by
    unfold QueueDiff.nextSeq; rw [strictAdd_ok (by split at hn <;> omega), hsC]
  -- spends
  have hsp : SpRep d.spends sink.spent cand.spent := r.spends
  obtain ⟨m1, h1, r1⟩ := setAll_rep (ε := ε) (b := false) removed hsp e.remN (by intro x hx; simp [e.rem x hx])
  obtain ⟨m2, h2, r2⟩ := setAll_rep (ε := ε) (b := true) added r1 e.addN (by
    intro x hx
    have h1 := e.add x hx
    have h2 : x ∉ removed := fun h => by have := e.rem x h; simp [h1] at this
    simp [h1, h2])
  have r3 : ∀ x, m2 x = if (edit cand.spent added removed) x = sink.spent x then none else some (edit cand.spent added removed x) := by
    have : (fun y => if y ∈ added then true else if y ∈ removed then false else cand.spent y) = edit cand.spent added removed := by
      funext y; unfold edit; by_cases h1 : y ∈ added <;> by_cases h2 : y ∈ removed <;> simp [h1, h2]
    intro x; rw [← this]; exact r2 x
  unfold QueueDiff.attach
  simp only [hnext, bind, Except.bind]
  cases app with
  | false =>
    simp only [Bool.false_eq_true, ite_false] at hn
    simp only [hn, ne_eq, not_true, ite_false, pure, Except.pure, h1, h2]
    refine ⟨_, rfl, ?_⟩
    exact ⟨hsS, by simpa [Branch.child] using hsC, by simpa [Branch.child] using r.common, r.det, by simpa [Branch.child] using r.att, r.canon, r3⟩
  | true =>
    simp only [ite_true] at hn
    simp only [hn, show cand.next + 1 ≠ cand.next by omega, ne_eq, not_false_eq_true, ite_true, strictAdd_ok (ε := ε) (show cand.next + 1 < U64 by omega),
      rassert_ok]
    by_cases hj : d.attached = [] ∧ d.detached.getLast? = some child.tailHash
    · simp only [hj, and_self, ite_true, pure, Except.pure, h1, h2]
      refine ⟨_, rfl, ?_⟩
      obtain ⟨ha, hd⟩ := hj
      simp only [ha, List.length_nil, Nat.add_zero] at hsC
      have hne : d.detached ≠ [] := by intro h; simp [h] at hd
      obtain ⟨t, x, htx⟩ : ∃ t x, d.detached = t ++ [x] := ⟨_, _, (List.dropLast_concat_getLast hne).symm⟩
      rw [htx] at hd hsS
      simp at hd hsS; subst hd
      have h0 := r.det 0 (by simp [htx])
      simp [htx] at h0
      refine ⟨by simp [htx]; omega, by simp [Branch.child], ?_, ?_, by simp, by simp, r3⟩
      · intro i hi
        simp only [Branch.child, true_and]
        by_cases h : i = cand.next
        · simp [h, ← hsC, h0]
        · simp only [h, ite_false]; exact r.common i (by simp at hi; omega)
      · intro i hi
        have := r.det (i + 1) (by simp only [htx, List.dropLast_concat] at hi ⊢; simp; omega)
        simp only [htx, List.dropLast_concat] at this hi ⊢
        rw [List.reverse_append, List.reverse_singleton, List.singleton_append, List.getElem?_cons_succ] at this
        rw [this, ← hsC]; congr 2; omega
    · simp only [hj, ite_false, pure, Except.pure, h1, h2]
      refine ⟨_, rfl, ?_⟩
      refine ⟨hsS, by simp [Branch.child]; omega, ?_, r.det, ?_, ?_, r3⟩
      · intro i hi
        simp only at hi
        simp only [Branch.child, true_and]; rw [ite_eq_right (by omega)]; exact r.common i hi
      · intro i hi
        simp only [Branch.child, true_and]
        simp at hi
        by_cases h : i = d.attached.length
        · subst h; simp [hsC]
        · rw [List.getElem?_append_left (by omega), r.att i (by omega), ite_eq_right (by omega)]
      · intro a ha
        simp only at ha ⊢
        cases hat : d.attached with
        | nil => simp [hat] at ha; subst ha; intro h; exact hj ⟨hat, h⟩
        | cons b l => simp [hat] at ha; subst ha; exact r.canon b (by simp [hat])

/-! ## `transition_spends` recovers the forward change -/

theorem scanStep_fold (z : Bool) (l : List (Event D)) (s : List D × List D) (hs : s.1.Nodup) :
    (l.foldl (scanStep z) s).1.Nodup ∧ (∀ x, x ∈ (l.foldl (scanStep z) s).1 ↔ x ∈ s.1 ∨ x ∈ cr l) := by
  induction l generalizing s with
  | nil => simp [hs, cr]
  | cons e l ih =>
    simp only [List.foldl_cons]
    by_cases hc : e.isCreate = true
    · have h1 : scanStep z s e = (s.1.insert e.digest, s.2) := by simp [scanStep, hc]
      rw [h1]
      obtain ⟨h2, h3⟩ := ih (s.1.insert e.digest, s.2) (by
        unfold List.insert; split
        · exact hs
        · rename_i hx; exact List.nodup_cons.2 ⟨by simpa using hx, hs⟩)
      refine ⟨h2, fun x => ?_⟩
      rw [h3]; simp only [List.mem_insert_iff]; simp [hc]; grind
    · have h1 : (scanStep z s e).1 = s.1 := by unfold scanStep; simp only [hc, Bool.false_eq_true, ite_false]; split <;> rfl
      obtain ⟨h2, h3⟩ := ih (scanStep z s e) (by rw [h1]; exact hs)
      refine ⟨h2, fun x => ?_⟩
      rw [h3, h1]; simp [hc]

/-- With `retained = 0` the scan collects the digests with both signs. -/
theorem scanStep_removed (l pre : List (Event D)) (g : Good (pre ++ l)) (s : List D × List D) (h1 : ∀ x, x ∈ s.1 ↔ x ∈ cr pre)
    (hN : s.1.Nodup) (h2 : ∀ x, x ∈ s.2 ↔ x ∈ cr pre ∧ x ∈ ss pre) (hN2 : s.2.Nodup) :
    (l.foldl (scanStep true) s).2.Nodup ∧ ∀ x, x ∈ (l.foldl (scanStep true) s).2 ↔ x ∈ cr (pre ++ l) ∧ x ∈ ss (pre ++ l) := by
  induction l generalizing s pre with
  | nil => simp only [List.foldl_nil, List.append_nil]; exact ⟨hN2, h2⟩
  | cons e l ih =>
    simp only [List.foldl_cons]
    have g' : Good ((pre ++ [e]) ++ l) := by simpa using g
    have hpe := (List.pairwise_append.1 (List.pairwise_append.1 g').1).2.2
    rw [show pre ++ e :: l = (pre ++ [e]) ++ l by simp]
    by_cases hc : e.isCreate = true
    · have hst : scanStep true s e = (s.1.insert e.digest, s.2) := by simp [scanStep, hc]
      rw [hst]
      have hno : e.digest ∉ ss pre := by
        intro h; obtain ⟨a, ha, hac, hae⟩ := mem_ss.1 h
        have := (hpe a ha e (by simp) hae).1; simp [hac] at this
      refine ih (pre ++ [e]) g' _ ?_ ?_ ?_ hN2
      · intro x; simp only [List.mem_insert_iff, h1, cr_append, List.mem_append]; simp [cr, hc]; grind
      · simp only; unfold List.insert; split
        · exact hN
        · rename_i hx; exact List.nodup_cons.2 ⟨by simpa using hx, hN⟩
      · intro x
        simp only [h2, cr_append, ss_append, List.mem_append]
        have : ss [e] = [] := by simp [ss, hc]
        have h3 : cr [e] = [e.digest] := by simp [cr, hc]
        simp only [this, h3, List.not_mem_nil, or_false, List.mem_singleton]
        constructor
        · rintro ⟨a, b⟩; exact ⟨.inl a, b⟩
        · rintro ⟨a | rfl, b⟩
          · exact ⟨a, b⟩
          · exact absurd b hno
    · have hcr : cr [e] = [] := by simp [cr, hc]
      have hss : ss [e] = [e.digest] := by simp [ss, hc]
      have hnd : e.digest ∉ ss pre := by
        intro h; obtain ⟨a, ha, hac, hae⟩ := mem_ss.1 h
        have := (hpe a ha e (by simp) hae).1; simp [hac] at this
      by_cases hm : e.digest ∈ s.1
      · have hst : scanStep true s e = (s.1, s.2 ++ [e.digest]) := by simp [scanStep, hc, hm]
        rw [hst]
        refine ih (pre ++ [e]) g' _ ?_ hN ?_ ?_
        · intro x; simp [h1, cr_append, hcr]
        · intro x
          simp only [List.mem_append, h2, cr_append, ss_append, hcr, hss, List.not_mem_nil, or_false, List.mem_singleton]
          have := (h1 _).1 hm
          constructor
          · rintro (⟨a, b⟩ | rfl)
            · exact ⟨a, .inl b⟩
            · exact ⟨this, .inr rfl⟩
          · rintro ⟨a, b | rfl⟩
            · exact .inl ⟨a, b⟩
            · exact .inr rfl
        · simp only; rw [List.nodup_append]; refine ⟨hN2, by simp, ?_⟩
          intro a ha b hb hab; simp at hb; subst hb hab; exact hnd ((h2 _).1 ha).2
      · have hst : scanStep true s e = s := by simp [scanStep, hc, hm]
        rw [hst]
        refine ih (pre ++ [e]) g' _ ?_ hN ?_ hN2
        · intro x; simp [h1, cr_append, hcr]
        · intro x
          simp only [h2, cr_append, ss_append, hcr, hss, List.append_nil, List.mem_append, List.mem_singleton]
          constructor
          · rintro ⟨a, b⟩; exact ⟨a, .inl b⟩
          · rintro ⟨a, b | rfl⟩
            · exact ⟨a, b⟩
            · exact absurd ((h1 _).2 a) hm

theorem matchStep_fold (l : List (Event D)) (hl : (l.map Event.digest).Nodup) (s : List D × List D) (h1 : s.1.Nodup) (h2 : s.2.Nodup)
    (h3 : ∀ e ∈ l, e.digest ∉ s.2) :
    (l.foldl matchStep s).1.Nodup ∧ (l.foldl matchStep s).2.Nodup ∧
      (∀ x, x ∈ (l.foldl matchStep s).1 ↔ x ∈ s.1 ∧ x ∉ l.map Event.digest) ∧
      (∀ x, x ∈ (l.foldl matchStep s).2 ↔ x ∈ s.2 ∨ (x ∈ ss l ∧ x ∉ s.1)) := by
  induction l generalizing s with
  | nil => simp [h1, h2, ss]
  | cons e l ih =>
    simp only [List.map_cons, List.nodup_cons] at hl
    simp only [List.foldl_cons]
    have hfst : (matchStep s e).1 = s.1.erase e.digest := by
      unfold matchStep; split
      · rfl
      · split
        · rfl
        · rename_i h; exact (List.erase_of_not_mem h).symm
    have hsnd : ∀ x, x ∈ (matchStep s e).2 ↔ x ∈ s.2 ∨ (x ∈ ss [e] ∧ x ∉ s.1) := by
      intro x; unfold matchStep
      by_cases hc : e.isCreate = true
      · simp [hc, ss]
      · have hss : ss [e] = [e.digest] := by simp [ss, hc]
        simp only [hc, Bool.false_eq_true, ite_false, hss, List.mem_singleton]
        by_cases hm : e.digest ∈ s.1
        · simp only [hm, ite_true]; constructor
          · exact .inl
          · rintro (h | ⟨rfl, h⟩); exact h; exact absurd hm h
        · simp only [hm, ite_false, List.mem_insert_iff]; constructor
          · rintro (rfl | h); exact .inr ⟨rfl, hm⟩; exact .inl h
          · rintro (h | ⟨rfl, _⟩); exact .inr h; exact .inl rfl
    have hsN : (matchStep s e).2.Nodup := by
      unfold matchStep; split
      · exact h2
      · split
        · exact h2
        · simp only; unfold List.insert; split
          · exact h2
          · rename_i hx; exact List.nodup_cons.2 ⟨by simpa using hx, h2⟩
    obtain ⟨g1, g2, g3, g4⟩ := ih hl.2 (matchStep s e) (by rw [hfst]; exact h1.erase _) hsN (by
      intro a ha
      rw [hsnd]
      rintro (h | ⟨h, _⟩)
      · exact h3 a (by simp [ha]) h
      · obtain ⟨b, hb, _, hbe⟩ := mem_ss.1 h
        simp at hb; subst hb; exact hl.1 (hbe ▸ List.mem_map_of_mem ha))
    refine ⟨g1, g2, fun x => ?_, fun x => ?_⟩
    · rw [g3, hfst, h1.mem_erase_iff]; simp; grind
    · rw [g4, hsnd, hfst, h1.mem_erase_iff]
      have : ss (e :: l) = ss [e] ++ ss l := by rw [← ss_append]; rfl
      rw [this, List.mem_append]
      constructor
      · rintro ((h | h) | ⟨h, h'⟩)
        · exact .inl h
        · exact .inr ⟨.inl h.1, h.2⟩
        · refine .inr ⟨.inr h, fun hx => h' ⟨?_, hx⟩⟩
          rintro rfl
          obtain ⟨b, hb, _, hbe⟩ := mem_ss.1 h
          exact hl.1 (hbe ▸ List.mem_map_of_mem hb)
      · rintro (h | ⟨h | h, h'⟩)
        · exact .inl (.inl h)
        · exact .inl (.inr ⟨h, h'⟩)
        · exact .inr ⟨h, fun h'' => h' h''.2⟩

/-- The parent's retained frames can be read through the diff. -/
def ReadsFrames (st : Stores D ε) (d : QueueDiff D) (next : Nat) (fs : List (Frame D)) : Prop :=
  ∀ i f, fs[i]? = some f → d.frame st (next - fs.length + i) = .ok f

theorem scan_ok {st : Stores D ε} {d : QueueDiff D} {z : Bool} (fs : List (Frame D)) {seq skip remaining : Nat} {s : List D × List D}
    (hf : ∀ i f, fs[i]? = some f → d.frame st (seq + i) = .ok f) (hs : ∀ f ∈ fs.head?, skip ≤ f.events.length)
    (hr : remaining ≤ ((flat fs).drop skip).length) (hr0 : 0 < remaining) :
    scan st d z fs.length seq skip remaining s = .ok ((((flat fs).drop skip).take remaining).foldl (scanStep z) s) := by
  induction fs generalizing seq skip remaining s with
  | nil => simp [flat] at hr; omega
  | cons f fs ih =>
    have h0 := hf 0 f (by simp)
    have hsk := hs f (by simp)
    have hdrop : (flat (f :: fs)).drop skip = f.events.drop skip ++ flat fs := by
      have : flat (f :: fs) = f.events ++ flat fs := by simp [flat]
      rw [this, List.drop_append_of_le_length hsk]
    simp only [Nat.add_zero] at h0
    rw [hdrop] at hr ⊢
    simp only [List.length_cons, scan, h0, bind, Except.bind, show ¬ skip > f.events.length by omega, ite_false]
    by_cases hd : remaining ≤ (f.events.drop skip).length
    · have hm : min remaining (f.events.drop skip).length = remaining := by omega
      simp only [hm, Nat.sub_self, ite_true, pure, Except.pure]
      rw [List.take_append_of_le_length hd]
    · have hm : min remaining (f.events.drop skip).length = (f.events.drop skip).length := by omega
      simp only [hm, List.take_length]
      rw [ite_eq_right (by omega)]
      rw [ih (seq := seq + 1) (skip := 0) (by intro i g hg; have := hf (i + 1) g (by simpa using hg); rw [← this]; congr 1; omega)
        (by simp) (by simp only [List.drop_zero, List.length_append] at hr ⊢; omega) (by omega)]
      rw [List.take_append, List.take_of_length_le (by omega : (f.events.drop skip).length ≤ remaining), List.foldl_append]
      simp

/-- **`transition_spends` recovers exactly the spend changes of the transition** (as sets; both results are duplicate-free).
`A` active events of the parent, `s` the list transition with consumed prefix `C`. -/
theorem transitionSpends_ok {h : Hashes D} {st : Stores D ε} {d : QueueDiff D} {c : Cursor D} {fs} {sp : D → Bool}
    (S : State h c fs sp) {es : List (Event D)} (v : Valid (active c fs) es) {C : List (Event D)} {s : PS D}
    (p : Post sp (active c fs) es C s) (hf : ReadsFrames st d c.nextSeq fs)
    {child : Cursor D} (hlen : child.length = s.R.length + s.P.length)
    (hns : child.nextSeq = if s.P = [] then c.nextSeq else c.nextSeq + 1) (hnb : c.nextSeq + 1 < U64)
    (hfr : s.P ≠ [] → ∃ f, st.frame c.nextSeq child.tailHash = .ok f ∧ f.events = s.P) :
    ∃ a r, transitionSpends st d c child = .ok (a, r) ∧ a.Nodup ∧ r.Nodup ∧
      (∀ x, x ∈ a ↔ x ∈ s.add) ∧ (∀ x, x ∈ r ↔ x ∈ s.rem) := by
  have hAl := active_length S.wf
  have hsplit := p.split
  have hCl : c.length = C.length + s.R.length := by rw [← hAl, hsplit]; simp
  have happ : (if child.nextSeq ≠ c.nextSeq then do
      let n ← strictAdd c.nextSeq 1
      rassert (child.nextSeq = n)
      let f ← liftR (st.frame c.nextSeq child.tailHash)
      pure f.events
    else pure [] : Res ε (List (Event D))) = .ok s.P := by
    by_cases hP : s.P = []
    · simp [hns, hP, pure, Except.pure]
    · obtain ⟨f, h1, h2⟩ := hfr hP
      rw [ite_eq_right hP] at hns
      rw [ite_eq_left (by omega)]
      simp only [strictAdd_ok (ε := ε) hnb, bind, Except.bind, rassert_ok (ε := ε) hns, h1, liftR, pure, Except.pure, h2]
  unfold transitionSpends
  rw [happ]
  simp only [bind, Except.bind]
  rw [strictSub_ok (by omega)]; simp only
  rw [strictSub_ok (by omega)]; simp only
  rw [show child.length - s.P.length = s.R.length by omega, show c.length - s.R.length = C.length by omega]
  by_cases hC : C.length = 0
  · -- nothing consumed: there were no spends
    have hC' := List.eq_nil_of_length_eq_zero hC
    have hns' : ss es = [] := by
      rw [List.eq_nil_iff_forall_not_mem]; intro x hx
      obtain ⟨e, he, hc, _⟩ := mem_ss.1 hx
      exact p.consumed ⟨e, he, hc⟩ hC'
    simp only [hC, ite_true, pure, Except.pure]
    refine ⟨[], [], rfl, List.nodup_nil, List.nodup_nil, ?_, ?_⟩
    · intro x; rw [p.add, hns']; simp
    · intro x; rw [p.rem, hC']; simp [cr]
  · simp only [hC, ite_false]
    unfold Cursor.firstSeq
    rw [strictSub_ok S.wf.seq]; simp only
    have hcnt := S.wf.count
    have hseq := S.wf.seq
    have htake : ((flat fs).drop c.skip).take C.length = C := by
      have : (flat fs).drop c.skip = C ++ s.R := hsplit
      rw [this]; simp
    rw [show c.nextSeq - (c.nextSeq - c.frameCount) = fs.length by omega]
    rw [scan_ok fs (by intro i f hi; rw [hcnt]; exact hf i f hi) (by intro f hf; exact Nat.le_of_lt (S.wf.skip f hf))
      (by have : ((flat fs).drop c.skip).length = c.length := hAl
          omega) (by omega), htake]
    simp only
    have gC : Good C := by
      have := S.good; rw [hsplit] at this; exact (List.pairwise_append.1 this).1
    obtain ⟨f1, f2⟩ := scanStep_fold (decide (s.R.length = 0)) C ([], []) List.nodup_nil
    by_cases hR : s.R = []
    · have hRl : s.R.length = 0 := by simp [hR]
      simp only [hRl, ite_true, decide_true, pure, Except.pure]
      obtain ⟨g1, g2⟩ := scanStep_removed C [] (by simpa using gC) ([], []) (by simp [cr]) List.nodup_nil (by simp [cr]) List.nodup_nil
      refine ⟨[], _, rfl, List.nodup_nil, g1, ?_, ?_⟩
      · intro x; simp [(p.drained hR).1]
      · intro x; rw [g2, p.rem, S.spent x, hsplit, hR]; simp
    · have hRl : s.R.length ≠ 0 := fun h => hR (List.eq_nil_of_length_eq_zero h)
      have hP := p.p hR
      have gP : (s.P.map Event.digest).Nodup := by
        -- the appended events have distinct digests: a spend's creation is never appended with it
        unfold List.Nodup; rw [List.pairwise_map]
        refine (List.pairwise_append.1 p.good).2.1.imp_of_mem ?_
        intro a b ha hb hab he
        obtain ⟨hac, hbc⟩ := hab he
        rcases (hP a).1 ha with h1 | ⟨_, _, _, h4⟩
        · rcases (hP b).1 hb with h2 | ⟨_, h2, _⟩
          · have := event_eq_of_nodup v.nodup h1 h2 he; subst this; simp [hac] at hbc
          · simp [hbc] at h2
        · rcases (hP b).1 hb with h2 | ⟨_, h2, _⟩
          · exact h4 (he ▸ mem_ss.2 ⟨b, h2, hbc, rfl⟩)
          · simp [hbc] at h2
      simp only [hRl, ite_false, decide_false, pure, Except.pure]
      have hrem0 : (C.foldl (scanStep false) ([], [])).2 = [] := by
        have : ∀ (l : List (Event D)) (s : List D × List D), (l.foldl (scanStep false) s).2 = s.2 := by
          intro l; induction l with
          | nil => intro s; rfl
          | cons e l ih => intro s; simp only [List.foldl_cons, ih]; unfold scanStep; split <;> simp
        exact this C _
      rw [show (decide (s.R.length = 0)) = false by simp [hRl]] at f1 f2
      obtain ⟨m1, m2, m3, m4⟩ := matchStep_fold s.P gP ((C.foldl (scanStep false) ([], [])).1, []) f1 List.nodup_nil (by simp)
      refine ⟨_, _, rfl, m2, by simpa [hrem0] using m1, ?_, ?_⟩
      · intro x
        rw [m4, p.add]
        simp only [List.not_mem_nil, false_or, f2]
        have : x ∈ ss s.P ↔ x ∈ ss es := by
          simp only [mem_ss]
          constructor
          · rintro ⟨e, he, hc, hx⟩
            rcases (hP e).1 he with h | ⟨_, h, _⟩
            · exact ⟨e, h, hc, hx⟩
            · simp [hc] at h
          · rintro ⟨e, he, hc, hx⟩; exact ⟨e, (hP e).2 (.inl he), hc, hx⟩
        rw [this]
      · intro x
        rw [hrem0, List.nil_append, m3, p.rem]
        simp only [f2, List.not_mem_nil, false_or]
        constructor
        · rintro ⟨h1, h2⟩
          refine ⟨h1, ?_⟩
          obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h1
          cases hsp : sp e.digest with
          | true => rfl
          | false =>
            exfalso; apply h2
            by_cases hx : e.digest ∈ ss es
            · obtain ⟨b, hb, _, hbe⟩ := mem_ss.1 hx
              exact List.mem_map.2 ⟨b, (hP b).2 (.inl hb), hbe⟩
            · exact List.mem_map.2 ⟨e, (hP e).2 (.inr ⟨he, hc, hsp, hx⟩), rfl⟩
        · rintro ⟨h1, h2⟩
          refine ⟨h1, ?_⟩
          intro hx
          obtain ⟨b, hb, hbe⟩ := List.mem_map.1 hx
          obtain ⟨a, ha, hac, hae⟩ := mem_cr.1 h1
          have haA : a ∈ active c fs := by rw [hsplit]; simp [ha]
          rcases (hP b).1 hb with h | ⟨_, _, h3, _⟩
          · cases hbc : b.isCreate with
            | true => exact v.fresh x (mem_cr.2 ⟨b, h, hbc, hbe⟩) (List.mem_map.2 ⟨a, haA, hae⟩)
            | false =>
              have := (mem_live.1 (v.spend x (mem_ss.2 ⟨b, h, hbc, hbe⟩))).2
              exact this ((S.spent x).1 h2).2
          · rw [hbe] at h3; simp [h2] at h3

end QuHash
