import QuHash.Store
import QuHash.Tree
/-!
`detach` inverts `attach`, `write_batch`, the prefetching view, and one full block step.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D ε : Type} [DecidableEq D]

theorem Edits.congr {sp : D → Bool} {a r a' r' : List D} (e : Edits sp a r) (ha : a'.Nodup) (hr : r'.Nodup)
    (h1 : ∀ x, x ∈ a' ↔ x ∈ a) (h2 : ∀ x, x ∈ r' ↔ x ∈ r) : Edits sp a' r' :=
  ⟨ha, hr, fun x h => e.add x ((h1 x).1 h), fun x h => e.rem x ((h2 x).1 h)⟩

theorem edit_congr {sp : D → Bool} {a r a' r' : List D} (h1 : ∀ x, x ∈ a' ↔ x ∈ a) (h2 : ∀ x, x ∈ r' ↔ x ∈ r) :
    edit sp a' r' = edit sp a r := by funext x; simp [edit, h1, h2]

/-- **`detach` moves the diff from the child back to the parent.** `a`, `r` are what `transition_spends` returned. -/
theorem detach_rep {st : Stores D ε} {d : QueueDiff D} {sink par : Branch D} {app : Bool} {parent child : Cursor D}
    {added removed : List D} (e : Edits par.spent added removed)
    (rp : Rep d sink (par.child app child.tailHash added removed)) (hp : parent.nextSeq = par.next)
    (hn : child.nextSeq = if app then par.next + 1 else par.next) (hb : child.nextSeq < U64)
    {a r : List D} (ht : transitionSpends st d parent child = .ok (a, r)) (haN : a.Nodup) (hrN : r.Nodup)
    (ha : ∀ x, x ∈ a ↔ x ∈ added) (hr : ∀ x, x ∈ r ↔ x ∈ removed) :
    ∃ d', d.detach st parent child = .ok d' ∧ Rep d' sink par := by
  have hsC := rp.splitC; have hsS := rp.splitS
  have hnext : (d.nextSeq : Res ε Nat) = .ok child.nextSeq := by
    unfold QueueDiff.nextSeq
    have : d.split + d.attached.length = child.nextSeq := by rw [hsC, hn]; rfl
    rw [strictAdd_ok (by omega), this]
  have hedit : ∀ x, edit par.spent added removed x = if x ∈ added then true else if x ∈ removed then false else par.spent x := by
    intro x; unfold edit; by_cases h1 : x ∈ added <;> by_cases h2 : x ∈ removed <;> simp [h1, h2]
  have hdis : ∀ x, x ∈ added → x ∉ removed := fun x h1 h2 => by
    have := e.add x h1; have := e.rem x h2; simp_all
  have hsp : SpRep d.spends sink.spent (edit par.spent added removed) := rp.spends
  obtain ⟨m1, h1, r1⟩ := setAll_rep (ε := ε) (b := false) a hsp haN (by
    intro x hx; rw [hedit]; simp [(ha x).1 hx])
  obtain ⟨m2, h2, r2⟩ := setAll_rep (ε := ε) (b := true) r r1 hrN (by
    intro x hx
    have hx' := (hr x).1 hx
    have hx2 : x ∉ added := fun h => hdis x h hx'
    simp only [show x ∉ a from fun h => hx2 ((ha x).1 h), ite_false, hedit, hx2, hx', ite_true]; simp)
  have r3 : SpRep m2 sink.spent par.spent := by
    have : (fun y => if y ∈ r then true else if y ∈ a then false else edit par.spent added removed y) = par.spent := by
      funext y
      simp only [ha, hr, hedit]
      by_cases h1 : y ∈ removed
      · simp [h1, e.rem y h1]
      · by_cases h2 : y ∈ added
        · simp [h1, h2, e.add y h2]
        · simp [h1, h2]
    rw [← this]; exact r2
  unfold QueueDiff.detach
  simp only [hnext, bind, Except.bind, rassert_ok, ht]
  cases app with
  | false =>
    simp only [Bool.false_eq_true, ite_false] at hn
    simp only [hn, hp, ne_eq, not_true, ite_false, pure, Except.pure, h1, h2]
    refine ⟨_, rfl, ?_⟩
    exact ⟨hsS, by simpa [Branch.child] using hsC, by simpa [Branch.child] using rp.common, rp.det, by simpa [Branch.child] using rp.att, rp.canon, r3⟩
  | true =>
    simp only [ite_true] at hn
    simp only [Branch.child, ite_true] at hsC
    simp only [hn, hp, show par.next + 1 ≠ par.next by omega, ne_eq, not_false_eq_true, ite_true]
    by_cases hat : d.attached = []
    · simp only [hat, List.getLast?_nil, pure, Except.pure, h1, h2]
      refine ⟨_, rfl, ?_⟩
      simp only [hat, List.length_nil, Nat.add_zero] at hsC
      have hlast := rp.common par.next (by omega)
      simp only [Branch.child, true_and, ite_true] at hlast
      refine ⟨by simp; omega, by simp, ?_, ?_, by simp, by simp, r3⟩
      · intro i hi
        have := rp.common i (by simp only at hi; omega)
        simpa [Branch.child, show i ≠ par.next by simp only at hi; omega] using this
      · intro i hi
        simp only [List.reverse_append, List.reverse_singleton, List.singleton_append]
        cases i with
        | zero => simp [hlast]
        | succ i =>
          simp at hi
          rw [List.getElem?_cons_succ, rp.det i hi, hsC]; congr 2; omega
    · obtain ⟨t, x, htx⟩ : ∃ t x, d.attached = t ++ [x] := ⟨_, _, (List.dropLast_concat_getLast hat).symm⟩
      have hl := rp.att t.length (by simp [htx])
      rw [htx] at hsC
      simp only [List.length_append, List.length_singleton] at hsC
      have hidx : d.split + t.length = par.next := by omega
      simp [htx, Branch.child, hidx] at hl
      subst hl
      simp only [htx, List.getLast?_concat, List.dropLast_concat, rassert_ok, pure, Except.pure, h1, h2]
      refine ⟨_, rfl, ?_⟩
      refine ⟨hsS, hidx, ?_, rp.det, ?_, ?_, r3⟩
      · intro i hi
        have := rp.common i hi
        simp only at hi
        simpa [Branch.child, show i ≠ par.next by omega] using this
      · intro i hi
        simp only at hi ⊢
        have := rp.att i (by simp [htx]; omega)
        rw [htx, List.getElem?_append_left hi] at this
        simpa [Branch.child, show d.split + i ≠ par.next by omega] using this
      · intro b hb
        apply rp.canon b
        simp only at hb
        rw [htx]; cases t with
        | nil => simp at hb
        | cons y t => simpa using hb

/-! ## `write_batch` (view.rs:117) and `apply_changes` (active_frame.rs:40) -/

/-- The write loop of `apply_changes`. -/
def writeTails (act : Nat → Option D) (seq : Nat) : List D → Nat → Option D
  | [] => act
  | t :: ts => writeTails (fun i => if i = seq then some t else act i) (seq + 1) ts

/-- Then the deletions `for obsolete in seq..old_suffix.end`. -/
def applyChanges (act : Nat → Option D) (start stop : Nat) (tails : List D) : Nat → Option D :=
  fun i => if start + tails.length ≤ i ∧ i < stop then none else writeTails act start tails i

theorem writeTails_eq (act : Nat → Option D) (seq : Nat) (ts : List D) (i : Nat) :
    writeTails act seq ts i = if seq ≤ i ∧ i < seq + ts.length then ts[i - seq]? else act i := by
  induction ts generalizing act seq with
  | nil => rw [ite_eq_right (by simp)]; rfl
  | cons t ts ih =>
    simp only [writeTails, ih, List.length_cons]
    by_cases h1 : i = seq
    · subst h1; rw [ite_eq_right (by omega), ite_eq_left (by omega)]; simp
    · by_cases h2 : seq + 1 ≤ i ∧ i < seq + 1 + ts.length
      · rw [ite_eq_left h2, ite_eq_left (by omega), show i - seq = (i - (seq + 1)) + 1 by omega]; simp
      · rw [ite_eq_right h2, ite_eq_right h1, ite_eq_right (by omega)]

/-- **`write_batch` turns the sink's indexes into the winner's.** `lo` is the pruning boundary of `ActiveFrame`. -/
theorem writeBatch_ok {d : QueueDiff D} {sink cand : Branch D} (r : Rep d sink cand) {act : Nat → Option D} {lo : Nat}
    (ha : ∀ i, lo ≤ i → act i = if i < sink.next then some (sink.tail i) else none) :
    (∀ i, lo ≤ i → applyChanges act d.split (d.split + d.detached.length) d.attached i =
      if i < cand.next then some (cand.tail i) else none) ∧
    ∀ x, (d.spends x).getD (sink.spent x) = cand.spent x := by
  have h1 := r.splitS; have h2 := r.splitC
  constructor
  · intro i hi
    unfold applyChanges
    rw [writeTails_eq, ha i hi]
    by_cases ha : i < d.split
    · rw [ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left (by omega), ite_eq_left (by omega), r.common i ha]
    · by_cases hc : i < cand.next
      · rw [ite_eq_right (by omega), ite_eq_left (by omega), ite_eq_left hc, r.att (i - d.split) (by omega)]
        congr 2; omega
      · rw [ite_eq_right hc]
        split
        · rfl
        · rw [ite_eq_right (by omega), ite_eq_right (by omega)]
  · intro x; rw [r.spends x]; split
    · rename_i h; simp [h]
    · simp

/-! ## The view -/

/-- view.rs:234 `QueueView`: the two caches. -/
structure Cache (D : Type) where
  frames : Nat → Option (Frame D)
  spends : D → Option Bool

/-- view.rs:283 `QueueReader for QueueView` -/
def viewReader (st : Stores D ε) (d : QueueDiff D) (k : Cache D) : Reader D ε where
  frame seq := match k.frames seq with
    | some f => .ok f
    | none => d.frameE st seq
  isSpent x := match (d.spends x).or (k.spends x) with
    | some b => .ok b
    | none => st.isSpent x

/-- view.rs:259 loop of `prefetch`. State: cached frames, unresolved digests. -/
def prefetchLoop (st : Stores D ε) (d : QueueDiff D) (newSpends : List D) : Nat → Nat → Nat → Nat → (Nat → Option (Frame D)) × List D →
    Res ε ((Nat → Option (Frame D)) × List D)
  | 0, _, _, _, s => pure s
  | k + 1, seq, skip, remaining, s =>
    if remaining = 0 then pure s else do
    let f ← liftR (d.frameE st seq)
    if skip > f.events.length then .error .panic else
    let events := f.events.drop skip
    let count := min remaining events.length
    let un := (events.take count).filter (fun e => e.isCreate && decide (e.digest ∉ newSpends) && (d.spends e.digest).isNone)
    prefetchLoop st d newSpends k (seq + 1) 0 (remaining - count)
      (fun i => if i = seq then some f else s.1 i, s.2 ++ un.map Event.digest)

/-- `is_spent_batch`: one answer per digest, the same as single reads (RocksDB assumption). -/
def fillSpends (st : Stores D ε) : List D → (D → Option Bool) → Res ε (D → Option Bool)
  | [], m => pure m
  | x :: l, m => do
    let b ← liftR (st.isSpent x)
    fillSpends st l (upd m x (some b))

/-- view.rs:248 `prefetch` -/
def prefetch (st : Stores D ε) (d : QueueDiff D) (parent : Cursor D) (es : List (Event D)) : Res ε (Cache D) := do
  let newSpends := markAll es []
  let first ← parent.firstSeq
  let s ← prefetchLoop st d newSpends (parent.nextSeq - first) first parent.skip (min parent.length (min (K * newSpends.length) (U64 - 1)))
    (fun _ => none, [])
  let m ← fillSpends st s.2 (fun _ => none)
  pure ⟨s.1, m⟩

/-- **Prefetching does not change any answer.** -/
theorem prefetch_same {st : Stores D ε} {d : QueueDiff D} {parent : Cursor D} {es : List (Event D)} {k : Cache D}
    (h : prefetch st d parent es = .ok k) : viewReader st d k = viewReader st d ⟨fun _ => none, fun _ => none⟩ := by
  have loop : ∀ n seq skip rem s s', (∀ i f, s.1 i = some f → d.frameE st i = .ok f) →
      prefetchLoop st d (markAll es []) n seq skip rem s = .ok s' → ∀ i f, s'.1 i = some f → d.frameE st i = .ok f := by
    intro n
    induction n with
    | zero => intro seq skip rem s s' hs h; simp only [prefetchLoop, pure, Except.pure, Except.ok.injEq] at h; subst h; exact hs
    | succ n ih =>
      intro seq skip rem s s' hs h
      unfold prefetchLoop at h
      split at h
      · simp only [pure, Except.pure, Except.ok.injEq] at h; subst h; exact hs
      · simp only [bind, Except.bind] at h
        cases hf : d.frameE st seq with
        | error e => simp [hf, liftR] at h
        | ok f =>
          simp only [hf, liftR] at h
          split at h
          · simp at h
          · refine ih _ _ _ _ _ ?_ h
            intro i g hg
            simp only at hg
            split at hg
            · rename_i hi; subst hi; simp at hg; subst hg; exact hf
            · exact hs i g hg
  have fl : ∀ l m m', (∀ x b, m x = some b → st.isSpent x = .ok b) → fillSpends st l m = .ok m' → ∀ x b, m' x = some b → st.isSpent x = .ok b := by
    intro l
    induction l with
    | nil => intro m m' hm h; simp only [fillSpends, pure, Except.pure, Except.ok.injEq] at h; subst h; exact hm
    | cons y l ih =>
      intro m m' hm h
      simp only [fillSpends, bind, Except.bind] at h
      cases hb : st.isSpent y with
      | error e => simp [hb, liftR] at h
      | ok b =>
        simp only [hb, liftR] at h
        refine ih _ _ ?_ h
        intro x c hx; unfold upd at hx
        split at hx
        · rename_i hy; subst hy; simp at hx; subst hx; exact hb
        · exact hm x c hx
  unfold prefetch at h
  simp only [bind, Except.bind] at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · rename_i s hs
      split at h
      · simp at h
      · rename_i m hm
        simp only [pure, Except.pure, Except.ok.injEq] at h; subst h
        have hF := loop _ _ _ _ _ _ (by simp) hs
        have hS := fl _ _ _ (by simp) hm
        unfold viewReader
        congr 1
        · funext i; simp only
          cases hi : s.1 i with
          | none => rfl
          | some f => exact (hF i f hi).symm
        · funext x; simp only [Option.or_none]
          cases hd : d.spends x with
          | some b => simp
          | none =>
            simp only [Option.none_or]
            cases hx : m x with
            | none => rfl
            | some b => exact (hS x b hx).symm

/-- Every read that prefetching performs succeeds on a readable queue, and no `strict_*` or slice panics. -/
theorem prefetch_ok {h : Hashes D} {st : Stores D ε} {d : QueueDiff D} {c : Cursor D} {fs} (w : CWF h c fs)
    (hf : ∀ i f, fs[i]? = some f → d.frameE st (c.nextSeq - fs.length + i) = .ok f)
    (hs : ∀ x, ∃ b, st.isSpent x = .ok b) (es : List (Event D)) : ∃ k, prefetch st d c es = .ok k := by
  have loop : ∀ (fs : List (Frame D)) seq skip rem s, (∀ i f, fs[i]? = some f → d.frameE st (seq + i) = .ok f) →
      (∀ f ∈ fs.head?, skip ≤ f.events.length) → ∃ s', prefetchLoop st d (markAll es []) fs.length seq skip rem s = .ok s' := by
    intro fs
    induction fs with
    | nil => intro seq skip rem s _ _; exact ⟨s, rfl⟩
    | cons f fs ih =>
      intro seq skip rem s h1 h2
      simp only [List.length_cons, prefetchLoop]
      by_cases hrem : rem = 0
      · rw [ite_eq_left hrem]; exact ⟨s, rfl⟩
      · rw [ite_eq_right hrem]
        have h0 := h1 0 f (by simp)
        have hsk := h2 f (by simp)
        simp only [Nat.add_zero] at h0
        simp only [h0, liftR, bind, Except.bind]
        rw [ite_eq_right (by omega)]
        exact ih _ _ _ _ (by intro i g hg; have := h1 (i + 1) g (by simpa using hg); rw [← this]; congr 1; omega) (by simp)
  have fl : ∀ l m, ∃ m', fillSpends st l m = .ok m' := by
    intro l
    induction l with
    | nil => intro m; exact ⟨m, rfl⟩
    | cons x l ih =>
      intro m; obtain ⟨b, hb⟩ := hs x
      simp only [fillSpends, hb, liftR, bind, Except.bind]; exact ih _
  have hcnt := w.count; have hseq := w.seq
  unfold prefetch Cursor.firstSeq
  rw [strictSub_ok hseq]
  simp only [bind, Except.bind]
  rw [show c.nextSeq - (c.nextSeq - c.frameCount) = fs.length by omega]
  obtain ⟨s, hs'⟩ := loop fs (c.nextSeq - c.frameCount) c.skip (min c.length (min (K * (markAll es []).length) (U64 - 1))) (fun _ => none, [])
    (by rw [hcnt]; exact hf) (fun f hf => Nat.le_of_lt (w.skip f hf))
  simp only [hs']
  obtain ⟨m, hm⟩ := fl s.2 (fun _ => none)
  simp only [hm, pure, Except.pure]
  exact ⟨_, rfl⟩

/-! ## One block on top of a candidate -/

/-- The stores hold the sink's indexes: `ActiveFrame` from ordinal `lo` on, and the sink's spend set. -/
structure SinkReads (st : Stores D ε) (sink : Branch D) (lo : Nat) : Prop where
  active : ∀ i, lo ≤ i → i < sink.next → st.active i = .ok (sink.tail i)
  spent : ∀ x, st.isSpent x = .ok (sink.spent x)

/-- The branch `b` ends in the well-formed queue `(c, fs)`, whose frames are stored. -/
structure Loaded (h : Hashes D) (st : Stores D ε) (b : Branch D) (c : Cursor D) (fs : List (Frame D)) (lo : Nat) : Prop where
  state : State h c fs b.spent
  next : b.next = c.nextSeq
  lo : lo ≤ c.nextSeq - fs.length
  stored : ∀ i f, fs[i]? = some f → st.frame (c.nextSeq - fs.length + i) (b.tail (c.nextSeq - fs.length + i)) = .ok f

theorem frameE_ok {h : Hashes D} {st : Stores D ε} {d : QueueDiff D} {sink cand : Branch D} {c : Cursor D} {fs lo}
    (r : Rep d sink cand) (sr : SinkReads st sink lo) (l : Loaded h st cand c fs lo) :
    ∀ i f, fs[i]? = some f → d.frameE st (c.nextSeq - fs.length + i) = .ok f := by
  intro i f hi
  have hlt : i < fs.length := by
    rcases Nat.lt_or_ge i fs.length with h | h
    · exact h
    · rw [List.getElem?_eq_none h] at hi; simp at hi
  have hstd := l.stored i f hi
  have hle : fs.length ≤ c.nextSeq := by rw [← l.state.wf.count]; exact l.state.wf.seq
  have hlo := l.lo; have hnx := l.next; have h1 := r.splitS; have h2 := r.splitC
  unfold QueueDiff.frameE
  by_cases hs : c.nextSeq - fs.length + i < d.split
  · rw [ite_eq_left hs, sr.active _ (by omega) (by omega), ← r.common _ hs]; exact hstd
  · rw [ite_eq_right hs]
    have := r.att (c.nextSeq - fs.length + i - d.split) (by omega)
    rw [show d.split + (c.nextSeq - fs.length + i - d.split) = c.nextSeq - fs.length + i by omega] at this
    rw [this]; exact hstd

/-- The view agrees with the candidate's state, so `apply_correct` applies to it. -/
theorem view_agrees {h : Hashes D} {st : Stores D ε} {d : QueueDiff D} {sink cand : Branch D} {c : Cursor D} {fs lo}
    (r : Rep d sink cand) (sr : SinkReads st sink lo) (l : Loaded h st cand c fs lo) {es k} (hk : prefetch st d c es = .ok k) :
    Agrees (viewReader st d k) c fs cand.spent := by
  rw [prefetch_same hk]
  refine ⟨fun i f hi => frameE_ok r sr l i f hi, ?_⟩
  intro e _ _
  simp only [viewReader, Option.or_none, r.spends, sr.spent]
  split <;> rename_i h
  · split at h
    · simp at h
    · simp at h; rw [h]
  · split at h
    · rename_i h'; rw [h']
    · simp at h

theorem Good.edits {sp : D → Bool} {A es C : List (Event D)} {s : PS D} (p : Post sp A es C s) : Edits sp s.add s.rem :=
  ⟨p.addN, p.remN, p.addF, fun x hx => ((p.rem x).1 hx).2⟩

/-- **One block.** From a candidate whose queue is loaded: prefetch, apply, store the frame (`st'`), attach. Everything succeeds, the
diff now describes the child, the child is loaded, and detaching gives back exactly the diff we started from. -/
theorem block_step {h : Hashes D} {st st' : Stores D ε} {d : QueueDiff D} {sink cand : Branch D} {c : Cursor D} {fs lo}
    (r : Rep d sink cand) (sr : SinkReads st sink lo) (l : Loaded h st cand c fs lo) {es : List (Event D)}
    (v : Valid (active c fs) es) (hl : 2 * c.length + c.skip + es.length < U64) (hn : c.nextSeq + 1 < U64)
    (hst : ∀ u, apply h (viewReader st d ⟨fun _ => none, fun _ => none⟩) c es = .ok u →
      (∀ i t f, st.frame i t = .ok f → st'.frame i t = .ok f) ∧ st'.active = st.active ∧ st'.isSpent = st.isSpent ∧
      ∀ f ∈ u.frame, st'.frame c.nextSeq u.cursor.tailHash = .ok f) :
    ∃ k u d' fs', prefetch st d c es = .ok k ∧ apply h (viewReader st d k) c es = .ok u ∧
      (d.attach u.cursor u.added u.removed : Res ε _) = .ok d' ∧
      Rep d' sink (cand.child u.frame.isSome u.cursor.tailHash u.added u.removed) ∧
      Loaded h st' (cand.child u.frame.isSome u.cursor.tailHash u.added u.removed) u.cursor fs' lo ∧
      (∀ x, x ∈ live (active u.cursor fs') ↔ (x ∈ live (active c fs) ∧ x ∉ ss es) ∨ x ∈ cr es) ∧
      d'.detach st' c u.cursor = .ok d := by
  obtain ⟨k, hk⟩ := prefetch_ok l.state.wf (frameE_ok r sr l) (fun x => ⟨_, sr.spent x⟩) es
  have ag := view_agrees r sr l hk
  obtain ⟨u, pre, fs1, C, h1, h2, h3, h4, h5, h6, _, h8, h9⟩ := apply_correct l.state ag v hl hn
  have h1' := h1
  rw [prefetch_same hk] at h1'
  obtain ⟨g1, g2, g3, g4⟩ := hst u h1'
  have hed := Good.edits h4
  simp only at hed
  have hns : u.cursor.nextSeq = if u.frame.isSome then cand.next + 1 else cand.next := by
    rw [h8, l.next]; cases u.frame <;> simp
  have hbound : u.cursor.nextSeq < U64 := by rw [hns, l.next]; split <;> omega
  obtain ⟨d', a1, a2⟩ := attach_rep (ε := ε) r hed (child := u.cursor) (app := u.frame.isSome) hns hbound
  have hcnt := l.state.wf.count; have hseq := l.state.wf.seq; have hnx := l.next
  have hload : Loaded h st' (cand.child u.frame.isSome u.cursor.tailHash u.added u.removed) u.cursor (fs1 ++ u.frame.toList) lo := by
    refine ⟨h3, hns.symm, ?_, ?_⟩
    · have := l.lo; rw [h8, h2] at *; simp at *; omega
    · intro i f hi
      have hstart : u.cursor.nextSeq - (fs1 ++ u.frame.toList).length = c.nextSeq - fs.length + pre.length := by
        rw [h8, h2]; rw [hcnt, h2] at hseq; simp at hseq ⊢; omega
      rw [hstart]
      by_cases hi1 : i < fs1.length
      · rw [List.getElem?_append_left hi1] at hi
        have hidx : c.nextSeq - fs.length + pre.length + i = c.nextSeq - fs.length + (pre.length + i) := by omega
        have := l.stored (pre.length + i) f (by rw [h2, List.getElem?_append_right (by omega)]; simpa using hi)
        rw [hidx]
        have hne : c.nextSeq - fs.length + (pre.length + i) ≠ cand.next := by
          rw [hnx, h2]; rw [hcnt, h2] at hseq; simp at hseq ⊢; omega
        simp only [Branch.child, hne, and_false, ite_false]
        exact g1 _ _ _ this
      · rw [List.getElem?_append_right (by omega)] at hi
        cases hu : u.frame with
        | none => simp [hu] at hi
        | some g =>
          simp [hu] at hi
          obtain ⟨hi2, hg⟩ := List.getElem?_eq_some_iff.1 hi
          simp at hi2 hg
          subst hg
          have hidx : c.nextSeq - fs.length + pre.length + i = c.nextSeq := by
            rw [h2]; rw [hcnt, h2] at hseq; simp at hseq ⊢; omega
          rw [hidx]
          simp only [Branch.child, Option.isSome_some, hnx, true_and, ite_true]
          exact g4 g (by simp [hu])
  refine ⟨k, u, d', _, hk, h1, a1, a2, hload, h6, ?_⟩
  -- the parent's frames are readable through the child's diff
  have sr' : SinkReads st' sink lo := ⟨by rw [g2]; exact sr.active, by rw [g3]; exact sr.spent⟩
  have hpar : ReadsFrames st' d' c.nextSeq fs := by
    intro i f hi
    have hlt : i < fs.length := (List.getElem?_eq_some_iff.1 hi).1
    have hstd := g1 _ _ _ (l.stored i f hi)
    have hlo := l.lo; have e1 := a2.splitS; have e2 := a2.splitC
    have hle : fs.length ≤ c.nextSeq := by omega
    have hne : c.nextSeq - fs.length + i ≠ cand.next := by omega
    have hcn : cand.next ≤ (cand.child u.frame.isSome u.cursor.tailHash u.added u.removed).next := by
      simp only [Branch.child]; split <;> omega
    unfold QueueDiff.frame QueueDiff.frameE
    by_cases hs : c.nextSeq - fs.length + i < d'.split
    · have hc := a2.common _ hs
      simp only [Branch.child, hne, and_false, ite_false] at hc
      rw [ite_eq_left hs, sr'.active _ (by omega) (by omega), ← hc]
      simp only [bind, Except.bind, hstd]; rfl
    · rw [ite_eq_right hs]
      have := a2.att (c.nextSeq - fs.length + i - d'.split) (by omega)
      rw [show d'.split + (c.nextSeq - fs.length + i - d'.split) = c.nextSeq - fs.length + i by omega] at this
      simp only [Branch.child, hne, and_false, ite_false] at this
      rw [this]; simp only [pure, Except.pure, bind, Except.bind, hstd]; rfl
  have hPnil : flat u.frame.toList = [] ↔ u.frame = none := by
    cases hu : u.frame with
    | none => simp [flat]
    | some f => simp [flat]; exact (h9 f (by simp [hu])).2.2.1
  obtain ⟨a, rm, t1, t2, t3, t4, t5⟩ := transitionSpends_ok (st := st') (d := d') l.state v h4 hpar (child := u.cursor)
    (by
      have q1 := active_length h3.wf
      rw [← q1, h5]
      have : (active c fs).length = c.length := active_length l.state.wf
      simp [List.length_take]; omega)
    (by
      rw [h8]
      cases hu : u.frame with
      | none => simp [flat]
      | some f => rw [ite_eq_right (by intro h; exact absurd (hPnil.1 (by rw [hu]; exact h)) (by simp [hu]))]; simp) hn
    (by
      intro hne
      simp only at hne
      cases hu : u.frame with
      | none => simp [hu, flat] at hne
      | some f => exact ⟨f, g4 f (by simp [hu]), by simp [flat]⟩)
  obtain ⟨d2, b1, b2⟩ := detach_rep hed a2 hnx.symm hns hbound t1 t2 t3 t4 t5
  rw [b1, b2.unique r]

/-- Two stored frames with true roots under the same key are equal, or a collision is exhibited. So keeping an existing
row (`insert_batch(..).idempotent()`) stores the right frame. -/
theorem stored_unique (H : Pre D → D) {f g : Frame D} (hf : f.frameRoot = pageTree H f.events) (hg : g.frameRoot = pageTree H g.events)
    (h1 : f.events.length < U64) (h2 : g.events.length < U64)
    (h : (hashes H).link f.prevTail f.events.length f.frameRoot = (hashes H).link g.prevTail g.events.length g.frameRoot) :
    f = g ∨ Collision H := by
  by_cases he : (f.prevTail, f.events.length, f.frameRoot) = (g.prevTail, g.events.length, g.frameRoot)
  · simp only [Prod.mk.injEq] at he
    rcases pageTree_binding H f.events g.events (by rw [← hf, he.2.2, hg]) with e | e
    · left; cases f; cases g; simp_all
    · exact .inr e
  · have h' : H (.link f.prevTail f.events.length f.frameRoot) = H (.link g.prevTail g.events.length g.frameRoot) := h
    exact .inr (.of h' (by simpa using he) h1 h2)

end QuHash
