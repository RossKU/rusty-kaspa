import QuHash.Stream
import QuHash.View
/-!
`ImportIndex` (quhash_import.rs:91-172) and `BucketHistogram` (lib.rs:140).
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D : Type} [DecidableEq D]

/-- lib.rs:131 `Bucket::tag` -/
def tagOf (bucket : UInt8) (create : Bool) : UInt8 := (bucket <<< 1) ||| (if create then 1 else 0)

theorem uint8_forall {p : UInt8 → Prop} (h : ∀ n, n < 256 → p (UInt8.ofNat n)) (t : UInt8) : p t := by
  have := h t.toNat t.toNat_lt
  rwa [UInt8.ofNat_toNat] at this

theorem tag_roundtrip (e : Event D) : tagOf e.bucket e.isCreate = e.tag := by
  have : ∀ t : UInt8, tagOf (t >>> 1) (!(t &&& 1 == 0)) = t := uint8_forall (by decide +kernel)
  exact this e.tag
theorem tagOf_create (t : UInt8) (c : Bool) : (!((tagOf (t >>> 1) c) &&& 1 == 0)) = c := by
  cases c <;> revert t <;> exact uint8_forall (by decide +kernel)
theorem tagOf_bucket (t : UInt8) (c : Bool) : (tagOf (t >>> 1) c) >>> 1 = t >>> 1 := by
  cases c <;> revert t <;> exact uint8_forall (by decide +kernel)
theorem bucket_lt (t : UInt8) : (t >>> 1).toNat < 128 := by revert t; exact uint8_forall (by decide +kernel)

/-- `IndexEntry`: one byte (an unmatched tag) or an empty value (a completed pair). -/
inductive Entry where
  | unmatched (tag : UInt8)
  | paired
  deriving DecidableEq

abbrev Hist := Nat → Nat

/-- One event of `record_events`. `idx` is the persisted index, the state is `pending` and the histogram. -/
def recStep (idx : D → Option Entry) (s : (D → Option Entry) × Hist) (e : Event D) : R ((D → Option Entry) × Hist) :=
  let set (v : Entry) : D → Option Entry := fun x => if x = e.digest then some v else s.1 x
  match (s.1 e.digest).or (idx e.digest) with
  | none =>
    if e.isCreate then do
      let n ← strictAdd (s.2 e.bucket.toNat) 1
      pure (set (.unmatched (tagOf e.bucket true)), fun b => if b = e.bucket.toNat then n else s.2 b)
    else pure (set (.unmatched (tagOf e.bucket false)), s.2)
  | some (.unmatched t) =>
    if e.isCreate ∧ t = tagOf e.bucket false then pure (set .paired, s.2)
    else .error (.read "invalid event pair or mismatched bucket")
  | some .paired => .error (.read "digest repeated after a spend pair")

/-- quhash_import.rs:112 the loops of `record_events`: frames newest first, each traversed backwards. -/
def recordEvents (idx : D → Option Entry) (hist : Hist) (frames : List (List (Event D))) : R ((D → Option Entry) × Hist) :=
  frames.foldlM (fun s es => es.reverse.foldlM (recStep idx) s) (fun _ => none, hist)

/-! ## What the index means -/

/-- The index after traversing `A` backwards. -/
def idxOf : List (Event D) → D → Option Entry
  | [], _ => none
  | e :: A, x => if e.digest = x then (if idxOf A x = none then some (.unmatched e.tag) else some .paired) else idxOf A x

/-- The two events of a digest agree on the bucket. -/
def SameBucket (A : List (Event D)) : Prop := ∀ a ∈ A, ∀ b ∈ A, a.digest = b.digest → a.bucket = b.bucket

/-- Live creations of bucket `b` whose digest is not in `dn`. -/
def cntP (A : List (Event D)) (dn : List D) (b : Nat) (e : Event D) : Bool :=
  e.isCreate && decide (e.digest ∉ ss A) && decide (e.digest ∉ dn) && decide (e.bucket.toNat = b)
def cnt (A : List (Event D)) (dn : List D) (b : Nat) : Nat := A.countP (cntP A dn b)

theorem idxOf_none {A : List (Event D)} {x} : idxOf A x = none ↔ ∀ e ∈ A, e.digest ≠ x := by
  induction A with
  | nil => simp [idxOf]
  | cons e A ih =>
    unfold idxOf
    by_cases h : e.digest = x
    · simp only [h, ite_true]; constructor
      · split <;> simp
      · intro h'; exact absurd h (h' e (by simp))
    · simp only [h, ite_false, ih]; simp [h]

theorem idxOf_unmatched {A : List (Event D)} {x t} (h : idxOf A x = some (.unmatched t)) :
    ∃ e ∈ A, e.digest = x ∧ e.tag = t ∧ ∀ e' ∈ A, e'.digest = x → e' = e := by
  induction A with
  | nil => simp [idxOf] at h
  | cons e A ih =>
    unfold idxOf at h
    by_cases hx : e.digest = x
    · simp only [hx, ite_true] at h
      split at h
      · rename_i hn
        simp only [Option.some.injEq, Entry.unmatched.injEq] at h
        refine ⟨e, by simp, hx, h, ?_⟩
        intro e' he' hx'
        rcases List.mem_cons.1 he' with h' | h'
        · exact h'
        · exact absurd hx' (idxOf_none.1 hn e' h')
      · simp at h
    · simp only [hx, ite_false] at h
      obtain ⟨a, ha, h1, h2, h3⟩ := ih h
      refine ⟨a, by simp [ha], h1, h2, ?_⟩
      intro e' he' hx'
      rcases List.mem_cons.1 he' with h' | h'
      · subst h'; exact absurd hx' hx
      · exact h3 e' h' hx'

theorem idxOf_paired {A : List (Event D)} (g : Good A) {x} : idxOf A x = some .paired ↔ x ∈ cr A ∧ x ∈ ss A := by
  constructor
  · intro h
    induction A with
    | nil => simp [idxOf] at h
    | cons e A ih =>
      have g' := List.pairwise_cons.1 g
      unfold idxOf at h
      by_cases hx : e.digest = x
      · simp only [hx, ite_true] at h
        split at h
        · simp at h
        · rename_i hn
          rw [idxOf_none] at hn
          simp only [Classical.not_forall, Classical.not_not] at hn
          obtain ⟨a, ha, hax⟩ := hn
          obtain ⟨h1, h2⟩ := g'.1 a ha (hx.trans hax.symm)
          exact ⟨mem_cr.2 ⟨e, by simp, h1, hx⟩, mem_ss.2 ⟨a, by simp [ha], h2, hax⟩⟩
      · simp only [hx, ite_false] at h
        obtain ⟨h1, h2⟩ := ih g'.2 h
        obtain ⟨a, ha, h1⟩ := mem_cr.1 h1
        obtain ⟨b, hb, h2⟩ := mem_ss.1 h2
        exact ⟨mem_cr.2 ⟨a, by simp [ha], h1⟩, mem_ss.2 ⟨b, by simp [hb], h2⟩⟩
  · rintro ⟨h1, h2⟩
    obtain ⟨a, ha, hac, hax⟩ := mem_cr.1 h1
    obtain ⟨b, hb, hbc, hbx⟩ := mem_ss.1 h2
    cases h : idxOf A x with
    | none => exact absurd hax (idxOf_none.1 h a ha)
    | some v =>
      cases v with
      | paired => rfl
      | unmatched t =>
        obtain ⟨e, _, _, _, h3⟩ := idxOf_unmatched h
        have e1 := h3 a ha hax; have e2 := h3 b hb hbx
        subst e1 e2; simp [hac] at hbc

theorem idxOf_live {A : List (Event D)} (g : Good A) {x} (h : x ∈ live A) :
    ∃ e ∈ A, e.isCreate = true ∧ e.digest = x ∧ idxOf A x = some (.unmatched e.tag) := by
  obtain ⟨h1, h2⟩ := mem_live.1 h
  obtain ⟨a, ha, hac, hax⟩ := mem_cr.1 h1
  cases h : idxOf A x with
  | none => exact absurd hax (idxOf_none.1 h a ha)
  | some v =>
    cases v with
    | paired => exact absurd ((idxOf_paired g).1 h).2 h2
    | unmatched t =>
      obtain ⟨e, he, h4, h5, h3⟩ := idxOf_unmatched h
      have := h3 a ha hax; subst this
      exact ⟨a, ha, hac, hax, by rw [h5]⟩

theorem live_of_unmatched {A : List (Event D)} {x} {b : UInt8} (h : idxOf A x = some (.unmatched (tagOf (b >>> 1) true))) :
    x ∈ live A ∧ ∃ e ∈ A, e.isCreate = true ∧ e.digest = x ∧ e.bucket = b >>> 1 := by
  obtain ⟨e, he, h1, h2, h3⟩ := idxOf_unmatched h
  have hc : e.isCreate = true := by unfold Event.isCreate; rw [h2]; exact tagOf_create b true
  have hb : e.bucket = b >>> 1 := by unfold Event.bucket; rw [h2]; exact tagOf_bucket b true
  refine ⟨mem_live.2 ⟨mem_cr.2 ⟨e, he, hc, h1⟩, ?_⟩, e, he, hc, h1, hb⟩
  intro hs; obtain ⟨a, ha, hac, hax⟩ := mem_ss.1 hs
  have := h3 a ha hax; subst this; simp [hc] at hac

/-- What `record_events` has established after traversing `A` backwards. -/
structure SI (A : List (Event D)) (idx : D → Option Entry) (hist : Hist) : Prop where
  good : Good A
  bucket : SameBucket A
  idx : ∀ x, idx x = idxOf A x
  hist : ∀ b, hist b = cnt A [] b

theorem cnt_le (A : List (Event D)) (dn b) : cnt A dn b ≤ A.length := List.countP_le_length

theorem cnt_cons {e : Event D} {A : List (Event D)} (g : Good (e :: A)) (b : Nat) :
    cnt (e :: A) [] b = cnt A [] b + (if e.isCreate = true ∧ idxOf A e.digest = none ∧ e.bucket.toNat = b then 1 else 0) := by
  have g' := List.pairwise_cons.1 g
  have htail : A.countP (cntP (e :: A) [] b) = A.countP (cntP A [] b) := by
    apply List.countP_congr
    intro a ha
    simp only [cntP]
    by_cases hc : a.isCreate = true
    · have : a.digest ∈ ss (e :: A) ↔ a.digest ∈ ss A := by
        simp only [mem_ss]; constructor
        · rintro ⟨x, hx, h1, h2⟩
          rcases List.mem_cons.1 hx with rfl | hx
          · have := (g'.1 a ha h2).1; simp [h1] at this
          · exact ⟨x, hx, h1, h2⟩
        · rintro ⟨x, hx, h⟩; exact ⟨x, by simp [hx], h⟩
      simp only [this]
    · simp [hc]
  unfold cnt
  rw [List.countP_cons, htail]
  congr 1
  have : e.isCreate = true → (e.digest ∈ ss (e :: A) ↔ ¬ idxOf A e.digest = none) := by
    intro hc
    rw [idxOf_none, mem_ss]
    simp only [Classical.not_forall, Classical.not_not]
    constructor
    · rintro ⟨x, hx, h1, h2⟩
      rcases List.mem_cons.1 hx with rfl | hx
      · simp [hc] at h1
      · exact ⟨x, hx, h2⟩
    · rintro ⟨x, hx, h2⟩; exact ⟨x, by simp [hx], (g'.1 x hx h2.symm).2, h2⟩
  by_cases hc : e.isCreate = true
  · simp only [cntP, hc, this hc, Classical.not_not, Bool.true_and, true_and]
    by_cases h1 : idxOf A e.digest = none <;> by_cases h2 : e.bucket.toNat = b <;> simp [h1, h2]
  · simp [cntP, hc]

/-- One step: it fails (with an error for the peer, never a panic) or extends the invariant by `e`. -/
theorem recStep_spec {idx : D → Option Entry} {A : List (Event D)} {s} {e : Event D}
    (i : SI A (fun x => (s.1 x).or (idx x)) s.2) (hl : A.length + 1 < U64) :
    recStep idx s e ≠ .error .panic ∧
    (∀ s', recStep idx s e = .ok s' → SI (e :: A) (fun x => (s'.1 x).or (idx x)) s'.2 ∧
      (∀ x, s'.1 x = some .paired ↔ s.1 x = some .paired ∨ (x = e.digest ∧ e.isCreate = true ∧ idxOf A x ≠ none))) ∧
    (Good (e :: A) → SameBucket (e :: A) → ∃ s', recStep idx s e = .ok s') := by
  obtain ⟨g, hb, hi, hh⟩ := i
  have hprev := hi e.digest
  have hov : ∀ v x, ((if x = e.digest then some v else s.1 x : Option Entry).or (idx x)) = if e.digest = x then some v else idxOf A x := by
    intro v x
    by_cases h : x = e.digest
    · simp [h]
    · simp only [h, ite_false, show ¬ e.digest = x from fun h' => h h'.symm]; exact hi x
  unfold recStep
  rw [hprev]
  cases hx : idxOf A e.digest with
  | none =>
    have hfr := idxOf_none.1 hx
    have g2 : Good (e :: A) := List.pairwise_cons.2 ⟨fun a ha h => absurd h.symm (hfr a ha), g⟩
    have b2 : SameBucket (e :: A) := by
      intro a ha b hb' hab
      rcases List.mem_cons.1 ha with h1 | h1 <;> rcases List.mem_cons.1 hb' with h2 | h2
      · rw [h1, h2]
      · rw [h1] at hab; exact absurd hab.symm (hfr b h2)
      · rw [h2] at hab; exact absurd hab (hfr a h1)
      · exact hb a h1 b h2 hab
    have hsnone : s.1 e.digest = none := by
      have := hprev.trans hx; cases h : s.1 e.digest <;> simp_all
    have hidx : ∀ x, (if e.digest = x then some (Entry.unmatched e.tag) else idxOf A x) = idxOf (e :: A) x := by
      intro x; simp only [idxOf]; split
      · rename_i h; subst h; simp [hx]
      · rfl
    have hc1 := cnt_le A [] e.bucket.toNat
    by_cases hc : e.isCreate = true
    · simp only [hc, ite_true]
      rw [strictAdd_ok (by rw [hh]; omega)]
      simp only [bind, Except.bind, pure, Except.pure]
      refine ⟨by simp, ?_, fun _ _ => ⟨_, rfl⟩⟩
      intro s' h; simp only [Except.ok.injEq] at h; subst h
      have ht : tagOf e.bucket true = e.tag := by rw [← hc]; exact tag_roundtrip e
      refine ⟨⟨g2, b2, ?_, ?_⟩, ?_⟩
      · intro x; simp only; rw [hov, ht, hidx]
      · intro b; simp only; rw [cnt_cons g2, hh]
        by_cases hbb : b = e.bucket.toNat
        · subst hbb; simp [hc, hx]
        · simp [hbb, show ¬ e.bucket.toNat = b from fun h => hbb h.symm, hh]
      · intro x; simp only
        by_cases h : x = e.digest
        · subst h; simp [hsnone, hx]
        · simp [h]
    · have hc' : e.isCreate = false := by simpa using hc
      simp only [hc', Bool.false_eq_true, ite_false, pure, Except.pure]
      refine ⟨by simp, ?_, fun _ _ => ⟨_, rfl⟩⟩
      intro s' h; simp only [Except.ok.injEq] at h; subst h
      have ht : tagOf e.bucket false = e.tag := by rw [← hc']; exact tag_roundtrip e
      refine ⟨⟨g2, b2, ?_, ?_⟩, ?_⟩
      · intro x; simp only; rw [hov, ht, hidx]
      · intro b; simp only; rw [cnt_cons g2, hh]; simp [hc']
      · intro x; simp only
        by_cases h : x = e.digest
        · subst h; simp [hsnone]
        · simp [h]
  | some v =>
    cases v with
    | paired =>
      simp only
      refine ⟨by simp, by simp, ?_⟩
      intro g2 _
      obtain ⟨h1, _⟩ := (idxOf_paired g).1 hx
      obtain ⟨a, ha, hac, hax⟩ := mem_cr.1 h1
      have := ((List.pairwise_cons.1 g2).1 a ha hax.symm).2; simp [hac] at this
    | unmatched t =>
      obtain ⟨a, ha, hax, hat, huniq⟩ := idxOf_unmatched hx
      simp only
      by_cases hcond : e.isCreate = true ∧ t = tagOf e.bucket false
      · obtain ⟨hc, htt⟩ := hcond
        simp only [hc, htt, and_self, ite_true, pure, Except.pure]
        refine ⟨by simp, ?_, fun _ _ => ⟨_, rfl⟩⟩
        intro s' h; simp only [Except.ok.injEq] at h; subst h
        have hac : a.isCreate = false := by unfold Event.isCreate; rw [hat, htt]; exact tagOf_create e.tag false
        have hab : a.bucket = e.bucket := by
          show a.tag >>> 1 = e.tag >>> 1
          rw [hat, htt]; exact tagOf_bucket e.tag false
        have g2 : Good (e :: A) := by
          refine List.pairwise_cons.2 ⟨?_, g⟩
          intro y hy h; have := huniq y hy h.symm; subst this; exact ⟨hc, hac⟩
        have b2 : SameBucket (e :: A) := by
          intro y hy z hz hyz
          rcases List.mem_cons.1 hy with h1 | h1 <;> rcases List.mem_cons.1 hz with h2 | h2
          · rw [h1, h2]
          · rw [h1] at hyz ⊢; rw [huniq z h2 hyz.symm, hab]
          · rw [h2] at hyz ⊢; rw [huniq y h1 hyz, hab]
          · exact hb y h1 z h2 hyz
        refine ⟨⟨g2, b2, ?_, ?_⟩, ?_⟩
        · intro x; simp only; rw [hov]; simp only [idxOf]; split
          · rename_i h; subst h; simp [hx]
          · rfl
        · intro b; simp only; rw [cnt_cons g2, hh]; simp [hx]
        · intro x; simp only
          by_cases h : x = e.digest
          · subst h; simp [hx]
          · simp [h]
      · simp only [hcond, ite_false]
        refine ⟨by simp, by simp, ?_⟩
        intro g2 b2
        exfalso; apply hcond
        obtain ⟨h1, h2⟩ := (List.pairwise_cons.1 g2).1 a ha hax.symm
        refine ⟨h1, ?_⟩
        have hbk := b2 a (by simp [ha]) e (by simp) hax
        rw [← hbk, ← h2, tag_roundtrip, hat]

/-- A whole traversal of the (active) events `B` in front of `A`. -/
theorem recFold_spec {idx : D → Option Entry} (B : List (Event D)) {A : List (Event D)} {s}
    (i : SI A (fun x => (s.1 x).or (idx x)) s.2) (hl : B.length + A.length < U64) :
    B.reverse.foldlM (recStep idx) s ≠ .error .panic ∧
    (∀ s', B.reverse.foldlM (recStep idx) s = .ok s' → SI (B ++ A) (fun x => (s'.1 x).or (idx x)) s'.2 ∧
      (∀ x, s'.1 x = some .paired ↔ s.1 x = some .paired ∨ (idxOf (B ++ A) x = some .paired ∧ idxOf A x ≠ some .paired))) ∧
    (Good (B ++ A) → SameBucket (B ++ A) → ∃ s', B.reverse.foldlM (recStep idx) s = .ok s') := by
  induction B with
  | nil =>
    simp only [List.reverse_nil, List.foldlM_nil, List.nil_append]
    refine ⟨by simp [pure, Except.pure], ?_, fun _ _ => ⟨_, rfl⟩⟩
    intro s' h; cases h; exact ⟨i, by intro x; constructor; exact .inl; rintro (h | ⟨h, h'⟩); exact h; exact absurd h h'⟩
  | cons e B ih =>
    simp only [List.length_cons] at hl
    obtain ⟨h1, h2, h3⟩ := ih (by omega)
    simp only [List.reverse_cons, List.foldlM_append, List.foldlM_cons, List.foldlM_nil, List.cons_append]
    cases hq : B.reverse.foldlM (recStep idx) s with
    | error er =>
      refine ⟨?_, by simp [bind, Except.bind], ?_⟩
      · simp only [bind, Except.bind]; intro h; simp only [Except.error.injEq] at h; subst h; exact h1 hq
      · intro g b
        obtain ⟨s', hs'⟩ := h3 (List.pairwise_cons.1 g).2 (fun x hx y hy => b x (by simp at hx ⊢; exact .inr hx) y (by simp at hy ⊢; exact .inr hy))
        rw [hq] at hs'; simp at hs'
    | ok s1 =>
      obtain ⟨i1, p1⟩ := h2 s1 hq
      obtain ⟨q1, q2, q3⟩ := recStep_spec (e := e) i1 (by simp; omega)
      simp only [bind, Except.bind, pure, Except.pure]
      cases hr : recStep idx s1 e with
      | error er =>
        refine ⟨?_, by simp, ?_⟩
        · intro h; simp only [Except.error.injEq] at h; subst h; exact q1 hr
        · intro g b; obtain ⟨s', hs'⟩ := q3 g b; rw [hr] at hs'; simp at hs'
      | ok s2 =>
        refine ⟨by simp, ?_, fun _ _ => ⟨_, rfl⟩⟩
        intro s' h; simp only [Except.ok.injEq] at h; subst h
        obtain ⟨i2, p2⟩ := q2 s2 hr
        refine ⟨i2, ?_⟩
        intro x
        rw [p2, p1]
        have hstep : idxOf (e :: (B ++ A)) x = some .paired ↔
            idxOf (B ++ A) x = some .paired ∨ (x = e.digest ∧ e.isCreate = true ∧ idxOf (B ++ A) x ≠ none) := by
          have g2 := i2.good
          by_cases hx : e.digest = x
          · subst hx
            simp only [idxOf, ite_true, true_and]
            cases hv : idxOf (B ++ A) e.digest with
            | none => simp
            | some v =>
              simp only [reduceCtorEq, ite_false, true_iff, ne_eq, not_false_eq_true, and_true]
              right
              have : ¬ ∀ a ∈ B ++ A, a.digest ≠ e.digest := fun h => by have := idxOf_none.2 h; simp [hv] at this
              simp only [Classical.not_forall, Classical.not_not] at this
              obtain ⟨a, ha, hax⟩ := this
              exact ((List.pairwise_cons.1 g2).1 a ha hax.symm).1
          · simp only [idxOf, hx, ite_false, show ¬ x = e.digest from fun h => hx h.symm, false_and, or_false]
        rw [hstep]
        have hmono : idxOf A x = some .paired → idxOf (B ++ A) x = some .paired := by
          intro h
          obtain ⟨a1, a2⟩ := (idxOf_paired i.good).1 h
          refine (idxOf_paired i1.good).2 ⟨?_, ?_⟩
          · rw [cr_append]; exact List.mem_append.2 (.inr a1)
          · rw [ss_append]; exact List.mem_append.2 (.inr a2)
        constructor
        · rintro ((h | ⟨h, h'⟩) | h)
          · exact .inl h
          · exact .inr ⟨.inl h, h'⟩
          · refine .inr ⟨.inr h, fun hp => ?_⟩
            have hp' := (idxOf_paired i1.good).1 (hmono hp)
            obtain ⟨a, ha, hac, hax⟩ := mem_cr.1 hp'.1
            have := ((List.pairwise_cons.1 i2.good).1 a ha (h.1.symm.trans hax.symm)).2
            simp [hac] at this
        · rintro (h | ⟨h | h, h'⟩)
          · exact .inl (.inl h)
          · exact .inl (.inr ⟨h, h'⟩)
          · exact .inr h

/-! ## Consuming digests -/

theorem countP_split {α : Type} (p q : α → Bool) (l : List α) : l.countP p = l.countP (fun a => p a && q a) + l.countP (fun a => p a && !q a) := by
  induction l with
  | nil => rfl
  | cons a l ih => simp only [List.countP_cons, ih]; cases p a <;> cases q a <;> simp <;> omega

theorem countP_one {A : List (Event D)} (g : Good A) {e : Event D} (he : e ∈ A) (hc : e.isCreate = true) :
    A.countP (fun a => a.isCreate && decide (a.digest = e.digest)) = 1 := by
  induction A with
  | nil => simp at he
  | cons a A ih =>
    have g' := List.pairwise_cons.1 g
    rw [List.countP_cons]
    by_cases ha : a = e
    · subst ha
      have : A.countP (fun x => x.isCreate && decide (x.digest = a.digest)) = 0 := by
        rw [List.countP_eq_zero]; intro x hx h
        simp only [Bool.and_eq_true, decide_eq_true_eq] at h
        have := (g'.1 x hx h.2.symm).2; simp [h.1] at this
      simp [this, hc]
    · have he' : e ∈ A := by rcases List.mem_cons.1 he with h | h; exact absurd h.symm ha; exact h
      rw [ih g'.2 he']
      have : (a.isCreate && decide (a.digest = e.digest)) = false := by
        cases hac : a.isCreate with
        | false => rfl
        | true =>
          simp only [Bool.true_and, decide_eq_false_iff_not]
          intro h; have := (g'.1 e he' h).2; simp [hc] at this
      simp [this]

/-- Consuming the digest of one live creation lowers its bucket by one. -/
theorem cnt_consume {A : List (Event D)} (g : Good A) {dn : List D} {e : Event D} (he : e ∈ A) (hc : e.isCreate = true)
    (hl : e.digest ∉ ss A) (hn : e.digest ∉ dn) (b : Nat) :
    cnt A dn b = cnt A (e.digest :: dn) b + (if e.bucket.toNat = b then 1 else 0) := by
  have uniq : ∀ a ∈ A, a.isCreate = true → a.digest = e.digest → a = e := by
    intro a ha hac h
    induction A with
    | nil => simp at ha
    | cons x A ih =>
      have g' := List.pairwise_cons.1 g
      have hss : e.digest ∉ ss A := fun h' => hl (by obtain ⟨y, hy, h1⟩ := mem_ss.1 h'; exact mem_ss.2 ⟨y, by simp [hy], h1⟩)
      rcases List.mem_cons.1 ha with ha' | ha' <;> rcases List.mem_cons.1 he with he' | he'
      · rw [ha', he']
      · have := (g'.1 e he' (by rw [← ha']; exact h)).2; simp [hc] at this
      · have := (g'.1 a ha' (by rw [← he']; exact h.symm)).2; simp [hac] at this
      · exact ih g'.2 he' hss ha'
  unfold cnt
  rw [countP_split (cntP A dn b) (fun a => decide (a.digest = e.digest)), Nat.add_comm]
  congr 1
  · apply List.countP_congr
    intro a _
    simp only [cntP, List.mem_cons, not_or]
    by_cases h : a.digest = e.digest <;> simp [h]
  · by_cases hb : e.bucket.toNat = b
    · rw [ite_eq_left hb, ← countP_one g he hc]
      apply List.countP_congr
      intro a ha
      by_cases hac : a.isCreate = true
      · by_cases h : a.digest = e.digest
        · have := uniq a ha hac h; subst this
          simp [cntP, hc, hl, hn, hb]
        · simp [h]
      · simp [cntP, hac]
    · rw [ite_eq_right hb, List.countP_eq_zero]
      intro a ha h
      simp only [cntP, Bool.and_eq_true, decide_eq_true_eq] at h
      have := uniq a ha h.1.1.1.1 h.2; subst this; exact hb h.1.2

theorem cnt_congr {A : List (Event D)} {dn dn' : List D} (h : ∀ x, x ∈ dn ↔ x ∈ dn') (b : Nat) : cnt A dn b = cnt A dn' b := by
  unfold cnt; apply List.countP_congr; intro a _; simp only [cntP, h]

end QuHash
