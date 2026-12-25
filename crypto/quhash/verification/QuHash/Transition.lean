import QuHash.Queue
/-!
What one mergeset transition does to the active queue, on plain lists.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D : Type} [DecidableEq D]

/-- digests created / spent in a list of events -/
def cr (l : List (Event D)) : List D := (l.filter Event.isCreate).map Event.digest
def ss (l : List (Event D)) : List D := (l.filter (fun e => !e.isCreate)).map Event.digest

/-- Live digests: creations in the active queue without a spend in it. -/
def live (A : List (Event D)) : List D := (cr A).filter (fun x => decide (x ∉ ss A))

/-- Two active events with the same digest are a creation followed by a spend.
So no digest is created twice or spent twice, and a creation precedes its spend. -/
def Good (A : List (Event D)) : Prop :=
  A.Pairwise (fun a b => a.digest = b.digest → a.isCreate = true ∧ b.isCreate = false)

/-- The spend set: digests with both signs in the active queue. -/
def SpentSet (sp : D → Bool) (A : List (Event D)) : Prop := ∀ x, sp x = true ↔ x ∈ cr A ∧ x ∈ ss A

/-- Net events of one mergeset, relative to the parent's active queue. -/
structure Valid (A es : List (Event D)) : Prop where
  /-- each digest occurs at most once -/
  nodup : (es.map Event.digest).Nodup
  /-- only live outputs are spent -/
  spend : ∀ x ∈ ss es, x ∈ live A
  /-- created digests do not occur in the active queue -/
  fresh : ∀ x ∈ cr es, x ∉ A.map Event.digest

/-- The invariant behind `length ≤ 2 * live`. For every split of the queue, the suffix holds few
enough spends that the inspections still to come will drop them in time. -/
def Tight (A : List (Event D)) (n : Nat) : Prop :=
  ∀ j, j ≤ A.length → 4 * (ss (A.drop j)).length + j ≤ 2 * n

omit [DecidableEq D] in
@[simp] theorem mem_cr {l : List (Event D)} {x} : x ∈ cr l ↔ ∃ e ∈ l, e.isCreate = true ∧ e.digest = x := by
  simp [cr, and_assoc]
omit [DecidableEq D] in
@[simp] theorem mem_ss {l : List (Event D)} {x} : x ∈ ss l ↔ ∃ e ∈ l, e.isCreate = false ∧ e.digest = x := by
  simp [ss, and_assoc]
theorem mem_live {A : List (Event D)} {x} : x ∈ live A ↔ x ∈ cr A ∧ x ∉ ss A := by
  simp only [live, List.mem_filter, decide_eq_true_eq]
theorem cr_append (a b : List (Event D)) : cr (a ++ b) = cr a ++ cr b := by simp [cr]
theorem ss_append (a b : List (Event D)) : ss (a ++ b) = ss a ++ ss b := by simp [ss]
theorem length_cr_ss (l : List (Event D)) : l.length = (cr l).length + (ss l).length := by
  have := length_filter_add Event.isCreate l; simp [cr, ss]; omega

theorem Good.nodup_cr {A : List (Event D)} (g : Good A) : (cr A).Nodup := by
  unfold cr List.Nodup; rw [List.pairwise_map, List.pairwise_filter]
  exact g.imp (by intro a b h ha hb he; simp [hb] at h; exact absurd he h)
theorem Good.nodup_ss {A : List (Event D)} (g : Good A) : (ss A).Nodup := by
  unfold ss List.Nodup; rw [List.pairwise_map, List.pairwise_filter]
  exact g.imp (by intro a b h ha hb he; simp at ha; simp [ha] at h; exact absurd he h)
theorem Good.sublist {A B : List (Event D)} (g : Good A) (h : List.Sublist B A) : Good B := List.Pairwise.sublist h g

theorem mem_markAll {es : List (Event D)} {s : List D} {x} : x ∈ markAll es s ↔ x ∈ ss es ∨ x ∈ s := by
  induction es generalizing s with
  | nil => simp [markAll]
  | cons e es ih =>
    have : markAll (e :: es) s = markAll es (if e.isCreate then s else s.insert e.digest) := rfl
    rw [this, ih]
    by_cases h : e.isCreate <;> simp [h] <;> grind
theorem nodup_markAll {es : List (Event D)} {s : List D} (h : s.Nodup) : (markAll es s).Nodup := by
  induction es generalizing s with
  | nil => exact h
  | cons e es ih =>
    have : markAll (e :: es) s = markAll es (if e.isCreate then s else s.insert e.digest) := rfl
    rw [this]; apply ih; split
    · exact h
    · unfold List.insert; split
      · exact h
      · rename_i hx; exact List.nodup_cons.2 ⟨by simpa using hx, h⟩

/-- State after consuming `C` from the parent queue and processing the events `E1` of `es`. -/
structure Mid (sp : D → Bool) (A es C E1 : List (Event D)) (s : PS D) : Prop where
  split : A = C ++ s.R
  addN : s.add.Nodup
  add : ∀ x, x ∈ s.add ↔ x ∈ ss es ∧ x ∉ cr C
  remN : s.rem.Nodup
  rem : ∀ x, x ∈ s.rem ↔ x ∈ cr C ∧ sp x = true
  pN : (s.P.map Event.digest).Nodup
  p : ∀ e, e ∈ s.P ↔ e ∈ E1 ∨ (e ∈ C ∧ e.isCreate = true ∧ sp e.digest = false ∧ e.digest ∉ ss es)

variable {sp : D → Bool} {A es : List (Event D)}

theorem event_eq_of_nodup {l : List (Event D)} (h : (l.map Event.digest).Nodup) {a b} (ha : a ∈ l) (hb : b ∈ l)
    (e : a.digest = b.digest) : a = b := by
  induction l with
  | nil => simp at ha
  | cons x l ih => simp at h ha hb; grind

theorem Mid.inspect {C E1 : List (Event D)} {s : PS D} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (hE : ∀ e ∈ E1, e ∈ es) (m : Mid sp A es C E1 s) (hR : s.R ≠ []) :
    ∃ e, s.R.head? = some e ∧ Mid sp A es (C ++ [e]) E1 (s.inspect sp) := by
  obtain ⟨R, P, add, rem⟩ := s
  obtain ⟨e, R', rfl⟩ := List.exists_cons_of_ne_nil hR
  obtain ⟨split, addN, hadd, remN, hrem, pN, hp⟩ := m
  simp only at *
  refine ⟨e, rfl, ?_⟩
  have hA : e ∈ A := by simp [split]
  have hCe : ∀ a ∈ C, a.digest = e.digest → a.isCreate = true ∧ e.isCreate = false := by
    intro a ha h
    have := g; rw [split] at this
    exact (List.pairwise_append.1 this).2.2 a ha e (by simp) h
  have hsplit : A = (C ++ [e]) ++ R' := by simp [split]
  by_cases hc : e.isCreate = true
  · have hnC : ∀ a ∈ C, a.digest ≠ e.digest := by
      intro a ha h; have := (hCe a ha h).2; simp [hc] at this
    have hnC' : e.digest ∉ cr C := by simp; intro a ha _ h; exact hnC a ha h
    have hcr : ∀ x, x ∈ cr (C ++ [e]) ↔ x ∈ cr C ∨ x = e.digest := by
      intro x; rw [cr_append, List.mem_append]; simp [cr, hc]
    by_cases ha : e.digest ∈ add
    · have hs := (hadd _).1 ha
      have hns : sp e.digest = false := by
        have := (mem_live.1 (v.spend _ hs.1)).2
        cases h : sp e.digest with
        | false => rfl
        | true => exact absurd ((hsp _).1 h).2 this
      simp only [PS.inspect, hc, ha, ite_true]
      refine ⟨hsplit, addN.erase _, ?_, remN, ?_, pN, ?_⟩
      · intro x; simp only [addN.mem_erase_iff, hadd, hcr]; grind
      · intro x; simp only [hrem, hcr]; grind
      · intro a; simp only [hp, List.mem_append, List.mem_singleton]; grind
    · have hns : e.digest ∉ ss es := fun h => ha ((hadd _).2 ⟨h, hnC'⟩)
      cases h : sp e.digest with
      | true =>
        simp only [PS.inspect, hc, ha, h, ite_true, ite_false]
        refine ⟨hsplit, addN, ?_, ?_, ?_, pN, ?_⟩
        · intro x; simp only [hadd, hcr]; grind
        · rw [List.nodup_append]; refine ⟨remN, by simp, ?_⟩
          intro x hx y hy; simp at hy; subst hy; rintro rfl; exact hnC' ((hrem _).1 hx).1
        · intro x; simp only [List.mem_append, List.mem_singleton, hrem, hcr]; grind
        · intro a; simp only [hp, List.mem_append, List.mem_singleton]; grind
      | false =>
        simp only [PS.inspect, hc, ha, h, ite_true, ite_false, Bool.false_eq_true]
        refine ⟨hsplit, addN, ?_, remN, ?_, ?_, ?_⟩
        · intro x; simp only [hadd, hcr]; grind
        · intro x; simp only [hrem, hcr]; grind
        · rw [List.map_append, List.nodup_append]; refine ⟨pN, by simp, ?_⟩
          intro x hx y hy hxy
          simp at hy hx; subst hy; subst hxy
          obtain ⟨a, ha', hx⟩ := hx
          rcases (hp a).1 ha' with h1 | h1
          · cases hca : a.isCreate with
            | true => exact v.fresh e.digest (mem_cr.2 ⟨a, hE a h1, hca, hx⟩) (List.mem_map_of_mem hA)
            | false => exact hns (mem_ss.2 ⟨a, hE a h1, hca, hx⟩)
          · exact hnC a h1.1 hx
        · intro a; simp only [hp, List.mem_append, List.mem_singleton]; grind
  · have hcr : cr (C ++ [e]) = cr C := by rw [cr_append]; simp [cr, hc]
    simp only [PS.inspect, hc, Bool.false_eq_true, ite_false]
    refine ⟨hsplit, addN, ?_, remN, ?_, pN, ?_⟩
    · rw [hcr]; exact hadd
    · rw [hcr]; exact hrem
    · intro a; simp only [hp, List.mem_append, List.mem_singleton]; grind

theorem Mid.inspectN {E1 : List (Event D)} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (hE : ∀ e ∈ E1, e ∈ es) (k : Nat) {C} {s : PS D} (m : Mid sp A es C E1 s) (hk : k ≤ s.R.length) :
    Mid sp A es (C ++ s.R.take k) E1 (PS.inspectN sp k s) := by
  induction k generalizing C s with
  | zero => simpa [PS.inspectN] using m
  | succ k ih =>
    have hR : s.R ≠ [] := by intro h; simp [h] at hk
    obtain ⟨e, he, m'⟩ := m.inspect g hsp v hE hR
    have := ih m' (by rw [PS.inspect_R]; simp; omega)
    rw [PS.inspect_R] at this
    obtain ⟨e', R', hR'⟩ := List.exists_cons_of_ne_nil hR
    simp [hR'] at he; subst he
    simpa [PS.inspectN, hR'] using this

theorem Mid.snoc {C E1 : List (Event D)} {s : PS D} (v : Valid A es) (m : Mid sp A es C E1 s) {e : Event D}
    (hE : ∀ e ∈ E1, e ∈ es) (he : e ∈ es) (hn : e ∉ E1) : Mid sp A es C (E1 ++ [e]) { s with P := s.P ++ [e] } := by
  obtain ⟨split, addN, hadd, remN, hrem, pN, hp⟩ := m
  refine ⟨split, addN, hadd, remN, hrem, ?_, ?_⟩
  · simp only [List.map_append, List.nodup_append]
    refine ⟨pN, by simp, ?_⟩
    intro x hx y hy hxy
    simp at hx hy; subst hy; subst hxy
    obtain ⟨a, ha, hx⟩ := hx
    rcases (hp a).1 ha with h | ⟨h, h1, _, h3⟩
    · exact hn (event_eq_of_nodup v.nodup (hE a h) he hx ▸ h)
    · cases hc : e.isCreate with
      | true => exact v.fresh e.digest (mem_cr.2 ⟨e, he, hc, rfl⟩) (List.mem_map.2 ⟨a, by simp [split, h], hx⟩)
      | false => exact h3 (hx ▸ mem_ss.2 ⟨e, he, hc, rfl⟩)
  · intro a; simp only [List.mem_append, List.mem_singleton, hp]; grind

/-- How much of the parent queue one event consumes. -/
def taken (R : List (Event D)) (e : Event D) : Nat := if e.isCreate then 0 else min R.length K

theorem Mid.push {C E1 : List (Event D)} {s : PS D} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (m : Mid sp A es C E1 s) {e : Event D} (hE : ∀ e ∈ E1, e ∈ es) (he : e ∈ es) (hn : e ∉ E1) :
    Mid sp A es (C ++ s.R.take (taken s.R e)) (E1 ++ [e]) (s.push sp e) ∧ (s.push sp e).R = s.R.drop (taken s.R e) := by
  have m1 := m.snoc v hE he hn
  unfold PS.push taken
  by_cases hc : e.isCreate = true
  · simpa [hc] using m1
  · simp only [hc, Bool.false_eq_true, ite_false]
    exact ⟨m1.inspectN g hsp v (by simp; grind) _ (Nat.min_le_left _ _), PS.inspectN_R _ _ _⟩

/-- Retained and pending events at a mid state are well formed. -/
theorem Mid.good {C E1 : List (Event D)} {s : PS D} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (hE : ∀ e ∈ E1, e ∈ es) (m : Mid sp A es C E1 s) : Good (s.R ++ s.P) := by
  have gA : Good (C ++ s.R) := m.split ▸ g
  refine List.pairwise_append.2 ⟨(List.pairwise_append.1 gA).2.1, ?_, ?_⟩
  · have := m.pN; unfold List.Nodup at this; rw [List.pairwise_map] at this
    exact this.imp (fun h h' => absurd h' h)
  · intro a ha b hb hab
    have haA : a ∈ A := by rw [m.split]; simp [ha]
    rcases (m.p b).1 hb with h | ⟨h, h1, h2, _⟩
    · cases hc : b.isCreate with
      | true => exact absurd (List.mem_map.2 ⟨a, haA, hab⟩) (v.fresh _ (mem_cr.2 ⟨b, hE b h, hc, rfl⟩))
      | false =>
        have := mem_live.1 (v.spend b.digest (mem_ss.2 ⟨b, hE b h, hc, rfl⟩))
        cases hca : a.isCreate with
        | true => simp
        | false => exact absurd (mem_ss.2 ⟨a, haA, hca, hab⟩) this.2
    · have := (List.pairwise_append.1 gA).2.2 b h a ha hab.symm
      have : sp b.digest = true := (hsp _).2 ⟨mem_cr.2 ⟨b, by rw [m.split]; simp [h], h1, rfl⟩, mem_ss.2 ⟨a, haA, this.2, hab⟩⟩
      simp [h2] at this

/-! ### The bound -/

/-- Before the parent queue is exhausted: the suffix condition, with `M` = live outputs after the events so far. -/
theorem Mid.length_le {C E1 : List (Event D)} {s : PS D} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (hE : ∀ e ∈ E1, e ∈ es) (hEN : (E1.map Event.digest).Nodup) (m : Mid sp A es C E1 s) :
    (s.R ++ s.P).length + (ss E1).length ≤ (live A).length + (cr E1).length + 2 * (ss (s.R ++ s.P)).length := by
  have gM := m.good g hsp v hE
  have hssE : (ss E1).Nodup := by
    unfold ss List.Nodup at *; rw [List.pairwise_map] at *; exact hEN.filter _
  have hcrE : (cr E1).Nodup := by
    unfold cr List.Nodup at *; rw [List.pairwise_map] at *; exact hEN.filter _
  have hlive : (live A).Nodup := g.nodup_cr.filter _
  -- unspent live digests of the parent
  let L := (live A).filter (fun x => decide (x ∉ ss E1))
  have h1 : L.length + (ss E1).length ≤ (live A).length := by
    rw [← List.length_append]
    apply length_le_of_subset
    · rw [List.nodup_append]; refine ⟨hlive.filter _, hssE, ?_⟩
      intro a ha b hb hab; subst hab; exact (by simpa [L] using ha : _ ∧ _).2 |> fun h => by simp at hb; grind
    · intro x hx
      rcases List.mem_append.1 hx with h | h
      · exact (List.mem_filter.1 h).1
      · obtain ⟨e, he, hc, hx⟩ := mem_ss.1 h; exact v.spend x (mem_ss.2 ⟨e, hE e he, hc, hx⟩)
  have h2 : (cr (s.R ++ s.P)).length ≤ (ss (s.R ++ s.P) ++ (L ++ cr E1)).length := by
    apply length_le_of_subset gM.nodup_cr
    intro x hx
    by_cases hs : x ∈ ss (s.R ++ s.P)
    · simp only [List.mem_append, hs, true_or]
    obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 hx
    simp only [List.mem_append, hs, false_or]
    rw [ss_append, List.mem_append, not_or] at hs
    have inL : e ∈ A → e.digest ∉ ss A → e.digest ∈ L := by
      intro hA hnA
      refine List.mem_filter.2 ⟨mem_live.2 ⟨mem_cr.2 ⟨e, hA, hc, rfl⟩, hnA⟩, ?_⟩
      simp only [decide_eq_true_eq]
      intro h
      obtain ⟨b, hb, hcb, hbe⟩ := mem_ss.1 h
      exact hs.2 (mem_ss.2 ⟨b, (m.p b).2 (.inl hb), hcb, hbe⟩)
    rcases List.mem_append.1 he with h | h
    · refine .inl (inL (by rw [m.split]; simp [h]) ?_)
      intro hnA
      obtain ⟨b, hb, hcb, hbe⟩ := mem_ss.1 hnA
      rw [m.split] at hb
      rcases List.mem_append.1 hb with hb | hb
      · have := (List.pairwise_append.1 (m.split ▸ g : Good (C ++ s.R))).2.2 b hb e h hbe
        simp [hcb] at this
      · exact hs.1 (mem_ss.2 ⟨b, hb, hcb, hbe⟩)
    · rcases (m.p e).1 h with h | ⟨h, _, h2, _⟩
      · exact .inr (mem_cr.2 ⟨e, h, hc, rfl⟩)
      · have hA : e ∈ A := by rw [m.split]; simp [h]
        refine .inl (inL hA ?_)
        intro hn
        have := (hsp e.digest).2 ⟨mem_cr.2 ⟨e, hA, hc, rfl⟩, hn⟩
        simp [h2] at this
  have h3 := length_cr_ss (s.R ++ s.P)
  simp only [List.length_append] at *
  omega

theorem Mid.rot {C E1 : List (Event D)} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (hE : ∀ e ∈ E1, e ∈ es) (k : Nat) {s : PS D} (m : Mid sp A es C E1 s) (hk : k ≤ s.R.length) :
    ∃ r, (PS.inspectN sp k s).P = s.P ++ r ∧ ss r = [] := by
  induction k generalizing C s with
  | zero => exact ⟨[], by simp [PS.inspectN], rfl⟩
  | succ k ih =>
    have hR : s.R ≠ [] := by intro h; simp [h] at hk
    obtain ⟨e, he, m'⟩ := m.inspect g hsp v hE hR
    obtain ⟨r, h1, h2⟩ := ih m' (by rw [PS.inspect_R]; simp; omega)
    have : ∃ r0, (s.inspect sp).P = s.P ++ r0 ∧ ss r0 = [] := by
      unfold PS.inspect; split
      · exact ⟨[], by simp, rfl⟩
      · split
        · split
          · exact ⟨[], by simp, rfl⟩
          · split
            · exact ⟨[], by simp, rfl⟩
            · exact ⟨[_], rfl, by simp [ss, *]⟩
        · exact ⟨[], by simp, rfl⟩
    obtain ⟨r0, h3, h4⟩ := this
    exact ⟨r0 ++ r, by simp [PS.inspectN, h1, h3], by simp [ss_append, h2, h4]⟩

theorem ss_length_le (l : List (Event D)) (j : Nat) : (ss (l.drop j)).length ≤ (ss l).length := by
  have : ss l = ss (l.take j) ++ ss (l.drop j) := by rw [← ss_append, List.take_append_drop]
  rw [this]; simp

theorem tight_push {C E1 : List (Event D)} {s : PS D} (g : Good A) (hsp : SpentSet sp A) (v : Valid A es)
    (m : Mid sp A es C E1 s) {e : Event D} (hE : ∀ e ∈ E1, e ∈ es) (he : e ∈ es) (hn : e ∉ E1)
    (hEN : ((E1 ++ [e]).map Event.digest).Nodup) {M : Nat}
    (hM : M + (ss E1).length = (live A).length + (cr E1).length)
    (t : s.R = [] ∨ Tight (s.R ++ s.P) M) :
    (s.push sp e).R = [] ∨ ∃ M', M' + (ss (E1 ++ [e])).length = (live A).length + (cr (E1 ++ [e])).length ∧
      Tight ((s.push sp e).R ++ (s.push sp e).P) M' := by
  obtain ⟨m', hR'⟩ := m.push g hsp v hE he hn
  have hE' : ∀ a ∈ E1 ++ [e], a ∈ es := by intro a ha; simp at ha; rcases ha with h | rfl; exact hE a h; exact he
  have hlen := m'.length_le g hsp v hE' hEN
  by_cases h6 : s.R.length ≤ taken s.R e
  · left; rw [hR']; exact List.drop_eq_nil_of_le h6
  right
  have hne : s.R ≠ [] := by intro h; simp [h] at h6
  have t := t.resolve_left hne
  by_cases hc : e.isCreate = true
  · have hP : (s.push sp e).P = s.P ++ [e] := by simp [PS.push, hc]
    have hR : (s.push sp e).R = s.R := by simp [PS.push, hc]
    refine ⟨M + 1, by simp [ss, cr, hc] at hM ⊢; omega, ?_⟩
    rw [hP, hR]
    intro j hj
    by_cases hj' : j ≤ (s.R ++ s.P).length
    · have := t j hj'
      rw [← List.append_assoc, List.drop_append_of_le_length hj', ss_append]
      simp [ss, hc] at this ⊢; omega
    · have h0 := t (s.R ++ s.P).length (Nat.le_refl _)
      have : j = (s.R ++ s.P).length + 1 := by simp at hj hj' ⊢; omega
      subst this
      rw [List.drop_eq_nil_of_le (by simp; omega)]
      simp [ss] at h0 ⊢; omega
  · have hk : taken s.R e = 6 := by simp [taken, hc, K] at h6 ⊢; omega
    have hk' : min s.R.length K = 6 := by simpa [taken, hc] using hk
    obtain ⟨r, hr, hr0⟩ := Mid.rot g hsp v hE' 6 (m.snoc v hE he hn) (by show 6 ≤ s.R.length; rw [← hk']; exact Nat.min_le_left _ _)
    have hP : (s.push sp e).P = s.P ++ [e] ++ r := by simpa [PS.push, hc, hk'] using hr
    rw [hk] at hR' h6
    have t0 := t 6 (by simp; omega)
    refine ⟨M - 1, by simp [ss, cr, hc] at hM ⊢; omega, ?_⟩
    have hsse : ss [e] = [e.digest] := by simp [ss, hc]
    have hQ : (s.push sp e).R ++ (s.push sp e).P = (s.R ++ s.P).drop 6 ++ ([e] ++ r) := by
      rw [hR', hP, List.drop_append_of_le_length (by omega)]; simp
    rw [hQ] at hlen ⊢
    have hss0 : (ss ((s.R ++ s.P).drop 6 ++ ([e] ++ r))).length = (ss ((s.R ++ s.P).drop 6)).length + 1 := by
      rw [ss_append, ss_append, hsse, hr0]; simp
    rw [hss0, ss_append, cr_append, hsse] at hlen
    have hcre : cr [e] = [] := by simp [cr, hc]
    rw [hcre] at hlen
    intro j hj
    by_cases hj' : j ≤ ((s.R ++ s.P).drop 6).length
    · have := t (6 + j) (by simp at hj' ⊢; omega)
      rw [List.drop_append_of_le_length hj', List.drop_drop, ss_append, ss_append, hsse, hr0]
      simp at this ⊢; omega
    · have hz : ss (((s.R ++ s.P).drop 6 ++ ([e] ++ r)).drop j) = [] := by
        rw [List.drop_append, List.drop_eq_nil_of_le (by omega)]
        obtain ⟨i, hi⟩ : ∃ i, j - ((s.R ++ s.P).drop 6).length = i + 1 := ⟨j - ((s.R ++ s.P).drop 6).length - 1, by omega⟩
        rw [hi]
        have h := ss_length_le r i
        rw [hr0] at h
        simpa using h
      rw [hz]
      simp only [List.length_append, List.length_singleton, List.length_nil] at hlen hj hM t0 ⊢
      omega

theorem papply_mid (g : Good A) (hsp : SpentSet sp A) (v : Valid A es) (t : Tight A (live A).length) :
    ∃ C, Mid sp A es C es (es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩) ∧
      ((es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩).R = [] ∨
        ∃ M, M + (ss es).length = (live A).length + (cr es).length ∧
          Tight ((es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩).R ++ (es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩).P) M) ∧
      ((∃ e ∈ es, e.isCreate = false) → C ≠ []) ∧ ((∀ e ∈ es, e.isCreate = true) → C = []) := by
  have key : ∀ E2 E1 C (s : PS D), es = E1 ++ E2 → Mid sp A es C E1 s →
      (s.R = [] ∨ ∃ M, M + (ss E1).length = (live A).length + (cr E1).length ∧ Tight (s.R ++ s.P) M) →
      ((∃ e ∈ E1, e.isCreate = false) → C ≠ []) → ((∀ e ∈ E1, e.isCreate = true) → C = []) →
      ∃ C, Mid sp A es C es (E2.foldl (PS.push sp) s) ∧ ((E2.foldl (PS.push sp) s).R = [] ∨
        ∃ M, M + (ss es).length = (live A).length + (cr es).length ∧
          Tight ((E2.foldl (PS.push sp) s).R ++ (E2.foldl (PS.push sp) s).P) M) ∧
        ((∃ e ∈ es, e.isCreate = false) → C ≠ []) ∧ ((∀ e ∈ es, e.isCreate = true) → C = []) := by
    intro E2
    induction E2 with
    | nil => intro E1 C s h m t c1 c2; simp at h; subst h; exact ⟨C, m, t, c1, c2⟩
    | cons e E2 ih =>
      intro E1 C s h m t c1 c2
      have hn := v.nodup
      rw [h] at hn
      have he : e ∈ es := by simp [h]
      have hE : ∀ a ∈ E1, a ∈ es := by intro a ha; simp [h, ha]
      have hnot : e ∉ E1 := by
        intro hx
        rw [List.map_append, List.nodup_append] at hn
        exact hn.2.2 _ (List.mem_map_of_mem hx) e.digest (by simp) rfl
      have hEN : ((E1 ++ [e]).map Event.digest).Nodup := by
        have : (E1 ++ e :: E2) = (E1 ++ [e]) ++ E2 := by simp
        rw [this, List.map_append] at hn; exact (List.nodup_append.1 hn).1
      obtain ⟨m', hR'⟩ := m.push g hsp v hE he hnot
      refine ih (E1 ++ [e]) _ _ (by simp [h]) m' ?_ ?_ ?_
      · rcases t with t | ⟨M, hM, t⟩
        · left; rw [hR', t]; simp
        · exact tight_push g hsp v m hE he hnot hEN hM (.inr t)
      · rintro ⟨a, ha, hac⟩ hC
        obtain ⟨hC1, hC2⟩ := List.append_eq_nil_iff.1 hC
        rcases List.mem_append.1 ha with ha | ha
        · exact c1 ⟨a, ha, hac⟩ hC1
        · simp at ha; subst ha
          -- the spent output is live, so the parent queue is not empty
          have hl := (mem_live.1 (v.spend a.digest (mem_ss.2 ⟨a, he, hac, rfl⟩))).1
          obtain ⟨b, hb, _⟩ := mem_cr.1 hl
          rw [m.split, hC1] at hb
          have hpos := List.length_pos_of_mem hb
          have := congrArg List.length hC2
          simp only [taken, hac, K, List.length_take, List.nil_append, Bool.false_eq_true, ite_false, List.length_nil] at this hpos
          omega
      · intro ha
        rw [c2 (fun a h => ha a (by simp [h]))]
        simp [taken, ha e (by simp)]
  have := key es [] [] ⟨A, [], markAll es [], []⟩ rfl
    ⟨rfl, nodup_markAll List.nodup_nil, by intro x; rw [mem_markAll]; simp [cr], List.nodup_nil, by simp [cr], by simp, by simp⟩
    (.inr ⟨(live A).length, by simp [ss, cr], by simpa using t⟩) (by simp) (by simp)
  exact this

/-- Everything the list transition guarantees. `C` is the consumed prefix, `R` the retained suffix, `P` the new frame. -/
structure Post (sp : D → Bool) (A es C : List (Event D)) (s : PS D) : Prop where
  split : A = C ++ s.R
  good : Good (s.R ++ s.P)
  live : ∀ x, x ∈ live (s.R ++ s.P) ↔ (x ∈ live A ∧ x ∉ ss es) ∨ x ∈ cr es
  tight : Tight (s.R ++ s.P) (QuHash.live (s.R ++ s.P)).length
  addN : s.add.Nodup
  remN : s.rem.Nodup
  /-- new markers: spends of this mergeset whose creation is still queued -/
  add : ∀ x, x ∈ s.add ↔ x ∈ ss es ∧ x ∉ cr C
  /-- removed markers: parent markers whose creation was consumed -/
  rem : ∀ x, x ∈ s.rem ↔ x ∈ cr C ∧ sp x = true
  /-- edits describe real changes -/
  addF : ∀ x ∈ s.add, sp x = false
  spent : SpentSet (fun x => (sp x && !decide (x ∈ s.rem)) || decide (x ∈ s.add)) (s.R ++ s.P)
  drained : s.R = [] → s.add = [] ∧ ss s.P = []
  mem : ∀ e ∈ s.P, e ∈ es ∨ e ∈ C
  p : s.R ≠ [] → ∀ e, e ∈ s.P ↔ e ∈ es ∨ (e ∈ C ∧ e.isCreate = true ∧ sp e.digest = false ∧ e.digest ∉ ss es)
  consumed : (∃ e ∈ es, e.isCreate = false) → C ≠ []
  idle : (∀ e ∈ es, e.isCreate = true) → C = []

theorem papply_post (g : Good A) (hsp : SpentSet sp A) (v : Valid A es) (t : Tight A (live A).length) :
    ∃ C, Post sp A es C (papply sp A es) := by
  obtain ⟨C, m, ht, c1, c2⟩ := papply_mid g hsp v t
  refine ⟨C, ?_⟩
  unfold papply
  generalize es.foldl (PS.push sp) ⟨A, [], markAll es [], []⟩ = s at m ht
  have gM := m.good g hsp v (fun _ h => h)
  have hspEs : ∀ x ∈ ss es, sp x = false := by
    intro x hx
    cases h : sp x with
    | false => rfl
    | true => exact absurd ((hsp x).1 h).2 (mem_live.1 (v.spend x hx)).2
  have gA : Good (C ++ s.R) := m.split ▸ g
  have hord := (List.pairwise_append.1 gA).2.2
  have hAmem : ∀ e, e ∈ A ↔ e ∈ C ∨ e ∈ s.R := by intro e; rw [m.split, List.mem_append]
  have remspec : ∀ x, x ∈ s.rem ↔ x ∈ cr C ∧ sp x = true := m.rem
  by_cases hR : s.R = []
  · -- the parent queue is exhausted
    have hAC : A = C := by rw [m.split, hR]; simp
    simp only [hR, ite_true]
    have hPc : ss (s.P.filter Event.isCreate) = [] := by simp [ss, List.filter_filter]
    have hadd : s.add = [] := by
      rw [List.eq_nil_iff_forall_not_mem]; intro x hx
      obtain ⟨h1, h2⟩ := (m.add x).1 hx
      exact h2 (hAC ▸ (mem_live.1 (v.spend x h1)).1)
    have gP : Good (s.P.filter Event.isCreate) := (gM.sublist (List.sublist_append_right _ _)).sublist List.filter_sublist
    have hlv : live (s.P.filter Event.isCreate) = cr (s.P.filter Event.isCreate) := by
      simp [live, hPc]
    have hcrP : ∀ x, x ∈ cr (s.P.filter Event.isCreate) ↔ (x ∈ live A ∧ x ∉ ss es) ∨ x ∈ cr es := by
      intro x
      simp only [mem_cr, List.mem_filter, m.p, mem_live, hAC]
      constructor
      · rintro ⟨e, ⟨h | ⟨h1, h2, h3, h4⟩, hc⟩, _, rfl⟩
        · exact .inr ⟨e, h, hc, rfl⟩
        · refine .inl ⟨⟨⟨e, h1, h2, rfl⟩, ?_⟩, h4⟩
          intro hn
          have := (hsp e.digest).2 ⟨mem_cr.2 ⟨e, hAC ▸ h1, h2, rfl⟩, hAC ▸ hn⟩
          simp [h3] at this
      · rintro (⟨⟨⟨e, h1, h2, rfl⟩, h3⟩, h4⟩ | ⟨e, h, hc, rfl⟩)
        · refine ⟨e, ⟨.inr ⟨h1, h2, ?_, h4⟩, h2⟩, h2, rfl⟩
          cases h : sp e.digest with
          | false => rfl
          | true => exact absurd ((hsp _).1 h).2 (hAC ▸ h3)
        · exact ⟨e, ⟨.inl h, hc⟩, hc, rfl⟩
    refine ⟨by simpa using hAC, by simpa using gP, by simpa [hlv] using hcrP, ?_, by simp [hadd], m.remN, m.add, m.rem,
      by simp [hadd], ?_, fun _ => ⟨hadd, hPc⟩, ?_, by simp, c1, c2⟩
    · simp only [List.nil_append, hlv]
      intro j hj
      have h1 := ss_length_le (s.P.filter Event.isCreate) j
      have h2 := length_cr_ss (s.P.filter Event.isCreate)
      rw [hPc] at h1 h2; simp only [List.length_nil] at h1 h2; omega
    · intro x
      simp only [List.nil_append, hadd, List.not_mem_nil, decide_false, Bool.or_false, hPc, and_false, iff_false]
      simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not, not_and, Classical.not_not]
      intro h; exact (m.rem x).2 ⟨hAC ▸ ((hsp x).1 h).1, h⟩
    · intro e he
      rcases (m.p e).1 (List.mem_filter.1 he).1 with h | h
      · exact .inl h
      · exact .inr h.1
  · simp only [hR, ite_false]
    obtain ⟨M, hM, ht⟩ := ht.resolve_left hR
    have hlive : ∀ x, x ∈ live (s.R ++ s.P) ↔ (x ∈ live A ∧ x ∉ ss es) ∨ x ∈ cr es := by
      intro x
      simp only [mem_live, cr_append, ss_append, List.mem_append, not_or]
      constructor
      · rintro ⟨h | h, h1, h2⟩
        · left
          obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h
          refine ⟨⟨mem_cr.2 ⟨e, (hAmem e).2 (.inr he), hc, rfl⟩, ?_⟩, ?_⟩
          · intro hn
            obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
            rcases (hAmem b).1 hb with hb | hb
            · have := (hord b hb e he hbe).1; simp [hbc] at this
            · exact h1 (mem_ss.2 ⟨b, hb, hbc, hbe⟩)
          · intro hn
            obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
            exact h2 (mem_ss.2 ⟨b, (m.p b).2 (.inl hb), hbc, hbe⟩)
        · obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h
          rcases (m.p e).1 he with he | ⟨he, _, h3, h4⟩
          · exact .inr (mem_cr.2 ⟨e, he, hc, rfl⟩)
          · left
            have hA := (hAmem e).2 (.inl he)
            refine ⟨⟨mem_cr.2 ⟨e, hA, hc, rfl⟩, ?_⟩, h4⟩
            intro hn; have := (hsp _).2 ⟨mem_cr.2 ⟨e, hA, hc, rfl⟩, hn⟩; simp [h3] at this
      · have hnP : ∀ y, y ∉ ss es → y ∉ ss s.P := by
          intro y hy hn
          obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
          rcases (m.p b).1 hb with hb | ⟨_, hb, _⟩
          · exact hy (mem_ss.2 ⟨b, hb, hbc, hbe⟩)
          · simp [hb] at hbc
        rintro (⟨⟨h1, h2⟩, h3⟩ | h)
        · obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h1
          refine ⟨?_, ?_, hnP _ h3⟩
          · rcases (hAmem e).1 he with he' | he'
            · right
              refine mem_cr.2 ⟨e, (m.p e).2 (.inr ⟨he', hc, ?_, h3⟩), hc, rfl⟩
              cases h : sp e.digest with
              | false => rfl
              | true => exact absurd ((hsp _).1 h).2 h2
            · exact .inl (mem_cr.2 ⟨e, he', hc, rfl⟩)
          · intro hn; obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
            exact h2 (mem_ss.2 ⟨b, (hAmem b).2 (.inr hb), hbc, hbe⟩)
        · have hf := v.fresh x h
          obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h
          refine ⟨.inr (mem_cr.2 ⟨e, (m.p e).2 (.inl he), hc, rfl⟩), ?_, hnP _ ?_⟩
          · intro hn; obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
            exact hf (List.mem_map.2 ⟨b, (hAmem b).2 (.inr hb), hbe⟩)
          · intro hn; obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 hn
            have := event_eq_of_nodup v.nodup hb he hbe; subst this; simp [hc] at hbc
    refine ⟨m.split, gM, hlive, ?_, m.addN, m.remN, m.add, m.rem, fun x hx => hspEs x ((m.add x).1 hx).1, ?_,
      fun h => absurd h hR, ?_, fun _ => m.p, c1, c2⟩
    · -- enough live outputs remain
      have hcrE : (cr es).Nodup := by
        have := v.nodup; unfold cr List.Nodup at *; rw [List.pairwise_map] at *; exact this.filter _
      let L := (live A).filter (fun x => decide (x ∉ ss es))
      have h1 : (L ++ cr es).length ≤ (live (s.R ++ s.P)).length := by
        apply length_le_of_subset
        · rw [List.nodup_append]; refine ⟨(g.nodup_cr.filter _).filter _, hcrE, ?_⟩
          rintro a ha b hb rfl
          obtain ⟨e, he, hc, hx⟩ := mem_cr.1 (mem_live.1 (List.mem_filter.1 ha).1).1
          exact v.fresh a hb (List.mem_map.2 ⟨e, he, hx⟩)
        · intro x hx
          rw [hlive]
          rcases List.mem_append.1 hx with h | h
          · have := List.mem_filter.1 h; simp only [decide_eq_true_eq] at this; exact .inl this
          · exact .inr h
      have h2 := length_filter_add (fun x => decide (x ∉ ss es)) (live A)
      have h3 : ((live A).filter (fun x => !decide (x ∉ ss es))).length ≤ (ss es).length := by
        apply length_le_of_subset ((g.nodup_cr.filter _).filter _)
        intro x hx; have := (List.mem_filter.1 hx).2; simp only [Bool.not_eq_true', decide_eq_false_iff_not, Classical.not_not] at this
        exact this
      have h4 : L.length = ((live A).filter (fun x => decide (x ∉ ss es))).length := rfl
      rw [List.length_append] at h1
      intro j hj
      have := ht j hj
      omega
    · intro x
      simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not, decide_eq_true_eq,
        cr_append, ss_append, List.mem_append]
      constructor
      · rintro (⟨h1, h2⟩ | h)
        · have hnC : x ∉ cr C := fun h => h2 ((m.rem x).2 ⟨h, h1⟩)
          obtain ⟨h3, h4⟩ := (hsp x).1 h1
          obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h3
          have heR : e ∈ s.R := by
            rcases (hAmem e).1 he with h | h
            · exact absurd (mem_cr.2 ⟨e, h, hc, rfl⟩) hnC
            · exact h
          refine ⟨.inl (mem_cr.2 ⟨e, heR, hc, rfl⟩), .inl ?_⟩
          obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 h4
          rcases (hAmem b).1 hb with hb | hb
          · have := (hord b hb e heR hbe).1; simp [hbc] at this
          · exact mem_ss.2 ⟨b, hb, hbc, hbe⟩
        · obtain ⟨h1, h2⟩ := (m.add x).1 h
          obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 (mem_live.1 (v.spend x h1)).1
          obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 h1
          refine ⟨.inl (mem_cr.2 ⟨e, ?_, hc, rfl⟩), .inr (mem_ss.2 ⟨b, (m.p b).2 (.inl hb), hbc, hbe⟩)⟩
          rcases (hAmem e).1 he with h | h
          · exact absurd (mem_cr.2 ⟨e, h, hc, rfl⟩) h2
          · exact h
      · rintro ⟨h1, h2⟩
        have hnl : x ∉ live (s.R ++ s.P) := by
          rw [mem_live]; intro h; exact h.2 (by rw [ss_append]; exact List.mem_append.2 h2)
        rw [hlive, not_or] at hnl
        have hxA : x ∈ cr A := by
          rcases h1 with h | h
          · obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h; exact mem_cr.2 ⟨e, (hAmem e).2 (.inr he), hc, rfl⟩
          · obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 h
            rcases (m.p e).1 he with he | ⟨he, _⟩
            · exact absurd (mem_cr.2 ⟨e, he, hc, rfl⟩) hnl.2
            · exact mem_cr.2 ⟨e, (hAmem e).2 (.inl he), hc, rfl⟩
        have hnC : x ∉ cr C := by
          intro hC
          obtain ⟨a, ha, hac, rfl⟩ := mem_cr.1 hC
          rcases h1 with h | h
          · obtain ⟨e, he, hc, hx⟩ := mem_cr.1 h
            have := (hord a ha e he hx.symm).2; simp [hc] at this
          · obtain ⟨e, he, hc, hx⟩ := mem_cr.1 h
            rcases (m.p e).1 he with he | ⟨he, _, h3, h4⟩
            · exact v.fresh _ (mem_cr.2 ⟨e, he, hc, hx⟩) (List.mem_map.2 ⟨a, (hAmem a).2 (.inl ha), rfl⟩)
            · rw [hx] at h3 h4
              rcases h2 with h | h
              · obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 h
                have := (hsp a.digest).2 ⟨hxA, mem_ss.2 ⟨b, (hAmem b).2 (.inr hb), hbc, hbe⟩⟩
                simp [h3] at this
              · obtain ⟨b, hb, hbc, hbe⟩ := mem_ss.1 h
                rcases (m.p b).1 hb with hb | ⟨_, hb, _⟩
                · exact h4 (mem_ss.2 ⟨b, hb, hbc, hbe⟩)
                · simp [hb] at hbc
        cases h : sp x with
        | true => exact .inl ⟨rfl, fun h' => hnC ((m.rem x).1 h').1⟩
        | false =>
          right
          refine (m.add x).2 ⟨?_, hnC⟩
          by_cases hx : x ∈ ss es
          · exact hx
          · refine absurd ⟨mem_live.2 ⟨hxA, ?_⟩, hx⟩ hnl.1
            intro hn; have := (hsp x).2 ⟨hxA, hn⟩; simp [h] at this
    · intro e he
      rcases (m.p e).1 he with h | h
      · exact .inl h
      · exact .inr h.1

end QuHash
