import QuHash.QueueMain
/-!
`page_tree`, `frame_root`, `link_frame` and `commitment` (lib.rs:216-270, 385).

`Pre` lists the inputs of the 48-byte hash. The hash `H : Pre D → D` is arbitrary. No injectivity is assumed:
every binding theorem ends in "or here is a collision".
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D : Type} [DecidableEq D]

/-- Domain-separated inputs of `H48`: `QuHashInit`, `QuHashPage`, `QuHashNode`, `QuHashLinkFrame`. -/
inductive Pre (D : Type) where
  | init
  | page (es : List (Event D))
  | node (l r : D)
  | link (before : D) (count : Nat) (root : D)
  deriving DecidableEq

/-- Inputs that fit the byte encoding: an event count is a `u64`. -/
def Pre.ok : Pre D → Prop
  | .link _ n _ => n < U64
  | _ => True

/-- Two different encodable inputs with the same hash. -/
def Collision (H : Pre D → D) : Prop := ∃ x y : Pre D, x.ok ∧ y.ok ∧ x ≠ y ∧ H x = H y

theorem Collision.of {H : Pre D → D} {x y : Pre D} (h : H x = H y) (hne : x ≠ y) (hx : x.ok) (hy : y.ok) : Collision H :=
  ⟨x, y, hx, hy, hne, h⟩

abbrev PAGE : Nat := 64

/-- `usize::next_power_of_two` for `n ≥ 1`: `(MAX >> leading_zeros(n-1)) + 1`. -/
def nextPow2 (n : Nat) : Nat := if n ≤ 1 then 1 else 2 ^ (Nat.log2 (n - 1) + 1)

theorem half_nextPow2 {n : Nat} (h : 1 < n) : nextPow2 n / 2 = 2 ^ Nat.log2 (n - 1) := by
  rw [nextPow2, ite_eq_right (by omega), Nat.pow_succ]; omega

theorem half_bounds {n : Nat} (h : 1 < n) : nextPow2 n / 2 < n ∧ n ≤ 2 * (nextPow2 n / 2) ∧ 0 < nextPow2 n / 2 := by
  rw [half_nextPow2 h]
  have h1 := Nat.log2_self_le (n := n - 1) (by omega)
  have h2 := Nat.lt_log2_self (n := n - 1)
  rw [Nat.pow_succ] at h2
  have := Nat.two_pow_pos (Nat.log2 (n - 1))
  omega

/-- lib.rs:220 `page_tree`. Page hashes cover the events with their count. -/
def pageTree (H : Pre D → D) (es : List (Event D)) : D :=
  if h : es.length ≤ PAGE then H (.page es)
  else
    H (.node (pageTree H (es.take (nextPow2 es.length / 2))) (pageTree H (es.drop (nextPow2 es.length / 2))))
termination_by es.length
decreasing_by
  all_goals
    have := half_bounds (n := es.length) (by unfold PAGE at h; omega)
    simp; omega

theorem pageTree_page (H : Pre D → D) {es : List (Event D)} (h : es.length ≤ PAGE) : pageTree H es = H (.page es) := by
  rw [pageTree, dite_eq_left h]
theorem pageTree_node (H : Pre D → D) {es : List (Event D)} (h : ¬es.length ≤ PAGE) : pageTree H es =
    H (.node (pageTree H (es.take (nextPow2 es.length / 2))) (pageTree H (es.drop (nextPow2 es.length / 2)))) := by
  rw [pageTree, dite_eq_right h]

def hashes (H : Pre D → D) : Hashes D := ⟨H .init, pageTree H, fun b n r => H (.link b n r)⟩

/-! ## The tree of the specification: hash the pages, then pair neighbours level by level -/

/-- One level: hash adjacent pairs from left to right and carry an unpaired last hash up unchanged. -/
def level (H : Pre D → D) : List D → List D
  | a :: b :: l => H (.node a b) :: level H l
  | l => l

omit [DecidableEq D] in
theorem level_length (H : Pre D → D) : ∀ l : List D, (level H l).length = (l.length + 1) / 2
  | [] => by simp [level]
  | [_] => by simp [level]
  | a :: b :: l => by simp [level, level_length H l]; omega

/-- Repeat until one hash is left. -/
def bottomUp (H : Pre D → D) (d : D) (l : List D) : D :=
  if _h : l.length ≤ 1 then l.headD d else bottomUp H d (level H l)
termination_by l.length
decreasing_by rw [level_length]; omega

/-- Split into pages of at most 64 events. -/
def pages (es : List (Event D)) : List (List (Event D)) :=
  if _h : es.length ≤ PAGE then [es] else es.take PAGE :: pages (es.drop PAGE)
termination_by es.length
decreasing_by simp; unfold PAGE at *; omega

def specRoot (H : Pre D → D) (es : List (Event D)) : D :=
  bottomUp H (H .init) ((pages es).map (fun p => H (.page p)))

/-- The same recursive split on a list of hashes. -/
def splitTree (H : Pre D → D) (d : D) (l : List D) : D :=
  if h : l.length ≤ 1 then l.headD d
  else H (.node (splitTree H d (l.take (2 ^ Nat.log2 (l.length - 1)))) (splitTree H d (l.drop (2 ^ Nat.log2 (l.length - 1)))))
termination_by l.length
decreasing_by
  all_goals
    have := half_bounds (n := l.length) (by omega)
    rw [half_nextPow2 (by omega)] at this
    simp; omega

theorem level_append (H : Pre D → D) : ∀ (a b : List D), a.length % 2 = 0 → level H (a ++ b) = level H a ++ level H b
  | [], b, _ => by simp [level]
  | [x], b, h => by simp at h
  | x :: y :: a, b, h => by
    have := level_append H a b (by simp at h; omega)
    simp [level, this]

theorem log2_unique {n k : Nat} (h1 : 2 ^ k ≤ n) (h2 : n < 2 ^ (k + 1)) : Nat.log2 n = k := by
  have hn : n ≠ 0 := by have := Nat.two_pow_pos k; omega
  exact (Nat.log2_eq_iff hn).2 ⟨h1, h2⟩

theorem splitTree_level (H : Pre D → D) (d : D) (l : List D) (hl : 1 < l.length) :
    splitTree H d (level H l) = splitTree H d l := by
  have key : ∀ n (l : List D), l.length ≤ n → 1 < l.length → splitTree H d (level H l) = splitTree H d l := by
    intro n
    induction n with
    | zero => intro l h1 h2; omega
    | succ n ih =>
      intro l hn hl
      have hb := half_bounds hl
      rw [half_nextPow2 hl] at hb
      conv => rhs; rw [splitTree, dite_eq_right (by omega)]
      generalize hk : Nat.log2 (l.length - 1) = k at *
      cases k with
      | zero =>
        have : l.length = 2 := by simp at hb; omega
        match l, this with
        | [x, y], _ => simp [level, splitTree]
      | succ k =>
        rw [Nat.pow_succ] at hb
        have hta : (l.take (2 ^ (k + 1))).length = 2 ^ k * 2 := by simp [Nat.pow_succ]; omega
        have hsplit : level H l = level H (l.take (2 ^ (k + 1))) ++ level H (l.drop (2 ^ (k + 1))) := by
          rw [← level_append H _ _ (by rw [hta]; omega), List.take_append_drop]
        have hla : (level H (l.take (2 ^ (k + 1)))).length = 2 ^ k := by rw [level_length, hta]; omega
        have hlb : (level H (l.drop (2 ^ (k + 1)))).length = (l.length - 2 ^ k * 2 + 1) / 2 := by
          rw [level_length]; simp [Nat.pow_succ]
        have hlen : (level H l).length = 2 ^ k + (l.length - 2 ^ k * 2 + 1) / 2 := by rw [hsplit]; simp [hla, hlb]
        have hpos := Nat.two_pow_pos k
        have hlog : Nat.log2 ((level H l).length - 1) = k := by
          apply log2_unique
          · omega
          · rw [Nat.pow_succ]; omega
        rw [splitTree, dite_eq_right (by omega), hlog]
        have ht : (level H l).take (2 ^ k) = level H (l.take (2 ^ (k + 1))) := by rw [hsplit, ← hla]; simp
        have hd : (level H l).drop (2 ^ k) = level H (l.drop (2 ^ (k + 1))) := by rw [hsplit, ← hla]; simp
        rw [ht, hd]
        have hA := ih (l.take (2 ^ (k + 1))) (by rw [hta]; omega) (by rw [hta]; omega)
        have hdl : (l.drop (2 ^ (k + 1))).length = l.length - 2 ^ k * 2 := by simp [Nat.pow_succ]
        have hB : splitTree H d (level H (l.drop (2 ^ (k + 1)))) = splitTree H d (l.drop (2 ^ (k + 1))) := by
          by_cases h1 : 1 < (l.drop (2 ^ (k + 1))).length
          · exact ih _ (by omega) h1
          · match hl' : l.drop (2 ^ (k + 1)) with
            | [] => simp [level]
            | [x] => simp [level]
            | _ :: _ :: _ => rw [hl'] at h1; simp at h1
        rw [hA, hB]
  exact key _ l (Nat.le_refl _) hl

theorem bottomUp_eq (H : Pre D → D) (d : D) (l : List D) : bottomUp H d l = splitTree H d l := by
  fun_induction bottomUp H d l with
  | case1 l h => rw [splitTree, dite_eq_left h]
  | case2 l h ih => rw [ih, splitTree_level H d l (by omega)]

theorem pages_length (es : List (Event D)) (h : es ≠ []) : (pages es).length = (es.length - 1) / 64 + 1 := by
  fun_induction pages es with
  | case1 es h1 => have := List.length_pos_iff.2 h; unfold PAGE at h1; simp; omega
  | case2 es h1 ih =>
    unfold PAGE at *
    have := ih (by intro h; have := congrArg List.length h; simp at this; omega)
    simp at this ⊢; omega

theorem pages_append (a b : List (Event D)) (k : Nat) (ha : a.length = 64 * k) (hb : b ≠ []) (hk : 0 < k) :
    pages (a ++ b) = pages a ++ pages b := by
  induction k generalizing a with
  | zero => omega
  | succ k ih =>
    have hbl := List.length_pos_iff.2 hb
    rw [pages, dite_eq_right (by unfold PAGE; simp; omega)]
    have h1 : (a ++ b).take PAGE = a.take PAGE := by rw [List.take_append_of_le_length (by unfold PAGE; omega)]
    have h2 : (a ++ b).drop PAGE = a.drop PAGE ++ b := by rw [List.drop_append_of_le_length (by unfold PAGE; omega)]
    rw [h1, h2]
    by_cases hk0 : k = 0
    · subst hk0
      have h3 : a.drop PAGE = [] := List.drop_eq_nil_of_le (by unfold PAGE; omega)
      have h4 : a.take PAGE = a := List.take_of_length_le (by unfold PAGE; omega)
      rw [h3, h4]
      have : pages a = [a] := by rw [pages, dite_eq_left (by unfold PAGE; omega)]
      simp [this]
    · rw [ih (a.drop PAGE) (by unfold PAGE; simp; omega) (by omega)]
      conv => rhs; rw [pages, dite_eq_right (by unfold PAGE; omega)]
      simp

/-- The recursive split of the Rust code is the level-by-level tree of the specification. -/
theorem pageTree_eq_spec (H : Pre D → D) (es : List (Event D)) (h : es ≠ []) : pageTree H es = specRoot H es := by
  unfold specRoot; rw [bottomUp_eq]
  generalize hn : es.length = n
  induction n using Nat.strongRecOn generalizing es with
  | _ n ih =>
    subst hn
    by_cases h1 : es.length ≤ PAGE
    · rw [pageTree, dite_eq_left h1, pages, dite_eq_left h1, splitTree, dite_eq_left (by simp)]; simp
    · have h64 : 64 < es.length := by unfold PAGE at h1; omega
      have hb := half_bounds (n := es.length) (by omega)
      rw [pageTree, dite_eq_right h1]
      rw [half_nextPow2 (by omega)] at hb ⊢
      have hP := pages_length es h
      -- the split falls on a page boundary
      have hx1 := Nat.log2_self_le (n := (es.length - 1) / 64) (by omega)
      have hx2 := Nat.lt_log2_self (n := (es.length - 1) / 64)
      generalize hk : Nat.log2 ((es.length - 1) / 64) = k at *
      have hpow : 2 ^ (k + 6) = 64 * 2 ^ k := by rw [Nat.pow_add]; omega
      have hlog : Nat.log2 (es.length - 1) = k + 6 := by
        apply log2_unique
        · omega
        · rw [Nat.pow_succ] at hx2 ⊢; omega
      rw [hlog] at hb ⊢
      have hpos := Nat.two_pow_pos k
      have hdr : es.drop (2 ^ (k + 6)) ≠ [] := by rw [← List.length_pos_iff, List.length_drop]; omega
      have htl : (es.take (2 ^ (k + 6))).length = 64 * 2 ^ k := by rw [List.length_take]; omega
      have htk : es.take (2 ^ (k + 6)) ≠ [] := by rw [← List.length_pos_iff, htl]; omega
      have hpg : pages es = pages (es.take (2 ^ (k + 6))) ++ pages (es.drop (2 ^ (k + 6))) := by
        rw [← pages_append _ _ (2 ^ k) htl hdr hpos, List.take_append_drop]
      have hpt : (pages (es.take (2 ^ (k + 6)))).length = 2 ^ k := by rw [pages_length _ htk, htl]; omega
      rw [ih _ (by rw [htl]; omega) _ htk rfl, ih _ (by simp; omega) _ hdr rfl]
      conv => rhs; rw [splitTree, dite_eq_right (by simp [hP]; omega)]
      have : Nat.log2 (((pages es).map (fun p => H (.page p))).length - 1) = k := by simp [hP, hk]
      rw [this, hpg]
      congr 2
      · rw [List.map_append, ← hpt]; simp
      · rw [List.map_append, ← hpt]; simp

/-! ## Binding -/

/-- Equal roots mean equal event lists, or a collision. The two lists may have different lengths,
so a page can meet an inner node: this is where the page and node domains matter. -/
theorem pageTree_binding (H : Pre D → D) (a b : List (Event D)) (h : pageTree H a = pageTree H b) :
    a = b ∨ Collision H := by
  generalize hn : a.length = n
  induction n using Nat.strongRecOn generalizing a b with
  | _ n ih =>
    subst hn
    by_cases ha : a.length ≤ PAGE <;> by_cases hb : b.length ≤ PAGE
    · rw [pageTree_page H ha, pageTree_page H hb] at h
      by_cases hab : a = b
      · exact .inl hab
      · exact .inr (.of h (by simpa using hab) trivial trivial)
    · rw [pageTree_page H ha, pageTree_node H hb] at h; exact .inr (.of h (by simp) trivial trivial)
    · rw [pageTree_node H ha, pageTree_page H hb] at h; exact .inr (.of h (by simp) trivial trivial)
    · have h1 := half_bounds (n := a.length) (by unfold PAGE at ha; omega)
      rw [pageTree_node H ha, pageTree_node H hb] at h
      by_cases hc : pageTree H (a.take (nextPow2 a.length / 2)) = pageTree H (b.take (nextPow2 b.length / 2)) ∧
          pageTree H (a.drop (nextPow2 a.length / 2)) = pageTree H (b.drop (nextPow2 b.length / 2))
      · rcases ih _ (by simp; omega) _ _ hc.1 rfl with e1 | e
        · rcases ih _ (by simp; omega) _ _ hc.2 rfl with e2 | e
          · left; rw [← List.take_append_drop (nextPow2 a.length / 2) a, e1, e2, List.take_append_drop]
          · exact .inr e
        · exact .inr e
      · exact .inr (.of h (by simpa using hc) trivial trivial)

/-- With equal event counts the shapes coincide: only page/page (equal length) or node/node collisions can
occur. So once the count is bound (as `link_frame` does), neither the count inside a page nor the separation of the page
and node domains is needed. -/
theorem pageTree_binding_same_length (H : Pre D → D) (a b : List (Event D)) (hl : a.length = b.length)
    (h : pageTree H a = pageTree H b) :
    a = b ∨ (∃ p q, p ≠ q ∧ p.length = q.length ∧ H (.page p) = H (.page q)) ∨
      (∃ l r l' r', (l, r) ≠ (l', r') ∧ H (.node l r) = H (.node l' r')) := by
  generalize hn : a.length = n
  induction n using Nat.strongRecOn generalizing a b with
  | _ n ih =>
    subst hn
    by_cases ha : a.length ≤ PAGE
    · rw [pageTree_page H ha, pageTree_page H (by omega)] at h
      by_cases hab : a = b
      · exact .inl hab
      · exact .inr (.inl ⟨a, b, hab, hl, h⟩)
    · have h1 := half_bounds (n := a.length) (by unfold PAGE at ha; omega)
      rw [pageTree_node H ha, pageTree_node H (by omega : ¬b.length ≤ PAGE), ← hl] at h
      by_cases hc : pageTree H (a.take (nextPow2 a.length / 2)) = pageTree H (b.take (nextPow2 a.length / 2)) ∧
          pageTree H (a.drop (nextPow2 a.length / 2)) = pageTree H (b.drop (nextPow2 a.length / 2))
      · rcases ih _ (by simp; omega) _ _ (by simp [hl]) hc.1 rfl with e1 | e
        · rcases ih _ (by simp; omega) _ _ (by simp [hl]) hc.2 rfl with e2 | e
          · left; rw [← List.take_append_drop (nextPow2 a.length / 2) a, e1, e2, List.take_append_drop]
          · exact .inr e
        · exact .inr e
      · exact .inr (.inr ⟨_, _, _, _, by simpa using hc, h⟩)

theorem chain_snoc {h : Hashes D} {a b : D} {fs : List (Frame D)} {f : Frame D} :
    Chain h a (fs ++ [f]) b ↔ Chain h a fs f.prevTail ∧ f.frameRoot = h.root f.events ∧ f.events ≠ [] ∧
      h.link f.prevTail f.events.length f.frameRoot = b := by
  induction fs generalizing a with
  | nil =>
    simp only [List.nil_append, Chain]
    constructor
    · rintro ⟨rfl, h1, h2, h3⟩; exact ⟨rfl, h1, h2, h3⟩
    · rintro ⟨rfl, h1, h2, h3⟩; exact ⟨rfl, h1, h2, h3⟩
  | cons g fs ih => simp only [List.cons_append, Chain, ih]; grind

/-- The same number of links ending in the same hash: the same frames, or a collision. -/
theorem chain_binding (H : Pre D → D) {a a' b : D} {fs fs' : List (Frame D)} (hl : fs.length = fs'.length)
    (hb : ∀ f ∈ fs, f.events.length < U64) (hb' : ∀ f ∈ fs', f.events.length < U64)
    (h : Chain (hashes H) a fs b) (h' : Chain (hashes H) a' fs' b) : (a = a' ∧ fs = fs') ∨ Collision H := by
  generalize hn : fs.length = n
  induction n generalizing fs fs' b with
  | zero =>
    have h1 := List.eq_nil_of_length_eq_zero hn
    have h2 := List.eq_nil_of_length_eq_zero (hl ▸ hn)
    subst h1 h2; exact .inl ⟨h.trans h'.symm, rfl⟩
  | succ n ih =>
    have e1 := (List.dropLast_concat_getLast (by intro e; simp [e] at hn : fs ≠ [])).symm
    have e2 := (List.dropLast_concat_getLast (by intro e; simp [e, hn] at hl : fs' ≠ [])).symm
    have l1 : fs.dropLast.length = n := by simp [hn]
    have l2 : fs'.dropLast.length = n := by simp [← hl, hn]
    generalize fs.getLast _ = f at e1
    generalize fs'.getLast _ = f' at e2
    generalize fs.dropLast = gs at e1 l1
    generalize fs'.dropLast = gs' at e2 l2
    subst e1 e2
    obtain ⟨c, r, ne, l⟩ := chain_snoc.1 h
    obtain ⟨c', r', ne', l'⟩ := chain_snoc.1 h'
    by_cases he : (f.prevTail, f.events.length, f.frameRoot) = (f'.prevTail, f'.events.length, f'.frameRoot)
    · simp only [Prod.mk.injEq] at he
      obtain ⟨he1, he2, he3⟩ := he
      rcases ih (l1.trans l2.symm) (fun g hg => hb g (by simp [hg])) (fun g hg => hb' g (by simp [hg])) c (he1 ▸ c') l1 with ⟨ea, eg⟩ | e
      · rcases pageTree_binding H f.events f'.events (by rw [show pageTree H f.events = _ from r.symm, he3]; exact r') with ev | e
        · left; refine ⟨ea, ?_⟩; cases f; cases f'; simp_all
        · exact .inr e
      · exact .inr e
    · have l2 : H (.link f.prevTail f.events.length f.frameRoot) = H (.link f'.prevTail f'.events.length f'.frameRoot) :=
        l.trans l'.symm
      exact .inr (.of l2 (by simpa using he) (hb f (by simp)) (hb' f' (by simp)))

/-- lib.rs:385: the input of the header commitment. `next_seq` is not part of it. -/
def Cursor.pre (c : Cursor D) : D × D × Nat × Nat × Nat := (c.headHash, c.tailHash, c.length, c.frameCount, c.skip)

theorem CWF.frame_lt {h : Hashes D} {c : Cursor D} {fs} (w : CWF h c fs) : ∀ f ∈ fs, f.events.length < U64 := by
  intro f hf
  have h1 : f.events.length ≤ (flat fs).length := by
    obtain ⟨a, b, rfl⟩ := List.append_of_mem hf
    simp [flat]; omega
  have := w.len; have := w.lenB; omega

/-- The three counters of a header preimage are `u64`s. -/
def preOk (p : D × D × Nat × Nat × Nat) : Prop := p.2.2.1 < U64 ∧ p.2.2.2.1 < U64 ∧ p.2.2.2.2 < U64

theorem CWF.preOk {h : Hashes D} {c : Cursor D} {fs} (w : CWF h c fs) : preOk c.pre := by
  have := w.lenB; have := w.seq; have := w.seqB
  refine ⟨?_, ?_, ?_⟩ <;> simp only [Cursor.pre] <;> omega

/-- Two different header preimages with the same 32-byte hash. -/
def Collision32 {Q : Type} (R : D × D × Nat × Nat × Nat → Q) : Prop :=
  ∃ x y, QuHash.preOk x ∧ QuHash.preOk y ∧ x ≠ y ∧ R x = R y

/-- **The header commitment binds the active event sequence.** `R` is the 32-byte root hash. -/
theorem commitment_binding (H : Pre D → D) {Q : Type} (R : D × D × Nat × Nat × Nat → Q) {c c' : Cursor D} {fs fs' : List (Frame D)}
    (w : CWF (hashes H) c fs) (w' : CWF (hashes H) c' fs') (h : R c.pre = R c'.pre) :
    (c.pre = c'.pre ∧ fs = fs' ∧ active c fs = active c' fs') ∨ Collision32 R ∨ Collision H := by
  by_cases hp : c.pre = c'.pre
  · have hp' := hp
    simp only [Cursor.pre, Prod.mk.injEq] at hp
    obtain ⟨h1, h2, h3, h4, h5⟩ := hp
    rcases chain_binding H (by rw [← w.count, ← w'.count, h4]) w.frame_lt w'.frame_lt w.chain (h2 ▸ w'.chain) with ⟨_, e⟩ | e
    · exact .inl ⟨hp', e, by rw [active, active, e, h5]⟩
    · exact .inr (.inr e)
  · exact .inr (.inl ⟨_, _, w.preOk, w'.preOk, hp, h⟩)

end QuHash
