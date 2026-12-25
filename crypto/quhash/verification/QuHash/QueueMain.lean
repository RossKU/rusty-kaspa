import QuHash.Transition
/-!
Headline theorems: one call of `Queue::apply` on a well-formed parent state.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {D ε : Type} [DecidableEq D]

/-- A well-formed queue state: cursor `c`, retained frames `fs`, spend set `sp`. -/
structure State (h : Hashes D) (c : Cursor D) (fs : List (Frame D)) (sp : D → Bool) : Prop where
  wf : CWF h c fs
  good : Good (active c fs)
  spent : SpentSet sp (active c fs)
  tight : Tight (active c fs) (live (active c fs)).length

/-- The reader returns the parent's frames, and its markers for the creations in the queue. -/
structure Agrees (r : Reader D ε) (c : Cursor D) (fs : List (Frame D)) (sp : D → Bool) : Prop where
  frames : FramesAgree r c.nextSeq fs
  spent : ∀ e ∈ active c fs, e.isCreate → r.isSpent e.digest = .ok (sp e.digest)

/-- The spend set after applying the edits of an update (`apply_spends`). -/
def edit (sp : D → Bool) (added removed : List D) : D → Bool :=
  fun x => (sp x && !decide (x ∈ removed)) || decide (x ∈ added)

theorem Good.nodup {A : List (Event D)} (g : Good A) : A.Nodup :=
  List.Pairwise.imp (by intro a b h he; subst he; have := h rfl; simp [this.1] at this) g

/-- `length ≤ 2 * live outputs`, for every well-formed state. -/
theorem State.length_le {h : Hashes D} {c : Cursor D} {fs} {sp} (s : State h c fs sp) :
    c.length ≤ 2 * (live (active c fs)).length := by
  have := s.tight (active c fs).length (Nat.le_refl _)
  rw [active_length s.wf] at this; omega

/-- **Main theorem of the queue.** For a well-formed parent state, a reader that agrees with it and valid net events,
`apply` returns (no panic, no failed `debug_assert`), and the result is again a well-formed state whose live set is
old − spends + creations. `C` is the consumed prefix of the parent's active events, `S` the retained rest. -/
theorem apply_correct {h : Hashes D} {r : Reader D ε} {sp : D → Bool} {c : Cursor D} {fs} (st : State h c fs sp)
    (ag : Agrees r c fs sp) {es : List (Event D)} (v : Valid (active c fs) es)
    (hl : 2 * c.length + c.skip + es.length < U64) (hn : c.nextSeq + 1 < U64) :
    ∃ u pre fs1 C, apply h r c es = .ok u ∧ fs = pre ++ fs1 ∧
      State h u.cursor (fs1 ++ u.frame.toList) (edit sp u.added u.removed) ∧
      Post sp (active c fs) es C ⟨active u.cursor (fs1 ++ u.frame.toList) |>.take (c.length - C.length),
        flat u.frame.toList, u.added, u.removed⟩ ∧
      active u.cursor (fs1 ++ u.frame.toList) = (active c fs).drop C.length ++ flat u.frame.toList ∧
      (∀ x, x ∈ live (active u.cursor (fs1 ++ u.frame.toList)) ↔ (x ∈ live (active c fs) ∧ x ∉ ss es) ∨ x ∈ cr es) ∧
      (u.cursor.length = (flat u.frame.toList).length → u.added = []) ∧
      u.cursor.nextSeq = c.nextSeq + u.frame.toList.length ∧
      (∀ f ∈ u.frame, f.prevTail = c.tailHash ∧ f.frameRoot = h.root f.events ∧ f.events ≠ [] ∧
        u.cursor.tailHash = h.link c.tailHash f.events.length f.frameRoot) := by
  obtain ⟨C, p⟩ := papply_post st.good st.spent v st.tight
  have hPl : (papply sp (active c fs) es).P.length ≤ es.length + c.length := by
    rw [← active_length st.wf, ← List.length_append]
    apply length_le_of_subset (p.good.sublist (List.sublist_append_right _ _)).nodup
    intro e he
    rcases p.mem e he with h | h
    · simp [h]
    · rw [p.split]; simp [h]
  obtain ⟨u, pre, fs1, h1, h2, h3, h4, h5, h6, h7, h8, h9⟩ := apply_refines st.wf ag.frames ag.spent es (by omega) hn
  generalize hs : papply sp (active c fs) es = s at *
  have hAC : c.length - C.length = s.R.length := by
    rw [← active_length st.wf, p.split]; simp
  have hdrop : (active c fs).drop C.length = s.R := by rw [p.split]; simp
  have hs' : (⟨(active u.cursor (fs1 ++ u.frame.toList)).take (c.length - C.length), flat u.frame.toList, u.added, u.removed⟩ : PS D) = s := by
    rw [h4, hAC, h5, h6, h7]; simp
  refine ⟨u, pre, fs1, C, h1, h2, ⟨h3, h4 ▸ p.good, ?_, h4 ▸ p.tight⟩, hs' ▸ p, by rw [h4, h5, hdrop], ?_, ?_, h8, h9⟩
  · rw [h4]; unfold edit; rw [h6, h7]; exact p.spent
  · rw [h4]; exact p.live
  · intro hlen
    rw [← active_length h3, h4, h5] at hlen
    rw [h6]; exact (p.drained (List.eq_nil_of_length_eq_zero (by simp at hlen; simp [hlen]))).1

/-! ## The result does not depend on the reader -/

theorem headFrame_ok {h : Hashes D} {r : Reader D ε} {n tl} {q : Queue D} {s : PS D} {f fs} (w : Rel h r n tl q s (f :: fs)) :
    q.headFrame r = .ok f := by
  obtain ⟨c, hd, pend, add, rem⟩ := q
  obtain ⟨wf, nseq, _, fr, _, _, _, _, whead⟩ := w
  cases hd with
  | some g => have := whead g (by simp); simp at this; subst this; rfl
  | none =>
    have := fr 0 f (by simp)
    have hc := wf.count
    simp only [Queue.headFrame, Cursor.firstSeq, strictSub_ok wf.seq, bind, Except.bind]
    simp only [List.length_cons, Nat.add_zero] at this hc
    simp only at nseq
    rw [← nseq] at this
    simp only [hc, this]; rfl

theorem Rel.change {h : Hashes D} {r r' : Reader D ε} {n tl} {q : Queue D} {s : PS D} {fs} (w : Rel h r n tl q s fs)
    (hf : FramesAgree r' n fs) : Rel h r' n tl q s fs :=
  ⟨w.wf, w.nseq, w.tl, hf, w.R, w.P, w.A, w.M, w.head⟩

theorem FramesAgree.suffix {r : Reader D ε} {n : Nat} {pre fs : List (Frame D)} (h : FramesAgree r n (pre ++ fs))
    (hn : (pre ++ fs).length ≤ n) : FramesAgree r n fs := by
  intro i f hi
  have := h (pre.length + i) f (by rw [List.getElem?_append_right (by omega)]; simpa using hi)
  rw [← this]; congr 1; simp at hn ⊢; omega

theorem inspect_congr {h : Hashes D} {r r' : Reader D ε} {sp : D → Bool} {n tl} {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hf : FramesAgree r' n fs)
    (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest))
    (hs' : ∀ e ∈ s.R, e.isCreate → r'.isSpent e.digest = .ok (sp e.digest)) (hR : s.R ≠ []) :
    q.inspect h r = q.inspect h r' := by
  obtain ⟨e, R', hR⟩ := List.exists_cons_of_ne_nil hR
  obtain ⟨q1, _, hp, _⟩ := pop_ok w hR
  obtain ⟨q2, _, hp', _⟩ := pop_ok (w.change hf) hR
  have hpop : q.pop h r = q.pop h r' := by
    cases fs with
    | nil => have := w.R; simp [hR, active, flat] at this
    | cons f fs => simp only [Queue.pop, headFrame_ok w, headFrame_ok (w.change hf)]
  simp only [Queue.inspect, ← hpop, hp, bind, Except.bind, Queue.consume]
  by_cases hc : e.isCreate
  · rw [hs e (by simp [hR]) hc, hs' e (by simp [hR]) hc]
  · simp [hc]

theorem inspectN_congr {h : Hashes D} {r r' : Reader D ε} {sp : D → Bool} {n tl} (k : Nat) {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hf : FramesAgree r' n fs)
    (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest))
    (hs' : ∀ e ∈ s.R, e.isCreate → r'.isSpent e.digest = .ok (sp e.digest)) (hk : k ≤ s.R.length) :
    Queue.inspectN h r k q = Queue.inspectN h r' k q := by
  induction k generalizing q s fs with
  | zero => rfl
  | succ k ih =>
    have hR : s.R ≠ [] := by intro h; simp [h] at hk
    have hc := inspect_congr w hf hs hs' hR
    obtain ⟨q1, fs1, h1, w1, pre, hp⟩ := inspect_ok w hs hR
    simp only [Queue.inspectN, ← hc, h1, bind, Except.bind]
    have hle : fs.length ≤ n := by rw [← w.wf.count, ← w.nseq]; exact w.wf.seq
    subst hp
    exact ih w1 (hf.suffix hle) (by rw [PS.inspect_R]; intro e he; exact hs e (List.mem_of_mem_drop he))
      (by rw [PS.inspect_R]; intro e he; exact hs' e (List.mem_of_mem_drop he)) (by rw [PS.inspect_R]; simp; omega)

theorem foldlM_congr {h : Hashes D} {r r' : Reader D ε} {sp : D → Bool} {n tl} (es : List (Event D)) {q : Queue D} {s : PS D} {fs}
    (w : Rel h r n tl q s fs) (hf : FramesAgree r' n fs)
    (hs : ∀ e ∈ s.R, e.isCreate → r.isSpent e.digest = .ok (sp e.digest))
    (hs' : ∀ e ∈ s.R, e.isCreate → r'.isSpent e.digest = .ok (sp e.digest)) :
    es.foldlM (Queue.push h r) q = es.foldlM (Queue.push h r') q := by
  induction es generalizing q s fs with
  | nil => rfl
  | cons e es ih =>
    have w1 : Rel h r n tl { q with pending := q.pending ++ [e] } { s with P := s.P ++ [e] } fs :=
      ⟨w.wf, w.nseq, w.tl, w.fr, w.R, by simp [w.P], w.A, w.M, w.head⟩
    have hl : q.cursor.length = s.R.length := by rw [w.R, active_length w.wf]
    have hc : q.push h r e = q.push h r' e := by
      simp only [Queue.push, hl]
      split
      · rfl
      · exact inspectN_congr _ w1 hf hs hs' (Nat.min_le_left _ _)
    obtain ⟨q1, fs1, h1, w2, pre, hp⟩ := push_ok w hs e
    obtain ⟨k, hk⟩ := PS.push_R sp s e
    have hle : fs.length ≤ n := by rw [← w.wf.count, ← w.nseq]; exact w.wf.seq
    subst hp
    simp only [List.foldlM_cons, ← hc, h1, bind, Except.bind]
    exact ih w2 (hf.suffix hle) (by rw [hk]; intro e he; exact hs e (List.mem_of_mem_drop he))
      (by rw [hk]; intro e he; exact hs' e (List.mem_of_mem_drop he))

/-- Two readers that agree with the same parent state give the same update. -/
theorem apply_deterministic {h : Hashes D} {r r' : Reader D ε} {sp : D → Bool} {c : Cursor D} {fs} (w : CWF h c fs)
    (a : Agrees r c fs sp) (a' : Agrees r' c fs sp) (es : List (Event D)) : apply h r c es = apply h r' c es := by
  have w0 : Rel h r c.nextSeq c.tailHash ⟨c, none, [], markAll es [], []⟩ ⟨active c fs, [], markAll es [], []⟩ fs :=
    ⟨w, rfl, rfl, a.frames, rfl, rfl, rfl, rfl, by simp⟩
  simp only [apply, foldlM_congr es w0 a'.frames a.spent a'.spent]

/-! ## Initial states -/

theorem initial_state (h : Hashes D) : State h (Cursor.initial h) [] (fun _ => false) := by
  refine ⟨⟨rfl, rfl, by simp [Cursor.initial, flat], by simp [Cursor.initial], by simp, by simp [Cursor.initial], by simp [Cursor.initial], by simp [Cursor.initial]⟩, ?_, ?_, ?_⟩
  · simp [active, flat, Good]
  · simp [SpentSet, active, flat]
  · intro j hj; simp [active, flat, ss] at hj ⊢; omega

/-- `QueueUpdate::seeded` (queue.rs:69): creations with distinct digests, from the initial cursor. -/
def seeded (h : Hashes D) (es : List (Event D)) : Res ε (Update D) := do
  let (cursor, frame) ← (Cursor.initial h).append h es
  pure ⟨cursor, frame, [], []⟩

theorem seeded_state {h : Hashes D} {es : List (Event D)} (hc : ∀ e ∈ es, e.isCreate = true)
    (hd : (es.map Event.digest).Nodup) (hl : es.length < U64) :
    ∃ u, (seeded h es : Res ε _) = .ok u ∧ State h u.cursor u.frame.toList (fun _ => false) ∧
      active u.cursor u.frame.toList = es := by
  obtain ⟨c', f', h1, h2, h3, h4, _⟩ := append_ok (ε := ε) (initial_state h).wf es (by simpa [Cursor.initial] using hl) (by simp [Cursor.initial]; decide)
  have h3 : active c' f'.toList = es := by simpa [active, flat, Cursor.initial] using h3
  have hss : ss es = [] := by simp [ss]; exact fun e he => hc e he
  refine ⟨⟨c', f', [], []⟩, by simp [seeded, h1, bind, Except.bind, pure, Except.pure], ⟨by simpa using h2, ?_, ?_, ?_⟩, h3⟩
  · simp only [h3]; unfold List.Nodup at hd; rw [List.pairwise_map] at hd; exact hd.imp (fun h h' => absurd h' h)
  · simp only [h3]; intro x; simp [hss]
  · simp only [h3]; intro j hj
    have h1 := ss_length_le es j
    have h2 := length_cr_ss es
    have h5 : live es = cr es := by simp [live, hss]
    rw [hss] at h1 h2; rw [h5]; simp only [List.length_nil] at h1 h2; omega

end QuHash
