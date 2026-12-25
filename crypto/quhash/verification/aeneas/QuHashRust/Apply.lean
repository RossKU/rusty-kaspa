import QuHashRust.Pop
/-! The loops, `seal`, `apply`. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
set_option linter.deprecated false
set_option maxHeartbeats 1000000
namespace Bridge
variable {ε R : Type}

/-- Result of a queue step that returns `Result<(), E>`: the model's queue, the same reader, at most `n` more entries. -/
def Step (q : queue.Queue R) (n : Nat) (_ : Unit) (s : queue.Queue R) (m : QuHash.Queue QuHash.Hash48) : Prop :=
  m = qA s ∧ s.reader = q.reader ∧ s.pending_events.val.length ≤ q.pending_events.val.length + n ∧
    s.spends.removed.val.length ≤ q.spends.removed.val.length + n

theorem inspect_ok (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε) (q : queue.Queue R)
    {r : QuHash.Reader QuHash.Hash48 ε} (hr : RdOk inst q.reader r) (hq : Room q 1) :
    OutR (Step q 1) (queue.Queue.inspect inst q) ((qA q).inspect hs r) := by
  obtain ⟨hq1, hq2⟩ := hq
  rw [queue.Queue.inspect, QuHash.Queue.inspect]
  rcases pop_ok' hw inst q hr with ⟨e, s, m, h1, h2, h3, h4, h5, h6⟩ | ⟨e, s, h1, h2⟩ | ⟨⟨e, h1⟩, h2⟩
  · subst h3
    rw [h1, b_ok, uncurry_apply_pair, h2, e_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, b_ok, kind_ok, is_create]
    cases hc : (evA e).isCreate
    · left
      exact ⟨(), s, qA s, by simp, by simp [e_pure], rfl, h4, by rw [h5]; omega, by rw [h6]; omega⟩
    · simp only [if_true, Event.impl.digest, b_ok]
      have hr' : RdOk inst s.reader r := by rw [h4]; exact hr
      rcases consume_ok hw inst s hr' e.digest (by rw [h6]; omega) with ⟨b, t, m, g1, g2, g3, g4⟩ | ⟨er, t, g1, g2⟩ | ⟨⟨er, g1⟩, g2⟩
      · subst g3
        have g2' : (qA s).consume r (evA e).digest = .ok (b, qA { s with spends := t }) := g2
        rw [g1, b_ok, uncurry_apply_pair, g2', e_ok]
        rw [h6] at g4
        cases b
        · obtain ⟨w, g5, g6⟩ := push_ok hw s.pending_events e (by rw [h5]; omega)
          left
          refine ⟨(), { s with pending_events := w, spends := t }, qA { s with pending_events := w, spends := t },
            by simp [core.result.Result.Insts.CoreOpsTry.branch, g5], by simp [e_pure, qA, g6], rfl, h4, ?_, g4⟩
          simp [g6, h5]
        · left
          exact ⟨(), { s with spends := t }, qA { s with spends := t }, by simp [core.result.Result.Insts.CoreOpsTry.branch],
            by simp [e_pure], rfl, h4, by simp [h5], g4⟩
      · have g2' : (qA s).consume r (evA e).digest = .error (.read er) := g2
        right; left
        rw [g1, b_ok, uncurry_apply_pair, g2', e_err]
        exact ⟨er, { s with spends := t }, by simp [core.result.Result.Insts.CoreOpsTry.branch,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], rfl⟩
      · have g2' : (qA s).consume r (evA e).digest = .error .panic := g2
        right; right
        exact ⟨⟨er, by rw [g1, b_fail]⟩, by rw [g2', e_err]⟩
  · right; left
    rw [h1, b_ok, uncurry_apply_pair, h2, e_err]
    exact ⟨e, s, by simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], rfl⟩
  · right; right
    exact ⟨⟨e, by rw [h1, b_fail]⟩, by rw [h2, e_err]⟩

/-- One step of `for _ in a..b` on `u64`. -/
theorem range_next (a b : Std.U64) :
    (¬a.val < b.val ∧ core.iter.range.IteratorRange.next core.iter.range.StepU64 ⟨a, b⟩ = ok (none, ⟨a, b⟩)) ∨
    (a.val < b.val ∧ ∃ c : Std.U64, c.val = a.val + 1 ∧
      core.iter.range.IteratorRange.next core.iter.range.StepU64 ⟨a, b⟩ = ok (some a, ⟨c, b⟩)) := by
  have hlt : core.cmp.impls.PartialOrdU64.lt a b = decide (a.val < b.val) := by
    simp [core.cmp.impls.PartialOrdU64.lt]
  rw [core.iter.range.IteratorRange.next]
  have hb := b.hBounds
  by_cases h : a.val < b.val
  · right
    refine ⟨h, ?_⟩
    have hc : a.val + 1 < 2 ^ UScalarTy.U64.numBits := by simp [UScalarTy.numBits] at hb ⊢; omega
    have hmax : UScalar.max .U64 = 2 ^ UScalarTy.U64.numBits - 1 := by
      simp [UScalar.max, U64.max, U64.numBits, UScalarTy.numBits]
    have hone : (1#usize : Std.Usize).val = 1 := by simp
    have hm : a.val + (1#usize : Std.Usize).val ≤ UScalar.max .U64 := by rw [hmax, hone]; omega
    have hlt' : core.cmp.impls.PartialOrdU64.lt a b = true := by rw [hlt]; simpa using h
    refine ⟨UScalar.ofNatCore (a.val + (1#usize : Std.Usize).val) (by simpa using hc), by simp, ?_⟩
    simp only [core.iter.range.UScalarStep, core.iter.range.UScalarStep.forward_checked, core.cmp.PartialOrdU64, dif_pos hm]
    have hU : a.val < U64.max := by
      have : UScalar.max .U64 = U64.max := by simp
      rw [hone] at hm; omega
    simp [b_ok, hlt', liftFun2, hU]
  · left
    refine ⟨h, ?_⟩
    simp [core.iter.range.UScalarStep, core.cmp.PartialOrdU64, hlt, h, b_ok]

theorem push_loop_ok (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε)
    {r : QuHash.Reader QuHash.Hash48 ε} (n : Nat) : ∀ (a b : Std.U64) (q : queue.Queue R), b.val - a.val = n → RdOk inst q.reader r → Room q n →
    OutR (Step q n) (queue.Queue.push_loop inst ⟨a, b⟩ q) (QuHash.Queue.inspectN hs r n (qA q)) := by
  induction n with
  | zero =>
    intro a b q hn hr hq
    rw [queue.Queue.push_loop, loop]
    simp only [queue.Queue.push_loop.body]
    rcases range_next a b with ⟨h1, h2⟩ | ⟨h1, _⟩
    · rw [h2]
      left
      exact ⟨(), q, qA q, by simp [b_ok, uncurry_apply_pair], rfl, rfl, rfl, by omega, by omega⟩
    · omega
  | succ n ih =>
    intro a b q hn hr hq
    rw [queue.Queue.push_loop, loop]
    simp only [queue.Queue.push_loop.body]
    rcases range_next a b with ⟨h1, h2⟩ | ⟨h1, c, hc, h2⟩
    · omega
    · rw [h2]
      simp only [b_ok, uncurry_apply_pair]
      rw [QuHash.Queue.inspectN]
      rcases inspect_ok hw inst q hr ⟨by have := hq.1; omega, by have := hq.2; omega⟩ with ⟨u, s, m, h3, h4, h5, h6, h7, h8⟩ | ⟨e, s, h3, h4⟩ | ⟨⟨e, h3⟩, h4⟩
      · subst h5
        have ih' := ih c b s (by omega) (by rw [h6]; exact hr) ⟨by have := hq.1; omega, by have := hq.2; omega⟩
        rw [queue.Queue.push_loop] at ih'
        rw [h3, h4, e_ok]
        simp only [b_ok, uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch]
        rcases ih' with ⟨u, t, m, g1, g2, g3, g4, g5, g6⟩ | g | g
        · exact .inl ⟨u, t, m, g1, g2, g3, by rw [g4, h6], by omega, by omega⟩
        · exact .inr (.inl g)
        · exact .inr (.inr g)
      · right; left
        rw [h3, h4]
        exact ⟨e, s, by simp [b_ok, uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], rfl⟩
      · right; right
        rw [h3, h4]
        exact ⟨⟨e, by simp [b_fail]⟩, rfl⟩


theorem K_val : queue.INSPECTIONS_PER_SPEND.val = 6 := by simp [queue.INSPECTIONS_PER_SPEND]

theorem push_ok' (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε) {r : QuHash.Reader QuHash.Hash48 ε}
    (q : queue.Queue R) (e : Event) (hr : RdOk inst q.reader r) (hq : Room q 7) :
    OutR (Step q 7) (queue.Queue.push inst q e) ((qA q).push hs r (evA e)) := by
  obtain ⟨hq1, hq2⟩ := hq
  obtain ⟨w, h1, h2⟩ := push_ok hw q.pending_events e (by omega)
  have ha : qA { q with pending_events := w } = { qA q with pending := (qA q).pending ++ [evA e] } := by simp [qA, h2]
  have hl : w.val.length = q.pending_events.val.length + 1 := by rw [h2]; simp
  rw [queue.Queue.push, h1, b_ok, kind_ok, b_ok, is_create, b_ok, QuHash.Queue.push]
  simp only [← ha]
  cases hc : (evA e).isCreate
  · rw [if_neg (by simp), if_neg (by simp)]
    simp only [lift, b_ok]
    have hm : (core.cmp.impls.OrdU64.min q.cursor.length queue.INSPECTIONS_PER_SPEND).val = min q.cursor.length.val 6 := by
      rw [core.cmp.impls.OrdU64.min_val, K_val]
    have hz : (0#u64 : Std.U64).val = 0 := rfl
    have := push_loop_ok hw inst (r := r) (min q.cursor.length.val 6) 0#u64
      (core.cmp.impls.OrdU64.min q.cursor.length queue.INSPECTIONS_PER_SPEND) { q with pending_events := w }
      (by rw [hm, hz]; rfl) hr ⟨by simp only; omega, by simp only; omega⟩
    rcases this with ⟨u, t, m, g1, g2, g3, g4, g5, g6⟩ | g | g
    · simp only at g5 g6
      exact .inl ⟨u, t, m, g1, g2, g3, g4, by omega, by omega⟩
    · exact .inr (.inl g)
    · exact .inr (.inr g)
  · rw [if_pos rfl, if_pos rfl]
    left
    exact ⟨(), { q with pending_events := w }, _, rfl, rfl, rfl, rfl, by simp only; omega, by simp⟩

/-- One step of `for event in events`. -/
theorem iter_next {T : Type} (s : Slice T) (i : Nat) :
    (s.val.drop i = [] ∧ core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (none, ⟨s, i⟩)) ∨
    ∃ x, s.val.drop i = x :: s.val.drop (i + 1) ∧ core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some x, ⟨s, i + 1⟩) := by
  rw [core.slice.iter.IteratorSliceIter.next]
  by_cases h : i < s.val.length
  · right
    refine ⟨s.val[i], List.drop_eq_getElem_cons h, ?_⟩
    rw [dif_pos (by simpa using h)]; rfl
  · left
    exact ⟨List.drop_eq_nil_of_le (by omega), by rw [dif_neg (by simpa using h)]⟩

theorem push_all_loop_ok (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε)
    {r : QuHash.Reader QuHash.Hash48 ε} (s : Slice Event) (n : Nat) : ∀ (i : Nat) (q : queue.Queue R), (s.val.drop i).length = n →
    RdOk inst q.reader r → Room q (7 * n) →
    OutR (Step q (7 * n)) (queue.Queue.push_all_loop inst ⟨s, i⟩ q) (((s.val.drop i).map evA).foldlM (QuHash.Queue.push hs r) (qA q)) := by
  induction n with
  | zero =>
    intro i q hn hr hq
    rw [queue.Queue.push_all_loop, loop]
    simp only [queue.Queue.push_all_loop.body]
    rcases iter_next s i with ⟨h1, h2⟩ | ⟨x, h1, h2⟩
    · rw [h2, h1]
      left
      exact ⟨(), q, qA q, by simp [b_ok, uncurry_apply_pair], rfl, rfl, rfl, by omega, by omega⟩
    · rw [h1] at hn; simp at hn
  | succ n ih =>
    intro i q hn hr hq
    rw [queue.Queue.push_all_loop, loop]
    simp only [queue.Queue.push_all_loop.body]
    rcases iter_next s i with ⟨h1, h2⟩ | ⟨x, h1, h2⟩
    · rw [h1] at hn; simp at hn
    · have hn' : (s.val.drop (i + 1)).length = n := by rw [h1] at hn; simpa using hn
      rw [h2, h1, List.map_cons, List.foldlM_cons]
      simp only [b_ok, uncurry_apply_pair]
      rcases push_ok' hw inst q x hr ⟨by have := hq.1; omega, by have := hq.2; omega⟩ with ⟨u, t, m, h3, h4, h5, h6, h7, h8⟩ | ⟨e, t, h3, h4⟩ | ⟨⟨e, h3⟩, h4⟩
      · subst h5
        have ih' := ih (i + 1) t hn' (by rw [h6]; exact hr) ⟨by have := hq.1; omega, by have := hq.2; omega⟩
        rw [queue.Queue.push_all_loop] at ih'
        rw [h3, h4, e_ok]
        simp only [b_ok, uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch]
        rcases ih' with ⟨u, t', m, g1, g2, g3, g4, g5, g6⟩ | g | g
        · exact .inl ⟨u, t', m, g1, g2, g3, by rw [g4, h6], by omega, by omega⟩
        · exact .inr (.inl g)
        · exact .inr (.inr g)
      · right; left
        rw [h3, h4]
        exact ⟨e, t, by simp [b_ok, uncurry_apply_pair, core.result.Result.Insts.CoreOpsTry.branch,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], rfl⟩
      · right; right
        rw [h3, h4]
        exact ⟨⟨e, by simp [b_fail]⟩, rfl⟩

theorem mark_all_loop_ok (s : Slice Event) (n : Nat) : ∀ (i : Nat) (d : queue.SpendDiff), (s.val.drop i).length = n →
    ∃ t, queue.Queue.mark_all_loop ⟨s, i⟩ d = ok t ∧ t.removed = d.removed ∧
      t.added.map h48 = QuHash.markAll ((s.val.drop i).map evA) (d.added.map h48) := by
  induction n with
  | zero =>
    intro i d hn
    rw [queue.Queue.mark_all_loop, loop]
    simp only [queue.Queue.mark_all_loop.body]
    rcases iter_next s i with ⟨h1, h2⟩ | ⟨x, h1, h2⟩
    · rw [h2, h1]
      exact ⟨d, by simp [b_ok, uncurry_apply_pair], rfl, rfl⟩
    · rw [h1] at hn; simp at hn
  | succ n ih =>
    intro i d hn
    rw [queue.Queue.mark_all_loop, loop]
    simp only [queue.Queue.mark_all_loop.body]
    rcases iter_next s i with ⟨h1, h2⟩ | ⟨x, h1, h2⟩
    · rw [h1] at hn; simp at hn
    · have hn' : (s.val.drop (i + 1)).length = n := by rw [h1] at hn; simpa using hn
      rw [h2, h1]
      simp only [b_ok, uncurry_apply_pair, kind_ok, is_spend, List.map_cons, QuHash.markAll, List.foldl_cons, Event.impl.digest]
      cases hc : (evA x).isCreate
      · obtain ⟨d', g1, g2, g3⟩ := mark_ok d x.digest
        obtain ⟨t, g4, g5, g6⟩ := ih (i + 1) d' hn'
        rw [queue.Queue.mark_all_loop] at g4
        simp only [queue.Queue.mark_all_loop.body, b_ok, uncurry_apply_pair, kind_ok, is_spend, Event.impl.digest] at g4
        refine ⟨t, by simp only [Bool.not_false, if_true, g1, b_ok]; exact g4, by rw [g5, g2], ?_⟩
        rw [g6, g3]; rfl
      · obtain ⟨t, g4, g5, g6⟩ := ih (i + 1) d hn'
        rw [queue.Queue.mark_all_loop] at g4
        simp only [queue.Queue.mark_all_loop.body, b_ok, uncurry_apply_pair, kind_ok, is_spend, Event.impl.digest] at g4
        exact ⟨t, by simp only [Bool.not_true, if_false, b_ok, Bool.false_eq_true]; exact g4, g5, by rw [g6]; rfl⟩


theorem retain_ok {F : Type} (inst : core.ops.function.FnMut F Event Bool)
    (hi : ∀ f e, ∃ f', inst.call_mut f e = ok ((evA e).isCreate, f')) (l : List Event) : ∀ f, ∃ t, retainList inst l f = ok t ∧
      t.map evA = (l.map evA).filter QuHash.Event.isCreate ∧ t.length ≤ l.length := by
  induction l with
  | nil => intro f; exact ⟨[], rfl, rfl, Nat.le_refl _⟩
  | cons e l ih =>
    intro f
    obtain ⟨f', h1⟩ := hi f e
    obtain ⟨t, h2, h3, h4⟩ := ih f'
    rw [retainList, h1, b_ok, uncurry_apply_pair, h2, b_ok]
    refine ⟨_, rfl, ?_, ?_⟩
    · cases hc : (evA e).isCreate <;> simp [hc, h3]
    · cases hc : (evA e).isCreate <;> simp <;> omega

theorem append_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (c : Cursor) (v : alloc.vec.Vec Event)
    (hv : v.val.length ≤ 2 ^ 62) :
    Out (E := ε) (fun a m => m = (curA a.2, a.1.map frA)) (Cursor.append_frame c v) ((curA c).append hs (v.val.map evA)) := by
  have hd : (alloc.vec.Vec.deref v).val = v.val := by simp [alloc.vec.Vec.deref]
  have hl : (UScalar.cast .U64 (alloc.vec.Vec.len v)).val = v.val.length := by rw [cast64 hw]; simp
  have hln : (v.val.map evA).length = v.val.length := by simp
  have e1 : (1#u64 : Std.U64).val = 1 := rfl
  obtain ⟨o, h1, h2⟩ := frame_root_ok hw eb (alloc.vec.Vec.deref v) (by rw [hd]; exact hv)
  rw [hd] at h2
  rw [Cursor.append_frame, QuHash.Cursor.append]
  simp only [h1, b_ok, ← h2]
  cases o with
  | none =>
    left
    exact ⟨(none, c), _, by simp [core.option.Option.Insts.CoreOpsTry_traitTry.branch, b_ok,
      core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual], rfl, rfl⟩
  | some root =>
    obtain ⟨h, h3, h4⟩ := link_ok hw c.tail_hash (alloc.vec.Vec.len v) root
    simp only [core.option.Option.Insts.CoreOpsTry_traitTry.branch, b_ok, h3, lift, Option.map_some, hln]
    rcases add_out (E := ε) c.length (UScalar.cast .U64 (alloc.vec.Vec.len v)) with ⟨a, m, g1, g2, g3⟩ | ⟨⟨e, g1⟩, g2⟩
    rotate_left
    · right; rw [hl] at g2
      exact ⟨⟨e, by rw [g1, b_fail]⟩, by simp only [curA, g2, e_err]⟩
    rw [hl] at g2; subst g3
    rcases add_out (E := ε) c.frame_count 1#u64 with ⟨a2, m, g4, g5, g6⟩ | ⟨⟨e, g4⟩, g5⟩
    rotate_left
    · right; rw [e1] at g5
      exact ⟨⟨e, by rw [g1, b_ok, g4, b_fail]⟩, by simp only [curA, g2, e_ok, g5, e_err]⟩
    rw [e1] at g5; subst g6
    rcases add_out (E := ε) c.next_seq 1#u64 with ⟨a3, m, g7, g8, g9⟩ | ⟨⟨e, g7⟩, g8⟩
    rotate_left
    · right; rw [e1] at g8
      exact ⟨⟨e, by rw [g1, b_ok, g4, b_ok, g7, b_fail]⟩, by simp only [curA, g2, e_ok, g5, g8, e_err]⟩
    rw [e1] at g8; subst g9
    left
    refine ⟨_, _, by rw [g1, b_ok, g4, b_ok, g7, b_ok], by simp only [curA, g2, e_ok, g5, g8]; rfl, ?_⟩
    simp [curA, frA, h4, QuHash.hashes]

def updA (u : queue.QueueUpdate) : QuHash.Update QuHash.Hash48 :=
  ⟨curA u.cursor, u.frame.map frA, u.spends.added.map h48, u.spends.removed.val.map h48⟩

/-- The end of `QuHash.apply`, after the loop. -/
def sealM (h : QuHash.Hashes QuHash.Hash48) (q : QuHash.Queue QuHash.Hash48) : QuHash.Res ε (QuHash.Update QuHash.Hash48) := do
  let pending := if q.cursor.length = 0 then q.pending.filter QuHash.Event.isCreate else q.pending
  let (cursor, frame) ← q.cursor.append h pending
  pure ⟨cursor, frame, q.added, q.removed⟩

theorem seal_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (inst : queue.QueueReader R ε) (q : queue.Queue R)
    (hq : q.pending_events.val.length ≤ 2 ^ 62) :
    Out (E := ε) (fun u m => m = updA u) (queue.Queue.seal inst q) (sealM hs (qA q)) := by
  have fin : ∀ v : alloc.vec.Vec Event, v.val.length ≤ 2 ^ 62 → Out (E := ε) (fun u m => m = updA u)
      (do let (frame, c) ← Cursor.append_frame q.cursor v; ok { cursor := c, frame, spends := q.spends })
      (do let (cursor, frame) ← (qA q).cursor.append hs (v.val.map evA); pure ⟨cursor, frame, (qA q).added, (qA q).removed⟩) := by
    intro v hv
    have := append_ok (ε := ε) hw eb q.cursor v hv
    rcases this with ⟨⟨f, c⟩, m, h1, h2, h3⟩ | ⟨⟨e, h1⟩, h2⟩
    · subst h3
      have h2' : (qA q).cursor.append hs (v.val.map evA) = (.ok (curA c, f.map frA) : QuHash.Res ε _) := h2
      left
      exact ⟨{ cursor := c, frame := f, spends := q.spends }, _, by rw [h1, b_ok, uncurry_apply_pair], by rw [h2', e_ok]; rfl, rfl⟩
    · have h2' : (qA q).cursor.append hs (v.val.map evA) = (.error .panic : QuHash.Res ε _) := h2
      right
      exact ⟨⟨e, by rw [h1, b_fail]⟩, by rw [h2', e_err]⟩
  rw [queue.Queue.seal, sealM]
  have hz : (q.cursor.length = 0#u64) ↔ (qA q).cursor.length = 0 := u64_zero _
  by_cases h : q.cursor.length = 0#u64
  · obtain ⟨t, h1, h2, h3⟩ := retain_ok
      (queue.Queue.seal.closure.Insts.CoreOpsFunctionFnMutTupleShared0EventBool inst)
      (by intro f e; exact ⟨(), by simp [queue.Queue.seal.closure.Insts.CoreOpsFunctionFnMutTupleShared0EventBool.call_mut, kind_ok, is_create, b_ok]⟩)
      q.pending_events.val ()
    have hu : Std.Usize.max = 2 ^ 64 - 1 := by simp [Usize.max, UScalar.max, Usize.numBits, UScalarTy.numBits, hw]
    rw [if_pos h, alloc.vec.Vec.retain, h1, b_ok, dif_pos (by omega), b_ok]
    have := fin (.from t (by omega)) (by simp; omega)
    simp only [alloc.vec.Vec.from_val, h2] at this
    simp only [if_pos (hz.1 h)]
    exact this
  · rw [if_neg h, b_ok]
    simp only [if_neg (fun e => h (hz.2 e))]
    exact fin _ hq

/-- `Queue::new(parent, reader).apply(events)`, both functions as extracted from the Rust source. -/
def runRust (inst : queue.QueueReader R ε) (rd : R) (parent : Cursor) (es : Slice Event) :
    Result (core.result.Result queue.QueueUpdate ε) :=
  Std.bind (queue.Queue.new inst parent rd) fun q => queue.Queue.apply inst q es

/-- **The code extracted from queue.rs computes the model**, on every input: same value, same store error, or a panic in both.

Hypotheses: a 64-bit target; the byte layout of `Event` that `zerocopy` promises; a reader that answers (it returns a value or
an error); fewer than 2^58 events, so that no `Vec` reaches its maximum size. -/
theorem extracted_apply (hw : System.Platform.numBits = 64) (eb : EventBytes) (inst : queue.QueueReader R ε) (rd : R)
    {r : QuHash.Reader QuHash.Hash48 ε} (hr : RdOk inst rd r) (parent : Cursor) (es : Slice Event) (hn : es.val.length ≤ 2 ^ 58) :
    (∃ u, runRust inst rd parent es = ok (.Ok u) ∧
        QuHash.apply hs r (curA parent) (es.val.map evA) = .ok (updA u)) ∨
    (∃ e, runRust inst rd parent es = ok (.Err e) ∧
        QuHash.apply hs r (curA parent) (es.val.map evA) = .error (.read e)) ∨
    ((∃ e, runRust inst rd parent es = fail e) ∧
        QuHash.apply hs r (curA parent) (es.val.map evA) = .error .panic) := by
  have hu : (alloc.vec.Vec.new Event).val = [] := by simp [alloc.vec.Vec.new]
  have hu2 : (alloc.vec.Vec.new Hash384).val = [] := by simp [alloc.vec.Vec.new]
  let q0 : queue.Queue R := ⟨rd, parent, none, alloc.vec.Vec.new Event, ⟨[], alloc.vec.Vec.new Hash384⟩⟩
  have hnew : queue.Queue.new inst parent rd = ok q0 := by
    simp [queue.Queue.new, queue.SpendDiff.Insts.CoreDefaultDefault.default, hashbrown.set.HashSet.Insts.CoreDefaultDefault.default,
      alloc.vec.Vec.Insts.CoreDefaultDefault.default, b_ok, q0]
  obtain ⟨d, h1, h2, h3⟩ := mark_all_loop_ok es es.val.length 0 q0.spends rfl
  let q1 : queue.Queue R := { q0 with spends := d }
  have hq1 : qA q1 = ⟨curA parent, none, [], QuHash.markAll (es.val.map evA) [], []⟩ := by
    have h3' : d.added.map h48 = QuHash.markAll (es.val.map evA) [] := by rw [h3]; rfl
    simp only [qA, q1, q0, hu, h2, hu2, h3', Option.map_none, List.map_nil]
  have hroom : Room q1 (7 * es.val.length) := by
    refine ⟨?_, ?_⟩
    · simp only [q1, q0, hu, List.length_nil]; omega
    · simp only [q1, h2, q0, hu2, List.length_nil]; omega
  have hp := push_all_loop_ok hw inst (r := r) es es.val.length 0 q1 rfl hr hroom
  have hm0 : QuHash.apply hs r (curA parent) (es.val.map evA) =
      (do let q ← (es.val.map evA).foldlM (QuHash.Queue.push hs r) (qA q1); sealM hs q) := by rw [hq1]; rfl
  rw [hm0, runRust, hnew, b_ok, queue.Queue.apply, queue.Queue.mark_all]
  simp only [SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter, b_ok, h1, queue.Queue.push_all]
  rw [List.drop_zero] at hp
  rcases hp with ⟨u, t, m, g1, g2, g3, g4, g5, g6⟩ | ⟨e, t, g1, g2⟩ | ⟨⟨e, g1⟩, g2⟩
  · subst g3
    rw [g1, b_ok, uncurry_apply_pair, g2, e_ok]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, b_ok]
    have hb : t.pending_events.val.length ≤ 2 ^ 62 := by
      have := hroom.1; omega
    rcases seal_ok (ε := ε) hw eb inst t hb with ⟨u, m, f1, f2, f3⟩ | ⟨⟨e, f1⟩, f2⟩
    · left; subst f3; exact ⟨u, by rw [f1, b_ok], f2⟩
    · right; right; exact ⟨⟨e, by rw [f1, b_fail]⟩, f2⟩
  · right; left
    rw [g1, b_ok, uncurry_apply_pair, g2, e_err]
    exact ⟨e, by simp [core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame, b_ok], rfl⟩
  · right; right
    exact ⟨⟨e, by rw [g1, b_fail]⟩, by rw [g2, e_err]⟩

end Bridge
