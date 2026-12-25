import QuHashRust.Queue
/-! `apply` as extracted = `QuHash.apply`. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
set_option linter.deprecated false
set_option maxHeartbeats 1000000
namespace Bridge
variable {ε R : Type}

/-- The extracted reader answers like the model's reader (and so never panics or diverges). -/
structure RdOk (inst : queue.QueueReader R ε) (rd : R) (r : QuHash.Reader QuHash.Hash48 ε) : Prop where
  frame : ∀ i, (∃ f, inst.frame rd i = ok (.Ok f) ∧ r.frame i.val = .ok (frA f)) ∨
    ∃ e, inst.frame rd i = ok (.Err e) ∧ r.frame i.val = .error e
  spent : ∀ x, (∃ b, inst.is_spent rd x = ok (.Ok b) ∧ r.isSpent (h48 x) = .ok b) ∨
    ∃ e, inst.is_spent rd x = ok (.Err e) ∧ r.isSpent (h48 x) = .error e

def qA (q : queue.Queue R) : QuHash.Queue QuHash.Hash48 :=
  ⟨curA q.cursor, q.head.map frA, q.pending_events.val.map evA, q.spends.added.map h48, q.spends.removed.val.map h48⟩

/-- Room for `n` more pushes. -/
def Room (q : queue.Queue R) (n : Nat) : Prop :=
  q.pending_events.val.length + n ≤ 2 ^ 62 ∧ q.spends.removed.val.length + n ≤ 2 ^ 62

theorem mark_ok (s : queue.SpendDiff) (x : Hash384) :
    ∃ t, queue.SpendDiff.mark s x = ok t ∧ t.removed = s.removed ∧ t.added.map h48 = (s.added.map h48).insert (h48 x) := by
  rw [queue.SpendDiff.mark, hashbrown.set.HashSet.insert]
  have h := elem_ok x s.added
  simp only [Hash384.Insts.CoreCmpEq] at h ⊢
  rw [h, b_ok]
  by_cases hx : h48 x ∈ s.added.map h48
  · exact ⟨s, by simp [hx, b_ok, uncurry_apply_pair], rfl, by rw [List.insert_of_mem hx]⟩
  · exact ⟨{ s with added := x :: s.added }, by simp [hx, b_ok, uncurry_apply_pair], rfl, by rw [List.insert_of_not_mem hx]; simp⟩

theorem consume_ok (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε) (q : queue.Queue R)
    {r : QuHash.Reader QuHash.Hash48 ε} (hr : RdOk inst q.reader r) (x : Hash384) (hq : q.spends.removed.val.length < 2 ^ 62) :
    OutR (fun b s m => m = (b, qA { q with spends := s }) ∧ s.removed.val.length ≤ q.spends.removed.val.length + 1)
      (queue.SpendDiff.consume inst q.spends x q.reader) ((qA q).consume r (h48 x)) := by
  obtain ⟨t, h1, h2⟩ := remove_ok (hashbrown.Equivalent.Blanket Hash384.Insts.CoreCmpEq (core.borrow.Borrow.Blanket Hash384)).equivalent
    (by intro a b; simp [hashbrown.Equivalent.Blanket, hashbrown.Equivalent.Blanket.equivalent, core.borrow.Borrow.Blanket,
          core.borrow.Borrow.Blanket.borrow, Hash384.Insts.CoreCmpEq, eq_ok]) x q.spends.added
  rw [queue.SpendDiff.consume, hashbrown.set.HashSet.remove, h1, b_ok, uncurry_apply_pair, QuHash.Queue.consume]
  by_cases hx : h48 x ∈ q.spends.added.map h48
  · left
    refine ⟨true, { q.spends with added := t }, _, by simp [hx], by rw [if_pos (by simpa [qA] using hx)], ?_, by simp⟩
    simp only [qA, h2]
  · have ht : t.map h48 = q.spends.added.map h48 := by rw [h2, List.erase_of_not_mem hx]
    rw [if_neg (by simpa using hx), if_neg (by simpa [qA] using hx)]
    rcases hr.spent x with ⟨b, h3, h4⟩ | ⟨e, h3, h4⟩
    · rw [h3, b_ok, h4]
      simp only [core.result.Result.Insts.CoreOpsTry.branch, b_ok, QuHash.liftR, e_ok]
      cases b
      · left; exact ⟨false, { q.spends with added := t }, (false, qA q), by simp, by simp [e_pure], by simp [qA, ht], by simp⟩
      · obtain ⟨w, h5, h6⟩ := push_ok hw q.spends.removed x hq
        left; exact ⟨true, { added := t, removed := w }, (true, { qA q with removed := (qA q).removed ++ [h48 x] }), by simp [h5], by simp [e_pure], by simp [qA, ht, h6], by simp [h6]⟩
    · right; left
      rw [h3, b_ok, h4]
      exact ⟨e, { q.spends with added := t }, by simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], by simp [QuHash.liftR, e_err]⟩

/-- Everything after the head frame `f` is known. -/
theorem index_ok (hw : System.Platform.numBits = 64) (f : Frame) (i : Std.U64) :
    (∃ e, Slice.index_usize (alloc.vec.Vec.deref f.events) (UScalar.cast .Usize i) = ok e ∧ (frA f).events[i.val]? = some (evA e)) ∨
    ((∃ e, Slice.index_usize (alloc.vec.Vec.deref f.events) (UScalar.cast .Usize i) = fail e) ∧ (frA f).events[i.val]? = none) := by
  have hc := castU hw i
  rw [Slice.index_usize]
  have e1 : (alloc.vec.Vec.deref f.events)[UScalar.cast .Usize i]? = f.events.val[i.val]? := by
    simp [hc, alloc.vec.Vec.deref]
  rw [e1]
  have e2 : (frA f).events[i.val]? = (f.events.val[i.val]?).map evA := by simp [frA]
  rw [e2]
  cases f.events.val[i.val]? with
  | none => right; exact ⟨⟨_, rfl⟩, rfl⟩
  | some e => left; exact ⟨e, rfl, rfl⟩


/-- What a step may change besides the abstract queue. -/
def Same (q s : queue.Queue R) : Prop :=
  s.reader = q.reader ∧ s.pending_events = q.pending_events ∧ s.spends = q.spends

theorem u64_zero (x : Std.U64) : (x = 0#u64) ↔ x.val = 0 := by
  constructor
  · intro h; rw [h]; rfl
  · intro h; exact UScalar.eq_of_val_eq h

/-- `QuHash.Queue.pop` after the head frame is known. -/
def popT (h : QuHash.Hashes QuHash.Hash48) (q : QuHash.Queue QuHash.Hash48) (f : QuHash.Frame QuHash.Hash48) :
    QuHash.Res ε (QuHash.Event QuHash.Hash48 × QuHash.Queue QuHash.Hash48) :=
  match f.events[q.cursor.skip]? with
  | none => .error .panic
  | some e => do
    let c ← q.cursor.consumeHead h f 1
    pure (e, { q with cursor := c, head := if c.skip = 0 then none else some f })

theorem pop_eq (h : QuHash.Hashes QuHash.Hash48) (r : QuHash.Reader QuHash.Hash48 ε) (q : QuHash.Queue QuHash.Hash48) :
    q.pop h r = (do let f ← q.headFrame r; popT h q f) := by
  rw [QuHash.Queue.pop]; congr 1; funext f; rw [popT]; cases f.events[q.cursor.skip]? <;> rfl

theorem popT_ok (hw : System.Platform.numBits = 64) (q : queue.Queue R) (f : Frame) :
    (∃ e c, Slice.index_usize (alloc.vec.Vec.deref f.events) (UScalar.cast .Usize q.cursor.skip) = ok e ∧
        Cursor.consume_head q.cursor f 1#usize = ok c ∧
        (popT hs (qA q) (frA f) : QuHash.Res ε _) =
          .ok (evA e, { qA q with cursor := curA c, head := if c.skip.val = 0 then none else some (frA f) })) ∨
    (((∃ er, Slice.index_usize (alloc.vec.Vec.deref f.events) (UScalar.cast .Usize q.cursor.skip) = fail er) ∨
      ∃ e er, Slice.index_usize (alloc.vec.Vec.deref f.events) (UScalar.cast .Usize q.cursor.skip) = ok e ∧
        Cursor.consume_head q.cursor f 1#usize = fail er) ∧ (popT hs (qA q) (frA f) : QuHash.Res ε _) = .error .panic) := by
  have es : (qA q).cursor.skip = q.cursor.skip.val := rfl
  rw [popT, es]
  rcases index_ok hw f q.cursor.skip with ⟨e, h1, h2⟩ | ⟨⟨er, h1⟩, h2⟩
  · rw [h2]
    rcases consume_head_ok (ε := ε) hw q.cursor f 1#usize with ⟨c, m, h3, h4, h5⟩ | ⟨⟨er, h3⟩, h4⟩
    · left
      have h4' : (qA q).cursor.consumeHead hs (frA f) 1 = (.ok m : QuHash.Res ε _) := h4
      refine ⟨e, c, h1, h3, ?_⟩
      subst h5
      simp only [h4', e_ok, e_pure]; rfl
    · right
      have h4' : (qA q).cursor.consumeHead hs (frA f) 1 = (.error .panic : QuHash.Res ε _) := h4
      exact ⟨.inr ⟨e, er, h1, h3⟩, by simp only [h4', e_err]⟩
  · right; rw [h2]
    exact ⟨.inl ⟨er, h1⟩, rfl⟩

theorem pop_ok' (hw : System.Platform.numBits = 64) (inst : queue.QueueReader R ε) (q : queue.Queue R)
    {r : QuHash.Reader QuHash.Hash48 ε} (hr : RdOk inst q.reader r) :
    OutR (fun e s m => m = (evA e, qA s) ∧ Same q s) (queue.Queue.pop_stored inst q) ((qA q).pop hs r) := by
  rw [queue.Queue.pop_stored, pop_eq]
  cases hh : q.head with
  | some f =>
    have h0 : (qA q).headFrame r = .ok (frA f) := by simp [QuHash.Queue.headFrame, qA, hh, e_pure]
    rw [h0, e_ok]
    simp only [alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, Frame.impl.events, b_ok, lift]
    rcases popT_ok (ε := ε) hw q f with ⟨e, c, h1, h2, h3⟩ | ⟨h1, h2⟩
    · left
      rw [h1, b_ok, h2, b_ok, h3]
      by_cases hz : c.skip = 0#u64
      · refine ⟨e, { q with cursor := c, head := none }, _, by rw [if_pos hz], rfl, ?_, rfl, rfl, rfl⟩
        simp [qA, (u64_zero _).1 hz]
      · refine ⟨e, { q with cursor := c, head := some f }, _, by rw [if_neg hz], rfl, ?_, rfl, rfl, rfl⟩
        have : ¬c.skip.val = 0 := fun h => hz ((u64_zero _).2 h)
        simp [qA, this, hh]
    · right; right
      refine ⟨?_, h2⟩
      rcases h1 with ⟨er, h1⟩ | ⟨e, er, h1, h3⟩
      · exact ⟨er, by rw [h1, b_fail]⟩
      · exact ⟨er, by rw [h1, b_ok, h3, b_fail]⟩
  | none =>
    have h0 : (qA q).headFrame r = (do QuHash.liftR (r.frame (← QuHash.strictSub q.cursor.next_seq.val q.cursor.frame_count.val))) := by
      simp [QuHash.Queue.headFrame, qA, hh, QuHash.Cursor.firstSeq, curA]
    rw [h0, Cursor.first_seq]
    rcases sub_out (E := ε) q.cursor.next_seq q.cursor.frame_count with ⟨i, m, h1, h2, h3⟩ | ⟨⟨e, h1⟩, h2⟩
    rotate_left
    · right; right; exact ⟨⟨e, by rw [h1, b_fail]⟩, by rw [h2, e_err, e_err]⟩
    subst h3
    rw [h1, b_ok, h2, e_ok]
    rcases hr.frame i with ⟨f, h3, h4⟩ | ⟨e, h3, h4⟩
    rotate_left
    · right; left
      rw [h3, b_ok, h4]
      exact ⟨e, q, by simp [core.result.Result.Insts.CoreOpsTry.branch,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame], by simp [QuHash.liftR, e_err]⟩
    rw [h3, b_ok, h4]
    simp only [core.result.Result.Insts.CoreOpsTry.branch, core.option.Option.insert, uncurry_apply_pair, QuHash.liftR, e_ok,
      alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, Frame.impl.events, b_ok, lift]
    rcases popT_ok (ε := ε) hw q f with ⟨e, c, h1, h2, h3⟩ | ⟨h1, h2⟩
    · left
      rw [h1, b_ok, h2, b_ok, h3]
      by_cases hz : c.skip = 0#u64
      · refine ⟨e, { q with cursor := c, head := none }, _, by rw [if_pos hz], rfl, ?_, rfl, rfl, rfl⟩
        simp [qA, (u64_zero _).1 hz, hh]
      · refine ⟨e, { q with cursor := c, head := some f }, _, by rw [if_neg hz], rfl, ?_, rfl, rfl, rfl⟩
        have : ¬c.skip.val = 0 := fun h => hz ((u64_zero _).2 h)
        simp [qA, this]
    · right; right
      refine ⟨?_, h2⟩
      rcases h1 with ⟨er, h1⟩ | ⟨e, er, h1, h3⟩
      · exact ⟨er, by rw [h1, b_fail]⟩
      · exact ⟨er, by rw [h1, b_ok, h3, b_fail]⟩

end Bridge
