import QuHashRust.Hash
/-! The queue part of the bridge: every extracted function of queue.rs has the outcome of the model. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
set_option linter.deprecated false
set_option maxHeartbeats 1000000
namespace Bridge
variable {ε : Type}

/-- Same outcome: both return related values, or both panic. -/
def Out {α β E : Type} (P : α → β → Prop) (x : Result α) (y : QuHash.Res E β) : Prop :=
  (∃ a b, x = ok a ∧ y = .ok b ∧ P a b) ∨ ((∃ e, x = fail e) ∧ y = .error .panic)

/-- The same for functions that can return the reader's error. -/
def OutR {α σ β E : Type} (P : α → σ → β → Prop) (x : Result (core.result.Result α E × σ)) (y : QuHash.Res E β) : Prop :=
  (∃ a s b, x = ok (.Ok a, s) ∧ y = .ok b ∧ P a s b) ∨ (∃ e s, x = ok (.Err e, s) ∧ y = .error (.read e)) ∨
    ((∃ e, x = fail e) ∧ y = .error .panic)

/-! ### Library functions -/
theorem add_out {E : Type} (x y : Std.U64) :
    Out (E := E) (fun a b => a.val = b) (core.num.U64.strict_add x y) (QuHash.strictAdd x.val y.val) := by
  have h := UScalar.add_equiv x y
  rw [core.num.U64.strict_add, QuHash.strictAdd]
  generalize x + y = r at h
  cases r with
  | ret r =>
    simp only [Result.match.ok] at h
    exact .inl ⟨r, _, rfl, by rw [if_pos (by simpa [UScalarTy.numBits, QuHash.U64] using h.1)], h.2.1⟩
  | vis i k =>
    cases i; simp [UScalar.inBounds, UScalarTy.numBits] at h
    rename_i e
    refine .inr ⟨⟨e, ?_⟩, by rw [if_neg (by simp only [QuHash.U64]; omega)]⟩
    · rw [Result.fail_eq_vis]; congr 1; funext x; exact x.elim
  | div => simp at h

theorem sub_out {E : Type} (x y : Std.U64) :
    Out (E := E) (fun a b => a.val = b) (core.num.U64.strict_sub x y) (QuHash.strictSub x.val y.val) := by
  have h := UScalar.sub_equiv x y
  rw [core.num.U64.strict_sub, QuHash.strictSub]
  generalize x - y = r at h
  cases r with
  | ret r =>
    simp only [Result.match.ok] at h
    exact .inl ⟨r, _, rfl, by rw [if_pos h.1], by omega⟩
  | vis i k =>
    cases i; simp at h
    rename_i e
    refine .inr ⟨⟨e, ?_⟩, by rw [if_neg (by omega)]⟩
    · rw [Result.fail_eq_vis]; congr 1; funext x; exact x.elim
  | div => simp at h

theorem ne_u8 (x y : Std.U8) : core.cmp.PartialEqU8.ne x y = ok (decide (x ≠ y)) := by
  simp [core.cmp.PartialEqU8]

theorem allM_ok : ∀ (a b : List Std.U8), a.length = b.length →
    List.allM (fun (x, y) => do let b ← core.cmp.PartialEqU8.ne x y; ok (¬ b)) (List.zip a b) = ok (decide (a = b))
  | [], [], _ => by simp [pure_tc_eq]
  | x :: a, y :: b, h => by
    rw [List.zip_cons_cons, List.allM]
    simp only [uncurry_apply_pair, ne_u8, bind_tc_ok, b_ok]
    by_cases e : x = y
    · subst e; simpa using allM_ok a b (by simpa using h)
    · simp [e, pure_tc_eq]

theorem eq_ok (a b : Hash384) : Hash384.Insts.CoreCmpPartialEqHash384.eq a b = ok (decide (a = b)) := by
  have hl : a.val.length = b.val.length := by rw [a.property, b.property]
  rw [Hash384.Insts.CoreCmpPartialEqHash384.eq, core.array.equality.PartialEqArray.eq, if_pos (by simp)]
  refine (allM_ok _ _ hl).trans ?_
  congr 1; simp [Array.eq_iff]

theorem kind_ok (e : Event) : Event.kind e = ok (if (evA e).isCreate then EventKind.Create else EventKind.Spend) := by
  have h : (e.tag &&& 1#u8 = 0#u8) ↔ (evA e).isCreate = false := by
    simp only [evA, QuHash.Event.isCreate, Bool.not_eq_false', beq_iff_eq]
    constructor
    · intro h; have := congrArg b8 h; exact this
    · intro h; exact b8_inj h
  rw [Event.kind]
  simp only [lift, b_ok]
  cases hc : (evA e).isCreate
  · rw [if_pos (h.2 hc)]; simp
  · rw [if_neg (by rw [h, hc]; simp)]; simp

theorem is_create (e : Event) : EventKind.Insts.CoreCmpPartialEqEventKind.eq
    (if (evA e).isCreate then EventKind.Create else EventKind.Spend) EventKind.Create = ok (evA e).isCreate := by
  cases (evA e).isCreate <;> simp [EventKind.Insts.CoreCmpPartialEqEventKind.eq, EventKind.read_discriminant]
theorem is_spend (e : Event) : EventKind.Insts.CoreCmpPartialEqEventKind.eq
    (if (evA e).isCreate then EventKind.Create else EventKind.Spend) EventKind.Spend = ok (!(evA e).isCreate) := by
  cases (evA e).isCreate <;> simp [EventKind.Insts.CoreCmpPartialEqEventKind.eq, EventKind.read_discriminant]

theorem push_ok {T : Type} (hw : System.Platform.numBits = 64) (v : alloc.vec.Vec T) (x : T) (h : v.val.length < 2 ^ 62) :
    ∃ w, alloc.vec.Vec.push v x = ok w ∧ w.val = v.val ++ [x] := by
  have hu : Std.Usize.max = 2 ^ 64 - 1 := by simp [Usize.max, UScalar.max, Usize.numBits, UScalarTy.numBits, hw]
  rw [alloc.vec.Vec.push]
  split
  · exact ⟨_, rfl, by simp⟩
  · rename_i h'; simp at h'; omega

theorem elem_ok (x : Hash384) (s : List Hash384) :
    elemM Hash384.Insts.CoreCmpPartialEqHash384.eq x s = ok (decide (h48 x ∈ s.map h48)) := by
  induction s with
  | nil => simp [elemM]
  | cons y s ih =>
    rw [elemM, eq_ok, b_ok]
    by_cases h : x = y
    · subst h; simp
    · have h' : h48 x ≠ h48 y := fun e => h (h48_inj e)
      simp [h, h', ih]

theorem remove_ok (f : Hash384 → Hash384 → Result Bool) (hf : ∀ a b, f a b = ok (decide (a = b))) (x : Hash384) (s : List Hash384) :
    ∃ t, removeM f x s = ok (decide (h48 x ∈ s.map h48), t) ∧ t.map h48 = (s.map h48).erase (h48 x) := by
  induction s with
  | nil => exact ⟨[], by simp [removeM], by simp⟩
  | cons y s ih =>
    obtain ⟨t, h1, h2⟩ := ih
    rw [removeM, hf, b_ok]
    by_cases h : x = y
    · subst h; exact ⟨s, by simp, by simp⟩
    · have h' : h48 x ≠ h48 y := fun e => h (h48_inj e)
      refine ⟨y :: t, by simp [h, h', h1], ?_⟩
      rw [List.map_cons, h2, List.map_cons, List.erase_cons_tail (by simpa using fun e => h' e.symm)]


/-! ### Cursor -/
noncomputable abbrev hs : QuHash.Hashes QuHash.Hash48 := QuHash.hashes (QuHash.liftH H)

theorem e_ok {α β : Type} (a : α) (f : α → QuHash.Res ε β) : Bind.bind (Except.ok a : QuHash.Res ε α) f = f a := rfl
theorem e_err {α β : Type} (e : QuHash.Err ε) (f : α → QuHash.Res ε β) : Bind.bind (Except.error e : QuHash.Res ε α) f = .error e := rfl
theorem e_pure {α : Type} (a : α) : (pure a : QuHash.Res ε α) = .ok a := rfl

theorem ra_t {p : Prop} [Decidable p] (h : p) : (QuHash.rassert p : QuHash.Res ε Unit) = .ok () := QuHash.rassert_ok h
theorem ra_f {p : Prop} [Decidable p] (h : ¬p) : (QuHash.rassert p : QuHash.Res ε Unit) = .error .panic := by
  simp [QuHash.rassert, h]

theorem massert_t {p : Prop} [Decidable p] (h : p) : massert p = ok () := by simp [massert, h]
theorem massert_f {p : Prop} [Decidable p] (h : ¬p) : massert p = fail .assertionFailure := by simp [massert, h]

theorem consumeHead_eq (c : Cursor) (f : Frame) (n : Nat) : ((curA c).consumeHead hs (frA f) n : QuHash.Res ε _) = (do
    let stop ← QuHash.strictAdd c.skip.val n
    QuHash.rassert (c.frame_count.val > 0 ∧ n > 0 ∧ stop ≤ (frA f).events.length)
    QuHash.rassert (h48 c.head_hash = (frA f).prevTail)
    let length ← QuHash.strictSub c.length.val n
    if stop = (frA f).events.length then
      let frameCount ← QuHash.strictSub c.frame_count.val 1
      pure { curA c with length, headHash := hs.link (h48 c.head_hash) (frA f).events.length (frA f).frameRoot, frameCount, skip := 0 }
    else
      pure { curA c with length, skip := stop }) := rfl

theorem consume_head_ok (hw : System.Platform.numBits = 64) (c : Cursor) (f : Frame) (n : Std.Usize) :
    Out (E := ε) (fun a b => curA a = b) (Cursor.consume_head c f n) ((curA c).consumeHead hs (frA f) n.val) := by
  have hn := cast64 hw n
  have hl : (UScalar.cast .U64 (alloc.vec.Vec.len f.events)).val = f.events.val.length := by rw [cast64 hw]; simp
  have hlen : (frA f).events.length = f.events.val.length := by simp [frA]
  rw [Cursor.consume_head, consumeHead_eq]
  simp only [lift, b_ok]
  rcases add_out (E := ε) c.skip (UScalar.cast .U64 n) with ⟨stop, m, h1, h2, h3⟩ | ⟨⟨e, h1⟩, h2⟩
  rotate_left
  · right; rw [hn] at h2
    exact ⟨⟨e, by rw [h1, b_fail]⟩, by rw [h2, e_err]⟩
  rw [hn] at h2; subst h3
  rw [h1, b_ok, h2, e_ok]
  by_cases g1 : c.frame_count > 0#u64
  rotate_left
  · right; refine ⟨⟨.assertionFailure, by rw [massert_f g1, b_fail]⟩, ?_⟩
    have g1' : ¬(c.frame_count.val > 0) := by simpa using g1
    rw [ra_f (p := c.frame_count.val > 0 ∧ n.val > 0 ∧ stop.val ≤ (frA f).events.length) (by simp [g1']), e_err]
  rw [massert_t g1, b_ok]
  by_cases g2 : n > 0#usize
  rotate_left
  · right; refine ⟨⟨.assertionFailure, by rw [massert_f g2, b_fail]⟩, ?_⟩
    have g2' : ¬(n.val > 0) := by simpa using g2
    rw [ra_f (p := c.frame_count.val > 0 ∧ n.val > 0 ∧ stop.val ≤ (frA f).events.length) (by simp [g2']), e_err]
  rw [massert_t g2, b_ok]
  by_cases g3 : stop ≤ UScalar.cast .U64 (alloc.vec.Vec.len f.events)
  rotate_left
  · right; refine ⟨⟨.assertionFailure, by rw [massert_f g3, b_fail]⟩, ?_⟩
    have g3' : ¬(stop.val ≤ f.events.val.length) := by rw [← hl]; simpa using g3
    rw [ra_f (p := c.frame_count.val > 0 ∧ n.val > 0 ∧ stop.val ≤ (frA f).events.length) (by rw [hlen]; exact fun h => g3' h.2.2), e_err]
  rw [massert_t g3, b_ok, eq_ok, b_ok]
  have g1' : c.frame_count.val > 0 := by simpa using g1
  have g2' : n.val > 0 := by simpa using g2
  have g3' : stop.val ≤ f.events.val.length := by rw [← hl]; simpa using g3
  rw [ra_t (p := c.frame_count.val > 0 ∧ n.val > 0 ∧ stop.val ≤ (frA f).events.length) ⟨g1', g2', by rw [hlen]; exact g3'⟩, e_ok]
  by_cases g4 : c.head_hash = f.prev_tail
  rotate_left
  · right; refine ⟨⟨.assertionFailure, by rw [massert_f (by simpa using g4), b_fail]⟩, ?_⟩
    have g4' : ¬(h48 c.head_hash = (frA f).prevTail) := fun e => g4 (h48_inj e)
    rw [ra_f g4', e_err]
  rw [massert_t (by simpa using g4), b_ok, QuHash.rassert_ok (p := h48 c.head_hash = (frA f).prevTail) (by rw [g4]; rfl), e_ok]
  rcases sub_out (E := ε) c.length (UScalar.cast .U64 n) with ⟨len, m, h4, h5, h6⟩ | ⟨⟨e, h4⟩, h5⟩
  rotate_left
  · right; rw [hn] at h5
    exact ⟨⟨e, by rw [h4, b_fail]⟩, by rw [h5, e_err]⟩
  rw [hn] at h5; subst h6
  rw [h4, b_ok, h5, e_ok]
  by_cases g5 : stop = UScalar.cast .U64 (alloc.vec.Vec.len f.events)
  · have g5' : stop.val = (frA f).events.length := by rw [hlen, ← hl, g5]
    rw [if_pos g5]
    obtain ⟨h, h7, h8⟩ := link_ok hw c.head_hash (alloc.vec.Vec.len f.events) f.frame_root
    rw [h7, b_ok]
    rcases sub_out (E := ε) c.frame_count 1#u64 with ⟨fc, m, h9, h10, h11⟩ | ⟨⟨e, h9⟩, h10⟩
    rotate_left
    · have : (1#u64 : Std.U64).val = 1 := rfl
      rw [this, QuHash.strictSub_ok (by omega)] at h10; cases h10
    have e1 : (1#u64 : Std.U64).val = 1 := rfl
    rw [e1] at h10; subst h11
    left
    refine ⟨_, _, by rw [h9, b_ok], by rw [if_pos g5', h10, e_ok, e_pure], ?_⟩
    simp only [curA, h8, hlen]
    simp [QuHash.hashes, frA]
  · have g5' : ¬(stop.val = (frA f).events.length) := by
      rw [hlen, ← hl]; exact fun e => g5 (UScalar.eq_of_val_eq e)
    rw [if_neg g5]
    left
    exact ⟨_, _, rfl, by rw [if_neg g5', e_pure], by simp [curA]⟩

end Bridge
