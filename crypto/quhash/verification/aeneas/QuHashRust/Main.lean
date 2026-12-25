import QuHashRust.Apply
/-! What the bridge says about the Rust: `apply_correct` for the extracted code. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
namespace Bridge
variable {ε R : Type}

/-- The Rust digest with the given bytes. -/
noncomputable def r48 (d : QuHash.Hash48) : Hash384 := .from (d.bytes.map u8) (by simp [d.len])
theorem h48_r48 (d : QuHash.Hash48) : h48 (r48 d) = d := by
  have e : b8 ∘ u8 = id := by funext x; rfl
  cases d; simp [h48, r48, e]
theorem r48_h48 (d : Hash384) : r48 (h48 d) = d := h48_inj (h48_r48 _)

/-- `RdOk` only asks that the reader answers: every such reader has a model. -/
theorem exists_reader (inst : queue.QueueReader R ε) (rd : R) (h1 : ∀ i, ∃ v, inst.frame rd i = ok v)
    (h2 : ∀ x, ∃ v, inst.is_spent rd x = ok v) : ∃ r, RdOk inst rd r := by
  classical
  choose fr hfr using h1
  choose sp hsp using h2
  refine ⟨⟨fun i => if h : ∃ j : Std.U64, j.val = i then
      (match fr h.choose with | .Ok f => .ok (frA f) | .Err e => .error e) else
      (match fr 0#u64 with | .Ok f => .ok (frA f) | .Err e => .error e),
    fun d => match sp (r48 d) with | .Ok b => .ok b | .Err e => .error e⟩, ?_, ?_⟩
  · intro i
    have h : ∃ j : Std.U64, j.val = i.val := ⟨i, rfl⟩
    have e : h.choose = i := UScalar.eq_of_val_eq h.choose_spec
    simp only [dite_eq_left h, e]
    cases hf : fr i with
    | Ok f => exact .inl ⟨f, by rw [hfr, hf], rfl⟩
    | Err e => exact .inr ⟨e, by rw [hfr, hf], rfl⟩
  · intro x
    simp only [r48_h48]
    cases hf : sp x with
    | Ok b => exact .inl ⟨b, by rw [hsp, hf], rfl⟩
    | Err e => exact .inr ⟨e, by rw [hsp, hf], rfl⟩

/-- **The extracted Rust never panics on a valid queue and produces the right one.** Parent state well formed, reader in
agreement with it, valid net events: `Queue::new(parent, reader).apply(events)` returns `Ok(update)`; the new queue is well
formed, its length is at most twice the number of live outputs, and the live set is old − spends + creations. -/
theorem rust_apply_correct (hw : System.Platform.numBits = 64) (eb : EventBytes) (inst : queue.QueueReader R ε) (rd : R)
    {r : QuHash.Reader QuHash.Hash48 ε} (hr : RdOk inst rd r) (parent : Cursor) (es : Slice Event) (hn : es.val.length ≤ 2 ^ 58)
    {sp : QuHash.Hash48 → Bool} {fs : List (QuHash.Frame QuHash.Hash48)}
    (st : QuHash.State hs (curA parent) fs sp) (ag : QuHash.Agrees r (curA parent) fs sp)
    (v : QuHash.Valid (QuHash.active (curA parent) fs) (es.val.map evA))
    (hl : 2 * parent.length.val + parent.skip.val + es.val.length < 2 ^ 64) (hs' : parent.next_seq.val + 1 < 2 ^ 64) :
    ∃ u fs1, runRust inst rd parent es = ok (.Ok u) ∧
      QuHash.State hs (curA u.cursor) fs1 (QuHash.edit sp (updA u).added (updA u).removed) ∧
      u.cursor.length.val ≤ 2 * (QuHash.live (QuHash.active (curA u.cursor) fs1)).length ∧
      ∀ x, x ∈ QuHash.live (QuHash.active (curA u.cursor) fs1) ↔
        (x ∈ QuHash.live (QuHash.active (curA parent) fs) ∧ x ∉ QuHash.ss (es.val.map evA)) ∨ x ∈ QuHash.cr (es.val.map evA) := by
  obtain ⟨m, pre, fs1, C, h1, _, h3, _, _, h6, _⟩ := QuHash.apply_correct st ag v
    (by rw [List.length_map]; exact hl) hs'
  rcases extracted_apply hw eb inst rd hr parent es hn with ⟨u, g1, g2⟩ | ⟨e, _, g2⟩ | ⟨_, g2⟩
  · rw [h1] at g2; cases g2
    exact ⟨u, _, g1, h3, QuHash.State.length_le h3, h6⟩
  · rw [h1] at g2; cases g2
  · rw [h1] at g2; cases g2

end Bridge
