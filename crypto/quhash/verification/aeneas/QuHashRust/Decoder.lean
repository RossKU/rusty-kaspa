import QuHashRust.Wire
/-! `FrameDecoder::fill` and `FrameDecoder::read`: the extracted functions have the outcome of `QuHash.Decoder.read`. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
set_option maxHeartbeats 2000000
namespace Bridge

def plA (l : wire.decoder.PendingLink) : QuHash.PLink := ⟨h48 l.prev_tail, h48 l.root, l.payload_size.val, l.skip.val⟩
def decA (d : wire.decoder.FrameDecoder) : QuHash.Decoder := ⟨d.bytes.val.map b8, d.pending.map plA⟩
def vfA (v : wire.decoder.VerifiedFrame) : QuHash.VFrame := ⟨v.seq.val, h48 v.tail, frA v.frame, v.skip.val⟩

/-- What one call to `read` returns: result, decoder, rest of the input, position. -/
abbrev ReadRes := core.result.Result (Option wire.decoder.VerifiedFrame) Str × wire.decoder.FrameDecoder × Slice Std.U8 × wire.decoder.Position

/-- Same outcome: related values, or the same error message with the position unchanged, or both panic. -/
def RdOut (pos : wire.decoder.Position) (x : Result ReadRes)
    (y : QuHash.R (Option QuHash.VFrame × QuHash.Decoder × QuHash.Bytes × QuHash.Position)) : Prop :=
  (∃ v d i p, x = ok (.Ok v, d, i, p) ∧ y = .ok (v.map vfA, decA d, i.val.map b8, posA p)) ∨
  (∃ m h d i, x = ok (.Err (toStr m h), d, i, pos) ∧ y = .error (.read m)) ∨
  ((∃ e, x = fail e) ∧ y = .error .panic)

/-! ### Library functions -/
theorem usub_out {E : Type} (x y : Std.Usize) :
    Out (E := E) (fun a b => a.val = b) (core.num.Usize.strict_sub x y) (QuHash.strictSub x.val y.val) := by
  have h := UScalar.sub_equiv x y
  rw [core.num.Usize.strict_sub, QuHash.strictSub]
  generalize x - y = r at h
  cases r with
  | ret r =>
    simp only [Result.match.ok] at h
    exact .inl ⟨r, _, rfl, by rw [ite_eq_left h.1], by omega⟩
  | vis i k =>
    cases i; simp at h
    rename_i e
    refine .inr ⟨⟨e, ?_⟩, by rw [ite_eq_right (by omega)]⟩
    · rw [Result.fail_eq_vis]; congr 1; funext x; exact x.elim
  | div => simp at h

theorem spec_ex {α : Type} {x : Result α} {P : α → Prop} (h : WP.spec x P) : ∃ y, x = ok y ∧ P y := by
  cases x with
  | ret y => exact ⟨y, rfl, (WP.spec_ok y).1 h⟩
  | vis e k => exact ((WP.spec_vis e k).1 h).elim
  | div => exact (WP.spec_div.1 h).elim

theorem extend_ok (v : alloc.vec.Vec Std.U8) (s : Slice Std.U8) (h : v.val.length + s.val.length ≤ Usize.max) :
    ∃ w, alloc.vec.Vec.extend_from_slice core.clone.CloneU8 v s = ok w ∧ w.val = v.val ++ s.val := by
  obtain ⟨l, h1, h2, _⟩ := spec_ex (List.clone_spec (clone := core.clone.CloneU8.clone) (l := s.val) (fun x _ => rfl))
  refine ⟨_, by rw [alloc.vec.Vec.extend_from_slice, dite_eq_left (by simpa using h), h1, bind_tc_ok], ?_⟩
  simp [h2]

theorem storage_ok (p r : Hash384) (s : Slice Event) : ∃ f, Frame.from_storage p r s = ok f ∧ frA f = ⟨h48 p, h48 r, s.val.map evA⟩ := by
  obtain ⟨v, h1, h2⟩ := spec_ex (alloc.slice.Slice.to_vec_spec Event.Insts.CoreCloneClone s (fun x _ => rfl))
  exact ⟨_, by rw [Frame.from_storage, h1, b_ok], by rw [h2]; rfl⟩

theorem cut_len (b : List Std.U8) : ∀ l, cutEvents b = some l → b.length = 49 * l.length := by
  induction hn : b.length using Nat.strongRecOn generalizing b with
  | ind n ih =>
    intro l h
    cases b with
    | nil => rw [cutEvents] at h; cases h; simp at hn; omega
    | cons t b =>
      rw [cutEvents] at h
      by_cases g : 48 ≤ b.length
      · rw [dite_eq_left g] at h
        cases hc : cutEvents (b.drop 48) with
        | none => rw [hc] at h; cases h
        | some r =>
          rw [hc] at h; cases h
          have := ih (b.drop 48).length (by simp at hn ⊢; omega) (b.drop 48) rfl r hc
          simp at this hn ⊢; omega
      · rw [dite_eq_right g] at h; cases h

/-! ### `fill` (decoder.rs:62) -/
theorem fill_ok (hw : System.Platform.numBits = 64) (d : wire.decoder.FrameDecoder) (input : Slice Std.U8) (size : Std.Usize) :
    Out (E := String) (fun a b => a.2.1.pending = d.pending ∧ a.2.1.bytes.val.map b8 = b.1 ∧ a.2.2.val.map b8 = b.2.1 ∧ a.1 = b.2.2)
      (wire.decoder.FrameDecoder.fill d input size) (QuHash.fill (d.bytes.val.map b8) (input.val.map b8) size.val) := by
  rw [wire.decoder.FrameDecoder.fill, QuHash.fill]
  have hv : (alloc.vec.Vec.len d.bytes).val = (d.bytes.val.map b8).length := by simp
  rcases usub_out (E := String) size (alloc.vec.Vec.len d.bytes) with ⟨need, m, h1, h2, h3⟩ | ⟨⟨e, h1⟩, h2⟩
  rotate_left
  · rw [hv] at h2
    exact .inr ⟨⟨e, by simp only [h1, b_fail]⟩, by rw [h2, e_err]⟩
  have hle : d.bytes.val.length + need.val = size.val := by
    rw [hv] at h2; rw [QuHash.strictSub] at h2
    by_cases g : (d.bytes.val.map b8).length ≤ size.val
    · rw [ite_eq_left g] at h2; cases h2; simp at g h3; omega
    · rw [ite_eq_right g] at h2; cases h2
  rw [hv] at h2; subst h3
  have hmin : (core.cmp.impls.OrdUsize.min (Slice.len input) need).val = min (input.val.map b8).length need.val := by simp
  obtain ⟨part, rest, g1, g2, g3⟩ := split_ok input (core.cmp.impls.OrdUsize.min (Slice.len input) need) (by simp)
  have hpl : part.val.length ≤ need.val := by rw [g2, List.length_take, hmin]; omega
  obtain ⟨w, w1, w2⟩ := extend_ok d.bytes part (by have := size.hBounds; have := size.hmax; scalar_tac)
  rw [hmin] at g2 g3
  refine .inl ⟨(decide (alloc.vec.Vec.len w = size), { bytes := w, pending := d.pending }, rest), _,
    by simp only [h1, b_ok, lift, g1, uncurry, w1], by simp only [h2, e_ok, e_pure]; rfl, rfl, ?_, ?_, ?_⟩
  · simp only [w2, g2, List.map_append, List.map_take]
  · simp only [g3, List.map_drop]
  · apply decide_eq_decide.2
    rw [UScalar.eq_equiv]; simp [w2, g2]

/-! ### `read` (decoder.rs:71) -/

/-- The second half of `read`, from the second call to `fill` on. -/
def tailR (self : wire.decoder.FrameDecoder) (input : Slice Std.U8) (pos : wire.decoder.Position) (pl : wire.decoder.PendingLink) :
    Result ReadRes := do
  let (b2, self1, input1) ← wire.decoder.FrameDecoder.fill self input pl.payload_size
  if b2
  then
    let (o1, o2) := core.option.Option.take self1.pending
    let link ← core.option.Option.unwrap o1
    let s := alloc.vec.Vec.deref self1.bytes
    let events ← wire.decoder.read_events s
    let o3 ← frame_root events
    let b3 ←
      core.cmp.PartialEq.ne.trait_default
        (core.option.Option.Insts.CoreCmpPartialEqOption
        Hash384.Insts.CoreCmpPartialEqHash384) o3 (some link.root)
    if b3
    then
      ok (core.result.Result.Err (toStr "frame root mismatch"),
        { self1 with pending := o2 }, input1, pos)
    else
      let frame ← Frame.from_storage link.prev_tail link.root events
      let i := Slice.len events
      let i1 ← lift (UScalar.cast .U64 i)
      let i2 ← core.num.U64.strict_sub pos.remaining_events i1
      let i3 ← core.num.U64.strict_add pos.verified_frames 1#u64
      let seq ← core.num.U64.strict_sub pos.cursor.next_seq i3
      let v ← alloc.vec.Vec.clear alloc.alloc.Global self1.bytes
      ok (core.result.Result.Ok (some
        { seq, tail := pos.expected_tail, frame, skip := link.skip }),
        { bytes := v, pending := o2 }, input1,
        {
          pos
            with
            verified_frames := i3,
            expected_tail := link.prev_tail,
            remaining_events := i2
        })
  else ok (core.result.Result.Ok none, self1, input1, pos)

theorem tail_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (d : wire.decoder.FrameDecoder) (input : Slice Std.U8)
    (pos : wire.decoder.Position) (pl : wire.decoder.PendingLink) (hp : d.pending = some pl) :
    RdOut pos (tailR d input pos pl) (QuHash.readPayload H (plA pl) (d.bytes.val.map b8) (input.val.map b8) (posA pos)) := by
  rw [tailR, QuHash.readPayload]
  rcases fill_ok hw d input pl.payload_size with ⟨⟨b, d1, i1⟩, ⟨bs, rest, full⟩, h1, h2, h3, h4, h5, h6⟩ | ⟨⟨e, h1⟩, h2⟩
  rotate_left
  · exact .inr (.inr ⟨⟨e, by rw [h1, b_fail]⟩, by rw [show (plA pl).payload = pl.payload_size.val from rfl, h2, e_err]⟩)
  simp only at h3 h4 h5 h6
  subst h4 h5 h6
  rw [h1, b_ok, show (plA pl).payload = pl.payload_size.val from rfl, h2, e_ok]
  simp only [uncurry]
  cases b
  · refine .inl ⟨none, d1, i1, pos, rfl, ?_⟩
    simp only [Bool.false_eq_true, ite_false, e_pure, decA, h3, hp, Option.map_some, Option.map_none]
  simp only [ite_true, h3, hp, core.option.Option.take, core.option.Option.unwrap, Result.ofOption, b_ok, QuHash.finishPayload,
    wire.decoder.read_events, alloc.vec.Vec.deref, Slice.from_val]
  have hcut := cut_ok d1.bytes.val
  have hbl : d1.bytes.val.length < 2 ^ 64 := by
    have := d1.bytes.property
    have hu : Std.Usize.max = 2 ^ 64 - 1 := by simp [Usize.max, UScalar.max, Usize.numBits, UScalarTy.numBits, hw]
    omega
  cases hc : cutEvents d1.bytes.val with
  | none =>
    rw [hc] at hcut
    rw [← hcut]
    exact .inr (.inr ⟨⟨.panic, by simp only [b_fail]⟩, rfl⟩)
  | some l =>
    rw [hc] at hcut
    have hl := cut_len _ l hc
    have hm : l.length ≤ Usize.max := by have := d1.bytes.property; omega
    rw [← hcut]
    simp only [Option.map_some, dite_eq_left hm, b_ok]
    obtain ⟨o, r1, r2⟩ := frame_root_ok hw eb (.from l hm) (by simp only [Slice.from_val]; omega)
    simp only [Slice.from_val] at r2
    rw [r1, b_ok, ne_opt, b_ok, ← r2]
    by_cases hr : o = some pl.root
    rotate_left
    · refine .inr (.inl ⟨"frame root mismatch", _, _, _, by rw [ite_eq_left (by simpa using hr)], ?_⟩)
      rw [ite_eq_left]
      · rfl
      · intro h; apply hr
        cases o with
        | none => cases h
        | some x => exact congrArg some (h48_inj (Option.some.inj h))
    rw [ite_eq_right (by simp [hr]), ite_eq_right (by rw [hr]; simp [plA])]
    obtain ⟨f, f1, f2⟩ := storage_ok pl.prev_tail pl.root (.from l hm)
    rw [f1, b_ok]
    have hlen : (UScalar.cast .U64 (Slice.len (.from l hm))).val = (l.map evA).length := by rw [cast64 hw]; simp
    simp only [lift, b_ok]
    rcases sub_out (E := String) pos.remaining_events (UScalar.cast .U64 (Slice.len (.from l hm))) with ⟨a, m, s1, s2, s3⟩ | ⟨⟨e, s1⟩, s2⟩
    rotate_left
    · rw [hlen] at s2
      exact .inr (.inr ⟨⟨e, by rw [s1, b_fail]⟩, by rw [show (posA pos).remaining = pos.remaining_events.val from rfl, s2]; rfl⟩)
    rw [hlen] at s2; subst s3
    rcases add_out (E := String) pos.verified_frames 1#u64 with ⟨v, m, t1, t2, t3⟩ | ⟨⟨e, t1⟩, t2⟩
    rotate_left
    · exact .inr (.inr ⟨⟨e, by rw [s1, b_ok, t1, b_fail]⟩, by
        rw [show (posA pos).remaining = pos.remaining_events.val from rfl, s2, e_ok, show (posA pos).verified = pos.verified_frames.val from rfl]
        erw [t2]; rfl⟩)
    subst t3
    rcases sub_out (E := String) pos.cursor.next_seq v with ⟨q, m, u1, u2, u3⟩ | ⟨⟨e, u1⟩, u2⟩
    rotate_left
    · exact .inr (.inr ⟨⟨e, by rw [s1, b_ok, t1, b_ok, u1, b_fail]⟩, by
        rw [show (posA pos).remaining = pos.remaining_events.val from rfl, s2, e_ok, show (posA pos).verified = pos.verified_frames.val from rfl]
        erw [t2]; rw [e_ok, show (posA pos).cursor.nextSeq = pos.cursor.next_seq.val from rfl, u2]; rfl⟩)
    subst u3
    refine .inl ⟨_, _, _, _, by simp only [s1, t1, u1, b_ok, alloc.vec.Vec.clear]; rfl, ?_⟩
    rw [show (posA pos).remaining = pos.remaining_events.val from rfl, s2, e_ok, show (posA pos).verified = pos.verified_frames.val from rfl]
    erw [t2]; rw [e_ok, show (posA pos).cursor.nextSeq = pos.cursor.next_seq.val from rfl, u2]
    simp only [e_ok, e_pure, Option.map_some, Option.map_none, vfA, f2, decA, posA, plA, Slice.from_val]
    simp

theorem processLink_some {m : Nat} {b : QuHash.Bytes} {pos : QuHash.Position} {prev n root}
    (h : QuHash.openLink H b pos.expectedTail = some (prev, n, root)) : QuHash.processLink H m b pos =
    (if n > m then .error (.read "frame exceeds the event limit") else do
      let o ← QuHash.strictSub pos.cursor.frameCount pos.verified
      let older ← QuHash.strictSub o 1
      let skip ← (if older = 0 then
          if n ≠ pos.remaining ∨ n ≤ pos.cursor.skip ∨ prev ≠ pos.cursor.headHash then
            .error (.read "oldest frame disagrees with the cursor")
          else pure pos.cursor.skip
        else do
          if n ≤ pos.remaining then do
            let bound ← QuHash.strictAdd older pos.cursor.skip
            if pos.remaining - n < bound then .error (.read "too few events for the remaining frames") else pure 0
          else .error (.read "too few events for the remaining frames") : QuHash.R Nat)
      if n * 49 < QuHash.U64 then pure ⟨prev, root, n * 49, skip⟩ else .error (.read "frame size overflow")) := by
  rw [QuHash.processLink, h]

theorem closure_ok (a b x : Std.U64) :
    wire.decoder.FrameDecoder.read.closure.Insts.CoreOpsFunctionFnOnceTupleU64Bool.call_once (a, b) x =
      (do let bound ← core.num.U64.strict_add a b; ok (decide (x < bound))) := rfl

/-- decoder.rs:71. -/
theorem read_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (d : wire.decoder.FrameDecoder) (input : Slice Std.U8)
    (pos : wire.decoder.Position) (m : Std.U64) :
    RdOut pos (wire.decoder.FrameDecoder.read d input pos m) (QuHash.Decoder.read H m.val (decA d) (input.val.map b8) (posA pos)) := by
  rw [wire.decoder.FrameDecoder.read, QuHash.Decoder.read, complete_ok, b_ok]
  by_cases hc : (posA pos).complete = true
  · rw [ite_eq_left hc, ite_eq_left hc]; exact .inr (.inl ⟨_, _, _, _, rfl, rfl⟩)
  rw [ite_eq_right hc, ite_eq_right hc]
  cases hp : d.pending with
  | some pl =>
    simp only [core.option.Option.is_none, Option.isNone_some, Bool.false_eq_true, ite_false, core.option.Option.as_ref, b_ok,
      core.option.Option.unwrap, Result.ofOption, decA, hp, Option.map_some]
    exact tail_ok hw eb d input pos pl hp
  | none =>
    simp only [core.option.Option.is_none, Option.isNone_none, ite_true, wire.LINK_SIZE, sz.link, b_ok, decA, hp, Option.map_none]
    rcases fill_ok hw d input 104#usize with ⟨⟨b, d1, i1⟩, ⟨bs, rest, full⟩, h1, h2, h3, h4, h5, h6⟩ | ⟨⟨e, h1⟩, h2⟩
    rotate_left
    · exact .inr (.inr ⟨⟨e, by rw [h1, b_fail]⟩, by rw [show (104#usize : Std.Usize).val = 104 from rfl] at h2; rw [h2, e_err]⟩)
    simp only at h3 h4 h5 h6
    subst h4 h5 h6
    rw [show (104#usize : Std.Usize).val = 104 from rfl] at h2
    rw [h1, b_ok, h2, e_ok]
    simp only [uncurry]
    cases b
    · refine .inl ⟨none, d1, i1, pos, rfl, ?_⟩
      simp only [Bool.false_eq_true, ite_false, e_pure, decA, h3, hp, Option.map_none]
    simp only [ite_true]
    obtain ⟨o, o1, o2⟩ := open_link_ok hw (alloc.vec.Vec.deref d1.bytes) pos.expected_tail
    rw [o1, b_ok]
    rw [show (alloc.vec.Vec.deref d1.bytes).val = d1.bytes.val by simp [alloc.vec.Vec.deref]] at o2
    cases o with
    | none =>
      refine .inr (.inl ⟨"invalid frame link", by rw [U32.max_eq]; decide +kernel, d1, i1, ?_, ?_⟩)
      · simp only [core.option.Option.ok_or, b_ok, core.result.Result.Insts.CoreOpsTry.branch,
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame, core.convert.FromSame.from, bind_tc_ok]
      · rw [QuHash.processLink, show (posA pos).expectedTail = h48 pos.expected_tail from rfl, ← o2]; rfl
    | some l =>
      obtain ⟨prev, count, root⟩ := l
      rw [processLink_some (o2.symm.trans rfl)]
      simp only [core.option.Option.ok_or, b_ok, core.result.Result.Insts.CoreOpsTry.branch, lift, uncurry, sz.event,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame, core.convert.FromSame.from,
        core.option.Option.as_ref, core.option.Option.unwrap, Result.ofOption, alloc.vec.Vec.clear]
      have hn := cast64 hw count
      generalize UScalar.cast .U64 count = n at *
      have herr : ∀ msg h, RdOut pos (ok (.Err (toStr msg h), d1, i1, pos)) (.error (.read msg)) :=
        fun msg h => .inr (.inl ⟨msg, h, d1, i1, rfl, rfl⟩)
      have hfail : ∀ e, RdOut pos (fail e) (.error .panic) := fun e => .inr (.inr ⟨⟨e, rfl⟩, rfl⟩)
      have hgo : ∀ pl : wire.decoder.PendingLink, RdOut pos (tailR ⟨alloc.vec.Vec.new Std.U8, some pl⟩ i1 pos pl)
          (QuHash.readPayload H (plA pl) [] (i1.val.map b8) (posA pos)) := fun pl => tail_ok hw eb _ i1 pos pl rfl
      have hq : (∃ q, Usize.checked_mul count 49#usize = some q ∧ q.val = count.val * 49 ∧ count.val * 49 < QuHash.U64) ∨
          (Usize.checked_mul count 49#usize = none ∧ ¬(count.val * 49 < QuHash.U64)) := by
        have h := umul_chk hw count 49#usize
        rw [show (49#usize : Std.Usize).val = 49 from rfl] at h
        by_cases g : count.val * 49 < QuHash.U64
        · rw [ite_eq_left g] at h
          cases hc : Usize.checked_mul count 49#usize with
          | none => rw [hc] at h; cases h
          | some q => rw [hc] at h; exact .inl ⟨q, rfl, Option.some.inj h, g⟩
        · rw [ite_eq_right g] at h
          cases hc : Usize.checked_mul count 49#usize with
          | none => exact .inr ⟨rfl, g⟩
          | some q => rw [hc] at h; cases h
      by_cases g1 : count.val > m.val
      · rw [ite_eq_left (show n > m by rw [gt_iff_lt, UScalar.lt_equiv, hn]; exact g1), ite_eq_left g1]; exact herr _ _
      rw [ite_eq_right (show ¬(n > m) by rw [gt_iff_lt, UScalar.lt_equiv, hn]; exact g1), ite_eq_right g1]
      rw [show (posA pos).cursor.frameCount = pos.cursor.frame_count.val from rfl, show (posA pos).verified = pos.verified_frames.val from rfl]
      rcases sub_out (E := String) pos.cursor.frame_count pos.verified_frames with ⟨a, _, s1, s2, rfl⟩ | ⟨⟨e, s1⟩, s2⟩
      rotate_left
      · rw [s1, s2]; simp only [b_fail, e_err]; exact hfail e
      simp only [s1, s2, b_ok, e_ok]
      rcases sub_out (E := String) a 1#u64 with ⟨older, _, t1, t2, rfl⟩ | ⟨⟨e, t1⟩, t2⟩
      rotate_left
      · rw [show (1#u64 : Std.U64).val = 1 from rfl] at t2
        rw [t1, t2]; simp only [b_fail, e_err]; exact hfail e
      rw [show (1#u64 : Std.U64).val = 1 from rfl] at t2
      simp only [t1, t2, b_ok, e_ok]
      by_cases g2 : older.val = 0
      · rw [ite_eq_left (show older = 0#u64 from UScalar.eq_of_val_eq g2), ite_eq_left g2]
        rw [show (posA pos).remaining = pos.remaining_events.val from rfl, show (posA pos).cursor.skip = pos.cursor.skip.val from rfl,
          show (posA pos).cursor.headHash = h48 pos.cursor.head_hash from rfl]
        by_cases g3 : count.val = pos.remaining_events.val
        rotate_left
        · rw [ite_eq_left (show (n != pos.remaining_events) = true by simpa [UScalar.eq_equiv, hn] using g3), ite_eq_left (.inl g3)]
          exact herr _ _
        rw [ite_eq_right (show ¬((n != pos.remaining_events) = true) by simpa [UScalar.eq_equiv, hn] using g3)]
        by_cases g4 : count.val ≤ pos.cursor.skip.val
        · rw [ite_eq_left (show n ≤ pos.cursor.skip by rw [UScalar.le_equiv, hn]; exact g4), ite_eq_left (.inr (.inl g4))]
          exact herr _ _
        rw [ite_eq_right (show ¬(n ≤ pos.cursor.skip) by rw [UScalar.le_equiv, hn]; exact g4)]
        rw [ne_ok, b_ok]
        by_cases g5 : h48 prev = h48 pos.cursor.head_hash
        rotate_left
        · rw [ite_eq_left (show decide (prev ≠ pos.cursor.head_hash) = true by simpa using (ne_h48 _ _).1 g5), ite_eq_left (.inr (.inr g5))]
          exact herr _ _
        rw [ite_eq_right (show ¬(decide (prev ≠ pos.cursor.head_hash) = true) by simpa using h48_inj g5),
          ite_eq_right (show ¬(count.val ≠ pos.remaining_events.val ∨ count.val ≤ pos.cursor.skip.val ∨ h48 prev ≠ h48 pos.cursor.head_hash) from
            fun h => h.elim (· g3) (·.elim g4 (· g5))), e_pure, e_ok]
        rcases hq with ⟨q, q1, q2, q3⟩ | ⟨q1, q3⟩
        · rw [ite_eq_left q3, e_pure, e_ok]
          simp only [q1, b_ok]
          have := hgo ⟨prev, root, q, UScalar.cast .Usize pos.cursor.skip⟩
          rw [plA, q2, castU hw] at this
          simp only [tailR, core.option.Option.unwrap, Result.ofOption, lift, b_ok, alloc.vec.Vec.clear, uncurry] at this
          exact this
        · rw [ite_eq_right q3, e_err]
          simp only [q1, b_ok, bind_tc_ok]
          exact herr _ _
      · rw [ite_eq_right (show ¬(older = 0#u64) from fun h => g2 (by rw [h]; rfl)), ite_eq_right g2]
        rw [show (posA pos).remaining = pos.remaining_events.val from rfl, show (posA pos).cursor.skip = pos.cursor.skip.val from rfl]
        have hs := sub_chk pos.remaining_events n
        rw [hn] at hs
        by_cases g3 : count.val ≤ pos.remaining_events.val
        rotate_left
        · rw [ite_eq_right g3] at hs ⊢
          cases hx : U64.checked_sub pos.remaining_events n with
          | some x => rw [hx] at hs; cases hs
          | none => simp only [core.option.Option.is_none_or, b_ok, ite_true, e_err]; exact herr _ _
        rw [ite_eq_left g3] at hs ⊢
        cases hx : U64.checked_sub pos.remaining_events n with
        | none => rw [hx] at hs; cases hs
        | some x =>
          rw [hx] at hs
          have hv : x.val = pos.remaining_events.val - count.val := Option.some.inj hs
          simp only [core.option.Option.is_none_or, closure_ok]
          rcases add_out (E := String) older pos.cursor.skip with ⟨bd, _, u1, u2, rfl⟩ | ⟨⟨e, u1⟩, u2⟩
          rotate_left
          · rw [u1, u2]; simp only [b_fail, e_err]; exact hfail e
          simp only [u1, u2, b_ok, e_ok]
          by_cases g4 : pos.remaining_events.val - count.val < bd.val
          · rw [ite_eq_left (show decide (x < bd) = true by simpa [UScalar.lt_equiv, hv] using g4), ite_eq_left g4]; exact herr _ _
          rw [ite_eq_right (show ¬(decide (x < bd) = true) by simpa [UScalar.lt_equiv, hv] using g4), ite_eq_right g4, e_pure, e_ok]
          rcases hq with ⟨q, q1, q2, q3⟩ | ⟨q1, q3⟩
          · rw [ite_eq_left q3, e_pure, e_ok]
            simp only [q1, b_ok]
            have := hgo ⟨prev, root, q, 0#usize⟩
            rw [plA, q2] at this
            simp only [tailR, core.option.Option.unwrap, Result.ofOption, lift, b_ok, alloc.vec.Vec.clear, uncurry] at this
            exact this
          · rw [ite_eq_right q3, e_err]
            simp only [q1, b_ok, bind_tc_ok]
            exact herr _ _

end Bridge
