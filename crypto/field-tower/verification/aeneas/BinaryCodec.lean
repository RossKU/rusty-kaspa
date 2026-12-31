import BinaryReduction

/-! Bytes and limbs of a packed element. -/

namespace FieldTowerVerification.Binary

open Aeneas Aeneas.Std Aeneas.Std.WP
open FieldTower.binary BinaryFields

theorem bytes_split (bytes : List U8) (n : Nat) (h : n ≤ bytes.length) :
    littleEndianValue bytes = littleEndianValue (bytes.take n) + littleEndianValue (bytes.drop n) * 256 ^ n := by
  induction bytes generalizing n with
  | nil => simp [littleEndianValue]
  | cons b bytes ih =>
    cases n with
    | zero => simp [littleEndianValue]
    | succ n =>
      rw [List.take_succ_cons, List.drop_succ_cons, littleEndianValue, littleEndianValue, ih n (by simpa using h),
        Nat.mul_add, Nat.pow_succ, ← Nat.add_assoc, Nat.mul_comm (256 ^ n), Nat.mul_left_comm]

theorem byte_power (n : Nat) : 256 ^ n = 2 ^ (8 * n) := by rw [Nat.pow_mul]

theorem limbs_from_bytes_spec {N : Usize} (few : N.val ≤ 4) (bytes : Slice U8) (above : 8 * N.val < bytes.val.length + 8)
    (below : bytes.val.length ≤ 8 * N.val) :
    limbs_from_bytes N bytes ⦃ a => littleEndianLimbs a.val = littleEndianValue bytes.val ⦄ := by
  unfold limbs_from_bytes
  refine Kernel.range_spec (f := fun iter a => limbs_from_bytes_loop iter bytes a)
    (fun iter a => by rw [limbs_from_bytes_loop]; rfl)
    (fun m a => littleEndianLimbs (a.val.take m) = littleEndianValue (bytes.val.take (8 * m))) N ?_ ?_ _
    0#usize _ rfl (by simp) (by simp [littleEndianLimbs, littleEndianValue])
  · intro a h
    have length : a.val.length = N.val := a.property
    rw [← length, List.take_length, length, List.take_of_length_le below] at h
    exact (spec_ok _).mpr h
  · intro m rest a inside inv next
    have length : a.val.length = N.val := a.property
    have small := bytes.property
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    simp only [lift, bind_ok]
    have len : (Slice.len bytes).val = bytes.val.length := by simp
    have stop : (core.cmp.impls.OrdUsize.min i1 (Slice.len bytes)).val = min (8 * m.val + 8) bytes.val.length := by
      simp only [core.cmp.impls.OrdUsize.min]; split <;> scalar_tac
    generalize core.cmp.impls.OrdUsize.min i1 (Slice.len bytes) = i3 at stop ⊢
    apply spec_bind (core.slice.index.SliceIndexRangeUsizeSlice.index.step_spec ⟨i, i3⟩ bytes
      (by change i.val ≤ i3.val; omega) (by change i3.val ≤ bytes.val.length; omega))
    rintro piece ⟨content, size⟩
    have size : piece.val.length = i3.val - i.val := size
    apply spec_bind (Native.word_spec piece (by omega))
    intro w hw
    step as ⟨a', ha'⟩
    apply next
    have content : piece.val = (bytes.val.drop (8 * m.val)).take 8 := by
      rw [content]
      change (bytes.val.drop i.val).take (i3.val - i.val) = _
      rw [hi]
      apply List.take_eq_take_iff.mpr
      rw [List.length_drop]; omega
    rw [ha', Array.set_val_eq, limbs_take (by rw [List.length_set]; omega), List.getElem_set_self,
      List.take_set_of_le (Nat.le_refl _), inv, hw, content]
    by_cases all : 8 * m.val + 8 ≤ bytes.val.length
    · have split := bytes_split (bytes.val.take (8 * (m.val + 1))) (8 * m.val) (by rw [List.length_take]; omega)
      rw [split, List.take_take, Nat.min_eq_left (by omega), List.drop_take, byte_power,
        show 8 * (m.val + 1) - 8 * m.val = 8 by omega, show 8 * (8 * m.val) = 64 * m.val by omega]
    · have split := bytes_split bytes.val (8 * m.val) (by omega)
      have tail : (bytes.val.drop (8 * m.val)).take 8 = bytes.val.drop (8 * m.val) :=
        List.take_of_length_le (by rw [List.length_drop]; omega)
      rw [List.take_of_length_le (by omega : bytes.val.length ≤ 8 * (m.val + 1)), tail, split, byte_power,
        show 8 * (8 * m.val) = 64 * m.val by omega]

theorem overflows_spec (k : Usize) (bytes : Slice U8) (length : bytes.val.length = (k.val + 7) / 8) :
    overflows k bytes ⦃ over => over = decide (2 ^ k.val ≤ littleEndianValue bytes.val) ⦄ := by
  unfold overflows
  step as ⟨i, hi⟩
  split
  · next partly =>
    have partly : i.val ≠ 0 := fun h => by
      rw [UScalar.eq_of_val_eq (h.trans (by simp : 0 = (0#usize).val))] at partly; simp at partly
    step as ⟨i1, hi1⟩
    step as ⟨last, hlast⟩
    step as ⟨i3, hi3⟩
    have split := bytes_split bytes.val i1.val (by omega)
    have low := littleEndianValue_lt (bytes.val.take i1.val)
    rw [List.length_take, Nat.min_eq_left (by omega)] at low
    rw [List.drop_eq_getElem_cons (by omega), List.drop_eq_nil_of_le (by omega), littleEndianValue, littleEndianValue,
      Nat.mul_zero, Nat.add_zero, ← hlast] at split
    have power : 2 ^ k.val = 2 ^ i.val * 256 ^ i1.val := by
      rw [byte_power, ← Nat.pow_add]; congr 1; omega
    have same : 2 ^ k.val ≤ littleEndianValue bytes.val ↔ i3.val ≠ 0 := by
      rw [hi3, Nat.shiftRight_eq_div_pow, split, power]
      generalize littleEndianValue (bytes.val.take i1.val) = p at low ⊢
      generalize 256 ^ i1.val = m at low ⊢
      rw [ne_eq, Nat.div_eq_zero_iff]
      have pos := Nat.two_pow_pos i.val
      constructor
      · rintro h (h' | h')
        · omega
        · have := Nat.mul_le_mul_right m (show last.val + 1 ≤ 2 ^ i.val from h')
          rw [Nat.succ_mul] at this; omega
      · intro h
        have : 2 ^ i.val ≤ last.val := by omega
        exact Nat.le_trans (Nat.mul_le_mul_right m this) (Nat.le_add_left ..)
    have test : (i3 != 0#u8) = decide (i3.val ≠ 0) := by
      by_cases h : i3.val = 0
      · have : i3 = 0#u8 := UScalar.eq_of_val_eq h
        simp [this]
      · have : i3 ≠ 0#u8 := fun e => h (by rw [e]; rfl)
        simp [this, h]
    rw [test]
    exact decide_eq_decide.mpr same.symm
  · next whole =>
    have whole : i.val = 0 := by
      by_contra h
      exact whole (by simpa using fun e : i = 0#usize => h (by rw [e]; rfl))
    have small := littleEndianValue_lt bytes.val
    rw [byte_power, show 8 * bytes.val.length = k.val by omega] at small
    exact (spec_ok _).mpr (decide_eq_false (by omega)).symm

private theorem bytes_append (p q v : Nat) :
    littleEndianBytes (p + q) v = littleEndianBytes p v ++ littleEndianBytes q (v / 256 ^ p) := by
  induction p generalizing v with
  | zero => simp [littleEndianBytes]
  | succ p ih =>
    rw [show p + 1 + q = p + q + 1 by omega, littleEndianBytes, littleEndianBytes, ih, Nat.div_div_eq_div_mul,
      Nat.pow_succ, Nat.mul_comm 256, List.cons_append]

private theorem bytes_low (q n x y : Nat) (h : q ≤ n) : littleEndianBytes q (x + 256 ^ n * y) = littleEndianBytes q x := by
  induction q generalizing n x with
  | zero => rfl
  | succ q ih =>
    obtain ⟨n, rfl⟩ : ∃ n', n = n' + 1 := ⟨n - 1, by omega⟩
    have power : 256 ^ (n + 1) * y = 256 * (256 ^ n * y) := by rw [Nat.pow_succ, Nat.mul_comm (256 ^ n), Nat.mul_assoc]
    have head : (x + 256 ^ (n + 1) * y) % 256 = x % 256 := by rw [power, Nat.add_mul_mod_self_left]
    have tail : (x + 256 ^ (n + 1) * y) / 256 = x / 256 + 256 ^ n * y := by
      rw [power, Nat.add_mul_div_left _ _ (by decide)]
    simp only [littleEndianBytes, head, tail, ih n (x / 256) (by omega)]

private theorem extend_spec (out : alloc.vec.Vec U8) (piece : Slice U8) (capacity : out.val.length + piece.val.length ≤ Usize.max) :
    alloc.vec.Vec.extend_from_slice core.clone.CloneU8 out piece ⦃ longer => longer.val = out.val ++ piece.val ⦄ := by
  unfold alloc.vec.Vec.extend_from_slice
  rw [dite_eq_left capacity]
  apply spec_bind (List.clone_spec (fun _ _ => rfl))
  intro cloned hcloned
  apply (spec_ok _).mpr
  simp only [alloc.vec.Vec.from_val, hcloned.1]

open Gf2.Insts in
theorem encode_spec {C : Type} {inst : CarrylessMul C} {N : Usize} {self : Gf2 C N} {k r : Nat} (base : IsField self k r)
    (a : Std.Array U64 N) (bytes : alloc.vec.Vec U8) (capacity : bytes.val.length + (k + 7) / 8 ≤ Usize.max) :
    Field_towerBaseArrayU64N.encode inst self a bytes ⦃ out =>
      out.val = bytes.val ++ littleEndianBytes ((k + 7) / 8) (littleEndianLimbs a.val) ⦄ := by
  have width := base.width
  have above := base.above
  have below := base.below
  have length : a.val.length = N.val := a.property
  unfold Field_towerBaseArrayU64N.encode
  refine Kernel.range_spec (f := fun iter out => Field_towerBaseArrayU64N.encode_loop iter self a out)
    (fun iter out => by rw [Field_towerBaseArrayU64N.encode_loop]; rfl)
    (fun m out => out.val = bytes.val ++ littleEndianBytes (min ((k + 7) / 8) (8 * m)) (littleEndianLimbs a.val)) N ?_ ?_ _
    0#usize bytes rfl (by simp) (by simp [littleEndianBytes])
  · intro out h
    rw [Nat.min_eq_left (by omega)] at h
    exact (spec_ok _).mpr h
  · intro m rest out inside inv next
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    simp only [lift, bind_ok]
    have eight : (8#usize).val = 8 := by simp
    have take : (core.cmp.impls.OrdUsize.min i1 8#usize).val = min (self.width.val - 8 * m.val) 8 := by
      simp only [core.cmp.impls.OrdUsize.min]; split <;> scalar_tac
    generalize core.cmp.impls.OrdUsize.min i1 8#usize = t at take ⊢
    step as ⟨w, hw⟩
    have he : (core.num.U64.to_le_bytes w).val = littleEndianBytes 8 w.val := by
      have := Native.u64_to_bytes w; rwa [lift, spec_ok] at this
    generalize core.num.U64.to_le_bytes w = eightBytes at he ⊢
    have inBounds : t ≤ eightBytes.to_slice.length := by
      have : t.val ≤ 8 := by omega
      simpa [Array.to_slice] using this
    apply spec_bind (core.slice.index.SliceIndexRangeToUsizeSlice.index.step_spec ⟨t⟩ eightBytes.to_slice inBounds)
    intro piece ⟨content, size⟩
    have size : piece.val.length = t.val := size
    have filled : out.val.length = bytes.val.length + min ((k + 7) / 8) (8 * m.val) := by
      rw [inv, List.length_append, littleEndianBytes_length]
    have capacity' : out.val.length + piece.val.length ≤ Usize.max := by omega
    apply spec_bind (extend_spec out piece capacity')
    intro longer hlonger
    apply next
    have pieceEq : piece.val = littleEndianBytes t.val w.val := by
      rw [content]
      simp only [Array.to_slice, Slice.from_val, List.slice, List.drop_zero, Nat.sub_zero, he]
      exact littleEndianBytes_take (by omega)
    have rest := limbs_div a.val m.val (by omega)
    rw [List.drop_eq_getElem_cons (by omega), littleEndianLimbs, ← hw] at rest
    simp only [hlonger, inv, pieceEq, List.append_assoc]
    rw [Nat.min_eq_right (by omega : 8 * m.val ≤ (k + 7) / 8),
      show min ((k + 7) / 8) (8 * (m.val + 1)) = 8 * m.val + t.val by omega, bytes_append, byte_power,
      show 8 * (8 * m.val) = 64 * m.val by omega, rest, show 2 ^ 64 = 256 ^ 8 by decide, bytes_low _ _ _ _ (by omega)]

end FieldTowerVerification.Binary

#print axioms FieldTowerVerification.Binary.encode_spec
