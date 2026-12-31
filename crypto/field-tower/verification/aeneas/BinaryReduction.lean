import BinaryLoops

/-! The reduction and the constructor of `Gf2`. -/

namespace FieldTowerVerification.Binary

open Aeneas Aeneas.Std Aeneas.Std.WP
open FieldTower.binary BinaryFields

variable {C : Type} {inst : CarrylessMul C} {N : Usize}

/-- A field that `Gf2::new` builds for `x ^ k + r(x)`. -/
structure IsField (base : Gf2 C N) (k r : Nat) : Prop where
  degree : base.k.val = k
  two : 2 ≤ k
  most : k ≤ 255
  above : 64 * N.val < k + 64
  below : k ≤ 64 * N.val
  width : base.width.val = (k + 7) / 8
  relation : r < 2 ^ k
  length : base.table.val.length = k
  table : ∀ t (h : t < base.table.val.length), IsRemainder.{0} k r (k + t) (littleEndianLimbs base.table.val[t].val)

theorem IsField.few {self : Gf2 C N} {k r : Nat} (h : IsField self k r) : N.val ≤ 4 := by
  have := h.above; have := h.most; omega

theorem IsField.some {self : Gf2 C N} {k r : Nat} (h : IsField self k r) : 0 < N.val := by
  have := h.below; have := h.two; omega

private theorem zero_of {w : U64} (h : ¬(w != 0#u64) = true) : w.val = 0 := by
  by_contra h'
  exact h (by simpa using fun e : w = 0#u64 => h' (by rw [e]; rfl))

private theorem nonzero_of {w : U64} (h : (w != 0#u64) = true) : w.val ≠ 0 := fun h' => by
  rw [UScalar.eq_of_val_eq (h'.trans (by simp : 0 = (0#u64).val))] at h; simp at h

theorem fold_limbs_spec (contract : Multiplies inst) {self : Gf2 C N} {k r : Nat} (field : IsField self k r)
    (product : Std.Array U64 8#usize) (small : littleEndianLimbs product.val < 2 ^ (2 * k - 1)) :
    Gf2.fold_limbs inst self product ⦃ s => littleEndianLimbs s.val < 2 ^ (2 * k - 1) ∧
      littleEndianLimbs s.val < 2 ^ (k + 63) ∧ Same.{0} k r (littleEndianLimbs s.val) (littleEndianLimbs product.val) ⦄ := by
  have few := field.few
  have some := field.some
  have above := field.above
  have below := field.below
  have two := field.two
  have grow {m n : Nat} (le : m ≤ n) {a : Nat} (h : a < 2 ^ m) : a < 2 ^ n :=
    Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) le)
  unfold Gf2.fold_limbs
  refine Kernel.range_spec (f := fun iter s => Gf2.fold_limbs_loop inst iter self s)
    (fun iter s => by rw [Gf2.fold_limbs_loop]; rfl)
    (fun m s => littleEndianLimbs s.val < 2 ^ (2 * k - 1) ∧ littleEndianLimbs s.val < 2 ^ max (64 * (2 * N.val - m)) (k + 63) ∧
      Same.{0} k r (littleEndianLimbs s.val) (littleEndianLimbs product.val)) N ?_ ?_ _
    0#usize product rfl (by simp) ⟨small, grow (by simp; omega) small, Same.refl k r _⟩
  · rintro s ⟨h1, h2, h3⟩
    exact (spec_ok _).mpr ⟨h1, grow (by omega) h2, h3⟩
  · rintro m rest s inside ⟨h1, h2, h3⟩ next
    have hs : s.val.length = 8 := s.property
    step as ⟨i, hi⟩
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    have at_i2 : i2.val = 2 * N.val - 1 - m.val := by omega
    have top : littleEndianLimbs s.val < 2 ^ (64 * i2.val + 64) := grow (by omega) h2
    step as ⟨high, hhigh⟩
    have limb := limb_top (by omega) top
    rw [← hhigh] at limb
    split
    · next set =>
      have nonzero := nonzero_of set
      step as ⟨s1, hs1⟩
      have cleared : littleEndianLimbs s1.val = littleEndianLimbs s.val ^^^ high.val * 2 ^ (64 * i2.val) := by
        rw [hs1, Array.set_val_eq, limbs_set_xor (by omega) high 0#u64 (by rw [← hhigh, Nat.xor_self]; rfl)]
      step as ⟨i3, hi3⟩
      have reach : 64 * i2.val - k < k := by
        have : 2 ^ (64 * i2.val) ≤ littleEndianLimbs s.val := by
          rcases Nat.lt_or_ge (littleEndianLimbs s.val) (2 ^ (64 * i2.val)) with lt | ge
          · exact absurd (limb.trans (Nat.div_eq_of_lt lt)) nonzero
          · exact ge
        have := (Nat.pow_lt_pow_iff_right (a := 2) (by decide)).mp (Nat.lt_of_le_of_lt this h1)
        omega
      have degree := field.degree
      step as ⟨i4, hi4⟩
      have inTable : i4.val < self.table.val.length := by rw [field.length]; omega
      step as ⟨row, hrow⟩
      apply spec_bind (add_row_spec contract self s1 0#usize (by simp; omega) high row)
      rintro s2 ⟨c, hc, isProduct⟩
      have remainder := field.table i4.val inTable
      rw [show k + i4.val = 64 * i2.val by omega] at remainder
      have rowEq : row.val = self.table.val[i4.val].val := by rw [hrow]
      rw [rowEq] at isProduct
      obtain ⟨_, fold1, fold2, fold3⟩ := fold_limb (by omega) h1 top limb nonzero remainder isProduct
      have result : littleEndianLimbs s2.val = littleEndianLimbs s.val ^^^ high.val * 2 ^ (64 * i2.val) ^^^ c := by
        rw [hc, cleared]; simp
      apply next
      rw [result]
      exact ⟨fold1, grow (by omega) fold2, fold3.trans h3⟩
    · next clear =>
      have zero := zero_of clear
      apply next
      refine ⟨h1, grow (Nat.le_max_left ..) ?_, h3⟩
      rw [zero] at limb
      have := (Nat.div_eq_zero_iff.mp limb.symm).resolve_left (Nat.pos_iff_ne_zero.mp (Nat.two_pow_pos _))
      rwa [show 2 * N.val - (m.val + 1) = i2.val by omega]

private theorem one_shift (n : Nat) (h : n < 64) : (1#u64).val <<< n % U64.size = 2 ^ n := by
  have size : U64.size = 2 ^ 64 := by simp [U64.size_eq]
  have one : (1#u64).val = 1 := rfl
  rw [size, one, Nat.shiftLeft_eq, Nat.one_mul]
  exact Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by decide) h)

theorem fold_bits_spec {self : Gf2 C N} {k r : Nat} (field : IsField self k r)
    (product : Std.Array U64 8#usize) (small : littleEndianLimbs product.val < 2 ^ (2 * k - 1))
    (few_bits : littleEndianLimbs product.val < 2 ^ (k + 63)) :
    Gf2.fold_bits inst self product ⦃ s => littleEndianLimbs s.val < 2 ^ k ∧
      Same.{0} k r (littleEndianLimbs s.val) (littleEndianLimbs product.val) ⦄ := by
  have few := field.few
  have most := field.most
  have degree := field.degree
  unfold Gf2.fold_bits
  refine Kernel.range_spec (f := fun iter s => Gf2.fold_bits_loop iter self s)
    (fun iter s => by rw [Gf2.fold_bits_loop]; rfl)
    (fun m s => littleEndianLimbs s.val < 2 ^ (2 * k - 1) ∧ littleEndianLimbs s.val < 2 ^ (k + 63 - m) ∧
      Same.{0} k r (littleEndianLimbs s.val) (littleEndianLimbs product.val)) 63#usize ?_ ?_ _
    0#usize product rfl (by simp) ⟨small, few_bits, Same.refl k r _⟩
  · rintro s ⟨_, h2, h3⟩
    exact (spec_ok _).mpr ⟨h2, h3⟩
  · rintro m rest s inside ⟨h1, h2, h3⟩ next
    have hs : s.val.length = 8 := s.property
    have inside : m.val < 63 := inside
    step as ⟨i, hi⟩
    step as ⟨j, hj⟩
    step as ⟨i1, hi1⟩
    step as ⟨i2, hi2⟩
    step as ⟨i3, hi3⟩
    step as ⟨i4, hi4⟩
    simp only [lift, bind_ok]
    have at_j : j.val = k + 62 - m.val := by omega
    have top : littleEndianLimbs s.val < 2 ^ (j.val + 1) := by rwa [show j.val + 1 = k + 63 - m.val by omega]
    have bit : (littleEndianLimbs s.val).testBit j.val = decide ((i4 &&& 1#u64).val = 1) := by
      have limb := limbs_bit s.val j.val (by omega)
      have same : s.val[j.val / 64]'(by omega) = i2 := by rw [hi2]; congr 1; omega
      rw [limb, same, Nat.testBit_eq_decide_div_mod_eq, UScalar.val_and, hi4, Nat.shiftRight_eq_div_pow, hi3]
      congr 2
      exact (Nat.and_one_is_mod _).symm
    split
    · next set =>
      have set : (i4 &&& 1#u64).val = 1 := by rw [set]; rfl
      rw [set, decide_eq_true rfl] at bit
      step as ⟨i6, hi6⟩
      step as ⟨i7, hi7⟩
      step as ⟨s1, hs1⟩
      have one : i6.val = 2 ^ (j.val % 64) := by
        rw [hi6, hi3]; exact one_shift _ (Nat.mod_lt _ (by decide))
      have cleared : littleEndianLimbs s1.val = littleEndianLimbs s.val ^^^ 2 ^ j.val := by
        rw [hs1, Array.set_val_eq, limbs_set_xor (by omega) i6 (i7 ^^^ i6) (by rw [UScalar.val_xor, hi7]), one, ← Nat.pow_add,
          show j.val % 64 + 64 * i1.val = j.val by omega]
      have reach : j.val < 2 * k - 1 := by
        rcases Nat.lt_or_ge j.val (2 * k - 1) with lt | ge
        · exact lt
        · exact absurd ((testBit_large h1 ge).symm.trans bit) Bool.false_ne_true
      step as ⟨i9, hi9⟩
      have inTable : i9.val < self.table.val.length := by rw [field.length]; omega
      step as ⟨row, hrow⟩
      apply spec_bind (add_remainder_spec (by omega) s1 row)
      intro s2 hs2
      have remainder := field.table i9.val inTable
      rw [show k + i9.val = j.val by omega] at remainder
      obtain ⟨_, fold1, fold2, fold3⟩ := fold_bit (by omega) h1 top bit remainder
      have result : littleEndianLimbs s2.val =
          littleEndianLimbs s.val ^^^ 2 ^ j.val ^^^ littleEndianLimbs self.table.val[i9.val].val := by
        rw [hs2, cleared, hrow]
      apply next
      rw [result]
      exact ⟨fold1, by rwa [show k + 63 - (m.val + 1) = j.val by omega], fold3.trans h3⟩
    · next clear =>
      have clear : ¬(i4 &&& 1#u64).val = 1 := fun h => clear (UScalar.eq_of_val_eq (h.trans (by simp)))
      rw [decide_eq_false clear] at bit
      apply next
      refine ⟨h1, ?_, h3⟩
      rw [show k + 63 - (m.val + 1) = j.val by omega]
      apply Nat.lt_pow_two_of_testBit
      intro n le
      rcases Nat.lt_or_eq_of_le le with lt | rfl
      · exact testBit_large top lt
      · exact bit

theorem reduce_spec (contract : Multiplies inst) {self : Gf2 C N} {k r : Nat} (field : IsField self k r)
    (sum : Std.Array U64 8#usize) (small : littleEndianLimbs sum.val < 2 ^ (2 * k - 1)) :
    Gf2.reduce inst self sum ⦃ a => littleEndianLimbs a.val < 2 ^ k ∧
      Same.{0} k r (littleEndianLimbs a.val) (littleEndianLimbs sum.val) ⦄ := by
  have few := field.few
  unfold Gf2.reduce
  apply spec_bind (fold_limbs_spec contract field sum small)
  rintro s1 ⟨small1, bits1, same1⟩
  apply spec_bind (fold_bits_spec (inst := inst) field s1 small1 bits1)
  rintro s2 ⟨small2, same2⟩
  have hs : s2.val.length = 8 := s2.property
  refine Kernel.range_spec (f := fun iter a => Gf2.reduce_loop iter s2 a) (fun iter a => by rw [Gf2.reduce_loop]; rfl)
    (fun m a => a.val.take m = s2.val.take m) N ?_ ?_ _
    0#usize _ rfl (by simp) (by simp)
  · intro a h
    have length : a.val.length = N.val := a.property
    have all : a.val = s2.val.take N.val := by rw [← h, ← length, List.take_length]
    have value : littleEndianLimbs a.val = littleEndianLimbs s2.val := by
      rw [all, limbs_mod _ _ (by omega)]
      exact Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le small2 (Nat.pow_le_pow_right (by decide) field.below))
    rw [spec_ok, value]
    exact ⟨small2, same2.trans same1⟩
  · intro m rest a inside inv next
    have length : a.val.length = N.val := a.property
    step as ⟨w, hw⟩
    step as ⟨a', ha'⟩
    apply next
    rw [ha', Array.set_val_eq, List.take_succ_eq_append_getElem (by simp; omega),
      List.take_succ_eq_append_getElem (by omega : m.val < s2.val.length), List.take_set_of_le (Nat.le_refl _), inv, hw]
    simp

end FieldTowerVerification.Binary

#print axioms FieldTowerVerification.Binary.reduce_spec
