import KernelLoops
import NativeCodec
import BinaryFields

/-! The loops of `src/binary.rs`, on the integers with the bits of the limbs. -/

namespace FieldTowerVerification.Binary

open Aeneas Aeneas.Std Aeneas.Std.WP
open FieldTower.binary BinaryFields

/-! ## Limbs -/

theorem limb_lt (x : U64) : x.val < 2 ^ 64 := by scalar_tac

theorem xor_pair {a b s : Nat} (ha : a < 2 ^ s) (hb : b < 2 ^ s) (c d : Nat) :
    (a + 2 ^ s * c) ^^^ (b + 2 ^ s * d) = (a ^^^ b) + 2 ^ s * (c ^^^ d) := by
  rw [Nat.mul_comm, Nat.mul_comm _ d, Nat.mul_comm _ (c ^^^ d), ← xor_join ha, ← xor_join hb, ← xor_join (xor_lt ha hb),
    xor_mul]
  ac_rfl

theorem limbs_lt (xs : List U64) : littleEndianLimbs xs < 2 ^ (64 * xs.length) := by
  induction xs with
  | nil => decide
  | cons x xs ih =>
    rw [littleEndianLimbs, List.length_cons, Nat.mul_succ, Nat.pow_add]
    have := limb_lt x
    generalize 2 ^ (64 * xs.length) = m at *
    omega

theorem limbs_set_xor {xs : List U64} {i : Nat} (h : i < xs.length) (w v : U64) (hv : v.val = xs[i].val ^^^ w.val) :
    littleEndianLimbs (xs.set i v) = littleEndianLimbs xs ^^^ w.val * 2 ^ (64 * i) := by
  induction xs generalizing i with
  | nil => simp at h
  | cons x xs ih =>
    cases i with
    | zero =>
      simp only [List.getElem_cons_zero] at hv
      have := xor_pair (limb_lt x) (limb_lt w) (littleEndianLimbs xs) 0
      simpa [littleEndianLimbs, hv] using this.symm
    | succ i =>
      simp only [List.getElem_cons_succ] at hv
      have pair := xor_pair (limb_lt x) (Nat.two_pow_pos 64) (littleEndianLimbs xs) (w.val * 2 ^ (64 * i))
      have power : w.val * 2 ^ (64 * (i + 1)) = 2 ^ 64 * (w.val * 2 ^ (64 * i)) := by
        rw [Nat.mul_succ, Nat.add_comm, Nat.pow_add, Nat.mul_left_comm]
      rw [Nat.xor_zero, Nat.zero_add] at pair
      rw [List.set_cons_succ, littleEndianLimbs, littleEndianLimbs, ih (by simpa using h) hv, power, ← pair]

theorem limbs_take {xs : List U64} {i : Nat} (h : i < xs.length) :
    littleEndianLimbs (xs.take (i + 1)) = littleEndianLimbs (xs.take i) + xs[i].val * 2 ^ (64 * i) := by
  induction xs generalizing i with
  | nil => simp at h
  | cons x xs ih =>
    cases i with
    | zero => simp [littleEndianLimbs]
    | succ i =>
      rw [List.take_succ_cons, List.take_succ_cons, littleEndianLimbs, littleEndianLimbs, ih (by simpa using h),
        List.getElem_cons_succ, Nat.mul_add, Nat.mul_succ, Nat.add_comm (64 * i), Nat.pow_add]
      rw [← Nat.add_assoc, Nat.mul_left_comm]

theorem limbs_split (xs : List U64) (i : Nat) (h : i ≤ xs.length) :
    littleEndianLimbs xs = littleEndianLimbs (xs.take i) + littleEndianLimbs (xs.drop i) * 2 ^ (64 * i) := by
  induction xs generalizing i with
  | nil => simp [littleEndianLimbs]
  | cons x xs ih =>
    cases i with
    | zero => simp [littleEndianLimbs]
    | succ i =>
      rw [List.take_succ_cons, List.drop_succ_cons, littleEndianLimbs, littleEndianLimbs, ih i (by simpa using h),
        Nat.mul_add, Nat.mul_succ, Nat.add_comm (64 * i), Nat.pow_add, ← Nat.add_assoc, Nat.mul_left_comm]

theorem limbs_take_lt (xs : List U64) (i : Nat) : littleEndianLimbs (xs.take i) < 2 ^ (64 * i) :=
  Nat.lt_of_lt_of_le (limbs_lt _) (Nat.pow_le_pow_right (by decide) (by rw [List.length_take]; omega))

theorem limbs_mod (xs : List U64) (i : Nat) (h : i ≤ xs.length) :
    littleEndianLimbs (xs.take i) = littleEndianLimbs xs % 2 ^ (64 * i) := by
  rw [limbs_split xs i h, Nat.add_mul_mod_self_right, Nat.mod_eq_of_lt (limbs_take_lt xs i)]

theorem limbs_div (xs : List U64) (i : Nat) (h : i ≤ xs.length) :
    littleEndianLimbs xs / 2 ^ (64 * i) = littleEndianLimbs (xs.drop i) := by
  rw [limbs_split xs i h, Nat.add_mul_div_right _ _ (Nat.two_pow_pos _), Nat.div_eq_of_lt (limbs_take_lt xs i),
    Nat.zero_add]

theorem limbs_bit (xs : List U64) (j : Nat) (h : j / 64 < xs.length) :
    (littleEndianLimbs xs).testBit j = xs[j / 64].val.testBit (j % 64) := by
  have div := limbs_div xs (j / 64) (by omega)
  rw [List.drop_eq_getElem_cons h, littleEndianLimbs] at div
  have : (littleEndianLimbs xs / 2 ^ (64 * (j / 64))).testBit (j % 64) = xs[j / 64].val.testBit (j % 64) := by
    rw [div, Nat.add_comm, Nat.testBit_two_pow_mul_add _ (limb_lt _), ite_eq_left (Nat.mod_lt _ (by decide))]
  rw [← this, Nat.testBit_div_two_pow, Nat.mod_add_div]

/-- The limb at `i`, if the limbs above are zero. -/
theorem limb_top {xs : List U64} {i : Nat} (h : i < xs.length) (small : littleEndianLimbs xs < 2 ^ (64 * i + 64)) :
    xs[i].val = littleEndianLimbs xs / 2 ^ (64 * i) := by
  have div := limbs_div xs i (by omega)
  rw [List.drop_eq_getElem_cons h, littleEndianLimbs] at div
  have : littleEndianLimbs xs / 2 ^ (64 * i) < 2 ^ 64 := Nat.div_lt_of_lt_mul (by rwa [← Nat.pow_add])
  have zero : littleEndianLimbs (xs.drop (i + 1)) = 0 := by omega
  rw [div, zero]; omega

theorem limbs_replicate (n : Nat) : littleEndianLimbs (List.replicate n 0#u64) = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => simp [List.replicate_succ, littleEndianLimbs, ih]

theorem limbs_injective {xs ys : List U64} (length : xs.length = ys.length)
    (same : littleEndianLimbs xs = littleEndianLimbs ys) : xs = ys := by
  induction xs generalizing ys with
  | nil => exact (List.length_eq_zero_iff.mp length.symm).symm
  | cons x xs ih =>
    cases ys with
    | nil => simp at length
    | cons y ys =>
      simp only [littleEndianLimbs] at same
      have := limb_lt x
      have := limb_lt y
      have head : x.val = y.val := by omega
      rw [UScalar.eq_of_val_eq head, ih (by simpa using length) (by omega)]

/-! ## The product of two limbs -/

/-- The contract of a multiplier. -/
def Multiplies {C : Type} (inst : CarrylessMul C) : Prop :=
  ∀ c a b, inst.clmul c a b ⦃ fun (lo, hi) => lo.val + 2 ^ 64 * hi.val = carryless 64 a.val b.val ⦄

theorem portable : Multiplies Portable.Insts.Field_towerBinaryCarrylessMul := by
  intro c a b
  unfold Portable.Insts.Field_towerBinaryCarrylessMul Portable.Insts.Field_towerBinaryCarrylessMul.clmul
  refine Kernel.range_spec
    (f := fun iter (s : U64 × U64) => Portable.Insts.Field_towerBinaryCarrylessMul.clmul_loop iter a b s.1 s.2)
    (fun iter s => by rw [Portable.Insts.Field_towerBinaryCarrylessMul.clmul_loop]; rfl)
    (fun i s => s.1.val + 2 ^ 64 * s.2.val = carryless i a.val b.val) 64#usize ?_ ?_ _ 0#usize (0#u64, 0#u64) rfl (by simp)
    (by simp [carryless])
  · intro s h; exact (spec_ok _).mpr h
  · rintro i rest ⟨lo, hi⟩ small inv next
    have small : i.val < 64 := small
    step as ⟨i1, h1⟩
    simp only [lift, bind_ok]
    have bit : (i1 &&& 1#u64).val = a.val / 2 ^ i.val % 2 := by
      rw [UScalar.val_and, h1, Nat.shiftRight_eq_div_pow]; exact Nat.and_one_is_mod _
    have test : a.val.testBit i.val = decide ((i1 &&& 1#u64).val = 1) := by rw [bit, Nat.testBit_eq_decide_div_mod_eq]
    split
    · next set =>
      have set : (i1 &&& 1#u64).val = 1 := by
        have : (i1 &&& 1#u64).val ≠ 0 := fun h => by
          rw [UScalar.eq_of_val_eq (h.trans (by simp : 0 = (0#u64).val))] at set; simp at set
        omega
      rw [set, decide_eq_true rfl] at test
      step as ⟨i3, h3⟩
      have low : i3.val = b.val * 2 ^ i.val % 2 ^ 64 := by
        rw [h3, Nat.shiftLeft_eq]; simp [U64.size_eq]
      have carry : b.val * 2 ^ i.val = i3.val + 2 ^ 64 * (b.val * 2 ^ i.val / 2 ^ 64) := by
        rw [low]; exact (Nat.mod_add_div _ _).symm
      have more : carryless (i.val + 1) a.val b.val = (lo.val ^^^ i3.val) + 2 ^ 64 * (hi.val ^^^ b.val * 2 ^ i.val / 2 ^ 64) := by
        rw [carryless, ← inv, test, ite_eq_left rfl, carry, xor_pair (limb_lt lo) (limb_lt i3), ← carry]
      split
      · next above =>
        have above : i.val ≠ 0 := fun h => by
          rw [UScalar.eq_of_val_eq (h.trans (by simp : 0 = (0#usize).val))] at above; simp at above
        step as ⟨i4, h4⟩
        step as ⟨i5, h5⟩
        refine next (lo ^^^ i3, hi ^^^ i5) ?_
        have : b.val * 2 ^ i.val / 2 ^ 64 = i5.val := by
          rw [h5, Nat.shiftRight_eq_div_pow, h4]
          have : 2 ^ 64 = 2 ^ (64 - i.val) * 2 ^ i.val := by rw [← Nat.pow_add]; congr 1; omega
          rw [this]; exact Nat.mul_div_mul_right _ _ (Nat.two_pow_pos _)
        rw [more, this]
        rfl
      · next zero =>
        have zero : i.val = 0 := by
          by_contra h
          exact zero (by simpa using fun e : i = 0#usize => h (by rw [e]; rfl))
        refine next (lo ^^^ i3, hi) ?_
        have : b.val * 2 ^ i.val / 2 ^ 64 = 0 := by
          rw [zero, Nat.pow_zero, Nat.mul_one]; exact Nat.div_eq_of_lt (limb_lt b)
        rw [more, this, Nat.xor_zero]
        rfl
    · next clear =>
      have clear : (i1 &&& 1#u64).val = 0 := by
        by_contra h
        exact clear (by simpa using fun e : i1 &&& 1#u64 = 0#u64 => h (by rw [e]; rfl))
      refine next (lo, hi) ?_
      rw [carryless, test, clear, ite_eq_right (by decide), Nat.xor_zero]
      exact inv

/-! ## Sums of limbs -/

private theorem more_limbs {xs : List U64} {m : Nat} (h : m < xs.length) (p : Nat) :
    p ^^^ littleEndianLimbs (xs.take m) ^^^ xs[m].val * 2 ^ (64 * m) = p ^^^ littleEndianLimbs (xs.take (m + 1)) := by
  rw [limbs_take h, ← xor_join (limbs_take_lt xs m), Nat.xor_assoc]

theorem add_limbs_spec {N : Usize} (sum other : Std.Array U64 N) :
    add_limbs sum other ⦃ s => littleEndianLimbs s.val = littleEndianLimbs sum.val ^^^ littleEndianLimbs other.val ⦄ := by
  have length : other.val.length = N.val := other.property
  unfold add_limbs
  refine Kernel.range_spec (f := fun iter s => add_limbs_loop iter s other) (fun iter s => by rw [add_limbs_loop]; rfl)
    (fun m s => littleEndianLimbs s.val = littleEndianLimbs sum.val ^^^ littleEndianLimbs (other.val.take m)) N ?_ ?_ _
    0#usize sum rfl (by simp) (by simp [littleEndianLimbs])
  · intro s h
    rw [← length, List.take_length] at h
    exact (spec_ok _).mpr h
  · intro m rest s small inv next
    have hs : s.val.length = N.val := s.property
    step as ⟨o, ho⟩
    step as ⟨p, hp⟩
    simp only [lift, bind_ok]
    step as ⟨s', h'⟩
    apply next
    rw [h', Array.set_val_eq, limbs_set_xor (by omega) o (p ^^^ o) (by rw [UScalar.val_xor, hp]), inv, ho,
      more_limbs (by omega)]

theorem add_remainder_spec {N : Usize} (few : N.val ≤ 8) (product : Std.Array U64 8#usize) (row : Std.Array U64 N) :
    add_remainder product row ⦃ s => littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ littleEndianLimbs row.val ⦄ := by
  have length : row.val.length = N.val := row.property
  unfold add_remainder
  refine Kernel.range_spec (f := fun iter s => add_remainder_loop iter s row) (fun iter s => by rw [add_remainder_loop]; rfl)
    (fun m s => littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ littleEndianLimbs (row.val.take m)) N ?_ ?_ _
    0#usize product rfl (by simp) (by simp [littleEndianLimbs])
  · intro s h
    rw [← length, List.take_length] at h
    exact (spec_ok _).mpr h
  · intro m rest s small inv next
    have hs : s.val.length = 8 := s.property
    step as ⟨o, ho⟩
    step as ⟨p, hp⟩
    simp only [lift, bind_ok]
    step as ⟨s', h'⟩
    apply next
    rw [h', Array.set_val_eq, limbs_set_xor (by omega) o (p ^^^ o) (by rw [UScalar.val_xor, hp]), inv, ho,
      more_limbs (by omega)]

/-! ## Products of limbs -/

variable {C : Type} {inst : CarrylessMul C}

theorem add_row_spec {N : Usize} (contract : Multiplies inst) (self : Gf2 C N) (product : Std.Array U64 8#usize)
    (shift : Usize) (fits : shift.val + N.val < 8) (a : U64) (row : Std.Array U64 N) :
    Gf2.add_row inst self product shift a row ⦃ s =>
      ∃ c, littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ c * 2 ^ (64 * shift.val) ∧
        IsProduct.{0} c a.val (littleEndianLimbs row.val) ⦄ := by
  have length : row.val.length = N.val := row.property
  unfold Gf2.add_row
  refine Kernel.range_spec (f := fun iter s => Gf2.add_row_loop inst iter self s shift a row)
    (fun iter s => by rw [Gf2.add_row_loop]; rfl)
    (fun m s => ∃ c, littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ c * 2 ^ (64 * shift.val) ∧
      IsProduct.{0} c a.val (littleEndianLimbs (row.val.take m))) N ?_ ?_ _
    0#usize product rfl (by simp) ⟨0, by simp, by simpa [littleEndianLimbs] using (IsProduct.none a.val).symm⟩
  · intro s h
    rw [← length, List.take_length] at h
    exact (spec_ok _).mpr h
  · rintro m rest s small ⟨c, inv, isProduct⟩ next
    have hs : s.val.length = 8 := s.property
    step as ⟨w, hw⟩
    apply spec_bind (contract self.clmul a w)
    rintro ⟨lo, hi⟩ joined
    have joined : lo.val + 2 ^ 64 * hi.val = carryless 64 a.val w.val := joined
    step as ⟨i1, h1⟩
    step as ⟨i2, h2⟩
    simp only [lift, bind_ok]
    step as ⟨s1, hs1⟩
    step as ⟨i4, h4⟩
    step as ⟨i5, h5⟩
    step as ⟨s2, hs2⟩
    have hs1' : s1.val.length = 8 := s1.property
    apply next
    refine ⟨c ^^^ carryless 64 a.val w.val * 2 ^ (64 * m.val), ?_, ?_⟩
    · rw [hs2, Array.set_val_eq, limbs_set_xor (by omega) hi (i5 ^^^ hi) (by rw [UScalar.val_xor, h5]), hs1,
        Array.set_val_eq, limbs_set_xor (by omega) lo (i2 ^^^ lo) (by rw [UScalar.val_xor, h2]), inv, ← joined, xor_mul,
        Nat.xor_assoc, Nat.xor_assoc]
      congr 2
      have pair := xor_join (limb_lt lo) hi.val
      rw [Nat.mul_comm (2 ^ 64), ← pair, xor_mul, xor_mul, Nat.mul_assoc, Nat.mul_assoc, Nat.mul_assoc, h4, h1]
      simp only [← Nat.pow_add]
      congr 3 <;> omega
    · rw [limbs_take (by omega), ← hw]
      exact (isProduct.symm.join (limbs_take_lt row.val m.val) (carryless_product (limb_lt a) w.val).symm).symm

theorem add_product_spec {N : Usize} (contract : Multiplies inst) (few : N.val ≤ 4) (self : Gf2 C N)
    (product : Std.Array U64 8#usize) (a b : Std.Array U64 N) :
    Gf2.add_product inst self product a b ⦃ s =>
      ∃ c, littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ c ∧
        IsProduct.{0} c (littleEndianLimbs a.val) (littleEndianLimbs b.val) ⦄ := by
  have length : a.val.length = N.val := a.property
  unfold Gf2.add_product
  refine Kernel.range_spec (f := fun iter s => Gf2.add_product_loop inst iter self s a b)
    (fun iter s => by rw [Gf2.add_product_loop]; rfl)
    (fun m s => ∃ c, littleEndianLimbs s.val = littleEndianLimbs product.val ^^^ c ∧
      IsProduct.{0} c (littleEndianLimbs (a.val.take m)) (littleEndianLimbs b.val)) N ?_ ?_ _
    0#usize product rfl (by simp) ⟨0, by simp, by simpa [littleEndianLimbs] using IsProduct.none _⟩
  · intro s h
    rw [← length, List.take_length] at h
    exact (spec_ok _).mpr h
  · rintro m rest s small ⟨c, inv, isProduct⟩ next
    step as ⟨w, hw⟩
    split
    · apply spec_bind (add_row_spec contract self s m (by omega) w b)
      rintro s' ⟨d, hd, rowProduct⟩
      apply next
      refine ⟨c ^^^ d * 2 ^ (64 * m.val), by rw [hd, inv, Nat.xor_assoc], ?_⟩
      rw [limbs_take (by omega), ← hw]
      exact isProduct.join (limbs_take_lt a.val m.val) rowProduct
    · next zero =>
      have zero : w.val = 0 := by
        by_contra h
        exact zero (by simpa using fun e : w = 0#u64 => h (by rw [e]; rfl))
      apply next
      refine ⟨c, inv, ?_⟩
      rw [limbs_take (by omega), ← hw, zero, Nat.zero_mul, Nat.add_zero]
      exact isProduct

end FieldTowerVerification.Binary

#print axioms FieldTowerVerification.Binary.portable
#print axioms FieldTowerVerification.Binary.add_product_spec
