import BinaryCodec
import BaseSpec
import EndToEnd

/-! `Gf2` as a coefficient backend: the laws of its ring, its constructor and its sums. -/

namespace FieldTowerVerification.Binary

open Aeneas Aeneas.Std Aeneas.Std.WP
open FieldTower.binary BinaryFields TowerSpec TowerSpec.Tower

attribute [local instance] Lean.Grind.Semiring.natCast Lean.Grind.Ring.intCast

variable {C : Type} {inst : CarrylessMul C} {N : Usize}

/-- The extracted `Base` implementation. -/
abbrev ops (N : Usize) (inst : CarrylessMul C) := Gf2.Insts.Field_towerBaseArrayU64N N inst

/-- The element of GF(2)[x] / (x ^ k + r(x)) with the bits of the limbs. -/
def repr (k r : Nat) (a : Std.Array U64 N) : (field k r).Element := element k r (littleEndianLimbs a.val)

/-- No bit at or above `x ^ k`. -/
def canonical (k : Nat) (a : Std.Array U64 N) : Prop := littleEndianLimbs a.val < 2 ^ k

theorem repr_injective {k r : Nat} {a b : Std.Array U64 N} (ha : canonical k a) (hb : canonical k b)
    (same : repr k r a = repr k r b) : a = b := by
  have ha' : a.val.length = N.val := a.property
  have hb' : b.val.length = N.val := b.property
  have value : littleEndianLimbs a.val = littleEndianLimbs b.val := element_injective (r := r) ha hb same
  have values : a.val = b.val := limbs_injective (ha'.trans hb'.symm) value
  exact (Std.Array.eq_iff a b).mpr values

/-! ## Arithmetic -/

section Laws

variable {base : Gf2 C N} {k r : Nat} (hb : IsField base k r)
include hb

theorem field_ok : (field k r).Valid := field_valid hb.two hb.most r

private theorem same_element {a : Nat} (ha : a < 2 ^ k) (e : (field k r).Element)
    (same : ∀ (V : Type) [Lean.Grind.CommRing V] (f : RingMap (Fin 2) V) (x : Nat → V), (1 : V) + 1 = 0 →
      x 0 ^ k = value (x 0) r → (field k r).Realizes f x → value (x 0) a = (field k r).eval f x e.val) :
    element k r a = e := element_eq hb.two hb.most hb.relation ha e same

theorem zero_law : (ops N inst).zero base ⦃ c => canonical k c ∧
    repr k r c = (field k r).scalarElement (field_ok hb) (Nat.cast 0) ⦄ := by
  have zero : littleEndianLimbs (Std.Array.repeat N 0#u64).val = 0 := by rw [Array.repeat_val]; exact limbs_replicate _
  refine (spec_ok _).mpr ⟨by rw [canonical, zero]; exact Nat.two_pow_pos k, ?_⟩
  rw [repr, zero]
  refine same_element hb (Nat.two_pow_pos k) _ fun V _ f x _ _ _ => ?_
  rw [eval_scalarElement, ← Lean.Grind.Semiring.ofNat_eq_natCast, f.map_zero, value_zero]

theorem add_law (a b : Std.Array U64 N) (ha : canonical k a) (hb' : canonical k b) :
    (ops N inst).add base a b ⦃ c => canonical k c ∧ repr k r c = (field k r).addElement (repr k r a) (repr k r b) ⦄ := by
  apply spec_mono (add_limbs_spec a b)
  intro c hc
  have small : canonical k c := by rw [canonical, hc]; exact xor_lt ha hb'
  refine ⟨small, ?_⟩
  refine same_element hb small _ fun V _ f x two _ _ => ?_
  rw [eval_addElement, repr, repr, eval_element f x ha, eval_element f x hb', hc, value_xor two]

theorem sub_law (a b : Std.Array U64 N) (ha : canonical k a) (hb' : canonical k b) :
    (ops N inst).sub base a b ⦃ c => canonical k c ∧ repr k r c = (field k r).subElement (repr k r a) (repr k r b) ⦄ := by
  apply spec_mono (add_limbs_spec a b)
  intro c hc
  have small : canonical k c := by rw [canonical, hc]; exact xor_lt ha hb'
  refine ⟨small, ?_⟩
  refine same_element hb small _ fun V _ f x two _ _ => ?_
  rw [eval_subElement, repr, repr, eval_element f x ha, eval_element f x hb', hc, value_xor two]
  grind

/-- A sum of products before the reduction. -/
structure IsSum (k r : Nat) (sum : Std.Array U64 8#usize) (e : (field k r).Element) : Prop where
  small : littleEndianLimbs sum.val < 2 ^ (2 * k - 1)
  eval : ∀ (V : Type) [Lean.Grind.CommRing V] (f : RingMap (Fin 2) V) (x : Nat → V), (field k r).Realizes f x →
    value (x 0) (littleEndianLimbs sum.val) = (field k r).eval f x e.val

theorem sum_zero : IsSum k r (Std.Array.repeat 8#usize 0#u64) ((field k r).scalarElement (field_ok hb) (Nat.cast 0)) := by
  have zero : littleEndianLimbs (Std.Array.repeat 8#usize 0#u64).val = 0 := by rw [Array.repeat_val]; exact limbs_replicate _
  refine ⟨by rw [zero]; exact Nat.two_pow_pos _, fun V _ f x _ => ?_⟩
  rw [zero, eval_scalarElement, ← Lean.Grind.Semiring.ofNat_eq_natCast, f.map_zero, value_zero]

/-- `add_product` adds a product to a sum. -/
theorem add_product_law (contract : Multiplies inst) (sum : Std.Array U64 8#usize) (e : (field k r).Element)
    (hs : IsSum k r sum e) (a b : Std.Array U64 N) (ha : canonical k a) (hb' : canonical k b) :
    Gf2.add_product inst base sum a b ⦃ sum' =>
      IsSum k r sum' ((field k r).addElement e ((field k r).multiply (field_ok hb) (repr k r a) (repr k r b))) ⦄ := by
  have two := hb.two
  apply spec_mono (add_product_spec contract hb.few base sum a b)
  rintro sum' ⟨c, hc, isProduct⟩
  have small : c < 2 ^ (2 * k - 1) := by
    have := isProduct.lt (k - 1) k (by rw [show k - 1 + 1 = k by omega]; exact ha) hb'
    rwa [show 2 * k - 1 = k - 1 + k by omega]
  refine ⟨by rw [hc]; exact xor_lt hs.small small, fun V _ f x model => ?_⟩
  rw [eval_addElement, eval_multiply _ _ _ _ f x model, repr, repr, eval_element f x ha, eval_element f x hb', hc,
    value_xor (two_zero f), hs.eval V f x model, isProduct.eval V (x 0) (two_zero f)]

/-- `reduce` returns the element of a sum. -/
theorem reduce_law (contract : Multiplies inst) (sum : Std.Array U64 8#usize) (e : (field k r).Element) (hs : IsSum k r sum e) :
    Gf2.reduce inst base sum ⦃ c => canonical k c ∧ repr k r c = e ⦄ := by
  apply spec_mono (reduce_spec contract hb sum hs.small)
  rintro c ⟨small, same⟩
  refine ⟨small, same_element hb small _ fun V _ f x two relation model => ?_⟩
  rw [same V (x 0) two relation, hs.eval V f x model]

theorem mul_law (contract : Multiplies inst) (a b : Std.Array U64 N) (ha : canonical k a) (hb' : canonical k b) :
    (ops N inst).mul base a b ⦃ c => canonical k c ∧
      repr k r c = (field k r).multiply (field_ok hb) (repr k r a) (repr k r b) ⦄ := by
  change Gf2.Insts.Field_towerBaseArrayU64N.mul inst base a b ⦃ _ ⦄
  unfold Gf2.Insts.Field_towerBaseArrayU64N.mul
  apply spec_bind (add_product_law hb contract _ _ (sum_zero hb) a b ha hb')
  intro sum hs
  apply spec_mono (reduce_law hb contract sum _ hs)
  rintro c ⟨small, eq⟩
  refine ⟨small, eq.trans ?_⟩
  apply element_ext _ (field_ok hb)
  intro V _ f x model
  rw [eval_addElement, eval_scalarElement, ← Lean.Grind.Semiring.ofNat_eq_natCast, f.map_zero]
  grind

/-- **Any number of products, added without a reduction and reduced once, gives the sum of the products.** -/
theorem sum_of_products (contract : Multiplies inst) (pairs : List (Std.Array U64 N × Std.Array U64 N))
    (small : ∀ p ∈ pairs, canonical k p.1 ∧ canonical k p.2) :
    (do
      let sum ← pairs.foldlM (fun sum p => Gf2.add_product inst base sum p.1 p.2) (Std.Array.repeat 8#usize 0#u64)
      Gf2.reduce inst base sum) ⦃ c => canonical k c ∧ repr k r c =
        pairs.foldl (fun e p => (field k r).addElement e ((field k r).multiply (field_ok hb) (repr k r p.1) (repr k r p.2)))
          ((field k r).scalarElement (field_ok hb) (Nat.cast 0)) ⦄ := by
  have added (sum : Std.Array U64 8#usize) (e : (field k r).Element) (hs : IsSum k r sum e) :
      pairs.foldlM (fun sum p => Gf2.add_product inst base sum p.1 p.2) sum ⦃ sum' => IsSum k r sum'
        (pairs.foldl (fun e p => (field k r).addElement e ((field k r).multiply (field_ok hb) (repr k r p.1) (repr k r p.2))) e) ⦄ := by
    induction pairs generalizing sum e with
    | nil => exact (spec_ok _).mpr hs
    | cons p pairs ih =>
      have ⟨first, second⟩ := small p (List.mem_cons_self ..)
      rw [List.foldlM_cons, List.foldl_cons]
      apply spec_bind (add_product_law hb contract sum e hs p.1 p.2 first second)
      intro sum' hs'
      exact ih (fun q member => small q (List.mem_cons_of_mem _ member)) sum' _ hs'
  apply spec_bind (added _ _ (sum_zero hb))
  intro sum hs
  exact reduce_law hb contract sum _ hs

end Laws

private theorem ne_all (xs ys : List U64) (length : xs.length = ys.length) :
    List.allM (fun (p : U64 × U64) => do let b ← core.cmp.PartialEqU64.ne p.1 p.2; Result.ok (decide ¬b = true))
      (List.zip xs ys) = Result.ok (decide (xs = ys)) := by
  induction xs generalizing ys with
  | nil => cases ys with
    | nil => rfl
    | cons => simp at length
  | cons x xs ih => cases ys with
    | nil => simp at length
    | cons y ys =>
      have ih := ih ys (by simpa using length)
      rw [List.zip_cons_cons, List.allM]
      by_cases same : x = y
      · subst same
        simpa [core.cmp.PartialEqU64] using ih
      · simp [same]; rfl

theorem ne_law (a b : Std.Array U64 N) : (ops N inst).corecmpPartialEqInst.ne a b = Result.ok (decide (a ≠ b)) := by
  have ha : a.val.length = N.val := a.property
  have hb : b.val.length = N.val := b.property
  change core.array.equality.PartialEqArray.ne core.cmp.PartialEqU64 a b = _
  unfold core.array.equality.PartialEqArray.ne core.array.equality.PartialEqArray.eq
  rw [ite_eq_left (by simp)]
  have all := ne_all a.val b.val (ha.trans hb.symm)
  refine Eq.trans (congrArg (· >>= fun b => Result.ok (decide ¬b = true)) all) ?_
  have same : a.val = b.val ↔ a = b := (Std.Array.eq_iff a b).symm
  simp [same]

/-- **The extracted field is the ring of polynomials over GF(2) modulo `x ^ k + r(x)`.** -/
theorem arithmetic_laws (contract : Multiplies inst) {base : Gf2 C N} {k r : Nat} (hb : IsField base k r) :
    letI := (field k r).elementRing (field_ok hb)
    CanonicalArithmetic (ops N inst) base (repr k r) (canonical k) :=
  letI := (field k r).elementRing (field_ok hb)
  { zero := zero_law hb
    add := add_law hb
    sub := sub_law hb
    mul := mul_law hb contract
    add_mul := fun sum a b hs ha hb' => by
      change FieldTower.Base.add_mul.default (ops N inst) base sum a b ⦃ _ ⦄
      unfold FieldTower.Base.add_mul.default
      apply spec_bind (mul_law hb contract a b ha hb')
      rintro p ⟨small, eq⟩
      apply spec_mono (add_law hb sum p hs small)
      rintro c ⟨small', eq'⟩
      exact ⟨small', by rw [eq', eq]; rfl⟩
    clone := fun a ha => by
      apply spec_mono (core.array.CloneArray.clone_spec core.clone.CloneU64 a (fun _ _ => rfl))
      rintro c rfl
      exact ⟨ha, rfl⟩
    ne := fun a b ha hb' => by
      rw [ne_law, spec_ok]
      exact decide_eq_decide.mpr (not_congr ⟨fun h => by rw [h], repr_injective ha hb'⟩) }

/-! ## Bytes -/

/-- The integer with the bits of an element. -/
noncomputable def number {k r : Nat} (e : (field k r).Element) : Nat := (element_surjective e).choose

theorem number_lt {k r : Nat} (e : (field k r).Element) : number e < 2 ^ k := (element_surjective e).choose_spec.1

theorem element_number {k r : Nat} (e : (field k r).Element) : element k r (number e) = e :=
  (element_surjective e).choose_spec.2

theorem number_element {k r a : Nat} (ha : a < 2 ^ k) : number (element k r a) = a :=
  element_injective (number_lt _) ha (element_number _)

/-- Bytes with the lowest bits first. A bit at or above `x ^ k` is an error. -/
noncomputable def codec (k r : Nat) (h : 2 ≤ k) : CoefficientCodec (field k r).Element where
  width := (k + 7) / 8
  width_pos := by omega
  decodeCoeff bytes := if littleEndianValue bytes < 2 ^ k then some (element k r (littleEndianValue bytes)) else none
  encodeCoeff e := littleEndianBytes ((k + 7) / 8) (number e)
  encode_length e := littleEndianBytes_length _ _
  canonical bytes e length := by
    have fits : 2 ^ k ≤ 256 ^ ((k + 7) / 8) := by
      rw [byte_power]; exact Nat.pow_le_pow_right (by decide) (by omega)
    constructor
    · intro decoded
      split at decoded
      · next small =>
        rw [← Option.some.inj decoded, number_element small, ← length, littleEndianBytes_value]
      · contradiction
    · rintro rfl
      rw [littleEndianValue_bytes (Nat.lt_of_lt_of_le (number_lt e) fits), ite_eq_left (number_lt e), element_number]

theorem codec_laws {base : Gf2 C N} {k r : Nat} (hb : IsField base k r) :
    CanonicalCodec (ops N inst) base (repr k r) (codec k r hb.two) (canonical k) where
  width := (spec_ok _).mpr hb.width
  decode bytes length := by
    have length : bytes.val.length = (k + 7) / 8 := length
    have above := hb.above
    have below := hb.below
    change Gf2.Insts.Field_towerBaseArrayU64N.decode inst base bytes ⦃ _ ⦄
    unfold Gf2.Insts.Field_towerBaseArrayU64N.decode
    dsimp only
    split
    · next different =>
      have : Slice.len bytes = base.width := by
        apply UScalar.eq_of_val_eq; rw [hb.width, ← length]; simp
      simp [this] at different
    apply spec_bind (overflows_spec base.k bytes (by rw [hb.degree]; exact length))
    rintro over rfl
    rw [hb.degree]
    split
    · next large =>
      have large : 2 ^ k ≤ littleEndianValue bytes.val := by simpa using large
      refine (spec_ok _).mpr ⟨by simp, ?_⟩
      exact (ite_eq_right (by omega)).symm
    · next small =>
      have small : littleEndianValue bytes.val < 2 ^ k := by simpa using small
      apply spec_bind (limbs_from_bytes_spec hb.few bytes (by omega) (by omega))
      intro a ha
      refine (spec_ok _).mpr ⟨?_, ?_⟩
      · rintro _ ⟨rfl⟩; rw [canonical, ha]; exact small
      · rw [Option.map_some, repr, ha]; exact (ite_eq_left small).symm
  encode a out ha capacity := by
    apply spec_mono (encode_spec (inst := inst) hb a out capacity)
    intro longer h
    rw [h, repr]
    change _ = _ ++ littleEndianBytes _ (number _)
    rw [number_element ha]

/-! ## The constructor -/

private theorem times_x_loop_spec (current next : Std.Array U64 N) :
    times_x_loop { start := 0#usize, «end» := N } current next 0#u64 ⦃ s =>
      littleEndianLimbs s.1.val + s.2.val * 2 ^ (64 * N.val) = 2 * littleEndianLimbs current.val ∧ s.2.val < 2 ⦄ := by
  have length : current.val.length = N.val := current.property
  refine Kernel.range_spec (f := fun iter (s : Std.Array U64 N × U64) => times_x_loop iter current s.1 s.2)
    (fun iter s => by rw [times_x_loop]; rfl)
    (fun m s => littleEndianLimbs (s.1.val.take m) + s.2.val * 2 ^ (64 * m) = 2 * littleEndianLimbs (current.val.take m) ∧
      s.2.val < 2) N ?_ ?_ _ 0#usize (next, 0#u64) rfl (by simp) (by simp [littleEndianLimbs])
  · rintro ⟨a, carry⟩ ⟨h, small⟩
    have ha : a.val.length = N.val := a.property
    simp only at h
    rw [← ha, List.take_length, ha, ← length, List.take_length, length] at h
    exact (spec_ok _).mpr ⟨h, small⟩
  · rintro m rest ⟨a, carry⟩ inside ⟨inv, small⟩ next
    have ha : a.val.length = N.val := a.property
    simp only at inv small
    step as ⟨w, hw⟩
    step as ⟨i1, hi1⟩
    simp only [lift, bind_ok]
    step as ⟨a', ha'⟩
    step as ⟨carry', hc'⟩
    have word := limb_lt w
    have low : i1.val = 2 * w.val % 2 ^ 64 := by
      have size : U64.size = 2 ^ 64 := by simp [U64.size_eq]
      rw [hi1, size, Nat.shiftLeft_eq, Nat.pow_one, Nat.mul_comm]
    have joined : (i1 ||| carry).val = 2 * w.val % 2 ^ 64 + carry.val := by
      have even : 2 * w.val % 2 ^ 64 = 2 ^ 1 * (w.val % 2 ^ 63) := by omega
      rw [UScalar.val_or, low, even, Nat.two_pow_add_eq_or_of_lt (by simpa using small)]
    have high : carry'.val = w.val / 2 ^ 63 := by rw [hc', Nat.shiftRight_eq_div_pow]
    refine next (a', carry') ⟨?_, by change carry'.val < 2; omega⟩
    simp only
    rw [ha', Array.set_val_eq, limbs_take (by rw [List.length_set]; omega), List.getElem_set_self,
      List.take_set_of_le (Nat.le_refl _), limbs_take (by omega), ← hw, joined, high,
      show 64 * (m.val + 1) = 64 * m.val + 64 by omega, Nat.pow_add]
    generalize 2 ^ (64 * m.val) = p at inv ⊢
    generalize littleEndianLimbs (a.val.take m.val) = l at inv ⊢
    generalize littleEndianLimbs (current.val.take m.val) = c at inv ⊢
    have split : 2 * w.val = 2 * w.val % 2 ^ 64 + 2 ^ 64 * (w.val / 2 ^ 63) := by omega
    calc l + (2 * w.val % 2 ^ 64 + carry.val) * p + w.val / 2 ^ 63 * (p * 2 ^ 64)
        = l + carry.val * p + (2 * w.val % 2 ^ 64 + 2 ^ 64 * (w.val / 2 ^ 63)) * p := by ring
      _ = 2 * c + 2 * w.val * p := by rw [← split, inv]
      _ = 2 * (c + w.val * p) := by ring

theorem times_x_spec {k : Usize} {r j : Nat} (above : 64 * N.val < k.val + 64) (below : k.val ≤ 64 * N.val)
    (rs current : Std.Array U64 N) (hr : littleEndianLimbs rs.val = r) (small : r < 2 ^ k.val)
    (hc : IsRemainder.{0} k.val r j (littleEndianLimbs current.val)) :
    times_x k rs current ⦃ next => IsRemainder.{0} k.val r (j + 1) (littleEndianLimbs next.val) ⦄ := by
  have following := hc.next small
  have double : 2 * littleEndianLimbs current.val < 2 ^ (k.val + 1) := by have := hc.lt; rw [Nat.pow_succ]; omega
  have size : U64.size = 2 ^ 64 := by simp [U64.size_eq]
  unfold times_x
  apply spec_bind (times_x_loop_spec current _)
  rintro ⟨shifted, carry⟩ ⟨joined, carry_small⟩
  simp only at joined carry_small
  generalize 2 * littleEndianLimbs current.val = d at following double joined
  have hs : shifted.val.length = N.val := shifted.property
  step as ⟨i, hi⟩
  apply spec_bind (Pₘ := fun (s : Std.Array U64 N × U64) =>
    littleEndianLimbs s.1.val = (if d.testBit k.val then d ^^^ 2 ^ k.val else d) ∧
      s.2.val = if d.testBit k.val then 1 else 0)
  · split
    · next partly =>
      have partly : i.val ≠ 0 := fun h => by
        rw [UScalar.eq_of_val_eq (h.trans (by simp : 0 = (0#usize).val))] at partly; simp at partly
      have none : carry.val = 0 := by
        by_contra h
        have one : carry.val = 1 := by omega
        have : 2 ^ (k.val + 1) ≤ 2 ^ (64 * N.val) := Nat.pow_le_pow_right (by decide) (by omega)
        rw [one] at joined; omega
      rw [none, Nat.zero_mul, Nat.add_zero] at joined
      step as ⟨i1, hi1⟩
      step as ⟨i2, hi2⟩
      step as ⟨i3, hi3⟩
      simp only [lift, bind_ok]
      have bit : (i3 &&& 1#u64).val = if d.testBit k.val then 1 else 0 := by
        have limb := limbs_bit shifted.val k.val (by omega)
        have same : shifted.val[k.val / 64]'(by omega) = i2 := by rw [hi2]; congr 1; omega
        rw [joined, same, Nat.testBit_eq_decide_div_mod_eq (x := i2.val)] at limb
        have value : (i3 &&& 1#u64).val = i2.val / 2 ^ (k.val % 64) % 2 := by
          rw [UScalar.val_and, hi3, Nat.shiftRight_eq_div_pow, hi]; exact Nat.and_one_is_mod _
        rw [limb, value]
        have := Nat.mod_two_eq_zero_or_one (i2.val / 2 ^ (k.val % 64))
        rcases this with h | h <;> rw [h] <;> rfl
      generalize i3 &&& 1#u64 = top at bit ⊢
      step as ⟨i4, hi4⟩
      step as ⟨i5, hi5⟩
      step as ⟨a, ha⟩
      refine ⟨?_, bit⟩
      have moved : i4.val * 2 ^ (64 * i1.val) = if d.testBit k.val then 2 ^ k.val else 0 := by
        rw [hi4, size, bit]
        split
        · rw [Nat.shiftLeft_eq, Nat.one_mul, Nat.mod_eq_of_lt (Nat.pow_lt_pow_right (by decide) (by omega)), ← Nat.pow_add,
            show i.val + 64 * i1.val = k.val by omega]
        · simp
      rw [ha, Array.set_val_eq, limbs_set_xor (by omega) i4 (i5 ^^^ i4) (by rw [UScalar.val_xor, hi5]), joined, moved]
      split
      · rfl
      · exact Nat.xor_zero _
    · next whole =>
      have whole : i.val = 0 := by
        by_contra h
        exact whole (by simpa using fun e : i = 0#usize => h (by rw [e]; rfl))
      have full : 64 * N.val = k.val := by omega
      have low := limbs_lt shifted.val
      rw [hs, full] at low
      rw [full] at joined
      have top : d / 2 ^ k.val = carry.val := by
        rw [← joined, Nat.add_mul_div_right _ _ (Nat.two_pow_pos _), Nat.div_eq_of_lt low, Nat.zero_add]
      have bit : d.testBit k.val = decide (carry.val = 1) := by
        rw [Nat.testBit_eq_decide_div_mod_eq, top, Nat.mod_eq_of_lt carry_small]
      refine (spec_ok _).mpr ⟨?_, ?_⟩
      · simp only
        rw [bit]
        by_cases one : carry.val = 1
        · rw [one, Nat.one_mul] at joined
          have := xor_join low 1
          rw [Nat.one_mul, joined] at this
          rw [decide_eq_true one, ite_eq_left rfl, ← this, Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]
        · have : carry.val = 0 := by omega
          rw [this, Nat.zero_mul, Nat.add_zero] at joined
          rw [decide_eq_false one]; exact joined
      · simp only
        rw [bit]
        by_cases one : carry.val = 1
        · rw [decide_eq_true one, one]; rfl
        · rw [decide_eq_false one]; change carry.val = 0; omega
  rintro ⟨cleared, top⟩ ⟨value, flag⟩
  simp only at value flag
  change (if top = 1#u64 then add_limbs cleared rs else Result.ok cleared) ⦃ _ ⦄
  by_cases bit : d.testBit k.val = true
  · rw [ite_eq_left bit] at value flag following
    have one : top = 1#u64 := UScalar.eq_of_val_eq (flag.trans (by simp))
    rw [ite_eq_left one]
    apply spec_mono (add_limbs_spec cleared rs)
    intro next h
    rwa [h, value, hr]
  · rw [ite_eq_right bit] at value flag following
    have zero : ¬top = 1#u64 := fun h => by rw [h] at flag; simp at flag
    rw [ite_eq_right zero]
    exact (spec_ok _).mpr (by rwa [value])

private theorem new_loop_spec {k : Usize} {r : Nat} (above : 64 * N.val < k.val + 64)
    (below : k.val ≤ 64 * N.val) (two : 2 ≤ k.val) (rs : Std.Array U64 N) (hr : littleEndianLimbs rs.val = r)
    (small : r < 2 ^ k.val) (table : alloc.vec.Vec (Std.Array U64 N)) (ht : table.val = [rs]) :
    Gf2.new_loop { start := 1#usize, «end» := k } k rs table rs ⦃ out => out.val.length = k.val ∧
      ∀ t (h : t < out.val.length), IsRemainder.{0} k.val r (k.val + t) (littleEndianLimbs out.val[t].val) ⦄ := by
  have first : IsRemainder.{0} k.val r k.val r := ⟨small, fun V _ x _ model => by rw [value_pow, model]⟩
  refine Kernel.range_spec (f := fun iter (s : alloc.vec.Vec (Std.Array U64 N) × Std.Array U64 N) =>
      Gf2.new_loop iter k rs s.1 s.2) (fun iter s => by rw [Gf2.new_loop]; rfl)
    (fun m s => (s.1.val.length = m ∧
      ∀ t (h : t < s.1.val.length), IsRemainder.{0} k.val r (k.val + t) (littleEndianLimbs s.1.val[t].val)) ∧
      IsRemainder.{0} k.val r (k.val + m - 1) (littleEndianLimbs s.2.val)) k ?_ ?_ _ 1#usize (table, rs) rfl
      (by change 1 ≤ k.val; omega) ?_
  · rintro s ⟨h, _⟩; exact (spec_ok _).mpr h
  · rintro m rest ⟨out, current⟩ inside ⟨⟨length, entries⟩, last⟩ next
    simp only at length entries last
    apply spec_bind (times_x_spec above below rs current hr small last)
    intro following h
    have capacity : out.val.length < Usize.max := by have := k.hBounds; scalar_tac
    step as ⟨out', hout⟩
    refine next (out', following) ⟨⟨?_, ?_⟩, ?_⟩
    · simp only [hout, List.length_append, List.length_singleton, length]
    · intro t ht
      simp only [hout] at ht ⊢
      by_cases old : t < out.val.length
      · rw [List.getElem_append_left old]; exact entries t old
      · have : t = out.val.length := by rw [List.length_append, List.length_singleton] at ht; omega
        subst this
        rw [List.getElem_append_right (Nat.le_refl _)]
        simp only [Nat.sub_self, List.getElem_singleton]
        rw [show k.val + out.val.length = k.val + m.val - 1 + 1 by omega]; exact h
    · rw [show k.val + (m.val + 1) - 1 = k.val + m.val - 1 + 1 by omega]; exact h
  · refine ⟨⟨by simp [ht], ?_⟩, ?_⟩
    · intro t h
      simp only [ht, List.length_singleton] at h
      have : t = 0 := by omega
      subst this
      simp only [ht, List.getElem_singleton, hr]; exact first
    · simp only [hr]; exact first

/-- **`new` accepts the degrees from 2 to 255 with the right number of limbs and bytes and no bit at or above `x ^ k`.** -/
theorem new_spec (c : C) (k : Usize) (r : Slice U8) :
    Gf2.new N inst c k r ⦃ result =>
      if 2 ≤ k.val ∧ k.val ≤ 255 ∧ N.val = (k.val + 63) / 64 ∧ r.val.length = (k.val + 7) / 8 then
        if littleEndianValue r.val < 2 ^ k.val then
          ∃ base, result = .Ok base ∧ base.clmul = c ∧ IsField base k.val (littleEndianValue r.val)
        else result = .Err .NonCanonicalElement
      else result = .Err .MalformedExtension ⦄ := by
  unfold Gf2.new
  split
  · next h => have h : k.val < 2 := h; exact (spec_ok _).mpr (by rw [ite_eq_right (by omega)])
  next two =>
  have two : ¬k.val < 2 := two
  split
  · next h => have h : 255 < k.val := h; exact (spec_ok _).mpr (by rw [ite_eq_right (by omega)])
  next most =>
  have most : ¬255 < k.val := most
  apply spec_bind (UScalar.div_ceil.spec_bounds k 64#usize (by simp))
  rintro limbs ⟨limbs1, limbs2⟩
  have limbs1 : k.val ≤ limbs.val * 64 := limbs1
  have limbs2 : limbs.val * 64 < k.val + 64 := limbs2
  split
  · next h =>
    have h : N.val ≠ limbs.val := fun e => by rw [UScalar.eq_of_val_eq e] at h; simp at h
    exact (spec_ok _).mpr (by rw [ite_eq_right (by omega)])
  next count =>
  have count : N.val = limbs.val := by
    by_contra h
    exact count (by simpa using fun e : N = limbs => h (by rw [e]))
  apply spec_bind (UScalar.div_ceil.spec_bounds k 8#usize (by simp))
  rintro width ⟨width1, width2⟩
  have width1 : k.val ≤ width.val * 8 := width1
  have width2 : width.val * 8 < k.val + 8 := width2
  have len : (Slice.len r).val = r.val.length := by simp
  dsimp only
  split
  · next h =>
    have h : r.val.length ≠ width.val := fun e => by rw [UScalar.eq_of_val_eq (len.trans e)] at h; simp at h
    exact (spec_ok _).mpr (by rw [ite_eq_right (by omega)])
  next bytes =>
  have bytes : r.val.length = width.val := by
    by_contra h
    exact bytes (by simpa using fun e : Slice.len r = width => h (by rw [← len, e]))
  have accepted : 2 ≤ k.val ∧ k.val ≤ 255 ∧ N.val = (k.val + 63) / 64 ∧ r.val.length = (k.val + 7) / 8 := by omega
  apply spec_bind (overflows_spec k r (by omega))
  rintro over rfl
  split
  · next large =>
    have large : 2 ^ k.val ≤ littleEndianValue r.val := by simpa using large
    exact (spec_ok _).mpr (by rw [ite_eq_right (by omega)])
  next small =>
  have small : littleEndianValue r.val < 2 ^ k.val := by simpa using small
  apply spec_bind (limbs_from_bytes_spec (by omega) r (by omega) (by omega))
  intro rs hr
  have pushed : alloc.vec.Vec.push (alloc.vec.Vec.with_capacity (Std.Array U64 N) k) rs ⦃ table => table.val = [rs] ⦄ := by
    apply spec_mono (alloc.vec.Vec.push_spec _ rs (by simp [alloc.vec.Vec.with_capacity]; scalar_tac))
    intro table ht
    simpa [alloc.vec.Vec.with_capacity] using ht
  apply spec_bind pushed
  intro table ht
  apply spec_bind (new_loop_spec (by omega) (by omega) (by omega) rs hr small table ht)
  rintro full ⟨length, entries⟩
  refine (spec_ok _).mpr ?_
  rw [ite_eq_left small]
  exact ⟨_, rfl, rfl, ⟨rfl, by omega, by omega, by omega, by omega, by simp only; omega, small, length, entries⟩⟩

/-! ## The public byte API and the reductions -/

/-- **Towers over a packed field: every descriptor and every pair of operands gives the result of the specification.** -/
theorem packed_new_apply (contract : Multiplies inst) {base : Gf2 C N} {k r : Nat} (hb : IsField base k r) (desc a b : Slice U8)
    (op : FieldTower.FieldOp) :
    letI := (field k r).elementRing (field_ok hb)
    runTower (ops N inst) base desc op a b ⦃ PublicResult (codec k r hb.two) desc.val op a.val b.val ⦄ :=
  letI := (field k r).elementRing (field_ok hb)
  new_apply_canonical (ops N inst) base (repr k r) (codec k r hb.two) (codec_laws hb) (arithmetic_laws contract hb) desc op a b

/-- The same from the bytes of the first level on. -/
theorem define_apply (contract : Multiplies inst) (c : C) (k : Usize) (r desc a b : Slice U8) (op : FieldTower.FieldOp) :
    Gf2.new N inst c k r ⦃ result => ∀ base, result = .Ok base →
      ∃ (two : 2 ≤ k.val) (most : k.val ≤ 255),
        letI := (field k.val (littleEndianValue r.val)).elementRing (field_valid two most _)
        runTower (ops N inst) base desc op a b
          ⦃ PublicResult (codec k.val (littleEndianValue r.val) two) desc.val op a.val b.val ⦄ ⦄ := by
  apply spec_mono (new_spec c k r)
  rintro result h base rfl
  split at h
  · split at h
    · obtain ⟨_, same, _, hb⟩ := h
      cases same
      exact ⟨hb.two, hb.most, packed_new_apply contract hb desc a b op⟩
    · cases h
  · cases h

/-- The ring of `arithmetic_laws` meets the contract of `Encodings`, so `packed_byGates` and `packed_deferred` hold for it. -/
theorem packs {k r : Nat} (h : (field k r).Valid) :
    letI := (field k r).elementRing h
    Encodings.Packs (field k r) h (fun a : (field k r).Element => a) :=
  letI := (field k r).elementRing h
  { one := rfl, add := fun _ _ => rfl, mul := fun _ _ => rfl }

/-- Reductions over a tower of packed coefficients have the result of the same gates over single bits. -/
example {k r : Nat} (h : (field k r).Valid) :
    letI := (field k r).elementRing h
    ∀ (t : Tower (field k r).Element) (ht : t.Valid) (gates : LinearReduction.Gates) (s : t.Element)
      (columns : List (t.Element × t.Element)),
      letI := t.elementRing ht
      letI := (Encodings.expand (fun a : (field k r).Element => a) t).elementRing (Encodings.expand_valid (valid := h) ht)
      Encodings.expandElement (fun a : (field k r).Element => a) (LinearReduction.byGates gates s columns) =
        LinearReduction.byGates gates (Encodings.expandElement (fun a => a) s)
          (columns.map fun c => (Encodings.expandElement (fun a => a) c.1, Encodings.expandElement (fun a => a) c.2)) :=
  letI := (field k r).elementRing h
  fun _ ht gates s columns => Encodings.packed_byGates (packs h) ht gates s columns

end FieldTowerVerification.Binary

#print axioms FieldTowerVerification.Binary.new_spec
#print axioms FieldTowerVerification.Binary.packed_new_apply
#print axioms FieldTowerVerification.Binary.packs
#print axioms FieldTowerVerification.Binary.sum_of_products
#print axioms FieldTowerVerification.Binary.define_apply
