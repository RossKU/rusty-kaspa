import Encodings

/-!
Binary fields packed into integers. Bit `i` is the coefficient of `x ^ i` over GF(2). The steps of `src/binary.rs` keep the
value of the polynomial at every `x` with `x ^ k = r(x)`, so its products are the products of the tower over single bits.
-/

namespace BinaryFields

open TowerSpec TowerSpec.Tower Encodings

attribute [local instance] Lean.Grind.Semiring.natCast Lean.Grind.Ring.intCast

universe u

/-! ## Integers as bits -/

theorem testBit_large {a n j : Nat} (h : a < 2 ^ n) (le : n ≤ j) : a.testBit j = false :=
  Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) le))

theorem xor_lt {a b n : Nat} (ha : a < 2 ^ n) (hb : b < 2 ^ n) : a ^^^ b < 2 ^ n := Nat.xor_lt_two_pow ha hb

theorem xor_join {low s : Nat} (h : low < 2 ^ s) (high : Nat) : low ^^^ high * 2 ^ s = low + high * 2 ^ s := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_xor, Nat.add_comm low, Nat.mul_comm high, Nat.testBit_two_pow_mul_add _ h, Nat.testBit_two_pow_mul]
  split
  · next lt => rw [decide_eq_false (by omega)]; simp
  · next ge => rw [testBit_large h (by omega), decide_eq_true (by omega)]; simp

theorem split_xor (a s : Nat) : a % 2 ^ s ^^^ a / 2 ^ s * 2 ^ s = a := by
  rw [xor_join (Nat.mod_lt _ (Nat.two_pow_pos s)), Nat.mul_comm]
  exact Nat.mod_add_div a (2 ^ s)

theorem xor_mul (a b s : Nat) : (a ^^^ b) * 2 ^ s = a * 2 ^ s ^^^ b * 2 ^ s := by
  simp only [← Nat.shiftLeft_eq, Nat.shiftLeft_xor_distrib]

/-- Removing the bits from `s` on. -/
theorem clear_high (a s : Nat) : a ^^^ a / 2 ^ s * 2 ^ s = a % 2 ^ s := by
  have := split_xor a s
  calc a ^^^ a / 2 ^ s * 2 ^ s = (a % 2 ^ s ^^^ a / 2 ^ s * 2 ^ s) ^^^ a / 2 ^ s * 2 ^ s := by rw [this]
    _ = a % 2 ^ s := by rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]

/-! ## Values of the polynomials -/

section Values

variable {V : Type u} [Lean.Grind.CommRing V] (x : V)

def valueTo (a : Nat) : Nat → V
  | 0 => 0
  | n + 1 => valueTo a n + if a.testBit n then x ^ n else 0

/-- The value at `x` of the polynomial with the bits of `a`. -/
def value (a : Nat) : V := valueTo x a a

variable {x}

theorem valueTo_more {a n : Nat} (h : a < 2 ^ n) (m : Nat) : valueTo x a (n + m) = valueTo x a n := by
  induction m with
  | zero => rfl
  | succ m ih =>
    rw [← Nat.add_assoc, valueTo, ih, testBit_large h (Nat.le_add_right n m)]
    simp only [Bool.false_eq_true, ite_false]
    grind

theorem value_eq {a n : Nat} (h : a < 2 ^ n) : value x a = valueTo x a n := by
  rw [value, ← valueTo_more a.lt_two_pow_self n, ← valueTo_more h a, Nat.add_comm]

variable (two : (1 : V) + 1 = 0)

theorem value_zero : value x 0 = 0 := rfl

include two in
theorem value_xor (a b : Nat) : value x (a ^^^ b) = value x a + value x b := by
  have to (n : Nat) : valueTo x (a ^^^ b) n = valueTo x a n + valueTo x b n := by
    induction n with
    | zero => simp only [valueTo]; grind
    | succ n ih =>
      simp only [valueTo, ih, Nat.testBit_xor]
      have : x ^ n + x ^ n = 0 := by
        have : x ^ n + x ^ n = x ^ n * (1 + 1) := by grind
        rw [this, two]; grind
      cases a.testBit n <;> cases b.testBit n <;> simp <;> grind
  have ha : a < 2 ^ (a + b) := Nat.lt_of_lt_of_le a.lt_two_pow_self (Nat.pow_le_pow_right (by decide) (by omega))
  have hb : b < 2 ^ (a + b) := Nat.lt_of_lt_of_le b.lt_two_pow_self (Nat.pow_le_pow_right (by decide) (by omega))
  rw [value_eq (xor_lt ha hb), value_eq ha, value_eq hb, to]

theorem value_shift (a s : Nat) : value x (a * 2 ^ s) = x ^ s * value x a := by
  have low (n : Nat) (h : n ≤ s) : valueTo x (a * 2 ^ s) n = 0 := by
    induction n with
    | zero => rfl
    | succ n ih =>
      rw [valueTo, ih (by omega), Nat.mul_comm, Nat.testBit_two_pow_mul, decide_eq_false (by omega)]
      simp only [Bool.false_and, Bool.false_eq_true, ite_false]; grind
  have high (n : Nat) : valueTo x (a * 2 ^ s) (s + n) = x ^ s * valueTo x a n := by
    induction n with
    | zero => rw [Nat.add_zero, low s (Nat.le_refl s), valueTo]; grind
    | succ n ih =>
      rw [← Nat.add_assoc, valueTo, ih, valueTo, Nat.mul_comm a, Nat.testBit_two_pow_mul, decide_eq_true (by omega),
        Nat.add_sub_cancel_left, Bool.true_and]
      split <;> grind
  have fits : a * 2 ^ s < 2 ^ (s + a) := by
    rw [Nat.pow_add, Nat.mul_comm]; exact (Nat.mul_lt_mul_left (Nat.two_pow_pos s)).mpr a.lt_two_pow_self
  rw [value_eq fits, high, value]

theorem value_pow (j : Nat) : value x (2 ^ j) = x ^ j := by
  have one : value x 1 = 1 := by
    rw [value, valueTo, valueTo]; simp only [Nat.testBit_zero]; simp; grind
  have := value_shift (x := x) 1 j
  rw [Nat.one_mul, one] at this
  rw [this]; grind

end Values

/-! ## Products without carries -/

/-- `a * b` over GF(2): the XOR of `b * 2 ^ i` for each bit `i < n` of `a`. -/
def carryless (n a b : Nat) : Nat :=
  match n with
  | 0 => 0
  | n + 1 => carryless n a b ^^^ if a.testBit n then b * 2 ^ n else 0

theorem carryless_zero (n a : Nat) : carryless n a 0 = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => rw [carryless, ih, Nat.zero_mul, ite_self, Nat.xor_zero]

theorem zero_carryless (n b : Nat) : carryless n 0 b = 0 := by
  induction n with
  | zero => rfl
  | succ n ih => rw [carryless, ih, Nat.zero_testBit]; simp

/-- What the reduction needs from a product: its size and its value. -/
structure IsProduct (c a b : Nat) : Prop where
  zero : a = 0 ∨ b = 0 → c = 0
  lt : ∀ s t, a < 2 ^ (s + 1) → b < 2 ^ t → c < 2 ^ (s + t)
  eval : ∀ (V : Type u) [Lean.Grind.CommRing V] (x : V), (1 : V) + 1 = 0 → value x c = value x a * value x b

theorem carryless_product {n a : Nat} (ha : a < 2 ^ n) (b : Nat) : IsProduct.{u} (carryless n a b) a b where
  zero h := by
    rcases h with rfl | rfl
    · exact zero_carryless n b
    · exact carryless_zero n a
  lt s t hs ht := by
    have to (m : Nat) : carryless m a b < 2 ^ (s + t) := by
      induction m with
      | zero => exact Nat.two_pow_pos _
      | succ m ih =>
        rw [carryless]
        refine xor_lt ih ?_
        split
        · next bit =>
          have : m < s + 1 := by
            rcases Nat.lt_or_ge m (s + 1) with h | h
            · exact h
            · rw [testBit_large hs h] at bit; contradiction
          calc b * 2 ^ m < 2 ^ t * 2 ^ m := (Nat.mul_lt_mul_right (Nat.two_pow_pos m)).mpr ht
            _ = 2 ^ (t + m) := (Nat.pow_add ..).symm
            _ ≤ 2 ^ (s + t) := Nat.pow_le_pow_right (by decide) (by omega)
        · exact Nat.two_pow_pos _
    exact to n
  eval V _ x two := by
    have to (m : Nat) : value x (carryless m a b) = valueTo x a m * value x b := by
      induction m with
      | zero => rw [carryless, value_zero, valueTo]; grind
      | succ m ih =>
        rw [carryless, value_xor two, ih, valueTo]
        split
        · rw [value_shift]; grind
        · rw [value_zero]; grind
    rw [to, ← value_eq ha]

theorem IsProduct.symm {c a b : Nat} (h : IsProduct.{u} c a b) : IsProduct.{u} c b a where
  zero z := h.zero z.symm
  lt s t hs ht := by
    cases t with
    | zero => rw [h.zero (.inl (by simpa using ht))]; exact Nat.two_pow_pos _
    | succ t => have := h.lt t (s + 1) ht hs; rwa [show s + (t + 1) = t + (s + 1) by omega]
  eval V _ x two := by rw [h.eval V x two]; grind

theorem IsProduct.none (b : Nat) : IsProduct.{u} 0 0 b where
  zero _ := rfl
  lt _ _ _ _ := Nat.two_pow_pos _
  eval V _ x _ := by rw [value_zero]; grind

/-- One more limb of `a`. -/
theorem IsProduct.join {c d a h b s : Nat} (low : a < 2 ^ s) (hc : IsProduct.{u} c a b) (hd : IsProduct.{u} d h b) :
    IsProduct.{u} (c ^^^ d * 2 ^ s) (a + h * 2 ^ s) b where
  zero z := by
    have : (a = 0 ∧ h = 0) ∨ b = 0 := z.imp_left fun z => by
      have := Nat.two_pow_pos s
      rcases Nat.eq_zero_of_add_eq_zero z with ⟨a0, h0⟩
      exact ⟨a0, by rcases Nat.mul_eq_zero.mp h0 with h | h <;> omega⟩
    rcases this with ⟨rfl, rfl⟩ | rfl
    · rw [hc.zero (.inl rfl), hd.zero (.inl rfl)]; simp
    · rw [hc.zero (.inr rfl), hd.zero (.inr rfl)]; simp
  lt p t hp ht := by
    refine xor_lt (hc.lt p t (Nat.lt_of_le_of_lt (Nat.le_add_right ..) hp) ht) ?_
    by_cases zero : h = 0
    · rw [hd.zero (.inl zero), Nat.zero_mul]; exact Nat.two_pow_pos _
    · have big : h * 2 ^ s < 2 ^ (p + 1) := Nat.lt_of_le_of_lt (Nat.le_add_left ..) hp
      have le : s ≤ p := by
        rcases Nat.lt_or_ge p s with lt | ge
        · have : 2 ^ (p + 1) ≤ 2 ^ s := Nat.pow_le_pow_right (by decide) lt
          have : 1 * 2 ^ s ≤ h * 2 ^ s := Nat.mul_le_mul_right _ (by omega)
          omega
        · exact ge
      have small : h < 2 ^ (p - s + 1) := by
        rw [show p + 1 = p - s + 1 + s by omega, Nat.pow_add] at big
        exact Nat.lt_of_mul_lt_mul_right big
      calc d * 2 ^ s < 2 ^ (p - s + t) * 2 ^ s := (Nat.mul_lt_mul_right (Nat.two_pow_pos s)).mpr (hd.lt _ t small ht)
        _ = 2 ^ (p + t) := by rw [← Nat.pow_add]; congr 1; omega
  eval V _ x two := by
    rw [value_xor two, value_shift, hc.eval V x two, hd.eval V x two, ← xor_join low, value_xor two, value_shift]; grind

/-! ## Reduction -/

/-- The values that the reduction preserves: those at every `x` over GF(2) with `x ^ k = r(x)`. -/
def Same (k r a b : Nat) : Prop :=
  ∀ (V : Type u) [Lean.Grind.CommRing V] (x : V), (1 : V) + 1 = 0 → x ^ k = value x r → value x a = value x b

theorem Same.refl (k r a : Nat) : Same.{u} k r a a := fun _ _ _ _ _ => rfl

theorem Same.trans {k r a b c : Nat} (h : Same.{u} k r a b) (h' : Same.{u} k r b c) : Same.{u} k r a c :=
  fun V _ x two model => (h V x two model).trans (h' V x two model)

/-- `t` is the remainder of `x ^ j`. -/
structure IsRemainder (k r j t : Nat) : Prop where
  lt : t < 2 ^ k
  same : Same.{u} k r t (2 ^ j)

/-- `times_x`: the next remainder. -/
theorem IsRemainder.next {k r j t : Nat} (hr : r < 2 ^ k) (h : IsRemainder.{u} k r j t) :
    IsRemainder.{u} k r (j + 1) (if (2 * t).testBit k then (2 * t) ^^^ 2 ^ k ^^^ r else 2 * t) := by
  have double : 2 * t < 2 ^ (k + 1) := by have := h.lt; rw [Nat.pow_succ]; omega
  have twice : t * 2 ^ 1 = 2 * t := Nat.mul_comm ..
  have same : Same.{u} k r (2 * t) (2 ^ (j + 1)) := fun V _ x two model => by
    have := h.same V x two model
    rw [value_pow] at this ⊢
    rw [← twice, value_shift, this]; grind
  split
  · next bit =>
    refine ⟨xor_lt ?_ hr, fun V _ x two model => ?_⟩
    · have : 2 * t / 2 ^ k = 1 := by
        have half : 2 * t / 2 ^ k < 2 := Nat.div_lt_of_lt_mul (by rwa [← Nat.pow_succ])
        rw [Nat.testBit_eq_decide_div_mod_eq] at bit
        have := of_decide_eq_true bit
        generalize 2 * t / 2 ^ k = q at half this ⊢
        omega
      have cleared := clear_high (2 * t) k
      rw [this, Nat.one_mul] at cleared
      rw [cleared]; exact Nat.mod_lt _ (Nat.two_pow_pos k)
    · rw [value_xor two, value_xor two, same V x two model]
      simp only [value_pow]
      rw [← model]
      have : x ^ k + x ^ k = 0 := by
        have : x ^ k + x ^ k = x ^ k * (1 + 1) := by grind
        rw [this, two]; grind
      grind
  · next bit =>
    refine ⟨?_, same⟩
    apply Nat.lt_pow_two_of_testBit
    intro i le
    rcases Nat.lt_or_eq_of_le le with lt | rfl
    · exact testBit_large double lt
    · simpa using bit

/-- `fold_limbs`: a limb `h` at bit `j` is replaced by its product with the remainder of `x ^ j`. -/
theorem fold_limb {k r j p h t c : Nat} (high : k ≤ j) (hp : p < 2 ^ (2 * k - 1)) (top : p < 2 ^ (j + 64))
    (limb : h = p / 2 ^ j) (nonzero : h ≠ 0) (ht : IsRemainder.{u} k r j t) (hc : IsProduct.{u} c h t) :
    j - k < k ∧ p ^^^ h * 2 ^ j ^^^ c < 2 ^ (2 * k - 1) ∧ p ^^^ h * 2 ^ j ^^^ c < 2 ^ max j (k + 63) ∧
      Same.{u} k r (p ^^^ h * 2 ^ j ^^^ c) p := by
  have low : p ^^^ h * 2 ^ j = p % 2 ^ j := by rw [limb, clear_high]
  have reach : j < 2 * k - 1 := by
    rcases Nat.lt_or_ge j (2 * k - 1) with lt | ge
    · exact lt
    · exact absurd (limb.trans (Nat.div_eq_of_lt (Nat.lt_of_lt_of_le hp (Nat.pow_le_pow_right (by decide) ge)))) nonzero
  have bound (n : Nat) (le : j ≤ n) (h : p < 2 ^ n) : p / 2 ^ j < 2 ^ (n - j) :=
    Nat.div_lt_of_lt_mul (by rw [← Nat.pow_add, Nat.add_sub_cancel' le]; exact h)
  have h64 : h < 2 ^ (63 + 1) := by have := bound _ (by omega) top; rwa [← limb, Nat.add_sub_cancel_left] at this
  have hs : h < 2 ^ (2 * k - 2 - j + 1) := by
    have := bound _ (by omega) hp; rwa [← limb, show 2 * k - 1 - j = 2 * k - 2 - j + 1 by omega] at this
  have grow {m n : Nat} (le : m ≤ n) {a : Nat} (h : a < 2 ^ m) : a < 2 ^ n :=
    Nat.lt_of_lt_of_le h (Nat.pow_le_pow_right (by decide) le)
  refine ⟨by omega, ?_, ?_, fun V _ x two model => ?_⟩
  · rw [low]
    exact xor_lt (Nat.lt_of_le_of_lt (Nat.mod_le ..) hp) (grow (by omega) (hc.lt _ k hs ht.lt))
  · rw [low]
    exact xor_lt (grow (Nat.le_max_left ..) (Nat.mod_lt _ (Nat.two_pow_pos j)))
      (grow (by rw [Nat.add_comm 63]; exact Nat.le_max_right ..) (hc.lt 63 k h64 ht.lt))
  · have := ht.same V x two model
    rw [value_pow] at this
    rw [value_xor two, value_xor two, value_shift, hc.eval V x two, this]
    have : x ^ j * value x h + value x h * x ^ j = 0 := by
      have : x ^ j * value x h + value x h * x ^ j = x ^ j * value x h * (1 + 1) := by grind
      rw [this, two]; grind
    grind

/-- `fold_bits`: the top bit `j` is replaced by the remainder of `x ^ j`. -/
theorem fold_bit {k r j p t : Nat} (high : k ≤ j) (hp : p < 2 ^ (2 * k - 1)) (top : p < 2 ^ (j + 1)) (bit : p.testBit j = true)
    (ht : IsRemainder.{u} k r j t) : j - k < k ∧ p ^^^ 2 ^ j ^^^ t < 2 ^ (2 * k - 1) ∧ p ^^^ 2 ^ j ^^^ t < 2 ^ j ∧
      Same.{u} k r (p ^^^ 2 ^ j ^^^ t) p := by
  have reach : j < 2 * k - 1 := by
    rcases Nat.lt_or_ge j (2 * k - 1) with lt | ge
    · exact lt
    · rw [testBit_large hp ge] at bit; contradiction
  have one : p / 2 ^ j = 1 := by
    have half : p / 2 ^ j < 2 := Nat.div_lt_of_lt_mul (by rwa [← Nat.pow_succ])
    rw [Nat.testBit_eq_decide_div_mod_eq] at bit
    have := of_decide_eq_true bit
    generalize p / 2 ^ j = q at half this ⊢
    omega
  have low := clear_high p j
  rw [one, Nat.one_mul] at low
  have wide := Nat.pow_le_pow_right (n := 2) (by decide) high
  have small : p ^^^ 2 ^ j ^^^ t < 2 ^ j := by
    rw [low]; exact xor_lt (Nat.mod_lt _ (Nat.two_pow_pos j)) (Nat.lt_of_lt_of_le ht.lt wide)
  refine ⟨by omega, Nat.lt_of_lt_of_le small (Nat.pow_le_pow_right (by decide) (by omega)), small, fun V _ x two model => ?_⟩
  have := ht.same V x two model
  rw [value_pow] at this
  rw [value_xor two, value_xor two, value_pow, this]
  have : x ^ j + x ^ j = 0 := by
    have : x ^ j + x ^ j = x ^ j * (1 + 1) := by grind
    rw [this, two]; grind
  grind

/-! ## The tower over single bits -/

/-- GF(2)[x] / (x ^ k + r(x)). -/
def field (k r : Nat) : Tower (Fin 2) := .step .base ((bits k r).map fun bit => [bit])

theorem field_width (k r : Nat) : (field k r).width = k := by simp [field, Tower.width, bits]

theorem field_valid {k : Nat} (h : 2 ≤ k) (h' : k ≤ 255) (r : Nat) : (field k r).Valid := by
  refine ⟨trivial, by simpa [bits], by simpa [bits], ?_⟩
  intro c member
  obtain ⟨_, _, rfl⟩ := List.mem_map.mp member
  rfl

def element (k r a : Nat) : (field k r).Element := ⟨bits k a, by rw [field_width]; simp [bits]⟩

theorem element_injective {k r a b : Nat} (ha : a < 2 ^ k) (hb : b < 2 ^ k) (same : element k r a = element k r b) : a = b :=
  bits_injective ha hb (congrArg Subtype.val same)

theorem element_surjective {k r : Nat} (e : (field k r).Element) : ∃ a, a < 2 ^ k ∧ element k r a = e := by
  obtain ⟨a, small, eq⟩ := bits_surjective e.val
  have length : e.val.length = k := e.property.trans (field_width k r)
  rw [length] at small eq
  exact ⟨a, small, Subtype.ext eq⟩

section Models

variable {V : Type} [Lean.Grind.CommRing V] (f : RingMap (Fin 2) V)

include f in
theorem two_zero : (1 : V) + 1 = 0 := by
  have := f.map_add 1 1
  rw [f.map_one] at this
  rw [← this]; exact f.map_zero

private theorem evalFrom_bits (x : V) (a n i : Nat) :
    TowerLaws.evalFrom x i ((List.range' i n).map fun j => f.toFun (if a.testBit j then 1 else 0)) + valueTo x a i =
      valueTo x a (i + n) := by
  induction n generalizing i with
  | zero => simp only [List.range'_zero, List.map_nil, TowerLaws.evalFrom, Nat.add_zero]; grind
  | succ n ih =>
    have := ih (i + 1)
    rw [valueTo, show i + 1 + n = i + (n + 1) by omega] at this
    rw [List.range'_succ, List.map_cons, TowerLaws.evalFrom, ← this]
    cases a.testBit i
    · simp only [Bool.false_eq_true, ite_false, f.map_zero]; grind
    · simp only [ite_true, f.map_one]; grind

theorem eval_bits (x : V) {k a : Nat} (ha : a < 2 ^ k) :
    TowerLaws.evalFrom x 0 ((bits k a).map f.toFun) = value x a := by
  have := evalFrom_bits f x a k 0
  rw [valueTo, Nat.zero_add] at this
  rw [value_eq ha, ← this, bits, List.map_map, List.range_eq_range']
  simp only [Function.comp_def]; grind

private theorem blocks_one {R : Type} (xs : List R) : blocks 1 xs.length xs = xs.map fun x => [x] := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simpa [blocks] using ih

theorem eval_element (x : Nat → V) {k r a : Nat} (ha : a < 2 ^ k) :
    (field k r).eval f x (element k r a).val = value (x 0) a := by
  have length : (bits k a).length = ((bits k r).map fun bit => [bit]).length := by simp [bits]
  simp only [field, element, Tower.eval, Tower.width, Tower.depth]
  rw [← length, blocks_one, List.map_map, ← eval_bits f (x 0) ha]
  rfl

theorem field_realizes (x : Nat → V) {k r : Nat} (hr : r < 2 ^ k) (model : (field k r).Realizes f x) :
    x 0 ^ k = value (x 0) r := by
  have := model.2
  rw [List.length_map, List.map_map] at this
  simp only [bits, List.length_map, List.length_range, Tower.depth] at this
  rw [this, ← eval_bits f (x 0) hr]
  rfl

end Models

/-- Two integers below `2 ^ k` with the same values are the same element. -/
theorem element_eq {k r a : Nat} (h : 2 ≤ k) (h' : k ≤ 255) (hr : r < 2 ^ k) (ha : a < 2 ^ k) (e : (field k r).Element)
    (same : ∀ (V : Type) [Lean.Grind.CommRing V] (f : RingMap (Fin 2) V) (x : Nat → V), (1 : V) + 1 = 0 →
      x 0 ^ k = value (x 0) r → (field k r).Realizes f x → value (x 0) a = (field k r).eval f x e.val) :
    element k r a = e := by
  apply element_ext _ (field_valid h h' r)
  intro V _ f x model
  rw [eval_element f x ha]
  exact same V f x (two_zero f) (field_realizes f x hr model) model

end BinaryFields

#print axioms BinaryFields.fold_limb
#print axioms BinaryFields.element_eq
