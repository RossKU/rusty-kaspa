/-! Outcomes of the Rust code: a value, a panic, or an error returned by a store. -/
namespace QuHash

inductive Err (ε : Type) where
  | panic
  | read (e : ε)
  deriving DecidableEq, Repr

abbrev Res (ε α : Type) := Except (Err ε) α

/-- `u64::MAX + 1`. -/
abbrev U64 : Nat := 18446744073709551616

variable {ε α : Type}

/-- `u64::strict_add` -/
def strictAdd (a b : Nat) : Res ε Nat := if a + b < U64 then .ok (a + b) else .error .panic
/-- `u64::strict_sub` -/
def strictSub (a b : Nat) : Res ε Nat := if b ≤ a then .ok (a - b) else .error .panic
/-- `assert!`. `debug_assert!` is modelled the same way, i.e. as in a debug build. -/
def rassert (p : Prop) [Decidable p] : Res ε Unit := if p then .ok () else .error .panic

theorem strictAdd_ok {a b : Nat} (h : a + b < U64) : (strictAdd a b : Res ε Nat) = .ok (a + b) := by
  simp [strictAdd, h]
theorem strictSub_ok {a b : Nat} (h : b ≤ a) : (strictSub a b : Res ε Nat) = .ok (a - b) := by
  simp [strictSub, h]
theorem rassert_ok {p : Prop} [Decidable p] (h : p) : (rassert p : Res ε Unit) = .ok () := by
  simp [rassert, h]

/-! List facts missing from core. -/

theorem length_le_of_subset {α : Type} [DecidableEq α] {a b : List α} (ha : a.Nodup) (h : ∀ x ∈ a, x ∈ b) :
    a.length ≤ b.length := by
  induction a generalizing b with
  | nil => simp
  | cons x a ih =>
    have hx : x ∈ b := h x (by simp)
    have := @ih (b.erase x) (List.nodup_cons.1 ha).2 (by
      intro y hy
      have : y ≠ x := by rintro rfl; exact (List.nodup_cons.1 ha).1 hy
      exact (List.mem_erase_of_ne this).2 (h y (by simp [hy])))
    rw [List.length_erase_of_mem hx] at this
    have := List.length_pos_of_mem hx
    simp; omega

theorem length_filter_add {α : Type} (p : α → Bool) (l : List α) :
    (l.filter p).length + (l.filter (fun x => !p x)).length = l.length := by
  induction l with
  | nil => rfl
  | cons x l ih => cases h : p x <;> simp [h] <;> omega

end QuHash
