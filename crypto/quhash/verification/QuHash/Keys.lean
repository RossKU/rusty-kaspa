import QuHash.Chain
/-!
The two parameters of the import that are code, not hashes: the key order of `UtxoKey` (utxo_set.rs:36), and a seeded genesis.
-/
set_option linter.unusedSectionVars false
namespace QuHash

/-- 32 bytes of transaction ID and the little-endian output index. -/
def UtxoKey := { b : List UInt8 // b.length = 36 }
instance : DecidableEq UtxoKey := inferInstanceAs (DecidableEq { b : List UInt8 // b.length = 36 })

/-- drop trailing zeros -/
def trim : List UInt8 → List UInt8
  | [] => []
  | x :: l => if trim l = [] ∧ x = 0 then [] else x :: trim l

theorem trim_zeros (l : List UInt8) : l = trim l ++ List.replicate (l.length - (trim l).length) 0 ∧ (trim l).length ≤ l.length := by
  induction l with
  | nil => simp [trim]
  | cons x l ih =>
    obtain ⟨h1, h2⟩ := ih
    unfold trim; split
    · rename_i h
      rw [h.1] at h1; simp only [List.length_nil, List.nil_append, Nat.sub_zero] at h1
      refine ⟨?_, by simp⟩
      rw [h.2]; simp only [List.nil_append, List.length_cons, List.length_nil, Nat.sub_zero, List.replicate_succ]; congr 1
    · refine ⟨?_, by simp; omega⟩
      simp only [List.length_cons, List.cons_append]
      rw [show l.length + 1 - ((trim l).length + 1) = l.length - (trim l).length by omega, ← h1]

/-- utxo_set.rs:36 `as_ref`: the ID and the index without its trailing zeros, but at least one index byte. -/
def UtxoKey.asRef (k : UtxoKey) : List UInt8 := k.1.take 33 ++ trim (k.1.drop 33)

theorem UtxoKey.asRef_inj {a b : UtxoKey} (h : a.asRef = b.asRef) : a = b := by
  obtain ⟨a, ha⟩ := a; obtain ⟨b, hb⟩ := b
  unfold UtxoKey.asRef at h; simp only at h
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp [ha, hb])
  have ea := (trim_zeros (a.drop 33)).1; have eb := (trim_zeros (b.drop 33)).1
  apply Subtype.ext; simp only
  rw [← List.take_append_drop 33 a, ← List.take_append_drop 33 b, h1, ea, eb, h2]; simp [ha, hb]

/-- The comparison `prev.as_ref() < key.as_ref()` of byte slices. -/
def UtxoKey.lt (a b : UtxoKey) : Bool := decide (a.asRef < b.asRef)
def UtxoKey.first (k : UtxoKey) : UInt8 := k.1.headD 0

theorem UtxoKey.asRef_cons (k : UtxoKey) : ∃ l, k.asRef = k.first :: l := by
  obtain ⟨b, hb⟩ := k
  cases b with
  | nil => simp at hb
  | cons x l => exact ⟨l.take 32 ++ trim (l.drop 32), rfl⟩

theorem shr_mono (a b : UInt8) (h : a ≤ b) : (a >>> 1).toNat ≤ (b >>> 1).toNat := by
  have e : ∀ x : UInt8, (x >>> 1).toNat = x.toNat / 2 := uint8_forall (by decide +kernel)
  rw [e, e]; exact Nat.div_le_div_right (UInt8.le_iff_toNat_le.1 h)

/-- **The hypotheses on the key order hold for `UtxoKey`.** -/
theorem utxoKey_order {Q V : Type} (E : Env Q UtxoKey V) (h1 : E.lt = UtxoKey.lt) (h2 : E.kb = UtxoKey.first) : KeyOrder E := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro a; rw [h1]; simp [UtxoKey.lt, List.lt_irrefl]
  · intro a b c; rw [h1]; simp only [UtxoKey.lt, decide_eq_true_eq]; exact List.lt_trans
  · intro a b; rw [h1]; simp only [UtxoKey.lt, decide_eq_true_eq]
    by_cases h : a.asRef < b.asRef
    · exact .inr (.inl h)
    · by_cases h' : b.asRef < a.asRef
      · exact .inr (.inr h')
      · exact .inl (UtxoKey.asRef_inj (List.le_antisymm (List.not_lt.1 h') (List.not_lt.1 h)))
  · intro a b; rw [h1]; simp only [UtxoKey.lt, decide_eq_true_eq, Env.bk, h2]
    intro h
    obtain ⟨l, hl⟩ := a.asRef_cons; obtain ⟨m, hm⟩ := b.asRef_cons
    rw [hl, hm, List.cons_lt_cons_iff] at h
    apply shr_mono
    rcases h with h | h
    · exact UInt8.le_of_lt h
    · rw [h.1]; exact UInt8.le_refl _

variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

/-- A genesis seeded with UTXOs (`QueueUpdate::seeded`, utxo_set_override.rs:24) starts the chain in a consistent state. -/
theorem seeded_inv {E : Env Q K V} {U : K → Option V} {recs : List (K × V)} (hk : (recs.map Prod.fst).Nodup) (hu : ∀ k v, U k = some v ↔ (k, v) ∈ recs)
    (hl : recs.length < U64) :
    RecCollision E ∨ ∃ u : Update Hash48, (seeded (Hs E.H48) (recs.map fun r => evOf E (true, r)) : Res String _) = .ok u ∧
      ChainInv E ⟨u.cursor, u.frame.toList, fun _ => false, U, recs⟩ := by
  by_cases nc : RecCollision E
  · exact .inl nc
  right
  have hcr : ∀ e ∈ recs.map (fun r => evOf E (true, r)), e.isCreate = true := by
    intro e he; obtain ⟨r, _, rfl⟩ := List.mem_map.1 he; exact tagOf_create (E.kb r.1) true
  have hd : ((recs.map fun r => evOf E (true, r)).map Event.digest).Nodup := by
    unfold List.Nodup at hk ⊢
    rw [List.pairwise_map] at hk; rw [List.map_map, List.pairwise_map]
    refine hk.imp ?_
    intro a b hab he
    exact nc ⟨a, b, fun h => hab (by rw [h]), he⟩
  obtain ⟨u, h1, h2, h3⟩ := seeded_state (ε := String) (h := Hs E.H48) hcr hd (by simpa using hl)
  refine ⟨u, h1, h2, ?_⟩
  simp only [h3]
  have hss : ss (recs.map fun r => evOf E (true, r)) = [] := by
    apply List.eq_nil_iff_forall_not_mem.2
    intro x hx; obtain ⟨e, he, hc, _⟩ := mem_ss.1 hx; rw [hcr e he] at hc; simp at hc
  refine ⟨?_, ?_, ?_, fun k v h => (hu k v).1 h⟩
  · intro k v h
    refine mem_live.2 ⟨mem_cr.2 ⟨evOf E (true, k, v), List.mem_map.2 ⟨(k, v), (hu k v).1 h, rfl⟩, tagOf_create (E.kb k) true, rfl⟩, by simp only [hss]; simp⟩
  · intro x hx
    obtain ⟨e, he, _, rfl⟩ := mem_cr.1 (mem_live.1 hx).1
    obtain ⟨r, hr, rfl⟩ := List.mem_map.1 he
    exact ⟨r.1, r.2, (hu _ _).2 hr, rfl⟩
  · intro e he
    obtain ⟨r, hr, rfl⟩ := List.mem_map.1 he
    exact ⟨r, hr, rfl, tagOf_bucket (E.kb r.1) true⟩

end QuHash
