import QuHash.Keys
/-! The bytes hashed for one UTXO record: `write_utxo` with `CovenantIdEncoding::Tagged`
(consensus/core/src/hashing/utxo.rs:15-37), called by `hash_utxo` (consensus/core/src/quhash.rs:12-16). -/
namespace QuHash

/-- `(TransactionOutpoint, UtxoEntry)`, field by field. -/
structure Rec where
  txid : Bytes
  index : Nat
  amount : Nat
  version : Nat
  script : Bytes
  daa : Nat
  coinbase : Bool
  covenant : Option Bytes

/-- The ranges guaranteed by the Rust types. -/
structure Rec.Typed (r : Rec) : Prop where
  txid : r.txid.length = 32
  index : r.index < 256 ^ 4
  amount : r.amount < U64
  version : r.version < 256 ^ 2
  script : r.script.length < U64
  daa : r.daa < U64
  covenant : ∀ c, r.covenant = some c → c.length = 32

def boolByte (b : Bool) : UInt8 := if b then 1 else 0
def covBytes : Option Bytes → Bytes
  | none => [boolByte false]
  | some c => boolByte true :: c

/-- hashing/utxo.rs:21-36, in the order of the writes. -/
def writeUtxo (r : Rec) : Bytes :=
  r.txid ++ (leEnc 4 r.index ++ (u64le r.daa ++ (u64le r.amount ++ ([boolByte r.coinbase] ++
    (leEnc 2 r.version ++ (u64le r.script.length ++ (r.script ++ covBytes r.covenant)))))))

theorem leEnc_len (k n : Nat) : (leEnc k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [leEnc, ih]

theorem leEnc_inj {k a b : Nat} (ha : a < 256 ^ k) (hb : b < 256 ^ k) (h : leEnc k a = leEnc k b) : a = b := by
  rw [← leDec_leEnc ha, ← leDec_leEnc hb, h]

theorem boolByte_inj {a b : Bool} (h : boolByte a = boolByte b) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

theorem covBytes_inj {a b : Option Bytes} (h : covBytes a = covBytes b) : a = b := by
  cases a <;> cases b
  · rfl
  · exact absurd (boolByte_inj (List.cons.inj h).1) (by decide)
  · exact absurd (boolByte_inj (List.cons.inj h).1) (by decide)
  · rw [(List.cons.inj h).2]

/-- Two different records never produce the same hash input. -/
theorem writeUtxo_inj {a b : Rec} (ha : a.Typed) (hb : b.Typed) (h : writeUtxo a = writeUtxo b) : a = b := by
  unfold writeUtxo at h
  obtain ⟨h1, h⟩ := List.append_inj h (by rw [ha.txid, hb.txid])
  obtain ⟨h2, h⟩ := List.append_inj h (by simp only [leEnc_len])
  obtain ⟨h3, h⟩ := List.append_inj h (by simp only [leEnc_len])
  obtain ⟨h4, h⟩ := List.append_inj h (by simp only [leEnc_len])
  obtain ⟨h5, h⟩ := List.append_inj h rfl
  obtain ⟨h6, h⟩ := List.append_inj h (by simp only [leEnc_len])
  obtain ⟨h7, h⟩ := List.append_inj h (by simp only [leEnc_len])
  obtain ⟨h8, h9⟩ := List.append_inj h (u64_inj ha.script hb.script h7)
  have e2 := leEnc_inj ha.index hb.index h2
  have e3 := u64_inj ha.daa hb.daa h3
  have e4 := u64_inj ha.amount hb.amount h4
  have e5 := boolByte_inj (List.cons.inj h5).1
  have e6 := leEnc_inj ha.version hb.version h6
  have e9 := covBytes_inj h9
  cases a; cases b; simp_all

/-- `hash_utxo` with an abstract BLAKE2b under the "QuHashRecord" personalization. -/
def hashUtxo (R48 : Bytes → Hash48) (r : Rec) : Hash48 := R48 (writeUtxo r)

/-- Two different records with one digest are a byte-level collision of the record hash. -/
theorem hashUtxo_binding (R48 : Bytes → Hash48) {a b : Rec} (ha : a.Typed) (hb : b.Typed)
    (h : hashUtxo R48 a = hashUtxo R48 b) : a = b ∨ ∃ m m', m ≠ m' ∧ R48 m = R48 m' := by
  by_cases e : writeUtxo a = writeUtxo b
  · exact .inl (writeUtxo_inj ha hb e)
  · exact .inr ⟨_, _, e, h⟩

/-- `UtxoEntry` without its outpoint, within the ranges of the Rust types. -/
structure UtxoVal where
  amount : Nat
  version : Nat
  script : Bytes
  daa : Nat
  coinbase : Bool
  covenant : Option Bytes
  hAmount : amount < U64
  hVersion : version < 256 ^ 2
  hScript : script.length < U64
  hDaa : daa < U64
  hCov : ∀ c, covenant = some c → c.length = 32

/-- The record of a store key (`UtxoKey` = transaction ID and little-endian index, utxo_set.rs:71-78) and its entry. -/
def recOf (k : UtxoKey) (v : UtxoVal) : Rec :=
  ⟨k.1.take 32, leDec (k.1.drop 32), v.amount, v.version, v.script, v.daa, v.coinbase, v.covenant⟩

theorem recOf_typed (k : UtxoKey) (v : UtxoVal) : (recOf k v).Typed where
  txid := by simp [recOf, k.2]
  index := by
    have := leDec_lt (k.1.drop 32)
    rwa [List.length_drop, k.2] at this
  amount := v.hAmount
  version := v.hVersion
  script := v.hScript
  daa := v.hDaa
  covenant := v.hCov

theorem recOf_inj {k k' : UtxoKey} {v v' : UtxoVal} (h : recOf k v = recOf k' v') : k = k' ∧ v = v' := by
  simp only [recOf, Rec.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := h
  constructor
  · apply Subtype.ext
    have e : k.1.drop 32 = k'.1.drop 32 := by
      rw [← leEnc_leDec (k.1.drop 32), ← leEnc_leDec (k'.1.drop 32), h2]
      simp [k.2, k'.2]
    rw [← List.take_append_drop 32 k.1, ← List.take_append_drop 32 k'.1, h1, e]
  · cases v; cases v'; simp_all

/-- `RecCollision`, the record case of every import theorem, is a byte-level collision of the
personalized BLAKE2b once `dg` is the real `hash_utxo` on `UtxoKey` keys. -/
theorem recCollision_bytes {Q : Type} {E : Env Q UtxoKey UtxoVal} {R48 : Bytes → Hash48}
    (hd : ∀ k v, E.dg k v = hashUtxo R48 (recOf k v)) (h : RecCollision E) : ∃ m m', m ≠ m' ∧ R48 m = R48 m' := by
  obtain ⟨a, b, ne, e⟩ := h
  rw [hd, hd] at e
  rcases hashUtxo_binding R48 (recOf_typed _ _) (recOf_typed _ _) e with e | c
  · have := recOf_inj e
    exact absurd (Prod.ext this.1 this.2) ne
  · exact c

end QuHash
