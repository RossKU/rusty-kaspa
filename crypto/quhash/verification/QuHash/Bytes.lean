import QuHash.Tree
/-!
Byte encodings of the hash inputs and of the wire format, and the step from collisions of structured inputs
to collisions of byte strings.
-/
set_option linter.unusedSectionVars false
namespace QuHash

abbrev Bytes := List UInt8

/-- Little-endian, `k` bytes. -/
def leEnc : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => UInt8.ofNat n :: leEnc k (n / 256)

def leDec : Bytes → Nat
  | [] => 0
  | b :: l => b.toNat + 256 * leDec l

@[simp] theorem leEnc_length (k n : Nat) : (leEnc k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [leEnc, ih]

theorem leDec_leEnc {k n : Nat} (h : n < 256 ^ k) : leDec (leEnc k n) = n := by
  induction k generalizing n with
  | zero => simp at h; subst h; rfl
  | succ k ih =>
    simp only [leEnc, leDec, UInt8.toNat_ofNat']
    rw [ih (by rw [Nat.pow_succ] at h; omega)]; omega

theorem leEnc_leDec (l : Bytes) : leEnc l.length (leDec l) = l := by
  induction l with
  | nil => rfl
  | cons b l ih =>
    have hb := b.toNat_lt
    simp only [List.length_cons, leEnc, leDec]
    rw [show (b.toNat + 256 * leDec l) / 256 = leDec l by omega, ih]
    congr 1
    apply UInt8.toNat_inj.1
    rw [UInt8.toNat_ofNat']; omega

theorem leDec_lt (l : Bytes) : leDec l < 256 ^ l.length := by
  induction l with
  | nil => simp [leDec]
  | cons b l ih => have := b.toNat_lt; simp [leDec, Nat.pow_succ]; omega

abbrev u64le (n : Nat) : Bytes := leEnc 8 n
theorem u64_dec {n : Nat} (h : n < U64) : leDec (u64le n) = n := leDec_leEnc (by simpa using h)
theorem u64_inj {a b : Nat} (ha : a < U64) (hb : b < U64) (h : u64le a = u64le b) : a = b := by
  rw [← u64_dec ha, ← u64_dec hb, h]

/-- `Hash384` -/
structure Hash48 where
  bytes : Bytes
  len : bytes.length = 48
  deriving DecidableEq

theorem Hash48.ext' {a b : Hash48} (h : a.bytes = b.bytes) : a = b := by cases a; cases b; simp_all

/-- `Event` is `repr(C)`: tag, then digest. 49 bytes. -/
def Event.enc (e : Event Hash48) : Bytes := e.tag :: e.digest.bytes
def encEvents (es : List (Event Hash48)) : Bytes := es.flatMap Event.enc

theorem Event.enc_length (e : Event Hash48) : e.enc.length = 49 := by simp [Event.enc, e.digest.len]
theorem encEvents_length (es : List (Event Hash48)) : (encEvents es).length = 49 * es.length := by
  induction es with
  | nil => rfl
  | cons e es ih => simp only [encEvents, List.flatMap_cons, List.length_append, List.length_cons, Event.enc_length] at *; omega

/-- `<[Event]>::ref_from_bytes`: accepts exactly a multiple of 49 bytes. -/
def decEvents (b : Bytes) : Option (List (Event Hash48)) :=
  match b with
  | [] => some []
  | t :: b =>
    if h : 48 ≤ b.length then
      (decEvents (b.drop 48)).map (⟨t, ⟨b.take 48, by simp; omega⟩⟩ :: ·)
    else none
termination_by b.length
decreasing_by simp; omega

theorem decEvents_enc (es : List (Event Hash48)) : decEvents (encEvents es) = some es := by
  induction es with
  | nil => simp [encEvents, decEvents]
  | cons e es ih =>
    have hl := e.digest.len
    have h1 : encEvents (e :: es) = e.tag :: (e.digest.bytes ++ encEvents es) := by simp [encEvents, Event.enc]
    rw [h1, decEvents]
    have h2 : (e.digest.bytes ++ encEvents es).drop 48 = encEvents es := by rw [← hl]; simp
    have h3 : (e.digest.bytes ++ encEvents es).take 48 = e.digest.bytes := by rw [← hl]; simp
    have h4 : 48 ≤ (e.digest.bytes ++ encEvents es).length := by simp [hl]
    rw [dite_eq_left h4, h2, ih]
    simp only [Option.map_some, Option.some.injEq, List.cons.injEq, and_true]
    cases e; simpa using Hash48.ext' h3

theorem decEvents_some (b : Bytes) (n : Nat) (h : b.length = 49 * n) : ∃ es, decEvents b = some es ∧ encEvents es = b ∧ es.length = n := by
  induction n generalizing b with
  | zero => have := List.eq_nil_of_length_eq_zero h; subst this; exact ⟨[], by simp [decEvents], rfl, rfl⟩
  | succ n ih =>
    cases b with
    | nil => simp at h
    | cons t b =>
      simp at h
      obtain ⟨es, h1, h2, h3⟩ := ih (b.drop 48) (by simp; omega)
      rw [decEvents, dite_eq_left (by omega), h1]
      refine ⟨_, rfl, ?_, by simp [h3]⟩
      simp only [encEvents, List.flatMap_cons, Event.enc] at h2 ⊢
      rw [h2]; simp

theorem encEvents_inj {a b : List (Event Hash48)} (h : encEvents a = encEvents b) : a = b := by
  have := decEvents_enc a; rw [h, decEvents_enc] at this; exact (Option.some.inj this).symm

inductive Dom where | init | page | node | link
  deriving DecidableEq, Repr

/-- lib.rs:58 and the `finalize(hasher(..).update(..))` calls: domain and message bytes. -/
def encPre : Pre Hash48 → Dom × Bytes
  | .init => (.init, [])
  | .page es => (.page, u64le es.length ++ encEvents es)
  | .node l r => (.node, l.bytes ++ r.bytes)
  | .link b n r => (.link, b.bytes ++ u64le n ++ r.bytes)

theorem encPre_inj {x y : Pre Hash48} (hx : x.ok) (hy : y.ok) (h : encPre x = encPre y) : x = y := by
  cases x <;> cases y <;> simp only [encPre, Prod.mk.injEq, reduceCtorEq, false_and, true_and] at h
  · rfl
  · rename_i a b
    have := (List.append_inj h (by simp)).2
    rw [encEvents_inj this]
  · rename_i l r l' r'
    obtain ⟨h1, h2⟩ := List.append_inj h (by rw [l.len, l'.len])
    rw [Hash48.ext' h1, Hash48.ext' h2]
  · rename_i b n r b' n' r'
    rw [List.append_assoc, List.append_assoc] at h
    obtain ⟨h1, h2⟩ := List.append_inj h (by rw [b.len, b'.len])
    obtain ⟨h3, h4⟩ := List.append_inj h2 (by simp)
    rw [Hash48.ext' h1, Hash48.ext' h4, u64_inj hx hy h3]

/-- A collision of the real hash: two different (domain, message) pairs with the same digest. -/
def ByteCollision (H48 : Dom → Bytes → Hash48) : Prop :=
  ∃ d m d' m', (d, m) ≠ (d', m') ∧ H48 d m = H48 d' m'

def liftH (H48 : Dom → Bytes → Hash48) : Pre Hash48 → Hash48 := fun p => H48 (encPre p).1 (encPre p).2

theorem Collision.bytes {H48 : Dom → Bytes → Hash48} (h : Collision (liftH H48)) : ByteCollision H48 := by
  obtain ⟨x, y, hx, hy, hne, he⟩ := h
  exact ⟨_, _, _, _, fun h => hne (encPre_inj hx hy h), he⟩

/-- Even without domain separation a page can never be confused with an inner node: the message lengths differ.
The same holds if the page did not start with its count. -/
theorem page_node_length (es : List (Event Hash48)) (l r : Hash48) :
    (u64le es.length ++ encEvents es).length ≠ (l.bytes ++ r.bytes).length ∧
    (encEvents es).length ≠ (l.bytes ++ r.bytes).length := by
  simp only [List.length_append, leEnc_length, encEvents_length, l.len, r.len]; omega

/-- A link message (104 bytes) has another length than a node; a page of two events is 106. -/
theorem link_page_length (es : List (Event Hash48)) (b r : Hash48) (n : Nat) :
    (u64le es.length ++ encEvents es).length ≠ (b.bytes ++ u64le n ++ r.bytes).length := by
  simp only [List.length_append, leEnc_length, encEvents_length, b.len, r.len]; omega

/-! ### Header preimage = metadata message (wire.rs:28) -/

def encMeta (p : Hash48 × Hash48 × Nat × Nat × Nat) : Bytes :=
  p.1.bytes ++ p.2.1.bytes ++ u64le p.2.2.1 ++ u64le p.2.2.2.1 ++ u64le p.2.2.2.2

theorem encMeta_length (p) : (encMeta p).length = 120 := by
  simp [encMeta, p.1.len, p.2.1.len]

theorem encMeta_inj {x y} (hx : preOk x) (hy : preOk y) (h : encMeta x = encMeta y) : x = y := by
  obtain ⟨a, b, l, c, s⟩ := x
  obtain ⟨a', b', l', c', s'⟩ := y
  simp only [encMeta, preOk] at *
  obtain ⟨h, h5⟩ := List.append_inj h (by simp [a.len, b.len, a'.len, b'.len])
  obtain ⟨h, h4⟩ := List.append_inj h (by simp [a.len, b.len, a'.len, b'.len])
  obtain ⟨h, h3⟩ := List.append_inj h (by simp [a.len, b.len, a'.len, b'.len])
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp [a.len, a'.len])
  rw [Hash48.ext' h1, Hash48.ext' h2, u64_inj hx.1 hy.1 h3, u64_inj hx.2.1 hy.2.1 h4, u64_inj hx.2.2 hy.2.2 h5]

def ByteCollision32 {Q : Type} (H32 : Bytes → Q) : Prop := ∃ m m', m ≠ m' ∧ H32 m = H32 m'

theorem Collision32.bytes {Q : Type} {H32 : Bytes → Q} (h : Collision32 (fun p => H32 (encMeta p))) : ByteCollision32 H32 := by
  obtain ⟨x, y, hx, hy, hne, he⟩ := h
  exact ⟨_, _, fun h => hne (encMeta_inj hx hy h), he⟩

/-- `commitment_binding` for the real byte-level hashes. -/
theorem commitment_binding_bytes (H48 : Dom → Bytes → Hash48) {Q : Type} (H32 : Bytes → Q) {c c' : Cursor Hash48}
    {fs fs' : List (Frame Hash48)} (w : CWF (hashes (liftH H48)) c fs) (w' : CWF (hashes (liftH H48)) c' fs')
    (h : H32 (encMeta c.pre) = H32 (encMeta c'.pre)) :
    (c.pre = c'.pre ∧ fs = fs' ∧ active c fs = active c' fs') ∨ ByteCollision32 H32 ∨ ByteCollision H48 := by
  rcases commitment_binding (liftH H48) (fun p => H32 (encMeta p)) w w' h with h | h | h
  · exact .inl h
  · exact .inr (.inl h.bytes)
  · exact .inr (.inr h.bytes)

end QuHash
