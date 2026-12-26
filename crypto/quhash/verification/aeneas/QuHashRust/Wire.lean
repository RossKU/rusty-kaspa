import QuHashRust.Queue
/-! wire.rs and the position functions of wire/decoder.rs: the extracted functions equal the definitions in `QuHash/Wire.lean`. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option linter.unusedSimpArgs false
set_option maxHeartbeats 1000000
namespace Bridge
variable {ε : Type}

/-! ### The contracts of the zerocopy helpers compute the encodings of the model -/
theorem fromLE_ok (l : List Std.U8) : (BitVec.fromLEBytes (l.map U8.bv)).toNat = QuHash.leDec (l.map b8) := by
  induction l with
  | nil => rfl
  | cons x l ih =>
    have hl := (BitVec.fromLEBytes (l.map U8.bv)).isLt
    have hx := x.bv.isLt
    simp only [UScalarTy.U8_numBits_eq, List.length_map] at hx hl
    show (BitVec.fromLEBytes (U8.bv x :: l.map U8.bv)).toNat = QuHash.leDec (b8 x :: l.map b8)
    rw [BitVec.fromLEBytes]
    simp only [QuHash.leDec, ← ih, BitVec.toNat_or, BitVec.toNat_setWidth,
      BitVec.toNat_shiftLeft, List.length_cons, List.length_map]
    have e1 : 2 ^ (8 * (l.length + 1)) = 2 ^ (8 * l.length) * 256 := by rw [Nat.mul_add, Nat.pow_add]
    have e2 : 0 < 2 ^ (8 * l.length) := Nat.two_pow_pos _
    have e3 : (b8 x).toNat = x.bv.toNat := rfl
    generalize (BitVec.fromLEBytes (l.map U8.bv)).toNat = n at *
    rw [e3, e1, Nat.mod_eq_of_lt (a := x.bv.toNat) (by omega), Nat.mod_eq_of_lt (a := n) (by omega), Nat.shiftLeft_eq,
      Nat.mod_eq_of_lt (a := n * 2 ^ 8) (by omega), Nat.or_comm, Nat.mul_comm n, ← Nat.two_pow_add_eq_or_of_lt (by omega)]
    omega

theorem from_le_ok (a : Array Std.U8 8#usize) : (core.num.U64.from_le_bytes a).val = QuHash.leDec (a.val.map b8) := by
  have h := core.num.U64.from_le_bytes.step_spec a
  simp only [lift, WP.spec_ok] at h
  rw [← fromLE_ok]
  show (core.num.U64.from_le_bytes a).bv.toNat = _
  rw [h]; simp

theorem u64At_ok (b : List Std.U8) (i : Nat) (h) : (u64At b i h).val = QuHash.subU64 (b.map b8) i := by
  rw [u64At, from_le_ok, QuHash.subU64]; simp [List.map_take, List.map_drop]

theorem digestAt_ok (b : List Std.U8) (i : Nat) (h) : h48 (digestAt b i h) = QuHash.sub48 (b.map b8) i (by simpa using h) := by
  apply QuHash.Hash48.ext'; simp [h48, digestAt, QuHash.sub48, List.map_take, List.map_drop]

theorem cut_ok (b : List Std.U8) : (cutEvents b).map (·.map evA) = QuHash.decEvents (b.map b8) := by
  induction hn : b.length using Nat.strongRecOn generalizing b with
  | ind n ih =>
    cases b with
    | nil => simp [cutEvents, QuHash.decEvents]
    | cons t b =>
      rw [cutEvents, List.map_cons, QuHash.decEvents]
      by_cases h : 48 ≤ b.length
      · rw [dite_eq_left h, dite_eq_left (by simpa using h), ← List.map_drop, ← ih _ (by simp at hn ⊢; omega) (b.drop 48) rfl]
        have e : h48 (digestAt b 0 (by omega)) = ⟨(b.map b8).take 48, by simp; omega⟩ := by
          rw [digestAt_ok]; apply QuHash.Hash48.ext'; simp [QuHash.sub48]
        cases cutEvents (b.drop 48) <;> simp [evA, e]
      · rw [dite_eq_right h, dite_eq_right (by simpa using h)]; rfl

/-! ### Library functions -/
theorem ne_ok (a b : Hash384) :
    core.cmp.PartialEq.ne.trait_default Hash384.Insts.CoreCmpPartialEqHash384 a b = ok (decide (a ≠ b)) := by
  simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, eq_ok]

theorem ne_opt (a b : Option Hash384) : core.cmp.PartialEq.ne.trait_default
    (core.option.Option.Insts.CoreCmpPartialEqOption Hash384.Insts.CoreCmpPartialEqHash384) a b = ok (decide (a ≠ b)) := by
  cases a <;> cases b <;>
    simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, core.option.Option.Insts.CoreCmpPartialEqOption.eq, eq_ok]

theorem ne_hash (a b : kaspa_hashes.Hash) :
    core.cmp.PartialEq.ne.trait_default kaspa_hashes.Hash.Insts.CoreCmpPartialEqHash a b = ok (decide (a ≠ b)) := by
  simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, kaspa_hashes.Hash.Insts.CoreCmpPartialEqHash.eq, Array.eq_iff]

theorem ne_h48 (a b : Hash384) : (h48 a ≠ h48 b) ↔ a ≠ b := ⟨fun h e => h (by rw [e]), fun h e => h (h48_inj e)⟩

theorem opt_br {T : Type} (o : Option T) : core.option.Option.Insts.CoreOpsTry_traitTry.branch o =
    ok (match o with | some v => .Continue v | none => .Break none) := by cases o <;> rfl

theorem add_chk (x y : Std.U64) : (U64.checked_add x y).map (·.val) = if x.val + y.val < QuHash.U64 then some (x.val + y.val) else none := by
  have h := U64.checked_add_bv_spec x y
  have : U64.max + 1 = QuHash.U64 := by rw [U64.max_eq]
  cases hc : U64.checked_add x y with
  | none => rw [hc] at h; simp only at h; rw [ite_eq_right (by omega)]; rfl
  | some z => rw [hc] at h; simp only at h; rw [ite_eq_left (by omega), Option.map_some, h.2.1]

theorem sub_chk (x y : Std.U64) : (U64.checked_sub x y).map (·.val) = if y.val ≤ x.val then some (x.val - y.val) else none := by
  have h := U64.checked_sub_bv_spec x y
  cases hc : U64.checked_sub x y with
  | none => rw [hc] at h; simp only at h; rw [ite_eq_right (by omega)]; rfl
  | some z => rw [hc] at h; simp only at h; rw [ite_eq_left (by omega), Option.map_some, h.2.1]

theorem mul_chk (x y : Std.U64) : (U64.checked_mul x y).map (·.val) = if x.val * y.val < QuHash.U64 then some (x.val * y.val) else none := by
  have h := U64.checked_mul_bv_spec x y
  have : U64.max + 1 = QuHash.U64 := by rw [U64.max_eq]
  cases hc : U64.checked_mul x y with
  | none => rw [hc] at h; simp only at h; rw [ite_eq_right (by omega)]; rfl
  | some z => rw [hc] at h; simp only at h; rw [ite_eq_left (by omega), Option.map_some, h.2.1]

theorem umul_chk (hw : System.Platform.numBits = 64) (x y : Std.Usize) :
    (Usize.checked_mul x y).map (·.val) = if x.val * y.val < QuHash.U64 then some (x.val * y.val) else none := by
  have h := Usize.checked_mul_bv_spec x y
  have : Usize.max + 1 = QuHash.U64 := by simp [Usize.max, UScalar.max, Usize.numBits, UScalarTy.numBits, hw, QuHash.U64]
  cases hc : Usize.checked_mul x y with
  | none => rw [hc] at h; simp only at h; rw [ite_eq_right (by omega)]; rfl
  | some z => rw [hc] at h; simp only at h; rw [ite_eq_left (by omega), Option.map_some, h.2.1]

/-! ### Cursor metadata -/
/-- The header commitment hash, BLAKE2b-256 with the key `QuHashRoot`, as the abstract hash of the model. -/
noncomputable def H32 (m : QuHash.Bytes) : kaspa_hashes.Hash := quHashRoot (m.map u8)

theorem commitment_ok (c : Cursor) : Cursor.commitment c = ok (H32 (QuHash.encodeMetadata (curA c))) := by
  have e : ∀ x : Std.U64, (QuHash.u64le x.val).map u8 = (core.num.U64.to_le_bytes x).val := fun x => by rw [← to_le_ok, map_u8_b8]
  simp only [Cursor.commitment, kaspa_hashes.hashers.QuHashRoot.new, kaspa_hashes.hashers.QuHashRoot.finalize, b_ok, Hash384.as_bytes,
    kaspa_hashes.hashers.QuHashRoot.Insts.Kaspa_hashesHashersHasherBase.update, Shared0T.Insts.CoreConvertAsRef.as_ref,
    Array.Insts.CoreConvertAsRefSlice.as_ref, kaspa_hashes.hashers.QuHashRoot.Insts.Kaspa_quhashHasherExtensions.write_u64, lift, H32,
    QuHash.encodeMetadata, QuHash.encMeta, QuHash.Cursor.pre, curA, List.map_append, e, h48, map_u8_b8, uncurry]
  simp

/-- wire.rs:24 -/
theorem encode_metadata_ok (c : Cursor) : ∃ a, wire.encode_metadata c = ok a ∧ a.val.map b8 = QuHash.encodeMetadata (curA c) := by
  refine ⟨_, by simp only [wire.encode_metadata, core.convert.IntoFrom.into, zerocopy.byteorder.U64.Insts.CoreConvertFromU64.from, b_ok,
    wire.metadata_bytes]; rfl, ?_⟩
  simp only [Array.from_val, List.map_append, to_le_ok, QuHash.encodeMetadata, QuHash.encMeta, QuHash.Cursor.pre, curA, h48]

/-- wire.rs:44 -/
theorem open_cursor_ok (b : Slice Std.U8) (com : kaspa_hashes.Hash) : ∃ o, wire.open_cursor b com = ok o ∧
    o.map curA = QuHash.openCursor H32 (b.val.map b8) com := by
  rw [wire.open_cursor, wire.read_metadata, QuHash.openCursor]
  by_cases hl : b.val.length = 120
  rotate_left
  · rw [dite_eq_right hl, dite_eq_right (by simpa using hl)]
    exact ⟨none, by simp [opt_br, core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual], rfl⟩
  rw [dite_eq_left hl, dite_eq_left (by simpa using hl)]
  have e1 := digestAt_ok b.val 0 (by omega)
  have e2 := digestAt_ok b.val 48 (by omega)
  have e3 := u64At_ok b.val 96 (by omega)
  have e4 := u64At_ok b.val 104 (by omega)
  have e5 := u64At_ok b.val 112 (by omega)
  rw [← e1, ← e2, ← e3, ← e4, ← e5]
  generalize digestAt b.val 0 _ = hd
  generalize digestAt b.val 48 _ = tl
  generalize u64At b.val 96 _ = len
  generalize u64At b.val 104 _ = cnt
  generalize u64At b.val 112 _ = sk
  clear e1 e2 e3 e4 e5
  have ha := add_chk len sk
  simp only [opt_br, b_ok, zerocopy.byteorder.U64.get, commitment_ok, ne_hash, ne_ok, lift, QuHash.encodeMetadata, curA]
  have k1 : (cnt > len) ↔ cnt.val > len.val := UScalar.lt_equiv _ _
  have k2 : (cnt = 0#u64) ↔ cnt.val = 0 := UScalar.eq_equiv _ _
  have k3 : ((len != 0#u64) = true) ↔ len.val ≠ 0 := by simp
  have k4 : ((sk != 0#u64) = true) ↔ sk.val ≠ 0 := by simp
  have k5 : (decide (hd ≠ tl) = true) ↔ h48 hd ≠ h48 tl := by rw [ne_h48]; simp
  simp only [k1, k2, k3, k4, k5, decide_eq_true_eq]
  generalize H32 _ = x
  have last : (∃ v, U64.checked_add len sk = some v ∧ len.val + sk.val < QuHash.U64) ∨
      (U64.checked_add len sk = none ∧ ¬(len.val + sk.val < QuHash.U64)) := by
    by_cases g : len.val + sk.val < QuHash.U64
    · rw [ite_eq_left g] at ha
      cases hc : U64.checked_add len sk with
      | none => rw [hc] at ha; cases ha
      | some v => exact .inl ⟨v, rfl, g⟩
    · rw [ite_eq_right g] at ha
      cases hc : U64.checked_add len sk with
      | none => exact .inr ⟨rfl, g⟩
      | some v => rw [hc] at ha; cases ha
  by_cases g1 : x = com
  rotate_left
  · exact ⟨none, by rw [ite_eq_left g1], by rw [ite_eq_left (.inl g1)]; rfl⟩
  rw [ite_eq_right (fun h => h g1)]
  by_cases g2 : cnt.val > len.val
  · exact ⟨none, by rw [ite_eq_left g2], by rw [ite_eq_left (.inr g2)]; rfl⟩
  rw [ite_eq_right g2, ite_eq_right (show ¬(x ≠ com ∨ cnt.val > len.val) from fun h => h.elim (· g1) g2)]
  by_cases g3 : cnt.val = 0
  rotate_left
  · rw [ite_eq_right g3, ite_eq_right (fun h => g3 h.1)]
    rcases last with ⟨v, l1, l2⟩ | ⟨l1, l2⟩ <;> rw [l1]
    · exact ⟨_, rfl, by rw [ite_eq_left l2]; rfl⟩
    · exact ⟨none, rfl, by rw [ite_eq_right l2]; rfl⟩
  rw [ite_eq_left g3]
  by_cases g4 : len.val = 0
  rotate_left
  · exact ⟨none, by rw [ite_eq_left g4], by rw [ite_eq_left ⟨g3, .inl g4⟩]; rfl⟩
  rw [ite_eq_right (fun h => h g4)]
  by_cases g5 : sk.val = 0
  rotate_left
  · exact ⟨none, by rw [ite_eq_left g5], by rw [ite_eq_left ⟨g3, .inr (.inl g5)⟩]; rfl⟩
  rw [ite_eq_right (fun h => h g5)]
  by_cases g6 : h48 hd = h48 tl
  rotate_left
  · exact ⟨none, by rw [ite_eq_left g6], by rw [ite_eq_left ⟨g3, .inr (.inr g6)⟩]; rfl⟩
  rw [ite_eq_right (fun h => h g6), ite_eq_right (show ¬(cnt.val = 0 ∧ (len.val ≠ 0 ∨ sk.val ≠ 0 ∨ h48 hd ≠ h48 tl)) from
    fun h => h.2.elim (· g4) (·.elim (· g5) (· g6)))]
  rcases last with ⟨v, l1, l2⟩ | ⟨l1, l2⟩ <;> rw [l1]
  · exact ⟨_, rfl, by rw [ite_eq_left l2]; rfl⟩
  · exact ⟨none, rfl, by rw [ite_eq_right l2]; rfl⟩

/-! ### Links -/
def lkA (l : Hash384 × Std.Usize × Hash384) : QuHash.Hash48 × Nat × QuHash.Hash48 := (h48 l.1, l.2.1.val, h48 l.2.2)

/-- wire.rs:72 -/
theorem encode_link_ok (hw : System.Platform.numBits = 64) (f : Frame) : ∃ a, wire.encode_link f = ok a ∧ a.val.map b8 = QuHash.encodeLink (frA f) := by
  refine ⟨_, by simp only [wire.encode_link, Frame.impl.prev_tail, Frame.impl.events, Frame.impl.frame_root, core.convert.IntoFrom.into,
    zerocopy.byteorder.U64.Insts.CoreConvertFromU64.from, b_ok, lift, wire.link_bytes]; rfl, ?_⟩
  simp only [Array.from_val, List.map_append, to_le_ok, QuHash.encodeLink, cast64 hw, frA, h48, List.length_map]
  simp only [alloc.vec.Vec.deref, Slice.len_val, Slice.length, Slice.from_val]

/-- wire.rs:86 -/
theorem open_link_ok (hw : System.Platform.numBits = 64) (b : Slice Std.U8) (e : Hash384) : ∃ o, wire.open_link b e = ok o ∧
    o.map lkA = QuHash.openLink H (b.val.map b8) (h48 e) := by
  rw [wire.open_link, wire.read_link, QuHash.openLink]
  by_cases hl : b.val.length = 104
  rotate_left
  · rw [dite_eq_right hl, dite_eq_right (by simpa using hl)]
    exact ⟨none, by simp [opt_br, core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual], rfl⟩
  rw [dite_eq_left hl, dite_eq_left (by simpa using hl)]
  have e1 := digestAt_ok b.val 0 (by omega)
  have e2 := u64At_ok b.val 48 (by omega)
  have e3 := digestAt_ok b.val 56 (by omega)
  rw [← e1, ← e2, ← e3]
  generalize digestAt b.val 0 _ = prev
  generalize u64At b.val 48 _ = cnt
  generalize digestAt b.val 56 _ = root
  have hc := castU hw cnt
  have hm : cnt.val ≤ UScalar.max .Usize := by
    have := cnt.hBounds; simp [UScalar.max, UScalarTy.numBits, hw] at this ⊢; omega
  simp only [opt_br, b_ok, zerocopy.byteorder.U64.get, Usize.Insts.CoreConvertTryFromU64TryFromIntError.try_from,
    core.num.tryFromUScalar, ite_eq_left hm, core.result.Result.ok, ne_ok]
  generalize UScalar.cast .Usize cnt = n at *
  obtain ⟨h, h1, h2⟩ := link_ok hw prev n root
  have h3 : (QuHash.Hs H).link (h48 prev) cnt.val (h48 root) = h48 h := by rw [h2, hc]; rfl
  rw [h1, h3]
  have k1 : (n = 0#usize) ↔ cnt.val = 0 := by rw [← hc]; exact UScalar.eq_equiv _ _
  have k2 : (decide (h ≠ e) = true) ↔ h48 h ≠ h48 e := by rw [ne_h48]; simp
  simp only [k1, k2, b_ok]
  by_cases g1 : cnt.val = 0
  · exact ⟨none, by rw [ite_eq_left g1], by rw [ite_eq_left (.inl g1)]; rfl⟩
  rw [ite_eq_right g1]
  by_cases g2 : h48 h = h48 e
  · exact ⟨_, by rw [ite_eq_right (fun h => h g2)], by rw [ite_eq_right (show ¬(cnt.val = 0 ∨ h48 h ≠ h48 e) from fun h => h.elim g1 (· g2))]; simp only [Option.map_some, lkA, hc]⟩
  · exact ⟨none, by rw [ite_eq_left g2], by rw [ite_eq_left (.inr g2)]; rfl⟩

/-! ### Positions -/
def posA (p : wire.decoder.Position) : QuHash.Position :=
  ⟨curA p.cursor, p.verified_frames.val, h48 p.expected_tail, p.remaining_events.val⟩

/-- The two sizes read through `size_of`: `Link` is 104 bytes, `Event` is 49 bytes. -/
structure Sizes : Prop where
  link : core.mem.size_of wire.Link = ok 104#usize
  event : core.mem.size_of Event = ok 49#usize

/-- decoder.rs:20 -/
theorem position_new_ok (c : Cursor) : Out (E := ε) (fun a b => posA a = b) (wire.decoder.Position.new c) (QuHash.Position.new (curA c)) := by
  rw [wire.decoder.Position.new, QuHash.Position.new]
  rcases add_out (E := ε) c.length c.skip with ⟨a, m, h1, h2, h3⟩ | ⟨⟨e, h1⟩, h2⟩
  · refine .inl ⟨_, _, by rw [h1, b_ok], by simp only [curA, h2, e_ok, e_pure]; rfl, ?_⟩
    subst h3; simp [posA, curA]
  · exact .inr ⟨⟨e, by rw [h1, b_fail]⟩, by simp only [curA, h2, e_err]⟩

/-- decoder.rs:24 -/
theorem complete_ok (p : wire.decoder.Position) : wire.decoder.Position.complete p = ok (posA p).complete := by
  rw [wire.decoder.Position.complete]
  congr 1
  simp only [QuHash.Position.complete, posA, curA]
  exact decide_eq_decide.2 (UScalar.eq_equiv _ _)

/-- decoder.rs:28 -/
theorem remaining_bytes_ok (hw : System.Platform.numBits = 64) (sz : Sizes) (p : wire.decoder.Position) :
    ∃ o, wire.decoder.Position.remaining_bytes p = ok o ∧ o.map (·.val) = (posA p).remainingBytes := by
  have e : (posA p).remainingBytes = if p.verified_frames.val ≤ p.cursor.frame_count.val then
      (if (p.cursor.frame_count.val - p.verified_frames.val) * 104 < QuHash.U64 ∧ p.remaining_events.val * 49 < QuHash.U64 ∧
          (p.cursor.frame_count.val - p.verified_frames.val) * 104 + p.remaining_events.val * 49 < QuHash.U64
        then some ((p.cursor.frame_count.val - p.verified_frames.val) * 104 + p.remaining_events.val * 49) else none) else none := rfl
  rw [e]
  have c1 : (UScalar.cast .U64 104#usize).val = 104 := by rw [cast64 hw]; rfl
  have c2 : (UScalar.cast .U64 49#usize).val = 49 := by rw [cast64 hw]; rfl
  simp only [wire.decoder.Position.remaining_bytes, wire.LINK_SIZE, sz.link, sz.event, lift, b_ok, opt_br,
    core.option.Option.Insts.CoreOpsTry_traitFromResidualOptionNever.from_residual]
  have h1 := sub_chk p.cursor.frame_count p.verified_frames
  cases hs1 : U64.checked_sub p.cursor.frame_count p.verified_frames with
  | none =>
    rw [hs1] at h1; simp only [Option.map_none] at h1
    refine ⟨none, by simp only [b_ok], ?_⟩
    by_cases hle : p.verified_frames.val ≤ p.cursor.frame_count.val
    · rw [ite_eq_left hle] at h1; cases h1
    · rw [ite_eq_right hle]; rfl
  | some d =>
    rw [hs1] at h1; simp only [Option.map_some] at h1
    by_cases hle : p.verified_frames.val ≤ p.cursor.frame_count.val
    rotate_left
    · rw [ite_eq_right hle] at h1; cases h1
    rw [ite_eq_left hle] at h1
    rw [ite_eq_left hle]
    have hd : d.val = p.cursor.frame_count.val - p.verified_frames.val := Option.some.inj h1
    rw [← hd]
    simp only [b_ok]
    have h2 := mul_chk d (UScalar.cast .U64 104#usize)
    have h3 := mul_chk p.remaining_events (UScalar.cast .U64 49#usize)
    rw [c1] at h2; rw [c2] at h3
    cases hs2 : U64.checked_mul d (UScalar.cast .U64 104#usize) with
    | none =>
      rw [hs2] at h2
      refine ⟨none, by simp only [b_ok], ?_⟩
      by_cases hl : d.val * 104 < QuHash.U64
      · rw [ite_eq_left hl] at h2; cases h2
      · rw [ite_eq_right (fun h => hl h.1)]; rfl
    | some x =>
      rw [hs2] at h2
      by_cases hl : d.val * 104 < QuHash.U64
      rotate_left
      · rw [ite_eq_right hl] at h2; cases h2
      rw [ite_eq_left hl] at h2
      have hx : x.val = d.val * 104 := Option.some.inj h2
      simp only [b_ok]
      cases hs3 : U64.checked_mul p.remaining_events (UScalar.cast .U64 49#usize) with
      | none =>
        rw [hs3] at h3
        refine ⟨none, by simp only [b_ok], ?_⟩
        by_cases hr : p.remaining_events.val * 49 < QuHash.U64
        · rw [ite_eq_left hr] at h3; cases h3
        · rw [ite_eq_right (fun h => hr h.2.1)]; rfl
      | some y =>
        rw [hs3] at h3
        by_cases hr : p.remaining_events.val * 49 < QuHash.U64
        rotate_left
        · rw [ite_eq_right hr] at h3; cases h3
        rw [ite_eq_left hr] at h3
        have hy : y.val = p.remaining_events.val * 49 := Option.some.inj h3
        refine ⟨U64.checked_add x y, by simp only [b_ok], ?_⟩
        rw [add_chk, hx, hy]
        by_cases ht : d.val * 104 + p.remaining_events.val * 49 < QuHash.U64
        · rw [ite_eq_left ht, ite_eq_left ⟨hl, hr, ht⟩]
        · rw [ite_eq_right ht, ite_eq_right (fun h => ht h.2.2)]

end Bridge
