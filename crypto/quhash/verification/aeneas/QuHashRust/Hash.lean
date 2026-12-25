import QuHashRust.Funs
import QuHash.Wire
/-!
The functions extracted by Aeneas from `crypto/quhash/src/queue.rs` compute the hand-written model `QuHash.apply`.
Generated files: `Types.lean`, `Funs.lean`. Hand-written external functions: `FunsExternal.lean` (see `ext.py`).
-/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option maxHeartbeats 1000000
namespace Bridge

/-! ### Values -/
def b8 (x : Std.U8) : UInt8 := ⟨x.bv⟩
def u8 (x : UInt8) : Std.U8 := ⟨x.toBitVec⟩
@[simp] theorem b8_u8 (x : UInt8) : b8 (u8 x) = x := rfl
@[simp] theorem u8_b8 (x : Std.U8) : u8 (b8 x) = x := rfl
theorem b8_inj {x y : Std.U8} (h : b8 x = b8 y) : x = y := by rw [← u8_b8 x, h, u8_b8]
@[simp] theorem map_b8_u8 (l : List UInt8) : (l.map u8).map b8 = l := by simp [Function.comp_def]
@[simp] theorem map_u8_b8 (l : List Std.U8) : (l.map b8).map u8 = l := by simp [Function.comp_def]

def h48 (d : Hash384) : QuHash.Hash48 := ⟨d.val.map b8, by simp⟩
theorem h48_inj {a b : Hash384} (h : h48 a = h48 b) : a = b := by
  have e : a.val.map b8 = b.val.map b8 := congrArg QuHash.Hash48.bytes h
  have e2 : a.val = b.val := by rw [← map_u8_b8 a.val, e, map_u8_b8]
  exact Array.eq_iff a b |>.mpr e2

def evA (e : Event) : QuHash.Event QuHash.Hash48 := ⟨b8 e.tag, h48 e.digest⟩
def frA (f : Frame) : QuHash.Frame QuHash.Hash48 := ⟨h48 f.prev_tail, h48 f.frame_root, f.events.val.map evA⟩
def curA (c : Cursor) : QuHash.Cursor QuHash.Hash48 :=
  ⟨h48 c.head_hash, h48 c.tail_hash, c.length.val, c.frame_count.val, c.skip.val, c.next_seq.val⟩

/-- The four personalizations of lib.rs:50-54. -/
def domStr : QuHash.Dom → List Std.U8
  | .init => INIT.val | .page => PAGE.val | .node => NODE.val | .link => LINK_FRAME.val

/-- BLAKE2b-384 under a QuHash personalization, as the abstract hash of the model. -/
noncomputable def H (d : QuHash.Dom) (m : QuHash.Bytes) : QuHash.Hash48 :=
  ⟨(blake2b 48#usize (domStr d) (m.map u8)).1.val.map b8, by
    have := (blake2b 48#usize (domStr d) (m.map u8)).2; simp [this]⟩

/-- What `zerocopy` guarantees for `events.as_bytes()`: tag and digest of every event, in order (`#[repr(C)]`, no padding). -/
def EventBytes : Prop := ∀ s : Slice Event, s.val.length ≤ 64 → ∃ b,
  zerocopy.IntoBytes.as_bytes.default (Slice.Insts.ZerocopyIntoBytes
      (Event.Insts.ZerocopyIntoBytes U8.Insts.ZerocopyIntoBytes
      (Hash384.Insts.ZerocopyIntoBytes (Array.Insts.ZerocopyIntoBytes 48#usize
      U8.Insts.ZerocopyIntoBytes))
      (Tuple.Insts.ZerocopyUtilMacro_utilPaddingFreeT0 Event)))
      (Slice.Insts.ZerocopyImmutable (Event.Insts.ZerocopyImmutable
      U8.Insts.ZerocopyImmutable (Hash384.Insts.ZerocopyImmutable
      (Array.Insts.ZerocopyImmutable 48#usize U8.Insts.ZerocopyImmutable)))) s = ok b ∧
    b.val.map b8 = QuHash.encEvents (s.val.map evA)

theorem b_ok {α β : Type _} (x : α) (f : α → Result β) : Std.bind (ok x) f = f x := by simp
theorem b_fail {α β : Type _} (e : Error) (f : α → Result β) : Std.bind (fail e) f = fail e := by simp

/-! ### Hashing -/
theorem hasher_ok (d : QuHash.Dom) (s : Slice Std.U8) (hs : s.val = domStr d) (hl : s.val.length ≤ 16) :
    hasher s = ok ⟨⟨48#usize, domStr d⟩, []⟩ := by
  simp [hasher, blake2b_simd.Params.new, blake2b_simd.Params.hash_length, blake2b_simd.Params.personal,
    blake2b_simd.Params.to_state, Hash384.SIZE, hl, ← hs]

theorem finalize_ok (d : QuHash.Dom) (m : List Std.U8) :
    ∃ h, finalize ⟨⟨48#usize, domStr d⟩, m⟩ = ok h ∧ h48 h = H d (m.map b8) := by
  have hl := (blake2b 48#usize (domStr d) m).2
  refine ⟨.from (blake2b 48#usize (domStr d) m).1.val (by simpa using hl), ?_, ?_⟩
  · simp [finalize, blake2b_simd.State.finalize, blake2b_simd.Hash.as_bytes, core.array.TryFromArrayCopySlice.try_from,
      core.result.Result.unwrap, hl]
  · simp only [h48, H, map_u8_b8]; simp



theorem leEnc_eq (k : Nat) : ∀ (w : Nat) (x : BitVec w), w = 8 * k →
    x.toLEBytes.map (fun b => b8 (@UScalar.mk UScalarTy.U8 b)) = QuHash.leEnc k x.toNat := by
  induction k with
  | zero => intro w x h; subst h; simp [BitVec.toLEBytes, QuHash.leEnc]
  | succ k ih =>
    intro w x h
    rw [BitVec.toLEBytes, ite_eq_left (by omega), List.map_cons, ih _ _ (by omega), QuHash.leEnc]
    congr 1
    · apply UInt8.toBitVec_inj.1
      simp only [b8, UInt8.toBitVec_ofNat']
      ext i hi; simp [BitVec.getLsbD, BitVec.getElem_setWidth]
    · congr 1
      have := x.isLt
      simp only [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
      apply Nat.mod_eq_of_lt
      rw [Nat.div_lt_iff_lt_mul (by decide), ← Nat.pow_add]
      rwa [show w - 8 + 8 = w by omega]

theorem to_le_ok (x : Std.U64) : (core.num.U64.to_le_bytes x).val.map b8 = QuHash.u64le x.val := by
  have h := core.num.U64.to_le_bytes.step_spec x
  simp only [lift, WP.spec_ok] at h
  rw [h, List.map_map]
  exact leEnc_eq 8 64 x.bv rfl

theorem hpage (es : List (QuHash.Event QuHash.Hash48)) :
    QuHash.liftH H (.page es) = H .page (QuHash.u64le es.length ++ QuHash.encEvents es) := rfl

theorem cast64 (hw : System.Platform.numBits = 64) (x : Std.Usize) : (UScalar.cast .U64 x).val = x.val := by
  have := x.hBounds
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  simp [UScalarTy.numBits, hw] at this ⊢; exact this

theorem castU (hw : System.Platform.numBits = 64) (x : Std.U64) : (UScalar.cast .Usize x).val = x.val := by
  have := x.hBounds
  rw [UScalar.cast_val_eq]
  apply Nat.mod_eq_of_lt
  simp [UScalarTy.numBits, hw] at this ⊢; exact this

theorem page_hash_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (s : Slice Event) (hs : s.val.length ≤ 64) :
    ∃ h, page_hash s = ok h ∧ h48 h = QuHash.liftH H (.page (s.val.map evA)) := by
  obtain ⟨b, hb, hb2⟩ := eb s hs
  obtain ⟨h, hf, he⟩ := finalize_ok .page ((core.num.U64.to_le_bytes (UScalar.cast .U64 (Slice.len s))).val ++ b.val)
  refine ⟨h, ?_, ?_⟩
  · rw [page_hash, hasher_ok .page PAGE rfl (by simp [PAGE])]
    simp only [b_ok, HasherExtensions.write_len.default, lift,
      blake2b_simd.State.Insts.Kaspa_quhashHasherExtensions.write_u64, blake2b_simd.State.update, hb]
    simpa using hf
  · rw [he, hpage, List.map_append, to_le_ok, hb2, cast64 hw]
    simp

theorem as_slice (h : Hash384) : (Array.to_slice h).val = h.val := Array.val_to_slice h

theorem node_ok (l r : Hash384) : ∃ h, (do
    let s ← hasher NODE
    let a ← Hash384.as_bytes l
    let s1 ← lift (Array.to_slice a)
    let (s2, _) ← blake2b_simd.State.update s s1
    let a1 ← Hash384.as_bytes r
    let s3 ← lift (Array.to_slice a1)
    let (s4, _) ← blake2b_simd.State.update s2 s3
    finalize s4) = ok h ∧ h48 h = QuHash.liftH H (.node (h48 l) (h48 r)) := by
  obtain ⟨h, hf, he⟩ := finalize_ok .node (l.val ++ r.val)
  refine ⟨h, ?_, ?_⟩
  · rw [hasher_ok .node NODE rfl (by simp [NODE])]
    simpa [Hash384.as_bytes, blake2b_simd.State.update, lift] using hf
  · rw [he]; simp [QuHash.liftH, QuHash.encPre, h48]

theorem link_ok (hw : System.Platform.numBits = 64) (b : Hash384) (n : Std.Usize) (r : Hash384) :
    ∃ h, link_frame b n r = ok h ∧ h48 h = QuHash.liftH H (.link (h48 b) n.val (h48 r)) := by
  obtain ⟨h, hf, he⟩ := finalize_ok .link (b.val ++ (core.num.U64.to_le_bytes (UScalar.cast .U64 n)).val ++ r.val)
  refine ⟨h, ?_, ?_⟩
  · rw [link_frame, hasher_ok .link LINK_FRAME rfl (by simp [LINK_FRAME])]
    simpa [Hash384.as_bytes, blake2b_simd.State.update, lift, HasherExtensions.write_len.default,
      blake2b_simd.State.Insts.Kaspa_quhashHasherExtensions.write_u64] using hf
  · rw [he, List.map_append, List.map_append, to_le_ok, cast64 hw]; simp [QuHash.liftH, QuHash.encPre, h48]

theorem initial_ok : ∃ c, Cursor.initial = ok c ∧ curA c = QuHash.Cursor.initial (QuHash.hashes (QuHash.liftH H)) := by
  obtain ⟨h, hf, he⟩ := finalize_ok .init []
  refine ⟨⟨h, h, 0#u64, 0#u64, 0#u64, 0#u64⟩, ?_, ?_⟩
  · rw [Cursor.initial, hasher_ok .init INIT rfl (by simp [INIT])]
    simp only [b_ok, hf]
  · simp [curA, QuHash.Cursor.initial, QuHash.hashes, he, QuHash.liftH, QuHash.encPre]

theorem split_ok {T : Type} (s : Slice T) (n : Std.Usize) (h : n.val ≤ s.val.length) :
    ∃ a b, core.slice.Slice.split_at s n = ok (a, b) ∧ a.val = s.val.take n.val ∧ b.val = s.val.drop n.val := by
  refine ⟨_, _, by rw [core.slice.Slice.split_at, dite_eq_left (by simpa using h)], ?_, ?_⟩ <;> simp

theorem tryMk_ok {ty : UScalarTy} {x : Nat} (h : x < 2 ^ ty.numBits) : ∃ a, UScalar.tryMk ty x = ok a ∧ a.val = x := by
  have h1 := UScalar.tryMk_eq ty x
  generalize UScalar.tryMk ty x = r at h1
  cases r with
  | ret r => exact ⟨r, rfl, by simpa using h1.1⟩
  | vis i k => cases i; simp [UScalar.inBounds] at h1; omega
  | div => simp at h1

theorem half_ok (hw : System.Platform.numBits = 64) (n : Std.Usize) (h1 : 1 < n.val) (h2 : n.val ≤ 2 ^ 62) :
    ∃ a b, core.num.Usize.next_power_of_two n = ok a ∧ a / 2#usize = ok b ∧ b.val = QuHash.nextPow2 n.val / 2 := by
  have hb := QuHash.half_bounds h1
  have e : QuHash.nextPow2 n.val = 2 * (QuHash.nextPow2 n.val / 2) := by
    rw [QuHash.half_nextPow2 h1, QuHash.nextPow2, ite_eq_right (by omega), Nat.pow_succ]; omega
  obtain ⟨a, h3, h4⟩ := tryMk_ok (ty := .Usize) (x := QuHash.nextPow2 n.val) (by
    have : UScalarTy.Usize.numBits = 64 := hw
    rw [this]; omega)
  obtain ⟨b, h5, h6⟩ := UScalar.div_spec a (y := 2#usize) (by simp)
  exact ⟨a, b, h3, h5, by rw [h6, h4]; simp⟩

theorem page_tree_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) : ∀ (n : Nat) (s : Slice Event), s.val.length ≤ n → n ≤ 2 ^ 62 →
    ∃ h, page_tree s = ok h ∧ h48 h = QuHash.pageTree (QuHash.liftH H) (s.val.map evA) := by
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
    intro s hs hn
    rw [page_tree]
    by_cases hp : s.val.length ≤ 64
    · obtain ⟨h, e1, e2⟩ := page_hash_ok hw eb s hp
      refine ⟨h, ?_, by rw [e2, QuHash.pageTree_page _ (by simpa [QuHash.PAGE] using hp)]⟩
      simp only [PAGE_SIZE]
      rw [ite_eq_left (by simpa using hp)]; exact e1
    · simp only [PAGE_SIZE]
      rw [ite_eq_right (by simpa using hp)]
      obtain ⟨a, b, h1, h2, h3⟩ := half_ok hw (Slice.len s) (by simp; omega) (by simp; omega)
      have hb := QuHash.half_bounds (n := s.val.length) (by omega)
      have h3' : b.val = QuHash.nextPow2 s.val.length / 2 := by simpa using h3
      obtain ⟨l, r, h4, h5, h6⟩ := split_ok s b (by omega)
      have hll : l.val.length = b.val := by rw [h5]; simp; omega
      have hrl : r.val.length = s.val.length - b.val := by rw [h6]; simp
      obtain ⟨x, h7, h8⟩ := ih l.val.length (by omega) l (le_refl _) (by omega)
      obtain ⟨y, h9, h10⟩ := ih r.val.length (by omega) r (le_refl _) (by omega)
      obtain ⟨h, h11, h12⟩ := node_ok x y
      refine ⟨h, ?_, ?_⟩
      · simp only [h1, h2, h4, b_ok]; simp only [h7, h9, b_ok, uncurry]; exact h11
      · rw [h12, h8, h10, QuHash.pageTree_node (es := s.val.map evA) _ (by simpa [QuHash.PAGE] using hp), h5, h6, h3']
        simp [List.map_take, List.map_drop]

theorem frame_root_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (s : Slice Event) (hs : s.val.length ≤ 2 ^ 62) :
    ∃ o, frame_root s = ok o ∧ o.map h48 = QuHash.frameRoot (QuHash.hashes (QuHash.liftH H)) (s.val.map evA) := by
  obtain ⟨h, h1, h2⟩ := page_tree_ok hw eb _ s hs (le_refl _)
  by_cases he : s.val = []
  · exact ⟨none, by simp [frame_root, core.bool.Bool.then, he], by simp [QuHash.frameRoot, he]⟩
  · refine ⟨some h, ?_, by simp [QuHash.frameRoot, he, h2, QuHash.hashes]⟩
    simp [frame_root, core.bool.Bool.then, he, frame_root.closure.Insts.CoreOpsFunctionFnOnceTupleHash384.call_once, h1]

end Bridge
