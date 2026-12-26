import QuHashRust.Decoder
import QuHash.Stream
/-! The stream theorems of `QuHash/Stream.lean`, for the extracted `open_cursor`, `Position::new`, `read` and `complete`. -/
open Aeneas Aeneas.Std Result ControlFlow Error
open kaspa_quhash
set_option linter.unusedVariables false
set_option maxHeartbeats 1000000
namespace Bridge

/-- A receiver: the decoder, the position, and the frames received so far, newest first in the queue. -/
structure RS where
  dec : wire.decoder.FrameDecoder
  pos : wire.decoder.Position
  out : List wire.decoder.VerifiedFrame

/-- `FrameDecoder::default()` at position `p`, see `start_ok`. -/
def RS.start (p : wire.decoder.Position) : RS := ⟨⟨alloc.vec.Vec.new Std.U8, none⟩, p, []⟩

theorem start_ok (p : wire.decoder.Position) :
    wire.decoder.FrameDecoder.Insts.CoreDefaultDefault.default = ok (RS.start p).dec := by
  simp [wire.decoder.FrameDecoder.Insts.CoreDefaultDefault.default, alloc.vec.Vec.Insts.CoreDefaultDefault.default,
    core.option.Option.Insts.CoreDefaultDefault.default, RS.start]

/-- The loop of quhash_import.rs:306, `while !chunk.is_empty()`, around the extracted `read`. The loop itself is written by hand.
`fuel` bounds the iterations; the length of the chunk is always enough. -/
def feedR (m : Std.U64) : Nat → RS → Slice Std.U8 → Result (core.result.Result RS Str)
  | 0, s, l => if l.val = [] then ok (.Ok s) else fail .panic
  | fuel + 1, s, l => if l.val = [] then ok (.Ok s) else do
    let (r, d, rest, p) ← wire.decoder.FrameDecoder.read s.dec l s.pos m
    match r with
    | .Ok v => feedR m fuel ⟨d, p, s.out ++ v.toList⟩ rest
    | .Err e => ok (.Err e)

def rsA (s : RS) : QuHash.DS := ⟨s.dec.bytes.val.map b8, s.dec.pending.map plA, posA s.pos, s.out.map vfA⟩

def FeedOut (x : Result (core.result.Result RS Str)) (y : QuHash.R QuHash.DS) : Prop :=
  (∃ s, x = ok (.Ok s) ∧ y = .ok (rsA s)) ∨ (∃ m h, x = ok (.Err (toStr m h)) ∧ y = .error (.read m)) ∨
  ((∃ e, x = fail e) ∧ y = .error .panic)

theorem feed_ok (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) (n : Nat) (s : RS) (l : Slice Std.U8) :
    FeedOut (feedR m n s l) (QuHash.feed H m.val n (rsA s) (l.val.map b8)) := by
  induction n generalizing s l with
  | zero =>
    rw [feedR, QuHash.feed]
    by_cases h : l.val = []
    · rw [ite_eq_left h, ite_eq_left (by simpa using h)]; exact .inl ⟨s, rfl, rfl⟩
    · rw [ite_eq_right h, ite_eq_right (by simpa using h)]; exact .inr (.inr ⟨⟨_, rfl⟩, rfl⟩)
  | succ n ih =>
    rw [feedR, QuHash.feed]
    by_cases h : l.val = []
    · rw [ite_eq_left h, ite_eq_left (by simpa using h)]; exact .inl ⟨s, rfl, rfl⟩
    rw [ite_eq_right h, ite_eq_right (by simpa using h)]
    have hr := read_ok hw eb sz s.dec l s.pos m
    have e : (⟨(rsA s).bytes, (rsA s).pending⟩ : QuHash.Decoder) = decA s.dec := rfl
    rw [e, show (rsA s).pos = posA s.pos from rfl]
    rcases hr with ⟨v, d, i, p, h1, h2⟩ | ⟨msg, hm, d, i, h1, h2⟩ | ⟨⟨e, h1⟩, h2⟩
    · rw [h1, h2, e_ok, b_ok]
      have := ih ⟨d, p, s.out ++ v.toList⟩ i
      have e2 : rsA ⟨d, p, s.out ++ v.toList⟩ = ⟨(decA d).bytes, (decA d).pending, posA p, (rsA s).out ++ (v.map vfA).toList⟩ := by
        cases v <;> simp [rsA, decA]
      rw [e2] at this
      exact this
    · rw [h1, h2, e_err, b_ok]; exact .inr (.inl ⟨msg, hm, rfl, rfl⟩)
    · rw [h1, h2, e_err, b_fail]; exact .inr (.inr ⟨⟨e, rfl⟩, rfl⟩)

/-! ### The model determines the Rust values -/
theorem val_inj {ty : UScalarTy} {a b : UScalar ty} (h : a.val = b.val) : a = b := UScalar.eq_of_val_eq h
theorem ok_inj {α : Type} {a b : α} (h : (ok a : Result α) = ok b) : a = b := by simpa using h
theorem list_inj {α β : Type} {f : α → β} (hf : ∀ a b, f a = f b → a = b) {a b : List α} (h : a.map f = b.map f) : a = b :=
  List.map_injective_iff.2 (fun x y => hf x y) h
theorem opt_inj {α β : Type} {f : α → β} (hf : ∀ a b, f a = f b → a = b) {a b : Option α} (h : a.map f = b.map f) : a = b := by
  cases a <;> cases b <;> simp at h ⊢; exact hf _ _ h
theorem vec_inj {α : Type} {a b : alloc.vec.Vec α} (h : a.val = b.val) : a = b := by
  exact alloc.vec.Vec.ext _ _ h
theorem evA_inj (a b : Event) (h : evA a = evA b) : a = b := by
  cases a; cases b; simp only [evA, QuHash.Event.mk.injEq] at h; rw [b8_inj h.1, h48_inj h.2]
theorem frA_inj (a b : Frame) (h : frA a = frA b) : a = b := by
  cases a; cases b; simp only [frA, QuHash.Frame.mk.injEq] at h
  rw [h48_inj h.1, h48_inj h.2.1, vec_inj (list_inj evA_inj h.2.2)]
theorem curA_inj (a b : Cursor) (h : curA a = curA b) : a = b := by
  cases a; cases b; simp only [curA, QuHash.Cursor.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4, h5, h6⟩ := h
  rw [h48_inj h1, h48_inj h2, val_inj h3, val_inj h4, val_inj h5, val_inj h6]
theorem posA_inj (a b : wire.decoder.Position) (h : posA a = posA b) : a = b := by
  cases a; cases b; simp only [posA, QuHash.Position.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4⟩ := h
  rw [curA_inj _ _ h1, val_inj h2, h48_inj h3, val_inj h4]
theorem plA_inj (a b : wire.decoder.PendingLink) (h : plA a = plA b) : a = b := by
  cases a; cases b; simp only [plA, QuHash.PLink.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4⟩ := h
  rw [h48_inj h1, h48_inj h2, val_inj h3, val_inj h4]
theorem vfA_inj (a b : wire.decoder.VerifiedFrame) (h : vfA a = vfA b) : a = b := by
  cases a; cases b; simp only [vfA, QuHash.VFrame.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4⟩ := h
  rw [val_inj h1, h48_inj h2, frA_inj _ _ h3, val_inj h4]
theorem rsA_inj (a b : RS) (h : rsA a = rsA b) : a = b := by
  obtain ⟨⟨a1, a2⟩, a3, a4⟩ := a; obtain ⟨⟨b1, b2⟩, b3, b4⟩ := b
  simp only [rsA, QuHash.DS.mk.injEq] at h
  obtain ⟨h1, h2, h3, h4⟩ := h
  rw [vec_inj (list_inj (fun x y => b8_inj) h1), opt_inj plA_inj h2, posA_inj _ _ h3, list_inj vfA_inj h4]

/-- Equal, or both panic. -/
def EqOrFail {α : Type} (x y : Result α) : Prop := x = y ∨ ((∃ e, x = fail e) ∧ ∃ e, y = fail e)

theorem FeedOut.eq {x x' y} (h : FeedOut x y) (h' : FeedOut x' y) : EqOrFail x x' := by
  rcases h with ⟨s, h1, h2⟩ | ⟨m, h, h1, h2⟩ | ⟨h1, h2⟩ <;> rcases h' with ⟨s', h3, h4⟩ | ⟨m', h', h3, h4⟩ | ⟨h3, h4⟩ <;>
    rw [h2] at h4 <;> try (cases h4; done)
  · left; rw [h1, h3, rsA_inj _ _ (Except.ok.inj h4)]
  · left; simp only [Except.error.injEq, QuHash.Err.read.injEq] at h4; subst h4; rw [h1, h3]
  · exact .inr ⟨h1, h3⟩

/-- Feed `a`, then `b`. An error ends the stream. -/
def feed2 (m : Std.U64) (s : RS) (a b : Slice Std.U8) : Result (core.result.Result RS Str) := do
  let r ← feedR m a.val.length s a
  match r with
  | .Ok s' => feedR m b.val.length s' b
  | .Err e => ok (.Err e)

/-- **Chunk boundaries do not matter.** Feeding `a` and then `b` gives the same decoder, position and frames as feeding `a ++ b`,
or the same error. `hi`: the buffer is shorter than the piece being collected; it holds at the start and after every success. -/
theorem rust_feed_chunks (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) (s : RS)
    (hi : QuHash.DInv (rsA s)) (a b ab : Slice Std.U8) (hab : ab.val = a.val ++ b.val) :
    EqOrFail (feedR m ab.val.length s ab) (feed2 m s a b) := by
  have h1 := feed_ok hw eb sz m ab.val.length s ab
  have h2 := feed_ok hw eb sz m a.val.length s a
  have hc := QuHash.feed_chunks (H48 := H) m.val (rsA s) hi (a.val.map b8) (b.val.map b8)
  rw [← List.map_append, ← hab, List.length_map, List.length_map, List.length_map] at hc
  rw [hc] at h1
  refine h1.eq ?_
  rw [feed2]
  rcases h2 with ⟨s', g1, g2⟩ | ⟨msg, h, g1, g2⟩ | ⟨⟨e, g1⟩, g2⟩
  · rw [g1, g2, e_ok, b_ok]; exact feed_ok hw eb sz m b.val.length s' b
  · rw [g1, g2, e_err, b_ok]; exact .inr (.inl ⟨msg, h, rfl, rfl⟩)
  · rw [g1, g2, e_err, b_fail]; exact .inr (.inr ⟨⟨e, rfl⟩, rfl⟩)

theorem start_inv (p : wire.decoder.Position) : QuHash.DInv (rsA (RS.start p)) := by simp [rsA, RS.start, QuHash.DInv]

theorem feed_inv (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) (s s' : RS)
    (hi : QuHash.DInv (rsA s)) (l : Slice Std.U8) (h : feedR m l.val.length s l = ok (.Ok s')) : QuHash.DInv (rsA s') := by
  rcases feed_ok hw eb sz m l.val.length s l with ⟨t, g1, g2⟩ | ⟨msg, hm, g1, _⟩ | ⟨⟨e, g1⟩, _⟩
  · rw [h] at g1; cases ok_inj g1
    rw [QuHash.feed_eq_fold (H48 := H) m.val _ _ hi _ (by simp)] at g2
    exact QuHash.fold_inv hi g2
  · rw [h] at g1; cases ok_inj g1
  · rw [h] at g1; simp at g1

/-- The extracted `open_cursor` and `Position::new` produce the position the stream theorems start from. -/
theorem opened {md : Slice Std.U8} {com : kaspa_hashes.Hash} {c : Cursor} (hc : wire.open_cursor md com = ok (some c)) :
    QuHash.openCursor H32 (md.val.map b8) com = some (curA c) ∧ QuHash.Opened (curA c) ∧
    ∃ p, wire.decoder.Position.new c = ok p ∧ QuHash.PosInv H (curA c) (posA p) [] := by
  obtain ⟨o, h1, h2⟩ := open_cursor_ok md com
  rw [hc] at h1; cases ok_inj h1
  have h2 := h2.symm
  have ho := (QuHash.openCursor_sound H32 h2).2.2
  obtain ⟨q, q1, q2⟩ := QuHash.PosInv.new (H48 := H) ho
  refine ⟨h2, ho, ?_⟩
  rcases position_new_ok (ε := String) c with ⟨p, r, p1, p2, p3⟩ | ⟨_, p2⟩
  · rw [q1] at p2; cases p2; exact ⟨p, p1, p3 ▸ q2⟩
  · rw [q1] at p2; cases p2

/-- **No panic.** After `open_cursor` accepts, no sequence of bytes makes the decoder panic. -/
theorem rust_stream_safe (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) {md : Slice Std.U8}
    {com : kaspa_hashes.Hash} {c : Cursor} (hc : wire.open_cursor md com = ok (some c)) (l : Slice Std.U8) :
    ∃ p, wire.decoder.Position.new c = ok p ∧ ∃ r, feedR m l.val.length (RS.start p) l = ok r := by
  obtain ⟨_, ho, p, p1, p2⟩ := opened hc
  refine ⟨p, p1, ?_⟩
  rcases feed_ok hw eb sz m l.val.length (RS.start p) l with ⟨t, g1, _⟩ | ⟨msg, hm, g1, _⟩ | ⟨_, g2⟩
  · exact ⟨_, g1⟩
  · exact ⟨_, g1⟩
  · rw [QuHash.feed_eq_fold (H48 := H) m.val _ _ (start_inv p) _ (by simp)] at g2
    exact absurd g2 (QuHash.fold_spec (m := m.val) ho (l.val.map b8) (s := rsA (RS.start p)) (got := [])
      ⟨p2, by simp [rsA, RS.start, QuHash.DInv], by simp [rsA, RS.start], by simp [rsA, RS.start]⟩).1

/-- **Soundness.** `com` is the commitment of the queue `(c0, fs0)`. If `open_cursor` accepts a peer's cursor against `com` and the
decoder accepts the stream up to `complete`, the received frames are `fs0`, or a hash collision is exhibited. -/
theorem rust_stream_sound (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) {c0 : Cursor}
    {fs0 : List (QuHash.Frame QuHash.Hash48)} (w0 : QuHash.CWF hs (curA c0) fs0) {com : kaspa_hashes.Hash}
    (hcom : Cursor.commitment c0 = ok com) {md : Slice Std.U8} {c : Cursor} (hc : wire.open_cursor md com = ok (some c))
    {p : wire.decoder.Position} (hp : wire.decoder.Position.new c = ok p) {l : Slice Std.U8} {s : RS}
    (hf : feedR m l.val.length (RS.start p) l = ok (.Ok s)) (hd : wire.decoder.Position.complete s.pos = ok true) :
    ∃ got, QuHash.VSeq H (curA c) [] (s.out.map vfA) got ∧ QuHash.CWF hs (curA c) got ∧
      (((curA c).pre = (curA c0).pre ∧ got = fs0 ∧ QuHash.active (curA c) got = QuHash.active (curA c0) fs0) ∨
        QuHash.ByteCollision32 H32 ∨ QuHash.ByteCollision H) := by
  obtain ⟨h1, ho, q, q1, q2⟩ := opened hc
  rw [hp] at q1; cases ok_inj q1
  rw [commitment_ok] at hcom; cases ok_inj hcom
  rw [complete_ok] at hd
  rcases feed_ok hw eb sz m l.val.length (RS.start p) l with ⟨t, g1, g2⟩ | ⟨msg, hm, g1, _⟩ | ⟨⟨e, g1⟩, _⟩
  · rw [hf] at g1; cases ok_inj g1
    rw [QuHash.feed_eq_fold (H48 := H) m.val _ _ (start_inv p) _ (by simp)] at g2
    exact QuHash.stream_sound (H48 := H) (H32 := H32) w0 h1 q2 g2 (ok_inj hd)
  · rw [hf] at g1; cases ok_inj g1
  · rw [hf] at g1; simp at g1

/-- **Round trip.** For any well-formed queue `(c0, fs)`: `open_cursor` accepts the bytes of `encode_metadata` against the
commitment, and the decoder accepts the stream of the frames (newest first; each link followed by its events), ends in `complete`
and returns the frames. `hm`: no frame above the receiver's event limit. -/
theorem rust_stream_accepted (hw : System.Platform.numBits = 64) (eb : EventBytes) (sz : Sizes) (m : Std.U64) {c0 : Cursor}
    {fs : List (QuHash.Frame QuHash.Hash48)} (w : QuHash.CWF hs (curA c0) fs) (hm : ∀ f ∈ fs, f.events.length ≤ m.val)
    (h49 : ∀ f ∈ fs, f.events.length * 49 < QuHash.U64) {com : kaspa_hashes.Hash} (hcom : Cursor.commitment c0 = ok com)
    {md : Array Std.U8 120#usize} (hmd : wire.encode_metadata c0 = ok md) (l : Slice Std.U8) (hl : l.val.map b8 = QuHash.encStream fs) :
    ∃ c p s, wire.open_cursor (Array.to_slice md) com = ok (some c) ∧ wire.decoder.Position.new c = ok p ∧
      feedR m l.val.length (RS.start p) l = ok (.Ok s) ∧ wire.decoder.Position.complete s.pos = ok true ∧
      s.out.map (fun v => frA v.frame) = fs.reverse := by
  obtain ⟨a, a1, a2⟩ := encode_metadata_ok c0
  rw [hmd] at a1; cases ok_inj a1
  rw [commitment_ok] at hcom; cases ok_inj hcom
  obtain ⟨o, h1, h2⟩ := open_cursor_ok (Array.to_slice md) (H32 (QuHash.encodeMetadata (curA c0)))
  rw [Array.val_to_slice, a2, QuHash.openCursor_encode H32 w] at h2
  cases o with
  | none => cases h2
  | some c =>
    have hcc : curA c = { curA c0 with nextSeq := (curA c0).frameCount } := Option.some.inj h2
    obtain ⟨_, ho, p, p1, p2⟩ := opened h1
    have w' : QuHash.CWF hs (curA c) fs := by rw [hcc]; exact ⟨w.chain, w.count, w.len, w.skip0, w.skip, Nat.le_refl _, Nat.lt_of_le_of_lt w.seq w.seqB, w.lenB⟩
    obtain ⟨s', e1, _, e3, _, _, e6, _⟩ := QuHash.stream_accepted (H48 := H) (m := m.val) ho w' hm h49 p2
    refine ⟨c, p, ?_⟩
    rcases feed_ok hw eb sz m l.val.length (RS.start p) l with ⟨t, g1, g2⟩ | ⟨msg, hh, _, g2⟩ | ⟨_, g2⟩ <;>
      rw [QuHash.feed_eq_fold (H48 := H) m.val _ _ (start_inv p) _ (by simp), hl] at g2 <;>
      have e1 : (QuHash.encStream fs).foldlM (QuHash.bstep H m.val) (rsA (RS.start p)) = .ok s' := e1 <;>
      rw [e1] at g2
    · cases g2
      refine ⟨t, h1, p1, g1, by rw [complete_ok]; exact congrArg ok e3, ?_⟩
      rw [← e6]; simp [rsA, vfA]
    · cases g2
    · cases g2

end Bridge
