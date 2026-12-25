import QuHash.Bytes
/-!
`crypto/quhash/src/wire.rs` and `wire/decoder.rs`.
Errors returned to the peer are `Err.read msg`; panics stay `Err.panic`.
-/
set_option linter.unusedSectionVars false
namespace QuHash

variable {Q : Type} [DecidableEq Q] (H32 : Bytes → Q) (H48 : Dom → Bytes → Hash48)

abbrev Hs (H48 : Dom → Bytes → Hash48) : Hashes Hash48 := hashes (liftH H48)

/-- bytes `i..i+48`, as a digest -/
def sub48 (b : Bytes) (i : Nat) (h : i + 48 ≤ b.length) : Hash48 := ⟨(b.drop i).take 48, by simp; omega⟩
def subU64 (b : Bytes) (i : Nat) : Nat := leDec ((b.drop i).take 8)

theorem subU64_lt (b : Bytes) (i : Nat) : subU64 b i < U64 := by
  have h := leDec_lt ((b.drop i).take 8)
  have : 256 ^ ((b.drop i).take 8).length ≤ 256 ^ 8 := Nat.pow_le_pow_right (by omega) (by simp; omega)
  unfold subU64; exact Nat.lt_of_lt_of_le h (by simpa using this)

/-- wire.rs:28 `encode_metadata`; the same bytes are the preimage of `commitment()`, lib.rs:385. -/
def encodeMetadata (c : Cursor Hash48) : Bytes := encMeta c.pre

/-- wire.rs:40 `open_cursor` -/
def openCursor (b : Bytes) (com : Q) : Option (Cursor Hash48) :=
  if h : b.length = 120 then
    let c : Cursor Hash48 := ⟨sub48 b 0 (by omega), sub48 b 48 (by omega), subU64 b 96, subU64 b 104, subU64 b 112, subU64 b 104⟩
    if H32 (encMeta c.pre) ≠ com ∨ c.frameCount > c.length then none
    else if c.frameCount = 0 ∧ (c.length ≠ 0 ∨ c.skip ≠ 0 ∨ c.headHash ≠ c.tailHash) then none
    else if c.length + c.skip < U64 then some c else none
  else none

/-- What an accepted cursor satisfies. -/
structure Opened (c : Cursor Hash48) : Prop where
  le : c.frameCount ≤ c.length
  empty : c.frameCount = 0 → c.length = 0 ∧ c.skip = 0 ∧ c.headHash = c.tailHash
  sum : c.length + c.skip < U64
  seq : c.nextSeq = c.frameCount

theorem enc_dec_meta (b : Bytes) (h : b.length = 120) :
    encMeta (sub48 b 0 (by omega), sub48 b 48 (by omega), subU64 b 96, subU64 b 104, subU64 b 112) = b := by
  have e : ∀ i, i + 8 ≤ 120 → u64le (subU64 b i) = (b.drop i).take 8 := by
    intro i hi
    have := leEnc_leDec ((b.drop i).take 8)
    rwa [show ((b.drop i).take 8).length = 8 by simp; omega] at this
  simp only [encMeta, e 96 (by omega), e 104 (by omega), e 112 (by omega), sub48]
  have h1 : b = b.take 48 ++ b.drop 48 := (List.take_append_drop _ _).symm
  have h2 : b.drop 48 = (b.drop 48).take 48 ++ b.drop 96 := by
    rw [show b.drop 96 = (b.drop 48).drop 48 by rw [List.drop_drop], List.take_append_drop]
  have h3 : b.drop 96 = (b.drop 96).take 8 ++ b.drop 104 := by
    rw [show b.drop 104 = (b.drop 96).drop 8 by rw [List.drop_drop], List.take_append_drop]
  have h4 : b.drop 104 = (b.drop 104).take 8 ++ b.drop 112 := by
    rw [show b.drop 112 = (b.drop 104).drop 8 by rw [List.drop_drop], List.take_append_drop]
  have h5 : (b.drop 112).take 8 = b.drop 112 := List.take_of_length_le (by simp; omega)
  conv => rhs; rw [h1, h2, h3, h4]
  simp [h5]

/-- `open_cursor` is sound: the accepted bytes are the preimage of the header commitment. -/
theorem openCursor_sound {b : Bytes} {com : Q} {c} (h : openCursor H32 b com = some c) :
    H32 b = com ∧ encodeMetadata c = b ∧ Opened c := by
  unfold openCursor at h
  split at h
  · rename_i hl
    simp only at h
    split at h
    · simp at h
    · rename_i h1
      split at h
      · simp at h
      · rename_i h2
        split at h
        · rename_i h3
          simp only [Option.some.injEq] at h
          subst h
          have he := enc_dec_meta b hl
          simp only [not_or, Classical.not_not] at h1
          simp only [Cursor.pre] at h1 ⊢
          refine ⟨by rw [← he]; exact h1.1, by simpa [encodeMetadata, Cursor.pre] using he, ⟨by simp only; omega, ?_, h3, rfl⟩⟩
          intro h0
          exact ⟨Classical.byContradiction fun h => h2 ⟨h0, .inl h⟩, Classical.byContradiction fun h => h2 ⟨h0, .inr (.inl h)⟩,
            Classical.byContradiction fun h => h2 ⟨h0, .inr (.inr h)⟩⟩
        · simp at h
  · simp at h

theorem sub48_enc (a : Hash48) (p s : Bytes) (h) : sub48 (p ++ a.bytes ++ s) p.length h = a := by
  apply Hash48.ext'; simp only [sub48, List.append_assoc, List.drop_left]
  rw [← a.len, List.take_left]

theorem sub48_enc' (a : Hash48) (b p s : Bytes) (i) (h) (hb : b = p ++ a.bytes ++ s) (hi : i = p.length) : sub48 b i h = a := by
  subst hb hi; exact sub48_enc a p s h

theorem subU64_enc (n : Nat) (hn : n < U64) (b p s : Bytes) (i) (hb : b = p ++ u64le n ++ s) (hi : i = p.length) : subU64 b i = n := by
  subst hb hi
  simp only [subU64, List.append_assoc, List.drop_left]
  have : (u64le n ++ s).take 8 = u64le n := by
    have := List.take_left (l₁ := u64le n) (l₂ := s); rwa [leEnc_length] at this
  rw [this, u64_dec hn]

theorem CWF.opened {h : Hashes Hash48} {c : Cursor Hash48} {fs} (w : CWF h c fs) : Opened { c with nextSeq := c.frameCount } := by
  have hlen : ∀ (a : Hash48) (fs : List (Frame Hash48)), Chain h a fs c.tailHash → fs.length ≤ (flat fs).length := by
    intro a fs
    induction fs generalizing a with
    | nil => simp
    | cons f fs ih =>
      intro hc
      have := ih _ hc.2.2.2
      have := List.length_pos_iff.2 hc.2.2.1
      simp [flat] at *; omega
  refine ⟨?_, ?_, w.lenB, rfl⟩
  · have h1 := w.count
    have h2 := w.len
    cases fs with
    | nil => simp at h1; simp [h1]
    | cons f fs =>
      have := hlen _ _ w.chain.2.2.2
      have := w.skip f (by simp)
      simp [flat] at *; omega
  · intro h0
    have h0 : c.frameCount = 0 := h0
    have : fs = [] := List.eq_nil_of_length_eq_zero (by rw [← w.count, h0])
    subst this
    have h1 := w.len
    simp [flat] at h1
    exact ⟨h1.1, h1.2, w.chain⟩

/-- Round trip for the cursor of any well-formed queue, renumbered from zero. -/
theorem openCursor_encode {h : Hashes Hash48} {c : Cursor Hash48} {fs} (w : CWF h c fs) :
    openCursor H32 (encodeMetadata c) (H32 (encodeMetadata c)) = some { c with nextSeq := c.frameCount } := by
  have o := w.opened
  have hb := w.preOk
  obtain ⟨hd, tl, len, cnt, skip, ns⟩ := c
  simp only [Cursor.pre, preOk] at hb
  have hl : (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩).length = 120 := encMeta_length _
  have e1 := fun h => sub48_enc' hd (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩) [] (tl.bytes ++ u64le len ++ u64le cnt ++ u64le skip) 0 h
    (by simp [encodeMetadata, encMeta, Cursor.pre]) rfl
  have e2 := fun h => sub48_enc' tl (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩) hd.bytes (u64le len ++ u64le cnt ++ u64le skip) 48 h
    (by simp [encodeMetadata, encMeta, Cursor.pre]) hd.len.symm
  have e3 := subU64_enc len hb.1 (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩) (hd.bytes ++ tl.bytes) (u64le cnt ++ u64le skip) 96
    (by simp [encodeMetadata, encMeta, Cursor.pre]) (by simp [hd.len, tl.len])
  have e4 := subU64_enc cnt hb.2.1 (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩) (hd.bytes ++ tl.bytes ++ u64le len) (u64le skip) 104
    (by simp [encodeMetadata, encMeta, Cursor.pre]) (by simp [hd.len, tl.len])
  have e5 := subU64_enc skip hb.2.2 (encodeMetadata ⟨hd, tl, len, cnt, skip, ns⟩) (hd.bytes ++ tl.bytes ++ u64le len ++ u64le cnt) [] 112
    (by simp [encodeMetadata, encMeta, Cursor.pre]) (by simp [hd.len, tl.len])
  have o1 := o.le; have o2 := o.empty; have o3 := o.sum
  simp only at o1 o2 o3
  unfold openCursor
  rw [dite_eq_left hl]
  simp only [e1, e2, e3, e4, e5]
  rw [ite_eq_right (by simp only [Cursor.pre, not_or, Classical.not_not]; exact ⟨rfl, by omega⟩), ite_eq_right, ite_eq_left o3]
  rintro ⟨h0, h1⟩
  obtain ⟨a, b, c⟩ := o2 h0
  rcases h1 with h | h | h
  · exact h a
  · exact h b
  · exact h c

/-! ## Links -/

/-- wire.rs:71 `encode_link` -/
def encodeLink (f : Frame Hash48) : Bytes := f.prevTail.bytes ++ u64le f.events.length ++ f.frameRoot.bytes

/-- wire.rs:77 `open_link` (`usize` is 64 bits) -/
def openLink (b : Bytes) (expected : Hash48) : Option (Hash48 × Nat × Hash48) :=
  if h : b.length = 104 then
    let prev := sub48 b 0 (by omega)
    let count := subU64 b 48
    let root := sub48 b 56 (by omega)
    if count = 0 ∨ (Hs H48).link prev count root ≠ expected then none else some (prev, count, root)
  else none

theorem openLink_sound {b e p n r} (h : openLink H48 b e = some (p, n, r)) :
    0 < n ∧ n < U64 ∧ (Hs H48).link p n r = e := by
  unfold openLink at h
  split at h
  · simp only at h
    split at h
    · simp at h
    · rename_i h1
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl⟩ := h
      simp only [not_or, Classical.not_not] at h1
      exact ⟨by omega, subU64_lt _ _, h1.2⟩
  · simp at h

theorem openLink_encode (f : Frame Hash48) (hn : f.events.length < U64) (hne : f.events ≠ []) :
    openLink H48 (encodeLink f) ((Hs H48).link f.prevTail f.events.length f.frameRoot) =
      some (f.prevTail, f.events.length, f.frameRoot) := by
  have hl : (encodeLink f).length = 104 := by simp [encodeLink, f.prevTail.len, f.frameRoot.len]
  have hpos := List.length_pos_iff.2 hne
  have e1 := fun h => sub48_enc' f.prevTail (encodeLink f) [] (u64le f.events.length ++ f.frameRoot.bytes) 0 h (by simp [encodeLink]) rfl
  have e2 := subU64_enc f.events.length hn (encodeLink f) f.prevTail.bytes f.frameRoot.bytes 48 (by simp [encodeLink]) f.prevTail.len.symm
  have e3 := fun h => sub48_enc' f.frameRoot (encodeLink f) (f.prevTail.bytes ++ u64le f.events.length) [] 56 h (by simp [encodeLink]) (by simp [f.prevTail.len])
  unfold openLink
  rw [dite_eq_left hl]
  simp only [e1, e2, e3]
  rw [ite_eq_right (by simp only [not_or, Classical.not_not]; exact ⟨by omega, trivial⟩)]

/-! ## The frame decoder -/

/-- decoder.rs:11 -/
structure Position where
  cursor : Cursor Hash48
  verified : Nat
  expectedTail : Hash48
  remaining : Nat
  deriving DecidableEq

/-- decoder.rs:21 -/
def Position.new {ε} (c : Cursor Hash48) : Res ε Position := do
  let r ← strictAdd c.length c.skip
  pure ⟨c, 0, c.tailHash, r⟩

/-- decoder.rs:25 -/
def Position.complete (p : Position) : Bool := p.verified = p.cursor.frameCount

/-- decoder.rs:29 -/
def Position.remainingBytes (p : Position) : Option Nat :=
  if p.verified ≤ p.cursor.frameCount then
    let links := (p.cursor.frameCount - p.verified) * 104
    let events := p.remaining * 49
    if links < U64 ∧ events < U64 ∧ links + events < U64 then some (links + events) else none
  else none

/-- decoder.rs:36 -/
structure VFrame where
  seq : Nat
  tail : Hash48
  frame : Frame Hash48
  skip : Nat
  deriving DecidableEq

/-- decoder.rs:44 -/
structure PLink where
  prevTail : Hash48
  root : Hash48
  payload : Nat
  skip : Nat
  deriving DecidableEq

/-- decoder.rs:54 -/
structure Decoder where
  bytes : Bytes
  pending : Option PLink
  deriving DecidableEq

abbrev R (α : Type) := Res String α

/-- decoder.rs:60 `fill`: new buffer, rest of the input, whether the buffer is full -/
def fill (bytes input : Bytes) (size : Nat) : R (Bytes × Bytes × Bool) := do
  let need ← strictSub size bytes.length
  let k := min input.length need
  let bs := bytes ++ input.take k
  pure (bs, input.drop k, decide (bs.length = size))

/-- decoder.rs:77-103 -/
def processLink (maxEvents : Nat) (bytes : Bytes) (pos : Position) : R PLink :=
  match openLink H48 bytes pos.expectedTail with
  | none => .error (.read "invalid frame link")
  | some (prev, n, root) => do
    if n > maxEvents then .error (.read "frame exceeds the event limit") else do
    let o ← strictSub pos.cursor.frameCount pos.verified
    let older ← strictSub o 1
    let skip ← (if older = 0 then
        if n ≠ pos.remaining ∨ n ≤ pos.cursor.skip ∨ prev ≠ pos.cursor.headHash then
          .error (.read "oldest frame disagrees with the cursor")
        else pure pos.cursor.skip
      else do
        if n ≤ pos.remaining then do
          let bound ← strictAdd older pos.cursor.skip
          if pos.remaining - n < bound then .error (.read "too few events for the remaining frames") else pure 0
        else .error (.read "too few events for the remaining frames") : R Nat)
    if n * 49 < U64 then pure ⟨prev, root, n * 49, skip⟩ else .error (.read "frame size overflow")

/-- decoder.rs:109-122 -/
def finishPayload (link : PLink) (bytes : Bytes) (pos : Position) : R (VFrame × Position) :=
  match decEvents bytes with
  | none => .error .panic
  | some es =>
    if frameRoot (Hs H48) es ≠ some link.root then .error (.read "frame root mismatch") else do
    let remaining ← strictSub pos.remaining es.length
    let verified ← strictAdd pos.verified 1
    let seq ← strictSub pos.cursor.nextSeq verified
    pure (⟨seq, pos.expectedTail, ⟨link.prevTail, link.root, es⟩, link.skip⟩,
      { pos with expectedTail := link.prevTail, remaining, verified })

def readPayload (link : PLink) (bytes input : Bytes) (pos : Position) : R (Option VFrame × Decoder × Bytes × Position) := do
  let (bs, rest, full) ← fill bytes input link.payload
  if full then
    let (v, pos) ← finishPayload H48 link bs pos
    pure (some v, ⟨[], none⟩, rest, pos)
  else pure (none, ⟨bs, some link⟩, rest, pos)

/-- decoder.rs:69 `FrameDecoder::read` -/
def Decoder.read (maxEvents : Nat) (d : Decoder) (input : Bytes) (pos : Position) :
    R (Option VFrame × Decoder × Bytes × Position) :=
  if pos.complete then .error (.read "surplus frame data") else
  match d.pending with
  | some link => readPayload H48 link d.bytes input pos
  | none => do
    let (bs, rest, full) ← fill d.bytes input 104
    if full then
      let link ← processLink H48 maxEvents bs pos
      readPayload H48 link [] rest pos
    else pure (none, ⟨bs, none⟩, rest, pos)

structure DS where
  bytes : Bytes
  pending : Option PLink
  pos : Position
  out : List VFrame
  deriving DecidableEq

/-- quhash_import.rs:306 the loop `while !chunk.is_empty()`. `fuel` bounds the iterations. -/
def feed (maxEvents : Nat) : Nat → DS → Bytes → R DS
  | 0, s, l => if l = [] then .ok s else .error .panic
  | fuel + 1, s, l =>
    if l = [] then .ok s else do
      let (v, d, rest, pos) ← Decoder.read H48 maxEvents ⟨s.bytes, s.pending⟩ l s.pos
      feed maxEvents fuel ⟨d.bytes, d.pending, pos, s.out ++ v.toList⟩ rest

/-! ### The loop is a fold over single bytes -/

def bstep (maxEvents : Nat) (s : DS) (x : UInt8) : R DS :=
  if s.pos.complete then .error (.read "surplus frame data") else
  let bs := s.bytes ++ [x]
  match s.pending with
  | none =>
    if bs.length < 104 then .ok { s with bytes := bs }
    else do
      let link ← processLink H48 maxEvents bs s.pos
      pure { s with bytes := [], pending := some link }
  | some link =>
    if bs.length < link.payload then .ok { s with bytes := bs }
    else do
      let (v, pos) ← finishPayload H48 link bs s.pos
      pure ⟨[], none, pos, s.out ++ [v]⟩

/-- Buffer sizes between bytes. -/
def DInv (s : DS) : Prop := match s.pending with
  | none => s.bytes.length < 104
  | some l => s.bytes.length < l.payload

variable {H48}

theorem processLink_payload {m b pos l} (h : processLink H48 m b pos = .ok l) :
    ∃ n, l.payload = n * 49 ∧ 0 < n := by
  unfold processLink at h
  split at h
  · simp at h
  · rename_i ho
    have := (openLink_sound H48 ho).1
    split at h
    · simp at h
    · simp only [bind, Except.bind] at h
      split at h
      · simp at h
      · split at h
        · simp at h
        · split at h
          · simp at h
          · split at h
            · simp only [pure, Except.pure, Except.ok.injEq] at h; subst h; exact ⟨_, rfl, this⟩
            · simp at h

theorem fold_link_part (m : Nat) (s : DS) (hp : s.pending = none) (hc : s.pos.complete = false) (l : Bytes)
    (h : s.bytes.length + l.length < 104) : l.foldlM (bstep H48 m) s = .ok { s with bytes := s.bytes ++ l } := by
  induction l generalizing s with
  | nil => simp; rfl
  | cons x l ih =>
    simp only [List.length_cons] at h
    have : bstep H48 m s x = .ok { s with bytes := s.bytes ++ [x] } := by
      simp only [bstep, hc, hp]; rw [ite_eq_right (by simp), ite_eq_left (by simp; omega)]
    simp only [List.foldlM_cons, this, bind, Except.bind]
    rw [ih _ (by simpa using hp) (by simpa using hc) (by simp; omega)]; simp

theorem fold_link_full (m : Nat) (s : DS) (hp : s.pending = none) (hc : s.pos.complete = false) (l : Bytes)
    (h : s.bytes.length + l.length = 104) (hs : s.bytes.length < 104) : l.foldlM (bstep H48 m) s =
      (processLink H48 m (s.bytes ++ l) s.pos >>= fun link => .ok { s with bytes := [], pending := some link }) := by
  have hne : l ≠ [] := by intro h0; subst h0; simp at h; omega
  obtain ⟨a, x, rfl⟩ : ∃ a x, l = a ++ [x] := ⟨l.dropLast, l.getLast hne, (List.dropLast_concat_getLast hne).symm⟩
  simp only [List.length_append, List.length_singleton] at h
  rw [List.foldlM_append, fold_link_part m s hp hc a (by omega)]
  simp only [bind, Except.bind, List.foldlM_cons, List.foldlM_nil, bstep, hc, hp, Bool.false_eq_true, ite_false]
  rw [ite_eq_right (by simp; omega)]
  simp only [List.append_assoc]
  cases processLink H48 m (s.bytes ++ (a ++ [x])) s.pos <;> rfl

theorem fold_pay_part (m : Nat) (s : DS) (link) (hp : s.pending = some link) (hc : s.pos.complete = false) (l : Bytes)
    (h : s.bytes.length + l.length < link.payload) : l.foldlM (bstep H48 m) s = .ok { s with bytes := s.bytes ++ l } := by
  induction l generalizing s with
  | nil => simp; rfl
  | cons x l ih =>
    simp only [List.length_cons] at h
    have : bstep H48 m s x = .ok { s with bytes := s.bytes ++ [x] } := by
      simp only [bstep, hc, hp]; rw [ite_eq_right (by simp), ite_eq_left (by simp; omega)]
    simp only [List.foldlM_cons, this, bind, Except.bind]
    rw [ih _ (by simpa using hp) (by simpa using hc) (by simp; omega)]; simp

theorem fold_pay_full (m : Nat) (s : DS) (link) (hp : s.pending = some link) (hc : s.pos.complete = false) (l : Bytes)
    (h : s.bytes.length + l.length = link.payload) (hs : s.bytes.length < link.payload) : l.foldlM (bstep H48 m) s =
      (finishPayload H48 link (s.bytes ++ l) s.pos >>= fun r => .ok ⟨[], none, r.2, s.out ++ [r.1]⟩) := by
  have hne : l ≠ [] := by intro h0; subst h0; simp at h; omega
  obtain ⟨a, x, rfl⟩ : ∃ a x, l = a ++ [x] := ⟨l.dropLast, l.getLast hne, (List.dropLast_concat_getLast hne).symm⟩
  simp only [List.length_append, List.length_singleton] at h
  rw [List.foldlM_append, fold_pay_part m s link hp hc a (by omega)]
  simp only [bind, Except.bind, List.foldlM_cons, List.foldlM_nil, bstep, hc, hp, Bool.false_eq_true, ite_false]
  rw [ite_eq_right (by simp; omega)]
  simp only [List.append_assoc]
  cases finishPayload H48 link (s.bytes ++ (a ++ [x])) s.pos <;> rfl

theorem fill_eq (bytes input : Bytes) (size : Nat) (h : bytes.length ≤ size) :
    fill bytes input size = .ok (bytes ++ input.take (min input.length (size - bytes.length)),
      input.drop (min input.length (size - bytes.length)), decide (size ≤ bytes.length + input.length)) := by
  simp only [fill, strictSub_ok h, bind, Except.bind, pure, Except.pure]
  congr 3
  simp only [List.length_append, List.length_take]
  apply decide_eq_decide.2; omega

theorem payload_fold (m : Nat) (s : DS) (link) (hp : s.pending = some link) (hc : s.pos.complete = false)
    (hs : s.bytes.length < link.payload) (l : Bytes) :
    l.foldlM (bstep H48 m) s = (readPayload H48 link s.bytes l s.pos >>= fun r =>
      r.2.2.1.foldlM (bstep H48 m) ⟨r.2.1.bytes, r.2.1.pending, r.2.2.2, s.out ++ r.1.toList⟩) ∧
    ∀ r, readPayload H48 link s.bytes l s.pos = .ok r → r.2.2.1.length ≤ l.length ∧
      DInv ⟨r.2.1.bytes, r.2.1.pending, r.2.2.2, s.out ++ r.1.toList⟩ ∧ (l ≠ [] → r.2.2.1.length < l.length) := by
  obtain ⟨bytes, pending, pos, out⟩ := s
  simp only at *
  subst hp
  unfold readPayload
  rw [fill_eq _ _ _ (Nat.le_of_lt hs)]
  simp only [bind, Except.bind]
  by_cases hf : link.payload ≤ bytes.length + l.length
  · have hk : min l.length (link.payload - bytes.length) = link.payload - bytes.length := by omega
    simp only [hf, decide_true, ite_true, hk]
    constructor
    · conv => lhs; rw [← List.take_append_drop (link.payload - bytes.length) l]
      rw [List.foldlM_append, fold_pay_full m _ link rfl hc _ (by simp; omega) hs]
      simp only [bind, Except.bind]
      cases finishPayload H48 link (bytes ++ l.take (link.payload - bytes.length)) pos with
      | error e => rfl
      | ok r => simp [pure, Except.pure]
    · intro r hr
      cases hq : finishPayload H48 link (bytes ++ l.take (link.payload - bytes.length)) pos with
      | error e => simp [hq] at hr
      | ok q =>
        simp only [hq, pure, Except.pure, Except.ok.injEq] at hr
        subst hr
        exact ⟨by simp, by simp [DInv], by intro _; simp; omega⟩
  · have hk : min l.length (link.payload - bytes.length) = l.length := by omega
    simp only [hf, decide_false, Bool.false_eq_true, ite_false, hk, List.take_length, List.drop_length, pure, Except.pure]
    constructor
    · rw [fold_pay_part m _ link rfl hc l (by simpa using hf)]; simp; rfl
    · intro r hr
      simp only [Except.ok.injEq] at hr
      subst hr
      exact ⟨by simp, by simp [DInv]; omega, by intro h; simpa using List.length_pos_iff.2 h⟩

theorem read_fold (m : Nat) (s : DS) (hi : DInv s) (l : Bytes) (hl : l ≠ []) :
    l.foldlM (bstep H48 m) s = (Decoder.read H48 m ⟨s.bytes, s.pending⟩ l s.pos >>= fun r =>
      r.2.2.1.foldlM (bstep H48 m) ⟨r.2.1.bytes, r.2.1.pending, r.2.2.2, s.out ++ r.1.toList⟩) ∧
    ∀ r, Decoder.read H48 m ⟨s.bytes, s.pending⟩ l s.pos = .ok r → r.2.2.1.length < l.length ∧
      DInv ⟨r.2.1.bytes, r.2.1.pending, r.2.2.2, s.out ++ r.1.toList⟩ := by
  unfold Decoder.read
  by_cases hc : s.pos.complete = true
  · obtain ⟨x, l, rfl⟩ := List.exists_cons_of_ne_nil hl
    simp [hc, bstep, List.foldlM_cons, bind, Except.bind]
  have hc : s.pos.complete = false := by simpa using hc
  simp only [hc, Bool.false_eq_true, ite_false]
  cases hp : s.pending with
  | some link =>
    simp only [DInv, hp] at hi
    obtain ⟨h1, h2⟩ := payload_fold (H48 := H48) m s link hp hc hi l
    exact ⟨h1, fun r hr => ⟨(h2 r hr).2.2 hl, (h2 r hr).2.1⟩⟩
  | none =>
    simp only [DInv, hp] at hi
    simp only
    rw [fill_eq _ _ _ (Nat.le_of_lt hi)]
    simp only [bind, Except.bind]
    by_cases hf : 104 ≤ s.bytes.length + l.length
    · have hk : min l.length (104 - s.bytes.length) = 104 - s.bytes.length := by omega
      simp only [hf, decide_true, ite_true, hk]
      cases hq : processLink H48 m (s.bytes ++ l.take (104 - s.bytes.length)) s.pos with
      | error e =>
        simp only [reduceCtorEq, false_implies, implies_true, and_true]
        rw [← List.take_append_drop (104 - s.bytes.length) l, List.foldlM_append,
          fold_link_full m s hp hc _ (by simp; omega) hi]
        rw [hq]; rfl
      | ok link =>
        simp only
        obtain ⟨n, hn, hn0⟩ := processLink_payload hq
        have hpay := payload_fold (H48 := H48) m { s with bytes := [], pending := some link } link rfl hc (by simp; omega) (l.drop (104 - s.bytes.length))
        refine ⟨?_, ?_⟩
        · conv => lhs; rw [← List.take_append_drop (104 - s.bytes.length) l]
          rw [List.foldlM_append, fold_link_full m s hp hc _ (by simp; omega) hi, hq]
          exact hpay.1
        · intro r hr
          have := hpay.2 r hr
          refine ⟨?_, this.2.1⟩
          have := this.1; simp at this
          have := List.length_pos_iff.2 hl; omega
    · have hk : min l.length (104 - s.bytes.length) = l.length := by omega
      simp only [hf, decide_false, Bool.false_eq_true, ite_false, hk, List.take_length, List.drop_length, pure, Except.pure]
      constructor
      · rw [fold_link_part m s hp hc l (by omega)]; simp [hp]; rfl
      · intro r hr
        simp only [Except.ok.injEq] at hr; subst hr
        exact ⟨by simpa using List.length_pos_iff.2 hl, by simp [DInv]; omega⟩

/-- **Chunk boundaries do not matter**: the loop over `read` is the byte-by-byte fold. -/
theorem feed_eq_fold (m fuel : Nat) (s : DS) (hi : DInv s) (l : Bytes) (hf : l.length ≤ fuel) :
    feed H48 m fuel s l = l.foldlM (bstep H48 m) s := by
  induction fuel generalizing s l with
  | zero => have := List.eq_nil_of_length_eq_zero (Nat.le_zero.1 hf); subst this; simp [feed]; rfl
  | succ n ih =>
    unfold feed
    by_cases hl : l = []
    · subst hl; simp; rfl
    · rw [ite_eq_right hl, (read_fold (H48 := H48) m s hi l hl).1]
      simp only [bind, Except.bind]
      cases hr : Decoder.read H48 m ⟨s.bytes, s.pending⟩ l s.pos with
      | error e => rfl
      | ok r =>
        have := (read_fold (H48 := H48) m s hi l hl).2 r hr
        exact ih _ this.2 _ (Nat.le_of_lt_succ (Nat.lt_of_lt_of_le this.1 hf))

/-- `DInv` holds after any successful fold. -/
theorem bstep_inv {m : Nat} {s s' : DS} {x} (h : bstep H48 m s x = .ok s') : DInv s' := by
  unfold bstep at h
  split at h
  · simp at h
  · simp only at h
    split at h
    · rename_i hp
      split at h
      · rename_i hlt; simp only [Except.ok.injEq] at h; subst h; simpa [DInv, hp] using hlt
      · simp only [bind, Except.bind] at h
        split at h
        · simp at h
        · rename_i link hq
          simp only [pure, Except.pure, Except.ok.injEq] at h; subst h
          obtain ⟨n, hn, _⟩ := processLink_payload hq
          simp [DInv]; omega
    · rename_i link hp
      split at h
      · rename_i hlt; simp only [Except.ok.injEq] at h; subst h; simpa [DInv, hp] using hlt
      · simp only [bind, Except.bind] at h
        split at h
        · simp at h
        · simp only [pure, Except.pure, Except.ok.injEq] at h; subst h; simp [DInv]

theorem fold_inv {m : Nat} {s s' : DS} {l : Bytes} (hi : DInv s) (h : l.foldlM (bstep H48 m) s = .ok s') : DInv s' := by
  induction l generalizing s with
  | nil => cases h; exact hi
  | cons x l ih =>
    simp only [List.foldlM_cons, bind, Except.bind] at h
    split at h
    · simp at h
    · exact ih (bstep_inv (by assumption)) h

theorem feed_chunks (m : Nat) (s : DS) (hi : DInv s) (a b : Bytes) :
    feed H48 m (a ++ b).length s (a ++ b) = (feed H48 m a.length s a >>= fun s' => feed H48 m b.length s' b) := by
  rw [feed_eq_fold m _ s hi _ (Nat.le_refl _), feed_eq_fold m _ s hi _ (Nat.le_refl _), List.foldlM_append]
  simp only [bind, Except.bind]
  cases h : a.foldlM (bstep H48 m) s with
  | error e => rfl
  | ok s' => exact (feed_eq_fold m _ s' (fold_inv hi h) _ (Nat.le_refl _)).symm

end QuHash
