import QuHash.Wire
/-!
The decoder never panics, an accepted stream is a well-formed queue for the opened cursor,
and the stream of any well-formed queue is accepted.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {H48 : Dom → Bytes → Hash48}

theorem chain_len {h : Hashes Hash48} {a b : Hash48} {fs : List (Frame Hash48)} (hc : Chain h a fs b) : fs.length ≤ (flat fs).length := by
  induction fs generalizing a with
  | nil => simp
  | cons f fs ih =>
    have := ih hc.2.2.2
    have := List.length_pos_iff.2 hc.2.2.1
    simp [flat] at *; omega

theorem flat_cons (f : Frame Hash48) (fs) : flat (f :: fs) = f.events ++ flat fs := by simp [flat]
theorem flat_append (a b : List (Frame Hash48)) : flat (a ++ b) = flat a ++ flat b := by simp [flat]

/-- The position after verifying the newest frames `got` (oldest first) of the queue opened by `c`. -/
structure PosInv (H48 : Dom → Bytes → Hash48) (c : Cursor Hash48) (pos : Position) (got : List (Frame Hash48)) : Prop where
  cur : pos.cursor = c
  ver : pos.verified = got.length
  le : got.length ≤ c.frameCount
  chain : Chain (Hs H48) pos.expectedTail got c.tailHash
  cnt : pos.remaining + (flat got).length = c.length + c.skip
  more : got.length < c.frameCount → (c.frameCount - got.length) + c.skip ≤ pos.remaining
  done : got.length = c.frameCount → pos.expectedTail = c.headHash ∧ pos.remaining = 0 ∧ ∀ f ∈ got.head?, c.skip < f.events.length

theorem PosInv.new {c : Cursor Hash48} (o : Opened c) : ∃ p, (Position.new c : R Position) = .ok p ∧ PosInv H48 c p [] := by
  refine ⟨⟨c, 0, c.tailHash, c.length + c.skip⟩, by simp [Position.new, strictAdd_ok o.sum, bind, Except.bind, pure, Except.pure],
    rfl, rfl, by simp, rfl, by simp [flat], ?_, ?_⟩
  · intro _; have := o.le; simp; omega
  · intro h; have := o.empty h.symm; exact ⟨this.2.2.symm, by simp [this.1, this.2.1], by simp⟩

/-- When the stream is complete, the received frames are a well-formed queue under the opened cursor. -/
theorem PosInv.cwf {c : Cursor Hash48} {pos got} (o : Opened c) (p : PosInv H48 c pos got) (hc : pos.complete = true) :
    CWF (Hs H48) c got := by
  have hF : got.length = c.frameCount := by simpa [Position.complete, p.ver, p.cur] using hc
  obtain ⟨h1, h2, h3⟩ := p.done hF
  have := p.cnt; have := o.le; have := o.sum; have := o.seq
  refine ⟨h1 ▸ p.chain, hF.symm, by omega, ?_, h3, by omega, by omega, o.sum⟩
  intro h; subst h; exact (o.empty hF.symm).2.1

structure LinkInv (H48 : Dom → Bytes → Hash48) (c : Cursor Hash48) (pos : Position) (got : List (Frame Hash48)) (l : PLink) : Prop where
  ex : ∃ n, l.payload = n * 49 ∧ 0 < n ∧ (Hs H48).link l.prevTail n l.root = pos.expectedTail ∧ n ≤ pos.remaining ∧
    (if got.length + 1 = c.frameCount then n = pos.remaining ∧ c.skip < n ∧ l.prevTail = c.headHash
      else (c.frameCount - got.length - 1) + c.skip ≤ pos.remaining - n)
  lt : got.length < c.frameCount
  skip : l.skip = if got.length + 1 = c.frameCount then c.skip else 0

theorem processLink_spec {m : Nat} {bs : Bytes} {c : Cursor Hash48} {pos got} (o : Opened c) (p : PosInv H48 c pos got)
    (hc : pos.complete = false) : processLink H48 m bs pos ≠ .error .panic ∧
      ∀ l, processLink H48 m bs pos = .ok l → LinkInv H48 c pos got l := by
  have hlt : got.length < c.frameCount := by
    have := p.le; simp [Position.complete, p.ver, p.cur] at hc; omega
  have hm := p.more hlt
  have hcnt := p.cnt; have hsum := o.sum
  unfold processLink
  split
  · simp
  · rename_i prev n root ho
    obtain ⟨h1, _, h2⟩ := openLink_sound H48 ho
    by_cases hmx : n > m
    · simp [hmx]
    · simp only [hmx, ite_false, p.cur, p.ver, bind, Except.bind]
      rw [strictSub_ok (by omega)]; simp only
      rw [strictSub_ok (by omega)]; simp only
      by_cases h0 : c.frameCount - got.length - 1 = 0
      · have hF : got.length + 1 = c.frameCount := by omega
        simp only [h0, ite_true]
        by_cases hbad : n ≠ pos.remaining ∨ n ≤ c.skip ∨ prev ≠ c.headHash
        · simp only [hbad, ite_true]; simp
        · simp only [hbad, ite_false, pure, Except.pure]
          simp only [not_or, Classical.not_not] at hbad
          by_cases h49 : n * 49 < U64
          · simp only [h49, ite_true]
            refine ⟨by simp, ?_⟩
            intro l hl; simp only [Except.ok.injEq] at hl; subst hl
            refine ⟨⟨n, rfl, h1, h2, by omega, ?_⟩, hlt, by simp [hF]⟩
            rw [ite_eq_left hF]; exact ⟨hbad.1, by omega, hbad.2.2⟩
          · simp [h49]
      · have hF : got.length + 1 ≠ c.frameCount := by omega
        simp only [h0, ite_false]
        by_cases hn : n ≤ pos.remaining
        · simp only [hn, ite_true]
          rw [strictAdd_ok (by omega)]; simp only
          by_cases hb : pos.remaining - n < c.frameCount - got.length - 1 + c.skip
          · simp [hb]
          · simp only [hb, ite_false, pure, Except.pure]
            by_cases h49 : n * 49 < U64
            · simp only [h49, ite_true]
              refine ⟨by simp, ?_⟩
              intro l hl; simp only [Except.ok.injEq] at hl; subst hl
              refine ⟨⟨n, rfl, h1, h2, hn, ?_⟩, hlt, by simp [hF]⟩
              rw [ite_eq_right hF]; omega
            · simp [h49]
        · simp [hn]

/-- What `read` reports about the next older frame, given the frames `got` verified before it. -/
structure VOk (H48 : Dom → Bytes → Hash48) (c : Cursor Hash48) (got : List (Frame Hash48)) (v : VFrame) : Prop where
  lt : got.length < c.frameCount
  seq : v.seq = c.frameCount - (got.length + 1)
  tail : v.tail = (Hs H48).link v.frame.prevTail v.frame.events.length v.frame.frameRoot
  chain : Chain (Hs H48) v.frame.prevTail (v.frame :: got) c.tailHash
  skip : v.skip = if got.length + 1 = c.frameCount then c.skip else 0

theorem finishPayload_spec {bs : Bytes} {c : Cursor Hash48} {pos got l} (o : Opened c) (p : PosInv H48 c pos got)
    (hl : LinkInv H48 c pos got l) (hb : bs.length = l.payload) : finishPayload H48 l bs pos ≠ .error .panic ∧
      ∀ r, finishPayload H48 l bs pos = .ok r → PosInv H48 c r.2 (r.1.frame :: got) ∧ VOk H48 c got r.1 ∧
        r.2.remaining + r.1.frame.events.length = pos.remaining ∧ l.payload = r.1.frame.events.length * 49 := by
  obtain ⟨⟨n, h1, h2, h3, h4, h5⟩, hlt, hskip⟩ := hl
  obtain ⟨es, hd, _, he⟩ := decEvents_some bs n (by omega)
  have hsum := o.sum; have hle := o.le; have hseq := o.seq
  unfold finishPayload
  simp only [hd]
  by_cases hr : frameRoot (Hs H48) es ≠ some l.root
  · simp [hr]
  · simp only [hr, ite_false, p.cur, p.ver, bind, Except.bind]
    rw [strictSub_ok (by omega)]; simp only
    rw [strictAdd_ok (by omega)]; simp only
    rw [strictSub_ok (by omega)]; simp only [pure, Except.pure]
    refine ⟨by simp, ?_⟩
    intro r hr'; simp only [Except.ok.injEq] at hr'; subst hr'
    simp only [Classical.not_not] at hr
    have hne : es ≠ [] := by intro h; subst h; simp at he; omega
    have hroot : l.root = (Hs H48).root es := by simp [frameRoot, hne] at hr; exact hr.symm
    have hch : Chain (Hs H48) l.prevTail (⟨l.prevTail, l.root, es⟩ :: got) c.tailHash :=
      ⟨rfl, hroot, hne, by simp only [he, h3]; exact p.chain⟩
    refine ⟨⟨rfl, by simp, by simp; omega, hch, ?_, ?_, ?_⟩, ⟨hlt, by simp [hseq], by simp [he, h3], hch, hskip⟩,
      by simp [he]; omega, by simp [he, h1]⟩
    · have := p.cnt; simp [flat_cons, he]; omega
    · intro h; simp at h ⊢; rw [ite_eq_right (by omega)] at h5; omega
    · intro h; simp at h; rw [ite_eq_left h] at h5; simp only [he, List.head?_cons]
      refine ⟨h5.2.2, by omega, ?_⟩
      intro f hf; simp at hf; subst hf; simp only [he]; exact h5.2.1

/-- Bytes still to come at a frame boundary. -/
def restBytes (c : Cursor Hash48) (pos : Position) : Nat := (c.frameCount - pos.verified) * 104 + pos.remaining * 49

/-- Bytes held of the current frame. -/
def partialBytes (s : DS) : Nat := s.bytes.length + if s.pending = none then 0 else 104

structure SInv (H48 : Dom → Bytes → Hash48) (c : Cursor Hash48) (s : DS) (got : List (Frame Hash48)) : Prop where
  pos : PosInv H48 c s.pos got
  buf : DInv s
  link : ∀ l ∈ s.pending, LinkInv H48 c s.pos got l
  fin : s.pos.complete = true → s.bytes = []

/-- Frames reported in order, newest first. -/
inductive VSeq (H48 : Dom → Bytes → Hash48) (c : Cursor Hash48) : List (Frame Hash48) → List VFrame → List (Frame Hash48) → Prop
  | nil (got) : VSeq H48 c got [] got
  | cons {got v vs got'} : VOk H48 c got v → VSeq H48 c (v.frame :: got) vs got' → VSeq H48 c got (v :: vs) got'

theorem VSeq.append {c : Cursor Hash48} {a b d : List (Frame Hash48)} {x y} (h : VSeq H48 c a x b) (h' : VSeq H48 c b y d) : VSeq H48 c a (x ++ y) d := by
  induction h with
  | nil => exact h'
  | cons h1 _ ih => exact .cons h1 (ih h')

theorem bstep_spec {m : Nat} {c : Cursor Hash48} {s : DS} {got} {x : UInt8} (o : Opened c) (i : SInv H48 c s got) :
    bstep H48 m s x ≠ .error .panic ∧ ∀ s', bstep H48 m s x = .ok s' → ∃ got' vs, SInv H48 c s' got' ∧ s'.out = s.out ++ vs ∧
      VSeq H48 c got vs got' ∧ 1 + restBytes c s'.pos + partialBytes s = restBytes c s.pos + partialBytes s' := by
  by_cases hc : s.pos.complete = true
  · simp [bstep, hc]
  have hc : s.pos.complete = false := by simpa using hc
  obtain ⟨p, d, hk, _⟩ := i
  have hinv := fun s' => bstep_inv (H48 := H48) (m := m) (s := s) (s' := s') (x := x)
  unfold bstep at hinv ⊢
  simp only [hc, Bool.false_eq_true, ite_false] at hinv ⊢
  cases hp : s.pending with
  | none =>
    simp only [hp, DInv] at hinv d ⊢
    by_cases hl : (s.bytes ++ [x]).length < 104
    · simp only [hl, ite_true] at hinv ⊢
      refine ⟨by simp, ?_⟩
      intro s' h
      have hi := hinv s' h
      simp only [Except.ok.injEq] at h; subst h
      exact ⟨got, [], ⟨p, hi, by simp, by simp [hc]⟩, by simp, .nil _, by simp [partialBytes, hp]; omega⟩
    · simp only [hl, ite_false, bind, Except.bind] at hinv ⊢
      obtain ⟨h1, h2⟩ := processLink_spec (m := m) (bs := s.bytes ++ [x]) o p hc
      cases hq : processLink H48 m (s.bytes ++ [x]) s.pos with
      | error e => refine ⟨?_, by simp⟩; intro h; simp only [Except.error.injEq] at h; subst h; exact h1 hq
      | ok l =>
        simp only [hq] at hinv ⊢
        refine ⟨by simp [pure, Except.pure], ?_⟩
        intro s' h
        have hi := hinv s' h
        simp only [pure, Except.pure, Except.ok.injEq] at h; subst h
        refine ⟨got, [], ⟨p, hi, ?_, by simp⟩, by simp, .nil _, by simp [partialBytes, hp] at hl d ⊢; omega⟩
        intro l' hl'; simp at hl'; subst hl'; exact h2 l hq
  | some l =>
    simp only [hp, DInv] at hinv d ⊢
    have hkl := hk l (by simp [hp])
    by_cases hl : (s.bytes ++ [x]).length < l.payload
    · simp only [hl, ite_true] at hinv ⊢
      refine ⟨by simp, ?_⟩
      intro s' h
      have hi := hinv s' h
      simp only [Except.ok.injEq] at h; subst h
      exact ⟨got, [], ⟨p, hi, by simpa [hp] using hkl, by simp [hc]⟩, by simp, .nil _, by simp [partialBytes, hp]; omega⟩
    · simp only [hl, ite_false, bind, Except.bind] at hinv ⊢
      have hbl : (s.bytes ++ [x]).length = l.payload := by simp at hl ⊢; omega
      obtain ⟨h1, h2⟩ := finishPayload_spec o p hkl hbl
      cases hq : finishPayload H48 l (s.bytes ++ [x]) s.pos with
      | error e => refine ⟨?_, by simp⟩; intro h; simp only [Except.error.injEq] at h; subst h; exact h1 hq
      | ok r =>
        simp only [hq] at hinv ⊢
        refine ⟨by simp [pure, Except.pure], ?_⟩
        intro s' h
        have hi := hinv s' h
        simp only [pure, Except.pure, Except.ok.injEq] at h; subst h
        obtain ⟨h3, h4, h5, h6⟩ := h2 r hq
        refine ⟨r.1.frame :: got, [r.1], ⟨h3, hi, by simp, by simp⟩, rfl, .cons h4 (.nil _), ?_⟩
        have e1 := p.ver; have e2 := h3.ver; have e3 := hkl.lt
        simp only [partialBytes, restBytes, hp, reduceCtorEq, ite_false, ite_true, List.length_nil, e1, e2, List.length_cons]
        simp at hbl
        omega

theorem fold_spec {m : Nat} {c : Cursor Hash48} (o : Opened c) (l : Bytes) {s : DS} {got} (i : SInv H48 c s got) :
    l.foldlM (bstep H48 m) s ≠ .error .panic ∧ ∀ s', l.foldlM (bstep H48 m) s = .ok s' → ∃ got' vs, SInv H48 c s' got' ∧
      s'.out = s.out ++ vs ∧ VSeq H48 c got vs got' ∧
      l.length + restBytes c s'.pos + partialBytes s = restBytes c s.pos + partialBytes s' := by
  induction l generalizing s got with
  | nil => refine ⟨by simp [pure, Except.pure], ?_⟩; intro s' h; cases h; exact ⟨got, [], i, by simp, .nil _, by simp⟩
  | cons x l ih =>
    obtain ⟨h1, h2⟩ := bstep_spec (m := m) (x := x) o i
    simp only [List.foldlM_cons, bind, Except.bind]
    cases hq : bstep H48 m s x with
    | error e => refine ⟨?_, by simp⟩; intro h; simp only [Except.error.injEq] at h; subst h; exact h1 hq
    | ok s1 =>
      obtain ⟨g1, v1, i1, o1, q1, a1⟩ := h2 s1 hq
      obtain ⟨h3, h4⟩ := ih i1
      refine ⟨h3, ?_⟩
      intro s' h
      obtain ⟨g2, v2, i2, o2, q2, a2⟩ := h4 s' h
      exact ⟨g2, v1 ++ v2, i2, by rw [o2, o1, List.append_assoc], q1.append q2, by simp; omega⟩

/-- At any point of an accepted stream: complete iff no byte is outstanding. So the check "queue ended at the wrong byte
offset" (quhash_import.rs:311) cannot fire once the total length is right; it is a second line of defence. -/
theorem complete_iff_bytes {c : Cursor Hash48} {s : DS} {got} (i : SInv H48 c s got) :
    s.pos.complete = true ↔ restBytes c s.pos = partialBytes s := by
  obtain ⟨p, d, hk, hfin⟩ := i
  have hv := p.ver; have hle := p.le
  simp only [Position.complete, p.cur, decide_eq_true_eq, restBytes, partialBytes]
  constructor
  · intro h
    have hpn : s.pending = none := by
      cases hp : s.pending with
      | none => rfl
      | some l => have := (hk l (by simp [hp])).lt; omega
    have := (p.done (by omega)).2.1
    rw [hfin (by simp [Position.complete, p.cur, h])]
    simp only [hpn, ite_true, this, List.length_nil]; omega
  · intro h
    refine Classical.byContradiction fun hne => ?_
    have hmore := p.more (by omega)
    cases hp : s.pending with
    | none => simp only [DInv, hp] at d; simp only [hp, ite_true] at h; omega
    | some l =>
      simp only [DInv, hp] at d
      obtain ⟨⟨n, h1, _, _, h4, _⟩, _, _⟩ := hk l (by simp [hp])
      simp only [hp, reduceCtorEq, ite_false] at h; omega

/-! ## Every well-formed queue is accepted -/

/-- The bytes a server sends for one frame: link, then all events. -/
def encFrame (f : Frame Hash48) : Bytes := encodeLink f ++ encEvents f.events
/-- The whole stream: newest frame first. -/
def encStream (fs : List (Frame Hash48)) : Bytes := fs.reverse.flatMap encFrame

theorem chain_split {h : Hashes Hash48} {a b : Hash48} {x y : List (Frame Hash48)} (hc : Chain h a (x ++ y) b) :
    ∃ m, Chain h a x m ∧ Chain h m y b := by
  induction x generalizing a with
  | nil => exact ⟨a, rfl, hc⟩
  | cons f x ih => obtain ⟨m, h1, h2⟩ := ih hc.2.2.2; exact ⟨m, ⟨hc.1, hc.2.1, hc.2.2.1, h1⟩, h2⟩

theorem chain_start {h : Hashes Hash48} {a a' b : Hash48} {x : List (Frame Hash48)} (h1 : Chain h a x b) (h2 : Chain h a' x b) : a = a' := by
  cases x with
  | nil => exact h1.trans h2.symm
  | cons f x => exact h1.1.symm.trans h2.1

theorem accept_frame {m : Nat} {c : Cursor Hash48} {s : DS} {pre got : List (Frame Hash48)} {f} (o : Opened c)
    (w : CWF (Hs H48) c (pre ++ f :: got)) (i : SInv H48 c s got) (hb : s.bytes = []) (hp : s.pending = none)
    (hm : f.events.length ≤ m) (h49 : f.events.length * 49 < U64) :
    ∃ s' v, (encFrame f).foldlM (bstep H48 m) s = .ok s' ∧ SInv H48 c s' (f :: got) ∧ s'.bytes = [] ∧ s'.pending = none ∧
      s'.out = s.out ++ [v] ∧ v.frame = f ∧ VOk H48 c got v := by
  obtain ⟨p, d, hk, hfin⟩ := i
  have hcount := w.count
  simp only [List.length_append, List.length_cons] at hcount
  have hc : s.pos.complete = false := by simp [Position.complete, p.ver, p.cur]; omega
  obtain ⟨mid, hc1, hc2⟩ := chain_split w.chain
  have het : (Hs H48).link f.prevTail f.events.length f.frameRoot = s.pos.expectedTail := by
    rw [hc2.1]; exact chain_start hc2.2.2.2 p.chain
  have hn : f.events.length < U64 := w.frame_lt f (by simp)
  have hpos := List.length_pos_iff.2 hc2.2.2.1
  have hopen := openLink_encode H48 f hn hc2.2.2.1
  rw [het] at hopen
  have hcnt := p.cnt
  have hlen := w.len
  rw [flat_append, flat_cons] at hlen
  simp only [List.length_append] at hlen
  have hsum := o.sum
  have hcond : if got.length + 1 = c.frameCount then f.events.length = s.pos.remaining ∧ c.skip < f.events.length ∧ f.prevTail = c.headHash
      else f.events.length ≤ s.pos.remaining ∧ (c.frameCount - got.length - 1) + c.skip ≤ s.pos.remaining - f.events.length := by
    cases pre with
    | nil =>
      rw [ite_eq_left (by simp at hcount; omega)]
      have hs := w.skip f (by simp)
      simp [flat] at hlen hcnt
      refine ⟨by omega, hs, ?_⟩
      rw [hc2.1]; exact hc1.symm
    | cons g pre =>
      rw [ite_eq_right (by simp at hcount; omega)]
      have hs := w.skip g (by simp)
      have := chain_len hc1.2.2.2
      rw [flat_cons] at hlen
      simp only [List.length_append, List.length_cons] at hlen hcount
      omega
  have hlink : ∃ l, processLink H48 m (encodeLink f) s.pos = .ok l ∧ l.prevTail = f.prevTail ∧ l.root = f.frameRoot ∧
      l.payload = f.events.length * 49 := by
    unfold processLink
    simp only [hopen, show ¬f.events.length > m by omega, ite_false, p.cur, p.ver, bind, Except.bind]
    rw [strictSub_ok (by omega)]; simp only
    rw [strictSub_ok (by omega)]; simp only
    by_cases h0 : c.frameCount - got.length - 1 = 0
    · rw [ite_eq_left (by omega)] at hcond
      simp only [h0, ite_true]
      rw [ite_eq_right (by simp only [not_or, Classical.not_not]; exact ⟨hcond.1, by omega, hcond.2.2⟩)]
      simp only [pure, Except.pure, h49, ite_true]
      exact ⟨_, rfl, rfl, rfl, rfl⟩
    · rw [ite_eq_right (by omega)] at hcond
      simp only [h0, ite_false, hcond.1, ite_true]
      rw [strictAdd_ok (by omega)]; simp only
      rw [ite_eq_right (by omega)]
      simp only [pure, Except.pure, h49, ite_true]
      exact ⟨_, rfl, rfl, rfl, rfl⟩
  obtain ⟨l, hl, hl1, hl2, hl3⟩ := hlink
  have hel : (encodeLink f).length = 104 := by simp [encodeLink, f.prevTail.len, f.frameRoot.len]
  have hfold1 : (encodeLink f).foldlM (bstep H48 m) s = .ok { s with bytes := [], pending := some l } := by
    rw [fold_link_full m s hp hc _ (by simp [hb, hel]) (by simp [hb]), hb, List.nil_append, hl]; rfl
  have hfin2 : ∃ r, finishPayload H48 l (encEvents f.events) s.pos = .ok r ∧ r.1.frame = f := by
    unfold finishPayload
    have hrt : frameRoot (Hs H48) f.events = some l.root := by simp [frameRoot, hc2.2.2.1, hl2, hc2.2.1]
    simp only [decEvents_enc, hrt, ne_eq, not_true, ite_false, bind, Except.bind, p.cur, p.ver]
    have hle : f.events.length ≤ s.pos.remaining := by split at hcond <;> omega
    rw [strictSub_ok hle]; simp only
    have := o.le; have := o.seq
    rw [strictAdd_ok (by omega)]; simp only
    rw [strictSub_ok (by omega)]
    exact ⟨_, rfl, by simp [hl1, hl2]⟩
  obtain ⟨r, hr, hrf⟩ := hfin2
  have hev : (encEvents f.events).length = l.payload := by rw [encEvents_length, hl3]; omega
  have hfold2 : (encEvents f.events).foldlM (bstep H48 m) { s with bytes := [], pending := some l } =
      .ok ⟨[], none, r.2, s.out ++ [r.1]⟩ := by
    rw [fold_pay_full m { s with bytes := [], pending := some l } l rfl hc _ (by simp [hev]) (by simp; omega)]
    simp only [List.nil_append, hr]; rfl
  have htot : (encFrame f).foldlM (bstep H48 m) s = .ok ⟨[], none, r.2, s.out ++ [r.1]⟩ := by
    rw [encFrame, List.foldlM_append, hfold1]; exact hfold2
  have hLI := (processLink_spec (m := m) (bs := encodeLink f) o p hc).2 l hl
  have := (finishPayload_spec o p hLI hev).2 r hr
  exact ⟨_, r.1, htot, ⟨by simpa [hrf] using this.1, by simp [DInv], by simp, by simp⟩, rfl, rfl, rfl, hrf, this.2.1⟩

/-- The honest stream of the frames `pre` still missing is accepted after the frames `got`. -/
theorem stream_from {m : Nat} {c : Cursor Hash48} {fs : List (Frame Hash48)} (o : Opened c) (w : CWF (Hs H48) c fs)
    (hm : ∀ f ∈ fs, f.events.length ≤ m) (h49 : ∀ f ∈ fs, f.events.length * 49 < U64) :
    ∀ n (pre got : List (Frame Hash48)) (s : DS), pre.length = n → fs = pre ++ got → SInv H48 c s got → s.bytes = [] → s.pending = none →
      ∃ s' vs, (encStream pre).foldlM (bstep H48 m) s = .ok s' ∧ SInv H48 c s' fs ∧ s'.bytes = [] ∧ s'.pending = none ∧
        s'.out = s.out ++ vs ∧ vs.map VFrame.frame = pre.reverse ∧ VSeq H48 c got vs fs := by
  intro n
  induction n with
  | zero =>
    intro pre got s hn hf i h1 h2
    have := List.eq_nil_of_length_eq_zero hn; subst this
    simp at hf; subst hf
    exact ⟨s, [], by simp [encStream, pure, Except.pure], i, h1, h2, by simp, rfl, .nil _⟩
  | succ n ih =>
    intro pre got s hn hf i h1 h2
    have hne : pre ≠ [] := by intro h; subst h; simp at hn
    obtain ⟨a, f, rfl⟩ : ∃ a f, pre = a ++ [f] := ⟨_, _, (List.dropLast_concat_getLast hne).symm⟩
    have hf' : fs = a ++ f :: got := by simpa using hf
    obtain ⟨s1, v, e1, i1, b1, p1, o1, v1, k1⟩ := accept_frame (m := m) (f := f) o (hf' ▸ w) i h1 h2 (hm f (by simp [hf'])) (h49 f (by simp [hf']))
    obtain ⟨s2, vs, e2, i2, b2, p2, o2, v2, k2⟩ := ih a (f :: got) s1 (by simpa using hn) hf' i1 b1 p1
    refine ⟨s2, v :: vs, ?_, i2, b2, p2, by simp [o2, o1], by simp [v1, v2], .cons k1 (v1.symm ▸ k2)⟩
    have : encStream (a ++ [f]) = encFrame f ++ encStream a := by simp [encStream]
    rw [this, List.foldlM_append, e1]; exact e2

/-- **Round trip.** The stream of a well-formed queue is accepted, in chunks of any size (`feed_eq_fold`), and yields its frames.
`hm`: no frame above the receiver's event limit. -/
theorem stream_accepted {m : Nat} {c : Cursor Hash48} {fs : List (Frame Hash48)} (o : Opened c) (w : CWF (Hs H48) c fs)
    (hm : ∀ f ∈ fs, f.events.length ≤ m) (h49 : ∀ f ∈ fs, f.events.length * 49 < U64) {p} (hp : PosInv H48 c p []) :
    ∃ s', (encStream fs).foldlM (bstep H48 m) ⟨[], none, p, []⟩ = .ok s' ∧ SInv H48 c s' fs ∧ s'.pos.complete = true ∧
      s'.bytes = [] ∧ s'.pending = none ∧ s'.out.map VFrame.frame = fs.reverse ∧ VSeq H48 c [] s'.out fs := by
  obtain ⟨s', vs, e, i, b, pn, ho, hv, k⟩ := stream_from (m := m) o w hm h49 _ fs [] ⟨[], none, p, []⟩ rfl (by simp) ⟨hp, by simp [DInv], by simp, by simp⟩ rfl rfl
  simp only [List.nil_append] at ho
  refine ⟨s', e, i, ?_, b, pn, by rw [ho, hv], ho ▸ k⟩
  simp [Position.complete, i.pos.ver, i.pos.cur, w.count]

/-- **Soundness against the header.** If a peer's cursor and stream are accepted against commitment `com`, and `com` is the
commitment of the queue `(c0, fs0)`, then the received frames are `fs0`, or a hash collision is exhibited. -/
theorem stream_sound {Q : Type} [DecidableEq Q] {H32 : Bytes → Q} {m : Nat} {c0 : Cursor Hash48} {fs0 : List (Frame Hash48)}
    (w0 : CWF (Hs H48) c0 fs0) {md : Bytes} {c : Cursor Hash48} (hc : openCursor H32 md (H32 (encodeMetadata c0)) = some c)
    {p} (hp : PosInv H48 c p []) {l : Bytes} {s'} (hs : l.foldlM (bstep H48 m) ⟨[], none, p, []⟩ = .ok s') (hd : s'.pos.complete = true) :
    ∃ got, VSeq H48 c [] s'.out got ∧ CWF (Hs H48) c got ∧
      ((c.pre = c0.pre ∧ got = fs0 ∧ active c got = active c0 fs0) ∨ ByteCollision32 H32 ∨ ByteCollision H48) := by
  obtain ⟨h1, h2, o⟩ := openCursor_sound H32 hc
  obtain ⟨got, vs, i, ho, k, _⟩ := (fold_spec (m := m) o l (s := ⟨[], none, p, []⟩) (got := []) ⟨hp, by simp [DInv], by simp, by simp⟩).2 s' hs
  simp only [List.nil_append] at ho
  have w := i.pos.cwf o hd
  exact ⟨got, ho ▸ k, w, commitment_binding_bytes H48 H32 w w0
    (show H32 (encodeMetadata c) = H32 (encodeMetadata c0) by rw [h2]; exact h1)⟩

end QuHash
