import QuHash.Import
/-!
Every operation keeps the invariant, from any batch boundary; no operation panics.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

theorem bk_lt (E : Env Q K V) (k : K) : E.bk k < 128 := bucket_lt _

theorem cnt_high {D : Type} [DecidableEq D] {A : List (Event D)} {dn b} (h : 128 ≤ b) : cnt A dn b = 0 := by
  unfold cnt; rw [List.countP_eq_zero]; intro e _ h'
  have h1 : e.bucket.toNat < 128 := bucket_lt e.tag
  simp only [cntP, Bool.and_eq_true, decide_eq_true_eq] at h'
  omega

theorem openCursor_com {E : Env Q K V} {md c} (h : openCursor E.H32 md E.com = some c) : E.H32 (encodeMetadata c) = E.com ∧ Opened c := by
  obtain ⟨h1, h2, o⟩ := openCursor_sound E.H32 h
  exact ⟨by rw [h2]; exact h1, o⟩

/-- `open`: any crash state resumes into a consistent import. -/
theorem mem_open {E : Env Q K V} {db : DB K V} {cp c got W} (hdb : db.cp = some cp) (i : Inv E db cp c got W) :
    Mem E (openImp db) cp c got W := by
  have hres : ∀ b0 ∈ (openImp db).resume, cp.pos.complete = true ∧ firstNonempty cp.hist = some b0 := by
    intro b0 hb
    simp only [openImp, hdb, Option.bind_some, Ckpt.firstIncomplete, Option.mem_def] at hb
    split at hb
    · rename_i h; exact ⟨h, hb⟩
    · simp at hb
  refine ⟨hdb, ⟨i.pos, by simp [DInv, openImp], by simp [openImp], by simp [openImp]⟩, .inr ⟨rfl, rfl⟩, ?_, ?_, by simp [openImp]⟩
  · intro b0 hb
    obtain ⟨h1, h2⟩ := hres b0 hb
    obtain ⟨h3, _, h4⟩ := firstNonempty_some h2
    exact ⟨h3, h4, h1⟩
  · intro _
    by_cases hc : cp.pos.complete = true
    · cases hf : firstNonempty cp.hist with
      | none => exact .inl ⟨firstNonempty_none.1 hf, hc⟩
      | some b0 =>
        refine .inr ⟨rfl, ?_⟩
        intro r hr
        refine ⟨b0, by simp [openImp, hdb, Ckpt.firstIncomplete, hc, hf], ?_⟩
        rcases Nat.lt_or_ge b0 (E.bk r.1) with h | h
        · exact absurd (i.used.scan r hr b0 h) (firstNonempty_some hf).2.1
        · exact h
    · refine .inr ⟨rfl, ?_⟩
      rw [i.early (by simpa using hc)]; simp

/-- An operation from a consistent state: no panic, and the state left behind (also after an error) is consistent. -/
def OpOk (E : Env Q K V) (r : DB K V × R (Imp K)) : Prop := (RecCollision E ∨ r.2 ≠ .error .panic) ∧ SysInv E (after r)

theorem opOk_err {E : Env Q K V} {db : DB K V} {im : Option (Imp K)} {m} (h : SysInv E ⟨db, im⟩) :
    OpOk E (db, .error (.read m)) := by
  refine ⟨.inr (by simp), ?_⟩
  simp only [after]
  rcases h with h | ⟨h1, _, h3⟩ | ⟨h1, h2, _⟩ | ⟨h1, cp, c, got, W, h2, h3, _⟩
  · exact .inl h
  · exact .inr (.inl ⟨h1, rfl, h3⟩)
  · exact .inr (.inr (.inl ⟨h1, h2, by simp⟩))
  · exact .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, by simp⟩))

theorem sysInv_drop {E : Env Q K V} {db : DB K V} {im} (h : SysInv E ⟨db, im⟩) : SysInv E ⟨db, none⟩ :=
  (opOk_err (m := "") h).2

/-- `start` establishes the invariant whatever the database held before. -/
theorem inv_start {E : Env Q K V} (db : DB K V) {c p} (o : Opened c) (hcom : E.H32 (encodeMetadata c) = E.com) (hp : PosInv E.H48 c p []) :
    Inv E (startDB db ⟨p, fun _ => 0⟩) ⟨p, fun _ => 0⟩ c [] [] := by
  have ha : acts c [] = [] := by unfold acts; split <;> simp [active, flat]
  refine ⟨hcom, o, hp, ⟨by simp, ?_, ?_, ?_⟩, ?_, ?_, ?_, .inl rfl, ?_, fun _ => rfl⟩
  · intros; rfl
  · intros; rfl
  · intros; rfl
  · rw [ha]; exact List.Pairwise.nil
  · rw [ha]; intro a h; simp at h
  · intro x; rw [ha]; simp [startDB, idxOf]
  · rw [ha]; exact ⟨by simp [startDB], by simp, by simp, by simp, by simp [startDB, idxOf], by simp [cnt], by simp⟩

theorem beginQueue_ok {E : Env Q K V} {db : DB K V} {im} (h : SysInv E ⟨db, some im⟩) (md : Bytes) : OpOk E (beginQueue E md db im) := by
  unfold beginQueue
  cases ho : openCursor E.H32 md E.com with
  | none => exact opOk_err h
  | some c' =>
    simp only
    rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
    · exact ⟨.inl h, .inl h⟩
    · simp at h2
    · have := h3 im rfl; subst this
      obtain ⟨hcom, o⟩ := openCursor_com ho
      obtain ⟨p, hp, pi⟩ := PosInv.new (H48 := E.H48) o
      simp only [hp]
      cases hr : p.remainingBytes with
      | none => exact opOk_err (im := none) (.inr (.inr (.inl ⟨h1, h2, by simp⟩)))
      | some n =>
        simp only [hr]
        refine ⟨.inr (by simp), .inr (.inr (.inr ⟨h1, _, c', [], [], rfl, inv_start db o hcom pi, ?_⟩))⟩
        intro im' him'
        simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
        refine ⟨rfl, ⟨pi, by simp [DInv], by simp, by simp⟩, .inl ?_, by simp, fun _ => .inr ⟨rfl, by simp⟩, by simp⟩
        have hh : p.remainingBytes = some (restBytes c' p) := by
          unfold Position.remainingBytes at hr ⊢
          rw [ite_eq_left (by rw [pi.ver, pi.cur]; exact pi.le)] at hr ⊢
          simp only at hr ⊢
          split at hr
          · rename_i hq; rw [ite_eq_left hq, pi.cur]; rfl
          · simp at hr
        rw [hr] at hh; simp only [Option.some.injEq] at hh
        simp [partialBytes, hh]
    · have m := h4 im rfl
      simp only [m.hcp]
      cases hr : cp.pos.remainingBytes with
      | none => exact opOk_err (im := some im) (.inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, h4⟩)))
      | some n =>
        refine ⟨.inr (by simp), .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, ?_⟩))⟩
        intro im' him'
        simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
        refine ⟨rfl, ⟨h3.pos, by simp [DInv], by simp, by simp⟩, .inl ?_, m.resume, m.idle, m.run⟩
        have pi := h3.pos
        unfold Position.remainingBytes at hr
        rw [ite_eq_left (by rw [pi.ver, pi.cur]; exact pi.le)] at hr
        simp only at hr
        split at hr
        · simp only [Option.some.injEq] at hr; simp only [partialBytes, restBytes, List.length_nil, ite_true]; rw [← hr, pi.cur]; rfl
        · simp at hr

/-- `append_queue`. Its last check, "queue ended at the wrong byte offset", can only fail before `begin_queue`. -/
theorem appendQueue_ok {E : Env Q K V} {db : DB K V} {im} (h : SysInv E ⟨db, some im⟩) (l : Bytes) : OpOk E (appendQueue E l db im) := by
  rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
  · exact ⟨.inl h, .inl h⟩
  · simp at h2
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inl ⟨h1, h2, h3⟩))
    have := h3 im rfl; subst this
    unfold appendQueue
    simp only
    split
    · exact opOk_err hs
    · exact opOk_err hs
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, h4⟩))
    have m := h4 im rfl
    unfold appendQueue
    split
    · exact opOk_err hs
    rename_i hlen
    simp only [m.hcp]
    have hf := feed_eq_fold (H48 := E.H48) E.maxEv l.length ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ m.dec.buf l (Nat.le_refl _)
    obtain ⟨n1, n2⟩ := fold_spec (m := E.maxEv) h3.opened l m.dec
    rw [hf]
    cases hr : l.foldlM (bstep E.H48 E.maxEv) ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ with
    | error e =>
      simp only
      cases e with
      | panic => exact absurd hr n1
      | read e => exact opOk_err hs
    | ok s =>
      obtain ⟨got', vs, si, ho, hv, hb⟩ := n2 s hr
      simp only [List.nil_append] at ho
      simp only
      split
      · exact opOk_err hs
      -- the byte count of the next state
      have hleft : (im.left - l.length) + partialBytes s = restBytes c s.pos ∨ (im.left - l.length = 0 ∧ (⟨s.bytes, s.pending⟩ : Decoder) = ⟨[], none⟩) := by
        have hb' : l.length + restBytes c s.pos + partialBytes ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ = restBytes c cp.pos + partialBytes s := hb
        rcases m.left with e | ⟨e1, e2⟩
        · left; omega
        · right
          have hl0 : l = [] := List.eq_nil_of_length_eq_zero (by omega)
          subst hl0
          simp only [List.foldlM_nil, pure, Except.pure, Except.ok.injEq] at hr; subst hr
          exact ⟨by omega, by simp [e2]⟩
      split
      · rename_i hout
        rw [ho] at hout; subst hout
        cases hv
        have hpos := si.pos.unique m.dec.pos
        simp only at hpos
        refine ⟨.inr (by simp), .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, ?_⟩))⟩
        intro im' him'
        simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
        obtain ⟨b1, b2, b3, b4⟩ := si
        refine ⟨rfl, ⟨m.dec.pos, by simpa [DInv] using b2, by simpa [hpos] using b3, by simpa [hpos] using b4⟩, ?_, m.resume, m.idle, m.run⟩
        rw [hpos] at hleft
        simpa [partialBytes] using hleft
      · rename_i hout
        rw [ho] at hout
        have hvne : got.length < c.frameCount := by
          cases hv with
          | nil => simp at hout
          | cons o _ => exact o.lt
        have hinc : cp.pos.complete = false := by
          cases hc : cp.pos.complete with
          | false => rfl
          | true => have := h3.pos.complete_iff.1 hc; omega
        have hW := h3.early hinc; subst hW
        obtain ⟨c1, c2, _⟩ := commitFrames_spec h3 hv si.pos
        rw [ho]
        cases hcf : commitFrames db ⟨s.pos, cp.hist⟩ vs with
        | error e =>
          simp only
          cases e with
          | panic => exact absurd hcf c1
          | read e => exact opOk_err hs
        | ok r =>
          obtain ⟨db', cp'⟩ := r
          obtain ⟨d1, d2, d3, d4⟩ := c2 db' cp' hcf
          refine ⟨.inr (by simp), .inr (.inr (.inr ⟨d4.trans h1, cp', c, got', [], d1, d3, ?_⟩))⟩
          intro im' him'
          simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
          obtain ⟨b1, b2, b3, b4⟩ := si
          have hres : im.resume = none := by
            cases hq : im.resume with
            | none => rfl
            | some b0 => have := (m.resume b0 hq).2.2; rw [hinc] at this; simp at this
          have hran : im.range = none := by
            cases hq : im.range with
            | none => rfl
            | some b0 => have := (m.run b0 hq).1; rw [hinc] at this; simp at this
          have hlast : im.last = none := by
            rcases m.idle hran with ⟨_, e⟩ | ⟨e, _⟩
            · rw [hinc] at e; simp at e
            · exact e
          refine ⟨rfl, ⟨d2 ▸ b1, by simpa [DInv] using b2, by simpa [d2] using b3, by simpa [d2] using b4⟩, ?_, by simp [hres], ?_, by simp [hran]⟩
          · rw [d2]; simpa [partialBytes] using hleft
          · intro _; exact .inr ⟨hlast, by simp⟩

/-- `begin_utxo_range` -/
theorem beginRange_ok {E : Env Q K V} {db : DB K V} {im im'} (h : SysInv E ⟨db, some im⟩) (hr : im.range = none)
    (hb : beginRange im = some im') : SysInv E ⟨db, some im'⟩ := by
  rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
  · exact .inl h
  · simp at h2
  · have := h3 im rfl; subst this; simp [beginRange] at hb
  · have m := h4 im rfl
    unfold beginRange at hb
    simp only [m.hcp, Option.bind_some] at hb
    split at hb
    · simp at hb
    · rename_i b hb'
      simp only [Option.some.injEq] at hb; subst hb
      unfold Ckpt.firstIncomplete at hb'
      split at hb'
      · rename_i hc
        obtain ⟨f1, f2, f3⟩ := firstNonempty_some hb'
        refine .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, ?_⟩))
        intro im' him'
        simp only [Option.mem_def, Option.some.injEq] at him'; subst him'
        have hidle : im.last = none ∧ ∀ r ∈ W, ∃ b0 ∈ im.resume, E.bk r.1 ≤ b0 := by
          rcases m.idle hr with ⟨e, _⟩ | e
          · exact absurd (e b f1) f2
          · exact e
        refine ⟨rfl, m.dec, m.left, m.resume, by simp, ?_⟩
        intro start hst
        simp only [Option.mem_def, Option.some.injEq] at hst; subst hst
        refine ⟨hc, rfl, ?_, by simp, fun r hr => .inl (hidle.2 r hr)⟩
        intro i hi
        simp only [Option.map_none, Option.getD_none] at hi
        cases hq : im.resume with
        | none => simp [hq] at hi
        | some b0 => rw [hq] at hi; exact (m.resume b0 hq).2.1 i hi
      · simp at hb'

/-! ## Records -/

/-- The loop state of `append_utxos` over the durable records `W`. -/
structure LInv (E : Env Q K V) (db : DB K V) (A : List (Event Hash48)) (start : Nat) (resume : Option Nat) (W : List (K × V)) (s : US K V) : Prop where
  fresh : ∀ r ∈ s.acc, db.utxo r.1 = none
  keys : (s.acc.map Prod.fst).Nodup
  dn : ((W ++ s.acc).map (fun r => E.dg r.1 r.2)).Nodup
  live : ∀ r ∈ s.acc, idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true))
  cntEq : ∀ b, s.hist b = cnt A ((W ++ s.acc).map (fun r => E.dg r.1 r.2)) b
  scan : ∀ r ∈ W ++ s.acc, ∀ b, b < E.bk r.1 → s.hist b = 0
  cur : s.cur = (s.last.map E.bk).getD start
  low : ∀ i, i < s.cur → s.hist i = 0
  lastR : ∀ l ∈ s.last, start ≤ E.bk l
  behind : ∀ r ∈ W, (∃ b0 ∈ resume, E.bk r.1 ≤ b0) ∨ ∃ l ∈ s.last, r.1 = l ∨ E.lt r.1 l = true
  behindA : ∀ r ∈ s.acc, ∃ l ∈ s.last, r.1 = l ∨ E.lt r.1 l = true

theorem ustep_ok {E : Env Q K V} (ko : KeyOrder E) {db : DB K V} {A hist0 W} (u : Used E db hist0 A W) (g : Good A) {start resume}
    (hst : start = resume.getD 0) {s : US K V} (i : LInv E db A start resume W s) (r : K × V) :
    ustep E db start resume s r ≠ .error .panic ∧
    ∀ s', ustep E db start resume s r = .ok s' → RecCollision E ∨ LInv E db A start resume W s' := by
  unfold ustep
  simp only
  by_cases hrg : ¬(start ≤ E.bk r.1 ∧ E.bk r.1 < 128) ∨ s.last.any (fun p => !E.lt p r.1) = true
  · simp only [hrg, ite_true]; simp
  simp only [hrg, ite_false]
  simp only [not_or, Classical.not_not, Bool.not_eq_true] at hrg
  obtain ⟨⟨hr1, hr2⟩, hr3⟩ := hrg
  have hlt : ∀ l ∈ s.last, E.lt l r.1 = true := by
    intro l hl; rw [Option.mem_def] at hl; rw [hl] at hr3; simpa using hr3
  have hcur : s.cur ≤ E.bk r.1 := by
    rw [i.cur]
    cases hl : s.last with
    | none => simpa using hr1
    | some l => simpa using ko.mono l r.1 (hlt l hl)
  rw [ite_eq_right (by omega : ¬ E.bk r.1 < s.cur)]
  by_cases hre : rangeEmpty s.hist s.cur (E.bk r.1) = true
  case neg => simp [hre]
  simp only [hre, not_true, ite_false]
  have hlow : ∀ j, j < E.bk r.1 → s.hist j = 0 := by
    intro j hj
    rcases Nat.lt_or_ge j s.cur with h | h
    · exact i.low j h
    · exact rangeEmpty_iff.1 hre j h hj
  -- moving the last key forward keeps everything behind it
  have fwd : ∀ k : K, (∃ l ∈ s.last, k = l ∨ E.lt k l = true) → E.lt k r.1 = true := by
    rintro k ⟨l, hl, rfl | h⟩
    · exact hlt _ hl
    · exact ko.trans _ _ _ h (hlt l hl)
  have hskip : LInv E db A start resume W ⟨s.hist, some r.1, E.bk r.1, s.acc⟩ :=
    ⟨i.fresh, i.keys, i.dn, i.live, i.cntEq, i.scan, rfl, hlow, by simpa using hr1,
      fun x hx => (i.behind x hx).imp id (fun h => ⟨r.1, rfl, .inr (fwd _ h)⟩), fun x hx => ⟨r.1, rfl, .inr (fwd _ (i.behindA x hx))⟩⟩
  -- the branch that consumes a new record
  have hfresh : (resume = some (E.bk r.1) → db.utxo r.1 = none) →
      ∀ q, (if db.idx (E.dg r.1 r.2) ≠ some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) then (.error (.read "unexpected UTXO") : R (US K V)) else
        if s.hist (E.bk r.1) = 0 then .error (.read "too many UTXOs in bucket") else
        .ok ⟨fun i => if i = E.bk r.1 then s.hist i - 1 else s.hist i, some r.1, E.bk r.1, s.acc ++ [r]⟩) = q →
      q ≠ .error .panic ∧ ∀ s', q = .ok s' → RecCollision E ∨ LInv E db A start resume W s' := by
    intro hlook q hq
    by_cases hix : db.idx (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true))
    case neg => simp only [hix, ne_eq, not_false_eq_true, ite_true] at hq; subst hq; simp
    simp only [hix, ne_eq, not_true, ite_false] at hq
    by_cases h0 : s.hist (E.bk r.1) = 0
    · simp only [h0, ite_true] at hq; subst hq; simp
    simp only [h0, ite_false] at hq; subst hq
    refine ⟨by simp, ?_⟩
    intro s' hs'; simp only [Except.ok.injEq] at hs'; subst hs'
    have hnW : E.dg r.1 r.2 ∉ W.map (fun r => E.dg r.1 r.2) := by
      intro h; rw [u.idx, ite_eq_left h] at hix; simp at hix
    have hidx : idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) := by
      rw [u.idx, ite_eq_right hnW] at hix; exact hix
    by_cases hnA : E.dg r.1 r.2 ∈ s.acc.map (fun r => E.dg r.1 r.2)
    · -- the digest of an earlier record of the same batch
      obtain ⟨x, hx, hxd⟩ := List.mem_map.1 hnA
      left; refine ⟨x, r, ?_, hxd⟩
      intro e; subst e
      have := fwd _ (i.behindA x hx); rw [ko.irrefl] at this; simp at this
    right
    obtain ⟨hlv, e, he, hc, hed, heb⟩ := live_of_unmatched hidx
    have hns := (mem_live.1 hlv).2
    have hnotin : E.dg r.1 r.2 ∉ (W ++ s.acc).map (fun r => E.dg r.1 r.2) := by
      rw [List.map_append, List.mem_append]; rintro (h | h); exact hnW h; exact hnA h
    have hcons := fun b => cnt_consume g (dn := (W ++ s.acc).map (fun r => E.dg r.1 r.2)) he hc (by rw [hed]; exact hns) (by rw [hed]; exact hnotin) b
    have hbk : e.bucket.toNat = E.bk r.1 := by rw [heb]; rfl
    have hperm : ∀ b, cnt A ((W ++ (s.acc ++ [r])).map (fun r => E.dg r.1 r.2)) b = cnt A (e.digest :: (W ++ s.acc).map (fun r => E.dg r.1 r.2)) b := by
      intro b; apply cnt_congr; intro x
      simp only [List.map_append, List.mem_append, List.map_cons, List.map_nil, List.mem_cons, List.not_mem_nil, or_false, hed]
      constructor
      · rintro (h | h | h); exact .inr (.inl h); exact .inr (.inr h); exact .inl h
      · rintro (h | h | h); exact .inr (.inr h); exact .inl h; exact .inr (.inl h)
    have hdrop : ∀ b, (if b = E.bk r.1 then s.hist b - 1 else s.hist b) = cnt A ((W ++ (s.acc ++ [r])).map (fun r => E.dg r.1 r.2)) b := by
      intro b
      have h1 := hcons b; have h2 := i.cntEq b
      rw [hperm, h2, h1, hbk]
      by_cases h : b = E.bk r.1
      · subst h; simp
      · simp [h, show ¬ E.bk r.1 = b from fun h' => h h'.symm]
    have hle : ∀ b, s.hist b = 0 → (if b = E.bk r.1 then s.hist b - 1 else s.hist b) = 0 := by intro b hb; simp [hb]
    -- the key is new to the store
    have hkey : db.utxo r.1 = none := by
      cases hu : db.utxo r.1 with
      | none => rfl
      | some v =>
        have hw := (u.utxo r.1 v).1 hu
        rcases i.behind _ hw with ⟨b0, hb0, h⟩ | h
        · rw [Option.mem_def] at hb0
          rw [hb0] at hst; simp only [Option.getD_some] at hst
          have : b0 = E.bk r.1 := by simp only at h; omega
          rw [hlook (by rw [hb0, this])] at hu; simp at hu
        · have := fwd _ h; rw [ko.irrefl] at this; simp at this
    refine ⟨?_, ?_, ?_, ?_, hdrop, ?_, rfl, fun j hj => hle j (hlow j hj), by simpa using hr1,
      fun x hx => (i.behind x hx).imp id (fun h => ⟨r.1, rfl, .inr (fwd _ h)⟩), ?_⟩
    · intro x hx; rcases List.mem_append.1 hx with hx | hx
      · exact i.fresh x hx
      · simp only [List.mem_singleton] at hx; subst hx; exact hkey
    · simp only [List.map_append, List.map_cons, List.map_nil]
      rw [List.nodup_append]
      refine ⟨i.keys, by simp, ?_⟩
      intro a ha b hb hab
      simp only [List.mem_singleton] at hb; subst hb; subst hab
      obtain ⟨x, hx, hxk⟩ := List.mem_map.1 ha
      have := fwd _ (i.behindA x hx); rw [hxk, ko.irrefl] at this; simp at this
    · rw [← List.append_assoc, List.map_append, List.nodup_append]
      refine ⟨i.dn, by simp, ?_⟩
      intro a ha b hb hab
      simp only [List.map_cons, List.map_nil, List.mem_singleton] at hb; subst hb; subst hab; exact hnotin ha
    · intro x hx; rcases List.mem_append.1 hx with hx | hx
      · exact i.live x hx
      · simp only [List.mem_singleton] at hx; subst hx; exact hidx
    · intro x hx b hb
      rw [← List.append_assoc] at hx
      rcases List.mem_append.1 hx with hx | hx
      · exact hle b (i.scan x hx b hb)
      · simp only [List.mem_singleton] at hx; subst hx; exact hle b (hlow b hb)
    · intro x hx; rcases List.mem_append.1 hx with hx | hx
      · exact ⟨r.1, rfl, .inr (fwd _ (i.behindA x hx))⟩
      · simp only [List.mem_singleton] at hx; subst hx; exact ⟨x.1, rfl, .inl rfl⟩
  by_cases hrs : resume = some (E.bk r.1)
  · rw [ite_eq_left hrs]
    cases hu : db.utxo r.1 with
    | none => exact hfresh (fun _ => hu) _ rfl
    | some v =>
      simp only
      by_cases hv : v = r.2
      · simp only [hv, ne_eq, not_true, ite_false]
        refine ⟨by simp, ?_⟩
        intro s' hs'; simp only [Except.ok.injEq] at hs'; subst hs'; exact .inr hskip
      · simp [hv]
  · rw [ite_eq_right hrs]; exact hfresh (fun h => absurd h hrs) _ rfl

theorem uloop_ok {E : Env Q K V} (ko : KeyOrder E) {db : DB K V} {A hist0 W} (u : Used E db hist0 A W) (g : Good A) {start resume}
    (hst : start = resume.getD 0) (l : List (K × V)) {s : US K V} (i : LInv E db A start resume W s) :
    (RecCollision E ∨ l.foldlM (ustep E db start resume) s ≠ .error .panic) ∧
    ∀ s', l.foldlM (ustep E db start resume) s = .ok s' → RecCollision E ∨ LInv E db A start resume W s' := by
  induction l generalizing s with
  | nil => refine ⟨.inr (by simp [pure, Except.pure]), ?_⟩; intro s' h; cases h; exact .inr i
  | cons r l ih =>
    obtain ⟨h1, h2⟩ := ustep_ok ko u g hst i r
    simp only [List.foldlM_cons, bind, Except.bind]
    cases hr : ustep E db start resume s r with
    | error e =>
      refine ⟨.inr ?_, by simp⟩
      intro h; simp only [Except.error.injEq] at h; subst h; exact h1 hr
    | ok s1 =>
      rcases h2 s1 hr with h | h
      · exact ⟨.inl h, fun _ _ => .inl h⟩
      · exact ih h

theorem putAll_eq {acc : List (K × V)} (hk : (acc.map Prod.fst).Nodup) {u : K → Option V} (hf : ∀ r ∈ acc, u r.1 = none) (k v) :
    putAll u acc k = some v ↔ u k = some v ∨ (k, v) ∈ acc := by
  induction acc generalizing u with
  | nil => simp [putAll]
  | cons r acc ih =>
    obtain ⟨n1, n2⟩ := List.nodup_cons.1 hk
    have hne : ∀ x ∈ acc, x.1 ≠ r.1 := fun x hx h => n1 (List.mem_map.2 ⟨x, hx, h⟩)
    have h := ih n2 (u := fun k => if k = r.1 then some r.2 else u k) (by
      intro x hx; simp only [hne x hx, ite_false]; exact hf x (by simp [hx]))
    simp only [putAll, List.foldl_cons] at h ⊢
    rw [h]
    simp only [List.mem_cons]
    by_cases hkr : k = r.1
    · subst hkr
      have h0 := hf r (by simp)
      simp only [ite_true, h0, Option.some.injEq, reduceCtorEq, false_or]
      constructor
      · rintro (h | h)
        · left; exact Prod.ext rfl h.symm
        · exact .inr h
      · rintro (h | h)
        · left; exact (congrArg Prod.snd h).symm
        · exact .inr h
    · simp only [hkr, ite_false]
      constructor
      · rintro (h | h); exact .inl h; exact .inr (.inr h)
      · rintro (h | h | h)
        · exact .inl h
        · exact absurd (congrArg Prod.fst h) hkr
        · exact .inr h

/-- What the batch of `append_utxos` writes, and the import after it. -/
def afterRecords (db : DB K V) (E : Env Q K V) (cp : Ckpt) (s : US K V) : DB K V :=
  { db with idx := fun x => if x ∈ s.acc.map (fun r => E.dg r.1 r.2) then none else db.idx x, utxo := putAll db.utxo s.acc,
            cp := some ⟨cp.pos, s.hist⟩ }

theorem records_commit {E : Env Q K V} {db : DB K V} {im : Imp K} {cp c got W} (h3 : Inv E db cp c got W) (m : Mem E im cp c got W) {start}
    (hrg : im.range = some start) {s : US K V} (j : LInv E db (acts c got) start im.resume W s) :
    Inv E (afterRecords db E cp s) ⟨cp.pos, s.hist⟩ c got (W ++ s.acc) ∧
    Mem E { im with last := s.last, cp := some ⟨cp.pos, s.hist⟩ } ⟨cp.pos, s.hist⟩ c got (W ++ s.acc) := by
  obtain ⟨r1, r2, r3, r4, r5⟩ := m.run start hrg
  have u := h3.used
  constructor
  · refine ⟨h3.com, h3.opened, h3.pos, ⟨h3.stored.row, h3.stored.lowF, h3.stored.low, h3.stored.high⟩, h3.good, h3.bucket, h3.spent, h3.cursor, ?_, ?_⟩
    · refine ⟨?_, ?_, j.dn, ?_, ?_, j.cntEq, j.scan⟩
      · intro k v
        show putAll db.utxo s.acc k = some v ↔ _
        rw [putAll_eq j.keys j.fresh, u.utxo, List.mem_append]
      · rw [List.map_append, List.nodup_append]
        refine ⟨u.keys, j.keys, ?_⟩
        intro a ha b hb hab; subst hab
        obtain ⟨x, hx, hxa⟩ := List.mem_map.1 ha
        obtain ⟨y, hy, hya⟩ := List.mem_map.1 hb
        have h1 := j.fresh y hy
        rw [hya, ← hxa, (u.utxo x.1 x.2).2 hx] at h1; simp at h1
      · intro r hr; rcases List.mem_append.1 hr with hr | hr
        · exact u.live r hr
        · exact j.live r hr
      · intro x
        simp only [List.map_append, List.mem_append]
        show (if x ∈ s.acc.map (fun r => E.dg r.1 r.2) then none else db.idx x) = _
        rw [u.idx x]
        by_cases h1 : x ∈ W.map (fun r => E.dg r.1 r.2) <;> by_cases h2 : x ∈ s.acc.map (fun r => E.dg r.1 r.2) <;> simp only [h1, h2, ite_true, ite_false, or_true, or_false]
    · intro hc; simp only at hc; rw [r1] at hc; simp at hc
  · refine ⟨rfl, ⟨m.dec.pos, m.dec.buf, m.dec.link, m.dec.fin⟩, m.left, ?_, by simp [hrg], ?_⟩
    · intro b0 hb0
      obtain ⟨t1, _, t3⟩ := m.resume b0 hb0
      refine ⟨t1, ?_, t3⟩
      intro x hx
      apply j.low
      rw [j.cur]
      simp only [Option.mem_def] at hb0
      rw [hb0] at r2; simp only [Option.getD_some] at r2
      cases hl : s.last with
      | none => simp; omega
      | some l => have := j.lastR l hl; simp; omega
    · intro st hst'
      simp only [hrg, Option.mem_def, Option.some.injEq] at hst'; subst hst'
      refine ⟨r1, r2, ?_, j.lastR, ?_⟩
      · intro x hx; exact j.low x (by rw [j.cur]; exact hx)
      · intro r hr; rcases List.mem_append.1 hr with hr | hr
        · exact j.behind r hr
        · exact .inr (j.behindA r hr)

theorem appendUtxos_ok {E : Env Q K V} (ko : KeyOrder E) {db : DB K V} {im} (h : SysInv E ⟨db, some im⟩) (l : List (K × V)) :
    OpOk E (appendUtxos E l db im) := by
  rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
  · exact ⟨.inl h, .inl h⟩
  · simp at h2
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inl ⟨h1, h2, h3⟩))
    have := h3 im rfl; subst this
    exact opOk_err hs
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, h4⟩))
    have m := h4 im rfl
    unfold appendUtxos
    cases hrg : im.range with
    | none => exact opOk_err hs
    | some start =>
      simp only [m.hcp]
      obtain ⟨r1, r2, r3, r4, r5⟩ := m.run start hrg
      have u : Used E db cp.hist (acts c got) W := h3.used
      have li : LInv E db (acts c got) start im.resume W ⟨cp.hist, im.last, (im.last.map E.bk).getD start, []⟩ :=
        ⟨by simp, by simp, by simpa using u.dn, by simp, by simpa using u.cntEq, by simpa using u.scan, rfl, r3, r4, r5, by simp⟩
      obtain ⟨q1, q2⟩ := uloop_ok ko u h3.good r2 l li
      cases hr : l.foldlM (ustep E db start im.resume) ⟨cp.hist, im.last, (im.last.map E.bk).getD start, []⟩ with
      | error e =>
        simp only
        cases e with
        | panic => rcases q1 with q | q
                   · exact ⟨.inl q, .inl q⟩
                   · exact absurd hr q
        | read e => exact opOk_err hs
      | ok s =>
        simp only
        refine ⟨.inr (by simp), ?_⟩
        rcases q2 s hr with q | j
        · exact .inl q
        obtain ⟨a1, a2⟩ := records_commit h3 m hrg j
        refine .inr (.inr (.inr ⟨h1, ⟨cp.pos, s.hist⟩, c, got, W ++ s.acc, rfl, a1, ?_⟩))
        intro im' him'
        simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
        exact hrg ▸ a2

theorem endRange_ok {E : Env Q K V} {db : DB K V} {im} (h : SysInv E ⟨db, some im⟩) :
    OpOk E (db, endRange im) := by
  rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
  · exact ⟨.inl h, .inl h⟩
  · simp at h2
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inl ⟨h1, h2, h3⟩))
    have := h3 im rfl; subst this
    exact opOk_err hs
  · have hs : SysInv E ⟨db, some im⟩ := .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, h4⟩))
    have m := h4 im rfl
    unfold endRange
    cases hrg : im.range with
    | none => exact opOk_err hs
    | some start =>
      simp only [m.hcp]
      obtain ⟨r1, r2, r3, r4, r5⟩ := m.run start hrg
      by_cases hre : rangeEmpty cp.hist start 128 = true
      · simp only [hre, ite_true]
        refine ⟨.inr (by simp), .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, ?_⟩))⟩
        intro im' him'
        simp only [after, Option.mem_def, Option.some.injEq] at him'; subst him'
        refine ⟨rfl, m.dec, m.left, m.resume, fun _ => .inl ⟨?_, r1⟩, by simp⟩
        intro i hi
        rcases Nat.lt_or_ge i start with h | h
        · refine r3 i (Nat.lt_of_lt_of_le h ?_)
          cases hl : im.last with
          | none => simp
          | some l => simpa using r4 l hl
        · exact rangeEmpty_iff.1 hre i h hi
      · simp only [hre]
        exact opOk_err hs

/-! ## Finishing -/

theorem Inv.done {E : Env Q K V} {db : DB K V} {cp c got W} (i : Inv E db cp c got W) (hc : cp.pos.complete = true)
    (h0 : ∀ b, b < 128 → cp.hist b = 0) : Done E (finishB { db with cursor := db.cursor.or (some cp.pos.cursor) }) c got := by
  have hF := i.pos.complete_iff.1 hc
  have ha : acts c got = active c got := by unfold acts; rw [ite_eq_left hF]
  have u := i.used
  have hg := i.good; have hb := i.bucket; have hsp := i.spent
  rw [ha] at u hg hb hsp
  refine ⟨i.com, i.pos.cwf i.opened hc, i.opened.seq, ⟨i.stored.row, i.stored.lowF, i.stored.low, i.stored.high⟩, hg, hb, ?_, ?_, ?_, ?_, rfl⟩
  · intro x; simp only [finishB]; rw [hsp, idxOf_paired hg]
  · simp only [finishB, i.pos.cur]; rcases i.cursor with h | h <;> simp [h]
  · intro k v h
    have := u.live (k, v) ((u.utxo k v).1 h)
    exact (live_of_unmatched this).1
  · intro x hx
    by_cases hd : x ∈ W.map (fun r => E.dg r.1 r.2)
    · obtain ⟨r, hr, hrx⟩ := List.mem_map.1 hd
      exact ⟨r.1, r.2, (u.utxo r.1 r.2).2 hr, hrx⟩
    · exfalso
      obtain ⟨h1, h2⟩ := mem_live.1 hx
      obtain ⟨e, he, hec, hex⟩ := mem_cr.1 h1
      have h3 := cnt_consume hg (dn := W.map (fun r => E.dg r.1 r.2)) he hec (by rw [hex]; exact h2) (by rw [hex]; exact hd) e.bucket.toNat
      rw [← u.cntEq, h0 _ (show e.bucket.toNat < 128 from bucket_lt e.tag)] at h3
      simp at h3

theorem finish_ok {E : Env Q K V} {db : DB K V} {im} (h : SysInv E ⟨db, some im⟩) :
    (finishA E db im).2 ≠ .error .panic ∧ (∀ g, SysInv E ⟨{ (finishA E db im).1 with virt := g }, none⟩) ∧
    (∀ im', (finishA E db im).2 = .ok im' → SysInv E ⟨finishB (finishA E db im).1, none⟩) := by
  have np : (finishA E db im).2 ≠ .error .panic := by
    unfold finishA; split
    · simp
    · split
      · simp
      · simp only; split <;> simp
  refine ⟨np, ?_⟩
  rcases h with h | ⟨_, h2, _⟩ | ⟨h1, h2, h3⟩ | ⟨h1, cp, c, got, W, h2, h3, h4⟩
  · exact ⟨fun _ => .inl h, fun _ _ => .inl h⟩
  · simp at h2
  · have := h3 im rfl; subst this
    exact ⟨fun g => .inr (.inr (.inl ⟨h1, h2, by simp⟩)), by simp [finishA]⟩
  · have m := h4 im rfl
    have hvirt : ∀ (db' : DB K V) g, Inv E db' cp c got W → Inv E { db' with virt := g } cp c got W := fun db' g i =>
      ⟨i.com, i.opened, i.pos, ⟨i.stored.row, i.stored.lowF, i.stored.low, i.stored.high⟩, i.good, i.bucket, i.spent, i.cursor,
        ⟨i.used.utxo, i.used.keys, i.used.dn, i.used.live, i.used.idx, i.used.cntEq, i.used.scan⟩, i.early⟩
    unfold finishA
    simp only [m.hcp]
    by_cases hbad : cp.pos.complete = false ∨ im.range ≠ none ∨ rangeEmpty cp.hist 0 128 = false
    · simp only [hbad, ite_true]
      exact ⟨fun g => .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, hvirt db g h3, by simp⟩)), by simp⟩
    · simp only [hbad, ite_false]
      simp only [not_or, Bool.not_eq_false, Classical.not_not] at hbad
      obtain ⟨b1, b2, b3⟩ := hbad
      have hcur : db.cursor.or (some cp.pos.cursor) = some c := by
        have hc : db.cursor = none ∨ db.cursor = some c := h3.cursor
        rw [h3.pos.cur]; rcases hc with h | h <;> simp [h]
      have hcc : (db.cursor.or (some cp.pos.cursor)).any (fun c => decide (E.H32 (encodeMetadata c) = E.com)) = true := by
        rw [hcur]; simp [h3.com]
      simp only [hcc, ite_true]
      refine ⟨?_, fun im' _ => .inr (.inl ⟨rfl, rfl, c, got, h3.done b1 (fun b hb => rangeEmpty_iff.1 b3 b (by omega) hb)⟩)⟩
      intro g
      refine .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, ?_, by simp⟩))
      exact hvirt { db with cursor := db.cursor.or (some cp.pos.cursor) } g
        ⟨h3.com, h3.opened, h3.pos, ⟨h3.stored.row, h3.stored.lowF, h3.stored.low, h3.stored.high⟩, h3.good, h3.bucket, h3.spent, .inr hcur,
        ⟨h3.used.utxo, h3.used.keys, h3.used.dn, h3.used.live, h3.used.idx, h3.used.cntEq, h3.used.scan⟩, h3.early⟩

end QuHash
