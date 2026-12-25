import QuHash.ImportMain
/-!
An honest peer completes the import from any state a crash or a bad peer can leave behind.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

/-- quhash_import.rs:274 `queue_start` -/
def queueStart (im : Imp K) : Option Nat :=
  match im.cp with
  | none => some 0
  | some cp => if cp.pos.complete then none else some cp.pos.verified

/-- Messages in order, stopping at the first error. -/
def runAll {α : Type} (f : α → DB K V → Imp K → DB K V × R (Imp K)) : List α → DB K V → Imp K → DB K V × R (Imp K)
  | [], db, im => (db, .ok im)
  | a :: l, db, im => match f a db im with
    | (db, .ok im) => runAll f l db im
    | (db, .error e) => (db, .error e)

def bindOp (r : DB K V × R (Imp K)) (f : DB K V → Imp K → DB K V × R (Imp K)) : DB K V × R (Imp K) :=
  match r with
  | (db, .ok im) => f db im
  | (db, .error e) => (db, .error e)

/-- protocol/flows/src/ibd/quhash.rs:49 the queue download; `frames n` are the peer's chunks from the requested frame on. -/
def syncQueue (E : Env Q K V) (md : Bytes) (frames : Nat → List Bytes) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match queueStart im with
  | none => (db, .ok im)
  | some n => bindOp (beginQueue E md db im) (runAll (appendQueue E) (frames n))

/-- quhash.rs:43 the range loop; `utxos b` are the peer's chunks from bucket `b` on. After a range closes the flow asks for another one:
`panic` stands for getting one. -/
def syncRecords (E : Env Q K V) (utxos : Nat → List (List (K × V))) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match beginRange im with
  | none => (db, .ok im)
  | some im => bindOp (bindOp (runAll (appendUtxos E) (utxos (im.range.getD 0)) db im) (fun db im => (db, endRange im)))
      fun db im => match beginRange im with | none => (db, .ok im) | some _ => (db, .error .panic)

def syncFinish (E : Env Q K V) (db : DB K V) (im : Imp K) : DB K V × R (Imp K) :=
  match finishA E db im with
  | (db, .ok im) => (finishB db, .ok im)
  | (db, .error e) => (db, .error e)

/-- protocol/flows/src/ibd/quhash.rs:24 `sync_pruning_point_quhash` -/
def syncImport (E : Env Q K V) (md : Bytes) (frames : Nat → List Bytes) (utxos : Nat → List (List (K × V))) (db : DB K V) : DB K V × R (Imp K) :=
  bindOp (bindOp (syncQueue E md frames db (openImp db)) (syncRecords E utxos)) (syncFinish E)

/-- The state behind the header, as the honest peer serves it. -/
structure Honest (E : Env Q K V) (c0 : Cursor Hash48) (fs0 : List (Frame Hash48)) (recs : List (K × V)) : Prop where
  com : E.H32 (encodeMetadata c0) = E.com
  wf : CWF (Hs E.H48) c0 fs0
  good : Good (active c0 fs0)
  bucket : SameBucket (active c0 fs0)
  /-- the import's frame limit is 2^30/49 events (more on devnets that seed a larger genesis frame) -/
  max : ∀ f ∈ fs0, f.events.length ≤ E.maxEv
  /-- the byte length of the stream fits u64 -/
  size : c0.frameCount * 104 + (c0.length + c0.skip) * 49 < U64
  sorted : recs.Pairwise (fun a b => E.lt a.1 b.1 = true)
  live : ∀ r ∈ recs, idxOf (active c0 fs0) (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true))
  all : ∀ x, x ∈ QuHash.live (active c0 fs0) → ∃ r ∈ recs, E.dg r.1 r.2 = x

/-! ## The queue -/

def DS.pre (o : List VFrame) (s : DS) : DS := { s with out := o ++ s.out }

theorem bstep_pre {H48 : Dom → Bytes → Hash48} (m : Nat) (o : List VFrame) (s : DS) (x : UInt8) :
    bstep H48 m (s.pre o) x = (bstep H48 m s x).map (DS.pre o) := by
  obtain ⟨bs, pd, pos, out⟩ := s
  unfold bstep
  simp only [DS.pre]
  by_cases hc : pos.complete = true
  · simp [hc, Except.map]
  simp only [hc, ite_false, Bool.false_eq_true]
  cases pd with
  | none =>
    by_cases hl : (bs ++ [x]).length < 104
    · simp only [hl, ite_true]; rfl
    · simp only [hl, ite_false]; cases processLink H48 m (bs ++ [x]) pos <;> rfl
  | some link =>
    by_cases hl : (bs ++ [x]).length < link.payload
    · simp only [hl, ite_true]; rfl
    · simp only [hl, ite_false]
      cases finishPayload H48 link (bs ++ [x]) pos with
      | error e => rfl
      | ok r => simp [bind, Except.bind, pure, Except.pure, Except.map]; rfl

theorem fold_pre {H48 : Dom → Bytes → Hash48} (m : Nat) (o : List VFrame) (l : Bytes) (s : DS) :
    l.foldlM (bstep H48 m) (s.pre o) = (l.foldlM (bstep H48 m) s).map (DS.pre o) := by
  induction l generalizing s with
  | nil => rfl
  | cons x l ih =>
    simp only [List.foldlM_cons, bstep_pre]
    cases bstep H48 m s x with
    | error e => rfl
    | ok s1 => simpa [bind, Except.bind, Except.map] using ih s1

theorem VSeq.det {H48 : Dom → Bytes → Hash48} {c : Cursor Hash48} {got vs a b} (h : VSeq H48 c got vs a) (h' : VSeq H48 c got vs b) : a = b := by
  induction h with
  | nil => cases h'; rfl
  | cons _ _ ih => cases h' with | cons _ h' => exact ih h'

theorem Good.suffix {A B : List (Event Hash48)} (g : Good (B ++ A)) : Good A := (List.pairwise_append.1 g).2.1
theorem SameBucket.suffix {A B : List (Event Hash48)} (g : SameBucket (B ++ A)) : SameBucket A :=
  fun a ha b hb h => g a (List.mem_append.2 (.inr ha)) b (List.mem_append.2 (.inr hb)) h

/-- The rest of an honest stream, in any chunks, is imported. -/
theorem frames_ok {E : Env Q K V} {c : Cursor Hash48} {fs : List (Frame Hash48)} (hg : Good (acts c fs)) (hb : SameBucket (acts c fs))
    (cs : List Bytes) : ∀ {db : DB K V} {im : Imp K} {cp got}, db.stable = false → db.cp = some cp → Inv E db cp c got [] → Mem E im cp c got [] →
      im.left + partialBytes ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ = restBytes c cp.pos → im.range = none → im.resume = none → im.last = none →
      (∃ s', (cs.flatten).foldlM (bstep E.H48 E.maxEv) ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ = .ok s' ∧ VSeq E.H48 c got s'.out fs ∧
        PosInv E.H48 c s'.pos fs ∧ s'.pos.complete = true) →
      ∃ db' im' cp', runAll (appendQueue E) cs db im = (db', .ok im') ∧ db'.stable = false ∧ db'.cp = some cp' ∧ Inv E db' cp' c fs [] ∧
        Mem E im' cp' c fs [] ∧ cp'.pos.complete = true ∧ im'.range = none ∧ im'.resume = none ∧ im'.last = none := by
  induction cs with
  | nil =>
    intro db im cp got h1 h2 i m _ hr hres hidle ⟨s', e, hv, hp, hc⟩
    simp only [List.flatten_nil, List.foldlM_nil, pure, Except.pure, Except.ok.injEq] at e; subst e
    cases hv
    exact ⟨db, im, cp, rfl, h1, h2, i, m, hc, hr, hres, hidle⟩
  | cons l cs ih =>
    intro db im cp got h1 h2 i m hl hr hres hidle ⟨s', e, hv, hp, hc⟩
    simp only [List.flatten_cons, List.foldlM_append, bind, Except.bind] at e
    obtain ⟨_, n2⟩ := fold_spec (m := E.maxEv) i.opened l m.dec
    cases h3 : l.foldlM (bstep E.H48 E.maxEv) ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ with
    | error er => rw [h3] at e; simp at e
    | ok s1 =>
      rw [h3] at e; simp only at e
      obtain ⟨got1, vs1, si, ho, hv1, hb1⟩ := n2 s1 h3
      simp only [List.nil_append] at ho
      -- the rest, started with an empty output
      have hs1 : s1 = DS.pre s1.out ⟨s1.bytes, s1.pending, s1.pos, []⟩ := by simp [DS.pre]
      rw [hs1, fold_pre] at e
      cases h4 : cs.flatten.foldlM (bstep E.H48 E.maxEv) ⟨s1.bytes, s1.pending, s1.pos, []⟩ with
      | error er => rw [h4] at e; simp [Except.map] at e
      | ok s2 =>
        rw [h4] at e; simp only [Except.map, Except.ok.injEq] at e
        have si0 : SInv E.H48 c ⟨s1.bytes, s1.pending, s1.pos, []⟩ got1 := ⟨si.pos, by simpa [DInv] using si.buf, si.link, si.fin⟩
        obtain ⟨got2, vs2, sj, ho2, hv2, hb2⟩ := (fold_spec (m := E.maxEv) i.opened cs.flatten si0).2 s2 h4
        simp only [List.nil_append] at ho2
        have hout : s'.out = vs1 ++ vs2 := by rw [← e]; simp [DS.pre, ho, ho2]
        have hpos : s'.pos = s2.pos := by rw [← e]; rfl
        have hfs : got2 = fs := (VSeq.append hv1 hv2).det (hout ▸ hv)
        subst hfs
        have hrest : cs.flatten.length + partialBytes s1 = restBytes c s1.pos := by
          have := (complete_iff_bytes sj).1 (hpos ▸ hc)
          have e2 : partialBytes ⟨s1.bytes, s1.pending, s1.pos, []⟩ = partialBytes s1 := rfl
          simp only [e2] at hb2; omega
        have hb1' : l.length + restBytes c s1.pos + partialBytes ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ = restBytes c cp.pos + partialBytes s1 := hb1
        have hlen : ¬ im.left < l.length := by omega
        have hleft : (im.left - l.length) + partialBytes s1 = restBytes c s1.pos := by omega
        have hcomp : s1.pos.complete = decide (im.left - l.length = 0) := by
          rw [Bool.eq_iff_iff, complete_iff_bytes si, decide_eq_true_eq]; omega
        have hsys : SysInv E ⟨db, some im⟩ := .inr (.inr (.inr ⟨h1, cp, c, got, [], h2, i, by simpa using m⟩))
        have hf := feed_eq_fold (H48 := E.H48) E.maxEv l.length ⟨im.dec.bytes, im.dec.pending, cp.pos, []⟩ m.dec.buf l (Nat.le_refl _)
        have hnext : ∃ s', cs.flatten.foldlM (bstep E.H48 E.maxEv) ⟨s1.bytes, s1.pending, s1.pos, []⟩ = .ok s' ∧ VSeq E.H48 c got1 s'.out got2 ∧
            PosInv E.H48 c s'.pos got2 ∧ s'.pos.complete = true := ⟨s2, h4, ho2 ▸ hv2, sj.pos, hpos ▸ hc⟩
        have hran : ∀ cp' : Ckpt, cp'.pos = s1.pos → SInv E.H48 c ⟨s1.bytes, s1.pending, cp'.pos, []⟩ got1 := by
          intro cp' h; rw [h]; exact si0
        have hstep : appendQueue E l db im = (if s1.out = [] then (db, .ok { im with dec := ⟨s1.bytes, s1.pending⟩, left := im.left - l.length }) else
            match commitFrames db ⟨s1.pos, cp.hist⟩ s1.out with
            | .error e => (db, .error e)
            | .ok (db', cp') => (db', .ok { im with dec := ⟨s1.bytes, s1.pending⟩, left := im.left - l.length, cp := some cp' })) := by
          unfold appendQueue
          rw [ite_eq_right hlen]; simp only [m.hcp]; rw [hf, h3]; simp only [hcomp, ne_eq, not_true, ite_false]; rfl
        by_cases hout1 : s1.out = []
        · rw [ite_eq_left hout1] at hstep
          rw [ho] at hout1; subst hout1
          cases hv1
          have hpe := si.pos.unique m.dec.pos
          simp only at hpe
          obtain ⟨db', im', cp', r1, r2⟩ := ih (db := db) (im := { im with dec := ⟨s1.bytes, s1.pending⟩, left := im.left - l.length }) (cp := cp) (got := got) h1 h2 i
            ⟨m.hcp, hran cp hpe.symm, .inl (by rw [← hpe]; simpa [partialBytes] using hleft), m.resume, m.idle, m.run⟩
            (by rw [← hpe]; simpa [partialBytes] using hleft) hr hres hidle (by rw [← hpe]; exact hnext)
          exact ⟨db', im', cp', by rw [runAll, hstep]; exact r1, r2⟩
        · rw [ite_eq_right hout1] at hstep
          obtain ⟨_, a2, _⟩ := (VSeq.acts hv2) sj.pos
          rw [a2] at hg hb
          obtain ⟨_, c2, c3⟩ := commitFrames_spec i hv1 si.pos
          obtain ⟨⟨db1, cp1⟩, hc1⟩ := c3 hg.suffix hb.suffix
          obtain ⟨d1, d2, d3, d4⟩ := c2 db1 cp1 hc1
          rw [ho, hc1] at hstep; simp only at hstep
          obtain ⟨db', im', cp', r1, r2⟩ := ih (db := db1) (im := { im with dec := ⟨s1.bytes, s1.pending⟩, left := im.left - l.length, cp := some cp1 }) (cp := cp1) (got := got1)
            (d4.trans h1) d1 d3
            ⟨rfl, hran cp1 d2, .inl (by rw [d2]; simpa [partialBytes] using hleft), by simp [hres], fun _ => .inr ⟨hidle, by simp⟩, by simp [hr]⟩
            (by rw [d2]; simpa [partialBytes] using hleft) hr hres hidle (by rw [d2]; exact hnext)
          exact ⟨db', im', cp', by rw [runAll, hstep]; exact r1, r2⟩

/-! ## The records -/

theorem sorted_key {E : Env Q K V} (ko : KeyOrder E) {l : List (K × V)} (h : l.Pairwise (fun a b => E.lt a.1 b.1 = true)) {a b}
    (ha : a ∈ l) (hb : b ∈ l) (hk : a.1 = b.1) : a = b := by
  induction l with
  | nil => simp at ha
  | cons x l ih =>
    obtain ⟨h1, h2⟩ := List.pairwise_cons.1 h
    rcases List.mem_cons.1 ha with ha | ha <;> rcases List.mem_cons.1 hb with hb | hb
    · rw [ha, hb]
    · have := h1 b hb; rw [← hk, ha, ko.irrefl] at this; simp at this
    · have := h1 a ha; rw [hk, hb, ko.irrefl] at this; simp at this
    · exact ih h2 ha hb

/-- What the honest peer still has to send. -/
structure Rest (E : Env Q K V) (A : List (Event Hash48)) (recs : List (K × V)) (start : Nat) (W : List (K × V)) (s : US K V) (rest : List (K × V)) : Prop where
  sorted : rest.Pairwise (fun a b => E.lt a.1 b.1 = true)
  sub : ∀ r ∈ rest, r ∈ recs ∧ start ≤ E.bk r.1
  ahead : ∀ r ∈ rest, ∀ l ∈ s.last, E.lt l r.1 = true
  cover : ∀ r ∈ recs, r ∈ rest ∨ r ∈ W ++ s.acc

theorem honest_rec {E : Env Q K V} (nc : ¬ RecCollision E) {A : List (Event Hash48)} {recs : List (K × V)}
    (all : ∀ x, x ∈ live A → ∃ r ∈ recs, E.dg r.1 r.2 = x) {r : K × V} (h : idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true))) :
    r ∈ recs := by
  obtain ⟨r', h1, h2⟩ := all _ (live_of_unmatched h).1
  by_cases he : r' = r
  · exact he ▸ h1
  · exact absurd ⟨r', r, he, h2⟩ nc

/-- The next honest record is accepted. -/
theorem ustep_live {E : Env Q K V} (ko : KeyOrder E) (nc : ¬ RecCollision E) {db : DB K V} {A hist0 W} (u : Used E db hist0 A W) (g : Good A)
    {recs : List (K × V)} (srt : recs.Pairwise (fun a b => E.lt a.1 b.1 = true))
    (hl : ∀ r ∈ recs, idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true)))
    (all : ∀ x, x ∈ live A → ∃ r ∈ recs, E.dg r.1 r.2 = x)
    {start resume} (hst : start = resume.getD 0) {s : US K V} (i : LInv E db A start resume W s) {r rest} (q : Rest E A recs start W s (r :: rest)) :
    ∃ s', ustep E db start resume s r = .ok s' ∧ LInv E db A start resume W s' ∧ Rest E A recs start W s' rest := by
  obtain ⟨hr, hsr⟩ := q.sub r (by simp)
  have hlt := q.ahead r (by simp)
  have hid := hl r hr
  obtain ⟨hs1, hs2⟩ := List.pairwise_cons.1 q.sorted
  -- all earlier buckets are done
  have hzero : ∀ j, j < E.bk r.1 → s.hist j = 0 := by
    intro j hj
    rw [i.cntEq]
    unfold cnt; rw [List.countP_eq_zero]
    intro e he h
    simp only [cntP, Bool.and_eq_true, decide_eq_true_eq] at h
    obtain ⟨⟨⟨c1, c2⟩, c3⟩, c4⟩ := h
    have hlv : e.digest ∈ live A := mem_live.2 ⟨mem_cr.2 ⟨e, he, c1, rfl⟩, c2⟩
    obtain ⟨r', h1, h2⟩ := all _ hlv
    have hbk : E.bk r'.1 = j := by
      obtain ⟨_, e', he', hc', hd', hb'⟩ := live_of_unmatched (hl r' h1)
      have : e'.bucket = e.bucket := by
        have hee : e' = e := by
          have hu := idxOf_unmatched (hl r' h1)
          obtain ⟨z, _, _, _, hz⟩ := hu
          rw [hz e' he' hd', hz e he h2.symm]
        rw [hee]
      rw [← c4, ← this, hb']; rfl
    rcases q.cover r' h1 with h | h
    · rcases List.mem_cons.1 h with h | h
      · subst h; omega
      · have := ko.mono _ _ (hs1 r' h); omega
    · exact c3 (List.mem_map.2 ⟨r', h, h2⟩)
  have hord : ∀ k : K, (∃ l ∈ s.last, k = l ∨ E.lt k l = true) → E.lt k r.1 = true := by
    rintro k ⟨l, hl, rfl | h⟩
    · exact hlt _ hl
    · exact ko.trans _ _ _ h (hlt l hl)
  have hnA : r ∉ s.acc := fun h => by have := hord _ (i.behindA r h); rw [ko.irrefl] at this; simp at this
  have dgW : ∀ w : K × V, E.dg w.1 w.2 = E.dg r.1 r.2 → w = r := fun w h => by
    by_cases he : w = r
    · exact he
    · exact absurd ⟨w, r, he, h⟩ nc
  have hrun : ∃ s', ustep E db start resume s r = .ok s' ∧ s'.last = some r.1 ∧ (r ∈ W ++ s'.acc) ∧ ∀ x ∈ W ++ s.acc, x ∈ W ++ s'.acc := by
    unfold ustep
    simp only
    have c1 : ¬(¬(start ≤ E.bk r.1 ∧ E.bk r.1 < 128) ∨ s.last.any (fun p => !E.lt p r.1) = true) := by
      simp only [not_or, Classical.not_not, Bool.not_eq_true]
      refine ⟨⟨hsr, bk_lt E _⟩, ?_⟩
      cases hq : s.last with
      | none => rfl
      | some l => simp [hlt l hq]
    have hcur : ¬ E.bk r.1 < s.cur := by
      rw [i.cur]
      cases hq : s.last with
      | none => simpa using hsr
      | some l => simpa using ko.mono l r.1 (hlt l hq)
    have hre : rangeEmpty s.hist s.cur (E.bk r.1) = true := rangeEmpty_iff.2 (fun j _ h => hzero j h)
    rw [ite_eq_right c1, ite_eq_right hcur]
    simp only [hre, not_true, ite_false]
    have consume : r ∉ W → ∃ s', (if db.idx (E.dg r.1 r.2) ≠ some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) then (.error (.read "unexpected UTXO") : R (US K V)) else
        if s.hist (E.bk r.1) = 0 then .error (.read "too many UTXOs in bucket") else
        .ok ⟨fun i => if i = E.bk r.1 then s.hist i - 1 else s.hist i, some r.1, E.bk r.1, s.acc ++ [r]⟩) = .ok s' ∧ s'.last = some r.1 ∧
        (r ∈ W ++ s'.acc) ∧ ∀ x ∈ W ++ s.acc, x ∈ W ++ s'.acc := by
      intro hnW
      have hdW : E.dg r.1 r.2 ∉ W.map (fun r => E.dg r.1 r.2) := by
        intro h; obtain ⟨w, hw, e⟩ := List.mem_map.1 h; exact hnW (dgW w e ▸ hw)
      have hdA : E.dg r.1 r.2 ∉ s.acc.map (fun r => E.dg r.1 r.2) := by
        intro h; obtain ⟨w, hw, e⟩ := List.mem_map.1 h; exact hnA (dgW w e ▸ hw)
      have hix : db.idx (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true)) := by rw [u.idx, ite_eq_right hdW]; exact hid
      obtain ⟨hlv, e, he, hc, hed, heb⟩ := live_of_unmatched hid
      have h0 : s.hist (E.bk r.1) ≠ 0 := by
        have h1 := cnt_consume g (dn := (W ++ s.acc).map (fun r => E.dg r.1 r.2)) he hc (by rw [hed]; exact (mem_live.1 hlv).2)
          (by rw [hed, List.map_append, List.mem_append]; rintro (h | h); exact hdW h; exact hdA h) (E.bk r.1)
        rw [← i.cntEq, ite_eq_left (by rw [heb]; rfl)] at h1; omega
      rw [ite_eq_right (by simp [hix]), ite_eq_right h0]
      exact ⟨_, rfl, rfl, by simp, fun x hx => by rcases List.mem_append.1 hx with h | h <;> simp [h]⟩
    by_cases hrs : resume = some (E.bk r.1)
    · rw [ite_eq_left hrs]
      cases hu : db.utxo r.1 with
      | none => exact consume (fun h => by have := (u.utxo r.1 r.2).2 h; rw [hu] at this; simp at this)
      | some v =>
        have hw := (u.utxo r.1 v).1 hu
        have := sorted_key ko srt (honest_rec nc all (u.live _ hw)) hr rfl
        have hv : v = r.2 := congrArg Prod.snd this
        simp only [hv, ne_eq, not_true, ite_false]
        exact ⟨_, rfl, rfl, by rw [hv] at hw; exact List.mem_append.2 (.inl hw), fun x hx => hx⟩
    · rw [ite_eq_right hrs]
      apply consume
      intro hw
      rcases i.behind r hw with ⟨b0, hb0, h⟩ | h
      · rw [Option.mem_def] at hb0
        rw [hb0] at hst hrs; simp only [Option.getD_some] at hst
        apply hrs; congr 1; omega
      · have := hord _ h; rw [ko.irrefl] at this; simp at this
  obtain ⟨s', e1, e2, e3, e4⟩ := hrun
  refine ⟨s', e1, ((ustep_ok ko u g hst i r).2 s' e1).resolve_left nc, hs2, fun x hx => q.sub x (by simp [hx]), ?_, ?_⟩
  · intro x hx l hl'
    rw [e2] at hl'; simp only [Option.mem_def, Option.some.injEq] at hl'; subst hl'; exact hs1 x hx
  · intro x hx
    rcases q.cover x hx with h | h
    · rcases List.mem_cons.1 h with h | h
      · subst h; exact .inr e3
      · exact .inl h
    · exact .inr (e4 x h)

theorem uloop_live {E : Env Q K V} (ko : KeyOrder E) (nc : ¬ RecCollision E) {db : DB K V} {A hist0 W} (u : Used E db hist0 A W) (g : Good A)
    {recs : List (K × V)} (srt : recs.Pairwise (fun a b => E.lt a.1 b.1 = true))
    (hl : ∀ r ∈ recs, idxOf A (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true)))
    (all : ∀ x, x ∈ live A → ∃ r ∈ recs, E.dg r.1 r.2 = x)
    {start resume} (hst : start = resume.getD 0) (l rest : List (K × V)) {s : US K V} (i : LInv E db A start resume W s)
    (q : Rest E A recs start W s (l ++ rest)) :
    ∃ s', l.foldlM (ustep E db start resume) s = .ok s' ∧ LInv E db A start resume W s' ∧ Rest E A recs start W s' rest := by
  induction l generalizing s with
  | nil => exact ⟨s, rfl, i, q⟩
  | cons r l ih =>
    obtain ⟨s1, h1, h2, h3⟩ := ustep_live ko nc u g srt hl all hst i q
    obtain ⟨s2, h4, h5⟩ := ih h2 h3
    exact ⟨s2, by simp only [List.foldlM_cons, h1, bind, Except.bind]; exact h4, h5⟩

/-- All record chunks of the honest peer are imported. -/
theorem records_ok {E : Env Q K V} (ko : KeyOrder E) (nc : ¬ RecCollision E) {c : Cursor Hash48} {fs : List (Frame Hash48)}
    {recs : List (K × V)} (srt : recs.Pairwise (fun a b => E.lt a.1 b.1 = true))
    (hl : ∀ r ∈ recs, idxOf (acts c fs) (E.dg r.1 r.2) = some (.unmatched (tagOf (E.kb r.1 >>> 1) true)))
    (all : ∀ x, x ∈ live (acts c fs) → ∃ r ∈ recs, E.dg r.1 r.2 = x) {start : Nat} (cs : List (List (K × V))) :
    ∀ {db : DB K V} {im : Imp K} {cp W}, db.stable = false → db.cp = some cp → Inv E db cp c fs W → Mem E im cp c fs W → im.range = some start →
      Rest E (acts c fs) recs start W ⟨cp.hist, im.last, 0, []⟩ cs.flatten →
      ∃ db' im' cp' W', runAll (appendUtxos E) cs db im = (db', .ok im') ∧ db'.stable = false ∧ db'.cp = some cp' ∧ Inv E db' cp' c fs W' ∧
        Mem E im' cp' c fs W' ∧ im'.range = some start ∧ ∀ r ∈ recs, r ∈ W' := by
  induction cs with
  | nil =>
    intro db im cp W h1 h2 i m hr q
    exact ⟨db, im, cp, W, rfl, h1, h2, i, m, hr, fun r hr => by rcases q.cover r hr with h | h; simp at h; simpa using h⟩
  | cons l cs ih =>
    intro db im cp W h1 h2 i m hr q
    obtain ⟨r1, r2, r3, r4, r5⟩ := m.run start hr
    have u := i.used
    have li : LInv E db (acts c fs) start im.resume W ⟨cp.hist, im.last, (im.last.map E.bk).getD start, []⟩ :=
      ⟨by simp, by simp, by simpa using u.dn, by simp, by simpa using u.cntEq, by simpa using u.scan, rfl, r3, r4, r5, by simp⟩
    obtain ⟨s, e1, e2, e3⟩ := uloop_live ko nc u i.good srt hl all r2 l cs.flatten li ⟨by simpa using q.sorted, by simpa using q.sub, by simpa using q.ahead, by simpa using q.cover⟩
    obtain ⟨a1, a2⟩ := records_commit i m hr e2
    have f1 : appendUtxos E l db im = (afterRecords db E cp s, .ok { im with last := s.last, cp := some ⟨cp.pos, s.hist⟩ }) := by
      unfold appendUtxos; simp only [hr, m.hcp, e1]; rfl
    obtain ⟨db', im', cp', W', g1, g2⟩ := ih (db := afterRecords db E cp s) h1 rfl a1 a2 hr
      ⟨e3.sorted, e3.sub, e3.ahead, fun r hr => by simpa using e3.cover r hr⟩
    exact ⟨db', im', cp', W', by simp only [runAll, f1]; exact g1, g2⟩

/-! ## The whole flow -/

/-- The cursor recovered from the metadata carries the same queue. -/
theorem CWF.of_pre {h : Hashes Hash48} {c c0 : Cursor Hash48} {fs} (w : CWF h c0 fs) (hp : c.pre = c0.pre) (o : Opened c) :
    CWF h c fs ∧ active c fs = active c0 fs := by
  simp only [Cursor.pre, Prod.mk.injEq] at hp
  obtain ⟨h1, h2, h3, h4, h5⟩ := hp
  have hs := o.seq; have hle := o.le; have hsum := o.sum
  refine ⟨⟨by rw [h1, h2]; exact w.chain, by rw [h4]; exact w.count, by rw [h3, h5]; exact w.len, by rw [h5]; exact w.skip0, by rw [h5]; exact w.skip,
    by omega, by omega, o.sum⟩, by unfold active; rw [h5]⟩

theorem acts_full {c : Cursor Hash48} {fs : List (Frame Hash48)} (h : fs.length = c.frameCount) : acts c fs = active c fs := by
  unfold acts; rw [ite_eq_left h]

/-- The frames received so far are the newest frames of the committed queue. -/
theorem got_suffix {E : Env Q K V} {c : Cursor Hash48} {fs0 got : List (Frame Hash48)} {p} (w : CWF (Hs E.H48) c fs0) (o : Opened c)
    (hp : PosInv E.H48 c p got) : fs0 = fs0.take (c.frameCount - got.length) ++ got ∨ ByteCollision E.H48 := by
  have hle := hp.le; have hcnt := w.count
  have hsplit : fs0 = fs0.take (c.frameCount - got.length) ++ fs0.drop (c.frameCount - got.length) := (List.take_append_drop _ _).symm
  obtain ⟨m, _, hc⟩ := chain_split (hsplit ▸ w.chain)
  have hlen : got.length = (fs0.drop (c.frameCount - got.length)).length := by rw [List.length_drop]; omega
  have hb : ∀ f ∈ got, f.events.length < U64 := by
    intro f hf
    have h1 : f.events.length ≤ (flat got).length := by
      unfold flat; exact (List.sublist_flatten_of_mem (List.mem_map.2 ⟨f, hf, rfl⟩)).length_le
    have h2 := hp.cnt; have h3 := o.sum; omega
  rcases chain_binding (liftH E.H48) hlen hb (fun f hf => w.frame_lt f (List.mem_of_mem_drop hf)) hp.chain hc with ⟨_, h⟩ | h
  · exact .inl (hsplit.trans (congrArg (fun z => fs0.take (c.frameCount - got.length) ++ z) h.symm))
  · exact .inr h.bytes

theorem openImp_mem {E : Env Q K V} {db : DB K V} {cp c got W} (hdb : db.cp = some cp) (_i : Inv E db cp c got W) (hinc : cp.pos.complete = false) :
    (openImp db).resume = none := by simp [openImp, hdb, Ckpt.firstIncomplete, hinc]

theorem remaining_some {c : Cursor Hash48} {H48 : Dom → Bytes → Hash48} {p got} (h : PosInv H48 c p got)
    (hs : c.frameCount * 104 + (c.length + c.skip) * 49 < U64) : p.remainingBytes = some (restBytes c p) := by
  have h1 := h.cnt; have h2 := h.ver
  unfold Position.remainingBytes
  rw [ite_eq_left (by rw [h.ver, h.cur]; exact h.le)]
  simp only [h.cur]
  have a1 : (c.frameCount - p.verified) * 104 ≤ c.frameCount * 104 := Nat.mul_le_mul_right _ (Nat.sub_le _ _)
  have a2 : p.remaining * 49 ≤ (c.length + c.skip) * 49 := Nat.mul_le_mul_right _ (by omega)
  rw [ite_eq_left ⟨by omega, by omega, by omega⟩]; rfl

/-- **An honest peer always completes the import**, from any state that earlier peers, errors and crashes left behind, or an explicit
collision is exhibited. `frames n` is any chunking of the stream from frame `n` on, `utxos b` any chunking of the records from bucket `b` on. -/
theorem honest_completes {E : Env Q K V} (ko : KeyOrder E) {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {db : DB K V}
    (r : Reach E db0 ⟨db, none⟩) (hst : db.stable = false) {c0 fs0 recs} (hon : Honest E c0 fs0 recs)
    {frames : Nat → List Bytes} (hfr : ∀ n, (frames n).flatten = encStream (fs0.take (c0.frameCount - n)))
    {utxos : Nat → List (List (K × V))} (hut : ∀ b, (utxos b).flatten = recs.filter (fun r => decide (b ≤ E.bk r.1))) :
    AnyCollision E ∨ ∃ db' im', syncImport E (encodeMetadata c0) frames utxos db = (db', .ok im') ∧ db'.stable = true := by
  by_cases nc : AnyCollision E
  · exact .inl nc
  have nc1 : ¬ RecCollision E := fun h => nc (.inl h)
  have nc2 : ¬ ByteCollision32 E.H32 := fun h => nc (.inr (.inl h))
  have nc3 : ¬ ByteCollision E.H48 := fun h => nc (.inr (.inr h))
  right
  -- phase 1: the queue
  have phase1 : ∃ db1 im1 cp c W, syncQueue E (encodeMetadata c0) frames db (openImp db) = (db1, .ok im1) ∧
      db1.stable = false ∧ db1.cp = some cp ∧ Inv E db1 cp c fs0 W ∧ Mem E im1 cp c fs0 W ∧ cp.pos.complete = true ∧ im1.range = none ∧
      active c fs0 = active c0 fs0 ∧ im1.last = none := by
    -- any cursor under the header is the honest one
    have hpre : ∀ c, E.H32 (encodeMetadata c) = E.com → Opened c → c.length < U64 → c.pre = c0.pre := by
      intro c h1 o _
      by_cases h : c.pre = c0.pre
      · exact h
      · exfalso; apply nc2
        have hle := o.le; have hsum := o.sum
        refine Collision32.bytes (H32 := E.H32) ⟨_, _, ?_, hon.wf.preOk, h, h1.trans hon.com.symm⟩
        simp only [Cursor.pre, preOk]; omega
    have stream : ∀ {db : DB K V} {im : Imp K} {cp c got}, db.stable = false → db.cp = some cp → Inv E db cp c got [] → Mem E im cp c got [] →
        im.dec = ⟨[], none⟩ → im.left = restBytes c cp.pos → im.range = none → im.resume = none → im.last = none →
        ∃ db1 im1 cp1, runAll (appendQueue E) (frames cp.pos.verified) db im = (db1, .ok im1) ∧ db1.stable = false ∧ db1.cp = some cp1 ∧
          Inv E db1 cp1 c fs0 [] ∧ Mem E im1 cp1 c fs0 [] ∧ cp1.pos.complete = true ∧ im1.range = none ∧ active c fs0 = active c0 fs0 ∧ im1.last = none := by
      intro db im cp c got h1 h2 i m hd hl hr hres hla
      have hp := hpre c i.com i.opened (by have := i.opened.sum; omega)
      obtain ⟨w, ha⟩ := CWF.of_pre hon.wf hp i.opened
      have hsuf := (got_suffix w i.opened i.pos).resolve_right nc3
      have hfc : c.frameCount = c0.frameCount := by simp only [Cursor.pre, Prod.mk.injEq] at hp; exact hp.2.2.2.1
      have hacts : acts c fs0 = active c0 fs0 := by rw [acts_full w.count.symm, ha]
      have hsz : ∀ f ∈ fs0, f.events.length * 49 < U64 := by
        intro f hf
        have h1 : f.events.length ≤ (flat fs0).length := by
          unfold flat; exact (List.sublist_flatten_of_mem (List.mem_map.2 ⟨f, hf, rfl⟩)).length_le
        have h2 := hon.wf.len; have h3 := hon.size; omega
      have si : SInv E.H48 c ⟨[], none, cp.pos, []⟩ got := ⟨i.pos, by simp [DInv], by simp, by simp⟩
      obtain ⟨s', vs, e1, e2, _, _, e5, _, e7⟩ := stream_from (H48 := E.H48) (m := E.maxEv) i.opened w hon.max hsz _ _ got ⟨[], none, cp.pos, []⟩ rfl hsuf si rfl rfl
      simp only [List.nil_append] at e5
      obtain ⟨db1, im1, cp1, f1, f2, f3, f4, f5, f6, f7, _, f9⟩ := frames_ok (hacts ▸ hon.good) (hacts ▸ hon.bucket) (frames cp.pos.verified) h1 h2 i m
        (by rw [hd, hl]; simp [partialBytes]) hr hres hla
        ⟨s', by rw [hd, hfr, i.pos.ver, ← hfc]; exact e1, e5 ▸ e7, e2.pos, e2.pos.complete_iff.2 w.count.symm⟩
      exact ⟨db1, im1, cp1, f1, f2, f3, f4, f5, f6, f7, ha, f9⟩
    rcases reach_inv ko hs hc r with h | ⟨h1, _⟩ | ⟨_, h2, _⟩ | ⟨_, cp, c, got, W, h2, i, _⟩
    · exact absurd h nc1
    · simp only at h1; rw [hst] at h1; simp at h1
    · -- a fresh import
      simp only at h2
      have hop : openImp db = ⟨none, ⟨[], none⟩, 0, none, none, none⟩ := by simp [openImp, h2]
      have o := hon.wf.opened
      obtain ⟨p, hp, pi⟩ := PosInv.new (H48 := E.H48) o
      have hrem := remaining_some pi hon.size
      have hoc : openCursor E.H32 (encodeMetadata c0) E.com = some { c0 with nextSeq := c0.frameCount } := by
        rw [← hon.com]; exact openCursor_encode E.H32 hon.wf
      have hbq : beginQueue E (encodeMetadata c0) db (openImp db) = (startDB db ⟨p, fun _ => 0⟩,
          .ok ⟨some ⟨p, fun _ => 0⟩, ⟨[], none⟩, restBytes { c0 with nextSeq := c0.frameCount } p, none, none, none⟩) := by
        unfold beginQueue; simp only [hoc, hop, hp, hrem]
      have hi := inv_start (E := E) db o (by exact hon.com) pi
      obtain ⟨db1, im1, cp1, f⟩ := stream (db := startDB db ⟨p, fun _ => 0⟩)
        (im := ⟨some ⟨p, fun _ => 0⟩, ⟨[], none⟩, restBytes { c0 with nextSeq := c0.frameCount } p, none, none, none⟩) hst rfl hi
        ⟨rfl, ⟨pi, by simp [DInv], by simp, by simp⟩, .inl (by simp [partialBytes]), by simp, fun _ => .inr ⟨rfl, by simp⟩, by simp⟩ rfl rfl rfl rfl rfl
      refine ⟨db1, im1, cp1, _, [], ?_, f.2⟩
      have hq : queueStart (openImp db) = some 0 := by rw [hop]; rfl
      have hv : p.verified = 0 := by have := pi.ver; simpa using this
      unfold syncQueue; rw [hq]; simp only [hbq, bindOp]
      have f1 := f.1; simp only [hv] at f1; exact f1
    · simp only at h2 i
      have m := mem_open h2 i
      cases hcm : cp.pos.complete with
      | true =>
        -- the queue was already complete
        have hq : queueStart (openImp db) = none := by simp [queueStart, m.hcp, hcm]
        unfold syncQueue; rw [hq]
        have hp := hpre c i.com i.opened (by have := i.opened.sum; omega)
        obtain ⟨w, ha⟩ := CWF.of_pre hon.wf hp i.opened
        have hsuf := (got_suffix w i.opened i.pos).resolve_right nc3
        have hfl := i.pos.complete_iff.1 hcm
        rw [hfl, Nat.sub_self, List.take_zero, List.nil_append] at hsuf
        subst hsuf
        exact ⟨db, _, cp, c, W, rfl, hst, h2, i, m, hcm, rfl, ha, rfl⟩
      | false =>
        have hW := i.early hcm; subst hW
        have hq : queueStart (openImp db) = some cp.pos.verified := by simp [queueStart, m.hcp, hcm]
        unfold syncQueue; rw [hq]
        have hp := hpre c i.com i.opened (by have := i.opened.sum; omega)
        have hsize : c.frameCount * 104 + (c.length + c.skip) * 49 < U64 := by
          simp only [Cursor.pre, Prod.mk.injEq] at hp
          rw [hp.2.2.1, hp.2.2.2.1, hp.2.2.2.2]; exact hon.size
        have hrem := remaining_some i.pos hsize
        have hoc : openCursor E.H32 (encodeMetadata c0) E.com = some { c0 with nextSeq := c0.frameCount } := by
          rw [← hon.com]; exact openCursor_encode E.H32 hon.wf
        have hbq : beginQueue E (encodeMetadata c0) db (openImp db) = (db, .ok { openImp db with dec := ⟨[], none⟩, left := restBytes c cp.pos }) := by
          unfold beginQueue; simp only [hoc, m.hcp, hrem]
        obtain ⟨db1, im1, cp1, f⟩ := stream (db := db) (im := { openImp db with dec := ⟨[], none⟩, left := restBytes c cp.pos }) hst h2 i
          ⟨m.hcp, ⟨i.pos, by simp [DInv], by simp, by simp⟩, .inl (by simp [partialBytes]), m.resume, m.idle, m.run⟩ rfl rfl rfl (openImp_mem h2 i hcm) rfl
        exact ⟨db1, im1, cp1, c, [], by simp only [hbq, bindOp]; exact f.1, f.2⟩
  obtain ⟨db1, im1, cp, c, W, p1, p2, p3, i, m, p6, p7, p8, p9⟩ := phase1
  have hacts : acts c fs0 = active c0 fs0 := by rw [acts_full (i.pos.complete_iff.1 p6), p8]
  -- phase 2: the records
  have fin : ∀ {db2 : DB K V} {im2 cp2 W2}, db2.stable = false → db2.cp = some cp2 → Inv E db2 cp2 c fs0 W2 → Mem E im2 cp2 c fs0 W2 → cp2.pos.complete = true →
      im2.range = none → (∀ b, b < 128 → cp2.hist b = 0) → ∃ db' im', syncFinish E db2 im2 = (db', .ok im') ∧ db'.stable = true := by
    intro db2 im2 cp2 W2 q1 q2 j n q5 q6 q7
    have hcur : db2.cursor.or (some cp2.pos.cursor) = some c := by
      rw [j.pos.cur]; rcases j.cursor with h | h <;> simp [h]
    have hfa : finishA E db2 im2 = ({ db2 with cursor := some c }, .ok im2) := by
      unfold finishA
      simp only [n.hcp]
      rw [ite_eq_right (by simp [q5, q6, rangeEmpty_iff.2 (fun b _ h => q7 b h)])]
      simp [hcur, j.com]
    unfold syncFinish; rw [hfa]; exact ⟨_, _, rfl, rfl⟩
  unfold syncImport
  rw [p1]
  by_cases hz : ∀ b, b < 128 → cp.hist b = 0
  · have hb : beginRange im1 = none := by
      simp [beginRange, m.hcp, Ckpt.firstIncomplete, p6, firstNonempty_none.2 hz]
    have hsr : syncRecords E utxos db1 im1 = (db1, .ok im1) := by unfold syncRecords; rw [hb]
    simp only [bindOp, hsr]
    exact fin p2 p3 i m p6 p7 hz
  · obtain ⟨b, hb⟩ : ∃ b, firstNonempty cp.hist = some b := by
      cases h : firstNonempty cp.hist with
      | none => exact absurd (firstNonempty_none.1 h) hz
      | some b => exact ⟨b, rfl⟩
    have hbr : beginRange im1 = some { im1 with last := none, range := some (im1.resume.getD 0) } := by
      simp [beginRange, m.hcp, Ckpt.firstIncomplete, p6, hb]
    have hs2 := beginRange_ok (E := E) (db := db1) (im := im1) (.inr (.inr (.inr ⟨p2, cp, c, fs0, W, p3, i, by simpa using m⟩))) p7 hbr
    have m2 : Mem E { im1 with last := none, range := some (im1.resume.getD 0) } cp c fs0 W := by
      refine ⟨m.hcp, m.dec, m.left, m.resume, by simp, ?_⟩
      intro start hst'
      simp only [Option.mem_def, Option.some.injEq] at hst'; subst hst'
      refine ⟨p6, rfl, ?_, by simp, fun r hr => .inl ?_⟩
      · intro j hj
        simp only [Option.map_none, Option.getD_none] at hj
        cases hq : im1.resume with
        | none => simp [hq] at hj
        | some b0 => rw [hq] at hj; exact (m.resume b0 hq).2.1 j hj
      · rcases m.idle p7 with ⟨e, _⟩ | e
        · exact absurd e hz
        · exact e.2 r hr
    have u := i.used
    have hrest : Rest E (acts c fs0) recs (im1.resume.getD 0) W ⟨cp.hist, none, 0, []⟩ (utxos (im1.resume.getD 0)).flatten := by
      rw [hut]
      refine ⟨hon.sorted.filter _, ?_, by simp, ?_⟩
      · intro r hr; simpa using hr
      · intro r hr
        by_cases h : im1.resume.getD 0 ≤ E.bk r.1
        · exact .inl (List.mem_filter.2 ⟨hr, by simpa using h⟩)
        · right
          -- records below the resume bucket were consumed earlier
          cases hq : im1.resume with
          | none => simp [hq] at h
          | some b0 =>
            rw [hq] at h; simp only [Option.getD_some] at h
            have hz' := (m.resume b0 hq).2.1 (E.bk r.1) (by omega)
            have hid := hon.live r hr; rw [← hacts] at hid
            obtain ⟨hlv, e, he, hce, hed, heb⟩ := live_of_unmatched hid
            by_cases hd : E.dg r.1 r.2 ∈ W.map (fun r => E.dg r.1 r.2)
            · obtain ⟨w, hw, e'⟩ := List.mem_map.1 hd
              by_cases hwr : w = r
              · subst hwr; simpa using hw
              · exact absurd ⟨w, r, hwr, e'⟩ nc1
            · have h1 := cnt_consume i.good (dn := W.map (fun r => E.dg r.1 r.2)) he hce (by rw [hed]; exact (mem_live.1 hlv).2) (by rw [hed]; exact hd) (E.bk r.1)
              rw [← u.cntEq, hz', ite_eq_left (by rw [heb]; rfl)] at h1; omega
    obtain ⟨db2, im2, cp2, W2, g1, g2, g3, g4, g5, g6, g7⟩ := records_ok ko nc1 (c := c) (fs := fs0) hon.sorted (by rw [hacts]; exact hon.live)
      (by rw [hacts]; exact hon.all) (utxos (im1.resume.getD 0)) p2 p3 i m2 rfl hrest
    have hpc : cp2.pos.complete = true := (g5.run _ g6).1
    have hz2 : ∀ b, b < 128 → cp2.hist b = 0 := by
      intro b _
      rw [g4.used.cntEq]; unfold cnt; rw [List.countP_eq_zero]
      intro e he h
      simp only [cntP, Bool.and_eq_true, decide_eq_true_eq] at h
      obtain ⟨r, hr, hre⟩ := hon.all e.digest (by rw [← hacts]; exact mem_live.2 ⟨mem_cr.2 ⟨e, he, h.1.1.1, rfl⟩, h.1.1.2⟩)
      exact h.1.2 (List.mem_map.2 ⟨r, g7 r hr, hre⟩)
    have her : endRange im2 = .ok { im2 with range := none } := by
      simp [endRange, g6, g5.hcp, rangeEmpty_iff.2 (fun b _ h => hz2 b h)]
    have hb2 : beginRange { im2 with range := none } = none := by
      simp [beginRange, g5.hcp, Ckpt.firstIncomplete, hpc, firstNonempty_none.2 hz2]
    have hsr : syncRecords E utxos db1 im1 = (db2, .ok { im2 with range := none }) := by
      unfold syncRecords; rw [hbr]; simp only [Option.getD_some, g1, bindOp, her, hb2]
    simp only [bindOp, hsr]
    exact fin g2 g3 g4 ⟨g5.hcp, g5.dec, g5.left, g5.resume, fun _ => .inl ⟨hz2, hpc⟩, by simp⟩ hpc rfl hz2

end QuHash
