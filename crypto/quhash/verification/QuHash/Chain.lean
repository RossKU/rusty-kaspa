import QuHash.Live
/-!
The queue commits to the UTXO set: consensus/core/src/quhash.rs `net_events` turns the raw events of a mergeset into a valid batch,
and "live digests = digests of the UTXO set" is kept by every block. Together with `apply_correct` this is an induction over the chain.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

/-- One raw event of `calculate_utxo_state`: creation?, outpoint, entry. -/
abbrev Raw (K V : Type) := Bool × K × V

/-- lib.rs:192 `Event::create` / `Event::spend`; both take the bucket from the first byte of the outpoint's transaction ID -/
def evOf (E : Env Q K V) (r : Raw K V) : Event Hash48 := ⟨tagOf (E.kb r.2.1 >>> 1) r.1, E.dg r.2.1 r.2.2⟩

/-- core/src/quhash.rs:59 `net_events`: `len = diff.add.len() + diff.remove.len()`, the others are `contains_key`. -/
def netEvents (E : Env Q K V) (H : List (Raw K V)) (add rem : K → Bool) (len : Nat) : List (Event Hash48) :=
  if H.length = len then H.map (evOf E) else (H.filter (fun r => if r.1 then add r.2.1 else rem r.2.1)).map (evOf E)

/-- The raw events of one mergeset over the parent's UTXO set `U`. `hist` holds every record created on this chain so far. -/
structure RawOk (U : K → Option V) (hist : List (K × V)) (H : List (Raw K V)) : Prop where
  /-- "each outpoint is created at most once and spent at most once" -/
  once : H.Pairwise (fun a b => a.2.1 = b.2.1 → a.1 ≠ b.1)
  /-- transaction IDs do not repeat along a chain -/
  new : ∀ k v, (true, k, v) ∈ H → ∀ h ∈ hist, h.1 ≠ k
  /-- a transaction is accepted only if its inputs are in the UTXO set or were created earlier in the mergeset -/
  has : ∀ k v, (false, k, v) ∈ H → U k = some v ∨ (true, k, v) ∈ H

def created (H : List (Raw K V)) (k : K) : Prop := ∃ v, (true, k, v) ∈ H
def spentIn (H : List (Raw K V)) (k : K) : Prop := ∃ v, (false, k, v) ∈ H

/-- What `UtxoDiff` holds after the mergeset (utxo_diff.rs): an output created and spent inside it is in neither half. -/
structure DiffOk (H : List (Raw K V)) (add rem : K → Bool) (addKeys remKeys : List K) : Prop where
  addIff : ∀ k, add k = true ↔ created H k ∧ ¬ spentIn H k
  remIff : ∀ k, rem k = true ↔ spentIn H k ∧ ¬ created H k
  addK : addKeys.Nodup ∧ ∀ k, k ∈ addKeys ↔ add k = true
  remK : remKeys.Nodup ∧ ∀ k, k ∈ remKeys ↔ rem k = true

/-- The UTXO set after the mergeset. -/
def NextU (U U' : K → Option V) (H : List (Raw K V)) : Prop :=
  ∀ k v, U' k = some v ↔ ((true, k, v) ∈ H ∧ ¬ spentIn H k) ∨ (U k = some v ∧ ¬ spentIn H k)

/-- The active queue `A` stands for the UTXO set `U`. -/
structure Backed (E : Env Q K V) (U : K → Option V) (hist : List (K × V)) (A : List (Event Hash48)) : Prop where
  live : ∀ k v, U k = some v → E.dg k v ∈ QuHash.live A
  all : ∀ x, x ∈ QuHash.live A → ∃ k v, U k = some v ∧ E.dg k v = x
  tagged : ∀ e ∈ A, ∃ r ∈ hist, E.dg r.1 r.2 = e.digest ∧ e.bucket = E.kb r.1 >>> 1
  dom : ∀ k v, U k = some v → (k, v) ∈ hist

def keep (add rem : K → Bool) (r : Raw K V) : Bool := if r.1 then add r.2.1 else rem r.2.1

/-- The shortcut of `net_events` returns the same list, and its `debug_assert_eq!(net.len(), len)` holds. -/
theorem netEvents_eq {E : Env Q K V} {H : List (Raw K V)} {add rem : K → Bool} {addKeys remKeys} (d : DiffOk H add rem addKeys remKeys)
    (ho : H.Pairwise (fun a b => a.2.1 = b.2.1 → a.1 ≠ b.1)) :
    (H.filter (keep add rem)).length = addKeys.length + remKeys.length ∧
    netEvents E H add rem (addKeys.length + remKeys.length) = (H.filter (keep add rem)).map (evOf E) := by
  have cnt : ∀ (b : Bool) (p : K → Bool) (ks : List K), ks.Nodup → (∀ k, k ∈ ks ↔ p k = true) → (∀ k, p k = true → ∃ v, (b, k, v) ∈ H) →
      (H.filter (fun r => decide (r.1 = b) && p r.2.1)).length = ks.length := by
    intro b p ks h1 h2 h3
    have hn : ((H.filter (fun r => decide (r.1 = b) && p r.2.1)).map (fun r => r.2.1)).Nodup := by
      unfold List.Nodup; rw [List.pairwise_map]
      refine (ho.filter _).imp_of_mem ?_
      intro x y hx hy h he
      have hx' := (List.mem_filter.1 hx).2; have hy' := (List.mem_filter.1 hy).2
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hx' hy'
      exact h he (hx'.1.trans hy'.1.symm)
    have e1 := length_le_of_subset hn (b := ks) (by
      intro k hk; obtain ⟨r, hr, rfl⟩ := List.mem_map.1 hk
      have := (List.mem_filter.1 hr).2; simp only [Bool.and_eq_true] at this; exact (h2 _).2 this.2)
    have e2 := length_le_of_subset h1 (b := (H.filter (fun r => decide (r.1 = b) && p r.2.1)).map (fun r => r.2.1)) (by
      intro k hk; obtain ⟨v, hv⟩ := h3 k ((h2 k).1 hk)
      exact List.mem_map.2 ⟨(b, k, v), List.mem_filter.2 ⟨hv, by simp [(h2 k).1 hk]⟩, rfl⟩)
    rw [List.length_map] at e1 e2; omega
  have hlen : (H.filter (keep add rem)).length = addKeys.length + remKeys.length := by
    rw [← cnt true add addKeys d.addK.1 d.addK.2 (fun k h => ((d.addIff k).1 h).1), ← cnt false rem remKeys d.remK.1 d.remK.2 (fun k h => ((d.remIff k).1 h).1)]
    simp only [← List.countP_eq_length_filter]
    rw [countP_split (keep add rem) (fun r => r.1)]
    congr 1 <;> (apply List.countP_congr; intro r _; obtain ⟨b, k, v⟩ := r; cases b <;> simp [keep])
  refine ⟨hlen, ?_⟩
  unfold netEvents
  split
  · rename_i h
    have : H.filter (keep add rem) = H := List.filter_eq_self.2 (List.length_filter_eq_length_iff.1 (hlen.trans h.symm))
    rw [this]
  · rfl

/-- **`net_events` produces a valid batch**, or two records collide. -/
theorem netEvents_valid {E : Env Q K V} {U hist A} (b : Backed E U hist A) {H : List (Raw K V)} (h : RawOk U hist H) {add rem addKeys remKeys}
    (d : DiffOk H add rem addKeys remKeys) :
    RecCollision E ∨ Valid A (netEvents E H add rem (addKeys.length + remKeys.length)) := by
  by_cases nc : RecCollision E
  · exact .inl nc
  right
  have inj : ∀ a b : K × V, E.dg a.1 a.2 = E.dg b.1 b.2 → a = b := fun a b h => by
    by_cases he : a = b
    · exact he
    · exact absurd ⟨a, b, he, h⟩ nc
  rw [(netEvents_eq d h.once).2]
  have hk : ∀ r ∈ H.filter (keep add rem), r ∈ H ∧ (r.1 = true → ¬ spentIn H r.2.1) ∧ (r.1 = false → ¬ created H r.2.1) := by
    intro r hr; obtain ⟨h1, h2⟩ := List.mem_filter.1 hr
    refine ⟨h1, ?_, ?_⟩ <;> intro hb <;> simp only [keep, hb, ite_true, ite_false, Bool.false_eq_true] at h2
    · exact ((d.addIff _).1 h2).2
    · exact ((d.remIff _).1 h2).2
  refine ⟨?_, ?_, ?_⟩
  · unfold List.Nodup; rw [List.map_map, List.pairwise_map]
    refine (h.once.filter _).imp_of_mem ?_
    intro x y hx hy hne he
    have hxy := inj x.2 y.2 he
    have hb := hne (congrArg Prod.fst hxy)
    obtain ⟨x1, x2, x3⟩ := hk x hx; obtain ⟨y1, y2, y3⟩ := hk y hy
    obtain ⟨bx, k, v⟩ := x; obtain ⟨by', k', v'⟩ := y
    simp only [Prod.mk.injEq] at hxy; obtain ⟨rfl, rfl⟩ := hxy
    cases bx <;> cases by' <;> simp at hb
    · exact x3 rfl ⟨v, y1⟩
    · exact x2 rfl ⟨v, y1⟩
  · intro x hx
    obtain ⟨e, he, hc, rfl⟩ := mem_ss.1 hx
    obtain ⟨r, hr, rfl⟩ := List.mem_map.1 he
    obtain ⟨r1, _, r3⟩ := hk r hr
    obtain ⟨bk, k, v⟩ := r
    have hbk : bk = false := by have := tagOf_create (E.kb k) bk; rw [← this]; exact hc
    subst hbk
    rcases h.has k v r1 with hu | hu
    · exact b.live k v hu
    · exact absurd ⟨v, hu⟩ (r3 rfl)
  · intro x hx hxA
    obtain ⟨e, he, hc, rfl⟩ := mem_cr.1 hx
    obtain ⟨r, hr, rfl⟩ := List.mem_map.1 he
    obtain ⟨r1, _, _⟩ := hk r hr
    obtain ⟨bk, k, v⟩ := r
    have hbk : bk = true := by have := tagOf_create (E.kb k) bk; rw [← this]; exact hc
    subst hbk
    obtain ⟨a, ha, hae⟩ := List.mem_map.1 hxA
    obtain ⟨z, hz, hzd, _⟩ := b.tagged a ha
    have := inj z (k, v) (hzd.trans hae)
    exact h.new k v r1 z hz (by rw [this])

/-- **The UTXO set stays the one behind the queue.** `A'` is the queue after `apply` (`apply_correct`). -/
theorem backed_step {E : Env Q K V} (nc : ¬ RecCollision E) {U U' hist A} (b : Backed E U hist A) {H : List (Raw K V)} (h : RawOk U hist H)
    {add rem addKeys remKeys} (d : DiffOk H add rem addKeys remKeys) (hu : NextU U U' H) {A' es}
    (hes : es = netEvents E H add rem (addKeys.length + remKeys.length))
    (hl : ∀ x, x ∈ live A' ↔ (x ∈ live A ∧ x ∉ ss es) ∨ x ∈ cr es) (hm : ∀ e ∈ A', e ∈ A ∨ e ∈ es) :
    Backed E U' (hist ++ (H.filter (fun r => r.1)).map Prod.snd) A' := by
  have inj : ∀ a b : K × V, E.dg a.1 a.2 = E.dg b.1 b.2 → a = b := fun a b h => by
    by_cases he : a = b
    · exact he
    · exact absurd ⟨a, b, he, h⟩ nc
  rw [(netEvents_eq d h.once).2] at hes
  have hcr : ∀ x, x ∈ cr es ↔ ∃ k v, (true, k, v) ∈ H ∧ ¬ spentIn H k ∧ E.dg k v = x := by
    intro x; subst hes; rw [mem_cr]; constructor
    · rintro ⟨e, he, hc, rfl⟩
      obtain ⟨⟨bk, k, v⟩, hr, rfl⟩ := List.mem_map.1 he
      have hbk : bk = true := by have := tagOf_create (E.kb k) bk; rw [← this]; exact hc
      subst hbk
      obtain ⟨h1, h2⟩ := List.mem_filter.1 hr
      simp only [keep, ite_true] at h2
      exact ⟨k, v, h1, ((d.addIff k).1 h2).2, rfl⟩
    · rintro ⟨k, v, h1, h2, rfl⟩
      refine ⟨evOf E (true, k, v), List.mem_map.2 ⟨_, List.mem_filter.2 ⟨h1, ?_⟩, rfl⟩, tagOf_create (E.kb k) true, rfl⟩
      simpa [keep] using (d.addIff k).2 ⟨⟨v, h1⟩, h2⟩
  have hss : ∀ x, x ∈ ss es ↔ ∃ k v, (false, k, v) ∈ H ∧ ¬ created H k ∧ E.dg k v = x := by
    intro x; subst hes; rw [mem_ss]; constructor
    · rintro ⟨e, he, hc, rfl⟩
      obtain ⟨⟨bk, k, v⟩, hr, rfl⟩ := List.mem_map.1 he
      have hbk : bk = false := by have := tagOf_create (E.kb k) bk; rw [← this]; exact hc
      subst hbk
      obtain ⟨h1, h2⟩ := List.mem_filter.1 hr
      simp only [keep, ite_false, Bool.false_eq_true] at h2
      exact ⟨k, v, h1, ((d.remIff k).1 h2).2, rfl⟩
    · rintro ⟨k, v, h1, h2, rfl⟩
      refine ⟨evOf E (false, k, v), List.mem_map.2 ⟨_, List.mem_filter.2 ⟨h1, ?_⟩, rfl⟩, tagOf_create (E.kb k) false, rfl⟩
      simpa [keep] using (d.remIff k).2 ⟨⟨v, h1⟩, h2⟩
  have hnew : ∀ k v, (true, k, v) ∈ H → (k, v) ∈ hist ++ (H.filter (fun r => r.1)).map Prod.snd := fun k v hr =>
    List.mem_append.2 (.inr (List.mem_map.2 ⟨(true, k, v), List.mem_filter.2 ⟨hr, rfl⟩, rfl⟩))
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro k v hk
    rw [hl]
    rcases (hu k v).1 hk with ⟨h1, h2⟩ | ⟨h1, h2⟩
    · exact .inr ((hcr _).2 ⟨k, v, h1, h2, rfl⟩)
    · refine .inl ⟨b.live k v h1, fun hx => ?_⟩
      obtain ⟨k', v', g1, _, g3⟩ := (hss _).1 hx
      have := inj (k', v') (k, v) g3
      simp only [Prod.mk.injEq] at this; obtain ⟨rfl, rfl⟩ := this
      exact h2 ⟨_, g1⟩
  · intro x hx
    rcases (hl x).1 hx with ⟨h1, h2⟩ | h1
    · obtain ⟨k, v, g1, g2⟩ := b.all x h1
      have hns : ¬ spentIn H k := by
        rintro ⟨v', hs⟩
        have hnc : ¬ created H k := by rintro ⟨w, hw⟩; exact h.new k w hw (k, v) (b.dom k v g1) rfl
        rcases h.has k v' hs with e | e
        · rw [g1] at e; simp only [Option.some.injEq] at e; subst e
          exact h2 ((hss x).2 ⟨k, v, hs, hnc, g2⟩)
        · exact hnc ⟨v', e⟩
      exact ⟨k, v, (hu k v).2 (.inr ⟨g1, hns⟩), g2⟩
    · obtain ⟨k, v, g1, g2, g3⟩ := (hcr x).1 h1
      exact ⟨k, v, (hu k v).2 (.inl ⟨g1, g2⟩), g3⟩
  · intro e he
    rcases hm e he with h1 | h1
    · obtain ⟨r, g1, g2⟩ := b.tagged e h1
      exact ⟨r, List.mem_append.2 (.inl g1), g2⟩
    · subst hes
      obtain ⟨⟨bk, k, v⟩, hr, rfl⟩ := List.mem_map.1 h1
      have hin := (List.mem_filter.1 hr).1
      refine ⟨(k, v), ?_, rfl, tagOf_bucket (E.kb k) bk⟩
      cases bk with
      | true => exact hnew k v hin
      | false =>
        rcases h.has k v hin with e | e
        · exact List.mem_append.2 (.inl (b.dom k v e))
        · exact hnew k v e
  · intro k v hk
    rcases (hu k v).1 hk with ⟨h1, _⟩ | ⟨h1, _⟩
    · exact hnew k v h1
    · exact List.mem_append.2 (.inl (b.dom k v h1))

/-! ## The chain -/

/-- The state after a chain block. -/
structure ChainState (K V : Type) where
  cur : Cursor Hash48
  fs : List (Frame Hash48)
  sp : Hash48 → Bool
  utxo : K → Option V
  hist : List (K × V)

structure ChainInv (E : Env Q K V) (s : ChainState K V) : Prop where
  state : State (Hs E.H48) s.cur s.fs s.sp
  backed : Backed E s.utxo s.hist (active s.cur s.fs)

/-- Accepting one mergeset: `net_events`, then `Queue::apply` through any reader that agrees with the parent state. -/
inductive Block (E : Env Q K V) : ChainState K V → ChainState K V → Prop
  | mk {s : ChainState K V} {H : List (Raw K V)} {U' add rem addKeys remKeys} {rd : Reader Hash48 String} {u : Update Hash48} {pre fs1} :
      RawOk s.utxo s.hist H → DiffOk H add rem addKeys remKeys → NextU s.utxo U' H →
      Agrees rd s.cur s.fs s.sp →
      2 * s.cur.length + s.cur.skip + (netEvents E H add rem (addKeys.length + remKeys.length)).length < U64 → s.cur.nextSeq + 1 < U64 →
      apply (Hs E.H48) rd s.cur (netEvents E H add rem (addKeys.length + remKeys.length)) = .ok u → s.fs = pre ++ fs1 → u.cursor.frameCount = (fs1 ++ u.frame.toList).length →
      Block E s ⟨u.cursor, fs1 ++ u.frame.toList, edit s.sp u.added u.removed, U', s.hist ++ (H.filter (fun r => r.1)).map Prod.snd⟩

/-- **The invariant is kept by every block**, unless two UTXO records collide. -/
theorem block_inv {E : Env Q K V} (nc : ¬ RecCollision E) {s s' : ChainState K V} (i : ChainInv E s) (b : Block E s s') : ChainInv E s' := by
  cases b with
  | @mk H U' add rem addKeys remKeys rd u pre fs1 h1 h2 h3 h4 h5 h6 h7 h8 h9 =>
    have v := (netEvents_valid i.backed h1 h2).resolve_left nc
    obtain ⟨u', pre', fs1', C, g1, g2, g3, g4, g5, g6, _⟩ := apply_correct i.state h4 v h5 h6
    rw [h7] at g1; simp only [Except.ok.injEq] at g1; subst g1
    have hfs : fs1' = fs1 := by
      have hc := g3.wf.count
      have e : pre'.length = pre.length := by
        have a1 := congrArg List.length g2; have a2 := congrArg List.length h8
        simp only [List.length_append] at a1 a2 hc h9; omega
      exact (List.append_inj (g2.symm.trans h8) e).2
    subst hfs
    refine ⟨g3, backed_step nc i.backed h1 h2 h3 rfl g6 ?_⟩
    intro e he
    simp only at he
    rw [g5] at he
    rcases List.mem_append.1 he with he | he
    · exact .inl (List.mem_of_mem_drop he)
    · rcases g4.mem e he with h | h
      · exact .inr h
      · left; have := g4.split; rw [this]; exact List.mem_append.2 (.inl h)

theorem genesis_inv (E : Env Q K V) : ChainInv E ⟨Cursor.initial (Hs E.H48), [], fun _ => false, fun _ => none, []⟩ :=
  ⟨initial_state _, by simp, by simp [active, flat, live, cr], by simp [active, flat], by simp⟩

/-- Chains from an empty genesis. -/
inductive ChainFrom (E : Env Q K V) (s0 : ChainState K V) : ChainState K V → Prop
  | start : ChainFrom E s0 s0
  | block {s s'} : ChainFrom E s0 s → Block E s s' → ChainFrom E s0 s'

theorem chain_inv {E : Env Q K V} {s0 s : ChainState K V} (i : ChainInv E s0) (h : ChainFrom E s0 s) : RecCollision E ∨ ChainInv E s := by
  by_cases nc : RecCollision E
  · exact .inl nc
  · right; induction h with
    | start => exact i
    | block _ b ih => exact block_inv nc ih b

/-- **End to end, soundness.** The header of a chain block commits to `E.com`. If a node marks the import of that block stable, whatever its peers
sent and however often it crashed, then its queue, spend set and UTXO set are those of the block, or an explicit collision is exhibited. -/
theorem chain_import {E : Env Q K V} (ko : KeyOrder E) {s0 s : ChainState K V} (i0 : ChainInv E s0) (ch : ChainFrom E s0 s)
    (hcom : E.H32 (encodeMetadata s.cur) = E.com) {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {y : Sys K V}
    (r : Reach E db0 y) (hst : y.db.stable = true) :
    AnyCollision E ∨ ∃ c, y.db.cursor = some c ∧ c.pre = s.cur.pre ∧ Done E y.db c s.fs ∧ y.db.spent = s.sp ∧ y.db.utxo = s.utxo ∧
      ∀ missing, SinkReads (y.db.stores missing) (y.db.branch c) 0 ∧ Loaded (Hs E.H48) (y.db.stores missing) (y.db.branch c) c s.fs 0 := by
  rcases chain_inv i0 ch with h | i
  · exact .inl (.inl h)
  rcases import_sound ko hs hc r hst hcom i.state.wf i.state.spent ⟨i.backed.live, i.backed.all⟩ with h | ⟨c, d, h1, h2, h3, h4, h5, _⟩
  · exact .inl h
  · refine .inr ⟨c, h1, h2, d, h4, h5, fun missing => ?_⟩
    have := import_loaded d missing (by rw [h3]; exact i.state.tight)
    exact ⟨this.1, this.2.1⟩

/-- **End to end, liveness.** A chain state can always be served: from any crash state the honest peer completes the import. -/
theorem chain_served {E : Env Q K V} (ko : KeyOrder E) {s0 s : ChainState K V} (i0 : ChainInv E s0) (ch : ChainFrom E s0 s)
    (hcom : E.H32 (encodeMetadata s.cur) = E.com) (hmax : ∀ f ∈ s.fs, f.events.length ≤ E.maxEv)
    (hsize : s.cur.frameCount * 104 + (s.cur.length + s.cur.skip) * 49 < U64)
    {recs : List (K × V)} (hsort : recs.Pairwise (fun a b => E.lt a.1 b.1 = true)) (hrec : ∀ k v, (k, v) ∈ recs ↔ s.utxo k = some v)
    {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {db : DB K V} (r : Reach E db0 ⟨db, none⟩) (hst : db.stable = false)
    {frames : Nat → List Bytes} (hfr : ∀ n, (frames n).flatten = encStream (s.fs.take (s.cur.frameCount - n)))
    {utxos : Nat → List (List (K × V))} (hut : ∀ b, (utxos b).flatten = recs.filter (fun r => decide (b ≤ E.bk r.1))) :
    AnyCollision E ∨ ∃ db' im', syncImport E (encodeMetadata s.cur) frames utxos db = (db', .ok im') ∧ db'.stable = true := by
  rcases chain_inv i0 ch with h | i
  · exact .inl (.inl h)
  by_cases nc : RecCollision E
  · exact .inl (.inl nc)
  have inj : ∀ a b : K × V, E.dg a.1 a.2 = E.dg b.1 b.2 → a = b := fun a b h => by
    by_cases he : a = b
    · exact he
    · exact absurd ⟨a, b, he, h⟩ nc
  refine honest_completes ko hs hc r hst ⟨hcom, i.state.wf, i.state.good, ?_, hmax, hsize, hsort, ?_, ?_⟩ hfr hut
  · intro a ha b hb hab
    obtain ⟨x, _, x1, x2⟩ := i.backed.tagged a ha
    obtain ⟨y, _, y1, y2⟩ := i.backed.tagged b hb
    have := inj x y (by rw [x1, y1, hab]); rw [x2, y2, this]
  · intro x hx
    have hl := i.backed.live x.1 x.2 ((hrec x.1 x.2).1 hx)
    obtain ⟨e, he, hec, hed, heq⟩ := idxOf_live i.state.good hl
    rw [heq]
    obtain ⟨z, _, z1, z2⟩ := i.backed.tagged e he
    have := inj z x (z1.trans hed); subst this
    rw [← z2, ← hec, tag_roundtrip]
  · intro x hx
    obtain ⟨k, v, h1, h2⟩ := i.backed.all x hx
    exact ⟨(k, v), (hrec k v).2 h1, h2⟩

end QuHash
