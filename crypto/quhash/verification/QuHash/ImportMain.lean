import QuHash.ImportSafe
/-!
The headline theorems of the import.
-/
set_option linter.unusedSectionVars false
namespace QuHash
variable {Q K V : Type} [DecidableEq Q] [DecidableEq K] [DecidableEq V]

theorem step_inv {E : Env Q K V} (ko : KeyOrder E) {s s' : Sys K V} (h : SysInv E s) (st : Step E s s') : SysInv E s' := by
  cases st with
  | crash => exact sysInv_drop h
  | @«open» db hs =>
    rcases h with h | ⟨h1, _, _⟩ | ⟨h1, h2, _⟩ | ⟨h1, cp, c, got, W, h2, h3, _⟩
    · exact .inl h
    · simp only at h1; rw [hs] at h1; simp at h1
    · refine .inr (.inr (.inl ⟨h1, h2, ?_⟩))
      intro im him; simp only [Option.mem_def, Option.some.injEq] at him; subst him
      simp only at h2; simp [openImp, h2]
    · refine .inr (.inr (.inr ⟨h1, cp, c, got, W, h2, h3, ?_⟩))
      intro im him; simp only [Option.mem_def, Option.some.injEq] at him; subst him
      exact mem_open h2 h3
  | beginQueue md => exact (beginQueue_ok h md).2
  | appendQueue l => exact (appendQueue_ok h l).2
  | beginRange hr hb => exact beginRange_ok h hr hb
  | appendUtxos l => exact (appendUtxos_ok ko h l).2
  | endRange => exact (endRange_ok h).2
  | finishCrash g => exact (finish_ok h).2.1 g
  | finish hf => exact (finish_ok h).2.2 _ hf

/-- The invariant holds after any sequence of operations, failures and crashes. The database may start with arbitrary
contents, as long as it holds no checkpoint for this pruning point. -/
theorem reach_inv {E : Env Q K V} (ko : KeyOrder E) {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {s : Sys K V}
    (r : Reach E db0 s) : SysInv E s := by
  induction r with
  | start => exact .inr (.inr (.inl ⟨hs, hc, by simp⟩))
  | step _ st ih => exact step_inv ko ih st

/-- **No operation panics** on any peer input, in any reachable state. -/
theorem import_no_panic {E : Env Q K V} (ko : KeyOrder E) {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {db im}
    (r : Reach E db0 ⟨db, some im⟩) : RecCollision E ∨
    (∀ md, (beginQueue E md db im).2 ≠ .error .panic) ∧ (∀ l, (appendQueue E l db im).2 ≠ .error .panic) ∧
    (∀ l, (appendUtxos E l db im).2 ≠ .error .panic) ∧ endRange im ≠ .error .panic ∧ (finishA E db im).2 ≠ .error .panic := by
  have h := reach_inv ko hs hc r
  by_cases hq : RecCollision E
  · exact .inl hq
  · exact .inr ⟨fun md => (beginQueue_ok h md).1.resolve_left hq, fun l => (appendQueue_ok h l).1.resolve_left hq,
      fun l => (appendUtxos_ok ko h l).1.resolve_left hq, (endRange_ok h).1.resolve_left hq, (finish_ok h).1⟩

/-- The UTXO set `U` is the one behind the active queue `A`. -/
structure Matches (E : Env Q K V) (U : K → Option V) (A : List (Event Hash48)) : Prop where
  live : ∀ k v, U k = some v → E.dg k v ∈ QuHash.live A
  all : ∀ x, x ∈ QuHash.live A → ∃ k v, U k = some v ∧ E.dg k v = x

/-- Some explicit collision of one of the three hash functions. -/
def AnyCollision (E : Env Q K V) : Prop := RecCollision E ∨ ByteCollision32 E.H32 ∨ ByteCollision E.H48

theorem Matches.unique {E : Env Q K V} {U U' : K → Option V} {A} (m : Matches E U A) (m' : Matches E U' A) : U = U' ∨ RecCollision E := by
  by_cases h : RecCollision E
  · exact .inr h
  left
  have key : ∀ {U U' : K → Option V}, Matches E U A → Matches E U' A → ∀ k v, U k = some v → U' k = some v := by
    intro U U' m m' k v hu
    obtain ⟨k', v', h1, h2⟩ := m'.all _ (m.live k v hu)
    by_cases he : (k', v') = (k, v)
    · cases he; exact h1
    · exact absurd ⟨_, _, he, h2⟩ h
  funext k
  cases hu : U k with
  | some v => exact (key m m' k v hu).symm
  | none =>
    cases hu' : U' k with
    | none => rfl
    | some v => have := key m' m k v hu'; rw [hu] at this; simp at this

/-- **Soundness of the import.** Let the header commit to the queue `(c0, fs0)`, whose spend set is `sp0` and whose UTXO set is `U0`.
Whatever the peers sent and wherever the node crashed, once the import is marked stable the database holds exactly that queue, spend
set and UTXO set, or an explicit collision is exhibited. -/
theorem import_sound {E : Env Q K V} (ko : KeyOrder E) {db0 : DB K V} (hs : db0.stable = false) (hc : db0.cp = none) {s : Sys K V}
    (r : Reach E db0 s) (hst : s.db.stable = true)
    {c0 : Cursor Hash48} {fs0 : List (Frame Hash48)} {sp0 : Hash48 → Bool} {U0 : K → Option V}
    (hcom : E.H32 (encodeMetadata c0) = E.com) (w0 : CWF (Hs E.H48) c0 fs0) (s0 : SpentSet sp0 (active c0 fs0)) (m0 : Matches E U0 (active c0 fs0)) :
    AnyCollision E ∨ ∃ c, Done E s.db c fs0 ∧ s.db.cursor = some c ∧ c.pre = c0.pre ∧ active c fs0 = active c0 fs0 ∧
      s.db.spent = sp0 ∧ s.db.utxo = U0 ∧ s.db.virt = U0 := by
  rcases reach_inv ko hs hc r with h | ⟨_, _, c, got, d⟩ | ⟨h1, _⟩ | ⟨h1, _⟩
  · exact .inl (.inl h)
  · rcases commitment_binding_bytes E.H48 E.H32 d.cwf w0 (d.com.trans hcom.symm) with ⟨e1, e2, e3⟩ | h | h
    · subst e2
      rcases Matches.unique (E := E) (U := s.db.utxo) (A := active c got) ⟨d.live, d.all⟩ (e3 ▸ m0) with hu | h
      · refine .inr ⟨c, d, d.cursor, e1, e3, ?_, hu, by rw [d.virt, hu]⟩
        funext x
        have a := d.spent x; have b := s0 x; rw [← e3] at b
        exact Bool.eq_iff_iff.2 (a.trans b.symm)
      · exact .inl (.inl h)
    · exact .inl (.inr (.inl h))
    · exact .inl (.inr (.inr h))
  · rw [hst] at h1; simp at h1
  · rw [hst] at h1; simp at h1

/-- The stores as the queue reads them. -/
def DB.stores (db : DB K V) (missing : Nat → String) : Stores Hash48 String where
  frame s t := match db.frames s t with | some f => .ok f | none => .error (missing s)
  active s := match db.active s with | some t => .ok t | none => .error (missing s)
  isSpent x := .ok (db.spent x)
  missing := missing

/-- The branch of the imported pruning point. -/
def DB.branch (db : DB K V) (c : Cursor Hash48) : Branch Hash48 := ⟨fun s => (db.active s).getD c.tailHash, c.nextSeq, db.spent⟩

/-- **The imported node can go on.** The installed state satisfies the hypotheses of `block_step`: the sink indexes are those of the pruning
point (`QueueDiff::new(cursor.next_seq)` is the empty diff), its frames are stored, and its queue is a well-formed state. -/
theorem import_loaded {E : Env Q K V} {db : DB K V} {c got} (d : Done E db c got) (missing)
    (ht : Tight (active c got) (live (active c got)).length) :
    SinkReads (db.stores missing) (db.branch c) 0 ∧ Loaded (Hs E.H48) (db.stores missing) (db.branch c) c got 0 ∧
    Rep (QueueDiff.new c.nextSeq) (db.branch c) (db.branch c) := by
  have hcnt := d.cwf.count; have hseq := d.seq
  have hget : ∀ i, i < c.nextSeq → ∃ t, db.active i = some t := by
    intro i hi
    obtain ⟨f, hf⟩ : ∃ f, got[i]? = some f := ⟨_, List.getElem?_eq_getElem (by omega)⟩
    have := (d.stored.row i f hf).1
    exact ⟨_, by rw [show c.frameCount - got.length + i = i by omega] at this; exact this⟩
  refine ⟨⟨?_, fun x => rfl⟩, ⟨⟨d.cwf, d.good, d.spent, ht⟩, rfl, by omega, ?_⟩, (Rep.new (db.branch c) :)⟩
  · intro i _ hi
    obtain ⟨t, ht⟩ := hget i hi
    simp [DB.stores, DB.branch, ht]
  · intro i f hf
    obtain ⟨h1, h2⟩ := d.stored.row i f hf
    rw [← hseq] at h1 h2
    simp [DB.stores, DB.branch, h1, h2]

end QuHash
