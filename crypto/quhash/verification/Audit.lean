import QuHash
import Lean
/-! Fails if a module of this development declares an axiom or contains `sorry`, or if a listed theorem depends on
anything but Lean's three standard axioms. Run with `lake env lean Audit.lean`. -/
open Lean Elab Command

run_cmd do
  let env ← getEnv
  let theorems := #[
    `QuHash.apply_refines, `QuHash.apply_correct, `QuHash.apply_deterministic, `QuHash.State.length_le,
    `QuHash.pageTree_eq_spec, `QuHash.pageTree_binding, `QuHash.commitment_binding_bytes, `QuHash.openCursor_sound,
    `QuHash.openCursor_encode, `QuHash.feed_eq_fold, `QuHash.feed_chunks, `QuHash.fold_spec, `QuHash.stream_accepted,
    `QuHash.stream_sound, `QuHash.transitionSpends_ok, `QuHash.attach_rep, `QuHash.detach_rep, `QuHash.Rep.unique,
    `QuHash.writeBatch_ok, `QuHash.prefetch_same, `QuHash.prefetch_ok, `QuHash.block_step, `QuHash.stored_unique,
    `QuHash.recFold_spec, `QuHash.reach_inv, `QuHash.import_no_panic, `QuHash.import_sound, `QuHash.import_loaded,
    `QuHash.honest_completes, `QuHash.netEvents_valid, `QuHash.block_inv, `QuHash.chain_import, `QuHash.chain_served,
    `QuHash.utxoKey_order, `QuHash.seeded_inv, `QuHash.writeUtxo_inj, `QuHash.recCollision_bytes
  ]
  for (decl, info) in env.constants do
    let some i := env.getModuleIdxFor? decl | continue
    if (`QuHash).isPrefixOf env.header.moduleNames[i.toNat]! then
      if let .axiomInfo _ := info then throwError m!"axiom {decl}"
      if info.type.hasSorry || (info.value? (allowOpaque := true)).any Expr.hasSorry then throwError m!"sorry in {decl}"
  for decl in theorems do
    let some (.thmInfo _) := env.find? decl | throwError m!"no theorem {decl}"
    for ax in ← collectAxioms decl do
      unless #[`propext, `Classical.choice, `Quot.sound].contains ax do throwError m!"{decl} depends on {ax}"
  logInfo m!"{theorems.size} theorems, standard axioms only"
