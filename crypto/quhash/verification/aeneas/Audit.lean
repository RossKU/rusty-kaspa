import QuHashRust.Main
import Lean
/-! Fails if a module of the extraction declares an axiom or contains `sorry`, or if a listed theorem depends on
anything but Lean's three standard axioms. Run by `check.sh extraction`. -/
open Lean Elab Command

run_cmd do
  let env ← getEnv
  let theorems := #[`Bridge.page_tree_ok, `Bridge.extracted_apply, `Bridge.exists_reader, `Bridge.rust_apply_correct]
  for (decl, info) in env.constants do
    let some i := env.getModuleIdxFor? decl | continue
    if (`QuHashRust).isPrefixOf env.header.moduleNames[i.toNat]! then
      if let .axiomInfo _ := info then throwError m!"axiom {decl}"
      if info.type.hasSorry || (info.value? (allowOpaque := true)).any Expr.hasSorry then throwError m!"sorry in {decl}"
  for decl in theorems do
    let some (.thmInfo _) := env.find? decl | throwError m!"no theorem {decl}"
    for ax in ← collectAxioms decl do
      unless #[`propext, `Classical.choice, `Quot.sound].contains ax do throwError m!"{decl} depends on {ax}"
  logInfo m!"{theorems.size} theorems, standard axioms only"
