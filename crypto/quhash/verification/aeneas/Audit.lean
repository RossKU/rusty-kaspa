import QuHashRust.Main
import QuHashRust.Stream
import Lean
/-! Fails if a module of the extraction declares an axiom or contains `sorry`, or if a listed theorem depends on
anything but Lean's three standard axioms. Run by `check.sh extraction`. -/
open Lean Elab Command

run_cmd do
  let env ← getEnv
  let theorems := #[`Bridge.page_tree_ok, `Bridge.extracted_apply, `Bridge.exists_reader, `Bridge.rust_apply_correct,
    `Bridge.encode_metadata_ok, `Bridge.open_cursor_ok, `Bridge.encode_link_ok, `Bridge.open_link_ok, `Bridge.position_new_ok,
    `Bridge.complete_ok, `Bridge.remaining_bytes_ok, `Bridge.start_ok, `Bridge.read_ok, `Bridge.rust_feed_chunks,
    `Bridge.feed_inv, `Bridge.rust_stream_safe, `Bridge.rust_stream_sound, `Bridge.rust_stream_accepted]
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
