# QuHash verification in Lean

Lean proofs about the QuHash code in this repository at commit `08c6862` (#1208 to #1211).

QuHash, its queue bound and its security theory are due to Ori Newman et al. ([paper and Lean development](https://github.com/kaspanet/research/tree/c4b4000/quhash)).
An [earlier Kaspa layer](https://github.com/RossKU/kaspanet_research/tree/4c4a394/quhash/lean/QuHash/Kaspa) adds records, block diffs and reorgs.
This directory covers the design as implemented here and adds no security theory. `State.length_le`, `commitment_binding_bytes`,
`import_sound` and `honest_completes` restate results of the paper's development for this algorithm and format, and `block_inv` one of
the Kaspa layer.

## Proved

Rows marked * end in "or here is an explicit hash collision".

| Part | Result | Theorems |
|---|---|---|
| Queue | `apply` never panics on a valid state, gives the right live set, at most 2 entries per live output | [`apply_correct`, `State.length_le`](QuHash/QueueMain.lean) |
| Commitment * | Same commitment, same queue | [`commitment_binding_bytes`](QuHash/Bytes.lean) |
| Sync stream * | No panic, chunk boundaries do not matter, exactly the committed queue is accepted | [`fold_spec`, `stream_accepted`, `stream_sound`](QuHash/Stream.lean), [`feed_chunks`](QuHash/Wire.lean) |
| Views | Rewinding undoes extending, prefetching changes no answer | [`block_step`, `prefetch_same`](QuHash/View.lean) |
| Import * | No panic. After any errors and restarts, a finished import is the committed state, and an honest peer can finish it | [`import_no_panic`, `import_sound`](QuHash/ImportMain.lean), [`honest_completes`](QuHash/Live.lean) |
| Blocks * | Queue and UTXO set agree after every block and after an import | [`block_inv`, `chain_import`](QuHash/Chain.lean) |
| Extracted Rust | Extracted `Queue::apply` equals the Lean definition, up to 2^58 events | [`extracted_apply`](aeneas/QuHashRust/Apply.lean), [`rust_apply_correct`](aeneas/QuHashRust/Main.lean) |

## Link to the Rust

- The Lean definitions are a **hand transcription**. Panics and `u64` overflow are explicit outcomes.
- **Only the queue update is tied to extracted Rust** (Charon and Aeneas), from a copy of `queue.rs` with
  [four outlined helpers](aeneas/queue-outline.patch) and no expression changed.
- In the extracted Lean, a [script](aeneas/patch_generated.py) replaces the `as_bytes` field of five `zerocopy` instances. Lean rejects
  them as circular, and the code never reads them.
- Rust and Lean print the same results on generated valid and invalid data: 4,804 lines for queue, hashes and decoder, 2,796 for the
  stores, 17,890 for `net_events` and the import.
- `mutate.py` puts 49 single errors into the definitions: 48 make a proof fail, 47 change the printed results. The one that escapes both
  only prefetches more than needed and changes no answer.

## Assumed

- BLAKE2b collisions are hard to find. There is no probability or quantum statement here.
- `UtxoDiff` is correct, spent outputs exist, transaction IDs do not repeat along a chain, counters stay below 2^64.
- For stream and import, the header commits to a valid queue. An honest peer's frames fit the import's event limit.
- RocksDB batches are atomic, frames are stored before a view uses them, nothing else writes these stores during an import.
- Extraction: 64-bit target, stores return a value or an error, events are laid out as tag then digest, Charon, Aeneas, and
  [hand-written models](aeneas/QuHashRust/FunsExternal.lean) of library calls.

## Not covered

- The serving side (`quhash_export.rs`), the virtual state computed after an import, concurrency, networking, running time, the compiler.
- The comparison never runs an import through a successful `finish`.
- That 5 inspections per spend would not be enough here. The paper's development proves it for its own algorithm.

## Run

Needs Lean 4.36.0 (elan), Rust and what RocksDB needs to build. Works on copies in `out/`.

```sh
./check.sh              # proofs, axiom audit, comparison with Rust
./check.sh extraction   # Charon and Aeneas 6aaefc2, as installed by crypto/field-tower/verification/aeneas/setup.sh (#1207)
./check.sh mutations    # Python 3
```

`AENEAS_HOME` overrides the directory of that setup script.
