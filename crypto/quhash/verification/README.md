# QuHash verification in Lean

Lean proofs about the QuHash code at commit `08c6862` (#1208 to #1211).

QuHash, its queue bound and its security theory are due to Ori Newman et al. ([paper and Lean development](https://github.com/kaspanet/research/tree/c4b4000/quhash)).
An [earlier Kaspa layer](https://github.com/RossKU/kaspanet_research/tree/4c4a394/quhash/lean/QuHash/Kaspa) adds records, block diffs and reorgs.
This directory covers the design as implemented here and adds no security theory. `State.length_le`, `commitment_binding_bytes`, `import_sound`,
`honest_completes` (paper) and `block_inv` (Kaspa layer) restate their results for this design.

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
| Extracted Rust * | `Queue::apply` (up to 2^58 events), `wire.rs`, `Position` and `FrameDecoder` equal the Lean definitions, so the results above hold for them | [`extracted_apply`](aeneas/QuHashRust/Apply.lean), [`rust_apply_correct`](aeneas/QuHashRust/Main.lean), [`read_ok`](aeneas/QuHashRust/Decoder.lean), [`rust_stream_sound`](aeneas/QuHashRust/Stream.lean) |

## Link to the Rust

- The Lean definitions are a **hand transcription**. Panics and `u64` overflow are explicit outcomes.
- **Only the queue update and the wire format are tied to extracted Rust** (Charon and Aeneas), from a copy with
  [four](aeneas/queue-outline.patch) and [five](aeneas/wire-outline.patch) outlined helpers and no expression changed. The loop around
  `read` is written in Lean.
- A [script](aeneas/patch_generated.py) replaces five circular `zerocopy` fields, which are never read.
- Rust and Lean print the same lines on generated valid and invalid data: 5,966 for queue, hashes, layouts and decoder, 2,796 for the
  stores, 18,622 for `net_events` and import, with 106 finished imports.
- Of 51 single errors put into the definitions by `mutate.py`, 49 make a proof fail and 49 change the printed results. The one that
  escapes both only prefetches more.

## Test vectors

[`test-vectors.json`](test-vectors.json) is for other implementations: record digests, frame roots, 16 blocks with reorgs, 5 imports,
and 19 imports to refuse. The Rust code and the Lean definitions both produce this file, and
[`test-vectors.py`](test-vectors.py) recomputes it with `hashlib` alone.

## Assumed

- BLAKE2b collisions are hard to find (no probability or quantum statement).
- `UtxoDiff` is correct, spent outputs exist, transaction IDs do not repeat along a chain, counters stay below 2^64.
- For stream and import, the header commits to a valid queue. An honest peer's frames fit the import's event limit.
- RocksDB batches are atomic, frames are stored before a view uses them, nothing else writes these stores during an import.
- Extraction: 64-bit target, stores return a value or an error, Charon, Aeneas, and
  [hand-written models](aeneas/QuHashRust/FunsExternal.lean) of library calls.
- `zerocopy` layouts, little-endian, other lengths refused (tested by the comparison): head, tail, length, count, skip =
  48+48+8+8+8 bytes; previous tail, count, root = 48+8+48; tag, digest = 1+48, repeated.

## Not covered

- The serving side (`quhash_export.rs`), concurrency, networking, running time, the compiler.
- The virtual state after an import. The comparison checks its UTXO set and commitment, with genesis as the pruning point.
- That 5 inspections per spend are too few here (proved in the paper's development for its own algorithm).

## Run

Needs Lean 4.36.0 (elan), Python 3, Rust and what RocksDB needs to build.

```sh
./check.sh              # proofs, axiom audit, comparison with Rust
./check.sh extraction   # Charon and Aeneas 6aaefc2 from crypto/field-tower/verification/aeneas/setup.sh (#1207) or AENEAS_HOME
./check.sh mutations    # one error at a time
```
