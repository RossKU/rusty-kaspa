# Verify a Stwo proof and issue the receipt in one transaction

Code and data behind [stwo-verify-and-receipt.md](https://github.com/RossKU/pqhf/blob/main/stwo-verify-and-receipt.md): a covenant service that verifies a Stwo proof, recreates its own slot and issues a receipt in one transaction, and an application that spends the receipt in a second one.

This branch is [saefstroem/rusty-kaspa#5](https://github.com/saefstroem/rusty-kaspa/pull/5) at `6bdd762` plus tests, proofs and results. Opcodes, prices and limits are those of the pull request. The only change outside the tests is a measurement switch: with `STWO_NO_WORD_KERNELS=1` in the environment the field opcodes run and are charged without the 31-bit speedup. It is for measurement only.

## Run

Rust 1.95 or later and the usual rusty-kaspa build requirements.

```
receipt/engine.sh                  # every case in the script engine
receipt/engine.sh three-batch-conj96
receipt/nodes.sh a b c d e6 e7     # two kaspad nodes in a private simnet, Linux
```

`TOOLCHAIN=+<toolchain>` selects a toolchain and `CARGO_FLAGS` adds cargo flags. Logs go to `receipt/out/`.

`receipt/argent.sh` runs the version with the slot, receipt and application compiled from Argent: see [argent/](argent/).

## Cases

`cases.txt` lists the script-engine cases: name, proof, queries and generator switches. "three" is Dot, Gather and BitProduct; "four" adds BatchInv; "six" adds Fold and MerkleMultiVerify; "seven" adds Reduce. "inv" uses `OpFieldInv`; "batch" and "element" take one witness inverse per batch or per element.

| Node case | Opcodes | Proof |
| --- | --- | --- |
| a | three, without the speedup | `conj96` |
| b | three | `conj96` |
| c | three | `proven96` |
| d | four, trimmed payload | `proven110` |
| e6 | six | `proven128` |
| e7 | seven | `proven128` |

a, b and c take one witness inverse per batch.

## Files

| Path | What |
| --- | --- |
| `proofs/` | the real proofs: 96 conjectured bits (10 queries), and 96.3 (17), 110.5 (23) and 128.1 (24) proven bits |
| `results/engine.txt` | masses and every refusal, script engine. Layouts: A one input, At the same with a trimmed payload, Bt trimmed with the verifier in a second input |
| `results/nodes_*.txt` | the runs on two nodes |
| `argent/` | the service compiled from Argent: sources, generated Silverscript, results |
| `../crypto/txscript/tests/stwo_cairo_verifier.rs` | script generator, `receipt_measure` |
| `../testing/integration/tests/receipt_node.rs` | node driver |

In `results/engine.txt` the cases have the names of the generator settings: `3op_speed_inv` is `three-inv`, `3op_nospeed_witbatch` is `three-batch-nospeed`, `step2` is `four`, `step3` is `six`, `step4` is `seven`.

## Limits

Outside `argent/` the scripts are written by hand, with a 43-byte statement. Every request reuses the case's one proof. The node runs have no competing traffic, and simnet does not check proof of work.
