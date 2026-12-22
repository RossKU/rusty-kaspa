# The service with its outer part compiled from Argent

The slot, the receipt and the application are written in Argent, after the [zk_dispatch example](https://github.com/michaelsutton/kaspa-stwo-covenant-poc/tree/experiments/zk-dispatch/examples/zk_dispatch), with its dynamic dispatch between receipt and application. The Stwo verifier is the generated raw script in a second input, which the slot pins with `bind_input`.

**410 bytes more than by hand in every case: +410 compute, +1,640 transient, storage unchanged (36,176). Every case still fits in one transaction.** Measured in the script engine on complete transactions with the real proofs; not run on nodes.

| Opcodes on #1195 | Bits | tx bytes | Compute | Transient | Left: compute / transient |
| --- | --- | ---: | ---: | ---: | ---: |
| Dot, Gather, BitProduct | 96 conjectured | 145,800 | 402,340 | 583,200 | 97,660 / 416,800 |
| the three + 31-bit speedup | 96 conjectured | 145,800 | 293,140 | 583,200 | 206,860 / 416,800 |
| the three + 31-bit speedup | 96.3 proven | 224,731 | 442,271 | 898,924 | 57,729 / 101,076 |
| + BatchInv, trimmed payload | 110.5 proven | 248,201 | 468,141 | 992,804 | 31,859 / 7,196 |
| + Fold, MerkleMultiVerify | 128.1 proven | 245,841 | 486,881 | 983,364 | 13,119 / 16,636 |
| + Reduce (all seven) | 128.1 proven | 241,102 | 483,542 | 964,408 | 16,458 / 35,592 |

The difference is against the hand-written service in the same two-input layout (`B` in the results). With the verifier in the slot's own input (`A`) every case fits as well, at +384 bytes; there the verifier is put in front of the compiled slot script after compilation. Without the trimming, 110.5 bits is over by 2,016 transient (by hand 376). The consumer transaction is 1,043 bytes, 1,773 compute and 4,172 transient.

## Where the 410 bytes come from

| Cause | Bytes |
| --- | ---: |
| receipt code as a witness, its template hash and the check | 218 |
| version and preprocessed root in the state and the receipt | 66 |
| entry selector, argument width checks, stack cleanup | 56 |
| empty dispatch statement | 24 |
| pinning the verifier input | 23 |
| output count, slot script, value, target | 22 |
| longer push header | 1 |

## Points to know

- **Exactly two outputs under the service ID** needs its own check. `emits` counts the outputs authorized by the slot's own input, so two slots of the service spent together over one payload would each issue a receipt for the same proof. `service.ag` has `require(OpCovOutputCount(self.cov_id) == 2)`; both slots then refuse.
- **The preprocessed root** in the slot state is copied into the receipt. The root that is checked is a constant in the verifier script; nothing compares the two, so whoever creates the service sets the matching one.
- **The raw verifier cannot be placed inside Argent source** at these revisions: builtin names come from a fixed list, and Silverscript's stack analysis refuses opcodes it does not model.

## Files

| Path | What |
| --- | --- |
| `service.ag`, `consumer.ag`, `claim.ag` | the measured version |
| `service_a.ag` | one-input layout |
| `*_lean.ag` | without version and preprocessed root |
| `sil/` | the Silverscript Argent generates |
| `tool/` | compiles the sources and returns scripts and signature-script pushes from Argent's runtime |
| `results/argent.txt`, `results/hand.txt` | every measurement and refusal; the hand-written service from the same test binary |

Revisions, as pinned by the example: Argent `86f1595`, Silverscript `388c95b` (michaelsutton fork), rusty-kaspa `8923e2f` for the compiler only. The transactions run on this branch's script engine. Other revisions give other byte counts.

Run: `receipt/argent.sh`, or one case with `receipt/argent.sh three-batch-conj96`. The compiler and the engine are built separately.
