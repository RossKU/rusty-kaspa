#!/usr/bin/env python3
"""Proven soundness of every layer of a recursion chain and of the whole chain (union bound).

Usage: python3 bits.py <layers.json> [min_bits]

layers.json is written by the prover (one entry per layer: log_trace_size, log_blowup, n_queries,
fold_step, pow_bits, round_pow_bits = [oods, batch, fold1, ...], secure_degree). Bits come from
soundness.py next to this file (S-two whitepaper round-by-round bounds, Johnson regime, best m).
Interaction pow is credited as 0 bits (conservative). Two AIR shapes are shown: the soundness.py
default and the measured M31^6 circuit shape (42 preprocessed, 112 trace, 31 interaction, 22 prev-row).
Exit status 0 iff the final layer and the chain both reach min_bits (default 128).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soundness as s  # noqa: E402

SHAPES = {"default": (45, 114, 38, 11), "measured": (42, 112, 31, 22)}


def layer_cfg(e, cols):
    rp = list(e.get("round_pow_bits") or [])
    rp += [0] * (2 - len(rp))
    d = e.get("secure_degree", 6)
    return s.layer(e["log_trace_size"], e["log_blowup"], e["n_queries"], e["pow_bits"], 0, cols, e=d,
                   fold=e.get("fold_step", 4), rule="m31_6" if d == 6 else "stwo",
                   comp=0, oods=rp[0], batch=rp[1], folds=rp[2:])


def main():
    layers = json.load(open(sys.argv[1]))
    need = float(sys.argv[2]) if len(sys.argv) > 2 else 128.0
    ok = True
    for shape, cols in SHAPES.items():
        bits = []
        print(f"AIR shape {shape} {cols}:")
        for e in layers:
            v, m, r = s.proven(layer_cfg(e, cols))
            bits.append(v)
            print(f"  L{e['layer']} {e['config']} rpow {e.get('round_pow_bits') or []} log_size {e['log_trace_size']}: "
                  f"proven {v:.2f} bits (m={m}, limited by {min(r, key=r.get)})")
        chain = s.union(bits)
        print(f"  final layer {bits[-1]:.2f} bits, chain of {len(bits)} layers (union bound) {chain:.2f} bits")
        ok = ok and bits[-1] >= need and chain >= need
    print(f"PROVEN BITS {'PASS' if ok else 'FAIL'} (need >= {need} for the final layer and the chain, both shapes)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
