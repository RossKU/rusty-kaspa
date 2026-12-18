#!/usr/bin/env python3
# Soundness calculator for Stwo proofs (circle FRI), round by round.
# Proven bits: S-two whitepaper, ePrint 2026/532 (Thm 15, Thm 19, Thm 22, Table 4), which uses the
# Johnson-regime proximity gaps of Ben-Sasson, Carmon, Habock, Kopparty, Saraf, ePrint 2025/2055.
# Conjectured bits: each query counted as log2(blowup) bits (ethSTARK documentation, ePrint 2021/582).
# Usage: python3 soundness.py            table of the explainer rows
#        python3 soundness.py --help     custom parameters
import argparse
import math

P = 2**31 - 1
LOG_P = math.log2(P)

# Circuit-AIR constants of the stwo-circuits verifier circuit (conservative estimates, not from a paper):
LOGUP_R = 8          # longest relation tuple r (wp Thm 15, logUp round)
COMP_SUM = 4 * 400   # 2 + max_t(k_t + r_t + s_t), rounded up (wp Thm 15, composition round)
AIR_DEG = 3          # deg(A) (wp Thm 15, OODS round)


def logup_sum(L, inter_ext):
    # k_in + k_out + sum_t (r_t + s_t) N_t, scaled from <= 2^27 at L=20 with 38 interaction columns
    return 2.0**27 * 2.0**(L - 20) * inter_ext / 38


def pow_bits(z, rule):
    # Grinding z bits before a challenge divides that round's error by the expected work (wp 5.4, ethSTARK eq. 19)
    if z <= 0:
        return 0.0
    if rule == "nominal":
        return float(z)
    if rule == "stwo":  # Stwo check: >= z trailing zeros of the u128 of the first 4 hash words reduced mod P
        def p_hit(n):
            if n <= 0:
                return 1.0
            if n <= 30:
                return (3 + 2 * (-(-P // 2**n) - 1)) / 2**32
            if n <= 32:
                return 3 / 2**32
            return 3 / 2**32 * p_hit(n - 32)
        return -math.log2(p_hit(z))
    if rule == "m31_6":  # two-word check (word 0 uniform mod P): n - 1 bits from 32 up
        return z - 1 if z >= 32 else z - 0.32 * (z >= 30)
    raise ValueError(rule)


def rounds(c, m):
    L, b, fold = c["L"], c["b"], c["fold"]
    log_f = c.get("field_bits") or c["e"] * LOG_P
    log_fl = c.get("logup_field_bits") or log_f
    pre, trace, inter_ext, prev_ext = c["cols"]
    el = c.get("ext_cols", 4)                       # M31 columns per extension-field column
    n_batch = pre + trace + el * (inter_ext + 2) + el * prev_ext   # functions batched into the DEEP quotient
    rho = 2.0**-b
    sr = math.sqrt(rho)
    alpha = sr * (1 + 1 / (2 * m))                  # 1 - theta, theta = 1 - sqrt(rho)(1 + 1/2m), m >= 3 (wp 4.3)
    ell = (alpha - rho) / (alpha**2 - rho)          # Johnson list size (wp eq. 53)
    lgs = (m + 0.5) / sr                            # Guruswami-Sudan list size (wp eq. 73)
    g = lgs * (2 * lgs**4 * rho / 3 + 1)            # BCHKS25 Thm 1.5 exceptional set per |D| (wp Thm 19)
    z = c.get("rpow", {})
    rule = c["pow_rule"]
    pw = lambda k: pow_bits(z.get(k, 0), rule)
    r = {}
    r["logUp"] = log_fl - math.log2(ell * LOGUP_R * logup_sum(L, inter_ext)) + pow_bits(c["zint"], rule)  # wp Thm 15
    r["comp"] = log_fl - math.log2(ell * COMP_SUM) + pw("comp")                       # wp Thm 15
    r["OODS"] = log_f - math.log2(ell * (1 + AIR_DEG * 2.0**L)) + pw("oods")          # wp Thm 15
    r["batch"] = log_f - math.log2((n_batch - 1) * g) - (L + b) + pw("batch")         # wp Thm 19, BCHKS25 Thm 4.2 (curve degree M-1)
    folds = z.get("folds", [])
    d, deg, k = L + b - 1, L, 0
    while deg > 0:                                  # |S_k| = N rho^-1 2^-(k+1), step s folds as a degree-(2^s-1) curve
        s = min(fold, deg)
        zf = folds[k] if k < len(folds) else 0
        r[f"fold{k}"] = log_f - math.log2(((1 << s) - 1) * 3 * g) - d + pow_bits(zf, rule)  # wp Thm 19
        d, deg, k = d - s, deg - s, k + 1
    r["query"] = c["q"] * -math.log2(alpha) + pow_bits(c["zq"], rule)                 # wp Thm 19, alpha^q
    return r


def proven(c):
    # Non-interactive soundness = min over rounds (wp Thm 22, (1 + R/T) factor < 1 bit dropped); best m >= 3
    best = None
    for m in range(3, 41):
        r = rounds(c, m)
        v = min(r.values())
        if best is None or v > best[0]:
            best = (v, m, r)
    return best


def conjectured(c):
    # ethSTARK conjecture: log2(blowup) bits per query plus query grinding
    return c["q"] * c["b"] + c["zq"]


def union(bits):
    # Recursion chain: errors of the layers add (union bound)
    return -math.log2(sum(2.0**-x for x in bits))


CIRCUIT = (45, 114, 38, 11)   # stwo-circuits verifier AIR: preprocessed, trace, interaction (ext), prev-row (ext)
XOR8 = (42, 104, 31, 10)      # same AIR without the 2^20 XOR-12 table
M31_6 = (42, 112, 31, 22)     # same AIR, M31^6 secure field, XOR-12 removed


def layer(L, b, q, zq, zint, cols=CIRCUIT, e=4, fold=4, rule="stwo", **rp):
    return dict(L=L, b=b, q=q, zq=zq, zint=zint, cols=cols, e=e, ext_cols=e, fold=fold, pow_rule=rule, rpow=rp)


ROWS = [
    # name, final layer, earlier recursion layers (for the chain bound), table value (bits, counted as)
    ("#1195 fixture", layer(21, 1, 70, 26, 20, fold=1, oods=16), [], (96, "conj")),
    ("blowup 128, q15", layer(20, 7, 15, 26, 20), [], (131, "conj")),
    ("final layer, per-round PoW", layer(20, 7, 22, 30, 20, oods=3, batch=30, folds=[26, 22, 18, 14, 10]), [],
     (99.23, "proven")),
    ("T108", layer(20, 7, 21, 41, 20, oods=11, batch=41, folds=[37, 33, 27, 23, 19]),
     [layer(21, 4, 45, 35, 24, comp=3, oods=15, batch=39, folds=[35, 30, 25, 21, 17, 10]),
      layer(20, 4, 43, 36, 23, comp=4, oods=15, batch=40, folds=[36, 31, 26, 22, 18])], (108.24, "proven")),
    ("XOR-8", layer(19, 7, 23, 38, 21, XOR8, comp=3, oods=13, batch=42, folds=[39, 35, 29, 25, 20]),
     [layer(21, 4, 45, 35, 24, XOR8, comp=3, oods=15, batch=39, folds=[35, 30, 25, 21, 17, 10]),
      layer(20, 6, 28, 37, 24, XOR8, comp=5, oods=16, batch=43, folds=[39, 35, 30, 25, 21])], (111.15, "proven")),
    ("M31^6 128", layer(20, 7, 25, 44, 0, M31_6, e=6, rule="m31_6", batch=3),
     [layer(20, 5, 47, 30, 0, M31_6, e=6, rule="m31_6")] * 2, (128, "proven")),
]
CHAIN_TABLE = {"T108": 107.88, "XOR-8": 110.53}


def params(c):
    rp = c.get("rpow", {})
    s = f"L{c['L']} b{c['b']} q{c['q']} f{c['fold']} pow{c['zq']} int{c['zint']} M31^{c['e']}"
    rr = [f"{k}{rp[k]}" for k in ("comp", "oods", "batch") if rp.get(k)]
    if rp.get("folds"):
        rr.append("folds " + "/".join(map(str, rp["folds"])))
    return s + (" | " + " ".join(rr) if rr else "")


def show(name, c, earlier=(), table=None):
    v, m, r = proven(c)
    folds = "/".join(f"{r[k]:.1f}" for k in r if k.startswith("fold"))
    print(f"{name}  [{params(c)}]  pow credit: {c['pow_rule']}")
    print(f"   logUp {r['logUp']:.2f}  comp {r['comp']:.2f}  OODS {r['OODS']:.2f}  batch {r['batch']:.2f}  "
          f"folds {folds}  query {r['query']:.2f}")
    line = f"   proven {v:.2f} (m={m}, limited by {min(r, key=r.get)})  conjectured {conjectured(c)}"
    if earlier:
        layers = [proven(x)[0] for x in earlier]
        line += f"  | earlier layers {' / '.join(f'{x:.2f}' for x in layers)}, chain (union bound) {union(layers + [v]):.2f}"
    print(line)
    if table:
        tv, kind = table
        got = v if kind == "proven" else conjectured(c)
        msg = f"   table: {tv} {kind}, delta {got - tv:+.2f}"
        if name in CHAIN_TABLE and earlier:
            msg += f"; chain table {CHAIN_TABLE[name]}, delta {union(layers + [v]) - CHAIN_TABLE[name]:+.2f}"
        print(msg)
    print()


def main():
    ap = argparse.ArgumentParser(description="Proven (Johnson regime) and conjectured bits of one Stwo proof.")
    ap.add_argument("--log-size", "-L", type=int, help="log2 of trace rows")
    ap.add_argument("--blowup", "-b", type=int, default=7, help="log2 of the blowup")
    ap.add_argument("--queries", "-q", type=int, default=21)
    ap.add_argument("--pow", type=int, default=26, help="query grinding bits")
    ap.add_argument("--interaction-pow", type=int, default=20)
    ap.add_argument("--round-pow", default="", help="comp,oods,batch,fold0,fold1,... grinding bits")
    ap.add_argument("--fold", type=int, default=4, help="FRI fold step")
    ap.add_argument("--degree", type=int, default=4, help="secure field = M31^degree")
    ap.add_argument("--field-bits", type=float, help="override log2 of the secure field size")
    ap.add_argument("--cols", default="45,114,38,11", help="preprocessed,trace,interaction(ext),prev-row(ext)")
    ap.add_argument("--pow-rule", default="stwo", choices=("stwo", "m31_6", "nominal"))
    a = ap.parse_args()
    if a.log_size is None:
        for name, c, earlier, table in ROWS:
            show(name, c, earlier, table)
        return
    rp = [int(x) for x in a.round_pow.split(",") if x != ""]
    rp += [0] * (3 - len(rp))
    c = layer(a.log_size, a.blowup, a.queries, a.pow, a.interaction_pow, tuple(int(x) for x in a.cols.split(",")),
              e=a.degree, fold=a.fold, rule=a.pow_rule, comp=rp[0], oods=rp[1], batch=rp[2], folds=rp[3:])
    c["field_bits"] = a.field_bits
    show("custom", c)


if __name__ == "__main__":
    main()
