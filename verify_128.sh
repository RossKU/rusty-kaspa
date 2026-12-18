#!/usr/bin/env bash
# Checks the result of run_128.sh: proven bits of the final layer and of the chain, then verifies
# $OUT/final.json in one Kaspa transaction (standalone and covenant forms) with the unchanged
# rusty-kaspa branch, including the tamper-rejection checks of those tests.
#
#   MIN_BITS   required proven bits (default 128)
#   PROOF      proof JSON to verify (default $OUT/final.json); LAYERS (default $OUT/layers.json)
set -uo pipefail
source "$(dirname "$0")/lib/common.sh"
PROOF="${PROOF:-$OUT/final.json}"
LAYERS="${LAYERS:-$OUT/layers.json}"
MIN_BITS="${MIN_BITS:-128}"
[ -s "$PROOF" ] || die "no proof at $PROOF (run ./run_128.sh)"
mkdir -p "$OUT/logs"
REPORT="$OUT/verify_report.txt"
exec > >(tee "$REPORT") 2>&1
FAIL=()

echo "== proof $PROOF: $(stat -c %s "$PROOF") bytes, sha256 $(sha256sum "$PROOF" | cut -c1-64)"
read -r L B Q P F IPOW DEG RP < <(python3 - "$PROOF" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1]))["config"]
rp = c.get("round_pow_bits") or []
print(c["log_trace_size"], c["log_blowup"], c["n_queries"], c["pow_bits"], c["fold_step"],
      c.get("interaction_pow_bits", 0), c.get("secure_degree", 4), ",".join(["0"] + [str(x) for x in rp] + (["0"] if not rp else [])))
EOF
)
echo "   field M31^$DEG, L$L, blowup 2^$B, $Q queries, fold step $F, query pow $P, interaction pow $IPOW,"
echo "   round pow (comp,oods,batch,folds...) = $RP"

# ---------------------------------------------------------------- 1. proven bits
echo
echo "== 1. proven bits (tools/soundness.py; interaction pow credited as 0)"
CMD=(python3 "$PKG/tools/soundness.py" -L "$L" -b "$B" -q "$Q" --pow "$P" --interaction-pow 0 --round-pow "$RP" --fold "$F" --degree "$DEG" --pow-rule m31_6)
echo "\$ ${CMD[*]/#$PKG\//}"
"${CMD[@]}"
FINAL_BITS=$("${CMD[@]}" | sed -n 's/.*proven \([0-9.]*\).*/\1/p')
if [ -s "$LAYERS" ]; then
  python3 "$PKG/tools/bits.py" "$LAYERS" "$MIN_BITS" || FAIL+=("proven bits < $MIN_BITS")
else
  echo "no $LAYERS: chain bound not computed"
  python3 -c "import sys; sys.exit(0 if $FINAL_BITS >= $MIN_BITS else 1)" || FAIL+=("proven bits < $MIN_BITS")
fi

# ---------------------------------------------------------------- 2. Kaspa, one transaction
cd "$WORK/rusty-kaspa" || die "no checkout at $WORK/rusty-kaspa (run ./setup.sh)"
kaspa_test() {  # name log [env...]
  local name=$1 logf=$2; shift 2
  env "$@" CARGO_TARGET_DIR="$CARGO_TARGET_DIR_KASPA" $KASPA_CARGO test --release $KASPA_CARGO_FLAGS \
    -p kaspa-txscript --test stwo_cairo_verifier "$name" -- --exact --nocapture --test-threads=1 > "$logf" 2>&1
}
echo
echo "== 2a. one-transaction verification (test onetx_measure, k = 0 and all $Q queries, with tampers)"
kaspa_test onetx_measure "$OUT/logs/kaspa_onetx_measure.log" STWO_PROOF_JSON="$PROOF" STWO_VECTOR=1 STWO_V2=1 STWO_V3=1 ONETX_KS="0,$Q"
RC1=$?
grep -E "^ONETX (layout|k=)" "$OUT/logs/kaspa_onetx_measure.log"
NT=$(grep -c "^ONETX tamper.*Err" "$OUT/logs/kaspa_onetx_measure.log"); NA=$(grep -c "^ONETX tamper.*Ok" "$OUT/logs/kaspa_onetx_measure.log")
echo "tampered transactions rejected: $NT, accepted: $NA"
grep -E "^test .* \.\.\. |test result" "$OUT/logs/kaspa_onetx_measure.log"
[ $RC1 = 0 ] && [ "$NA" = 0 ] && [ "$NT" -gt 0 ] || FAIL+=("onetx_measure (see $OUT/logs/kaspa_onetx_measure.log)")
LINE=$(grep -E "^ONETX k= *$Q " "$OUT/logs/kaspa_onetx_measure.log" | tail -1)
val() { echo "$LINE" | sed -n "s/.* $1= *\([0-9]*\).*/\1/p"; }
TXB=$(val tx_bytes); UNITS=$(val units); COMP=$(val compute); TRANS=$(val transient)

echo
echo "== 2b. covenant transaction (test onetx_covenant, with tampers and a foreign receipt script)"
# STWO_V2=1 makes both iterations of the test build the compact (v2) setup script, so the line labelled
# "v2=false" repeats the v2 transaction; the older setup form does not fit one transaction at this size.
kaspa_test onetx_covenant "$OUT/logs/kaspa_onetx_covenant.log" STWO_PROOF_JSON="$PROOF" STWO_V2=1
RC2=$?
grep -E "^COVENANT" "$OUT/logs/kaspa_onetx_covenant.log"
grep -E "^test .* \.\.\. |test result" "$OUT/logs/kaspa_onetx_covenant.log"
NCA=$(grep -E "^COVENANT (tamper|wrong)" "$OUT/logs/kaspa_onetx_covenant.log" | grep -vc "Err")
[ $RC2 = 0 ] && [ "$NCA" = 0 ] || FAIL+=("onetx_covenant (see $OUT/logs/kaspa_onetx_covenant.log)")
CLINE=$(grep -E "^COVENANT v2=true" "$OUT/logs/kaspa_onetx_covenant.log" | tail -1)
cval() { echo "$CLINE" | sed -n "s/.* $1=\([0-9]*\).*/\1/p"; }

# ---------------------------------------------------------------- 3. summary
CHAIN_BITS=$( [ -s "$LAYERS" ] && python3 "$PKG/tools/bits.py" "$LAYERS" "$MIN_BITS" | sed -n 's/.*union bound) \([0-9.]*\) bits/\1/p' | head -1)
fits() { [ -n "$COMP" ] && [ "$COMP" -le 500000 ] && [ "$TRANS" -le 1000000 ]; }
fits || FAIL+=("does not fit one transaction (compute ${COMP:-?} / 500000, transient ${TRANS:-?} / 1000000)")
echo
echo "== SUMMARY"
echo "proof JSON bytes:            $(stat -c %s "$PROOF")"
echo "final layer:                 M31^$DEG L$L b$B q$Q f$F pow $P round pow $RP"
echo "proven bits, final layer:    $FINAL_BITS"
echo "proven bits, chain:          ${CHAIN_BITS:-n/a}"
echo "one tx (k=$Q):               tx bytes $TXB, units $UNITS, charged compute $COMP (limit 500000), transient $TRANS (limit 1000000)"
echo "covenant tx (v2):            tx bytes $(cval tx_bytes), compute $(cval compute), transient $(cval transient)"
echo "fits one transaction:        $(fits && echo yes || echo NO)"
echo "tampers rejected:            one-tx $NT (accepted $NA), covenant all rejected: $([ "$NCA" = 0 ] && echo yes || echo NO)"
if [ ${#FAIL[@]} = 0 ]; then
  echo "RESULT: PASS"
else
  printf 'RESULT: FAIL: %s\n' "${FAIL[@]}"
  exit 1
fi
