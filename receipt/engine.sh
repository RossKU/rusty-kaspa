#!/bin/bash
# Verify-only, verify + receipt and consumer transactions in the script engine, with the refusals. usage: engine.sh [TAG]
set -e
source "$(dirname "$0")/env.sh"
cd "$RK"
cargo $TOOLCHAIN test --release $CARGO_FLAGS -p kaspa-txscript --test stwo_cairo_verifier --no-run
T=$(newest stwo_cairo_verifier); cd crypto/txscript
fail=0
while IFS='|' read -r tag proof k envs; do
  [ -z "$1" ] || [ "$1" = "$tag-$proof" ] || continue
  log=$OUT/engine_$tag-$proof.log
  rc=0; env STWO_VECTOR=1 STWO_V2=1 STWO_V3=1 $envs STWO_PROOF_JSON="$R/proofs/$proof.json" ONETX_KS=$k "$T" receipt_measure --exact --nocapture > "$log" 2>&1 < /dev/null || rc=$?
  grep -E '^RCPT (verify only|A|At)( verify \+ receipt)?[: ].*tx_bytes' "$log" | sed "s/^/$tag $proof /" || true
  echo "$tag $proof exit $rc, $(grep -c '^RCPT-NEG' "$log") refusals"; [ $rc = 0 ] || fail=1
done < "$R/cases.txt"
exit $fail
