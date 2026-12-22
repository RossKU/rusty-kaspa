#!/bin/bash
# The service with its slot, receipt and application compiled from Argent, in the script engine. usage: argent.sh [TAG]
set -e
source "$(dirname "$0")/env.sh"
AGX_TARGET=${AGX_TARGET:-$R/argent/tool/target}
(cd "$R/argent/tool" && CARGO_TARGET_DIR=$AGX_TARGET cargo $TOOLCHAIN build --release --locked $CARGO_FLAGS)
cd "$RK"
cargo $TOOLCHAIN test --release $CARGO_FLAGS -p kaspa-txscript --test stwo_cairo_verifier --no-run
T=$(newest stwo_cairo_verifier); cd crypto/txscript
fail=0
while IFS='|' read -r tag proof k envs; do
  [ -z "$1" ] || [ "$1" = "$tag-$proof" ] || continue
  log=$OUT/argent_$tag-$proof.log
  rc=0; env STWO_VECTOR=1 STWO_V2=1 STWO_V3=1 $envs STWO_PROOF_JSON="$R/proofs/$proof.json" ONETX_KS=$k AGX="$AGX_TARGET/release/agx" AGX_SRC="$R/argent" \
    "$T" argent_measure --nocapture > "$log" 2>&1 < /dev/null || rc=$?
  grep -E '^RCPT argent (B|Bt|A|At) verify \+ receipt:' "$log" | sed "s/^/$tag $proof /" || true
  echo "$tag $proof exit $rc, $(grep -c '^ARG-NEG' "$log") refusals"; [ $rc = 0 ] || fail=1
done < "$R/argent/cases.txt"
exit $fail
