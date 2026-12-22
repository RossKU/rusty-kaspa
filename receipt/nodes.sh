#!/bin/bash
# The service on two kaspad nodes in a private simnet on 127.0.0.1. Linux. usage: nodes.sh a|b|c|d|e6|e7 ...
set -e
source "$(dirname "$0")/env.sh"
cd "$RK"
cargo $TOOLCHAIN build --release $CARGO_FLAGS --bin kaspad
cargo $TOOLCHAIN test --release $CARGO_FLAGS -p kaspa-testing-integration --test receipt_node --no-run
KASPAD=$CARGO_TARGET_DIR/release/kaspad; T=$(newest receipt_node); BASE=${PORT:-27100}
cd crypto/txscript
start() { # name p2p rpc peer...
  local n=$1 p=$2 r=$3; shift 3
  env $NODE_ENV "$KASPAD" --simnet --appdir "$D/$n" --logdir "$D/$n/logs" --listen=127.0.0.1:$p --rpclisten=127.0.0.1:$r "$@" \
    --nodnsseed --disable-upnp --utxoindex --unsaferpc --enable-unsynced-mining --ram-scale=0.3 --yes > "$OUT/node_${TAG}_$n.log" 2>&1 < /dev/null &
  PIDS="$PIDS $!"
}
PIDS=; trap '[ -z "$PIDS" ] || kill $PIDS 2>/dev/null || true' EXIT
for TAG in "$@"; do
  case $TAG in
    a) P=conj96 K=10 TRIM=0 E="STWO_OPS3=1 STWO_OPS3_INV=batch STWO_NO_WORD_KERNELS=1";;
    b) P=conj96 K=10 TRIM=0 E="STWO_OPS3=1 STWO_OPS3_INV=batch";;
    c) P=proven96 K=17 TRIM=0 E="STWO_OPS3=1 STWO_OPS3_INV=batch";;
    d) P=proven110 K=23 TRIM=1 E="STWO_ABL=fold,merkle,reduce";;
    e6) P=proven128 K=24 TRIM=0 E="STWO_ABL=reduce";;
    e7) P=proven128 K=24 TRIM=0 E="STWO_ABL=";;
    *) echo "unknown case $TAG"; exit 2;;
  esac
  NODE_ENV=; [ $TAG != a ] || NODE_ENV=STWO_NO_WORD_KERNELS=1
  D=$(mktemp -d "$OUT/chain_$TAG.XXXXXX"); PIDS=
  start a $BASE $((BASE+1)) --outpeers=0 --maxinpeers=2; sleep 5
  start b $((BASE+10)) $((BASE+11)) --connect=127.0.0.1:$BASE; sleep 25
  rc=0; env STWO_VECTOR=1 STWO_V2=1 STWO_V3=1 $E STWO_PROOF_JSON="$R/proofs/$P.json" RN_K=$K RN_TRIM=$TRIM RN_CASE=$TAG RN_A=$((BASE+1)) RN_B=$((BASE+11)) \
    "$T" receipt_on_nodes --ignored --exact --nocapture > "$OUT/nodes_$TAG.log" 2>&1 < /dev/null || rc=$?
  kill $PIDS; wait $PIDS 2>/dev/null || true; PIDS=; rm -r "$D"
  grep "ALL PASSED" "$OUT/nodes_$TAG.log" || { echo "case $TAG failed, exit $rc: $OUT/nodes_$TAG.log"; exit 1; }
done
