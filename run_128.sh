#!/usr/bin/env bash
# Proves the recursion chain (all layers over M31^6) and exports the final layer for Kaspa.
# Re-running the same command after a crash resumes: finished layers are loaded from
# $OUT/proofs and an interrupted proof-of-work search continues from $OUT/grind-state.
#
#   CHAIN       layer configs b<log blowup>q<queries>f<fold step>p<query pow bits>, base layer first
#               (default b5q47f4p30,b7q24f4p47)
#   RPOW        per-round pow bits of the final layer: oods,batch[,fold1,...] (default 0,8)
#   BASE        base statement blake:N (default blake:4)
#   GRINDER     auto | opencl | cpu | stwo  (default auto: OpenCL if a device passes the self-test,
#               else the CPU grinder; stwo = the prover's built-in CPU grinder, no checkpoints)
#   GRIND_PLATFORM, GRIND_DEVICE, GRIND_DEVICE_TYPE   OpenCL device selection (grinder/grind64.c)
#   STWO_GRIND_MIN_BITS   pow checks of at least this many bits go to the grinder (default 24)
#   MEM_MODE    auto | ram | disk (default auto: disk when RAM + free swap is below the estimate)
#   SSD_DIR     directory for file-backed memory in disk mode (default $OUT/alloc)
#   SSD_MMAP_MB allocations of at least this many MiB are file-backed in disk mode (default 64)
#   MIN_FREE_GB stop the prover when free space on $OUT or $SSD_DIR falls below this (default 5)
#   FORCE=1     start even when the memory/disk check fails
#   OUT, WORK   output and checkout directories (defaults ./out, ./work)
set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
CHAIN="${CHAIN:-b5q47f4p30,b7q24f4p47}"
RPOW="${RPOW-0,8}"
BASE="${BASE:-blake:4}"
PROVER="$CARGO_TARGET_DIR_PROVER/release/recursion-chain"
[ -x "$PROVER" ] || die "prover not built: run ./setup.sh first"
mkdir -p "$OUT/logs" "$OUT/proofs" "$OUT/grind-state"
RUNLOG="$OUT/logs/run_128.log"
exec > >(tee -a "$RUNLOG") 2>&1
log "==== run_128.sh CHAIN=$CHAIN RPOW=$RPOW BASE=$BASE OUT=$OUT"

# ---------------------------------------------------------------- 1. grinder
GRINDER="${GRINDER:-auto}"
selftest() {  # binary [env...]: known 22-bit vector
  local got; got=$(env "${@:2}" "$1" check zero 22 2>>"$OUT/logs/grind_selftest.log" | sed -n 's/^nonce=//p')
  [ "$got" = 4295582345 ]
}
if [ "$GRINDER" = auto ]; then
  if [ -x "$GRIND_BUILD/grind64" ] && selftest "$GRIND_BUILD/grind64"; then GRINDER=opencl; else GRINDER=cpu; fi
fi
case "$GRINDER" in
  opencl) GRIND_BIN="$GRIND_BUILD/grind64"; selftest "$GRIND_BIN" || die "OpenCL grinder self-test failed (see $OUT/logs/grind_selftest.log)";;
  cpu)    GRIND_BIN="$GRIND_BUILD/grind64-cpu"; selftest "$GRIND_BIN" || die "CPU grinder self-test failed";;
  stwo)   GRIND_BIN="";;
  *)      die "GRINDER must be auto, opencl, cpu or stwo";;
esac
if [ -n "$GRIND_BIN" ]; then
  timeout 180 "$GRIND_BIN" rate 10 > "$OUT/grind_rate.txt" 2>&1 || log "grinder rate measurement did not finish (continuing)"
  cat "$OUT/grind_rate.txt"
  export GRIND_BIN GRIND_LOG="$OUT/logs/grind.log" GRIND_STATE_DIR="$OUT/grind-state"
  export STWO_GRIND_CMD="$GRIND_DIR/grind.sh" STWO_GRIND_MIN_BITS="${STWO_GRIND_MIN_BITS:-24}"
  log "grinder: $GRINDER ($GRIND_BIN), pow checks >= $STWO_GRIND_MIN_BITS bits, progress in $GRIND_LOG"
else
  unset STWO_GRIND_CMD || true
  log "grinder: built-in CPU grinder of the prover (no checkpoints)"
fi

# ---------------------------------------------------------------- 2. memory / disk check
# Prover memory model (measured on smaller runs): ~2.3 GB * 2^(b-1) * 2^(L-20) * 352/407 for the M31^6
# circuit, times 1.7 headroom; the final layer is L20 for a b5 q47 inner layer (L18-19 for small tests).
FINAL="${CHAIN##*,}"
FB=$(echo "$FINAL" | sed -n 's/.*b\([0-9]*\).*/\1/p')
FL="${FINAL_LOG_SIZE:-20}"
NEED_GB=$(python3 -c "print(max(4, round(2.3 * 2**($FB-1) * 2**($FL-20) * 352/407 * 1.7)))")
AVAIL_GB=$(( $(mem_avail_gb) + $(swap_free_gb) ))
MEM_MODE="${MEM_MODE:-auto}"
if [ "$MEM_MODE" = auto ]; then
  if [ "$AVAIL_GB" -ge "$NEED_GB" ]; then MEM_MODE=ram; else MEM_MODE=disk; fi
fi
log "memory: final layer b$FB L$FL needs about $NEED_GB GB; RAM total $(mem_total_gb) GB, available+swap $AVAIL_GB GB -> mode $MEM_MODE"
WATCH_DIRS=("$OUT")
if [ "$MEM_MODE" = disk ]; then
  export SSD_DIR="${SSD_DIR:-$OUT/alloc}" SSD_MMAP_MB="${SSD_MMAP_MB:-64}"
  mkdir -p "$SSD_DIR"
  rm -f "$SSD_DIR"/alloc_* 2>/dev/null || true
  FREE=$(free_gb "$SSD_DIR")
  log "disk mode: file-backed allocations >= $SSD_MMAP_MB MiB in $SSD_DIR ($FREE GB free, need about $NEED_GB GB + 20 GB margin)"
  if [ "$FREE" -lt $((NEED_GB + 20)) ] && [ "${FORCE:-0}" != 1 ]; then
    die "not enough free disk in $SSD_DIR: $FREE GB < $((NEED_GB + 20)) GB (set SSD_DIR to a bigger disk, or FORCE=1)"
  fi
  WATCH_DIRS+=("$SSD_DIR")
else
  unset SSD_DIR SSD_MMAP_MB || true
  if [ "$AVAIL_GB" -lt "$NEED_GB" ] && [ "${FORCE:-0}" != 1 ]; then
    die "MEM_MODE=ram but only $AVAIL_GB GB available (need about $NEED_GB GB); use MEM_MODE=disk or FORCE=1"
  fi
fi
[ "$(free_gb "$OUT")" -ge 5 ] || die "less than 5 GB free in $OUT"

# ---------------------------------------------------------------- 3. prove
# Stale grinders of an earlier crashed run would compete for the device.
pkill -f "$GRIND_BUILD/grind64" 2>/dev/null || true
MIN_FREE_GB="${MIN_FREE_GB:-5}"
TIME=(); if [ -x /usr/bin/time ]; then TIME=(/usr/bin/time -v); fi
log "proving; prover log: $OUT/chain.log, resources: $OUT/logs/resources.log"
echo "==== $(date '+%F %T') CHAIN=$CHAIN RPOW=$RPOW BASE=$BASE MEM_MODE=$MEM_MODE GRINDER=$GRINDER" >> "$OUT/chain.log"
set +e
CHAIN="$CHAIN" RPOW="$RPOW" BASE="$BASE" PROOF_DIR="$OUT/proofs" EXPORT="$OUT/final.json.tmp" \
  LAYERS_JSON="$OUT/layers.json" setsid "${TIME[@]}" "$PROVER" >> "$OUT/chain.log" 2>&1 &
PID=$!
trap 'kill -- -$PID 2>/dev/null; pkill -f "$GRIND_BUILD/grind64" 2>/dev/null; exit 130' INT TERM
STOPPED=""
while kill -0 $PID 2>/dev/null; do
  rss=$(ps -o rss= -s $PID 2>/dev/null | awk '{s+=$1} END {printf "%d", s/1048576}')
  line="$(date '+%F %T') mem_avail=$(mem_avail_gb)GB swap_free=$(swap_free_gb)GB prover_rss=${rss:-0}GB"
  for d in "${WATCH_DIRS[@]}"; do
    f=$(free_gb "$d"); line+=" free($d)=${f}GB"
    if [ "$f" -lt "$MIN_FREE_GB" ] && [ -z "$STOPPED" ]; then
      STOPPED="free space in $d fell below $MIN_FREE_GB GB"
      kill -- -$PID 2>/dev/null; pkill -f "$GRIND_BUILD/grind64" 2>/dev/null
    fi
  done
  echo "$line" >> "$OUT/logs/resources.log"
  last=$(grep -E '^\[L[0-9]+\] (PROVE|RESUMED|native|in-circuit|exported|proving)' "$OUT/chain.log" | tail -1)
  [ -n "$last" ] && [ "$last" != "${prev:-}" ] && log "prover: $last" && prev="$last"
  for _ in $(seq 30); do kill -0 $PID 2>/dev/null || break; sleep 1; done
done
wait $PID; RC=$?
set -e
trap - INT TERM
[ -z "$STOPPED" ] || die "prover stopped: $STOPPED. Free space, then re-run this command to resume."
grep -E "Maximum resident|Elapsed \(wall" "$OUT/chain.log" | tail -2 || true
[ "$RC" = 0 ] || die "prover exited with status $RC (see $OUT/chain.log). Re-run this command to resume from the last finished layer."
mv "$OUT/final.json.tmp" "$OUT/final.json"
awk '/^==== /{n=NR} {l[NR]=$0} END {for (i=n; i<=NR; i++) print l[i]}' "$OUT/chain.log" | grep -E "^\[L[0-9]+\] (cfg=|PROVE|RESUMED|native|in-circuit|proof bytes|exported|pow >)" || true
log "final proof: $OUT/final.json ($(stat -c %s "$OUT/final.json") bytes); layers: $OUT/layers.json"
log "next: ./verify_128.sh"
