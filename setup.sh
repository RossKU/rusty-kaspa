#!/usr/bin/env bash
# Clones the pinned upstream commits, applies patches/*, builds the grinder, the prover and the
# Kaspa one-transaction test. Safe to re-run: finished steps are skipped.
#
#   WORK=<dir>            checkouts and cargo target dirs (default ./work)
#   SKIP_KASPA_BUILD=1    do not pre-build the Kaspa test (verify_128.sh builds it on first use)
#   PROVER_CARGO, KASPA_CARGO, KASPA_CARGO_FLAGS   cargo commands (see lib/common.sh)
set -euo pipefail
source "$(dirname "$0")/lib/common.sh"
mkdir -p "$WORK" "$OUT/logs"

# ---------------------------------------------------------------- 0. tools
for t in git cc python3 sha256sum; do command -v "$t" >/dev/null || die "missing tool: $t"; done
command -v cargo >/dev/null || die "cargo not found: install rustup (https://rustup.rs), then re-run"
if command -v rustup >/dev/null 2>&1; then
  log "rustup: installing toolchains nightly-2026-01-15 (prover) and 1.95.0 (Kaspa) if missing"
  rustup toolchain install nightly-2026-01-15 --profile minimal >/dev/null
  rustup toolchain install 1.95.0 --profile minimal >/dev/null
else
  log "rustup not found: using '$(command -v cargo)' as is (needs nightly features; see README)"
fi

# ---------------------------------------------------------------- 1. sources
checkout() {  # dir url rev patchdir [branch]
  local dir=$1 url=$2 rev=$3 pd=$4 branch=${5:-}
  local repo="$WORK/$dir" sum=none
  if [ -n "$pd" ]; then sum=$(cat "$PKG/patches/$pd"/*.patch | sha256sum | cut -c1-16); fi
  if [ -f "$repo/.pkg-state" ] && [ "$(cat "$repo/.pkg-state")" = "$rev $sum" ]; then
    log "$dir: up to date ($(git -C "$repo" log --oneline -1))"; return
  fi
  if [ ! -d "$repo/.git" ]; then
    log "$dir: cloning $url"
    git clone --filter=blob:none --no-checkout ${branch:+--branch "$branch"} "$url" "$repo"
  fi
  git -C "$repo" am --abort >/dev/null 2>&1 || true
  git -C "$repo" cat-file -e "$rev^{commit}" 2>/dev/null || git -C "$repo" fetch --filter=blob:none origin "$rev"
  git -C "$repo" checkout -q -f -B pkg "$rev"
  if [ -n "$pd" ]; then
    git -C "$repo" -c user.name=pkg -c user.email=pkg@localhost am -q --3way "$PKG/patches/$pd"/*.patch
  fi
  echo "$rev $sum" > "$repo/.pkg-state"
  log "$dir: $(git -C "$repo" log --oneline -1)"
}
checkout stwo          "$STWO_URL"          "$STWO_REV"          stwo
checkout stwo-cairo    "$STWO_CAIRO_URL"    "$STWO_CAIRO_REV"    stwo-cairo
checkout stwo-circuits "$STWO_CIRCUITS_URL" "$STWO_CIRCUITS_REV" stwo-circuits
checkout rusty-kaspa   "$KASPA_URL"         "$KASPA_REV"         ""  "$KASPA_BRANCH"
head=$(git -C "$WORK/rusty-kaspa" ls-remote origin "refs/heads/$KASPA_BRANCH" 2>/dev/null | cut -f1 || true)
if [ -n "$head" ] && [ "$head" != "$KASPA_REV" ]; then
  log "note: $KASPA_BRANCH has moved to $head; this package stays on the pinned $KASPA_REV"
fi

# ---------------------------------------------------------------- 2. grinder
mkdir -p "$GRIND_BUILD"
cp "$GRIND_DIR/grind64.cl" "$GRIND_BUILD/"
cc -O3 -o "$GRIND_BUILD/grind64-cpu" -DNO_OPENCL "$GRIND_DIR/grind64.c" -lpthread
if cc -O3 -o "$GRIND_BUILD/grind64" "$GRIND_DIR/grind64.c" -lOpenCL -lpthread 2>"$OUT/logs/grinder_build.log"; then
  log "grinder: built OpenCL + CPU binaries in $GRIND_BUILD"
  "$GRIND_BUILD/grind64" list || true
else
  log "grinder: OpenCL build failed (see $OUT/logs/grinder_build.log; install ocl-icd-opencl-dev opencl-headers); CPU grinder only"
  rm -f "$GRIND_BUILD/grind64"
fi

# ---------------------------------------------------------------- 3. prover
log "building the prover (stwo-circuits recursion-chain, M31^6); log: $OUT/logs/build_prover.log"
( cd "$WORK/stwo-circuits" && CARGO_TARGET_DIR="$CARGO_TARGET_DIR_PROVER" \
    $PROVER_CARGO build --release -p recursion-chain --features m31_6 ) > "$OUT/logs/build_prover.log" 2>&1 \
  || { tail -30 "$OUT/logs/build_prover.log"; die "prover build failed"; }
test -x "$CARGO_TARGET_DIR_PROVER/release/recursion-chain" || die "prover binary missing"
log "prover: $CARGO_TARGET_DIR_PROVER/release/recursion-chain"

# ---------------------------------------------------------------- 4. Kaspa test
if [ "${SKIP_KASPA_BUILD:-0}" != 1 ]; then
  log "building the Kaspa one-transaction test (kaspa-txscript); log: $OUT/logs/build_kaspa.log"
  ( cd "$WORK/rusty-kaspa" && CARGO_TARGET_DIR="$CARGO_TARGET_DIR_KASPA" \
      $KASPA_CARGO test --release $KASPA_CARGO_FLAGS -p kaspa-txscript --test stwo_cairo_verifier --no-run ) \
    > "$OUT/logs/build_kaspa.log" 2>&1 || { tail -30 "$OUT/logs/build_kaspa.log"; die "Kaspa test build failed"; }
  log "Kaspa test built"
fi
log "setup done. Next: ./run_128.sh"
