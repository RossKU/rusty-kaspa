# TOOLCHAIN=+1.95.0 selects a toolchain, CARGO_FLAGS adds cargo flags.
R=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd); RK=$(dirname "$R")
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$RK/target}
OUT=${OUT:-$R/out}; mkdir -p "$OUT"
newest() { ls -t "$CARGO_TARGET_DIR/release/deps/$1"-* | grep -v '\.d$' | head -1; }
