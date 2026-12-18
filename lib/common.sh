# Shared settings for setup.sh, run_128.sh and verify_128.sh (sourced, not executed).
PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK:-$PKG/work}"                 # source checkouts
OUT="${OUT:-$PKG/out}"                    # proofs, logs, results
export CARGO_TARGET_DIR_PROVER="${CARGO_TARGET_DIR_PROVER:-$WORK/target-prover}"
export CARGO_TARGET_DIR_KASPA="${CARGO_TARGET_DIR_KASPA:-$WORK/target-kaspa}"

# Pinned upstream commits.
STWO_URL=https://github.com/starkware-libs/stwo.git
STWO_REV=7b211edde786775016ef3eecb837a6240d8fe792
STWO_CAIRO_URL=https://github.com/starkware-libs/stwo-cairo.git
STWO_CAIRO_REV=82f21252a68ec006d73e299f5bf1ce6d4db0ee78
STWO_CIRCUITS_URL=https://github.com/starkware-libs/stwo-circuits.git
STWO_CIRCUITS_REV=4d8a7a062f7465f6244a7ab8ac40d515377fe6f8
KASPA_URL=https://github.com/RossKU/rusty-kaspa.git
KASPA_BRANCH=stwo-vector-opcodes
KASPA_REV=6bdd762ac148e4ba04244bf5fe5eee0cf24354cd

# Toolchains. stwo and stwo-circuits pin nightly-2026-01-15 in rust-toolchain.toml (rustup picks it
# up automatically); the Kaspa crates need Rust >= 1.95.
PROVER_CARGO="${PROVER_CARGO:-cargo}"
if [ -z "${KASPA_CARGO:-}" ]; then
  if command -v rustup >/dev/null 2>&1; then KASPA_CARGO="cargo +1.95.0"; else KASPA_CARGO="cargo"; fi
fi
KASPA_CARGO_FLAGS="${KASPA_CARGO_FLAGS:-}"

GRIND_DIR="$PKG/grinder"
GRIND_BUILD="$GRIND_DIR/build"

log() { echo "[$(date '+%F %T')] $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
free_gb() { df -Pk "$1" 2>/dev/null | awk 'NR==2 {printf "%d", $4/1048576}'; }
mem_avail_gb() { awk '/MemAvailable/ {printf "%d", $2/1048576}' /proc/meminfo; }
mem_total_gb() { awk '/MemTotal/ {printf "%d", $2/1048576}' /proc/meminfo; }
swap_free_gb() { awk '/SwapFree/ {printf "%d", $2/1048576}' /proc/meminfo; }
