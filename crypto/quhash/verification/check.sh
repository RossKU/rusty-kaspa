#!/usr/bin/env bash
# Reruns the checks described in README.md. Results go to out/ in this directory, or to $QUHASH_OUT.
set -euo pipefail

usage() {
    cat >&2 <<'U'
Usage: check.sh [lean] [vectors] [extraction] [mutations]   (default: lean vectors)
  lean        build all proofs and audit their axioms                      Lean 4.36.0
  vectors     compare the Lean definitions with the Rust crates            + Rust, what RocksDB needs to build, Python 3
  extraction  extract queue.rs and wire.rs again, prove them equal to the definitions + Charon, Aeneas, see README.md
  mutations   change the definitions one error at a time                   + Python 3
U
    exit 2
}

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(git -C "$here" rev-parse --show-toplevel)
mkdir -p -- "${QUHASH_OUT:-$here/out}"
out=$(cd -- "${QUHASH_OUT:-$here/out}" && pwd -P)
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target}

# Copies the tracked files of the repository, so that patches never touch the checkout.
copy_repo() {
    rm -rf -- "$1"
    mkdir -p -- "$1"
    (cd -- "$repo" && git ls-files -z | tar --null --files-from=- --create) | tar --extract --directory "$1"
}

# same NAME FILE...: every file must equal the output of the Lean definitions.
same() {
    local name=$1 file
    shift
    for file in "$@"; do
        cmp -- "$file" "$out/$name-lean.txt"
        printf '%s: %s lines, identical\n' "${file##*/}" "$(wc -l < "$file")"
    done
}

# Runs a program of probes/ against the crates in the copy $1, with the dependency versions of the repository.
probe() {
    local tree=$1 name=$2
    shift 2
    cp -- "$tree/Cargo.lock" "$tree/crypto/quhash/verification/probes/$name/"
    cargo run --quiet --release --manifest-path "$tree/crypto/quhash/verification/probes/$name/Cargo.toml" -- "$@" 2> "$out/cargo.log" ||
        { cat -- "$out/cargo.log" >&2; return 1; }
}

check_lean() {
    cd -- "$here"
    lake build
    lake env lean -DwarningAsError=true Audit.lean
}

check_vectors() {
    cd -- "$here"
    lake build queue-vectors store-vectors import-vectors
    for name in queue store import; do ".lake/build/bin/$name-vectors" > "$out/$name-lean.txt"; done
    .lake/build/bin/import-vectors json > "$out/test-vectors-lean.json"
    rm -f -- "$out/import-rust.txt" "$out/test-vectors-rust.json"
    copy_repo "$out/rust"
    patch --quiet --strip=1 --directory "$out/rust" < "$here/probes/import-trace.patch"
    probe "$out/rust" queue > "$out/queue-rust.txt"
    same queue "$out/queue-rust.txt"
    probe "$out/rust" store > "$out/store-rocksdb.txt"
    probe "$out/rust" store mem > "$out/store-memory.txt"
    same store "$out/store-rocksdb.txt" "$out/store-memory.txt"
    (
        cd -- "$out/rust"
        export CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=false
        export IMPORT_VECTORS="$out/import-rust.txt" TEST_VECTORS="$out/test-vectors-rust.json"
        cargo test --quiet --release -p kaspa-consensus --lib quhash_import::trace \
            > "$out/cargo.log" 2>&1 || { cat -- "$out/cargo.log" >&2; exit 1; }
    )
    same import "$out/import-rust.txt"
    for side in rust lean; do cmp -- test-vectors.json "$out/test-vectors-$side.json"; done
    python3 test-vectors.py
}

check_extraction() {
    local tools=${AENEAS_HOME:-${XDG_CACHE_HOME:-$HOME/.cache}/kaspa-field-tower/aeneas-6aaefc2} x="$out/extraction" lean
    [[ -x $tools/bin/charon && -s $tools/leanpath ]] || { printf 'No Charon and Aeneas in %s, see README.md.\n' "$tools" >&2; exit 1; }
    lean="$tools/lean-4.36.0-linux/bin/lean"
    if [[ -d $tools/rustup ]]; then export RUSTUP_HOME="$tools/rustup"; fi
    cd -- "$here"
    lake build QuHash.Bytes queue-vectors
    ".lake/build/bin/queue-vectors" > "$out/queue-lean.txt"

    # The copy with the outlined helpers behaves like the original.
    copy_repo "$out/outlined"
    cat -- "$here"/aeneas/{queue,wire}-outline.patch | patch --quiet --strip=1 --directory "$out/outlined"
    probe "$out/outlined" queue > "$out/queue-outlined.txt"
    same queue "$out/queue-outlined.txt"

    rm -rf -- "$x"
    mkdir -p -- "$x/QuHashRust"
    (
        cd -- "$out/outlined/crypto/quhash"
        args=()
        for f in queue::_::{new,apply} _::initial wire::{encode_metadata,open_cursor,encode_link,open_link} \
            wire::decoder::_::{new,complete,remaining_bytes,read}; do args+=(--start-from "crate::$f"); done
        args+=(--start-from '{impl core::default::Default for crate::wire::decoder::FrameDecoder}::default')
        for f in crate::wire::{metadata_bytes,read_metadata,link_bytes,read_link,decoder::read_events} \
            hashbrown blake2b_simd kaspa_hashes zerocopy; do args+=(--opaque "$f"); done
        PATH="$tools/bin:$PATH" CARGO_TARGET_DIR="$x/target" charon cargo --preset=aeneas "${args[@]}" \
            --dest-file "$x/QuHashRust.llbc" -- --no-default-features --lib
    ) > "$x/charon.log" 2>&1 || { cat -- "$x/charon.log" >&2; exit 1; }
    "$tools/bin/aeneas" -backend lean -split-files -use-lean-modules false -no-progress-bar \
        -dest "$x/QuHashRust" "$x/QuHashRust.llbc" > "$x/aeneas.log" 2>&1 || { cat -- "$x/aeneas.log" >&2; exit 1; }
    python3 "$here/aeneas/patch_generated.py" "$x/QuHashRust/Funs.lean"
    cp -- "$here"/aeneas/QuHashRust/*.lean "$x/QuHashRust/"

    cd -- "$x"
    LEAN_PATH="$x:$here/.lake/build/lib/lean:$(< "$tools/leanpath")"
    export LEAN_PATH
    for module in TypesExternal Types FunsExternal Funs Hash Queue Pop Apply Main Wire Decoder Stream; do
        "$lean" -o "QuHashRust/$module.olean" "QuHashRust/$module.lean"
    done
    "$lean" -DwarningAsError=true "$here/aeneas/Audit.lean"
}

for step in "${@:-lean vectors}"; do
    for s in $step; do
        case $s in lean | vectors | extraction | mutations) ;; *) usage ;; esac
    done
done
for step in ${*:-lean vectors}; do
    printf '== %s\n' "$step"
    case $step in
        mutations) python3 "$here/mutate.py" "$out/mutants" ;;
        *) "check_$step" ;;
    esac
done
