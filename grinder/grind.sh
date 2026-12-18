#!/bin/sh
# Called by the Stwo prover as `$STWO_GRIND_CMD <digest hex> <bits>` (stdout must carry `nonce=<u64>`).
# Runs the grinder binary in $GRIND_BIN and appends its progress messages to $GRIND_LOG.
exec "${GRIND_BIN:?GRIND_BIN not set}" solve "$1" "$2" 2>>"${GRIND_LOG:-/dev/stderr}"
