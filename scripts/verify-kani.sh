#!/usr/bin/env bash
# Runs every Kani proof of the interpreter, one harness per invocation, with a
# pinned Kani version and a per-harness timeout. Exit code is non-zero if the
# installed Kani is not the pinned one, if any harness is not verified, or if a
# harness listed here no longer exists.
#
# The harness list is explicit on purpose: a proof that silently stops running
# is the failure mode this script exists to prevent. Adding a proof means
# adding it here.
#
# `total_cost_none_does_not_imply_cost_above_u64_max` is a `#[kani::should_panic]`
# harness: it verifies only while its assertion keeps failing, which pins the
# counterexample to the stronger (false) reading of the memory-cost bound.
#
# Usage: bash scripts/verify-kani.sh [harness-name-substring]
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

KANI_VERSION="0.69.0"
HARNESS_TIMEOUT="20m"
PACKAGE="repo-b-interpreter"

HARNESSES=(
  "gas::proofs::consume_is_atomic"
  "gas::proofs::remaining_never_exceeds_limit"
  "gas::proofs::max_forwardable_retains_one_64th"
  "memory::proofs::total_cost_is_exact"
  "memory::proofs::total_cost_none_iff_unrepresentable"
  "memory::proofs::total_cost_none_does_not_imply_cost_above_u64_max"
  "memory::proofs::representable_costs_are_prefix_closed"
  "memory::proofs::total_cost_is_monotone_bounded"
  "memory::proofs::expand_charges_exact_delta"
)

if ! command -v cargo-kani >/dev/null 2>&1; then
  echo "verify-kani: cargo-kani not found (cargo install --locked kani-verifier --version $KANI_VERSION && cargo kani setup)" >&2
  exit 2
fi

# No early `exit` in awk: closing the pipe early makes cargo-kani panic on
# EPIPE, and `pipefail` turns that into a failed version check.
installed=$(cargo kani --version 2>/dev/null | awk '/Kani Rust Verifier/ && !seen {print $4; seen = 1}')
if [ "$installed" != "$KANI_VERSION" ]; then
  echo "verify-kani: Kani $KANI_VERSION is pinned, found '${installed:-none}'" >&2
  exit 2
fi

filter="${1:-}"
failed=0
ran=0
for harness in "${HARNESSES[@]}"; do
  case "$harness" in
    *"$filter"*) ;;
    *) continue ;;
  esac
  ran=$((ran + 1))
  start=$SECONDS
  log=$(mktemp)
  if cargo kani -p "$PACKAGE" -Z unstable-options --harness-timeout "$HARNESS_TIMEOUT" \
      --output-format terse --exact --harness "$harness" >"$log" 2>&1 \
      && grep -q '^VERIFICATION:- SUCCESSFUL' "$log" \
      && grep -q 'Complete - 1 successfully verified harnesses, 0 failures, 1 total' "$log"; then
    echo "PASS  $harness  ($((SECONDS - start)) s)"
  else
    echo "FAIL  $harness  ($((SECONDS - start)) s)"
    grep -E 'Failed Checks|VERIFICATION:|^error|timed out|[Tt]imeout|No harness' "$log" | sed 's/^/      /' || true
    failed=$((failed + 1))
  fi
  rm -f "$log"
done

if [ "$ran" -eq 0 ]; then
  echo "verify-kani: no harness matches '$filter'" >&2
  exit 2
fi
echo "verify-kani: $((ran - failed))/$ran verified (Kani $installed)"
[ "$failed" -eq 0 ]
