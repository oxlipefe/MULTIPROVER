#!/usr/bin/env bash
# Runs every Kani proof of the interpreter, one harness per invocation, with a
# pinned Kani version and a per-harness timeout. Exit code is non-zero if the
# installed Kani is not the pinned one, if the harness list below and the
# `#[kani::proof]` functions in the code differ, if any harness is not
# verified, or if any of its covers is not satisfied.
#
# The harness list is explicit on purpose: a proof that silently stops running
# is the failure mode this script exists to prevent. Adding a proof means
# adding it here.
#
# Every `kani::cover!` must be SATISFIED: an unsatisfied cover means the case it
# names is unreachable under the harness assumptions, i.e. the proof could be
# vacuous there. Kani itself still reports such a harness as successful.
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

# Every `#[kani::proof]` in the package must be listed above, and every listed
# harness must exist: otherwise a new proof would never run and the script
# would still exit 0.
declared=$(find crates/interpreter/src -name "*.rs" -print | LC_ALL=C sort | while IFS= read -r file; do
  module=${file#crates/interpreter/src/}
  module=${module%.rs}
  module=${module%/mod}
  module=${module//\//::}
  awk -v module="$module" '
    /^[[:space:]]*#\[kani::proof\]/ { pending = 1; next }
    pending && /^[[:space:]]*fn / {
      name = $0; sub(/^[[:space:]]*fn[[:space:]]+/, "", name); sub(/\(.*/, "", name)
      print module "::" name; pending = 0
    }
  ' "$file"
done | LC_ALL=C sort)
listed=$(printf "%s\n" "${HARNESSES[@]}" | LC_ALL=C sort)
if [ "$declared" != "$listed" ]; then
  echo "verify-kani: the harness list does not match the #[kani::proof] functions in the code" >&2
  diff <(echo "$listed") <(echo "$declared") | sed "s/^</  listed only:  /; s/^>/  in code only: /" | grep "only" >&2 || true
  exit 2
fi

# Lines look like ` ** 3 of 4 cover properties satisfied`; all must be.
covers_ok() {
  awk '/cover properties satisfied/ { if ($2 != $4) bad = 1 } END { exit bad }' "$1"
}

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
      && grep -q 'Complete - 1 successfully verified harnesses, 0 failures, 1 total' "$log" \
      && covers_ok "$log"; then
    echo "PASS  $harness  ($((SECONDS - start)) s)"
  else
    echo "FAIL  $harness  ($((SECONDS - start)) s)"
    grep -E 'Failed Checks|VERIFICATION:|cover properties|UNSATISFIABLE|^error|timed out|[Tt]imeout|No harness' "$log" | sed 's/^/      /' || true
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
