#!/usr/bin/env bash
set -euo pipefail

ROOT="/root/lwk-runtime"
mkdir -p /tmp/lwk_mut

cd "$ROOT/experiments"

ENVS=()
for f in mut_*.env; do
    ENVS+=("$f")
done

echo "Running ${#ENVS[@]} mutations in parallel..."
echo

# Run with GNU parallel if available, otherwise fallback to background
if command -v parallel &>/dev/null; then
    parallel -j "$(nproc)" ./run_one_mutation.sh ::: "${ENVS[@]}"
else
    for f in "${ENVS[@]}"; do
        ./run_one_mutation.sh "$f" &
    done
    wait
fi

echo
echo "=== All mutations complete ==="
echo

cd "$ROOT"
./experiments/summarize_mutations.sh
