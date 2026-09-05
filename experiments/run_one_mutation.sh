#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="$1"
source "$ENV_FILE"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUTDIR="/tmp/lwk_mut/$LWK_MUT_NAME"
mkdir -p "$OUTDIR"

export TMPDIR="$OUTDIR/tmp"

# Run with timeout, capture all output
cd "$ROOT"
timeout 120 \
  ./build/test_target_driver_entry_experimental \
  > "$OUTDIR/run.log" 2>&1 || true

# Extract summary
grep -E \
  "E0000050|C0000365|last_in_image|DeviceObject.*0x|steps_captured|MUTATION|CTX_OFFSET|DriverEntry caused|IoCreateDevice|DriverEntry returned|last stub:" \
  "$OUTDIR/run.log" \
  > "$OUTDIR/summary.txt" || true

# Count key events
E0000050_COUNT=$(grep -c "E0000050" "$OUTDIR/run.log" 2>/dev/null || true)
C0000365_COUNT=$(grep -c "C0000365" "$OUTDIR/run.log" 2>/dev/null || true)
E0000050_COUNT=${E0000050_COUNT:-0}
C0000365_COUNT=${C0000365_COUNT:-0}
STEPS=$(grep "steps_captured" "$OUTDIR/run.log" | grep -oP '\d+' | tail -1 || echo 0)
DEVICE=$(grep "DeviceObject" "$OUTDIR/run.log" | grep -oP '0x[0-9a-f]+' | head -1 || echo "nil")

echo "=== $LWK_MUT_NAME ===" > "$OUTDIR/results.txt"
echo "E0000050: $E0000050_COUNT" >> "$OUTDIR/results.txt"
echo "C0000365: $C0000365_COUNT" >> "$OUTDIR/results.txt"
echo "steps: $STEPS" >> "$OUTDIR/results.txt"
echo "DeviceObject: $DEVICE" >> "$OUTDIR/results.txt"
grep "CTX_OFFSET\|last_in_image\|last stub:\|IoCreateDevice\|DriverEntry returned\|DriverEntry caused" \
  "$OUTDIR/run.log" >> "$OUTDIR/results.txt" || true
