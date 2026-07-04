#!/usr/bin/env bash
# summarize_mutations.sh — boolean format

echo "=== MUTATION RESULTS ==="
echo
printf "%-24s %-12s %-12s %-10s %-8s %-12s %s\n" "MUTATION" "E0000050?" "C0000365?" "SAME_SINK?" "STEPS" "LAST_IMAGE" "LAST_STUB"
printf "%s\n" "------------------------------ ------------ ------------ ---------- -------- ------------ -------------"
REF_LAST="0x8634e"
REF_STUB="KeDeregisterBugCheckReasonCallback"

for d in /tmp/lwk_mut/*/; do
    name=$(basename "$d")
    log="$d/run.log"
    [ ! -f "$log" ] && { printf "%-24s NO LOG\n" "$name"; continue; }

    e0=$(grep -c "E0000050" "$log" 2>/dev/null || echo 0)
    e0s=$([ "$e0" -gt 0 ] && echo "YES" || echo "no")
    c0=$(grep -c "C0000365" "$log" 2>/dev/null || echo 0)
    c0s=$([ "$c0" -gt 0 ] && echo "YES" || echo "no")

    last=$(grep -oP 'last_in_image.*?0x[0-9a-f]+' "$log" | grep -oP '0x[0-9a-f]+' | tail -1 || echo "?")
    stub=$(grep "last stub:" "$log" | head -1 | sed 's/.*last stub: //;s/  .*//' || echo "?")
    steps=$(grep "steps_captured:" "$log" | grep -oP '\d+' | tail -1 || echo "?")

    same="YES"
    [ "$last" != "$REF_LAST" ] && same="NO"
    [ "$stub" != "$REF_STUB" ] && [ "$stub" != "?" ] && same="NO"

    printf "%-24s %-12s %-12s %-10s %-8s %-12s %s\n" "$name" "$e0s" "$c0s" "$same" "$steps" "$last" "$stub"
done

echo
echo "Details:"
for d in /tmp/lwk_mut/*/; do
    name=$(basename "$d")
    log="$d/run.log"
    echo "--- $name ---"
    grep -E "MUTATION|DriverEntry caused|DeviceObject|steps_captured|last stub:|last_in_image" "$log" 2>/dev/null | tail -6
done
