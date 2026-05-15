#!/usr/bin/env python3
"""VM state comparison: run CONTROL and ZF=0, extract VM register trace, diff"""

import subprocess, csv, io, re, sys, os

BINARY = "/root/lwk-runtime/build/test_target_driver_entry_experimental"
RESULTS = "/tmp/vm_backtrace_results"
os.makedirs(RESULTS, exist_ok=True)


def extract_vm_trace(log_text):
    """Parse singlestep trace section for VM region steps"""
    lines = log_text.split("\n")
    vm_steps = []
    for line in lines:
        # Match: [step] image+0x31dXXXX rip=... bytes=... rax=... rbx=... rcx=... rdx=... r11=... EFL=...
        m = re.search(
            r"\[\s*(\d+)\]\s+image\+0x31[0-9a-f]{3}\s+rip=0x[0-9a-f]+\s+bytes=([0-9a-f]+)\s+rax=([0-9a-fx]+)\s+rbx=([0-9a-fx]+)\s+rcx=([0-9a-fx]+)\s+rdx=([0-9a-fx]+)\s+rdi=([0-9a-fx]+)\s+r8=([0-9a-fx]+)\s+r9=([0-9a-fx]+)\s+r10=([0-9a-fx]+)\s+r11=([0-9a-fx]+)",
            line,
        )
        if m:
            step, bytes_str = int(m.group(1)), m.group(2)
            rax, rdx, r11 = (
                int(m.group(3), 16),
                int(m.group(6), 16),
                int(m.group(11), 16),
            )
            # EFLAGS not directly in this line, use a different approach

            # Also check for the full step lines with EFL
            vm_steps.append((step, rax, rdx, r11))
    return vm_steps


def run_test(env_vars):
    """Run test with given env vars, return stdout text"""
    env = os.environ.copy()
    env.update(env_vars)
    result = subprocess.run(
        [BINARY], env=env, capture_output=True, text=True, timeout=90
    )
    return result.stdout + result.stderr


def get_vm_steps_full(log_text):
    """Extract VM steps with full register context from last-200 section"""
    data = {}
    for line in log_text.split("\n"):
        m = re.search(
            r"\[\s*(\d+)\]\s+image\+0x([0-9a-f]+)\s+rip=0x[0-9a-f]+\s+bytes=([0-9a-f]+)\s+rax=([0-9a-fx]+)\s+rbx=([0-9a-fx]+)\s+rcx=([0-9a-fx]+)\s+rdx=([0-9a-fx]+)\s+rdi=([0-9a-fx]+)\s+r8=([0-9a-fx]+)\s+r9=([0-9a-fx]+)\s+r10=([0-9a-fx]+)\s+r11=([0-9a-fx]+)",
            line,
        )
        if m:
            step, off = int(m.group(1)), int(m.group(2), 16)
            off_int = off
            if 0x31D000 <= off_int <= 0x31E300:
                rax = int(m.group(4), 16)
                rdx = int(m.group(7), 16)
                r11 = int(m.group(11), 16)
                data[step] = {"off": off, "rax": rax, "rdx": rdx, "r11": r11}
    return data


# Run CONTROL
print("Running CONTROL...")
ctrl_out = run_test({"LWK_MUT_ZF_GATE": ""})  # empty = no mutation
ctrl_steps = get_vm_steps_full(ctrl_out)
print(f"  CONTROL: {len(ctrl_steps)} VM steps")

# Extract steps_captured and last_in_image
m = re.search(r"steps_captured:\s*(\d+)", ctrl_out)
ctrl_steps_total = int(m.group(1)) if m else 0
m = re.search(r"last_in_image.*?0x([0-9a-f]+)", ctrl_out)
ctrl_last = m.group(1) if m else "?"

print(f"  CONTROL: {ctrl_steps_total} total steps, last_in_image=0x{ctrl_last}")

# Run ZF=0
print("Running ZF=0...")
zf0_out = run_test({"LWK_MUT_ZF_GATE": "0", "LWK_MUT_RDX_EXIT": "0x14024e281"})
zf0_steps = get_vm_steps_full(zf0_out)
print(f"  ZF=0: {len(zf0_steps)} VM steps")

m = re.search(r"steps_captured:\s*(\d+)", zf0_out)
zf0_steps_total = int(m.group(1)) if m else 0
m = re.search(r"last_in_image.*?0x([0-9a-f]+)", zf0_out)
zf0_last = m.group(1) if m else "?"
print(f"  ZF=0: {zf0_steps_total} total steps, last_in_image=0x{zf0_last}")

# Find common steps and compare
common_steps = sorted(set(ctrl_steps.keys()) & set(zf0_steps.keys()))
print(f"\nCommon VM steps: {len(common_steps)}")

# Compare: for each common step, compare rax, rdx, r11
differences = []
for step in common_steps:
    c = ctrl_steps[step]
    z = zf0_steps[step]
    if c["off"] != z["off"]:
        print(
            f"  DIVERGENT OFFSETS at step {step}: control=0x{c['off']:x} zf0=0x{z['off']:x}"
        )
        differences.append((step, "OFFSET", c["off"], z["off"], c, z))
        if not differences:  # First divergence is key
            break
    if c["rax"] != z["rax"] or c["rdx"] != z["rdx"] or c["r11"] != z["r11"]:
        diff_fields = []
        for reg_name in ["rax", "rdx", "r11"]:
            if c[reg_name] != z[reg_name]:
                diff_fields.append(
                    f"{reg_name}: ctrl=0x{c[reg_name]:x} zf0=0x{z[reg_name]:x}"
                )
        if diff_fields:
            differences.append((step, c["off"], diff_fields, c, z))

# Print first 10 differences
print("\n=== FIRST DIVERGENCES ===")
for i, (step, off, *rest) in enumerate(differences[:15]):
    if isinstance(off, int):
        diff_str = rest[0]
        print(f"  Step {step}  off=0x{off:x}")
        for d in diff_str:
            print(f"    {d}")
    else:
        # OFFSET divergence
        _, _, c_off, z_off, c, z = rest[0] if rest else (0, 0, {}, {})
        print(f"  Step {step}  *** OFFSET DIVERGENCE ***")
        print(
            f"    control: off=0x{c_off:x} rax=0x{c['rax']:x} rdx=0x{c['rdx']:x} r11=0x{c['r11']:x}"
        )
        print(
            f"    zf0:     off=0x{z_off:x} rax=0x{z['rax']:x} rdx=0x{z['rdx']:x} r11=0x{z['r11']:x}"
        )

# Save raw data for further analysis
import json

with open(f"{RESULTS}/ctrl_vm_steps.json", "w") as f:
    json.dump({str(k): v for k, v in sorted(ctrl_steps.items())}, f, indent=2)
with open(f"{RESULTS}/zf0_vm_steps.json", "w") as f:
    json.dump({str(k): v for k, v in sorted(zf0_steps.items())}, f, indent=2)

print(f"\nRaw data saved to {RESULTS}/")
