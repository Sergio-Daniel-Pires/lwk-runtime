#!/usr/bin/env python3
"""Run independent LWK environment variations and collect the D449 result."""

import argparse
import json
import os
import re
import subprocess
from pathlib import Path

CASES = {
    "baseline": {},
    "ci": {"LWK_CI_OPTIONS": "1"},
    "vsm": {"LWK_VSM_LEVEL": "1", "LWK_VSM_FLAGS": "1"},
    "secureboot": {"LWK_SECUREBOOT_POLICY": "1"},
    "debugger": {
        "LWK_KD_DEBUGGER_ENABLED": "1",
        "LWK_KD_DEBUGGER_NOT_PRESENT": "0",
        "LWK_KD_ENTERED_DEBUGGER": "1",
        "LWK_KD_CHANGE_OPTION": "1",
        "LWK_PROCESS_DEBUG_PORT": "0x1234",
    },
    "signature_valid": {"LWK_CNG_VERIFY_MODE": "valid"},
    "all": {
        "LWK_CI_OPTIONS": "1",
        "LWK_VSM_LEVEL": "1",
        "LWK_VSM_FLAGS": "1",
        "LWK_SECUREBOOT_POLICY": "1",
        "LWK_CNG_VERIFY_MODE": "valid",
    },
}


def number(pattern, text):
    match = re.search(pattern, text)
    if not match:
        return None
    value = match.group(1)
    try:
        return int(value, 0)
    except ValueError:
        return int(value, 16)


def run(binary, name, variables, timeout):
    env = os.environ.copy()
    for key in list(CASES["all"]):
        env.pop(key, None)
    env.update(variables)
    try:
        completed = subprocess.run(
            [str(binary)], capture_output=True, text=True,
            env=env, timeout=timeout,
        )
        output = completed.stdout + completed.stderr
        result = {
            "case": name,
            "exit": completed.returncode,
            "driver_status": number(r"driver_status=0x([0-9A-Fa-f]+)", output),
            "crashed": number(r"crashed=(\d+)", output),
            "steps": number(r"steps_captured=(\d+)", output),
            "cmov_occurrences": number(r"cmov_occurrences=(\d+)", output),
            "first_d449": "FIRST_STATUS_D4494E49" in output,
            "variables": variables,
        }
    except subprocess.TimeoutExpired:
        result = {"case": name, "timeout": True, "variables": variables}
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="build/test_target_driver_entry_experimental")
    parser.add_argument("--output", default="out/environment_matrix.json")
    parser.add_argument("--timeout", type=int, default=30)
    args = parser.parse_args()

    binary = Path(args.binary)
    results = [run(binary, name, variables, args.timeout)
               for name, variables in CASES.items()]
    comparable = [r for r in results if "driver_status" in r]
    statuses = {r["driver_status"] for r in comparable}
    steps = {r["steps"] for r in comparable}
    print(json.dumps({
        "summary": "environment-insensitive" if len(statuses) == 1 and len(steps) == 1 else "environment-sensitive",
        "distinct_driver_statuses": sorted(statuses),
        "distinct_step_counts": sorted(steps),
    }, sort_keys=True))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2) + "\n")
    for result in results:
        print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
