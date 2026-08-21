#!/usr/bin/env python3
"""Targeted control-flow and terminal-state analysis after the common DC0 writer."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

HEAD_A = 0x142F13B71
DC0 = 0x873FFE0DC0
C78_BASE = 0x142CBE0C0
DC0_TERMINAL = "6946DABD271F6A5B"


def n(x):
    if x is None or x == "UNKNOWN":
        return None
    if isinstance(x, int):
        return x
    try:
        return int(x, 16)
    except (TypeError, ValueError):
        return None


def hx(x):
    return "" if x is None else f"{x & ((1 << 64) - 1):016X}"


def control(e):
    ins = e.get("ins", "")
    m = e.get("mnem", "").lower()
    return bool(e.get("is_control")) or m in ("jmp", "call", "ret") or m.startswith("j") or re.match(r"^(cmov|set|bt)", ins.lower())


def compact(e, round_no):
    pre = e.get("pre_regs", {}) or {}
    post = e.get("post_regs", {}) or {}
    return {
        "round": round_no, "idx": int(e["idx"]), "rip": hx(n(e.get("rip"))),
        "ins": e.get("ins", ""), "next_rip": hx(n(e.get("next_rip"))),
        "mnem": e.get("mnem", ""), "is_control": int(bool(e.get("is_control"))),
        "taken": e.get("triton_condition_taken", ""),
        "predicate": e.get("predicate_from_flags", ""),
        "pre": {k: pre.get(k, "") for k in ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r11", "r15")},
        "post": {k: post.get(k, "") for k in ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r11", "r15")},
        "changed": e.get("changed_regs", {}),
        "flags_pre": e.get("flags_pre", {}), "flags_post": e.get("flags_post", {}),
        "memory": [{"kind": k, "ea": m.get("ea"), "size": m.get("size"), "old": m.get("old"), "new": m.get("new")}
                   for k in ("loads", "stores") for m in e.get(k, []) or []],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args(); args.outdir.mkdir(parents=True, exist_ok=True)
    windows = {60: [], 61: []}
    current_round = -1
    tail = []
    dc0_tail_use = None
    c78_rows = []
    total = 0

    with args.input.open("r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line); total += 1
            idx = int(e["idx"]); r = n(e.get("rip"))
            if r == HEAD_A:
                # Heads begin at idx 33082 and are spaced 8684 events.
                if idx >= 33082 and idx < 571490:
                    current_round = (idx - 33082) // 8684
                elif idx >= 571490:
                    current_round = 62
            if current_round in (60, 61):
                if idx >= (557846 if current_round == 60 else 566530):
                    windows[current_round].append(compact(e, current_round))
            if current_round == 62 and tail.__len__() < 1200:
                tail.append(compact(e, 62))

            # The terminal DC0 is at a fixed absolute EA; find first later load.
            for m in e.get("loads", []) or []:
                if n(m.get("ea")) == DC0 and str(m.get("old", "")).upper().endswith(DC0_TERMINAL):
                    if dc0_tail_use is None and idx > 566530:
                        dc0_tail_use = {"idx": idx, "rip": hx(r), "ins": e.get("ins", ""), "old": m.get("old"), "round": current_round}
            # C78 points at image words. Record any read whose EA is the round pointer.
            if current_round >= 0 and current_round <= 61:
                ptr = C78_BASE + 2 * current_round
                for m in e.get("loads", []) or []:
                    if n(m.get("ea")) == ptr:
                        c78_rows.append({"round": current_round, "ptr": hx(ptr), "idx": idx, "rip": hx(r), "ins": e.get("ins", ""), "value": m.get("old", ""), "size": m.get("size", "")})

    def after_common(rows):
        return [(x["rip"], x["ins"]) for x in rows]
    a, b = after_common(windows[60]), after_common(windows[61])
    common = 0
    while common < len(a) and common < len(b) and a[common] == b[common]:
        common += 1
    last_common = windows[60][common - 1] if common else None
    first_a = windows[60][common] if common < len(windows[60]) else None
    first_b = windows[61][common] if common < len(windows[61]) else None

    first_rax_diff = None
    last_rax_common = None
    rax_writes = {60: [], 61: []}
    for i in range(min(len(windows[60]), len(windows[61]))):
        a_pre = windows[60][i]["pre"].get("rax", "")
        b_pre = windows[61][i]["pre"].get("rax", "")
        if a_pre != b_pre and first_rax_diff is None:
            first_rax_diff = {"offset": i, "round60": windows[60][i], "round61": windows[61][i]}
        if a_pre == b_pre:
            last_rax_common = windows[60][i]
        for rn in (60, 61):
            if "rax" in windows[rn][i]["changed"]:
                rax_writes[rn].append(windows[rn][i])

    control_rows = [x for x in windows[60] + windows[61] if control(x)]
    with (args.outdir / "LOOP_EXIT_CONTROL_DIFF.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["round", "idx", "rip", "ins", "next_rip", "mnem", "is_control", "taken", "predicate", "pre", "post", "changed", "flags_pre", "flags_post", "memory"]
        w = csv.DictWriter(f, fields); w.writeheader()
        for x in control_rows:
            w.writerow({k: json.dumps(x[k], sort_keys=True) if isinstance(x[k], dict) else x[k] for k in fields})
    with (args.outdir / "LOOP_C78_CONTENT.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["round", "ptr", "idx", "rip", "ins", "value", "size"]; w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(c78_rows)

    with (args.outdir / "LOOP_EXIT_PREDICATE.md").open("w", encoding="utf-8") as f:
        f.write("# Loop Exit Predicate\n\n")
        f.write(f"Events scanned: `{total}`. Compared round 60 window `{len(windows[60])}` events with round 61 window `{len(windows[61])}` events.\n\n")
        f.write(f"## Differential Control Flow\n\nLongest common RIP/instruction prefix after the DC0 writer: `{common}` events.\n\n")
        for title, row in (("LAST_COMMON_EVENT", last_common), ("ROUND60_FIRST_PATH", first_a), ("ROUND61_FIRST_PATH", first_b)):
            f.write(f"### {title}\n\n")
            f.write(f"`{json.dumps(row, sort_keys=True) if row else 'none'}`\n\n")
        f.write("## RAX Target Differential\n\n")
        f.write(f"First event where `RAX` differs between the aligned windows: `{json.dumps(first_rax_diff, sort_keys=True) if first_rax_diff else 'none'}`.\n\n")
        f.write(f"Last aligned event with equal `RAX`: `{json.dumps(last_rax_common, sort_keys=True) if last_rax_common else 'none'}`.\n\n")
        for rn in (60, 61):
            f.write(f"RAX writers in round {rn}:\n\n")
            for row in rax_writes[rn]:
                f.write(f"- idx `{row['idx']}` RIP `{row['rip']}` `{row['ins']}` pre-RAX `{row['pre'].get('rax', '')}` post-RAX `{row['post'].get('rax', '')}`\n")
            f.write("\n")
        f.write("## C78\n\n")
        f.write("The pointer sequence is `0x142CBE0C0 + 2*round`, reaching `0x142CBE13C` after round 61. Content reads through these exact pointer EAs are listed in `LOOP_C78_CONTENT.csv`; an empty table means the pointer is used arithmetically or indirectly rather than directly dereferenced.\n\n")
        f.write("## DC0 Terminal Consumer\n\n")
        f.write(f"First load of terminal value `0x{DC0_TERMINAL}` after the round-61 writer: `{json.dumps(dc0_tail_use, sort_keys=True) if dc0_tail_use else 'not found in captured load form'}`.\n\n")
        f.write("## Current Semantic Form\n\n")
        f.write("```c\nfor (round = 0; round < 62; ++round) {\n    c78 += 2;\n    r9 = carry(r9, state);\n    dc0 = intermediate(...);\n    if (continue_predicate(state, c78, ...))\n        dc0 = overwrite(...);\n    else\n        break;\n}\nterminal_tail(dc0, r9, ...);\n```\n\n")
        f.write("The exact boolean expression is intentionally not guessed here; it is the first control difference represented by `ROUND60_FIRST_PATH` versus `ROUND61_FIRST_PATH`.\n")

    print(f"scanned={total} round60={len(windows[60])} round61={len(windows[61])} common={common} c78_reads={len(c78_rows)} dc0_use={dc0_tail_use}")


if __name__ == "__main__":
    main()
