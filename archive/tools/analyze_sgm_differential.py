#!/usr/bin/env python3
"""Differential provenance for the two terminal/continue SGM paths."""
from __future__ import annotations

import argparse
import json
from collections import deque
from pathlib import Path


TARGETS = {648443: "SGM1", 678892: "SGM2"}


def n(x):
    if x is None or x == "UNKNOWN":
        return None
    return int(x, 16) if isinstance(x, str) else int(x)


def compact(e):
    pre = e.get("pre_regs", {})
    post = e.get("post_regs", {})
    return {
        "idx": e["idx"], "rip": e["rip"], "ins": e.get("ins", ""),
        "changed": e.get("changed_regs", {}),
        "r8": pre.get("r8"), "r9": pre.get("r9"), "r15": pre.get("r15"),
        "rsp": pre.get("rsp"), "post_r8": post.get("r8"),
        "post_r9": post.get("r9"), "post_r15": post.get("r15"),
        "memory": [{"ea": m.get("ea"), "size": m.get("size"), "access": m.get("access"), "old": m.get("old"), "new": m.get("new")}
                   for m in e.get("memory", [])],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--radius", type=int, default=2048)
    args = ap.parse_args()
    windows = {name: [] for name in TARGETS.values()}
    ring = deque(maxlen=args.radius)
    wanted = set(TARGETS)

    with args.input.open("r", encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            idx = int(e["idx"])
            ring.append(e)
            if idx in wanted:
                name = TARGETS[idx]
                windows[name] = list(ring)
                # Target is the final event needed for the backward slice.

    a = [compact(x) for x in windows["SGM1"]]
    b = [compact(x) for x in windows["SGM2"]]
    # Longest common suffix by executed RIP/instruction, excluding the final jmp.
    i, j = len(a) - 2, len(b) - 2
    common = 0
    while i >= 0 and j >= 0 and (a[i]["rip"], a[i]["ins"]) == (b[j]["rip"], b[j]["ins"]):
        common += 1
        i -= 1; j -= 1

    def slot_events(events, offset):
        out = []
        for e in events:
            rsp = n(e["rsp"])
            for m in e["memory"]:
                ea = n(m.get("ea"))
                if rsp is not None and ea is not None and ea - rsp == offset:
                    out.append({"idx": e["idx"], "rip": e["rip"], "ins": e["ins"], "rsp_rel": hex(offset), **m})
        return out

    def reg_changes(events, reg):
        return [e for e in events if reg in e["changed"]]

    report = {
        "targets": TARGETS,
        "window_radius": args.radius,
        "sgm1_target": a[-1] if a else None,
        "sgm2_target": b[-1] if b else None,
        "common_backward_suffix_events": common,
        "first_divergence": {"sgm1": a[i] if i >= 0 else None, "sgm2": b[j] if j >= 0 else None},
        "rsp_848": {"SGM1": slot_events(a, 0x848), "SGM2": slot_events(b, 0x848)},
        "r8_changes": {"SGM1": reg_changes(a, "r8"), "SGM2": reg_changes(b, "r8")},
        "r9_changes": {"SGM1": reg_changes(a, "r9"), "SGM2": reg_changes(b, "r9")},
        "r15_changes": {"SGM1": reg_changes(a, "r15"), "SGM2": reg_changes(b, "r15")},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"SGM1={len(a)} SGM2={len(b)} common_suffix={common} first_divergence={i}/{j}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
