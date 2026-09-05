#!/usr/bin/env python3
"""Batch backward slices over the existing semantic Trace64 events.

This is a query tool, not a trace/provenance regeneration pipeline. It indexes
register and exact-address memory writers once, then compares dependency DAGs
for the two route writers and the two BL gate roots.
"""

import argparse
from bisect import bisect_left
from collections import defaultdict, deque
from pathlib import Path

import orjson


ROOTS = {
    "route_sgm1": 590994,
    "route_sgm2": 651983,
    "bl_sgm1": 644639,
    "bl_sgm2": 675088,
}


def load_events(path):
    events = []
    for line in Path(path).open(encoding="utf-8"):
        raw = orjson.loads(line)
        events.append(
            {
                "idx": int(raw["idx"]),
                "rip": raw["rip"],
                "ins": raw.get("ins", ""),
                "read_regs": raw.get("read_regs", []),
                "changed_regs": raw.get("changed_regs", {}),
                "loads": raw.get("loads", []),
                "stores": raw.get("stores", []),
                "defined_flags": raw.get("validation", {}).get("defined_flags", []),
            }
        )
    events.sort(key=lambda item: item["idx"])
    return events


def index_events(events):
    reg_writers = defaultdict(list)
    mem_writers = defaultdict(list)
    by_idx = {}
    for event in events:
        idx = event["idx"]
        by_idx[idx] = event
        for reg in event.get("changed_regs", {}):
            reg_writers[reg].append(idx)
        for store in event.get("stores", []):
            if store.get("access") == "write":
                mem_writers[int(store["ea"], 16)].append(idx)
    flag_writers = defaultdict(list)
    for event in events:
        for flag in event.get("defined_flags", []):
            flag_writers[flag].append(event["idx"])
    return by_idx, reg_writers, mem_writers, flag_writers


def previous(values, idx):
    position = bisect_left(values, idx)
    return values[position - 1] if position else None


def dependencies(event, reg_writers, mem_writers, flag_writers):
    idx = event["idx"]
    deps = set()
    for reg in event.get("read_regs", []):
        writer = previous(reg_writers.get(reg, ()), idx)
        if writer is not None:
            deps.add(writer)
    for load in event.get("loads", []):
        if load.get("access") != "read":
            continue
        writer = previous(mem_writers.get(int(load["ea"], 16), ()), idx)
        if writer is not None:
            deps.add(writer)
    mnemonic = event.get("ins", "").split(" ", 1)[0].lower()
    needed_flags = {"cf"} if mnemonic in {"setae", "setb", "setc"} else set()
    if mnemonic in {"sete", "setz", "setne", "setnz"}:
        needed_flags.add("zf")
    for flag in needed_flags:
        writer = previous(flag_writers.get(flag, ()), idx)
        if writer is not None:
            deps.add(writer)
    return deps


def slice_from(root, by_idx, reg_writers, mem_writers, flag_writers):
    seen = set()
    queue = deque([root])
    while queue:
        idx = queue.popleft()
        if idx in seen or idx not in by_idx:
            continue
        seen.add(idx)
        queue.extend(dependencies(by_idx[idx], reg_writers, mem_writers, flag_writers))
    return seen


def describe(indices, by_idx):
    rows = []
    for idx in sorted(indices):
        event = by_idx[idx]
        rows.append(
            f"{idx} rip={event['rip']} ins={event.get('ins', '')}"
        )
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "events",
        nargs="?",
        default="out/triton_trace64_full/semantic_events.jsonl",
    )
    parser.add_argument("--out", default="out/route_dependency_slices.txt")
    args = parser.parse_args()

    events = load_events(args.events)
    by_idx, reg_writers, mem_writers, flag_writers = index_events(events)
    slices = {
        name: slice_from(idx, by_idx, reg_writers, mem_writers, flag_writers)
        for name, idx in ROOTS.items()
    }

    lines = [
        "# Route Dependency Slice Query",
        f"events={len(events)} indexed={len(by_idx)}",
        "",
    ]
    for name, indices in slices.items():
        lines.append(f"[{name}] root_idx={ROOTS[name]} nodes={len(indices)}")
    lines.append("")

    pairs = (
        ("route_sgm1", "route_sgm2"),
        ("bl_sgm1", "bl_sgm2"),
        ("route_sgm1", "bl_sgm1"),
        ("route_sgm2", "bl_sgm2"),
    )
    for left, right in pairs:
        common = slices[left] & slices[right]
        only_left = slices[left] - slices[right]
        only_right = slices[right] - slices[left]
        lines.extend(
            [
                f"[{left} INTERSECT {right}] common={len(common)} "
                f"only_left={len(only_left)} only_right={len(only_right)}",
                "common_latest:",
            ]
        )
        lines.extend(describe(sorted(common, reverse=True)[:30], by_idx))
        lines.append(f"{left}_only_latest:")
        lines.extend(describe(sorted(only_left, reverse=True)[:20], by_idx))
        lines.append(f"{right}_only_latest:")
        lines.extend(describe(sorted(only_right, reverse=True)[:20], by_idx))
        lines.append("")

    Path(args.out).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
