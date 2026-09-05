#!/usr/bin/env python3
"""Collect selector predicate roots with one bounded provenance DAG per round."""

import argparse
import bisect
import csv
import json
from pathlib import Path

from trace_provenance_v5_trace64 import Prov


def parse_int(value):
    if value is None:
        return None
    if isinstance(value, int):
        return value
    text = str(value)
    return int(text, 0) if text.lower().startswith("0x") else int(text, 16)


def find_selector(events, start, end):
    for ev in events:
        idx = int(ev["idx"])
        if start <= idx <= end and ev.get("ins") == "cmovne rcx, qword ptr [rsp + 0x20]":
            return ev
    raise RuntimeError(f"selector CMOV not found in round range {start}..{end}")


def leaf_lines(prov, root):
    text = prov.leaves(root)
    lines = text.splitlines()
    return [line for line in lines if line.startswith("#")]


def leaf_ids(prov, root):
    stack = [root]
    seen = set()
    leaves = []
    while stack:
        nid = stack.pop()
        if nid is None or nid in seen:
            continue
        seen.add(nid)
        node = prov.nodes[nid]
        if not node.deps or node.kind.startswith(("INPUT_", "EXTERNAL_", "UNKNOWN_", "OBSERVED_")):
            leaves.append(nid)
        else:
            stack.extend(node.deps)
    return sorted(set(leaves), key=lambda nid: prov.nodes[nid].idx)


def node_summary(prov, root):
    if root is None:
        return ""
    return f"{root}:{prov.nodes[root].kind}@{prov.nodes[root].idx}"


def run_round(events, event_indices, start, end):
    lo = bisect.bisect_left(event_indices, start)
    hi = bisect.bisect_right(event_indices, end)
    window = events[lo:hi]
    target = find_selector(window, start, end)
    prov = Prov()
    for ev in window:
        idx = int(ev["idx"])
        if idx > target["idx"]:
            break
        prov.apply_event(ev)

    # The CMOV condition is produced by the immediately preceding TEST. The
    # register origins are already available in the CMOV pre-state.
    r9_root = prov.origin_reg(target["tid"], "r9")
    r11_root = prov.origin_reg(target["tid"], "r11")
    pre = target.get("pre_regs") or {}
    r9 = parse_int(pre.get("r9")) & 0xff
    r11 = parse_int(pre.get("r11")) & 0xff
    leaf_nodes = leaf_ids(prov, r9_root) + leaf_ids(prov, r11_root)
    liveins = sorted(set(leaf_nodes))
    return {
        "round": None,
        "selector_idx": target["idx"],
        "word": None,
        "r9b": r9,
        "r11b": r11,
        "P": r9 & r11,
        "r9_root_nodes": node_summary(prov, r9_root),
        "r11_root_nodes": node_summary(prov, r11_root),
        "r9_leaves": " | ".join(leaf_lines(prov, r9_root)),
        "r11_leaves": " | ".join(leaf_lines(prov, r11_root)),
        "state_liveins": " | ".join(
            f"{prov.nodes[n].kind}:{prov.nodes[n].text}" for n in liveins
        ),
        "descriptor_dependency": "",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events_jsonl")
    ap.add_argument("loop_csv")
    ap.add_argument("words_csv")
    ap.add_argument("--out", default="out/selector_v26/P_INPUTS_BY_ROUND.csv")
    ap.add_argument("--full-roots", action="store_true")
    args = ap.parse_args()

    words = {int(row["round"]): row["word"] for row in csv.DictReader(Path(args.words_csv).open())}
    loop_rows = list(csv.DictReader(Path(args.loop_csv).open()))
    results = {
        int(row["round"]): {
            "round": int(row["round"]), "word": words[int(row["round"])],
            "selector_idx": "", "r9b": "", "r11b": "", "P": "",
            "r9_root_nodes": "", "r11_root_nodes": "", "r9_leaves": "",
            "r11_leaves": "", "state_liveins": "", "descriptor_dependency": "",
        } for row in loop_rows
    }

    # The observed predicate table is cheap and must not rebuild 62 large DAGs.
    ranges = [(int(row["round"]), int(row["start_idx"]), int(row["end_idx"])) for row in loop_rows]
    with Path(args.events_jsonl).open(encoding="utf-8") as f:
        for line in f:
            ev = json.loads(line)
            if ev.get("ins") != "cmovne rcx, qword ptr [rsp + 0x20]":
                continue
            idx = int(ev["idx"])
            hit = next(((r, a, b) for r, a, b in ranges if a <= idx <= b), None)
            if hit is None:
                continue
            r = hit[0]
            pre = ev.get("pre_regs") or {}
            r9 = parse_int(pre.get("r9")) & 0xff
            r11 = parse_int(pre.get("r11")) & 0xff
            results[r].update({"selector_idx": idx, "r9b": r9, "r11b": r11, "P": r9 & r11})

    if args.full_roots:
        events = [json.loads(line) for line in Path(args.events_jsonl).open() if line.strip()]
        event_indices = [int(ev["idx"]) for ev in events]
        for row in loop_rows:
            r = int(row["round"])
            result = run_round(events, event_indices, int(row["start_idx"]), int(row["end_idx"]))
            result["round"] = r
            result["word"] = words[r]
            results[r] = result

    fields = [
        "round", "word", "selector_idx", "r9b", "r11b", "P",
        "r9_root_nodes", "r11_root_nodes", "r9_leaves", "r11_leaves",
        "state_liveins", "descriptor_dependency",
    ]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(results[r] for r, _, _ in ranges)


if __name__ == "__main__":
    main()
