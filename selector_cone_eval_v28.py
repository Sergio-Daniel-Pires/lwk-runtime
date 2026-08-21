#!/usr/bin/env python3
"""Extract the R61 differential cone; does not perform provenance or replay."""

import argparse
import csv
import json
from pathlib import Path


def load(path):
    with Path(path).open(newline="", encoding="utf-8") as f:
        return {int(r["nid"]): r for r in csv.DictReader(f)}


def deps(row):
    return [int(x) for x in row["deps"].split() if x]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("r61_nodes")
    ap.add_argument("diff_nodes")
    ap.add_argument("events_jsonl")
    ap.add_argument("--root", type=int, default=8582)
    ap.add_argument("--side", choices=("r60", "r61"), default="r61")
    ap.add_argument("--out-prefix", default="out/selector_v28/r9_cone")
    args = ap.parse_args()

    nodes = load(args.r61_nodes)
    with Path(args.diff_nodes).open(newline="", encoding="utf-8") as f:
        diff = list(csv.DictReader(f))
    # Keep the root-to-difference paths, not the resolved downstream selector.
    seeds = {args.root}
    for row in diff:
        nid_key = "r60_nid" if args.side == "r60" else "r61_nid"
        if row.get(nid_key) in ("", "-1", None):
            continue
        if row["status"] != "SAME_SUBGRAPH":
            seeds.add(int(row[nid_key]))

    cone = set()
    stack = list(seeds)
    while stack:
        nid = stack.pop()
        if nid in cone or nid not in nodes:
            continue
        cone.add(nid)
        stack.extend(deps(nodes[nid]))

    prefix = Path(args.out_prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with prefix.with_suffix(".nodes.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["nid", "kind", "value", "idx", "tid", "rip", "ins", "text", "deps"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for nid in sorted(cone):
            w.writerow(nodes[nid])

    wanted_idx = {int(nodes[nid]["idx"]) for nid in cone if int(nodes[nid]["idx"]) >= 0}
    with prefix.with_suffix(".events.jsonl").open("w", encoding="utf-8") as out:
        for line in Path(args.events_jsonl).open(encoding="utf-8"):
            event = json.loads(line)
            if int(event["idx"]) in wanted_idx:
                out.write(line)

    prefix.with_suffix(".summary.txt").write_text(
        f"root={args.root}\ncone_nodes={len(cone)}\ncone_event_indices={len(wanted_idx)}\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
