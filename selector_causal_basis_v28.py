#!/usr/bin/env python3
"""Collapse differential selector leaves into causal state candidates."""

import argparse
import csv
import re
from collections import defaultdict
from pathlib import Path


def load_nodes(path):
    out = {}
    with Path(path).open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            row["nid"] = int(row["nid"])
            row["deps"] = [int(x) for x in row["deps"].split() if x]
            out[row["nid"]] = row
    return out


def roots(path):
    result = {}
    pattern = re.compile(r"root=#(\d+)")
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            match = pattern.search(line)
            if match and "REG r9" in line:
                result["r9"] = int(match.group(1))
    return result


def leaves(nodes, root):
    seen, result = set(), []
    stack = [root]
    while stack:
        nid = stack.pop()
        if nid in seen:
            continue
        seen.add(nid)
        node = nodes[nid]
        if not node["deps"]:
            result.append(node)
        else:
            stack.extend(node["deps"])
    return result


def memory_identity(node):
    match = re.search(r"memory input ([0-9a-f]+) size=(\d+)", node["text"], re.I)
    return (match.group(1).upper(), int(match.group(2))) if match else ("?", 0)


def classify(node, start_rsp):
    kind = node["kind"]
    if kind == "CONST":
        return "CONST"
    if kind == "INPUT_REG":
        return "ROUND_LIVEIN_REG"
    if kind == "EXTERNAL_MEM_INPUT":
        ea, size = memory_identity(node)
        if size == 2:
            return "DESCRIPTOR_WORD"
        try:
            offset = int(ea, 16) - int(start_rsp, 16)
            return f"ROUND_LIVEIN_MEM_RSP+0x{offset:X}"
        except ValueError:
            return "ROUND_LIVEIN_MEM"
    return kind


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("r60_nodes")
    ap.add_argument("r61_nodes")
    ap.add_argument("r60_leaves")
    ap.add_argument("r61_leaves")
    ap.add_argument("--r60-rsp", default="000000873FFE0C00")
    ap.add_argument("--r61-rsp", default="000000873FFE0C00")
    ap.add_argument("--out", default="out/selector_v28/CAUSAL_BASIS.csv")
    args = ap.parse_args()

    n60, n61 = load_nodes(args.r60_nodes), load_nodes(args.r61_nodes)
    root60, root61 = roots(args.r60_leaves)["r9"], roots(args.r61_leaves)["r9"]
    l60, l61 = leaves(n60, root60), leaves(n61, root61)

    def key(node):
        if node["kind"] == "EXTERNAL_MEM_INPUT":
            ea, size = memory_identity(node)
            return (node["kind"], "WORD" if size == 2 else f"MEM:{ea}:SIZE:{size}")
        if node["kind"] == "CONST":
            return (node["kind"], node["value"])
        return (node["kind"], node["text"])

    by60 = defaultdict(list)
    by61 = defaultdict(list)
    for node in l60:
        by60[key(node)].append(node)
    for node in l61:
        by61[key(node)].append(node)

    rows = []
    all_keys = sorted(set(by60) | set(by61))
    transition_groups = defaultdict(list)
    for k in all_keys:
        a, b = by60[k], by61[k]
        av = sorted({x["value"] for x in a})
        bv = sorted({x["value"] for x in b})
        if av == bv and len(a) == len(b):
            continue
        sample = (b or a)[0]
        classification = classify(sample, args.r61_rsp)
        transition = ("|".join(av), "|".join(bv))
        transition_groups[transition].append(k)
        rows.append({
            "leaf": k[1],
            "classification": classification,
            "canonical_source": "",
            "round60_value": "|".join(av),
            "round61_value": "|".join(bv),
            "r60_count": len(a),
            "r61_count": len(b),
        })

    # Identical transitions are candidate aliases/copies until disproved by EA.
    for row in rows:
        transition = (row["round60_value"], row["round61_value"])
        peers = transition_groups[transition]
        row["canonical_source"] = "TRANSITION:" + str(peers[0][1]) if len(peers) > 1 else ""

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fields = ["leaf", "classification", "canonical_source", "round60_value", "round61_value", "r60_count", "r61_count"]
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    out.with_suffix(".summary.txt").write_text(
        f"r60_leaf_count={len(l60)} r61_leaf_count={len(l61)}\n"
        f"differential_candidates={len(rows)}\n"
        f"transition_groups={len(transition_groups)}\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
