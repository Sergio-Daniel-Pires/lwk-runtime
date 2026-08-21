#!/usr/bin/env python3
"""Differential comparison of the bounded selector provenance DAGs."""

import argparse
import csv
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path


HEX = re.compile(r"\b[0-9a-f]{8,}\b", re.I)
ROOT_RE = re.compile(r"root=#(\d+)")


def load_nodes(path):
    nodes = {}
    with Path(path).open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            row["nid"] = int(row["nid"])
            row["value"] = None if row["value"] in ("", "None") else row["value"].upper()
            row["deps"] = [int(x) for x in row["deps"].split() if x]
            nodes[row["nid"]] = row
    return nodes


def normalize(text):
    """Remove concrete values while retaining instruction/memory identity."""
    text = text.lower()
    return HEX.sub("<value>", text)


def leaf_identity(node):
    # Keep semantic locations, but treat the two-byte descriptor load as WORD.
    if node["kind"] == "CONST":
        return (node["kind"], f"const:{node['value']}")
    if node["kind"] == "EXTERNAL_MEM_INPUT":
        match = re.search(r"size=(\d+)", node["text"] or "")
        size = match.group(1) if match else "?"
        if size == "2":
            return (node["kind"], "WORD")
        match = re.search(r"memory input ([0-9a-f]+) size=", node["text"] or "", re.I)
        location = match.group(1).upper() if match else normalize(node["text"] or node["ins"])
        return (node["kind"], f"mem:{location}:size={size}")
    return (node["kind"], normalize(node["text"] or node["ins"]))


def read_roots(path):
    roots = {}
    with Path(path).open(encoding="utf-8") as f:
        for line in f:
            match = ROOT_RE.search(line)
            if match:
                label = "r9" if "REG r9" in line else "r11" if "REG r11" in line else None
                if label:
                    roots[label] = int(match.group(1))
    return roots


def collect_leaves(nodes, root):
    seen = set()
    out = []
    stack = [root]
    while stack:
        nid = stack.pop()
        if nid in seen:
            continue
        seen.add(nid)
        node = nodes[nid]
        if not node["deps"]:
            out.append(node)
        else:
            stack.extend(node["deps"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("r60_nodes")
    ap.add_argument("r61_nodes")
    ap.add_argument("r60_leaves")
    ap.add_argument("r61_leaves")
    ap.add_argument("--out-prefix", default="out/selector_v27/diff")
    args = ap.parse_args()

    n60, n61 = load_nodes(args.r60_nodes), load_nodes(args.r61_nodes)
    roots60, roots61 = read_roots(args.r60_leaves), read_roots(args.r61_leaves)
    prefix = Path(args.out_prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)

    def shallow(nodes, nid):
        node = nodes[nid]
        return (node["kind"], normalize(node["text"] or node["ins"]), len(node["deps"]))

    def pair_status(a, b):
        sa, sb = shallow(n60, a), shallow(n61, b)
        if sa != sb:
            return "DIFFERENT_STRUCTURE"
        na, nb = n60[a], n61[b]
        if not na["deps"]:
            return "SAME_SUBGRAPH" if na["value"] == nb["value"] else "SAME_STRUCTURE_DIFFERENT_VALUE"
        return "SAME_STRUCTURE"

    paired = []
    frontier = []
    seen = set()

    def walk(a, b, role):
        key = (a, b)
        if key in seen:
            return
        seen.add(key)
        status = pair_status(a, b)
        paired.append((role, a, b, status, n60[a]["value"], n61[b]["value"], n60[a]["ins"], n61[b]["ins"]))
        if status == "SAME_SUBGRAPH":
            return
        if status == "DIFFERENT_STRUCTURE":
            frontier.append((role, a, b, status))
            return
        da, db = n60[a]["deps"], n61[b]["deps"]
        if len(da) != len(db):
            frontier.append((role, a, b, "DIFFERENT_DEP_ARITY"))
            return
        unmatched = list(db)
        for index, ca in enumerate(da):
            key = shallow(n60, ca)
            match = next((j for j, cb in enumerate(unmatched) if shallow(n61, cb) == key), None)
            if match is None:
                frontier.append((f"{role}.dep{index}", ca, -1, "MISSING_R61_MATCH"))
                continue
            cb = unmatched.pop(match)
            walk(ca, cb, f"{role}.dep{index}")

    for role in ("r9", "r11"):
        walk(roots60[role], roots61[role], role)

    with prefix.with_suffix(".nodes.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["role", "r60_nid", "r61_nid", "status", "r60_value", "r61_value", "r60_ins", "r61_ins"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in paired:
            w.writerow(dict(zip(fields, row)))

    with prefix.with_suffix(".frontier.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["role", "r60_nid", "r61_nid", "status"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in frontier:
            w.writerow(dict(zip(fields, row)))

    with prefix.with_suffix(".leaves.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["identity", "r60_count", "r61_count", "r60_values", "r61_values", "status"]
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        all_ids = set()
        for role in ("r9", "r11"):
            l60 = Counter((role, leaf_identity(x)) for x in collect_leaves(n60, roots60[role]))
            l61 = Counter((role, leaf_identity(x)) for x in collect_leaves(n61, roots61[role]))
            all_ids.update(l60)
            all_ids.update(l61)
            for identity in sorted(all_ids):
                if identity[0] != role:
                    continue
                a = [x for x in collect_leaves(n60, roots60[role]) if (role, leaf_identity(x)) == identity]
                b = [x for x in collect_leaves(n61, roots61[role]) if (role, leaf_identity(x)) == identity]
                av, bv = sorted({x["value"] or "" for x in a}), sorted({x["value"] or "" for x in b})
                status = "SAME" if av == bv and len(a) == len(b) else "DIFF"
                w.writerow({"identity": f"{identity[0]}:{identity[1]}", "r60_count": len(a), "r61_count": len(b), "r60_values": "|".join(av), "r61_values": "|".join(bv), "status": status})

    summary = Counter(row[3] for row in paired)
    prefix.with_suffix(".summary.txt").write_text(
        f"roots_r60={roots60} roots_r61={roots61}\n"
        f"paired_nodes={len(paired)} differential_frontier={len(frontier)}\n"
        f"statuses={dict(summary)}\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
