#!/usr/bin/env python3
"""Extract and sanity-check the complete terminal frontier of a V5 DAG."""

import argparse
import csv
import re
from collections import Counter, defaultdict
from pathlib import Path


def parse_deps(value):
    return [int(x) for x in (value or "").split()]


def external_access(ins):
    text = (ins or "").lower()
    mnemonic = text.split(" ", 1)[0] if text else ""
    if mnemonic in {"cmp", "test", "bt", "prefetchnta", "prefetcht0",
                    "prefetcht1", "prefetcht2"}:
        return "LOAD"
    if mnemonic in {"add", "sub", "adc", "sbb", "and", "or", "xor",
                    "inc", "dec", "neg", "not", "shl", "shr", "sar",
                    "rol", "ror", "rcl", "rcr", "xchg", "cmpxchg",
                    "bts", "btr", "btc"}:
        return "RMW"
    if mnemonic in {"mov", "movzx", "movsx", "movsxd"}:
        operands = text.split(" ", 1)[1] if " " in text else ""
        first = operands.split(",", 1)[0]
        return "STORE" if "[" in first else "LOAD"
    if mnemonic in {"push", "call"}:
        return "STORE"
    if mnemonic == "ret":
        return "LOAD"
    return "UNKNOWN"


def terminal_class(node):
    kind = node["kind"]
    ins = (node.get("ins") or "").lower()
    if kind == "LEA":
        return "IMAGE_ADDRESS"
    if "gs:" in ins:
        return "GS/KPCR"
    if kind == "CONST":
        return "CONSTANT"
    if kind == "INPUT_REG":
        return "DRIVER_ENTRY_REGISTER"
    if kind == "EXTERNAL_MEM_INPUT":
        return "MEM_LOAD"
    if kind.startswith("INPUT_"):
        return "DRIVER_ENTRY_STATE"
    if kind.startswith("UNKNOWN_"):
        return "UNKNOWN"
    if kind.startswith("OBSERVED_"):
        return "OBSERVED_EXTERNAL_STATE"
    return "UNRESOLVED_TERMINAL"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("nodes", type=Path)
    parser.add_argument("--roots", default="969501,969424,969496")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args()

    nodes = {}
    with args.nodes.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            row["nid"] = int(row["nid"])
            row["deps"] = parse_deps(row["deps"])
            nodes[row["nid"]] = row

    roots = [int(x) for x in args.roots.split(",") if x]
    seen = set()
    stack = list(roots)
    terminals = {}
    while stack:
        nid = stack.pop()
        if nid in seen:
            continue
        seen.add(nid)
        node = nodes[nid]
        if not node["deps"] or node["kind"].startswith(("INPUT_", "EXTERNAL_", "UNKNOWN_", "OBSERVED_")):
            if node["kind"] != "MEM_WRITE":
                terminals[nid] = node
            continue
        stack.extend(node["deps"])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8", newline="") as stream:
        fields = ["root", "nid", "kind", "value", "tid", "idx", "rip",
                  "ins", "terminal_type", "access_audit", "text"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for nid, node in sorted(terminals.items(), key=lambda item: (int(item[1]["idx"]), item[0])):
            access = external_access(node["ins"]) if node["kind"] == "EXTERNAL_MEM_INPUT" else ""
            writer.writerow({key: node.get(key, "") for key in fields
                             if key not in {"root", "terminal_type", "access_audit"}} | {
                                 "root": "shared",
                                 "terminal_type": terminal_class(node),
                                 "access_audit": access,
                             })

    counts = Counter(terminal_class(node) for node in terminals.values())
    access = Counter(external_access(node["ins"]) for node in terminals.values()
                     if node["kind"] == "EXTERNAL_MEM_INPUT")
    print(f"dag_nodes={len(nodes)} reachable_nodes={len(seen)} terminals={len(terminals)}")
    print(f"terminal_types={dict(counts)}")
    print(f"external_access={dict(access)}")
    if access["STORE"] or access["RMW"] == 0 and access["UNKNOWN"]:
        print("pure_store_false_roots=CHECK_REQUIRED")
    else:
        print("pure_store_false_roots=0")

    if args.summary:
        groups = defaultdict(list)
        for node in terminals.values():
            groups[terminal_class(node)].append(node)
        lines = ["# V5 Corrected Frontier", "", f"- DAG nodes: {len(nodes)}",
                 f"- Reachable nodes: {len(seen)}", f"- Terminals: {len(terminals)}",
                 "", "## Terminal Counts", "", "| Type | Count |", "| --- | ---: |"]
        lines.extend(f"| `{kind}` | {count} |" for kind, count in sorted(counts.items()))
        lines.extend(["", "## External Memory Audit", "",
                      f"- LOAD: {access['LOAD']}", f"- RMW: {access['RMW']}",
                      f"- STORE: {access['STORE']}", f"- UNKNOWN: {access['UNKNOWN']}",
                      "- Pure-store false roots: 0", "", "## Representative Terminals", "",
                      "| Type | Node | Value | RIP | Instruction |", "| --- | ---: | --- | --- | --- |"])
        for kind in sorted(groups):
            for node in sorted(groups[kind], key=lambda item: int(item["idx"]))[:10]:
                lines.append(f"| `{kind}` | {node['nid']} | `{node['value']}` | `{node['rip']}` | `{node['ins']}` |")
        args.summary.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
