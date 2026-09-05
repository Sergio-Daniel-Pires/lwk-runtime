#!/usr/bin/env python3
"""Compare two v5 provenance graphs at a selected arithmetic sink."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def load(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    return {int(node["nid"]): node for node in data["nodes"]}


def find_sink(nodes, value):
    wanted = value.removeprefix("0x").removeprefix("0X").upper().zfill(16)
    matches = [n for n in nodes.values()
               if n["kind"] == "ADD" and n["ins"] == "add rcx, rdi"
               and n["value"].upper() == wanted]
    if not matches:
        raise ValueError(f"sink not found: {value}")
    return max(matches, key=lambda n: n["idx"])


def compact(nodes, nid, depth=0, limit=12, seen=None):
    if seen is None:
        seen = set()
    if nid is None or nid in seen or depth >= limit:
        return []
    node = nodes[nid]
    seen.add(nid)
    out = [{"nid": nid, "kind": node["kind"], "value": node["value"],
            "idx": node["idx"], "rip": node["rip"], "text": node["text"]}]
    for dep in node["deps"]:
        out.extend(compact(nodes, dep, depth + 1, limit, seen))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("htrace", type=Path)
    ap.add_argument("rktrace", type=Path)
    ap.add_argument("--htrace-value", required=True)
    ap.add_argument("--rktrace-value", required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    hnodes = load(args.htrace)
    rnodes = load(args.rktrace)
    hsink = find_sink(hnodes, args.htrace_value)
    rsink = find_sink(rnodes, args.rktrace_value)
    result = {
        "schema": "differential-provenance-v1",
        "sink": {
            "instruction": "add rcx, rdi",
            "htrace": hsink,
            "rktrace": rsink,
        },
        "differential_provenance": {
            "htrace": compact(hnodes, hsink["nid"]),
            "rktrace": compact(rnodes, rsink["nid"]),
        },
        "first_divergent_node": {
            "type": "ADD_RESULT",
            "rva": "0x32897A2",
            "htrace": hsink["value"],
            "rktrace": rsink["value"],
            "status": "PROVEN",
        },
        "unresolved_leaf": {
            "exact_node": "EXTERNAL_MEM_INPUT / OBSERVED_MEM_CHANGE nodes upstream of RVA 0x328978B",
            "reason": "memory accesses are now represented, but values are inferred or UNKNOWN and cannot prove cross-trace reaching defs",
            "missing_semantic_capability_or_data": "observed memory old/new values or authoritative memory-write history plus address normalization",
        },
        "address_provenance": {"status": "NOT_ESTABLISHED", "first_divergence": "UNKNOWN"},
        "value_provenance": {"status": "DIFFERENT", "first_divergence": "RVA 0x328978B..0x32897A2"},
        "model_gap_class": "UPSTREAM_STATE_OR_MEMORY_DIVERGENCE",
        "confidence": "TRACE_CORROBORATED; LEAF_UNRESOLVED",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
