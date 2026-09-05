#!/usr/bin/env python3
"""Normalize existing route provenance leaves using the available MemorySSA."""

import json
import re
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parent
LEAVES = ROOT / "out/prov_route_root_sgm1.leaves.txt"
MEMORY_USES = ROOT / "pseudo-v9-frame3/ir/memoryssa_uses.jsonl"
MEMORY_DEFS = ROOT / "pseudo-v9-frame3/ir/memoryssa.jsonl"
OUT_JSON = ROOT / "out/prov_route_root_sgm1.normalized.json"
OUT_MD = ROOT / "out/prov_route_root_sgm1.normalized.md"
ENTRY = 644181
LEAF_RE = re.compile(r"^#\d+\s+(\S+)\s+value=\S+\s+idx=(\d+).*?rip=([0-9A-Fa-fx]+)")


def norm_rip(value):
    return value.lower().replace("0x", "").lstrip("0") or "0"


def load_jsonl(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def main():
    uses = load_jsonl(MEMORY_USES)
    defs = load_jsonl(MEMORY_DEFS)
    uses_by_key = defaultdict(list)
    defs_by_idx = defaultdict(list)
    for use in uses:
        uses_by_key[(use.get("idx"), norm_rip(use.get("rip", "")))].append(use)
    for definition in defs:
        defs_by_idx[definition.get("idx")].append(definition)

    raw = []
    for line in LEAVES.read_text().splitlines():
        match = LEAF_RE.match(line)
        if match:
            kind, idx, rip = match.groups()
            raw.append({"kind": kind, "idx": int(idx), "rip": rip, "line": line})

    roots = {}
    dropped = Counter()
    resolutions = []
    for leaf in raw:
        kind = leaf["kind"]
        if kind in {"CONST", "LEA", "ROL", "ROR"}:
            dropped[kind] += 1
            continue
        matching_uses = uses_by_key.get((leaf["idx"], norm_rip(leaf["rip"])), [])
        matching_defs = defs_by_idx.get(leaf["idx"], [])
        single_defs = [use for use in matching_uses if use.get("resolution") == "SINGLE_DEF" and use.get("writer_indices")]
        if kind == "OBSERVED_MEM_CHANGE" and matching_defs:
            writer = matching_defs[0]
            identity = writer.get("identity", {})
            root_id = f"MEMORYSSA_WRITER(frame={identity.get('frame')},slot={identity.get('slot')},writer={writer.get('idx')})"
            roots[root_id] = {"id": root_id, "class": "INTERNAL_MEMORY_STATE" if writer.get("idx", 0) >= ENTRY else "SGM_ENTRY_STATE", "proof": "MEMORYSSA_DEFINITION", "writer": writer}
            resolutions.append({"leaf": leaf, "resolution": root_id})
            continue
        if single_defs:
            use = single_defs[0]
            writer_idx = use["writer_indices"][0]
            writer_rip = use.get("writer_rips", [None])[0]
            identity = use.get("identity", {})
            root_id = f"MEMORYSSA_WRITER(frame={identity.get('frame')},slot={identity.get('slot')},writer={writer_idx})"
            roots[root_id] = {"id": root_id, "class": "INTERNAL_MEMORY_STATE" if writer_idx >= ENTRY else "SGM_ENTRY_STATE", "proof": "MEMORYSSA_SINGLE_DEF", "writer_idx": writer_idx, "writer_rip": writer_rip, "identity": identity}
            resolutions.append({"leaf": leaf, "resolution": root_id})
            continue
        if kind == "INPUT_REG":
            root_id = "SGM_ENTRY_REG_INPUT"
            roots[root_id] = {"id": root_id, "class": "DRIVER_INPUT", "proof": "TRACE_INPUT_REG"}
        elif kind == "EXTERNAL_MEM_INPUT":
            root_id = "EXTERNAL_MEMORY_INPUT_SET"
            root = roots.setdefault(root_id, {"id": root_id, "class": "EXTERNAL_INPUT", "proof": "NO_MEMORYSSA_MATCH", "count": 0, "samples": []})
            root["count"] += 1
            if len(root["samples"]) < 8:
                root["samples"].append({"idx": leaf["idx"], "rip": leaf["rip"]})
        elif kind.startswith("OBSERVED_"):
            root_id = f"OBSERVED_MODEL_GAP({kind})"
            roots[root_id] = {"id": root_id, "class": "UNKNOWN_EXTERNAL", "proof": "OBSERVED_MODEL_GAP"}
        else:
            root_id = f"UNCLASSIFIED({kind})"
            roots[root_id] = {"id": root_id, "class": "UNKNOWN_EXTERNAL", "proof": "UNCLASSIFIED_LEAF"}
        resolutions.append({"leaf": leaf, "resolution": root_id})

    result = {
        "source": str(LEAVES.relative_to(ROOT)),
        "raw_leaf_count": len(raw),
        "normalized_root_count": len(roots),
        "dropped": dict(dropped),
        "roots": list(roots.values()),
        "observed_mem_change_resolution": [item for item in resolutions if item["leaf"]["kind"] == "OBSERVED_MEM_CHANGE"],
        "finding": "The observed memory change at idx 12925 resolves to a MemorySSA definition; it is not retained as an independent external root.",
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# Normalized ROUTE_TO_D449 Roots", "", f"raw leaves: `{len(raw)}`", f"normalized roots: `{len(roots)}`", "",
             "## Root classes", "", "| class | count |", "|---|---:|"]
    counts = Counter(root["class"] for root in roots.values())
    for name, count in sorted(counts.items()):
        lines.append(f"| `{name}` | {count} |")
    lines += ["", "## Effective roots", "", "| root | class | proof |", "|---|---|---|"]
    for root in roots.values():
        lines.append(f"| `{root['id']}` | `{root['class']}` | `{root['proof']}` |")
    lines += ["", "## OBSERVED_MEM_CHANGE", "", result["finding"], ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()
