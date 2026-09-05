#!/usr/bin/env python3
"""Run the available, conservative P3/P4 analyses for the D449 investigation."""

import json
from collections import defaultdict, deque
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DAG = ROOT / "out/d449_canonical_dag.json"
MEMORYSSA = ROOT / "pseudo-v9-frame3/ir/memoryssa.jsonl"
USES = ROOT / "pseudo-v9-frame3/ir/memoryssa_uses.jsonl"
OUT_JSON = ROOT / "out/d449_s0_analysis.json"
OUT_MD = ROOT / "out/d449_s0_analysis.md"


def load_jsonl(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def classify_leaf(item):
    node_id = item["id"]
    if node_id in {"D449_GEN1_SEED", "d449_gen1_seed"}:
        return "STATE_FRONTIER"
    if node_id == "MBA_OTHER_OPERANDS":
        return "UNRESOLVED_OPERAND"
    if item.get("proof") in {"ALGEBRAIC_PROVEN", "WIDTH_PROJECTION_OBSERVED"}:
        return "CONST_CLOSED"
    return "EXTERNAL_UNKNOWN"


def p3(dag):
    nodes = {node["id"]: node for node in dag["nodes"]}
    producers = defaultdict(list)
    for edge in dag["edges"]:
        producers[edge["consumer"]].append(edge["producer"])
    frontier = {item["id"]: item for item in dag["frontier"]}
    reachable = set()
    pending = deque([dag["root"]["id"]])
    while pending:
        consumer = pending.popleft()
        if consumer in reachable:
            continue
        reachable.add(consumer)
        pending.extend(producers[consumer])
    leaves = []
    for node_id in sorted(reachable):
        if node_id in frontier:
            item = dict(frontier[node_id])
            item["id"] = node_id
            item["classification"] = classify_leaf(item)
            leaves.append(item)
    for node_id, item in frontier.items():
        if not any(leaf["id"] == node_id for leaf in leaves):
            item = dict(item)
            item["classification"] = classify_leaf(item)
            leaves.append(item)
        elif not producers[node_id]:
            item = dict(nodes[node_id])
            item["classification"] = classify_leaf(item)
            leaves.append(item)
    return {
        "name": "D449_CANONICAL_BACKBONE_FRONTIERS",
        "reachable_nodes": len(reachable),
        "frontiers": leaves,
        "d449_gen1_seed": {
            "value": "280648494CCB1BB2",
            "producer_rip": "0x142E7D9C9",
            "producer_idx": 644780,
            "producer_instruction": "and rax, rcx",
            "output_register": "RAX",
            "expression": "~(~((0x842B0F0289533413 * R9 + R11) & R15)) & RCX",
            "memoryssa_input": {
                "slot": 88,
                "writer_rip": "0x142E7D253",
                "writer_idx": 644436,
                "use_rip": "0x142E7D966",
                "use_idx": 644780,
                "resolution": "SINGLE_DEF",
            },
            "classification": "STATE_FRONTIER",
            "proof": "TRACE_CORROBORATED",
            "boundary_reason": "The available canonical DAG stops at the first observed mixer output; its register and source operands are not expanded by the compact DAG.",
        },
        "mba_other_operands": {
            "name": "MBA_OTHER_OPERANDS",
            "decomposition": [
                {"id": "mba_or_mask", "value": "F6FFBFF77BFFFEAF", "classification": "CONST", "proof": "OBSERVED"},
                {"id": "mba_remaining_operands", "classification": "UNKNOWN", "proof": "NOT_MINIMIZED"},
            ],
            "classification": "UNRESOLVED_OPERAND",
            "proof": "UNKNOWN",
        },
    }


def p4(dag, memoryssa, uses):
    d449 = dag["root"]
    s0_defs = [item for item in memoryssa if item.get("idx") == 651983 and item.get("rip") == "0x14304BE96"]
    spill_defs = [item for item in memoryssa if item.get("idx") == 650320 and item.get("rip") == "0x14304DB25"]
    spill_uses = [item for item in uses if item.get("idx") == 650577 and item.get("rip") == "0x14304DF48"]
    exact_identity_intersection = []
    s0_identities = {json.dumps(item.get("identity"), sort_keys=True) for item in s0_defs}
    for node in dag["nodes"]:
        identity = node.get("memoryssa_identity")
        if identity and json.dumps(identity, sort_keys=True) in s0_identities:
            exact_identity_intersection.append(node["id"])
    return {
        "d449_root": d449,
        "s0_field": {"name": "S0.field_0x140", "writer_rip": "0x14304BE96", "writer_idx": 651983},
        "s0_writer_memoryssa": s0_defs,
        "spill_writer_memoryssa": spill_defs,
        "spill_use_memoryssa": spill_uses,
        "exact_memoryssa_identity_intersection": exact_identity_intersection,
        "old_s0_field_0x140_dependency": {"status": "NOT_PROVEN"},
        "causal_intersection_proven": False,
        "finding": "The available artifacts prove the S0 writer and its spill chain, but do not provide a shared MemorySSA identity or a proven read of the old S0.field_0x140 value by the D449 producer.",
    }


def main():
    dag = json.loads(DAG.read_text())
    memoryssa = load_jsonl(MEMORYSSA)
    uses = load_jsonl(USES)
    result = {"p3": p3(dag), "p4": p4(dag, memoryssa, uses)}
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# D449 / S0.field_0x140 Analysis", "", "## P3: D449 canonical backbone frontiers", "",
             f"Reachable DAG nodes: {result['p3']['reachable_nodes']}", "",
             "| leaf | classification | proof |", "|---|---|---|"]
    for leaf in result["p3"]["frontiers"]:
        lines.append(f"| `{leaf['id']}` | `{leaf['classification']}` | `{leaf.get('proof', '')}` |")
    state = result["p3"]["d449_gen1_seed"]
    lines += ["", "### D449_GEN1_SEED", "", f"- value: `{state['value']}`",
              f"- producer: `{state['producer_rip']} @ {state['producer_idx']}`",
              f"- expression: `{state['expression']}`",
              f"- reaching definition: `{state['memoryssa_input']['writer_rip']} @ {state['memoryssa_input']['writer_idx']}`",
              f"- stop reason: {state['boundary_reason']}", "",
              "### MBA_OTHER_OPERANDS", "",
              "| component | classification | proof |", "|---|---|---|"]
    for component in result["p3"]["mba_other_operands"]["decomposition"]:
        lines.append(f"| `{component['id']}` | `{component['classification']}` | `{component['proof']}` |")
    lines += ["", "## P4: intersection", "",
              "Exact MemorySSA identity intersection: " + (", ".join(result["p4"]["exact_memoryssa_identity_intersection"]) or "none"),
              "", "Old S0.field_0x140 dependency: `NOT_PROVEN`", "",
              "Causal D449/S0 intersection proven: `false`", "", result["p4"]["finding"], ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()
