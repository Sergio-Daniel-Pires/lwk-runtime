#!/usr/bin/env python3
"""Lift the semantic causal cut to SGM-entry and compare named boundaries."""

import json
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parent
EVENTS = ROOT / "out/triton_trace64_full/semantic_events.jsonl"
USES = ROOT / "pseudo-v9-frame3/ir/memoryssa_uses.jsonl"
DEFS = ROOT / "pseudo-v9-frame3/ir/memoryssa.jsonl"
REPEATS = ROOT / "pseudo-v9-frame3/ir/repeat_regions.json"
ROUTE = ROOT / "out/route_occurrence_diff.json"
OUT_JSON = ROOT / "out/d449_frontier_lift.json"
OUT_MD = ROOT / "out/d449_frontier_lift.md"
ENTRY = 644181
TARGET = 644801
REGS = ("r9", "r11", "r15", "rcx")


def load_jsonl(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def norm_rip(rip):
    return rip.lower().replace("0x", "").lstrip("0") or "0"


def main():
    uses = load_jsonl(USES)
    defs = load_jsonl(DEFS)
    seed_defs = [item for item in defs if item.get("idx") == 644436 and item.get("identity", {}).get("slot") == 88]
    uses_by_key = defaultdict(list)
    for use in uses:
        uses_by_key[(use.get("idx"), norm_rip(use.get("rip", "")))].append(use)
    writers = defaultdict(list)
    with EVENTS.open() as stream:
        for line in stream:
            event = json.loads(line)
            if event.get("idx", -1) > TARGET:
                break
            compact = {key: event.get(key) for key in ("idx", "rip", "ins", "mnem", "read_regs", "written_regs", "loads", "inputs")}
            for reg in event.get("written_regs", []):
                writers[reg].append(compact)

    visiting = set()

    def lift_reg(reg, before_idx):
        candidates = [event for event in writers.get(reg, []) if event["idx"] < before_idx]
        if not candidates:
            return [{"id": f"SGM_ENTRY_REG({reg})", "class": "SGM_ENTRY_REG", "register": reg}]
        event = candidates[-1]
        idx = event["idx"]
        rip = event["rip"]
        key = (reg, idx)
        if key in visiting:
            return [{"id": f"UNKNOWN_EXTERNAL({reg})", "class": "UNKNOWN_EXTERNAL", "register": reg}]
        if idx < ENTRY:
            return [{"id": f"SGM_ENTRY_REG({reg})", "class": "SGM_ENTRY_REG", "register": reg, "writer_idx": idx}]
        visiting.add(key)
        try:
            if event.get("mnem") == "call":
                return [{"id": f"CALL_RESULT({rip})", "class": "CALL_RESULT", "writer_idx": idx, "rip": rip}]
            if event.get("loads"):
                matching = uses_by_key.get((idx, norm_rip(rip)), [])
                if matching and all(use.get("resolution") == "SINGLE_DEF" for use in matching):
                    use = matching[0]
                    writer_indices = use.get("writer_indices", [])
                    if writer_indices and writer_indices[0] < ENTRY:
                        identity = use.get("identity", {})
                        return [{"id": f"SGM_ENTRY_FRAME_SLOT(+0x{identity.get('slot', 0):X})", "class": "SGM_ENTRY_FRAME_SLOT", "slot": identity.get("slot"), "writer_idx": writer_indices[0]}]
                    identity = use.get("identity", {})
                    return [{"id": f"STACK_PHASE_STATE(slot={identity.get('slot')})", "class": "STACK_PHASE_STATE", "slot": identity.get("slot"), "writer_indices": writer_indices}]
                return [{"id": f"UNKNOWN_EXTERNAL(load@{rip})", "class": "UNKNOWN_EXTERNAL", "writer_idx": idx, "rip": rip}]
            dependencies = []
            for source in event.get("read_regs", []):
                if source in REGS:
                    dependencies.extend(lift_reg(source, idx))
            if dependencies:
                return dependencies
            return [{"id": f"POST_FOLD_STATE({reg})", "class": "POST_FOLD_STATE", "writer_idx": idx, "rip": rip}]
        finally:
            visiting.remove(key)

    lifted = {reg: lift_reg(reg, TARGET + 1) for reg in REGS}
    affine = {item["id"] for reg in ("r9", "r11") for item in lifted[reg]}
    masks = {item["id"] for reg in ("r15", "rcx") for item in lifted[reg]}
    route = json.loads(ROUTE.read_text())
    route_leaves = set()
    for name in ("DL_SGM1", "BL_SGM1"):
        route_leaves.update(route.get("slices", {}).get(name, {}).get("leaves", {}).keys())
    route_leaves_normalized = {item.replace("SGM_ENTRY_FRAME_SLOT", "ENTRY_FRAME_SLOT") for item in route_leaves}
    repeats = json.loads(REPEATS.read_text())[0]["occurrence_ranges"]
    final_round = repeats[-1]
    fold_output_ids = {item["id"] for values in lifted.values() for item in values
                       if item.get("writer_idx", -1) >= final_round[0] and item.get("writer_idx", -1) <= final_round[1]}
    shared_context_anchors = {"ENTRY_FRAME_SLOT(+0x758)"}
    lifted_boundary_ids = {item.replace("SGM_ENTRY_FRAME_SLOT", "ENTRY_FRAME_SLOT") for item in (affine | masks)}
    discriminative_boundaries = sorted(lifted_boundary_ids - shared_context_anchors)
    seed_slot_alias = bool(seed_defs) and any(item.get("identity", {}).get("frame") == 3 for item in seed_defs)
    route_variable_boundaries = {"ENTRY_FRAME_SLOT(+0x7C8)", "ENTRY_FRAME_SLOT(+0x848)"}
    variable_route_intersection = sorted(set(discriminative_boundaries) & route_variable_boundaries)
    lifted_boundary_ids = {item.replace("SGM_ENTRY_FRAME_SLOT", "ENTRY_FRAME_SLOT") for item in (affine | masks)}
    route_intersection = sorted(lifted_boundary_ids & route_leaves_normalized)
    result = {
        "query": "FRONTIER_LIFT(CUT(P), boundary=SGM1_ENTRY)",
        "entry": ENTRY,
        "target": TARGET,
        "lifted": lifted,
        "bundle_intersection": sorted(affine & masks),
        "route_gate_intersection": route_intersection,
        "shared_context_anchors": sorted(shared_context_anchors),
        "discriminative_boundaries": discriminative_boundaries,
        "route_variable_boundaries": sorted(route_variable_boundaries),
        "variable_route_intersection": variable_route_intersection,
        "boundary_identity_aliases": {
            "STACK_PHASE_STATE(slot=88)": {
                "alias": "D449_GEN1_SEED_REACHING_DEF",
                "frame": 3,
                "slot": 88,
                "writer_idx": 644436,
                "memoryssa_definition_present": seed_slot_alias,
            }
        },
        "final_fold_range": final_round,
        "final_fold_boundary_intersection": sorted(fold_output_ids),
        "common_causal_ancestors": sorted(affine & masks),
        "causal_dominators": "NOT_COMPUTED_FROM_FULL_DAG",
        "finding": "The lift reaches shared context anchor +0x758 and a MemorySSA identity alias for the D449 seed slot +0x58; +0x758 is context-only and the seed alias is not yet a proof of a single dominating state.",
        "status": "LIFTED_CONSERVATIVE_BOUNDARIES",
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# D449 Frontier Lift", "", "Query: `FRONTIER_LIFT(CUT(P), boundary=SGM1_ENTRY)`", "",
             f"SGM1 entry: `{ENTRY}`; producer: `{TARGET}`.", "", "## Lifted bundles", "",
             "| bundle | lifted boundary |", "|---|---|"]
    for bundle, regs in (("AFFINE_INPUT", ("r9", "r11")), ("MERGE_MASK", ("r15", "rcx"))):
        values = sorted({item["id"] for reg in regs for item in lifted[reg]})
        lines.append(f"| `{bundle}` | `{values}` |")
    lines += ["", f"Bundle intersection: `{result['bundle_intersection']}`",
              f"Shared context anchors: `{result['shared_context_anchors']}`",
              f"Discriminative boundaries: `{result['discriminative_boundaries']}`",
              f"Route-gate intersection: `{result['route_gate_intersection']}`",
              f"Variable route intersection: `{result['variable_route_intersection']}`",
              f"Final fold range: `{final_round}`",
              f"Final-fold boundary intersection: `{result['final_fold_boundary_intersection']}`",
              f"Common causal ancestors: `{result['common_causal_ancestors']}`",
              "Causal dominators: `NOT_COMPUTED_FROM_FULL_DAG`", "", result["finding"], ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()
