#!/usr/bin/env python3
"""Compute a conservative semantic causal cut for D449_SELECTED.

This is an offline query over existing Trace64, MemorySSA and the reduced
bit-directed formula. It intentionally reports named semantic frontiers rather
than lowN(register) as final causes.
"""

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BIT_SLICE = ROOT / "out/d449_bit_slice.json"
EVENTS = ROOT / "out/triton_trace64_full/semantic_events.jsonl"
MEMORY_USES = ROOT / "pseudo-v9-frame3/ir/memoryssa_uses.jsonl"
OUT_JSON = ROOT / "out/d449_causal_cut.json"
OUT_MD = ROOT / "out/d449_causal_cut.md"
TARGET_RIP = "0000000142E7D9C9"
TARGET_IDX = 644801
RELEVANT_REGS = ("r9", "r11", "r15", "rcx")


def load_jsonl(path):
    with path.open() as stream:
        return [json.loads(line) for line in stream if line.strip()]


def memory_use_for(memory_uses, idx, rip):
    return [item for item in memory_uses if item.get("idx") == idx and item.get("rip", "").upper() == rip.upper()]


def main():
    bit_slice = json.loads(BIT_SLICE.read_text())
    memory_uses = load_jsonl(MEMORY_USES)
    last_writers = {}
    target_event = None
    with EVENTS.open() as event_stream:
        event_iter = (json.loads(line) for line in event_stream if line.strip())
        for event in event_iter:
            if event.get("idx", -1) > TARGET_IDX:
                break
            for reg in event.get("written_regs", []):
                if reg in RELEVANT_REGS:
                    last_writers[reg] = event
            if event.get("rip", "").upper() == TARGET_RIP and event.get("idx") == TARGET_IDX:
                target_event = event

    raw_frontiers = []
    operand_records = []
    for reg in RELEVANT_REGS:
        writer = last_writers.get(reg)
        if not writer:
            frontier = {
                "id": f"SGM1_PRE_MERGE_STATE.{reg}",
                "classification": "UNKNOWN_FRONTIER",
                "proof": "NOT_RESOLVED_IN_AVAILABLE_TRACE_WINDOW",
                "affects": "A.bit4/A.bit26" if reg in {"r9", "r11"} else "merge selector bits",
            }
            raw_frontiers.append(frontier)
            operand_records.append({"register": reg, "frontier": frontier})
            continue
        uses = memory_use_for(memory_uses, writer["idx"], writer["rip"])
        is_load = bool(writer.get("loads"))
        if is_load and uses and all(use.get("resolution") == "SINGLE_DEF" for use in uses):
            identity = uses[0].get("identity", {})
            frontier_id = f"SGM1_STACK_PHASE.frame{identity.get('frame')}.slot{identity.get('slot')}"
            classification = "STACK_PHASE_STATE"
            proof = "MEMORYSSA_SINGLE_DEF"
        else:
            frontier_id = f"SGM1_PRE_MERGE_STATE.{reg}"
            classification = "UNKNOWN_FRONTIER"
            proof = "TRACE_CORROBORATED_LAST_WRITER"
        frontier = {
            "id": frontier_id,
            "classification": classification,
            "proof": proof,
            "register": reg,
            "last_writer": {"idx": writer["idx"], "rip": writer["rip"], "ins": writer.get("ins")},
            "affects": "A.bit4/A.bit26" if reg in {"r9", "r11"} else "merge selector bits",
        }
        raw_frontiers.append(frontier)
        operand_records.append({"register": reg, "frontier": frontier, "memoryssa_uses": uses})

    affine_members = [item for item in raw_frontiers if item["register"] in {"r9", "r11"}]
    merge_members = [item for item in raw_frontiers if item["register"] in {"r15", "rcx"}]
    frontiers = [
        {
            "id": "SGM1_AFFINE_INPUT_STATE",
            "classification": "UNKNOWN_FRONTIER",
            "proof": "TRACE_CORROBORATED_LAST_WRITERS",
            "members": affine_members,
            "affects": "A.bit4/A.bit26",
        },
        {
            "id": "SGM1_MERGE_MASK_STATE",
            "classification": "UNKNOWN_FRONTIER",
            "proof": "TRACE_CORROBORATED_LAST_WRITERS",
            "members": merge_members,
            "affects": "selector bits {4,6,8,26,31}",
        },
    ]

    result = {
        "query": "SEMANTIC_CAUSAL_CUT(P)",
        "sink": {
            "id": "D449_SELECTED",
            "predicate": "selector5 == 0x0D",
            "observed_equivalent": "A.bit4 && A.bit26 for SGM#1 observed merge bits",
            "demand_mask": {"A": "0x04000010", "bits": [4, 26]},
        },
        "canonical_macros": [
            "ROL8_ROR8 -> VALUE_IDENTITY",
            "NOT_AND_NOT_AND -> MASKED_AFFINE_STATE_MERGE",
            "FINAL_OR_AND_MUL -> D449_STATUS_ENCODER_5BIT",
        ],
        "internal_nodes": {
            "affine": "D449_AFFINE_LOW27",
            "sinks": ["A_BIT4", "A_BIT26"],
            "no_lowN_register_frontier": True,
        },
        "target_event": {"rip": f"0x{TARGET_RIP}", "idx": TARGET_IDX, "found": target_event is not None},
        "cut": frontiers,
        "operand_records": operand_records,
        "sensitivity_filter": "NOT_AVAILABLE_AS_A_SINGLE_NORMALIZED_ARTIFACT; no additional leaves were promoted without proof.",
        "status": "CONSERVATIVE_CUT_WITH_UNRESOLVED_FRONTIERS",
    }
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n")
    lines = ["# D449 Semantic Causal Cut", "", "Query: `SEMANTIC_CAUSAL_CUT(P)`", "",
             "## Sink", "", "`D449_SELECTED` with demand mask `A & 0x04000010 == 0x04000010`.",
             "", "Observed SGM#1 predicate: `A.bit4 && A.bit26`.", "", "## Canonical internal graph", "",
             "```text", "P", "|", "D449_STATUS_ENCODER_5BIT", "|", "D449_AFFINE_LOW27", "|-- A_BIT4",
             "`-- A_BIT26", "```", "", "## Minimal semantic cut", "", "| frontier | class | affects | proof |", "|---|---|---|---|"]
    for frontier in frontiers:
        lines.append(f"| `{frontier['id']}` | `{frontier['classification']}` | `{frontier['affects']}` | `{frontier['proof']}` |")
    lines += ["", "## Policy", "", "No `lowN(register)` node is emitted as a final frontier.",
              "The cut remains conservative where MacroIR/facts/sensitivity do not expose a normalized named frontier.", ""]
    OUT_MD.write_text("\n".join(lines))
    print(f"wrote {OUT_JSON} and {OUT_MD}")


if __name__ == "__main__":
    main()
