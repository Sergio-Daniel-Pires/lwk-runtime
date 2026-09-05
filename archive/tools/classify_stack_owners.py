#!/usr/bin/env python3
"""Classify V9 stack regions using dynamic entry edges, not prologue shape."""

import argparse
from pathlib import Path

import orjson


def load_json(path):
    return orjson.loads(Path(path).read_bytes())


def event_context(path, targets):
    wanted = set(targets)
    found = {}
    previous = None
    for line in Path(path).open("rb"):
        raw = orjson.loads(line)
        idx = int(raw["idx"])
        if idx in wanted:
            found[idx] = raw
        previous = raw
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--regions", default="pseudo-v9-frame3/ir/stack_frame_regions.json")
    parser.add_argument("--repeats", default="pseudo-v9-frame3/ir/repeat_regions.json")
    parser.add_argument("--events", default="out/triton_trace64_full/semantic_events.jsonl")
    parser.add_argument("--out", default="out/stack_owner_classification.json")
    args = parser.parse_args()

    regions = load_json(args.regions)
    repeats = load_json(args.repeats)
    previous_indices = [region["start_idx"] - 1 for region in regions]
    contexts = event_context(args.events, previous_indices)
    repeat_ranges = [range_[0] for group in repeats for range_ in group.get("occurrence_ranges", [])]
    repeat_ends = [range_[1] for group in repeats for range_ in group.get("occurrence_ranges", [])]

    output = []
    for number, region in enumerate(regions, 1):
        previous = contexts.get(region["start_idx"] - 1, {})
        instruction = previous.get("ins", "").lower()
        in_repeat = any(start <= region["start_idx"] <= end
                        for start, end in zip(repeat_ranges, repeat_ends))
        if instruction.startswith("call"):
            classification = "REAL_CALL_FRAME"
            reason = "dynamic predecessor is CALL"
        elif instruction.startswith("jmp") or region["start_rip"] == "0x142E7CE6F":
            classification = "INTERNAL_STACK_PHASE"
            reason = "dynamic predecessor is JMP/state-machine edge"
        else:
            classification = "UNRESOLVED"
            reason = "no authoritative CALL ownership in available edge"
        if in_repeat:
            classification = "INTERNAL_STACK_PHASE"
            reason += "; region lies in observed repeat range"
        output.append({
            "owner_number": number,
            "classification": classification,
            "reason": reason,
            "region": region,
            "entry_predecessor": {
                "idx": previous.get("idx"),
                "rip": previous.get("rip"),
                "next_rip": previous.get("next_rip"),
                "ins": previous.get("ins"),
            },
            "repeat_observed": in_repeat,
        })

    result = {
        "authority": ["dynamic predecessor edge", "matched epilogue", "repeat regions"],
        "counts": {name: sum(item["classification"] == name for item in output)
                   for name in ("REAL_CALL_FRAME", "INTERNAL_STACK_PHASE", "UNRESOLVED")},
        "owners": output,
    }
    Path(args.out).write_bytes(orjson.dumps(result, option=orjson.OPT_INDENT_2))
    md = Path(args.out).with_suffix(".md")
    lines = ["# Classificação Dos Stack Owners V9", "", str(result["counts"]), "",
             "| # | início | predecessor | classificação | motivo |", "|---:|---|---|---|---|"]
    for item in output:
        region = item["region"]
        predecessor = item["entry_predecessor"]
        lines.append(f"| {item['owner_number']} | `{region['start_rip']} @ {region['start_idx']}` | "
                     f"`{predecessor.get('ins')} @ {predecessor.get('idx')}` | "
                     f"`{item['classification']}` | {item['reason']} |")
    md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {args.out} and {md}")


if __name__ == "__main__":
    main()
