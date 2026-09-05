#!/usr/bin/env python3
"""Find exact memory/register values crossing adjacent observed repeat rounds."""

from collections import defaultdict
from pathlib import Path

import orjson


def main():
    repeats = orjson.loads(Path("pseudo-v9-frame3/ir/repeat_regions.json").read_bytes())
    rounds = repeats[0]["occurrence_ranges"]
    boundaries = [(start, end, rounds[number + 1][0], rounds[number + 1][1])
                  for number, (start, end) in enumerate(rounds[:-1])]
    target = {index for boundary in boundaries for index in boundary}
    by_round = [
        {"memory_writes": {}, "memory_reads": {}, "memory_first": {}, "register_writes": set(),
         "register_first": {}}
        for _ in rounds
    ]
    boundary_indexes = {value for pair in boundaries for value in pair}
    round_number = 0
    for line in Path("out/triton_trace64_full/semantic_events.jsonl").open("rb"):
        raw = orjson.loads(line)
        idx = int(raw["idx"])
        while round_number < len(rounds) and idx > rounds[round_number][1]:
            round_number += 1
        if round_number >= len(rounds) or idx < rounds[round_number][0]:
            continue
        item = by_round[round_number]
        for reg in raw.get("written_regs", []):
            item["register_writes"].add(reg)
            item["register_first"].setdefault(reg, "write")
        for reg in raw.get("read_regs", []):
            item["register_first"].setdefault(reg, "read")
        for store in raw.get("stores", []):
            if store.get("access") == "write":
                item["memory_writes"][store["ea"]] = {"idx": idx, "rip": raw["rip"], "value": store.get("new")}
                item["memory_first"].setdefault(store["ea"], "write")
        for load in raw.get("loads", []):
            if load.get("access") == "read":
                item["memory_reads"][load["ea"]] = {"idx": idx, "rip": raw["rip"], "value": load.get("old")}
                item["memory_first"].setdefault(load["ea"], "read")

    carries = []
    d449_idx = 650449
    for number, (start, end, next_start, next_end) in enumerate(boundaries):
        current = by_round[number]
        following = by_round[number + 1]
        for ea in sorted(set(current["memory_writes"]) & set(following["memory_first"])):
            if following["memory_first"][ea] != "read":
                continue
            carries.append({
                "kind": "MEMORY",
                "identity": ea,
                "from_round": number + 1,
                "to_round": number + 2,
                "writer": current["memory_writes"][ea],
                "reader": following["memory_reads"][ea],
                "crosses_d449": current["memory_writes"][ea]["idx"] <= d449_idx <= following["memory_reads"][ea]["idx"],
            })
        for reg in sorted(current["register_writes"] & set(following["register_first"])):
            if following["register_first"][reg] != "read":
                continue
            carries.append({"kind": "REGISTER", "identity": reg, "from_round": number + 1,
                            "to_round": number + 2, "crosses_d449": False})
    result = {"rounds": len(rounds), "round_width": rounds[0][1] - rounds[0][0] + 1,
              "carry_count": len(carries),
              "crosses_d449_count": sum(carry["crosses_d449"] for carry in carries),
              "carries": carries}
    output = Path("out/loop_carry.json")
    output.write_bytes(orjson.dumps(result, option=orjson.OPT_INDENT_2))
    lines = ["# Loop-Carried State", "", f"rounds={len(rounds)} width={result['round_width']}",
             f"carries={len(carries)} crosses_d449={result['crosses_d449_count']}", "",
             "| kind | identity | first writer | next reader | crosses D449 |", "|---|---|---|---|---|"]
    for carry in carries:
        lines.append(f"| {carry['kind']} | `{carry['identity']}` | "
                      f"`{carry.get('writer', {}).get('rip')} @ {carry.get('writer', {}).get('idx')}` | "
                      f"`{carry.get('reader', {}).get('rip')} @ {carry.get('reader', {}).get('idx')}` | "
                      f"`{carry['crosses_d449']}` |")
    Path("out/loop_carry.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("wrote out/loop_carry.json and out/loop_carry.md")


if __name__ == "__main__":
    main()
