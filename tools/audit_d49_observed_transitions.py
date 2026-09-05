#!/usr/bin/env python3
"""Find every trace64 memory touch between an observed load and its writer."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path


def number(value):
    if value is None or value == "" or str(value).upper() == "UNKNOWN":
        return None
    return int(str(value), 16)


def access_kind(event, memory):
    access = memory.get("access", "")
    if access and access.lower() != "unknown":
        return access.upper()
    instruction = (event.get("ins") or "").lower().strip()
    if instruction.startswith("pop "):
        return "WRITE"
    if instruction.startswith("push "):
        return "READ"
    return "UNKNOWN"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("events", type=Path)
    parser.add_argument("observed", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    targets = []
    with args.observed.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            row["load_ea_num"] = int(row["load_ea"], 16)
            row["load_value_num"] = int(row["load_value"], 16)
            row["writer_seq_num"] = int(row["writer_seq"])
            row["writer_ea_num"] = int(row["writer_ea"], 16)
            targets.append(row)

    # The observed report stores distance but not load event index. Recover it
    # from writer_seq + distance, which is the trace event ordering.
    by_interval = []
    for target in targets:
        target["load_seq_num"] = target["writer_seq_num"] + int(target["distance"])
        by_interval.append(target)

    rows = []
    with args.events.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            event = json.loads(line)
            idx = int(event["idx"])
            tid = int(event["tid"])
            for target in by_interval:
                if not target["writer_seq_num"] <= idx <= target["load_seq_num"]:
                    continue
                for memory in event.get("memory", []):
                    ea = number(memory.get("ea"))
                    if ea != target["load_ea_num"]:
                        continue
                    if idx == target["load_seq_num"]:
                        role = "OBSERVED_LOAD"
                    elif idx == target["writer_seq_num"]:
                        role = "REPORTED_WRITER"
                    else:
                        role = "INTERVENING_ACCESS"
                    rows.append({
                        "observed_id": target["observed_id"], "tid": tid,
                        "seq": idx, "role": role, "rip": event["rip"],
                        "instruction": event.get("ins", ""),
                        "ea": memory.get("ea", ""), "width": memory.get("size", ""),
                        "access": access_kind(event, memory),
                        "old": memory.get("old", ""), "new": memory.get("new", "UNKNOWN"),
                        "trace_flags": memory.get("trace_flags", ""),
                    })

    with args.out.open("w", encoding="utf-8", newline="") as stream:
        fields = ["observed_id", "tid", "seq", "role", "rip", "instruction",
                  "ea", "width", "access", "old", "new", "trace_flags"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda row: (int(row["observed_id"]), row["seq"])))

    per_target = defaultdict(list)
    for row in rows:
        per_target[row["observed_id"]].append(row)
    print(f"observed={len(targets)}")
    print(f"interval_accesses={len(rows)}")
    print(f"with_intervening_access={sum(any(r['role'] == 'INTERVENING_ACCESS' for r in rs) for rs in per_target.values())}")
    print(f"without_intervening_access={sum(not any(r['role'] == 'INTERVENING_ACCESS' for r in rs) for rs in per_target.values())}")
    print(f"with_intervening_write={sum(any(r['role'] == 'INTERVENING_ACCESS' and r['access'] in {'WRITE', 'READWRITE'} for r in rs) for rs in per_target.values())}")
    print(f"without_intervening_write={sum(not any(r['role'] == 'INTERVENING_ACCESS' and r['access'] in {'WRITE', 'READWRITE'} for r in rs) for rs in per_target.values())}")
    for target in targets:
        accesses = per_target[target["observed_id"]]
        intervening = [r for r in accesses if r["role"] == "INTERVENING_ACCESS"]
        print(f"id={target['observed_id']} writer={target['writer_seq']} load={target['writer_seq_num'] + int(target['distance'])} intervening={len(intervening)}")


if __name__ == "__main__":
    main()
