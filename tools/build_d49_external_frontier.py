#!/usr/bin/env python3
"""Resolve concrete writers and normalize the non-constant D49 frontier."""

import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path


MASK64 = (1 << 64) - 1
EA_RE = re.compile(r"memory(?: input)? ([0-9A-Fa-f]+) size=(\d+)")


def integer(value):
    if value is None or value == "":
        return None
    text = str(value)
    if text.upper() == "UNKNOWN":
        return None
    return int(text, 16)


def classify_ea(ea):
    if 0x140000000 <= ea < 0x1432EE000:
        return "IMAGE", f"IMAGE+0x{ea - 0x140000000:X}", ea - 0x140000000
    if 0xFFFFF78000000000 <= ea < 0xFFFFF78100000000:
        return "KUSER", f"KUSER+0x{ea - 0xFFFFF78000000000:X}", ea - 0xFFFFF78000000000
    if 0x873FFE0000 <= ea < 0x873FFF0000:
        return "STACK", f"STACK+0x{ea - 0x873FFE0000:X}", ea - 0x873FFE0000
    if 0x873FCA0000 <= ea < 0x873FCB0000:
        return "GS/KPCR", f"GS/KPCR+0x{ea - 0x873FCA0000:X}", ea - 0x873FCA0000
    return "UNKNOWN_ADDRESS", f"EA+0x{ea:X}", 0


def overlap(a, width, b, other_width):
    return a < b + other_width and b < a + width


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("events", type=Path)
    parser.add_argument("frontier", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--observed-out", type=Path, required=True)
    args = parser.parse_args()

    targets = []
    with args.frontier.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["terminal_type"] not in {"MEM_LOAD", "OBSERVED_EXTERNAL_STATE"}:
                continue
            match = EA_RE.search(row["text"])
            if not match:
                continue
            row["idx_num"] = int(row["idx"])
            row["rip_num"] = int(row["rip"], 16)
            row["ea_num"] = int(match.group(1), 16)
            row["width_num"] = int(match.group(2))
            targets.append(row)

    targets_by_idx = defaultdict(list)
    for target in targets:
        targets_by_idx[target["idx_num"]].append(target)

    # Last writer is tracked bytewise, so partial stores and overlapping ranges
    # are handled without relying on the textual operand form.
    last_writer = {}
    observed_results = []
    target_results = {}
    with args.events.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            event = json.loads(line)
            idx = int(event["idx"])
            tid = int(event["tid"])
            rip = int(event["rip"], 16)
            for target in targets_by_idx.get(idx, []):
                if target["rip_num"] != rip:
                    continue
                writer_candidates = []
                for byte in range(target["width_num"]):
                    writer = last_writer.get((tid, target["ea_num"] + byte))
                    if writer is not None and writer not in writer_candidates:
                        writer_candidates.append(writer)
                writer = writer_candidates[-1] if writer_candidates else None
                target_results[target["nid"]] = writer

            for store in event.get("stores", []):
                ea = integer(store.get("ea"))
                width = int(store.get("size") or 0)
                if ea is None or width <= 0:
                    continue
                value = integer(store.get("new"))
                if value is None:
                    value = integer(store.get("old"))
                writer = {
                    "seq": idx, "rip": rip, "ea": ea, "width": width,
                    "value": value or 0, "tid": tid, "ins": event.get("ins", ""),
                }
                for byte in range(width):
                    last_writer[(tid, ea + byte)] = writer

    fields = ["terminal_id", "kind", "rip", "instruction", "trace64_value",
              "required_bitmask", "ea", "width", "normalized_kind",
              "normalized_identity", "normalized_offset", "reaching_writer",
              "writer_source", "native_value", "native_writer", "classification"]
    with args.out.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for target in sorted(targets, key=lambda row: (row["idx_num"], int(row["nid"]))):
            kind, identity, offset = classify_ea(target["ea_num"])
            concrete = target_results.get(target["nid"])
            value_matches = concrete is not None and (
                concrete["value"] & ((1 << (target["width_num"] * 8)) - 1)
                == int(target["value"], 16)
            )
            if concrete:
                reaching = f"seq={concrete['seq']} rip=0x{concrete['rip']:X} ea=0x{concrete['ea']:X} width={concrete['width']} value=0x{concrete['value']:X}"
                source = concrete["ins"]
                classification = ("CONCRETE_WRITER_FOUND" if value_matches
                                  else "CONCRETE_WRITER_VALUE_MISMATCH")
            else:
                reaching = ""
                source = ""
                classification = "NO_WRITER_SINCE_ENTRY"
            writer.writerow({
                "terminal_id": target["nid"], "kind": target["terminal_type"],
                "rip": target["rip"], "instruction": target["ins"],
                "trace64_value": target["value"],
                "required_bitmask": target.get("required_mask", ""),
                "ea": f"0x{target['ea_num']:X}", "width": target["width_num"],
                "normalized_kind": kind, "normalized_identity": identity,
                "normalized_offset": f"0x{offset:X}",
                "reaching_writer": reaching, "writer_source": source,
                "native_value": "", "native_writer": "",
                "classification": classification,
            })

    observed = [row for row in targets if row["terminal_type"] == "OBSERVED_EXTERNAL_STATE"]
    with args.observed_out.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["observed_id", "load_rip", "load_ea",
                                                    "load_width", "load_value", "writer_found",
                                                    "writer_seq", "writer_rip", "writer_ea",
                                                    "writer_width", "writer_value", "distance",
                                                    "classification"])
        writer.writeheader()
        for row in sorted(observed, key=lambda item: item["idx_num"]):
            concrete = target_results.get(row["nid"])
            writer.writerow({
                "observed_id": row["nid"], "load_rip": row["rip"],
                "load_ea": f"0x{row['ea_num']:X}", "load_width": row["width_num"],
                "load_value": row["value"], "writer_found": int(concrete is not None),
                "writer_seq": concrete["seq"] if concrete else "",
                "writer_rip": f"0x{concrete['rip']:X}" if concrete else "",
                "writer_ea": f"0x{concrete['ea']:X}" if concrete else "",
                "writer_width": concrete["width"] if concrete else "",
                "writer_value": f"0x{concrete['value']:X}" if concrete else "",
                "distance": row["idx_num"] - concrete["seq"] if concrete else "",
                "classification": (
                    "CONCRETE_WRITER_FOUND" if concrete and
                    (concrete["value"] & ((1 << (row["width_num"] * 8)) - 1)) == int(row["value"], 16)
                    else "CONCRETE_WRITER_VALUE_MISMATCH" if concrete
                    else "NO_WRITER_SINCE_ENTRY"
                ),
            })

    print(f"external_frontier={len(targets)}")
    print(f"observed={len(observed)}")
    print(f"observed_with_writer={sum(target_results.get(row['nid']) is not None for row in observed)}")
    print(f"observed_without_writer={sum(target_results.get(row['nid']) is None for row in observed)}")


if __name__ == "__main__":
    main()
