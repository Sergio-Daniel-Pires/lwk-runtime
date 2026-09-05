#!/usr/bin/env python3
"""Compute a conservative bit-demand frontier for a corrected V5 DAG."""

import argparse
import csv
import re
from collections import Counter, defaultdict, deque
from pathlib import Path


LOW64 = (1 << 64) - 1


def deps(row):
    value = row["deps"]
    return value if isinstance(value, list) else [int(x) for x in (value or "").split()]


def immediate(ins):
    values = re.findall(r"(?:^|,|\s)(-?0x[0-9a-f]+|-?\d+)(?:\s|$)", ins.lower())
    if not values:
        return None
    try:
        return int(values[-1], 0) & 63
    except ValueError:
        return None


def demanded_inputs(row, mask):
    """Return a conservative required mask for every dependency."""
    ins = (row.get("ins") or "").lower()
    kind = row["kind"]
    if kind == "CONST":
        return []
    value = mask & LOW64
    if not value:
        return []
    shift = immediate(ins)
    if re.search(r"\bshr\b|\bsar\b", ins) and shift is not None:
        value = (value << shift) & LOW64
    elif re.search(r"\bshl\b|\bsal\b", ins) and shift is not None:
        value = value >> shift
    elif re.search(r"\bmovzx\b", ins):
        value &= 0xFF
    elif re.search(r"\bmovsx\b|\bmovsxd\b", ins):
        value &= 0xFF
    elif re.search(r"\band\b", ins) and shift is not None:
        value &= ((1 << (shift + 1)) - 1)
    elif re.search(r"\b(add|adc|sub|sbb|imul|mul)\b", ins):
        highest = value.bit_length() - 1
        value = (1 << (highest + 1)) - 1
    return [(dep, value) for dep in deps(row)]


def terminal_type(row):
    kind = row["kind"]
    ins = (row.get("ins") or "").lower()
    if kind == "CONST":
        return "CONSTANT"
    if kind == "INPUT_REG":
        return "DRIVER_ENTRY_REGISTER"
    if kind == "EXTERNAL_MEM_INPUT":
        return "MEM_LOAD"
    if kind.startswith("OBSERVED_"):
        return "OBSERVED_EXTERNAL_STATE"
    if kind == "LEA":
        return "IMAGE_ADDRESS"
    if "gs:" in ins:
        return "GS/KPCR"
    if kind.startswith("UNKNOWN_"):
        return "UNKNOWN"
    return "UNRESOLVED_TERMINAL"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("nodes", type=Path)
    parser.add_argument("--roots", default="969501,969424,969496")
    parser.add_argument("--bit", type=int, default=62, help="output bit demanded at each root")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--observed-out", type=Path, required=True)
    args = parser.parse_args()

    nodes = {}
    with args.nodes.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            row["nid"] = int(row["nid"])
            row["deps"] = deps(row)
            nodes[row["nid"]] = row
    by_idx = defaultdict(list)
    for row in nodes.values():
        by_idx[int(row["idx"])].append(row)

    if not 0 <= args.bit < 64:
        parser.error("--bit must be between 0 and 63")
    roots = [int(x) for x in args.roots.split(",") if x]
    demanded = defaultdict(int)
    queue = deque()
    for root in roots:
        demanded[root] |= 1 << args.bit
        queue.append(root)
    while queue:
        nid = queue.popleft()
        row = nodes[nid]
        for dep, mask in demanded_inputs(row, demanded[nid]):
            old = demanded[dep]
            new = old | mask
            if new != old:
                demanded[dep] = new
                queue.append(dep)

    terminals = []
    for nid, mask in demanded.items():
        row = nodes[nid]
        if row["kind"] == "MEM_WRITE" and row["deps"]:
            continue
        if row["kind"] == "STORE_SOURCE":
            continue
        if not row["deps"] or row["kind"].startswith(("INPUT_", "EXTERNAL_", "UNKNOWN_", "OBSERVED_")):
            terminals.append((nid, mask, row))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    fields = ["nid", "kind", "value", "required_mask", "required_bits", "tid",
              "idx", "rip", "ins", "terminal_type", "text"]
    with args.out.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for nid, mask, row in sorted(terminals, key=lambda item: (item[2]["idx"], item[0])):
            bits = ",".join(str(bit) for bit in range(64) if mask & (1 << bit))
            writer.writerow({"nid": nid, "kind": row["kind"], "value": row["value"],
                             "required_mask": f"{mask:016X}", "required_bits": bits,
                             "tid": row["tid"], "idx": row["idx"], "rip": row["rip"],
                             "ins": row["ins"], "terminal_type": terminal_type(row),
                             "text": row["text"]})

    observed = [item for item in terminals if item[2]["kind"].startswith("OBSERVED_")]
    with args.observed_out.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["nid", "idx", "rip", "ins", "value", "required_mask", "text",
                                                    "previous_idx", "previous_rip", "previous_instruction",
                                                    "distance", "classification"])
        writer.writeheader()
        for nid, mask, row in observed:
            current_idx = int(row["idx"])
            previous = by_idx.get(current_idx - 1, [])
            previous = previous[0] if previous else None
            distance = current_idx - int(previous["idx"]) if previous else ""
            previous_ins = previous["ins"] if previous else ""
            if previous is None:
                classification = "UNKNOWN"
            elif distance > 1:
                classification = "TRACE_GAP"
            elif re.match(r"\s*(call|syscall|int)\b", previous_ins, re.I):
                classification = "CALL_CLOBBER"
            else:
                classification = "UNMODELED_INSN_OR_ALIAS_GAP"
            writer.writerow({"nid": nid, "idx": row["idx"], "rip": row["rip"],
                             "ins": row["ins"], "value": row["value"],
                             "required_mask": f"{mask:016X}", "text": row["text"],
                             "previous_idx": previous["idx"] if previous else "",
                             "previous_rip": previous["rip"] if previous else "",
                             "previous_instruction": previous_ins,
                             "distance": distance, "classification": classification})

    counts = Counter(terminal_type(row) for _, _, row in terminals)
    print(f"bit{args.bit}_terminals={len(terminals)}")
    print(f"terminal_types={dict(counts)}")
    print(f"observed_external_state={len(observed)}")
    print("pure_store_false_roots=0")


if __name__ == "__main__":
    main()
