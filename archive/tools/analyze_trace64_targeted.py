#!/usr/bin/env python3
"""Targeted streaming provenance for trace64 stack slots and RIPs."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from triton_trace_semantics_v3_defined_flags import Trace64Reader, TritonStep


MASK64 = (1 << 64) - 1


def hx(value):
    return "UNKNOWN" if value is None else f"0x{value & MASK64:016X}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", required=True, type=Path)
    ap.add_argument("--rip", required=True, type=lambda x: int(x, 16))
    ap.add_argument("--slot", type=lambda x: int(x, 0), default=0xD8)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    target_hits = []
    slot_reads = []
    writes = defaultdict(list)
    reads = defaultdict(list)
    reg_defs = defaultdict(list)
    total = 0
    pending_hits = []
    previous = None
    selected = {}

    for rec in Trace64Reader(args.trace):
        total += 1
        rsp = rec.regs["rsp"]
        target_ea = (rsp + args.slot) & MASK64

        # Trace64 records exact addresses and old/new values. Memory flags with
        # bit 0 are reads; stores carry the concrete new value.
        for m in rec.mem:
            if m.address == target_ea and (m.flags & 1):
                item = {
                    "idx": rec.idx, "rip": hx(rec.rip),
                    "rsp": hx(rsp), "ea": hx(target_ea),
                    "value": m.old,
                    "rcx_before": rec.regs.get("rcx"),
                }
                slot_reads.append(item)
                if rec.rip == args.rip:
                    target_hits.append(item)
                reads[(rsp, args.slot)].append(item)
                pending_hits.append(item)

        for m in rec.mem:
            if (m.flags & 1) or m.new is None:
                continue
            ea = m.address
            rel = ea - rsp
            if -0x10000 <= rel <= 0x10000:
                item = {
                    "idx": rec.idx, "rip": hx(rec.rip),
                    "rsp": hx(rsp), "ea": hx(ea), "rel": rel,
                    "value": m.new, "source_regs": {
                        r: rec.regs[r] for r in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
                    },
                }
                writes[(rsp, rel)].append(item)
                if rel == args.slot:
                    selected[rec.idx] = rec

        if rec.rip == args.rip:
            selected[rec.idx] = rec

        # The next pre-state is the current post-state for a linear trace.
        if previous is not None and pending_hits:
            for hit in pending_hits:
                if hit["idx"] == previous.idx:
                    hit["rcx_after"] = rec.regs["rcx"]
            pending_hits = [h for h in pending_hits if h["idx"] != previous.idx]
        previous = rec

    # The final event has no following pre-state in the file.
    for hit in pending_hits:
        hit["rcx_after"] = None

    # Resolve each target load against the latest writer with the same concrete
    # EA and the same eight-byte extent. This is deliberately exact, not a
    # symbolic RSP alias.
    for hit in target_hits:
        key = (int(hit["rsp"], 16), args.slot)
        candidates = [w for w in writes.get(key, []) if w["idx"] < hit["idx"]]
        hit["writer"] = candidates[-1] if candidates else None

    # Decode only the target and observed D8 writers, never the full trace.
    decoder = TritonStep()
    decoded = {}
    for idx, rec in selected.items():
        _, ins, _, _, _ = decoder.process(rec)
        decoded[idx] = ins
    for hit in target_hits:
        hit["ins"] = decoded.get(hit["idx"])
        if hit.get("writer"):
            hit["writer"]["ins"] = decoded.get(hit["writer"]["idx"])

    writer_groups = Counter()
    value_groups = Counter()
    slot_value_groups = Counter()
    slot_writer_groups = Counter()
    for item_list in writes.values():
        for item in item_list:
            if item["rel"] == args.slot:
                slot_value_groups[str(item["value"])] += 1
                slot_writer_groups[(item["rip"], str(item["value"]))] += 1
    for item in slot_reads:
        slot_value_groups[f"read:{item['value']}"] += 1
    for hit in target_hits:
        value_groups[str(hit["value"])] += 1
        w = hit.get("writer")
        writer_groups[(w["rip"], str(w["value"])) if w else ("<entry>", "") ] += 1

    report = {
        "trace": str(args.trace), "events": total,
        "target": hx(args.rip), "slot": f"RSP_REL(+0x{args.slot:X})",
        "target_hits": target_hits,
        "slot_read_count": len(slot_reads),
        "value_histogram": dict(value_groups),
        "d8_value_histogram": dict(slot_value_groups),
        "d8_writer_groups": [
            {"rip": k[0], "value": k[1], "hits": v}
            for k, v in slot_writer_groups.items()
        ],
        "writer_groups": [
            {"rip": k[0], "value": k[1], "hits": v}
            for k, v in writer_groups.items()
        ],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"events={total} target_hits={len(target_hits)} writers={len(writer_groups)}")
    d8_writes = sum(slot_writer_groups.values())
    d8_reads = len(slot_reads)
    print(f"d8_reads={d8_reads} d8_writes={d8_writes} d8_distinct_values={len(slot_value_groups)}")
    print("d8_top_values=" + ", ".join(f"{k}:{v}" for k, v in sorted(slot_value_groups.items(), key=lambda x: (-x[1], x[0]))[:12]))
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
