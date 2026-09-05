#!/usr/bin/env python3
"""Streaming register provenance for a small set of trace64 RIP targets."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from triton_trace_semantics_v3_defined_flags import Trace64Reader, TritonStep


def hx(x):
    return f"0x{x:016X}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", type=Path, required=True)
    ap.add_argument("--rips", required=True, help="comma-separated hexadecimal RIPs")
    ap.add_argument("--reg", default="rbp")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    targets = {int(x, 16) for x in args.rips.split(",")}
    records = {}
    hits = []
    total = 0
    previous = None
    last_writer = None

    for rec in Trace64Reader(args.trace):
        total += 1
        if rec.rip in targets:
            records[rec.idx] = rec
            hits.append({
                "idx": rec.idx, "rip": hx(rec.rip), "ins": None,
                "pre": {r: rec.regs[r] for r in (args.reg, "rax", "rcx", "rdx", "rsp")},
                "writer_before": last_writer,
            })
        if previous is not None and rec.regs[args.reg] != previous.regs[args.reg]:
            last_writer = {
                "idx": previous.idx, "rip": hx(previous.rip),
                "value": rec.regs[args.reg],
            }
            records[previous.idx] = previous
        previous = rec

    decoder = TritonStep()
    decoded = {}
    for idx, rec in records.items():
        _, ins, _, _, _ = decoder.process(rec)
        decoded[idx] = ins
    for hit in hits:
        hit["ins"] = decoded[hit["idx"]]
        if hit.get("writer_before"):
            hit["writer_before"]["ins"] = decoded.get(hit["writer_before"]["idx"])

    report = {"trace": str(args.trace), "events": total, "register": args.reg,
              "targets": [hx(x) for x in sorted(targets)], "hits": hits}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"events={total} hits={len(hits)}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
