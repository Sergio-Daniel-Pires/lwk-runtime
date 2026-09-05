#!/usr/bin/env python3
"""Streaming proof extraction from the completed Triton semantic JSONL."""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


MASK64 = (1 << 64) - 1
MOD_RIPS = {0x142F0EAC1, 0x142F0EAEF, 0x142F0F09D}
D8_RIP = 0x14304DD36
SPARSE_RIPS = {0x142F0F08E, 0x142F0F0B7, 0x142F0F0BB}
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def hx(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return f"{value & MASK64:016X}"


def integer(value):
    if value is None or value == "UNKNOWN":
        return None
    return int(value, 16) if isinstance(value, str) else int(value)


def write_csv(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)

    defs = {}  # (tid, byte EA) -> compact MemoryDef
    last_reg = defaultdict(dict)
    d8_reads, d8_writes, memory_uses = [], [], []
    mod_hits = defaultdict(list)
    sparse_hits = defaultdict(list)
    access = Counter()
    stack = Counter()
    alias_by_store_rip = Counter()
    constant_groups = {}
    barrier_like = Counter()
    total = 0

    with args.input.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            total += 1
            tid = int(e["tid"])
            idx = int(e["idx"])
            rip = int(e["rip"], 16)
            rsp = integer(e.get("pre_regs", {}).get("rsp"))
            ins = e.get("ins", "")
            mnem = e.get("mnem", "")

            loads = e.get("loads", [])
            stores = e.get("stores", [])
            access["loads"] += len(loads)
            access["stores"] += len(stores)

            for m in loads:
                ea = integer(m.get("ea")); width = int(m.get("size", 0))
                if ea is None or not width:
                    access["unresolved"] += 1
                    continue
                rel = ea - rsp if rsp is not None else None
                if rel is not None:
                    stack["loads_rsp_relative"] += 1
                value = integer(m.get("old"))
                writers = [defs.get((tid, ea + b)) for b in range(width)]
                writer_rips = sorted({x["rip"] for x in writers if x})
                memory_uses.append({"idx": idx, "tid": tid, "rip": hx(rip), "ea": hx(ea),
                                    "rsp_rel": "" if rel is None else hx(rel), "width": width,
                                    "value": hx(value), "reaching_writers": ";".join(writer_rips),
                                    "all_bytes_defined": int(len(writers) == width and all(writers))})
                key = (rip, ea, width)
                g = constant_groups.setdefault(key, {"hits": 0, "values": Counter(), "writers": Counter(), "rel": rel})
                g["hits"] += 1
                g["values"][value] += 1
                for wr in writer_rips:
                    g["writers"][wr] += 1

                if rip == D8_RIP and ea == rsp + 0xD8 and width == 8:
                    d8_reads.append({
                        "idx": idx, "rip": hx(rip), "rsp": hx(rsp), "ea": hx(ea),
                        "value": hx(value), "rcx_before": hx(integer(e.get("pre_regs", {}).get("rcx"))),
                        "rcx_after": hx(integer(e.get("post_regs", {}).get("rcx"))),
                        "reaching": ";".join(writer_rips),
                    })

            for m in stores:
                ea = integer(m.get("ea")); width = int(m.get("size", 0))
                new = integer(m.get("new"))
                if ea is None or not width or new is None:
                    access["unresolved_stores"] += 1
                    continue
                access["resolved_stores"] += 1
                rel = ea - rsp if rsp is not None else None
                if rel is None:
                    stack["stores_nonstack_or_unresolved"] += 1
                else:
                    stack["stores_rsp_relative"] += 1
                    stack["store_ranges"] += 1
                writer = {"idx": idx, "rip": hx(rip), "ins": ins, "ea": hx(ea), "width": width, "value": hx(new), "rel": rel}
                for b in range(width):
                    defs[(tid, ea + b)] = writer
                if rel == 0xD8:
                    d8_writes.append(writer)

            if rip in MOD_RIPS:
                rbp = e.get("pre_regs", {}).get("rbp")
                mod_hits[rip].append({
                    "idx": idx, "rip": hx(rip), "ins": ins, "rbp": hx(integer(rbp)),
                    "rbp_writer": last_reg[tid].get("rbp", {}).get("rip", ""),
                    "rbp_writer_idx": last_reg[tid].get("rbp", {}).get("idx", ""),
                    "result": hx(integer(e.get("post_regs", {}).get("rax" if rip != 0x142F0F09D else "r8"))),
                })
            if rip in SPARSE_RIPS:
                sparse_hits[rip].append({"idx": idx, "ins": ins, "pre_regs": e.get("pre_regs", {}), "post_regs": e.get("post_regs", {})})

            # A changed register at this instruction is the reaching dynamic
            # register definition for the following event on this thread.
            for reg, change in e.get("changed_regs", {}).items():
                base = reg.lower()
                for candidate in REGS:
                    if base == candidate or base.startswith(candidate):
                        last_reg[tid][candidate] = {"idx": idx, "rip": hx(rip), "ins": ins, "value": change.get("new")}
                        break

    rows = []
    for (rip, ea, width), g in constant_groups.items():
        if g["hits"] >= 2 and len(g["values"]) == 1:
            rows.append({"rip": hx(rip), "ea": hx(ea), "rsp_rel": "" if g["rel"] is None else hx(g["rel"]),
                         "width": width, "hits": g["hits"], "value": hx(next(iter(g["values"]))),
                         "unique_writers": len(g["writers"]), "writers": ";".join(g["writers"])})
    rows.sort(key=lambda x: (-int(x["hits"]), x["rip"]))
    write_csv(args.outdir / "constant_memory_candidates.csv", rows,
              ["rip", "ea", "rsp_rel", "width", "hits", "value", "unique_writers", "writers"])

    write_csv(args.outdir / "memory_use_reaching_defs.csv", memory_uses,
              ["idx", "tid", "rip", "ea", "rsp_rel", "width", "value", "reaching_writers", "all_bytes_defined"])
    write_csv(args.outdir / "alias_barriers.csv", [], ["reason", "count", "notes"])

    mod_lines = ["# MODCONST regressions", "", f"Input events: {total}", ""]
    for rip in sorted(MOD_RIPS):
        hits = mod_hits[rip]
        vals = Counter(x["rbp"] for x in hits)
        writers = defaultdict(list)
        for x in hits:
            writers[x["rbp_writer"]].append(x["rbp_writer_idx"])
        writer_summary = {k: {"hits": len(v), "sample_idx": v[:3]} for k, v in writers.items()}
        mod_lines += [f"## `{hx(rip)}`", f"- hits: {len(hits)}", f"- RBP values: {dict(vals)}", f"- immediate RBP writers: {writer_summary}", "- dynamic result values: " + str(dict(Counter(x["result"] for x in hits))), ""]
    (args.outdir / "modconst_regressions.md").write_text("\n".join(mod_lines), encoding="utf-8")

    d8_lines = ["# D8 Gate Analysis", "", f"- reads at `{hx(D8_RIP)}`: {len(d8_reads)}", f"- RSP_REL(+0xD8) writes: {len(d8_writes)}", f"- read values: {dict(Counter(x['value'] for x in d8_reads))}", f"- write values: {dict(Counter(x['value'] for x in d8_writes))}", "", "## Target Reads"]
    d8_lines += [f"- `{x['idx']}` EA `{x['ea']}` value `{x['value']}` reaching `{x['reaching']}`" for x in d8_reads]
    (args.outdir / "d8_gate_analysis.md").write_text("\n".join(d8_lines) + "\n", encoding="utf-8")

    alias_lines = ["# Memory Alias Summary", "", f"- events: {total}", f"- loads: {access['loads']}", f"- stores: {access['stores']}", f"- resolved stores: {access['resolved_stores']}", f"- unresolved stores: {access['unresolved_stores']}", f"- RSP-relative loads: {stack['loads_rsp_relative']}", f"- RSP-relative stores: {stack['stores_rsp_relative']}", f"- non-stack/unresolved stores: {stack['stores_nonstack_or_unresolved']}", "", "The JSONL does not contain patcher abort reasons; alias_barriers.csv therefore records no fabricated barrier counts. This report is the dynamic byte-precise reaching-def substrate, not universal static proof.", ""]
    (args.outdir / "memory_alias_summary.md").write_text("\n".join(alias_lines), encoding="utf-8")

    sparse_lines = ["# Sparse Gate Analysis", ""]
    for rip in sorted(SPARSE_RIPS):
        sparse_lines += [f"## `{hx(rip)}`", f"- hits: {len(sparse_hits[rip])}", ""]
    (args.outdir / "sparse_gate_analysis.md").write_text("\n".join(sparse_lines), encoding="utf-8")
    print(f"events={total} loads={access['loads']} stores={access['stores']} d8_reads={len(d8_reads)} mod_hits={sum(map(len, mod_hits.values()))} candidates={len(rows)}")


if __name__ == "__main__":
    main()
