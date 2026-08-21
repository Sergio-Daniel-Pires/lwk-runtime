#!/usr/bin/env python3
"""Extract the compact state transition S_i -> S_(i+1) from the full trace."""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

HEAD_A = 0x142F13B71
HEAD_B = 0x14306872A
SLOTS = (0xC60, 0xC78, 0xCF0, 0xCF8, 0xD20, 0xD38, 0xD48,
         0xDC0, 0xDD8, 0xDE8, 0xE18, 0xE20)
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
MASK64 = (1 << 64) - 1


def n(x):
    if x is None or x == "UNKNOWN":
        return None
    if isinstance(x, int):
        return x
    try:
        return int(x, 16)
    except (TypeError, ValueError):
        return None


def hx(x):
    return "" if x is None else f"{x & MASK64:016X}"


def csv_write(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fields); w.writeheader(); w.writerows(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args(); args.outdir.mkdir(parents=True, exist_ok=True)

    rounds = []
    cur = None
    dc0_writers = []
    tail = None
    total = 0

    def new_round(e, number):
        pre = e.get("pre_regs", {}) or {}
        return {"round": number, "start_idx": int(e["idx"]),
                "head_ins": e.get("ins", ""),
                "head_rax": pre.get("rax", ""),
                "in_regs": {r: pre.get(r, "") for r in REGS},
                "frame_rsp": n(pre.get("rsp")),
                "out_regs": {}, "slot_in": {}, "slot_out": {},
                "slot_reads": Counter(), "slot_writes": Counter(),
                "first_load": {}, "last_store": {}, "b_count": 0,
                "end_idx": int(e["idx"])}

    def finish(r):
        if r is not None:
            r["out_regs"] = r.pop("last_post", {})
            rounds.append(r)

    with args.input.open("r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line); total += 1
            idx = int(e["idx"]); r = n(e.get("rip")); ins = e.get("ins", "")
            if r == HEAD_A:
                if cur is not None:
                    finish(cur)
                cur = new_round(e, len(rounds))
                if len(rounds) >= 62:
                    tail = cur
                    cur = None
                    continue
            if cur is None:
                continue
            cur["end_idx"] = idx
            cur["last_post"] = e.get("post_regs", {}) or {}
            if r == HEAD_B:
                cur["b_count"] += 1
            pre = e.get("pre_regs", {}) or {}
            # Use the head frame base. RSP moves inside the dispatch body;
            # subtracting the per-event RSP would misclassify call-stack data.
            # The reports name this fixed stack frame from its page anchor
            # (e.g. the recurring absolute EA ...0xDC0 is slot +0xDC0).
            rsp = cur["frame_rsp"] & ~0xFFF if cur["frame_rsp"] is not None else None
            for kind, key in (("load", "loads"), ("store", "stores")):
                for m in e.get(key, []) or []:
                    ea = n(m.get("ea")); size = int(m.get("size", 0) or 0)
                    if ea is None or not size or rsp is None:
                        continue
                    rel = ea - rsp
                    covered = [off for off in SLOTS if ea <= rsp + off < ea + size]
                    if not covered:
                        continue
                    if kind == "load":
                        for off in covered:
                            cur["slot_reads"][off] += 1
                            if off not in cur["first_load"] and size == 8 and rel == off:
                                cur["first_load"][off] = n(m.get("old"))
                                cur["slot_in"][off] = hx(n(m.get("old")))
                    else:
                        for off in covered:
                            cur["slot_writes"][off] += 1
                            cur["last_store"][off] = (idx, r, ins, n(m.get("new")))
                            if size == 8 and rel == off:
                                cur["slot_out"][off] = hx(n(m.get("new")))
                        if 0xDC0 in covered:
                            dc0_writers.append({
                                "round": cur["round"], "idx": idx, "rip": hx(r), "ins": ins,
                                "new": hx(n(m.get("new"))),
                                "rax": pre.get("rax", ""), "rcx": pre.get("rcx", ""),
                                "rdx": pre.get("rdx", ""), "r8": pre.get("r8", ""),
                                "r9": pre.get("r9", ""), "rdi": pre.get("rdi", ""),
                                "r15": pre.get("r15", ""),
                            })
    finish(cur)

    # rounds 0..61 are complete; the head after round 61 is the tail.
    complete = rounds[:62]
    rows = []
    for i, x in enumerate(complete):
        row = {"round": i, "start_idx": x["start_idx"], "end_idx": x["end_idx"],
               "head_ins": x["head_ins"], "head_rax": x["head_rax"],
               "next_start_idx": complete[i + 1]["start_idx"] if i + 1 < len(complete) else (tail or {}).get("start_idx", ""),
               "head_B_count": x["b_count"]}
        for reg in ("r9", "r8", "r11", "r15"):
            row[f"{reg}_in"] = x["in_regs"].get(reg, "")
            row[f"{reg}_out"] = x["out_regs"].get(reg, "")
            row[f"{reg}_next_in"] = (complete[i + 1]["in_regs"].get(reg, "") if i + 1 < len(complete) else (tail or {}).get("in_regs", {}).get(reg, ""))
        for off in SLOTS:
            row[f"s{off:X}_in"] = x["slot_in"].get(off, "")
            row[f"s{off:X}_out"] = x["slot_out"].get(off, "")
            row[f"s{off:X}_changed"] = int(x["slot_in"].get(off, "") != x["slot_out"].get(off, ""))
        changed = [k for k in REGS if x["in_regs"].get(k, "") != x["out_regs"].get(k, "")]
        row["changed_registers"] = ";".join(changed)
        rows.append(row)

    fields = ["round", "start_idx", "end_idx", "head_ins", "head_rax", "next_start_idx", "head_B_count"]
    fields += [f"{r}_{p}" for r in ("r9", "r8", "r11", "r15") for p in ("in", "out", "next_in")]
    fields += [f"s{o:X}_{p}" for o in SLOTS for p in ("in", "out", "changed")]
    fields += ["changed_registers"]
    csv_write(args.outdir / "LOOP_STATE_TRANSITIONS.csv", rows, fields)
    csv_write(args.outdir / "LOOP_DC0_WRITERS.csv", dc0_writers,
              ["round", "idx", "rip", "ins", "new", "rax", "rcx", "rdx", "r8", "r9", "rdi", "r15"])

    r9_rows = []
    for i, x in enumerate(complete):
        nxt = complete[i + 1] if i + 1 < len(complete) else tail
        r9_rows.append({"round": i, "r9_out": x["out_regs"].get("r9", ""),
                        "r9_next_in": (nxt or {}).get("in_regs", {}).get("r9", ""),
                        "equal": int(x["out_regs"].get("r9", "") == (nxt or {}).get("in_regs", {}).get("r9", "")),
                        "next_start_idx": (nxt or {}).get("start_idx", "")})
    csv_write(args.outdir / "LOOP_R9_TRANSITIONS.csv", r9_rows,
              ["round", "r9_out", "r9_next_in", "equal", "next_start_idx"])

    # Compact transition summary, including the terminal-tail boundary.
    with (args.outdir / "LOOP_TAIL_DIFF.md").open("w", encoding="utf-8") as f:
        f.write("# Round 61 -> Terminal Tail\n\n")
        if len(complete) >= 62 and tail:
            a, b = complete[61], tail
            f.write(f"Round 61: idx `{a['start_idx']}..{a['end_idx']}`; tail head: idx `{b['start_idx']}`.\n\n")
            f.write("| field | round 61 out | tail in |\n|---|---|---|\n")
            for reg in REGS:
                av = a["out_regs"].get(reg, ""); bv = b["in_regs"].get(reg, "")
                if av != bv:
                    f.write(f"| `{reg}` | `{av}` | `{bv}` |\n")
            for off in SLOTS:
                av = a["slot_out"].get(off, ""); bv = b["slot_in"].get(off, "")
                if av != bv:
                    f.write(f"| `[rsp+0x{off:X}]` | `{av}` | `{bv}` |\n")
            f.write("\nThe first control distinction is represented by the tail head's changed `head_rax`/entry state; the exact producer predicate requires the branch/indirect-target event immediately before the tail head.\n")
        f.write(f"\nEvents scanned: `{total}`. DC0 writer RIP histogram: `{Counter(x['rip'] for x in dc0_writers)}`.\n")

    with (args.outdir / "LOOP_STATE_TRANSITION_MODEL.md").open("w", encoding="utf-8") as f:
        f.write("# Loop State Transition\n\n")
        f.write(f"Complete rounds: `{len(complete)}`. Each has one B subpass.\n\n")
        f.write("The compact state vector is represented in `LOOP_STATE_TRANSITIONS.csv`; DC0 writer provenance is in `LOOP_DC0_WRITERS.csv`. `LOOP_R9_TRANSITIONS.csv` directly answers whether `R9_out(i) == R9_in(i+1)`.\n\n")
        f.write("```c\nfor (round = 0; round < 62; ++round) {\n    state = dispatch_round(state);\n    // state includes the carried stack slots, especially [rsp+0xDC0]\n}\nterminal_tail(state);\n```\n")

    print(f"scanned={total} complete_rounds={len(complete)} dc0_writers={len(dc0_writers)}")


if __name__ == "__main__":
    main()
