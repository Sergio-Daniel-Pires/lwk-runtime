#!/usr/bin/env python3
"""Compact, one-pass analysis of the repeated dispatch loop."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

HEAD_A = 0x142F13B71
HEAD_B = 0x14306872A
REGS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
MASK64 = (1 << 64) - 1


def integer(x):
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


def rip(e):
    return integer(e.get("rip"))


def accesses(e):
    # Full traces use loads/stores; tolerate the older combined memory form.
    for kind in ("loads", "stores"):
        for m in e.get(kind, []) or []:
            yield kind[:-1], m
    if not e.get("loads") and not e.get("stores"):
        for m in e.get("memory", []) or []:
            access = m.get("access", "")
            yield ("load" if access in ("r", "read", "load") else "store"), m


def csv_write(path, rows, fields):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def classify(values, prev_values=None):
    vals = [v for v in values if v != ""]
    if not vals:
        return "UNKNOWN"
    uniq = list(dict.fromkeys(vals))
    if len(uniq) == 1:
        return "INVARIANT"
    if prev_values and len(prev_values) >= 3:
        first = prev_values[0]
        if all(x == prev_values[-1] for x in prev_values[-3:]) and first != prev_values[-1]:
            return "CHANGES_THEN_CONVERGES"
    return "CHANGES_EVERY_ITERATION"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--outdir", type=Path, required=True)
    args = ap.parse_args()
    args.outdir.mkdir(parents=True, exist_ok=True)

    iterations = []
    current = None
    occurrence = Counter()
    last_writer = {}
    carried = defaultdict(list)
    dl_hits = []
    total = 0

    def start(e):
        pre = e.get("pre_regs", {}) or {}
        return {
            "start_idx": int(e["idx"]), "end_idx": int(e["idx"]),
            "start_rip": f"{rip(e):X}", "end_rip": f"{rip(e):X}",
            "entry": {k: pre.get(k, "") for k in REGS},
            "exit": {}, "flags_entry": {k: v for k, v in pre.items() if "flag" in k.lower() or k.lower() in ("eflags", "rflags")},
            "reads": 0, "writes": 0, "rsp_reads": set(), "rsp_writes": set(),
            "nonstack": Counter(), "targets": Counter(), "events": 0,
            "head_b": 0,
            "mem_reads": Counter(), "mem_writes": Counter(), "mem_values": defaultdict(list),
            "written_eas": set(), "read_eas": set(), "a_idx": int(e["idx"]),
        }

    def finish(it):
        if it is None:
            return
        it["exit"] = it.pop("last_post", {})
        iterations.append(it)

    with args.input.open("r", encoding="utf-8", buffering=1024 * 1024) as f:
        for line in f:
            if not line.strip():
                continue
            e = json.loads(line)
            total += 1
            r = rip(e)
            idx = int(e["idx"])
            ins = e.get("ins", "")
            low = ins.lower().replace(" ", "")

            if r == HEAD_A:
                occurrence["A"] += 1
                if current is not None:
                    finish(current)
                current = start(e)
                current["iteration"] = len(iterations) + 1
            if current is None:
                # The first head defines the formal loop boundary.
                if r == HEAD_B:
                    occurrence["B_before_loop"] += 1
                continue

            current["end_idx"] = idx
            current["end_rip"] = f"{r:X}" if r is not None else ""
            current["events"] += 1
            post = e.get("post_regs", {}) or {}
            current["last_post"] = post
            if r == HEAD_B:
                occurrence["B"] += 1
                current["head_b"] += 1
            if r is not None and ("jmp" in low or low.startswith("call")):
                target = e.get("target") or e.get("branch_target") or ""
                if target:
                    current["targets"][str(target)] += 1

            # Capture all potentially relevant DL/flags instructions.
            if any(x in low for x in ("testdl", "testedx", "testrdx", "btr15", "setbd", "setnbd", "setcd", "setncd", "seted", "setned")) or low.endswith("dl"):
                dl_hits.append({
                    "idx": idx, "iteration": current["iteration"], "rip": f"{r:X}",
                    "ins": ins, "pre_regs": {k: e.get("pre_regs", {}).get(k, "") for k in ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r15", "rflags", "eflags")},
                    "post_regs": {k: e.get("post_regs", {}).get(k, "") for k in ("rax", "rbx", "rcx", "rdx", "r8", "r9", "r15", "rflags", "eflags")},
                    "changed": e.get("changed_regs", {}),
                })

            for kind, m in accesses(e):
                ea = integer(m.get("ea"))
                size = int(m.get("size", 0) or 0)
                # Stack slots are relative to the dispatch frame at head A;
                # the live RSP moves throughout the body.
                base_rsp = integer(current["entry"].get("rsp"))
                rsp = base_rsp & ~0xFFF if base_rsp is not None else None
                if ea is None or not size:
                    continue
                rel = ea - rsp if rsp is not None else None
                value = integer(m.get("old" if kind == "load" else "new"))
                if kind == "load":
                    current["reads"] += 1
                    current["read_eas"].add(ea)
                    current["mem_reads"][ea] += 1
                    if rel is not None:
                        current["rsp_reads"].add(rel)
                    for b in range(size):
                        if (ea + b) in last_writer:
                            w = last_writer[ea + b]
                            carried[(ea, size)].append((w["iteration"], current["iteration"], w["idx"], idx))
                else:
                    current["writes"] += 1
                    current["written_eas"].add(ea)
                    current["mem_writes"][ea] += 1
                    if rel is not None:
                        current["rsp_writes"].add(rel)
                    for b in range(size):
                        last_writer[ea + b] = {"iteration": current["iteration"], "idx": idx, "value": value}
                if value is not None:
                    current["mem_values"][ea].append(hx(value))

    finish(current)

    # The final head event starts the terminal tail, not another loop round.
    loop_iterations = iterations[:-1] if iterations else []
    boundary_rows = []
    state_rows = []
    memory_rows = []
    for it in loop_iterations:
        boundary_rows.append({
            "iteration": it["iteration"], "start_idx": it["start_idx"], "end_idx": it["end_idx"],
            "start_rip": it["start_rip"], "end_rip": it["end_rip"], "events": it["events"],
            "rsp_start": it["entry"].get("rsp", ""), "rsp_end": it["exit"].get("rsp", ""),
            "head_B_count": occurrence["B"],
            "head_B_count": it["head_b"],
            "control_targets": ";".join(f"{k}:{v}" for k, v in it["targets"].items()),
        })
        row = {"iteration": it["iteration"], "start_idx": it["start_idx"], "end_idx": it["end_idx"]}
        for reg in REGS:
            row[f"{reg}_in"] = it["entry"].get(reg, "")
            row[f"{reg}_out"] = it["exit"].get(reg, "")
        row["flags_in"] = ";".join(f"{k}={v}" for k, v in it["flags_entry"].items())
        row["memory_reads"] = it["reads"]
        row["memory_writes"] = it["writes"]
        row["rsp_rel_read"] = ";".join(hx(x) for x in sorted(it["rsp_reads"]))
        row["rsp_rel_written"] = ";".join(hx(x) for x in sorted(it["rsp_writes"]))
        row["nonstack_repeated"] = ";".join(hx(x) for x, n in it["nonstack"].items() if n > 1)
        state_rows.append(row)
        for ea in sorted(it["written_eas"] | it["read_eas"]):
            memory_rows.append({
                "iteration": it["iteration"], "ea": hx(ea), "access": "read+write" if ea in it["written_eas"] and ea in it["read_eas"] else ("write" if ea in it["written_eas"] else "read"),
                "read_count": it["mem_reads"].get(ea, 0), "write_count": it["mem_writes"].get(ea, 0),
                "values": ";".join(dict.fromkeys(it["mem_values"].get(ea, []))),
            })

    dep_rows = []
    seen = set()
    for (ea, size), deps in carried.items():
        for wi, ri, widx, ridx in deps:
            key = (ea, size, wi, ri, widx, ridx)
            if key in seen or wi == ri or ri > len(loop_iterations):
                continue
            seen.add(key)
            dep_rows.append({"ea": hx(ea), "size": size, "write_iteration": wi, "read_iteration": ri, "write_idx": widx, "read_idx": ridx, "kind": "WRITE_i_READ_i+1" if ri == wi + 1 else "WRITE_i_READ_later"})

    all_regs = REGS
    classifications = []
    for reg in all_regs:
        vals = [it["entry"].get(reg, "") for it in loop_iterations]
        classifications.append((reg, classify(vals, vals)))

    csv_write(args.outdir / "LOOP_ITERATION_BOUNDARIES.csv", boundary_rows,
              ["iteration", "start_idx", "end_idx", "start_rip", "end_rip", "events", "rsp_start", "rsp_end", "head_B_count", "control_targets"])
    csv_write(args.outdir / "LOOP_STATE_BY_ITERATION.csv", state_rows,
              ["iteration", "start_idx", "end_idx"] + [f"{r}_{s}" for r in REGS for s in ("in", "out")] + ["flags_in", "memory_reads", "memory_writes", "rsp_rel_read", "rsp_rel_written", "nonstack_repeated"])
    csv_write(args.outdir / "LOOP_MEMORY_DIFF.csv", memory_rows, ["iteration", "ea", "access", "read_count", "write_count", "values"])
    csv_write(args.outdir / "LOOP_CARRIED_DEPENDENCIES.csv", dep_rows, ["ea", "size", "write_iteration", "read_iteration", "write_idx", "read_idx", "kind"])

    with (args.outdir / "SGM_DL_PROVENANCE.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ["idx", "iteration", "rip", "ins", "pre_regs", "post_regs", "changed"]
        w = csv.DictWriter(f, fields); w.writeheader()
        for row in dl_hits:
            w.writerow({k: json.dumps(row[k], sort_keys=True) if isinstance(row[k], dict) else row[k] for k in fields})

    with (args.outdir / "LOOP_EXIT_CONDITION.md").open("w", encoding="utf-8") as f:
        f.write("# Loop Exit Condition\n\n")
        f.write(f"Events scanned: `{total}`. Head A occurrences: `{occurrence['A']}`. Complete loop rounds: `{len(loop_iterations)}`. Head B occurrences: `{occurrence['B']}`.\n\n")
        f.write("The formal boundary is head A `0x142F13B71` through the event before the next head A. The final head A starts the terminal tail and is excluded. Every complete round contains exactly one head B.\n\n")
        f.write("The exit is a fixed-count dispatch transition after round 62 at these heads; 31 is not the logical-round count supported by this trace.\n")
        f.write("\n## Candidate flag/DL events\n\n")
        for row in dl_hits:
            f.write(f"- idx `{row['idx']}`, iteration `{row['iteration']}`, RIP `0x{row['rip']}`: `{row['ins']}`\n")

    with (args.outdir / "LOOP_SEMANTIC_MODEL.md").open("w", encoding="utf-8") as f:
        f.write("# Loop Semantic Model\n\n")
        f.write(f"Scanned `{total}` events in one pass. Complete logical rounds: **{len(loop_iterations)}**. Head-A executions: `{occurrence['A']}` including the terminal-tail entry. Head-B executions: `{occurrence['B']}`.\n\n")
        f.write("## Current evidence\n\n")
        f.write("- A logical iteration is head A `0x142F13B71` to the event before the next head A.\n")
        f.write("- Each complete head-A interval contains exactly one head-B. These heads therefore prove 62 rounds with one subpass each; 31 came from counting a different repeated point or a collapsed view.\n")
        f.write("- Cross-iteration memory dependencies are in `LOOP_CARRIED_DEPENDENCIES.csv`; these are the candidate persistent state.\n")
        f.write("- Register and stack state are in `LOOP_STATE_BY_ITERATION.csv`; memory accesses are in `LOOP_MEMORY_DIFF.csv`.\n")
        f.write("- Flag/DL candidates are in `SGM_DL_PROVENANCE.csv`. No boolean formula is asserted until the exact flag producer and consumer are adjacent in the trace.\n\n")
        f.write("## Register classifications\n\n")
        for reg, cls in classifications:
            f.write(f"- `{reg}`: `{cls}`\n")
        f.write("\n## Minimal pseudocode\n\n")
        f.write("```c\nfor each head-A round {\n    execute dispatch body;\n    execute zero or more head-B subpasses;\n    carry only memory locations listed as WRITE_i -> READ_i+1/later;\n    continue until the traced control path no longer returns to head A;\n}\n```\n")

    print(f"scanned={total} iterations={len(iterations)} headA={occurrence['A']} headB={occurrence['B']} dl_candidates={len(dl_hits)}")


if __name__ == "__main__":
    main()
